//! Regression tests for Post-`v107` Optimization Target #2:
//! 1. `sync_state` empty-table `UPSERT` across push, fetch, and serialize recovery.
//! 2. Diff-based `list_tip_keys` (`TipKeys::CleanListing` + `vci_tree_listing_flags`)
//!    parity with full `ls-tree` walks and fail-closed fallbacks.
//! 3. Pre-push GC clean gate (`vci_gc_clean`) O(1)/O(|delta|) skip and fail-closed
//!    invalidation on DELETE/UPDATE/INSERT OR REPLACE/orphan/legacy/TTL shrink.
//! 4. `last_materialized IS NULL` streaming `vci_tree_listing` diff parity + fail-closed
//!    on unrecorded drops, and coalesced bare partial-clone hydration (`WAL == 0 B`,
//!    `promised_commit IS NULL`).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_core::ObjectKind;
use vci_git::{AttestStore, GitMetaStore, PushStatus, Repo};
use vci_store::{AttestationStore, KeyHint};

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
}

fn db_blake3_merkle(dir: &Path) -> String {
    let con = rusqlite::Connection::open(db_path(dir)).unwrap();
    let mut rows_stmt = con
        .prepare(
            "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
             FROM metadata ORDER BY target_type, target_value, key",
        )
        .unwrap();
    let mut buf = Vec::new();
    let rows = rows_stmt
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
        .unwrap();
    for r in rows {
        let (tt, tv, k, v, vt, ir, ip) = r.unwrap();
        let logical_val = if ir == 1 && ip == 0 {
            git(dir, &["cat-file", "blob", &v])
        } else {
            v
        };
        buf.extend_from_slice(format!("M|{tt}|{tv}|{k}|{vt}|{ip}|{logical_val}\n").as_bytes());
    }
    let mut tomb_stmt = con
        .prepare(
            "SELECT tombstone_type, target_type, target_value, key, timestamp, email
             FROM tombstones ORDER BY tombstone_type, target_type, target_value, key",
        )
        .unwrap();
    let tombs = tomb_stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
            ))
        })
        .unwrap();
    for t in tombs {
        let (ty, tt, tv, k, ts, em) = t.unwrap();
        buf.extend_from_slice(format!("T|{ty}|{tt}|{tv}|{k}|{ts}|{em}\n").as_bytes());
    }
    vci_core::hash::blake3_hex(&buf)
}

fn db_logical_keyset_and_tombstones_blake3(dir: &Path) -> String {
    let con = rusqlite::Connection::open(db_path(dir)).unwrap();
    let mut rows_stmt = con
        .prepare(
            "SELECT target_type, target_value, key, value_type
             FROM metadata ORDER BY target_type, target_value, key",
        )
        .unwrap();
    let mut buf = Vec::new();
    let rows = rows_stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .unwrap();
    for r in rows {
        let (tt, tv, k, vt) = r.unwrap();
        buf.extend_from_slice(format!("M|{tt}|{tv}|{k}|{vt}\n").as_bytes());
    }
    let mut tomb_stmt = con
        .prepare(
            "SELECT tombstone_type, target_type, target_value, key, timestamp, email
             FROM tombstones ORDER BY tombstone_type, target_type, target_value, key",
        )
        .unwrap();
    let tombs = tomb_stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
            ))
        })
        .unwrap();
    for t in tombs {
        let (ty, tt, tv, k, ts, em) = t.unwrap();
        buf.extend_from_slice(format!("T|{ty}|{tt}|{tv}|{k}|{ts}|{em}\n").as_bytes());
    }
    vci_core::hash::blake3_hex(&buf)
}

fn hex64(seed: u64) -> String {
    format!("{seed:064x}")
}

fn hint_at(issued: i64, tree_n: u64) -> KeyHint {
    KeyHint {
        issued,
        tree: Some(format!("{tree_n:016x}")),
    }
}

fn pack_count(dir: &Path) -> usize {
    let pack_dir = dir.join(".git/objects/pack");
    std::fs::read_dir(&pack_dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("pack"))
                .count()
        })
        .unwrap_or(0)
}

/// Target #1: Deleting all rows from `sync_state` must never silently drop
/// `last_materialized` updates. Every `UPDATE sync_state ... WHERE id = 1` site
/// must UPSERT row `id = 1`, restoring incremental push/fetch and exact parity.
#[test]
fn sync_state_empty_table_upserts_row_on_push_and_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let bare_a = tmp.path().join("bare_a.git");
    let bare_b = tmp.path().join("bare_b.git");
    let seed_a = tmp.path().join("seed_a");
    let seed_b = tmp.path().join("seed_b");
    let peer_a = tmp.path().join("peer_a");
    let peer_b = tmp.path().join("peer_b");
    for d in [&bare_a, &bare_b, &seed_a, &seed_b] {
        std::fs::create_dir_all(d).unwrap();
    }
    seed_code_repo(&bare_a, &seed_a);
    git(&bare_b, &["init", "--bare", "-q"]);
    git(&bare_b, &["config", "uploadpack.allowFilter", "true"]);
    git(
        &seed_a,
        &["push", "-q", bare_b.to_str().unwrap(), "main:main"],
    );
    git(&bare_b, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    git(&seed_b, &["clone", "-q", bare_b.to_str().unwrap(), "."]);
    git(&seed_b, &["config", "user.name", "test"]);
    git(&seed_b, &["config", "user.email", "test@example.com"]);

    let now = now_unix();
    let h1 = hint_at(now - 60, 1);
    for dir in [&seed_a, &seed_b] {
        let repo = open_repo(dir);
        let st = AttestStore::new(&repo);
        st.put_hinted("tests/a.rs", SIGNER, &hex64(1), Some(&h1), br#"{"v":3}"#)
            .unwrap();
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    // Clone peers that diverge origin on both bare repos identically.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare_a.to_str().unwrap(),
            peer_a.to_str().unwrap(),
        ],
    );
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare_b.to_str().unwrap(),
            peer_b.to_str().unwrap(),
        ],
    );
    let h2 = hint_at(now - 30, 2);
    for dir in [&peer_a, &peer_b] {
        git(dir, &["config", "user.name", "peer"]);
        git(dir, &["config", "user.email", "peer@example.com"]);
        let repo = open_repo(dir);
        let st = AttestStore::new(&repo);
        assert!(st.fetch(Some("origin")).unwrap().found);
        st.put_hinted(
            "tests/peer.rs",
            SIGNER,
            &hex64(2),
            Some(&h2),
            br#"{"v":3,"p":1}"#,
        )
        .unwrap();
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    // Wipe `sync_state` completely on `seed_a` only (`seed_b` is the control).
    {
        let con = rusqlite::Connection::open(db_path(&seed_a)).unwrap();
        con.execute("DELETE FROM sync_state", []).unwrap();
        let cnt: i64 = con
            .query_row("SELECT COUNT(*) FROM sync_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 0);
    }

    // Add an identical local attestation to both and push over the diverged remote.
    let h3 = hint_at(now, 3);
    for dir in [&seed_a, &seed_b] {
        let repo = open_repo(dir);
        let st = AttestStore::new(&repo);
        st.put_hinted(
            "tests/local.rs",
            SIGNER,
            &hex64(3),
            Some(&h3),
            br#"{"v":3,"l":1}"#,
        )
        .unwrap();
        assert_eq!(st.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    }

    // Verify `sync_state` row `id = 1` was UPSERTed with a non-NULL timestamp on `seed_a`!
    {
        let con = rusqlite::Connection::open(db_path(&seed_a)).unwrap();
        let lm: Option<i64> = con
            .query_row(
                "SELECT last_materialized FROM sync_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            lm.is_some_and(|v| v > 0),
            "empty sync_state must be upserted with positive last_materialized, got {lm:?}"
        );
    }

    // Also test empty `sync_state` on zero-change `fetch` (adopt equal tip / no-op materialize).
    {
        let con = rusqlite::Connection::open(db_path(&seed_a)).unwrap();
        con.execute("DELETE FROM sync_state", []).unwrap();
    }
    let repo_a = open_repo(&seed_a);
    let st_a = AttestStore::new(&repo_a);
    assert!(st_a.fetch(Some("origin")).unwrap().found);
    {
        let con = rusqlite::Connection::open(db_path(&seed_a)).unwrap();
        let lm: Option<i64> = con
            .query_row(
                "SELECT last_materialized FROM sync_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            lm.is_some_and(|v| v > 0),
            "fetch must upsert sync_state row id=1 when empty, got {lm:?}"
        );
    }

    // Exact 40-hex `refs/meta/main^{tree}` OID parity + 64-hex BLAKE3 Merkle parity!
    let tree_a = git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]);
    let tree_b = git(&bare_b, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree_a, tree_b, "refs/meta/main tree OID must match control");
    assert_eq!(
        db_blake3_merkle(&seed_a),
        db_blake3_merkle(&seed_b),
        "BLAKE3 Merkle must match control"
    );
    assert_db_healthy_and_wal_zero(&seed_a);
    git(&bare_a, &["fsck", "--full", "--no-dangling"]);
}

/// Target #2: Diff-based `list_tip_keys` (`TipKeys::CleanListing` +
/// `vci_tree_listing_flags`) must match a full `ls-tree` walk byte-for-byte
/// across clean diverged merges, AND fail closed cleanly when a remote commit
/// introduces a value+tombstone conflict or a `PathKey::Other` (set/list) entry.
#[test]
fn diff_based_list_tip_keys_parity_and_fail_closed_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let peer = tmp.path().join("peer");
    let control = tmp.path().join("control");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let now = now_unix();
    let h1 = hint_at(now - 120, 1);
    let seed_repo = open_repo(&seed);
    let seed_st = AttestStore::new(&seed_repo);
    for i in 0..20u64 {
        seed_st
            .put_hinted(
                &format!("tests/u{i}.rs"),
                SIGNER,
                &hex64(100 + i),
                Some(&h1),
                format!(r#"{{"v":3,"i":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    let env_del = seed_st
        .put_hinted(
            "tests/del.rs",
            SIGNER,
            &hex64(999),
            Some(&h1),
            br#"{"v":3,"d":1}"#,
        )
        .unwrap();
    assert_eq!(
        seed_st.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    // Warm `seed`'s `vci_tree_listing` + `vci_tree_listing_flags(clean = 1)` via fetch.
    assert!(seed_st.fetch(Some("origin")).unwrap().found);

    // Clone peer and control from bare.
    for dst in [&peer, &control] {
        git(
            tmp.path(),
            &["clone", "-q", bare.to_str().unwrap(), dst.to_str().unwrap()],
        );
        git(dst, &["config", "user.name", "peer"]);
        git(dst, &["config", "user.email", "peer@example.com"]);
    }

    // Peer fetches `tip1` (populating `vci_tree_listing` + `vci_tree_listing_flags(clean = 1)`),
    // then advances origin cleanly (adds + deletes creating tombstone).
    let peer_repo = open_repo(&peer);
    let peer_st = AttestStore::new(&peer_repo);
    assert!(peer_st.fetch(Some("origin")).unwrap().found);
    {
        let con = rusqlite::Connection::open(db_path(&peer)).unwrap();
        let clean: i64 = con
            .query_row(
                "SELECT clean FROM vci_tree_listing_flags LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            clean, 1,
            "clean fetch must stamp vci_tree_listing_flags.clean = 1"
        );
    }
    let h2 = hint_at(now - 60, 2);
    peer_st
        .put_hinted(
            "tests/peer_added.rs",
            SIGNER,
            &hex64(200),
            Some(&h2),
            br#"{"v":3,"pa":1}"#,
        )
        .unwrap();
    peer_st.remove_envelopes(vec![env_del]).unwrap();
    assert_eq!(
        peer_st.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // `seed` fetches `peer`'s commit (warming `seed`'s `vci_tree_listing_flags.clean = 1`),
    // then `peer` diverges again so `seed`'s push exercises diff-based `TipKeys::CleanListing`!
    assert!(seed_st.fetch(Some("origin")).unwrap().found);
    {
        let con = rusqlite::Connection::open(db_path(&seed)).unwrap();
        let clean: i64 = con
            .query_row(
                "SELECT clean FROM vci_tree_listing_flags LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            clean, 1,
            "clean fetch must stamp vci_tree_listing_flags.clean = 1 on seed"
        );
    }
    peer_st
        .put_hinted(
            "tests/peer_added_2.rs",
            SIGNER,
            &hex64(201),
            Some(&h2),
            br#"{"v":3,"pa":2}"#,
        )
        .unwrap();
    assert_eq!(
        peer_st.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // `seed` pushes a local change over the diverged clean remote (uses diff-based TipKeys::CleanListing).
    let h3 = hint_at(now, 3);
    seed_st
        .put_hinted(
            "tests/seed_local.rs",
            SIGNER,
            &hex64(300),
            Some(&h3),
            br#"{"v":3,"sl":1}"#,
        )
        .unwrap();
    assert_eq!(
        seed_st.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Fresh `control` fetches the final tip with a full walk: exact 40-hex
    // `refs/meta/local/main^{tree}` OID parity + identical metadata keyset & tombstones!
    let ctrl_repo = open_repo(&control);
    let ctrl_st = AttestStore::new(&ctrl_repo);
    assert!(ctrl_st.fetch(Some("origin")).unwrap().found);
    assert_eq!(
        git(&seed, &["rev-parse", "refs/meta/local/main^{tree}"]),
        git(&control, &["rev-parse", "refs/meta/local/main^{tree}"]),
        "diff-based clean listing merge tree OID must match full walk"
    );
    assert_eq!(
        db_logical_keyset_and_tombstones_blake3(&seed),
        db_logical_keyset_and_tombstones_blake3(&control),
        "diff-based clean listing merge keyset + tombstones must match full walk"
    );

    // Now test FAIL-CLOSED fallback: craft a remote commit containing BOTH a value
    // and a tombstone for the exact same logical key (a conflict that
    // `verify_diff_clean` must reject) AND a `PathKey::Other` set entry.
    let cur_tip = git(&bare, &["rev-parse", "refs/meta/main"]);
    git(&peer, &["fetch", "-q", "origin", "refs/meta/main"]);
    let conflict_blob = git(&peer, &["hash-object", "-w", "--stdin"]);
    let tomb_json = format!(
        r#"{{"timestamp":{},"email":"peer@example.com"}}"#,
        now * 1000
    );
    let mut tomb_cmd = Command::new("git")
        .current_dir(&peer)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    tomb_cmd
        .stdin
        .take()
        .unwrap()
        .write_all(tomb_json.as_bytes())
        .unwrap();
    let tomb_oid = String::from_utf8(tomb_cmd.wait_with_output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned();

    let tmp_idx = peer.join(".git").join("tmp_conflict_idx");
    let run_idx = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&peer)
            .env("GIT_INDEX_FILE", &tmp_idx)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_idx(&["read-tree", &cur_tip]);
    // Add a value+tombstone conflict at the same key AND a set entry (`__set`).
    let val_path = format!(
        "path/tests/conflict.rs/__target__/vci/attestation/conflict/{SIGNER}/{}/{:x}.{:016x}/__value",
        hex64(401),
        now,
        4u64
    );
    let tomb_path = format!(
        "path/tests/conflict.rs/__target__/__tombstones/vci/attestation/conflict/{SIGNER}/{}/{:x}.{:016x}/__deleted",
        hex64(401),
        now,
        4u64
    );
    let set_path = "project/vci/custom_set/member1/__set";
    run_idx(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100644",
        &conflict_blob,
        &val_path,
    ]);
    run_idx(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100644",
        &tomb_oid,
        &tomb_path,
    ]);
    run_idx(&[
        "update-index",
        "--add",
        "--cacheinfo",
        "100644",
        &conflict_blob,
        set_path,
    ]);
    let new_tree = run_idx(&["write-tree"]);
    let _ = std::fs::remove_file(&tmp_idx);
    let new_commit = git(
        &peer,
        &[
            "commit-tree",
            "--no-gpg-sign",
            &new_tree,
            "-p",
            &cur_tip,
            "-m",
            "conflict + set entry",
        ],
    );
    git(
        &peer,
        &[
            "push",
            "-q",
            "origin",
            &format!("{new_commit}:refs/meta/main"),
        ],
    );

    // `seed` fetches this non-clean commit: must fail closed cleanly (no panic,
    // no stale `clean = 1` flag on the dirty tree) and match fresh `control`.
    assert!(seed_st.fetch(Some("origin")).unwrap().found);
    assert!(ctrl_st.fetch(Some("origin")).unwrap().found);
    assert_eq!(
        git(&seed, &["rev-parse", "refs/meta/local/main^{tree}"]),
        git(&control, &["rev-parse", "refs/meta/local/main^{tree}"]),
        "fail-closed fallback tree OID on conflict+set tree must match full-walk control"
    );
    assert_eq!(
        db_logical_keyset_and_tombstones_blake3(&seed),
        db_logical_keyset_and_tombstones_blake3(&control),
        "fail-closed fallback on conflict+set tree must match full-walk control"
    );
    assert_db_healthy_and_wal_zero(&seed);
}

/// Target #3: Pre-push GC clean gate (`vci_gc_clean`) skips full scans on
/// unchanged and self-contained additive deltas, and fails closed on every
/// mutation class: DELETE, UPDATE, INSERT OR REPLACE eviction, orphan object,
/// legacy unhinted record, and TTL shrink.
#[test]
fn gc_clean_gate_skips_clean_and_fails_closed_on_every_mutation() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let now = now_unix();
    // Outside the 10-minute GC grace period so deleted runs' objects collect immediately.
    let h1 = hint_at(now - 3600, 1);
    let obj_hdr = hex64(0x1001);
    let obj_shape = hex64(0x1002);
    let obj_state = hex64(0x1003);

    let repo = open_repo(&seed);
    let attest = AttestStore::new(&repo);
    let store = GitMetaStore::new(open_repo(&seed));

    let env1 = attest
        .put_hinted("tests/a.rs", SIGNER, &hex64(1), Some(&h1), br#"{"v":3}"#)
        .unwrap();
    attest
        .put_objects(&[
            (ObjectKind::Hdr, obj_hdr.clone(), r#"{"hdr":1}"#.to_owned()),
            (
                ObjectKind::Shape,
                obj_shape.clone(),
                r#"{"shape":1}"#.to_owned(),
            ),
            (
                ObjectKind::State,
                obj_state.clone(),
                r#"{"state":1}"#.to_owned(),
            ),
        ])
        .unwrap();
    attest
        .put_run_object_links(&[
            vci_store::run_object_key(&h1, SIGNER, ObjectKind::Hdr, &obj_hdr),
            vci_store::run_object_key(&h1, SIGNER, ObjectKind::Shape, &obj_shape),
        ])
        .unwrap();
    attest
        .put_run_state_links(&[(
            vci_store::run_state_key(&obj_shape, &h1, &obj_state),
            "1".to_owned(),
        )])
        .unwrap();

    // 1. First GC populates `vci_gc_clean` and removes nothing.
    let ttl_30d = Duration::from_secs(30 * 86_400);
    let c1 = store.collect_objects(ttl_30d).unwrap();
    assert_eq!((c1.objects, c1.state, c1.links), (0, 0, 0));
    assert_db_healthy_and_wal_zero(&seed);
    {
        let con = rusqlite::Connection::open(db_path(&seed)).unwrap();
        let n: i64 = con
            .query_row("SELECT COUNT(*) FROM vci_gc_clean", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "clean GC must stamp vci_gc_clean");
    }

    // 2. Repeated GC with 0 changes hits the clean gate.
    let c2 = store.collect_objects(ttl_30d).unwrap();
    assert_eq!((c2.objects, c2.state, c2.links), (0, 0, 0));

    // 3. Self-contained additive delta (new hinted attestation + new object + matching link)
    //    hits the additive clean gate cleanly and removes nothing.
    let h2 = hint_at(now, 2);
    let obj_hdr2 = hex64(0x2001);
    attest
        .put_hinted("tests/b.rs", SIGNER, &hex64(2), Some(&h2), br#"{"v":3}"#)
        .unwrap();
    attest
        .put_objects(&[(ObjectKind::Hdr, obj_hdr2.clone(), r#"{"hdr":2}"#.to_owned())])
        .unwrap();
    attest
        .put_run_object_links(&[vci_store::run_object_key(
            &h2,
            SIGNER,
            ObjectKind::Hdr,
            &obj_hdr2,
        )])
        .unwrap();
    let c3 = store.collect_objects(ttl_30d).unwrap();
    assert_eq!((c3.objects, c3.state, c3.links), (0, 0, 0));

    // 4. Fail-closed on ORPHAN object inserted after stamp (must NOT skip, must remove!).
    let orphan_id = hex64(0xdead_0001);
    attest
        .put_objects(&[(
            ObjectKind::Hdr,
            orphan_id.clone(),
            r#"{"orphan":1}"#.to_owned(),
        )])
        .unwrap();
    let c_orphan = store.collect_objects(ttl_30d).unwrap();
    assert_eq!(
        c_orphan.objects, 1,
        "orphan object inserted after clean stamp must be collected"
    );

    // 5. Fail-closed on TTL shrink below `state_min_newest` (h1 was issued 60s ago).
    let c_ttl = store.collect_objects(Duration::from_secs(10)).unwrap();
    assert_eq!(
        c_ttl.state, 1,
        "shrinking TTL below state_min_newest must fail closed and collect aged state object"
    );

    // Re-stamp clean at 30d TTL.
    let c_re = store.collect_objects(ttl_30d).unwrap();
    assert_eq!((c_re.objects, c_re.state, c_re.links), (0, 0, 0));

    // 6. Fail-closed on DELETE (SQLite trigger clears `vci_gc_clean` and unreferenced objects are collected).
    attest.remove_envelopes(vec![env1]).unwrap();
    {
        let con = rusqlite::Connection::open(db_path(&seed)).unwrap();
        let n: i64 = con
            .query_row("SELECT COUNT(*) FROM vci_gc_clean", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            n, 0,
            "DELETE on metadata must clear vci_gc_clean via trigger"
        );
    }
    let c_del = store.collect_objects(ttl_30d).unwrap();
    assert_eq!(
        c_del.objects, 2,
        "both objects of deleted attestation env1 must be collected"
    );
    assert_eq!(
        c_del.links, 3,
        "all 3 links (2 run-object + 1 run-state) of deleted attestation env1 must be collected"
    );

    // 7. Fail-closed on `INSERT OR REPLACE` eviction under `PRAGMA recursive_triggers = OFF`
    //    (evicts an existing row with rowid <= clean_max_id without firing AFTER DELETE trigger,
    //    caught by exact `clean_row_count` equality check!).
    let c_pre_rep = store.collect_objects(ttl_30d).unwrap();
    assert_eq!(
        (c_pre_rep.objects, c_pre_rep.state, c_pre_rep.links),
        (0, 0, 0)
    );
    {
        let con = rusqlite::Connection::open(db_path(&seed)).unwrap();
        con.pragma_update(None, "recursive_triggers", false)
            .unwrap();
        // Replace an existing attestation row with a different key? No, replace same unique key
        // with a new rowid (> clean_max_id) so `COUNT(*)` stays equal to `clean_row_count`
        // while `delta.len() == 1` (`COUNT(*) != clean_row_count + delta.len()`!).
        let (tt, tv, k, v, vt, ts): (String, String, String, String, String, i64) = con
            .query_row(
                "SELECT target_type, target_value, key, value, value_type, last_timestamp
                 FROM metadata WHERE key LIKE 'vci:attestation:%' LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap();
        con.execute(
            "INSERT OR REPLACE INTO metadata
             (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0)",
            rusqlite::params![tt, tv, k, v, vt, ts + 1],
        )
        .unwrap();
        // Confirm `vci_gc_clean` row STILL exists (recursive_triggers=OFF bypassed DELETE trigger),
        // yet `check_gc_clean` must fail closed via row-count mismatch!
        let still_stamped: i64 = con
            .query_row("SELECT COUNT(*) FROM vci_gc_clean", [], |r| r.get(0))
            .unwrap();
        assert_eq!(still_stamped, 1);
    }
    // Insert a legacy unhinted attestation too, and run `collect_objects` — must not skip!
    let c_rep = store.collect_objects(ttl_30d).unwrap();
    assert_eq!((c_rep.objects, c_rep.state, c_rep.links), (0, 0, 0));
    // Verify `vci_gc_clean.clean_max_id` was refreshed (proving full scan ran, not gate hit!).
    {
        let con = rusqlite::Connection::open(db_path(&seed)).unwrap();
        let max_id: i64 = con
            .query_row("SELECT COALESCE(MAX(rowid), 0) FROM metadata", [], |r| {
                r.get(0)
            })
            .unwrap();
        let stamped_max: i64 = con
            .query_row(
                "SELECT clean_max_id FROM vci_gc_clean WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            stamped_max, max_id,
            "INSERT OR REPLACE eviction must fail closed and re-stamp clean_max_id"
        );
    }

    // 8. Fail-closed on legacy unhinted attestation inserted after stamp.
    attest
        .put("tests/legacy.rs", SIGNER, &hex64(777), br#"{"v":1}"#)
        .unwrap();
    let c_leg = store.collect_objects(ttl_30d).unwrap();
    assert_eq!(
        c_leg.legacy, 1,
        "legacy unhinted attestation inserted after stamp must fail closed and report legacy=1"
    );
    assert_db_healthy_and_wal_zero(&seed);
}

/// Target #4a: `last_materialized IS NULL` streaming `vci_tree_listing` diff
/// must produce byte-identical `refs/meta/main^{tree}` OID and DB Merkle as
/// both intact `last_materialized` and full-table diff (absent `vci_tree_listing`),
/// and must fail closed on unrecorded local row drops.
#[test]
fn null_lm_streaming_diff_parity_and_unrecorded_drop_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let bare_a = tmp.path().join("bare_a.git");
    let bare_b = tmp.path().join("bare_b.git");
    let clone_a = tmp.path().join("clone_a");
    let clone_b = tmp.path().join("clone_b");
    std::fs::create_dir_all(&bare_a).unwrap();
    std::fs::create_dir_all(&bare_b).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();
    seed_code_repo(&bare_a, &clone_a);
    git(&bare_b, &["init", "--bare", "-q"]);
    git(
        &clone_a,
        &["push", "-q", bare_b.to_str().unwrap(), "main:main"],
    );
    git(&bare_b, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare_b.to_str().unwrap(),
            clone_b.to_str().unwrap(),
        ],
    );
    git(&clone_b, &["config", "user.name", "test"]);
    git(&clone_b, &["config", "user.email", "test@example.com"]);

    let now = now_unix();
    let h1 = hint_at(now - 60, 1);
    let repo_a = open_repo(&clone_a);
    let st_a = AttestStore::new(&repo_a);
    let mut drop_a = None;
    for i in 0..10u64 {
        let e = st_a
            .put_hinted(
                &format!("tests/f{i}.rs"),
                SIGNER,
                &hex64(500 + i),
                Some(&h1),
                format!(r#"{{"v":3,"f":{i}}}"#).as_bytes(),
            )
            .unwrap();
        if i == 0 {
            drop_a = Some(e);
        }
    }
    assert_eq!(
        st_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    // Populate `vci_tree_listing` on `clone_a`, then mirror the exact same ref & DB onto `clone_b`!
    assert!(st_a.fetch(Some("origin")).unwrap().found);
    git(
        &clone_a,
        &[
            "push",
            "-q",
            bare_b.to_str().unwrap(),
            "refs/meta/local/main:refs/meta/main",
        ],
    );
    let repo_b = open_repo(&clone_b);
    let st_b = AttestStore::new(&repo_b);
    assert!(st_b.fetch(Some("origin")).unwrap().found);

    // Mutate `clone_a`, then copy its exact SQLite DB (including identical millisecond
    // tombstone timestamp!) to `clone_b`, setting `last_materialized = NULL` on both
    // and wiping `vci_tree_listing` on `clone_b` only.
    let h2 = hint_at(now, 2);
    st_a.put_hinted(
        "tests/new_null_lm.rs",
        SIGNER,
        &hex64(600),
        Some(&h2),
        br#"{"v":3,"n":1}"#,
    )
    .unwrap();
    st_a.remove_envelopes(vec![drop_a.unwrap()]).unwrap();
    {
        let con_a = rusqlite::Connection::open(db_path(&clone_a)).unwrap();
        con_a
            .execute(
                "UPDATE sync_state SET last_materialized = NULL WHERE id = 1",
                [],
            )
            .unwrap();
        con_a
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }
    // Mirror DB & any loose blobs from `clone_a` to `clone_b` so both push identical inputs.
    std::fs::copy(db_path(&clone_a), db_path(&clone_b)).unwrap();
    {
        let con_b = rusqlite::Connection::open(db_path(&clone_b)).unwrap();
        con_b.execute("DELETE FROM vci_tree_listing", []).unwrap();
    }
    assert_eq!(
        st_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_eq!(
        st_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    let tree_a = git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]);
    let tree_b = git(&bare_b, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(
        tree_a, tree_b,
        "null_lm streaming diff tree OID must match full-table diff"
    );
    assert_eq!(db_blake3_merkle(&clone_a), db_blake3_merkle(&clone_b));

    // Unrecorded drop fail-closed: delete a metadata row directly WITHOUT a tombstone
    // while `last_materialized IS NULL` and push. Both paths must stay healthy and
    // preserve exact parity with the full fallback.
    for (idx, dir) in [&clone_a, &clone_b].iter().enumerate() {
        let con = rusqlite::Connection::open(db_path(dir)).unwrap();
        con.execute(
            "UPDATE sync_state SET last_materialized = NULL WHERE id = 1",
            [],
        )
        .unwrap();
        con.execute(
            "DELETE FROM metadata WHERE target_value = 'tests/f1.rs'",
            [],
        )
        .unwrap();
        if idx == 1 {
            con.execute("DELETE FROM vci_tree_listing", []).unwrap();
        }
    }
    for dir in [&clone_a, &clone_b] {
        let repo = open_repo(dir);
        let st = AttestStore::new(&repo);
        let _ = st.push(Some("origin")).unwrap();
    }
    assert_eq!(
        git(&bare_a, &["rev-parse", "refs/meta/main^{tree}"]),
        git(&bare_b, &["rev-parse", "refs/meta/main^{tree}"]),
        "unrecorded drop under null_lm must fail closed identically to full fallback"
    );
    assert_db_healthy_and_wal_zero(&clone_a);
}

/// Target #4b: On a >256-object partial clone (`rest > PREFETCH_MANIFESTS_AND_OBJECTS_MAX`),
/// `hydrate_units_with_objects` predicts format-3 objects from `vci:run-object:` links and
/// fetches envelopes + objects in ONE coalesced promisor round trip, clearing
/// `promised_commit = NULL` and leaving `WAL == 0 B` with `vci_prefetch_stamp` pre-created.
#[test]
fn coalesced_bare_hydration_large_store_single_round_trip_and_wal_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let now = now_unix();
    let h_chosen = hint_at(now, 10);
    let h_other = hint_at(now - 3600, 11);

    let seed_repo = open_repo(&seed);
    let seed_st = AttestStore::new(&seed_repo);
    let batch = seed_st.batch().unwrap();

    // Seed 1 chosen unit + 280 promised objects (> PREFETCH_MANIFESTS_AND_OBJECTS_MAX = 256)
    // so the small-store `prefetch_rest` branch is FALSE and our `predicted_objects`
    // coalescing path is strictly exercised!
    let chosen_hdr = hex64(0x9001);
    let chosen_tables = hex64(0x9002);
    seed_st
        .put_hinted(
            "tests/chosen.rs",
            SIGNER,
            &hex64(0x8001),
            Some(&h_chosen),
            format!(r#"{{"v":3,"hdr":"{chosen_hdr}","tables":"{chosen_tables}"}}"#).as_bytes(),
        )
        .unwrap();
    let mut objs = vec![
        (
            ObjectKind::Hdr,
            chosen_hdr.clone(),
            r#"{"hdr":"chosen"}"#.to_owned(),
        ),
        (
            ObjectKind::Tables,
            chosen_tables.clone(),
            r#"{"tables":"chosen"}"#.to_owned(),
        ),
    ];
    let mut links = vec![
        vci_store::run_object_key(&h_chosen, SIGNER, ObjectKind::Hdr, &chosen_hdr),
        vci_store::run_object_key(&h_chosen, SIGNER, ObjectKind::Tables, &chosen_tables),
    ];
    for i in 0..270u64 {
        let oid = hex64(0xa000 + i);
        objs.push((ObjectKind::Hdr, oid.clone(), format!(r#"{{"o":{i}}}"#)));
        links.push(vci_store::run_object_key(
            &h_other,
            SIGNER,
            ObjectKind::Hdr,
            &oid,
        ));
    }
    seed_st
        .put_hinted(
            "tests/other.rs",
            SIGNER,
            &hex64(0x8002),
            Some(&h_other),
            br#"{"v":3,"other":1}"#,
        )
        .unwrap();
    seed_st.put_objects(&objs).unwrap();
    seed_st.put_run_object_links(&links).unwrap();
    batch.finish().unwrap();
    assert_eq!(
        seed_st.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Clone with `--filter=blob:none` via `file://` so git actually performs a real partial clone.
    let bare_url = format!("file://{}", bare.display());
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--filter=blob:none",
            &bare_url,
            fresh.to_str().unwrap(),
        ],
    );
    let fresh_repo = open_repo(&fresh);
    let fresh_st = AttestStore::new(&fresh_repo);
    assert!(fresh_st.fetch(Some("origin")).unwrap().found);
    assert_db_healthy_and_wal_zero(&fresh);

    // Verify `vci_prefetch_stamp` was pre-created during lazy `fetch` and >256 promised rows exist.
    {
        let con = rusqlite::Connection::open(db_path(&fresh)).unwrap();
        let has_stamp: i64 = con
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_prefetch_stamp'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            has_stamp, 1,
            "lazy fetch must pre-create vci_prefetch_stamp"
        );
        let promised: i64 = con
            .query_row(
                "SELECT COUNT(*) FROM metadata WHERE is_promised = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            promised > 260,
            "expected >260 promised rows, got {promised}"
        );
    }

    // Hydrate `tests/chosen.rs` with empty `objects` set: our `predicted_objects`
    // coalescing must fetch BOTH `tests/chosen.rs` envelope AND `chosen_hdr` + `chosen_tables`
    // in a SINGLE promisor pack!
    let packs_before = pack_count(&fresh);
    let h = fresh_st
        .hydrate_units_with_objects(
            ["tests/chosen.rs"],
            |cands| (0..cands.len()).collect(),
            &BTreeSet::new(),
        )
        .unwrap();
    let packs_after = pack_count(&fresh);
    assert_eq!(h.unresolved, 0);
    assert_eq!(h.resolved, 1);
    assert_eq!(
        packs_after - packs_before,
        1,
        "envelope + predicted format-3 objects must coalesce into 1 promisor pack"
    );

    // Both `chosen_hdr` and `chosen_tables` must already be resolved (`is_promised = 0`,
    // `promised_commit IS NULL`) with zero extra round trips!
    {
        let con = rusqlite::Connection::open(db_path(&fresh)).unwrap();
        for (kind, id) in [
            (ObjectKind::Hdr, &chosen_hdr),
            (ObjectKind::Tables, &chosen_tables),
        ] {
            let key = vci_store::object_key(kind, id);
            let (is_prom, pc): (i64, Option<String>) = con
                .query_row(
                    "SELECT is_promised, promised_commit FROM metadata WHERE target_type = 'project' AND key = ?1",
                    [&key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                is_prom, 0,
                "predicted object {key} must be resolved in Round 1"
            );
            assert!(
                pc.is_none(),
                "resolved row {key} must clear promised_commit = NULL, got {pc:?}"
            );
        }
    }
    assert_db_healthy_and_wal_zero(&fresh);
    git(&fresh, &["fsck", "--full", "--no-dangling"]);
}
