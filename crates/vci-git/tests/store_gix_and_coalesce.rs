//! Regression tests for in-process `gix` reads and coalesced protocol v2 cold
//! partial-clone fetches in `git-meta`.

use std::path::Path;
use std::process::Command;

use camino::Utf8Path;
use vci_core::ObjectKind;
use vci_git::{AttestStore, Repo};

const SIGNER: &str = "0123456789abcdef";
const KEY1: &str = "1111111111111111111111111111111111111111111111111111111111111111";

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

fn has_object(dir: &Path, oid: &str) -> bool {
    Command::new("git")
        .current_dir(dir)
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["cat-file", "-e", oid])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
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

#[test]
fn cold_partial_fetch_coalesces_commits_tip_tree_and_tombstones() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);

    // Commit 1 on refs/meta/main
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    let env_b = seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip1 = git(&bare, &["rev-parse", "refs/meta/main"]);
    let tip1_tree = git(&bare, &["rev-parse", &format!("{tip1}^{{tree}}")]);

    // Commit 2: add another attestation and delete b (creating a tombstone).
    std::thread::sleep(std::time::Duration::from_millis(20));
    seed_store
        .put("tests/c.test.ts", SIGNER, KEY1, br#"{"v":1,"c":1}"#)
        .unwrap();
    seed_store.remove_envelopes(vec![env_b]).unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip2 = git(&bare, &["rev-parse", "refs/meta/main"]);
    let tip2_tree = git(&bare, &["rev-parse", &format!("{tip2}^{{tree}}")]);
    assert_ne!(tip1_tree, tip2_tree);

    let listing = git(&bare, &["ls-tree", "-r", &tip2]);
    let value_oids: Vec<String> = listing
        .lines()
        .filter(|l| l.ends_with("/__value"))
        .map(|l| l.split_whitespace().nth(2).unwrap().to_owned())
        .collect();
    let tomb_oids: Vec<String> = listing
        .lines()
        .filter(|l| l.contains("/__tombstones/") && l.ends_with("/__deleted"))
        .map(|l| l.split_whitespace().nth(2).unwrap().to_owned())
        .collect();
    assert_eq!(value_oids.len(), 2, "{listing}");
    assert_eq!(tomb_oids.len(), 1, "{listing}");

    // Fresh partial clone: cold `fetch` coalesces ls-refs + tip tree + commits + tombstones.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            fresh.to_str().unwrap(),
        ],
    );
    let fresh_repo = open_repo(&fresh);
    let fresh_store = AttestStore::new(&fresh_repo);
    let out = fresh_store.fetch(Some("origin")).unwrap();
    assert!(out.found);

    // Never shallow, full commit chain present, tip tree present, old tree & value blobs NOT downloaded, tombstones present.
    assert!(!fresh.join(".git/shallow").exists());
    assert_eq!(
        git(&fresh, &["rev-parse", "--is-shallow-repository"]),
        "false"
    );
    assert_eq!(
        git(&fresh, &["rev-list", "--count", "refs/meta/remotes/main"]),
        git(&bare, &["rev-list", "--count", "refs/meta/main"])
    );
    assert!(has_object(&fresh, &tip2_tree), "tip tree must be local");
    assert!(
        !has_object(&fresh, &tip1_tree),
        "old commit tree must not be downloaded"
    );
    for oid in &value_oids {
        assert!(
            !has_object(&fresh, oid),
            "value blob {oid} must remain promised"
        );
    }
    for oid in &tomb_oids {
        assert!(
            has_object(&fresh, oid),
            "tombstone blob {oid} must be local"
        );
    }

    // Repository integrity checks pass.
    git(&fresh, &["fsck", "--connectivity-only"]);

    // On-demand hydration of promised values works and returns exact envelopes.
    fresh_store
        .hydrate_units(["tests/a.test.ts", "tests/c.test.ts"])
        .unwrap();
    let reader = fresh_store.reader().unwrap();
    let a = reader.candidates("tests/a.test.ts").unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].bytes, br#"{"v":1,"a":1}"#);
    let b = reader.candidates("tests/b.test.ts").unwrap();
    assert!(b.is_empty(), "deleted key b must stay deleted");
}

#[test]
fn cold_partial_fetch_single_commit_and_missing_ref_and_tree_filter_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin with spaces.git");
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    // 1. Missing remote ref before any push: clean MissingRef outcome.
    let c_empty = tmp.path().join("c_empty");
    let file_url = format!("file://{}", bare.to_str().unwrap().replace(' ', "%20"));
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            &file_url,
            c_empty.to_str().unwrap(),
        ],
    );
    let r_empty = open_repo(&c_empty);
    let out_empty = AttestStore::new(&r_empty).fetch(Some("origin")).unwrap();
    assert!(!out_empty.found);

    // 2. Single-commit history (0 parents): skips tree:0 command cleanly.
    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put(
            "tests/only.test.ts",
            SIGNER,
            KEY1,
            br#"{"v":1,"only":true}"#,
        )
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    let c_single = tmp.path().join("c_single");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            &file_url,
            c_single.to_str().unwrap(),
        ],
    );
    let r_single = open_repo(&c_single);
    let s_single = AttestStore::new(&r_single);
    let out_single = s_single.fetch(Some("origin")).unwrap();
    assert!(out_single.found);
    assert!(!c_single.join(".git/shallow").exists());
    assert_eq!(
        git(
            &c_single,
            &["rev-list", "--count", "refs/meta/remotes/main"]
        ),
        "1"
    );

    // 3. Multi-commit history when server refuses tree filters (`uploadpackfilter.tree.allow = false`):
    // falls back to `git fetch --filter=blob:none` cleanly.
    seed_store
        .put(
            "tests/second.test.ts",
            SIGNER,
            KEY1,
            br#"{"v":1,"two":true}"#,
        )
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    git(&bare, &["config", "uploadpackfilter.tree.allow", "false"]);

    let c_notree = tmp.path().join("c_notree");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            c_notree.to_str().unwrap(),
        ],
    );
    let r_notree = open_repo(&c_notree);
    let out_notree = AttestStore::new(&r_notree).fetch(Some("origin")).unwrap();
    assert!(out_notree.found);
    assert_eq!(
        git(
            &c_notree,
            &["rev-list", "--count", "refs/meta/remotes/main"]
        ),
        "2"
    );

    // 4. Non-partial server (`uploadpack.allowFilter = false`): single full pack works cleanly.
    git(&bare, &["config", "uploadpack.allowFilter", "false"]);
    let c_full = tmp.path().join("c_full");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            bare.to_str().unwrap(),
            c_full.to_str().unwrap(),
        ],
    );
    let r_full = open_repo(&c_full);
    let out_full = AttestStore::new(&r_full).fetch(Some("origin")).unwrap();
    assert!(out_full.found);
    assert_eq!(
        git(&c_full, &["rev-list", "--count", "refs/meta/remotes/main"]),
        "2"
    );
}

fn pack_count(dir: &Path) -> usize {
    let pack_dir = dir.join(".git/objects/pack");
    std::fs::read_dir(&pack_dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".pack"))
                .count()
        })
        .unwrap_or(0)
}

#[test]
fn hydrate_units_with_objects_deduplicates_beside_fetch_into_single_pack() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);

    // Seed envelopes + a manifest + format-3 objects so `hydrate_units_with_objects`
    // has both chosen unit envelopes (`oids`) and `beside` manifests/objects.
    let manifest_bytes = br#"{"files":["a.txt"]}"#;
    let manifest_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    seed_store
        .put_manifest(manifest_hash, manifest_bytes)
        .unwrap();
    let obj_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    seed_store
        .put_objects(&[(
            ObjectKind::State,
            obj_hash.to_owned(),
            "state-payload".to_owned(),
        )])
        .unwrap();
    let env_payload = format!(r#"{{"v":1,"manifest":"{manifest_hash}"}}"#);
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, env_payload.as_bytes())
        .unwrap();
    seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"other":true}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            fresh.to_str().unwrap(),
        ],
    );
    let fresh_repo = open_repo(&fresh);
    let fresh_store = AttestStore::new(&fresh_repo);
    assert!(fresh_store.fetch(Some("origin")).unwrap().found);

    let packs_before = pack_count(&fresh);
    let objects: std::collections::BTreeSet<&str> = [obj_hash].into_iter().collect();
    let hyd = fresh_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &objects,
        )
        .unwrap();
    let packs_after = pack_count(&fresh);

    assert_eq!(hyd.error, None);
    assert_eq!(hyd.fetched, 1);
    assert_eq!(hyd.unresolved, 0);
    // Coalescing `oids` + `beside` into one protocol v2 fetch produces exactly
    // one new pack instead of two separate `git fetch` packs.
    assert_eq!(
        packs_after - packs_before,
        1,
        "expected 1 coalesced pack (before={packs_before}, after={packs_after})"
    );

    // Both the envelope and the beside manifest + object are now readable locally.
    let reader = fresh_store.reader().unwrap();
    let cands = reader.candidates("tests/a.test.ts").unwrap();
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].bytes, env_payload.as_bytes());
    assert_eq!(
        reader.manifest(manifest_hash).unwrap().map(|m| m.bytes),
        Some(manifest_bytes.to_vec())
    );
    assert_eq!(
        reader
            .object(ObjectKind::State, obj_hash)
            .unwrap()
            .expect("object present")
            .unwrap(),
        b"state-payload"
    );

    // Re-running hydration when blobs are already present adds 0 packs.
    let hyd2 = fresh_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &objects,
        )
        .unwrap();
    assert_eq!(hyd2.fetched, 0);
    assert_eq!(pack_count(&fresh), packs_after);
}

#[test]
fn hydrate_units_with_objects_isolates_beside_failure_from_primary_oids() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    let obj_hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    seed_store
        .put_objects(&[(
            ObjectKind::State,
            obj_hash.to_owned(),
            "will-vanish".to_owned(),
        )])
        .unwrap();
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":42}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            fresh.to_str().unwrap(),
        ],
    );
    let fresh_repo = open_repo(&fresh);
    let fresh_store = AttestStore::new(&fresh_repo);
    assert!(fresh_store.fetch(Some("origin")).unwrap().found);

    // Remove the beside object's loose blob from the bare remote (repack-free
    // deletion) so a combined fetch requesting `[envelope, beside_obj]` fails
    // on the remote, forcing fallback to fetching `[envelope]` alone.
    let tip = git(&bare, &["rev-parse", "refs/meta/main"]);
    let listing = git(&bare, &["ls-tree", "-r", &tip]);
    let obj_blob_oid = listing
        .lines()
        .find(|l| l.contains(obj_hash) && l.ends_with("/__value"))
        .expect("object blob in bare tree")
        .split_whitespace()
        .nth(2)
        .unwrap()
        .to_owned();
    // Unpack any packs in bare so we can surgically remove just the beside blob.
    let pack_dir = bare.join("objects/pack");
    if pack_dir.exists() {
        for entry in std::fs::read_dir(&pack_dir).unwrap().flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("pack") {
                let bytes = std::fs::read(&p).unwrap();
                let mut child = Command::new("git")
                    .current_dir(&bare)
                    .arg("unpack-objects")
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                std::io::Write::write_all(&mut child.stdin.take().unwrap(), &bytes).unwrap();
                assert!(child.wait().unwrap().success());
                std::fs::remove_file(&p).unwrap();
                let idx = p.with_extension("idx");
                if idx.exists() {
                    std::fs::remove_file(idx).unwrap();
                }
            }
        }
    }
    let loose_obj = bare
        .join("objects")
        .join(&obj_blob_oid[..2])
        .join(&obj_blob_oid[2..]);
    std::fs::remove_file(&loose_obj).expect("remove beside blob from bare remote");

    // Primary unit hydration MUST still succeed even though the beside object failed.
    let objects: std::collections::BTreeSet<&str> = [obj_hash].into_iter().collect();
    let hyd = fresh_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &objects,
        )
        .unwrap();
    assert_eq!(hyd.error, None, "beside failure must not fail primary oids");
    assert_eq!(hyd.fetched, 1);
    assert_eq!(hyd.unresolved, 0);

    let reader = fresh_store.reader().unwrap();
    let cands = reader.candidates("tests/a.test.ts").unwrap();
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].bytes, br#"{"v":1,"a":42}"#);
}

fn sqlite_schema_objects(db_path: &Path) -> Vec<(String, String, String, String)> {
    let conn = rusqlite::Connection::open(db_path).expect("open sqlite");
    let mut stmt = conn
        .prepare(
            "SELECT type, name, tbl_name, COALESCE(sql, '')
             FROM sqlite_master
             WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'vci_%'
             ORDER BY type, name",
        )
        .unwrap();
    stmt.query_map([], |r| {
        let sql: String = r.get(3)?;
        let norm = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, norm))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

#[test]
fn cold_fetch_direct_wal_v6_matches_git_meta_lib_schema_and_leaves_zero_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    let seed = tmp.path().join("seed");
    let fresh_vci = tmp.path().join("fresh-vci");
    let fresh_ref = tmp.path().join("fresh-ref");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    let env_b = seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":2}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    // Create a tombstone as well so cold fetch exercises bulk rows + tombstones.
    seed_store.remove(&env_b).unwrap();
    seed_store.push(Some("origin")).unwrap();

    // 1. Fresh clone initialized via cold `vci fetch` (direct WAL v6 path).
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            fresh_vci.to_str().unwrap(),
        ],
    );
    let vci_db = fresh_vci.join(".git/git-meta.sqlite");
    assert!(!vci_db.exists());
    let fresh_repo = open_repo(&fresh_vci);
    let fresh_store = AttestStore::new(&fresh_repo);
    assert!(fresh_store.fetch(Some("origin")).unwrap().found);
    assert!(vci_db.exists());

    // WAL must be truncated to 0 B (or removed cleanly on close).
    let wal_len = std::fs::metadata(fresh_vci.join(".git/git-meta.sqlite-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(wal_len, 0, "cold fetch must leave WAL truncated to 0 B");

    // Verify WAL mode, schema version 6, and post-materialize metadata tables.
    {
        let conn = rusqlite::Connection::open(&vci_db).unwrap();
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let version: i32 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 6);
        let complete_count: i64 = conn
            .query_row("SELECT count(*) FROM vci_complete", [], |r| r.get(0))
            .unwrap();
        assert!(complete_count >= 1);
        let cover_count: i64 = conn
            .query_row("SELECT count(*) FROM vci_cover", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cover_count, 1);
        let last_mat: Option<i64> = conn
            .query_row(
                "SELECT last_materialized FROM sync_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(last_mat.is_some());
    }

    // 2. Compare core schema objects against a DB created directly by `git_meta_lib::Session::open`.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            bare.to_str().unwrap(),
            fresh_ref.to_str().unwrap(),
        ],
    );
    let _ref_session = git_meta_lib::Session::open(&fresh_ref).expect("git_meta_lib open");
    drop(_ref_session);
    let ref_db = fresh_ref.join(".git/git-meta.sqlite");
    assert_eq!(
        sqlite_schema_objects(&vci_db),
        sqlite_schema_objects(&ref_db),
        "direct WAL v6 schema must match git-meta-lib Session::open exactly"
    );

    // 3. Subsequent `git_meta_lib::Session::open`, `put`, and `push` must interoperate cleanly.
    fresh_store
        .put("tests/c.test.ts", SIGNER, KEY1, br#"{"v":1,"c":3}"#)
        .unwrap();
    fresh_store.push(Some("origin")).unwrap();
    let reader = fresh_store.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert!(reader.candidates("tests/b.test.ts").unwrap().is_empty());
    assert_eq!(reader.candidates("tests/c.test.ts").unwrap().len(), 1);
}

#[test]
fn fetch_with_concurrent_reader_remains_durable_and_recovers_deleted_sqlite_with_zero_wal() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    let seed = tmp.path().join("seed");
    let peer = tmp.path().join("peer");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            bare.to_str().unwrap(),
            peer.to_str().unwrap(),
        ],
    );

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    let peer_repo = open_repo(&peer);
    let peer_store = AttestStore::new(&peer_repo);
    assert!(peer_store.fetch(Some("origin")).unwrap().found);

    // Push a second attestation from seed, then fetch in peer while holding an
    // active read transaction so `wal_checkpoint(TRUNCATE)` sees `busy = 1`
    // and exercises the durable `-wal` sync fallback.
    seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":2}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    let db_path = peer.join(".git/git-meta.sqlite");
    let ro =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    ro.execute_batch("BEGIN DEFERRED; SELECT count(*) FROM metadata;")
        .unwrap();
    assert!(peer_store.fetch(Some("origin")).unwrap().found);
    drop(ro);

    // A fresh reader must see both attestations.
    let reader = peer_store.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 1);
    drop(reader);

    // Delete `.git/git-meta.sqlite*` while preserving `refs/meta/local/main`
    // (cold-DB recovery) and verify fetch restores both rows with WAL == 0 B.
    for ext in ["", "-wal", "-shm"] {
        let p = peer.join(format!(".git/git-meta.sqlite{ext}"));
        let _ = std::fs::remove_file(&p);
    }
    assert!(!db_path.exists());
    assert!(peer_store.fetch(Some("origin")).unwrap().found);
    let wal_len = std::fs::metadata(peer.join(".git/git-meta.sqlite-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(
        wal_len, 0,
        "cold-DB recovery fetch must leave WAL truncated to 0 B"
    );
    let reader2 = peer_store.reader().unwrap();
    assert_eq!(reader2.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader2.candidates("tests/b.test.ts").unwrap().len(), 1);
}

#[test]
fn cold_db_incremental_fetch_fast_forwards_without_spurious_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let peer = tmp.path().join("peer");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            peer.to_str().unwrap(),
        ],
    );

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    let env_b = seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":1}"#)
        .unwrap();
    let env_d = seed_store
        .put("tests/d.test.ts", SIGNER, KEY1, br#"{"v":1,"d":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    seed_store.remove(&env_d).unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip1 = git(&bare, &["rev-parse", "refs/meta/main"]);

    let peer_repo = open_repo(&peer);
    let peer_store = AttestStore::new(&peer_repo);
    assert!(peer_store.fetch(Some("origin")).unwrap().found);
    assert_eq!(git(&peer, &["rev-parse", "refs/meta/local/main"]), tip1);

    // Advance remote to tip2 (add c, delete b).
    std::thread::sleep(std::time::Duration::from_millis(20));
    seed_store
        .put("tests/c.test.ts", SIGNER, KEY1, br#"{"v":1,"c":1}"#)
        .unwrap();
    seed_store.remove(&env_b).unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip2 = git(&bare, &["rev-parse", "refs/meta/main"]);
    assert_ne!(tip1, tip2);

    // Delete SQLite DB while keeping refs/meta/local/main at tip1.
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(peer.join(format!(".git/git-meta.sqlite{ext}")));
    }
    assert!(!peer.join(".git/git-meta.sqlite").exists());

    // Cold-DB incremental fetch must fast-forward cleanly to tip2 without
    // creating a spurious local serialize commit, and leave WAL at 0 B.
    let res = peer_store.fetch(Some("origin")).unwrap();
    assert!(res.found);
    assert_eq!(
        git(&peer, &["rev-parse", "refs/meta/local/main"]),
        tip2,
        "cold-DB incremental fetch must fast-forward directly to remote tip2"
    );
    let wal_len = std::fs::metadata(peer.join(".git/git-meta.sqlite-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(
        wal_len, 0,
        "cold-DB incremental fetch must end with WAL == 0 B"
    );

    let reader = peer_store.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 0);
    assert_eq!(reader.candidates("tests/c.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/d.test.ts").unwrap().len(), 0);
}

#[test]
fn cold_db_incremental_fetch_preserves_local_edits_before_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let peer = tmp.path().join("peer");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            peer.to_str().unwrap(),
        ],
    );

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    let peer_repo = open_repo(&peer);
    let peer_store = AttestStore::new(&peer_repo);
    assert!(peer_store.fetch(Some("origin")).unwrap().found);

    // Advance remote with c.
    std::thread::sleep(std::time::Duration::from_millis(20));
    seed_store
        .put("tests/c.test.ts", SIGNER, KEY1, br#"{"v":1,"c":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip2 = git(&bare, &["rev-parse", "refs/meta/main"]);

    // Wipe SQLite DB on peer, then write a brand-new local attestation BEFORE
    // fetching tip2: prior_state_empty is false, so local_only MUST be
    // serialized and merged with tip2 (not skipped or dropped).
    for ext in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(peer.join(format!(".git/git-meta.sqlite{ext}")));
    }
    peer_store
        .put(
            "tests/local_only.test.ts",
            SIGNER,
            KEY1,
            br#"{"v":1,"local":1}"#,
        )
        .unwrap();

    assert!(peer_store.fetch(Some("origin")).unwrap().found);
    assert_ne!(
        git(&peer, &["rev-parse", "refs/meta/local/main"]),
        tip2,
        "local edits present before fetch must produce a merge commit, not overwrite local_ref with tip2"
    );

    let reader = peer_store.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/c.test.ts").unwrap().len(), 1);
    assert_eq!(
        reader.candidates("tests/local_only.test.ts").unwrap().len(),
        1
    );
    drop(reader);

    // Pushing from peer publishes local_only to origin.
    peer_store.push(Some("origin")).unwrap();
    seed_store.fetch(Some("origin")).unwrap();
    let seed_reader = seed_store.reader().unwrap();
    assert_eq!(
        seed_reader
            .candidates("tests/local_only.test.ts")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn batch_finish_without_checkpoint_is_durable_and_defers_wal_checkpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let repo = open_repo(&seed);
    let store = AttestStore::new(&repo);
    store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();

    // Commit inside a batch with `finish_without_checkpoint()`.
    {
        let batch = store.batch().unwrap();
        store
            .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":2}"#)
            .unwrap();
        batch.finish_without_checkpoint().unwrap();
    }

    // WAL remains non-empty (close-checkpoint was suppressed by
    // SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE), yet a fresh reader sees both rows.
    let wal_path = seed.join(".git/git-meta.sqlite-wal");
    let wal_after_defer = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(
        wal_after_defer > 0,
        "finish_without_checkpoint should defer WAL checkpointing instead of checkpointing on close"
    );
    {
        let reader = store.reader().unwrap();
        assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
        assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 1);
    }

    // A subsequent checkpointing batch truncates WAL back to 0 B and preserves
    // all previously deferred writes.
    {
        let batch = store.batch().unwrap();
        store
            .put("tests/c.test.ts", SIGNER, KEY1, br#"{"v":1,"c":3}"#)
            .unwrap();
        batch.finish().unwrap();
    }
    let wal_after_ckpt = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_after_ckpt, 0, "batch.finish() must truncate WAL to 0 B");
    let reader = store.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/c.test.ts").unwrap().len(), 1);
}
