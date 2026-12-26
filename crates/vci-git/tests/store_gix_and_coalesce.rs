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
                std::fs::remove_file(&p).unwrap();
                let idx = p.with_extension("idx");
                if idx.exists() {
                    std::fs::remove_file(idx).unwrap();
                }
                let mut child = Command::new("git")
                    .current_dir(&bare)
                    .arg("unpack-objects")
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .unwrap();
                std::io::Write::write_all(&mut child.stdin.take().unwrap(), &bytes).unwrap();
                assert!(child.wait().unwrap().success());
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

#[test]
fn drop_deletion_records_in_batch_early_out_index_subtree_collapse_and_out_of_band_tip() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    seed_code_repo(&bare, &work);

    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);
    let db_path = work.join(".git/git-meta.sqlite");

    // 1a. Missing DB: `drop_deletion_records` early-outs with zeros without
    // creating `git-meta.sqlite`, and `drop_deletion_records_in_batch` returns
    // `None` when called outside a batch.
    assert!(store.drop_deletion_records_in_batch().unwrap().is_none());
    let missing_res = store.drop_deletion_records().unwrap();
    assert_eq!(missing_res.total, 0);
    assert_eq!(missing_res.dropped, 0);
    assert!(
        !db_path.exists(),
        "empty drop_deletion_records must not create git-meta.sqlite"
    );

    // Populate 22 attestations across 3 units (so we exercise >= 16 bulk
    // trigger-bypass AND full vs partial `__tombstones` directory collapse):
    // - unit a: 10 attestations (all 10 will be deleted & aged -> full dir collapse)
    // - unit b: 10 attestations (9 aged + 1 fresh -> partial dir, must NOT collapse)
    // - unit c: 2 attestations (1 deleted & aged, 1 stays live)
    let unit_a = "tests/a.test.ts";
    let unit_b = "tests/b.test.ts";
    let unit_c = "tests/c.test.ts";
    let mut keys_a = Vec::new();
    let mut keys_b = Vec::new();
    {
        let batch = store.batch().unwrap();
        for i in 0u8..10 {
            let k = format!("{i:064x}");
            store
                .put(unit_a, SIGNER, &k, br#"{"v":1,"u":"a"}"#)
                .unwrap();
            keys_a.push(k);
        }
        for i in 10u8..20 {
            let k = format!("{i:064x}");
            store
                .put(unit_b, SIGNER, &k, br#"{"v":1,"u":"b"}"#)
                .unwrap();
            keys_b.push(k);
        }
        let kc_del = format!("{:064x}", 20u8);
        let kc_keep = format!("{:064x}", 21u8);
        store
            .put(unit_c, SIGNER, &kc_del, br#"{"v":1,"u":"c"}"#)
            .unwrap();
        store
            .put(unit_c, SIGNER, &kc_keep, br#"{"v":1,"u":"c2"}"#)
            .unwrap();
        batch.finish().unwrap();
    }
    store.push(Some("origin")).unwrap();

    // 1b. Initialized DB with 0 tombstones: `drop_deletion_records_in_batch`
    // hits the DB-only early-out (`total == 0`) without mutating mtime or refs.
    {
        let mtime_zero = std::fs::metadata(&db_path).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let batch = store.batch().unwrap();
        let (res, pending) = store
            .drop_deletion_records_in_batch()
            .unwrap()
            .expect("batch is open on initialized DB");
        assert_eq!(res.total, 0);
        assert_eq!(res.old, 0);
        assert_eq!(res.dropped, 0);
        assert!(pending.is_none());
        batch.finish().unwrap();
        assert_eq!(
            std::fs::metadata(&db_path).unwrap().modified().unwrap(),
            mtime_zero,
            "zero-tombstone early-out must not write git-meta.sqlite"
        );
    }

    // Remove all 10 of unit_a, all 10 of unit_b, and kc_del of unit_c, then push
    // so every deletion is published in both local and remote metadata trees.
    let kc_del = format!("{:064x}", 20u8);
    let mut to_remove = store.reader().unwrap().candidates(unit_a).unwrap();
    to_remove.extend(store.reader().unwrap().candidates(unit_b).unwrap());
    to_remove.extend(
        store
            .reader()
            .unwrap()
            .candidates(unit_c)
            .unwrap()
            .into_iter()
            .filter(|e| e.key.contains(&kc_del)),
    );
    assert_eq!(to_remove.len(), 21);
    {
        let batch = store.batch().unwrap();
        for env in &to_remove {
            assert!(store.remove(env).unwrap());
        }
        batch.finish().unwrap();
    }
    store.push(Some("origin")).unwrap();

    // Verify `vci_tombstones_ts` exists and covers the pre-check query.
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let plan: Vec<String> = db
            .prepare(
                "EXPLAIN QUERY PLAN SELECT count(*), min(timestamp) \
                 FROM tombstones WHERE tombstone_type = 'metadata'",
            )
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let joined = plan.join(" | ");
        assert!(
            joined.contains("vci_tombstones_ts"),
            "expected covering index vci_tombstones_ts in query plan, got: {joined}"
        );
    }

    // 2. None-expired early-out: all 21 tombstones are fresh (< 6h old).
    // Even if `refs/meta/local/main` is not touched and DB has tombstones,
    // `drop_deletion_records_in_batch` must short-circuit before `exchange_lock`
    // and without modifying DB mtime or `refs/meta/local/main`.
    let local_before_noop = git(&work, &["rev-parse", "refs/meta/local/main"]);
    let mtime_before_noop = std::fs::metadata(&db_path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    {
        let batch = store.batch().unwrap();
        let (res, pending) = store
            .drop_deletion_records_in_batch()
            .unwrap()
            .expect("batch is open");
        assert_eq!(res.total, 21);
        assert_eq!(res.old, 0);
        assert_eq!(res.dropped, 0);
        assert!(pending.is_none());
        batch.finish().unwrap();
    }
    assert_eq!(
        git(&work, &["rev-parse", "refs/meta/local/main"]),
        local_before_noop
    );
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        mtime_before_noop,
        "none-expired early-out must not write git-meta.sqlite"
    );

    // 3. Out-of-band tip safety: simulate `refs/meta/local/main` pointing to the
    // earlier commit where all values were still live, age 1 tombstone past 6h,
    // and confirm `drop_deletion_records_in_batch` sees the out-of-band tip and
    // refuses to drop the unpublished deletion record!
    let prev_tip = git(&work, &["rev-parse", "refs/meta/local/main~1"]);
    git(&work, &["update-ref", "refs/meta/local/main", &prev_tip]);
    let old_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
        - 24 * 60 * 60 * 1000;
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute(
            "UPDATE tombstones SET timestamp = ?1 \
             WHERE tombstone_type = 'metadata' AND target_value = ?2",
            rusqlite::params![old_ts, unit_c],
        )
        .unwrap();
    }
    {
        let batch = store.batch().unwrap();
        let (res, pending) = store
            .drop_deletion_records_in_batch()
            .unwrap()
            .expect("batch is open");
        assert_eq!(res.total, 21);
        assert_eq!(res.old, 1);
        assert_eq!(
            res.unpublished, 1,
            "out-of-band tip still holds unit_c value"
        );
        assert_eq!(res.dropped, 0);
        assert!(pending.is_none());
        batch.finish().unwrap();
    }
    // Restore `refs/meta/local/main` back to the published tip.
    git(
        &work,
        &["update-ref", "refs/meta/local/main", &local_before_noop],
    );

    // 4. Actually-expired bulk drop (>= 16 tombstones):
    // Age all 10 of unit_a (full dir collapse), 9 of 10 of unit_b (partial dir:
    // 1 fresh tombstone MUST remain!), and 1 of unit_c (full dir collapse) = 20
    // expired tombstones out of 21 total.
    let kept_b_key_suffix = &keys_b[9];
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute(
            "UPDATE tombstones SET timestamp = ?1 \
             WHERE tombstone_type = 'metadata' AND key NOT LIKE ?2",
            rusqlite::params![old_ts, format!("%{kept_b_key_suffix}%")],
        )
        .unwrap();
    }
    let pending = {
        let batch = store.batch().unwrap();
        let (res, pending) = store
            .drop_deletion_records_in_batch()
            .unwrap()
            .expect("batch is open");
        assert_eq!(res.total, 21);
        assert_eq!(res.old, 20);
        assert_eq!(res.unpublished, 0);
        assert_eq!(res.dropped, 20);
        batch.finish().unwrap();
        pending
    };
    let pending = pending.expect("local_ref commit must be pending");
    pending.commit(&store).unwrap();

    let local_after = git(&work, &["rev-parse", "refs/meta/local/main"]);
    assert_ne!(local_after, local_before_noop);
    let wal_len = std::fs::metadata(work.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "WAL must stay 0 B after drop");

    // Verify tree contents: unit_a and unit_c `__tombstones` completely gone,
    // unit_b retains ONLY the 1 unexpired tombstone, and unit_c's live attestation
    // remains intact.
    let tree_list = git(&work, &["ls-tree", "-r", "--name-only", &local_after]);
    let tomb_lines: Vec<&str> = tree_list
        .lines()
        .filter(|l| l.contains("__tombstones"))
        .collect();
    assert_eq!(
        tomb_lines.len(),
        1,
        "only the 1 fresh tombstone in partial dir unit_b must remain: {tomb_lines:?}"
    );
    assert!(
        tomb_lines[0].contains("tests/b.test.ts") && tomb_lines[0].contains(kept_b_key_suffix),
        "wrong tombstone survived: {}",
        tomb_lines[0]
    );

    // Verify `vci_cover_gone_records` trigger was restored after bulk trigger bypass
    // and `vci_cover` tracks `local_after` with 0 `vci_cover_gone` rows.
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let remaining: i64 = db
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 1);
        let trig: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master \
                 WHERE type = 'trigger' AND name = 'vci_cover_gone_records'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(trig, 1, "vci_cover_gone_records trigger must be restored");
        let covered: String = db
            .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(covered, local_after);
        let gone: i64 = db
            .query_row("SELECT count(*) FROM vci_cover_gone", [], |r| r.get(0))
            .unwrap();
        assert_eq!(gone, 0);
    }

    // Live attestation on unit_c still reads cleanly and push succeeds.
    assert_eq!(store.reader().unwrap().candidates(unit_c).unwrap().len(), 1);
    store.push(Some("origin")).unwrap();
}

#[test]
fn incremental_fetch_cold_db_ancestor_ff_noop_and_rewritten_nak_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let peer_trk = tmp.path().join("peer-trk");
    let peer_notrk = tmp.path().join("peer-notrk");
    let peer_ref = tmp.path().join("peer-ref");
    for d in [&bare, &seed, &peer_trk, &peer_notrk, &peer_ref] {
        std::fs::create_dir_all(d).unwrap();
    }
    seed_code_repo(&bare, &seed);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    seed_store
        .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
        .unwrap();
    seed_store
        .put("tests/b.test.ts", SIGNER, KEY1, br#"{"v":1,"b":1}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();

    // Clone all three peers at tip1 and fetch tip1 so each has `refs/meta/local/main = tip1`.
    for peer in [&peer_trk, &peer_notrk, &peer_ref] {
        git(peer, &["clone", bare.to_str().unwrap(), "."]);
        let r = open_repo(peer);
        let s = AttestStore::new(&r);
        assert!(s.fetch(Some("origin")).unwrap().found);
    }

    // Advance origin to tip2: remove tests/b (creating a tombstone) and add tests/c.
    let key2 = "2222222222222222222222222222222222222222222222222222222222222222";
    let b_envs = seed_store
        .reader()
        .unwrap()
        .candidates("tests/b.test.ts")
        .unwrap();
    assert_eq!(b_envs.len(), 1);
    assert!(seed_store.remove(&b_envs[0]).unwrap());
    seed_store
        .put("tests/c.test.ts", SIGNER, key2, br#"{"v":1,"c":2}"#)
        .unwrap();
    seed_store.push(Some("origin")).unwrap();
    let tip2 = git(&bare, &["rev-parse", "refs/meta/main"]);

    // Wipe SQLite + materialized marker on `peer_trk` and `peer_notrk` (cold DB
    // with local=tip1), while `peer_ref` stays warm for parity comparison.
    for peer in [&peer_trk, &peer_notrk] {
        for fn_ in [
            "git-meta.sqlite",
            "git-meta.sqlite-wal",
            "git-meta.sqlite-shm",
        ] {
            let p = peer.join(".git").join(fn_);
            if p.exists() {
                std::fs::remove_file(p).unwrap();
            }
        }
        for e in std::fs::read_dir(peer.join(".git")).unwrap().flatten() {
            if e.file_name()
                .to_string_lossy()
                .starts_with("vci-materialized-")
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    // Delete tracking ref on `peer_notrk` to exercise Case B (`first = true`, local=tip1).
    git(&peer_notrk, &["update-ref", "-d", "refs/meta/remotes/main"]);

    // Warm reference fetch on `peer_ref`.
    {
        let r_ref = open_repo(&peer_ref);
        let s_ref = AttestStore::new(&r_ref);
        assert!(s_ref.fetch(Some("origin")).unwrap().found);
        assert_eq!(git(&peer_ref, &["rev-parse", "refs/meta/local/main"]), tip2);
    }

    // Fetch with cold-DB ancestor fast-forward on both `peer_trk` and `peer_notrk`.
    for peer in [&peer_trk, &peer_notrk] {
        let r = open_repo(peer);
        let s = AttestStore::new(&r);
        assert!(s.fetch(Some("origin")).unwrap().found);
        assert_eq!(git(peer, &["rev-parse", "refs/meta/local/main"]), tip2);
        assert_eq!(git(peer, &["rev-parse", "refs/meta/remotes/main"]), tip2);
        let wal_len =
            std::fs::metadata(peer.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
        assert_eq!(wal_len, 0, "cold-DB ancestor ff must leave WAL 0 B");
        let db = rusqlite::Connection::open(peer.join(".git/git-meta.sqlite")).unwrap();
        let covered: String = db
            .query_row("SELECT local FROM vci_cover LIMIT 1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(covered, tip2);
        let reader = s.reader().unwrap();
        assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
        assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 0);
        assert_eq!(reader.candidates("tests/c.test.ts").unwrap().len(), 1);
        let tombs: i64 = db
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tombs, 1);

        // Warm no-op fetch (AlreadyHave fast-path) stays at tip2 with WAL 0 B.
        assert!(s.fetch(Some("origin")).unwrap().found);
        assert_eq!(git(peer, &["rev-parse", "refs/meta/local/main"]), tip2);
        let wal_noop =
            std::fs::metadata(peer.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
        assert_eq!(wal_noop, 0);
    }

    // Rewritten remote history (orphan tip3 -> `upload-pack` replies `NAK` to
    // `have tip2`, falling through on the same session to the 2-pack cold fetch).
    seed_store
        .put("tests/d.test.ts", SIGNER, key2, br#"{"v":1,"d":3}"#)
        .unwrap();
    seed_store.push_rewriting_history(Some("origin")).unwrap();
    let tip3 = git(&bare, &["rev-parse", "refs/meta/main"]);
    assert_ne!(tip3, tip2);

    let r_trk = open_repo(&peer_trk);
    let s_trk = AttestStore::new(&r_trk);
    assert!(s_trk.fetch(Some("origin")).unwrap().found);
    let reader = s_trk.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 0);
    assert_eq!(reader.candidates("tests/c.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/d.test.ts").unwrap().len(), 1);
    let wal_after_nak =
        std::fs::metadata(peer_trk.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
    assert_eq!(wal_after_nak, 0);
}

#[test]
fn empty_repo_batch_lazy_init_zero_write_noop_and_v6_schema_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let root = tmp.path().join("empty");
    let peer = tmp.path().join("peer");
    let zero_root = tmp.path().join("zero");
    for d in [&bare, &root, &peer, &zero_root] {
        std::fs::create_dir_all(d).unwrap();
    }
    seed_code_repo(&bare, &root);

    let db_path = root.join(".git/git-meta.sqlite");
    let wal_path = root.join(".git/git-meta.sqlite-wal");

    let repo = open_repo(&root);
    let store = AttestStore::new(&repo);

    // Zero-write batch on an empty repo must not create `git-meta.sqlite`.
    let guard = store.batch().unwrap();
    assert!(guard.finish().unwrap().is_empty());
    assert!(
        !db_path.exists(),
        "empty batch with no writes must not create git-meta.sqlite"
    );

    // First write batch initializes v6 WAL schema + writes rows in ONE txn
    // and leaves WAL at 0 B.
    let key2 = "2222222222222222222222222222222222222222222222222222222222222222";
    {
        let guard = store.batch().unwrap();
        store
            .put("tests/a.test.ts", SIGNER, KEY1, br#"{"v":1,"a":1}"#)
            .unwrap();
        store
            .put("tests/b.test.ts", SIGNER, key2, br#"{"v":1,"b":2}"#)
            .unwrap();
        assert!(guard.finish().unwrap().is_empty());
    }
    assert!(db_path.exists());
    assert_eq!(
        std::fs::metadata(&wal_path).map_or(0, |m| m.len()),
        0,
        "first empty-repo batch must leave WAL 0 B"
    );

    let db = rusqlite::Connection::open(&db_path).unwrap();
    let version: i32 = db
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 6);
    let index_count: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_autoindex_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(index_count, 13, "all v6 + vci secondary indexes must exist");
    let trigger_count: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        trigger_count, 6,
        "all 3 vci_cover and 3 vci_gc_clean triggers must exist"
    );
    drop(db);

    // Push + fresh clone fetch verifies full git-meta wire compatibility.
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    git(&peer, &["clone", bare.to_str().unwrap(), "."]);
    let peer_repo = open_repo(&peer);
    let peer_store = AttestStore::new(&peer_repo);
    assert!(peer_store.fetch(Some("origin")).unwrap().found);
    let reader = peer_store.reader().unwrap();
    assert_eq!(reader.candidates("tests/a.test.ts").unwrap().len(), 1);
    assert_eq!(reader.candidates("tests/b.test.ts").unwrap().len(), 1);

    // Pre-existing 0-byte `git-meta.sqlite` also initializes cleanly via batch.
    git(&zero_root, &["clone", bare.to_str().unwrap(), "."]);
    std::fs::File::create(zero_root.join(".git/git-meta.sqlite")).unwrap();
    let zero_repo = open_repo(&zero_root);
    let zero_store = AttestStore::new(&zero_repo);
    {
        let guard = zero_store.batch().unwrap();
        zero_store
            .put("tests/z.test.ts", SIGNER, KEY1, br#"{"v":1,"z":1}"#)
            .unwrap();
        assert!(guard.finish().unwrap().is_empty());
    }
    assert_eq!(
        std::fs::metadata(zero_root.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );
    assert_eq!(
        zero_store
            .reader()
            .unwrap()
            .candidates("tests/z.test.ts")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn incremental_cold_db_fetch_merges_tombstone_pack_and_passes_stock_git_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let peer_trk = tmp.path().join("peer-trk");
    let peer_notrk = tmp.path().join("peer-notrk");
    for d in [&bare, &seed, &peer_trk, &peer_notrk] {
        std::fs::create_dir_all(d).unwrap();
    }
    seed_code_repo(&bare, &seed);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    let key2 = "2222222222222222222222222222222222222222222222222222222222222222";
    let mut stored = Vec::new();
    {
        let g = seed_store.batch().unwrap();
        for i in 0..8 {
            let env = seed_store
                .put(
                    &format!("tests/u{i}.test.ts"),
                    SIGNER,
                    KEY1,
                    format!(r#"{{"v":1,"u":{i}}}"#).as_bytes(),
                )
                .unwrap();
            stored.push(env);
        }
        g.finish().unwrap();
    }
    seed_store.push(Some("origin")).unwrap();
    let tip1 = git(&bare, &["rev-parse", "refs/meta/main"]);

    for peer in [&peer_trk, &peer_notrk] {
        git(peer, &["clone", "--no-local", bare.to_str().unwrap(), "."]);
        let r = open_repo(peer);
        let s = AttestStore::new(&r);
        assert!(s.fetch(Some("origin")).unwrap().found);
        assert_eq!(git(peer, &["rev-parse", "refs/meta/local/main"]), tip1);
    }

    // Advance remote: delete 4 existing units (producing 4 brand-new tombstone
    // blobs absent from `peer_*`) and add 2 new units.
    {
        let g = seed_store.batch().unwrap();
        for env in &stored[..4] {
            assert!(seed_store.remove(env).unwrap());
        }
        seed_store
            .put("tests/u8.test.ts", SIGNER, key2, br#"{"v":1,"u":8}"#)
            .unwrap();
        seed_store
            .put("tests/u9.test.ts", SIGNER, key2, br#"{"v":1,"u":9}"#)
            .unwrap();
        g.finish().unwrap();
    }
    seed_store.push(Some("origin")).unwrap();
    let tip2 = git(&bare, &["rev-parse", "refs/meta/main"]);
    let expected_tree = git(&bare, &["rev-parse", &format!("{tip2}^{{tree}}")]);

    let count_packs_and_revs = |dir: &std::path::Path| -> (usize, usize) {
        let pack_dir = dir.join(".git/objects/pack");
        let mut packs = 0;
        let mut revs = 0;
        if let Ok(rd) = std::fs::read_dir(&pack_dir) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.ends_with(".pack") {
                    packs += 1;
                } else if name.ends_with(".rev") {
                    revs += 1;
                }
            }
        }
        (packs, revs)
    };

    for (peer, drop_tracking) in [(&peer_trk, false), (&peer_notrk, true)] {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(peer.join(format!(".git/git-meta.sqlite{suffix}")));
        }
        if drop_tracking {
            git(peer, &["update-ref", "-d", "refs/meta/remotes/main"]);
        }
        let (packs_before, revs_before) = count_packs_and_revs(peer);
        let r = open_repo(peer);
        let s = AttestStore::new(&r);
        assert!(s.fetch(Some("origin")).unwrap().found);

        let (packs_after, revs_after) = count_packs_and_revs(peer);
        assert_eq!(
            packs_after - packs_before,
            1,
            "incremental fetch with new tombstones must merge into 1 packfile (drop_tracking={drop_tracking})"
        );
        assert_eq!(
            revs_after, revs_before,
            "index-pack must disable .rev generation (pack.writeReverseIndex=false)"
        );
        assert_eq!(
            git(peer, &["rev-parse", "refs/meta/local/main^{tree}"]),
            expected_tree
        );
        assert_eq!(
            std::fs::metadata(peer.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
            0
        );

        // Verify all 13 secondary indexes were built in the bulk transaction.
        let db = rusqlite::Connection::open(peer.join(".git/git-meta.sqlite")).unwrap();
        let idx_count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_autoindex_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 13);
        let tombs: i64 = db
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tombs, 4);
        let complete_row: i64 = db
            .query_row(
                "SELECT count(*) FROM vci_complete WHERE commit_id = ?1",
                [&tip2],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(complete_row, 1, "cold_ff must record tip2 in vci_complete");

        // Stock `git fsck --full` must accept the partial-clone promisor packs.
        git(peer, &["fsck", "--full"]);
    }
}

#[test]
fn push_after_prune_bulk_deletes_expired_tombstones_with_unpublished_and_pushes_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    let verify = tmp.path().join("verify");
    for d in [&bare, &seed, &verify] {
        std::fs::create_dir_all(d).unwrap();
    }
    seed_code_repo(&bare, &seed);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    let key2 = "2222222222222222222222222222222222222222222222222222222222222222";
    let mut stored = Vec::new();
    {
        let g = seed_store.batch().unwrap();
        for i in 0..24 {
            let env = seed_store
                .put(
                    &format!("tests/u{i}.test.ts"),
                    SIGNER,
                    KEY1,
                    format!(r#"{{"v":1,"u":{i}}}"#).as_bytes(),
                )
                .unwrap();
            stored.push(env);
        }
        g.finish().unwrap();
    }
    seed_store.push(Some("origin")).unwrap();

    // Remove 20 units and push so those 20 tombstones are published on remote.
    {
        let g = seed_store.batch().unwrap();
        for env in &stored[..20] {
            assert!(seed_store.remove(env).unwrap());
        }
        g.finish().unwrap();
    }
    seed_store.push(Some("origin")).unwrap();

    // Backdate those 20 published tombstones well past the retention window,
    // plus remove 2 more units locally (unpublished deletions) and backdate
    // them too so `unpublished > 0 && old.len() >= 16` exercises the chunked
    // bulk `DELETE FROM tombstones ... IN (VALUES ...)` path.
    {
        let g = seed_store.batch().unwrap();
        for env in &stored[20..22] {
            assert!(seed_store.remove(env).unwrap());
        }
        seed_store
            .put("tests/u24.test.ts", SIGNER, key2, br#"{"v":1,"u":24}"#)
            .unwrap();
        g.finish().unwrap();
    }
    {
        let db = rusqlite::Connection::open(seed.join(".git/git-meta.sqlite")).unwrap();
        db.execute("UPDATE tombstones SET timestamp = 1000", [])
            .unwrap();
        let _: (i64, i64, i64) = db
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
    }

    // Drop old published tombstones inside a batch; the 2 unpublished ones must
    // be retained until pushed, and the 20 published ones must be dropped.
    let pending = {
        let g = seed_store.batch().unwrap();
        let (dropped, pending) = seed_store
            .drop_deletion_records_in_batch()
            .unwrap()
            .expect("batch drop path must run");
        assert_eq!(dropped.dropped, 20);
        assert_eq!(dropped.unpublished, 2);
        let (warnings, _) = g.finish_and_compact().unwrap();
        assert!(warnings.is_empty());
        pending
    };
    if let Some(p) = pending {
        p.commit(&seed_store).unwrap();
    }
    assert_eq!(
        std::fs::metadata(seed.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );

    // Push incrementally to local bare remote (`receive.autogc=false` + Round
    // fast-path + scoped tombstone lookup in `serialize_changed`).
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    git(&seed, &["fsck", "--full"]);
    git(&bare, &["fsck", "--full"]);

    // Fresh clone sees the exact surviving units (u22, u23, u24) and the 2
    // newly published tombstones (u20, u21), with the 20 old tombstones gone.
    git(&verify, &["clone", bare.to_str().unwrap(), "."]);
    let vr = open_repo(&verify);
    let vs = AttestStore::new(&vr);
    assert!(vs.fetch(Some("origin")).unwrap().found);
    let reader = vs.reader().unwrap();
    for i in 0..22 {
        assert_eq!(
            reader
                .candidates(&format!("tests/u{i}.test.ts"))
                .unwrap()
                .len(),
            0
        );
    }
    for i in [22, 23, 24] {
        assert_eq!(
            reader
                .candidates(&format!("tests/u{i}.test.ts"))
                .unwrap()
                .len(),
            1
        );
    }
    let db = rusqlite::Connection::open(verify.join(".git/git-meta.sqlite")).unwrap();
    let remaining_tombs: i64 = db
        .query_row(
            "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining_tombs, 2);
}

#[test]
fn cold_fetch_publishes_atomic_wal_db_and_diverged_push_merges_in_process() {
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("origin.git");
    let seed = dir.path().join("seed");
    let clone_a = dir.path().join("clone_a");
    let clone_b = dir.path().join("clone_b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();
    std::fs::create_dir_all(&clone_b).unwrap();

    git(&bare, &["init", "--bare", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&seed, &["init", "-b", "main"]);
    git(&seed, &["config", "user.email", "t@e"]);
    git(&seed, &["config", "user.name", "T"]);
    std::fs::write(seed.join("f.txt"), "hello\n").unwrap();
    git(&seed, &["add", "."]);
    git(&seed, &["commit", "-m", "init"]);
    git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&seed, &["push", "-u", "origin", "main"]);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    {
        let g = seed_store.batch().unwrap();
        for i in 0..8u8 {
            seed_store
                .put(
                    &format!("tests/u{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{:064x}", i + 1),
                    b"att",
                )
                .unwrap();
        }
        g.finish().unwrap();
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // Cold clone A fetches via in-process pack indexing + atomic temp-file SQLite publish.
    git(&clone_a, &["clone", bare.to_str().unwrap(), "."]);
    let repo_a = open_repo(&clone_a);
    let store_a = AttestStore::new(&repo_a);
    assert!(store_a.fetch(Some("origin")).unwrap().found);

    // Verify WAL == 0 B, no lingering `-wal`/`-shm`, WAL journal_mode, user_version == 6, integrity_check == ok.
    let db_path = clone_a.join(".git/git-meta.sqlite");
    assert!(db_path.exists());
    assert_eq!(
        std::fs::metadata(clone_a.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );
    {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        let mode: String = db
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        let ver: i32 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        let integrity: String = db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        assert_eq!(ver, 6);
        assert_eq!(integrity, "ok");
    }
    git(&clone_a, &["fsck", "--full"]);

    // Clone B fetches the same base, then both clones concurrently delete u0/u1
    // (differing deletion record timestamps) plus disjoint additions u10 vs u11.
    git(&clone_b, &["clone", bare.to_str().unwrap(), "."]);
    let repo_b = open_repo(&clone_b);
    let store_b = AttestStore::new(&repo_b);
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    for e in store_b.list(Some("tests/u0.test.ts")).unwrap() {
        assert!(store_b.remove(&e).unwrap());
    }
    store_b
        .put(
            "tests/u11.test.ts",
            "0123456789abcdef",
            &format!("{:064x}", 111),
            b"b11",
        )
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    let remote_tip_before = git(&bare, &["rev-parse", "refs/meta/main"]);

    std::thread::sleep(std::time::Duration::from_millis(5));
    for e in store_a.list(Some("tests/u0.test.ts")).unwrap() {
        assert!(store_a.remove(&e).unwrap());
    }
    store_a
        .put(
            "tests/u10.test.ts",
            "0123456789abcdef",
            &format!("{:064x}", 110),
            b"a10",
        )
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert_eq!(vci_git::meta::last_merge_kind(), Some("git"));

    // Verify pushed commit is a 1-parent linear fast-forward on `remote_tip_before`
    // and passes `git fsck --full` on both clone and bare remote.
    let pushed_parents = git(
        &bare,
        &["rev-list", "--parents", "-n", "1", "refs/meta/main"],
    );
    let parts: Vec<&str> = pushed_parents.split_whitespace().collect();
    assert_eq!(
        parts.len(),
        2,
        "expected 1-parent linear push commit: {pushed_parents}"
    );
    assert_eq!(parts[1], remote_tip_before);
    git(&clone_a, &["fsck", "--full"]);
    git(&bare, &["fsck", "--full"]);

    // Verify clone B sees u10, u11, and u0 deleted after fetching.
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert!(store_b.list(Some("tests/u0.test.ts")).unwrap().is_empty());
    assert_eq!(store_b.list(Some("tests/u10.test.ts")).unwrap().len(), 1);
    assert_eq!(store_b.list(Some("tests/u11.test.ts")).unwrap().len(), 1);
}

#[test]
fn materialize_lazy_zero_change_fast_path_preserves_wal_zero_and_bails_on_delta() {
    let dir = tempfile::TempDir::new().unwrap();
    let bare = dir.path().join("bare.git");
    let clone_a = dir.path().join("clone-a");
    let clone_b = dir.path().join("clone-b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();
    std::fs::create_dir_all(&clone_b).unwrap();

    git(&bare, &["init", "--bare"]);
    git(&clone_a, &["clone", bare.to_str().unwrap(), "."]);
    git(&clone_a, &["config", "user.email", "a@example.com"]);
    git(&clone_a, &["config", "user.name", "Alice"]);
    std::fs::write(clone_a.join("README.md"), "hello\n").unwrap();
    git(&clone_a, &["add", "README.md"]);
    git(&clone_a, &["commit", "-m", "init"]);
    git(&clone_a, &["push", "origin", "HEAD"]);

    let repo_a = open_repo(&clone_a);
    let store_a = AttestStore::new(&repo_a);
    {
        let batch = store_a.batch().unwrap();
        for i in 0..8usize {
            store_a
                .put(
                    &format!("tests/z{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("val-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    git(&clone_b, &["clone", bare.to_str().unwrap(), "."]);
    git(&clone_b, &["config", "user.email", "b@example.com"]);
    git(&clone_b, &["config", "user.name", "Bob"]);
    let repo_b = open_repo(&clone_b);
    let store_b = AttestStore::new(&repo_b);
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    // Clone B deletes z0..z3 and pushes; Clone A deletes the same z0..z3
    // slightly later (ours wins every conflict, producing tree_eq_local == true
    // and 0 changed SQLite entries inside `materialize_lazy`).
    for i in 0..4usize {
        for e in store_b.list(Some(&format!("tests/z{i}.test.ts"))).unwrap() {
            assert!(store_b.remove(&e).unwrap());
        }
    }
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    std::thread::sleep(std::time::Duration::from_millis(10));
    {
        let batch = store_a.batch().unwrap();
        for i in 0..4usize {
            for e in store_a.list(Some(&format!("tests/z{i}.test.ts"))).unwrap() {
                assert!(store_a.remove(&e).unwrap());
            }
        }
        assert!(batch.finish_without_checkpoint().unwrap().is_empty());
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // WAL must be truncated to 0 B after push even though the preceding batch
    // used `finish_without_checkpoint` and `materialize_lazy` took the
    // zero-change fast path.
    assert_eq!(
        std::fs::metadata(clone_a.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );
    let local_tip = git(&clone_a, &["rev-parse", "refs/meta/local/main"]);
    {
        let db = rusqlite::Connection::open(clone_a.join(".git/git-meta.sqlite")).unwrap();
        let integrity: String = db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let cached_commit: String = db
            .query_row("SELECT commit_id FROM vci_tree_listing LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(cached_commit, local_tip);
    }
    git(&clone_a, &["fsck", "--full"]);
    git(&bare, &["fsck", "--full"]);

    // Now Clone B pushes a genuine new value + deletion; Clone A must bail out
    // of the zero-change path and materialize both changes.
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    store_b
        .put(
            "tests/z99.test.ts",
            "0123456789abcdef",
            &format!("{:064x}", 99),
            b"val-99",
        )
        .unwrap();
    for e in store_b.list(Some("tests/z4.test.ts")).unwrap() {
        assert!(store_b.remove(&e).unwrap());
    }
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    assert!(store_a.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_a.list(Some("tests/z99.test.ts")).unwrap().len(), 1);
    assert!(store_a.list(Some("tests/z4.test.ts")).unwrap().is_empty());
    assert_eq!(
        std::fs::metadata(clone_a.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );
}

#[test]
fn batch_drop_deletion_records_preserves_unpublished_and_wal_zero() {
    let dir = tempfile::TempDir::new().unwrap();
    let bare = dir.path().join("bare.git");
    let clone = dir.path().join("clone");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&clone).unwrap();

    git(&bare, &["init", "--bare"]);
    git(&clone, &["clone", bare.to_str().unwrap(), "."]);
    git(&clone, &["config", "user.email", "p@example.com"]);
    git(&clone, &["config", "user.name", "Pruner"]);
    std::fs::write(clone.join("README.md"), "hello\n").unwrap();
    git(&clone, &["add", "README.md"]);
    git(&clone, &["commit", "-m", "init"]);
    git(&clone, &["push", "origin", "HEAD"]);

    let repo = open_repo(&clone);
    let store = AttestStore::new(&repo);
    // Publish 25 keys + 3 extra keys, then delete 25 and push (published
    // tombstones). Keep 3 keys to delete locally without pushing (unpublished).
    {
        let batch = store.batch().unwrap();
        for i in 0..28usize {
            store
                .put(
                    &format!("tests/p{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("p-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    {
        let batch = store.batch().unwrap();
        for i in 0..25usize {
            for e in store.list(Some(&format!("tests/p{i}.test.ts"))).unwrap() {
                assert!(store.remove(&e).unwrap());
            }
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // Delete 3 more locally (unpublished tombstones) and wait past a 0s keep
    // window so both published (25) and unpublished (3) are older than cutoff,
    // exercising the `NOT IN (VALUES ...)` fast-path where 0 < unpublished < published.
    {
        let batch = store.batch().unwrap();
        for i in 25..28usize {
            for e in store.list(Some(&format!("tests/p{i}.test.ts"))).unwrap() {
                assert!(store.remove(&e).unwrap());
            }
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    std::thread::sleep(std::time::Duration::from_millis(20));

    vci_git::meta::set_deletion_records_keep(std::time::Duration::ZERO);
    let dropped_res = {
        let batch = store.batch().unwrap();
        let (stats, pending) = store
            .drop_deletion_records_in_batch()
            .unwrap()
            .expect("in-batch drop should take fast path");
        let _ = store.compact_log_in_batch().unwrap();
        let (warnings, _outcome) = batch.finish_and_compact().unwrap();
        assert!(warnings.is_empty(), "warnings: {warnings:?}");
        if let Some(p) = pending {
            p.commit(&store).unwrap();
        }
        stats
    };
    vci_git::meta::set_deletion_records_keep(std::time::Duration::from_secs(6 * 3600));

    assert_eq!(dropped_res.dropped, 25);
    assert_eq!(dropped_res.unpublished, 3);
    assert_eq!(
        std::fs::metadata(clone.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len()),
        0
    );
    {
        let db = rusqlite::Connection::open(clone.join(".git/git-meta.sqlite")).unwrap();
        let rem: i64 = db
            .query_row(
                "SELECT count(*) FROM tombstones WHERE tombstone_type = 'metadata'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rem, 3, "exact 3 unpublished tombstones must remain");
    }
    git(&clone, &["fsck", "--full"]);
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    git(&bare, &["fsck", "--full"]);
    let bare_tombs = git(
        &bare,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            "--full-tree",
            "refs/meta/main",
        ],
    )
    .lines()
    .filter(|p| p.contains("__tombstones"))
    .count();
    assert_eq!(bare_tombs, 3);
}

#[test]
fn push_truncates_wal_to_zero_with_and_without_deferred_checkpoint() {
    let dir = tempfile::TempDir::new().unwrap();
    let bare = dir.path().join("origin.git");
    let clone = dir.path().join("clone");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&clone).unwrap();

    git(&bare, &["init", "--bare"]);
    git(&clone, &["clone", bare.to_str().unwrap(), "."]);
    git(&clone, &["config", "user.email", "w@example.com"]);
    git(&clone, &["config", "user.name", "WalTest"]);
    std::fs::write(clone.join("README.md"), "hello\n").unwrap();
    git(&clone, &["add", "README.md"]);
    git(&clone, &["commit", "-m", "init"]);
    git(&clone, &["push", "origin", "HEAD"]);

    let repo = open_repo(&clone);
    let store = AttestStore::new(&repo);
    let wal_path = clone.join(".git/git-meta.sqlite-wal");
    let wal_len = || std::fs::metadata(&wal_path).map_or(0, |m| m.len());

    // Case 1: push after a normal checkpointed batch leaves WAL == 0 B.
    {
        let batch = store.batch().unwrap();
        for i in 0..8usize {
            store
                .put(
                    &format!("tests/w{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("v-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
    }
    assert_eq!(wal_len(), 0, "batch.finish() must leave WAL == 0 B");
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert_eq!(
        wal_len(),
        0,
        "push after normal batch.finish() must leave WAL == 0 B"
    );

    // No-op push (UpToDate) keeps WAL == 0 B.
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::UpToDate
    );
    assert_eq!(wal_len(), 0, "no-op push must leave WAL == 0 B");

    // Case 2: push after finish_without_checkpoint() (as used by auto-prune
    // / drop_superseded before push) must truncate the deferred WAL to 0 B.
    {
        let batch = store.batch().unwrap();
        for i in 0..4usize {
            for e in store.list(Some(&format!("tests/w{i}.test.ts"))).unwrap() {
                assert!(store.remove(&e).unwrap());
            }
        }
        for i in 8..12usize {
            store
                .put(
                    &format!("tests/w{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("v-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(batch.finish_without_checkpoint().unwrap().is_empty());
    }
    assert!(
        wal_len() > 0,
        "finish_without_checkpoint() should defer checkpointing into -wal"
    );
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert_eq!(
        wal_len(),
        0,
        "push after finish_without_checkpoint() must truncate WAL to 0 B"
    );

    // Case 3: push after a write via finish_without_checkpoint() that leaves
    // WAL non-empty and resolves to UpToDate or Pushed still leaves WAL == 0 B.
    {
        let batch = store.batch().unwrap();
        store
            .put(
                "tests/w8.test.ts",
                "0123456789abcdef",
                &format!("{:064x}", 8usize),
                b"v-8",
            )
            .unwrap();
        assert!(batch.finish_without_checkpoint().unwrap().is_empty());
    }
    assert!(
        matches!(
            store.push(Some("origin")).unwrap().status,
            vci_git::PushStatus::UpToDate | vci_git::PushStatus::Pushed
        ),
        "push should succeed cleanly"
    );
    assert_eq!(
        wal_len(),
        0,
        "push must leave WAL == 0 B on every Ok exit path"
    );

    git(&clone, &["fsck", "--full"]);
    git(&bare, &["fsck", "--full"]);
}

/// Target #3: multi-commit cold fetch with tombstones combines `tree:0` and
/// tombstone wants into one pass, coalesces `vci-no-lazy-fetch` config setup,
/// refreshes newly written packfiles in place without evicting `gix` handles,
/// keeps `SHARED_RW` alive across nested `Repo::discover` drops and lazy
/// `batch()` reads-before-writes, and preserves `WAL == 0 B` everywhere.
#[test]
fn cold_fetch_combines_history_and_tombstones_and_reuses_single_session() {
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("bare.git");
    git(dir.path(), &["init", "--bare", bare.to_str().unwrap()]);

    let seed = dir.path().join("seed");
    git(dir.path(), &["init", seed.to_str().unwrap()]);
    git(&seed, &["config", "user.email", "t@example.com"]);
    git(&seed, &["config", "user.name", "Test"]);
    std::fs::write(seed.join("a.txt"), "hello\n").unwrap();
    git(&seed, &["add", "a.txt"]);
    git(&seed, &["commit", "-m", "init"]);
    git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&seed, &["push", "origin", "HEAD"]);

    // Build a 3-commit metadata history with >40 objects (triggers packfile
    // writes via `write_objects_auto` + `notify_pack_added`) and tombstones.
    let seed_repo = Repo::discover(Utf8Path::from_path(&seed).unwrap()).unwrap();
    let seed_store = AttestStore::new(&seed_repo);
    {
        let b = seed_store.batch().unwrap();
        for i in 0..45usize {
            seed_store
                .put(
                    &format!("tests/u{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("payload-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // Commit 2: delete 15 entries (creates tombstones) and add 5 new ones.
    {
        let b = seed_store.batch().unwrap();
        for i in 0..15usize {
            for e in seed_store
                .list(Some(&format!("tests/u{i}.test.ts")))
                .unwrap()
            {
                assert!(seed_store.remove(&e).unwrap());
            }
        }
        for i in 45..50usize {
            seed_store
                .put(
                    &format!("tests/u{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("payload-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // Commit 3: delete 5 more entries so multi-commit history + tombstones exist.
    {
        let b = seed_store.batch().unwrap();
        for i in 15..20usize {
            for e in seed_store
                .list(Some(&format!("tests/u{i}.test.ts")))
                .unwrap()
            {
                assert!(seed_store.remove(&e).unwrap());
            }
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // Fresh `--no-local` clone so zero metadata objects/tombstones exist locally.
    let clone = dir.path().join("clone");
    git(
        dir.path(),
        &[
            "clone",
            "--no-local",
            bare.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    git(&clone, &["config", "user.email", "t@example.com"]);
    git(&clone, &["config", "user.name", "Test"]);

    let clone_root = Utf8Path::from_path(&clone).unwrap();
    let repo = Repo::discover(clone_root).unwrap();
    let store = AttestStore::new(&repo);
    let wal_path = clone.join(".git/git-meta.sqlite-wal");
    let wal_len = || std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

    // Cold fetch: combines `tree:0` + tombstones and coalesces promisor config.
    let fetched = store.fetch(Some("origin")).unwrap();
    assert!(fetched.found);
    assert_eq!(wal_len(), 0, "cold fetch must leave WAL == 0 B");
    assert_eq!(
        git(
            &clone,
            &["config", "--get", "remote.vci-no-lazy-fetch.promisor"]
        )
        .trim(),
        "true"
    );
    assert_eq!(store.list(None).unwrap().len(), 30);

    // Warm no-op fetch must keep WAL == 0 B.
    let warm = store.fetch(Some("origin")).unwrap();
    assert!(warm.found);
    assert_eq!(wal_len(), 0, "warm no-op fetch must leave WAL == 0 B");

    // Nested `Repo::discover` + drop while outer `repo` stays alive (as in
    // `drop_superseded` before `push`) + read-before-write inside a lazy batch.
    {
        let inner_repo = Repo::discover(clone_root).unwrap();
        let inner_store = AttestStore::new(&inner_repo);
        let batch = inner_store.batch().unwrap();
        // Read while batch is open before first write (must reuse cached handle).
        let listed = inner_store.list(Some("tests/u20.test.ts")).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(inner_store.remove(&listed[0]).unwrap());
        assert!(batch.finish_without_checkpoint().unwrap().is_empty());
    }
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert_eq!(
        wal_len(),
        0,
        "push after nested prune must leave WAL == 0 B"
    );

    // No-op push must keep WAL == 0 B.
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::UpToDate
    );
    assert_eq!(wal_len(), 0, "no-op push must leave WAL == 0 B");

    // Verify a second fresh `--no-local` clone observes the exact 29 keys.
    let verify = dir.path().join("verify");
    git(
        dir.path(),
        &[
            "clone",
            "--no-local",
            bare.to_str().unwrap(),
            verify.to_str().unwrap(),
        ],
    );
    let verify_repo = Repo::discover(Utf8Path::from_path(&verify).unwrap()).unwrap();
    let verify_store = AttestStore::new(&verify_repo);
    assert!(verify_store.fetch(Some("origin")).unwrap().found);
    assert_eq!(verify_store.list(None).unwrap().len(), 29);
    assert!(
        verify_store
            .list(Some("tests/u20.test.ts"))
            .unwrap()
            .is_empty()
    );

    git(&clone, &["fsck", "--full"]);
    git(&verify, &["fsck", "--full"]);
    git(&bare, &["fsck", "--full"]);
}

/// Target #3: single-commit cold fetch skips the `tree:0` pass, and read-only
/// SQLite queries fall back cleanly from `O_RDWR` to `O_RDONLY` on a `0444`
/// store file.
#[test]
fn single_commit_cold_fetch_and_readonly_sqlite_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("bare.git");
    git(dir.path(), &["init", "--bare", bare.to_str().unwrap()]);

    let seed = dir.path().join("seed");
    git(dir.path(), &["init", seed.to_str().unwrap()]);
    git(&seed, &["config", "user.email", "t@example.com"]);
    git(&seed, &["config", "user.name", "Test"]);
    std::fs::write(seed.join("a.txt"), "hello\n").unwrap();
    git(&seed, &["add", "a.txt"]);
    git(&seed, &["commit", "-m", "init"]);
    git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&seed, &["push", "origin", "HEAD"]);

    let seed_repo = Repo::discover(Utf8Path::from_path(&seed).unwrap()).unwrap();
    let seed_store = AttestStore::new(&seed_repo);
    {
        let b = seed_store.batch().unwrap();
        for i in 0..4usize {
            seed_store
                .put(
                    &format!("tests/s{i}.test.ts"),
                    "0123456789abcdef",
                    &format!("{i:064x}"),
                    format!("single-{i}").as_bytes(),
                )
                .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    let clone = dir.path().join("clone");
    git(
        dir.path(),
        &[
            "clone",
            "--no-local",
            bare.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    let clone_root = Utf8Path::from_path(&clone).unwrap();
    let repo = Repo::discover(clone_root).unwrap();
    let store = AttestStore::new(&repo);
    assert!(store.fetch(Some("origin")).unwrap().found);
    assert_eq!(store.list(None).unwrap().len(), 4);
    git(&clone, &["fsck", "--full"]);
    drop(repo);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let db = clone.join(".git/git-meta.sqlite");
        let orig = std::fs::metadata(&db).unwrap().permissions();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o444)).unwrap();
        let ro_repo = Repo::discover(clone_root).unwrap();
        let ro_store = AttestStore::new(&ro_repo);
        let read_back = ro_store.list(None).unwrap();
        assert_eq!(read_back.len(), 4);
        drop(ro_repo);
        std::fs::set_permissions(&db, orig).unwrap();
    }
}

/// Target #2: `hydrate_units_with_objects` read-only fast-path returns zero
/// fetches when unchosen manifests remain `is_promised = 1` and every chosen
/// candidate + its referenced manifest + its base manifest are already local,
/// while still falling through to fetch when either the chosen manifest OR its
/// base manifest is actually promised.
#[test]
fn hydrate_units_with_objects_zero_fetch_fast_path_and_promised_manifest_base_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    seed_code_repo(&bare, &seed);

    let make_manifest = |paths: &[&str]| -> (String, Vec<u8>) {
        let m = vci_core::InputManifest {
            entries: paths
                .iter()
                .map(|p| vci_core::manifest::InputEntry {
                    path: vci_core::RepoPath::try_from(*p).unwrap(),
                    kind: vci_core::manifest::EntryKind::File,
                    exec: false,
                    size: 1,
                    hash: "ab".repeat(32),
                })
                .collect(),
            externals: vec![],
            env: vec![],
        };
        (m.root(), m.to_compact().into_bytes())
    };
    let make_env = |unit: &str, manifest_root: &str| -> Vec<u8> {
        use base64::Engine as _;
        let payload = serde_json::json!({
            "predicate": { "manifestRef": manifest_root },
            "pad": unit.repeat(2000 / unit.len().max(1)),
        });
        serde_json::json!({
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64::engine::general_purpose::STANDARD.encode(payload.to_string()),
            "signatures": [],
        })
        .to_string()
        .into_bytes()
    };

    let (rbase, mbase_bytes) = make_manifest(&["lib/shared.rb", "config/boot.rb"]);
    let base_manifest = vci_core::InputManifest::from_compact(&mbase_bytes).unwrap();
    let (rfull, full_bytes) =
        make_manifest(&["lib/shared.rb", "config/boot.rb", "tests/a.test.ts"]);
    let full_manifest = vci_core::InputManifest::from_compact(&full_bytes).unwrap();
    let delta_bytes = full_manifest.to_compact_on(&base_manifest).into_bytes();

    // Stage 1: push unit A's envelope plus > 256 unrelated manifests so
    // `prefetch_rest` stays off and unchosen manifests remain `is_promised = 1`.
    // Omit `rfull` and `rbase` for now so we can exercise promised-manifest and
    // promised-base fallbacks purely through the public API.
    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    {
        let b = seed_store.batch().unwrap();
        for i in 1..=260usize {
            let root = format!("{i:064x}");
            seed_store
                .put_manifest(&root, format!("dummy-manifest-{i}").as_bytes())
                .unwrap();
        }
        seed_store
            .put("tests/a.test.ts", SIGNER, KEY1, &make_env("a", &rfull))
            .unwrap();
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // Clone 1: fetch and hydrate A (envelope resolved; 260 dummy manifests stay promised).
    let c1 = tmp.path().join("c1");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            c1.to_str().unwrap(),
        ],
    );
    let c1_repo = open_repo(&c1);
    let c1_store = AttestStore::new(&c1_repo);
    assert!(c1_store.fetch(Some("origin")).unwrap().found);
    let empty_objs: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let h1 = c1_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &empty_objs,
        )
        .unwrap();
    assert_eq!((h1.resolved, h1.fetched, h1.unresolved), (1, 1, 0));

    // Stage 2: seed pushes `rfull` (still without `rbase`), c1 fetches it.
    // Now A's envelope is already resolved (`is_promised = 0`), while `rfull` is
    // `is_promised = 1`. The RO pre-check MUST detect `any_root_promised` and fetch `rfull`.
    seed_store.put_manifest(&rfull, &delta_bytes).unwrap();
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert!(c1_store.fetch(Some("origin")).unwrap().found);
    let h2 = c1_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &empty_objs,
        )
        .unwrap();
    assert_eq!(
        (h2.resolved, h2.fetched, h2.unresolved, h2.error.as_deref()),
        (1, 1, 0, None),
        "must fall through and fetch promised root manifest referenced by resolved envelope"
    );
    assert!(c1_store.manifest(&rfull).unwrap().unwrap().error.is_none());

    // Stage 3: seed pushes `rbase`, c1 fetches it.
    // Now BOTH A's envelope AND `rfull` are already resolved (`is_promised = 0`),
    // while `rbase` is `is_promised = 1`. The RO pre-check MUST detect
    // `any_base_promised` and fetch `rbase`.
    seed_store.put_manifest(&rbase, &mbase_bytes).unwrap();
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert!(c1_store.fetch(Some("origin")).unwrap().found);
    let h3 = c1_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &empty_objs,
        )
        .unwrap();
    assert_eq!(
        (h3.resolved, h3.fetched, h3.unresolved, h3.error.as_deref()),
        (1, 1, 0, None),
        "must fall through and fetch promised base manifest referenced by resolved manifest"
    );
    assert_eq!(
        c1_store
            .manifest_decoded(&rfull)
            .unwrap()
            .unwrap()
            .unwrap()
            .root(),
        rfull
    );

    // Stage 4: all 260 unrelated manifests are STILL `is_promised = 1`, while A,
    // `rfull`, and `rbase` are all local. Break the remote completely — the RO
    // zero-fetch fast-path MUST short-circuit with 0 fetches and no error.
    assert!(
        c1_store.reader().unwrap().promised().unwrap() >= 260,
        "unchosen manifests should remain promised"
    );
    std::fs::remove_dir_all(&bare).unwrap();
    let packs_before = pack_count(&c1);
    let h4 = c1_store
        .hydrate_units_with_objects(
            ["tests/a.test.ts"],
            |cands| (0..cands.len()).collect(),
            &empty_objs,
        )
        .unwrap();
    assert_eq!(
        (h4.resolved, h4.fetched, h4.unresolved, h4.error.as_deref()),
        (0, 0, 0, None),
        "RO fast-path must short-circuit cleanly with broken remote when chosen envelope + manifests + bases are local"
    );
    assert_eq!(pack_count(&c1), packs_before);
    drop(c1_repo);
    let wal_len = std::fs::metadata(c1.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
    assert_eq!(wal_len, 0, "WAL must be 0 B after hydrate fast-path");
    git(&c1, &["fsck", "--full"]);
}

/// Target #2: direct local fetch (`direct_local_fetch_pack`) and direct local
/// `receive-pack` push (`try_local_push`) preserve exact key-set parity,
/// `WAL == 0 B`, `git fsck --full` on client and remote, up-to-date/lease/hook
/// rejection semantics, and config-driven fallbacks.
#[test]
fn direct_local_fetch_and_push_parity_wal_fsck_and_fallbacks() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let c1 = tmp.path().join("c1");
    let c2 = tmp.path().join("c2");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&c1).unwrap();
    seed_code_repo(&bare, &c1);

    // 1. Seed commit 1 via direct local push (new ref creation) and verify fsck + WAL.
    let r1 = open_repo(&c1);
    let s1 = AttestStore::new(&r1);
    {
        let b = s1.batch().unwrap();
        for i in 0..20usize {
            s1.put(
                &format!("tests/u{i}.test.ts"),
                SIGNER,
                &format!("{:064x}", i + 1),
                format!("payload-{i}").as_bytes(),
            )
            .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        s1.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    // Immediate second push must return UpToDate.
    assert_eq!(
        s1.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::UpToDate
    );

    // 2. Cold fetch into c2 via direct local fetch, then remove 16 keys (triggers
    // `remove_keys_batch` cover-trigger bypass) and push incrementally.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            bare.to_str().unwrap(),
            c2.to_str().unwrap(),
        ],
    );
    git(&c2, &["config", "user.email", "t2@example.com"]);
    git(&c2, &["config", "user.name", "Test2"]);
    let r2 = open_repo(&c2);
    let s2 = AttestStore::new(&r2);
    assert!(s2.fetch(Some("origin")).unwrap().found);
    assert_eq!(s2.list(None).unwrap().len(), 20);
    // No-op warm fetch via direct local fetch.
    assert!(s2.fetch(Some("origin")).unwrap().found);

    // Remove 16 envelopes in one batch and push.
    let mut doomed = s2.list(None).unwrap();
    doomed.truncate(16);
    {
        let b = s2.batch().unwrap();
        let removed = s2.remove_envelopes(doomed).unwrap();
        assert_eq!(removed.len(), 16);
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        s2.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    // 3. Incremental fetch in c1 must observe exact 4 remaining envelopes.
    assert!(s1.fetch(Some("origin")).unwrap().found);
    assert_eq!(s1.list(None).unwrap().len(), 4);

    // 4. History rewrite (`--force-with-lease`) via direct local push.
    s1.put("tests/u99.test.ts", SIGNER, &format!("{:064x}", 99), b"rw")
        .unwrap();
    let rw = s1.push_rewriting_history(Some("origin")).unwrap();
    assert!(rw.rewritten);
    assert_eq!(rw.status, vci_git::PushStatus::Pushed);

    // Rewritten history fetch in c2 must match c1's exact 5 envelopes.
    assert!(s2.fetch(Some("origin")).unwrap().found);
    assert_eq!(s2.list(None).unwrap().len(), 5);

    // 5. Fallback when `uploadpackfilter.tree.allow = false`: fetch still works cleanly.
    git(&bare, &["config", "uploadpackfilter.tree.allow", "false"]);
    let c3 = tmp.path().join("c3");
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            bare.to_str().unwrap(),
            c3.to_str().unwrap(),
        ],
    );
    let r3 = open_repo(&c3);
    let s3 = AttestStore::new(&r3);
    assert!(s3.fetch(Some("origin")).unwrap().found);
    assert_eq!(s3.list(None).unwrap().len(), 5);
    git(&bare, &["config", "--unset", "uploadpackfilter.tree.allow"]);

    // 6. Server `pre-receive` hook rejection returns `GitError::PushRejected`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let hook = bare.join("hooks/pre-receive");
        std::fs::write(&hook, "#!/bin/sh\necho blocked >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        s1.put(
            "tests/blocked.test.ts",
            SIGNER,
            &format!("{:064x}", 100),
            b"blocked",
        )
        .unwrap();
        let err = s1.push(Some("origin")).unwrap_err();
        assert!(
            matches!(err, vci_git::GitError::PushRejected { .. }),
            "expected PushRejected from pre-receive hook, got {err:?}"
        );
        std::fs::remove_file(&hook).unwrap();
        // Once hook is removed, push succeeds cleanly.
        assert_eq!(
            s1.push(Some("origin")).unwrap().status,
            vci_git::PushStatus::Pushed
        );
    }

    drop(r1);
    drop(r2);
    drop(r3);
    for dir in [&c1, &c2, &c3] {
        let wal = std::fs::metadata(dir.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
        assert_eq!(wal, 0, "WAL must be 0 B in {}", dir.display());
        git(dir, &["fsck", "--full"]);
    }
    git(&bare, &["fsck", "--full"]);
}

/// Raising the direct local push cap (`MAX_OBJECTS = 16_384`, `MAX_BYTES = 16 MiB`)
/// lets a >4,096-object push (~4,500+ distinct objects) complete directly via
/// `direct_local_push_pack` with clean `git fsck --full --no-dangling`, while
/// fail-closed fallback still works cleanly when `receive.fsckObjects = true`.
#[test]
fn direct_local_push_handles_over_4096_objects_and_falls_back_on_fsck_objects() {
    let tmp = tempfile::TempDir::new().unwrap();
    let bare = tmp.path().join("remote.git");
    git(
        tmp.path(),
        &["init", "-q", "--bare", bare.to_str().unwrap()],
    );
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);

    let c1 = tmp.path().join("c1");
    git(
        tmp.path(),
        &["clone", "-q", bare.to_str().unwrap(), c1.to_str().unwrap()],
    );
    git(&c1, &["config", "user.name", "Test"]);
    git(&c1, &["config", "user.email", "test@example.com"]);
    std::fs::write(c1.join("README"), "init\n").unwrap();
    git(&c1, &["add", "README"]);
    git(&c1, &["commit", "-q", "-m", "init"]);
    git(&c1, &["push", "-q", "-u", "origin", "HEAD"]);

    let r1 = open_repo(&c1);
    let s1 = AttestStore::new(&r1);
    // 520 distinct 3-level paths with unique payloads produce >4,500 Git objects
    // (above the legacy 4,096 cap, well within the new 16,384 cap).
    {
        let b = s1.batch().unwrap();
        for i in 0..520u32 {
            let unit = format!("pkg/g{i:04}/sub{i:04}/u{i:04}.test.ts");
            let payload = format!("{{\"ok\":true,\"id\":{i},\"pad\":\"{:08x}\"}}", i);
            s1.put(&unit, SIGNER, &format!("{i:064x}"), payload.as_bytes())
                .unwrap();
        }
        assert!(b.finish().unwrap().is_empty());
    }
    assert_eq!(
        s1.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );

    let obj_count: usize = git(&bare, &["rev-list", "--objects", "refs/meta/main"])
        .lines()
        .count();
    assert!(
        obj_count > 4096,
        "test must exceed legacy 4,096 object cap (got {obj_count})"
    );
    git(&bare, &["fsck", "--full", "--no-dangling"]);
    git(&c1, &["fsck", "--full", "--no-dangling"]);

    // Verify a fresh clone fetches all 520 rows cleanly.
    let c2 = tmp.path().join("c2");
    git(
        tmp.path(),
        &["clone", "-q", bare.to_str().unwrap(), c2.to_str().unwrap()],
    );
    let r2 = open_repo(&c2);
    let s2 = AttestStore::new(&r2);
    assert!(s2.fetch(Some("origin")).unwrap().found);
    assert_eq!(s2.list(None).unwrap().len(), 520);

    // Fail-closed fallback when remote has `receive.fsckObjects = true`:
    // direct local push declines and falls back to `git push` seamlessly.
    git(&bare, &["config", "receive.fsckObjects", "true"]);
    s1.put(
        "pkg/fallback/u999.test.ts",
        SIGNER,
        &format!("{:064x}", 999),
        b"{\"ok\":true}",
    )
    .unwrap();
    assert_eq!(
        s1.push(Some("origin")).unwrap().status,
        vci_git::PushStatus::Pushed
    );
    assert!(s2.fetch(Some("origin")).unwrap().found);
    assert_eq!(s2.list(None).unwrap().len(), 521);

    drop(r1);
    drop(r2);
    for dir in [&c1, &c2] {
        let wal = std::fs::metadata(dir.join(".git/git-meta.sqlite-wal")).map_or(0, |m| m.len());
        assert_eq!(wal, 0, "WAL must be 0 B in {}", dir.display());
        git(dir, &["fsck", "--full", "--no-dangling"]);
    }
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}
