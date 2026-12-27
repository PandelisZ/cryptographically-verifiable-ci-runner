//! Regression tests for Post-`v122` `vci-git` Optimization Target #2:
//! 1. Single-open staged live-DB change-counter verification and zero-reopen
//!    post-prune `restore_referenced_{manifests,objects}` (covering both the
//!    0-candidate fast path on path-only prune tombstones AND genuine
//!    restoration of referenced deleted manifests, plus bidirectional
//!    `4 KiB <-> 32 KiB` SQLite page-size compatibility).
//! 2. Unsettled `objects/pack` slot reuse + immediate discovery of externally
//!    added or repacked packfiles, `VerifiedPrefetchPack` invalidation on
//!    external `git repack -a -d`, and `vci-memo.v1` reuse & invalidation.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use camino::Utf8PathBuf;
use vci_git::{AttestStore, KeyHint, PushStatus, Repo, StoredEnvelope};

const SIGNER: &str = "0123456789abcdef";
const EMAIL: &str = "opt2-v122@example.com";

fn hint() -> KeyHint {
    KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    }
}

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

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

fn assert_db_healthy(dir: &Path) {
    let p = db_path(dir);
    let wal = std::path::PathBuf::from(format!("{}-wal", p.display()));
    let wal_len = std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_len, 0, "WAL must be 0 B at {}", wal.display());
    let conn = rusqlite::Connection::open(&p).unwrap();
    let ic: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok", "PRAGMA integrity_check failed at {}", p.display());
}

fn seed_bare_and_work(bare: &Path, work: &Path) {
    std::fs::create_dir_all(bare).unwrap();
    std::fs::create_dir_all(work).unwrap();
    git(bare, &["init", "--bare", "-q", "-b", "main"]);
    git(bare, &["config", "uploadpack.allowFilter", "true"]);
    git(work, &["init", "-q", "-b", "main"]);
    git(work, &["config", "user.name", "Test"]);
    git(work, &["config", "user.email", EMAIL]);
    git(work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    std::fs::write(work.join("README.md"), "seed\n").unwrap();
    git(work, &["add", "README.md"]);
    git(work, &["commit", "-q", "-m", "init"]);
    git(work, &["push", "-q", "-u", "origin", "main"]);
}

fn envelope_json(unit: &str, manifest_root: Option<&str>) -> Vec<u8> {
    let mut payload = serde_json::json!({
        "v": 2,
        "test": unit,
        "tree": "0123456789abcdef0123456789abcdef01234567",
        "passed": true,
    });
    if let Some(root) = manifest_root {
        payload["predicate"] = serde_json::json!({ "manifestRef": root });
    }
    let payload_str = serde_json::to_string(&payload).unwrap();
    serde_json::json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64::engine::general_purpose::STANDARD.encode(payload_str),
        "signatures": [],
    })
    .to_string()
    .into_bytes()
}

fn set_db_page_size(db: &Path, page_size: u32) {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = DELETE; PRAGMA page_size = {page_size}; VACUUM; PRAGMA journal_mode = WAL; PRAGMA wal_checkpoint(TRUNCATE);"
    ))
    .unwrap();
    drop(conn);
    for suf in ["-wal", "-shm"] {
        let p = std::path::PathBuf::from(format!("{}{}", db.display(), suf));
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn staged_post_prune_diverged_null_lm_and_page_size_bidirectional_compat() {
    let h = hint();
    for &page_size in &[4096u32, 32768u32] {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let work_a = tmp.path().join("work_a");
        let work_b = tmp.path().join("work_b");
        seed_bare_and_work(&bare, &work_a);

        // Seed 60 attestations from work_a and push.
        {
            let repo = open_repo(&work_a);
            let store = AttestStore::new(&repo);
            let batch = store.batch().unwrap();
            for i in 0..60usize {
                let unit = format!("pkg/u_{i:03}");
                store
                    .put_hinted(
                        &unit,
                        SIGNER,
                        &hex64(100 + i),
                        Some(&h),
                        &envelope_json(&unit, None),
                    )
                    .unwrap();
            }
            drop(batch);
            assert_eq!(store.push(None).unwrap().status, PushStatus::Pushed);
        }

        // Convert work_a's SQLite DB to target page size (4 KiB or 32 KiB)
        // and verify staged warm merge works cleanly in both directions.
        set_db_page_size(&db_path(&work_a), page_size);
        {
            let conn = rusqlite::Connection::open(db_path(&work_a)).unwrap();
            let ps: u32 = conn
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ps, page_size);
        }

        // Clone work_b, fetch, add diverged remote attestations, push.
        git(
            tmp.path(),
            &[
                "clone",
                "-q",
                bare.to_str().unwrap(),
                work_b.to_str().unwrap(),
            ],
        );
        git(&work_b, &["config", "user.name", "Test"]);
        git(&work_b, &["config", "user.email", EMAIL]);
        {
            let repo_b = open_repo(&work_b);
            let store_b = AttestStore::new(&repo_b);
            store_b.fetch(None).unwrap();
            let batch = store_b.batch().unwrap();
            for i in 0..5usize {
                let unit = format!("rem/r_{i:03}");
                store_b
                    .put_hinted(
                        &unit,
                        SIGNER,
                        &hex64(200 + i),
                        Some(&h),
                        &envelope_json(&unit, None),
                    )
                    .unwrap();
            }
            drop(batch);
            assert_eq!(store_b.push(None).unwrap().status, PushStatus::Pushed);
        }

        // On work_a, create 15 path-only prune tombstones + 3 new attestations,
        // clear `last_materialized` (`null_lm`), and push diverged.
        {
            let repo_a = open_repo(&work_a);
            let store_a = AttestStore::new(&repo_a);
            let listed = store_a.list(None).unwrap();
            let to_remove: Vec<StoredEnvelope> = listed.into_iter().take(15).collect();
            assert_eq!(to_remove.len(), 15);
            let batch = store_a.batch().unwrap();
            for env in &to_remove {
                store_a.remove(env).unwrap();
            }
            for i in 0..3usize {
                let unit = format!("inc/i_{i:03}");
                store_a
                    .put_hinted(
                        &unit,
                        SIGNER,
                        &hex64(300 + i),
                        Some(&h),
                        &envelope_json(&unit, None),
                    )
                    .unwrap();
            }
            drop(batch);
        }
        {
            let conn = rusqlite::Connection::open(db_path(&work_a)).unwrap();
            conn.execute("UPDATE sync_state SET last_materialized = NULL", [])
                .unwrap();
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }

        // Push triggers staged warm merge with preloaded deleted tombstones.
        {
            let repo_a = open_repo(&work_a);
            let store_a = AttestStore::new(&repo_a);
            let res = store_a.push(None).unwrap();
            assert_eq!(res.status, PushStatus::Pushed);
            let final_rows = store_a.list(None).unwrap();
            assert_eq!(
                final_rows.len(),
                60 - 15 + 5 + 3,
                "merged store must hold exact expected rows for page_size={page_size}"
            );
        }

        assert_db_healthy(&work_a);
        git(&work_a, &["fsck", "--full", "--no-dangling"]);
        git(&bare, &["fsck", "--full", "--no-dangling"]);
    }
}

#[test]
fn preloaded_deleted_manifest_tombstones_still_restore_referenced_manifest() {
    let h = hint();
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work_a = tmp.path().join("work_a");
    let work_b = tmp.path().join("work_b");
    seed_bare_and_work(&bare, &work_a);

    let manifest = vci_core::InputManifest {
        entries: ["pkg/base", "pkg/new"]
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
    let manifest_root = manifest.root();
    let manifest_bytes = manifest.to_compact().into_bytes();

    // work_a puts a manifest and pushes it to bare.
    {
        let repo_a = open_repo(&work_a);
        let store_a = AttestStore::new(&repo_a);
        store_a
            .put_manifest(&manifest_root, &manifest_bytes)
            .unwrap();
        store_a
            .put_hinted(
                "pkg/base",
                SIGNER,
                &hex64(1),
                Some(&h),
                &envelope_json("pkg/base", Some(&manifest_root)),
            )
            .unwrap();
        assert_eq!(store_a.push(None).unwrap().status, PushStatus::Pushed);
    }

    // work_b fetches, removes the manifest (e.g. concurrent prune), and pushes.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            work_b.to_str().unwrap(),
        ],
    );
    git(&work_b, &["config", "user.name", "Test"]);
    git(&work_b, &["config", "user.email", EMAIL]);
    {
        let repo_b = open_repo(&work_b);
        let store_b = AttestStore::new(&repo_b);
        store_b.fetch(None).unwrap();
        store_b.remove_manifest(&manifest_root).unwrap();
        assert_eq!(store_b.push(None).unwrap().status, PushStatus::Pushed);
    }

    // work_a adds another attestation referencing `manifest_root` and pushes:
    // the preloaded `deleted_manifest_tombstones` path MUST detect the deleted
    // manifest tombstone and restore the referenced manifest.
    {
        let repo_a = open_repo(&work_a);
        let store_a = AttestStore::new(&repo_a);
        store_a
            .put_hinted(
                "pkg/new",
                SIGNER,
                &hex64(2),
                Some(&h),
                &envelope_json("pkg/new", Some(&manifest_root)),
            )
            .unwrap();
        assert_eq!(store_a.push(None).unwrap().status, PushStatus::Pushed);
        let restored = store_a
            .manifest(&manifest_root)
            .unwrap()
            .expect("referenced manifest deleted by remote must still be restored");
        assert!(restored.error.is_none());
        assert_eq!(restored.bytes, manifest_bytes);
    }

    assert_db_healthy(&work_a);
}

#[test]
fn prefetch_pack_invalidation_on_external_repack_and_memo_invalidation() {
    let h = hint();
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let work_a = tmp.path().join("work_a");
    let consumer = tmp.path().join("consumer");
    seed_bare_and_work(&bare, &work_a);

    {
        let repo_a = open_repo(&work_a);
        let store_a = AttestStore::new(&repo_a);
        let batch = store_a.batch().unwrap();
        for i in 0..8usize {
            let unit = format!("crate/u_{i:02}");
            store_a
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(400 + i),
                    Some(&h),
                    &envelope_json(&unit, None),
                )
                .unwrap();
        }
        drop(batch);
        assert_eq!(store_a.push(None).unwrap().status, PushStatus::Pushed);
    }

    // Blobless file:// clone so `fetch` leaves promised rows.
    let file_url = format!("file://{}", bare.display());
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            "--filter=blob:none",
            &file_url,
            consumer.to_str().unwrap(),
        ],
    );
    git(&consumer, &["config", "user.name", "Test"]);
    git(&consumer, &["config", "user.email", EMAIL]);

    let repo_c = open_repo(&consumer);
    let store_c = AttestStore::new(&repo_c);
    store_c.fetch(None).unwrap();

    // Cold prefetch downloads promised blobs via protocol v2 and populates
    // `VERIFIED_PREFETCH_PACK` with landed pack file stamps.
    let prefetched = store_c.prefetch_ahead().unwrap();
    assert!(
        prefetched.fetched > 0,
        "cold prefetch_ahead must fetch promised blobs"
    );

    // Repack and delete old packs externally within the same tick ->
    // `VerifiedPrefetchPack`'s landed `.idx`/`.pack` stamps must invalidate
    // cleanly, and `hydrate_units` must still discover objects in the new pack.
    git(&consumer, &["repack", "-a", "-d", "-q"]);
    let hydrated = store_c.hydrate_units(["crate/u_00", "crate/u_01"]).unwrap();
    assert_eq!(hydrated.unresolved, 0);
    assert!(hydrated.resolved >= 2);

    // `vci-memo.v1` reuse & external mutation/removal invalidation.
    let tree16 = "0123456789abcdef";
    assert!(store_c.passing_on(tree16).is_empty());
    let k0 = format!("vci:attestation:{}", hex64(400));
    store_c.remember_passing(tree16, &[("crate/u_00".to_owned(), k0.clone())]);
    let expected: BTreeMap<String, String> = [("crate/u_00".to_owned(), k0)].into_iter().collect();
    assert_eq!(store_c.passing_on(tree16), expected);

    let memo_path = consumer.join(".git").join("vci-memo.v1");
    std::fs::write(&memo_path, b"corrupt").unwrap();
    assert!(
        store_c.passing_on(tree16).is_empty(),
        "corrupted vci-memo.v1 must fail closed"
    );
    std::fs::remove_file(&memo_path).unwrap();
    assert!(
        store_c.passing_on(tree16).is_empty(),
        "removed vci-memo.v1 must fail closed"
    );

    assert_db_healthy(&consumer);
    git(&consumer, &["fsck", "--full", "--no-dangling"]);
}
