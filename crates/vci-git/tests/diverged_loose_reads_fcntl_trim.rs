//! Regression tests for Post-`v120` `vci-git` Optimization Target #1:
//! 1. Diverged loose-object push/merge routing off `LazyLocalOdb`/`gix_odb` onto
//!    `FastLocalOdb`/`DirectPackOdb` with streaming `read_loose_object_full`
//!    (covering small, highly-compressible >24 KiB, and multi-chunk >24 KiB
//!    compressed loose objects, >512-tree LRU retention, and pack/ODB cache
//!    eviction across loose <-> packed transitions).
//! 2. Coalesced `ReadTxGuard` concurrent SQLite WAL/SHM reader/writer safety
//!    (`WAL == 0 B`, `PRAGMA integrity_check == ok`).
//! 3. Crash-recovery preservation: a pre-existing `vci_serialize_pending` row
//!    detected inside `PreSerializeSnapshot` still triggers journal recovery.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};

use camino::Utf8PathBuf;
use vci_git::{AttestStore, KeyHint, PushStatus, Repo, StoredEnvelope};

const SIGNER: &str = "0123456789abcdef";
const EMAIL: &str = "opt1-v120@example.com";

fn hint() -> KeyHint {
    KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    }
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

fn clone_work(bare: &Path, dst: &Path) {
    let parent = dst.parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    git(
        parent,
        &[
            "clone",
            "-q",
            bare.to_str().unwrap(),
            dst.file_name().unwrap().to_str().unwrap(),
        ],
    );
    git(dst, &["config", "user.name", "Test"]);
    git(dst, &["config", "user.email", EMAIL]);
}

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

fn unpack_all_packs(git_dir: &Path) {
    let pack_dir = git_dir.join("objects").join("pack");
    if !pack_dir.is_dir() {
        return;
    }
    let mut packs = Vec::new();
    for entry in std::fs::read_dir(&pack_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("pack") {
            packs.push(p);
        }
    }
    for pack in packs {
        let tmp_pack = git_dir.join("tmp-unpack.pack");
        std::fs::rename(&pack, &tmp_pack).unwrap();
        let idx = pack.with_extension("idx");
        if idx.exists() {
            std::fs::remove_file(&idx).unwrap();
        }
        let f = std::fs::File::open(&tmp_pack).unwrap();
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(git_dir)
            .args(["unpack-objects", "-q"])
            .stdin(f)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git unpack-objects failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::remove_file(&tmp_pack).unwrap();
    }
}

fn assert_db_healthy_and_wal_zero(dir: &Path) {
    let db = db_path(dir);
    let wal = std::path::PathBuf::from(format!("{}-wal", db.display()));
    if wal.exists() {
        assert_eq!(
            std::fs::metadata(&wal).unwrap().len(),
            0,
            "WAL must be 0 B at {}",
            wal.display()
        );
    }
    let con = rusqlite::Connection::open(&db).unwrap();
    let check: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

fn make_incompressible_payload(seed: u64, len: usize) -> String {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = String::with_capacity(len);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    while out.len() < len {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        for shift in (0..64).step_by(4) {
            if out.len() >= len {
                break;
            }
            let nibble = ((s >> shift) & 0xf) as usize;
            out.push(HEX[nibble] as char);
        }
    }
    out
}

#[test]
fn diverged_unpacked_large_tree_push_exact_parity_and_repack_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    seed_bare_and_work(&bare, &a);
    clone_work(&bare, &b);

    let repo_a = open_repo(&a);
    let store_a = AttestStore::new(&repo_a);
    let repo_b = open_repo(&b);
    let store_b = AttestStore::new(&repo_b);
    let h = hint();

    // Seed 130 distinct path targets so the metadata tree has >600 tree objects
    // (exceeding the old 512-entry LRU cap).
    let batch = store_a.batch().unwrap();
    for i in 0..130usize {
        let unit = format!("pkg/g{:02}/u{i:04}.rs", i % 20);
        let body = format!("{{\"unit\":{i},\"ok\":true}}");
        store_a
            .put_hinted(&unit, SIGNER, &hex64(i + 1), Some(&h), body.as_bytes())
            .unwrap();
    }
    assert!(batch.finish().unwrap().is_empty());
    let pushed = store_a.push(Some("origin")).unwrap();
    assert_eq!(pushed.status, PushStatus::Pushed);

    store_b.fetch(Some("origin")).unwrap();

    // Diverge B with both a highly-compressible >24 KiB payload (<8 KiB
    // compressed -> exercises multi-inflate drain inside a single 8 KiB read)
    // and an incompressible >48 KiB payload (>24 KiB compressed -> exercises
    // multi-chunk streaming read).
    let big_comp = format!("{{\"pad\":\"{}\"}}", "A".repeat(28 * 1024));
    let big_incomp = format!(
        "{{\"rand\":\"{}\"}}",
        make_incompressible_payload(42, 48 * 1024)
    );
    let unit_b_comp = "pkg/g00/b_comp.rs";
    let unit_b_incomp = "pkg/g01/b_incomp.rs";
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted(
                unit_b_comp,
                SIGNER,
                &hex64(9001),
                Some(&h),
                big_comp.as_bytes(),
            )
            .unwrap();
        store_b
            .put_hinted(
                unit_b_incomp,
                SIGNER,
                &hex64(9002),
                Some(&h),
                big_incomp.as_bytes(),
            )
            .unwrap();
        assert!(batch.finish().unwrap().is_empty());
    }
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Diverge A locally and unpack every pack in both A and bare into loose objects.
    let unit_a_new = "pkg/g02/a_new.rs";
    let a_body = format!(
        "{{\"rand_a\":\"{}\"}}",
        make_incompressible_payload(99, 36 * 1024)
    );
    store_a
        .put_hinted(
            unit_a_new,
            SIGNER,
            &hex64(9003),
            Some(&h),
            a_body.as_bytes(),
        )
        .unwrap();

    unpack_all_packs(&a.join(".git"));
    unpack_all_packs(&bare);
    {
        let con = rusqlite::Connection::open(db_path(&a)).unwrap();
        con.execute("DELETE FROM vci_complete", []).unwrap();
        con.execute("DELETE FROM vci_tree_listing", []).unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    // Diverged loose-object push on A.
    let out = store_a.push(Some("origin")).unwrap();
    assert_eq!(out.status, PushStatus::Pushed);
    assert_db_healthy_and_wal_zero(&a);

    // Verify git fsck on both bare and A.
    git(&bare, &["fsck", "--full", "--no-dangling"]);
    git(&a, &["fsck", "--full", "--no-dangling"]);

    // Verify every single unit + large payloads round-trip identically on a fresh clone C.
    let c = tmp.path().join("c");
    clone_work(&bare, &c);
    let repo_c = open_repo(&c);
    let store_c = AttestStore::new(&repo_c);
    store_c.fetch(Some("origin")).unwrap();
    let mut envs: Vec<StoredEnvelope> = store_c.list(None).unwrap();
    assert_eq!(envs.len(), 133);
    store_c.read_values(envs.iter_mut()).unwrap();
    let by_target: std::collections::BTreeMap<String, Vec<u8>> = envs
        .into_iter()
        .map(|e| {
            assert!(
                e.error.is_none(),
                "unexpected read error on {}: {:?}",
                e.target,
                e.error
            );
            (e.target, e.bytes)
        })
        .collect();
    assert_eq!(
        by_target.get(&format!("path:{unit_b_comp}")).unwrap(),
        big_comp.as_bytes()
    );
    assert_eq!(
        by_target.get(&format!("path:{unit_b_incomp}")).unwrap(),
        big_incomp.as_bytes()
    );
    assert_eq!(
        by_target.get(&format!("path:{unit_a_new}")).unwrap(),
        a_body.as_bytes()
    );

    // Repack both A and bare (deleting all loose objects) while the same `Repo`
    // handles remain live in-process, then do another diverged push to prove
    // `PACK_CACHE` / ODB cache eviction & reload across loose -> packed works.
    git(&a, &["repack", "-a", "-d", "-q"]);
    git(&bare, &["repack", "-a", "-d", "-q"]);

    store_b
        .put_hinted(
            "pkg/g03/b_packed.rs",
            SIGNER,
            &hex64(9004),
            Some(&h),
            b"{\"after\":1}",
        )
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    store_a
        .put_hinted(
            "pkg/g04/a_packed.rs",
            SIGNER,
            &hex64(9005),
            Some(&h),
            b"{\"after\":2}",
        )
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert_db_healthy_and_wal_zero(&a);
    git(&bare, &["fsck", "--full", "--no-dangling"]);

    let tree_bare = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);
    let tree_a = git(&a, &["rev-parse", "refs/meta/local/main^{tree}"]);
    assert_eq!(tree_bare, tree_a);
}

#[test]
fn coalesced_read_tx_concurrent_reader_writer_wal_safety() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    seed_bare_and_work(&bare, &a);
    clone_work(&bare, &b);
    let h = hint();

    {
        let repo_a = open_repo(&a);
        let store_a = AttestStore::new(&repo_a);
        let batch = store_a.batch().unwrap();
        for i in 0..20usize {
            let unit = format!("pkg/c{i:02}.rs");
            store_a
                .put_hinted(
                    &unit,
                    SIGNER,
                    &hex64(i + 1),
                    Some(&h),
                    format!("{{\"i\":{i}}}").as_bytes(),
                )
                .unwrap();
        }
        assert!(batch.finish().unwrap().is_empty());
        assert_eq!(
            store_a.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }
    {
        let repo_b = open_repo(&b);
        AttestStore::new(&repo_b).fetch(Some("origin")).unwrap();
    }

    let barrier = Arc::new(Barrier::new(3));
    let writers_done = Arc::new(AtomicBool::new(false));
    let a_r1 = a.clone();
    let b1 = Arc::clone(&barrier);
    let d1 = Arc::clone(&writers_done);
    let r1 = std::thread::spawn(move || {
        let repo = open_repo(&a_r1);
        let store = AttestStore::new(&repo);
        b1.wait();
        let mut iters = 0usize;
        while iters < 15 || !d1.load(Ordering::Acquire) {
            let envs = store.list(None).unwrap();
            assert!(envs.len() >= 20);
            iters += 1;
        }
    });

    let a_r2 = a.clone();
    let b2 = Arc::clone(&barrier);
    let d2 = Arc::clone(&writers_done);
    let r2 = std::thread::spawn(move || {
        let repo = open_repo(&a_r2);
        let store = AttestStore::new(&repo);
        b2.wait();
        let mut iters = 0usize;
        while iters < 15 || !d2.load(Ordering::Acquire) {
            let mut envs = store.list(None).unwrap();
            store.read_values(envs.iter_mut()).unwrap();
            for e in &envs {
                // `bare.git` enables `uploadpack.allowFilter = true`, so
                // `store_a.push` fetches `store_b`'s newly pushed rows
                // (`pkg/b_*`) bloblessly with `is_promised = 1`. Those remote
                // rows legitimately surface `vci_store::NOT_FETCHED` until
                // hydrated, whereas every locally written row (`pkg/c*` and
                // `pkg/a_*`) must always read cleanly with non-torn JSON.
                let is_remote_b = e.target.to_string().contains("pkg/b_");
                if is_remote_b {
                    assert!(
                        e.error.is_none() || e.error.as_deref() == Some(vci_store::NOT_FETCHED),
                        "unexpected concurrent read error on remote promised row {}: {:?}",
                        e.target,
                        e.error
                    );
                } else {
                    assert!(
                        e.error.is_none(),
                        "concurrent read error on local row {}: {:?}",
                        e.target,
                        e.error
                    );
                }
                if e.error.is_none() {
                    let val = e.bytes.as_slice();
                    assert!(
                        val.starts_with(b"{") && val.ends_with(b"}"),
                        "torn read payload on {}: {:?}",
                        e.target,
                        String::from_utf8_lossy(val)
                    );
                }
            }
            iters += 1;
        }
    });

    let repo_a = open_repo(&a);
    let store_a = AttestStore::new(&repo_a);
    let repo_b = open_repo(&b);
    let store_b = AttestStore::new(&repo_b);
    barrier.wait();

    for round in 0..5usize {
        store_b
            .put_hinted(
                &format!("pkg/b_{round}.rs"),
                SIGNER,
                &hex64(500 + round),
                Some(&h),
                format!("{{\"b\":{round}}}").as_bytes(),
            )
            .unwrap();
        assert_eq!(
            store_b.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );

        store_a
            .put_hinted(
                &format!("pkg/a_{round}.rs"),
                SIGNER,
                &hex64(600 + round),
                Some(&h),
                format!("{{\"a\":{round}}}").as_bytes(),
            )
            .unwrap();
        assert_eq!(
            store_a.push(Some("origin")).unwrap().status,
            PushStatus::Pushed
        );
    }
    writers_done.store(true, Ordering::Release);

    r1.join().unwrap();
    r2.join().unwrap();

    let mut final_envs = store_a.list(None).unwrap();
    assert_eq!(final_envs.len(), 30);
    store_a.read_values(final_envs.iter_mut()).unwrap();
    let mut remote_promised = 0usize;
    let mut local_ok = 0usize;
    for e in &final_envs {
        if e.target.to_string().contains("pkg/b_") {
            assert_eq!(
                e.error.as_deref(),
                Some(vci_store::NOT_FETCHED),
                "bloblessly fetched remote row {} should be promised before hydrate",
                e.target
            );
            remote_promised += 1;
        } else {
            assert!(
                e.error.is_none(),
                "local row {} must read cleanly: {:?}",
                e.target,
                e.error
            );
            local_ok += 1;
        }
    }
    assert_eq!(local_ok, 25);
    assert_eq!(remote_promised, 5);
    drop(repo_a);
    assert_db_healthy_and_wal_zero(&a);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn pending_serialize_journal_triggers_recovery_despite_pre_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("bare.git");
    let a = tmp.path().join("a");
    seed_bare_and_work(&bare, &a);
    let h = hint();

    let repo_a = open_repo(&a);
    let store_a = AttestStore::new(&repo_a);
    store_a
        .put_hinted("pkg/j1.rs", SIGNER, &hex64(1), Some(&h), b"{\"k\":1}")
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Simulate a crash mid-serialize: write a second row, backdate its
    // `metadata_log.timestamp` below `sync_state.last_materialized` so an
    // incremental scan alone would skip it, and leave
    // `vci_serialize_pending(id=1, marker=NULL)` so recovery must reset
    // `sync_state.last_materialized` and publish the row.
    store_a
        .put_hinted("pkg/j2.rs", SIGNER, &hex64(2), Some(&h), b"{\"k\":2}")
        .unwrap();
    {
        let con = rusqlite::Connection::open(db_path(&a)).unwrap();
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS vci_serialize_pending (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 marker INTEGER
             );
             INSERT OR REPLACE INTO vci_serialize_pending (id, marker) VALUES (1, NULL);
             UPDATE metadata_log SET timestamp = 1 WHERE target_value = 'pkg/j2.rs';",
        )
        .unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    let out = store_a.push(Some("origin")).unwrap();
    assert_eq!(out.status, PushStatus::Pushed);

    {
        let con = rusqlite::Connection::open(db_path(&a)).unwrap();
        let remaining: i64 = con
            .query_row("SELECT count(*) FROM vci_serialize_pending", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(remaining, 0);
    }

    let c = tmp.path().join("c");
    clone_work(&bare, &c);
    let repo_c = open_repo(&c);
    let store_c = AttestStore::new(&repo_c);
    store_c.fetch(Some("origin")).unwrap();
    assert_eq!(store_c.list(None).unwrap().len(), 2);

    drop(repo_a);
    assert_db_healthy_and_wal_zero(&a);
}
