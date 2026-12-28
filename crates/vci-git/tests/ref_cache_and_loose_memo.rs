//! Deterministic integration tests for Post-`v123` `vci-git` Optimization Target #2:
//! 1. `REPO_SCOPE` + `GIT_DIR_INFO_CACHE` `refs/` subdir and negative ref lookup
//!    cache hits and strict invalidation on ref creation, update, symref retarget,
//!    deletion, `packed-refs` creation/update/removal, and >256-entry dir overflow.
//! 2. Loose-object memoization isolation across independent repos and linked
//!    worktrees, plus unpacked diverged `AttestStore` push/fetch parity (`WAL == 0 B`,
//!    `PRAGMA integrity_check == ok`, `git fsck --full --no-dangling`).
//! 3. Zero stale-state leaks across `open_isolated` refreshes on external ref,
//!    `packed-refs`, repack/unpack, and `objects/info/alternates` mutations.

mod common;

use std::path::Path;
use std::process::Command;

use camino::{Utf8Path, Utf8PathBuf};
use tempfile::TempDir;
use vci_git::{AttestStore, KeyHint, PushStatus, Repo};

use common::{git, utf8, write};

const SIGNER: &str = "0123456789abcdef";

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

fn open_repo(dir: &Utf8Path) -> Repo {
    Repo::discover(dir).expect("discover repo")
}

fn unpack_all_packs(git_dir: &Path) {
    let pack_dir = git_dir.join("objects").join("pack");
    if !pack_dir.is_dir() {
        return;
    }
    let mut packs = Vec::new();
    for entry in std::fs::read_dir(&pack_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("pack") {
            packs.push(p);
        }
    }
    for pack in packs {
        let tmp_pack = git_dir.join("tmp-unpack-target2.pack");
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

fn assert_db_clean(dir: &Utf8Path) {
    let db = dir.join(".git/git-meta.sqlite");
    let wal = Utf8PathBuf::from(format!("{db}-wal"));
    if wal.exists() {
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0, "WAL must be 0 B");
    }
    let con = rusqlite::Connection::open(&db).unwrap();
    let check: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

#[test]
fn ref_cache_invalidation_on_create_update_delete_symref_packed_refs_and_overflow() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "f.txt", "v1\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);

    write(&root, "f.txt", "v2\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);

    // Wait past `DIR_STAMP_SETTLE_WINDOW` (20 ms) so both `mtime` and `ctime`
    // settle and `GIT_DIR_INFO_CACHE.ref_dirs` / `has_packed_refs` genuinely cache.
    std::thread::sleep(std::time::Duration::from_millis(30));
    let tags_dir = root.join(".git/refs/tags");

    let repo = open_repo(&root);

    // 1. Repeated negative probes (exact `vci plan` `resolve_base` sequence) +
    //    positive `main` hit.
    for _ in 0..2 {
        assert!(repo.resolve("origin/HEAD").is_err());
        assert!(repo.resolve("origin/main").is_err());
        assert!(repo.resolve("origin/master").is_err());
        assert!(repo.resolve("feature/new").is_err());
        assert!(repo.resolve("v1.0").is_err());
        assert_eq!(repo.resolve("main").unwrap(), c2);
    }

    // 2. Create remote ref + symref + nested branch + tag -> must invalidate immediately.
    git(&root, &["update-ref", "refs/remotes/origin/main", &c1]);
    git(
        &root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git(&root, &["branch", "feature/new", &c1]);
    git(&root, &["tag", "v1.0", &c1]);

    assert_eq!(repo.resolve("origin/main").unwrap(), c1);
    assert_eq!(repo.resolve("origin/HEAD").unwrap(), c1);
    assert_eq!(repo.resolve("feature/new").unwrap(), c1);
    assert_eq!(repo.resolve("v1.0").unwrap(), c1);
    assert!(repo.resolve("origin/master").is_err());

    // 3. Update ref targets & retarget symref -> must reflect c2 immediately.
    git(&root, &["update-ref", "refs/remotes/origin/alt", &c2]);
    git(
        &root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/alt",
        ],
    );
    git(&root, &["update-ref", "refs/heads/feature/new", &c2]);
    assert_eq!(repo.resolve("origin/HEAD").unwrap(), c2);
    assert_eq!(repo.resolve("origin/alt").unwrap(), c2);
    assert_eq!(repo.resolve("feature/new").unwrap(), c2);

    // 4. Pack all refs (`packed-refs` creation) -> loose files vanish, packed refs resolve.
    git(&root, &["pack-refs", "--all"]);
    assert!(!root.join(".git/refs/remotes/origin/main").exists());
    assert!(!root.join(".git/refs/tags/v1.0").exists());
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);
    assert_eq!(repo.resolve("origin/HEAD").unwrap(), c2);
    assert_eq!(repo.resolve("v1.0").unwrap(), c1);

    // 5. Update packed ref & re-pack, then delete refs -> immediate visibility.
    git(&root, &["update-ref", "refs/remotes/origin/main", &c2]);
    git(&root, &["pack-refs", "--all"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c2);

    git(&root, &["update-ref", "-d", "refs/remotes/origin/main"]);
    git(&root, &["update-ref", "-d", "refs/remotes/origin/alt"]);
    git(&root, &["tag", "-d", "v1.0"]);
    git(&root, &["branch", "-D", "feature/new"]);
    assert!(repo.resolve("origin/main").is_err());
    assert!(repo.resolve("origin/HEAD").is_err());
    assert!(repo.resolve("v1.0").is_err());
    assert!(repo.resolve("feature/new").is_err());

    // 6. Directory overflow (> 256 loose entries in `refs/tags`) must fall back
    //    cleanly to direct disk probes without hiding any ref.
    for i in 0..270 {
        let p = tags_dir.join(format!("t-{i:04}"));
        std::fs::write(&p, format!("{c1}\n")).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(30));
    assert_eq!(repo.resolve("t-0000").unwrap(), c1);
    assert_eq!(repo.resolve("t-0269").unwrap(), c1);
    assert!(repo.resolve("t-9999").is_err());
    std::fs::remove_file(tags_dir.join("t-0269")).unwrap();
    assert!(repo.resolve("t-0269").is_err());
}

#[test]
fn loose_memo_unpacked_diverged_push_and_worktree_isolation() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let clone_a = base.join("clone-a");
    let clone_b = base.join("clone-b");
    let wt_a = base.join("wt-a");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();

    git(&bare, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&clone_a, &["init", "-q", "-b", "main"]);
    write(&clone_a, "README.md", "seed\n");
    git(&clone_a, &["add", "README.md"]);
    git(&clone_a, &["commit", "-q", "-m", "seed"]);
    git(&clone_a, &["remote", "add", "origin", bare.as_str()]);
    git(&clone_a, &["push", "-q", "-u", "origin", "main"]);

    git(&base, &["clone", "-q", bare.as_str(), clone_b.as_str()]);
    for d in [&clone_a, &clone_b] {
        git(d, &["config", "remote.origin.meta", "true"]);
        git(
            d,
            &[
                "config",
                "remote.origin.fetch",
                "+refs/meta/main:refs/meta/remotes/main",
            ],
        );
    }

    // Linked worktree of clone_a on its own branch: verify independent HEAD/refs.
    git(
        &clone_a,
        &["worktree", "add", "-q", "-b", "wt-branch", wt_a.as_str()],
    );
    write(&wt_a, "wt.txt", "worktree-only\n");
    git(&wt_a, &["add", "wt.txt"]);
    git(&wt_a, &["commit", "-q", "-m", "wt commit"]);
    let main_head = git(&clone_a, &["rev-parse", "HEAD"]);
    let wt_head = git(&wt_a, &["rev-parse", "HEAD"]);
    assert_ne!(main_head, wt_head);

    let repo_a = open_repo(&clone_a);
    let repo_wt = open_repo(&wt_a);
    let repo_b = open_repo(&clone_b);
    assert_eq!(repo_a.head_commit().unwrap(), main_head);
    assert_eq!(repo_wt.head_commit().unwrap(), wt_head);
    assert_eq!(repo_b.resolve("origin/main").unwrap(), main_head);
    assert!(repo_b.resolve("wt-branch").is_err());
    assert_eq!(repo_a.resolve("wt-branch").unwrap(), wt_head);

    // Seed 30 attestations from clone_a, push, fetch in clone_b, then unpack
    // ALL packs in clone_a AND bare.git to exercise unpacked loose-object memo
    // and FastObjectLookup fanout on diverged pushes (both with empty
    // `vci_complete` and `last_materialized = NULL`).
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    {
        let g = store_a.batch().unwrap();
        for i in 0..30 {
            let body = format!(r#"{{"seed":{i}}}"#);
            store_a
                .put_hinted(
                    &format!("pkg/u_{i:03}"),
                    SIGNER,
                    &hex64(10 + i),
                    Some(&hint),
                    body.as_bytes(),
                )
                .unwrap();
        }
        let _ = g.finish().unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    // Round 1: diverged push on fully unpacked clone_a & bare.git with empty vci_complete.
    for i in 0..4 {
        store_b
            .put_hinted(
                &format!("rem/r_{i:02}"),
                SIGNER,
                &hex64(200 + i),
                Some(&hint),
                format!(r#"{{"r":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    for i in 0..5 {
        store_a
            .put_hinted(
                &format!("loc/l_{i:02}"),
                SIGNER,
                &hex64(300 + i),
                Some(&hint),
                format!(r#"{{"l":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    {
        let con = rusqlite::Connection::open(clone_a.join(".git/git-meta.sqlite")).unwrap();
        con.execute("DELETE FROM vci_complete", []).unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    unpack_all_packs(clone_a.join(".git").as_std_path());
    unpack_all_packs(bare.as_std_path());

    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Round 2: diverged push with `last_materialized = NULL` + unpacked ODBs.
    store_b
        .put_hinted("rem/r_04", SIGNER, &hex64(204), Some(&hint), br#"{"r":4}"#)
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    store_a
        .put_hinted("loc/l_05", SIGNER, &hex64(305), Some(&hint), br#"{"l":5}"#)
        .unwrap();
    {
        let con = rusqlite::Connection::open(clone_a.join(".git/git-meta.sqlite")).unwrap();
        con.execute("UPDATE sync_state SET last_materialized = NULL", [])
            .unwrap();
        con.execute("DELETE FROM vci_complete", []).unwrap();
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }
    unpack_all_packs(clone_a.join(".git").as_std_path());
    unpack_all_packs(bare.as_std_path());

    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Verify complete parity, zero WAL, SQLite integrity, and strict git fsck.
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    let list_a = store_a.list(None).unwrap();
    let list_b = store_b.list(None).unwrap();
    assert_eq!(list_a.len(), 30 + 5 + 6);
    assert_eq!(list_b.len(), list_a.len());
    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
    git(&clone_a, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn open_isolated_zero_stale_state_across_ref_pack_and_alternates_mutations() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let repo_dir = base.join("main-repo");
    let ext_dir = base.join("ext-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&ext_dir).unwrap();

    git(&repo_dir, &["init", "-q", "-b", "main"]);
    write(&repo_dir, "doc.txt", "one\n");
    git(&repo_dir, &["add", "doc.txt"]);
    git(&repo_dir, &["commit", "-q", "-m", "one"]);
    let c1 = git(&repo_dir, &["rev-parse", "HEAD"]);

    git(&ext_dir, &["init", "-q", "-b", "main"]);
    write(&ext_dir, "ext.txt", "external\n");
    git(&ext_dir, &["add", "ext.txt"]);
    git(&ext_dir, &["commit", "-q", "-m", "ext"]);
    let ext_commit = git(&ext_dir, &["rev-parse", "HEAD"]);

    let repo = open_repo(&repo_dir);
    assert_eq!(repo.resolve("main").unwrap(), c1);
    assert!(repo.resolve("release/1").is_err());
    assert!(!repo.has_object(&ext_commit).unwrap());

    // External commit + branch + repack -> `open_isolated` refreshes with zero stale refs/objects.
    write(&repo_dir, "doc.txt", "two\n");
    git(&repo_dir, &["commit", "-q", "-am", "two"]);
    let c2 = git(&repo_dir, &["rev-parse", "HEAD"]);
    git(&repo_dir, &["branch", "release/1", &c2]);
    git(&repo_dir, &["pack-refs", "--all"]);
    git(&repo_dir, &["repack", "-adq"]);

    assert_eq!(repo.head_commit().unwrap(), c2);
    assert_eq!(repo.resolve("release/1").unwrap(), c2);
    assert_eq!(
        repo.show_file(&c2, "doc.txt").unwrap().as_deref(),
        Some(b"two\n".as_slice())
    );

    // Attach & detach alternates while reusing the same `Repo` handle.
    let alt_file = repo_dir.join(".git/objects/info/alternates");
    std::fs::create_dir_all(alt_file.parent().unwrap()).unwrap();
    std::fs::write(&alt_file, format!("{ext_dir}/.git/objects\n")).unwrap();
    assert!(repo.has_object(&ext_commit).unwrap());
    assert_eq!(
        repo.show_file(&ext_commit, "ext.txt").unwrap().as_deref(),
        Some(b"external\n".as_slice())
    );

    std::fs::remove_file(&alt_file).unwrap();
    assert!(!repo.has_object(&ext_commit).unwrap());
    assert!(repo.show_file(&ext_commit, "ext.txt").is_err());

    // Unpack objects back to loose and delete packed branch -> immediate invalidation.
    unpack_all_packs(repo_dir.join(".git").as_std_path());
    git(&repo_dir, &["branch", "-D", "release/1"]);
    assert!(repo.resolve("release/1").is_err());
    assert_eq!(
        repo.show_file(&c1, "doc.txt").unwrap().as_deref(),
        Some(b"one\n".as_slice())
    );
}

#[test]
fn wal_read_snapshot_consistency_across_concurrent_writers() {
    use vci_git::GitMetaStore;
    use vci_store::AttestationStore as _;
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "seed.txt", "seed\n");
    git(&root, &["add", "seed.txt"]);
    git(&root, &["commit", "-q", "-m", "seed"]);

    let repo = open_repo(&root);
    let store = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };
    let units: Vec<String> = (0..12).map(|i| format!("pkg/u_{i:02}")).collect();
    {
        let g = store.batch().unwrap();
        for (i, u) in units.iter().enumerate() {
            store
                .put_hinted(
                    u,
                    SIGNER,
                    &hex64(100 + i),
                    Some(&hint),
                    format!(r#"{{"v":0,"u":{i}}}"#).as_bytes(),
                )
                .unwrap();
        }
        let _ = g.finish().unwrap();
    }

    let root_arc = std::sync::Arc::new(root.clone());
    let units_arc = std::sync::Arc::new(units.clone());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    // 1 writer thread mutating rows continuously while 4 reader threads hammer
    // every consolidated WAL read-snapshot path concurrently (`list_units`,
    // `read_units`, `list_all`) with zero exchange-lock contention.
    let mut writers = Vec::new();
    {
        let r = std::sync::Arc::clone(&root_arc);
        let u = std::sync::Arc::clone(&units_arc);
        writers.push(std::thread::spawn(move || {
            let repo = open_repo(&r);
            let st = AttestStore::new(&repo);
            for round in 1..=30usize {
                let idx = round % u.len();
                let h = KeyHint {
                    issued: 1_700_000_000 + (round as i64) * 10,
                    tree: None,
                };
                st.put_hinted(
                    &u[idx],
                    SIGNER,
                    &hex64(1000 + round),
                    Some(&h),
                    format!(r#"{{"w":0,"r":{round}}}"#).as_bytes(),
                )
                .unwrap();
            }
        }));
    }

    let mut readers = Vec::new();
    for _ in 0..4usize {
        let r = std::sync::Arc::clone(&root_arc);
        let u = std::sync::Arc::clone(&units_arc);
        let stop_flag = std::sync::Arc::clone(&stop);
        readers.push(std::thread::spawn(move || {
            let repo = open_repo(&r);
            let gms = GitMetaStore::new(repo);
            let unit_refs: Vec<&str> = u.iter().map(String::as_str).collect();
            let mut iters = 0usize;
            while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) || iters < 6 {
                let listed = gms.list_units(&unit_refs).unwrap();
                assert_eq!(listed.len(), unit_refs.len());
                for (i, group) in listed.iter().enumerate() {
                    assert!(
                        !group.is_empty(),
                        "unit {} must never vanish under concurrent writes",
                        unit_refs[i]
                    );
                }
                let read_res = gms.read_units(&unit_refs).unwrap();
                assert_eq!(read_res.len(), unit_refs.len());
                for (i, group) in read_res.iter().enumerate() {
                    assert!(
                        !group.is_empty(),
                        "read_units group {} must be non-empty",
                        unit_refs[i]
                    );
                    for entry in group {
                        assert!(
                            entry.error.is_none(),
                            "WAL snapshot read must not error: {:?}",
                            entry.error
                        );
                        assert!(
                            entry.bytes.starts_with(b"{") && entry.bytes.ends_with(b"}"),
                            "WAL snapshot must never return torn payload"
                        );
                    }
                }
                let _ = gms.list_all().unwrap();
                iters += 1;
            }
        }));
    }

    for w in writers {
        w.join().unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }

    let final_listed = store.list(None).unwrap();
    assert_eq!(final_listed.len(), 12 + 30);
    let con = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
    let check: String = con
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

#[test]
fn ref_cache_and_config_invalidation_across_local_push_and_remote_edits() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare1 = base.join("bare1.git");
    let bare2 = base.join("bare2.git");
    let clone_a = base.join("clone-a");
    let clone_b = base.join("clone-b");
    std::fs::create_dir_all(&bare1).unwrap();
    std::fs::create_dir_all(&bare2).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();

    git(&bare1, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare2, &["init", "--bare", "-q", "-b", "main"]);
    git(&clone_a, &["init", "-q", "-b", "main"]);
    write(&clone_a, "f.txt", "seed\n");
    git(&clone_a, &["add", "f.txt"]);
    git(&clone_a, &["commit", "-q", "-m", "seed"]);
    git(&clone_a, &["remote", "add", "origin", bare1.as_str()]);
    git(&clone_a, &["push", "-q", "-u", "origin", "main"]);
    git(&clone_a, &["remote", "add", "mirror", bare2.as_str()]);
    git(&clone_a, &["push", "-q", "mirror", "main"]);
    git(&base, &["clone", "-q", bare1.as_str(), clone_b.as_str()]);
    for d in [&clone_a, &clone_b] {
        git(d, &["config", "remote.origin.meta", "true"]);
        git(
            d,
            &[
                "config",
                "remote.origin.fetch",
                "+refs/meta/main:refs/meta/remotes/main",
            ],
        );
    }

    let repo_a = open_repo(&clone_a);
    let store_a = AttestStore::new(&repo_a);
    let repo_b = open_repo(&clone_b);
    let store_b = AttestStore::new(&repo_b);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };

    // Push #1 to bare1, fetch in clone_b, pack refs on bare1, push #2 to bare1.
    store_a
        .put_hinted("pkg/a", SIGNER, &hex64(1), Some(&hint), br#"{"n":1}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 1);

    git(&bare1, &["pack-refs", "--all"]);
    store_a
        .put_hinted("pkg/b", SIGNER, &hex64(2), Some(&hint), br#"{"n":2}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 2);

    // Retarget `origin` in `.git/config` to `bare2` while reusing the same `Repo`/`AttestStore`!
    // Config cache must invalidate immediately and push to `bare2`.
    git(&clone_a, &["remote", "set-url", "origin", bare2.as_str()]);
    store_a
        .put_hinted("pkg/c", SIGNER, &hex64(3), Some(&hint), br#"{"n":3}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    let bare1_tree = git(&bare1, &["rev-parse", "refs/meta/main^{tree}"]);
    let bare2_tree = git(&bare2, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_ne!(
        bare1_tree, bare2_tree,
        "retargeted origin push must land in bare2, not stale bare1"
    );
    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare1, &["fsck", "--full", "--no-dangling"]);
    git(&bare2, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn resolve_missing_refs_pseudorefs_and_live_trees_under_racily_clean_dot_git() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "f.txt", "v1\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    write(&root, "f.txt", "v2\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);

    // Create 64 branches + pack half so `live_trees` exercises both loose and packed refs.
    for i in 0..32 {
        git(&root, &["update-ref", &format!("refs/heads/p-{i:02}"), &c1]);
    }
    git(&root, &["pack-refs", "--all"]);
    for i in 0..32 {
        git(&root, &["update-ref", &format!("refs/heads/l-{i:02}"), &c2]);
    }
    // Create a root-level uppercase pseudoref (`ORIG_HEAD`) directly in `.git/`
    // (also keeps `.git` mtime freshly touched / racily-clean).
    std::fs::write(root.join(".git/ORIG_HEAD"), format!("{c1}\n")).unwrap();

    let repo = open_repo(&root);
    assert!(repo.resolve("origin/HEAD").is_err());
    assert!(repo.resolve("origin/main").is_err());
    assert!(repo.resolve("origin/master").is_err());
    assert_eq!(repo.resolve("ORIG_HEAD").unwrap(), c1);
    assert_eq!(repo.resolve("main").unwrap(), c2);

    // Update `ORIG_HEAD` -> must reflect immediately without stale caching.
    std::fs::write(root.join(".git/ORIG_HEAD"), format!("{c2}\n")).unwrap();
    assert_eq!(repo.resolve("ORIG_HEAD").unwrap(), c2);

    let trees = repo.live_trees().unwrap();
    let t1 = git(&root, &["rev-parse", &format!("{c1}^{{tree}}")]);
    let t2 = git(&root, &["rev-parse", &format!("{c2}^{{tree}}")]);
    assert!(trees.contains(&t1));
    assert!(trees.contains(&t2));
    assert_eq!(trees.len(), 2);

    // Exercise `AttestStore::compact_store` under racily-clean `.git` + ReadTxGuard.
    let store = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };
    store
        .put_hinted("pkg/a", SIGNER, &hex64(1), Some(&hint), br#"{"n":1}"#)
        .unwrap();
    let _ = store.compact_store().unwrap();
    assert_db_clean(&root);
    git(&root, &["fsck", "--full", "--no-dangling"]);
    assert!(vci_git::available_parallelism_cached() >= 1);
}

#[test]
fn direct_local_fetch_and_push_without_allow_filter_falls_back_cleanly() {
    let tmp = TempDir::new().unwrap();
    let bare = utf8(&tmp).join("bare.git");
    let clone_a = utf8(&tmp).join("clone-a");
    let clone_b = utf8(&tmp).join("clone-b");
    std::fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "-q"]);
    // Explicitly disable `uploadpack.allowFilter` so `direct_local_fetch_pack`
    // short-circuits immediately on `inspect_local_repo_fast` without invoking
    // `gix::open_opts`, while `push` and `fetch` still complete with full parity.
    git(&bare, &["config", "uploadpack.allowFilter", "false"]);

    for dir in [&clone_a, &clone_b] {
        std::fs::create_dir_all(dir).unwrap();
        git(dir, &["init", "-q", "-b", "main"]);
        git(dir, &["remote", "add", "origin", bare.as_str()]);
        write(dir, "code.txt", "hello\n");
        git(dir, &["add", "code.txt"]);
        git(dir, &["commit", "-q", "-m", "init"]);
    }

    let repo_a = open_repo(&clone_a);
    let store_a = AttestStore::new(&repo_a);
    let repo_b = open_repo(&clone_b);
    let store_b = AttestStore::new(&repo_b);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };

    for i in 0..8 {
        store_a
            .put_hinted(
                &format!("pkg/u{i}"),
                SIGNER,
                &hex64(10 + i),
                Some(&hint),
                format!(r#"{{"i":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 8);

    // Second incremental push (exercises loose-object fanout mask + known_absent
    // and direct_local_fetch_pack short-circuit on UpToDate / existing remote).
    for i in 8..16 {
        store_a
            .put_hinted(
                &format!("pkg/u{i}"),
                SIGNER,
                &hex64(10 + i),
                Some(&hint),
                format!(r#"{{"i":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 16);

    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn single_pass_loose_cache_small_vs_large_and_corrupt_zlib_rejection() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let clone_a = base.join("clone-a");
    let clone_b = base.join("clone-b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();

    git(&bare, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&clone_a, &["init", "-q", "-b", "main"]);
    write(&clone_a, "README.md", "seed\n");
    git(&clone_a, &["add", "README.md"]);
    git(&clone_a, &["commit", "-q", "-m", "seed"]);
    git(&clone_a, &["remote", "add", "origin", bare.as_str()]);
    git(&clone_a, &["push", "-q", "-u", "origin", "main"]);
    git(&base, &["clone", "-q", bare.as_str(), clone_b.as_str()]);

    let repo_a = open_repo(&clone_a);
    let repo_b = open_repo(&clone_b);
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };

    // Seed initial commit and fetch into clone_b.
    store_a
        .put_hinted("pkg/seed", SIGNER, &hex64(1), Some(&hint), br#"{"seed":0}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    // Diverge clone_b on bare.git, then unpack both clone_a and bare.git.
    for i in 0..8 {
        store_b
            .put_hinted(
                &format!("rem/u_{i:02}"),
                SIGNER,
                &hex64(100 + i),
                Some(&hint),
                format!(r#"{{"remote":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Insert mixed small (<= 64 KiB, cached in single pass) and large (> 64 KiB,
    // never cached) loose blobs in clone_a, then push to diverged bare.git.
    let small_blobs: Vec<Vec<u8>> = (0..12)
        .map(|i| format!(r#"{{"small":{i},"pad":"{}"}}"#, "s".repeat(128 + i * 256)).into_bytes())
        .collect();
    let large_blob = format!(r#"{{"large":"{}"}}"#, "L".repeat(72 * 1024)).into_bytes();
    {
        let g = store_a.batch().unwrap();
        for (i, payload) in small_blobs.iter().enumerate() {
            store_a
                .put_hinted(
                    &format!("loc/small_{i:02}"),
                    SIGNER,
                    &hex64(200 + i),
                    Some(&hint),
                    payload,
                )
                .unwrap();
        }
        store_a
            .put_hinted(
                "loc/large_00",
                SIGNER,
                &hex64(300),
                Some(&hint),
                &large_blob,
            )
            .unwrap();
        let _ = g.finish().unwrap();
    }
    unpack_all_packs(clone_a.join(".git").as_std_path());
    unpack_all_packs(bare.as_std_path());

    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    store_b.hydrate_attestations().unwrap();

    // Verify exact byte-for-byte parity for both small and large blobs after fetch.
    for (i, payload) in small_blobs.iter().enumerate() {
        let envs = store_b.list(Some(&format!("loc/small_{i:02}"))).unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].bytes, *payload);
    }
    let envs_large = store_b.list(Some("loc/large_00")).unwrap();
    assert_eq!(envs_large.len(), 1);
    assert_eq!(envs_large[0].bytes, large_blob);

    // Corrupt a newly written loose blob (truncated zlib) and verify push fails
    // closed instead of silently caching or shipping corrupt bytes.
    let bad_payload = format!(r#"{{"corrupt":"{}"}}"#, "Z".repeat(2048)).into_bytes();
    store_a
        .put_hinted("loc/bad_00", SIGNER, &hex64(400), Some(&hint), &bad_payload)
        .unwrap();
    let bad_oid = {
        let con = rusqlite::Connection::open(clone_a.join(".git/git-meta.sqlite")).unwrap();
        let val: String = con
            .query_row(
                "SELECT value FROM metadata WHERE is_git_ref = 1 AND key LIKE '%bad_00%' LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or_default();
        val
    };
    if bad_oid.len() == 40 {
        unpack_all_packs(clone_a.join(".git").as_std_path());
        let loose_path = clone_a
            .join(".git/objects")
            .join(&bad_oid[..2])
            .join(&bad_oid[2..]);
        if loose_path.exists() {
            let orig = std::fs::read(&loose_path).unwrap();
            std::fs::write(&loose_path, &orig[..orig.len().min(12)]).unwrap();
            assert!(
                store_a.push(Some("origin")).is_err(),
                "push must fail closed when a referenced loose object has truncated zlib"
            );
            // Restore valid bytes so cleanup fsck passes.
            std::fs::write(&loose_path, &orig).unwrap();
            assert_eq!(
                store_a.push(Some("origin")).unwrap().status,
                PushStatus::Pushed
            );
        }
    }

    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn fast_object_lookup_empty_sparse_remote_fanout_and_alternates_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let alt_bare = base.join("alt.git");
    let clone_a = base.join("clone-a");
    let clone_b = base.join("clone-b");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&alt_bare).unwrap();
    std::fs::create_dir_all(&clone_a).unwrap();

    git(&bare, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    git(&alt_bare, &["init", "--bare", "-q", "-b", "main"]);

    git(&clone_a, &["init", "-q", "-b", "main"]);
    write(&clone_a, "README.md", "seed\n");
    git(&clone_a, &["add", "README.md"]);
    git(&clone_a, &["commit", "-q", "-m", "seed"]);
    git(&clone_a, &["remote", "add", "origin", bare.as_str()]);
    git(&clone_a, &["push", "-q", "-u", "origin", "main"]);
    git(&base, &["clone", "-q", bare.as_str(), clone_b.as_str()]);

    let repo_a = open_repo(&clone_a);
    let repo_b = open_repo(&clone_b);
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };

    // (a) Packed remote with 0 loose fanout dirs (`has_loose_buckets == false`).
    git(&bare, &["repack", "-adq"]);
    for entry in std::fs::read_dir(bare.join("objects")).unwrap().flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.len() == 2
            && u8::from_str_radix(s, 16).is_ok()
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
    for i in 0..6 {
        store_a
            .put_hinted(
                &format!("packed_remote/u_{i:02}"),
                SIGNER,
                &hex64(10 + i),
                Some(&hint),
                format!(r#"{{"p":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    // (b) Sparse loose remote (only 2 loose fanout dirs in bare.git).
    let _ = git(&bare, &["hash-object", "-w", "--stdin"]);
    for i in 0..6 {
        store_a
            .put_hinted(
                &format!("sparse_remote/u_{i:02}"),
                SIGNER,
                &hex64(50 + i),
                Some(&hint),
                format!(r#"{{"s":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    // (c) Remote with `objects/info/alternates`: must fail closed off direct
    //     FastObjectLookup and complete push/fetch cleanly via fallback.
    std::fs::create_dir_all(bare.join("objects/info")).unwrap();
    std::fs::write(
        bare.join("objects/info/alternates"),
        format!("{}\n", alt_bare.join("objects")),
    )
    .unwrap();
    for i in 0..4 {
        store_a
            .put_hinted(
                &format!("alt_remote/u_{i:02}"),
                SIGNER,
                &hex64(90 + i),
                Some(&hint),
                format!(r#"{{"a":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 16);

    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn ref_precedence_and_negative_ref_dir_invalidation_on_create_and_pack() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "f.txt", "v1\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    write(&root, "f.txt", "v2\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    write(&root, "f.txt", "v3\n");
    git(&root, &["commit", "-q", "-am", "c3"]);
    let c3 = git(&root, &["rev-parse", "HEAD"]);

    let repo = open_repo(&root);
    // Repeated negative probes with empty refs/tags, no refs/remotes/origin, no packed-refs.
    for _ in 0..3 {
        assert!(repo.resolve("origin/HEAD").is_err());
        assert!(repo.resolve("origin/main").is_err());
        assert!(repo.resolve("origin/master").is_err());
    }

    // Add refs in reverse git-precedence order and assert each higher-precedence
    // ref immediately overrides the lower-precedence one:
    // refs/remotes/origin/main < refs/heads/origin/main < refs/tags/origin/main < refs/origin/main.
    git(&root, &["update-ref", "refs/remotes/origin/main", &c1]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);

    git(&root, &["update-ref", "refs/heads/origin/main", &c2]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c2);

    git(&root, &["update-ref", "refs/tags/origin/main", &c3]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c3);

    git(&root, &["update-ref", "refs/origin/main", &c1]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);

    // Pack all refs (`packed-refs` transitions from absent -> present) and
    // verify exact precedence persists across packed-refs and deletions.
    git(&root, &["pack-refs", "--all"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);
    git(&root, &["update-ref", "-d", "refs/origin/main"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c3);
    git(&root, &["update-ref", "-d", "refs/tags/origin/main"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c2);
    git(&root, &["update-ref", "-d", "refs/heads/origin/main"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);
    git(&root, &["update-ref", "-d", "refs/remotes/origin/main"]);
    assert!(repo.resolve("origin/main").is_err());
}

#[test]
fn parallel_safety_ref_cache_and_loose_object_memo_stress() {
    let handles: Vec<_> = (0..8)
        .map(|tid| {
            std::thread::spawn(move || {
                let tmp = TempDir::new().unwrap();
                let base = utf8(&tmp);
                let bare = base.join("bare.git");
                let clone_a = base.join("clone-a");
                let clone_b = base.join("clone-b");
                std::fs::create_dir_all(&bare).unwrap();
                std::fs::create_dir_all(&clone_a).unwrap();

                git(&bare, &["init", "--bare", "-q", "-b", "main"]);
                git(&bare, &["config", "uploadpack.allowFilter", "true"]);
                git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

                git(&clone_a, &["init", "-q", "-b", "main"]);
                write(&clone_a, "f.txt", &format!("worker-{tid}\n"));
                git(&clone_a, &["add", "f.txt"]);
                git(&clone_a, &["commit", "-q", "-m", "c1"]);
                let c1 = git(&clone_a, &["rev-parse", "HEAD"]);
                git(&clone_a, &["remote", "add", "origin", bare.as_str()]);
                git(&clone_a, &["push", "-q", "-u", "origin", "main"]);
                git(&base, &["clone", "-q", bare.as_str(), clone_b.as_str()]);

                let repo_a = open_repo(&clone_a);
                let repo_b = open_repo(&clone_b);
                // Exercise negative ref probes + pack-refs invalidation concurrently.
                assert!(repo_a.resolve("upstream/HEAD").is_err());
                assert!(repo_a.resolve("upstream/main").is_err());
                git(&clone_a, &["update-ref", "refs/remotes/upstream/main", &c1]);
                assert_eq!(repo_a.resolve("upstream/main").unwrap(), c1);
                git(&clone_a, &["pack-refs", "--all"]);
                assert_eq!(repo_a.resolve("upstream/main").unwrap(), c1);

                // Exercise unpacked diverged loose-object push/fetch concurrently.
                let store_a = AttestStore::new(&repo_a);
                let store_b = AttestStore::new(&repo_b);
                let hint = KeyHint {
                    issued: 1_700_000_000 + tid as i64,
                    tree: None,
                };
                store_a
                    .put_hinted("pkg/init", SIGNER, &hex64(1), Some(&hint), br#"{"init":1}"#)
                    .unwrap();
                assert_eq!(
                    store_a.push(Some("origin")).unwrap().status,
                    PushStatus::Pushed
                );
                assert!(store_b.fetch(Some("origin")).unwrap().found);

                for i in 0..6 {
                    store_b
                        .put_hinted(
                            &format!("rem/t{tid}_{i}"),
                            SIGNER,
                            &hex64(100 + i),
                            Some(&hint),
                            format!(r#"{{"t":{tid},"r":{i}}}"#).as_bytes(),
                        )
                        .unwrap();
                    store_a
                        .put_hinted(
                            &format!("loc/t{tid}_{i}"),
                            SIGNER,
                            &hex64(200 + i),
                            Some(&hint),
                            format!(r#"{{"t":{tid},"l":{i},"pad":"{}"}}"#, "x".repeat(512))
                                .as_bytes(),
                        )
                        .unwrap();
                }
                assert_eq!(
                    store_b.push(Some("origin")).unwrap().status,
                    PushStatus::Pushed
                );
                unpack_all_packs(clone_a.join(".git").as_std_path());
                unpack_all_packs(bare.as_std_path());
                assert_eq!(
                    store_a.push(Some("origin")).unwrap().status,
                    PushStatus::Pushed
                );
                assert!(store_b.fetch(Some("origin")).unwrap().found);
                assert_eq!(store_b.list(None).unwrap().len(), 13);
                assert_db_clean(&clone_a);
                assert_db_clean(&clone_b);
                git(&bare, &["fsck", "--full", "--no-dangling"]);
            })
        })
        .collect();
    for h in handles {
        h.join().expect("parallel worker must succeed");
    }
}
