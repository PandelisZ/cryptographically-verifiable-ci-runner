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

#[test]
fn sparse_first_probe_fanout_and_symlink_dir_parity() {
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

    // Keep bare packed with <= 4 loose fanout buckets to hit `sparse_fanout`
    // first-probe `LooseBucket::Unscanned -> Loaded` via Linux `SYS_getdents64`.
    git(&bare, &["repack", "-adq"]);
    for i in 0..3 {
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(bare.as_str())
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .spawn()
            .unwrap();
        use std::io::Write as _;
        out.stdin
            .as_ref()
            .unwrap()
            .write_all(format!("sparse-seed-{i}\n").as_bytes())
            .unwrap();
        let res = out.wait_with_output().unwrap();
        assert!(res.status.success());
    }

    // Replace one loose fanout subdir with a symlink on Unix to verify the
    // `O_NOFOLLOW` `ELOOP` fallback to `std::fs::read_dir` remains exact.
    #[cfg(unix)]
    {
        let objects_dir = bare.join("objects");
        if let Some(fanout) = std::fs::read_dir(&objects_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.len() == 2 && u8::from_str_radix(s, 16).is_ok())
            })
        {
            let target = base.join("symlinked-fanout-target");
            std::fs::rename(&fanout, &target).unwrap();
            std::os::unix::fs::symlink(&target, &fanout).unwrap();
        }
    }

    {
        let g = store_a.batch().unwrap();
        for i in 0..40 {
            store_a
                .put_hinted(
                    &format!("sparse/u_{i:02}"),
                    SIGNER,
                    &hex64(500 + i),
                    Some(&hint),
                    format!(r#"{{"sparse":{i}}}"#).as_bytes(),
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
    assert_eq!(store_b.list(None).unwrap().len(), 40);

    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn negative_read_file_and_stamp_invalidation_on_mutation_and_scope_exit() {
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
    write(&clone_a, "f.txt", "v1\n");
    git(&clone_a, &["add", "f.txt"]);
    git(&clone_a, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&clone_a, &["rev-parse", "HEAD"]);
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

    // Negative probes for absent remote meta ref, absent packed-refs, and absent alternates.
    assert!(!store_b.fetch(Some("origin")).unwrap().found);
    assert!(repo_b.resolve("refs/heads/late-branch").is_err());

    // Mutate remote ref + local ref + packed-refs + alternates and verify immediate visibility.
    store_a
        .put_hinted("neg/u0", SIGNER, &hex64(1), Some(&hint), br#"{"n":0}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 1);

    git(&clone_b, &["update-ref", "refs/heads/late-branch", &c1]);
    assert_eq!(repo_b.resolve("refs/heads/late-branch").unwrap(), c1);
    git(&clone_b, &["pack-refs", "--all"]);
    assert_eq!(repo_b.resolve("refs/heads/late-branch").unwrap(), c1);

    std::fs::create_dir_all(clone_a.join(".git/objects/info")).unwrap();
    std::fs::write(
        clone_a.join(".git/objects/info/alternates"),
        format!("{}\n", alt_bare.join("objects")),
    )
    .unwrap();
    store_a
        .put_hinted("neg/u1", SIGNER, &hex64(2), Some(&hint), br#"{"n":1}"#)
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);
    assert_eq!(store_b.list(None).unwrap().len(), 2);

    assert_db_clean(&clone_a);
    assert_db_clean(&clone_b);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn walk_loose_refs_live_trees_parity_with_nested_refs_locks_and_symlinks() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let root = base.join("repo");
    std::fs::create_dir_all(&root).unwrap();

    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "a.txt", "one\n");
    git(&root, &["add", "a.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    let t1 = git(&root, &["rev-parse", "HEAD^{tree}"]);

    write(&root, "a.txt", "two\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    let t2 = git(&root, &["rev-parse", "HEAD^{tree}"]);

    write(&root, "a.txt", "three\n");
    git(&root, &["commit", "-q", "-am", "c3"]);
    let t3 = git(&root, &["rev-parse", "HEAD^{tree}"]);

    // Deeply nested loose refs + packed refs + loose override + remote HEAD exclusion.
    git(&root, &["update-ref", "refs/heads/team/feat/sub", &c1]);
    git(&root, &["update-ref", "refs/remotes/origin/rel/v1", &c2]);
    git(&root, &["update-ref", "refs/tags/v0/alpha", &c1]);
    git(&root, &["pack-refs", "--all"]);
    git(&root, &["update-ref", "refs/remotes/origin/HEAD", &c1]);
    git(&root, &["update-ref", "refs/heads/team/feat/sub", &c2]);

    let repo = open_repo(&root);
    let expected: std::collections::BTreeSet<String> =
        [t1.clone(), t2.clone(), t3.clone()].into_iter().collect();
    assert_eq!(repo.live_trees().unwrap(), expected);

    // `.lock` file forces fail-closed fallback while preserving exact `live_trees` output.
    let lock_file = root.join(".git/refs/heads/team/feat/sub.lock");
    std::fs::write(&lock_file, "").unwrap();
    assert_eq!(repo.live_trees().unwrap(), expected);
    std::fs::remove_file(&lock_file).unwrap();

    // Symlink inside `refs/` forces fail-closed fallback while preserving exact `live_trees` output.
    #[cfg(unix)]
    {
        let sym = root.join(".git/refs/tags/sym-main");
        std::os::unix::fs::symlink(root.join(".git/refs/heads/main"), &sym).unwrap();
        assert_eq!(repo.live_trees().unwrap(), expected);
        std::fs::remove_file(&sym).unwrap();
    }

    // Deleting the sole ref pointing at `c1` (`refs/tags/v0/alpha`) immediately drops `t1`.
    git(&root, &["update-ref", "-d", "refs/tags/v0/alpha"]);
    let expected_after: std::collections::BTreeSet<String> =
        [t2.clone(), t3.clone()].into_iter().collect();
    assert_eq!(repo.live_trees().unwrap(), expected_after);

    // Annotated tag triggers fail-closed fallback (`live_trees_in_repo`) with exact parity.
    git(&root, &["tag", "-a", "ann-v1", "-m", "annotated", &c1]);
    assert_eq!(repo.live_trees().unwrap(), expected);

    git(&root, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn direct_local_fetch_pack_benign_isolation_vs_overriding_config_fail_closed() {
    // Subprocess worker mode so env vars never race sibling test threads.
    if let Ok(mode) = std::env::var("VCI_TEST_DIRECT_FETCH_ENV_MODE") {
        let clone_dir = Utf8PathBuf::from(std::env::var("VCI_TEST_DIRECT_FETCH_CLONE").unwrap());
        let repo = open_repo(&clone_dir);
        let store = AttestStore::new(&repo);
        let fetched = store.fetch(Some("origin")).unwrap();
        match mode.as_str() {
            "benign" => {
                assert!(
                    fetched.found,
                    "benign isolation must fetch via direct_local_fetch_pack"
                );
                assert_eq!(store.list(None).unwrap().len(), 3);
            }
            "override_hidden" => {
                assert!(
                    !fetched.found,
                    "overriding config env must fail closed to git upload-pack and honor hideRefs"
                );
                assert_eq!(store.list(None).unwrap().len(), 0);
            }
            "override_benign_file" => {
                assert!(
                    fetched.found,
                    "overriding config env without hideRefs must still fetch via git upload-pack"
                );
                assert_eq!(store.list(None).unwrap().len(), 3);
            }
            other => panic!("unexpected mode: {other}"),
        }
        return;
    }

    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let seed = base.join("seed");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();

    git(&bare, &["init", "--bare", "-q", "-b", "main"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&seed, &["init", "-q", "-b", "main"]);
    write(&seed, "f.txt", "hello\n");
    git(&seed, &["add", "f.txt"]);
    git(&seed, &["commit", "-q", "-m", "init"]);
    git(&seed, &["remote", "add", "origin", bare.as_str()]);
    git(&seed, &["push", "-q", "-u", "origin", "main"]);

    let seed_repo = open_repo(&seed);
    let seed_store = AttestStore::new(&seed_repo);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };
    for i in 0..3 {
        seed_store
            .put_hinted(
                &format!("iso/u{i}"),
                SIGNER,
                &hex64(700 + i),
                Some(&hint),
                format!(r#"{{"iso":{i}}}"#).as_bytes(),
            )
            .unwrap();
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    let exe = std::env::current_exe().unwrap();
    let run_child = |name: &str, mode: &str, envs: &[(&str, &str)], extra_path: Option<&Path>| {
        let clone_dir = base.join(name);
        git(&base, &["clone", "-q", bare.as_str(), clone_dir.as_str()]);
        let mut cmd = Command::new(&exe);
        cmd.args([
            "--exact",
            "direct_local_fetch_pack_benign_isolation_vs_overriding_config_fail_closed",
            "--nocapture",
        ])
        .env("VCI_TEST_DIRECT_FETCH_ENV_MODE", mode)
        .env("VCI_TEST_DIRECT_FETCH_CLONE", clone_dir.as_str())
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_KEY_0")
        .env_remove("GIT_CONFIG_VALUE_0")
        .env_remove("GIT_CONFIG_GLOBAL")
        .env_remove("GIT_CONFIG_SYSTEM")
        .env_remove("GIT_CONFIG_NOSYSTEM");
        if let Some(p) = extra_path {
            let orig_path = std::env::var_os("PATH").unwrap_or_default();
            let mut joined = std::ffi::OsString::from(p.as_os_str());
            joined.push(":");
            joined.push(orig_path);
            cmd.env("PATH", joined);
        }
        for &(k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "child {name} ({mode}) failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_db_clean(&clone_dir);
    };

    // 1) Benign isolation (`GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`):
    //    Put a `git` shim ahead of PATH that records any `upload-pack` / `fetch`
    //    subprocess to `VCI_TEST_SHIM_LOG` (and fails if `VCI_TEST_SHIM_FORBID=1`),
    //    proving `direct_local_fetch_pack` stays in-process under benign isolation
    //    and fails closed to `git` under every overriding config env var.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let shim_dir = base.join("shim-bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let real_git = Command::new("which").arg("git").output().unwrap();
        let real_git_path = String::from_utf8(real_git.stdout).unwrap();
        let real_git_path = real_git_path.trim();
        let shim = shim_dir.join("git");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"upload-pack\" ] || [ \"$a\" = \"fetch\" ]; then\n    if [ -n \"$VCI_TEST_SHIM_LOG\" ]; then\n      echo \"$a\" >> \"$VCI_TEST_SHIM_LOG\"\n    fi\n    if [ \"$VCI_TEST_SHIM_FORBID\" = \"1\" ]; then\n      echo \"poisoned git $a invoked\" >&2\n      exit 99\n    fi\n  fi\ndone\nexec \"{real_git_path}\" \"$@\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();

        run_child(
            "clone-benign-iso",
            "benign",
            &[
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("VCI_TEST_SHIM_FORBID", "1"),
            ],
            Some(shim_dir.as_std_path()),
        );

        // `GIT_CONFIG_PARAMETERS` must fail closed off `direct_local_fetch_pack`
        // and invoke `git` (`fetch`/`upload-pack`).
        let params_log = base.join("shim-params.log");
        run_child(
            "clone-override-params",
            "override_benign_file",
            &[
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_PARAMETERS", "'core.quotePath=false'"),
                ("VCI_TEST_SHIM_LOG", params_log.as_str()),
            ],
            Some(shim_dir.as_std_path()),
        );
        let params_hits = std::fs::read_to_string(&params_log).unwrap_or_default();
        assert!(
            params_hits.contains("fetch") || params_hits.contains("upload-pack"),
            "GIT_CONFIG_PARAMETERS must fail closed off direct_local_fetch_pack, shim log: {params_hits:?}"
        );
    }

    // 2) Overriding config vars (`GIT_CONFIG_COUNT`, non-null `GIT_CONFIG_GLOBAL`,
    //    `GIT_CONFIG_SYSTEM`) MUST fail closed off `direct_local_fetch_pack` so
    //    `git upload-pack` enforces `uploadpack.hideRefs = refs/meta`.
    run_child(
        "clone-override-count",
        "override_hidden",
        &[
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "uploadpack.hideRefs"),
            ("GIT_CONFIG_VALUE_0", "refs/meta"),
        ],
        None,
    );

    let custom_global = base.join("custom-global.gitconfig");
    std::fs::write(&custom_global, "[uploadpack]\n\thideRefs = refs/meta\n").unwrap();
    run_child(
        "clone-override-global",
        "override_hidden",
        &[
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", custom_global.as_str()),
        ],
        None,
    );

    let custom_system = base.join("custom-system.gitconfig");
    std::fs::write(&custom_system, "[uploadpack]\n\thideRefs = refs/meta\n").unwrap();
    run_child(
        "clone-override-system",
        "override_hidden",
        &[
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_SYSTEM", custom_system.as_str()),
        ],
        None,
    );

    // 3) Non-null `GIT_CONFIG_GLOBAL` with benign config still succeeds cleanly
    //    via `git upload-pack` fallback.
    let harmless_global = base.join("harmless-global.gitconfig");
    std::fs::write(&harmless_global, "[core]\n\tquotePath = false\n").unwrap();
    run_child(
        "clone-override-harmless",
        "override_benign_file",
        &[
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", harmless_global.as_str()),
        ],
        None,
    );

    // 4) Remote repo fail-closed checks: `uploadpackfilter.blob:none.allow = false`,
    //    `uploadpack.hideRefs`, `uploadpack.packObjectsHook`, `shallow`, `alternates`.
    git(
        &bare,
        &["config", "uploadpackfilter.blob:none.allow", "false"],
    );
    let c_nofilter = base.join("clone-nofilter");
    git(&base, &["clone", "-q", bare.as_str(), c_nofilter.as_str()]);
    let r_nf = open_repo(&c_nofilter);
    let s_nf = AttestStore::new(&r_nf);
    assert!(s_nf.fetch(Some("origin")).unwrap().found);
    assert_eq!(s_nf.list(None).unwrap().len(), 3);
    git(
        &bare,
        &["config", "--unset", "uploadpackfilter.blob:none.allow"],
    );

    git(&bare, &["config", "uploadpack.hideRefs", "refs/meta"]);
    let c_hide = base.join("clone-hide");
    git(&base, &["clone", "-q", bare.as_str(), c_hide.as_str()]);
    let r_h = open_repo(&c_hide);
    let s_h = AttestStore::new(&r_h);
    assert!(!s_h.fetch(Some("origin")).unwrap().found);
    git(&bare, &["config", "--unset", "uploadpack.hideRefs"]);

    assert_db_clean(&seed);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn available_parallelism_cached_is_stable_positive_and_matches_concurrent_callers() {
    let expected = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let main_val = vci_git::available_parallelism_cached();
    assert!(main_val >= 1);
    assert_eq!(main_val, expected);

    let handles: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(vci_git::available_parallelism_cached))
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), main_val);
    }
}

#[test]
fn batch_push_dense_loose_remote_and_fetch_roundtrip_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = base.join("bare.git");
    let wt1 = base.join("wt1");
    let wt2 = base.join("wt2");

    git(&base, &["init", "--bare", "-q", bare.as_str()]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpackfilter.tree.allow", "true"]);

    // Seed > 40 loose fanout buckets in bare.git/objects (well above sparse limit 16).
    for i in 0..80 {
        let mut child = Command::new("git")
            .current_dir(bare.as_std_path())
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write as _;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(format!("dense-remote-seed-{i}\n").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
    }

    git(&base, &["init", "-q", "-b", "main", wt1.as_str()]);
    git(&wt1, &["config", "user.name", "Test"]);
    git(&wt1, &["config", "user.email", "test@example.com"]);
    git(&wt1, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(wt1.join("a.txt"), "v1\n").unwrap();
    git(&wt1, &["add", "a.txt"]);
    git(&wt1, &["commit", "-q", "-m", "init"]);
    git(&wt1, &["push", "-q", "-u", "origin", "main"]);

    git(&base, &["clone", "-q", bare.as_str(), wt2.as_str()]);
    git(&wt2, &["config", "user.name", "Test2"]);
    git(&wt2, &["config", "user.email", "test2@example.com"]);

    // Seed initial remote commit from wt2 so wt1's batch push exercises diverged merge
    // against a dense loose remote (`>= 32` new blobs).
    let r2 = open_repo(&wt2);
    let s2 = AttestStore::new(&r2);
    let hint = KeyHint {
        issued: 1_700_000_100,
        tree: None,
    };
    s2.put_hinted(
        "dense/unit-remote-seed",
        SIGNER,
        &hex64(9000),
        Some(&hint),
        br#"{"origin":"wt2-seed"}"#,
    )
    .unwrap();
    assert_eq!(s2.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Push a batch of 48 attestations from wt1 (including one identical payload already
    // present as a loose object on bare.git).
    let r1 = open_repo(&wt1);
    let s1 = AttestStore::new(&r1);
    for i in 0..48 {
        let body = if i == 0 {
            "dense-remote-seed-0\n".to_owned()
        } else {
            format!(r#"{{"batch_idx":{i},"pad":"{}"}}"#, "p".repeat(128))
        };
        s1.put_hinted(
            &format!("dense/unit-{i:03}"),
            SIGNER,
            &hex64(9100 + i),
            Some(&hint),
            body.as_bytes(),
        )
        .unwrap();
    }
    assert_eq!(s1.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Fresh clone + fetch must recover all 49 attestations with exact content parity.
    let wt3 = base.join("wt3");
    git(&base, &["clone", "-q", bare.as_str(), wt3.as_str()]);
    let r3 = open_repo(&wt3);
    let s3 = AttestStore::new(&r3);
    assert!(s3.fetch(Some("origin")).unwrap().found);
    let all = s3.list(None).unwrap();
    assert_eq!(all.len(), 49);

    assert_db_clean(&wt1);
    assert_db_clean(&wt2);
    assert_db_clean(&wt3);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn scoped_ref_and_stamp_invalidation_across_external_mutations_and_separate_repos() {
    let tmp = tempfile::tempdir().unwrap();
    let base = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = base.join("bare.git");
    let repo_a = base.join("repo-a");
    let repo_b = base.join("repo-b");

    git(&base, &["init", "--bare", "-q", bare.as_str()]);
    git(&base, &["init", "-q", "-b", "main", repo_a.as_str()]);
    git(&repo_a, &["config", "user.name", "Test"]);
    git(&repo_a, &["config", "user.email", "test@example.com"]);
    git(&repo_a, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(repo_a.join("f.txt"), "c1\n").unwrap();
    git(&repo_a, &["add", "f.txt"]);
    git(&repo_a, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&repo_a, &["rev-parse", "HEAD"]);
    git(&repo_a, &["push", "-q", "-u", "origin", "main"]);

    git(&base, &["clone", "-q", bare.as_str(), repo_b.as_str()]);
    git(&repo_b, &["config", "user.name", "Test"]);
    git(&repo_b, &["config", "user.email", "test@example.com"]);

    let ra = open_repo(&repo_a);
    let rb = open_repo(&repo_b);

    // Warm read paths on both repos (missing refs + HEAD + repo_id + head_tree).
    assert!(ra.resolve("refs/heads/late-a").is_err());
    assert!(rb.resolve("refs/heads/late-a").is_err());
    assert_eq!(ra.head_commit().unwrap(), c1);
    assert_eq!(rb.head_commit().unwrap(), c1);
    assert_eq!(ra.repo_id().unwrap(), rb.repo_id().unwrap());
    let t1 = ra.head_tree().unwrap();
    assert_eq!(rb.head_tree().unwrap(), t1);

    // Mutate repo_a externally: new commit, new ref, branch switch.
    std::fs::write(repo_a.join("f.txt"), "c2\n").unwrap();
    git(&repo_a, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&repo_a, &["rev-parse", "HEAD"]);
    let t2 = git(&repo_a, &["rev-parse", "HEAD^{tree}"]);
    git(&repo_a, &["update-ref", "refs/heads/late-a", &c2]);
    git(&repo_a, &["symbolic-ref", "HEAD", "refs/heads/late-a"]);

    assert_eq!(ra.head_commit().unwrap(), c2);
    assert_eq!(ra.tree_of("HEAD").unwrap(), t2);
    assert_eq!(
        ra.current_branch().unwrap().as_deref(),
        Some("refs/heads/late-a")
    );
    assert_eq!(ra.resolve("refs/heads/late-a").unwrap(), c2);
    assert_eq!(
        ra.resolve_ref("refs/heads/late-a").unwrap().as_deref(),
        Some(c2.as_str())
    );
    // Separate repo_b MUST NOT observe repo_a's ref or HEAD mutations.
    assert_eq!(rb.head_commit().unwrap(), c1);
    assert_eq!(
        rb.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );
    assert!(rb.resolve("refs/heads/late-a").is_err());
    assert_eq!(rb.resolve_ref("refs/heads/late-a").unwrap(), None);

    // Packing refs and deleting in repo_a must remain coherent immediately.
    git(&repo_a, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    git(&repo_a, &["pack-refs", "--all"]);
    assert_eq!(ra.resolve("refs/heads/late-a").unwrap(), c2);
    git(&repo_a, &["update-ref", "-d", "refs/heads/late-a"]);
    assert!(ra.resolve("refs/heads/late-a").is_err());
    assert_eq!(ra.resolve_ref("refs/heads/late-a").unwrap(), None);
}

#[test]
fn unpacked_diverged_singleton_vs_multi_probe_bucket_fanout_parity() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let wt1 = base.join("wt1");
    let wt2 = base.join("wt2");

    git(&base, &["init", "--bare", "-q", bare.as_str()]);
    git(&base, &["init", "-q", "-b", "main", wt1.as_str()]);
    git(&wt1, &["config", "user.name", "Test"]);
    git(&wt1, &["config", "user.email", "test@example.com"]);
    git(&wt1, &["remote", "add", "origin", bare.as_str()]);
    write(&wt1, "README.md", "seed\n");
    git(&wt1, &["add", "README.md"]);
    git(&wt1, &["commit", "-q", "-m", "init"]);
    git(&wt1, &["push", "-q", "-u", "origin", "main"]);

    git(&base, &["clone", "-q", bare.as_str(), wt2.as_str()]);
    git(&wt2, &["config", "user.name", "Test"]);
    git(&wt2, &["config", "user.email", "test@example.com"]);

    let hint = KeyHint {
        issued: 1_750_000_000,
        tree: None,
    };

    // Seed 80 attestations from wt1 and unpack bare.git so it has a dense loose
    // object store (> LOOSE_BUCKET_SPARSE_FANOUT_LIMIT fanout dirs).
    let r1 = open_repo(&wt1);
    let s1 = AttestStore::new(&r1);
    for i in 0..80 {
        let body = format!(r#"{{"phase":"seed","i":{i},"pad":"{}"}}"#, "s".repeat(96));
        s1.put_hinted(
            &format!("fanout/seed-{i:03}"),
            SIGNER,
            &hex64(10_000 + i),
            Some(&hint),
            body.as_bytes(),
        )
        .unwrap();
    }
    assert_eq!(s1.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    unpack_all_packs(bare.as_std_path());

    // Diverge bare.git via wt2 and unpack again so all remote objects are loose.
    let r2 = open_repo(&wt2);
    let s2 = AttestStore::new(&r2);
    assert!(s2.fetch(Some("origin")).unwrap().found);
    for i in 0..16 {
        let body = format!(r#"{{"phase":"rem","i":{i},"pad":"{}"}}"#, "r".repeat(96));
        s2.put_hinted(
            &format!("fanout/rem-{i:03}"),
            SIGNER,
            &hex64(20_000 + i),
            Some(&hint),
            body.as_bytes(),
        )
        .unwrap();
    }
    assert_eq!(s2.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    unpack_all_packs(bare.as_std_path());

    // Push 120 diverged local attestations from wt1 (mix of singleton buckets,
    // multi-probe buckets, and duplicate payload already loose on bare.git).
    for i in 0..120 {
        let body = if i == 0 {
            format!(r#"{{"phase":"rem","i":0,"pad":"{}"}}"#, "r".repeat(96))
        } else {
            format!(r#"{{"phase":"loc","i":{i},"pad":"{}"}}"#, "l".repeat(96))
        };
        s1.put_hinted(
            &format!("fanout/loc-{i:03}"),
            SIGNER,
            &hex64(30_000 + i),
            Some(&hint),
            body.as_bytes(),
        )
        .unwrap();
    }
    assert_eq!(s1.push(Some("origin")).unwrap().status, PushStatus::Pushed);

    // Fresh clone + fetch must recover all 80 + 16 + 120 = 216 attestations.
    let wt3 = base.join("wt3");
    git(&base, &["clone", "-q", bare.as_str(), wt3.as_str()]);
    let r3 = open_repo(&wt3);
    let s3 = AttestStore::new(&r3);
    assert!(s3.fetch(Some("origin")).unwrap().found);
    assert_eq!(s3.list(None).unwrap().len(), 216);

    assert_db_clean(&wt1);
    assert_db_clean(&wt2);
    assert_db_clean(&wt3);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn scan_tracked_dir_slice_getdents64_parity_symlinks_hidden_nested_and_missing() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "user.email", "test@example.com"]);

    write(&root, ".gitignore", "*.ignored\n.ignored-hidden\n");
    write(&root, ".gitattributes", "# comment-only attributes\n\n");
    write(&root, ".hidden-tracked", "h1\n");
    write(&root, "a/b/c/deep.txt", "deep\n");
    write(&root, "a/.hidden-nested", "hn\n");
    write(&root, "target.txt", "target\n");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("target.txt", root.join("link-to-file")).unwrap();
        std::os::unix::fs::symlink("a/b", root.join("link-to-dir")).unwrap();
    }
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "initial"]);

    let repo = open_repo(&root);
    let assert_matches_git = |label: &str| {
        let porcelain = git(&root, &["status", "--porcelain"]);
        let expected_dirty = !porcelain.trim().is_empty();
        assert_eq!(
            repo.is_dirty().unwrap(),
            expected_dirty,
            "is_dirty mismatch vs `git status --porcelain` at step `{label}` (porcelain={porcelain:?})"
        );
    };

    // 1) Clean repo with nested dirs, hidden files, symlinks to file & dir, comment-only .gitattributes.
    assert_matches_git("clean-initial");
    assert!(!repo.is_dirty().unwrap());

    // 2) Ignored files (including ignored hidden file) stay clean.
    write(&root, "temp.ignored", "ign\n");
    write(&root, ".ignored-hidden", "ign\n");
    assert_matches_git("ignored-only");
    assert!(!repo.is_dirty().unwrap());

    // 3) Untracked hidden file makes repo dirty; removing restores clean.
    write(&root, ".untracked-hidden", "u\n");
    assert_matches_git("untracked-hidden");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(root.join(".untracked-hidden")).unwrap();
    assert_matches_git("untracked-hidden-removed");

    // 4) Untracked nested directory makes repo dirty; removing restores clean.
    write(&root, "a/b/new-untracked-dir/x.txt", "x\n");
    assert_matches_git("untracked-nested-dir");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_dir_all(root.join("a/b/new-untracked-dir")).unwrap();
    assert_matches_git("untracked-nested-dir-removed");

    // 5) Untracked symlink to existing tracked directory (DT_LNK, NOT DT_DIR) -> dirty.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("a/b", root.join("untracked-dir-link")).unwrap();
        assert_matches_git("untracked-dir-symlink");
        assert!(repo.is_dirty().unwrap());
        std::fs::remove_file(root.join("untracked-dir-link")).unwrap();
        assert_matches_git("untracked-dir-symlink-removed");
    }

    // 6) Deleting a tracked nested directory makes repo dirty; restoring makes it clean.
    std::fs::remove_dir_all(root.join("a/b/c")).unwrap();
    assert_matches_git("deleted-tracked-dir");
    assert!(repo.is_dirty().unwrap());
    git(&root, &["checkout", "--", "a/b/c/deep.txt"]);
    assert_matches_git("restored-tracked-dir");

    // 7) Non-comment .gitattributes falls back cleanly and still matches git.
    write(&root, "a/.gitattributes", "*.txt text\n");
    assert_matches_git("non-comment-gitattributes");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(root.join("a/.gitattributes")).unwrap();
    assert_matches_git("final-clean");
    assert!(!repo.is_dirty().unwrap());
}

#[test]
fn remote_first_ref_resolution_exact_git_precedence_and_shadowing() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let root = base.join("wt");

    git(&base, &["init", "--bare", "-q", bare.as_str()]);
    git(&base, &["init", "-q", "-b", "main", root.as_str()]);
    git(&root, &["config", "user.name", "Test"]);
    git(&root, &["config", "user.email", "test@example.com"]);
    git(&root, &["remote", "add", "origin", bare.as_str()]);
    git(&root, &["remote", "add", "upstream", bare.as_str()]);

    write(&root, "f.txt", "c1\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["push", "-q", "-u", "origin", "main"]);

    write(&root, "f.txt", "c2\n");
    git(&root, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);

    write(&root, "f.txt", "c3\n");
    git(&root, &["commit", "-q", "-am", "c3"]);
    let c3 = git(&root, &["rev-parse", "HEAD"]);

    write(&root, "f.txt", "c4\n");
    git(&root, &["commit", "-q", "-am", "c4"]);
    let c4 = git(&root, &["rev-parse", "HEAD"]);

    git(&root, &["update-ref", "refs/remotes/origin/main", &c1]);
    git(
        &root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    git(&root, &["update-ref", "refs/remotes/upstream/main", &c1]);

    // Settle `.git` mtime/ctime so `discover`'s single-pass scan seeds caches.
    std::thread::sleep(std::time::Duration::from_millis(30));

    let repo = open_repo(&root);
    let assert_ref_matches_git = |rev: &str, expected: &str| {
        let via_git = git(&root, &["rev-parse", "--verify", rev]);
        assert_eq!(via_git, expected, "git rev-parse sanity for {rev}");
        assert_eq!(
            repo.resolve(rev).unwrap(),
            via_git,
            "repo.resolve({rev}) must match git precedence"
        );
    };

    // Baseline remote-first resolution (no shadowing local refs).
    assert_ref_matches_git("origin/main", &c1);
    assert_ref_matches_git("origin/HEAD", &c1);
    assert_ref_matches_git("upstream/main", &c1);

    // 1) Local branch `refs/heads/origin/main` shadows `refs/remotes/origin/main`.
    git(&root, &["update-ref", "refs/heads/origin/main", &c2]);
    assert_ref_matches_git("origin/main", &c2);

    // 2) Tag `refs/tags/origin/main` shadows `refs/heads/origin/main`.
    git(&root, &["update-ref", "refs/tags/origin/main", &c3]);
    assert_ref_matches_git("origin/main", &c3);

    // 3) Direct `refs/origin/main` shadows `refs/tags/origin/main`.
    git(&root, &["update-ref", "refs/origin/main", &c4]);
    assert_ref_matches_git("origin/main", &c4);

    // 4) Local branch `refs/heads/origin/HEAD` shadows `refs/remotes/origin/HEAD` symref.
    git(&root, &["update-ref", "refs/heads/origin/HEAD", &c2]);
    assert_ref_matches_git("origin/HEAD", &c2);
    git(&root, &["update-ref", "-d", "refs/heads/origin/HEAD"]);
    assert_ref_matches_git("origin/HEAD", &c1);

    // 5) Pack all refs and peel shadows in reverse order — exact precedence must hold
    //    for both packed and mixed loose+packed refs.
    git(&root, &["pack-refs", "--all"]);
    assert_ref_matches_git("origin/main", &c4);

    git(&root, &["update-ref", "-d", "refs/origin/main"]);
    assert_ref_matches_git("origin/main", &c3);

    git(&root, &["update-ref", "-d", "refs/tags/origin/main"]);
    assert_ref_matches_git("origin/main", &c2);

    // Re-create loose `refs/remotes/origin/main` while `refs/heads/origin/main` is packed:
    // packed higher-precedence `refs/heads/origin/main` must still beat loose remote ref!
    git(&root, &["update-ref", "refs/remotes/origin/main", &c1]);
    assert_ref_matches_git("origin/main", &c2);

    git(&root, &["update-ref", "-d", "refs/heads/origin/main"]);
    assert_ref_matches_git("origin/main", &c1);
}

#[test]
fn single_pass_discover_and_linked_worktree_head_config_memo_invalidation() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let main_wt = base.join("main-wt");
    let linked_wt = base.join("linked-wt");

    git(&base, &["init", "-q", "-b", "main", main_wt.as_str()]);
    git(&main_wt, &["config", "user.name", "Test"]);
    git(&main_wt, &["config", "user.email", "test@example.com"]);
    write(&main_wt, "a.txt", "v1\n");
    git(&main_wt, &["add", "a.txt"]);
    git(&main_wt, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&main_wt, &["rev-parse", "HEAD"]);

    git(
        &main_wt,
        &["worktree", "add", "-q", "-b", "side", linked_wt.as_str()],
    );
    write(&linked_wt, "a.txt", "v2\n");
    git(&linked_wt, &["commit", "-q", "-am", "c2"]);
    let c2 = git(&linked_wt, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);

    std::thread::sleep(std::time::Duration::from_millis(30));

    let r_main = open_repo(&main_wt);
    let r_linked = open_repo(&linked_wt);

    // Main and linked worktrees must never cross-contaminate HEAD memos.
    assert_eq!(r_main.head_commit().unwrap(), c1);
    assert_eq!(r_linked.head_commit().unwrap(), c2);
    assert_eq!(
        r_main.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(
        r_linked.current_branch().unwrap().as_deref(),
        Some("refs/heads/side")
    );

    // External HEAD switch on linked worktree invalidates immediately without
    // affecting main worktree.
    git(&linked_wt, &["checkout", "-q", "--detach", &c1]);
    assert_eq!(r_linked.head_commit().unwrap(), c1);
    assert_eq!(r_linked.current_branch().unwrap(), None);
    assert_eq!(r_main.head_commit().unwrap(), c1);
    assert_eq!(
        r_main.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );

    // External `.git/config` remote mutation + ref creation must be observed immediately.
    git(
        &main_wt,
        &["remote", "add", "mirror", "https://example.invalid/r.git"],
    );
    git(&main_wt, &["update-ref", "refs/remotes/mirror/dev", &c2]);
    assert_eq!(r_main.resolve("mirror/dev").unwrap(), c2);
    assert_eq!(
        AttestStore::new(&r_main)
            .remote_url("mirror")
            .unwrap()
            .as_deref(),
        Some("https://example.invalid/r.git")
    );
}

#[test]
fn remote_first_ref_subdir_absence_precedence_shadowed_packed_and_invalidation() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    git(
        &root,
        &["remote", "add", "origin", "https://example.invalid/o.git"],
    );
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
    assert_ne!(c1, c2);
    assert_ne!(c2, c3);

    git(&root, &["update-ref", "refs/remotes/origin/main", &c1]);
    std::thread::sleep(std::time::Duration::from_millis(30));

    let repo = open_repo(&root);

    // Outside `RepoScope`: exact `vci plan` `resolve_base` sequence populates
    // settled `refs/`, `refs/tags/`, `refs/heads/` caches on probe #1.
    for _ in 0..2 {
        assert!(repo.resolve("origin/HEAD").is_err());
        assert_eq!(repo.resolve("origin/main").unwrap(), c1);
    }

    // Exact git ref precedence + immediate invalidation on external ref mutations:
    // `refs/remotes/origin/main` < `refs/heads/origin/main` < `refs/tags/origin/main` < `refs/origin/main`.
    git(&root, &["update-ref", "refs/heads/origin/main", &c2]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c2);

    git(&root, &["update-ref", "refs/tags/origin/main", &c3]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c3);

    git(&root, &["update-ref", "refs/origin/main", &c1]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);

    // Pack all refs and delete shadowed refs in reverse order -> packed precedence holds.
    git(&root, &["pack-refs", "--all"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);

    git(&root, &["update-ref", "-d", "refs/origin/main"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c3);

    git(&root, &["update-ref", "-d", "refs/tags/origin/main"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c2);

    git(&root, &["update-ref", "-d", "refs/heads/origin/main"]);
    assert_eq!(repo.resolve("origin/main").unwrap(), c1);

    // Symlinked `refs/heads/origin` directory must never be falsely ruled out.
    #[cfg(unix)]
    {
        let sym_target = tmp.path().join("external-origin-refs");
        std::fs::create_dir_all(&sym_target).unwrap();
        std::fs::write(sym_target.join("main"), format!("{c3}\n")).unwrap();
        let heads_origin = root.join(".git/refs/heads/origin");
        std::os::unix::fs::symlink(&sym_target, &heads_origin).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert_eq!(repo.resolve("origin/main").unwrap(), c3);
        std::fs::remove_file(&heads_origin).unwrap();
        assert_eq!(repo.resolve("origin/main").unwrap(), c1);
    }
}

#[test]
fn cold_init_push_brand_new_ref_fast_path_race_df_and_reflog() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let remote = base.join("remote.git");
    let w1 = base.join("w1");
    let w2 = base.join("w2");
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&w1).unwrap();

    git(&remote, &["init", "--bare", "-q", "-b", "main"]);
    git(&w1, &["init", "-q", "-b", "main"]);
    write(&w1, "a.txt", "v1\n");
    git(&w1, &["add", "a.txt"]);
    git(&w1, &["commit", "-q", "-m", "c1"]);
    git(&w1, &["remote", "add", "origin", remote.as_str()]);
    git(&w1, &["push", "-q", "-u", "origin", "main"]);

    // Clone w2 before `refs/meta/main` exists on remote.
    let status = Command::new("git")
        .args(["clone", "-q", remote.as_str(), w2.as_str()])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success());
    git(&w2, &["config", "user.name", "Test"]);
    git(&w2, &["config", "user.email", "test@example.com"]);
    for d in [&w1, &w2] {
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

    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };
    let r1 = open_repo(&w1);
    let s1 = AttestStore::new(&r1);
    s1.put_hinted("unit-a", SIGNER, &hex64(1), Some(&hint), br#"{"k":"w1"}"#)
        .unwrap();

    // 1. Cold-init push creates brand-new `refs/meta/main` on bare remote via DotLockFile fast path.
    assert_eq!(s1.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_db_clean(&w1);
    git(&remote, &["fsck", "--full", "--no-dangling"]);
    let tree1 = git(&remote, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree1.len(), 40);

    // 2. Concurrent cold writer w2 (which never fetched `refs/meta/main`) pushes
    //    without overwriting w1's record; merge preserves both records.
    let r2 = open_repo(&w2);
    let s2 = AttestStore::new(&r2);
    s2.put_hinted("unit-b", SIGNER, &hex64(2), Some(&hint), br#"{"k":"w2"}"#)
        .unwrap();
    assert_eq!(s2.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert_db_clean(&w2);
    git(&remote, &["fsck", "--full", "--no-dangling"]);

    // Verify both records exist after w1 fetches.
    assert!(s1.fetch(Some("origin")).unwrap().found);
    assert_eq!(s1.list(Some("unit-a")).unwrap().len(), 1);
    assert_eq!(s1.list(Some("unit-b")).unwrap().len(), 1);

    // 3. Remote with `core.logAllRefUpdates = always` must fall back cleanly and write reflog.
    let remote_log = base.join("remote-log.git");
    std::fs::create_dir_all(&remote_log).unwrap();
    git(&remote_log, &["init", "--bare", "-q", "-b", "main"]);
    git(&remote_log, &["config", "core.logAllRefUpdates", "always"]);
    git(&w1, &["remote", "set-url", "origin", remote_log.as_str()]);
    assert_eq!(s1.push(Some("origin")).unwrap().status, PushStatus::Pushed);
    assert!(
        remote_log.join("logs/refs/meta/main").is_file(),
        "expected reflog entry when core.logAllRefUpdates=always"
    );
    git(&remote_log, &["fsck", "--full", "--no-dangling"]);

    // 4. Remote with D/F conflict (`refs/meta/main/sub` in packed-refs) must fail closed.
    let remote_df = base.join("remote-df.git");
    std::fs::create_dir_all(&remote_df).unwrap();
    git(&remote_df, &["init", "--bare", "-q", "-b", "main"]);
    git(
        &w1,
        &["push", "-q", remote_df.as_str(), "HEAD:refs/meta/main/sub"],
    );
    git(&remote_df, &["pack-refs", "--all"]);
    git(&w1, &["remote", "set-url", "origin", remote_df.as_str()]);
    assert!(
        s1.push(Some("origin")).is_err(),
        "D/F conflict against packed refs/meta/main/sub must fail closed"
    );
}

#[test]
fn dirty_worktree_racy_blob_hash_single_read_and_symlink_fallback() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    std::fs::create_dir_all(root.join("files")).unwrap();
    let specs = [
        ("files/empty.bin", 0usize),
        ("files/small.bin", 17usize),
        ("files/below64k.bin", 65_535usize),
        ("files/exact64k.bin", 65_536usize),
        ("files/above64k.bin", 65_537usize),
    ];
    for &(rel, sz) in &specs {
        let bytes: Vec<u8> = (0..sz).map(|i| ((i * 13 + 3) & 0xff) as u8).collect();
        std::fs::write(root.join(rel), &bytes).unwrap();
    }
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "init"]);

    // Shift mtime forward without changing content so `is_dirty` hashes all 5 files
    // via `openat(worktree_root_fd, rel_path)` + single-read `sha1_blob_from_file`.
    let bump_mtimes = || {
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(30);
        for &(rel, _) in &specs {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(root.join(rel))
                .unwrap();
            f.set_modified(future).unwrap();
        }
    };
    bump_mtimes();

    let repo = open_repo(&root);
    assert!(
        !repo.is_dirty().unwrap(),
        "racy-mtime clean files must be clean"
    );

    // Same-size content mutation -> dirty.
    let mut modified: Vec<u8> = (0..65_535usize)
        .map(|i| ((i * 13 + 3) & 0xff) as u8)
        .collect();
    modified[100] ^= 0xff;
    std::fs::write(root.join("files/below64k.bin"), &modified).unwrap();
    assert!(repo.is_dirty().unwrap(), "same-size edit must be dirty");

    // Restore clean.
    git(&root, &["checkout", "-q", "--", "files/below64k.bin"]);
    bump_mtimes();
    assert!(!repo.is_dirty().unwrap());

    // Grown file -> dirty.
    std::fs::write(root.join("files/empty.bin"), b"x").unwrap();
    assert!(repo.is_dirty().unwrap(), "grown empty file must be dirty");
    std::fs::write(root.join("files/empty.bin"), b"").unwrap();
    bump_mtimes();
    assert!(!repo.is_dirty().unwrap());

    // Replaced with symlink -> dirty (fail closed).
    #[cfg(unix)]
    {
        std::fs::remove_file(root.join("files/small.bin")).unwrap();
        std::os::unix::fs::symlink(
            root.join("files/below64k.bin"),
            root.join("files/small.bin"),
        )
        .unwrap();
        assert!(
            repo.is_dirty().unwrap(),
            "symlink replacement must be dirty"
        );
    }
}

#[test]
fn concurrent_discover_canonicalize_dedup_and_linked_worktree() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let main_wt = base.join("main-wt");
    let linked_wt = base.join("linked-wt");
    std::fs::create_dir_all(&main_wt).unwrap();

    git(&main_wt, &["init", "-q", "-b", "main"]);
    git(
        &main_wt,
        &["remote", "add", "origin", "https://example.invalid/r.git"],
    );
    write(&main_wt, "a.txt", "v1\n");
    git(&main_wt, &["add", "a.txt"]);
    git(&main_wt, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&main_wt, &["rev-parse", "HEAD"]);
    git(&main_wt, &["update-ref", "refs/remotes/origin/main", &c1]);
    git(
        &main_wt,
        &["worktree", "add", "-q", "-b", "side", linked_wt.as_str()],
    );
    std::thread::sleep(std::time::Duration::from_millis(30));

    let canon_main = main_wt.canonicalize_utf8().unwrap();
    let canon_linked = linked_wt.canonicalize_utf8().unwrap();
    let expected_common = canon_main.join(".git");
    let expected_linked_gd = expected_common.join("worktrees/linked-wt");

    // Prime `LIVE_SHARED_REPOS` on the main thread, then hammer from 8 worker threads.
    let _ = open_repo(&canon_main);
    let _ = open_repo(&canon_linked);

    std::thread::scope(|s| {
        for _ in 0..8 {
            let cm = &canon_main;
            let cl = &canon_linked;
            let ec = &expected_common;
            let elg = &expected_linked_gd;
            let c1_ref = &c1;
            s.spawn(move || {
                for _ in 0..10 {
                    let rm = open_repo(cm);
                    assert_eq!(rm.git_dir().unwrap(), *ec);
                    assert_eq!(rm.common_git_dir().unwrap(), *ec);
                    assert_eq!(rm.linked_worktree_common_dir(), None);
                    assert_eq!(rm.resolve("origin/main").unwrap(), *c1_ref);
                    assert!(!rm.is_dirty().unwrap());

                    let rl = open_repo(cl);
                    assert_eq!(rl.git_dir().unwrap(), *elg);
                    assert_eq!(rl.common_git_dir().unwrap(), *ec);
                    assert_eq!(rl.linked_worktree_common_dir().as_ref(), Some(ec));
                    assert_eq!(rl.resolve("origin/main").unwrap(), *c1_ref);
                    assert!(!rl.is_dirty().unwrap());
                }
            });
        }
    });
}
