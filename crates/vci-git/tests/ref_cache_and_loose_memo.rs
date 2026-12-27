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
