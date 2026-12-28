//! Targeted soundness & regression tests for Post-`v131` Target #1 (`vci-git`):
//! 1. Parent-fd tracked-worktree traversal parity against stock `git status --porcelain`
//!    across nested trees, symlinks, symlink-replaced files/dirs, submodules/gitlinks,
//!    zero-byte files, executable mode flips, racy-git same-mtime/same-size edits,
//!    `ASSUME_VALID` index flags, and untracked `.gitattributes`.
//! 2. Unpacked diverged loose-object push/fetch parity (`FastObjectLookup` `Loaded`-bucket
//!    negative-skip + `RepoScope` loose-object LRU), bidirectional `4 KiB <-> 32 KiB`
//!    SQLite compatibility, `WAL == 0 B`, `PRAGMA integrity_check == ok`, and
//!    `git fsck --full --no-dangling`, plus linked worktree ref/commondir updates.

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

fn stock_git_is_dirty(dir: &Utf8Path) -> bool {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["status", "--porcelain"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("git status --porcelain");
    assert!(
        out.status.success(),
        "git status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    !out.stdout.is_empty()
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
        let tmp_pack = git_dir.join("tmp-unpack-t1.pack");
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

fn assert_db_and_fsck_clean(dir: &Utf8Path) {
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

    let out = Command::new("git")
        .current_dir(dir)
        .args(["fsck", "--full", "--no-dangling"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git fsck failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn parent_fd_worktree_dirty_matches_stock_git_across_edge_cases() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);

    // Build a multi-depth tracked tree (40 dirs, 80 files + zero-byte + symlink).
    for d in 0..40 {
        let rel_dir = format!("pkg/d{d:02}/sub");
        write(&root, &format!("{rel_dir}/a.txt"), &format!("a-{d}\n"));
        write(&root, &format!("{rel_dir}/b.txt"), &format!("b-{d}\n"));
    }
    write(&root, "zero.bin", "");
    #[cfg(unix)]
    std::os::unix::fs::symlink("pkg/d00/sub/a.txt", root.join("sym.txt")).unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "initial tree"]);

    // Wait >1s so index entries exit the racy-git same-second window.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    git(&root, &["update-index", "--refresh"]);

    let assert_parity = |label: &str| {
        let repo = Repo::discover(&root).unwrap();
        let got = repo.is_dirty().unwrap();
        let want = stock_git_is_dirty(&root);
        assert_eq!(got, want, "is_dirty mismatch on case: {label}");
    };

    // 1. Clean baseline
    assert_parity("clean baseline");

    // 2. Modify nested tracked file (different size)
    write(&root, "pkg/d17/sub/b.txt", "modified-size-change\n");
    assert_parity("modified nested file");
    git(&root, &["checkout", "--", "pkg/d17/sub/b.txt"]);
    assert_parity("restored nested file");

    // 3. Delete nested tracked file
    std::fs::remove_file(root.join("pkg/d29/sub/a.txt")).unwrap();
    assert_parity("deleted nested file");
    git(&root, &["checkout", "--", "pkg/d29/sub/a.txt"]);
    assert_parity("restored deleted file");

    // 4. Executable bit flip on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = root.join("pkg/d05/sub/a.txt");
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&p, perms).unwrap();
        assert_parity("exec bit added");
        git(&root, &["checkout", "--", "pkg/d05/sub/a.txt"]);
        assert_parity("exec bit restored");
    }

    // 5. Tracked symlink target mutated
    #[cfg(unix)]
    {
        std::fs::remove_file(root.join("sym.txt")).unwrap();
        std::os::unix::fs::symlink("zero.bin", root.join("sym.txt")).unwrap();
        assert_parity("symlink target changed");
        git(&root, &["checkout", "--", "sym.txt"]);
        assert_parity("symlink restored");
    }

    // 6. Regular file replaced by symlink
    #[cfg(unix)]
    {
        let p = root.join("pkg/d03/sub/a.txt");
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink("b.txt", &p).unwrap();
        assert_parity("file replaced by symlink");
        git(&root, &["checkout", "--", "pkg/d03/sub/a.txt"]);
        assert_parity("file restored from symlink");
    }

    // 7. Tracked directory replaced by symlink to directory with identical files
    #[cfg(unix)]
    {
        let alt = root.join(".alt_dir");
        std::fs::create_dir_all(alt.join("sub")).unwrap();
        std::fs::write(alt.join("sub/a.txt"), "a-08\n").unwrap();
        std::fs::write(alt.join("sub/b.txt"), "b-08\n").unwrap();
        std::fs::remove_dir_all(root.join("pkg/d08")).unwrap();
        std::os::unix::fs::symlink(&alt, root.join("pkg/d08")).unwrap();
        assert_parity("tracked dir replaced by symlink");
        std::fs::remove_file(root.join("pkg/d08")).unwrap();
        std::fs::remove_dir_all(&alt).unwrap();
        git(&root, &["checkout", "--", "pkg/d08"]);
        assert_parity("tracked dir restored");
    }

    // 8. Racy-git same-size, same-second edit right after index write
    write(&root, "pkg/d01/sub/a.txt", "racy!\n");
    git(&root, &["add", "pkg/d01/sub/a.txt"]);
    git(&root, &["commit", "-q", "-m", "racy baseline"]);
    write(&root, "pkg/d01/sub/a.txt", "RACY!\n");
    assert_parity("racy same-size same-second edit");
    git(&root, &["checkout", "--", "pkg/d01/sub/a.txt"]);
    assert_parity("racy edit restored");

    // 9. ASSUME_VALID index bit masks local edit
    git(
        &root,
        &["update-index", "--assume-unchanged", "pkg/d10/sub/a.txt"],
    );
    write(&root, "pkg/d10/sub/a.txt", "masked-by-assume-valid\n");
    assert_parity("assume-unchanged masks edit");
    git(
        &root,
        &["update-index", "--no-assume-unchanged", "pkg/d10/sub/a.txt"],
    );
    assert_parity("no-assume-unchanged exposes edit");
    git(&root, &["checkout", "--", "pkg/d10/sub/a.txt"]);
    assert_parity("assume-unchanged restored");

    // 10. Untracked .gitattributes triggers dirty + fallback path
    write(&root, "pkg/d12/.gitattributes", "*.txt text\n");
    assert_parity("untracked .gitattributes");
    std::fs::remove_file(root.join("pkg/d12/.gitattributes")).unwrap();
    assert_parity("removed untracked .gitattributes");

    // 11. Gitlink / submodule clean vs dirty
    let sub_src = TempDir::new().unwrap();
    let sub_root = utf8(&sub_src);
    git(&sub_root, &["init", "-q", "-b", "main"]);
    write(&sub_root, "s.txt", "sub\n");
    git(&sub_root, &["add", "s.txt"]);
    git(&sub_root, &["commit", "-q", "-m", "sub init"]);

    git(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "-q",
            "add",
            sub_root.as_str(),
            "vendor/sub",
        ],
    );
    git(&root, &["commit", "-q", "-m", "add submodule"]);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    git(&root, &["update-index", "--refresh"]);
    assert_parity("clean submodule");

    write(&root, "vendor/sub/s.txt", "dirty-sub\n");
    assert_parity("dirty submodule worktree");
}

#[test]
fn unpacked_diverged_push_fetch_linked_worktree_and_page_size_compat() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let bare = base.join("bare.git");
    let a = base.join("repo-a");
    let b = base.join("repo-b");
    let wt = base.join("repo-a-wt");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();

    git(&bare, &["init", "-q", "--bare", "-b", "main"]);
    for r in [&a, &b] {
        git(r, &["init", "-q", "-b", "main"]);
        git(r, &["remote", "add", "origin", bare.as_str()]);
    }
    write(&a, "f.txt", "init\n");
    git(&a, &["add", "f.txt"]);
    git(&a, &["commit", "-q", "-m", "init"]);
    git(&a, &["push", "-q", "origin", "main"]);
    git(&b, &["fetch", "-q", "origin", "main"]);
    git(&b, &["checkout", "-q", "-B", "main", "origin/main"]);

    // Seed base attestations from A and push to bare.
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: None,
    };
    let repo_a = Repo::discover(&a).unwrap();
    let repo_b = Repo::discover(&b).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    {
        let g = store_a.batch().unwrap();
        for i in 0..40 {
            let env = format!("{{\"i\":{i},\"side\":\"base\"}}");
            store_a
                .put_hinted(
                    &format!("pkg/base_{i:03}"),
                    SIGNER,
                    &hex64(1000 + i),
                    Some(&hint),
                    env.as_bytes(),
                )
                .unwrap();
        }
        let _ = g.finish().unwrap();
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Fetch on B, then write diverged sets on A and B.
    store_b.fetch(Some("origin")).unwrap();
    {
        let g = store_b.batch().unwrap();
        for i in 0..40 {
            let env = format!("{{\"i\":{i},\"side\":\"b\"}}");
            store_b
                .put_hinted(
                    &format!("pkg/b_{i:03}"),
                    SIGNER,
                    &hex64(2000 + i),
                    Some(&hint),
                    env.as_bytes(),
                )
                .unwrap();
        }
        let _ = g.finish().unwrap();
    }
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    {
        let g = store_a.batch().unwrap();
        for i in 0..40 {
            let env = format!("{{\"i\":{i},\"side\":\"a\"}}");
            store_a
                .put_hinted(
                    &format!("pkg/a_{i:03}"),
                    SIGNER,
                    &hex64(3000 + i),
                    Some(&hint),
                    env.as_bytes(),
                )
                .unwrap();
        }
        let _ = g.finish().unwrap();
    }

    // Unpack ALL packs on both bare and A so every object read goes through loose objects.
    unpack_all_packs(bare.as_std_path());
    unpack_all_packs(a.join(".git").as_std_path());

    // Diverged unpacked push from A must merge cleanly and match B after fetch.
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    store_b.fetch(Some("origin")).unwrap();

    let tree_bare = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);
    let tree_a = git(&a, &["rev-parse", "refs/meta/local/main^{tree}"]);
    let tree_b = git(&b, &["rev-parse", "refs/meta/local/main^{tree}"]);
    assert_eq!(tree_a, tree_bare);
    assert_eq!(tree_b, tree_bare);
    assert_db_and_fsck_clean(&a);
    assert_db_and_fsck_clean(&b);

    // Bidirectional 4 KiB <-> 32 KiB SQLite page_size compatibility.
    let db_b = b.join(".git/git-meta.sqlite");
    {
        let con = rusqlite::Connection::open(&db_b).unwrap();
        con.execute_batch("PRAGMA page_size = 4096; VACUUM;")
            .unwrap();
        let ps: i64 = con.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        assert_eq!(ps, 4096);
    }
    let repo_b2 = Repo::discover(&b).unwrap();
    let store_b2 = AttestStore::new(&repo_b2);
    store_b2
        .put_hinted(
            "pkg/compat_4k",
            SIGNER,
            &hex64(9999),
            Some(&hint),
            b"{\"compat\":4096}",
        )
        .unwrap();
    assert_eq!(
        store_b2.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    store_a.fetch(Some("origin")).unwrap();
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        git(&a, &["rev-parse", "refs/meta/local/main^{tree}"])
    );

    // Linked worktree: verify discover/resolve/is_dirty work cleanly and observe ref updates.
    git(
        &a,
        &["worktree", "add", "-q", "-b", "wt-branch", wt.as_str()],
    );
    let wt_repo = Repo::discover(&wt).unwrap();
    assert!(!wt_repo.is_dirty().unwrap());
    let head_before = wt_repo.head_commit().unwrap();
    write(&wt, "wt.txt", "linked\n");
    assert!(wt_repo.is_dirty().unwrap());
    git(&wt, &["add", "wt.txt"]);
    git(&wt, &["commit", "-q", "-m", "wt commit"]);
    let head_after = wt_repo.head_commit().unwrap();
    assert_ne!(head_before, head_after);
    assert!(!wt_repo.is_dirty().unwrap());
}
