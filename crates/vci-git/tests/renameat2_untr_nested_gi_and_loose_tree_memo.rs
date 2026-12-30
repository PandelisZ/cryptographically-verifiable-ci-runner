mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use common::{git, git_raw, init_repo, world, write};
use vci_git::{AttestStore, PushStatus, Repo};

const S1: &str = "0123456789abcdef";
const S2: &str = "fedcba9876543210";

fn hex64(n: u32) -> String {
    format!("{n:064x}")
}

fn dsse_env(tag: &str, manifest_ref: &str) -> Vec<u8> {
    let st = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [],
        "predicateType": "https://vci.dev/attestation/v1",
        "predicate": { "manifestRef": manifest_ref, "tag": tag },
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

/// End-to-end verification of `UNTR` nested-`.gitignore` pruning vs dirty/racy
/// invalidation: clean repos with nested `.gitignore` files report clean, while
/// every dirty/racy mutation (same-mtime tracked edit, same-mtime nested
/// `.gitignore` edit, untracked file under nested `.gitignore`, symlinked
/// `.gitignore`, and newly-created untracked `.gitignore` in a parent directory)
/// is caught with ZERO false-clean results.
#[test]
fn untr_nested_gitignore_soundness_zero_false_clean() {
    let (_tmp, root) = init_repo();
    write(&root, ".gitignore", "*.log\n");
    write(&root, "nested/.gitignore", "*.tmp\n");
    write(&root, "nested/deep/tracked.txt", "alpha123\n");
    write(&root, "plain/deep/tracked.txt", "beta4567\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "add nested gitignore"]);
    git(&root, &["update-index", "--untracked-cache"]);
    git(&root, &["status", "--porcelain"]);

    // Wait past the 1-second racy-git boundary so UNTR stamps are non-racy.
    std::thread::sleep(Duration::from_millis(1100));

    let repo = Repo::discover(&root).unwrap();
    assert!(!repo.is_dirty().unwrap(), "clean repo must report clean");

    // 1. Racy same-size, same-mtime edit to tracked file under nested `.gitignore`.
    let idx_path = root.join(".git/index");
    let idx_mtime = std::fs::symlink_metadata(idx_path.as_std_path())
        .unwrap()
        .modified()
        .unwrap();
    let tracked = root.join("nested/deep/tracked.txt");
    let orig_tracked = std::fs::read(tracked.as_std_path()).unwrap();
    std::fs::write(tracked.as_std_path(), b"ALPHA123\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(tracked.as_std_path())
        .unwrap()
        .set_modified(idx_mtime)
        .unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "racy tracked edit under nested .gitignore must report dirty"
    );
    std::fs::write(tracked.as_std_path(), &orig_tracked).unwrap();
    let old_time = idx_mtime
        .checked_sub(Duration::from_secs(2))
        .unwrap_or(UNIX_EPOCH);
    std::fs::File::options()
        .write(true)
        .open(tracked.as_std_path())
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    assert!(!repo.is_dirty().unwrap(), "restored file must be clean");

    // 2. Racy same-size, same-mtime edit to nested `.gitignore` itself.
    let nested_gi = root.join("nested/.gitignore");
    let orig_gi = std::fs::read(nested_gi.as_std_path()).unwrap();
    std::fs::write(nested_gi.as_std_path(), b"*.zzz\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(nested_gi.as_std_path())
        .unwrap()
        .set_modified(idx_mtime)
        .unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "racy edit to nested .gitignore must report dirty"
    );
    std::fs::write(nested_gi.as_std_path(), &orig_gi).unwrap();
    std::fs::File::options()
        .write(true)
        .open(nested_gi.as_std_path())
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "restored .gitignore must be clean"
    );

    // 3. Untracked non-ignored file inside nested `.gitignore` subtree.
    let untracked = root.join("nested/deep/untracked_probe.txt");
    std::fs::write(untracked.as_std_path(), b"new\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "untracked file under nested .gitignore must report dirty"
    );
    std::fs::remove_file(untracked.as_std_path()).unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "after removing untracked must be clean"
    );

    // 4. Ignored file inside nested `.gitignore` subtree stays clean.
    let ignored = root.join("nested/deep/scratch.tmp");
    std::fs::write(ignored.as_std_path(), b"ignored\n").unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "gitignored file under nested .gitignore must remain clean"
    );
    std::fs::remove_file(ignored.as_std_path()).unwrap();

    // 5. Brand-new untracked `.gitignore` in parent directory with clean UNTR child.
    let new_gi = root.join("plain/.gitignore");
    std::fs::write(new_gi.as_std_path(), b"*.bak\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "newly created untracked .gitignore in parent dir must report dirty"
    );
    std::fs::remove_file(new_gi.as_std_path()).unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "after removing new .gitignore must be clean"
    );

    // 6. Symlink replacing nested `.gitignore` must report dirty (fail closed).
    #[cfg(unix)]
    {
        std::fs::remove_file(nested_gi.as_std_path()).unwrap();
        std::os::unix::fs::symlink(
            root.join(".gitignore").as_std_path(),
            nested_gi.as_std_path(),
        )
        .unwrap();
        assert!(
            repo.is_dirty().unwrap(),
            "symlink replacing nested .gitignore must report dirty"
        );
        std::fs::remove_file(nested_gi.as_std_path()).unwrap();
        std::fs::write(nested_gi.as_std_path(), &orig_gi).unwrap();
        std::fs::File::options()
            .write(true)
            .open(nested_gi.as_std_path())
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3))
            .unwrap();
        assert!(!repo.is_dirty().unwrap());
    }
}

/// End-to-end verification of `renameat2(RENAME_NOREPLACE)` loose-object publish
/// (including `EEXIST` collision on already-present remote objects) and
/// `RepoScope` loose-tree memoization across BOTH cold loose-ref and
/// incremental packed-ref diverged pushes, checking exact `refs/meta/main^{tree}`
/// parity, `WAL == 0 B`, `PRAGMA integrity_check == ok`,
/// `git fsck --full --no-dangling`, and zero leftover temp files.
#[test]
fn diverged_push_loose_tree_memo_and_renameat2_collision_parity() {
    let m0 = hex64(1);
    for pack_refs in [false, true] {
        let w = world(2);
        let c0 = &w.clones[0];
        let c1 = &w.clones[1];

        let r0 = Repo::discover(c0).unwrap();
        let r1 = Repo::discover(c1).unwrap();
        let s0 = AttestStore::new(&r0);
        let s1 = AttestStore::new(&r1);

        // Seed 30 shared attestations (creating 30 subtrees) from c0 and push.
        for i in 1u32..=30 {
            s0.put(
                &format!("src/shared_{i:02}.rs"),
                S1,
                &hex64(100 + i),
                &dsse_env(&format!("shared-{i}"), &m0),
            )
            .unwrap();
        }
        assert!(matches!(s0.push(None).unwrap().status, PushStatus::Pushed));
        s1.fetch(None).unwrap();

        // Diverge: c0 adds 12 attestations and pushes; c1 adds 12 distinct
        // attestations + re-puts 2 shared payloads (exercising EEXIST collision
        // path in `write_loose_object_at_dir_fd_linux`).
        for i in 1u32..=12 {
            s0.put(
                &format!("src/c0_{i:02}.rs"),
                S1,
                &hex64(1000 + i),
                &dsse_env(&format!("c0-{i}"), &m0),
            )
            .unwrap();
        }
        assert!(matches!(s0.push(None).unwrap().status, PushStatus::Pushed));

        for i in 1u32..=12 {
            s1.put(
                &format!("src/c1_{i:02}.rs"),
                S2,
                &hex64(2000 + i),
                &dsse_env(&format!("c1-{i}"), &m0),
            )
            .unwrap();
        }
        s1.put(
            "src/shared_01.rs",
            S1,
            &hex64(101),
            &dsse_env("shared-1", &m0),
        )
        .unwrap();
        s1.put(
            "src/shared_02.rs",
            S1,
            &hex64(102),
            &dsse_env("shared-2", &m0),
        )
        .unwrap();

        if pack_refs {
            git(&w.remote, &["pack-refs", "--all"]);
            git(c1, &["pack-refs", "--all"]);
        } else {
            // Drop remote-tracking meta ref to exercise ColdWalker local-first path.
            let _ = git_raw(c1, &["update-ref", "-d", "refs/meta/remotes/main"]);
        }

        assert!(matches!(s1.push(None).unwrap().status, PushStatus::Pushed));

        // Fetch back into c0 and verify all 54 entries match!
        s0.fetch(None).unwrap();
        let list0 = s0.list(None).unwrap();
        let list1 = s1.list(None).unwrap();
        assert_eq!(list0.len(), 54, "expected 30 + 12 + 12 attestations");
        assert_eq!(list0.len(), list1.len());

        // Exact 40-hex `refs/meta/main^{tree}` parity across remote, c0, and c1.
        let t_remote = git(&w.remote, &["rev-parse", "refs/meta/main^{tree}"]);
        let t_c0 = git(c0, &["rev-parse", "refs/meta/remotes/main^{tree}"]);
        let t_c1 = git(c1, &["rev-parse", "refs/meta/remotes/main^{tree}"]);
        assert_eq!(t_remote.len(), 40);
        assert_eq!(t_remote, t_c0, "c0 tree parity (pack_refs={pack_refs})");
        assert_eq!(t_remote, t_c1, "c1 tree parity (pack_refs={pack_refs})");

        // SQLite WAL == 0 B, PRAGMA integrity_check == ok, git fsck PASS, zero tmp files.
        for work in [c0, c1] {
            let db_path = work.join(".git/git-meta.sqlite");
            let wal_path = work.join(".git/git-meta.sqlite-wal");
            let wal_len = std::fs::metadata(wal_path.as_std_path()).map_or(0, |m| m.len());
            assert_eq!(wal_len, 0, "expected 0 B WAL in {work}, got {wal_len} B");
            let db = rusqlite::Connection::open_with_flags(
                db_path.as_std_path(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let ic: String = db
                .query_row("PRAGMA integrity_check", [], |r| r.get(0))
                .unwrap();
            assert_eq!(ic, "ok");
        }
        for dir in [&w.remote, c0, c1] {
            git(dir, &["fsck", "--full", "--no-dangling"]);
            let obj_dir = if dir.join("objects").is_dir() {
                dir.join("objects")
            } else {
                dir.join(".git/objects")
            };
            for ent in std::fs::read_dir(obj_dir.as_std_path()).unwrap() {
                let p = ent.unwrap().path();
                if p.is_dir() {
                    for sub in std::fs::read_dir(&p).unwrap() {
                        let name = sub.unwrap().file_name().to_string_lossy().into_owned();
                        assert!(
                            !name.starts_with(".vci-tmp-") && !name.starts_with("tmp_"),
                            "leftover temp file in {}: {name}",
                            p.display()
                        );
                    }
                }
            }
        }
    }
}
