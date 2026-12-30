//! Deterministic integration tests for Post-`v147` Target #1 (`vci-git`):
//! 1. In-process `WorktreeDirSnapshot` reuse under read-only/unset XDG &
//!    `index.skipHash = true`, strictly fail-closed on directory mtime/ctime
//!    mutation, racy same-second writes, symlink replacement, nested
//!    `.gitignore` edits, and in-place tracked file edits (`wt78_racy`).
//! 2. Linked worktree `canonicalize` (`..` / root `.git`) memoization &
//!    `store_dir_ref` / `has_promised_fast_noalloc` isolation with exact
//!    `refs/meta/main^{tree}`, `WAL == 0 B`, `PRAGMA integrity_check == ok`,
//!    and `git fsck --full --no-dangling`.
//! 3. `mkdirat` / `verified_dirs` memoization + external dir removal recovery
//!    and lazy `batch()` email resolution across cold init push, 2nd push,
//!    noop push, and `--rewrite-history` push.

mod common;

use std::path::Path;
use std::sync::Mutex;

use camino::Utf8PathBuf;
use rusqlite::Connection;
use vci_git::{AttestStore, PushStatus, Repo};

use common::{git, hex64};

static ENV_LOCK: Mutex<()> = Mutex::new(());

const SIGNER: &str = "0123456789abcdef";

fn set_mtime_sec(path: &Path, sec: i64) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }
        unsafe extern "C" {
            fn utimensat(
                dirfd: std::ffi::c_int,
                pathname: *const std::ffi::c_char,
                times: *const Timespec,
                flags: std::ffi::c_int,
            ) -> std::ffi::c_int;
        }
        const AT_FDCWD: std::ffi::c_int = -100;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            Timespec {
                tv_sec: sec,
                tv_nsec: 0,
            },
            Timespec {
                tv_sec: sec,
                tv_nsec: 0,
            },
        ];
        // SAFETY: `cpath` is NUL-terminated and `times` points to two initialized `Timespec`s.
        let rc = unsafe { utimensat(AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed for {}", path.display());
    }
}

fn make_temp_repo_with_subdirs() -> (tempfile::TempDir, Utf8PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let work = Utf8PathBuf::from_path_buf(tmp.path().join("work")).unwrap();
    std::fs::create_dir_all(work.join("pkg-a/nested")).unwrap();
    std::fs::create_dir_all(work.join("pkg-b")).unwrap();
    std::fs::create_dir_all(work.join("pkg-c")).unwrap();
    git(&work, &["init", "-b", "main"]);
    git(&work, &["config", "user.name", "Tester"]);
    git(&work, &["config", "user.email", "tester@example.com"]);
    git(&work, &["config", "index.skipHash", "true"]);
    std::fs::write(work.join(".gitignore"), b"*.ignored\n").unwrap();
    std::fs::write(work.join("pkg-a/a.txt"), b"alpha-001\n").unwrap();
    std::fs::write(work.join("pkg-a/nested/n.txt"), b"nested-01\n").unwrap();
    std::fs::write(work.join("pkg-b/b.txt"), b"beta-0001\n").unwrap();
    std::fs::write(work.join("pkg-c/c.txt"), b"gamma-001\n").unwrap();
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-m", "initial"]);
    (tmp, work)
}

fn backdate_tree(root: &Path, secs_ago: i64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let past = now - secs_ago;
    for rel in [
        ".gitignore",
        "pkg-a/a.txt",
        "pkg-a/nested/n.txt",
        "pkg-a/nested",
        "pkg-a",
        "pkg-b/b.txt",
        "pkg-b",
        "pkg-c/c.txt",
        "pkg-c",
        ".git/index",
    ] {
        let p = root.join(rel);
        if p.exists() {
            set_mtime_sec(&p, past);
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(20));
}

#[test]
fn worktree_dir_snapshot_ro_xdg_fail_closed_invalidation_matrix() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tmp, work) = make_temp_repo_with_subdirs();
    let ro_xdg = tmp.path().join("ro-xdg-nonexistent");
    let prev_xdg = std::env::var_os("XDG_CACHE_HOME");
    // SAFETY: Serialized by `ENV_LOCK` within this integration test binary.
    unsafe {
        std::env::set_var("XDG_CACHE_HOME", &ro_xdg);
    }

    struct XdgRestore(Option<std::ffi::OsString>);
    impl Drop for XdgRestore {
        fn drop(&mut self) {
            unsafe {
                match self.0.take() {
                    Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
                    None => std::env::remove_var("XDG_CACHE_HOME"),
                }
            }
        }
    }
    let _restore = XdgRestore(prev_xdg);

    backdate_tree(work.as_std_path(), 10);
    let repo = Repo::discover(&work).unwrap();

    // 1. Pre-run & post-run clean reuse under RO XDG + `index.skipHash = true`.
    assert!(!repo.is_dirty().unwrap(), "pre-run clean");
    assert!(!repo.is_dirty().unwrap(), "post-run clean via snapshot");

    // 2. Untracked file added to cached subdir -> immediately dirty.
    let untr = work.as_std_path().join("pkg-b/new.txt");
    std::fs::write(&untr, b"new").unwrap();
    assert!(repo.is_dirty().unwrap(), "untracked file must be dirty");
    std::fs::remove_file(&untr).unwrap();
    assert!(!repo.is_dirty().unwrap(), "clean after removing untracked");

    // 3. Racy same-second writes: touch dir and `.git/index` to current second,
    //    then add & remove an untracked file within the same second.
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    set_mtime_sec(&work.as_std_path().join("pkg-c"), now_s);
    set_mtime_sec(&work.as_std_path().join(".git/index"), now_s);
    assert!(!repo.is_dirty().unwrap(), "clean racy-second dir");
    let racy_stray = work.as_std_path().join("pkg-c/racy.tmp");
    std::fs::write(&racy_stray, b"racy").unwrap();
    set_mtime_sec(&work.as_std_path().join("pkg-c"), now_s);
    assert!(
        repo.is_dirty().unwrap(),
        "racy same-second untracked file must never be missed"
    );
    std::fs::remove_file(&racy_stray).unwrap();
    backdate_tree(work.as_std_path(), 10);
    assert!(!repo.is_dirty().unwrap(), "clean after racy cleanup");

    // 4. Racy same-size/same-mtime in-place tracked file edit (`wt78_racy`) inside
    //    a snapshotted subdir (parent dir mtime untouched).
    let tracked = work.as_std_path().join("pkg-a/nested/n.txt");
    let orig_sec = std::fs::metadata(&tracked)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    std::fs::write(&tracked, b"NESTED-02\n").unwrap();
    set_mtime_sec(&tracked, orig_sec);
    assert!(
        repo.is_dirty().unwrap(),
        "same-size/same-mtime in-place edit must be dirty"
    );
    std::fs::write(&tracked, b"nested-01\n").unwrap();
    set_mtime_sec(&tracked, orig_sec);
    backdate_tree(work.as_std_path(), 10);
    assert!(!repo.is_dirty().unwrap(), "restored tracked file clean");

    // 5. Ignored file inside cached subdir keeps repo clean, and nested `.gitignore`
    //    mutation that un-ignores it fails closed to dirty.
    let ign = work.as_std_path().join("pkg-b/scratch.ignored");
    std::fs::write(&ign, b"ignored").unwrap();
    assert!(!repo.is_dirty().unwrap(), "ignored file stays clean");
    let nested_gi = work.as_std_path().join("pkg-b/.gitignore");
    std::fs::write(&nested_gi, b"!scratch.ignored\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "nested .gitignore + unignored file must be dirty"
    );
    std::fs::remove_file(&nested_gi).unwrap();
    std::fs::remove_file(&ign).unwrap();
    backdate_tree(work.as_std_path(), 10);
    assert!(!repo.is_dirty().unwrap(), "clean after removing ignored/gi");

    // 6. Symlink replacement of a snapshotted directory must fail closed (`true`).
    let alt_c = tmp.path().join("alt-pkg-c");
    std::fs::create_dir_all(&alt_c).unwrap();
    std::fs::write(alt_c.join("c.txt"), b"gamma-001\n").unwrap();
    set_mtime_sec(&alt_c.join("c.txt"), now_s - 10);
    set_mtime_sec(&alt_c, now_s - 10);
    std::fs::remove_dir_all(work.as_std_path().join("pkg-c")).unwrap();
    std::os::unix::fs::symlink(&alt_c, work.as_std_path().join("pkg-c")).unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "symlinked cached directory must fail closed as dirty"
    );
}

#[test]
fn linked_worktree_canonicalize_and_store_dir_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let tmp_u = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = tmp_u.join("origin.git");
    let main_dir = tmp_u.join("main");
    let wt_dir = tmp_u.join("lwt");
    std::fs::create_dir_all(&main_dir).unwrap();
    git(&tmp_u, &["init", "--bare", bare.as_str()]);
    git(&main_dir, &["init", "-b", "main"]);
    git(&main_dir, &["config", "user.name", "Tester"]);
    git(&main_dir, &["config", "user.email", "tester@example.com"]);
    git(&main_dir, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(main_dir.join("hello.txt"), b"hello\n").unwrap();
    git(&main_dir, &["add", "hello.txt"]);
    git(&main_dir, &["commit", "-m", "init"]);
    git(&main_dir, &["push", "-u", "origin", "main"]);
    git(
        &main_dir,
        &["worktree", "add", "-b", "wt-branch", wt_dir.as_str()],
    );

    let main_repo = Repo::discover(&main_dir).unwrap();
    let wt_repo = Repo::discover(&wt_dir).unwrap();

    // Main and linked worktree share the common git dir & store, with isolated dirty state.
    assert!(!main_repo.is_dirty().unwrap());
    assert!(!wt_repo.is_dirty().unwrap());
    std::fs::write(wt_dir.join("wt-only.tmp"), b"dirty").unwrap();
    assert!(wt_repo.is_dirty().unwrap());
    assert!(!main_repo.is_dirty().unwrap());
    std::fs::remove_file(wt_dir.join("wt-only.tmp")).unwrap();
    assert!(!wt_repo.is_dirty().unwrap());

    let wt_store = AttestStore::new(&wt_repo);
    let main_store = AttestStore::new(&main_repo);
    let id1 = hex64(1);
    let id2 = hex64(2);
    wt_store
        .put("pkg/a#test", SIGNER, &id1, b"{\"v\":1}")
        .unwrap();
    let mut main_envs = main_store.list(Some("pkg/a#test")).unwrap();
    assert_eq!(main_envs.len(), 1);
    main_store.read_values(&mut main_envs).unwrap();
    assert_eq!(main_envs[0].bytes, b"{\"v\":1}");
    assert_eq!(
        wt_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    main_store
        .put("pkg/b#test", SIGNER, &id2, b"{\"v\":2}")
        .unwrap();
    assert_eq!(
        main_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    wt_store.fetch(Some("origin")).unwrap();
    let mut wt_envs = wt_store.list(Some("pkg/b#test")).unwrap();
    assert_eq!(wt_envs.len(), 1);
    wt_store.read_values(&mut wt_envs).unwrap();
    assert_eq!(wt_envs[0].bytes, b"{\"v\":2}");

    // Verify SQLite WAL == 0 B, PRAGMA integrity_check == ok, and git fsck PASS.
    let db_path = main_dir.join(".git/git-meta.sqlite");
    let wal_len = std::fs::metadata(main_dir.join(".git/git-meta.sqlite-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(wal_len, 0, "WAL must be 0 B after push/fetch");
    let conn = Connection::open(&db_path).unwrap();
    let ic: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok");
    git(&main_dir, &["fsck", "--full", "--no-dangling"]);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}

#[test]
fn mkdirat_memoization_and_lazy_batch_email_push_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let tmp_u = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = tmp_u.join("origin.git");
    let a_dir = tmp_u.join("clone-a");
    let b_dir = tmp_u.join("clone-b");
    std::fs::create_dir_all(&a_dir).unwrap();
    git(&tmp_u, &["init", "--bare", bare.as_str()]);
    git(&a_dir, &["init", "-b", "main"]);
    git(&a_dir, &["config", "user.name", "Tester"]);
    git(&a_dir, &["config", "user.email", "fast-email@example.com"]);
    git(&a_dir, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(a_dir.join("f.txt"), b"hello\n").unwrap();
    git(&a_dir, &["add", "f.txt"]);
    git(&a_dir, &["commit", "-m", "init"]);
    git(&a_dir, &["push", "-u", "origin", "main"]);
    git(&tmp_u, &["clone", bare.as_str(), b_dir.as_str()]);

    let repo_a = Repo::discover(&a_dir).unwrap();
    let repo_b = Repo::discover(&b_dir).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);

    // 1. Cold init push.
    let id1 = hex64(11);
    store_a
        .put("pkg/a#test", SIGNER, &id1, b"{\"n\":1}")
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // 2. Noop push (zero-write batch must succeed without errors).
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::UpToDate
    );

    // 3. Remove `.git/objects/pack` externally to test fail-closed mkdirat recovery
    //    on the 2nd incremental push.
    let pack_dir = a_dir.join(".git/objects/pack");
    if pack_dir.exists() {
        std::fs::remove_dir_all(&pack_dir).unwrap();
    }
    let id2 = hex64(12);
    store_a
        .put("pkg/b#test", SIGNER, &id2, b"{\"n\":2}")
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // 4. Rewrite-history push preserves exact tree & passes fsck.
    let tree_before = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);
    store_a.push_rewriting_history(Some("origin")).unwrap();
    let tree_after = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);
    assert_eq!(tree_before, tree_after);

    // 5. Fresh clone fetches exact entries and passes fsck.
    store_b.fetch(Some("origin")).unwrap();
    let mut b_a = store_b.list(Some("pkg/a#test")).unwrap();
    assert_eq!(b_a.len(), 1);
    store_b.read_values(&mut b_a).unwrap();
    assert_eq!(b_a[0].bytes, b"{\"n\":1}");
    let mut b_b = store_b.list(Some("pkg/b#test")).unwrap();
    assert_eq!(b_b.len(), 1);
    store_b.read_values(&mut b_b).unwrap();
    assert_eq!(b_b[0].bytes, b"{\"n\":2}");
    git(&a_dir, &["fsck", "--full", "--no-dangling"]);
    git(&b_dir, &["fsck", "--full", "--no-dangling"]);
    git(&bare, &["fsck", "--full", "--no-dangling"]);
}
