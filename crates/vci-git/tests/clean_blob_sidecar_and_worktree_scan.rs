//! Deterministic, zero-sleep integration tests for Post-`v140` Target #1 (`vci-git`):
//! 1. Read-only XDG clean-blob sidecar for copied / stat-mismatched `.git/index`:
//!    - Never mutates `.git/index`.
//!    - Eliminates repeated blob re-hashing on copied clean repos.
//!    - 100% detects dirty edits (including same-size & backdated-mtime edits),
//!      same-second/racy edits, `chmod` mode flips, size changes, inode swaps,
//!      symlink replacements, `.git/index` updates (`index_sha1` invalidation),
//!      and untracked files added inside sidecar-pruned leaf & interior dirs.
//!    - Fails closed on corrupt/truncated/symlinked sidecars and fails open on
//!      read-only XDG cache directories.
//! 2. Strict racy-git boundaries: files with `mtime >= index_mtime` or within
//!    1s of `now` are never recorded or trusted.
//! 3. Linked-worktree pure-tracked directory pruning without `UNTR` (leaf &
//!    interior prefix-forwarding) with immediate untracked/symlink detection.
//! 4. Submodule dirtiness detection under a warm parent sidecar.

mod common;

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use camino::{Utf8Path, Utf8PathBuf};
use vci_git::Repo;

use common::git;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn utf8(p: &Path) -> Utf8PathBuf {
    Utf8PathBuf::from_path_buf(p.to_path_buf()).expect("utf8 path")
}

fn git_is_dirty(dir: &Utf8Path) -> bool {
    let out = git(
        dir,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=normal",
            "--ignore-submodules=none",
        ],
    );
    !out.is_empty()
}

fn assert_dirty_parity(repo: &Repo, label: &str) {
    let expected = git_is_dirty(repo.root());
    let actual = repo.is_dirty().expect("is_dirty");
    assert_eq!(actual, expected, "is_dirty mismatch for case: {label}");
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix epoch")
        .as_secs() as i64
}

fn set_mtime_sec(path: &Path, epoch_secs: i64) {
    let st = Command::new("touch")
        .args(["-h", "-d", &format!("@{epoch_secs}")])
        .arg(path)
        .status()
        .expect("run touch");
    assert!(st.success(), "touch failed for {}", path.display());
}

fn init_repo(dir: &Utf8Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.name", "vci-test"]);
    git(dir, &["config", "user.email", "vci-test@example.invalid"]);
}

struct XdgCacheGuard {
    prev: Option<std::ffi::OsString>,
}

impl XdgCacheGuard {
    fn set(path: &Path) -> Self {
        let prev = std::env::var_os("XDG_CACHE_HOME");
        // SAFETY: callers hold `ENV_LOCK` for the entire lifetime of this guard.
        unsafe { std::env::set_var("XDG_CACHE_HOME", path) };
        Self { prev }
    }
}

impl Drop for XdgCacheGuard {
    fn drop(&mut self) {
        // SAFETY: callers hold `ENV_LOCK` for the entire lifetime of this guard.
        unsafe {
            match self.prev.as_deref() {
                Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
                None => std::env::remove_var("XDG_CACHE_HOME"),
            }
        }
    }
}

fn list_sidecars(xdg_root: &Path) -> Vec<PathBuf> {
    let dir = xdg_root.join("vci").join("clean-blob-v1");
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "bin"))
        .collect();
    out.sort();
    out
}

fn wait_one_coarse_tick() {
    #[cfg(target_os = "linux")]
    {
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }
        const CLOCK_REALTIME_COARSE: std::ffi::c_int = 5;
        unsafe extern "C" {
            fn clock_gettime(clk_id: std::ffi::c_int, tp: *mut Timespec) -> std::ffi::c_int;
        }
        let read_coarse = || -> i128 {
            let mut ts = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid C `struct timespec`.
            if unsafe { clock_gettime(CLOCK_REALTIME_COARSE, &mut ts) } == 0 {
                i128::from(ts.tv_sec) * 1_000_000_000 + i128::from(ts.tv_nsec)
            } else {
                0
            }
        };
        let t0 = read_coarse();
        while read_coarse() <= t0 {
            std::thread::yield_now();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
}

fn copy_dir_recursive_preserving_mtime(src: &Path, dst: &Path) {
    let st = Command::new("cp")
        .args(["-a"])
        .arg(src)
        .arg(dst)
        .status()
        .expect("run cp -a");
    assert!(st.success(), "cp -a failed");
    wait_one_coarse_tick();
}

fn backdate_tree(root: &Path, index_path: &Path, file_epoch: i64, index_epoch: i64) {
    let mut dirs = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let p = entry.path();
            if p.file_name().is_some_and(|n| n == ".git") {
                continue;
            }
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                dirs.push(p.clone());
                stack.push(p);
            } else {
                set_mtime_sec(&p, file_epoch);
            }
        }
    }
    // Backdate directories bottom-up so child updates don't bump parent mtime.
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        set_mtime_sec(&d, file_epoch);
    }
    set_mtime_sec(index_path, index_epoch);
    wait_one_coarse_tick();
}

#[test]
fn clean_blob_sidecar_copied_repo_hit_zero_index_mutation_and_adversarial_dirty_detection() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg-cache");
    std::fs::create_dir_all(&xdg).unwrap();
    let _xdg = XdgCacheGuard::set(&xdg);

    let src_dir = td.path().join("src-repo");
    std::fs::create_dir_all(&src_dir).unwrap();
    let src = utf8(&src_dir);
    init_repo(&src);

    // >= 5 nested tracked dirs (interior + leaf) so both blob & dir sidecars engage.
    for rel in [
        "root.txt",
        "pkg/a/mod.rs",
        "pkg/a/deep/leaf.rs",
        "pkg/b/lib.rs",
        "pkg/c/tool.sh",
        "pkg/d/data.txt",
    ] {
        let p = src_dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, format!("contents of {rel}\n")).unwrap();
    }
    std::fs::set_permissions(
        src_dir.join("pkg/c/tool.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-q", "-m", "initial"]);

    let now = now_epoch_secs();
    backdate_tree(
        &src_dir,
        &src_dir.join(".git").join("index"),
        now - 120,
        now - 60,
    );

    // Copy with `cp -a`: preserves mtimes (`< index_mtime`, `< now - 1s`) while
    // changing every inode + ctime so `.git/index` stat-cache misses every file.
    let copy_dir = td.path().join("copied-repo");
    copy_dir_recursive_preserving_mtime(&src_dir, &copy_dir);
    let copy = utf8(&copy_dir);

    let index_path = copy_dir.join(".git").join("index");
    let index_bytes_before = std::fs::read(&index_path).unwrap();
    let index_mtime_before = std::fs::metadata(&index_path).unwrap().modified().unwrap();

    let repo = Repo::discover(&copy).unwrap();
    let _ = repo.repo_id().unwrap();
    assert!(!repo.is_dirty().unwrap(), "run 1 clean");

    // `.git/index` must NEVER be mutated!
    assert_eq!(std::fs::read(&index_path).unwrap(), index_bytes_before);
    assert_eq!(
        std::fs::metadata(&index_path).unwrap().modified().unwrap(),
        index_mtime_before
    );

    // Sidecar was written under XDG cache outside the repository.
    let sidecars = list_sidecars(&xdg);
    assert_eq!(sidecars.len(), 1, "expected 1 XDG sidecar file");
    let sc_path = sidecars[0].clone();
    let sc_bytes_after_run1 = std::fs::read(&sc_path).unwrap();
    assert!(sc_bytes_after_run1.starts_with(b"VCICB01\0"));

    // Run 2 hits the warm sidecar cleanly without rewriting it or mutating `.git/index`.
    assert!(!repo.is_dirty().unwrap(), "run 2 warm sidecar hit");
    assert_eq!(std::fs::read(&index_path).unwrap(), index_bytes_before);

    // 1. Same-size content edit -> caught immediately (dirty == true).
    let leaf = copy_dir.join("pkg/a/deep/leaf.rs");
    let orig_leaf = std::fs::read(&leaf).unwrap();
    let mut same_len = orig_leaf.clone();
    same_len[0] ^= 0x01;
    std::fs::write(&leaf, &same_len).unwrap();
    assert_dirty_parity(&repo, "same-size edit at now");
    assert!(repo.is_dirty().unwrap());

    // 2. Same-size edit WITH mtime explicitly reset back to `now - 120` (ctime still changed!).
    set_mtime_sec(&leaf, now - 120);
    assert_dirty_parity(&repo, "same-size edit with backdated mtime");
    assert!(repo.is_dirty().unwrap());
    // Restore original content + backdated mtime.
    std::fs::write(&leaf, &orig_leaf).unwrap();
    set_mtime_sec(&leaf, now - 120);
    assert!(!repo.is_dirty().unwrap(), "restored leaf clean");

    // 3. `chmod` executable mode flip -> caught immediately.
    let script = copy_dir.join("pkg/c/tool.sh");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_dirty_parity(&repo, "chmod -x");
    assert!(repo.is_dirty().unwrap());
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!repo.is_dirty().unwrap(), "restored chmod clean");

    // 4. Size change -> caught immediately.
    let data = copy_dir.join("pkg/d/data.txt");
    let orig_data = std::fs::read(&data).unwrap();
    std::fs::write(&data, b"longer content than before!!\n").unwrap();
    assert_dirty_parity(&repo, "size change");
    assert!(repo.is_dirty().unwrap());
    std::fs::write(&data, &orig_data).unwrap();
    set_mtime_sec(&data, now - 120);
    assert!(!repo.is_dirty().unwrap(), "restored size clean");

    // 5. Inode swap (unlink + recreate with different content, backdated mtime) -> caught.
    let mod_rs = copy_dir.join("pkg/a/mod.rs");
    let orig_mod = std::fs::read(&mod_rs).unwrap();
    std::fs::remove_file(&mod_rs).unwrap();
    let mut swapped = orig_mod.clone();
    swapped[0] = b'X';
    std::fs::write(&mod_rs, &swapped).unwrap();
    set_mtime_sec(&mod_rs, now - 120);
    assert_dirty_parity(&repo, "inode swap with dirty content");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(&mod_rs).unwrap();
    std::fs::write(&mod_rs, &orig_mod).unwrap();
    set_mtime_sec(&mod_rs, now - 120);
    assert!(!repo.is_dirty().unwrap(), "restored inode clean");

    // 6. Symlink replacement -> caught immediately.
    std::fs::remove_file(&mod_rs).unwrap();
    symlink(&leaf, &mod_rs).unwrap();
    assert_dirty_parity(&repo, "symlink replacement");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(&mod_rs).unwrap();
    std::fs::write(&mod_rs, &orig_mod).unwrap();
    set_mtime_sec(&mod_rs, now - 120);
    assert!(!repo.is_dirty().unwrap(), "restored regular file clean");

    // 7. Untracked file added inside a sidecar-pruned leaf dir & interior dir -> caught.
    let untr_leaf = copy_dir.join("pkg/a/deep/untracked.txt");
    std::fs::write(&untr_leaf, b"nope\n").unwrap();
    assert_dirty_parity(&repo, "untracked in sidecar-pruned leaf dir");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(&untr_leaf).unwrap();

    let untr_interior = copy_dir.join("pkg/a/untracked_interior.txt");
    std::fs::write(&untr_interior, b"nope\n").unwrap();
    assert_dirty_parity(&repo, "untracked in sidecar-pruned interior dir");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(&untr_interior).unwrap();
    assert!(!repo.is_dirty().unwrap(), "untracked removed clean");

    // 8. `.git/index` update (`index_sha1` changes) invalidates old sidecar.
    std::fs::write(copy_dir.join("pkg/b/new.rs"), b"new\n").unwrap();
    git(&copy, &["add", "pkg/b/new.rs"]);
    assert!(repo.is_dirty().unwrap(), "staged add is dirty");
    git(&copy, &["commit", "-q", "-m", "second"]);
    assert!(!repo.is_dirty().unwrap(), "clean after second commit");

    // 9. Corrupt / truncated sidecar fails closed safely.
    let mut corrupt = std::fs::read(&sc_path).unwrap();
    corrupt[10] ^= 0xff;
    std::fs::write(&sc_path, &corrupt).unwrap();
    assert!(!repo.is_dirty().unwrap(), "corrupt sidecar fails closed");
    std::fs::write(&sc_path, b"short").unwrap();
    assert!(!repo.is_dirty().unwrap(), "truncated sidecar fails closed");

    // 10. Symlinked sidecar fails closed safely.
    let decoy = td.path().join("decoy.bin");
    std::fs::write(&decoy, &sc_bytes_after_run1).unwrap();
    std::fs::remove_file(&sc_path).unwrap();
    symlink(&decoy, &sc_path).unwrap();
    assert!(!repo.is_dirty().unwrap(), "symlinked sidecar fails closed");
    std::fs::remove_file(&sc_path).unwrap();
}

#[test]
fn clean_blob_sidecar_read_only_xdg_fails_open() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let ro_xdg = td.path().join("ro-xdg");
    std::fs::create_dir_all(&ro_xdg).unwrap();
    std::fs::set_permissions(&ro_xdg, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _xdg = XdgCacheGuard::set(&ro_xdg);

    let src_dir = td.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let src = utf8(&src_dir);
    init_repo(&src);
    std::fs::write(src_dir.join("a.txt"), b"hello\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-q", "-m", "init"]);
    let now = now_epoch_secs();
    backdate_tree(
        &src_dir,
        &src_dir.join(".git").join("index"),
        now - 120,
        now - 60,
    );

    let copy_dir = td.path().join("copy");
    copy_dir_recursive_preserving_mtime(&src_dir, &copy_dir);
    let repo = Repo::discover(&utf8(&copy_dir)).unwrap();
    assert!(!repo.is_dirty().unwrap(), "clean under RO XDG");

    // Restore perms so TempDir cleanup succeeds cleanly.
    std::fs::set_permissions(&ro_xdg, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn clean_blob_sidecar_racy_mtime_never_recorded_or_trusted() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let _xdg = XdgCacheGuard::set(&xdg);

    let src_dir = td.path().join("src");
    std::fs::create_dir_all(src_dir.join("pkg_after_idx")).unwrap();
    let src = utf8(&src_dir);
    init_repo(&src);
    std::fs::write(src_dir.join("old.txt"), b"old content\n").unwrap();
    std::fs::write(src_dir.join("after_idx.txt"), b"after idx!!\n").unwrap();
    std::fs::write(
        src_dir.join("pkg_after_idx").join("mod.rs"),
        b"pub fn f() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("racy_now.txt"), b"racy now!!\n").unwrap();
    std::fs::write(src_dir.join("future.txt"), b"future!!!!\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-q", "-m", "init"]);

    let now = now_epoch_secs();
    let idx_epoch = now - 60;
    set_mtime_sec(&src_dir.join("old.txt"), now - 120);
    // `after_idx.txt` and `pkg_after_idx` have mtime >= index_mtime (typical
    // of copied/checked-out repos) but strictly outside the 1-second racy
    // window of `scan_start_ns`: because sidecar entries are keyed by exact
    // `(repo_id, index_sha1)` and exact `(dev, ino, [size,] mtime, ctime, mode)`,
    // both are safe to record and prune.
    set_mtime_sec(&src_dir.join("after_idx.txt"), idx_epoch + 15);
    set_mtime_sec(
        &src_dir.join("pkg_after_idx").join("mod.rs"),
        idx_epoch + 15,
    );
    set_mtime_sec(&src_dir.join("pkg_after_idx"), idx_epoch + 20);
    // `racy_now.txt` has mtime in the current second (within 1s racy window);
    // re-stamp it right after `cp -a` (before `wait_one_coarse_tick`) so its
    // `ctime` passes the 4 ms coarse-tick guard while its sub-second `mtime` is
    // strictly inside the 1-second racy window even across second rollovers.
    // `future.txt` has mtime in the future relative to `now`.
    set_mtime_sec(&src_dir.join("future.txt"), now + 60);
    set_mtime_sec(&src_dir.join(".git").join("index"), idx_epoch);

    let copy_dir = td.path().join("copy");
    copy_dir_recursive_preserving_mtime(&src_dir, &copy_dir);
    std::fs::write(copy_dir.join("racy_now.txt"), b"racy now!!\n").unwrap();
    wait_one_coarse_tick();
    let repo = Repo::discover(&utf8(&copy_dir)).unwrap();
    assert!(!repo.is_dirty().unwrap(), "clean initially");

    let sidecars = list_sidecars(&xdg);
    assert_eq!(sidecars.len(), 1);
    let raw = std::fs::read(&sidecars[0]).unwrap();
    assert!(
        raw.windows(b"old.txt".len()).any(|w| w == b"old.txt"),
        "non-racy file older than index should be recorded"
    );
    assert!(
        raw.windows(b"after_idx.txt".len())
            .any(|w| w == b"after_idx.txt"),
        "file with mtime >= index_mtime (but < now - 1s) should be recorded"
    );
    assert!(
        raw.windows(b"pkg_after_idx".len())
            .any(|w| w == b"pkg_after_idx"),
        "pure tracked dir with mtime >= index_mtime (but < now - 1s) should be recorded"
    );
    assert!(
        !raw.windows(b"racy_now.txt".len())
            .any(|w| w == b"racy_now.txt"),
        "file with mtime within 1s of now must NEVER be recorded"
    );
    assert!(
        !raw.windows(b"future.txt".len()).any(|w| w == b"future.txt"),
        "file with future mtime must NEVER be recorded"
    );

    // Warm clean re-check uses the recorded sidecar cleanly.
    assert!(!repo.is_dirty().unwrap(), "warm clean hit");

    // Adversarial same-size edit + backdated mtime on `after_idx.txt` advances
    // kernel `ctime` and must be immediately detected despite being in sidecar.
    std::fs::write(copy_dir.join("after_idx.txt"), b"AFTER idx!!\n").unwrap();
    set_mtime_sec(&copy_dir.join("after_idx.txt"), idx_epoch + 15);
    assert!(
        repo.is_dirty().unwrap(),
        "dirty after_idx with backdated mtime must be detected"
    );
    std::fs::write(copy_dir.join("after_idx.txt"), b"after idx!!\n").unwrap();
    set_mtime_sec(&copy_dir.join("after_idx.txt"), idx_epoch + 15);
    assert!(!repo.is_dirty().unwrap(), "clean after restore");

    // Untracked file added inside pruned `pkg_after_idx` must be immediately
    // detected (even if dir mtime is backdated, kernel advances dir `ctime`).
    let untr = copy_dir.join("pkg_after_idx").join("stray.tmp");
    std::fs::write(&untr, b"untracked\n").unwrap();
    set_mtime_sec(&copy_dir.join("pkg_after_idx"), idx_epoch + 20);
    assert!(
        repo.is_dirty().unwrap(),
        "untracked file inside pruned dir with backdated dir mtime must be detected"
    );
    std::fs::remove_file(&untr).unwrap();
    set_mtime_sec(&copy_dir.join("pkg_after_idx"), idx_epoch + 20);
    assert!(!repo.is_dirty().unwrap(), "clean after removing stray");

    // Same-size edit on `racy_now.txt` is immediately detected.
    std::fs::write(copy_dir.join("racy_now.txt"), b"RACY now!!\n").unwrap();
    assert!(repo.is_dirty().unwrap(), "dirty racy_now detected");
}

#[test]
fn linked_worktree_pure_tracked_dir_pruning_without_untr_and_untracked_detection() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let _xdg = XdgCacheGuard::set(&xdg);

    let main_dir = td.path().join("main");
    std::fs::create_dir_all(&main_dir).unwrap();
    let main = utf8(&main_dir);
    init_repo(&main);

    for rel in [
        "a/one.txt",
        "a/sub/two.txt",
        "b/three.txt",
        "b/sub/deep/four.txt",
        "c/five.txt",
        "d/six.txt",
    ] {
        let p = main_dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, format!("{rel}\n")).unwrap();
    }
    git(&main, &["add", "."]);
    git(&main, &["commit", "-q", "-m", "initial"]);

    let wt_dir = td.path().join("linked-wt");
    git(
        &main,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap(),
        ],
    );
    let wt = utf8(&wt_dir);

    // Backdate linked worktree files, dirs, and its per-worktree index.
    let now = now_epoch_secs();
    let wt_repo = Repo::discover(&wt).unwrap();
    let wt_index = wt_repo.git_dir().unwrap().join("index");
    backdate_tree(&wt_dir, wt_index.as_std_path(), now - 120, now - 60);

    // Run 1 populates linked-worktree sidecar (pure-tracked dirs without UNTR).
    assert!(!wt_repo.is_dirty().unwrap(), "wt run 1 clean");
    let sidecars = list_sidecars(&xdg);
    assert_eq!(sidecars.len(), 1, "expected linked-worktree sidecar");
    let raw = std::fs::read(&sidecars[0]).unwrap();
    assert!(
        raw.windows(b"b/sub/deep".len()).any(|w| w == b"b/sub/deep"),
        "pure-tracked leaf dir recorded for linked worktree"
    );
    assert!(
        raw.windows(b"b/sub".len()).any(|w| w == b"b/sub"),
        "pure-tracked interior dir recorded for linked worktree"
    );

    // Run 2 hits sidecar dir pruning cleanly.
    assert!(!wt_repo.is_dirty().unwrap(), "wt run 2 warm dir hit");

    // Untracked file in pruned leaf dir -> immediately dirty.
    let leaf_untr = wt_dir.join("b/sub/deep/extra.txt");
    std::fs::write(&leaf_untr, b"extra\n").unwrap();
    assert_dirty_parity(&wt_repo, "wt untracked in pruned leaf dir");
    assert!(wt_repo.is_dirty().unwrap());
    std::fs::remove_file(&leaf_untr).unwrap();

    // Untracked file in pruned interior dir -> immediately dirty.
    let int_untr = wt_dir.join("b/sub/extra.txt");
    std::fs::write(&int_untr, b"extra\n").unwrap();
    assert_dirty_parity(&wt_repo, "wt untracked in pruned interior dir");
    assert!(wt_repo.is_dirty().unwrap());
    std::fs::remove_file(&int_untr).unwrap();

    // Tracked file edit inside pruned leaf dir -> immediately dirty.
    let f = wt_dir.join("b/sub/deep/four.txt");
    let orig = std::fs::read(&f).unwrap();
    std::fs::write(&f, b"MODIFIED\n").unwrap();
    assert_dirty_parity(&wt_repo, "wt edit inside pruned leaf dir");
    assert!(wt_repo.is_dirty().unwrap());
    std::fs::write(&f, &orig).unwrap();
    set_mtime_sec(&f, now - 120);
    assert!(!wt_repo.is_dirty().unwrap(), "wt restored clean");

    // Main worktree gets its own separate sidecar key (different git_dir).
    let main_repo = Repo::discover(&main).unwrap();
    backdate_tree(
        &main_dir,
        &main_dir.join(".git").join("index"),
        now - 120,
        now - 60,
    );
    assert!(!main_repo.is_dirty().unwrap(), "main repo clean");
    assert_eq!(
        list_sidecars(&xdg).len(),
        2,
        "distinct sidecar per worktree"
    );
}

#[test]
fn submodule_dirtiness_detected_under_warm_parent_sidecar() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let _xdg = XdgCacheGuard::set(&xdg);

    let sub_src = td.path().join("sub-src");
    std::fs::create_dir_all(&sub_src).unwrap();
    let sub_u = utf8(&sub_src);
    init_repo(&sub_u);
    std::fs::write(sub_src.join("s.txt"), b"sub\n").unwrap();
    git(&sub_u, &["add", "."]);
    git(&sub_u, &["commit", "-q", "-m", "sub init"]);

    let parent_dir = td.path().join("parent");
    std::fs::create_dir_all(&parent_dir).unwrap();
    let parent = utf8(&parent_dir);
    init_repo(&parent);
    for rel in ["a/1.txt", "b/2.txt", "c/3.txt", "d/4.txt"] {
        let p = parent_dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"ok\n").unwrap();
    }
    git(
        &parent,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_src.to_str().unwrap(),
            "deps/sub",
        ],
    );
    git(&parent, &["add", "."]);
    git(&parent, &["commit", "-q", "-m", "parent init"]);

    let now = now_epoch_secs();
    backdate_tree(
        &parent_dir,
        &parent_dir.join(".git").join("index"),
        now - 120,
        now - 60,
    );

    let repo = Repo::discover(&parent).unwrap();
    assert!(!repo.is_dirty().unwrap(), "parent clean run 1");
    assert!(!repo.is_dirty().unwrap(), "parent clean run 2");

    // Dirtying a file inside the submodule must be detected even with warm parent sidecar.
    std::fs::write(parent_dir.join("deps/sub/s.txt"), b"dirty sub\n").unwrap();
    assert_dirty_parity(&repo, "dirty submodule under warm parent sidecar");
    assert!(repo.is_dirty().unwrap());
}

#[test]
fn same_coarse_tick_write_with_backdated_mtime_never_false_clean() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let xdg = td.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let _xdg = XdgCacheGuard::set(&xdg);

    let src_dir = td.path().join("src");
    std::fs::create_dir_all(src_dir.join("sub")).unwrap();
    let src = utf8(&src_dir);
    init_repo(&src);
    std::fs::write(src_dir.join("sub/file.txt"), b"clean-bytes!\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-q", "-m", "init"]);

    let now = now_epoch_secs();
    let idx_epoch = now - 60;
    let file_epoch = idx_epoch + 20;
    set_mtime_sec(&src_dir.join("sub/file.txt"), file_epoch);
    set_mtime_sec(&src_dir.join("sub"), file_epoch);
    set_mtime_sec(&src_dir.join(".git/index"), idx_epoch);

    let copy_dir = td.path().join("copy");
    let st = Command::new("cp")
        .args(["-a"])
        .arg(&src_dir)
        .arg(&copy_dir)
        .status()
        .expect("run cp -a");
    assert!(st.success());
    let repo = Repo::discover(&utf8(&copy_dir)).unwrap();
    let target = copy_dir.join("sub/file.txt");

    // Repeatedly clean-scan and immediately overwrite with the same length and
    // backdated mtime (no tick wait) via in-process `utimensat` so writes land
    // inside the same 4 ms `CLOCK_REALTIME_COARSE` kernel tick whenever possible.
    let set_mtime_fast = |p: &Path, sec: i64| {
        #[cfg(unix)]
        {
            use std::ffi::CString;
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
            let cpath = CString::new(p.as_os_str().as_bytes()).unwrap();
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
            let rc = unsafe { utimensat(AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
            assert_eq!(rc, 0);
        }
    };

    for round in 0..20usize {
        assert!(!repo.is_dirty().unwrap(), "round {round} clean before edit");
        std::fs::write(&target, b"DIRTY-bytes!\n").unwrap();
        set_mtime_fast(&target, file_epoch);
        assert!(
            repo.is_dirty().unwrap(),
            "round {round} same-tick backdated edit must NEVER be false-clean"
        );
        std::fs::write(&target, b"clean-bytes!\n").unwrap();
        set_mtime_fast(&target, file_epoch);
    }
}
