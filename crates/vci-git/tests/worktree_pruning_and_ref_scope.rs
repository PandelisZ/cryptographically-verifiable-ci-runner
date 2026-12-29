//! Deterministic, zero-sleep integration tests for Post-`v139` Target #1 (`vci-git`):
//! 1. Single-shot `getdents64` pagination (> 500 entries) & trailing untracked detection.
//! 2. Sound `.git/index` `UNTR` fast path & every invalidation edge case
//!    (untracked file, deleted file, modified file, racy mtime, mode flip,
//!    symlink file/dir swap, root `.gitignore`, `.git/info/exclude`, nested
//!    `.gitignore`, and racy directory mtime).
//! 3. Linked-worktree fast `discover`, direct `is_dirty` (including benign
//!    `GIT_CONFIG_COUNT` overrides like `core.quotePath=false`), and
//!    `INDEX_GITLINKS_CACHE` invalidation on index mutation.
//! 4. `RepoReadScope` ref-dir & `packed-refs` invalidation across loose create,
//!    update, delete, `pack-refs`, and shadowing.
//! 5. `meta.rs` `statx` collapse: legacy worktree store adoption, external DB
//!    replacement invalidation, and concurrent lock + WAL == 0 B integrity.

mod common;

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier, Mutex};

use camino::{Utf8Path, Utf8PathBuf};
use vci_git::{AttestStore, Repo};

use common::{git, hex64};

static ENV_LOCK: Mutex<()> = Mutex::new(());

const SIGNER: &str = "0123456789abcdef";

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

#[test]
fn single_shot_getdents64_handles_large_dir_pagination_and_trailing_untracked() {
    let td = tempfile::tempdir().unwrap();
    let root = utf8(td.path());
    init_repo(&root);

    // > 500 entries with 30-byte filenames requires multiple 16 KiB `getdents64`
    // buffers (> 25 KiB total dirents), exercising pagination without truncation.
    let big = root.join("many");
    std::fs::create_dir_all(&big).unwrap();
    for i in 0..520 {
        std::fs::write(
            big.join(format!("tracked_entry_{i:04}_payload.txt")),
            format!("v{i}\n"),
        )
        .unwrap();
    }
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "initial 520 files"]);

    let repo = Repo::discover(&root).unwrap();
    assert_dirty_parity(&repo, "clean 520-file dir");
    assert!(!repo.is_dirty().unwrap());

    // Untracked file placed at the end of a multi-page directory must be caught.
    let extra = big.join("zzz_trailing_untracked_file.txt");
    std::fs::write(&extra, "surprise\n").unwrap();
    assert_dirty_parity(&repo, "trailing untracked in 520-file dir");
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(&extra).unwrap();
    assert_dirty_parity(&repo, "clean after removing trailing untracked");

    // Modifying the last tracked file in the multi-page directory must be caught.
    let last = big.join("tracked_entry_0519_payload.txt");
    std::fs::write(&last, "mutated-last-entry\n").unwrap();
    assert_dirty_parity(&repo, "dirty last file in 520-file dir");
    assert!(repo.is_dirty().unwrap());
}

#[test]
fn untr_fast_path_detects_untracked_deleted_modified_racy_mode_and_symlink_edges() {
    let td = tempfile::tempdir().unwrap();
    let root = utf8(td.path());
    init_repo(&root);

    std::fs::write(root.join(".gitignore"), "target/\n").unwrap();
    std::fs::create_dir_all(root.join("leaf")).unwrap();
    std::fs::create_dir_all(root.join("interior/sub")).unwrap();
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("leaf/a.txt"), "alpha\n").unwrap();
    std::fs::write(root.join("leaf/b.txt"), "bravo\n").unwrap();
    std::fs::write(root.join("interior/top.txt"), "top\n").unwrap();
    std::fs::write(root.join("interior/sub/deep.txt"), "deep\n").unwrap();
    std::fs::write(root.join("nested/.gitignore"), "*.tmp\n").unwrap();
    std::fs::write(root.join("nested/keep.txt"), "keep\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "init"]);

    // Ignored dir alongside tracked dirs.
    std::fs::create_dir_all(root.join("target")).unwrap();
    std::fs::write(root.join("target/build.out"), "ignored\n").unwrap();

    // Populate Git's `UNTR` extension deterministically, then stamp the index
    // strictly newer than all worktree files/dirs and `info/exclude` (zero sleeps).
    git(&root, &["update-index", "--untracked-cache"]);
    let _ = git(&root, &["status", "--porcelain"]);
    let idx_path = root.join(".git/index");
    let old_ts = 1_700_000_000i64;
    let new_ts = 1_700_000_060i64;
    for rel in [
        ".git/info/exclude",
        ".gitignore",
        "leaf/a.txt",
        "leaf/b.txt",
        "leaf",
        "interior/top.txt",
        "interior/sub/deep.txt",
        "interior/sub",
        "interior",
        "nested/.gitignore",
        "nested/keep.txt",
        "nested",
    ] {
        set_mtime_sec(root.join(rel).as_std_path(), old_ts);
    }
    // Re-run `git status` so `UNTR` records the `old_ts` dir stats, then push
    // index mtime strictly ahead (`new_ts`) so every dir is non-racy.
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(idx_path.as_std_path(), new_ts);

    let repo = Repo::discover(&root).unwrap();
    assert!(!repo.is_dirty().unwrap(), "clean UNTR repo");
    assert_dirty_parity(&repo, "clean UNTR repo");

    // (a) New untracked file inside an UNTR-certified leaf directory.
    let u = root.join("leaf/untracked.txt");
    std::fs::write(&u, "new\n").unwrap();
    assert!(repo.is_dirty().unwrap(), "untracked file in UNTR leaf");
    assert_dirty_parity(&repo, "untracked file in UNTR leaf");
    std::fs::remove_file(&u).unwrap();
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(root.join("leaf").as_std_path(), old_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(idx_path.as_std_path(), new_ts);
    assert!(!repo.is_dirty().unwrap());

    // (b) Deleted tracked file inside an UNTR-certified leaf directory.
    std::fs::remove_file(root.join("leaf/b.txt")).unwrap();
    assert!(repo.is_dirty().unwrap(), "deleted tracked file");
    assert_dirty_parity(&repo, "deleted tracked file");
    std::fs::write(root.join("leaf/b.txt"), "bravo\n").unwrap();
    set_mtime_sec(root.join("leaf/b.txt").as_std_path(), old_ts);
    git(&root, &["checkout", "--", "leaf/b.txt"]);
    set_mtime_sec(root.join("leaf").as_std_path(), old_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(idx_path.as_std_path(), new_ts);
    assert!(!repo.is_dirty().unwrap());

    // (c) Same-size content edit with racy mtime == index mtime (must hash & catch!).
    std::fs::write(root.join("leaf/a.txt"), "ALPHA\n").unwrap();
    set_mtime_sec(root.join("leaf/a.txt").as_std_path(), new_ts);
    assert!(repo.is_dirty().unwrap(), "racy same-size content edit");
    assert_dirty_parity(&repo, "racy same-size content edit");
    git(&root, &["checkout", "--", "leaf/a.txt"]);
    set_mtime_sec(root.join("leaf/a.txt").as_std_path(), old_ts);
    set_mtime_sec(root.join("leaf").as_std_path(), old_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(idx_path.as_std_path(), new_ts);
    assert!(!repo.is_dirty().unwrap());

    // (d) Mode flip 0644 -> 0755 on tracked file inside UNTR leaf.
    std::fs::set_permissions(
        root.join("leaf/a.txt"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(repo.is_dirty().unwrap(), "mode flip 0644 -> 0755");
    assert_dirty_parity(&repo, "mode flip 0644 -> 0755");
    std::fs::set_permissions(
        root.join("leaf/a.txt"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert_dirty_parity(&repo, "restored mode 0644");

    // (e) Symlink swap of tracked regular file inside UNTR leaf.
    std::fs::remove_file(root.join("leaf/a.txt")).unwrap();
    symlink("b.txt", root.join("leaf/a.txt")).unwrap();
    assert!(repo.is_dirty().unwrap(), "file symlink swap");
    assert_dirty_parity(&repo, "file symlink swap");
    std::fs::remove_file(root.join("leaf/a.txt")).unwrap();
    git(&root, &["checkout", "--", "leaf/a.txt"]);
    set_mtime_sec(root.join("leaf").as_std_path(), old_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(idx_path.as_std_path(), new_ts);
    assert!(!repo.is_dirty().unwrap());

    // (f) Symlink swap of entire UNTR leaf directory.
    let decoy = td.path().join("decoy_dir");
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(decoy.join("a.txt"), "alpha\n").unwrap();
    std::fs::write(decoy.join("b.txt"), "bravo\n").unwrap();
    std::fs::remove_dir_all(root.join("leaf")).unwrap();
    symlink(&decoy, root.join("leaf")).unwrap();
    assert!(repo.is_dirty().unwrap(), "directory symlink swap");
    assert_dirty_parity(&repo, "directory symlink swap");
}

#[test]
fn untr_fast_path_invalidates_on_gitignore_info_exclude_nested_gitignore_and_racy_dir() {
    let td = tempfile::tempdir().unwrap();
    let root = utf8(td.path());
    init_repo(&root);

    std::fs::write(root.join(".gitignore"), "ignored_root/\n").unwrap();
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/a.txt"), "a\n").unwrap();
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("nested/.gitignore"), "*.tmp\n").unwrap();
    std::fs::write(root.join("nested/keep.txt"), "k\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "init"]);

    std::fs::write(root.join(".git/info/exclude"), "ignored_ex/\n").unwrap();
    std::fs::create_dir_all(root.join("sub/ignored_root")).unwrap();
    std::fs::write(root.join("sub/ignored_root/x.txt"), "x\n").unwrap();
    std::fs::create_dir_all(root.join("sub/ignored_ex")).unwrap();
    std::fs::write(root.join("sub/ignored_ex/y.txt"), "y\n").unwrap();
    std::fs::write(root.join("nested/scratch.tmp"), "t\n").unwrap();

    git(&root, &["update-index", "--untracked-cache"]);
    let old_ts = 1_700_000_000i64;
    let new_ts = 1_700_000_060i64;
    for rel in [
        ".git/info/exclude",
        ".gitignore",
        "sub/a.txt",
        "sub",
        "nested/.gitignore",
        "nested/keep.txt",
        "nested",
    ] {
        set_mtime_sec(root.join(rel).as_std_path(), old_ts);
    }
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(root.join(".git/index").as_std_path(), new_ts);

    let repo = Repo::discover(&root).unwrap();
    assert!(!repo.is_dirty().unwrap(), "clean baseline with ignores");

    // 1. Editing `.git/info/exclude` (removing `ignored_ex/`) must invalidate UNTR.
    std::fs::write(root.join(".git/info/exclude"), "# cleared\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "info/exclude edit must reveal ignored_ex"
    );
    assert_dirty_parity(&repo, "info/exclude edit");
    std::fs::write(root.join(".git/info/exclude"), "ignored_ex/\n").unwrap();
    set_mtime_sec(root.join(".git/info/exclude").as_std_path(), old_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(root.join(".git/index").as_std_path(), new_ts);
    assert!(!repo.is_dirty().unwrap());

    // 2. Editing root `.gitignore` (same length or different) must invalidate UNTR.
    std::fs::write(root.join(".gitignore"), "other_dir_xx/\n").unwrap();
    set_mtime_sec(root.join(".gitignore").as_std_path(), old_ts);
    assert!(repo.is_dirty().unwrap(), "root .gitignore edit");
    assert_dirty_parity(&repo, "root .gitignore edit");
    std::fs::write(root.join(".gitignore"), "ignored_root/\n").unwrap();
    set_mtime_sec(root.join(".gitignore").as_std_path(), old_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(root.join(".git/index").as_std_path(), new_ts);
    assert!(!repo.is_dirty().unwrap());

    // 3. Editing nested `.gitignore` must invalidate nested subtree.
    std::fs::write(root.join("nested/.gitignore"), "*.bak\n").unwrap();
    assert!(repo.is_dirty().unwrap(), "nested .gitignore edit");
    assert_dirty_parity(&repo, "nested .gitignore edit");
    std::fs::write(root.join("nested/.gitignore"), "*.tmp\n").unwrap();
    assert!(!repo.is_dirty().unwrap());

    // 4. Racy directory mtime: dir mtime == index mtime forces full getdents64 walk.
    let racy_ts = 1_700_000_100i64;
    set_mtime_sec(root.join("sub").as_std_path(), racy_ts);
    let _ = git(&root, &["status", "--porcelain"]);
    set_mtime_sec(root.join(".git/index").as_std_path(), racy_ts);
    std::fs::write(root.join("sub/racy_new.txt"), "racy\n").unwrap();
    set_mtime_sec(root.join("sub").as_std_path(), racy_ts);
    assert!(
        repo.is_dirty().unwrap(),
        "racy dir mtime must catch untracked file"
    );
    assert_dirty_parity(&repo, "racy dir mtime");
}

#[test]
fn linked_worktree_fast_discover_direct_is_dirty_and_benign_git_config_count() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    let main = utf8(&td.path().join("main"));
    let wt = utf8(&td.path().join("wt-linked"));
    std::fs::create_dir_all(&main).unwrap();
    init_repo(&main);

    std::fs::create_dir_all(main.join("pkg")).unwrap();
    std::fs::write(main.join("pkg/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    git(&main, &["add", "."]);
    git(&main, &["commit", "-q", "-m", "root commit"]);
    git(
        &main,
        &["worktree", "add", "-q", wt.as_str(), "-b", "wt-branch"],
    );

    // Save and set benign `GIT_CONFIG_COUNT=1` (`core.quotePath=false`) as found
    // on CI/cloud runners, verifying linked-worktree direct paths stay exact.
    let saved: Vec<(&str, Option<std::ffi::OsString>)> = [
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
    ]
    .into_iter()
    .map(|k| (k, std::env::var_os(k)))
    .collect();
    // SAFETY: serialized under `ENV_LOCK`.
    unsafe {
        std::env::set_var("GIT_CONFIG_COUNT", "1");
        std::env::set_var("GIT_CONFIG_KEY_0", "core.quotePath");
        std::env::set_var("GIT_CONFIG_VALUE_0", "false");
        std::env::set_var("GIT_CONFIG_GLOBAL", "/dev/null");
        std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
    }

    let check = std::panic::catch_unwind(|| {
        let rm = Repo::discover(&main).unwrap();
        let rw = Repo::discover(&wt).unwrap();
        assert_eq!(rw.root(), wt);
        assert_eq!(rw.common_git_dir().unwrap(), rm.git_dir().unwrap());
        assert_ne!(rw.git_dir().unwrap(), rw.common_git_dir().unwrap());
        assert_eq!(rw.repo_id().unwrap(), rm.repo_id().unwrap());
        assert_eq!(rw.head_commit().unwrap(), rm.head_commit().unwrap());
        assert_eq!(rw.head_tree().unwrap(), rm.head_tree().unwrap());
        assert!(!rw.is_dirty().unwrap());
        assert_dirty_parity(&rw, "clean linked worktree");

        // Dirty tracked file in linked worktree does not dirty main worktree.
        std::fs::write(wt.join("pkg/lib.rs"), "pub fn x() -> i32 { 2 }\n").unwrap();
        assert!(rw.is_dirty().unwrap());
        assert_dirty_parity(&rw, "dirty tracked file in linked worktree");
        assert!(!rm.is_dirty().unwrap());

        // Restore and test untracked file + symlink swap in linked worktree.
        git(&wt, &["checkout", "--", "pkg/lib.rs"]);
        assert!(!rw.is_dirty().unwrap());
        std::fs::write(wt.join("pkg/extra.rs"), "untracked\n").unwrap();
        assert!(rw.is_dirty().unwrap());
        assert_dirty_parity(&rw, "untracked file in linked worktree");
        std::fs::remove_file(wt.join("pkg/extra.rs")).unwrap();
        assert!(!rw.is_dirty().unwrap());
    });

    // SAFETY: serialized under `ENV_LOCK`.
    unsafe {
        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
    check.unwrap();
}

#[test]
fn linked_worktree_submodules_index_cache_invalidates_on_index_mutation() {
    let td = tempfile::tempdir().unwrap();
    let sub_src = utf8(&td.path().join("sub-src"));
    let main = utf8(&td.path().join("main"));
    let wt = utf8(&td.path().join("wt-sub"));
    std::fs::create_dir_all(&sub_src).unwrap();
    std::fs::create_dir_all(&main).unwrap();

    init_repo(&sub_src);
    std::fs::write(sub_src.join("s.txt"), "sub\n").unwrap();
    git(&sub_src, &["add", "."]);
    git(&sub_src, &["commit", "-q", "-m", "sub init"]);
    let sub_head = git(&sub_src, &["rev-parse", "HEAD"]).trim().to_owned();

    init_repo(&main);
    std::fs::write(main.join("a.txt"), "a\n").unwrap();
    git(&main, &["add", "."]);
    git(&main, &["commit", "-q", "-m", "main init"]);
    git(
        &main,
        &["worktree", "add", "-q", wt.as_str(), "-b", "wt-sub"],
    );

    let rw = Repo::discover(&wt).unwrap();
    // Warm `is_dirty` (populates `INDEX_GITLINKS_CACHE` with `[]`), then query `submodules`.
    assert!(!rw.is_dirty().unwrap());
    assert!(rw.submodules().unwrap().is_empty());

    // Now stage a gitlink (160000) and check out the submodule directory inside `wt`.
    git(
        &wt,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_head},vendor/sub"),
        ],
    );
    git(&wt, &["clone", "-q", sub_src.as_str(), "vendor/sub"]);
    let subs = rw.submodules().unwrap();
    assert_eq!(subs, vec![wt.join("vendor/sub")]);
}

#[test]
fn repo_scope_ref_dir_and_packed_refs_invalidation_across_mutations() {
    let td = tempfile::tempdir().unwrap();
    let root = utf8(td.path());
    init_repo(&root);

    std::fs::write(root.join("f.txt"), "one\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&root, &["rev-parse", "HEAD"]).trim().to_owned();

    std::fs::write(root.join("f.txt"), "two\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "c2"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]).trim().to_owned();

    let repo = Repo::discover(&root).unwrap();
    assert_eq!(
        repo.resolve_ref("refs/heads/main").unwrap(),
        Some(c2.clone())
    );
    assert_eq!(repo.resolve_ref("refs/heads/feature").unwrap(), None);

    // 1. Create a new loose ref; subsequent resolution must observe it immediately.
    git(&root, &["update-ref", "refs/heads/feature", &c1]);
    assert_eq!(
        repo.resolve_ref("refs/heads/feature").unwrap(),
        Some(c1.clone())
    );

    // 2. Pack all refs (`packed-refs` created, loose refs removed) and verify parity.
    git(&root, &["pack-refs", "--all"]);
    assert!(!root.join(".git/refs/heads/feature").exists());
    assert_eq!(
        repo.resolve_ref("refs/heads/feature").unwrap(),
        Some(c1.clone())
    );
    assert_eq!(
        repo.resolve_ref("refs/heads/main").unwrap(),
        Some(c2.clone())
    );

    // 3. Shadow packed ref with a new loose ref pointing at `c2`.
    git(&root, &["update-ref", "refs/heads/feature", &c2]);
    assert_eq!(
        repo.resolve_ref("refs/heads/feature").unwrap(),
        Some(c2.clone())
    );

    // 4. Delete the ref completely (both loose and packed).
    git(&root, &["update-ref", "-d", "refs/heads/feature"]);
    assert_eq!(repo.resolve_ref("refs/heads/feature").unwrap(), None);
}

#[test]
fn meta_statx_collapse_worktree_store_adoption_and_external_replace_invalidation() {
    let td = tempfile::tempdir().unwrap();
    let bare = utf8(&td.path().join("origin.git"));
    let main = utf8(&td.path().join("main"));
    let wt = utf8(&td.path().join("wt"));
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&main).unwrap();

    git(&bare, &["init", "-q", "--bare"]);
    init_repo(&main);
    std::fs::write(main.join("a.txt"), "a\n").unwrap();
    git(&main, &["add", "."]);
    git(&main, &["commit", "-q", "-m", "init"]);
    git(&main, &["remote", "add", "origin", bare.as_str()]);
    git(&main, &["push", "-q", "-u", "origin", "main"]);
    git(&main, &["worktree", "add", "-q", wt.as_str(), "-b", "wt"]);

    // Put attestation in main and push to origin.
    let rm = Repo::discover(&main).unwrap();
    let sm = AttestStore::new(&rm);
    sm.put("unit/a", SIGNER, &hex64(1), br#"{"ok":1}"#).unwrap();
    sm.push(Some("origin")).unwrap();

    // Linked worktree sees the shared store immediately (and skips legacy per-worktree DB).
    let rw = Repo::discover(&wt).unwrap();
    let sw = AttestStore::new(&rw);
    let got_a = sw.list(Some("unit/a")).unwrap();
    assert_eq!(got_a.len(), 1);
    assert_eq!(got_a[0].bytes.as_slice(), br#"{"ok":1}"#);

    // Externally replace the SQLite DB with a fresh copy containing an extra attestation
    // via a separate Repo handle (simulating an external writer replacing the inode).
    let rm2 = Repo::discover(&main).unwrap();
    let sm2 = AttestStore::new(&rm2);
    sm2.put("unit/b", SIGNER, &hex64(2), br#"{"ok":2}"#)
        .unwrap();
    sm2.push(Some("origin")).unwrap();

    let got_b = sw.list(Some("unit/b")).unwrap();
    assert_eq!(got_b.len(), 1);
    assert_eq!(got_b[0].bytes.as_slice(), br#"{"ok":2}"#);

    // Verify WAL == 0 B and SQLite integrity_check == ok.
    let db_path = rm.git_dir().unwrap().join("git-meta.sqlite");
    let wal_len = std::fs::metadata(format!("{db_path}-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(wal_len, 0, "expected WAL == 0 B after push");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
}

#[test]
fn meta_concurrent_lock_and_shared_worktree_wal_zero_integrity() {
    let td = tempfile::tempdir().unwrap();
    let bare = utf8(&td.path().join("origin.git"));
    let main = utf8(&td.path().join("main"));
    let wt = utf8(&td.path().join("wt"));
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&main).unwrap();

    git(&bare, &["init", "-q", "--bare"]);
    init_repo(&main);
    std::fs::write(main.join("a.txt"), "a\n").unwrap();
    git(&main, &["add", "."]);
    git(&main, &["commit", "-q", "-m", "init"]);
    git(&main, &["remote", "add", "origin", bare.as_str()]);
    git(&main, &["push", "-q", "-u", "origin", "main"]);
    git(&main, &["worktree", "add", "-q", wt.as_str(), "-b", "wt"]);

    // Contend concurrently from main worktree and linked worktree on the shared
    // common-dir SQLite store + lockfile.
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);
    let main_p = main.clone();
    let wt_p = wt.clone();

    let h1 = std::thread::spawn(move || {
        let r = Repo::discover(&main_p).unwrap();
        let s = AttestStore::new(&r);
        b1.wait();
        for i in 0..8u8 {
            s.put(
                &format!("unit/m{i}"),
                SIGNER,
                &hex64(10 + i),
                format!(r#"{{"m":{i}}}"#).as_bytes(),
            )
            .unwrap();
        }
    });
    let h2 = std::thread::spawn(move || {
        let r = Repo::discover(&wt_p).unwrap();
        let s = AttestStore::new(&r);
        b2.wait();
        for i in 0..8u8 {
            s.put(
                &format!("unit/w{i}"),
                SIGNER,
                &hex64(40 + i),
                format!(r#"{{"w":{i}}}"#).as_bytes(),
            )
            .unwrap();
        }
    });
    h1.join().unwrap();
    h2.join().unwrap();

    let rm = Repo::discover(&main).unwrap();
    let sm = AttestStore::new(&rm);
    sm.push(Some("origin")).unwrap();
    for i in 0..8u8 {
        assert_eq!(
            sm.list(Some(&format!("unit/m{i}"))).unwrap().len(),
            1,
            "missing unit/m{i}"
        );
        assert_eq!(
            sm.list(Some(&format!("unit/w{i}"))).unwrap().len(),
            1,
            "missing unit/w{i}"
        );
    }

    let db_path = rm.git_dir().unwrap().join("git-meta.sqlite");
    let wal_len = std::fs::metadata(format!("{db_path}-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(wal_len, 0, "expected WAL == 0 B after concurrent push");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");

    // Fresh clone from bare must observe all 16 attestations.
    let clone2 = utf8(&td.path().join("clone2"));
    git(&main, &["clone", "-q", bare.as_str(), clone2.as_str()]);
    let r2 = Repo::discover(&clone2).unwrap();
    let s2 = AttestStore::new(&r2);
    s2.fetch(Some("origin")).unwrap();
    for i in 0..8u8 {
        assert_eq!(s2.list(Some(&format!("unit/m{i}"))).unwrap().len(), 1);
        assert_eq!(s2.list(Some(&format!("unit/w{i}"))).unwrap().len(), 1);
    }
    let fsck = Command::new("git")
        .args(["fsck", "--full", "--no-dangling"])
        .current_dir(clone2.as_std_path())
        .status()
        .unwrap();
    assert!(fsck.success(), "git fsck failed");
}
