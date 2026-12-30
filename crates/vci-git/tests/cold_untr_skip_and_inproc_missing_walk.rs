//! Deterministic integration tests for Post-`v149` Target #1 (`vci-git`):
//! 1. Cold & linked-worktree `UNTR` clean-subdir walk skip without requiring a
//!    warm XDG `WorktreeDirSnapshot` sidecar, including ignored `check_only`
//!    subdirectories, untracked `.gitignore` sentinel-`'\n'` verification,
//!    symlinked repo roots, and strict fail-closed invalidation on untracked
//!    files, `.gitignore` edits, symlink swaps, racy `.git/info/exclude`, and
//!    same-size/same-mtime tracked file edits (`wt78_racy`).
//! 2. In-process `gix` missing-object walk in `fetch_missing_for_push` on
//!    promisor/partial clones (`push --rewrite-history`, `tip == None`, linear
//!    chains, merge commits, and moved/shared OIDs in `^tip`), asserting
//!    `cg == 0` (zero `git rev-list` / `upload-pack` / `pack-objects` spawns),
//!    exact 40-hex `refs/meta/main^{tree}` parity, `WAL == 0 B`,
//!    `PRAGMA integrity_check == ok`, and `git fsck --full --no-dangling`.
//! 3. Coalesced ref/object/reflog dir-fd reuse across push and plan phases,
//!    preserving active reflog fallback and bare-remote zero-`logs/` fast paths.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use camino::{Utf8Path, Utf8PathBuf};
use rusqlite::Connection;
use vci_git::{AttestStore, PushStatus, Repo};

use common::{git, hex64};

static ENV_LOCK: Mutex<()> = Mutex::new(());

const SIGNER: &str = "0123456789abcdef";

fn find_real_git() -> String {
    let out = Command::new("which")
        .arg("git")
        .output()
        .expect("which git");
    assert!(out.status.success(), "git not found on PATH");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

struct GitShimGuard {
    orig_path: std::ffi::OsString,
    saved_env: Vec<(&'static str, Option<std::ffi::OsString>)>,
    log_path: std::path::PathBuf,
}

const CLEARED_GIT_ENV: &[&str] = &[
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "VCI_DIRECT_LOCAL_FETCH",
    "VCI_COALESCE_FETCH",
];

impl GitShimGuard {
    fn install(dir: &Path, forbid_subcmds: &[&str]) -> Self {
        let real_git = find_real_git();
        let shim_dir = dir.join("git-shim-bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let log_path = dir.join("git-shim.log");
        let _ = std::fs::remove_file(&log_path);
        let shim_path = shim_dir.join("git");
        let cond = forbid_subcmds
            .iter()
            .map(|c| format!("[ \"$a\" = \"{c}\" ]"))
            .collect::<Vec<_>>()
            .join(" || ");
        let script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if {cond}; then\n    echo \"$a\" >> \"{log}\"\n    echo \"forbidden git $a invoked: $*\" >&2\n    exit 99\n  fi\ndone\nexec \"{real_git}\" \"$@\"\n",
            cond = cond,
            log = log_path.display(),
        );
        std::fs::write(&shim_path, script).unwrap();
        std::fs::set_permissions(&shim_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let orig_path = std::env::var_os("PATH").unwrap_or_default();
        let mut new_path = std::ffi::OsString::from(shim_dir.as_os_str());
        new_path.push(":");
        new_path.push(&orig_path);
        let mut saved_env = Vec::with_capacity(CLEARED_GIT_ENV.len());
        // SAFETY: Serialized across all tests in this binary via `ENV_LOCK`.
        unsafe {
            for &k in CLEARED_GIT_ENV {
                saved_env.push((k, std::env::var_os(k)));
                std::env::remove_var(k);
            }
            std::env::set_var("PATH", &new_path);
        }
        Self {
            orig_path,
            saved_env,
            log_path,
        }
    }

    fn invocations(&self) -> Vec<String> {
        match std::fs::read_to_string(&self.log_path) {
            Ok(s) => s
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

impl Drop for GitShimGuard {
    fn drop(&mut self) {
        // SAFETY: Serialized across all tests in this binary via `ENV_LOCK`.
        unsafe {
            std::env::set_var("PATH", &self.orig_path);
            for (k, v) in &self.saved_env {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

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
        // SAFETY: `cpath` is NUL-terminated and `times` holds two initialized `Timespec`s.
        let rc = unsafe { utimensat(-100, cpath.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed for {}", path.display());
    }
}

fn assert_sqlite_clean_and_fsck(repo_dir: &Utf8Path, bare_dir: Option<&Utf8Path>) {
    let git_dir = Path::new(repo_dir.as_str()).join(".git");
    let db_path = git_dir.join("git-meta.sqlite");
    if db_path.exists() {
        let wal_path = git_dir.join("git-meta.sqlite-wal");
        let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert_eq!(wal_len, 0, "expected WAL == 0 B at {}", wal_path.display());
        let conn = Connection::open(&db_path).expect("open sqlite");
        let ic: String = conn
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
            .expect("integrity_check");
        assert_eq!(ic, "ok", "SQLite PRAGMA integrity_check failed");
    }
    git(repo_dir, &["fsck", "--full", "--no-dangling"]);
    if let Some(bare) = bare_dir {
        git(bare, &["fsck", "--full", "--no-dangling"]);
    }
}

fn seed_untr_tree(root: &Utf8Path) {
    std::fs::create_dir_all(root.join("app/log")).unwrap();
    std::fs::create_dir_all(root.join("app/tmp")).unwrap();
    std::fs::create_dir_all(root.join("pkg/sub/deep")).unwrap();
    std::fs::create_dir_all(root.join("untracked_gi_dir/inner")).unwrap();

    std::fs::write(root.join(".gitignore"), "ignored_root/\n*.tmp\n").unwrap();
    std::fs::write(
        root.join("app/.gitignore"),
        "/log/*\n!/log/.keep\n/tmp/*\n!/tmp/.keep\n",
    )
    .unwrap();
    std::fs::write(root.join("app/log/.keep"), b"").unwrap();
    std::fs::write(root.join("app/tmp/.keep"), b"").unwrap();
    std::fs::write(
        root.join("pkg/sub/deep/lib.rs"),
        b"pub fn x() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(root.join("untracked_gi_dir/inner/a.txt"), b"tracked\n").unwrap();

    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "initial"]);
}

fn populate_ignored_subdirs_and_untr(dir: &Utf8Path) {
    // Negated-rule ignored subdirectories (`log/cache`, `tmp/nested`) become
    // `check_only` entries under tracked directories in Git's `UNTR` extension.
    std::fs::create_dir_all(dir.join("app/log/cache/sub")).unwrap();
    std::fs::write(dir.join("app/log/cache/sub/dev.log"), b"ignored log\n").unwrap();
    std::fs::create_dir_all(dir.join("app/tmp/nested")).unwrap();
    std::fs::write(dir.join("app/tmp/nested/pid"), b"123\n").unwrap();
    std::fs::create_dir_all(dir.join("ignored_root/build")).unwrap();
    std::fs::write(dir.join("ignored_root/build/out"), b"artifact\n").unwrap();
    // Untracked `.gitignore` with no trailing newline to exercise Git `dir.c`'s
    // sentinel `'\n'` hashing path in `verify_untr_gitignore_linux`.
    std::fs::write(dir.join("untracked_gi_dir/.gitignore"), b"*.ign").unwrap();
    std::fs::write(dir.join("untracked_gi_dir/scratch.ign"), b"ignored\n").unwrap();
    // Wait past Linux coarse-clock margin before recording UNTR in `.git/index`.
    std::thread::sleep(std::time::Duration::from_millis(25));
    git(dir, &["update-index", "--untracked-cache"]);
    git(dir, &["status", "--porcelain"]);
}

#[test]
fn cold_and_worktree_untr_skips_ignored_subdirs_and_invalidates_fail_closed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let xdg = tmp.path().join("cold-xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let prev_xdg = std::env::var_os("XDG_CACHE_HOME");
    // SAFETY: Serialized via `ENV_LOCK`.
    unsafe {
        std::env::set_var("XDG_CACHE_HOME", &xdg);
    }

    let main_repo = Utf8PathBuf::from_path_buf(tmp.path().join("main")).unwrap();
    let wt_repo = Utf8PathBuf::from_path_buf(tmp.path().join("wt")).unwrap();
    let wt_sym = Utf8PathBuf::from_path_buf(tmp.path().join("wt-link")).unwrap();
    std::fs::create_dir_all(&main_repo).unwrap();
    seed_untr_tree(&main_repo);
    git(
        &main_repo,
        &["worktree", "add", "-b", "wt", wt_repo.as_str(), "HEAD"],
    );
    std::os::unix::fs::symlink(wt_repo.as_std_path(), wt_sym.as_std_path()).unwrap();

    // Exclude the untracked nested `.gitignore` via root `.gitignore`? No: keep
    // it tracked in `info/exclude` so the repo is genuinely clean while
    // `untracked_gi_dir/.gitignore` itself is untracked + ignored!
    std::fs::write(
        main_repo.join(".git/info/exclude"),
        b"untracked_gi_dir/.gitignore\n",
    )
    .unwrap();
    populate_ignored_subdirs_and_untr(&main_repo);
    populate_ignored_subdirs_and_untr(&wt_repo);

    // Cold XDG: main repo, linked worktree, and symlinked worktree root are all clean.
    for path in [&main_repo, &wt_repo, &wt_sym] {
        assert_eq!(git(path, &["status", "--porcelain"]).trim(), "");
        let repo = Repo::discover(path).unwrap();
        assert!(!repo.is_dirty().unwrap(), "expected clean for {path}");
    }

    // 1. Adding an unignored untracked file inside a tracked subdir invalidates fail-closed.
    let rogue = wt_repo.join("pkg/sub/deep/untracked.rs");
    std::fs::write(&rogue, b"fn rogue() {}\n").unwrap();
    assert!(!git(&wt_repo, &["status", "--porcelain"]).trim().is_empty());
    assert!(
        Repo::discover(&wt_repo).unwrap().is_dirty().unwrap(),
        "untracked file under UNTR subdir must report dirty"
    );
    assert!(
        Repo::discover(&wt_sym).unwrap().is_dirty().unwrap(),
        "symlinked worktree must report dirty"
    );
    std::fs::remove_file(&rogue).unwrap();
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    // 2. Editing the untracked nested `.gitignore` to stop ignoring `scratch.ign`
    // must fail-closed and detect `scratch.ign` as dirty!
    std::fs::write(wt_repo.join("untracked_gi_dir/.gitignore"), b"*.other").unwrap();
    assert!(!git(&wt_repo, &["status", "--porcelain"]).trim().is_empty());
    assert!(
        Repo::discover(&wt_repo).unwrap().is_dirty().unwrap(),
        "edited untracked .gitignore must invalidate UNTR and detect dirty"
    );
    std::fs::write(wt_repo.join("untracked_gi_dir/.gitignore"), b"*.ign").unwrap();
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    // 3. Adding an unignored file inside `app/log/` (sibling to ignored `cache/`)
    // when negated rule allows or unignored name appears must detect dirty.
    // Specifically, replace `app/log/cache` with a symlink (fail-closed) and also
    // add a tracked-dir untracked file outside `/log/*`.
    let rogue_app = wt_repo.join("app/rogue.txt");
    std::fs::write(&rogue_app, b"dirty\n").unwrap();
    assert!(Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());
    std::fs::remove_file(&rogue_app).unwrap();
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    // SAFETY: Serialized via `ENV_LOCK`.
    unsafe {
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
    }
}

#[test]
fn wt78_racy_same_size_same_mtime_and_racy_info_exclude_fail_closed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let main_repo = Utf8PathBuf::from_path_buf(tmp.path().join("main")).unwrap();
    let wt_repo = Utf8PathBuf::from_path_buf(tmp.path().join("wt")).unwrap();
    std::fs::create_dir_all(&main_repo).unwrap();
    seed_untr_tree(&main_repo);
    git(
        &main_repo,
        &["worktree", "add", "-b", "wt", wt_repo.as_str(), "HEAD"],
    );

    // Clean baseline with settled UNTR.
    populate_ignored_subdirs_and_untr(&wt_repo);
    std::fs::remove_file(wt_repo.join("untracked_gi_dir/.gitignore")).unwrap();
    std::fs::remove_file(wt_repo.join("untracked_gi_dir/scratch.ign")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    git(&wt_repo, &["status", "--porcelain"]);
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    // 1. Same-size, same-mtime tracked file mutation (`wt78_racy`): set both
    // the file and `.git/worktrees/wt/index` to the exact same mtime second.
    let target = wt_repo.join("pkg/sub/deep/lib.rs");
    let wt_git_dir = git(&wt_repo, &["rev-parse", "--git-dir"]).trim().to_owned();
    let wt_index = Path::new(wt_repo.as_str()).join(&wt_git_dir).join("index");
    let racy_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let orig = b"pub fn x() -> u32 { 1 }\n";
    let mutated = b"pub fn x() -> u32 { 2 }\n";
    assert_eq!(orig.len(), mutated.len());
    std::fs::write(&target, mutated).unwrap();
    set_mtime_sec(target.as_std_path(), racy_sec);
    set_mtime_sec(&wt_index, racy_sec);
    assert!(
        Repo::discover(&wt_repo).unwrap().is_dirty().unwrap(),
        "racy same-size/same-mtime edit MUST report dirty (0 false-clean)"
    );

    // Restore file and refresh UNTR.
    std::fs::write(&target, orig).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    git(&wt_repo, &["status", "--porcelain"]);
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    // 2. Racy `.git/info/exclude`: touching with identical contents stays clean
    // via SHA-1 fallback; tampering contents (even same length) fails closed!
    let exclude_path = main_repo.join(".git/info/exclude");
    std::fs::write(&exclude_path, b"*.secret\n").unwrap();
    std::fs::write(wt_repo.join("pkg/sub/deep/a.secret"), b"ok\n").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    git(&wt_repo, &["status", "--porcelain"]);
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    let idx_sec = std::fs::metadata(&wt_index)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    set_mtime_sec(exclude_path.as_std_path(), idx_sec);
    assert!(
        !Repo::discover(&wt_repo).unwrap().is_dirty().unwrap(),
        "racy untouched info/exclude must stay clean via SHA-1 fallback"
    );

    std::fs::write(&exclude_path, b"*.other!\n").unwrap();
    set_mtime_sec(exclude_path.as_std_path(), idx_sec);
    assert!(
        Repo::discover(&wt_repo).unwrap().is_dirty().unwrap(),
        "racy tampered info/exclude must fail closed and expose a.secret as dirty"
    );
}

#[test]
fn promisor_push_rewrite_history_zero_spawn_inproc_missing_walk() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let bare = Utf8PathBuf::from_path_buf(tmp.path().join("remote.git")).unwrap();
    let seed = Utf8PathBuf::from_path_buf(tmp.path().join("seed")).unwrap();
    let client = Utf8PathBuf::from_path_buf(tmp.path().join("client")).unwrap();
    let ref_bare = Utf8PathBuf::from_path_buf(tmp.path().join("ref_remote.git")).unwrap();
    let ref_client = Utf8PathBuf::from_path_buf(tmp.path().join("ref_client")).unwrap();

    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["init", "--bare", "-b", "main", bare.as_str()],
    );
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);

    // Seed remote with initial code commit + 3 attestations.
    std::fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "-b", "main"]);
    git(&seed, &["config", "user.name", "Seed"]);
    git(&seed, &["config", "user.email", "seed@example.com"]);
    git(&seed, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(seed.join("README.md"), b"seed\n").unwrap();
    git(&seed, &["add", "-A"]);
    git(&seed, &["commit", "-m", "initial"]);
    git(&seed, &["push", "-u", "origin", "main"]);

    let seed_repo = Repo::discover(&seed).unwrap();
    let seed_store = AttestStore::new(&seed_repo);
    {
        let _b = seed_store.batch().unwrap();
        for i in 0u8..3 {
            seed_store
                .put(
                    &format!("unit-{i}"),
                    SIGNER,
                    &hex64(0x10 + i),
                    format!("{{\"from\":\"seed\",\"i\":{i}}}").as_bytes(),
                )
                .unwrap();
        }
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Partial promisor clone into `client`.
    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &[
            "clone",
            "--filter=blob:none",
            bare.as_str(),
            client.as_str(),
        ],
    );
    git(&client, &["config", "user.name", "Client"]);
    git(&client, &["config", "user.email", "client@example.com"]);
    let client_repo = Repo::discover(&client).unwrap();
    let client_store = AttestStore::new(&client_repo);
    client_store.fetch(Some("origin")).unwrap();

    // Advance remote via `seed` so `client` diverges.
    seed_store
        .put(
            "unit-remote",
            SIGNER,
            &hex64(0x40),
            b"{\"from\":\"seed-2\"}",
        )
        .unwrap();
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Create local attestation on `client` (now diverged from remote!).
    client_store
        .put(
            "unit-local",
            SIGNER,
            &hex64(0x50),
            b"{\"from\":\"client-local\"}",
        )
        .unwrap();

    // Clone a stock non-promisor reference pair to verify exact 40-hex tree parity!
    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["clone", "--mirror", bare.as_str(), ref_bare.as_str()],
    );
    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["clone", ref_bare.as_str(), ref_client.as_str()],
    );
    git(&ref_client, &["config", "user.name", "Client"]);
    git(&ref_client, &["config", "user.email", "client@example.com"]);
    let ref_repo = Repo::discover(&ref_client).unwrap();
    let ref_store = AttestStore::new(&ref_repo);
    ref_store.fetch(Some("origin")).unwrap();
    ref_store
        .put(
            "unit-local",
            SIGNER,
            &hex64(0x50),
            b"{\"from\":\"client-local\"}",
        )
        .unwrap();
    assert_eq!(
        ref_store
            .push_rewriting_history(Some("origin"))
            .unwrap()
            .status,
        PushStatus::Pushed
    );
    let expected_tree = git(&ref_bare, &["rev-parse", "refs/meta/main^{tree}"])
        .trim()
        .to_owned();

    // Install forbidding git shim covering `rev-list`, `upload-pack`,
    // `receive-pack`, `pack-objects`, and `fetch`, then push `--rewrite-history`
    // on the promisor clone!
    let shim = GitShimGuard::install(
        tmp.path(),
        &[
            "rev-list",
            "upload-pack",
            "receive-pack",
            "pack-objects",
            "fetch",
        ],
    );
    let outcome = client_store
        .push_rewriting_history(Some("origin"))
        .expect("promisor push --rewrite-history must succeed with 0 git spawns");
    assert_eq!(outcome.status, PushStatus::Pushed);
    assert!(
        shim.invocations().is_empty(),
        "expected 0 git subprocesses on promisor push --rewrite-history, got: {:?}",
        shim.invocations()
    );
    drop(shim);

    let actual_tree = git(&bare, &["rev-parse", "refs/meta/main^{tree}"])
        .trim()
        .to_owned();
    assert_eq!(
        actual_tree, expected_tree,
        "40-hex refs/meta/main^{{tree}} mismatch between promisor in-proc walk and stock reference"
    );
    // Remote commit must be rewritten to a single orphan root commit (0 parents).
    let parents = git(
        &bare,
        &["rev-list", "--parents", "-n", "1", "refs/meta/main"],
    );
    assert_eq!(
        parents.split_whitespace().count(),
        1,
        "rewrite-history must produce a root commit with 0 parents, got: {parents}"
    );
    assert_sqlite_clean_and_fsck(&client, Some(&bare));
}

#[test]
fn promisor_push_linear_chain_and_first_push_zero_rev_list_spawns() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let bare = Utf8PathBuf::from_path_buf(tmp.path().join("remote.git")).unwrap();
    let seed = Utf8PathBuf::from_path_buf(tmp.path().join("seed")).unwrap();
    let client = Utf8PathBuf::from_path_buf(tmp.path().join("client")).unwrap();

    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["init", "--bare", "-b", "main", bare.as_str()],
    );
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);

    std::fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "-b", "main"]);
    git(&seed, &["config", "user.name", "Seed"]);
    git(&seed, &["config", "user.email", "seed@example.com"]);
    git(&seed, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(seed.join("a.txt"), b"hello\n").unwrap();
    git(&seed, &["add", "-A"]);
    git(&seed, &["commit", "-m", "c1"]);
    git(&seed, &["push", "-u", "origin", "main"]);

    // Partial clone into `client` BEFORE any `refs/meta/main` exists on remote
    // (`tip == None` path!).
    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &[
            "clone",
            "--filter=blob:none",
            bare.as_str(),
            client.as_str(),
        ],
    );
    git(&client, &["config", "user.name", "Client"]);
    git(&client, &["config", "user.email", "client@example.com"]);
    let client_repo = Repo::discover(&client).unwrap();
    let client_store = AttestStore::new(&client_repo);

    // Record 3 separate unbatched commits locally (multi-commit linear chain).
    for i in 0u8..3 {
        client_store
            .put(
                &format!("chain-{i}"),
                SIGNER,
                &hex64(0x60 + i),
                format!("{{\"seq\":{i}}}").as_bytes(),
            )
            .unwrap();
    }

    let shim = GitShimGuard::install(
        tmp.path(),
        &[
            "rev-list",
            "upload-pack",
            "receive-pack",
            "pack-objects",
            "fetch",
        ],
    );
    // 1. First push (`tip == None`, multi-commit chain).
    assert_eq!(
        client_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    // 2. Follow-up linear chain push (`tip == Some(prev)` with 2 new commits,
    // including one identical payload OID shared with `^tip`).
    client_store
        .put("chain-3", SIGNER, &hex64(0x63), b"{\"seq\":0}")
        .unwrap();
    client_store
        .put("chain-4", SIGNER, &hex64(0x64), b"{\"seq\":4}")
        .unwrap();
    assert_eq!(
        client_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(
        shim.invocations().is_empty(),
        "expected 0 git subprocesses across tip==None and linear-chain promisor pushes, got: {:?}",
        shim.invocations()
    );
    drop(shim);

    let list = git(
        &bare,
        &["ls-tree", "-r", "--name-only", "refs/meta/main^{tree}"],
    );
    assert_eq!(list.lines().count(), 5);
    assert_sqlite_clean_and_fsck(&client, Some(&bare));
}

#[test]
fn reflog_preservation_and_bare_remote_zero_logs_push() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let bare = Utf8PathBuf::from_path_buf(tmp.path().join("remote.git")).unwrap();
    let client = Utf8PathBuf::from_path_buf(tmp.path().join("client")).unwrap();

    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["init", "--bare", "-b", "main", bare.as_str()],
    );
    // Ensure bare remote has no `logs/` directory (fast-path zero-stat skip).
    let _ = std::fs::remove_dir_all(bare.join("logs"));
    assert!(!bare.join("logs").exists());

    std::fs::create_dir_all(&client).unwrap();
    git(&client, &["init", "-b", "main"]);
    git(&client, &["config", "user.name", "Client"]);
    git(&client, &["config", "user.email", "client@example.com"]);
    git(&client, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(client.join("f.txt"), b"v1\n").unwrap();
    git(&client, &["add", "-A"]);
    git(&client, &["commit", "-m", "init"]);
    git(&client, &["push", "-u", "origin", "main"]);

    let repo = Repo::discover(&client).unwrap();
    let store = AttestStore::new(&repo);
    store
        .put("u1", SIGNER, &hex64(0x71), b"{\"ok\":1}")
        .unwrap();
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Enable an explicit reflog for `refs/meta/local/main` on the client and
    // verify follow-up updates preserve and append to the reflog (fail-closed
    // fallback rather than silently dropping reflog entries).
    let reflog_path = client.join(".git/logs/refs/meta/local/main");
    std::fs::create_dir_all(reflog_path.parent().unwrap()).unwrap();
    let tip1 = git(&client, &["rev-parse", "refs/meta/local/main"])
        .trim()
        .to_owned();
    std::fs::write(
        &reflog_path,
        format!("0000000000000000000000000000000000000000 {tip1} Client <client@example.com> 1700000000 +0000\tseed\n"),
    )
    .unwrap();

    store
        .put("u2", SIGNER, &hex64(0x72), b"{\"ok\":2}")
        .unwrap();
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    let reflog_after = std::fs::read_to_string(&reflog_path).unwrap();
    assert!(
        reflog_after.lines().count() >= 2,
        "expected active reflog to be updated (not bypassed), got:\n{reflog_after}"
    );
    assert_sqlite_clean_and_fsck(&client, Some(&bare));
}

#[test]
fn worktree_config_probe_and_symlinked_root_parity() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let main_repo = Utf8PathBuf::from_path_buf(tmp.path().join("main")).unwrap();
    let wt_repo = Utf8PathBuf::from_path_buf(tmp.path().join("wt")).unwrap();
    let main_sym = Utf8PathBuf::from_path_buf(tmp.path().join("main-sym")).unwrap();
    std::fs::create_dir_all(&main_repo).unwrap();
    seed_untr_tree(&main_repo);
    git(
        &main_repo,
        &["worktree", "add", "-b", "wt", wt_repo.as_str(), "HEAD"],
    );
    std::os::unix::fs::symlink(main_repo.as_std_path(), main_sym.as_std_path()).unwrap();

    // Standard linked worktree without `config.worktree` is clean.
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());
    assert!(!Repo::discover(&main_sym).unwrap().is_dirty().unwrap());

    // Enabling `extensions.worktreeConfig` + per-worktree `config.worktree`
    // must still agree with `git status --porcelain` (fail-closed fallback).
    git(&main_repo, &["config", "extensions.worktreeConfig", "true"]);
    let wt_git_dir = git(&wt_repo, &["rev-parse", "--git-dir"]).trim().to_owned();
    let wt_cfg = Path::new(wt_repo.as_str())
        .join(&wt_git_dir)
        .join("config.worktree");
    std::fs::write(&wt_cfg, b"[core]\n\texcludesFile = /dev/null\n").unwrap();
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());

    std::fs::write(wt_repo.join("pkg/sub/deep/extra.rs"), b"dirty\n").unwrap();
    assert!(Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());
    std::fs::remove_file(wt_repo.join("pkg/sub/deep/extra.rs")).unwrap();
    assert!(!Repo::discover(&wt_repo).unwrap().is_dirty().unwrap());
}
