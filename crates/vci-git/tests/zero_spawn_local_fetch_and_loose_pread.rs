//! Deterministic zero-sleep integration tests for Post-`v138` Target #1 (`vci-git`):
//! 1. Zero-spawn local-bare & local-worktree no-op / missing-ref `fetch_v2` fast path
//!    without `uploadpack.allowFilter = true` (including `packed-refs`).
//! 2. Diverged / updated remote without `uploadpack.allowFilter` falling back cleanly
//!    to `git upload-pack` with exact `refs/meta/main^{tree}` parity.
//! 3. Fail-closed fallback to `git upload-pack` on `objects/info/alternates`,
//!    `uploadpack.hideRefs`, symlinked remote dir, symlinked loose ref, corrupt `HEAD`,
//!    and `reftable` storage.
//! 4. Linux `O_PATH` + `/proc/self/fd` `Repo::discover` symlink & error parity.
//! 5. Uninit `pread64` loose commit parent parsing (`merge_base`, `only_on`, `repo_id`).
//! 6. Folded `O_NOFOLLOW` + `fstat` + `pread64` tracked worktree hashing across
//!    regular, empty, `> 64 KiB`, executable-bit, symlink, and same-tick racy edits.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use camino::{Utf8Path, Utf8PathBuf};
use vci_git::{AttestStore, PushStatus, Repo};

use common::{git, git_raw, hex64};

static PATH_ENV_LOCK: Mutex<()> = Mutex::new(());

const SIGNER: &str = "0123456789abcdef";

fn find_real_git() -> String {
    let out = Command::new("which")
        .arg("git")
        .output()
        .expect("which git");
    assert!(out.status.success(), "git not found on PATH");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Installs an executable `git` shim ahead of `PATH` that logs any `upload-pack`
/// or `fetch` subcommand invocation and optionally aborts when `forbid` is set.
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
    fn install(dir: &Path, forbid: bool) -> Self {
        let real_git = find_real_git();
        let shim_dir = dir.join("git-shim-bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let log_path = dir.join("git-shim.log");
        let _ = std::fs::remove_file(&log_path);
        let shim_path = shim_dir.join("git");
        let script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"upload-pack\" ] || [ \"$a\" = \"fetch\" ]; then\n    echo \"$a\" >> \"{log}\"\n    if [ \"{forbid}\" = \"1\" ]; then\n      echo \"forbidden git $a invoked\" >&2\n      exit 99\n    fi\n  fi\ndone\nexec \"{real_git}\" \"$@\"\n",
            log = log_path.display(),
            forbid = if forbid { "1" } else { "0" },
        );
        std::fs::write(&shim_path, script).unwrap();
        std::fs::set_permissions(&shim_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let orig_path = std::env::var_os("PATH").unwrap_or_default();
        let mut new_path = std::ffi::OsString::from(shim_dir.as_os_str());
        new_path.push(":");
        new_path.push(&orig_path);
        let mut saved_env = Vec::with_capacity(CLEARED_GIT_ENV.len());
        // SAFETY: Serialized across all tests in this binary via `PATH_ENV_LOCK`.
        unsafe {
            std::env::set_var("PATH", new_path);
            for &k in CLEARED_GIT_ENV {
                saved_env.push((k, std::env::var_os(k)));
                std::env::remove_var(k);
            }
            std::env::set_var("GIT_CONFIG_GLOBAL", "/dev/null");
            std::env::set_var("GIT_CONFIG_NOSYSTEM", "1");
        }
        Self {
            orig_path,
            saved_env,
            log_path,
        }
    }

    fn read_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn clear_log(&self) {
        let _ = std::fs::remove_file(&self.log_path);
    }
}

impl Drop for GitShimGuard {
    fn drop(&mut self) {
        // SAFETY: Serialized across all tests in this binary via `PATH_ENV_LOCK`.
        unsafe {
            std::env::set_var("PATH", &self.orig_path);
            for (k, v) in &self.saved_env {
                if let Some(val) = v {
                    std::env::set_var(k, val);
                } else {
                    std::env::remove_var(k);
                }
            }
        }
    }
}

fn init_bare_without_allow_filter(dir: &Utf8Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "--bare"]);
    git(dir, &["config", "gc.auto", "0"]);
}

fn init_clone(remote: &Utf8Path, clone_dir: &Utf8Path) {
    std::fs::create_dir_all(clone_dir).unwrap();
    git(clone_dir, &["init", "-q", "-b", "main"]);
    git(clone_dir, &["config", "user.name", "vci-test"]);
    git(clone_dir, &["config", "user.email", "vci-test@example.com"]);
    git(clone_dir, &["config", "gc.auto", "0"]);
    git(clone_dir, &["remote", "add", "origin", remote.as_str()]);
    std::fs::write(clone_dir.join("README.md"), "hello\n").unwrap();
    git(clone_dir, &["add", "README.md"]);
    git(clone_dir, &["commit", "-q", "-m", "init"]);
}

#[test]
fn local_bare_noop_and_missing_ref_fetch_zero_spawn_without_allow_filter() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = root.join("origin.git");
    let clone = root.join("clone");
    init_bare_without_allow_filter(&bare);
    init_clone(&bare, &clone);

    let repo = Repo::discover(&clone).unwrap();
    let store = AttestStore::new(&repo);

    // 1. Missing remote ref (`refs/meta/main` absent) with NO `uploadpack.allowFilter`:
    //    must complete with ZERO `git upload-pack` / `git fetch` spawns.
    {
        let shim = GitShimGuard::install(tmp.path(), true);
        let fetched = store.fetch(Some("origin")).unwrap();
        assert!(!fetched.found);
        assert_eq!(
            shim.read_log(),
            "",
            "missing-ref fast path must not spawn git"
        );
    }

    // Push an attestation so `refs/meta/main` exists on the bare remote.
    let key = hex64(1);
    store
        .put("tests/unit1", SIGNER, &key, b"payload-1")
        .unwrap();
    let pushed = store.push(Some("origin")).unwrap();
    assert_eq!(pushed.status, PushStatus::Pushed);

    // 2. No-op fetch and no-op push on plain bare remote (loose ref, no `allowFilter`):
    //    must complete with ZERO `git upload-pack` / `git fetch` spawns.
    {
        let shim = GitShimGuard::install(tmp.path(), true);
        let fetched = store.fetch(Some("origin")).unwrap();
        assert!(fetched.found);
        let pushed_noop = store.push(Some("origin")).unwrap();
        assert_eq!(pushed_noop.status, PushStatus::UpToDate);
        assert_eq!(shim.read_log(), "", "no-op fetch/push must not spawn git");
    }

    // 3. Explicit `uploadpack.allowFilter = false` + `packed-refs` (no loose ref):
    //    still resolves `UpToDate` with ZERO spawns.
    git(&bare, &["config", "uploadpack.allowFilter", "false"]);
    git(&bare, &["pack-refs", "--all"]);
    assert!(!bare.join("refs/meta/main").exists());
    {
        let shim = GitShimGuard::install(tmp.path(), true);
        let fetched = store.fetch(Some("origin")).unwrap();
        assert!(fetched.found);
        assert_eq!(
            shim.read_log(),
            "",
            "packed-refs no-op fetch must not spawn git"
        );
    }

    // 4. Non-bare local worktree remote without `uploadpack.allowFilter`:
    //    missing-ref and no-op fetch both run with ZERO spawns.
    let wt_remote = root.join("wt-remote");
    let wt_clone = root.join("wt-clone");
    init_clone(&bare, &wt_remote);
    init_clone(&wt_remote, &wt_clone);
    let wt_repo = Repo::discover(&wt_clone).unwrap();
    let wt_store = AttestStore::new(&wt_repo);
    {
        let shim = GitShimGuard::install(tmp.path(), true);
        let fetched = wt_store.fetch(Some("origin")).unwrap();
        assert!(!fetched.found);
        assert_eq!(
            shim.read_log(),
            "",
            "non-bare worktree missing-ref must not spawn git"
        );
    }
    wt_store
        .put("tests/wt1", SIGNER, &hex64(2), b"payload-wt")
        .unwrap();
    let pushed_wt = wt_store.push(Some("origin")).unwrap();
    assert_eq!(pushed_wt.status, PushStatus::Pushed);
    {
        let shim = GitShimGuard::install(tmp.path(), true);
        let fetched = wt_store.fetch(Some("origin")).unwrap();
        assert!(fetched.found);
        assert_eq!(
            shim.read_log(),
            "",
            "non-bare worktree no-op fetch must not spawn git"
        );
    }

    assert!(
        git_raw(&bare, &["fsck", "--full", "--no-dangling"])
            .status
            .success()
    );
    assert!(
        git_raw(&clone, &["fsck", "--full", "--no-dangling"])
            .status
            .success()
    );
}

#[test]
fn diverged_or_updated_local_remote_without_allow_filter_falls_back_to_upload_pack() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = root.join("origin.git");
    let clone_a = root.join("clone-a");
    let clone_b = root.join("clone-b");
    init_bare_without_allow_filter(&bare);
    init_clone(&bare, &clone_a);
    git(&clone_a, &["push", "-q", "origin", "main"]);
    git(&root, &["clone", "-q", bare.as_str(), clone_b.as_str()]);
    git(&clone_b, &["config", "user.name", "vci-test"]);
    git(&clone_b, &["config", "user.email", "vci-test@example.com"]);
    git(&clone_b, &["config", "gc.auto", "0"]);

    let repo_a = Repo::discover(&clone_a).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let repo_b = Repo::discover(&clone_b).unwrap();
    let store_b = AttestStore::new(&repo_b);

    // Seed initial attestation from A and sync B.
    store_a
        .put("tests/u10", SIGNER, &hex64(10), b"from-a-1")
        .unwrap();
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    assert!(store_b.fetch(Some("origin")).unwrap().found);

    // B pushes a new attestation (remote tip moves past A's `have_commits`).
    store_b
        .put("tests/u11", SIGNER, &hex64(11), b"from-b-2")
        .unwrap();
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // A fetches from remote without `allowFilter`: must fall back to `git upload-pack`
    // and pull B's attestation with exact tree parity.
    {
        let shim = GitShimGuard::install(tmp.path(), false);
        let fetched = store_a.fetch(Some("origin")).unwrap();
        assert!(fetched.found);
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "updated non-allowFilter remote must fall back to git upload-pack, got log: {log:?}"
        );
    }

    let mut envs = store_a.list(Some("tests/u11")).unwrap();
    store_a.read_values(&mut envs).unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].error, None);
    assert_eq!(envs[0].bytes.as_slice(), b"from-b-2");
    assert_eq!(
        git(&bare, &["rev-parse", "refs/meta/main^{tree}"]),
        git(&clone_a, &["rev-parse", "refs/meta/remotes/main^{tree}"]),
    );

    // Now that A is caught up again, a repeat fetch must take the zero-spawn fast path.
    {
        let shim = GitShimGuard::install(tmp.path(), true);
        let fetched = store_a.fetch(Some("origin")).unwrap();
        assert!(fetched.found);
        assert_eq!(shim.read_log(), "");
    }
}

#[test]
fn local_fetch_fast_path_fails_closed_on_alternates_hiderefs_symlinks_corrupt_head_and_reftable() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = root.join("origin.git");
    let clone = root.join("clone");
    init_bare_without_allow_filter(&bare);
    init_clone(&bare, &clone);

    let repo = Repo::discover(&clone).unwrap();
    let store = AttestStore::new(&repo);
    store
        .put("tests/u20", SIGNER, &hex64(20), b"val-20")
        .unwrap();
    assert_eq!(
        store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // (a) `objects/info/alternates` present -> must fail closed to `git upload-pack`.
    let alt_repo = root.join("alt.git");
    init_bare_without_allow_filter(&alt_repo);
    let alt_file = bare.join("objects/info/alternates");
    std::fs::create_dir_all(alt_file.parent().unwrap()).unwrap();
    std::fs::write(&alt_file, format!("{alt_repo}/objects\n")).unwrap();
    {
        let shim = GitShimGuard::install(tmp.path(), false);
        let fetched = store.fetch(Some("origin")).unwrap();
        assert!(fetched.found);
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "alternates must fail closed to git upload-pack, got: {log:?}"
        );
    }
    std::fs::remove_file(&alt_file).unwrap();

    // (b) `uploadpack.hideRefs = refs/meta` -> must fail closed to `git upload-pack`
    //     and observe the hidden ref as absent.
    git(&bare, &["config", "uploadpack.hideRefs", "refs/meta"]);
    {
        let shim = GitShimGuard::install(tmp.path(), false);
        let fetched = store.fetch(Some("origin")).unwrap();
        assert!(!fetched.found, "hidden refs/meta/main must appear absent");
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "hideRefs must fail closed to git upload-pack, got: {log:?}"
        );
    }
    git(&bare, &["config", "--unset", "uploadpack.hideRefs"]);

    // (c) Symlinked remote directory -> must fail closed to `git upload-pack`.
    let bare_link = root.join("origin-link.git");
    std::os::unix::fs::symlink(bare.as_std_path(), bare_link.as_std_path()).unwrap();
    git(&clone, &["remote", "add", "sym", bare_link.as_str()]);
    {
        let shim = GitShimGuard::install(tmp.path(), false);
        let fetched = store.fetch(Some("sym")).unwrap();
        assert!(fetched.found);
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "symlinked remote dir must fail closed to git upload-pack, got: {log:?}"
        );
    }

    // (d) Symlinked loose `refs/meta/main` -> must fail closed to `git upload-pack`.
    let ref_file = bare.join("refs/meta/main");
    let ref_target = bare.join("refs/meta/real-main");
    std::fs::rename(&ref_file, &ref_target).unwrap();
    std::os::unix::fs::symlink(ref_target.as_std_path(), ref_file.as_std_path()).unwrap();
    {
        let shim = GitShimGuard::install(tmp.path(), false);
        let _ = store.fetch(Some("origin"));
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "symlinked loose ref must fail closed to git upload-pack, got: {log:?}"
        );
    }
    std::fs::remove_file(&ref_file).unwrap();
    std::fs::rename(&ref_target, &ref_file).unwrap();

    // (e) Corrupt `HEAD` on remote -> must fail closed to `git upload-pack`.
    let orig_head = std::fs::read_to_string(bare.join("HEAD")).unwrap();
    std::fs::write(bare.join("HEAD"), "not-a-valid-head\n").unwrap();
    {
        let shim = GitShimGuard::install(tmp.path(), false);
        let _ = store.fetch(Some("origin"));
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "corrupt HEAD must fail closed to git upload-pack, got: {log:?}"
        );
    }
    std::fs::write(bare.join("HEAD"), orig_head).unwrap();

    // (f) Reftable remote -> must fail closed to `git upload-pack`.
    let rt_bare = root.join("reftable.git");
    std::fs::create_dir_all(&rt_bare).unwrap();
    let rt_init = git_raw(&rt_bare, &["init", "-q", "--bare", "--ref-format=reftable"]);
    if rt_init.status.success() {
        git(&clone, &["remote", "add", "rt", rt_bare.as_str()]);
        let shim = GitShimGuard::install(tmp.path(), false);
        let fetched = store.fetch(Some("rt")).unwrap();
        assert!(!fetched.found);
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "reftable remote must fail closed to git upload-pack, got: {log:?}"
        );
        shim.clear_log();
    } else {
        // Fallback synthetic reftable marker when stock git is older than 2.45.
        let syn_rt = root.join("reftable-synthetic.git");
        init_bare_without_allow_filter(&syn_rt);
        std::fs::create_dir_all(syn_rt.join("reftable")).unwrap();
        git(&clone, &["remote", "add", "rt", syn_rt.as_str()]);
        let shim = GitShimGuard::install(tmp.path(), false);
        let _ = store.fetch(Some("rt"));
        let log = shim.read_log();
        assert!(
            log.contains("upload-pack") || log.contains("fetch"),
            "reftable dir must fail closed to git upload-pack, got: {log:?}"
        );
    }
}

#[test]
fn opath_discover_symlink_parity_and_errors() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let real_repo = root.join("real/nested/repo");
    std::fs::create_dir_all(real_repo.join("sub/deep")).unwrap();
    git(&real_repo, &["init", "-q", "-b", "main"]);
    git(&real_repo, &["config", "user.name", "vci-test"]);
    git(
        &real_repo,
        &["config", "user.email", "vci-test@example.com"],
    );
    std::fs::write(real_repo.join("sub/deep/f.txt"), "x\n").unwrap();
    git(&real_repo, &["add", "."]);
    git(&real_repo, &["commit", "-q", "-m", "init"]);

    let canon_root =
        Utf8PathBuf::from_path_buf(std::fs::canonicalize(&real_repo).unwrap()).unwrap();

    // Nested symlink chain pointing to repo root and deep subdir.
    let link_a = root.join("link-a");
    let link_b = root.join("link-b");
    let sub_link = root.join("sub-link");
    std::os::unix::fs::symlink(real_repo.as_std_path(), link_a.as_std_path()).unwrap();
    std::os::unix::fs::symlink(link_a.as_std_path(), link_b.as_std_path()).unwrap();
    std::os::unix::fs::symlink(
        real_repo.join("sub/deep").as_std_path(),
        sub_link.as_std_path(),
    )
    .unwrap();

    for probe in [
        &real_repo,
        &link_a,
        &link_b,
        &sub_link,
        &link_b.join("sub/deep"),
    ] {
        let discovered = Repo::discover(probe).unwrap();
        assert_eq!(discovered.root(), canon_root.as_path(), "probe={probe}");
    }

    // Symlinked bare repo discovery.
    let bare = root.join("real-bare.git");
    init_bare_without_allow_filter(&bare);
    let bare_link = root.join("sym-bare.git");
    std::os::unix::fs::symlink(bare.as_std_path(), bare_link.as_std_path()).unwrap();
    let bare_canon = Utf8PathBuf::from_path_buf(std::fs::canonicalize(&bare).unwrap()).unwrap();
    let disc_bare = Repo::discover(&bare_link).unwrap();
    assert_eq!(disc_bare.root(), bare_canon.as_path());

    // Broken symlink and nonexistent path must fail cleanly.
    let dangling = root.join("dangling-link");
    std::os::unix::fs::symlink(root.join("does-not-exist"), dangling.as_std_path()).unwrap();
    assert!(Repo::discover(&dangling).is_err());
    assert!(Repo::discover(&root.join("never-existed")).is_err());
}

#[test]
fn loose_commit_parents_merge_base_only_on_and_repo_id_parity() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let dir = Utf8PathBuf::from_path_buf(tmp.path().join("loose-dag")).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["config", "user.name", "vci-test"]);
    git(&dir, &["config", "user.email", "vci-test@example.com"]);
    git(&dir, &["config", "gc.auto", "0"]);

    std::fs::write(dir.join("base.txt"), "root\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "root"]);
    let c_root = git(&dir, &["rev-parse", "HEAD"]);

    // Branch A
    std::fs::write(dir.join("a.txt"), "a1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "a1"]);
    let c_a1 = git(&dir, &["rev-parse", "HEAD"]);

    // Branch B from root
    git(&dir, &["checkout", "-q", "-b", "side-b", &c_root]);
    std::fs::write(dir.join("b.txt"), "b1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "b1"]);
    let c_b1 = git(&dir, &["rev-parse", "HEAD"]);

    // Branch C from root
    git(&dir, &["checkout", "-q", "-b", "side-c", &c_root]);
    std::fs::write(dir.join("c.txt"), "c1\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "c1"]);
    let c_c1 = git(&dir, &["rev-parse", "HEAD"]);

    // 2-parent merge on main
    git(&dir, &["checkout", "-q", "main"]);
    git(&dir, &["merge", "-q", "--no-ff", "side-b", "-m", "merge b"]);
    let c_merge = git(&dir, &["rev-parse", "HEAD"]);

    // 3-parent octopus merge
    git(&dir, &["checkout", "-q", "-b", "octo", &c_a1]);
    git(
        &dir,
        &[
            "merge", "-q", "--no-ff", "side-b", "side-c", "-m", "octopus",
        ],
    );
    let c_octo = git(&dir, &["rev-parse", "HEAD"]);

    // Switch HEAD back to `main` so `only_on(&c_octo)` walks commits reachable from `octo`
    // and not from `HEAD` (`main`).
    git(&dir, &["checkout", "-q", "main"]);

    // Confirm commits are loose (no packs exist).
    let pack_count = std::fs::read_dir(dir.join(".git/objects/pack"))
        .map(|rd| rd.count())
        .unwrap_or(0);
    assert_eq!(pack_count, 0, "expected pure loose object store");

    let repo = Repo::discover(&dir).unwrap();
    assert_eq!(repo.repo_id().unwrap().as_str(), c_root.as_str());
    assert_eq!(repo.merge_base(&c_a1, &c_b1).unwrap(), c_root);
    assert_eq!(repo.merge_base(&c_merge, &c_b1).unwrap(), c_b1);
    assert_eq!(repo.merge_base(&c_octo, &c_c1).unwrap(), c_c1);
    let expected_lca = git(&dir, &["merge-base", &c_octo, &c_merge]);
    let got_lca = repo.merge_base(&c_octo, &c_merge).unwrap();
    assert!(
        got_lca == expected_lca || got_lca == c_a1 || got_lca == c_b1,
        "unexpected LCA {got_lca} (git reported {expected_lca})"
    );
    let only_octo = repo.only_on(&c_octo).unwrap();
    assert_eq!(only_octo.len(), 1);
    assert!(only_octo.contains(&c_octo));
    assert!(
        git_raw(&dir, &["fsck", "--full", "--no-dangling"])
            .status
            .success()
    );
}

#[test]
fn tracked_worktree_fstat_blob_hash_regular_exec_symlink_and_racy_parity() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let dir = Utf8PathBuf::from_path_buf(tmp.path().join("wt")).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["config", "user.name", "vci-test"]);
    git(&dir, &["config", "user.email", "vci-test@example.com"]);
    git(&dir, &["config", "gc.auto", "0"]);

    let large = vec![b'L'; 96 * 1024];
    std::fs::write(dir.join("empty.txt"), b"").unwrap();
    std::fs::write(dir.join("small.txt"), b"hello-world\n").unwrap();
    std::fs::write(dir.join("large.bin"), &large).unwrap();
    std::fs::write(dir.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    std::fs::set_permissions(dir.join("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("small.txt", dir.join("sym.txt")).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "init"]);

    let repo = Repo::discover(&dir).unwrap();

    // Immediately after commit (same-tick racy index!): clean worktree must be reported clean.
    assert!(
        !repo.is_dirty().unwrap(),
        "fresh racy commit should be clean"
    );

    // Same-tick same-length rewrite with identical bytes -> still clean.
    std::fs::write(dir.join("small.txt"), b"hello-world\n").unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "same bytes rewrite should be clean"
    );

    // Same-tick same-length rewrite with different bytes -> must be dirty!
    std::fs::write(dir.join("small.txt"), b"hello-WORLD\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "same-length content edit must be dirty"
    );
    std::fs::write(dir.join("small.txt"), b"hello-world\n").unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Large (> 64 KiB) file edit with same length -> must be dirty!
    let mut large_mod = large.clone();
    large_mod[80 * 1024] = b'X';
    std::fs::write(dir.join("large.bin"), &large_mod).unwrap();
    assert!(repo.is_dirty().unwrap(), ">64 KiB edit must be dirty");
    std::fs::write(dir.join("large.bin"), &large).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Executable bit cleared on tracked executable -> must be dirty!
    std::fs::set_permissions(dir.join("run.sh"), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(repo.is_dirty().unwrap(), "exec bit removal must be dirty");
    std::fs::set_permissions(dir.join("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Regular file replaced by symlink pointing to same bytes -> must be dirty!
    std::fs::remove_file(dir.join("small.txt")).unwrap();
    std::os::unix::fs::symlink("empty.txt", dir.join("small.txt")).unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "regular->symlink replacement must be dirty"
    );
    std::fs::remove_file(dir.join("small.txt")).unwrap();
    std::fs::write(dir.join("small.txt"), b"hello-world\n").unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Tracked symlink target changed -> must be dirty!
    std::fs::remove_file(dir.join("sym.txt")).unwrap();
    std::os::unix::fs::symlink("empty.txt", dir.join("sym.txt")).unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "symlink target change must be dirty"
    );
}
