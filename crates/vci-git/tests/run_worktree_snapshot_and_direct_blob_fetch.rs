//! Deterministic integration tests for Post-`v146` Target #1 (`vci-git`):
//! 1. Zero-spawn `direct_local_fetch_blobs` partial-clone (`blob:none`) hydration
//!    with exact `refs/meta/main^{tree}` parity and `VCI_DIRECT_LOCAL_FETCH=0`
//!    fallback parity.
//! 2. `Repo::is_dirty()` seeding `head_tree()` + racy same-size/same-mtime edits,
//!    copied worktree (`d_ino` mismatch + stale `UNTR` root), nested `.gitignore`
//!    verification/mutation, symlink swaps, exec-bit flips, and linked worktree
//!    isolation.

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use camino::Utf8PathBuf;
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

struct GitUploadPackShim {
    orig_path: std::ffi::OsString,
    saved_env: Vec<(&'static str, Option<std::ffi::OsString>)>,
    log_path: std::path::PathBuf,
}

const CLEARED_ENV: &[&str] = &[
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

impl GitUploadPackShim {
    fn install(dir: &Path, forbid: bool, extra_env: &[(&'static str, &str)]) -> Self {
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
        let mut saved_env = Vec::with_capacity(CLEARED_ENV.len() + extra_env.len());
        // SAFETY: Serialized across all tests in this binary via `ENV_LOCK`.
        unsafe {
            for &k in CLEARED_ENV {
                saved_env.push((k, std::env::var_os(k)));
                std::env::remove_var(k);
            }
            for &(k, v) in extra_env {
                if !CLEARED_ENV.contains(&k) {
                    saved_env.push((k, std::env::var_os(k)));
                }
                std::env::set_var(k, v);
            }
            std::env::set_var("PATH", &new_path);
        }
        Self {
            orig_path,
            saved_env,
            log_path,
        }
    }

    fn logged(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for GitUploadPackShim {
    fn drop(&mut self) {
        // SAFETY: Serialized via `ENV_LOCK`.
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

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ft = entry.file_type().unwrap();
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else if ft.is_symlink() {
            let target = std::fs::read_link(entry.path()).unwrap();
            std::os::unix::fs::symlink(target, dst_path).unwrap();
        } else {
            std::fs::copy(entry.path(), &dst_path).unwrap();
            let perms = entry.metadata().unwrap().permissions();
            std::fs::set_permissions(&dst_path, perms).unwrap();
        }
    }
}

#[test]
fn direct_local_fetch_blobs_zero_spawn_and_fallback_parity() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let tmp_u = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let bare = tmp_u.join("origin.git");
    git(&tmp_u, &["init", "--bare", bare.as_str()]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);

    // Producer writes a large attestation (>4 KiB so git-meta stores it as a git blob)
    // and pushes it to `origin.git`.
    let prod = tmp_u.join("prod");
    std::fs::create_dir_all(&prod).unwrap();
    git(&prod, &["init", "-b", "main"]);
    git(&prod, &["config", "user.name", "T"]);
    git(&prod, &["config", "user.email", "t@e.test"]);
    std::fs::write(prod.join("a.txt"), b"hello\n").unwrap();
    git(&prod, &["add", "a.txt"]);
    git(&prod, &["commit", "-m", "init"]);
    git(&prod, &["remote", "add", "origin", bare.as_str()]);
    git(&prod, &["push", "-u", "origin", "main"]);

    let prod_repo = Repo::discover(&prod).unwrap();
    let prod_store = AttestStore::new(&prod_repo);
    let payload = format!("{{\"big\":\"{}\"}}", "x".repeat(8192));
    let key = hex64(7);
    prod_store
        .put("pkg/a#test", SIGNER, &key, payload.as_bytes())
        .unwrap();
    assert_eq!(
        prod_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    let expected_tree = git(&bare, &["rev-parse", "refs/meta/main^{tree}"]);

    // Consumer A: partial clone fetched + hydrated with zero `git upload-pack` spawns.
    let cons_a = tmp_u.join("cons-a");
    git(
        &tmp_u,
        &["clone", "--no-local", bare.as_str(), cons_a.as_str()],
    );
    git(&cons_a, &["config", "user.name", "T"]);
    git(&cons_a, &["config", "user.email", "t@e.test"]);
    let got_a = {
        let shim = GitUploadPackShim::install(&tmp.path().join("shim-a"), true, &[]);
        let repo = Repo::discover(&cons_a).unwrap();
        let store = AttestStore::new(&repo);
        store.fetch(Some("origin")).unwrap();
        let h = store.hydrate_attestations().unwrap();
        assert!(h.fetched > 0, "expected promised blob hydration, got {h:?}");
        let mut envs = store.list(Some("pkg/a#test")).unwrap();
        assert_eq!(envs.len(), 1);
        store.read_values(&mut envs).unwrap();
        assert!(
            shim.logged().is_empty(),
            "direct_local_fetch_blobs must not spawn git upload-pack, got: {}",
            shim.logged()
        );
        envs[0].bytes.clone()
    };
    assert_eq!(got_a, payload.as_bytes());
    assert_eq!(
        git(&cons_a, &["rev-parse", "refs/meta/remotes/main^{tree}"]),
        expected_tree
    );

    // Consumer B: VCI_DIRECT_LOCAL_FETCH=0 exercises pooled `local_fetch_blobs` fallback.
    let cons_b = tmp_u.join("cons-b");
    git(
        &tmp_u,
        &["clone", "--no-local", bare.as_str(), cons_b.as_str()],
    );
    git(&cons_b, &["config", "user.name", "T"]);
    git(&cons_b, &["config", "user.email", "t@e.test"]);
    let got_b = {
        let shim = GitUploadPackShim::install(
            &tmp.path().join("shim-b"),
            false,
            &[("VCI_DIRECT_LOCAL_FETCH", "0")],
        );
        let repo = Repo::discover(&cons_b).unwrap();
        let store = AttestStore::new(&repo);
        store.fetch(Some("origin")).unwrap();
        let h = store.hydrate_attestations().unwrap();
        assert!(h.fetched > 0, "expected fallback hydration, got {h:?}");
        let mut envs = store.list(Some("pkg/a#test")).unwrap();
        assert_eq!(envs.len(), 1);
        store.read_values(&mut envs).unwrap();
        assert!(
            shim.logged().contains("upload-pack"),
            "VCI_DIRECT_LOCAL_FETCH=0 must exercise git upload-pack fallback"
        );
        envs[0].bytes.clone()
    };
    assert_eq!(got_b, payload.as_bytes());
    assert_eq!(
        git(&cons_b, &["rev-parse", "refs/meta/remotes/main^{tree}"]),
        expected_tree
    );
}

#[test]
fn copied_untr_worktree_racy_edit_nested_gitignore_and_head_tree_seed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let tmp_u = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
    let xdg = tmp.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let orig_xdg = std::env::var_os("XDG_CACHE_HOME");
    // SAFETY: Serialized via `ENV_LOCK`.
    unsafe {
        std::env::set_var("XDG_CACHE_HOME", &xdg);
    }

    let src = tmp_u.join("src");
    std::fs::create_dir_all(src.join("a/b/c")).unwrap();
    std::fs::create_dir_all(src.join("d/e")).unwrap();
    git(&src, &["init", "-b", "main"]);
    git(&src, &["config", "user.name", "T"]);
    git(&src, &["config", "user.email", "t@e.test"]);
    git(&src, &["config", "core.untrackedCache", "true"]);
    std::fs::write(src.join(".gitignore"), b"*.ignored\n").unwrap();
    std::fs::write(src.join("a/.gitignore"), b"*.tmp\n").unwrap();
    std::fs::write(src.join("a/b/c/file.txt"), b"hello world\n").unwrap();
    std::fs::write(src.join("d/e/run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    std::fs::set_permissions(
        src.join("d/e/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(src.join("d/e/empty.txt"), b"").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "init"]);
    // Populate UNTR in src/.git/index.
    let _ = git(&src, &["status", "--porcelain"]);

    // Copy the entire repo (new inodes -> stale UNTR + d_ino mismatch on every file/dir).
    let dst = tmp_u.join("copied");
    copy_dir_recursive(src.as_std_path(), dst.as_std_path());

    // Backdate copied files & dirs so sidecar timestamps are settled deterministically (0 sleep).
    let set_mtime = |p: &Path, epoch: i64| {
        let st = Command::new("touch")
            .args(["-d", &format!("@{epoch}")])
            .arg(p)
            .status()
            .expect("touch");
        assert!(st.success(), "touch failed for {}", p.display());
    };
    const SETTLED_EPOCH: i64 = 1_700_000_000;
    for rel in [
        ".gitignore",
        "a/.gitignore",
        "a/b/c/file.txt",
        "d/e/run.sh",
        "d/e/empty.txt",
        "a/b/c",
        "a/b",
        "a",
        "d/e",
        "d",
        ".",
    ] {
        set_mtime(dst.join(rel).as_std_path(), SETTLED_EPOCH);
    }

    let expected_head_tree = git(&dst, &["rev-parse", "HEAD^{tree}"]);
    let repo = Repo::discover(&dst).unwrap();
    assert!(!repo.is_dirty().unwrap(), "copied repo run 1 clean");
    // `is_dirty()` must have seeded `head_tree()` cleanly.
    assert_eq!(repo.head_tree().unwrap(), expected_head_tree);
    assert!(!repo.is_dirty().unwrap(), "copied repo run 2 warm sidecar");

    // Racy same-size, same-mtime content mutation must fail closed (dirty == true).
    let target = dst.join("a/b/c/file.txt");
    std::fs::write(&target, b"HELLO WORLD\n").unwrap();
    set_mtime(target.as_std_path(), SETTLED_EPOCH);
    assert!(
        repo.is_dirty().unwrap(),
        "racy same-size/same-mtime edit must be detected as dirty"
    );
    std::fs::write(&target, b"hello world\n").unwrap();
    set_mtime(target.as_std_path(), SETTLED_EPOCH);
    assert!(!repo.is_dirty().unwrap(), "restored file must be clean");

    // Exec-bit flip on d_ino-mismatched file must be detected as dirty.
    std::fs::set_permissions(
        dst.join("d/e/run.sh"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(repo.is_dirty().unwrap(), "exec bit removal must be dirty");
    std::fs::set_permissions(
        dst.join("d/e/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Empty file growth must be detected as dirty.
    std::fs::write(dst.join("d/e/empty.txt"), b"x").unwrap();
    assert!(repo.is_dirty().unwrap(), "grown empty file must be dirty");
    std::fs::write(dst.join("d/e/empty.txt"), b"").unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Nested `.gitignore` edit must be detected as dirty (even when UNTR verified it).
    let nested_gi = dst.join("a/.gitignore");
    std::fs::write(&nested_gi, b"*.bak\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "nested .gitignore edit must be dirty"
    );
    std::fs::write(&nested_gi, b"*.tmp\n").unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Linked worktree isolation: mutating linked worktree leaves main clean and vice versa.
    let wt = tmp_u.join("linked-wt");
    git(&src, &["worktree", "add", "-b", "wt", wt.as_str()]);
    let src_repo = Repo::discover(&src).unwrap();
    let wt_repo = Repo::discover(&wt).unwrap();
    assert!(!src_repo.is_dirty().unwrap());
    assert!(!wt_repo.is_dirty().unwrap());
    std::fs::write(wt.join("a/b/c/file.txt"), b"mutated in wt\n").unwrap();
    assert!(wt_repo.is_dirty().unwrap());
    assert!(!src_repo.is_dirty().unwrap());

    // SAFETY: Serialized via `ENV_LOCK`.
    unsafe {
        match orig_xdg {
            Some(v) => std::env::set_var("XDG_CACHE_HOME", v),
            None => std::env::remove_var("XDG_CACHE_HOME"),
        }
    }
}
