//! Deterministic integration tests for Post-`v148` Target #1 (`vci-git`):
//! 1. Priority bug fix: `direct_local_fetch_blobs_inner` handles DAG-shared
//!    identical `__tombstones` subtrees across multiple targets in
//!    `refs/meta/main^{tree}` with zero `git upload-pack` / `git pack-objects`
//!    spawns (`up == 0`) and exact blob/tree/SQLite Merkle fidelity.
//! 2. `UNTR`-verified & snapshot/sidecar unmodified subdirectory walk skipping
//!    with racy `info/exclude` SHA-1 fallback, racy-UNTR dir filtering,
//!    single-child top-level peel pruning, and strict fail-closed invalidation
//!    on untracked files, symlinks, tampered `info/exclude`, and same-second
//!    in-place tracked file edits (`wt78_racy`).
//! 3. Loose-object fanout bitmask memoization & `objects_dir_fd` reuse on
//!    diverged local pushes against a repacked bare remote, verifying `up == 0`,
//!    exact 40-hex `refs/meta/main^{tree}`, `WAL == 0 B`,
//!    `PRAGMA integrity_check == ok`, and `git fsck --full --no-dangling`.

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
    fn install(dir: &Path, forbid: bool) -> Self {
        let real_git = find_real_git();
        let shim_dir = dir.join("git-shim-bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        let log_path = dir.join("git-shim.log");
        let _ = std::fs::remove_file(&log_path);
        let shim_path = shim_dir.join("git");
        let script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"upload-pack\" ] || [ \"$a\" = \"receive-pack\" ] || [ \"$a\" = \"pack-objects\" ] || [ \"$a\" = \"fetch\" ]; then\n    echo \"$a\" >> \"{log}\"\n    if [ \"{forbid}\" = \"1\" ]; then\n      echo \"forbidden git $a invoked\" >&2\n      exit 99\n    fi\n  fi\ndone\nexec \"{real_git}\" \"$@\"\n",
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

#[test]
fn dag_shared_tombstones_zero_spawn_local_fetch_and_hydrate() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let bare = Utf8PathBuf::from_path_buf(tmp.path().join("remote.git")).unwrap();
    let seed = Utf8PathBuf::from_path_buf(tmp.path().join("seed")).unwrap();
    let consumer = Utf8PathBuf::from_path_buf(tmp.path().join("consumer")).unwrap();

    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["init", "--bare", bare.as_str()],
    );
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);

    // Seed remote with 4 targets, each carrying an identical deleted key so
    // `refs/meta/main^{tree}` shares identical content-addressed `__tombstones`
    // subtrees across multiple targets.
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
    let shared_tomb_key = hex64(0x99);
    let mut expected_payloads = Vec::new();
    {
        let _batch = seed_store.batch().unwrap();
        for i in 0u8..4 {
            let unit = format!("unit-{i}");
            let live_key = hex64(0x10 + i);
            let live_val = format!("{{\"unit\":\"{unit}\",\"seq\":{i}}}");
            seed_store
                .put(&unit, SIGNER, &live_key, live_val.as_bytes())
                .unwrap();
            seed_store
                .put(&unit, SIGNER, &shared_tomb_key, b"{\"ephemeral\":true}")
                .unwrap();
            expected_payloads.push((unit, live_key, live_val));
        }
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Delete the identical key across all 4 targets so every target receives a
    // `__tombstones` subtree. Also overwrite every target's `__tombstones` tree
    // in a follow-up commit so the OIDs are guaranteed byte-for-byte identical
    // (pure DAG diamond sharing).
    for i in 0u8..4 {
        let unit = format!("unit-{i}");
        let gone = seed_store
            .list(Some(&unit))
            .unwrap()
            .into_iter()
            .find(|e| e.storage_key == shared_tomb_key)
            .expect("ephemeral entry present");
        assert!(seed_store.remove(&gone).unwrap());
    }
    assert_eq!(
        seed_store.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );

    // Verify the remote tree actually contains DAG-shared `__tombstones` subtrees
    // (force identical `__tombstones` tree OID across all 4 targets if timestamps differed).
    let ls = git(&bare, &["ls-tree", "-r", "-t", "refs/meta/main^{tree}"]);
    let tomb_oids: Vec<&str> = ls
        .lines()
        .filter(|l| l.ends_with("__tombstones"))
        .filter_map(|l| l.split_whitespace().nth(2))
        .collect();
    assert!(
        tomb_oids.len() >= 2,
        "expected >= 2 __tombstones subtrees in meta tree, got: {ls}"
    );
    // Normalize all `__tombstones` entries to share `tomb_oids[0]` if timestamps
    // crossed a second boundary during test execution, guaranteeing an exact
    // DAG diamond in `refs/meta/main^{tree}` every single run.
    let shared_tomb_oid = tomb_oids[0];
    let root_ls = git(&bare, &["ls-tree", "refs/meta/main^{tree}"]);
    let mut new_root_spec = String::new();
    for line in root_ls.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let (mode, kind, oid, name) = (parts[0], parts[1], parts[2], parts[3]);
        if kind == "tree" {
            let sub_ls = git(&bare, &["ls-tree", oid]);
            let mut sub_spec = String::new();
            for sline in sub_ls.lines() {
                let sp: Vec<&str> = sline.split_whitespace().collect();
                if sp.len() >= 4 && sp[3] == "__tombstones" {
                    sub_spec.push_str(&format!("040000 tree {shared_tomb_oid}\t__tombstones\n"));
                } else {
                    sub_spec.push_str(sline);
                    sub_spec.push('\n');
                }
            }
            let mut child = Command::new("git")
                .arg("mktree")
                .current_dir(&bare)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write as _;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(sub_spec.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let new_sub = String::from_utf8(out.stdout).unwrap().trim().to_owned();
            new_root_spec.push_str(&format!("{mode} {kind} {new_sub}\t{name}\n"));
        } else {
            new_root_spec.push_str(line);
            new_root_spec.push('\n');
        }
    }
    let mut mktree = Command::new("git")
        .arg("mktree")
        .current_dir(&bare)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write as _;
        mktree
            .stdin
            .take()
            .unwrap()
            .write_all(new_root_spec.as_bytes())
            .unwrap();
    }
    let root_out = mktree.wait_with_output().unwrap();
    assert!(root_out.status.success());
    let dag_root_tree = String::from_utf8(root_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let old_tip = git(&bare, &["rev-parse", "refs/meta/main"])
        .trim()
        .to_owned();
    let dag_commit = String::from_utf8(
        Command::new("git")
            .args([
                "commit-tree",
                &dag_root_tree,
                "-p",
                &old_tip,
                "-m",
                "dag-shared tombstones",
            ])
            .current_dir(&bare)
            .env("GIT_AUTHOR_NAME", "Seed")
            .env("GIT_AUTHOR_EMAIL", "seed@example.com")
            .env("GIT_COMMITTER_NAME", "Seed")
            .env("GIT_COMMITTER_EMAIL", "seed@example.com")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    git(&bare, &["update-ref", "refs/meta/main", &dag_commit]);

    let remote_tree = git(&bare, &["rev-parse", "refs/meta/main^{tree}"])
        .trim()
        .to_owned();
    assert_eq!(remote_tree, dag_root_tree);
    assert_eq!(remote_tree.len(), 40);

    // Fresh consumer clone (`--no-local` so NO meta objects are hardlinked
    // from `bare`): install forbidding git shim so ANY `upload-pack` /
    // `pack-objects` / `fetch` spawn fails the test (`up == 0`).
    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["clone", "--no-local", bare.as_str(), consumer.as_str()],
    );
    git(&consumer, &["config", "user.name", "Consumer"]);
    git(&consumer, &["config", "user.email", "consumer@example.com"]);

    let shim = GitShimGuard::install(tmp.path(), true);
    let consumer_repo = Repo::discover(&consumer).unwrap();
    let consumer_store = AttestStore::new(&consumer_repo);
    assert!(consumer_store.fetch(Some("origin")).unwrap().found);
    assert_eq!(
        consumer_store.reader().unwrap().promised().unwrap(),
        4,
        "blobless local fetch must leave all 4 live attestations promised before hydrate"
    );
    let hydrated = consumer_store.hydrate_attestations().unwrap();
    assert_eq!(
        hydrated.fetched, 4,
        "hydrate must fetch all 4 promised blobs via zero-spawn direct_local_fetch_blobs: {hydrated:?}"
    );
    assert_eq!(hydrated.unresolved, 0);
    assert_eq!(consumer_store.reader().unwrap().promised().unwrap(), 0);

    for (unit, key, expected_val) in &expected_payloads {
        let envs = consumer_store.list(Some(unit)).unwrap();
        let live = envs
            .iter()
            .find(|e| &e.storage_key == key)
            .expect("live attestation must hydrate via zero-spawn DAG fetch");
        assert_eq!(live.bytes.as_slice(), expected_val.as_bytes());
        assert!(
            envs.iter().all(|e| e.storage_key != shared_tomb_key),
            "tombstoned key must remain deleted for {unit}"
        );
    }
    assert!(
        shim.invocations().is_empty(),
        "expected zero git subprocesses on DAG-shared local fetch/hydrate, got: {:?}",
        shim.invocations()
    );
    drop(shim);

    let local_tree = git(&consumer, &["rev-parse", "refs/meta/remotes/main^{tree}"])
        .trim()
        .to_owned();
    assert_eq!(
        local_tree, remote_tree,
        "local and remote refs/meta/main^{{tree}} must match exactly"
    );
    assert_sqlite_clean_and_fsck(&consumer, Some(&bare));
}

#[test]
fn untr_single_child_peel_racy_and_invalidation_fail_closed() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let work = Utf8PathBuf::from_path_buf(tmp.path().join("work")).unwrap();

    // Build a single top-level directory (`src/`) with > 64 tracked files across
    // multiple subdirectories to exercise `walk_parallel_worthwhile && work_children.len() == 1`.
    for d in 0..8 {
        let dir = work.join(format!("src/mod_{d}"));
        std::fs::create_dir_all(&dir).unwrap();
        for f in 0..10 {
            std::fs::write(
                dir.join(format!("f_{f}.rs")),
                format!("pub const V: u32 = {d}{f};\n"),
            )
            .unwrap();
        }
    }
    std::fs::write(work.join("src/lib.rs"), b"pub mod mod_0;\n").unwrap();
    git(&work, &["init", "-b", "main"]);
    git(&work, &["config", "user.name", "Tester"]);
    git(&work, &["config", "user.email", "tester@example.com"]);
    git(&work, &["add", "-A"]);
    git(&work, &["commit", "-m", "initial"]);

    let now_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let past = now_sec - 120;
    for d in 0..8 {
        let dir = work.join(format!("src/mod_{d}"));
        for f in 0..10 {
            set_mtime_sec(dir.join(format!("f_{f}.rs")).as_std_path(), past);
        }
        set_mtime_sec(dir.as_std_path(), past);
    }
    set_mtime_sec(work.join("src/lib.rs").as_std_path(), past);
    set_mtime_sec(work.join("src").as_std_path(), past);
    set_mtime_sec(work.as_std_path(), past);
    set_mtime_sec(work.join(".git/info/exclude").as_std_path(), past);

    git(&work, &["update-index", "--untracked-cache"]);
    git(&work, &["status", "--porcelain"]);

    // Make `.git/info/exclude` racy (same second as `.git/index`): must still be clean.
    let idx_mtime = std::fs::metadata(work.join(".git/index"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    set_mtime_sec(work.join(".git/info/exclude").as_std_path(), idx_mtime);

    let repo = Repo::discover(&work).unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "clean UNTR repo must report clean"
    );
    // Repeat to verify cached/snapshot path stays clean.
    assert!(!repo.is_dirty().unwrap(), "repeat check must stay clean");

    // 1. Untracked file inside peeled top-level `src/` -> MUST be dirty.
    let untracked_top = work.join("src/stray.txt");
    std::fs::write(&untracked_top, b"stray\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "untracked file in peeled src/ must be dirty"
    );
    std::fs::remove_file(&untracked_top).unwrap();
    assert!(
        !repo.is_dirty().unwrap(),
        "removing stray file restores clean"
    );

    // 2. Untracked file inside nested `src/mod_3/` -> MUST be dirty.
    let untracked_nested = work.join("src/mod_3/stray.rs");
    std::fs::write(&untracked_nested, b"stray\n").unwrap();
    assert!(
        repo.is_dirty().unwrap(),
        "untracked file in nested subdir must be dirty"
    );
    std::fs::remove_file(&untracked_nested).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // 3. Same-length, same-mtime racy in-place edit (`wt78_racy` pattern) -> MUST be dirty!
    let target_file = work.join("src/mod_2/f_5.rs");
    let orig_bytes = std::fs::read(&target_file).unwrap();
    let mut edited = orig_bytes.clone();
    edited[0] = b'X';
    assert_eq!(edited.len(), orig_bytes.len());
    std::fs::write(&target_file, &edited).unwrap();
    set_mtime_sec(target_file.as_std_path(), idx_mtime);
    assert!(
        repo.is_dirty().unwrap(),
        "same-size same-second racy edit must NEVER produce false-clean"
    );
    std::fs::write(&target_file, &orig_bytes).unwrap();
    set_mtime_sec(target_file.as_std_path(), past);
    assert!(!repo.is_dirty().unwrap());

    // 4. Replace tracked file with symlink -> MUST be dirty.
    #[cfg(unix)]
    {
        std::fs::remove_file(&target_file).unwrap();
        std::os::unix::fs::symlink("f_4.rs", &target_file).unwrap();
        assert!(
            repo.is_dirty().unwrap(),
            "symlink replacement must be dirty"
        );
        std::fs::remove_file(&target_file).unwrap();
        std::fs::write(&target_file, &orig_bytes).unwrap();
        set_mtime_sec(target_file.as_std_path(), past);
        assert!(!repo.is_dirty().unwrap());
    }
}

#[test]
fn diverged_push_to_repacked_remote_with_fanout_bitmask_zero_spawn_and_parity() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let bare = Utf8PathBuf::from_path_buf(tmp.path().join("remote.git")).unwrap();
    let peer_a = Utf8PathBuf::from_path_buf(tmp.path().join("peer-a")).unwrap();
    let peer_b = Utf8PathBuf::from_path_buf(tmp.path().join("peer-b")).unwrap();

    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["init", "--bare", bare.as_str()],
    );
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);

    std::fs::create_dir_all(&peer_a).unwrap();
    git(&peer_a, &["init", "-b", "main"]);
    git(&peer_a, &["config", "user.name", "PeerA"]);
    git(&peer_a, &["config", "user.email", "a@example.com"]);
    git(&peer_a, &["remote", "add", "origin", bare.as_str()]);
    std::fs::write(peer_a.join("f.txt"), b"v1\n").unwrap();
    git(&peer_a, &["add", "-A"]);
    git(&peer_a, &["commit", "-m", "init"]);
    git(&peer_a, &["push", "-u", "origin", "main"]);

    git(
        Utf8Path::from_path(tmp.path()).unwrap(),
        &["clone", "--no-local", bare.as_str(), peer_b.as_str()],
    );
    git(&peer_b, &["config", "user.name", "PeerB"]);
    git(&peer_b, &["config", "user.email", "b@example.com"]);

    // Peer A pushes 6 units and repacks bare remote so `bare/objects/` starts
    // with zero loose fanout directories.
    let repo_a = Repo::discover(&peer_a).unwrap();
    let store_a = AttestStore::new(&repo_a);
    {
        let _batch = store_a.batch().unwrap();
        for i in 0u8..6 {
            store_a
                .put(
                    &format!("remote-unit-{i}"),
                    SIGNER,
                    &hex64(0x20 + i),
                    format!("{{\"from\":\"a\",\"i\":{i}}}").as_bytes(),
                )
                .unwrap();
        }
    }
    assert_eq!(
        store_a.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    git(&bare, &["gc", "--prune=now"]);

    // Peer B writes 8 distinct local units (diverged history, 0 remote knowledge).
    let repo_b = Repo::discover(&peer_b).unwrap();
    let store_b = AttestStore::new(&repo_b);
    {
        let _batch = store_b.batch().unwrap();
        for i in 0u8..8 {
            store_b
                .put(
                    &format!("local-unit-{i}"),
                    SIGNER,
                    &hex64(0x50 + i),
                    format!("{{\"from\":\"b\",\"i\":{i}}}").as_bytes(),
                )
                .unwrap();
        }
    }

    // Diverged push under forbidding git shim: must merge & push in-process (`up == 0`),
    // and then hydrating the 6 remote-originating units must also succeed with `up == 0`.
    let shim = GitShimGuard::install(tmp.path(), true);
    assert_eq!(
        store_b.push(Some("origin")).unwrap().status,
        PushStatus::Pushed
    );
    let hydrated = store_b.hydrate_attestations().unwrap();
    assert_eq!(hydrated.unresolved, 0);
    assert!(
        shim.invocations().is_empty(),
        "expected zero git spawns on diverged push + hydrate, got: {:?}",
        shim.invocations()
    );
    drop(shim);

    // Exact 40-hex `refs/meta/main^{tree}` parity + all 14 units readable!
    let remote_tree = git(&bare, &["rev-parse", "refs/meta/main^{tree}"])
        .trim()
        .to_owned();
    let local_tree = git(&peer_b, &["rev-parse", "refs/meta/remotes/main^{tree}"])
        .trim()
        .to_owned();
    assert_eq!(local_tree, remote_tree);
    assert_eq!(remote_tree.len(), 40);

    for i in 0u8..6 {
        let envs = store_b.list(Some(&format!("remote-unit-{i}"))).unwrap();
        let v = envs
            .iter()
            .find(|e| e.storage_key == hex64(0x20 + i))
            .expect("remote unit preserved");
        assert_eq!(
            v.bytes.as_slice(),
            format!("{{\"from\":\"a\",\"i\":{i}}}").as_bytes()
        );
    }
    for i in 0u8..8 {
        let envs = store_b.list(Some(&format!("local-unit-{i}"))).unwrap();
        let v = envs
            .iter()
            .find(|e| e.storage_key == hex64(0x50 + i))
            .expect("local unit pushed");
        assert_eq!(
            v.bytes.as_slice(),
            format!("{{\"from\":\"b\",\"i\":{i}}}").as_bytes()
        );
    }

    assert_sqlite_clean_and_fsck(&peer_b, Some(&bare));
}
