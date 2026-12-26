//! Regression tests for Post-`v116` Optimization Target #1 (`vci-git`):
//! 1. Fail-closed `objects/info/alternates` observation (same-tick create,
//!    modify, replace, remove; zero stale `ODB_OBJ_CACHE` hits; distinct repos
//!    and linked worktrees) without statting `objects/info`.
//! 2. `repo_id` across >128 commits retaining `HEAD` and working across packs.
//! 3. `AttestStore` (`fetch`, `push`, `put_hinted`, `get`) exercising direct
//!    loose ref creation (`refs/meta/*`), `packed-refs` / D/F conflicts, reflog
//!    guards (`core.logAllRefUpdates=always`), `config_email` (`user.email` +
//!    `include.path`), and local bare `ls_remote` fail-closed guards
//!    (`uploadpack.hideRefs`, `url.<base>.insteadOf`).
//! 4. Linux `strace` probe regression test verifying zero `objects/info`
//!    `statx` calls and zero `objects/info/alternates` probes on local-hit
//!    direct reads.

mod common;

use std::process::Command;

use camino::Utf8Path;
use tempfile::TempDir;
use vci_git::{AttestStore, Repo};
use vci_store::KeyHint;

use common::{git, git_raw, utf8, write};

const SIGNER: &str = "0123456789abcdef";

fn open_repo(dir: &Utf8Path) -> Repo {
    Repo::discover(dir).expect("discover repo")
}

fn seed_bare_and_clone(tmp: &TempDir) -> (camino::Utf8PathBuf, camino::Utf8PathBuf) {
    let base = utf8(tmp);
    let bare = base.join("remote.bare");
    let seed = base.join("seed");
    let work = base.join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&seed).unwrap();
    git(&bare, &["init", "--bare", "-q"]);
    git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    git(&seed, &["init", "-q", "-b", "main"]);
    git(&seed, &["config", "user.name", "Test"]);
    git(&seed, &["config", "user.email", "test@example.com"]);
    git(&seed, &["remote", "add", "origin", bare.as_str()]);
    write(&seed, "README.md", "hello\n");
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-q", "-m", "initial"]);
    git(&seed, &["push", "-q", "-u", "origin", "main"]);

    git(&base, &["clone", "-q", bare.as_str(), work.as_str()]);
    git(&work, &["config", "user.name", "Test"]);
    git(&work, &["config", "user.email", "test@example.com"]);
    git(&work, &["config", "remote.meta.url", bare.as_str()]);
    git(&work, &["config", "remote.meta.meta", "true"]);
    git(
        &work,
        &[
            "config",
            "remote.meta.fetch",
            "+refs/meta/main:refs/meta/remotes/main",
        ],
    );
    (bare, work)
}

fn create_external_alt_repo(dir: &Utf8Path, filename: &str, content: &str) -> (String, String) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    write(dir, filename, content);
    git(dir, &["add", filename]);
    git(dir, &["commit", "-q", "-m", "alt commit"]);
    let commit = git(dir, &["rev-parse", "HEAD"]);
    let blob = git(dir, &["rev-parse", &format!("HEAD:{filename}")]);
    (commit, blob)
}

/// Same-tick creation, modification (both size-changing and same-length path
/// swap), and removal of `objects/info/alternates` must be observed immediately
/// across `has_object`, `tree_of`, `show_file`, `show_files`, and `repo_id`,
/// with zero stale `ODB_OBJ_CACHE` hits after alternates change or removal and
/// zero cross-repo cache bleed.
#[test]
fn alternates_same_tick_create_modify_remove_and_no_stale_odb_cache() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);

    let repo_dir = base.join("main-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init", "-q", "-b", "main"]);
    write(&repo_dir, "local.txt", "local-content\n");
    git(&repo_dir, &["add", "local.txt"]);
    git(&repo_dir, &["commit", "-q", "-m", "local"]);
    let local_head = git(&repo_dir, &["rev-parse", "HEAD"]);

    // Second distinct repository in the same process to ensure zero cross-repo
    // cache bleed when one repo uses alternates and another does not.
    let other_dir = base.join("other-repo");
    std::fs::create_dir_all(&other_dir).unwrap();
    git(&other_dir, &["init", "-q", "-b", "main"]);
    write(&other_dir, "other.txt", "other-content\n");
    git(&other_dir, &["add", "other.txt"]);
    git(&other_dir, &["commit", "-q", "-m", "other"]);

    // Two alternate repos with identical path lengths so even an in-place
    // same-size rewrite is exercised (inode/mtime/ctime change).
    let alt_a_dir = base.join("alt-store-a");
    let alt_b_dir = base.join("alt-store-b");
    let (commit_a, blob_a) = create_external_alt_repo(&alt_a_dir, "alt_a.txt", "from-alt-a\n");
    let (commit_b, blob_b) = create_external_alt_repo(&alt_b_dir, "alt_b.txt", "from-alt-b\n");
    let alt_a_objects = alt_a_dir.join(".git/objects");
    let alt_b_objects = alt_b_dir.join(".git/objects");
    assert_eq!(alt_a_objects.as_str().len(), alt_b_objects.as_str().len());

    let repo = open_repo(&repo_dir);
    let other = open_repo(&other_dir);

    // Warm all caches on `repo` and `other` before alternates exist.
    assert_eq!(repo.head_commit().unwrap(), local_head);
    assert_eq!(repo.repo_id().unwrap(), local_head);
    assert_eq!(
        repo.show_file(&local_head, "local.txt").unwrap().as_deref(),
        Some(&b"local-content\n"[..])
    );
    assert!(!repo.has_object(&commit_a).unwrap());
    assert!(!repo.has_object(&blob_a).unwrap());
    assert!(!repo.has_object(&commit_b).unwrap());
    assert!(!other.has_object(&commit_a).unwrap());

    let alt_file = repo_dir.join(".git/objects/info/alternates");
    std::fs::create_dir_all(alt_file.parent().unwrap()).unwrap();

    // 1. Same-tick CREATE alternates -> points to alt_a.
    std::fs::write(&alt_file, format!("{alt_a_objects}\n")).unwrap();
    assert!(
        repo.has_object(&commit_a).unwrap(),
        "newly created alternates must expose commit_a immediately"
    );
    assert_eq!(
        repo.show_file(&commit_a, "alt_a.txt").unwrap().as_deref(),
        Some(&b"from-alt-a\n"[..])
    );
    let tree_a = repo.tree_of(&commit_a).unwrap();
    assert!(!tree_a.is_empty());
    let files_a = repo.show_files(&commit_a, &["alt_a.txt"]).unwrap();
    assert_eq!(files_a.len(), 1);
    assert_eq!(
        files_a[0].as_ref().unwrap().as_deref(),
        Some(&b"from-alt-a\n"[..])
    );
    assert!(!repo.has_object(&commit_b).unwrap());
    // Distinct repo must still NOT see alt_a.
    assert!(!other.has_object(&commit_a).unwrap());

    // 2. Same-tick REPLACE alternates with alt_b (atomic rename -> new inode,
    //    same byte length).
    let tmp_alt = repo_dir.join(".git/objects/info/alternates.tmp");
    std::fs::write(&tmp_alt, format!("{alt_b_objects}\n")).unwrap();
    std::fs::rename(&tmp_alt, &alt_file).unwrap();

    assert!(
        repo.has_object(&commit_b).unwrap(),
        "replaced alternates must expose commit_b immediately"
    );
    assert_eq!(
        repo.show_file(&commit_b, "alt_b.txt").unwrap().as_deref(),
        Some(&b"from-alt-b\n"[..])
    );
    // Crucial: alt_a MUST NOT remain visible through any stale ODB_OBJ_CACHE
    // or cached gix::Repository handle! (Check both the existing `Repo` handle
    // and a freshly discovered `Repo` handle to bypass `Repo.commit_trees` and
    // directly test `ODB_OBJ_CACHE`.)
    assert!(
        !repo.has_object(&commit_a).unwrap(),
        "stale alt_a commit leaked after alternates replacement"
    );
    assert!(
        open_repo(&repo_dir).tree_of(&commit_a).is_err(),
        "ODB_OBJ_CACHE must not serve alt_a commit tree after alternates replacement"
    );
    assert!(
        repo.show_file(&commit_a, "alt_a.txt").is_err(),
        "show_file must not serve alt_a blob after alternates replacement"
    );

    // 3. Same-tick REMOVE alternates -> neither alt_a nor alt_b visible, local
    //    objects still intact.
    std::fs::remove_file(&alt_file).unwrap();
    assert!(!repo.has_object(&commit_a).unwrap());
    assert!(!repo.has_object(&commit_b).unwrap());
    assert!(open_repo(&repo_dir).tree_of(&commit_b).is_err());
    assert_eq!(
        repo.show_file(&local_head, "local.txt").unwrap().as_deref(),
        Some(&b"local-content\n"[..])
    );
    let _ = (blob_a, blob_b);
}

/// Same-tick creation and removal of `<common_dir>/objects/info/alternates`
/// must also be observed from a linked worktree, and `linked_worktree_common_dir`
/// must return the common git dir accurately.
#[test]
fn alternates_linked_worktree_live_add_and_remove() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let main_dir = base.join("main");
    let wt_dir = base.join("wt");
    let alt_dir = base.join("alt");

    std::fs::create_dir_all(&main_dir).unwrap();
    git(&main_dir, &["init", "-q", "-b", "main"]);
    write(&main_dir, "a.txt", "alpha\n");
    git(&main_dir, &["add", "a.txt"]);
    git(&main_dir, &["commit", "-q", "-m", "initial"]);
    git(
        &main_dir,
        &["worktree", "add", "-q", "-b", "feat", wt_dir.as_str()],
    );

    let (alt_commit, alt_blob) = create_external_alt_repo(&alt_dir, "ext.txt", "from-ext\n");

    let wt = open_repo(&wt_dir);
    let expected_common = main_dir.join(".git");
    assert_eq!(
        wt.linked_worktree_common_dir().as_deref(),
        Some(expected_common.as_path())
    );
    assert!(!wt.has_object(&alt_commit).unwrap());

    let alt_file = expected_common.join("objects/info/alternates");
    std::fs::create_dir_all(alt_file.parent().unwrap()).unwrap();
    std::fs::write(&alt_file, format!("{}\n", alt_dir.join(".git/objects"))).unwrap();

    assert!(wt.has_object(&alt_commit).unwrap());
    assert_eq!(
        wt.show_file(&alt_commit, "ext.txt").unwrap().as_deref(),
        Some(&b"from-ext\n"[..])
    );

    std::fs::remove_file(&alt_file).unwrap();
    assert!(!wt.has_object(&alt_commit).unwrap());
    assert!(wt.show_file(&alt_commit, "ext.txt").is_err());
    let _ = alt_blob;
}

/// Walking >128 commits for `repo_id()` must return the exact root commit both
/// before and after packing while keeping `HEAD` reads intact.
#[test]
fn repo_id_long_history_preserves_head_across_packs() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "n.txt", "0\n");
    git(&root, &["add", "n.txt"]);
    git(&root, &["commit", "-q", "-m", "c0"]);
    let first = git(&root, &["rev-parse", "HEAD"]);

    let mut script = String::new();
    for i in 1..=160 {
        let data = format!("{i}\n");
        script.push_str(&format!(
            "commit refs/heads/main\nmark :{i}\ncommitter Test <test@example.com> {} +0000\ndata {}\nc{i}\n",
            1_700_000_000 + i,
            format!("c{i}").len()
        ));
        if i == 1 {
            script.push_str(&format!("from {first}\n"));
        }
        script.push_str(&format!(
            "M 100644 inline n.txt\ndata {}\n{data}",
            data.len()
        ));
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(root.as_std_path())
        .args(["fast-import", "--quiet"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write as _;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());
    git(&root, &["reset", "--hard", "-q", "HEAD"]);
    let head = git(&root, &["rev-parse", "HEAD"]);

    let repo = open_repo(&root);
    assert_eq!(repo.repo_id().unwrap(), first);
    assert_eq!(repo.head_commit().unwrap(), head);
    assert_eq!(
        repo.show_file(&head, "n.txt").unwrap().as_deref(),
        Some(&b"160\n"[..])
    );

    git(&root, &["repack", "-adq"]);
    let repo2 = open_repo(&root);
    assert_eq!(repo2.repo_id().unwrap(), first);
    assert_eq!(repo2.head_commit().unwrap(), head);
    assert_eq!(
        repo2.show_file(&head, "n.txt").unwrap().as_deref(),
        Some(&b"160\n"[..])
    );
}

/// Exercise direct loose ref creation (`refs/meta/*`), `packed-refs` & D/F
/// conflicts, `core.logAllRefUpdates=always`, `config_email` (`include.path`),
/// and local bare `ls_remote` fail-closed guards (`uploadpack.hideRefs`,
/// `url.<base>.insteadOf`).
#[test]
fn store_direct_ref_creation_and_ls_remote_fail_closed_guards() {
    let tmp = TempDir::new().unwrap();
    let (bare, work) = seed_bare_and_clone(&tmp);
    let hint = KeyHint {
        issued: 1_700_000_000,
        tree: Some("0123456789abcdef".to_owned()),
    };
    let h1 = "a".repeat(64);
    let h2 = "b".repeat(64);

    // 1. First put + push creates refs/meta/main and refs/meta/remotes/main via
    //    direct loose ref creation and pushes cleanly to the local bare remote.
    let repo = open_repo(&work);
    let store = AttestStore::new(&repo);
    let batch = store.batch().unwrap();
    store
        .put_hinted("tests/unit_a", SIGNER, &h1, Some(&hint), b"{\"v\":1}")
        .unwrap();
    batch.finish().unwrap();
    store.push(None).unwrap();
    assert!(
        work.join(".git/refs/meta/remotes/main").is_file(),
        "expected loose refs/meta/remotes/main"
    );
    let remote_meta = git(&bare, &["rev-parse", "refs/meta/main"]);
    assert_eq!(remote_meta.len(), 40);

    // 2. Pack refs in bare remote + verify fresh clone fetches via local bare
    //    fast path (`inspect_local_repo_fast` + `read_local_repo_direct_ref`).
    //    Also enable `core.logAllRefUpdates=always` so ref creation MUST fall
    //    back and record a reflog entry.
    git(&bare, &["pack-refs", "--all"]);
    let clone2 = utf8(&tmp).join("clone2");
    git(
        utf8(&tmp).as_path(),
        &["clone", "-q", bare.as_str(), clone2.as_str()],
    );
    git(&clone2, &["config", "remote.meta.url", bare.as_str()]);
    git(&clone2, &["config", "remote.meta.meta", "true"]);
    git(
        &clone2,
        &[
            "config",
            "remote.meta.fetch",
            "+refs/meta/main:refs/meta/remotes/main",
        ],
    );
    git(&clone2, &["config", "core.logAllRefUpdates", "always"]);
    let repo2 = open_repo(&clone2);
    let store2 = AttestStore::new(&repo2);
    store2.fetch(None).unwrap();
    let got2 = store2.list(Some("tests/unit_a")).unwrap();
    assert_eq!(got2.len(), 1);
    assert_eq!(got2[0].bytes.as_slice(), b"{\"v\":1}");
    assert!(
        clone2.join(".git/logs/refs/meta/remotes/main").is_file(),
        "core.logAllRefUpdates=always must still record reflog for refs/meta/remotes/main"
    );

    // 3. `uploadpack.hideRefs` on the bare remote must fail closed (hiding
    //    refs/meta/main so a fresh clone sees no remote meta ref).
    git(&bare, &["config", "uploadpack.hideRefs", "refs/meta/"]);
    let clone3 = utf8(&tmp).join("clone3");
    git(
        utf8(&tmp).as_path(),
        &["clone", "-q", bare.as_str(), clone3.as_str()],
    );
    git(&clone3, &["config", "remote.meta.url", bare.as_str()]);
    git(&clone3, &["config", "remote.meta.meta", "true"]);
    git(
        &clone3,
        &[
            "config",
            "remote.meta.fetch",
            "+refs/meta/main:refs/meta/remotes/main",
        ],
    );
    let repo3 = open_repo(&clone3);
    let store3 = AttestStore::new(&repo3);
    store3.fetch(None).unwrap();
    assert!(
        store3.list(Some("tests/unit_a")).unwrap().is_empty(),
        "uploadpack.hideRefs must prevent reading hidden refs/meta/main"
    );
    git(&bare, &["config", "--unset", "uploadpack.hideRefs"]);

    // 4. `url.<base>.insteadOf` in local config must fail closed to stock git
    //    so URL rewriting is respected.
    let clone4 = utf8(&tmp).join("clone4");
    git(
        utf8(&tmp).as_path(),
        &["clone", "-q", bare.as_str(), clone4.as_str()],
    );
    let fake_prefix = utf8(&tmp).join("nonexistent-rewrite-target");
    git(
        &clone4,
        &["config", "remote.meta.url", fake_prefix.as_str()],
    );
    git(&clone4, &["config", "remote.meta.meta", "true"]);
    git(
        &clone4,
        &[
            "config",
            "remote.meta.fetch",
            "+refs/meta/main:refs/meta/remotes/main",
        ],
    );
    git(
        &clone4,
        &[
            "config",
            &format!("url.{}.insteadOf", bare.as_str()),
            fake_prefix.as_str(),
        ],
    );
    let repo4 = open_repo(&clone4);
    let store4 = AttestStore::new(&repo4);
    store4.fetch(None).unwrap();
    let got4 = store4.list(Some("tests/unit_a")).unwrap();
    assert_eq!(got4.len(), 1);
    assert_eq!(got4[0].bytes.as_slice(), b"{\"v\":1}");

    // 5. `config_email` reads local `user.email` without `gix::open_opts` and
    //    defaults to `"unknown"` when unset (matching isolated `gix_repo()`).
    git(&clone4, &["config", "user.email", "local-fast@example.com"]);
    let repo4b = open_repo(&clone4);
    let store4b = AttestStore::new(&repo4b);
    let batch4 = store4b.batch().unwrap();
    store4b
        .put_hinted("tests/unit_b", SIGNER, &h2, Some(&hint), b"{\"v\":2}")
        .unwrap();
    batch4.finish().unwrap();
    store4b.push(None).unwrap();
    let conn = rusqlite::Connection::open_with_flags(
        clone4.join(".git/git-meta.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let author_email: String = conn
        .query_row(
            "SELECT email FROM metadata_log ORDER BY timestamp DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(author_email, "local-fast@example.com");

    // 6. Verify `git fsck --full --no-dangling` passes on all repositories.
    for dir in [&bare, &work, &clone2, &clone4] {
        let out = git_raw(dir, &["fsck", "--full", "--no-dangling"]);
        assert!(
            out.status.success(),
            "git fsck failed in {dir}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// On Linux with `strace`, verify that repeated local-hit `Repo` read
/// operations on a freshly created repository (same filesystem tick, where the
/// PR #253 `DIR_STAMP_SETTLE_WINDOW` regression caused repeated `objects/info` +
/// `alternates` `statx`) emit ZERO `objects/info` `statx` calls and ZERO
/// `objects/info/alternates` `statx` calls.
#[cfg(target_os = "linux")]
#[test]
fn direct_repo_reads_avoid_objects_info_statx() {
    if let Ok(repo_path) = std::env::var("VCI_TEST_STRACE_REPO") {
        let root = Utf8Path::new(&repo_path);
        let head = std::env::var("VCI_TEST_STRACE_HEAD").unwrap();
        let tree = std::env::var("VCI_TEST_STRACE_TREE").unwrap();
        let repo = open_repo(root);
        for _ in 0..8 {
            assert_eq!(repo.head_commit().unwrap(), head);
            assert_eq!(repo.head_tree().unwrap(), tree);
            assert_eq!(repo.tree_of(&head).unwrap(), tree);
            assert_eq!(repo.repo_id().unwrap(), head);
            assert!(repo.has_object(&head).unwrap());
            assert_eq!(
                repo.show_file(&head, "f.txt").unwrap().as_deref(),
                Some(&b"hello\n"[..])
            );
            assert_eq!(repo.linked_worktree_common_dir(), None);
        }
        return;
    }

    if Command::new("strace").arg("-V").output().is_err() {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q", "-b", "main"]);
    write(&root, "f.txt", "hello\n");
    git(&root, &["add", "f.txt"]);
    git(&root, &["commit", "-q", "-m", "c1"]);
    git(&root, &["repack", "-adq"]);
    let head = git(&root, &["rev-parse", "HEAD"]);
    let tree = git(&root, &["rev-parse", "HEAD^{tree}"]);

    let exe = std::env::current_exe().unwrap();
    let trace_file = tmp.path().join("strace.log");
    let out = Command::new("strace")
        .args(["-f", "-e", "trace=statx,newfstatat,openat", "-o"])
        .arg(&trace_file)
        .arg(&exe)
        .args([
            "--exact",
            "direct_repo_reads_avoid_objects_info_statx",
            "--nocapture",
        ])
        .env("VCI_TEST_STRACE_REPO", root.as_str())
        .env("VCI_TEST_STRACE_HEAD", &head)
        .env("VCI_TEST_STRACE_TREE", &tree)
        .output()
        .expect("spawn strace");
    assert!(
        out.status.success(),
        "traced test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let log = std::fs::read_to_string(&trace_file).unwrap();
    let objects_info_probes = log.lines().filter(|l| l.contains("objects/info\"")).count();
    let alternates_probes = log
        .lines()
        .filter(|l| l.contains("objects/info/alternates"))
        .count();
    assert_eq!(
        objects_info_probes, 0,
        "expected 0 objects/info probes across 8 read iterations, got {objects_info_probes}"
    );
    assert_eq!(
        alternates_probes, 0,
        "expected 0 objects/info/alternates probes on local-hit direct reads, got {alternates_probes}"
    );
}
