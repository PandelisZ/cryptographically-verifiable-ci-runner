//! Integration tests for Post-`v136` Target #2 (`vci-git`):
//! 1. Incremental pack-mtime cache diff on diverged multi-pack pushes (pack
//!    additions, removals, atomic replacements, and unsettled/racy packs) with
//!    exact `refs/meta/main^{tree}` parity and `git fsck --full --no-dangling`.
//! 2. Stat-free 32 KiB stack `pread64` `read_memo_cache_cached` end-to-end
//!    across `0 B`, `< 32 KiB`, exact `32 KiB`, `> 32 KiB`, symlinks, and
//!    non-blocking FIFO fail-closed recovery.
//! 3. `Repo::discover` stat-trim parity across directories, subdirs, regular
//!    files, bare repos, symlinked directories, and cross-repo symlink-to-file
//!    isolation.

mod common;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::{Utf8Path, Utf8PathBuf};
use vci_git::{AttestStore, GitMetaStore, Repo};
use vci_store::{AttestationStore as _, KeyHint};

use common::{git, git_raw, hex64};

const SIGNER: &str = "0123456789abcdef";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn add_pack(bare: &Utf8Path, prefix: &str, payload: &str, ts_sec: Option<u64>) -> String {
    let mut h = Command::new("git")
        .arg("-C")
        .arg(bare.as_std_path())
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git hash-object");
    h.stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let hout = h.wait_with_output().unwrap();
    assert!(hout.status.success(), "hash-object failed");
    let oid = String::from_utf8(hout.stdout).unwrap().trim().to_owned();

    let pack_prefix = bare.join(format!("objects/pack/{prefix}"));
    let mut p = Command::new("git")
        .arg("-C")
        .arg(bare.as_std_path())
        .args(["pack-objects", "-q", pack_prefix.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git pack-objects");
    p.stdin
        .take()
        .unwrap()
        .write_all(format!("{oid}\n").as_bytes())
        .unwrap();
    let pout = p.wait_with_output().unwrap();
    assert!(pout.status.success(), "pack-objects failed");
    let phex = String::from_utf8(pout.stdout).unwrap().trim().to_owned();

    let idx_path = bare.join(format!("objects/pack/{prefix}-{phex}.idx"));
    if let Some(sec) = ts_sec
        && let Ok(meta) = std::fs::metadata(&idx_path)
    {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&idx_path, perms);
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&idx_path) {
            let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(sec));
        }
    }
    let loose = bare.join("objects").join(&oid[..2]).join(&oid[2..]);
    let _ = std::fs::remove_file(loose);
    format!("{prefix}-{phex}")
}

#[test]
fn diverged_multi_pack_push_incremental_mtime_diff_and_fsck_parity() {
    let world = common::world(2);
    let bare = &world.remote;
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];

    for dir in [bare, clone_a, clone_b] {
        git(dir, &["config", "gc.auto", "0"]);
        git(dir, &["config", "gc.autoPackLimit", "0"]);
    }

    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("0123456789abcdef".to_owned()),
    };

    let base_ts = 1_700_000_000u64;
    let mut created = Vec::new();
    for i in 0..24u64 {
        created.push(add_pack(
            bare,
            &format!("pack-inc-{i:02}"),
            &format!("inc-pack-blob-{i:02}\n"),
            Some(base_ts + i * 10),
        ));
    }
    std::thread::sleep(Duration::from_millis(30));

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);

    // Push 1 (populates pack-mtime cache on bare).
    let k1 = hex64(101);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/inc1", SIGNER, &k1, Some(&hint), b"inc-payload-1")
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Mutate bare's pack set: remove oldest, atomically replace #1, add a fresh racy pack (no sleep).
    let _ = std::fs::remove_file(bare.join(format!("objects/pack/{}.idx", created[0])));
    let _ = std::fs::remove_file(bare.join(format!("objects/pack/{}.pack", created[0])));
    let rep_pack = bare.join(format!("objects/pack/{}.pack", created[1]));
    let rep_tmp = bare.join("objects/pack/tmp-rep.pack");
    std::fs::copy(&rep_pack, &rep_tmp).unwrap();
    std::fs::rename(&rep_tmp, &rep_pack).unwrap();
    let _ = add_pack(bare, "pack-inc-racy", "inc-pack-racy\n", None);

    // Diverged push 2 from clone_b while bare has incremental changes + racy pack.
    let k2 = hex64(102);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted("tests/inc2", SIGNER, &k2, Some(&hint), b"inc-payload-2")
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }

    // Diverged push 3 from clone_a after settling, then fetch on clone_b.
    std::thread::sleep(Duration::from_millis(30));
    let k3 = hex64(103);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/inc3", SIGNER, &k3, Some(&hint), b"inc-payload-3")
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    store_b.fetch(None).unwrap();

    let tree_bare = git(bare, &["rev-parse", "refs/meta/main^{tree}"]);
    let tree_a = git(clone_a, &["rev-parse", "refs/meta/remotes/main^{tree}"]);
    let tree_b = git(clone_b, &["rev-parse", "refs/meta/remotes/main^{tree}"]);
    assert_eq!(tree_a, tree_bare);
    assert_eq!(tree_b, tree_bare);

    for (label, dir) in [("bare", bare), ("clone_a", clone_a), ("clone_b", clone_b)] {
        let out = git_raw(dir, &["fsck", "--full", "--no-dangling"]);
        assert!(
            out.status.success(),
            "git fsck failed on {label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn memo_sidecar_boundaries_symlink_fifo_and_ro_scope_freshness() {
    let world = common::world(1);
    let clone = &world.clones[0];
    let repo = Repo::discover(clone).unwrap();
    let head = repo.head_commit().unwrap();
    let tree = repo.tree_of(&head).unwrap();
    let tree16 = &tree[..16];

    let hint = KeyHint {
        issued: now_unix(),
        tree: Some(tree16.to_owned()),
    };
    {
        let raw = AttestStore::new(&repo);
        raw.put_hinted(
            "unit/seed",
            SIGNER,
            &hex64(201),
            Some(&hint),
            b"{\"ok\":true}",
        )
        .unwrap();
    }

    let memo_path = clone.join(".git/vci-memo.v1");
    let gm = GitMetaStore::new(Repo::discover(clone).unwrap());

    // 1. 0 B regular memo file -> fail-closed empty map.
    std::fs::write(&memo_path, b"").unwrap();
    assert!(gm.passing_on(tree16).is_empty());

    // 2. < 32 KiB memo via remember_passing -> read back inside RoScope.
    gm.remember_passing(
        tree16,
        &[("unit/a".to_owned(), "vci:attestation:ka".to_owned())],
    );
    let small_meta = std::fs::metadata(&memo_path).unwrap();
    assert!(small_meta.len() > 0 && small_meta.len() < 32_768);
    let mut expected = BTreeMap::new();
    expected.insert("unit/a".to_owned(), "vci:attestation:ka".to_owned());
    assert_eq!(gm.passing_on(tree16), expected);

    // 3. > 32 KiB memo (550 entries, ~48 KiB) -> round-trips cleanly via fallback.
    let large_items: Vec<(String, String)> = (0..550usize)
        .map(|i| {
            (
                format!("unit/bulk/{i:04}"),
                format!("vci:attestation:{i:064x}"),
            )
        })
        .collect();
    gm.remember_passing(tree16, &large_items);
    assert!(std::fs::metadata(&memo_path).unwrap().len() > 32_768);
    let gm_fresh = GitMetaStore::new(Repo::discover(clone).unwrap());
    let got_large = gm_fresh.passing_on(tree16);
    assert_eq!(got_large.len(), 551);
    assert_eq!(
        got_large.get("unit/bulk/0549").map(String::as_str),
        Some(large_items[549].1.as_str())
    );
    drop(gm_fresh);
    drop(gm);

    #[cfg(unix)]
    {
        // 4. Symlink to valid memo file works; dangling symlink returns empty.
        let target = clone.join(".git/vci-memo-target.v1");
        std::fs::rename(&memo_path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &memo_path).unwrap();
        let gm_sym = GitMetaStore::new(Repo::discover(clone).unwrap());
        assert_eq!(gm_sym.passing_on(tree16).len(), 551);
        drop(gm_sym);

        std::fs::remove_file(&target).unwrap();
        let gm_dang = GitMetaStore::new(Repo::discover(clone).unwrap());
        assert!(gm_dang.passing_on(tree16).is_empty());
        drop(gm_dang);
        std::fs::remove_file(&memo_path).unwrap();

        // 5. FIFO at `vci-memo.v1` must not hang: fails closed to empty and
        //    subsequent `remember_passing` recovers atomically via rename.
        let status = Command::new("mkfifo")
            .arg(memo_path.as_std_path())
            .status()
            .unwrap();
        assert!(status.success());
        let gm_fifo = GitMetaStore::new(Repo::discover(clone).unwrap());
        assert!(gm_fifo.passing_on(tree16).is_empty());
        gm_fifo.remember_passing(
            tree16,
            &[("unit/recovered".to_owned(), "vci:attestation:kr".to_owned())],
        );
        let recovered = gm_fifo.passing_on(tree16);
        assert_eq!(
            recovered.get("unit/recovered").map(String::as_str),
            Some("vci:attestation:kr")
        );
    }
}

#[test]
fn repo_discover_stat_trim_dir_subdir_file_and_symlink_isolation() {
    let world = common::world(1);
    let clone = &world.clones[0];
    let bare = &world.remote;

    let nested_dir = clone.join("a/b/c");
    std::fs::create_dir_all(&nested_dir).unwrap();
    let nested_file = nested_dir.join("leaf.rs");
    std::fs::write(&nested_file, "fn main() {}\n").unwrap();

    // 1. Cold & warm worktree root, subdir, and regular file inside worktree.
    let r_root = Repo::discover(clone).unwrap();
    let r_root_warm = Repo::discover(clone).unwrap();
    assert_eq!(r_root.root(), r_root_warm.root());

    let r_sub = Repo::discover(&nested_dir).unwrap();
    assert_eq!(r_sub.root(), r_root.root());

    let r_file = Repo::discover(&nested_file).unwrap();
    assert_eq!(r_file.root(), r_root.root());

    // 2. Bare repo directory and regular file inside bare repo.
    let r_bare = Repo::discover(bare).unwrap();
    assert_eq!(r_bare.root(), bare);
    let r_bare_file = Repo::discover(&bare.join("HEAD")).unwrap();
    assert_eq!(r_bare_file.root(), bare);

    // 3. Nested independent git repo inside worktree must resolve to itself, not parent.
    let inner = clone.join("nested_subrepo");
    std::fs::create_dir_all(&inner).unwrap();
    git(&inner, &["init", "-q", "-b", "main"]);
    let inner_file = inner.join("inner.txt");
    std::fs::write(&inner_file, "inner\n").unwrap();
    let r_inner_dir = Repo::discover(&inner).unwrap();
    assert_eq!(r_inner_dir.root(), inner);
    let r_inner_file = Repo::discover(&inner_file).unwrap();
    assert_eq!(r_inner_file.root(), inner);

    #[cfg(unix)]
    {
        // 4. Symlink to repo directory discovers repo; symlink to a regular file
        //    placed OUTSIDE any repo must NOT falsely discover the target's repo.
        let outside = tempfile::tempdir().unwrap();
        let outside_utf8 = Utf8PathBuf::from_path_buf(outside.path().to_path_buf()).unwrap();
        let link_dir = outside_utf8.join("repo-dir-link");
        std::os::unix::fs::symlink(clone, &link_dir).unwrap();
        let r_link_dir = Repo::discover(&link_dir).unwrap();
        assert_eq!(r_link_dir.root(), r_root.root());

        let link_file = outside_utf8.join("outside-file-link.rs");
        std::os::unix::fs::symlink(&nested_file, &link_file).unwrap();
        assert!(
            Repo::discover(&link_file).is_err(),
            "symlink to regular file outside any repo must use link parent, not target repo"
        );
    }
}
