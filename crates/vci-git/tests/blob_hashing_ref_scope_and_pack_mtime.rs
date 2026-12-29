//! Integration tests for Post-`v135` Target #1 (`vci-git`):
//! 1. Pre-scope `.git` dir-fd reuse & ref/config/packed-refs freshness across
//!    external `git` mutations (`update-ref`, `pack-refs`, `branch`, `config`).
//! 2. Pooled 64..256 KiB uninit SHA-1 blob hashing + retained tracked directory
//!    fds in `Repo::is_dirty` across large (`> 64 KiB`, `> 256 KiB`) racy files,
//!    >128 directories (FD budget cap), and symlink/non-regular safety.
//! 3. Warm pack mtime cache invalidation across pack additions/replacements on
//!    multi-pack remotes (> 16 packs) with exact `refs/meta/main^{tree}` parity
//!    and `git fsck --full --no-dangling`.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
use vci_git::{AttestStore, Repo};
use vci_store::KeyHint;

use common::{git, git_raw, hex64};

const SIGNER: &str = "0123456789abcdef";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn add_pack_with_mtime(bare: &Utf8Path, prefix: &str, payload: &str, ts_sec: u64) -> String {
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
    if let Ok(meta) = std::fs::metadata(&idx_path) {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(&idx_path, perms);
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&idx_path) {
            let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(ts_sec));
        }
    }
    let loose = bare.join("objects").join(&oid[..2]).join(&oid[2..]);
    let _ = std::fs::remove_file(loose);
    format!("{prefix}-{phex}")
}

#[test]
fn pre_scope_ref_and_config_mutations_remain_fresh_across_pack_and_branch_updates() {
    let world = common::world(1);
    let clone = &world.clones[0];

    git(clone, &["checkout", "-q", "-b", "pz/feature"]);
    std::fs::write(clone.join("hello.txt"), "v1\n").unwrap();
    git(clone, &["add", "hello.txt"]);
    git(clone, &["commit", "-q", "-m", "v1"]);
    let c1 = git(clone, &["rev-parse", "HEAD"]);
    git(clone, &["pack-refs", "--all", "--prune"]);
    std::thread::sleep(Duration::from_millis(30));

    let repo = Repo::discover(clone).unwrap();
    assert_eq!(repo.head_commit().unwrap(), c1);
    assert!(repo.resolve("origin/nonexistent").is_err());

    // Mutate HEAD and create a previously absent `origin/nonexistent` ref externally.
    std::fs::write(clone.join("hello.txt"), "v2\n").unwrap();
    git(clone, &["add", "hello.txt"]);
    git(clone, &["commit", "-q", "-m", "v2"]);
    let c2 = git(clone, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);
    git(clone, &["update-ref", "refs/heads/origin/nonexistent", &c1]);

    // Pre-scope queries on the same `Repo` handle must immediately observe both mutations.
    assert_eq!(repo.head_commit().unwrap(), c2);
    assert_eq!(repo.resolve("origin/nonexistent").unwrap(), c1);
    assert_eq!(
        repo.resolve_ref("refs/heads/origin/nonexistent")
            .unwrap()
            .as_deref(),
        Some(c1.as_str())
    );

    // Mutating `.git/config` and `HEAD` branch must also be observed immediately.
    git(clone, &["checkout", "-q", "-b", "pz/feature-2"]);
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/pz/feature-2")
    );
}

#[test]
fn is_dirty_handles_large_racy_files_over_256k_many_dirs_and_symlink_swap() {
    let world = common::world(1);
    let clone = &world.clones[0];

    for i in 0..140usize {
        let dir = clone.join(format!("mod_{i:03}/nested"));
        std::fs::create_dir_all(&dir).unwrap();
        let bytes = match i {
            0 => vec![b'x'; 64 * 1024 + 13],
            1 => vec![b'y'; 256 * 1024 + 37],
            2 => vec![b'z'; 512 * 1024 + 9],
            _ => format!("unit-{i:03}\n").into_bytes(),
        };
        std::fs::write(dir.join("payload.dat"), &bytes).unwrap();
    }
    git(clone, &["add", "."]);
    git(clone, &["commit", "-q", "-m", "add large nested worktree"]);

    let repo = Repo::discover(clone).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Rewrite every file with identical content after 1.1s so stat mtime differs (forces SHA-1 hash).
    std::thread::sleep(Duration::from_millis(1100));
    for i in 0..140usize {
        let p = clone.join(format!("mod_{i:03}/nested/payload.dat"));
        let orig = std::fs::read(&p).unwrap();
        std::fs::write(&p, &orig).unwrap();
    }
    assert!(!repo.is_dirty().unwrap());

    // Same-size 1-byte mutation in a >256 KiB file must report dirty.
    let p256 = clone.join("mod_001/nested/payload.dat");
    let mut dirty_256 = vec![b'y'; 256 * 1024 + 37];
    dirty_256[256 * 1024] = b'!';
    std::fs::write(&p256, &dirty_256).unwrap();
    assert!(repo.is_dirty().unwrap());
    std::fs::write(&p256, vec![b'y'; 256 * 1024 + 37]).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Replacing a tracked file with a symlink pointing to identical bytes must still report dirty.
    #[cfg(unix)]
    {
        let p_small = clone.join("mod_010/nested/payload.dat");
        let outside = clone.join("../outside_copy.dat");
        std::fs::write(&outside, std::fs::read(&p_small).unwrap()).unwrap();
        std::fs::remove_file(&p_small).unwrap();
        std::os::unix::fs::symlink(&outside, &p_small).unwrap();
        assert!(repo.is_dirty().unwrap());
        std::fs::remove_file(&p_small).unwrap();
        std::fs::write(&p_small, std::fs::read(&outside).unwrap()).unwrap();
        let _ = std::fs::remove_file(&outside);
        assert!(!repo.is_dirty().unwrap());
    }
}

#[test]
fn multi_pack_warm_mtime_cache_invalidation_and_push_fetch_parity() {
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
    for i in 0..20u64 {
        created.push(add_pack_with_mtime(
            bare,
            &format!("pack-warm-{i:02}"),
            &format!("warm-pack-blob-{i:02}\n"),
            base_ts + i * 10,
        ));
    }
    std::thread::sleep(Duration::from_millis(30));

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);

    // First push (populates warm pack-mtime cache on `bare` during push).
    let k1 = hex64(11);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/m1", SIGNER, &k1, Some(&hint), b"attest-pack-mtime-1")
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Add a new historical pack and remove the oldest pack in `bare`, forcing invalidation.
    let oldest = &created[0];
    let _ = std::fs::remove_file(bare.join(format!("objects/pack/{oldest}.idx")));
    let _ = std::fs::remove_file(bare.join(format!("objects/pack/{oldest}.pack")));
    let _ = add_pack_with_mtime(bare, "pack-warm-added", "warm-pack-added\n", base_ts + 5000);

    // Second diverged push + fetch must succeed with exact tree parity and clean fsck.
    let k2 = hex64(12);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted("tests/m2", SIGNER, &k2, Some(&hint), b"attest-pack-mtime-2")
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }
    store_a.fetch(None).unwrap();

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
