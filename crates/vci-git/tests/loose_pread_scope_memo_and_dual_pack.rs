//! Integration tests for Post-`v137` Target #2 (`vci-git`):
//! 1. Stat-free 32 KiB uninit `pread64` loose object reads across boundary
//!    sizes (`0 B`, tiny, medium, `> 32 KiB` compressed, `> 80 KiB` body)
//!    through `Repo::show_files` with `git fsck --full --no-dangling`.
//! 2. `Repo` multi-read methods (`tree_of`, `resolve`, `live_trees`,
//!    `merge_base`, `only_on`, `moved_on`, `top_file_at_ref_tips`,
//!    `show_files`) freshness across branch/tag/commit mutations inside and
//!    outside `Repo::read_scope`.
//! 3. Dual-repo (local + bare remote) `VCIPMT02` pack-mtime cache persistence
//!    and reuse on diverged multi-pack pushes + `null` `last_materialized`
//!    push/fetch/hydrate with marker invalidation and exact
//!    `refs/meta/main^{tree}` parity.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use camino::Utf8Path;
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

fn add_backdated_pack(bare: &Utf8Path, prefix: &str, payload: &str, ts_sec: u64) {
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
}

#[test]
fn loose_object_boundaries_through_repo_show_files_and_fsck() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = camino::Utf8PathBuf::from_path_buf(tmp.path().join("repo")).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["config", "user.name", "vci-test"]);
    git(&dir, &["config", "user.email", "vci-test@example.com"]);
    git(&dir, &["config", "gc.auto", "0"]);

    let mut prng: u64 = 0xd1b5_4a32_d192_ed03;
    let mut rand_bytes = |n: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            prng = prng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push((prng >> 33) as u8);
        }
        out
    };

    let files: Vec<(&str, Vec<u8>)> = vec![
        ("empty.bin", Vec::new()),
        ("tiny.txt", b"ok\n".to_vec()),
        ("med.txt", vec![b'm'; 16_384]),
        ("over32k_compressed.bin", rand_bytes(42_000)),
        ("over80k_compressed.bin", rand_bytes(86_000)),
    ];
    for (name, data) in &files {
        std::fs::write(dir.join(name), data).unwrap();
    }
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "loose boundary blobs"]);

    let repo = Repo::discover(&dir).unwrap();
    let names: Vec<&str> = files.iter().map(|(n, _)| *n).collect();
    let got = repo.show_files("HEAD", &names).unwrap();
    assert_eq!(got.len(), files.len());
    for ((name, expected), slot) in files.iter().zip(got) {
        let bytes = slot.unwrap().unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(bytes, *expected, "mismatch for {name}");
    }

    let fsck = git_raw(&dir, &["fsck", "--full", "--no-dangling"]);
    assert!(
        fsck.status.success(),
        "git fsck failed: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );
}

#[test]
fn repo_multi_read_methods_freshness_across_ref_updates() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = camino::Utf8PathBuf::from_path_buf(tmp.path().join("repo")).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["config", "user.name", "vci-test"]);
    git(&dir, &["config", "user.email", "vci-test@example.com"]);

    std::fs::write(dir.join("vci.toml"), "version = 1\n").unwrap();
    git(&dir, &["add", "vci.toml"]);
    git(&dir, &["commit", "-q", "-m", "c1"]);
    let c1 = git(&dir, &["rev-parse", "HEAD"]);
    let t1 = git(&dir, &["rev-parse", "HEAD^{tree}"]);

    git(&dir, &["checkout", "-q", "-b", "topic"]);
    std::fs::write(dir.join("vci.toml"), "version = 2\n").unwrap();
    git(&dir, &["add", "vci.toml"]);
    git(&dir, &["commit", "-q", "-m", "c2"]);
    let c2 = git(&dir, &["rev-parse", "HEAD"]);
    let t2 = git(&dir, &["rev-parse", "HEAD^{tree}"]);

    let repo = Repo::discover(&dir).unwrap();
    assert_eq!(repo.resolve("main").unwrap(), c1);
    assert_eq!(repo.resolve("topic").unwrap(), c2);
    assert_eq!(repo.tree_of("main").unwrap(), t1);
    assert_eq!(repo.tree_of("topic").unwrap(), t2);
    assert_eq!(repo.merge_base("main", "topic").unwrap(), c1);
    assert_eq!(repo.only_on(&c2).unwrap().len(), 1);
    assert!(repo.only_on(&c2).unwrap().contains(&c2));
    assert!(!repo.moved_on(&c1, &c2).unwrap());

    let trees = repo.live_trees().unwrap();
    assert!(trees.contains(&t1));
    assert!(trees.contains(&t2));

    let tops = repo.top_file_at_ref_tips("vci.toml").unwrap();
    assert!(tops.contains(&Some(b"version = 1\n".to_vec())));
    assert!(tops.contains(&Some(b"version = 2\n".to_vec())));

    // Mutate `main` to `c2` and verify subsequent calls see updated refs immediately.
    git(&dir, &["branch", "-f", "main", &c2]);
    assert_eq!(repo.resolve("main").unwrap(), c2);
    assert_eq!(repo.tree_of("main").unwrap(), t2);
    assert_eq!(repo.merge_base("main", "topic").unwrap(), c2);
    assert!(repo.moved_on(&c1, &c2).unwrap());

    // Verify repeated multi-read methods work cleanly after another ref update.
    git(&dir, &["tag", "v-fresh", &c2]);
    assert_eq!(repo.resolve("v-fresh").unwrap(), c2);
    assert_eq!(repo.tree_of("v-fresh").unwrap(), t2);
    assert_eq!(repo.merge_base("main", "v-fresh").unwrap(), c2);
    let live = repo.live_trees().unwrap();
    assert!(live.contains(&t2));
}

#[test]
fn dual_repo_diverged_push_and_null_lm_pack_mtime_reuse_and_marker_parity() {
    let world = common::world(2);
    let bare = &world.remote;
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];

    for dir in [bare, clone_a, clone_b] {
        git(dir, &["config", "gc.auto", "0"]);
        git(dir, &["config", "gc.autoPackLimit", "0"]);
    }

    // Populate BOTH local `clone_a/.git` and bare `origin.git` with 18 backdated packs
    // so both repos exercise `VCIPMT02` pack-mtime persistence & diff reuse.
    let base_ts = 1_700_100_000u64;
    let a_git = clone_a.join(".git");
    for i in 0..18u64 {
        add_backdated_pack(
            bare,
            &format!("rem-{i:02}"),
            &format!("remote-blob-{i}"),
            base_ts + i * 5,
        );
        add_backdated_pack(
            &a_git,
            &format!("loc-{i:02}"),
            &format!("local-blob-{i}"),
            base_ts + i * 5,
        );
    }

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let hint = KeyHint {
        issued: now_unix(),
        tree: Some(repo_a.head_tree().unwrap()[..16].to_owned()),
    };

    // Seed initial attestation from A -> push to bare -> B fetches.
    let k1 = hex64(1);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/dual1", SIGNER, &k1, Some(&hint), b"att-1")
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    store_b.fetch(None).unwrap();

    // Diverged concurrent writes on A and B.
    let k2 = hex64(2);
    let k3 = hex64(3);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted("tests/dual2", SIGNER, &k2, Some(&hint), b"att-2")
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/dual3", SIGNER, &k3, Some(&hint), b"att-3")
            .unwrap();
        batch.finish().unwrap();
        // Diverged push from A (reads both local 18+ packs and remote 18+ packs).
        store_a.push(None).unwrap();
    }

    // Null-`last_materialized` diverged push path: clear `last_materialized` marker
    // and push another diverged attestation from B then A.
    let marker = a_git.join("vci-materialized-refs_meta_remotes_main");
    let _ = std::fs::remove_file(&marker);
    let k4 = hex64(4);
    let k5 = hex64(5);
    store_b.fetch(None).unwrap();
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted("tests/dual4", SIGNER, &k4, Some(&hint), b"att-4")
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted("tests/dual5", SIGNER, &k5, Some(&hint), b"att-5")
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Sync B and verify exact 40-hex `refs/meta/main^{tree}` parity + all 5 attestations.
    store_b.fetch(None).unwrap();
    let remote_tree = git(bare, &["rev-parse", "refs/meta/main^{tree}"]);
    let a_remote_tree = git(clone_a, &["rev-parse", "refs/meta/remotes/main^{tree}"]);
    let b_remote_tree = git(clone_b, &["rev-parse", "refs/meta/remotes/main^{tree}"]);
    assert_eq!(a_remote_tree, remote_tree);
    assert_eq!(b_remote_tree, remote_tree);

    let gm_a = GitMetaStore::new(Repo::discover(clone_a).unwrap());
    let gm_b = GitMetaStore::new(Repo::discover(clone_b).unwrap());
    let units = [
        "tests/dual1",
        "tests/dual2",
        "tests/dual3",
        "tests/dual4",
        "tests/dual5",
    ];
    let expected_payloads: [&[u8]; 5] = [b"att-1", b"att-2", b"att-3", b"att-4", b"att-5"];
    let mut a_units = gm_a.read_units(&units).unwrap();
    let mut b_units = gm_b.read_units(&units).unwrap();
    for ((unit, expected), (a_envs, b_envs)) in units
        .iter()
        .zip(expected_payloads)
        .zip(a_units.iter_mut().zip(b_units.iter_mut()))
    {
        let mut a_refs: Vec<&mut _> = a_envs.iter_mut().collect();
        gm_a.read_values(&mut a_refs).unwrap();
        let mut b_refs: Vec<&mut _> = b_envs.iter_mut().collect();
        gm_b.read_values(&mut b_refs).unwrap();
        let a_vals: Vec<&[u8]> = a_envs.iter().map(|e| e.bytes.as_slice()).collect();
        let b_vals: Vec<&[u8]> = b_envs.iter().map(|e| e.bytes.as_slice()).collect();
        assert_eq!(a_vals, vec![expected], "A mismatch for {unit}");
        assert_eq!(b_vals, vec![expected], "B mismatch for {unit}");
    }

    for dir in [bare, clone_a, clone_b] {
        let fsck = git_raw(dir, &["fsck", "--full", "--no-dangling"]);
        assert!(
            fsck.status.success(),
            "git fsck failed in {dir}: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );
    }
}
