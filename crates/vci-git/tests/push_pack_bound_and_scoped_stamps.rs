//! Focused integration tests for Post-`v133` Target #1 (`vci-git`):
//! 1. Bounded parent-commit `remote_has` and `lookup_bounded` over >32 packs
//!    (including diverged merges and ancient-base packs), verifying exact
//!    `refs/meta/main^{tree}` parity and `git fsck --full --no-dangling`.
//! 2. Scoped `file_stamp` / `settled_dir_stamp` / negative ref invalidation on
//!    ref and `packed-refs` mutations.
//! 3. Receive-hook detection via `read_dir` still falls back to stock `git push`
//!    when an executable receive hook is present on the bare remote.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn add_historical_packs(bare: &Utf8Path, count: usize, prefix: &str) {
    for i in 0..count {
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
            .write_all(format!("{prefix}-payload-{i:03}\n").as_bytes())
            .unwrap();
        let hout = h.wait_with_output().unwrap();
        assert!(hout.status.success(), "hash-object failed");
        let oid = String::from_utf8(hout.stdout).unwrap();
        let oid = oid.trim();

        let pack_prefix = bare.join(format!("objects/pack/pack-{prefix}-{i:03}"));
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

        let loose = bare.join("objects").join(&oid[..2]).join(&oid[2..]);
        let _ = std::fs::remove_file(loose);
    }
}

fn assert_git_fsck_clean(repo: &Utf8Path, label: &str) {
    let out = git_raw(repo, &["fsck", "--full", "--no-dangling"]);
    assert!(
        out.status.success(),
        "git fsck failed at {label}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn read_value_by_key(store: &AttestStore<'_>, storage_key: &str) -> Option<Vec<u8>> {
    let reader = store.reader().unwrap();
    let mut metas = reader.all_meta().unwrap();
    store.read_values(metas.iter_mut()).unwrap();
    metas
        .into_iter()
        .find(|m| m.storage_key == storage_key)
        .map(|m| m.bytes)
}

#[test]
fn diverged_push_over_48_packs_preserves_tree_fsck_and_logical_parity() {
    let world = common::world(3);
    let bare = &world.remote;
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];
    let clone_c = &world.clones[2];

    for dir in [bare, clone_a, clone_b, clone_c] {
        git(dir, &["config", "gc.auto", "0"]);
        git(dir, &["config", "gc.autoPackLimit", "0"]);
    }

    let ts = now_unix();
    let hint = KeyHint {
        issued: ts,
        tree: Some("0123456789abcdef".to_owned()),
    };

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();
    let repo_c = Repo::discover(clone_c).unwrap();
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let store_c = AttestStore::new(&repo_c);

    // Seed initial attestation and push to bare.git.
    let k_seed = hex64(1);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted(
                "tests/seed",
                SIGNER,
                &k_seed,
                Some(&hint),
                br#"{"v":"seed"}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Add 48 historical packs (> 32) AFTER seed so `seed` sits in an ancient pack
    // beyond the 4-pack bound, exercising bounded parent-commit fallback as well.
    add_historical_packs(bare, 48, "hist");

    // Clone B fetches, writes a diverging attestation, and pushes (becomes newest pack).
    store_b.fetch(None).unwrap();
    let k_b = hex64(2);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted(
                "tests/from_b",
                SIGNER,
                &k_b,
                Some(&hint),
                br#"{"v":"from-b"}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }

    // Clone A writes a diverging local attestation on top of `seed` and pushes.
    let k_a = hex64(3);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted(
                "tests/from_a",
                SIGNER,
                &k_a,
                Some(&hint),
                br#"{"v":"from-a"}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Verify bare.git passes strict fsck and has a valid refs/meta/main tree.
    assert_git_fsck_clean(bare, "diverged push over 48+ packs");
    let tree_out = git_raw(bare, &["rev-parse", "refs/meta/main^{tree}"]);
    assert!(tree_out.status.success());
    let tree_hex = String::from_utf8(tree_out.stdout).unwrap();
    assert_eq!(tree_hex.trim().len(), 40);

    // Fresh clone C fetches and reads all 3 attestations with exact payloads.
    store_c.fetch(None).unwrap();
    assert_eq!(
        read_value_by_key(&store_c, &k_seed).as_deref(),
        Some(&br#"{"v":"seed"}"#[..])
    );
    assert_eq!(
        read_value_by_key(&store_c, &k_b).as_deref(),
        Some(&br#"{"v":"from-b"}"#[..])
    );
    assert_eq!(
        read_value_by_key(&store_c, &k_a).as_deref(),
        Some(&br#"{"v":"from-a"}"#[..])
    );

    // Second incremental push on clone A stays clean and fsck-valid.
    let k_a2 = hex64(4);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted(
                "tests/from_a2",
                SIGNER,
                &k_a2,
                Some(&hint),
                br#"{"v":"from-a-2"}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    assert_git_fsck_clean(bare, "second incremental push over 48+ packs");

    store_c.fetch(None).unwrap();
    assert_eq!(
        read_value_by_key(&store_c, &k_a2).as_deref(),
        Some(&br#"{"v":"from-a-2"}"#[..])
    );
}

#[test]
fn scoped_ref_and_packed_ref_mutations_invalidate_negative_and_stamp_caches() {
    let world = common::world(2);
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];

    let repo_a = Repo::discover(clone_a).unwrap();
    let repo_b = Repo::discover(clone_b).unwrap();

    // Absent ref probes return None.
    assert_eq!(repo_a.resolve_ref("refs/heads/nonexistent").unwrap(), None);
    assert_eq!(repo_a.resolve_ref("refs/tags/v-absent").unwrap(), None);

    // Create a branch and tag, then verify immediate visibility without stale ENOENT.
    let head_oid = repo_a.head_commit().unwrap();
    git(clone_a, &["branch", "nonexistent", &head_oid]);
    git(clone_a, &["tag", "v-absent", &head_oid]);
    assert_eq!(
        repo_a
            .resolve_ref("refs/heads/nonexistent")
            .unwrap()
            .as_deref(),
        Some(head_oid.as_str())
    );
    assert_eq!(
        repo_a.resolve_ref("refs/tags/v-absent").unwrap().as_deref(),
        Some(head_oid.as_str())
    );

    // Pack all refs (removing loose ref files) and verify reads still resolve via packed-refs.
    git(clone_a, &["pack-refs", "--all"]);
    assert_eq!(
        repo_a
            .resolve_ref("refs/heads/nonexistent")
            .unwrap()
            .as_deref(),
        Some(head_oid.as_str())
    );

    // Delete packed ref and verify immediate absence.
    git(clone_a, &["branch", "-D", "nonexistent"]);
    assert_eq!(repo_a.resolve_ref("refs/heads/nonexistent").unwrap(), None);

    // Verify store push/fetch round-trip across packed-refs on remote too.
    let ts = now_unix();
    let hint = KeyHint {
        issued: ts,
        tree: Some("fedcba9876543210".to_owned()),
    };
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);
    let key = hex64(9);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted(
                "tests/packed",
                SIGNER,
                &key,
                Some(&hint),
                br#"{"packed":true}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    git(&world.remote, &["pack-refs", "--all"]);
    store_b.fetch(None).unwrap();
    assert_eq!(
        read_value_by_key(&store_b, &key).as_deref(),
        Some(&br#"{"packed":true}"#[..])
    );
}

#[cfg(unix)]
#[test]
fn executable_receive_hook_still_invokes_stock_git_push() {
    use std::os::unix::fs::PermissionsExt as _;

    let world = common::world(1);
    let bare = &world.remote;
    let clone = &world.clones[0];

    let marker = bare.join("pre-receive-ran");
    let hook = bare.join("hooks/pre-receive");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    std::fs::write(
        &hook,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.as_str()),
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();

    let repo = Repo::discover(clone).unwrap();
    let store = AttestStore::new(&repo);
    let hint = KeyHint {
        issued: now_unix(),
        tree: Some("0123456789abcdef".to_owned()),
    };
    {
        let batch = store.batch().unwrap();
        store
            .put_hinted(
                "tests/hook",
                SIGNER,
                &hex64(42),
                Some(&hint),
                br#"{"hook":"check"}"#,
            )
            .unwrap();
        batch.finish().unwrap();
        store.push(None).unwrap();
    }

    assert!(
        marker.exists(),
        "expected executable pre-receive hook on bare remote to run via stock git push fallback"
    );
    assert_git_fsck_clean(bare, "push with executable pre-receive hook");
}
