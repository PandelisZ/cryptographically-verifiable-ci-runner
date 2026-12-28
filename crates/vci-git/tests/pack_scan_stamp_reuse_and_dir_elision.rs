//! Focused integration tests for Post-`v132` Target #1 (`vci-git`):
//! 1. Multi-pack lazy `.idx` lookup beyond the old 32-pack cap, loose-before-lazy-idx
//!    resolution, non-regular pack-dir entry safety, and pack-dir mutation invalidation.
//! 2. Scoped `.git` `dir_fd` `file_stamp` reuse with strict fail-closed invalidation
//!    on ref/graft/replace/pack mutations and across scopes.
//! 3. Nested tracked directory `DT_DIR` stat elision, symlink, gitlink/submodule,
//!    and nested-repo `.git` detection parity with `git status --porcelain`.

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use camino::Utf8PathBuf;
use tempfile::TempDir;
use vci_git::{AttestStore, Repo};
use vci_store::KeyHint;

use common::{git, git_raw, hex64, init_repo, utf8, write};

const SIGNER: &str = "0123456789abcdef";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hash_and_pack_commit(repo_dir: &camino::Utf8Path, msg: &str) -> String {
    let tree_out = git_raw(repo_dir, &["rev-parse", "HEAD^{tree}"]);
    assert!(tree_out.status.success(), "rev-parse HEAD^{{tree}} failed");
    let tree = String::from_utf8(tree_out.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let commit_out = git_raw(repo_dir, &["commit-tree", &tree, "-m", msg]);
    assert!(
        commit_out.status.success(),
        "git commit-tree failed: {}",
        String::from_utf8_lossy(&commit_out.stderr)
    );
    let oid = String::from_utf8(commit_out.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let pack_prefix = repo_dir.join(".git/objects/pack/pack");
    let mut pack_child = Command::new("git")
        .arg("-C")
        .arg(repo_dir.as_std_path())
        .args(["pack-objects", "--quiet", pack_prefix.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git pack-objects");
    pack_child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{oid}\n").as_bytes())
        .unwrap();
    let pack_out = pack_child.wait_with_output().unwrap();
    assert!(
        pack_out.status.success(),
        "git pack-objects failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_hash = String::from_utf8(pack_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(pack_hash.len(), 40);

    // Remove the loose copy so the object ONLY exists inside its packfile.
    let loose_path = repo_dir
        .join(".git/objects")
        .join(&oid[..2])
        .join(&oid[2..]);
    let _ = std::fs::remove_file(loose_path);
    oid
}

fn assert_is_dirty_parity(root: &camino::Utf8Path, label: &str) {
    let git_out = git_raw(root, &["status", "--porcelain"]);
    assert!(git_out.status.success(), "git status failed at {label}");
    let git_dirty = !git_out.stdout.is_empty();
    let repo = Repo::discover(root).unwrap();
    let vci_dirty = repo.is_dirty().unwrap();
    assert_eq!(
        vci_dirty,
        git_dirty,
        "is_dirty parity mismatch at {label} (git stdout: {:?})",
        String::from_utf8_lossy(&git_out.stdout)
    );
}

#[test]
fn multipack_lazy_idx_lookup_beyond_32_packs_and_diverged_push_fsck() {
    let world = common::world(2);
    let bare = &world.remote;
    let clone_a = &world.clones[0];
    let clone_b = &world.clones[1];

    for dir in [bare, clone_a, clone_b] {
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
    let store_a = AttestStore::new(&repo_a);
    let store_b = AttestStore::new(&repo_b);

    // Seed initial shared metadata on refs/meta/main.
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted(
                "tests/seed",
                SIGNER,
                &hex64(0x10),
                Some(&hint),
                b"{\"seed\":1}",
            )
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }
    store_b.fetch(None).unwrap();

    // Create 45 distinct single-object packs in clone_a (exceeding the old
    // 32-pack cap) and mirror them into the bare remote, plus bogus directories
    // named `dir-named.idx` / `dir-named.pack` to verify non-regular entries
    // are safely skipped.
    let mut packed_oids = Vec::new();
    for i in 0..45u32 {
        let msg = format!("multipack-commit-{i:03}");
        let oid = hash_and_pack_commit(clone_a, &msg);
        packed_oids.push(oid);
    }
    let src_pack_dir = clone_a.as_std_path().join(".git/objects/pack");
    let dst_pack_dir = bare.as_std_path().join("objects/pack");
    for ent in std::fs::read_dir(&src_pack_dir).unwrap() {
        let ent = ent.unwrap();
        let dst = dst_pack_dir.join(ent.file_name());
        if !dst.exists() {
            std::fs::copy(ent.path(), dst).unwrap();
        }
    }
    std::fs::create_dir_all(src_pack_dir.join("dir-named.idx")).unwrap();
    std::fs::create_dir_all(src_pack_dir.join("dir-named.pack")).unwrap();

    // Verify objects in pack #1 (oldest), pack #23 (middle), and pack #45 (newest)
    // are all resolved via Repo::has_object across >32 packs.
    for idx in [0usize, 22, 44] {
        assert!(
            repo_a.has_object(&packed_oids[idx]).unwrap(),
            "packed blob missing at index {idx}"
        );
    }

    // Create diverged metadata writes on clone_b (pushed to bare) and clone_a
    // (local), then push from clone_a through the 45+ pack repo and verify
    // both records survive merge + fsck.
    let h_b = hex64(0x21);
    {
        let batch = store_b.batch().unwrap();
        store_b
            .put_hinted(
                "tests/from_b",
                SIGNER,
                &h_b,
                Some(&hint),
                b"{\"from\":\"b\"}",
            )
            .unwrap();
        batch.finish().unwrap();
        store_b.push(None).unwrap();
    }
    let h_a = hex64(0x22);
    {
        let batch = store_a.batch().unwrap();
        store_a
            .put_hinted(
                "tests/from_a",
                SIGNER,
                &h_a,
                Some(&hint),
                b"{\"from\":\"a\"}",
            )
            .unwrap();
        batch.finish().unwrap();
        store_a.push(None).unwrap();
    }

    // Append pack #46 externally after PACK_CACHE is warm and verify fresh lookup.
    let extra_oid = hash_and_pack_commit(clone_a, "post-warm-pack-46");
    assert!(repo_a.has_object(&extra_oid).unwrap());

    // Verify clone_b fetches the merged tip and sees both diverged records.
    store_b.fetch(None).unwrap();
    let reader_b = store_b.reader().unwrap();
    let mut metas = reader_b.all_meta().unwrap();
    store_b.read_values(metas.iter_mut()).unwrap();
    let env_a = metas
        .iter()
        .find(|m| m.storage_key == h_a)
        .expect("merged store missing tests/from_a");
    let env_b = metas
        .iter()
        .find(|m| m.storage_key == h_b)
        .expect("merged store missing tests/from_b");
    assert_eq!(env_a.bytes.as_slice(), b"{\"from\":\"a\"}");
    assert_eq!(env_b.bytes.as_slice(), b"{\"from\":\"b\"}");
    drop(reader_b);

    // Remove the synthetic `.idx`/`.pack` dirs before running `git fsck`.
    std::fs::remove_dir(src_pack_dir.join("dir-named.idx")).unwrap();
    std::fs::remove_dir(src_pack_dir.join("dir-named.pack")).unwrap();

    for dir in [bare, clone_a, clone_b] {
        let out = git_raw(dir, &["fsck", "--full", "--no-dangling"]);
        assert!(
            out.status.success(),
            "git fsck failed in {dir}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn scoped_file_stamp_reuse_observes_ref_graft_replace_and_packed_refs_mutations() {
    let (_tmp, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();

    let head_1 = repo.head_commit().unwrap();
    let repo_id_1 = repo.repo_id().unwrap();
    assert_eq!(repo_id_1, head_1);

    // Commit a second commit and verify HEAD resolves freshly (no stale stamp).
    write(&root, "a.txt", "alpha-2\n");
    git(&root, &["commit", "-q", "-am", "second"]);
    let head_2 = repo.head_commit().unwrap();
    assert_ne!(head_1, head_2);
    assert_eq!(repo.repo_id().unwrap(), head_1);

    // Pack all refs so `refs/heads/main` moves into `.git/packed-refs`.
    git(&root, &["pack-refs", "--all"]);
    assert_eq!(repo.head_commit().unwrap(), head_2);
    assert_eq!(repo.repo_id().unwrap(), head_1);

    // Mutate `.git/info/grafts` to truncate history at `head_2`: `repo_id` must
    // immediately observe the graft and fall back instead of trusting a cached negative.
    let grafts_path = root.join(".git/info/grafts");
    std::fs::write(&grafts_path, format!("{head_2}\n")).unwrap();
    assert_eq!(repo.repo_id().unwrap(), head_2);
    std::fs::remove_file(&grafts_path).unwrap();
    assert_eq!(repo.repo_id().unwrap(), head_1);

    // Create a loose replace ref under `.git/refs/replace/<head_2>` pointing to
    // `head_1` and verify `repo_id` observes it, then remove it.
    git(&root, &["replace", &head_2, &head_1]);
    let replaced_id = repo.repo_id().unwrap();
    assert_eq!(replaced_id, head_1);
    git(&root, &["replace", "-d", &head_2]);
    assert_eq!(repo.repo_id().unwrap(), head_1);
}

#[test]
fn nested_tracked_dir_dt_dir_symlink_gitlink_and_nested_repo_is_dirty_parity() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let root = base.join("main-repo");
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q"]);

    // Deep nested tracked hierarchy with intermediate dirs that have 0 direct files.
    write(&root, "src/a/b/c/leaf1.txt", "one\n");
    write(&root, "src/a/b/c/leaf2.txt", "two\n");
    write(&root, "lib/x/y/z/deep.txt", "three\n");
    write(&root, ".gitignore", "ignored_dir/\n");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("leaf1.txt", root.join("src/a/b/c/link.txt")).unwrap();
    }
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "deep tree"]);

    // 1. Clean deep tracked tree.
    assert_is_dirty_parity(&root, "clean deep tree");

    // 2. Empty untracked directory & nested empty untracked directories are clean.
    std::fs::create_dir_all(root.join("empty_untracked/nested/leaf")).unwrap();
    assert_is_dirty_parity(&root, "empty nested untracked dirs");

    // 3. Untracked file deep inside an untracked dir is dirty.
    write(&root, "empty_untracked/nested/leaf/new.txt", "hi\n");
    assert_is_dirty_parity(&root, "untracked file inside nested untracked dir");
    std::fs::remove_dir_all(root.join("empty_untracked")).unwrap();
    assert_is_dirty_parity(&root, "cleaned up untracked dir");

    // 4. Nested `.git` repository inside an otherwise empty untracked directory is dirty.
    let nested_repo = root.join("src/a/nested_repo");
    std::fs::create_dir_all(&nested_repo).unwrap();
    git(&nested_repo, &["init", "-q"]);
    assert_is_dirty_parity(&root, "nested empty git repo in tracked parent");
    std::fs::remove_dir_all(&nested_repo).unwrap();
    assert_is_dirty_parity(&root, "removed nested git repo");

    // 5. Valid separate-gitdir `.git` file inside an untracked dir is dirty
    // (exact parity with git), and invalid `.git` file / broken `.git` symlink
    // fails closed as dirty.
    let gitfile_dir = root.join("lib/x/gitfile_dir");
    let sep_gitdir = base.join("sep_gitdir");
    std::fs::create_dir_all(&gitfile_dir).unwrap();
    git(
        &gitfile_dir,
        &["init", "-q", "--separate-git-dir", sep_gitdir.as_str()],
    );
    assert_is_dirty_parity(&root, "untracked dir with valid separate-git-dir .git file");
    std::fs::remove_dir_all(&gitfile_dir).unwrap();

    let invalid_gitfile_dir = root.join("lib/x/invalid_gitfile_dir");
    std::fs::create_dir_all(&invalid_gitfile_dir).unwrap();
    std::fs::write(invalid_gitfile_dir.join(".git"), "gitdir: /nonexistent\n").unwrap();
    assert!(
        Repo::discover(&root).unwrap().is_dirty().unwrap(),
        "untracked dir with invalid .git file must fail closed as dirty"
    );
    std::fs::remove_dir_all(&invalid_gitfile_dir).unwrap();

    #[cfg(unix)]
    {
        let broken_git_dir = root.join("lib/x/broken_git_symlink");
        std::fs::create_dir_all(&broken_git_dir).unwrap();
        std::os::unix::fs::symlink("/definitely/missing", broken_git_dir.join(".git")).unwrap();
        assert!(
            Repo::discover(&root).unwrap().is_dirty().unwrap(),
            "untracked dir with broken .git symlink must fail closed as dirty"
        );
        std::fs::remove_dir_all(&broken_git_dir).unwrap();
    }

    // 6. Ignored directory containing a nested `.git` repo and files stays clean.
    let ignored_nested = root.join("ignored_dir/sub_repo");
    std::fs::create_dir_all(&ignored_nested).unwrap();
    git(&ignored_nested, &["init", "-q"]);
    write(&ignored_nested, "file.txt", "ignored\n");
    assert_is_dirty_parity(&root, "ignored dir with nested git repo");
    std::fs::remove_dir_all(root.join("ignored_dir")).unwrap();

    // 7. Tracked regular file replaced by a directory on disk is dirty.
    let leaf2 = root.join("src/a/b/c/leaf2.txt");
    std::fs::remove_file(&leaf2).unwrap();
    std::fs::create_dir(&leaf2).unwrap();
    assert_is_dirty_parity(&root, "tracked file replaced by directory");
    std::fs::remove_dir(&leaf2).unwrap();
    write(&root, "src/a/b/c/leaf2.txt", "two\n");
    git(&root, &["checkout", "--", "src/a/b/c/leaf2.txt"]);
    assert_is_dirty_parity(&root, "restored leaf2.txt");

    // 8. Tracked symlink retargeted or replaced by dir/file is dirty.
    #[cfg(unix)]
    {
        let link = root.join("src/a/b/c/link.txt");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("leaf2.txt", &link).unwrap();
        assert_is_dirty_parity(&root, "retargeted tracked symlink");
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        assert_is_dirty_parity(&root, "tracked symlink replaced by directory");
        std::fs::remove_dir(&link).unwrap();
        git(&root, &["checkout", "--", "src/a/b/c/link.txt"]);
        assert_is_dirty_parity(&root, "restored tracked symlink");

        // 9. Tracked directory replaced by a symlink on disk is dirty.
        let backup = base.join("z_backup");
        std::fs::rename(root.join("lib/x/y/z"), &backup).unwrap();
        std::os::unix::fs::symlink(&backup, root.join("lib/x/y/z")).unwrap();
        assert_is_dirty_parity(&root, "tracked directory replaced by symlink");
        std::fs::remove_file(root.join("lib/x/y/z")).unwrap();
        std::fs::rename(&backup, root.join("lib/x/y/z")).unwrap();
        assert_is_dirty_parity(&root, "restored tracked directory");
    }

    // 10. Tracked gitlink / submodule (`Mode::COMMIT`): clean, dirty, and replaced by file.
    let sub_origin: Utf8PathBuf = base.join("sub-origin");
    std::fs::create_dir_all(&sub_origin).unwrap();
    git(&sub_origin, &["init", "-q"]);
    write(&sub_origin, "sub.txt", "sub\n");
    git(&sub_origin, &["add", "-A"]);
    git(&sub_origin, &["commit", "-q", "-m", "sub init"]);
    git(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub_origin.as_str(),
            "deps/sub",
        ],
    );
    git(&root, &["commit", "-q", "-m", "add submodule"]);
    assert_is_dirty_parity(&root, "clean submodule gitlink");

    write(&root, "deps/sub/sub.txt", "modified\n");
    assert_is_dirty_parity(&root, "dirty submodule gitlink");
    git(&root.join("deps/sub"), &["checkout", "--", "sub.txt"]);
    assert_is_dirty_parity(&root, "restored clean submodule gitlink");

    let sub_backup = base.join("sub_backup");
    std::fs::rename(root.join("deps/sub"), &sub_backup).unwrap();
    std::fs::write(root.join("deps/sub"), "not a dir\n").unwrap();
    assert_is_dirty_parity(&root, "gitlink replaced by regular file");
    std::fs::remove_file(root.join("deps/sub")).unwrap();
    std::fs::rename(&sub_backup, root.join("deps/sub")).unwrap();
    assert_is_dirty_parity(&root, "restored submodule after file replacement");
}
