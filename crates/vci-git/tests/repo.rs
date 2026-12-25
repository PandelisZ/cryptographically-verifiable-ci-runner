mod common;

use common::*;
use tempfile::TempDir;
use vci_git::{GitError, Repo};

#[test]
fn discover_from_subdir_and_file() {
    let (_t, root) = init_repo();
    let from_sub = Repo::discover(&root.join("dir")).unwrap();
    assert_eq!(from_sub.root(), root);
    let from_file = Repo::discover(&root.join("dir/b.txt")).unwrap();
    assert_eq!(from_file.root(), root);
}

#[test]
fn discover_outside_repo_fails() {
    let tmp = TempDir::new().unwrap();
    let dir = utf8(&tmp);
    // Only meaningful if the temp dir itself isn't inside some repo.
    if git_raw(&dir, &["rev-parse", "--git-dir"]).status.success() {
        eprintln!("temp dir is inside a git repo; skipping");
        return;
    }
    assert!(matches!(
        Repo::discover(&dir),
        Err(GitError::NotARepo { .. })
    ));
}

#[test]
fn repo_id_is_stable_across_clones() {
    let w = world(2);
    let a = Repo::discover(&w.clones[0]).unwrap();
    let b = Repo::discover(&w.clones[1]).unwrap();
    let id = a.repo_id().unwrap();
    assert_eq!(id, b.repo_id().unwrap());
    let root_commit = git(&w.clones[0], &["rev-list", "--max-parents=0", "HEAD"]);
    assert_eq!(id, root_commit);
    assert_ne!(id, a.head_commit().unwrap(), "root, not head");
    // A new commit doesn't change the identity.
    write(&w.clones[1], "new.txt", "x");
    git(&w.clones[1], &["add", "-A"]);
    git(&w.clones[1], &["commit", "-q", "-m", "more"]);
    assert_eq!(b.repo_id().unwrap(), id);
}

#[test]
fn repo_id_with_multiple_roots_is_smallest() {
    let (_t, root) = init_repo();
    let first_root = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["checkout", "-q", "--orphan", "other"]);
    write(&root, "c.txt", "gamma\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "other root"]);
    let second_root = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["checkout", "-q", "main"]);
    git(
        &root,
        &[
            "merge",
            "-q",
            "--allow-unrelated-histories",
            "-m",
            "join",
            "other",
        ],
    );
    let repo = Repo::discover(&root).unwrap();
    let expected = std::cmp::min(first_root, second_root);
    assert_eq!(repo.repo_id().unwrap(), expected);
}

#[test]
fn empty_repo_has_no_commits() {
    let tmp = TempDir::new().unwrap();
    let root = utf8(&tmp);
    git(&root, &["init", "-q"]);
    let repo = Repo::discover(&root).unwrap();
    assert!(matches!(repo.head_commit(), Err(GitError::NoCommits)));
    assert!(matches!(repo.repo_id(), Err(GitError::NoCommits)));
}

#[test]
fn head_resolve_merge_base_and_dirty() {
    let (_t, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    assert_eq!(repo.head_commit().unwrap(), c1);
    assert!(!repo.is_dirty().unwrap());

    git(&root, &["tag", "-a", "-m", "annotated", "v1"]);
    assert_eq!(
        repo.resolve("v1").unwrap(),
        c1,
        "annotated tag peels to commit"
    );

    git(&root, &["checkout", "-q", "-b", "feature"]);
    write(&root, "a.txt", "feature\n");
    git(&root, &["commit", "-q", "-am", "feature"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["checkout", "-q", "main"]);
    write(&root, "dir/b.txt", "main\n");
    git(&root, &["commit", "-q", "-am", "main"]);

    assert_eq!(repo.resolve("feature").unwrap(), c2);
    assert_eq!(repo.merge_base("main", "feature").unwrap(), c1);
    assert!(matches!(
        repo.resolve("does-not-exist"),
        Err(GitError::UnknownRevision(_))
    ));
    assert!(matches!(
        repo.resolve("--output=/tmp/x"),
        Err(GitError::Invalid { .. })
    ));

    write(&root, "a.txt", "modified\n");
    assert!(repo.is_dirty().unwrap());
    git(&root, &["checkout", "-q", "--", "a.txt"]);
    assert!(!repo.is_dirty().unwrap());
    write(&root, "untracked.txt", "u");
    assert!(repo.is_dirty().unwrap(), "untracked files count as dirty");
}

#[test]
fn show_file_at_revision() {
    let (_t, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();
    let c1 = git(&root, &["rev-parse", "HEAD"]);
    write(&root, "a.txt", "changed\n");
    write(&root, "later.txt", "later\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "second"]);

    assert_eq!(
        repo.show_file("HEAD", "a.txt").unwrap().unwrap(),
        b"changed\n"
    );
    assert_eq!(repo.show_file(&c1, "a.txt").unwrap().unwrap(), b"alpha\n");
    assert_eq!(
        repo.show_file("HEAD", "dir/b.txt").unwrap().unwrap(),
        b"beta\n"
    );

    // Missing paths are Ok(None), including ones that only exist later.
    assert_eq!(repo.show_file("HEAD", "nope.txt").unwrap(), None);
    assert_eq!(repo.show_file("HEAD", "dir/nope.txt").unwrap(), None);
    assert_eq!(repo.show_file("HEAD", "a.txt/under-a-file").unwrap(), None);
    assert_eq!(repo.show_file(&c1, "later.txt").unwrap(), None);
    // Working-tree-only changes are not visible.
    write(&root, "wt-only.txt", "x");
    assert_eq!(repo.show_file("HEAD", "wt-only.txt").unwrap(), None);
    // Pathspec magic is taken literally.
    assert_eq!(repo.show_file("HEAD", "*.txt").unwrap(), None);
    assert_eq!(repo.show_file("HEAD", ":(glob)a.txt").unwrap(), None);

    assert!(matches!(
        repo.show_file("HEAD", "dir"),
        Err(GitError::NotAFile { .. })
    ));
    assert!(matches!(
        repo.show_file("no-such-rev", "a.txt"),
        Err(GitError::UnknownRevision(_))
    ));
    for bad in [
        "",
        "/etc/passwd",
        "../a.txt",
        "dir/../a.txt",
        "./a.txt",
        "dir/",
    ] {
        assert!(
            matches!(repo.show_file("HEAD", bad), Err(GitError::Invalid { .. })),
            "{bad:?}"
        );
    }
    assert!(matches!(
        repo.show_file("HEAD:a.txt", "a.txt"),
        Err(GitError::Invalid { .. })
    ));
}

#[test]
fn show_files_matches_show_file() {
    let (_t, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();
    let paths = ["a.txt", "dir/b.txt", "nope.txt", "dir"];
    let batched = repo.show_files("HEAD", &paths).unwrap();
    assert_eq!(batched.len(), paths.len());
    for (path, got) in paths.iter().zip(batched) {
        match (repo.show_file("HEAD", path), got) {
            (Ok(want), Ok(have)) => assert_eq!(have, want, "{path}"),
            (Err(want), Err(have)) => assert_eq!(have.to_string(), want.to_string(), "{path}"),
            (want, have) => panic!("{path}: show_file {want:?}, show_files {have:?}"),
        }
    }
    assert!(repo.show_files("HEAD", &[]).unwrap().is_empty());
    assert!(matches!(
        repo.show_files("no-such-rev", &["a.txt"]),
        Err(GitError::UnknownRevision(_))
    ));
    assert!(matches!(
        repo.show_files("HEAD", &["../a.txt"]),
        Err(GitError::Invalid { .. })
    ));
}

#[cfg(unix)]
#[test]
fn show_file_symlink_yields_target() {
    let (_t, root) = init_repo();
    std::os::unix::fs::symlink("a.txt", root.join("link")).unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "link"]);
    let repo = Repo::discover(&root).unwrap();
    assert_eq!(repo.show_file("HEAD", "link").unwrap().unwrap(), b"a.txt");
}

/// `Repo::moved_on`, checked against `Repo::moved_on_given` with
/// `Repo::only_on` (2.3.5: one walk of the refs for every earlier commit):
/// the same answer.
fn moved_on_both(repo: &Repo, old: &str, new: &str) -> Result<bool, vci_git::GitError> {
    let one = repo.moved_on(old, new)?;
    if let Ok(only) = repo.only_on(new) {
        assert_eq!(
            repo.moved_on_given(old, new, &only).unwrap(),
            one,
            "moved_on_given({old}, {new})"
        );
    }
    Ok(one)
}

#[test]
fn moved_on_only_along_one_line_of_history() {
    let w = world(1);
    let dir = &w.clones[0];
    let repo = Repo::discover(dir).unwrap();
    let commit = |msg: &str| {
        write(dir, "a.txt", msg);
        git(dir, &["commit", "-q", "-am", msg]);
        git(dir, &["rev-parse", "HEAD"])
    };
    let main = git(dir, &["rev-parse", "HEAD"]);
    git(dir, &["checkout", "-q", "-b", "feature"]);
    let f1 = commit("f1");
    let f2 = commit("f2");
    // main (and origin/main) still contain main's commit; feature's own
    // earlier commit is contained by nothing else.
    assert!(!moved_on_both(&repo, &main, &f2).unwrap());
    assert!(moved_on_both(&repo, &f1, &f2).unwrap());
    assert!(!moved_on_both(&repo, &f2, &f2).unwrap(), "the same commit");
    assert!(!moved_on_both(&repo, &f2, &f1).unwrap(), "backwards");
    // The branch's own remote-tracking branch, behind it: the same line.
    git(dir, &["push", "-q", "origin", "feature"]);
    let f3 = commit("f3");
    assert!(moved_on_both(&repo, &f2, &f3).unwrap());
    assert!(moved_on_both(&repo, &f1, &f3).unwrap());
    // Another branch or a tag containing it: still needed.
    git(dir, &["branch", "other", &f1]);
    assert!(!moved_on_both(&repo, &f1, &f3).unwrap());
    assert!(moved_on_both(&repo, &f2, &f3).unwrap());
    git(dir, &["tag", "v1", &f2]);
    assert!(!moved_on_both(&repo, &f2, &f3).unwrap());
    // A sibling branch's commit: not an ancestor.
    git(dir, &["checkout", "-q", "-b", "sibling", &main]);
    let s1 = commit("s1");
    assert!(!moved_on_both(&repo, &f3, &s1).unwrap());
    // Detached: every ref counts, a namesake included.
    git(dir, &["checkout", "-q", "--detach", "feature"]);
    let d = commit("detached");
    assert!(
        !moved_on_both(&repo, &f3, &d).unwrap(),
        "feature contains f3"
    );
    // Rebased away: a commit still in the object database but on no ref
    // (its remote namesake aside) can be checked out by no name.
    git(dir, &["checkout", "-q", "feature"]);
    git(dir, &["push", "-q", "origin", "feature"]);
    let f4 = commit("f4");
    git(dir, &["reset", "-q", "--hard", &f3]);
    let f4b = commit("f4 again");
    assert!(moved_on_both(&repo, &f4, &f4b).unwrap(), "f4 is on no ref");
    git(dir, &["push", "-q", "--force", "origin", "feature"]);
    assert!(moved_on_both(&repo, &f4, &f4b).unwrap());
    git(dir, &["branch", "keeps-f4", &f4]);
    assert!(
        !moved_on_both(&repo, &f4, &f4b).unwrap(),
        "a branch holds f4 again"
    );
    // A commit this clone does not have: nothing is concluded from it
    // (another pull request's merge commit, which a pull request's
    // checkout never fetches, is not a commit rebased away). Not a commit
    // id: nothing either.
    assert!(!moved_on_both(&repo, &"0".repeat(40), &d).unwrap());
    assert!(!moved_on_both(&repo, "HEAD", &d).unwrap());
    let base = w.remote.parent().unwrap();
    let shallow_dir = base.join("shallow");
    git(
        base,
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            "--branch",
            "feature",
            &format!("file://{}", w.remote),
            shallow_dir.as_str(),
        ],
    );
    let shallow = Repo::discover(&shallow_dir).unwrap();
    assert!(shallow.is_shallow().unwrap());
    assert!(!repo.is_shallow().unwrap());
    let head = git(&shallow_dir, &["rev-parse", "HEAD"]);
    assert!(
        !shallow.moved_on(&f3, &head).unwrap(),
        "f3 is beyond the cutoff"
    );
    assert!(!shallow.moved_on(&"0".repeat(40), &head).unwrap());
}

#[test]
fn discover_bare_worktree_and_inside_git_dir() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let root = base.join("main");
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.name", "t"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    write(&root, "a.txt", "alpha\n");
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "init"]);

    assert!(matches!(
        Repo::discover(&root.join(".git")),
        Err(GitError::NotARepo { .. })
    ));

    let wt = base.join("linked-wt");
    git(&root, &["worktree", "add", "-q", "-b", "wt", wt.as_str()]);
    let wt_repo = Repo::discover(&wt).unwrap();
    assert_eq!(
        wt_repo.root().canonicalize_utf8().unwrap(),
        wt.canonicalize_utf8().unwrap()
    );
    assert_eq!(
        wt_repo.linked_worktree_common_dir().unwrap(),
        root.join(".git").canonicalize_utf8().unwrap()
    );
    assert_eq!(
        wt_repo.common_git_dir().unwrap(),
        root.join(".git").canonicalize_utf8().unwrap()
    );
    assert!(wt_repo.work_tree().is_some());

    let bare = base.join("bare.git");
    git(
        &base,
        &["clone", "-q", "--bare", root.as_str(), bare.as_str()],
    );
    let bare_repo = Repo::discover(&bare).unwrap();
    assert_eq!(bare_repo.work_tree(), None);
    assert_eq!(
        bare_repo.git_dir().unwrap(),
        bare.canonicalize_utf8().unwrap()
    );
    assert_eq!(
        bare_repo.head_commit().unwrap(),
        git(&root, &["rev-parse", "HEAD"])
    );
}

#[test]
fn submodules_and_code_partial_clone_show_file_fallback() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let root = base.join("main");
    let sub = base.join("sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&sub).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.name", "t"]);
    git(&root, &["config", "user.email", "t@example.com"]);
    write(&root, "a.txt", "alpha\n");
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "init"]);

    git(&sub, &["init", "-q", "-b", "main"]);
    git(&sub, &["config", "user.name", "t"]);
    git(&sub, &["config", "user.email", "t@example.com"]);
    write(&sub, "s.txt", "sub-content\n");
    git(&sub, &["add", "."]);
    git(&sub, &["commit", "-q", "-m", "sub"]);

    git(
        &root,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            sub.as_str(),
            "deps/sub",
        ],
    );
    git(&root, &["commit", "-q", "-m", "add submodule"]);

    let repo = Repo::discover(&root).unwrap();
    let subs = repo.submodules().unwrap();
    assert_eq!(subs, vec![repo.root().join("deps/sub")]);
    let sub_repo = Repo::discover(&repo.root().join("deps/sub")).unwrap();
    assert_eq!(sub_repo.root(), repo.root().join("deps/sub"));
    assert_eq!(sub_repo.linked_worktree_common_dir(), None);
    assert!(matches!(
        repo.show_file("HEAD", "deps/sub"),
        Err(GitError::NotAFile { ref kind, .. }) if kind == "commit"
    ));

    // Code partial clone (`--filter=blob:none`): reading a file from an older
    // commit whose blob was not checked out must still succeed via git fallback.
    let remote = base.join("remote.git");
    git(
        &base,
        &["clone", "-q", "--bare", root.as_str(), remote.as_str()],
    );
    git(&remote, &["config", "uploadpack.allowFilter", "true"]);
    let old_commit = git(&root, &["rev-parse", "HEAD^1"]);
    write(&root, "a.txt", "newer-a\n");
    git(&root, &["commit", "-q", "-am", "update a"]);
    git(&root, &["push", "-q", remote.as_str(), "main"]);

    let partial = base.join("partial");
    git(
        &base,
        &[
            "clone",
            "-q",
            "--filter=blob:none",
            &format!("file://{remote}"),
            partial.as_str(),
        ],
    );
    let partial_repo = Repo::discover(&partial).unwrap();
    assert_eq!(
        partial_repo
            .show_file(&old_commit, "a.txt")
            .unwrap()
            .unwrap(),
        b"alpha\n"
    );
}

#[cfg(unix)]
#[test]
fn top_file_at_ref_tips_rejects_symlink_and_collects_distinct() {
    let (_t, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();
    let mut got = repo.top_file_at_ref_tips("a.txt").unwrap();
    assert_eq!(got, vec![Some(b"alpha\n".to_vec())]);

    git(&root, &["checkout", "-q", "-b", "other"]);
    std::fs::remove_file(root.join("a.txt")).unwrap();
    std::os::unix::fs::symlink("dir/b.txt", root.join("a.txt")).unwrap();
    git(&root, &["add", "a.txt"]);
    git(&root, &["commit", "-q", "-m", "symlink a.txt"]);
    assert!(matches!(
        repo.top_file_at_ref_tips("a.txt"),
        Err(GitError::Meta(ref m)) if m.contains("not a regular file")
    ));
    git(&root, &["checkout", "-q", "main"]);
    git(&root, &["branch", "-D", "other"]);
    got = repo.top_file_at_ref_tips("missing.txt").unwrap();
    assert_eq!(got, vec![None]);
}

#[test]
fn repo_reused_gix_handle_sees_loose_packed_ref_and_head_mutations() {
    let (_t, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();
    let root_oid = git(&root, &["rev-parse", "HEAD"]);

    // Warm the cached ThreadSafeRepository and both repo_id caches.
    assert_eq!(repo.head_commit().unwrap(), root_oid);
    assert_eq!(repo.repo_id().unwrap(), root_oid);
    assert_eq!(
        repo.show_file("HEAD", "a.txt").unwrap().unwrap(),
        b"alpha\n"
    );

    // 1. Loose commit + ref update on the same Repo instance.
    write(&root, "a.txt", "loose-v2\n");
    write(&root, "extra.txt", "extra\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "loose"]);
    let c2 = git(&root, &["rev-parse", "HEAD"]);
    assert_eq!(repo.head_commit().unwrap(), c2);
    assert_eq!(repo.resolve("HEAD").unwrap(), c2);
    assert!(repo.has_object(&c2).unwrap());
    assert_eq!(
        repo.show_file("HEAD", "extra.txt").unwrap().unwrap(),
        b"extra\n"
    );
    assert_eq!(repo.repo_id().unwrap(), root_oid);

    // 2. New commit packed via `git repack -ad` (no loose objects remain) on the same Repo.
    write(&root, "packed.txt", "only-in-pack\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "packed"]);
    let c3 = git(&root, &["rev-parse", "HEAD"]);
    git(&root, &["repack", "-a", "-d", "-q"]);
    assert_eq!(repo.head_commit().unwrap(), c3);
    assert!(repo.has_object(&c3).unwrap());
    assert_eq!(
        repo.show_file(&c3, "packed.txt").unwrap().unwrap(),
        b"only-in-pack\n"
    );
    assert_eq!(repo.repo_id().unwrap(), root_oid);

    // 3. Packed refs + branch/tag updates on the same Repo.
    git(&root, &["branch", "side", &c2]);
    git(&root, &["tag", "-a", "-m", "t", "v-packed", &c3]);
    git(&root, &["pack-refs", "--all"]);
    assert_eq!(repo.resolve("side").unwrap(), c2);
    assert_eq!(repo.resolve("v-packed").unwrap(), c3);
    let trees = repo.live_trees().unwrap();
    assert!(trees.contains(&repo.tree_of(&c2).unwrap()));
    assert!(trees.contains(&repo.tree_of(&c3).unwrap()));

    // 4. Switching HEAD to an orphan branch on the SAME Repo updates repo_id (no stale in-memory hit).
    git(&root, &["checkout", "-q", "--orphan", "orphan-line"]);
    git(&root, &["rm", "-rfq", "."]);
    write(&root, "orphan.txt", "orphan\n");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "orphan root"]);
    let orphan_root = git(&root, &["rev-parse", "HEAD"]);
    assert_ne!(orphan_root, root_oid);
    assert_eq!(repo.repo_id().unwrap(), orphan_root);

    // Merging the two unrelated histories on the SAME Repo returns min(root_oid, orphan_root).
    git(&root, &["checkout", "-q", "main"]);
    git(
        &root,
        &[
            "merge",
            "-q",
            "--allow-unrelated-histories",
            "-m",
            "join",
            "orphan-line",
        ],
    );
    let expected_min = std::cmp::min(root_oid.clone(), orphan_root);
    assert_eq!(repo.repo_id().unwrap(), expected_min);

    // 5. Multi-threaded queries using &Repo and Repo::clone() work cleanly.
    std::thread::scope(|s| {
        let r_ref = &repo;
        let r_clone = repo.clone();
        let h1 = s.spawn(move || (r_ref.repo_id().unwrap(), r_ref.head_commit().unwrap()));
        let h2 = s.spawn(move || (r_clone.repo_id().unwrap(), r_clone.resolve("HEAD").unwrap()));
        let (id1, head1) = h1.join().unwrap();
        let (id2, head2) = h2.join().unwrap();
        assert_eq!(id1, expected_min);
        assert_eq!(id2, expected_min);
        assert_eq!(head1, head2);
    });
}

#[test]
fn repo_id_shallow_bypass_and_worktree_shared_cache() {
    let w = world(1);
    let main_dir = &w.clones[0];
    // Unique commit so ambient XDG cache from earlier tests cannot satisfy the
    // initial miss and skip writing `<common-dir>/vci/repo-id`.
    write(main_dir, "unique-main.txt", main_dir.as_str());
    git(main_dir, &["add", "-A"]);
    git(main_dir, &["commit", "-q", "-m", "unique main commit"]);
    let main_repo = Repo::discover(main_dir).unwrap();
    let expected_root = main_repo.repo_id().unwrap();
    let cache_file = main_repo.common_git_dir().unwrap().join("vci/repo-id");
    assert!(cache_file.exists());

    // Linked worktree shares `<common-dir>/vci/repo-id`.
    let wt_dir = main_dir.parent().unwrap().join("wt-shared-cache");
    git(
        main_dir,
        &["worktree", "add", "-q", "-b", "wt-branch", wt_dir.as_str()],
    );
    let wt_repo = Repo::discover(&wt_dir).unwrap();
    assert_eq!(wt_repo.repo_id().unwrap(), expected_root);
    write(&wt_dir, "wt.txt", wt_dir.as_str());
    git(&wt_dir, &["add", "-A"]);
    git(&wt_dir, &["commit", "-q", "-m", "wt commit"]);
    let wt_head = git(&wt_dir, &["rev-parse", "HEAD"]);
    assert_eq!(wt_repo.repo_id().unwrap(), expected_root);
    let cache_text = std::fs::read_to_string(&cache_file).unwrap();
    assert!(
        cache_text.contains(&wt_head),
        "linked worktree must update shared common_dir cache"
    );

    // Shallow clone must NOT read or write `<common-dir>/vci/repo-id`.
    let base = w.remote.parent().unwrap();
    let shallow_dir = base.join("shallow-repo-id");
    git(
        base,
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            &format!("file://{}", w.remote),
            shallow_dir.as_str(),
        ],
    );
    let shallow_repo = Repo::discover(&shallow_dir).unwrap();
    let shallow_head = git(&shallow_dir, &["rev-parse", "HEAD"]);
    let shallow_cache = shallow_repo.common_git_dir().unwrap().join("vci/repo-id");
    assert!(!shallow_cache.exists());
    // Seed a bogus cache file; shallow repo must ignore it completely.
    std::fs::create_dir_all(shallow_cache.parent().unwrap()).unwrap();
    std::fs::write(
        &shallow_cache,
        format!("v1\n{shallow_head} {}\n", "0".repeat(40)),
    )
    .unwrap();
    assert_eq!(shallow_repo.repo_id().unwrap(), shallow_head);
    std::fs::remove_file(&shallow_cache).unwrap();
    assert_eq!(shallow_repo.repo_id().unwrap(), shallow_head);
    assert!(
        !shallow_cache.exists(),
        "shallow repo must not write repo-id cache"
    );

    // Read-only / blocked `<common-dir>/vci` (regular file instead of directory) still succeeds.
    let (_t2, blocked_root) = init_repo();
    std::fs::write(blocked_root.join(".git/vci"), b"not-a-dir").unwrap();
    let blocked_repo = Repo::discover(&blocked_root).unwrap();
    assert_eq!(
        blocked_repo.repo_id().unwrap(),
        git(&blocked_root, &["rev-parse", "HEAD"])
    );
}

#[test]
fn is_dirty_parity_for_filemode_touch_staged_rename_and_fresh_clone() {
    let (_t, root) = init_repo();
    let repo = Repo::discover(&root).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // Staged rename (`git mv`) is dirty; reverting returns to clean.
    git(&root, &["mv", "a.txt", "renamed.txt"]);
    assert!(repo.is_dirty().unwrap());
    git(&root, &["mv", "renamed.txt", "a.txt"]);
    assert!(!repo.is_dirty().unwrap());

    // `core.filemode = false` ignores worktree chmod while still catching staged changes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let p = root.join("a.txt");
        let orig = std::fs::metadata(&p).unwrap().permissions();
        git(&root, &["config", "core.filemode", "false"]);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            !repo.is_dirty().unwrap(),
            "core.filemode=false ignores worktree +x"
        );
        git(&root, &["config", "core.filemode", "true"]);
        assert!(
            repo.is_dirty().unwrap(),
            "core.filemode=true detects worktree +x"
        );
        std::fs::set_permissions(&p, orig).unwrap();
        assert!(!repo.is_dirty().unwrap());

        // `touch`ing a tracked file must never false-positive.
        let st = std::process::Command::new("touch")
            .arg(p.as_std_path())
            .status()
            .unwrap();
        assert!(st.success());
        assert!(!repo.is_dirty().unwrap(), "touched file is still clean");
    }

    // Fresh clone clean and dirty.
    let tmp = TempDir::new().unwrap();
    let clone_root = utf8(&tmp).join("fresh");
    git(
        &utf8(&tmp),
        &["clone", "-q", root.as_str(), clone_root.as_str()],
    );
    let clone_repo = Repo::discover(&clone_root).unwrap();
    assert!(!clone_repo.is_dirty().unwrap());
    write(&clone_root, "a.txt", "ALPHA\n");
    assert!(clone_repo.is_dirty().unwrap());
    write(&clone_root, "a.txt", "alpha\n");
    assert!(!clone_repo.is_dirty().unwrap());
}

#[test]
fn is_dirty_prunes_ignored_dirs_and_respects_negations_and_tracked_files() {
    let (_t, root) = init_repo();
    write(
        &root,
        ".gitignore",
        "target/\n!target/keep.txt\nout/*\n!out/keep.txt\n",
    );
    git(&root, &["add", ".gitignore"]);
    git(&root, &["commit", "-q", "-m", "add gitignore"]);

    // 1. Deep ignored directory (`target/vci/...`) stays clean and is never
    // descended into (verified on Unix by chmod 000 on an ignored child dir).
    write(&root, "target/vci/debug/incremental/foo.bin", "cache");
    let repo = Repo::discover(&root).unwrap();
    assert!(!repo.is_dirty().unwrap());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let locked_dir = root.join("target/vci");
        let orig = std::fs::metadata(&locked_dir).unwrap().permissions();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let dirty = repo.is_dirty().unwrap();
        std::fs::set_permissions(&locked_dir, orig).unwrap();
        assert!(
            !dirty,
            "is_dirty must prune ignored target/vci without descending into it"
        );
    }

    // 2. Git spec: `!target/keep.txt` cannot re-include a file under an already
    // excluded directory `target/` — must match `git status --porcelain`.
    write(&root, "target/keep.txt", "still-ignored");
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    assert!(!repo.is_dirty().unwrap());

    // 3. Negated rule under a non-excluded parent dir (`out/*` + `!out/keep.txt`):
    // ignored siblings stay clean, while the negated file makes the repo dirty.
    write(&root, "out/ignored.txt", "no");
    write(&root, "out/ignored_sub/deep.txt", "no");
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    assert!(!repo.is_dirty().unwrap());

    write(&root, "out/keep.txt", "yes");
    assert!(!git(&root, &["status", "--porcelain"]).is_empty());
    assert!(repo.is_dirty().unwrap());
    std::fs::remove_file(root.join("out/keep.txt")).unwrap();
    assert!(!repo.is_dirty().unwrap());

    // 4. Force-tracked file inside an ignored directory: clean when unmodified,
    // dirty when modified, while untracked ignored siblings stay pruned.
    write(&root, "target/sub/tracked.txt", "v1\n");
    git(&root, &["add", "-f", "target/sub/tracked.txt"]);
    git(&root, &["commit", "-q", "-m", "force track inside ignored"]);
    write(&root, "target/sub/ignored_sibling/extra.bin", "ignored");
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    assert!(!repo.is_dirty().unwrap());

    write(&root, "target/sub/tracked.txt", "v2\n");
    assert!(!git(&root, &["status", "--porcelain"]).is_empty());
    assert!(repo.is_dirty().unwrap());
}

#[test]
fn repo_in_process_ref_index_and_ignore_helpers_match_stock_git() {
    let tmp = TempDir::new().unwrap();
    let base = utf8(&tmp);
    let root = base.join("repo");
    std::fs::create_dir_all(&root).unwrap();
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["config", "user.name", "t"]);
    git(&root, &["config", "user.email", "t@example.com"]);

    let repo = Repo::discover(&root).unwrap();

    // Unborn branch: current_branch matches `git symbolic-ref -q HEAD`.
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(repo.resolve_ref("origin/HEAD").unwrap(), None);
    assert_eq!(repo.resolve_ref("origin/main").unwrap(), None);
    assert_eq!(repo.resolve_ref("refs/heads/does-not-exist").unwrap(), None);

    write(
        &root,
        ".gitignore",
        "*.log\ntarget/\nbuild/\nout/*\n!out/keep.txt\n",
    );
    write(&root, "sub/.gitignore", "local.tmp\n");
    write(&root, ".git/info/exclude", "secret.env\n");
    write(&root, "src/lib.rs", "pub fn a() {}\n");
    write(&root, "src/with space.txt", "hi\n");
    write(&root, "sub/code.rs", "pub fn b() {}\n");
    write(&root, "target/force_tracked.txt", "tracked\n");
    git(
        &root,
        &["add", ".gitignore", "sub/.gitignore", "src", "sub/code.rs"],
    );
    git(&root, &["add", "-f", "target/force_tracked.txt"]);
    git(&root, &["commit", "-q", "-m", "init"]);

    let head = git(&root, &["rev-parse", "HEAD"]);
    assert_eq!(
        repo.current_branch().unwrap().as_deref(),
        Some("refs/heads/main")
    );
    assert_eq!(
        repo.resolve_ref("HEAD").unwrap().as_deref(),
        Some(head.as_str())
    );
    assert_eq!(
        repo.resolve_ref("refs/heads/main").unwrap().as_deref(),
        Some(head.as_str())
    );
    // Annotated tag peels to commit OID.
    git(&root, &["tag", "-a", "v1", "-m", "tag v1"]);
    assert_eq!(
        repo.resolve_ref("v1").unwrap().as_deref(),
        Some(head.as_str())
    );

    // Dangling symref resolves to Ok(None).
    git(
        &root,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    assert_eq!(repo.resolve_ref("origin/HEAD").unwrap(), None);

    // Tracked files match `git ls-files -z` verbatim.
    let expected_tracked: Vec<String> = {
        let out = std::process::Command::new("git")
            .current_dir(&root)
            .args(["ls-files", "-z"])
            .output()
            .unwrap();
        assert!(out.status.success());
        out.stdout
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8(s.to_vec()).unwrap())
            .collect()
    };
    assert_eq!(repo.tracked_files().unwrap(), expected_tracked);

    // Create ignored and non-ignored worktree files and verify exact parity
    // with `git check-ignore --stdin` (without `--no-index`).
    write(&root, "app.log", "log");
    write(&root, "secret.env", "k=v");
    write(&root, "target/debug/bin", "elf");
    write(&root, "build/obj.o", "obj");
    write(&root, "out/drop.txt", "drop");
    write(&root, "out/keep.txt", "keep");
    write(&root, "sub/local.tmp", "tmp");
    write(&root, "sub/other.txt", "ok");

    let probe_paths = [
        "app.log",
        "secret.env",
        "target",
        "target/",
        "target/debug/bin",
        "target/force_tracked.txt",
        "build",
        "build/",
        "build/obj.o",
        "out/drop.txt",
        "out/keep.txt",
        "sub/local.tmp",
        "sub/other.txt",
        "src/lib.rs",
        "nonexistent.log",
        "nonexistent.rs",
    ];
    let git_ignored: Vec<String> = {
        use std::io::Write as _;
        let mut child = std::process::Command::new("git")
            .current_dir(&root)
            .args(["check-ignore", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for p in probe_paths {
            writeln!(stdin, "{p}").unwrap();
        }
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(repo.check_ignore(&probe_paths).unwrap(), git_ignored);
    assert!(repo.check_ignore(&[]).unwrap().is_empty());

    // Detached HEAD returns Ok(None).
    git(&root, &["checkout", "-q", "--detach", "HEAD"]);
    let detached_repo = Repo::discover(&root).unwrap();
    assert_eq!(detached_repo.current_branch().unwrap(), None);
}
