//! Repository discovery and queries.

use camino::{Utf8Path, Utf8PathBuf};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::GitError;
use crate::cmd::{Git, command_error};
use crate::gix_read;
use crate::validate;

static NEXT_REPO_CACHE_ID: AtomicU64 = AtomicU64::new(1);

/// Unique identity for a `Repo` instance's thread-local `gix` and SQLite cache
/// slots; evicts them when the last clone of the `Repo` is dropped.
#[derive(Debug)]
struct GixCacheToken {
    id: u64,
    root: Utf8PathBuf,
}

impl GixCacheToken {
    fn new(root: &Utf8Path) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_REPO_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            root: root.to_owned(),
        })
    }
}

impl Drop for GixCacheToken {
    fn drop(&mut self) {
        let (clear_thread, clear_global) = gix_read::evict_isolated_repo(self.id, &self.root);
        if clear_thread {
            crate::meta::clear_thread_sqlite_caches_for_root(&self.root);
        }
        if clear_global {
            crate::meta::clear_global_sqlite_caches_for_root(&self.root);
        }
    }
}

/// Set on the git commands that look up commits (a base ref, an earlier
/// attestation's commit): a commit missing here is unknown, as in a shallow
/// clone, rather than downloaded with its whole history from a promisor
/// remote (a partial clone of the code; the promisor remote vci's metadata
/// fetches configure fails such a fetch at once anyway, see [`crate::meta`]).
/// Versions of git older than this variable (2024) ignore it. Reading file
/// contents is left alone: a partial clone of the code needs those fetched.
const NO_LAZY_FETCH: &str = "GIT_NO_LAZY_FETCH";

/// An object `git cat-file --batch` printed: its type and contents.
type BatchObject = (String, Vec<u8>);

/// A git repository, identified by its root directory (the work tree root, or
/// the git directory for a bare repository).
///
/// A plan asks for HEAD's tree and the base commit's tree several times
/// after the last probe. Those reads do not change while this `Repo` is
/// used, so each is asked of git once. A caller that moves HEAD opens the
/// repository again.
#[derive(Debug)]
pub struct Repo {
    root: Utf8PathBuf,
    /// The git directory, asked of git once ([`Repo::git_dir`]: storing an
    /// attestation asked about eight times, a `git rev-parse` each, most of
    /// the 20 ms each unit took to store on vex's runners).
    git_dir: std::sync::OnceLock<Utf8PathBuf>,
    /// The common git directory of a linked worktree, `None` elsewhere,
    /// asked of git once ([`Repo::common_git_dir`]).
    linked_common: std::sync::OnceLock<Option<Utf8PathBuf>>,
    /// Whether the repository is bare, known when discovery learned it.
    bare: std::sync::OnceLock<bool>,
    /// HEAD's tree, asked of git once ([`Repo::head_tree`]).
    head_tree: std::sync::OnceLock<String>,
    /// Trees of commits already resolved ([`Repo::tree_of`]).
    commit_trees: std::sync::Mutex<BTreeMap<String, String>>,
    /// Cache key for the thread-local isolated `gix::ThreadSafeRepository`
    /// reused across queries on this `Repo` (and its clones).
    gix_cache: Arc<GixCacheToken>,
    /// Most recent `(head_oid, root_oid)` pair for [`Repo::repo_id`], checked
    /// against live `HEAD` so mutations to `HEAD` on the same `Repo` stay
    /// accurate while repeated queries at the same `HEAD` avoid disk I/O.
    repo_id_cache: std::sync::Mutex<Option<(gix::ObjectId, gix::ObjectId)>>,
    /// Set once [`crate::meta::AttestStore`] has checked for a legacy
    /// per-worktree `git-meta.sqlite` on this `Repo` handle.
    worktree_store_checked: std::sync::OnceLock<()>,
}

impl Clone for Repo {
    fn clone(&self) -> Self {
        let trees = self
            .commit_trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let repo_id_cache = *self.repo_id_cache.lock().unwrap_or_else(|e| e.into_inner());
        Repo {
            root: self.root.clone(),
            git_dir: self.git_dir.clone(),
            linked_common: self.linked_common.clone(),
            bare: self.bare.clone(),
            head_tree: self.head_tree.clone(),
            commit_trees: std::sync::Mutex::new(trees),
            gix_cache: Arc::clone(&self.gix_cache),
            repo_id_cache: std::sync::Mutex::new(repo_id_cache),
            worktree_store_checked: self.worktree_store_checked.clone(),
        }
    }
}

/// How many of `oids` the object database at `root` holds, asked without
/// fetching any (`git rev-list --missing=allow-any`, any git version).
pub(crate) fn present_count(root: &Utf8Path, oids: &[String]) -> usize {
    let mut input = Vec::new();
    for o in oids.iter().filter(|o| is_oid(o)) {
        input.extend_from_slice(o.as_bytes());
        input.push(b'\n');
    }
    if input.is_empty() {
        return 0;
    }
    Git::at(root)
        .args([
            "rev-list",
            "--objects",
            "--no-walk",
            "--missing=allow-any",
            "--ignore-missing",
            "--stdin",
        ])
        .env(NO_LAZY_FETCH, "1")
        .run_with_stdin(&input)
        .map(|out| String::from_utf8_lossy(&out).lines().count())
        .unwrap_or(0)
}

impl PartialEq for Repo {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root
    }
}

impl Eq for Repo {}

impl Repo {
    /// Find the repository containing `start` (a directory or a file).
    pub fn discover(start: &Utf8Path) -> Result<Self, GitError> {
        // Most callers pass a directory (worktree root, subdir, or bare repo).
        // Try in-process directory discovery first so the happy path avoids a
        // redundant `statx(start)` for `start.is_file()`, falling back to
        // `start.parent()` when `start` is a regular file (or symlink to one).
        if let Some(repo) = Self::discover_in_process(start) {
            return Ok(repo);
        }
        let dir = if gix_read::file_exists_live_fast(start.as_std_path()) {
            let parent = start.parent().unwrap_or(start);
            if parent != start
                && let Some(repo) = Self::discover_in_process(parent)
            {
                return Ok(repo);
            }
            parent
        } else {
            start
        };
        let not_repo = |detail: String| GitError::NotARepo {
            path: start.to_string(),
            detail,
        };
        if let Some(repo) = Self::discover_via_git(dir) {
            return Ok(repo);
        }
        let (describe, out) = Git::at(dir)
            .args(["rev-parse", "--is-bare-repository"])
            .output_described()?;
        if !out.status.success() {
            return Err(not_repo(command_error(&describe, &out).to_string()));
        }
        let bare = String::from_utf8_lossy(&out.stdout).trim() == "true";
        let which = if bare {
            "--absolute-git-dir"
        } else {
            "--show-toplevel"
        };
        let root = Git::at(dir)
            .args(["rev-parse", which])
            .run_str()
            .map_err(|e| not_repo(e.to_string()))?;
        if root.is_empty() {
            return Err(not_repo("git reported no top-level directory".into()));
        }
        let root = Utf8PathBuf::from(root);
        let gix_cache = GixCacheToken::new(&root);
        Ok(Repo {
            root,
            git_dir: std::sync::OnceLock::new(),
            linked_common: std::sync::OnceLock::new(),
            bare: std::sync::OnceLock::from(bare),
            head_tree: std::sync::OnceLock::new(),
            commit_trees: std::sync::Mutex::new(BTreeMap::new()),
            gix_cache,
            repo_id_cache: std::sync::Mutex::new(None),
            worktree_store_checked: std::sync::OnceLock::new(),
        })
    }

    /// Discovery in-process via `gix` (directory-only: returns `None` on
    /// regular files so [`Repo::discover`] can step to `start.parent()`).
    fn discover_in_process(dir: &Utf8Path) -> Option<Self> {
        let _s = vci_core::span!(debug, "vci.git.discover");
        let found = gix_read::discover(dir)?;
        let token = GixCacheToken::new(&found.root);
        let common_dir = found.linked_common.as_deref().unwrap_or(&found.git_dir);
        gix_read::cache_isolated_repo(
            token.id,
            &found.root,
            &found.git_dir,
            common_dir,
            found.bare,
            found.gix_repo,
            found.has_full_config,
            found.pack_stamp,
        );
        let repo = Repo {
            root: found.root,
            git_dir: std::sync::OnceLock::new(),
            linked_common: std::sync::OnceLock::from(found.linked_common),
            bare: std::sync::OnceLock::from(found.bare),
            head_tree: std::sync::OnceLock::new(),
            commit_trees: std::sync::Mutex::new(BTreeMap::new()),
            gix_cache: token,
            repo_id_cache: std::sync::Mutex::new(None),
            worktree_store_checked: std::sync::OnceLock::new(),
        };
        let _ = repo.git_dir.set(found.git_dir);
        Some(repo)
    }

    /// Single-invocation `git rev-parse` discovery fallback (for SHA-256,
    /// reftable, or scrubbed `GIT_*` environments): `None` sends the caller to
    /// the step-by-step discovery, which also words the errors (not a
    /// repository, git older than `--path-format`, a work tree that is not
    /// there).
    fn discover_via_git(dir: &Utf8Path) -> Option<Self> {
        let _s = vci_core::span!(debug, "vci.git.discover");
        let out = Git::at(dir)
            .args([
                "rev-parse",
                "--is-bare-repository",
                "--absolute-git-dir",
                "--path-format=absolute",
                "--git-dir",
                "--git-common-dir",
                "--show-toplevel",
            ])
            .output()
            .ok()?;
        let text = String::from_utf8(out.stdout).ok()?;
        let mut lines = text.lines().map(str::trim);
        let bare = match lines.next()? {
            "true" => true,
            "false" => false,
            _ => return None,
        };
        let (abs_dir, git_dir, common) = (lines.next()?, lines.next()?, lines.next()?);
        if abs_dir.is_empty() || git_dir.is_empty() || common.is_empty() {
            return None;
        }
        let root = if bare {
            abs_dir
        } else {
            // A failed `--show-toplevel` (inside a git directory) prints
            // nothing and exits non-zero.
            if !out.status.success() {
                return None;
            }
            lines.next().filter(|l| !l.is_empty())?
        };
        let canon = |p: &str| {
            Utf8Path::new(p)
                .canonicalize_utf8()
                .unwrap_or_else(|_| Utf8PathBuf::from(p))
        };
        let linked = if git_dir == common {
            None
        } else {
            let gd = canon(git_dir);
            let cd = canon(common);
            (gd != cd).then_some(cd)
        };
        let root = Utf8PathBuf::from(root);
        let gix_cache = GixCacheToken::new(&root);
        let repo = Repo {
            root,
            git_dir: std::sync::OnceLock::new(),
            linked_common: std::sync::OnceLock::from(linked),
            bare: std::sync::OnceLock::from(bare),
            head_tree: std::sync::OnceLock::new(),
            commit_trees: std::sync::Mutex::new(BTreeMap::new()),
            gix_cache,
            repo_id_cache: std::sync::Mutex::new(None),
            worktree_store_checked: std::sync::OnceLock::new(),
        };
        let _ = repo.git_dir.set(Utf8PathBuf::from(abs_dir));
        Some(repo)
    }

    pub(crate) fn worktree_store_checked(&self) -> &std::sync::OnceLock<()> {
        &self.worktree_store_checked
    }

    /// Derive a thread-local `gix::Repository` from the cached
    /// `ThreadSafeRepository`, bypassing `gix` when scrubbed `GIT_*` env vars
    /// are set.
    pub(crate) fn gix_repo(&self) -> Option<gix::Repository> {
        gix_read::get_or_open_isolated(self.gix_cache.id, self.root.as_std_path())
    }

    /// The repository root.
    pub fn root(&self) -> &Utf8Path {
        &self.root
    }

    pub(crate) fn git(&self) -> Git {
        Git::at(&self.root)
    }

    /// The repository's git directory (for a linked worktree, its own).
    pub fn git_dir(&self) -> Result<Utf8PathBuf, GitError> {
        self.git_dir_ref().map(Utf8Path::to_owned)
    }

    pub(crate) fn git_dir_ref(&self) -> Result<&Utf8Path, GitError> {
        if let Some(d) = self.git_dir.get() {
            return Ok(d.as_path());
        }
        if let Some((gd, _)) = gix_read::lookup_known_git_dirs_for_root(self.root.as_std_path()) {
            return Ok(self.git_dir.get_or_init(|| gd).as_path());
        }
        if let Some((gd, _)) = self.gix_repo().and_then(|r| gix_read::git_dirs_in_repo(&r)) {
            let gd = gix_read::canonicalize_fast_utf8(&gd).unwrap_or(gd);
            return Ok(self.git_dir.get_or_init(|| gd).as_path());
        }
        let dir = self
            .git()
            .args(["rev-parse", "--absolute-git-dir"])
            .run_str()?;
        Ok(self
            .git_dir
            .get_or_init(|| Utf8PathBuf::from(dir))
            .as_path())
    }

    /// The git directory every worktree of the repository shares: for a
    /// linked worktree (`git worktree add`) the common git directory (the
    /// main checkout's `.git`, or the bare repository), elsewhere
    /// [`Repo::git_dir`], spelled as that returns it. vci's git-meta store
    /// lives here (2.7.33: one per repository, not one per worktree).
    pub fn common_git_dir(&self) -> Result<Utf8PathBuf, GitError> {
        self.common_git_dir_ref().map(Utf8Path::to_owned)
    }

    pub(crate) fn common_git_dir_ref(&self) -> Result<&Utf8Path, GitError> {
        match self.linked_common_ref() {
            Some(common) => Ok(common),
            None => self.git_dir_ref(),
        }
    }

    /// [`Repo::linked_worktree_common_dir`], asked of git once, borrowed.
    pub(crate) fn linked_common_ref(&self) -> Option<&Utf8Path> {
        self.linked_common
            .get_or_init(|| self.resolve_linked_worktree_common_dir())
            .as_deref()
    }

    /// [`Repo::linked_worktree_common_dir`], asked of git once.
    pub(crate) fn linked_common(&self) -> Option<Utf8PathBuf> {
        self.linked_common_ref().map(Utf8Path::to_owned)
    }

    /// For a linked worktree (`git worktree add`), the repository's common
    /// git directory, whose `config` every worktree shares; `None` in the
    /// main worktree (or when git cannot say).
    pub fn linked_worktree_common_dir(&self) -> Option<Utf8PathBuf> {
        self.linked_common()
    }

    fn resolve_linked_worktree_common_dir(&self) -> Option<Utf8PathBuf> {
        if let Some((gd, cd)) = gix_read::lookup_known_git_dirs_for_root(self.root.as_std_path()) {
            return (gd != cd).then_some(cd);
        }
        let canon = |p: &str| {
            let up = Utf8Path::new(p);
            gix_read::canonicalize_fast_utf8(up).unwrap_or_else(|| up.to_owned())
        };
        if let Some((git_dir, common)) =
            self.gix_repo().and_then(|r| gix_read::git_dirs_in_repo(&r))
        {
            if git_dir == common {
                return None;
            }
            let gd = canon(git_dir.as_str());
            let cd = canon(common.as_str());
            return (gd != cd).then_some(cd);
        }
        let out = self
            .git()
            .args([
                "rev-parse",
                "--path-format=absolute",
                "--git-dir",
                "--git-common-dir",
            ])
            .run_str()
            .ok()?;
        let mut lines = out.lines();
        let (git_dir, common) = (lines.next()?.trim(), lines.next()?.trim());
        if git_dir.is_empty() || common.is_empty() || git_dir == common {
            return None;
        }
        let gd = canon(git_dir);
        let cd = canon(common);
        (gd != cd).then_some(cd)
    }

    /// The work tree root, or `None` for a bare repository.
    pub fn work_tree(&self) -> Option<Utf8PathBuf> {
        if let Some(bare) = self.bare.get() {
            return (!bare).then(|| self.root.clone());
        }
        if let Some(bare) = self.gix_repo().map(|r| r.is_bare()) {
            let _ = self.bare.set(bare);
            return (!bare).then(|| self.root.clone());
        }
        let out = self
            .git()
            .args(["rev-parse", "--is-bare-repository"])
            .run_str()
            .ok()?;
        (out.trim() != "true").then(|| self.root.clone())
    }

    /// Stable repository identity: the lexicographically smallest root commit
    /// reachable from HEAD.
    pub fn repo_id(&self) -> Result<String, GitError> {
        let _s = vci_core::span!(debug, "vci.git.repo_id");
        let _scope = gix_read::repo_scope(&self.root);
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(res) = gix_read::repo_id_from_paths_cached(
                git_dir.as_std_path(),
                common_dir.as_std_path(),
                &self.repo_id_cache,
            ) {
                return res.map_err(|()| GitError::NoCommits);
            }
        }
        if let Some(res) = self
            .gix_repo()
            .and_then(|r| gix_read::repo_id_in_repo_cached(&r, &self.repo_id_cache))
        {
            return res.map_err(|()| GitError::NoCommits);
        }
        // Fail with NoCommits rather than a raw git error on an unborn HEAD.
        self.head_commit()?;
        let out = self
            .git()
            .args(["rev-list", "--max-parents=0", "HEAD"])
            .run_str()?;
        let mut roots: Vec<&str> = out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        roots.sort_unstable();
        roots
            .first()
            .map(|s| (*s).to_owned())
            .ok_or_else(|| GitError::Parse("rev-list reported no root commits".into()))
    }

    /// The tree HEAD's commit points at.
    pub fn head_tree(&self) -> Result<String, GitError> {
        if let Some(tree) = self.head_tree.get() {
            return Ok(tree.clone());
        }
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(tree) =
                gix_read::head_tree_cached_direct(git_dir.as_std_path(), common_dir.as_std_path())
            {
                let _ = self.head_tree.set(tree.clone());
                return Ok(tree);
            }
        }
        if let Some(tree) = self
            .gix_repo()
            .and_then(|r| gix_read::head_tree_in_repo(&r))
        {
            let _ = self.head_tree.set(tree.clone());
            return Ok(tree);
        }
        let out = self
            .git()
            .args(["rev-parse", "--verify", "--quiet", "HEAD^{tree}"])
            .run()?;
        let tree = parse_oid(&out)?;
        let _ = self.head_tree.set(tree.clone());
        Ok(tree)
    }

    /// The tree of commit `rev`.
    pub fn tree_of(&self, rev: &str) -> Result<String, GitError> {
        // A full commit id names one tree. Other revisions are resolved
        // every time: the name can move.
        let cacheable = rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit());
        if cacheable {
            let trees = self.commit_trees.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tree) = trees.get(rev) {
                return Ok(tree.clone());
            }
        }
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(tree) =
                gix_read::commit_tree_direct(git_dir.as_std_path(), common_dir.as_std_path(), rev)
            {
                if cacheable {
                    self.commit_trees
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(rev.to_owned(), tree.clone());
                }
                return Ok(tree);
            }
        }
        if let Some(tree) = self
            .gix_repo()
            .and_then(|r| gix_read::resolve_tree_in_repo(&r, rev))
        {
            if cacheable {
                self.commit_trees
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(rev.to_owned(), tree.clone());
            }
            return Ok(tree);
        }
        let out = self
            .git()
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{rev}^{{tree}}"))
            .run()?;
        let tree = parse_oid(&out)?;
        if cacheable {
            self.commit_trees
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(rev.to_owned(), tree.clone());
        }
        Ok(tree)
    }

    /// The trees at the tips of every branch, remote-tracking branch and
    /// tag: the trees that can be checked out by name now. The current
    /// branch's namesakes on the remotes (`origin/<branch>` behind it) do
    /// not count, as for [`Self::moved_on`]: the same line of work, not yet
    /// pushed; nor does a remote's `HEAD`.
    pub fn live_trees(&self) -> Result<BTreeSet<String>, GitError> {
        let _scope = gix_read::repo_scope(&self.root);
        let namesakes = self.branch_namesakes()?;
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(trees) = gix_read::live_trees_direct(
                git_dir.as_std_path(),
                common_dir.as_std_path(),
                &namesakes,
            ) {
                return Ok(trees);
            }
        }
        if let Some(trees) = self
            .gix_repo()
            .and_then(|r| gix_read::live_trees_in_repo(&r, &namesakes))
        {
            return Ok(trees);
        }
        let out = self
            .git()
            .args([
                "for-each-ref",
                "--format=%(refname)%09%(tree)%09%(*tree)",
                "refs/heads",
                "refs/remotes",
                "refs/tags",
            ])
            .env(NO_LAZY_FETCH, "1")
            .run_str()?;
        let mut trees = BTreeSet::new();
        for line in out.lines() {
            let mut parts = line.split('\t');
            let Some(name) = parts.next() else { continue };
            if name.ends_with("/HEAD") || namesakes.iter().any(|n| n == name) {
                continue;
            }
            for t in parts.map(str::trim).filter(|t| is_oid(t)) {
                trees.insert(t.to_owned());
            }
        }
        Ok(trees)
    }

    /// The distinct contents of the file `name` at the top of the tree of
    /// every branch, remote-tracking branch and tag tip (`None` once when
    /// some tip has no such file), read without fetching anything: an
    /// error when one is here as something other than a regular file or
    /// its contents are not here (a partial clone), so that a caller that
    /// needs every tip's file can tell it does not have them all.
    pub fn top_file_at_ref_tips(&self, name: &str) -> Result<Vec<Option<Vec<u8>>>, GitError> {
        let _scope = gix_read::repo_scope(&self.root);
        if let Some(res) = self
            .gix_repo()
            .and_then(|r| gix_read::top_file_at_ref_tips_in_repo(&r, name))
        {
            return res.map_err(GitError::Meta);
        }
        let out = self
            .git()
            .args([
                "for-each-ref",
                "--format=%(tree)%09%(*tree)",
                "refs/heads",
                "refs/remotes",
                "refs/tags",
            ])
            .env(NO_LAZY_FETCH, "1")
            .run_str()?;
        let trees: BTreeSet<&str> = out
            .lines()
            .flat_map(|l| l.split('\t'))
            .map(str::trim)
            .filter(|t| is_oid(t))
            .collect();
        if trees.is_empty() {
            return Ok(Vec::new());
        }
        let batch = |oids: &mut dyn Iterator<Item = &str>| -> Result<Vec<u8>, GitError> {
            let mut input = Vec::new();
            for o in oids {
                input.extend_from_slice(o.as_bytes());
                input.push(b'\n');
            }
            self.git()
                .args(["cat-file", "--batch"])
                .env(NO_LAZY_FETCH, "1")
                .run_with_stdin(&input)
        };
        // `<oid> <type> <size>\n<contents>\n` or `<oid> missing\n`, in order.
        let objects = |out: &[u8]| -> Result<Vec<Option<BatchObject>>, GitError> {
            let mut objs = Vec::new();
            let mut rest = out;
            while !rest.is_empty() {
                let Some(nl) = rest.iter().position(|b| *b == b'\n') else {
                    break;
                };
                let header = String::from_utf8_lossy(&rest[..nl]).into_owned();
                rest = &rest[nl + 1..];
                let parts: Vec<&str> = header.split(' ').collect();
                match parts.as_slice() {
                    [_, "missing"] => objs.push(None),
                    [_, kind, size] => {
                        let size: usize = size.parse().map_err(|_| {
                            GitError::Meta(format!("git cat-file --batch: {header}"))
                        })?;
                        if rest.len() < size {
                            return Err(GitError::Meta("git cat-file --batch: short".into()));
                        }
                        objs.push(Some(((*kind).to_owned(), rest[..size].to_vec())));
                        rest = rest.get(size + 1..).unwrap_or(&[]);
                    }
                    _ => return Err(GitError::Meta(format!("git cat-file --batch: {header}"))),
                }
            }
            Ok(objs)
        };
        let listed: Vec<&str> = trees.iter().copied().collect();
        let read = objects(&batch(&mut listed.iter().copied())?)?;
        if read.len() != listed.len() {
            return Err(GitError::Meta("git cat-file --batch: wrong count".into()));
        }
        let mut blobs: BTreeSet<String> = BTreeSet::new();
        let mut without = false;
        for (tree, obj) in listed.iter().zip(read) {
            let Some((kind, body)) = obj.filter(|(k, _)| k == "tree") else {
                return Err(GitError::Meta(format!("tree {tree} is not here")));
            };
            debug_assert_eq!(kind, "tree");
            let raw = tree.len() / 2;
            let mut found = None;
            let mut rest = &body[..];
            while !rest.is_empty() {
                let Some(sp) = rest.iter().position(|b| *b == b' ') else {
                    break;
                };
                let Some(nul) = rest.iter().position(|b| *b == 0) else {
                    break;
                };
                if nul < sp || rest.len() < nul + 1 + raw {
                    break;
                }
                let (mode, entry) = (&rest[..sp], &rest[sp + 1..nul]);
                let oid: String = rest[nul + 1..nul + 1 + raw]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                rest = &rest[nul + 1 + raw..];
                if entry == name.as_bytes() {
                    found = Some((mode.to_vec(), oid));
                    break;
                }
            }
            match found {
                None => without = true,
                Some((mode, oid)) if mode == b"100644" || mode == b"100755" => {
                    blobs.insert(oid);
                }
                Some(_) => {
                    return Err(GitError::Meta(format!(
                        "{name} at tree {tree} is not a regular file"
                    )));
                }
            }
        }
        let mut contents: Vec<Option<Vec<u8>>> = Vec::new();
        if without {
            contents.push(None);
        }
        if !blobs.is_empty() {
            let listed: Vec<&str> = blobs.iter().map(String::as_str).collect();
            let read = objects(&batch(&mut listed.iter().copied())?)?;
            if read.len() != listed.len() {
                return Err(GitError::Meta("git cat-file --batch: wrong count".into()));
            }
            for (oid, obj) in listed.iter().zip(read) {
                match obj {
                    Some((kind, body)) if kind == "blob" => contents.push(Some(body)),
                    _ => return Err(GitError::Meta(format!("{name} ({oid}) is not here"))),
                }
            }
        }
        Ok(contents)
    }

    /// `refs/remotes/<remote>/<branch>` for every remote, when HEAD is on a
    /// branch: the branch's own line on the remotes.
    fn branch_namesakes(&self) -> Result<Vec<String>, GitError> {
        if let Some(namesakes) = gix_read::branch_namesakes(&self.root) {
            return Ok(namesakes);
        }
        let (_, out) = self
            .git()
            .args(["symbolic-ref", "--quiet", "--short", "HEAD"])
            .output_described()?;
        let branch = out
            .status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .filter(|b| !b.is_empty());
        let Some(b) = branch else {
            return Ok(Vec::new());
        };
        let remotes = self.git().args(["remote"]).run_str()?;
        Ok(remotes
            .lines()
            .map(|r| format!("refs/remotes/{}/{b}", r.trim()))
            .collect())
    }

    /// The commit HEAD points at.
    pub fn head_commit(&self) -> Result<String, GitError> {
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(res) =
                gix_read::head_commit_cached_direct(git_dir.as_std_path(), common_dir.as_std_path())
            {
                return res.map_err(|()| GitError::NoCommits);
            }
        }
        if let Some(res) = self
            .gix_repo()
            .and_then(|r| gix_read::head_commit_in_repo(&r))
        {
            return res.map_err(|()| GitError::NoCommits);
        }
        let (describe, out) = self
            .git()
            .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
            .output_described()?;
        if out.status.success() {
            return parse_oid(&out.stdout);
        }
        if out.status.code() == Some(1) {
            return Err(GitError::NoCommits);
        }
        Err(command_error(&describe, &out))
    }

    /// True if the work tree or index differs from HEAD, or there are
    /// untracked (non-ignored) files. Does not write the index.
    pub fn is_dirty(&self) -> Result<bool, GitError> {
        let _scope = gix_read::repo_scope(&self.root);
        if let (Ok(git_dir), Ok(common_dir)) = (self.git_dir_ref(), self.common_git_dir_ref())
            && let Some((dirty, resolved_head_tree)) = gix_read::is_dirty_direct_with_head_tree(
                &self.root,
                git_dir.as_std_path(),
                common_dir.as_std_path(),
                self.head_tree.get().map(String::as_str),
                Some(&self.repo_id_cache),
            )
        {
            if let Some(ht) = resolved_head_tree {
                let _ = self.head_tree.set(ht);
            }
            return Ok(dirty);
        }
        if let Some(dirty) = gix_read::is_dirty(&self.root) {
            return Ok(dirty);
        }
        let out = self
            .git()
            .args([
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=normal",
                "--ignore-submodules=none",
            ])
            .run()?;
        Ok(!out.is_empty())
    }

    /// Resolve a revision to a full commit id (tags are peeled). A commit
    /// this clone does not have is unknown, never fetched (see
    /// [`NO_LAZY_FETCH`]).
    pub fn resolve(&self, rev: &str) -> Result<String, GitError> {
        validate::rev(rev)?;
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(res) = gix_read::resolve_commit_direct(
                git_dir.as_std_path(),
                common_dir.as_std_path(),
                rev,
            ) {
                return res.map_err(|()| GitError::UnknownRevision(rev.to_owned()));
            }
        }
        if let Some(res) = self
            .gix_repo()
            .and_then(|r| gix_read::resolve_commit_in_repo(&r, rev))
        {
            return res.map_err(|()| GitError::UnknownRevision(rev.to_owned()));
        }
        let (describe, out) = self
            .git()
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{rev}^{{commit}}"))
            .env(NO_LAZY_FETCH, "1")
            .output_described()?;
        if out.status.success() {
            return parse_oid(&out.stdout);
        }
        if out.status.code() == Some(1) {
            return Err(GitError::UnknownRevision(rev.to_owned()));
        }
        Err(command_error(&describe, &out))
    }

    /// Resolve a reference or revision to a full commit id, returning
    /// `Ok(None)` when the reference does not exist (without lazy-fetching).
    pub fn resolve_ref(&self, refname: &str) -> Result<Option<String>, GitError> {
        match self.resolve(refname) {
            Ok(oid) => Ok(Some(oid)),
            Err(GitError::UnknownRevision(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The full symbolic reference `HEAD` points to (e.g. `"refs/heads/main"`),
    /// or `Ok(None)` when `HEAD` is detached (equivalent to
    /// `git symbolic-ref -q HEAD`).
    pub fn current_branch(&self) -> Result<Option<String>, GitError> {
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common_dir = linked.as_deref().unwrap_or(git_dir);
            if let Some(res) =
                gix_read::head_symbolic_ref_direct(git_dir.as_std_path(), common_dir.as_std_path())
            {
                return Ok(res);
            }
        }
        if let Some(res) = self
            .gix_repo()
            .and_then(|r| gix_read::head_symbolic_ref_in_repo(&r))
        {
            return Ok(res);
        }
        let (describe, out) = self
            .git()
            .args(["symbolic-ref", "-q", "HEAD"])
            .output_described()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            return Ok((!s.is_empty()).then_some(s));
        }
        if out.status.code() == Some(1) && out.stdout.is_empty() && out.stderr.is_empty() {
            return Ok(None);
        }
        Err(command_error(&describe, &out))
    }

    /// Tracked repository-relative UTF-8 file paths in the index (equivalent to
    /// deduplicated `git ls-files -z`).
    pub fn tracked_files(&self) -> Result<Vec<String>, GitError> {
        if let Some(files) = self
            .gix_repo()
            .and_then(|r| gix_read::tracked_files_in_repo(&r))
        {
            return Ok(files);
        }
        let raw = self.git().args(["ls-files", "-z"]).run()?;
        let mut out = Vec::new();
        let mut prev: Option<&[u8]> = None;
        for entry in raw.split(|&b| b == 0) {
            if entry.is_empty() || prev == Some(entry) {
                continue;
            }
            out.push(String::from_utf8_lossy(entry).into_owned());
            prev = Some(entry);
        }
        Ok(out)
    }

    /// Return the subset of `paths` ignored by git (matching
    /// `git check-ignore --stdin`, without `--no-index`, in input order).
    pub fn check_ignore(&self, paths: &[&str]) -> Result<Vec<String>, GitError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(ignored) = gix_read::check_ignore(&self.root, paths) {
            return Ok(ignored);
        }
        let mut stdin = Vec::new();
        for p in paths {
            stdin.extend_from_slice(p.as_bytes());
            stdin.push(b'\n');
        }
        let (describe, out) = self
            .git()
            .args(["check-ignore", "--stdin"])
            .output_described_with_stdin(&stdin)?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return Ok(text
                .lines()
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect());
        }
        if out.status.code() == Some(1) && out.stdout.is_empty() {
            return Ok(Vec::new());
        }
        Err(command_error(&describe, &out))
    }

    /// The best common ancestor of two revisions.
    pub fn merge_base(&self, a: &str, b: &str) -> Result<String, GitError> {
        let _scope = gix_read::repo_scope(&self.root);
        let ca = self.resolve(a)?;
        let cb = self.resolve(b)?;
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common = linked.as_deref().unwrap_or(git_dir);
            if let Some(res) =
                gix_read::merge_base_direct(git_dir.as_std_path(), common.as_std_path(), &ca, &cb)
            {
                return res.ok_or_else(|| GitError::NoMergeBase(a.to_owned(), b.to_owned()));
            }
        }
        if let Some(res) = self
            .gix_repo()
            .and_then(|r| gix_read::merge_base_in_repo(&r, &ca, &cb))
        {
            return res.ok_or_else(|| GitError::NoMergeBase(a.to_owned(), b.to_owned()));
        }
        let (describe, out) = self
            .git()
            .args(["merge-base", &ca, &cb])
            .env(NO_LAZY_FETCH, "1")
            .output_described()?;
        if out.status.success() {
            return parse_oid(&out.stdout);
        }
        if out.status.code() == Some(1) && out.stdout.is_empty() {
            return Err(GitError::NoMergeBase(a.to_owned(), b.to_owned()));
        }
        Err(command_error(&describe, &out))
    }

    /// Whether the object database holds `oid`, asked without fetching it:
    /// `git cat-file -e` (and `merge-base`) of a commit the clone lacks asks
    /// the promisor remote for it, and git before 2.44 ignores
    /// `GIT_NO_LAZY_FETCH` (vex's runners, 2.43: 12.7 s each, two per
    /// earlier pull request commit supersession asked about). `git rev-list
    /// --missing=print` never fetches on any version.
    pub fn has_object(&self, oid: &str) -> Result<bool, GitError> {
        if !is_oid(oid) {
            return Ok(false);
        }
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common = linked.as_deref().unwrap_or(git_dir);
            if let Some(present) = gix_read::has_commit_object_direct(common.as_std_path(), oid) {
                return Ok(present);
            }
        }
        if let Some(present) = self
            .gix_repo()
            .and_then(|r| gix_read::has_commit_object_in_repo(&r, oid))
        {
            return Ok(present);
        }
        let out = self
            .git()
            .args(["rev-list", "--no-walk", "--missing=print", oid])
            .env(NO_LAZY_FETCH, "1")
            .output_described()?
            .1;
        Ok(out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .lines()
                .any(|l| l.trim() == oid))
    }

    /// Write a commit-graph of every commit the refs reach when the
    /// repository has none (a fresh CI checkout): `git for-each-ref
    /// --contains` and `git merge-base` then read commits from it instead
    /// of parsing each one (on vex's history, 0.35 s a question instead of
    /// 0.04 s). What `git maintenance` or `git gc` keeps anyway; a failure
    /// (a shallow clone, an old git) only leaves the questions slower.
    /// Returns whether one was written.
    pub fn ensure_commit_graph(&self) -> bool {
        let info = match self
            .gix_repo()
            .and_then(|r| gix_read::objects_info_dir_in_repo(&r))
        {
            Some(d) => d,
            None => {
                let Ok(info) = self
                    .git()
                    .args([
                        "rev-parse",
                        "--path-format=absolute",
                        "--git-path",
                        "objects/info",
                    ])
                    .run_str()
                else {
                    return false;
                };
                Utf8PathBuf::from(info)
            }
        };
        if gix_read::file_stamp_scoped_for_meta(info.join("commit-graph").as_std_path()).is_some()
            || gix_read::file_stamp_scoped_for_meta(
                info.join("commit-graphs/commit-graph-chain").as_std_path(),
            )
            .is_some()
        {
            return false;
        }
        self.git()
            .args(["commit-graph", "write", "--reachable", "--no-progress"])
            .env(NO_LAZY_FETCH, "1")
            .output_described()
            .is_ok_and(|(_, out)| out.status.success())
    }

    /// The commits only `new`'s line of history holds: reachable from
    /// `new` and from no branch, remote-tracking branch or tag that does
    /// not contain `new` (the current branch's namesakes on the remotes
    /// and remote `HEAD`s aside, as in [`Repo::moved_on`]). An ancestor
    /// `old` of `new` was moved on from exactly when it is among them, so
    /// one walk of the refs answers [`Repo::moved_on`] for every such
    /// `old` (2.3.5: vex has thousands of remote branches, and asking
    /// about each earlier commit walked them all every time).
    pub fn only_on(&self, new: &str) -> Result<std::collections::BTreeSet<String>, GitError> {
        if !is_oid(new) {
            return Err(GitError::Invalid {
                what: "commit",
                value: new.to_owned(),
                reason: "not an object id",
            });
        }
        let _scope = gix_read::repo_scope(&self.root);
        let namesakes = self.branch_namesakes()?;
        if let Some(commits) = self
            .gix_repo()
            .and_then(|r| gix_read::only_on_in_repo(&r, new, &namesakes))
        {
            return Ok(commits);
        }
        let refs = self
            .git()
            .args(["for-each-ref", "--format=%(refname)", "--no-contains", new])
            .args(["refs/heads", "refs/remotes", "refs/tags"])
            .env(NO_LAZY_FETCH, "1")
            .run_str()?;
        let mut input = format!("{new}\n--not\n");
        for r in refs
            .lines()
            .filter(|r| !r.is_empty() && !namesakes.iter().any(|n| n == r) && !r.ends_with("/HEAD"))
        {
            input.push_str(r);
            input.push('\n');
        }
        let out = self
            .git()
            .args(["rev-list", "--stdin"])
            .env(NO_LAZY_FETCH, "1")
            .run_with_stdin(input.as_bytes())?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| is_oid(l))
            .collect())
    }

    /// [`Repo::moved_on`], given [`Repo::only_on`] of `new`: an `old` among
    /// them was moved on from; another ancestor of `new` was not; anything
    /// else is asked as `moved_on` asks.
    pub fn moved_on_given(
        &self,
        old: &str,
        new: &str,
        only: &std::collections::BTreeSet<String>,
    ) -> Result<bool, GitError> {
        if !is_oid(old) || !is_oid(new) || old == new {
            return Ok(false);
        }
        if only.contains(old) {
            return Ok(true);
        }
        if !self.has_object(old)? {
            return Ok(false);
        }
        if let Some(is_anc) = self
            .gix_repo()
            .and_then(|r| gix_read::is_ancestor_in_repo_hex(&r, old, new))
        {
            if is_anc {
                return Ok(false);
            }
            return self.moved_on(old, new);
        }
        let (_, out) = self
            .git()
            .args(["merge-base", "--is-ancestor", old, new])
            .env(NO_LAZY_FETCH, "1")
            .output_described()?;
        if out.status.code() == Some(0) {
            return Ok(false);
        }
        self.moved_on(old, new)
    }

    /// Whether a line of history has moved on from `old` to `new`, so that
    /// nothing else still needs `old`: no branch, remote-tracking branch or
    /// tag contains `old` without containing `new`, except the current
    /// branch's namesakes on the remotes (`origin/<branch>` behind a local
    /// `<branch>` is the same line of work, not yet pushed), and either
    /// `old` is an ancestor of `new` or no ref at all contains `old` (a
    /// commit rebased or amended away: nothing can check its files out by
    /// name). Any other ref containing `old` (`main` under a feature branch,
    /// a sibling branch, a release tag) may be checked out with `old`'s
    /// files, and so may `old` itself when `new` is behind it (a bisect).
    /// An `old` this clone does not have at all is `false`, shallow or not
    /// (since 2.9.1): nothing is concluded from a commit that is not here.
    /// A CI checkout of one pull request never holds another pull request's
    /// merge commit (`refs/pull/<n>/merge` is not fetched), so taking a
    /// missing commit for one rebased away let every pull request job
    /// delete the other pull requests' attestations of the files it ran
    /// (vex, 6 Nov 2026: 133,397 of 138,019 records the shared pull request
    /// key published in a day). What is left behind, `vci prune` removes.
    pub fn moved_on(&self, old: &str, new: &str) -> Result<bool, GitError> {
        if !is_oid(old) || !is_oid(new) || old == new {
            return Ok(false);
        }
        let _scope = gix_read::repo_scope(&self.root);
        if !self.has_object(old)? {
            return Ok(false);
        }
        let namesakes = self.branch_namesakes()?;
        if let Some(gix) = self.gix_repo()
            && let Some(is_anc) = gix_read::is_ancestor_in_repo_hex(&gix, old, new)
            && let Some(moved) = gix_read::moved_on_refs_in_repo(&gix, old, new, is_anc, &namesakes)
        {
            return Ok(moved);
        }
        let counts = |r: &str| namesakes.iter().any(|n| n == r) || r.ends_with("/HEAD");
        // The ancestry test first (cheap): when `new` descends from `old`,
        // the refs holding `old` but not `new` decide alone (were none of
        // them holding `old` at all, none holds it without `new` either),
        // so one walk of every ref's history instead of two (vex has
        // thousands of remote branches: 2.3.2).
        let (_, out) = self
            .git()
            .args(["merge-base", "--is-ancestor", old, new])
            .env(NO_LAZY_FETCH, "1")
            .output_described()?;
        if out.status.code() != Some(0) {
            let holders = self
                .git()
                .args(["for-each-ref", "--format=%(refname)", "--contains", old])
                .args(["refs/heads", "refs/remotes", "refs/tags"])
                .env(NO_LAZY_FETCH, "1")
                .run_str()?;
            // On no ref (namesakes aside): rebased or amended away.
            return Ok(holders.lines().all(counts));
        }
        let others = self
            .git()
            .args(["for-each-ref", "--format=%(refname)", "--contains", old])
            .args(["--no-contains", new])
            .args(["refs/heads", "refs/remotes", "refs/tags"])
            .env(NO_LAZY_FETCH, "1")
            .run_str()?;
        Ok(others.lines().all(counts))
    }

    /// `git rev-parse --is-shallow-repository`.
    pub fn is_shallow(&self) -> Result<bool, GitError> {
        if let Some(git_dir) = self.git_dir.get()
            && let Some(linked) = self.linked_common.get()
        {
            let common = linked.as_deref().unwrap_or(git_dir);
            if !gix_read::has_shallow_file_cached(common.as_std_path()) {
                return Ok(false);
            }
        }
        if let Some(shallow) = self.gix_repo().map(|r| r.is_shallow()) {
            return Ok(shallow);
        }
        Ok(self
            .git()
            .args(["rev-parse", "--is-shallow-repository"])
            .run_str()?
            .trim()
            == "true")
    }

    /// Contents of `path` at `rev` (like `git show <rev>:<path>`).
    ///
    /// `Ok(None)` if the path does not exist at that revision. A symlink
    /// yields its target. A directory or submodule is an error, as is an
    /// unknown revision.
    pub fn show_file(&self, rev: &str, path: &str) -> Result<Option<Vec<u8>>, GitError> {
        self.show_files(rev, &[path])?
            .into_iter()
            .next()
            .expect("one path")
    }

    /// Contents of each `path` at `rev`, in the same order.
    ///
    /// Same per-path result as [`Self::show_file`]: `Ok(None)` if the path
    /// does not exist, a symlink yields its target, a directory or submodule
    /// is an error. One resolve, one `ls-tree`, and one `cat-file --batch`
    /// for the blobs that are present.
    #[allow(clippy::type_complexity)]
    pub fn show_files(
        &self,
        rev: &str,
        paths: &[&str],
    ) -> Result<Vec<Result<Option<Vec<u8>>, GitError>>, GitError> {
        for path in paths {
            validate::repo_path(path)?;
        }
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        validate::rev(rev)?;
        let _scope = gix_read::repo_scope(&self.root);
        if let Some(res) = self
            .git_dir
            .get()
            .zip(self.linked_common.get())
            .and_then(|(gd, linked)| {
                let cd = linked.as_deref().unwrap_or(gd);
                gix_read::show_files_direct(gd.as_std_path(), cd.as_std_path(), rev, paths)
            })
            .or_else(|| {
                self.gix_repo()
                    .and_then(|r| gix_read::show_files_in_repo(&r, rev, paths))
            })
        {
            let slots = res.map_err(|()| GitError::UnknownRevision(rev.to_owned()))?;
            return Ok(paths
                .iter()
                .zip(slots)
                .map(|(path, slot)| match slot {
                    Ok(v) => Ok(v),
                    Err(kind) => Err(GitError::NotAFile {
                        rev: rev.to_owned(),
                        path: (*path).to_owned(),
                        kind: kind.to_owned(),
                    }),
                })
                .collect());
        }
        let commit = self.resolve(rev)?;
        let mut listing_cmd =
            self.git()
                .args(["ls-tree", "-t", "-z", "--full-tree", &commit, "--"]);
        for path in paths {
            listing_cmd = listing_cmd.arg(*path);
        }
        let listing = listing_cmd.run()?;
        let mut found: BTreeMap<Vec<u8>, (String, String, String)> = BTreeMap::new();
        for record in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let entry = TreeEntry::parse(record)?;
            found.insert(entry.path.to_vec(), (entry.mode, entry.kind, entry.oid));
        }
        let mut oids: Vec<String> = Vec::new();
        let mut wanted: BTreeSet<String> = BTreeSet::new();
        let mut slots: Vec<Result<Option<String>, GitError>> = Vec::with_capacity(paths.len());
        for path in paths {
            match found.get(path.as_bytes()) {
                None => slots.push(Ok(None)),
                Some((mode, kind, oid))
                    if matches!(
                        (mode.as_str(), kind.as_str()),
                        ("100644" | "100755" | "120000", "blob")
                    ) =>
                {
                    if wanted.insert(oid.clone()) {
                        oids.push(oid.clone());
                    }
                    slots.push(Ok(Some(oid.clone())));
                }
                Some((_, kind, _)) => slots.push(Err(GitError::NotAFile {
                    rev: rev.to_owned(),
                    path: (*path).to_owned(),
                    kind: kind.clone(),
                })),
            }
        }
        let mut blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        if !oids.is_empty() {
            let mut input = Vec::new();
            for oid in &oids {
                input.extend_from_slice(oid.as_bytes());
                input.push(b'\n');
            }
            let out = self
                .git()
                .args(["cat-file", "--batch"])
                .run_with_stdin(&input)?;
            let mut rest = out.as_slice();
            for oid in &oids {
                let Some(nl) = rest.iter().position(|b| *b == b'\n') else {
                    return Err(GitError::Meta("git cat-file --batch: short".into()));
                };
                let header = String::from_utf8_lossy(&rest[..nl]).into_owned();
                rest = &rest[nl + 1..];
                let parts: Vec<&str> = header.split(' ').collect();
                match parts.as_slice() {
                    [_, "missing"] => {
                        return Err(GitError::Meta(format!(
                            "git cat-file --batch: {oid} is missing"
                        )));
                    }
                    [_, "blob", size] => {
                        let size: usize = size.parse().map_err(|_| {
                            GitError::Meta(format!("git cat-file --batch: {header}"))
                        })?;
                        if rest.len() < size + 1 {
                            return Err(GitError::Meta("git cat-file --batch: short".into()));
                        }
                        blobs.insert(oid.clone(), rest[..size].to_vec());
                        rest = &rest[size + 1..];
                    }
                    _ => return Err(GitError::Meta(format!("git cat-file --batch: {header}"))),
                }
            }
        }
        Ok(slots
            .into_iter()
            .map(|slot| match slot {
                Ok(None) => Ok(None),
                Ok(Some(oid)) => match blobs.get(&oid) {
                    Some(bytes) => Ok(Some(bytes.clone())),
                    None => Err(GitError::Meta(format!(
                        "git cat-file --batch: {oid} is missing"
                    ))),
                },
                Err(e) => Err(e),
            })
            .collect())
    }

    /// The submodules checked out in the work tree, recursively: paths the
    /// index records as gitlinks (mode 160000) whose directory holds a `.git`
    /// entry, as absolute paths, sorted. A submodule's own submodules come
    /// from its index; one whose index cannot be read is left out.
    pub fn submodules(&self) -> Result<Vec<Utf8PathBuf>, GitError> {
        let mut out = Vec::new();
        let mut todo = vec![self.root.clone()];
        while let Some(root) = todo.pop() {
            let gitlinks = if root == self.root {
                self.git_dir
                    .get()
                    .and_then(|gd| gix_read::index_gitlinks_direct(gd.as_std_path()))
                    .or_else(|| {
                        self.gix_repo()
                            .and_then(|r| gix_read::index_gitlinks_in_repo(&r))
                    })
            } else {
                gix_read::index_gitlinks(&root)
            };
            if let Some(gitlinks) = gitlinks {
                for path in gitlinks {
                    let dir = root.join(path);
                    if gix_read::file_stamp_scoped_for_meta(dir.join(".git").as_std_path())
                        .is_some()
                    {
                        todo.push(dir.clone());
                        out.push(dir);
                    }
                }
                continue;
            }
            let listing = match Git::at(&root).args(["ls-files", "--stage", "-z"]).run() {
                Ok(l) => l,
                Err(e) if root == self.root => return Err(e),
                Err(_) => continue,
            };
            for record in listing.split(|b| *b == 0) {
                let Some(rest) = record.strip_prefix(b"160000 ") else {
                    continue;
                };
                let Some(tab) = rest.iter().position(|b| *b == b'\t') else {
                    continue;
                };
                let Ok(path) = std::str::from_utf8(&rest[tab + 1..]) else {
                    continue;
                };
                let dir = root.join(path);
                if gix_read::file_stamp_scoped_for_meta(dir.join(".git").as_std_path()).is_some() {
                    todo.push(dir.clone());
                    out.push(dir);
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

/// One record of `git ls-tree -z` output.
pub(crate) struct TreeEntry<'a> {
    pub mode: String,
    pub kind: String,
    pub oid: String,
    pub path: &'a [u8],
}

impl<'a> TreeEntry<'a> {
    pub fn parse(record: &'a [u8]) -> Result<Self, GitError> {
        let bad = || {
            GitError::Parse(format!(
                "ls-tree record {:?}",
                String::from_utf8_lossy(record)
            ))
        };
        let tab = record.iter().position(|b| *b == b'\t').ok_or_else(bad)?;
        let head = std::str::from_utf8(&record[..tab]).map_err(|_| bad())?;
        let mut parts = head.split(' ');
        let (Some(mode), Some(kind), Some(oid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad());
        };
        if !is_oid(oid) {
            return Err(bad());
        }
        Ok(TreeEntry {
            mode: mode.to_owned(),
            kind: kind.to_owned(),
            oid: oid.to_owned(),
            path: &record[tab + 1..],
        })
    }
}

pub(crate) fn is_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub(crate) fn parse_oid(stdout: &[u8]) -> Result<String, GitError> {
    let s = std::str::from_utf8(stdout)
        .map_err(|_| GitError::NonUtf8)?
        .trim();
    if is_oid(s) {
        Ok(s.to_owned())
    } else {
        Err(GitError::Parse(format!("expected an object id, got {s:?}")))
    }
}
