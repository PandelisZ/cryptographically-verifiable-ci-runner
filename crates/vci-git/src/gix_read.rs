//! In-process read-only Git inspection backed by `gix`.
//!
//! Every entry point returns `Option<...>` so any unsupported repository
//! format (SHA-256, reftable, custom environment overrides, unreadable config,
//! or missing objects) falls back cleanly to the `git` CLI.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use camino::{Utf8Path, Utf8PathBuf};
use gix::bstr::ByteSlice as _;
use gix::objs::{Find as _, FindHeader as _, Kind};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Environment variables scrubbed by `cmd::Git`. If any is set in this
/// process, fall back to `git` so repository location cannot diverge.
const SCRUBBED_GIT_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_QUARANTINE_PATH",
];

/// Parsed commit metadata read directly from the object database.
#[derive(Debug, Clone)]
pub(crate) struct CommitInfo {
    pub tree: String,
    pub parents: Vec<String>,
    pub message: String,
    pub committer_time: i64,
}

/// Reusable in-process blob reader for `meta::Reader` (`Send` via `OdbHandleArc`).
pub(crate) struct BlobReader {
    odb: gix::OdbHandleArc,
    buf: Vec<u8>,
}

impl BlobReader {
    pub(crate) fn open(root: &Utf8Path) -> Option<Self> {
        let repo = open_isolated(root.as_std_path())?;
        let mut odb = repo.objects.into_arc().ok()?;
        odb.refresh_never();
        Some(Self {
            odb,
            buf: Vec::new(),
        })
    }

    /// Read a blob by hex OID without ever triggering a lazy fetch.
    ///
    /// Returns `Some(Ok(bytes))` if present as a blob, `Some(Err(msg))` if
    /// present as a non-blob or definitely absent, or `None` on ODB error.
    pub(crate) fn blob(&mut self, oid_hex: &str) -> Option<Result<Vec<u8>, String>> {
        let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
        self.buf.clear();
        match self.odb.try_find(&id, &mut self.buf) {
            Ok(Some(data)) if data.kind == Kind::Blob => Some(Ok(data.data.to_vec())),
            Ok(Some(data)) => Some(Err(format!("{oid_hex} is a {} (expected blob)", data.kind))),
            Ok(None) => Some(Err(format!(
                "blob {oid_hex} is missing from the object database"
            ))),
            Err(_) => None,
        }
    }
}

pub(crate) fn has_scrubbed_git_env() -> bool {
    SCRUBBED_GIT_ENV
        .iter()
        .any(|k| std::env::var_os(k).is_some())
}

fn open_isolated(root: &Path) -> Option<gix::Repository> {
    if has_scrubbed_git_env() {
        return None;
    }
    let repo = gix::open_opts(root, gix::open::Options::isolated()).ok()?;
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    Some(repo)
}

fn open_with_config(root: &Path) -> Option<gix::Repository> {
    if has_scrubbed_git_env() || std::env::var_os("GIT_CONFIG_PARAMETERS").is_some() {
        return None;
    }
    let opts = gix::open::Options::default().strict_config(true);
    let repo = gix::open_opts(root, opts).ok()?;
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    Some(repo)
}

fn normalize_abs_utf8(path: &Path) -> Option<Utf8PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let norm = gix::path::normalize(abs.into(), std::env::current_dir().ok()?.as_path())?;
    Utf8PathBuf::from_path_buf(norm.into_owned()).ok()
}

/// Resolve `(git_dir, common_dir)` for `root`, handling linked worktrees and
/// `commondir`.
pub(crate) fn git_dirs(root: &Utf8Path) -> Option<(Utf8PathBuf, Utf8PathBuf)> {
    let repo = open_isolated(root.as_std_path())?;
    let git_dir = normalize_abs_utf8(repo.git_dir())?;
    let common_dir = normalize_abs_utf8(repo.common_dir())?;
    Some((git_dir, common_dir))
}

/// Absolute path to `objects/pack` for `root` (respecting worktrees and
/// `commondir`).
pub(crate) fn pack_dir(root: &Utf8Path) -> Option<Utf8PathBuf> {
    let repo = open_isolated(root.as_std_path())?;
    normalize_abs_utf8(&repo.objects.store_ref().path().join("pack"))
}

/// `git config --get <key>` using full Git config precedence (system, XDG,
/// global, repo local, worktree, `include`/`includeIf`, `GIT_CONFIG_*`).
///
/// Returns `Some(Some(val))` if present, `Some(None)` if definitely unset, or
/// `None` if `gix` could not read the config safely (caller falls back to
/// `git config`).
pub(crate) fn config_get(root: &Utf8Path, key: &str) -> Option<Option<String>> {
    // Reject malformed keys so `git config` surfaces its exact error.
    let (section, rest) = key.split_once('.')?;
    if section.is_empty()
        || !section
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let var = rest.rsplit_once('.').map_or(rest, |(_, v)| v);
    if var.is_empty()
        || !var.as_bytes()[0].is_ascii_alphabetic()
        || !var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    match snap.string(key) {
        Some(v) => Some(Some(String::from_utf8_lossy(v.as_ref()).trim().to_owned())),
        None => Some(None),
    }
}

/// Equivalent of `git config -z --get-regexp '^remote\..*\.(url|meta|metaside)$'`.
pub(crate) fn remotes_config(root: &Utf8Path) -> Option<Vec<(String, String, bool, bool)>> {
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    let plumbing = snap.plumbing();
    let mut map: BTreeMap<String, (String, bool, bool)> = BTreeMap::new();
    let Some(sections) = plumbing.sections_by_name("remote") else {
        return Some(Vec::new());
    };
    let is_truthy = |v: &str| matches!(v.trim(), "true" | "yes" | "on" | "1" | "");
    for section in sections {
        let Some(sub) = section.header().subsection_name() else {
            continue;
        };
        let name = String::from_utf8_lossy(sub.as_ref()).into_owned();
        if let Some(v) = section.body().values("url").last() {
            map.entry(name.clone()).or_default().0 =
                String::from_utf8_lossy(v.as_ref()).into_owned();
        }
        if let Some(v) = section.body().values("meta").last() {
            let val = String::from_utf8_lossy(v.as_ref());
            map.entry(name.clone()).or_default().1 = is_truthy(&val);
        }
        if let Some(v) = section.body().values("metaside").last() {
            let val = String::from_utf8_lossy(v.as_ref());
            map.entry(name.clone()).or_default().2 = is_truthy(&val);
        }
    }
    Some(map.into_iter().map(|(n, (u, m, s))| (n, u, m, s)).collect())
}

/// Whether `extensions.objectformat` is SHA-1 (returns `Some("sha1")` when
/// confirmed, `None` for SHA-256 or unreadable repo so `git` handles it).
pub(crate) fn sha1_object_format(root: &Utf8Path) -> Option<&'static str> {
    let _repo = open_isolated(root.as_std_path())?;
    Some("sha1")
}

/// Check if any `url.<base>.insteadOf` rule in config matches `url`.
pub(crate) fn has_url_instead_of(root: &Utf8Path, url: &str) -> Option<bool> {
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    let plumbing = snap.plumbing();
    let Some(sections) = plumbing.sections_by_name("url") else {
        return Some(false);
    };
    for section in sections {
        for v in section.body().values("insteadof") {
            let prefix = String::from_utf8_lossy(v.as_ref());
            if !prefix.is_empty() && url.starts_with(prefix.as_ref()) {
                return Some(true);
            }
        }
    }
    Some(false)
}

/// Apply git's longest-prefix `url.<base>.insteadOf` rewrite to `url` if any
/// matches; returns the rewritten URL (or the original URL unchanged).
pub(crate) fn rewrite_url_instead_of(root: &Utf8Path, url: &str) -> Option<String> {
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    let plumbing = snap.plumbing();
    let Some(sections) = plumbing.sections_by_name("url") else {
        return Some(url.to_owned());
    };
    let mut best: Option<(usize, String)> = None;
    for section in sections {
        let Some(sub) = section.header().subsection_name() else {
            continue;
        };
        let base = String::from_utf8_lossy(sub.as_ref());
        for v in section.body().values("insteadof") {
            let prefix = String::from_utf8_lossy(v.as_ref());
            if !prefix.is_empty() && url.starts_with(prefix.as_ref()) {
                let len = prefix.len();
                if best.as_ref().is_none_or(|(b, _)| len > *b) {
                    best = Some((len, format!("{base}{}", &url[len..])));
                }
            }
        }
    }
    Some(best.map_or_else(|| url.to_owned(), |(_, u)| u))
}

/// Whether `http.*` config specifies custom proxy, CA, SSL verify disable, or
/// extra headers that our lightweight `h2` client does not implement.
pub(crate) fn has_custom_http_config(root: &Utf8Path) -> Option<bool> {
    let repo = open_with_config(root.as_std_path())?;
    let snap = repo.config_snapshot();
    let plumbing = snap.plumbing();
    let Some(sections) = plumbing.sections_by_name("http") else {
        return Some(false);
    };
    for section in sections {
        for key in ["proxy", "extraheader", "sslcainfo", "sslcapath"] {
            if section
                .body()
                .values(key)
                .iter()
                .any(|v| !String::from_utf8_lossy(v.as_ref()).trim().is_empty())
            {
                return Some(true);
            }
        }
        if let Some(v) = section.body().values("sslverify").last()
            && matches!(
                String::from_utf8_lossy(v.as_ref())
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "false" | "no" | "off" | "0"
            )
        {
            return Some(true);
        }
    }
    Some(false)
}

/// Follow a `gix::Reference` (resolving symbolic refs without peeling tags) to
/// its target `ObjectId`. Returns `Ok(None)` for dangling symrefs.
fn resolve_ref_target<'a>(
    repo: &'a gix::Repository,
    mut r: gix::Reference<'a>,
) -> Result<Option<gix::ObjectId>, ()> {
    for _ in 0..16 {
        match r.target() {
            gix::refs::TargetRef::Object(id) => return Ok(Some(id.to_owned())),
            gix::refs::TargetRef::Symbolic(sym) => {
                let next_name = sym.as_bstr().to_str().map_err(|_| ())?.to_owned();
                match repo.try_find_reference(&next_name) {
                    Ok(Some(next)) => r = next,
                    Ok(None) => return Ok(None),
                    Err(_) => return Err(()),
                }
            }
        }
    }
    Err(())
}

/// Peel `id` (following annotated tags if any) to a commit OID verified to
/// exist in `odb` (with `refresh_never`).
fn peel_to_commit_in_odb(
    odb: &gix::OdbHandle,
    mut id: gix::ObjectId,
    buf: &mut Vec<u8>,
) -> Option<Option<gix::ObjectId>> {
    for _ in 0..16 {
        let hdr = match odb.try_header(&id) {
            Ok(Some(h)) => h,
            Ok(None) => return Some(None),
            Err(_) => return None,
        };
        match hdr.kind {
            Kind::Commit => return Some(Some(id)),
            Kind::Tag => {
                buf.clear();
                let data = match odb.try_find(&id, buf) {
                    Ok(Some(d)) => d,
                    Ok(None) => return Some(None),
                    Err(_) => return None,
                };
                let tag = gix::objs::TagRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                id = tag.target();
            }
            Kind::Tree | Kind::Blob => return Some(None),
        }
    }
    Some(None)
}

/// Equivalent of `git rev-parse --verify --quiet <refname>^{commit}`.
pub(crate) fn read_ref_commit(root: &Utf8Path, refname: &str) -> Option<Option<String>> {
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let r = match repo.try_find_reference(refname) {
        Ok(Some(r)) => r,
        Ok(None) => return Some(None),
        Err(_) => return None,
    };
    let Some(target) = resolve_ref_target(&repo, r).ok()? else {
        return Some(None);
    };
    let mut buf = Vec::new();
    match peel_to_commit_in_odb(&odb, target, &mut buf)? {
        Some(commit_id) => Some(Some(commit_id.to_hex().to_string())),
        None => Some(None),
    }
}

/// Inspect `refnames` in one pass and return `(refname, named_oid)` for every
/// ref that exists and points to an OID that is missing or not peelable to a
/// commit (matching `AttestStore::drop_unreadable_refs`).
pub(crate) fn unreadable_refs(root: &Utf8Path, refnames: &[&str]) -> Option<Vec<(String, String)>> {
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut buf = Vec::new();
    let mut bad = Vec::new();
    for &refname in refnames {
        let r = match repo.try_find_reference(refname) {
            Ok(Some(r)) => r,
            Ok(None) => continue,
            Err(_) => return None,
        };
        let Some(target) = resolve_ref_target(&repo, r).ok()? else {
            continue;
        };
        if peel_to_commit_in_odb(&odb, target, &mut buf)?.is_none() {
            bad.push((refname.to_owned(), target.to_hex().to_string()));
        }
    }
    Some(bad)
}

/// Equivalent of `git for-each-ref --format=%(objectname) %(refname) <prefix>`.
///
/// Matches git's prefix boundary rule: `<prefix>` without trailing `/` matches
/// `<prefix>` itself or `<prefix>/...`; with trailing `/` matches `<prefix>...`.
pub(crate) fn refs_under(root: &Utf8Path, prefix: &str) -> Option<BTreeMap<String, String>> {
    let repo = open_isolated(root.as_std_path())?;
    let platform = repo.references().ok()?;
    let trimmed = prefix.trim_end_matches('/');
    let dir_prefix = format!("{trimmed}/");
    let mut out = BTreeMap::new();

    // Exact ref match when prefix has no trailing slash (matches git for-each-ref).
    if !prefix.ends_with('/')
        && let Ok(Some(r)) = repo.try_find_reference(trimmed)
        && let Some(id) = resolve_ref_target(&repo, r).ok()?
    {
        out.insert(trimmed.to_owned(), id.to_hex().to_string());
    }

    let iter = platform.prefixed(dir_prefix.as_str()).ok()?;
    for item in iter {
        let r = item.ok()?;
        let name = r.name().as_bstr().to_str().ok()?.to_owned();
        if !name.starts_with(&dir_prefix) {
            continue;
        }
        if let Some(id) = resolve_ref_target(&repo, r).ok()? {
            out.insert(name, id.to_hex().to_string());
        }
    }
    Some(out)
}

/// Read commit header/message/committer timestamp directly from ODB without
/// lazy fetching.
pub(crate) fn commit_info(root: &Utf8Path, oid_hex: &str) -> Option<Option<CommitInfo>> {
    let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut buf = Vec::new();
    let data = match odb.try_find(&id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Commit => d,
        Ok(Some(_)) | Ok(None) => return Some(None),
        Err(_) => return None,
    };
    let commit = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    let tree = commit.tree().to_hex().to_string();
    let parents = commit.parents().map(|p| p.to_hex().to_string()).collect();
    let message = String::from_utf8_lossy(commit.message.as_ref()).into_owned();
    let committer_time = commit.committer().ok()?.seconds();
    Some(Some(CommitInfo {
        tree,
        parents,
        message,
        committer_time,
    }))
}

/// Read `<commit>^{tree}` directly from ODB without lazy fetching.
pub(crate) fn commit_tree(root: &Utf8Path, oid_hex: &str) -> Option<Option<String>> {
    commit_info(root, oid_hex).map(|opt| opt.map(|c| c.tree))
}

/// Check which of `oids` are present in the local object database (any object
/// kind), without ever lazy fetching. Respects `VCI_PRESENT_WITH_GIT`.
pub(crate) fn present_objects<'a>(
    root: &Utf8Path,
    oids: impl IntoIterator<Item = &'a str>,
) -> Option<BTreeSet<String>> {
    if std::env::var_os("VCI_PRESENT_WITH_GIT").is_some() {
        return None;
    }
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut out = BTreeSet::new();
    for o in oids {
        let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
            continue;
        };
        match odb.try_header(&id) {
            Ok(Some(_)) => {
                out.insert(o.to_owned());
            }
            Ok(None) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

/// Read the contents of every requested blob OID that is present in the local
/// object database, without ever lazy fetching.
pub(crate) fn read_blobs(
    root: &Utf8Path,
    oids: &BTreeSet<String>,
) -> Option<BTreeMap<String, Vec<u8>>> {
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut buf = Vec::new();
    let mut out = BTreeMap::new();
    for o in oids {
        let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) else {
            continue;
        };
        buf.clear();
        match odb.try_find(&id, &mut buf) {
            Ok(Some(data)) if data.kind == Kind::Blob => {
                out.insert(o.clone(), data.data.to_vec());
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

/// All subtrees reachable from `tree_oid` (including `tree_oid` itself) that
/// are missing from the local object database. Blobs are never read.
pub(crate) fn missing_trees(root: &Utf8Path, tree_oid: &str) -> Option<BTreeSet<String>> {
    let root_id = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut visited: HashSet<gix::ObjectId> = HashSet::new();
    let mut stack = vec![root_id];
    let mut missing = BTreeSet::new();
    let mut buf = Vec::new();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        buf.clear();
        match odb.try_find(&id, &mut buf) {
            Ok(Some(data)) if data.kind == Kind::Tree => {
                let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
                for entry in tree.entries {
                    if entry.mode.is_tree() {
                        stack.push(entry.oid.to_owned());
                    }
                }
            }
            Ok(Some(_)) => return None,
            Ok(None) => {
                missing.insert(id.to_hex().to_string());
            }
            Err(_) => return None,
        }
    }
    Some(missing)
}

fn format_mode(mode: gix::objs::tree::EntryMode) -> &'static [u8] {
    use gix::objs::tree::EntryKind;
    match mode.kind() {
        EntryKind::Tree => b"040000",
        EntryKind::Blob => b"100644",
        EntryKind::BlobExecutable => b"100755",
        EntryKind::Link => b"120000",
        EntryKind::Commit => b"160000",
    }
}

fn format_kind(mode: gix::objs::tree::EntryMode) -> &'static [u8] {
    use gix::objs::tree::EntryKind;
    match mode.kind() {
        EntryKind::Tree => b"tree",
        EntryKind::Commit => b"commit",
        EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link => b"blob",
    }
}

/// Produce byte-for-byte identical output to `git ls-tree -r -z --full-tree <tree_oid>`.
/// Returns `None` if any reachable subtree is missing or unreadable.
pub(crate) fn ls_tree_recursive(root: &Utf8Path, tree_oid: &str) -> Option<Vec<u8>> {
    let root_id = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    ls_tree_walk(&odb, root_id, &mut prefix, &mut out)?;
    Some(out)
}

fn ls_tree_walk(
    odb: &gix::OdbHandle,
    tree_id: gix::ObjectId,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<()> {
    let mut buf = Vec::new();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => return None,
    };
    let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    let base_len = prefix.len();
    for entry in tree.entries {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(entry.filename.as_ref());
        if entry.mode.is_tree() {
            ls_tree_walk(odb, entry.oid.to_owned(), prefix, out)?;
        } else {
            out.extend_from_slice(format_mode(entry.mode));
            out.push(b' ');
            out.extend_from_slice(format_kind(entry.mode));
            out.push(b' ');
            out.extend_from_slice(entry.oid.to_hex().to_string().as_bytes());
            out.push(b'\t');
            out.extend_from_slice(prefix);
            out.push(0);
        }
    }
    prefix.truncate(base_len);
    Some(())
}

/// Collect blob OIDs of tombstone entries (`*/__tombstones/*`) in `tree_oid`
/// without allocating a full `ls-tree` buffer.
pub(crate) fn tombstone_blobs_in_tree(root: &Utf8Path, tree_oid: &str) -> Option<BTreeSet<String>> {
    let root_id = gix::ObjectId::from_hex(tree_oid.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut out = BTreeSet::new();
    tombstone_walk(&odb, root_id, false, &mut out)?;
    Some(out)
}

fn tombstone_walk(
    odb: &gix::OdbHandle,
    tree_id: gix::ObjectId,
    under_tombstones: bool,
    out: &mut BTreeSet<String>,
) -> Option<()> {
    let mut buf = Vec::new();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => return None,
    };
    let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    for entry in tree.entries {
        if entry.mode.is_tree() {
            let next_tomb = under_tombstones || entry.filename.as_bytes() == b"__tombstones";
            tombstone_walk(odb, entry.oid.to_owned(), next_tomb, out)?;
        } else if under_tombstones && !entry.mode.is_commit() {
            out.insert(entry.oid.to_hex().to_string());
        }
    }
    Some(())
}

/// Git's `base_name_compare`: tree entries sort as if followed by `/`.
fn cmp_tree_entry(a_name: &[u8], a_is_tree: bool, b_name: &[u8], b_is_tree: bool) -> Ordering {
    let min_len = a_name.len().min(b_name.len());
    match a_name[..min_len].cmp(&b_name[..min_len]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    let a_next = if a_name.len() > min_len {
        a_name[min_len]
    } else if a_is_tree {
        b'/'
    } else {
        0
    };
    let b_next = if b_name.len() > min_len {
        b_name[min_len]
    } else if b_is_tree {
        b'/'
    } else {
        0
    };
    a_next.cmp(&b_next)
}

#[derive(Clone)]
struct OwnedEntry {
    mode: gix::objs::tree::EntryMode,
    filename: Vec<u8>,
    oid: gix::ObjectId,
}

fn read_tree_entries(odb: &gix::OdbHandle, tree_id: gix::ObjectId) -> Option<Vec<OwnedEntry>> {
    let mut buf = Vec::new();
    let data = match odb.try_find(&tree_id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => d,
        _ => return None,
    };
    let tree = gix::objs::TreeRef::from_bytes(data.data, gix::hash::Kind::Sha1).ok()?;
    Some(
        tree.entries
            .into_iter()
            .map(|e| OwnedEntry {
                mode: e.mode,
                filename: e.filename.to_vec(),
                oid: e.oid.to_owned(),
            })
            .collect(),
    )
}

fn push_diff_record(
    out: &mut Vec<u8>,
    old_mode: &[u8],
    new_mode: &[u8],
    old_oid: &str,
    new_oid: &str,
    status: u8,
    path: &[u8],
) {
    out.push(b':');
    out.extend_from_slice(old_mode);
    out.push(b' ');
    out.extend_from_slice(new_mode);
    out.push(b' ');
    out.extend_from_slice(old_oid.as_bytes());
    out.push(b' ');
    out.extend_from_slice(new_oid.as_bytes());
    out.push(b' ');
    out.push(status);
    out.push(0);
    out.extend_from_slice(path);
    out.push(0);
}

fn emit_all_in_tree(
    odb: &gix::OdbHandle,
    tree_id: gix::ObjectId,
    added: bool,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<()> {
    let entries = read_tree_entries(odb, tree_id)?;
    let base_len = prefix.len();
    for e in entries {
        prefix.truncate(base_len);
        if base_len > 0 {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(&e.filename);
        if e.mode.is_tree() {
            emit_all_in_tree(odb, e.oid, added, prefix, out)?;
        } else {
            let mode = format_mode(e.mode);
            let oid = e.oid.to_hex().to_string();
            if added {
                push_diff_record(out, b"000000", mode, ZERO_OID, &oid, b'A', prefix);
            } else {
                push_diff_record(out, mode, b"000000", &oid, ZERO_OID, b'D', prefix);
            }
        }
    }
    prefix.truncate(base_len);
    Some(())
}

fn diff_tree_pair(
    odb: &gix::OdbHandle,
    old_id: gix::ObjectId,
    new_id: gix::ObjectId,
    prefix: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<()> {
    if old_id == new_id {
        return Some(());
    }
    let old_entries = read_tree_entries(odb, old_id)?;
    let new_entries = read_tree_entries(odb, new_id)?;
    let base_len = prefix.len();
    let (mut i, mut j) = (0, 0);
    while i < old_entries.len() || j < new_entries.len() {
        let ord = match (old_entries.get(i), new_entries.get(j)) {
            (Some(a), Some(b)) => {
                cmp_tree_entry(&a.filename, a.mode.is_tree(), &b.filename, b.mode.is_tree())
            }
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        prefix.truncate(base_len);
        match ord {
            Ordering::Less => {
                let a = &old_entries[i];
                if base_len > 0 {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(&a.filename);
                if a.mode.is_tree() {
                    emit_all_in_tree(odb, a.oid, false, prefix, out)?;
                } else {
                    let oid = a.oid.to_hex().to_string();
                    push_diff_record(
                        out,
                        format_mode(a.mode),
                        b"000000",
                        &oid,
                        ZERO_OID,
                        b'D',
                        prefix,
                    );
                }
                i += 1;
            }
            Ordering::Greater => {
                let b = &new_entries[j];
                if base_len > 0 {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(&b.filename);
                if b.mode.is_tree() {
                    emit_all_in_tree(odb, b.oid, true, prefix, out)?;
                } else {
                    let oid = b.oid.to_hex().to_string();
                    push_diff_record(
                        out,
                        b"000000",
                        format_mode(b.mode),
                        ZERO_OID,
                        &oid,
                        b'A',
                        prefix,
                    );
                }
                j += 1;
            }
            Ordering::Equal => {
                let a = &old_entries[i];
                let b = &new_entries[j];
                if a.mode == b.mode && a.oid == b.oid {
                    i += 1;
                    j += 1;
                    continue;
                }
                if base_len > 0 {
                    prefix.push(b'/');
                }
                prefix.extend_from_slice(&a.filename);
                match (a.mode.is_tree(), b.mode.is_tree()) {
                    (true, true) => {
                        diff_tree_pair(odb, a.oid, b.oid, prefix, out)?;
                    }
                    (true, false) => {
                        emit_all_in_tree(odb, a.oid, false, prefix, out)?;
                        let oid = b.oid.to_hex().to_string();
                        push_diff_record(
                            out,
                            b"000000",
                            format_mode(b.mode),
                            ZERO_OID,
                            &oid,
                            b'A',
                            prefix,
                        );
                    }
                    (false, true) => {
                        let oid = a.oid.to_hex().to_string();
                        push_diff_record(
                            out,
                            format_mode(a.mode),
                            b"000000",
                            &oid,
                            ZERO_OID,
                            b'D',
                            prefix,
                        );
                        emit_all_in_tree(odb, b.oid, true, prefix, out)?;
                    }
                    (false, false) => {
                        let old_oid = a.oid.to_hex().to_string();
                        let new_oid = b.oid.to_hex().to_string();
                        let status = if a.mode.kind() != b.mode.kind()
                            && matches!(
                                (a.mode.kind(), b.mode.kind()),
                                (gix::objs::tree::EntryKind::Link, _)
                                    | (_, gix::objs::tree::EntryKind::Link)
                                    | (gix::objs::tree::EntryKind::Commit, _)
                                    | (_, gix::objs::tree::EntryKind::Commit)
                            ) {
                            b'T'
                        } else {
                            b'M'
                        };
                        push_diff_record(
                            out,
                            format_mode(a.mode),
                            format_mode(b.mode),
                            &old_oid,
                            &new_oid,
                            status,
                            prefix,
                        );
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
    prefix.truncate(base_len);
    Some(())
}

/// Produce byte-for-byte compatible output to
/// `git diff-tree -r -z --raw --no-renames --no-commit-id <old_tree> <new_tree>`.
///
/// `old_tree: None` diffs from the empty tree without requiring the empty tree
/// object to exist in the ODB. Equal subtrees are skipped in O(1). Returns
/// `None` if any required tree object is missing from the local ODB.
pub(crate) fn diff_trees_raw(
    root: &Utf8Path,
    old_tree: Option<&str>,
    new_tree: &str,
) -> Option<Vec<u8>> {
    let new_id = gix::ObjectId::from_hex(new_tree.as_bytes()).ok()?;
    let old_id = match old_tree {
        Some(t) => Some(gix::ObjectId::from_hex(t.as_bytes()).ok()?),
        None => None,
    };
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    match old_id {
        None => emit_all_in_tree(&odb, new_id, true, &mut prefix, &mut out)?,
        Some(old) => diff_tree_pair(&odb, old, new_id, &mut prefix, &mut out)?,
    }
    Some(out)
}

/// Resolve a commit-or-tree OID to its tree OID using `odb` (`refresh_never`).
fn resolve_to_tree(odb: &gix::OdbHandle, oid_hex: &str) -> Option<String> {
    let id = gix::ObjectId::from_hex(oid_hex.as_bytes()).ok()?;
    let mut buf = Vec::new();
    match odb.try_find(&id, &mut buf) {
        Ok(Some(d)) if d.kind == Kind::Tree => Some(oid_hex.to_owned()),
        Ok(Some(d)) if d.kind == Kind::Commit => {
            let commit = gix::objs::CommitRef::from_bytes(d.data, gix::hash::Kind::Sha1).ok()?;
            Some(commit.tree().to_hex().to_string())
        }
        _ => None,
    }
}

/// Diff two commits (or trees) in-process, returning raw `-z` diff-tree bytes.
pub(crate) fn diff_commits_raw(
    root: &Utf8Path,
    old_commit: Option<&str>,
    new_commit: &str,
) -> Option<Vec<u8>> {
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let new_tree = resolve_to_tree(&odb, new_commit)?;
    let old_tree = match old_commit {
        Some(c) => Some(resolve_to_tree(&odb, c)?),
        None => None,
    };
    let new_id = gix::ObjectId::from_hex(new_tree.as_bytes()).ok()?;
    let old_id = match old_tree {
        Some(t) => Some(gix::ObjectId::from_hex(t.as_bytes()).ok()?),
        None => None,
    };
    let mut out = Vec::new();
    let mut prefix = Vec::new();
    match old_id {
        None => emit_all_in_tree(&odb, new_id, true, &mut prefix, &mut out)?,
        Some(old) => diff_tree_pair(&odb, old, new_id, &mut prefix, &mut out)?,
    }
    Some(out)
}

/// Equivalent of `git merge-base --is-ancestor <a> <b>`.
pub(crate) fn is_ancestor(root: &Utf8Path, a: &str, b: &str) -> Option<bool> {
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).ok()?;
    let b_id = gix::ObjectId::from_hex(b.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    // Verify both commits are present locally first so `merge_base` never
    // triggers unexpected errors on missing objects.
    match (odb.try_header(&a_id), odb.try_header(&b_id)) {
        (Ok(Some(ha)), Ok(Some(hb))) if ha.kind == Kind::Commit && hb.kind == Kind::Commit => {}
        _ => return None,
    }
    if a_id == b_id {
        return Some(true);
    }
    // Fast path: check direct parents of `b` before constructing a graph.
    let mut buf = Vec::new();
    if let Ok(Some(data)) = odb.try_find(&b_id, &mut buf)
        && data.kind == Kind::Commit
        && let Ok(c) = gix::objs::CommitRef::from_bytes(data.data, gix::hash::Kind::Sha1)
    {
        if c.parents().any(|p| p == a_id) {
            return Some(true);
        }
        if c.parents().next().is_none() {
            return Some(false);
        }
    }
    match repo.merge_base(a_id, b_id) {
        Ok(base) => Some(base.detach() == a_id),
        Err(gix::repository::merge_base::Error::NotFound { .. }) => Some(false),
        Err(_) => None,
    }
}

/// Equivalent of `git merge-base <a> <b>`.
pub(crate) fn merge_base(root: &Utf8Path, a: &str, b: &str) -> Option<Option<String>> {
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).ok()?;
    let b_id = gix::ObjectId::from_hex(b.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    match (odb.try_header(&a_id), odb.try_header(&b_id)) {
        (Ok(Some(ha)), Ok(Some(hb))) if ha.kind == Kind::Commit && hb.kind == Kind::Commit => {}
        _ => return None,
    }
    if a_id == b_id {
        return Some(Some(a.to_owned()));
    }
    match repo.merge_base(a_id, b_id) {
        Ok(base) => Some(Some(base.detach().to_hex().to_string())),
        Err(gix::repository::merge_base::Error::NotFound { .. }) => Some(None),
        Err(_) => None,
    }
}

/// Count commits in `exclude..include`, stopping early once `count > limit`.
pub(crate) fn rev_list_count_range(
    root: &Utf8Path,
    exclude: &str,
    include: &str,
    limit: u64,
) -> Option<u64> {
    let exc_id = gix::ObjectId::from_hex(exclude.as_bytes()).ok()?;
    let inc_id = gix::ObjectId::from_hex(include.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    match (odb.try_header(&exc_id), odb.try_header(&inc_id)) {
        (Ok(Some(h1)), Ok(Some(h2))) if h1.kind == Kind::Commit && h2.kind == Kind::Commit => {}
        _ => return None,
    }
    if exc_id == inc_id {
        return Some(0);
    }
    let walk = repo.rev_walk([inc_id]).with_hidden([exc_id]).all().ok()?;
    let mut count = 0u64;
    for item in walk {
        item.ok()?;
        count += 1;
        if count > limit {
            return Some(count);
        }
    }
    Some(count)
}

/// For a single-commit step (`pushed`'s only parent is `tip`), return every
/// tree or blob OID reachable from `pushed` that is not shared with `tip` and
/// is missing from the local ODB (matching `git rev-list --objects
/// --missing=print --no-object-names <pushed> --not <tip>`).
///
/// Returns `None` if `pushed` is not a direct single-parent child of `tip` or
/// if the ODB cannot be inspected cleanly (caller falls back to `git rev-list`).
pub(crate) fn missing_objects_direct_child(
    root: &Utf8Path,
    tip: &str,
    pushed: &str,
) -> Option<Vec<String>> {
    let tip_id = gix::ObjectId::from_hex(tip.as_bytes()).ok()?;
    let pushed_id = gix::ObjectId::from_hex(pushed.as_bytes()).ok()?;
    let repo = open_isolated(root.as_std_path())?;
    let mut odb = repo.objects.clone();
    odb.refresh_never();
    let mut buf = Vec::new();
    let pushed_tree = {
        let pushed_data = match odb.try_find(&pushed_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        let pushed_commit =
            gix::objs::CommitRef::from_bytes(pushed_data.data, gix::hash::Kind::Sha1).ok()?;
        let mut parents = pushed_commit.parents();
        if parents.next() != Some(tip_id) || parents.next().is_some() {
            return None;
        }
        pushed_commit.tree()
    };
    buf.clear();
    let tip_tree = {
        let tip_data = match odb.try_find(&tip_id, &mut buf) {
            Ok(Some(d)) if d.kind == Kind::Commit => d,
            _ => return None,
        };
        let tip_commit =
            gix::objs::CommitRef::from_bytes(tip_data.data, gix::hash::Kind::Sha1).ok()?;
        tip_commit.tree()
    };

    let mut missing = BTreeSet::new();
    let mut visited_trees = HashSet::new();
    collect_missing_diff_objects(
        &odb,
        Some(tip_tree),
        pushed_tree,
        &mut visited_trees,
        &mut missing,
    )?;
    Some(missing.into_iter().collect())
}

fn collect_missing_subtree_objects(
    odb: &gix::OdbHandle,
    tree_id: gix::ObjectId,
    visited_trees: &mut HashSet<gix::ObjectId>,
    missing: &mut BTreeSet<String>,
) -> Option<()> {
    if !visited_trees.insert(tree_id) {
        return Some(());
    }
    let Some(entries) = read_tree_entries(odb, tree_id) else {
        match odb.try_header(&tree_id) {
            Ok(None) => {
                missing.insert(tree_id.to_hex().to_string());
                return Some(());
            }
            _ => return None,
        }
    };
    for e in entries {
        if e.mode.is_tree() {
            collect_missing_subtree_objects(odb, e.oid, visited_trees, missing)?;
        } else if !e.mode.is_commit() {
            match odb.try_header(&e.oid) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    missing.insert(e.oid.to_hex().to_string());
                }
                Err(_) => return None,
            }
        }
    }
    Some(())
}

fn collect_missing_diff_objects(
    odb: &gix::OdbHandle,
    old_tree: Option<gix::ObjectId>,
    new_tree: gix::ObjectId,
    visited_trees: &mut HashSet<gix::ObjectId>,
    missing: &mut BTreeSet<String>,
) -> Option<()> {
    if old_tree == Some(new_tree) {
        return Some(());
    }
    let Some(old_id) = old_tree else {
        return collect_missing_subtree_objects(odb, new_tree, visited_trees, missing);
    };
    let old_entries = read_tree_entries(odb, old_id)?;
    let Some(new_entries) = read_tree_entries(odb, new_tree) else {
        match odb.try_header(&new_tree) {
            Ok(None) => {
                missing.insert(new_tree.to_hex().to_string());
                return Some(());
            }
            _ => return None,
        }
    };
    let (mut i, mut j) = (0, 0);
    while j < new_entries.len() {
        let ord = match old_entries.get(i) {
            Some(a) => cmp_tree_entry(
                &a.filename,
                a.mode.is_tree(),
                &new_entries[j].filename,
                new_entries[j].mode.is_tree(),
            ),
            None => Ordering::Greater,
        };
        match ord {
            Ordering::Less => {
                i += 1;
            }
            Ordering::Greater => {
                let b = &new_entries[j];
                if b.mode.is_tree() {
                    collect_missing_subtree_objects(odb, b.oid, visited_trees, missing)?;
                } else if !b.mode.is_commit() {
                    match odb.try_header(&b.oid) {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            missing.insert(b.oid.to_hex().to_string());
                        }
                        Err(_) => return None,
                    }
                }
                j += 1;
            }
            Ordering::Equal => {
                let a = &old_entries[i];
                let b = &new_entries[j];
                if a.oid != b.oid {
                    if b.mode.is_tree() {
                        let sub_old = a.mode.is_tree().then_some(a.oid);
                        collect_missing_diff_objects(odb, sub_old, b.oid, visited_trees, missing)?;
                    } else if !b.mode.is_commit() {
                        match odb.try_header(&b.oid) {
                            Ok(Some(_)) => {}
                            Ok(None) => {
                                missing.insert(b.oid.to_hex().to_string());
                            }
                            Err(_) => return None,
                        }
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn run_git_bytes(dir: &Path, args: &[&str]) -> Vec<u8> {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    #[test]
    fn worktree_commondir_and_worktree_config_precedence() {
        let tmp = tempfile::tempdir().unwrap();
        let main = tmp.path().join("main");
        let wt = tmp.path().join("wt");
        std::fs::create_dir_all(&main).unwrap();
        run_git(&main, &["init", "-q", "-b", "main"]);
        std::fs::write(main.join("a.txt"), "hello\n").unwrap();
        run_git(&main, &["add", "."]);
        run_git(&main, &["commit", "-q", "-m", "init"]);
        run_git(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                wt.to_str().unwrap(),
            ],
        );
        run_git(&main, &["config", "extensions.worktreeConfig", "true"]);
        run_git(&main, &["config", "meta.namespace", "repo-ns"]);
        run_git(&wt, &["config", "--worktree", "meta.namespace", "wt-ns"]);

        let main_u = Utf8PathBuf::from_path_buf(main.clone()).unwrap();
        let wt_u = Utf8PathBuf::from_path_buf(wt.clone()).unwrap();

        let (m_gd, m_cd) = git_dirs(&main_u).unwrap();
        assert_eq!(m_gd, m_cd);

        let (w_gd, w_cd) = git_dirs(&wt_u).unwrap();
        assert_ne!(w_gd, w_cd);
        assert_eq!(w_cd, m_cd);
        assert_eq!(pack_dir(&wt_u).unwrap(), pack_dir(&main_u).unwrap());

        assert_eq!(
            config_get(&main_u, "meta.namespace"),
            Some(Some("repo-ns".to_owned()))
        );
        assert_eq!(
            config_get(&wt_u, "meta.namespace"),
            Some(Some("wt-ns".to_owned()))
        );
    }

    #[test]
    fn packed_refs_symrefs_tags_and_unreadable_refs() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::write(dir.join("a.txt"), "v1\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        std::fs::write(dir.join("a.txt"), "v2\n").unwrap();
        run_git(dir, &["commit", "-q", "-am", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);

        run_git(dir, &["update-ref", "refs/meta/packed-a", &c1]);
        run_git(dir, &["update-ref", "refs/meta/packed-b", &c2]);
        run_git(dir, &["tag", "-a", "refs-tag-test", "-m", "annotated", &c1]);
        run_git(dir, &["pack-refs", "--all"]);
        // Loose ref overriding packed ref:
        run_git(dir, &["update-ref", "refs/meta/packed-a", &c2]);
        // Symbolic ref pointing to packed ref:
        run_git(
            dir,
            &["symbolic-ref", "refs/meta/sym", "refs/meta/packed-b"],
        );
        // Ref pointing to a blob (non-commit):
        let blob = run_git(dir, &["rev-parse", "HEAD:a.txt"]);
        run_git(dir, &["update-ref", "refs/meta/blob-ref", &blob]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert_eq!(
            read_ref_commit(&root, "refs/meta/packed-a"),
            Some(Some(c2.clone()))
        );
        assert_eq!(
            read_ref_commit(&root, "refs/meta/packed-b"),
            Some(Some(c2.clone()))
        );
        assert_eq!(
            read_ref_commit(&root, "refs/meta/sym"),
            Some(Some(c2.clone()))
        );
        assert_eq!(
            read_ref_commit(&root, "refs/tags/refs-tag-test"),
            Some(Some(c1.clone()))
        );
        assert_eq!(read_ref_commit(&root, "refs/meta/blob-ref"), Some(None));
        assert_eq!(
            read_ref_commit(&root, "refs/meta/does-not-exist"),
            Some(None)
        );

        let listed = refs_under(&root, "refs/meta/").unwrap();
        assert_eq!(listed.get("refs/meta/packed-a"), Some(&c2));
        assert_eq!(listed.get("refs/meta/packed-b"), Some(&c2));
        assert_eq!(listed.get("refs/meta/sym"), Some(&c2));
        assert_eq!(listed.get("refs/meta/blob-ref"), Some(&blob));

        let bad = unreadable_refs(
            &root,
            &[
                "refs/meta/packed-a",
                "refs/meta/blob-ref",
                "refs/meta/does-not-exist",
            ],
        )
        .unwrap();
        assert_eq!(bad, vec![("refs/meta/blob-ref".to_owned(), blob)]);

        assert_eq!(is_ancestor(&root, &c1, &c2), Some(true));
        assert_eq!(is_ancestor(&root, &c2, &c1), Some(false));
        assert_eq!(merge_base(&root, &c1, &c2), Some(Some(c1.clone())));
        assert_eq!(rev_list_count_range(&root, &c1, &c2, 10), Some(1));
    }

    #[test]
    fn config_includes_remotes_and_instead_of() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        let inc = tmp.path().join("extra.gitconfig");
        std::fs::write(
            &inc,
            "[meta]\n\tnamespace = included-ns\n[remote \"origin\"]\n\turl = https://example.com/a.git\n\tmeta = true\n[url \"https://tok@example.com/\"]\n\tinsteadOf = https://example.com/\n",
        )
        .unwrap();
        run_git(dir, &["config", "include.path", inc.to_str().unwrap()]);
        run_git(
            dir,
            &["config", "remote.side.url", "https://side.example/b.git"],
        );
        run_git(dir, &["config", "remote.side.metaside", "true"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert_eq!(
            config_get(&root, "meta.namespace"),
            Some(Some("included-ns".to_owned()))
        );
        let remotes = remotes_config(&root).unwrap();
        assert_eq!(
            remotes,
            vec![
                (
                    "origin".to_owned(),
                    "https://example.com/a.git".to_owned(),
                    true,
                    false
                ),
                (
                    "side".to_owned(),
                    "https://side.example/b.git".to_owned(),
                    false,
                    true
                ),
            ]
        );
        assert_eq!(
            has_url_instead_of(&root, "https://example.com/a.git"),
            Some(true)
        );
        assert_eq!(
            rewrite_url_instead_of(&root, "https://example.com/a.git"),
            Some("https://tok@example.com/a.git".to_owned())
        );
    }

    #[test]
    fn ls_tree_and_diff_trees_match_git_on_tricky_names() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        run_git(dir, &["init", "-q", "-b", "main"]);
        std::fs::create_dir_all(dir.join("foo")).unwrap();
        std::fs::write(dir.join("foo/a"), "1\n").unwrap();
        std::fs::write(dir.join("foo-bar"), "2\n").unwrap();
        std::fs::write(dir.join("foo.txt"), "3\n").unwrap();
        std::fs::write(dir.join("keep"), "same\n").unwrap();
        run_git(dir, &["add", "."]);
        run_git(dir, &["commit", "-q", "-m", "c1"]);
        let c1 = run_git(dir, &["rev-parse", "HEAD"]);
        let t1 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);

        std::fs::remove_file(dir.join("foo-bar")).unwrap();
        std::fs::create_dir_all(dir.join("foo-bar")).unwrap();
        std::fs::write(dir.join("foo-bar/nested"), "dir-now\n").unwrap();
        std::fs::write(dir.join("foo/a"), "1-changed\n").unwrap();
        std::fs::remove_file(dir.join("foo.txt")).unwrap();
        std::fs::write(dir.join("zzz"), "new\n").unwrap();
        run_git(dir, &["add", "-A"]);
        run_git(dir, &["commit", "-q", "-m", "c2"]);
        let c2 = run_git(dir, &["rev-parse", "HEAD"]);
        let t2 = run_git(dir, &["rev-parse", "HEAD^{tree}"]);

        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert_eq!(
            ls_tree_recursive(&root, &t1).unwrap(),
            run_git_bytes(dir, &["ls-tree", "-r", "-z", "--full-tree", &t1])
        );
        assert_eq!(
            ls_tree_recursive(&root, &t2).unwrap(),
            run_git_bytes(dir, &["ls-tree", "-r", "-z", "--full-tree", &t2])
        );
        assert_eq!(
            diff_trees_raw(&root, Some(&t1), &t2).unwrap(),
            run_git_bytes(
                dir,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    "--no-commit-id",
                    &t1,
                    &t2
                ]
            )
        );
        assert_eq!(
            diff_commits_raw(&root, Some(&c1), &c2).unwrap(),
            run_git_bytes(
                dir,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    "--no-commit-id",
                    &c1,
                    &c2
                ]
            )
        );
        let empty = run_git(dir, &["hash-object", "-t", "tree", "/dev/null"]);
        assert_eq!(
            diff_trees_raw(&root, None, &t2).unwrap(),
            run_git_bytes(
                dir,
                &[
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    "--no-commit-id",
                    &empty,
                    &t2
                ]
            )
        );
    }

    #[test]
    fn sha256_repo_falls_back_to_none() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let st = Command::new("git")
            .current_dir(dir)
            .args(["init", "-q", "--object-format=sha256", "-b", "main"])
            .status()
            .expect("git spawn");
        if !st.success() {
            return;
        }
        let root = Utf8PathBuf::from_path_buf(dir.to_path_buf()).unwrap();
        assert!(git_dirs(&root).is_none());
        assert!(config_get(&root, "core.bare").is_none());
        assert!(read_ref_commit(&root, "HEAD").is_none());
        assert!(sha1_object_format(&root).is_none());
    }
}
