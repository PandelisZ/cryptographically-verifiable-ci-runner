//! Attestation storage on [git-meta](https://git-meta.com/).
//!
//! vci has no storage format of its own: every attestation is one git-meta
//! string value, exchanged on `refs/<namespace>/main` (namespace `meta` unless
//! `meta.namespace` says otherwise) by ordinary `git push` / `git fetch`, and
//! readable with the stock `git meta` CLI.
//!
//! # Layout
//!
//! * Target: the test unit's path, `path:<test file | Go package dir | cargo
//!   package dir>` (for cargo units, the part of the test id before `#`). A
//!   unit whose path git-meta cannot hold as a path target (the repository root
//!   `.`, or a value shorter than git-meta's minimum of three bytes) is stored
//!   on the `project` target instead.
//! * Key: `vci:attestation:<test key>:<signer id>:<storage key>[:<hint>]`,
//!   where the
//!   test key is BLAKE3 of the test id (it separates units sharing a path,
//!   such as the cargo targets of one package), the signer id names the
//!   signing key (so two signers never write the same key), and the storage
//!   key hashes everything that makes two attestations interchangeable (input
//!   root, toolchain, argv, ...). The same signer re-attesting the same unit
//!   and inputs therefore rewrites the same key. Since vci 2.2 the key ends
//!   with a hint, `<issuedAt seconds, hex>.<first 16 hex digits of the tree
//!   the attestation records, or ->`, so a plan picks the candidates to
//!   download without reading any (a vci before 2.2 does not read such keys:
//!   their units run there). The same inputs re-attested replace the key
//!   whatever its hint.
//! * Value: the signed DSSE envelope, byte for byte.
//! * Input manifests (since vci 1.9.0 an attestation references its manifest
//!   by input root instead of embedding it): target `project`, key
//!   `vci:manifest:<input root>`, value the manifest's compact encoding.
//!   Content-addressed: written once, shared by every attestation, unit and
//!   signer with that root, and trusted only when its recomputed root is
//!   the root an attestation signed.
//! * Format-3 objects (vci 2.9, STORE-V2 section 2.2: a run's `hdr`,
//!   `tables`, `shape` and `state`): target `project`, key
//!   `vci:object:<kind>:<id>` (the kind as its byte in decimal, the id the
//!   BLAKE3 of the bytes), so the tree path is `vci/object/<kind>/<id>/
//!   __value`; the value is the base64 text of the bytes
//!   (`vci_store::object_to_base64`), since a git-meta string value is
//!   UTF-8 and the state object holds raw hashes. A format-3 record is the
//!   text frame of section 1.2, stored as any other attestation value. A
//!   vci before 2.9 lists neither (its key prefix is `vci:attestation:`),
//!   reads a frame as text that is not an envelope, and runs the unit.
//!   The row's `last_timestamp` is when the object was last put or fetched
//!   here: the orphan rule's grace period counts from it, and an idempotent
//!   put moves it to now.
//!
//! Nothing here is trusted: keys and values are hints. `vci plan` verifies
//! every envelope's signature against the base commit's `allowed_signers` and
//! recomputes every hash, so a deleted, overwritten or forged value can only
//! ever make a unit run.
//!
//! # Exchange
//!
//! [`AttestStore::fetch`] and [`AttestStore::push`] follow git-meta's own
//! pull/push workflow with the git CLI for transport: fetch `refs/<ns>/main`
//! into the tracking ref, serialize local values, materialize (git-meta's
//! merge), and for push rewrite the local metadata commit as one fast-forward
//! commit on the remote tip, retrying when the remote moved. A plain
//! `git meta pull` / `git meta push` works on the same refs and store.
//!
//! The store is one per repository (2.7.33): `<common git dir>/git-meta.sqlite`,
//! shared by the main worktree and every linked one, as the refs are; a
//! linked worktree's session is opened on the common git directory (see
//! [`AttestStore::store_path`]).
//!
//! git-meta serializes the local SQLite store as a commit on top of
//! `refs/<ns>/local/main`, so a store that lacks keys that ref holds (a new
//! or emptied `.git/git-meta.sqlite`, or before 2.7.33 a linked worktree's
//! own store) would publish their deletion. vci therefore
//! first copies into the store whatever that ref holds and the store has no
//! row or deletion record for, refuses any serialization that would drop a
//! key without a deletion record, ignores tree entries git-meta cannot
//! read, and removes store rows git-meta cannot serialize. Since 2.10
//! git-meta serializes in a scratch git directory and the ref moves only to
//! a commit vci checked (`serialize_with_git_meta`), and a push or fetch
//! puts back the values of the remote's tip the local commit lost without
//! the store deleting them (`restore_lost_values`): the published tree holds
//! every value of the remote's tip except those this store has a deletion
//! record for.
//!
//! # Lazy values (vci 2.0)
//!
//! A fetch downloads the metadata commits and the trees it reads, not the
//! values: `git fetch --filter=blob:none`, and for the first fetch of a
//! tracking ref `--filter=tree:0` (every commit, no tree) followed by the
//! tip's tree alone (fetched by object id), so a fresh clone's download does
//! not grow with the length of the metadata history while the history stays
//! complete (never shallow: `.git/shallow` and `git fetch --unshallow` only
//! ever concern the code). The tree's paths are its keys, so the store gets a row per key without reading
//! a value: a value whose blob is already here is stored as a reference to it
//! (as git-meta stores values over its size limit), any other one as a
//! git-meta *promised* row (`is_promised`: known to exist, not fetched). The
//! value of a promised row is the blob at its key's path in
//! `refs/<ns>/local/main`; [`AttestStore::hydrate_units`] and its siblings
//! fetch the blobs a caller is about to read in one `git fetch --stdin` of
//! object ids and turn those rows into blob references. Deletion records
//! (tiny) are fetched and read as before. A serialization never needs the
//! values it does not change: git-meta reuses unchanged targets' subtrees by
//! object id, and the promised entries of a target it rebuilds are put back
//! at the object ids the previous commit held. A value that cannot be fetched
//! (offline) only reads as not fetched, which makes its unit run.
//!
//! git keeps such a repository working (`gc`, `fsck`, connectivity checks)
//! only with a *promisor* remote configured, and asks a promisor remote for
//! any object it misses, code included, with its whole history (`git fetch`
//! without negotiation). So the metadata remote is never recorded as one:
//! vci's own fetches name it a promisor for that command only (`-c
//! remote.<name>.promisor=true`), and the repository's promisor is
//! [`NO_LAZY_FETCH_REMOTE`], a remote without a URL: a missing object is
//! reported missing at once, as in a repository vci never fetched into,
//! instead of being downloaded. A value vci reads is fetched by vci, in
//! batches; a merge never keeps a value this clone never had that the
//! fetched tip no longer has (it could not publish it).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::str::FromStr;
use std::time::Duration;

use camino::{Utf8Path, Utf8PathBuf};
use git_meta_lib::tree::format::{parse_path_parts, parse_tree};
use git_meta_lib::tree::model::{Key, ParsedTree, Tombstone, TreeValue};
use git_meta_lib::{MetaValue, Session, Target, TargetType};

use vci_core::ObjectKind;
use vci_store::ObjectRefs;
use vci_store::key::{OBJECT_PREFIX, object_key, parse_object_key};

use crate::GitError;
use crate::cmd::{IDENTITY, command_error};
use crate::repo::{Repo, is_oid, parse_oid};
use crate::validate;

/// Namespace and remote lists a plan reads again after prefetch.
///
/// A cached value is used only while the git config files that produced it
/// still have the same bytes. `git remote add`, `git config`, and any other
/// writer outside this process therefore cannot leave a stale remote or
/// namespace behind. When those files cannot be read, the cache is not used.
struct MetaCache {
    namespaces: std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedNamespace>>,
    remotes: std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedRemotes>>,
    no_lazy_fetch: std::sync::Mutex<BTreeMap<Utf8PathBuf, CachedBool>>,
}

struct CachedNamespace {
    stamp: Vec<u8>,
    value: String,
}

struct CachedRemotes {
    stamp: Vec<u8>,
    value: Vec<(String, String, bool, bool)>,
}

struct CachedBool {
    stamp: Vec<u8>,
    value: bool,
}

fn meta_cache() -> &'static MetaCache {
    static CACHE: std::sync::OnceLock<MetaCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| MetaCache {
        namespaces: std::sync::Mutex::new(BTreeMap::new()),
        remotes: std::sync::Mutex::new(BTreeMap::new()),
        no_lazy_fetch: std::sync::Mutex::new(BTreeMap::new()),
    })
}

#[cfg(unix)]
type ConfigFileId = (u64, u64, u64, Option<std::time::SystemTime>, (i64, i64));
#[cfg(not(unix))]
type ConfigFileId = (u64, Option<std::time::SystemTime>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigFileMeta {
    path: Utf8PathBuf,
    id: Option<ConfigFileId>,
}

struct CachedConfigStamp {
    git_dir: Utf8PathBuf,
    common: Utf8PathBuf,
    files: Vec<ConfigFileMeta>,
    env_suffix: Vec<u8>,
    stamp: Option<Vec<u8>>,
}

thread_local! {
    static CONFIG_STAMP_CACHE: std::cell::RefCell<Option<CachedConfigStamp>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn clear_config_stamp_cache() {
    CONFIG_STAMP_CACHE.with(|c| {
        *c.borrow_mut() = None;
    });
}

fn config_file_meta(path: &Utf8Path) -> Option<ConfigFileMeta> {
    match std::fs::metadata(path.as_std_path()) {
        Ok(m) => {
            #[cfg(unix)]
            let id = {
                use std::os::unix::fs::MetadataExt as _;
                Some((
                    m.dev(),
                    m.ino(),
                    m.len(),
                    m.modified().ok(),
                    (m.ctime(), m.ctime_nsec()),
                ))
            };
            #[cfg(not(unix))]
            let id = Some((m.len(), m.modified().ok()));
            Some(ConfigFileMeta {
                path: path.to_owned(),
                id,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(ConfigFileMeta {
            path: path.to_owned(),
            id: None,
        }),
        Err(_) => None,
    }
}

/// Bytes of the config files `git config` reads for this repository.
/// `None` when a file exists and cannot be read, or the git directory is
/// unknown: the caller then asks git instead of trusting a cache.
fn config_stamp(repo: &Repo) -> Option<Vec<u8>> {
    // Prefer `Repo`'s OnceLock-cached git dir paths over reopening a fresh
    // `gix` repository handle on every cache probe.
    let (git_dir, common) = match (repo.git_dir().ok(), repo.common_git_dir().ok()) {
        (Some(g), Some(c)) => (g, c),
        _ => crate::gix_read::git_dirs(repo.root())?,
    };
    let mut paths = vec![common.join("config")];
    if git_dir != common {
        paths.push(git_dir.join("config"));
    }
    paths.push(git_dir.join("config.worktree"));
    if let Some(system) = std::env::var_os("GIT_CONFIG_SYSTEM") {
        paths.push(Utf8PathBuf::from(system.to_string_lossy().as_ref()));
    }
    paths.push(Utf8PathBuf::from("/etc/gitconfig"));
    if let Some(global) = std::env::var_os("GIT_CONFIG_GLOBAL") {
        paths.push(Utf8PathBuf::from(global.to_string_lossy().as_ref()));
    } else {
        if let Some(home) = std::env::var_os("HOME") {
            let home = Utf8PathBuf::from(home.to_string_lossy().as_ref());
            paths.push(home.join(".gitconfig"));
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            paths.push(Utf8PathBuf::from(xdg.to_string_lossy().as_ref()).join("git/config"));
        } else if let Some(home) = std::env::var_os("HOME") {
            paths.push(
                Utf8PathBuf::from(home.to_string_lossy().as_ref()).join(".config/git/config"),
            );
        }
    }
    let mut env_suffix = Vec::new();
    push_config_env_overrides(&mut env_suffix, |name| std::env::var_os(name))?;
    let mut files = Vec::with_capacity(paths.len());
    for path in &paths {
        files.push(config_file_meta(path)?);
    }
    let hit = CONFIG_STAMP_CACHE.with(|cell| {
        let borrow = cell.borrow();
        let cached = borrow.as_ref()?;
        if cached.git_dir == git_dir
            && cached.common == common
            && cached.env_suffix == env_suffix
            && cached.files == files
        {
            Some(cached.stamp.clone())
        } else {
            None
        }
    });
    if let Some(stamp) = hit {
        return stamp;
    }
    let mut stamp = Vec::new();
    for (path, fm) in paths.iter().zip(&files) {
        stamp.extend_from_slice(path.as_str().as_bytes());
        stamp.push(0);
        if fm.id.is_none() {
            stamp.push(0);
        } else {
            match std::fs::read(path.as_std_path()) {
                Ok(bytes) => {
                    // An include can point at a file this stamp does not read.
                    if config_has_include(&bytes) {
                        CONFIG_STAMP_CACHE.with(|cell| {
                            *cell.borrow_mut() = Some(CachedConfigStamp {
                                git_dir,
                                common,
                                files,
                                env_suffix,
                                stamp: None,
                            });
                        });
                        return None;
                    }
                    stamp.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                    stamp.extend_from_slice(&bytes);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => stamp.push(0),
                Err(_) => return None,
            }
        }
        stamp.push(0xff);
    }
    // Include environment-supplied config overrides in the stamp so common
    // shell defaults (e.g. `GIT_CONFIG_COUNT=1` for `core.quotePath=false`)
    // still hit the cache while any override change invalidates it.
    stamp.extend_from_slice(&env_suffix);
    CONFIG_STAMP_CACHE.with(|cell| {
        *cell.borrow_mut() = Some(CachedConfigStamp {
            git_dir,
            common,
            files,
            env_suffix,
            stamp: Some(stamp.clone()),
        });
    });
    Some(stamp)
}

fn push_config_env_overrides(
    stamp: &mut Vec<u8>,
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<()> {
    let push_env = |stamp: &mut Vec<u8>, name: &str| {
        match get(name) {
            Some(v) => {
                let b = v.as_encoded_bytes();
                stamp.push(1);
                stamp.extend_from_slice(&(b.len() as u64).to_le_bytes());
                stamp.extend_from_slice(b);
            }
            None => stamp.push(0),
        }
        stamp.push(0xfe);
    };
    push_env(stamp, "GIT_CONFIG_NOSYSTEM");
    push_env(stamp, "GIT_CONFIG_PARAMETERS");
    match get("GIT_CONFIG_COUNT") {
        None => stamp.push(0),
        Some(raw) => {
            let count: usize = raw.to_str()?.trim().parse().ok()?;
            if count > 256 {
                return None;
            }
            stamp.push(1);
            stamp.extend_from_slice(&(count as u64).to_le_bytes());
            for i in 0..count {
                push_env(stamp, &format!("GIT_CONFIG_KEY_{i}"));
                push_env(stamp, &format!("GIT_CONFIG_VALUE_{i}"));
            }
        }
    }
    Some(())
}

fn config_has_include(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    text.lines().any(|line| {
        let line = line.trim();
        let lower = line.to_ascii_lowercase();
        lower.starts_with("[include]")
            || lower.starts_with("[includeif")
            || lower.contains("include.path")
    })
}

// The key format, the records and the exchange outcomes live in vci-store
// (every backend shares them); re-exported here so every import path still
// compiles.
pub use vci_store::{
    FetchOutcome, Hydration, KEY_PREFIX, KeyHint, MANIFEST_PREFIX, NOT_FETCHED, PushOutcome,
    PushStatus, StoredEnvelope, StoredManifest, attestation_key, attestation_key_hinted,
    manifest_key, parse_key, parse_key_hint, parse_manifest_key,
};

/// The project-local file naming the recommended metadata remote
/// (`url: <url>`), as read by `git meta setup`.
pub const SETUP_FILE: &str = ".git-meta";
/// Name given to a metadata remote vci configures (git-meta's default).
pub const DEFAULT_REMOTE_NAME: &str = "meta";
/// git-meta's minimum target value length.
const MIN_TARGET_LEN: usize = 3;
const PUSH_ATTEMPTS: u32 = 10;
/// Rounds a push may merge again because the remote moved since its fetch
/// before it pushes regardless (2.7.3; they do not count as attempts).
const MOVED_SKIPS: u32 = 30;
/// Minimum elapsed time since this round last observed the remote tip before
/// paying another `git ls-remote` round trip in [`AttestStore::push_impl`].
/// Fast pushes rely on `git push`'s atomic non-FF / lease rejection and retry
/// loop; slow rounds (large-repo materialize or missing-blob fetch) still
/// pre-check before uploading a pack.
const MOVE_CHECK_MIN_ELAPSED: std::time::Duration = std::time::Duration::from_secs(1);
/// How many times [`AttestStore::complete_tree`] asks for the subtrees a
/// fetch of a tree's id left out.
const COMPLETE_TREE_ROUNDS: usize = 5;
/// A pack larger than this is never merged by
/// [`AttestStore::merge_small_packs`], the fallback of
/// [`AttestStore::consolidate_packs`] when the geometric repack fails, as
/// it always does in a partial clone on git before 2.45 (`cannot use
/// internal rev list with --stdin-packs`; Ubuntu 24.04's 2.43, GitHub's
/// runners). Until 2.11 the fallback was `git repack -A -d`, which rewrote
/// the whole object database: 214 s on a vex runner on 12 November 2026.
/// The packs a batched value fetch adds are a few MB at most.
const SMALL_PACK_BYTES: u64 = 32 << 20;
/// The most bytes of packs [`AttestStore::merge_small_packs`] merges in
/// one go (the smallest first): what bounds its time, a few seconds.
const SMALL_PACKS_TOTAL_MAX: u64 = 256 << 20;
/// Removals per savepoint in [`AttestStore::remove_project_keys_untouched`].
const REMOVE_CHUNK: usize = 500;
/// Attempts of a fetch that loses a ref-lock race to another git process.
const FETCH_ATTEMPTS: u32 = 5;
/// Project-target settings that make every `git meta serialize` prune.
const PRUNE_KEYS: &[&str] = &["meta:prune:max-keys", "meta:prune:max-size"];
/// Blobs asked for in one `git fetch --stdin` (git-meta's batch size: GitHub
/// rejects very large want lists).
const FETCH_BLOB_BATCH: usize = 4000;
/// How many runs (distinct key hints) [`AttestStore::objects_added_with`]
/// looks up the publishing commit of, at most.
const ADDED_WITH_HINTS: usize = 8;
/// A commit that added more objects than this (a rewritten history, a
/// store copied in at once) names none for
/// [`AttestStore::objects_added_with`].
const ADDED_WITH_OBJECTS: usize = 64;
/// How many rows [`AttestStore::objects_added_with`] asks the store about,
/// at most (records the plan set aside, whose values are here, are not
/// promised and say nothing).
const ADDED_WITH_LOOKUPS: usize = 256;
/// How long [`AttestStore::objects_added_with`]'s lookups may take in all:
/// a `git log` that walks a long history to a record published long ago
/// is stopped then, and its run names no object. On vex, 2.10.1's walks
/// took 2.9 to 3.8 s on 4 of 26 plans, more than the round trip they save.
const ADDED_WITH_TIME: std::time::Duration = std::time::Duration::from_millis(300);
/// Why the objects fetched beside a plan's candidates did not all come
/// ([`AttestStore::fetch_blobs_beside`]): their `git fetch` was stopped.
const BESIDE_STOPPED: &str =
    "stopped: the candidates' fetch ended, and the objects beside them took longer than the grace";
/// The least time the objects fetched beside a plan's candidates
/// ([`AttestStore::fetch_blobs_beside`]) are given once the candidates'
/// fetch ended (as long again as that fetch took, when longer).
const BESIDE_GRACE_MIN: Duration = Duration::from_secs(1);
/// Below this many blobs a fetch runs alone; above, in parallel batches of
/// at least this many.
///
/// 2.3.9: 4,000 (was 500). A plan's 2,018 values came in four packs, which
/// pushed a restored store past [`PACKS_BEFORE_REPACK`] and into a 6.7 s
/// repack on git 2.43; one `git fetch` of 2,000 values from GitHub takes
/// about as long as four (1.6 s against 1.4 s on a laptop).
const FETCH_BLOB_PARALLEL_MIN: usize = 4000;
/// When a lazy store still has at most this many promised manifest and
/// object rows, a unit hydrate fetches those blobs beside the chosen
/// envelopes. The manifest fetch and the verdict-object fetch then find
/// the blobs already here. A larger store keeps fetching only the
/// manifests the chosen envelopes name (2.1.13). Unchosen attestations
/// stay unfetched either way. A blob fetched beside the envelopes is not
/// a round trip of its own, and a failure of that fetch is not the
/// envelopes'.
const PREFETCH_MANIFESTS_AND_OBJECTS_MAX: usize = 256;
/// Minimum bulk-remove item count before an idle warm `git-meta.sqlite` batch
/// stages its mutations in a sibling copy (`journal_mode = MEMORY;
/// locking_mode = EXCLUSIVE`) instead of double-writing WAL + checkpoint.
const STAGED_WARM_BATCH_MIN_ITEMS: usize = 64;
/// Upper bound on live `git-meta.sqlite` size eligible for staged warm-batch
/// copy-on-write so copying stays sub-millisecond and bounded in disk space.
const STAGED_WARM_BATCH_MAX_DB_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum number of `beside` blobs coalesced into the primary blob fetch
/// ([`AttestStore::fetch_blobs_beside`]) instead of spawning a second
/// concurrent `git fetch`. On failure, `fetch_blobs_beside` falls back to
/// fetching `oids` alone so a failure of `beside` is never `oids`'s.
const BESIDE_COALESCE_MAX: usize = 512;

/// Packs in the object database from which a batched fetch merges them
/// (gix, which git-meta reads it with, has 32 pack slots at least).
///
/// 2.7.1: 24 (was 16). A vex CI job starts with a restored store's packs
/// and adds one per value fetch, so it crossed 16 before its push and spent
/// 17 to 19 s in a whole-repository repack (git 2.43) minutes before the
/// job ended. A batched fetch adds at most a few packs, so 24 still keeps
/// clear of 32.
const PACKS_BEFORE_REPACK: usize = 24;

/// How many `git fetch` processes [`AttestStore`] runs at once for values:
/// `VCI_FETCH_JOBS`, default 4.
fn fetch_jobs() -> usize {
    std::env::var("VCI_FETCH_JOBS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(4)
}
/// The repository's promisor remote (see the module docs): no URL, so git
/// never downloads an object it misses (the metadata values vci fetches
/// itself). `skipFetchAll`/`skipDefaultUpdate` keep `git fetch --all` and
/// `git remote update` away from it.
pub const NO_LAZY_FETCH_REMOTE: &str = "vci-no-lazy-fetch";
/// git-meta's store, in the common git directory (see
/// [`AttestStore::store_path`]).
const STORE_FILE: &str = "git-meta.sqlite";
/// The lock vci holds while it opens a git-meta session (next to the store).
const SESSION_LOCK: &str = "git-meta.sqlite.vci-lock";
/// Schema version matching `git-meta-lib` 0.1.13 (`src/db/schema.rs` MIGRATION_1..6).
const GIT_META_SCHEMA_VERSION: i32 = 6;
/// Fresh-database table definitions matching `git-meta-lib` 0.1.13's
/// `MIGRATION_1..6` plus vci's auxiliary cache/cover tables.
///
/// Split from [`GIT_META_SCHEMA_V6_INDEXES_SQL`] so bulk cold-DB imports
/// (`mark_values_gated`) can populate `metadata`, `tombstones`, and
/// `metadata_log` first and then build all secondary B-tree indexes in a single
/// sorted pass inside the same `BEGIN IMMEDIATE` transaction.
const GIT_META_SCHEMA_V6_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS metadata (
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    value_type TEXT NOT NULL,
    last_timestamp INTEGER NOT NULL DEFAULT 0,
    is_git_ref INTEGER NOT NULL DEFAULT 0,
    is_promised INTEGER NOT NULL DEFAULT 0,
    source_ref TEXT,
    promised_commit TEXT,
    UNIQUE(target_type, target_value, key)
);
CREATE TABLE IF NOT EXISTS list_values (
    metadata_id INTEGER NOT NULL,
    value TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    is_git_ref INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS set_values (
    metadata_id INTEGER NOT NULL,
    member_id TEXT NOT NULL,
    value TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    UNIQUE(metadata_id, member_id)
);
CREATE TABLE IF NOT EXISTS tombstones (
    tombstone_type TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    key TEXT NOT NULL,
    entry_id TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL DEFAULT '',
    timestamp INTEGER NOT NULL,
    email TEXT NOT NULL,
    UNIQUE(tombstone_type, target_type, target_value, key, entry_id)
);
CREATE TABLE IF NOT EXISTS metadata_log (
    target_type TEXT NOT NULL,
    target_value TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    value_type TEXT NOT NULL,
    operation TEXT NOT NULL,
    email TEXT NOT NULL,
    timestamp INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_materialized INTEGER
);
INSERT OR IGNORE INTO sync_state (id, last_materialized) VALUES (1, NULL);
CREATE TABLE IF NOT EXISTS tree_stats (
    tree_oid TEXT PRIMARY KEY,
    key_count INTEGER,
    byte_size INTEGER,
    last_used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS vci_tree_listing (commit_id TEXT NOT NULL, tree TEXT NOT NULL, listing BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS vci_complete (commit_id TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS vci_cover (local TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vci_cover_gone (target_type TEXT NOT NULL, target_value TEXT NOT NULL, key TEXT NOT NULL);
";
/// Secondary indexes, cover triggers, and `user_version = 6` matching
/// `git-meta-lib` 0.1.13's `MIGRATION_1..6` and vci's cover triggers.
const GIT_META_SCHEMA_V6_INDEXES_SQL: &str = "
CREATE INDEX IF NOT EXISTS idx_metadata_target ON metadata(target_type, target_value, key);
CREATE INDEX IF NOT EXISTS idx_tombstones_target ON tombstones(tombstone_type, target_type, target_value, key);
CREATE INDEX IF NOT EXISTS idx_metadata_log_lookup ON metadata_log(target_type, target_value, key);
CREATE INDEX IF NOT EXISTS idx_list_values_metadata_timestamp ON list_values(metadata_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_set_values_metadata ON set_values(metadata_id);
CREATE INDEX IF NOT EXISTS idx_metadata_source_ref ON metadata(source_ref);
CREATE INDEX IF NOT EXISTS idx_metadata_log_timestamp ON metadata_log(timestamp, target_type, target_value, key);
CREATE INDEX IF NOT EXISTS idx_tree_stats_last_used ON tree_stats(last_used);
CREATE INDEX IF NOT EXISTS idx_metadata_recency ON metadata(last_timestamp DESC, target_type, target_value, key);
CREATE INDEX IF NOT EXISTS vci_tombstones_ts ON tombstones(tombstone_type, timestamp);
CREATE INDEX IF NOT EXISTS vci_cover_gone_key ON vci_cover_gone (target_type, target_value, key);
CREATE TRIGGER IF NOT EXISTS vci_cover_gone_rows AFTER DELETE ON metadata
  BEGIN INSERT INTO vci_cover_gone VALUES (OLD.target_type, OLD.target_value, OLD.key); END;
CREATE TRIGGER IF NOT EXISTS vci_cover_gone_records AFTER DELETE ON tombstones
  WHEN OLD.tombstone_type = 'metadata'
  BEGIN INSERT INTO vci_cover_gone VALUES (OLD.target_type, OLD.target_value, OLD.key); END;
CREATE TRIGGER IF NOT EXISTS vci_cover_other_records AFTER DELETE ON tombstones
  WHEN OLD.tombstone_type != 'metadata'
  BEGIN DELETE FROM vci_cover; END;
PRAGMA user_version = 6;
";
/// The lock serializing a repository's fetches and pushes.
const EXCHANGE_LOCK: &str = "git-meta.vci-exchange.lock";
/// The files recording the tip each tracking ref last materialized.
const MATERIALIZED_PREFIX: &str = "vci-materialized-";
/// Beside a tracking ref's marker (the same name, this suffix): the tips
/// the ref had before a `git fetch` moved it, while no fetch since has
/// finished its merge (see [`AttestStore::fetch_named`]).
const UNMERGED_SUFFIX: &str = ".unmerged";
/// How many such tips are kept, newest first.
const UNMERGED_TIPS_MAX: usize = 16;
/// git-meta's history-index checkpoint (its `index_state`), in the git
/// directory of the repository a session opens.
const INDEX_STATE_FILE: &str = "git-meta-index.json";
/// The scratch git directories git-meta's own serialization runs in (see
/// [`AttestStore::serialize_with_git_meta`]), next to the store; one left
/// by a process that died is removed by the next serialization.
const SCRATCH_PREFIX: &str = "vci-serialize-";
/// The old value of a ref that must not exist yet, for `git update-ref`.
const ABSENT_REF: &str = "";

/// Test-only failpoints: with `VCI_FAILPOINT=<name>` the process kills
/// itself (`SIGKILL`: no destructor, no cleanup, nothing flushed, as a
/// `kill -9`, an OOM kill or a closed laptop leaves it; `abort` if `kill`
/// cannot be run) when it reaches the point `name`, so that a test can
/// check what a process killed there leaves behind. Never set outside
/// tests; unset, it costs one environment lookup.
///
/// * `serialize-after-git-meta`: right after git-meta's own serialization
///   returned, before vci checked the commit it wrote (2.10: before, the
///   local metadata commit was already git-meta's there, unchecked, as it
///   was left on vex on 6 November 2026 with 4,484 shared values dropped).
/// * `fetch-after-git-fetch`: right after a fetch's `git fetch` moved the
///   tracking ref, before anything was merged.
/// * `push-after-git-push`: right after a push landed, before vci moved
///   the local metadata commit or the tracking ref (git's push already
///   moved the tracking ref, which the remote's fetch refspec maps).
fn failpoint(name: &str) {
    if std::env::var_os("VCI_FAILPOINT").is_some_and(|v| v == name) {
        eprintln!("vci: failpoint {name}: killing this process");
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &std::process::id().to_string()])
            .status();
        std::process::abort();
    }
}

/// The commit ids `path` lists, one a line (none when it is missing or
/// unreadable).
fn read_tips(path: &Utf8Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|l| is_oid(l))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Write `tips` to `path`, one a line, through a file renamed over it (a
/// process killed meanwhile leaves the old list or the new one). Best
/// effort, as the marker always was: a store whose directory cannot be
/// written still fetches.
fn write_tips(path: &Utf8Path, tips: &[String]) {
    let tmp = Utf8PathBuf::from(format!("{path}.tmp"));
    let body: String = tips.iter().map(|t| format!("{t}\n")).collect();
    if std::fs::write(&tmp, body).is_ok() && std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Print a note about where the store lives (once per process), and keep
/// it for [`store_notes`].
fn store_note(note: String) {
    let Ok(mut notes) = STORE_NOTES.lock() else {
        return;
    };
    if !notes.contains(&note) {
        eprintln!("vci: note: {note}");
        notes.push(note);
    }
}

static STORE_NOTES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Key snapshots recently built for a repository, reused across fetch/push/
/// prefetch/hydrate in the same process (capped at 4 commits per repo root,
/// newest first).
type SnapshotCacheEntry = Vec<(String, std::sync::Arc<KeySnapshot>)>;

static KEY_SNAPSHOTS: std::sync::Mutex<BTreeMap<Utf8PathBuf, SnapshotCacheEntry>> =
    std::sync::Mutex::new(BTreeMap::new());

/// Repositories whose plan is reading promised rows whose blobs are already
/// here, while hydrate resolves those rows beside the verdicts.
static READ_PROMISED_BLOBS: std::sync::Mutex<BTreeSet<Utf8PathBuf>> =
    std::sync::Mutex::new(BTreeSet::new());

fn snapshot_lock() -> std::sync::MutexGuard<'static, BTreeMap<Utf8PathBuf, SnapshotCacheEntry>> {
    KEY_SNAPSHOTS.lock().unwrap_or_else(|p| p.into_inner())
}

#[doc(hidden)]
pub fn clear_snapshot_cache_for_test(root: &Utf8Path) {
    snapshot_lock().remove(root);
}

#[doc(hidden)]
pub fn snapshot_cache_len_for_test(root: &Utf8Path) -> usize {
    snapshot_lock().get(root).map_or(0, Vec::len)
}

fn promised_read_lock() -> std::sync::MutexGuard<'static, BTreeSet<Utf8PathBuf>> {
    READ_PROMISED_BLOBS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Let reads of `root` return a promised row's blob when that blob is
/// already in the object database. With this off, a promised row still
/// reads as not fetched. The plan turns this on after prefetch and off
/// once hydrate has resolved the rows.
pub fn set_read_promised_blobs(root: &Utf8Path, on: bool) {
    let mut set = promised_read_lock();
    if on {
        set.insert(root.to_owned());
    } else {
        set.remove(root);
    }
}

/// Whether [`set_read_promised_blobs`] is on for `root`.
pub fn reads_promised_blobs(root: &Utf8Path) -> bool {
    promised_read_lock().contains(root)
}

fn remember_snapshot(root: &Utf8Path, commit: &str, snap: &KeySnapshot) {
    let mut guard = snapshot_lock();
    let list = guard.entry(root.to_owned()).or_default();
    if let Some(pos) = list.iter().position(|(c, _)| c == commit) {
        let entry = list.remove(pos);
        list.insert(0, entry);
    } else {
        list.insert(0, (commit.to_owned(), std::sync::Arc::new(snap.clone())));
        list.truncate(4);
    }
}

fn cached_snapshot(root: &Utf8Path, commit: &str) -> Option<std::sync::Arc<KeySnapshot>> {
    let guard = snapshot_lock();
    let list = guard.get(root)?;
    list.iter()
        .find(|(at, _)| at == commit)
        .map(|(_, snap)| std::sync::Arc::clone(snap))
}

fn cached_snapshot_blob(root: &Utf8Path, target: &Target, key: &str) -> Option<String> {
    let guard = snapshot_lock();
    let (_, snap) = guard.get(root)?.first()?;
    let k = Key {
        target_type: target.target_type().clone(),
        target_value: target.value().unwrap_or("").to_owned(),
        key: key.to_owned(),
    };
    snap.value_blobs.get(&k).cloned()
}

fn local_meta_commit_fast(store: &AttestStore<'_>) -> Option<String> {
    let ns = store.namespace().ok()?;
    let local_ref = format!("refs/{ns}/local/main");
    if let Ok(store_dir) = store.store_dir()
        && let Ok(text) = std::fs::read_to_string(store_dir.join(&local_ref))
    {
        let trimmed = text.trim();
        if is_oid(trimmed) {
            return Some(trimmed.to_owned());
        }
    }
    store.read_ref(&local_ref).ok().flatten()
}

fn snapshot_blob(root: &Utf8Path, target: &Target, key: &str) -> Option<String> {
    if let Some(oid) = cached_snapshot_blob(root, target, key) {
        return Some(oid);
    }
    let needs_load = snapshot_lock().get(root).is_none_or(|list| list.is_empty());
    if needs_load && let Ok(repo) = crate::Repo::discover(root) {
        let store = AttestStore::new(&repo);
        if let Some(local) = local_meta_commit_fast(&store) {
            if let Ok(path) = git_meta_lib::tree_paths::tree_path(target, key)
                && let Some(mut reader) = crate::gix_read::BlobReader::open(root)
                && let Some(root_tree) = reader.commit_tree_id(&local)
                && let Some(found) = reader.lookup_blob_in_tree(root_tree, &path)
            {
                return found;
            }
            if let Ok(snap) = store.snapshot_keys(&local) {
                remember_snapshot(root, &local, &snap);
            }
        }
    }
    cached_snapshot_blob(root, target, key)
}

/// The notes this process printed about a linked worktree's store left by
/// a vci before 2.7.33 (for tests).
#[doc(hidden)]
pub fn store_notes() -> Vec<String> {
    STORE_NOTES.lock().map(|n| n.clone()).unwrap_or_default()
}

static VALUE_ROUND_TRIPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many round trips to a remote this process made for values (one per
/// batch of blobs fetched, however many `git fetch` processes it ran at
/// once): `vci plan` prints those made after its first verdicts under
/// `VCI_TIMING` (2.10.1).
pub fn value_round_trips() -> u64 {
    VALUE_ROUND_TRIPS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// What the hydrations of one exchange share (see
/// [`AttestStore::hydrate_ctx`]).
struct HydrateCtx {
    /// The store's rows whose values are not fetched yet, less those a
    /// round of this exchange resolved.
    promised: BTreeSet<Key>,
    local_ref: String,
    /// The local metadata tree's keys and blobs, listed by the first round
    /// that fetches anything.
    snap: Option<std::sync::Arc<KeySnapshot>>,
}

/// Attestation store backed by git-meta in a repository.
#[derive(Debug, Clone, Copy)]
pub struct AttestStore<'a> {
    repo: &'a Repo,
}

/// Which auxiliary git-meta tables held rows when a write batch's `BEGIN
/// IMMEDIATE` transaction opened. Batched vci writes never insert into these
/// tables, so empty ones skip their per-key cleanup `DELETE`s.
#[derive(Clone, Copy)]
struct BatchTables {
    has_list_values: bool,
    has_set_values: bool,
    has_list_tombstones: bool,
    has_set_tombstones: bool,
}

impl Default for BatchTables {
    fn default() -> Self {
        Self {
            has_list_values: true,
            has_set_values: true,
            has_list_tombstones: true,
            has_set_tombstones: true,
        }
    }
}

impl BatchTables {
    fn inspect(db: &rusqlite::Connection) -> Self {
        let exists = |sql: &str| {
            db.query_row(sql, [], |r| r.get::<_, bool>(0))
                .unwrap_or(true)
        };
        Self {
            has_list_values: exists("SELECT EXISTS (SELECT 1 FROM list_values)"),
            has_set_values: exists("SELECT EXISTS (SELECT 1 FROM set_values)"),
            has_list_tombstones: exists(
                "SELECT EXISTS (SELECT 1 FROM tombstones WHERE tombstone_type = 'list_entry')",
            ),
            has_set_tombstones: exists(
                "SELECT EXISTS (SELECT 1 FROM tombstones WHERE tombstone_type = 'set_member')",
            ),
        }
    }
}

struct BatchStamp {
    target: Target,
    key: String,
    log_rowid: Option<i64>,
    log_ts: Option<i64>,
}

struct DedupStamp<'s> {
    ty: &'s str,
    val: &'s str,
    key: &'s str,
    log_rowid: Option<i64>,
    log_ts: Option<i64>,
}

/// The session and store connection a batch of writes on this thread
/// shares ([`AttestStore::batch`], 2.7.15), for the repository whose root
/// is the first field.
///
/// 2.8: the batch's writes are one transaction on `db`, opened by the
/// first write and committed when the batch finishes (storing 1,200 units
/// was 4,800 commits on two connections, 0.7 s, before).
struct BatchConns {
    root: Utf8PathBuf,
    email: String,
    /// Opened lazily only when `current_is` encounters a `is_git_ref`/
    /// `is_promised` row or when a caller invokes `write_session()`.
    session: Option<std::rc::Rc<Session>>,
    db: Option<(Utf8PathBuf, rusqlite::Connection)>,
    /// True when the store file did not exist when `batch()` started: defer
    /// creating `git-meta.sqlite` until the first write so empty batches do
    /// zero disk I/O and first-write batches create the v6 schema + write all
    /// rows in ONE transaction + ONE durable checkpoint (3 fsyncs, no
    /// `git_meta_lib::Session::open`).
    lazy_init: bool,
    /// True when `db` was opened via `open_db_rw_for_bulk()` on a fresh empty
    /// database and still needs the v6 schema created inside the batch's
    /// `BEGIN IMMEDIATE` transaction.
    needs_schema_init: bool,
    /// `SESSION_LOCK` held across fresh-store schema creation and its initial
    /// durable checkpoint so concurrent openers never observe an uninitialized
    /// database.
    session_lock: Option<std::fs::File>,
    /// Sibling staged copy for bulk-remove batches on an idle warm DB:
    /// mutations run directly in `journal_mode = OFF; locking_mode = EXCLUSIVE`
    /// without WAL double-write, then publish atomically via
    /// [`AttestStore::publish_staged_warm_batch`] after re-verifying the live
    /// DB stamp and absence of `-wal`/`-shm` sidecars.
    staged: Option<(tempfile::NamedTempFile, LiveDbStamp)>,
    /// Batches opened on this thread and not finished (an inner one joins
    /// the outer).
    depth: usize,
    /// Whether the transaction is open on `db`.
    open: bool,
    /// Whether `PRAGMA synchronous = OFF` was set for the batch transaction so
    /// the single authoritative WAL+DB fsync happens during the immediately
    /// following `PRAGMA wal_checkpoint(TRUNCATE)` instead of syncing the WAL
    /// twice.
    sync_deferred: bool,
    /// Auxiliary table presence observed once the transaction began.
    tables: BatchTables,
    /// The keys written, stamped once the transaction has committed (see
    /// [`AttestStore::stamp_written`]).
    stamps: Vec<BatchStamp>,
    /// True once `vci_cover_gone_rows` was dropped inside this batch's
    /// `BEGIN IMMEDIATE` transaction by a bulk `remove_keys_batch` call;
    /// recreated once before `COMMIT` (or rolled back automatically on abort).
    cover_trigger_dropped: bool,
    /// Deferred `'rm'` rows for `metadata_log` accumulated by
    /// `remove_keys_batch`, flushed in sorted 250-row chunks at `stamp_ts`
    /// right before `COMMIT` (or earlier if a `put` or `write_session` runs
    /// in the same batch) so pure-remove batches never rewrite `metadata_log`
    /// or `idx_metadata_log_timestamp` a second time in `stamp_batch_in_tx`.
    pending_rm_logs: Vec<(String, String, String)>,
    /// Why the batch cannot commit: SQLite rolled its transaction back.
    broken: Option<String>,
}

struct BatchSession<'a, 'r> {
    store: &'a AttestStore<'r>,
    email: &'a str,
    session: &'a mut Option<std::rc::Rc<Session>>,
    cover_trigger_dropped: &'a mut bool,
    pending_rm_logs: &'a mut Vec<(String, String, String)>,
    is_staged: bool,
}

impl BatchSession<'_, '_> {
    fn email(&self) -> &str {
        self.email
    }

    fn session(&mut self) -> Result<&Session, GitError> {
        if self.session.is_none() {
            *self.session = Some(std::rc::Rc::new(self.store.session()?));
        }
        Ok(self.session.as_deref().expect("initialized above"))
    }

    fn flush_pending_rm_logs(
        &mut self,
        db: &rusqlite::Connection,
        written: &mut Vec<BatchStamp>,
    ) -> Result<(), GitError> {
        if self.pending_rm_logs.is_empty() {
            return Ok(());
        }
        let now = now_ms();
        let drained = std::mem::take(self.pending_rm_logs);
        let rowids = insert_rm_metadata_logs_bulk(db, &drained, self.email, now)?;
        for ((ty, val, key), rowid) in drained.into_iter().zip(rowids) {
            if let Ok(target) = target_from_parts(&ty, &val) {
                written.push(BatchStamp {
                    target,
                    key,
                    log_rowid: Some(rowid),
                    log_ts: Some(now),
                });
            }
        }
        Ok(())
    }
}

fn target_from_parts(ty: &str, val: &str) -> Result<Target, GitError> {
    if val.is_empty() {
        Target::parse(ty).map_err(meta_err)
    } else {
        Target::parse(&format!("{ty}:{val}")).map_err(meta_err)
    }
}

fn insert_rm_metadata_logs_bulk(
    db: &rusqlite::Connection,
    rows: &[(String, String, String)],
    email: &str,
    timestamp: i64,
) -> Result<Vec<i64>, GitError> {
    use std::fmt::Write as _;
    const CHUNK: usize = 250;
    let mut rowids = Vec::with_capacity(rows.len());
    for chunk in rows.chunks(CHUNK) {
        let mut log_sql = String::with_capacity(140 + chunk.len() * 28);
        log_sql.push_str(
            "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) VALUES ",
        );
        let mut log_params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(2 + chunk.len() * 3);
        log_params.push(&email);
        log_params.push(&timestamp);
        for (i, (ty, val, key)) in chunk.iter().enumerate() {
            if i > 0 {
                log_sql.push(',');
            }
            let p = 3 + i * 3;
            let _ = write!(log_sql, "(?{p},?{},?{},'','','rm',?1,?2)", p + 1, p + 2);
            log_params.push(ty);
            log_params.push(val);
            log_params.push(key);
        }
        log_sql.push_str(" RETURNING rowid");
        let mut stmt = db.prepare(&log_sql).map_err(write_err)?;
        let iter = stmt
            .query_map(log_params.as_slice(), |r| r.get::<_, i64>(0))
            .map_err(write_err)?;
        for r in iter {
            rowids.push(r.map_err(write_err)?);
        }
    }
    Ok(rowids)
}

fn recreate_cover_gone_rows_trigger(db: &rusqlite::Connection) -> Result<(), GitError> {
    db.execute_batch(
        "CREATE TRIGGER IF NOT EXISTS vci_cover_gone_rows AFTER DELETE ON metadata
           BEGIN INSERT INTO vci_cover_gone VALUES (OLD.target_type, OLD.target_value, OLD.key); END;",
    )
    .map_err(write_err)
}

#[cfg(unix)]
fn apply_sqlite_mmap(db: &rusqlite::Connection) {
    let _ = db.pragma_update(None, "mmap_size", 67_108_864i64);
}

#[cfg(not(unix))]
fn apply_sqlite_mmap(_db: &rusqlite::Connection) {}

/// In-process record of OIDs verified to have landed in `.git/objects/pack`
/// during `prefetch_ahead_notifying`, validated against the live pack-directory
/// signature so `ensure_blobs_beside` / `ensure_blobs` can skip redundant
/// pack `.idx` scans on the immediately following `hydrate_units_with_objects`.
struct VerifiedPrefetchPack {
    common_dir: std::path::PathBuf,
    pack_sig: String,
    oids: BTreeSet<String>,
}

static VERIFIED_PREFETCH_PACK: std::sync::Mutex<Option<VerifiedPrefetchPack>> =
    std::sync::Mutex::new(None);

fn record_verified_prefetch_pack(
    common_dir: &std::path::Path,
    pack_sig: String,
    oids: BTreeSet<String>,
) {
    if let Ok(mut guard) = VERIFIED_PREFETCH_PACK.lock() {
        *guard = Some(VerifiedPrefetchPack {
            common_dir: common_dir.to_path_buf(),
            pack_sig,
            oids,
        });
    }
}

fn all_verified_in_prefetch_pack(common_dir: &std::path::Path, oids: &BTreeSet<String>) -> bool {
    if oids.is_empty() {
        return true;
    }
    let expected_sig = {
        let Ok(guard) = VERIFIED_PREFETCH_PACK.lock() else {
            return false;
        };
        let Some(entry) = guard.as_ref() else {
            return false;
        };
        if entry.common_dir != common_dir || !oids.iter().all(|o| entry.oids.contains(o)) {
            return false;
        }
        entry.pack_sig.clone()
    };
    crate::gix_read::pack_dir_signature_for_common_dir(common_dir)
        .is_some_and(|live| live == expected_sig)
}

fn verified_in_prefetch_pack(
    common_dir: &std::path::Path,
    oids: &BTreeSet<String>,
) -> BTreeSet<String> {
    if oids.is_empty() {
        return BTreeSet::new();
    }
    let (expected_sig, matched) = {
        let Ok(guard) = VERIFIED_PREFETCH_PACK.lock() else {
            return BTreeSet::new();
        };
        let Some(entry) = guard.as_ref() else {
            return BTreeSet::new();
        };
        if entry.common_dir != common_dir {
            return BTreeSet::new();
        }
        let matched: BTreeSet<String> = oids
            .iter()
            .filter(|o| entry.oids.contains(*o))
            .cloned()
            .collect();
        if matched.is_empty() {
            return BTreeSet::new();
        }
        (entry.pack_sig.clone(), matched)
    };
    if crate::gix_read::pack_dir_signature_for_common_dir(common_dir)
        .is_some_and(|live| live == expected_sig)
    {
        matched
    } else {
        BTreeSet::new()
    }
}

/// Verify `required` are all in the recorded prefetch pack AND partition
/// `local_only` against the same pack under one lock + one pack-dir signature
/// check. Returns `Some(verified_local)` when every OID in `required` is
/// verified, or `None` otherwise.
fn verified_in_prefetch_pack_with_local(
    common_dir: &std::path::Path,
    required: &BTreeSet<String>,
    local_only: &BTreeSet<String>,
) -> Option<BTreeSet<String>> {
    if required.is_empty() && local_only.is_empty() {
        return Some(BTreeSet::new());
    }
    let (expected_sig, matched_local) = {
        let guard = VERIFIED_PREFETCH_PACK.lock().ok()?;
        let entry = guard.as_ref()?;
        if entry.common_dir != common_dir || !required.iter().all(|o| entry.oids.contains(o)) {
            return None;
        }
        let matched: BTreeSet<String> = local_only
            .iter()
            .filter(|o| entry.oids.contains(*o))
            .cloned()
            .collect();
        (entry.pack_sig.clone(), matched)
    };
    crate::gix_read::pack_dir_signature_for_common_dir(common_dir)
        .is_some_and(|live| live == expected_sig)
        .then_some(matched_local)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiveDbStamp {
    file_id: Option<(u64, u64)>,
    db_len: u64,
    db_change_counter: u32,
}

fn read_live_db_stamp(path: &Utf8Path) -> Option<LiveDbStamp> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut file = std::fs::File::open(path.as_std_path()).ok()?;
    let meta = file.metadata().ok()?;
    let db_len = meta.len();
    if db_len < 28 {
        return None;
    }
    file.seek(SeekFrom::Start(24)).ok()?;
    let mut cc = [0u8; 4];
    file.read_exact(&mut cc).ok()?;
    Some(LiveDbStamp {
        file_id: sqlite_file_id_from_meta(&meta),
        db_len,
        db_change_counter: u32::from_be_bytes(cc),
    })
}

type IncrementalPushCheck = (bool, Option<(String, BTreeSet<String>)>);

fn matches_key_segments(seg_path: &str, key: &str) -> bool {
    seg_path.len() == key.len()
        && seg_path.bytes().zip(key.bytes()).all(|(pb, kb)| {
            if kb == b':' {
                pb == b'/'
            } else {
                pb == kb && pb != b'/'
            }
        })
}

fn store_sync_mode() -> &'static str {
    if std::env::var_os("VCI_STORE_SYNC").is_some_and(|v| v == "off")
        || std::env::var_os("CI").is_some_and(|v| !v.is_empty())
    {
        "OFF"
    } else {
        "NORMAL"
    }
}

#[cfg(unix)]
fn sqlite_file_id_from_meta(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn sqlite_file_id_from_meta(_meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Monotonic invalidation token for one SQLite store path:
/// `(global_epoch, path_epoch)`. In-process writes to another store bump only
/// that store's `path_epoch`, preventing cross-repository / parallel-test cache
/// races while preserving exact in-process and external invalidation.
type HydrateEpoch = (u64, u64);

#[derive(Default)]
struct HydrateCache {
    global_epoch: u64,
    next_seq: u64,
    path_epochs: BTreeMap<Utf8PathBuf, u64>,
    entries: BTreeMap<Utf8PathBuf, (u64, std::sync::Arc<CachedHydrateState>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HydrateStamp {
    file_id: Option<(u64, u64)>,
    db_len: u64,
    db_change_counter: u32,
    wal_state: Option<(Option<(u64, u64)>, u64)>,
    shm_hdr: Option<[u8; 48]>,
}

struct CachedHydrateState {
    stamp: HydrateStamp,
    promised: std::sync::Arc<BTreeSet<Key>>,
    promised_units: BTreeSet<(String, String, String)>,
    manifests_promised: bool,
    promised_manifests: BTreeSet<String>,
    promised_objects: BTreeSet<String>,
    resolved_manifest_roots: BTreeMap<(String, String, String), Option<String>>,
    resolved_manifest_bases: BTreeMap<String, Option<String>>,
}

impl CachedHydrateState {
    fn new(
        stamp: HydrateStamp,
        promised: BTreeSet<Key>,
        resolved_manifest_roots: BTreeMap<(String, String, String), Option<String>>,
        resolved_manifest_bases: BTreeMap<String, Option<String>>,
    ) -> Self {
        let mut promised_units = BTreeSet::new();
        let mut promised_manifests = BTreeSet::new();
        let mut promised_objects = BTreeSet::new();
        for k in &promised {
            if k.target_type == TargetType::Project {
                if let Some(root) = parse_manifest_key(&k.key) {
                    promised_manifests.insert(root.to_owned());
                    continue;
                }
                if let Some((_, id)) = parse_object_key(&k.key) {
                    promised_objects.insert(id.to_owned());
                    continue;
                }
            }
            if let Some((tk, _, _)) = parse_key(&k.key) {
                promised_units.insert((
                    k.target_type.as_str().to_owned(),
                    k.target_value.clone(),
                    tk.to_owned(),
                ));
            }
        }
        let manifests_promised = !promised_manifests.is_empty();
        Self {
            stamp,
            promised: std::sync::Arc::new(promised),
            promised_units,
            manifests_promised,
            promised_manifests,
            promised_objects,
            resolved_manifest_roots,
            resolved_manifest_bases,
        }
    }
}

static HYDRATE_STATE_CACHE: std::sync::Mutex<HydrateCache> = std::sync::Mutex::new(HydrateCache {
    global_epoch: 1,
    next_seq: 0,
    path_epochs: BTreeMap::new(),
    entries: BTreeMap::new(),
});

fn hydrate_epoch_for(path: &Utf8Path) -> Option<HydrateEpoch> {
    let cache = HYDRATE_STATE_CACHE.lock().ok()?;
    let path_epoch = cache.path_epochs.get(path).copied().unwrap_or(0);
    Some((cache.global_epoch, path_epoch))
}

fn invalidate_hydrate_cache(path: Option<&Utf8Path>) {
    if let Ok(mut cache) = HYDRATE_STATE_CACHE.lock() {
        match path {
            Some(p) => {
                cache.entries.remove(p);
                let next = cache
                    .path_epochs
                    .get(p)
                    .copied()
                    .unwrap_or(0)
                    .wrapping_add(1);
                // Keep `path_epochs` bounded without disturbing active entries.
                if cache.path_epochs.len() >= 4096 && !cache.path_epochs.contains_key(p) {
                    let active: BTreeSet<Utf8PathBuf> = cache.entries.keys().cloned().collect();
                    cache.path_epochs.retain(|k, _| active.contains(k));
                    if cache.path_epochs.len() >= 4096 {
                        cache.global_epoch = cache.global_epoch.wrapping_add(1);
                        cache.path_epochs.clear();
                    }
                }
                cache.path_epochs.insert(p.to_owned(), next);
            }
            None => {
                cache.global_epoch = cache.global_epoch.wrapping_add(1);
                cache.entries.clear();
                cache.path_epochs.clear();
            }
        }
    }
}

fn lookup_hydrate_state(
    path: &Utf8Path,
    stamp: &HydrateStamp,
) -> Option<std::sync::Arc<CachedHydrateState>> {
    let cache = HYDRATE_STATE_CACHE.lock().ok()?;
    let (_, entry) = cache.entries.get(path)?;
    (entry.stamp == *stamp).then(|| std::sync::Arc::clone(entry))
}

fn store_hydrate_state(path: &Utf8Path, read_epoch: HydrateEpoch, state: CachedHydrateState) {
    // Only publish if no write/invalidation for this store (or global clear)
    // raced after `read_epoch` was sampled.
    if let Ok(mut cache) = HYDRATE_STATE_CACHE.lock() {
        let cur_epoch = (
            cache.global_epoch,
            cache.path_epochs.get(path).copied().unwrap_or(0),
        );
        if cur_epoch != read_epoch {
            return;
        }
        const MAX_HYDRATE_CACHE_ENTRIES: usize = 64;
        if cache.entries.len() >= MAX_HYDRATE_CACHE_ENTRIES
            && !cache.entries.contains_key(path)
            && let Some(oldest_key) = cache
                .entries
                .iter()
                .min_by_key(|(_, (seq, _))| *seq)
                .map(|(k, _)| k.clone())
        {
            cache.entries.remove(&oldest_key);
        }
        cache.next_seq = cache.next_seq.wrapping_add(1);
        let seq = cache.next_seq;
        cache
            .entries
            .insert(path.to_owned(), (seq, std::sync::Arc::new(state)));
    }
}

fn hydrate_stamp_for_ro(db: &PooledRo) -> Option<(HydrateStamp, HydrateEpoch)> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let epoch = hydrate_epoch_for(&db.path)?;
    let mut file = std::fs::File::open(db.path.as_std_path()).ok()?;
    let meta = file.metadata().ok()?;
    let file_id = sqlite_file_id_from_meta(&meta);
    if file_id != db.file_id {
        return None;
    }
    let db_len = meta.len();
    if db_len < 28 {
        return None;
    }
    file.seek(SeekFrom::Start(24)).ok()?;
    let mut cc = [0u8; 4];
    file.read_exact(&mut cc).ok()?;
    let db_change_counter = u32::from_be_bytes(cc);

    let wal_path = format!("{}-wal", db.path);
    let wal_state = match std::fs::metadata(&wal_path) {
        Ok(wm) => Some((sqlite_file_id_from_meta(&wm), wm.len())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    let shm_hdr = if wal_state.is_some_and(|(_, len)| len > 0) {
        let shm_path = format!("{}-shm", db.path);
        let mut sf = std::fs::File::open(&shm_path).ok()?;
        let mut raw = [0u8; 96];
        sf.read_exact(&mut raw).ok()?;
        if raw[..48] != raw[48..96] {
            return None;
        }
        let mut hdr = [0u8; 48];
        hdr.copy_from_slice(&raw[..48]);
        Some(hdr)
    } else {
        None
    };

    Some((
        HydrateStamp {
            file_id,
            db_len,
            db_change_counter,
            wal_state,
            shm_hdr,
        },
        epoch,
    ))
}

struct CachedRoConn {
    path: Utf8PathBuf,
    file_id: Option<(u64, u64)>,
    has_all_four: bool,
    conn: rusqlite::Connection,
}

struct CachedRwConn {
    path: Utf8PathBuf,
    file_id: Option<(u64, u64)>,
    conn: rusqlite::Connection,
}

struct RoScopeState {
    path: Utf8PathBuf,
    file_id: Option<(u64, u64)>,
    has_all_four: bool,
    conn: Option<rusqlite::Connection>,
    depth: usize,
}

struct RoScopeGuard {
    active: bool,
}

impl Drop for RoScopeGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let leftover = RO_SCOPE.with(|s| {
            let mut s = s.borrow_mut();
            if let Some(state) = s.as_mut() {
                if state.depth > 1 {
                    state.depth -= 1;
                    None
                } else {
                    s.take()
                }
            } else {
                None
            }
        });
        if let Some(RoScopeState {
            path,
            file_id,
            has_all_four,
            conn: Some(conn),
            ..
        }) = leftover
        {
            SHARED_RO.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_none() {
                    *slot = Some(CachedRoConn {
                        path,
                        file_id,
                        has_all_four,
                        conn,
                    });
                }
            });
        }
    }
}

pub(crate) struct PooledRo {
    path: Utf8PathBuf,
    file_id: Option<(u64, u64)>,
    has_all_four: bool,
    from_rw: bool,
    conn: Option<rusqlite::Connection>,
}

impl std::ops::Deref for PooledRo {
    type Target = rusqlite::Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("PooledRo connection active")
    }
}

impl Drop for PooledRo {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        if self.from_rw {
            SHARED_RW.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.is_none() {
                    *slot = Some(CachedRwConn {
                        path: self.path.clone(),
                        file_id: self.file_id,
                        conn,
                    });
                }
            });
            return;
        }
        let returned_to_scope = RO_SCOPE.with(|s| {
            let mut s = s.borrow_mut();
            if let Some(state) = s.as_mut()
                && state.path == self.path
                && state.conn.is_none()
            {
                state.file_id = self.file_id;
                state.has_all_four = self.has_all_four;
                state.conn = Some(conn);
                None
            } else {
                Some(conn)
            }
        });
        if let Some(conn) = returned_to_scope {
            SHARED_RO.with(|cell| {
                let mut slot = cell.borrow_mut();
                *slot = Some(CachedRoConn {
                    path: self.path.clone(),
                    file_id: self.file_id,
                    has_all_four: self.has_all_four,
                    conn,
                });
            });
        }
    }
}

thread_local! {
    static BATCH: std::cell::RefCell<Option<BatchConns>> = const { std::cell::RefCell::new(None) };
    static RO_SCOPE: std::cell::RefCell<Option<RoScopeState>> = const { std::cell::RefCell::new(None) };
    static SHARED_RO: std::cell::RefCell<Option<CachedRoConn>> = const { std::cell::RefCell::new(None) };
    static SHARED_RW: std::cell::RefCell<Option<CachedRwConn>> = const { std::cell::RefCell::new(None) };
}

/// Evict this thread's idle cached SQLite connections (called when a `Repo`
/// drops so no fd outlives the repository handle, and before destructive store
/// operations such as `VACUUM` or `Session::open`).
pub(crate) fn clear_thread_sqlite_caches_for_root(_root: &Utf8Path) {
    SHARED_RO.with(|cell| {
        *cell.borrow_mut() = None;
    });
    SHARED_RW.with(|cell| {
        *cell.borrow_mut() = None;
    });
    clear_config_stamp_cache();
}

fn sqlite_ro_tables(c: &rusqlite::Connection) -> rusqlite::Result<(bool, bool)> {
    c.query_row(
        "SELECT COALESCE(SUM(CASE WHEN name = 'metadata' THEN 1 ELSE 0 END), 0), COUNT(*) \
         FROM sqlite_master WHERE type = 'table' \
         AND name IN ('metadata', 'tombstones', 'metadata_log', 'sync_state')",
        [],
        |r| Ok((r.get::<_, i64>(0)? > 0, r.get::<_, i64>(1)? >= 4)),
    )
}

fn open_shared_ro(path: &Utf8Path, require_all_four: bool) -> Result<Option<PooledRo>, GitError> {
    let from_scope = RO_SCOPE.with(|s| {
        let mut s = s.borrow_mut();
        let state = s.as_mut().filter(|st| st.path == path)?;
        let conn = state.conn.take()?;
        Some((state.file_id, state.has_all_four, conn))
    });
    if let Some((file_id, mut has_all_four, conn)) = from_scope {
        if require_all_four && !has_all_four {
            let (_, all_four) = sqlite_ro_tables(&conn).map_err(|e| sql_err(path, e))?;
            has_all_four = all_four;
            if !has_all_four {
                return Ok(None);
            }
        }
        return Ok(Some(PooledRo {
            path: path.to_owned(),
            file_id,
            has_all_four,
            from_rw: false,
            conn: Some(conn),
        }));
    }
    let meta = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            SHARED_RO.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.as_ref().is_some_and(|c| c.path == path) {
                    *slot = None;
                }
            });
            SHARED_RW.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.as_ref().is_some_and(|c| c.path == path) {
                    *slot = None;
                }
            });
            return Ok(None);
        }
        Err(e) => return Err(GitError::Store(format!("cannot read {path}: {e}"))),
        Ok(m) if m.len() == 0 => {
            SHARED_RO.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.as_ref().is_some_and(|c| c.path == path) {
                    *slot = None;
                }
            });
            SHARED_RW.with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.as_ref().is_some_and(|c| c.path == path) {
                    *slot = None;
                }
            });
            return Ok(None);
        }
        Ok(m) => m,
    };
    let file_id = sqlite_file_id_from_meta(&meta);
    // Prefer an already-open RW connection cached on this thread (e.g. stashed
    // by `BatchGuard::finish_without_checkpoint`, `record_post_serialize_meta`,
    // or `push_impl`) so read-only queries share the exact same SQLite handle
    // without opening a second fd or pinning WAL checkpoints.
    let from_shared_rw = SHARED_RW.with(|cell| {
        let mut slot = cell.borrow_mut();
        let matches = slot
            .as_ref()
            .is_some_and(|c| c.path == path && c.file_id == file_id);
        if matches { slot.take() } else { None }
    });
    if let Some(CachedRwConn {
        path,
        file_id,
        conn,
    }) = from_shared_rw
    {
        return Ok(Some(PooledRo {
            path,
            file_id,
            has_all_four: true,
            from_rw: true,
            conn: Some(conn),
        }));
    }
    let from_shared = SHARED_RO.with(|cell| {
        let mut slot = cell.borrow_mut();
        let matches = slot
            .as_ref()
            .is_some_and(|c| c.path == path && c.file_id == file_id);
        if matches { slot.take() } else { None }
    });
    if let Some(CachedRoConn {
        path,
        file_id,
        mut has_all_four,
        conn,
    }) = from_shared
    {
        if require_all_four && !has_all_four {
            let (_, all_four) = sqlite_ro_tables(&conn).map_err(|e| sql_err(&path, e))?;
            has_all_four = all_four;
            if !has_all_four {
                return Ok(None);
            }
        }
        return Ok(Some(PooledRo {
            path,
            file_id,
            has_all_four,
            from_rw: false,
            conn: Some(conn),
        }));
    }
    use rusqlite::OpenFlags;
    let uri = |immutable: bool| {
        let mut p = String::from("file:");
        for ch in path.as_str().chars() {
            match ch {
                '%' => p.push_str("%25"),
                '?' => p.push_str("%3f"),
                '#' => p.push_str("%23"),
                c => p.push(c),
            }
        }
        if immutable {
            p.push_str("?immutable=1");
        }
        p
    };
    let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let try_open_rw = |spec: &str| -> rusqlite::Result<(rusqlite::Connection, bool, bool)> {
        let c = rusqlite::Connection::open_with_flags(spec, rw_flags)?;
        let _ = c.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        );
        c.busy_timeout(Duration::from_secs(5))?;
        c.pragma_update(None, "query_only", true)?;
        apply_sqlite_mmap(&c);
        let (has_meta, has_all_four) = sqlite_ro_tables(&c)?;
        Ok((c, has_meta, has_all_four))
    };
    let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let try_open_ro = |spec: &str| -> rusqlite::Result<(rusqlite::Connection, bool, bool)> {
        let c = rusqlite::Connection::open_with_flags(spec, ro_flags)?;
        c.busy_timeout(Duration::from_secs(5))?;
        apply_sqlite_mmap(&c);
        let (has_meta, has_all_four) = sqlite_ro_tables(&c)?;
        Ok((c, has_meta, has_all_four))
    };
    let base_uri = uri(false);
    let (conn, has_meta, has_all_four, opened_rw) = match try_open_rw(&base_uri) {
        Ok((c, has_meta, has_all_four)) => (c, has_meta, has_all_four, true),
        Err(_) => match try_open_ro(&base_uri) {
            Ok((c, has_meta, has_all_four)) => (c, has_meta, has_all_four, false),
            Err(first) => {
                let (c, has_meta, has_all_four) = try_open_ro(&uri(true)).map_err(|second| {
                    GitError::Store(format!(
                        "cannot open {path} read-only: {first} (and as an immutable file: {second})"
                    ))
                })?;
                (c, has_meta, has_all_four, false)
            }
        },
    };
    if !has_meta || (require_all_four && !has_all_four) {
        return Ok(None);
    }
    Ok(Some(PooledRo {
        path: path.to_owned(),
        file_id,
        has_all_four,
        from_rw: opened_rw && has_all_four,
        conn: Some(conn),
    }))
}

/// Borrow this thread's shared read-only SQLite connection for `path` (opening
/// it once when absent or when the file's inode changed).
pub(crate) fn borrow_shared_ro(path: &Utf8Path) -> Result<Option<PooledRo>, GitError> {
    open_shared_ro(path, false)
}

/// While alive, [`AttestStore`]'s writes on this thread share one git-meta
/// session and one store connection, in one transaction:
/// [`BatchGuard::finish`] commits it. Dropping it commits too, ignoring a
/// failure.
pub struct BatchGuard {
    /// The root of the repository whose batch this is; `None` when another
    /// repository's batch was open on this thread (this one's writes then
    /// commit one by one).
    root: Option<Utf8PathBuf>,
    _not_send: std::marker::PhantomData<*const ()>,
}

/// Local metadata ref update deferred until the enclosing write batch commits.
pub struct PendingLocalRef {
    _lock: std::fs::File,
    local_ref: String,
    old: String,
    new: String,
}

impl PendingLocalRef {
    /// Apply the compare-and-swap update after the batch transaction has
    /// committed, while still holding the exchange lock.
    pub fn commit(self, store: &AttestStore<'_>) -> Result<(), GitError> {
        let _gix_scope = crate::gix_read::repo_scope(store.repo.root());
        store.cas_ref(
            &self.local_ref,
            Some(&self.new),
            &self.old,
            "vci: drop old deletion records",
        )
    }
}

/// Result of committing a write batch together with WAL truncation and
/// optional incremental compaction on the same SQLite connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchCompactOutcome {
    /// The WAL was truncated cleanly and any needed incremental vacuum ran
    /// (`Some((before, after))` when pages were freed).
    Done(Option<(u64, u64)>),
    /// A full `VACUUM` is needed (which requires dropping pooled readers
    /// first) or another reader kept the WAL from truncating. Carries any
    /// bytes already freed by incremental vacuum.
    NeedsStoreCompact(Option<(u64, u64)>),
}

impl BatchGuard {
    /// End the batch: commit its writes (the outermost batch only), then
    /// Commit the batch's writes as one transaction, stamp them before
    /// `COMMIT`, and truncate the WAL. After an `Err`, none of its writes is
    /// stored. Stamping loses no write when it fails: that is a warning in
    /// `Ok`.
    pub fn finish(mut self) -> Result<Vec<String>, GitError> {
        self.end(true)
    }

    /// Commit the batch's writes and stamp them before `COMMIT`, leaving WAL
    /// checkpointing to a caller that will immediately follow with additional
    /// writes and a final `compact_store` checkpoint (such as `vci prune`).
    pub fn finish_without_checkpoint(mut self) -> Result<Vec<String>, GitError> {
        self.end(false)
    }

    /// Commit the batch's writes, stamp them before `COMMIT`, run incremental
    /// vacuum when due, and truncate the WAL once on the same RW connection so
    /// callers like `vci prune` avoid opening a second RW connection and
    /// paying a second WAL close-checkpoint.
    pub fn finish_and_compact(mut self) -> Result<(Vec<String>, BatchCompactOutcome), GitError> {
        let Some(root) = self.root.take() else {
            return Ok((Vec::new(), BatchCompactOutcome::NeedsStoreCompact(None)));
        };
        let conns = BATCH.with(|b| {
            let mut b = b.borrow_mut();
            match b.as_mut() {
                Some(c) if c.root == root && c.depth > 1 => {
                    c.depth -= 1;
                    None
                }
                Some(c) if c.root == root => b.take(),
                _ => None,
            }
        });
        let Some(BatchConns {
            email,
            db: Some((path, db)),
            session_lock: _session_lock,
            staged,
            open,
            sync_deferred,
            stamps,
            cover_trigger_dropped,
            pending_rm_logs,
            broken,
            ..
        }) = conns
        else {
            return Ok((Vec::new(), BatchCompactOutcome::NeedsStoreCompact(None)));
        };
        if let Some(why) = broken {
            return Err(GitError::Store(why));
        }
        if !open {
            return Ok((Vec::new(), BatchCompactOutcome::NeedsStoreCompact(None)));
        }
        let _s = vci_core::span!(
            info,
            "vci.git_meta",
            op = "batch_finish",
            stamps = stamps.len() + pending_rm_logs.len()
        );
        if cover_trigger_dropped && let Err(e) = recreate_cover_gone_rows_trigger(&db) {
            let _ = db.execute_batch("ROLLBACK");
            return Err(e);
        }
        let dedup = AttestStore::dedup_batch_stamps(&stamps);
        let stamp_ts = now_ms();
        if !pending_rm_logs.is_empty()
            && let Err(e) = insert_rm_metadata_logs_bulk(&db, &pending_rm_logs, &email, stamp_ts)
        {
            let _ = db.execute_batch("ROLLBACK");
            return Err(e);
        }
        let mut warnings = Vec::new();
        if !dedup.is_empty()
            && let Err(e) = AttestStore::stamp_batch_in_tx(&path, &db, &dedup, stamp_ts)
        {
            warnings.push(format!(
                "stamping the {} write(s) of the batch after its commit: {e}; they are stored, but a push that ran during the batch may have left them out",
                stamps.len()
            ));
        }
        if let Err(e) = db.execute_batch("COMMIT") {
            let _ = db.execute_batch("ROLLBACK");
            return Err(write_err(e));
        }
        invalidate_hydrate_cache(Some(&path));
        AttestStore::clear_ro_scope();
        if let Some((tmp, pre_stamp)) = staged {
            let outcome = match sqlite_vacuum_plan(&db) {
                Ok(Some((before, true))) => {
                    let vacuumed = (|| -> rusqlite::Result<(u64, u64)> {
                        let mut stmt = db.prepare("PRAGMA incremental_vacuum")?;
                        let mut rows = stmt.query([])?;
                        while rows.next()?.is_some() {}
                        let page = db
                            .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))?
                            .max(0) as u64;
                        let pages = db
                            .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))?
                            .max(0) as u64;
                        Ok((before, pages * page))
                    })();
                    match vacuumed {
                        Ok(sizes) => BatchCompactOutcome::Done(Some(sizes)),
                        Err(_) => BatchCompactOutcome::NeedsStoreCompact(None),
                    }
                }
                Ok(Some((_, false))) => BatchCompactOutcome::NeedsStoreCompact(None),
                Ok(None) => BatchCompactOutcome::Done(None),
                Err(_) => BatchCompactOutcome::NeedsStoreCompact(None),
            };
            AttestStore::publish_staged_warm_batch(
                db,
                tmp,
                &path,
                pre_stamp,
                store_sync_mode() != "OFF",
            )?;
            invalidate_hydrate_cache(Some(&path));
            return Ok((warnings, outcome));
        }
        let _ = db.busy_timeout(Duration::from_millis(100));
        let outcome = match sqlite_vacuum_plan(&db) {
            Ok(Some((before, true))) => {
                // Incremental mode: run `PRAGMA incremental_vacuum` while
                // `synchronous = OFF` and `wal_autocheckpoint = 0` are still
                // active, then restore `synchronous = NORMAL` once right before
                // the single durable `PRAGMA wal_checkpoint(TRUNCATE)`.
                let vacuumed = (|| -> rusqlite::Result<(u64, u64)> {
                    let mut stmt = db.prepare("PRAGMA incremental_vacuum")?;
                    let mut rows = stmt.query([])?;
                    while rows.next()?.is_some() {}
                    let page = db
                        .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))?
                        .max(0) as u64;
                    let pages = db
                        .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))?
                        .max(0) as u64;
                    Ok((before, pages * page))
                })();
                if sync_deferred {
                    let _ = db.pragma_update(None, "synchronous", "NORMAL");
                }
                let ckpt = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                });
                let busy = match ckpt {
                    Ok((0, log, done)) if done >= log => 0,
                    _ => {
                        if sync_deferred {
                            AttestStore::sync_wal_file(&path);
                        }
                        1
                    }
                };
                match vacuumed {
                    Ok(sizes) if busy == 0 => BatchCompactOutcome::Done(Some(sizes)),
                    Ok(sizes) => BatchCompactOutcome::NeedsStoreCompact(Some(sizes)),
                    Err(_) => BatchCompactOutcome::NeedsStoreCompact(None),
                }
            }
            Ok(Some((_, false))) => {
                // Non-incremental DB above threshold needs full `VACUUM` after
                // dropping any pooled readers; leave WAL checkpoint to it.
                if sync_deferred {
                    let _ = db.pragma_update(None, "synchronous", "NORMAL");
                    AttestStore::sync_wal_file(&path);
                }
                BatchCompactOutcome::NeedsStoreCompact(None)
            }
            Ok(None) => {
                if sync_deferred {
                    let _ = db.pragma_update(None, "synchronous", "NORMAL");
                }
                let ckpt = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                });
                if matches!(ckpt, Ok((0, log, done)) if done >= log) {
                    BatchCompactOutcome::Done(None)
                } else {
                    if sync_deferred {
                        AttestStore::sync_wal_file(&path);
                    }
                    BatchCompactOutcome::NeedsStoreCompact(None)
                }
            }
            Err(_) => {
                AttestStore::checkpoint_wal_durable(&path, &db, sync_deferred);
                BatchCompactOutcome::NeedsStoreCompact(None)
            }
        };
        if matches!(outcome, BatchCompactOutcome::Done(_)) {
            let _ = db.pragma_update(None, "wal_autocheckpoint", 1000);
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
            AttestStore::stash_rw(path, db);
        }
        Ok((warnings, outcome))
    }

    fn end(&mut self, checkpoint: bool) -> Result<Vec<String>, GitError> {
        let Some(root) = self.root.take() else {
            return Ok(Vec::new());
        };
        let conns = BATCH.with(|b| {
            let mut b = b.borrow_mut();
            match b.as_mut() {
                Some(c) if c.root == root && c.depth > 1 => {
                    c.depth -= 1;
                    None
                }
                Some(c) if c.root == root => b.take(),
                _ => None,
            }
        });
        let Some(BatchConns {
            email,
            db: Some((path, db)),
            session_lock: _session_lock,
            staged,
            open,
            sync_deferred,
            stamps,
            cover_trigger_dropped,
            pending_rm_logs,
            broken,
            ..
        }) = conns
        else {
            return Ok(Vec::new());
        };
        if let Some(why) = broken {
            return Err(GitError::Store(why));
        }
        if !open {
            if staged.is_none() {
                let _ = db.set_db_config(
                    rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                    true,
                );
                AttestStore::stash_rw(path, db);
            }
            return Ok(Vec::new());
        }
        let _s = vci_core::span!(
            info,
            "vci.git_meta",
            op = "batch_finish",
            stamps = stamps.len() + pending_rm_logs.len()
        );
        if cover_trigger_dropped && let Err(e) = recreate_cover_gone_rows_trigger(&db) {
            let _ = db.execute_batch("ROLLBACK");
            return Err(e);
        }
        let dedup = AttestStore::dedup_batch_stamps(&stamps);
        let stamp_ts = now_ms();
        if !pending_rm_logs.is_empty()
            && let Err(e) = insert_rm_metadata_logs_bulk(&db, &pending_rm_logs, &email, stamp_ts)
        {
            let _ = db.execute_batch("ROLLBACK");
            return Err(e);
        }
        let mut warnings = Vec::new();
        if !dedup.is_empty()
            && let Err(e) = AttestStore::stamp_batch_in_tx(&path, &db, &dedup, stamp_ts)
        {
            warnings.push(format!(
                "stamping the {} write(s) of the batch after its commit: {e}; they are stored, but a push that ran during the batch may have left them out",
                stamps.len()
            ));
        }
        if let Err(e) = db.execute_batch("COMMIT") {
            let _ = db.execute_batch("ROLLBACK");
            return Err(write_err(e));
        }
        invalidate_hydrate_cache(Some(&path));
        if let Some((tmp, pre_stamp)) = staged {
            AttestStore::clear_ro_scope();
            AttestStore::publish_staged_warm_batch(
                db,
                tmp,
                &path,
                pre_stamp,
                store_sync_mode() != "OFF",
            )?;
            invalidate_hydrate_cache(Some(&path));
            return Ok(warnings);
        }
        if checkpoint {
            // Empty the write-ahead log (best effort, waiting briefly for
            // readers), as the SQLite store does when it closes: the one
            // transaction wrote every page it changed there (20 MB for 1,200
            // units), and a read-only connection still open (the trait store's
            // pooled reader) cannot checkpoint when it closes last, so the log
            // stayed, and the next vci to open the store read all of it first.
            AttestStore::clear_ro_scope();
            AttestStore::checkpoint_wal_durable(&path, &db, sync_deferred);
            let _ = db.pragma_update(None, "wal_autocheckpoint", 1000);
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
            AttestStore::stash_rw(path, db);
        } else {
            if sync_deferred {
                let _ = db.pragma_update(None, "synchronous", "NORMAL");
            }
            // Prevent SQLite from running an implicit close-checkpoint when
            // `db` drops as the last open connection, and stash `db` so an
            // immediately following `push_impl` shares the same handle.
            AttestStore::clear_ro_scope();
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
            AttestStore::stash_rw(path, db);
        }
        Ok(warnings)
    }
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        let _ = self.end(true);
    }
}

// ---- a batch's writes (2.8) ---------------------------------------------------
//
// Inside a batch, vci writes git-meta's tables itself, on the batch's
// connection and in its one transaction, with the statements git-meta's
// `Store::set_with_git_ref` (a string value) and `Store::remove` run
// (git-meta-lib is pinned exactly), as `apply_tombstones_batch` does.

/// Whether `key` on `target` holds exactly the string `text`, as
/// git-meta's `get_value` decodes it. A value kept as a blob or not
/// fetched yet is read through git-meta (it was committed before the
/// batch).
fn current_is(
    db: &rusqlite::Connection,
    session: &mut BatchSession<'_, '_>,
    target: &Target,
    key: &str,
    text: &str,
) -> Result<bool, GitError> {
    use rusqlite::OptionalExtension as _;
    let row: Option<(String, String, bool, bool)> = db
        .prepare_cached(
            "SELECT value, value_type, is_git_ref, is_promised FROM metadata
             WHERE target_type = ?1 AND target_value = ?2 AND key = ?3",
        )
        .and_then(|mut st| {
            st.query_row(
                rusqlite::params![
                    target.target_type().as_str(),
                    target.value().unwrap_or(""),
                    key
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
        })
        .map_err(write_err)?;
    Ok(match row {
        None => false,
        Some((_, vt, _, _)) if vt != "string" => false,
        Some((value, _, true, false)) if session.is_staged => {
            let oid = value.trim();
            if is_oid(oid) {
                let mut oids = BTreeSet::new();
                oids.insert(oid.to_owned());
                session
                    .store
                    .read_blobs(&oids)
                    .ok()
                    .and_then(|blobs| {
                        blobs
                            .get(oid)
                            .map(|b| unwrap_stored_string(stored_blob_text(b)))
                    })
                    .is_some_and(|s| s == text)
            } else {
                false
            }
        }
        Some((_, _, _, true)) if session.is_staged => false,
        Some((_, _, true, _)) | Some((_, _, _, true)) => {
            session
                .session()?
                .target(target)
                .get_value(key)
                .ok()
                .flatten()
                == Some(MetaValue::String(text.to_owned()))
        }
        Some((value, _, false, false)) => {
            serde_json::from_str::<String>(&value).unwrap_or(value) == text
        }
    })
}

/// git-meta's `set` of the string `text` under `key` on `target`, returning
/// the inserted `metadata_log` rowid.
fn set_string_sql(
    db: &rusqlite::Connection,
    tables: BatchTables,
    target: &Target,
    key: &str,
    text: &str,
    email: &str,
    timestamp: i64,
) -> rusqlite::Result<i64> {
    let ty = target.target_type().as_str();
    let value = target.value().unwrap_or("");
    let json = serde_json::to_string(text)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    db.prepare_cached(
        "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref)
         VALUES (?1, ?2, ?3, ?4, 'string', ?5, ?6)
         ON CONFLICT(target_type, target_value, key) DO UPDATE
         SET value = excluded.value, value_type = 'string', last_timestamp = excluded.last_timestamp, is_git_ref = excluded.is_git_ref, is_promised = 0, source_ref = NULL",
    )?
    .execute(rusqlite::params![ty, value, key, json, timestamp, 0i64])?;
    if tables.has_list_values || tables.has_set_values {
        let id: i64 = db
            .prepare_cached(
                "SELECT rowid FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key = ?3",
            )?
            .query_row(rusqlite::params![ty, value, key], |r| r.get(0))?;
        if tables.has_list_values {
            db.prepare_cached("DELETE FROM list_values WHERE metadata_id = ?1")?
                .execute([id])?;
        }
        if tables.has_set_values {
            db.prepare_cached("DELETE FROM set_values WHERE metadata_id = ?1")?
                .execute([id])?;
        }
    }
    if tables.has_set_tombstones {
        db.prepare_cached(
            "DELETE FROM tombstones WHERE tombstone_type = 'set_member' AND target_type = ?1 AND target_value = ?2 AND key = ?3",
        )?
        .execute(rusqlite::params![ty, value, key])?;
    }
    db.prepare_cached(
        "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp)
         VALUES (?1, ?2, ?3, ?4, ?5, 'set', ?6, ?7)",
    )?
    .execute(rusqlite::params![ty, value, key, json, "string", email, timestamp])?;
    let log_rowid = db.last_insert_rowid();
    db.prepare_cached(
        "DELETE FROM tombstones WHERE tombstone_type = 'metadata' AND target_type = ?1 AND target_value = ?2 AND key = ?3",
    )?
    .execute(rusqlite::params![ty, value, key])?;
    Ok(log_rowid)
}

/// git-meta's `remove` of `key` on `target`: `Some(metadata_log_rowid)` when
/// the row existed and was removed.
fn remove_key_sql(
    db: &rusqlite::Connection,
    tables: BatchTables,
    target: &Target,
    key: &str,
    email: &str,
    timestamp: i64,
) -> rusqlite::Result<Option<i64>> {
    use rusqlite::OptionalExtension as _;
    let ty = target.target_type().as_str();
    let value = target.value().unwrap_or("");
    if tables.has_list_values || tables.has_set_values {
        let id: Option<i64> = db
            .prepare_cached(
                "SELECT rowid FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key = ?3",
            )?
            .query_row(rusqlite::params![ty, value, key], |r| r.get(0))
            .optional()?;
        let Some(id) = id else {
            return Ok(None);
        };
        if tables.has_list_values {
            db.prepare_cached("DELETE FROM list_values WHERE metadata_id = ?1")?
                .execute([id])?;
        }
        if tables.has_set_values {
            db.prepare_cached("DELETE FROM set_values WHERE metadata_id = ?1")?
                .execute([id])?;
        }
        if db
            .prepare_cached("DELETE FROM metadata WHERE rowid = ?1")?
            .execute([id])?
            == 0
        {
            return Ok(None);
        }
    } else if db
        .prepare_cached(
            "DELETE FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key = ?3",
        )?
        .execute(rusqlite::params![ty, value, key])?
        == 0
    {
        return Ok(None);
    }
    db.prepare_cached(
        "INSERT INTO tombstones (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email)
         VALUES ('metadata', ?1, ?2, ?3, '', '', ?4, ?5)
         ON CONFLICT(tombstone_type, target_type, target_value, key, entry_id) DO UPDATE
         SET timestamp = excluded.timestamp, email = excluded.email",
    )?
    .execute(rusqlite::params![ty, value, key, timestamp, email])?;
    if tables.has_list_tombstones {
        db.prepare_cached(
            "DELETE FROM tombstones
             WHERE tombstone_type = 'list_entry' AND target_type = ?1 AND target_value = ?2 AND key = ?3",
        )?
        .execute(rusqlite::params![ty, value, key])?;
    }
    db.prepare_cached(
        "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp)
         VALUES (?1, ?2, ?3, '', '', 'rm', ?4, ?5)",
    )?
    .execute(rusqlite::params![ty, value, key, email, timestamp])?;
    Ok(Some(db.last_insert_rowid()))
}

/// Move the time of `key`'s last write on `target` to `timestamp` without
/// changing its value: an idempotent put of a format-3 object restarts its
/// grace period (STORE-V2 section 2.1). Whether the row existed.
fn touch_sql(
    db: &rusqlite::Connection,
    target: &Target,
    key: &str,
    timestamp: i64,
) -> rusqlite::Result<bool> {
    let n = db
        .prepare_cached(
            "UPDATE metadata SET last_timestamp = ?4
             WHERE target_type = ?1 AND target_value = ?2 AND key = ?3 AND last_timestamp < ?4",
        )?
        .execute(rusqlite::params![
            target.target_type().as_str(),
            target.value().unwrap_or(""),
            key,
            timestamp
        ])?;
    Ok(n > 0)
}

/// [`set_string_sql`] of a key git-meta accepts (its `validate_key`),
/// returning the inserted `metadata_log` rowid.
fn set_string(
    db: &rusqlite::Connection,
    tables: BatchTables,
    target: &Target,
    key: &str,
    text: &str,
    email: &str,
    timestamp: i64,
) -> Result<i64, GitError> {
    git_meta_lib::types::validate_key(key).map_err(meta_err)?;
    set_string_sql(db, tables, target, key, text, email, timestamp).map_err(write_err)
}

/// [`remove_key_sql`] of a key git-meta accepts (its `validate_key`),
/// returning the inserted `metadata_log` rowid when the row existed.
fn remove_key(
    db: &rusqlite::Connection,
    tables: BatchTables,
    target: &Target,
    key: &str,
    email: &str,
    timestamp: i64,
) -> Result<Option<i64>, GitError> {
    git_meta_lib::types::validate_key(key).map_err(meta_err)?;
    remove_key_sql(db, tables, target, key, email, timestamp).map_err(write_err)
}

/// Bulk-remove `(target, key)` pairs inside an active batch savepoint,
/// returning `(original_index, Option<metadata_log_rowid>)` for every pair that
/// existed in `metadata`, preserving exact input order and trigger/tombstone
/// semantics of [`remove_key`]. When `Some(rowid)` is returned (small/auxiliary
/// fallback), the caller pushes a `BatchStamp`; when `None`, the `'rm'` log row
/// was queued on `session.pending_rm_logs` to be bulk-inserted at `stamp_ts`
/// right before `COMMIT` (eliminating duplicate `metadata_log` / index rewrites).
fn remove_keys_batch(
    db: &rusqlite::Connection,
    tables: BatchTables,
    session: &mut BatchSession<'_, '_>,
    items: &[(&Target, &str)],
    timestamp: i64,
) -> Result<Vec<(usize, Option<i64>)>, GitError> {
    use std::fmt::Write as _;

    for &(_, key) in items {
        git_meta_lib::types::validate_key(key).map_err(meta_err)?;
    }
    let email: &str = session.email;
    if tables.has_list_values
        || tables.has_set_values
        || tables.has_list_tombstones
        || items.len() <= 2
    {
        let mut out = Vec::with_capacity(items.len());
        for (idx, &(target, key)) in items.iter().enumerate() {
            if let Some(rowid) =
                remove_key_sql(db, tables, target, key, email, timestamp).map_err(write_err)?
            {
                out.push((idx, Some(rowid)));
            }
        }
        return Ok(out);
    }

    if items.len() >= 16 && !*session.cover_trigger_dropped {
        let has_trigger = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = 'vci_cover_gone_rows')",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(false);
        if has_trigger {
            // Every row deleted below receives a matching `'metadata'` tombstone
            // in this same `BEGIN IMMEDIATE` transaction, so no key is lost from
            // `metadata ∪ tombstones`. Transactional DDL rolls back on any error
            // and `BatchGuard` recreates the trigger once right before `COMMIT`.
            db.execute_batch("DROP TRIGGER IF EXISTS vci_cover_gone_rows;")
                .map_err(write_err)?;
            *session.cover_trigger_dropped = true;
        }
    }

    // Sort by `(target_type, target_value, key, orig_idx)` for sequential B-tree
    // access into `idx_metadata_target` and `idx_tombstones_target` while
    // keeping the earliest input occurrence winning for any duplicate key.
    let mut sorted: Vec<(usize, &str, &str, &str)> = items
        .iter()
        .enumerate()
        .map(|(idx, &(t, k))| (idx, t.target_type().as_str(), t.value().unwrap_or(""), k))
        .collect();
    sorted.sort_unstable_by(|a, b| (a.1, a.2, a.3, a.0).cmp(&(b.1, b.2, b.3, b.0)));

    const CHUNK: usize = 250;
    let mut all_hits: Vec<(usize, &str, &str, &str)> = Vec::with_capacity(items.len());
    for chunk in sorted.chunks(CHUNK) {
        let mut del_sql = String::with_capacity(96 + chunk.len() * 12);
        del_sql.push_str("DELETE FROM metadata WHERE (target_type, target_value, key) IN (VALUES ");
        let mut del_params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() * 3);
        for (i, (_, ty, val, key)) in chunk.iter().enumerate() {
            if i > 0 {
                del_sql.push(',');
            }
            let p = i * 3 + 1;
            let _ = write!(del_sql, "(?{p},?{},?{})", p + 1, p + 2);
            del_params.push(ty);
            del_params.push(val);
            del_params.push(key);
        }
        del_sql.push_str(") RETURNING target_type, target_value, key");
        let mut deleted: HashSet<(String, String, String)> = {
            let mut stmt = db.prepare(&del_sql).map_err(write_err)?;
            let rows = stmt
                .query_map(del_params.as_slice(), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(write_err)?;
            let mut set = HashSet::with_capacity(chunk.len());
            for row in rows {
                set.insert(row.map_err(write_err)?);
            }
            set
        };
        if deleted.is_empty() {
            continue;
        }
        let mut hits: Vec<(usize, &str, &str, &str)> = Vec::with_capacity(deleted.len());
        for &(orig_idx, ty, val, key) in chunk {
            if deleted.remove(&(ty.to_owned(), val.to_owned(), key.to_owned())) {
                hits.push((orig_idx, ty, val, key));
            }
        }
        if hits.is_empty() {
            continue;
        }

        let mut tomb_sql = String::with_capacity(240 + hits.len() * 32);
        tomb_sql.push_str(
            "INSERT INTO tombstones (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) VALUES ",
        );
        let mut tomb_params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(2 + hits.len() * 3);
        tomb_params.push(&timestamp);
        tomb_params.push(&email);
        for (i, (_, ty, val, key)) in hits.iter().enumerate() {
            if i > 0 {
                tomb_sql.push(',');
            }
            let p = 3 + i * 3;
            let _ = write!(
                tomb_sql,
                "('metadata',?{p},?{},?{},'','',?1,?2)",
                p + 1,
                p + 2
            );
            tomb_params.push(ty);
            tomb_params.push(val);
            tomb_params.push(key);
        }
        tomb_sql.push_str(
            " ON CONFLICT(tombstone_type, target_type, target_value, key, entry_id) DO UPDATE \
             SET timestamp = excluded.timestamp, email = excluded.email",
        );
        db.execute(&tomb_sql, tomb_params.as_slice())
            .map_err(write_err)?;
        all_hits.extend(hits);
    }
    all_hits.sort_unstable_by_key(|&(orig_idx, _, _, _)| orig_idx);
    let mut out = Vec::with_capacity(all_hits.len());
    for (orig_idx, ty, val, key) in all_hits {
        session
            .pending_rm_logs
            .push((ty.to_owned(), val.to_owned(), key.to_owned()));
        out.push((orig_idx, None));
    }
    Ok(out)
}

/// [`AttestStore::put_keyed`] inside a batch: the same inputs' keys found
/// on the batch's connection (so the batch's own earlier writes count),
/// the key chosen as outside one, the same inputs under another key
/// removed, and the value written unless it is already there.
#[allow(clippy::too_many_arguments)]
fn batch_put(
    db: &rusqlite::Connection,
    tables: BatchTables,
    session: &mut BatchSession<'_, '_>,
    (target, test_key, signer, storage_key): (&Target, &str, &str, &str),
    hint: Option<&KeyHint>,
    text: &str,
    written: &mut Vec<BatchStamp>,
) -> Result<String, GitError> {
    session.flush_pending_rm_logs(db, written)?;
    let prefix = format!("{KEY_PREFIX}:{test_key}:");
    let upper = format!("{KEY_PREFIX}:{test_key};");
    let mut same_inputs: Vec<String> = db
        .prepare_cached(
            "SELECT key FROM metadata
             WHERE target_type = ?1 AND target_value = ?2 AND key >= ?3 AND key < ?4
               AND value_type = 'string'",
        )
        .and_then(|mut st| {
            st.query_map(
                rusqlite::params![
                    target.target_type().as_str(),
                    target.value().unwrap_or(""),
                    prefix,
                    upper
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<String>>>()
        })
        .map_err(write_err)?
        .into_iter()
        .filter(|k| {
            parse_key(k)
                .is_some_and(|(tk, s, sk)| tk == test_key && s == signer && sk == storage_key)
        })
        .collect();
    same_inputs.sort();
    let key = match hint {
        Some(h) => attestation_key_hinted(test_key, signer, storage_key, h),
        None => same_inputs
            .first()
            .cloned()
            .unwrap_or_else(|| attestation_key(test_key, signer, storage_key)),
    };
    let now = now_ms();
    for other in same_inputs.iter().filter(|k| **k != key) {
        if let Some(rowid) = remove_key(db, tables, target, other, session.email(), now)? {
            written.push(BatchStamp {
                target: target.clone(),
                key: other.clone(),
                log_rowid: Some(rowid),
                log_ts: Some(now),
            });
        }
    }
    if !current_is(db, session, target, &key, text)? {
        let rowid = set_string(db, tables, target, &key, text, session.email(), now)?;
        written.push(BatchStamp {
            target: target.clone(),
            key: key.clone(),
            log_rowid: Some(rowid),
            log_ts: Some(now),
        });
    }
    Ok(key)
}

thread_local! {
    /// How the last merge of the local metadata with a fetched tip on this
    /// thread was made: "git" (`git merge-tree` of the changed subtrees)
    /// or "git-meta" (every key of three trees listed and merged).
    static LAST_MERGE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

/// How the last merge of the local metadata with a fetched tip on this
/// thread was made (tests): `Some("git")` for `git merge-tree` of the
/// changed subtrees, `Some("git-meta")` for git-meta's merge of every key
/// of three listed trees, `None` when no merge ran yet.
#[doc(hidden)]
pub fn last_merge_kind() -> Option<&'static str> {
    LAST_MERGE.with(|m| m.get())
}

/// The git-meta target for a test id.
pub fn target_for(test_id: &str) -> Target {
    let path = test_id.split('#').next().unwrap_or(test_id);
    let ok = path.len() >= MIN_TARGET_LEN
        && !path.starts_with('/')
        && !path.contains('\0')
        && path
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..");
    if ok {
        Target::path(path)
    } else {
        Target::project()
    }
}

/// `path:<p>` or `project`, the spelling `git meta get` accepts.
pub fn target_label(t: &Target) -> String {
    t.to_string()
}

/// Decode a stored input manifest's bytes, reading the base manifest it
/// lists its entries on top of (vci 2.1.8) from the store through
/// `reader`. The bytes carry no trust: the caller compares the result's
/// root with the signed input root.
pub fn decode_manifest(reader: &Reader, bytes: &[u8]) -> Result<vci_core::InputManifest, String> {
    vci_store::decode_manifest(bytes, |base| {
        reader
            .manifest(base)
            .map_err(vci_store::StoreError::backend)
    })
}

/// A git-meta blob's text, the way `get_value` reads it: lossy UTF-8.
/// Valid UTF-8 is returned unchanged, without walking the bytes twice.
fn stored_blob_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// git-meta may store a string value as a JSON string. Any other text is
/// the value itself. Only a value that can be a JSON string is parsed:
/// parsing every envelope as JSON and throwing the result away was a
/// large part of reading a plan's candidates.
fn unwrap_stored_string(s: String) -> String {
    let trimmed = s.trim_start_matches([' ', '\t', '\n', '\r']);
    if !trimmed.starts_with('"') {
        return s;
    }
    serde_json::from_str(&s).unwrap_or(s)
}

/// The `manifestRef` of a stored DSSE envelope's vci predicate (unverified:
/// only which stored manifest it names), if it has one
/// ([`vci_store::key::envelope_manifest_ref`]'s `Root`).
fn envelope_manifest_ref(bytes: &[u8]) -> Option<String> {
    match vci_store::key::envelope_manifest_ref(bytes) {
        vci_store::ManifestRef::Root(r) => Some(r),
        _ => None,
    }
}

/// The id of the blob git-meta writes for deletion record `t`, in the hash
/// of `like` (an object id of the same repository); `None` when it cannot be
/// computed here.
fn tombstone_blob_id(t: &Tombstone, like: &str) -> Option<String> {
    if like.len() != 40 {
        return None;
    }
    let bytes = serde_json::to_vec(t).ok()?;
    gix::objs::compute_hash(gix::hash::Kind::Sha1, gix::objs::Kind::Blob, &bytes)
        .ok()
        .map(|id| id.to_string())
}

fn meta_err(e: git_meta_lib::Error) -> GitError {
    GitError::Meta(e.to_string())
}

/// [`Reader::run_state_keys`]: the `project` target's keys in one range of
/// the store's (target, key) index, `?2` the prefix and `?3` its
/// [`prefix_upper`].
const RUN_STATE_KEYS_SQL: &str = "SELECT key FROM metadata
     WHERE target_type = ?1 AND target_value = '' AND key >= ?2 AND key < ?3
       AND value_type = 'string'
     ORDER BY key";

/// The least string above every string that starts with `prefix`, in
/// SQLite's binary (UTF-8 byte) order: `prefix` with its last character
/// replaced by the next one (`vci:run-state:` gives `vci:run-state;`), so
/// that `key >= prefix AND key < upper` is a range on an index of `key`.
/// `None` for an empty prefix, or one whose last character has no next.
fn prefix_upper(prefix: &str) -> Option<String> {
    let mut chars = prefix.chars();
    let last = chars.next_back()?;
    let next = match last {
        '\u{D7FF}' => '\u{E000}',
        c => char::from_u32(u32::from(c) + 1)?,
    };
    let mut upper = chars.as_str().to_owned();
    upper.push(next);
    Some(upper)
}

fn sql_err(path: &Utf8Path, e: rusqlite::Error) -> GitError {
    GitError::Store(format!("{path}: {e}"))
}

/// A SQLite error of a batch's write (2.8), as git-meta reports one of its
/// own writes (`git-meta: database is locked`, vci 2.7's text): the batch
/// writes git-meta's tables in its stead.
fn write_err(e: rusqlite::Error) -> GitError {
    GitError::Meta(e.to_string())
}

/// Whether git-meta can serialize a target: its value is long enough for
/// `Target::parse`, and a commit target is plain ASCII (git-meta slices its
/// first two bytes for the fan-out directory).
fn valid_target(ty: &TargetType, value: &str) -> bool {
    if *ty == TargetType::Project {
        return true;
    }
    if value.contains('\0') {
        return false;
    }
    let t = Target::from_parts(ty.clone(), Some(value.to_owned()));
    Target::parse(&t.to_string()).is_ok()
        && (*ty != TargetType::Commit || value.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn valid_key(k: &Key) -> bool {
    valid_target(&k.target_type, &k.target_value)
}

/// Run a git-meta operation that might panic on input it does not expect;
/// a panic becomes an error (the caller then runs everything).
fn guarded<T>(what: &str, f: impl FnOnce() -> git_meta_lib::Result<T>) -> Result<T, GitError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r.map_err(meta_err),
        Err(_) => Err(GitError::Meta(format!("{what} panicked"))),
    }
}

// ---- reading ----------------------------------------------------------------

/// Read-only access to the local git-meta store, for many lookups.
///
/// The SQLite file is opened read-only and no lock file is created, so a
/// read-only `.git` (or another process holding vci's lock) does not stop
/// `vci plan`. Values git-meta keeps as blob references are read through one
/// `git cat-file --batch` process.
pub struct Reader {
    db_path: Option<Utf8PathBuf>,
    root: Utf8PathBuf,
    gix_blobs: RefCell<Option<Option<crate::gix_read::BlobReader>>>,
    /// Root tree OID of `refs/{ns}/local/main`, resolved lazily for single-key
    /// promised-row lookups when `KEY_SNAPSHOTS` is empty.
    local_tree: RefCell<Option<Option<gix::ObjectId>>>,
    blobs: RefCell<Option<CatFile>>,
    /// After `git cat-file` first died on a value: which of the store's
    /// fetched values the object database holds (2.6.2). A value it lacks
    /// is then unreadable at once, without starting `git cat-file` again
    /// (each start reads the pack indexes: about 3 s with 1.9 million
    /// objects, once per value, which made a plan or a push on a laptop
    /// run for tens of minutes).
    present: RefCell<Option<BTreeSet<String>>>,
    /// Blobs of promised rows this reader has already asked the object
    /// database about, while a plan reads those blobs before hydrate
    /// resolves the rows.
    promised_present: RefCell<Option<BTreeSet<String>>>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("open", &self.db_path.is_some())
            .finish()
    }
}

/// A `git cat-file --batch` process.
struct CatFile {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: BufReader<std::process::ChildStdout>,
}

impl CatFile {
    fn start(root: &Utf8Path) -> Result<Self, GitError> {
        // A blob missing here reads as missing: values are fetched in
        // batches, never one by one behind a read (`GIT_NO_LAZY_FETCH`).
        let mut child = crate::cmd::Git::at(root)
            .args(["cat-file", "--batch"])
            .env("GIT_NO_LAZY_FETCH", "1")
            .spawn_piped()?;
        let stdin = child.stdin.take().expect("stdin piped");
        let stdout = BufReader::new(child.stdout.take().expect("stdout piped"));
        Ok(CatFile {
            child,
            stdin,
            stdout,
        })
    }

    /// The blob `oid`. An `Err` with `true` leaves the process usable (git
    /// answered: missing, or not a blob); with `false` it is not (it died:
    /// git before 2.44 asked about an object the clone lacks tries the
    /// promisor remote, which vci's has no URL for, and exits).
    fn blob(&mut self, oid: &str) -> Result<Vec<u8>, (bool, String)> {
        self.blob_inner(oid).map_err(|e| {
            let usable =
                e.contains(" is missing from the object database") || e.contains(", not a blob");
            (usable, e)
        })
    }

    fn blob_inner(&mut self, oid: &str) -> Result<Vec<u8>, String> {
        if !is_oid(oid) {
            return Err(format!("not an object id: {oid:?}"));
        }
        let io = |e: std::io::Error| format!("git cat-file: {e}");
        writeln!(self.stdin, "{oid}").map_err(io)?;
        self.stdin.flush().map_err(io)?;
        let mut header = String::new();
        self.stdout.read_line(&mut header).map_err(io)?;
        let fields: Vec<&str> = header.split_whitespace().collect();
        match fields.as_slice() {
            [_, "blob", size] => {
                let size: usize = size.parse().map_err(|_| format!("bad size {size:?}"))?;
                let mut buf = vec![0u8; size + 1];
                self.stdout.read_exact(&mut buf).map_err(io)?;
                buf.pop();
                Ok(buf)
            }
            [_, "missing"] => Err(format!("blob {oid} is missing from the object database")),
            [_, kind, size] => {
                // Skip the object so the stream stays in sync.
                if let Ok(size) = size.parse::<usize>() {
                    let mut buf = vec![0u8; size + 1];
                    self.stdout.read_exact(&mut buf).map_err(io)?;
                }
                Err(format!("{oid} is a {kind}, not a blob"))
            }
            [] => Err("git cat-file ended (an object the clone lacks?)".to_owned()),
            _ => Err(format!("unexpected git cat-file output {header:?}")),
        }
    }
}

/// Which of `oids` the object database at `root` holds, asked without
/// fetching any (`git rev-list --missing=allow-any`, as
/// `AttestStore::present_sizes` asks; any git version).
fn present_objects(root: &Utf8Path, oids: &[String]) -> Result<BTreeSet<String>, GitError> {
    if let Some(present) = crate::gix_read::present_objects(
        root,
        oids.iter().filter(|o| is_oid(o)).map(String::as_str),
    ) {
        return Ok(present);
    }
    let mut input = Vec::new();
    for o in oids.iter().filter(|o| is_oid(o)) {
        input.extend_from_slice(o.as_bytes());
        input.push(b'\n');
    }
    if input.is_empty() {
        return Ok(BTreeSet::new());
    }
    let listed = crate::cmd::Git::at(root)
        .args([
            "rev-list",
            "--objects",
            "--no-walk",
            "--missing=allow-any",
            "--ignore-missing",
            "--stdin",
        ])
        .env("GIT_NO_LAZY_FETCH", "1")
        .run_with_stdin(&input)?;
    Ok(String::from_utf8_lossy(&listed)
        .lines()
        .filter_map(|l| l.split(' ').next())
        .map(str::to_owned)
        .collect())
}

impl Drop for CatFile {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One `metadata` row with a vci-shaped key.
struct Row {
    target: Target,
    key: String,
    value: String,
    value_type: String,
    is_git_ref: bool,
    is_promised: bool,
}

/// One string row returned by [`Reader::string_rows_for_keys`].
struct KeyStringRow {
    target_type: String,
    target_value: String,
    key: String,
    value: String,
    is_git_ref: bool,
    is_promised: bool,
}

impl Reader {
    fn open(root: &Utf8Path, db_path: Utf8PathBuf) -> Result<Self, GitError> {
        let has_store = open_shared_ro(&db_path, false)?.is_some();
        Ok(Reader {
            db_path: has_store.then_some(db_path),
            root: root.to_owned(),
            gix_blobs: RefCell::new(None),
            local_tree: RefCell::new(None),
            blobs: RefCell::new(None),
            present: RefCell::new(None),
            promised_present: RefCell::new(None),
        })
    }

    fn borrow_db(&self) -> Result<Option<(&Utf8Path, PooledRo)>, GitError> {
        let Some(path) = self.db_path.as_deref() else {
            return Ok(None);
        };
        Ok(open_shared_ro(path, false)?.map(|db| (path, db)))
    }

    /// False when the repository has no git-meta store (nothing was ever
    /// attested or fetched here).
    pub fn has_store(&self) -> bool {
        self.db_path.is_some()
    }

    /// Look up specific `(target_type, target_value, key)` string rows via the
    /// primary index (`target_type, target_value, key`) instead of scanning
    /// every attestation row in `metadata`.
    fn string_rows_for_keys(
        &self,
        keys: &BTreeSet<(String, String, String)>,
    ) -> Result<Vec<KeyStringRow>, GitError> {
        use rusqlite::OptionalExtension as _;
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(Vec::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        let mut stmt = db
            .prepare_cached(
                "SELECT value, is_git_ref, is_promised FROM metadata
                 WHERE target_type = ?1 AND target_value = ?2 AND key = ?3 AND value_type = 'string'",
            )
            .map_err(|e| sql_err(path, e))?;
        let mut out = Vec::with_capacity(keys.len());
        for (ty, tv, k) in keys {
            if let Some((value, is_git_ref, is_promised)) = stmt
                .query_row(rusqlite::params![ty, tv, k], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                })
                .optional()
                .map_err(|e| sql_err(path, e))?
            {
                out.push(KeyStringRow {
                    target_type: ty.clone(),
                    target_value: tv.clone(),
                    key: k.clone(),
                    value,
                    is_git_ref,
                    is_promised,
                });
            }
        }
        Ok(out)
    }

    fn rows(&self, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Result<Vec<Row>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(Vec::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        let mut stmt = db.prepare_cached(sql).map_err(|e| sql_err(path, e))?;
        let rows = stmt
            .query_map(params, |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, bool>(6)?,
                ))
            })
            .map_err(|e| sql_err(path, e))?;
        let mut out = Vec::new();
        for r in rows {
            let (ty, value, key, v, vt, is_git_ref, is_promised) =
                r.map_err(|e| sql_err(path, e))?;
            let Ok(ty) = TargetType::from_str(&ty) else {
                continue;
            };
            let target = if ty == TargetType::Project {
                Target::project()
            } else {
                Target::from_parts(ty, Some(value))
            };
            out.push(Row {
                target,
                key,
                value: v,
                value_type: vt,
                is_git_ref,
                is_promised,
            });
        }
        Ok(out)
    }

    /// Decode one row the way git-meta's `get_value` does, reading the value
    /// only when `read` says so for the row's key (otherwise `bytes` stays
    /// empty and `error` unset). Read errors belong to the row, not to the
    /// lookup.
    fn decode_reading(&self, row: Row, read: impl Fn(&str) -> bool) -> Option<StoredEnvelope> {
        let (tk, signer, sk) = parse_key(&row.key)?;
        if row.value_type != "string" {
            return None;
        }
        let hint = parse_key_hint(&row.key);
        let mut env = StoredEnvelope {
            target: target_label(&row.target),
            key: row.key.clone(),
            test_key: tk.to_owned(),
            signer: signer.to_owned(),
            storage_key: sk.to_owned(),
            issued: hint.as_ref().map(|h| h.issued),
            tree: hint.and_then(|h| h.tree),
            bytes: Vec::new(),
            error: None,
        };
        if read(&row.key) {
            match self.value_bytes(row) {
                Ok(b) => env.bytes = b,
                Err(e) => env.error = Some(e),
            }
        }
        Some(env)
    }

    /// A string row's value, read the way git-meta's `get_value` does (a
    /// blob reference through `git cat-file`, a promised entry an error).
    fn value_bytes(&self, row: Row) -> Result<Vec<u8>, String> {
        let promised_oid = row
            .is_promised
            .then(|| self.promised_blob(&row.target, &row.key))
            .flatten();
        let raw = if row.is_promised {
            match promised_oid {
                Some(oid) if self.promised_blob_here(&oid) => self.read_blob_text(&oid),
                _ => Err(NOT_FETCHED.to_owned()),
            }
        } else if row.is_git_ref {
            let oid = row.value.trim();
            if self
                .present
                .borrow()
                .as_ref()
                .is_some_and(|p| !p.contains(oid))
            {
                return Err(format!("blob {oid} is missing from the object database"));
            }
            if let Some(res) = self.read_blob_gix(oid) {
                match res {
                    Ok(b) => Ok(stored_blob_text(&b)),
                    Err(e) => {
                        self.learn_present();
                        Err(e)
                    }
                }
            } else {
                let mut blobs = self.blobs.borrow_mut();
                if blobs.is_none() {
                    match CatFile::start(&self.root) {
                        Ok(c) => *blobs = Some(c),
                        Err(e) => return Err(format!("reading blob {}: {e}", row.value)),
                    }
                }
                let r = blobs.as_mut().expect("started").blob(oid);
                match r {
                    Ok(b) => Ok(stored_blob_text(&b)),
                    Err((usable, e)) => {
                        if !usable {
                            *blobs = None;
                            drop(blobs);
                            self.learn_present();
                        }
                        Err(e)
                    }
                }
            }
        } else {
            Ok(row.value)
        };
        raw.map(|s| unwrap_stored_string(s).into_bytes())
    }

    /// Root tree OID of `refs/{ns}/local/main`, resolved once per `Reader`
    /// so promised-row lookups walk only the 3–4 tree objects along a key's
    /// path instead of listing the whole tree.
    fn local_tree_id(&self) -> Option<gix::ObjectId> {
        if let Some(cached) = *self.local_tree.borrow() {
            return cached;
        }
        let resolved = crate::Repo::discover(&self.root)
            .ok()
            .and_then(|repo| local_meta_commit_fast(&AttestStore::new(&repo)))
            .and_then(|local| {
                let mut slot = self.gix_blobs.borrow_mut();
                if slot.is_none() {
                    *slot = Some(crate::gix_read::BlobReader::open(&self.root));
                }
                let reader = slot.as_mut().and_then(Option::as_mut)?;
                reader.commit_tree_id(&local)
            });
        *self.local_tree.borrow_mut() = Some(resolved);
        resolved
    }

    /// The blob id of a promised row, when this plan is reading blobs that
    /// prefetch already brought in and hydrate has not resolved the row yet.
    fn promised_blob(&self, target: &Target, key: &str) -> Option<String> {
        if !reads_promised_blobs(&self.root) {
            return None;
        }
        if let Some(oid) = cached_snapshot_blob(&self.root, target, key) {
            return is_oid(&oid).then_some(oid);
        }
        if let Some(root_tree) = self.local_tree_id()
            && let Ok(path) = git_meta_lib::tree_paths::tree_path(target, key)
        {
            let mut slot = self.gix_blobs.borrow_mut();
            if let Some(reader) = slot.as_mut().and_then(Option::as_mut)
                && let Some(found) = reader.lookup_blob_in_tree(root_tree, &path)
            {
                return found.filter(|o| is_oid(o));
            }
        }
        snapshot_blob(&self.root, target, key).filter(|o| is_oid(o))
    }

    /// Whether a promised row's blob is in the object database. Nothing is
    /// fetched.
    fn promised_blob_here(&self, oid: &str) -> bool {
        {
            let mut slot = self.gix_blobs.borrow_mut();
            if slot.is_none() {
                *slot = Some(crate::gix_read::BlobReader::open(&self.root));
            }
            if let Some(reader) = slot.as_ref().and_then(Option::as_ref)
                && let Some(present) = reader.has_blob(oid)
            {
                return present;
            }
        }
        if self.promised_present.borrow().is_none() {
            let oids: Vec<String> = snapshot_lock()
                .get(&self.root)
                .and_then(|list| list.first())
                .map(|(_, snap)| snap.value_blobs.values().cloned().collect())
                .unwrap_or_default();
            let present = present_objects(&self.root, &oids).unwrap_or_default();
            *self.promised_present.borrow_mut() = Some(present);
        }
        self.promised_present
            .borrow()
            .as_ref()
            .is_some_and(|p| p.contains(oid))
    }

    fn read_blob_gix(&self, oid: &str) -> Option<Result<Vec<u8>, String>> {
        let mut slot = self.gix_blobs.borrow_mut();
        if slot.is_none() {
            *slot = Some(crate::gix_read::BlobReader::open(&self.root));
        }
        let reader = slot.as_mut().and_then(Option::as_mut)?;
        match reader.blob(oid) {
            Some(res) => Some(res),
            None => {
                *slot = Some(None);
                None
            }
        }
    }

    /// One blob's stored text, in-process via `gix` with `git cat-file` fallback.
    fn read_blob_text(&self, oid: &str) -> Result<String, String> {
        if let Some(res) = self.read_blob_gix(oid) {
            return res.map(|b| stored_blob_text(&b));
        }
        let mut blobs = self.blobs.borrow_mut();
        if blobs.is_none() {
            match CatFile::start(&self.root) {
                Ok(c) => *blobs = Some(c),
                Err(e) => return Err(format!("reading blob {oid}: {e}")),
            }
        }
        match blobs.as_mut().expect("started").blob(oid) {
            Ok(b) => Ok(stored_blob_text(&b)),
            Err((_, e)) => Err(e),
        }
    }

    /// Fill [`Reader::present`] once: the store's fetched values the object
    /// database holds. Best effort: when it cannot be found, every read
    /// still asks `git cat-file`.
    fn learn_present(&self) {
        if self.present.borrow().is_some() {
            return;
        }
        let Ok(Some((_, db))) = self.borrow_db() else {
            return;
        };
        let oids: Vec<String> = db
            .prepare("SELECT value FROM metadata WHERE is_git_ref = 1 AND is_promised = 0")
            .and_then(|mut st| {
                st.query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap_or_default()
            .into_iter()
            .map(|v| v.trim().to_owned())
            .collect();
        if let Ok(p) = present_objects(&self.root, &oids) {
            *self.present.borrow_mut() = Some(p);
        }
    }

    fn manifest_rows_from_stmt(
        path: &Utf8Path,
        stmt: &mut rusqlite::Statement<'_>,
        params: &[&dyn rusqlite::ToSql],
    ) -> Result<Vec<Row>, GitError> {
        let rows = stmt
            .query_map(params, |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, bool>(6)?,
                ))
            })
            .map_err(|e| sql_err(path, e))?;
        let mut out = Vec::new();
        for r in rows {
            let (ty, value, key, v, vt, is_git_ref, is_promised) =
                r.map_err(|e| sql_err(path, e))?;
            let Ok(ty) = TargetType::from_str(&ty) else {
                continue;
            };
            let target = if ty == TargetType::Project {
                Target::project()
            } else {
                Target::from_parts(ty, Some(value))
            };
            out.push(Row {
                target,
                key,
                value: v,
                value_type: vt,
                is_git_ref,
                is_promised,
            });
        }
        Ok(out)
    }

    fn has_nonempty_project_target(
        path: &Utf8Path,
        db: &rusqlite::Connection,
        ty: &str,
    ) -> Result<bool, GitError> {
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        db.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM metadata WHERE target_type = ?1 AND target_value > '' LIMIT 1)",
        )
        .map_err(|e| sql_err(path, e))?
        .query_row([ty], |r| r.get::<_, bool>(0))
        .map_err(|e| sql_err(path, e))
    }

    /// The stored input manifest with this root (see the module docs), or
    /// `None` when the store has none. A value that cannot be read is
    /// returned with [`StoredManifest::error`] set.
    pub fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, GitError> {
        let _s = vci_core::span!(debug, "vci.git_meta", op = "reader.manifest");
        if !validate::is_hex_id(root) {
            return Ok(None);
        }
        let key = manifest_key(root);
        let ty = TargetType::Project.as_str();
        // With the (empty) project target value the store's index finds the
        // row (2.7.9: without it each lookup scanned every project row, and
        // a vex plan looks up some 2,000 manifests, 11.6 s); check for any
        // legacy non-empty project target_value via an O(log N) index seek
        // before running the fallback query. Hold a single RO borrow across
        // both checks and drop it before any blob read or `learn_present()`.
        let row = {
            let Some((path, db)) = self.borrow_db()? else {
                return Ok(None);
            };
            READER_QUERIES.with(|n| n.set(n.get() + 1));
            let mut stmt = db
                .prepare_cached(
                    "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
                     FROM metadata WHERE target_type = ?1 AND target_value = '' AND key = ?2",
                )
                .map_err(|e| sql_err(path, e))?;
            let mut rows = Self::manifest_rows_from_stmt(path, &mut stmt, &[&ty, &key])?;
            if rows.is_empty() && Self::has_nonempty_project_target(path, &db, ty)? {
                READER_QUERIES.with(|n| n.set(n.get() + 1));
                let mut fallback = db
                    .prepare_cached(
                        "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
                         FROM metadata WHERE target_type = ?1 AND key = ?2",
                    )
                    .map_err(|e| sql_err(path, e))?;
                rows = Self::manifest_rows_from_stmt(path, &mut fallback, &[&ty, &key])?;
            }
            rows.into_iter().find(|r| r.key == key)
        };
        let Some(row) = row else {
            return Ok(None);
        };
        let mut m = StoredManifest {
            root: root.to_owned(),
            key,
            bytes: Vec::new(),
            error: None,
        };
        if row.value_type != "string" {
            m.error = Some(format!("a {} value, not a string", row.value_type));
            return Ok(Some(m));
        }
        match self.value_bytes(row) {
            Ok(b) => m.bytes = b,
            Err(e) => m.error = Some(e),
        }
        Ok(Some(m))
    }

    /// Batched equivalent of [`Reader::manifest`] for a slice of manifest
    /// roots: executes chunked `WHERE key IN (...)` queries inside a single
    /// shared RO SQLite borrow, drops the DB borrow, then reads all
    /// `is_git_ref` blobs in one batched `BlobReader::read_blobs` pass.
    /// Preserves exact ordering, duplicate roots, and fail-closed `error`
    /// semantics on unreadable/non-string/promised manifests.
    pub fn manifests_batch(&self, roots: &[&str]) -> Result<Vec<Option<StoredManifest>>, GitError> {
        let _s = vci_core::span!(debug, "vci.git_meta", op = "reader.manifests_batch");
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        if roots.len() == 1 {
            return Ok(vec![self.manifest(roots[0])?]);
        }

        // Deduplicate valid hex roots while preserving deterministic first-seen
        // order so fallback error/side-effect ordering matches iterating `roots`.
        let mut unique_roots: Vec<&str> = Vec::with_capacity(roots.len());
        let mut seen_roots: HashSet<&str> = HashSet::with_capacity(roots.len());
        for &root in roots {
            if validate::is_hex_id(root) && seen_roots.insert(root) {
                unique_roots.push(root);
            }
        }
        if unique_roots.is_empty() {
            return Ok(vec![None; roots.len()]);
        }

        let unique_keys: Vec<String> = unique_roots.iter().map(|r| manifest_key(r)).collect();
        let ty = TargetType::Project.as_str();
        const SQL_CHUNK: usize = 500;

        // Hold ONE RO connection borrow across all chunks, then drop it before
        // touching `gix_blobs` or `learn_present()`.
        let mut rows_by_key: HashMap<String, Row> = HashMap::with_capacity(unique_keys.len());
        {
            let Some((path, db)) = self.borrow_db()? else {
                return Ok(vec![None; roots.len()]);
            };
            let mut missing_keys: Vec<&str> = Vec::new();
            for chunk in unique_keys.chunks(SQL_CHUNK) {
                let placeholders = std::iter::repeat_n("?", chunk.len())
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!(
                    "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                     FROM metadata WHERE target_type = ?1 AND target_value = '' AND key IN ({placeholders})"
                );
                let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + chunk.len());
                params.push(&ty);
                for k in chunk {
                    params.push(k);
                }
                READER_QUERIES.with(|n| n.set(n.get() + 1));
                let mut stmt = db.prepare(&sql).map_err(|e| sql_err(path, e))?;
                for row in Self::manifest_rows_from_stmt(path, &mut stmt, &params)? {
                    rows_by_key.entry(row.key.clone()).or_insert(row);
                }
                for k in chunk {
                    if !rows_by_key.contains_key(k.as_str()) {
                        missing_keys.push(k.as_str());
                    }
                }
            }

            if !missing_keys.is_empty() && Self::has_nonempty_project_target(path, &db, ty)? {
                for chunk in missing_keys.chunks(SQL_CHUNK) {
                    let placeholders = std::iter::repeat_n("?", chunk.len())
                        .collect::<Vec<_>>()
                        .join(",");
                    let sql = format!(
                        "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                         FROM metadata WHERE target_type = ?1 AND key IN ({placeholders})"
                    );
                    let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + chunk.len());
                    params.push(&ty);
                    for k in chunk {
                        params.push(k);
                    }
                    READER_QUERIES.with(|n| n.set(n.get() + 1));
                    let mut stmt = db.prepare(&sql).map_err(|e| sql_err(path, e))?;
                    for row in Self::manifest_rows_from_stmt(path, &mut stmt, &params)? {
                        rows_by_key.entry(row.key.clone()).or_insert(row);
                    }
                }
            }
        }

        // Batch-read all locally present `is_git_ref` blobs in one ODB pass.
        let git_ref_oids: BTreeSet<String> = {
            let present = self.present.borrow();
            rows_by_key
                .values()
                .filter(|row| row.value_type == "string" && !row.is_promised && row.is_git_ref)
                .map(|row| row.value.trim())
                .filter(|oid| present.as_ref().is_none_or(|p| p.contains(*oid)))
                .map(str::to_owned)
                .collect()
        };
        let preloaded_blobs: BTreeMap<String, Vec<u8>> = if !git_ref_oids.is_empty() {
            let mut slot = self.gix_blobs.borrow_mut();
            if slot.is_none() {
                *slot = Some(crate::gix_read::BlobReader::open(&self.root));
            }
            slot.as_mut()
                .and_then(Option::as_mut)
                .and_then(|reader| reader.read_blobs(&git_ref_oids))
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        };

        // Decode each unique root once in deterministic order; route promised,
        // missing, or unreadable git-ref blobs through `self.value_bytes(row)`
        // to preserve exact error strings, `learn_present()`, and `CatFile`
        // fallback.
        let mut decoded: HashMap<&str, StoredManifest> = HashMap::with_capacity(rows_by_key.len());
        for (&root, key) in unique_roots.iter().zip(unique_keys.iter()) {
            let Some(row) = rows_by_key.remove(key.as_str()) else {
                continue;
            };
            let mut m = StoredManifest {
                root: root.to_owned(),
                key: key.clone(),
                bytes: Vec::new(),
                error: None,
            };
            if row.value_type != "string" {
                m.error = Some(format!("a {} value, not a string", row.value_type));
                decoded.insert(root, m);
                continue;
            }
            if !row.is_promised && row.is_git_ref {
                if let Some(bytes) = preloaded_blobs.get(row.value.trim()) {
                    m.bytes = unwrap_stored_string(stored_blob_text(bytes)).into_bytes();
                    decoded.insert(root, m);
                    continue;
                }
            } else if !row.is_promised && !row.is_git_ref {
                m.bytes = unwrap_stored_string(row.value).into_bytes();
                decoded.insert(root, m);
                continue;
            }
            match self.value_bytes(row) {
                Ok(b) => m.bytes = b,
                Err(e) => m.error = Some(e),
            }
            decoded.insert(root, m);
        }

        let no_dups = unique_roots.len() == roots.len();
        let mut out = Vec::with_capacity(roots.len());
        for &root in roots {
            if no_dups {
                out.push(decoded.remove(root));
            } else {
                out.push(decoded.get(root).cloned());
            }
        }
        Ok(out)
    }

    /// The roots of every stored input manifest, sorted (values not read).
    pub fn manifest_roots(&self) -> Result<Vec<String>, GitError> {
        let prefix = format!("{MANIFEST_PREFIX}:");
        // A key range on the store's (target, key) index: `substr` scanned
        // every row (1.2 s a fetch on vex's runners, 2.7.24).
        let upper = format!("{MANIFEST_PREFIX};");
        let ty = TargetType::Project.as_str().to_owned();
        let rows = self.rows(
            "SELECT target_type, target_value, key, '', value_type, is_git_ref, is_promised
             FROM metadata WHERE target_type = ?1 AND target_value = '' AND key >= ?2 AND key < ?3",
            &[&ty, &prefix, &upper],
        )?;
        let mut out: Vec<String> = rows
            .iter()
            .filter_map(|r| parse_manifest_key(&r.key).map(str::to_owned))
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Every stored format-3 object (see the module docs), values not read:
    /// its kind, its id, when it was last put or fetched here and whether
    /// its value is fetched; sorted by kind, then id. A key of the object
    /// prefix no kind has, or whose value is not a string, is foreign and
    /// left out.
    pub fn object_rows(&self) -> Result<Vec<ObjectRow>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(Vec::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        object_rows_on(path, &db)
    }

    /// The keys of the run-state links on the `project` target that start
    /// with `prefix` (a [`vci_store::key::run_state_prefix`], or
    /// [`vci_store::RUN_STATE_PREFIX`] and `:` for every link), sorted,
    /// values not read: a link not fetched yet (a promised row) is listed
    /// too, since its key says everything. Keys that do not parse as links
    /// are foreign and left out. One key range on the store's (target, key)
    /// index (`key >= prefix AND key < `[`prefix_upper`]): a `substr` test
    /// of the key read every `project` row instead, 3 ms a lookup on vex's
    /// 32,358 (2.10.0).
    pub fn run_state_keys(&self, prefix: &str) -> Result<Vec<String>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(Vec::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        run_state_keys_on(path, &db, prefix)
    }

    /// The run-object links on the `project` target
    /// ([`vci_store::key::run_object_key`]), each with when it was last put
    /// or fetched here, values not read (a link not fetched yet is listed
    /// too: its key says everything). One key range on the store's
    /// (target, key) index. Keys that do not parse as links are foreign and
    /// left out.
    pub fn run_object_links(&self) -> Result<Vec<(String, i64)>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(Vec::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        let prefix = format!("{}:", vci_store::RUN_OBJECT_PREFIX);
        let upper = prefix_upper(&prefix);
        let mut stmt = db
            .prepare_cached(
                "SELECT key, last_timestamp FROM metadata
                 WHERE target_type = ?1 AND target_value = '' AND key >= ?2 AND key < ?3
                   AND value_type = 'string'",
            )
            .map_err(|e| sql_err(path, e))?;
        let rows = stmt
            .query_map(
                rusqlite::params![TargetType::Project.as_str(), prefix, upper],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .map_err(|e| sql_err(path, e))?;
        let mut out = Vec::new();
        for r in rows {
            let (key, at) = r.map_err(|e| sql_err(path, e))?;
            if vci_store::parse_run_object_key(&key).is_some() {
                out.push((key, at));
            }
        }
        Ok(out)
    }

    /// What [`crate::gc::decide`] reads: every attestation key, run link
    /// and object row, values not read.
    pub fn gc_keys(&self) -> Result<crate::gc::Keys, GitError> {
        Ok(crate::gc::Keys {
            records: self.attestation_keys_promised()?,
            run_object_links: self
                .run_object_links()?
                .into_iter()
                .map(|(k, _)| k)
                .collect(),
            run_state_links: self.run_state_keys(&format!("{}:", vci_store::RUN_STATE_PREFIX))?,
            objects: self.object_rows()?,
        })
    }

    /// Every stored attestation's key, on any target, and whether its value
    /// is not fetched here yet (a promised row), values not read.
    pub fn attestation_keys_promised(&self) -> Result<Vec<(String, bool)>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(Vec::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        let prefix = format!("{KEY_PREFIX}:");
        let upper = format!("{KEY_PREFIX};");
        let mut stmt = db
            .prepare_cached(
                "SELECT key, is_promised FROM metadata
                 WHERE key >= ?1 AND key < ?2 AND value_type = 'string'",
            )
            .map_err(|e| sql_err(path, e))?;
        let rows = stmt
            .query_map(rusqlite::params![prefix, upper], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?))
            })
            .map_err(|e| sql_err(path, e))?;
        let mut out = Vec::new();
        for r in rows {
            let (key, promised) = r.map_err(|e| sql_err(path, e))?;
            if parse_key(&key).is_some() {
                out.push((key, promised));
            }
        }
        Ok(out)
    }

    /// The hint segments ([`vci_store::hint_segment`]) of every stored
    /// attestation's key, on any target, values not read: the runs that
    /// still have a record here.
    pub fn attestation_hints(&self) -> Result<BTreeSet<String>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(BTreeSet::new());
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        attestation_hints_on(path, &db)
    }

    /// The stored object of this kind and id, as stored (its base64 text):
    /// `None` when the store has none, `Some(Err)` when its value cannot be
    /// read (not fetched, a blob missing from the object database).
    pub fn object(
        &self,
        kind: ObjectKind,
        id: &str,
    ) -> Result<Option<Result<Vec<u8>, String>>, GitError> {
        let key = object_key(kind, id);
        let ty = TargetType::Project.as_str().to_owned();
        let rows = self.rows(
            "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
             FROM metadata WHERE target_type = ?1 AND target_value = '' AND key = ?2",
            &[&ty, &key],
        )?;
        let Some(row) = rows.into_iter().find(|r| r.key == key) else {
            return Ok(None);
        };
        if row.value_type != "string" {
            return Ok(Some(Err(format!(
                "a {} value, not a string",
                row.value_type
            ))));
        }
        Ok(Some(self.value_bytes(row)))
    }

    /// The stored objects among `ids` (each 64 lowercase hex, distinct), in
    /// the order asked, leaving out the ids the store does not hold: the id,
    /// the kind it is filed under (the lowest kind when a forged store files
    /// one id under two), and its text as [`Reader::object`] reads it. One
    /// listing of the object keys, then one lookup per object held.
    pub fn objects(&self, ids: &[&str]) -> Result<Vec<ObjectText>, GitError> {
        let _s = vci_core::span!(
            info,
            "vci.git_meta",
            op = "reader.objects",
            count = ids.len()
        );
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let asked: HashSet<&str> = ids.iter().copied().collect();
        let mut kinds: HashMap<&str, ObjectKind> = HashMap::with_capacity(ids.len());
        for r in self.object_rows()? {
            if let Some(id) = asked.get(r.id.as_str()) {
                kinds.entry(id).or_insert(r.kind);
            }
        }
        let mut out = Vec::new();
        for id in ids {
            let Some(kind) = kinds.get(id) else {
                continue;
            };
            if let Some(text) = self.object(*kind, id)? {
                out.push(((*id).to_owned(), *kind, text));
            }
        }
        Ok(out)
    }

    /// What the store holds under each of these object ids (each 64
    /// lowercase hex), values not read: per id, the row of the lowest kind
    /// whose value is a string ([`Reader::objects`] reads that one), else
    /// [`ObjectSizeRow::NotAString`] when some kind's row holds another
    /// type, else `None` (no row: not held). Four index lookups per id.
    pub fn object_size_rows(&self, ids: &[&str]) -> Result<Vec<Option<ObjectSizeRow>>, GitError> {
        use rusqlite::OptionalExtension as _;
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(vec![None; ids.len()]);
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        let mut stmt = db
            .prepare_cached(
                "SELECT value_type, is_git_ref, is_promised,
                        CASE WHEN is_git_ref = 1 THEN value ELSE '' END, length(value)
                 FROM metadata WHERE target_type = ?1 AND target_value = '' AND key = ?2",
            )
            .map_err(|e| sql_err(path, e))?;
        let ty = TargetType::Project.as_str();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let mut found = None;
            for kind in [
                ObjectKind::Hdr,
                ObjectKind::Tables,
                ObjectKind::Shape,
                ObjectKind::State,
            ] {
                let row = stmt
                    .query_row(rusqlite::params![ty, object_key(kind, id)], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, bool>(1)?,
                            r.get::<_, bool>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .optional()
                    .map_err(|e| sql_err(path, e))?;
                let Some((vt, git_ref, promised, oid, len)) = row else {
                    continue;
                };
                if vt != "string" {
                    found.get_or_insert(ObjectSizeRow::NotAString);
                    continue;
                }
                found = Some(if promised {
                    match self.promised_blob(&Target::project(), &object_key(kind, id)) {
                        Some(oid) if self.promised_blob_here(&oid) => ObjectSizeRow::Blob(oid),
                        _ => ObjectSizeRow::NotFetched,
                    }
                } else if git_ref {
                    ObjectSizeRow::Blob(oid.trim().to_owned())
                } else {
                    ObjectSizeRow::Inline(u64::try_from(len).unwrap_or(0))
                });
                break;
            }
            out.push(found);
        }
        Ok(out)
    }

    /// Every stored attestation for `test_id`. Entries whose key does not
    /// have vci's shape or whose value is not a string are ignored; entries
    /// whose value cannot be read are returned with [`StoredEnvelope::error`]
    /// set.
    pub fn candidates(&self, test_id: &str) -> Result<Vec<StoredEnvelope>, GitError> {
        self.candidates_reading(test_id, |_| true)
    }

    /// [`Reader::candidates`], reading only the values whose key `read`
    /// accepts (2.7.8: a plan's choice of candidates needs their keys alone,
    /// and reading every candidate's envelope twice cost a vex plan about
    /// 18 s).
    pub fn candidates_reading(
        &self,
        test_id: &str,
        read: impl Fn(&str) -> bool,
    ) -> Result<Vec<StoredEnvelope>, GitError> {
        let _s = vci_core::span!(debug, "vci.git_meta", op = "reader.candidates");
        self.candidates_on(&target_for(test_id), &vci_core::test_key(test_id), read)
    }

    /// [`Reader::candidates_reading`] for the unit with test key `tk` on
    /// `target` (a unit known by its key alone, as `put` gets it).
    fn candidates_on(
        &self,
        target: &Target,
        tk: &str,
        read: impl Fn(&str) -> bool,
    ) -> Result<Vec<StoredEnvelope>, GitError> {
        let prefix = format!("{KEY_PREFIX}:{tk}:");
        let upper = format!("{KEY_PREFIX}:{tk};");
        let ty = target.target_type().as_str().to_owned();
        let value = target.value().unwrap_or("").to_owned();
        let rows = self.rows(
            "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
             FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key >= ?3 AND key < ?4",
            &[&ty, &value, &prefix, &upper],
        )?;
        let mut out: Vec<StoredEnvelope> = rows
            .into_iter()
            .filter_map(|r| self.decode_reading(r, &read))
            .filter(|e| e.test_key == tk)
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// How many attestations are stored (values not read).
    pub fn count(&self) -> Result<usize, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(0);
        };
        READER_QUERIES.with(|n| n.set(n.get() + 1));
        let prefix = format!("{KEY_PREFIX}:");
        let upper = format!("{KEY_PREFIX};");
        let mut stmt = db
            .prepare_cached(
                "SELECT target_type, key FROM metadata
                 WHERE key >= ?1 AND key < ?2 AND value_type = 'string'",
            )
            .map_err(|e| sql_err(path, e))?;
        let mut rows = stmt
            .query(rusqlite::params![prefix, upper])
            .map_err(|e| sql_err(path, e))?;
        let mut n = 0usize;
        while let Some(row) = rows.next().map_err(|e| sql_err(path, e))? {
            let ty = row
                .get_ref(0)
                .and_then(|v| Ok(v.as_str()?))
                .map_err(|e| sql_err(path, e))?;
            if TargetType::from_str(ty).is_err() {
                continue;
            }
            let k = row
                .get_ref(1)
                .and_then(|v| Ok(v.as_str()?))
                .map_err(|e| sql_err(path, e))?;
            if parse_key(k).is_some() {
                n += 1;
            }
        }
        Ok(n)
    }

    /// How many values of the store have not been fetched (promised rows).
    pub fn promised(&self) -> Result<usize, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(0);
        };
        db.query_row(
            "SELECT count(*) FROM metadata WHERE is_promised = 1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n.max(0) as usize)
        .map_err(|e| sql_err(path, e))
    }

    /// Whether the store holds at least one promised row (stops at the first
    /// matching row instead of scanning the whole table).
    fn has_promised(&self) -> Result<bool, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(false);
        };
        db.query_row(
            "SELECT EXISTS (SELECT 1 FROM metadata WHERE is_promised = 1)",
            [],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|e| sql_err(path, e))
    }

    /// Promised keys read directly over this read-only connection.
    fn promised_keys_ro(&self) -> Result<BTreeSet<Key>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(BTreeSet::new());
        };
        let mut stmt = db
            .prepare("SELECT target_type, target_value, key FROM metadata WHERE is_promised = 1")
            .map_err(|e| sql_err(path, e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| sql_err(path, e))?;
        let mut out = BTreeSet::new();
        for row in rows {
            let (tt, tv, key) = row.map_err(|e| sql_err(path, e))?;
            if let Ok(target_type) = TargetType::from_str(&tt) {
                out.insert(Key {
                    target_type,
                    target_value: tv,
                    key,
                });
            }
        }
        Ok(out)
    }

    /// The blob id each of `keys` (target type, target value, key) is stored as
    /// when fetched as a git blob reference, read over this read-only handle.
    fn value_blob_ids(
        &self,
        keys: &BTreeSet<(String, String, String)>,
    ) -> BTreeMap<(String, String, String), String> {
        let mut out = BTreeMap::new();
        if keys.is_empty() {
            return out;
        }
        let Ok(Some((_, db))) = self.borrow_db() else {
            return out;
        };
        if keys.len() <= 250 {
            let key_list: Vec<&(String, String, String)> = keys.iter().collect();
            let mut tuple_list = String::with_capacity(key_list.len() * 8);
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(key_list.len() * 3);
            for (i, (tt, tv, key)) in key_list.iter().enumerate() {
                if i > 0 {
                    tuple_list.push(',');
                }
                tuple_list.push_str("(?,?,?)");
                params.push(tt);
                params.push(tv);
                params.push(key);
            }
            let sql = format!(
                "SELECT target_type, target_value, key, value FROM metadata \
                 WHERE is_git_ref = 1 AND is_promised = 0 \
                 AND (target_type, target_value, key) IN (VALUES {tuple_list})"
            );
            let Ok(mut stmt) = db.prepare(&sql) else {
                return out;
            };
            let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(params), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            }) else {
                return out;
            };
            for (t, v, k, val) in rows.flatten() {
                if is_oid(val.trim()) {
                    out.insert((t, v, k), val.trim().to_owned());
                }
            }
            return out;
        }
        let Ok(mut stmt) = db.prepare(
            "SELECT target_type, target_value, key, value FROM metadata \
             WHERE is_git_ref = 1 AND is_promised = 0",
        ) else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        }) else {
            return out;
        };
        for (t, v, k, val) in rows.flatten() {
            let key = (t, v, k);
            if keys.contains(&key) && is_oid(val.trim()) {
                out.insert(key, val.trim().to_owned());
            }
        }
        out
    }

    /// Read the local prefetch-completeness stamp `(local_commit, pack_sig)` if present.
    fn prefetch_stamp_ro(&self) -> Option<(String, String)> {
        let (_, db) = self.borrow_db().ok()??;
        db.query_row(
            "SELECT local_commit, pack_sig FROM vci_prefetch_stamp LIMIT 1",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .ok()
    }

    /// Run `choose` across all `wanted` `(target_type, target_value, test_key)`
    /// units using a single read-only SQLite scan (without reading `value`),
    /// returning the chosen `(target_type, target_value, key)` tuples.
    fn choose_candidates_bulk(
        &self,
        wanted: &BTreeSet<(String, String, String)>,
        choose: &impl Fn(&[StoredEnvelope]) -> Vec<usize>,
    ) -> Result<BTreeSet<(String, String, String)>, GitError> {
        let Some((path, db)) = self.borrow_db()? else {
            return Ok(BTreeSet::new());
        };
        if wanted.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut by_unit: BTreeMap<(String, String, String), Vec<StoredEnvelope>> = BTreeMap::new();
        if wanted.len() <= 64 {
            let mut stmt = db
                .prepare_cached(
                    "SELECT key FROM metadata \
                     WHERE target_type = ?1 AND target_value = ?2 \
                     AND key >= ?3 AND key < ?4 AND value_type = 'string'",
                )
                .map_err(|e| sql_err(path, e))?;
            for unit in wanted {
                let (tt, tv, tk) = unit;
                let Ok(target_type) = TargetType::from_str(tt) else {
                    continue;
                };
                let target = Target::from_parts(target_type, (!tv.is_empty()).then(|| tv.clone()));
                let label = target_label(&target);
                let prefix = format!("{KEY_PREFIX}:{tk}:");
                let upper = format!("{KEY_PREFIX}:{tk};");
                let rows = stmt
                    .query_map(rusqlite::params![tt, tv, prefix, upper], |r| {
                        r.get::<_, String>(0)
                    })
                    .map_err(|e| sql_err(path, e))?;
                let mut cands = Vec::new();
                for row in rows {
                    let key = row.map_err(|e| sql_err(path, e))?;
                    let Some((parsed_tk, signer, sk)) = parse_key(&key) else {
                        continue;
                    };
                    if parsed_tk != tk {
                        continue;
                    }
                    let (test_key, signer, storage_key) =
                        (parsed_tk.to_owned(), signer.to_owned(), sk.to_owned());
                    let hint = parse_key_hint(&key);
                    cands.push(StoredEnvelope {
                        target: label.clone(),
                        key,
                        test_key,
                        signer,
                        storage_key,
                        issued: hint.as_ref().map(|h| h.issued),
                        tree: hint.and_then(|h| h.tree),
                        bytes: Vec::new(),
                        error: None,
                    });
                }
                if !cands.is_empty() {
                    by_unit.insert(unit.clone(), cands);
                }
            }
        } else {
            let prefix = format!("{KEY_PREFIX}:");
            let upper = format!("{KEY_PREFIX};");
            let mut stmt = db
                .prepare(
                    "SELECT target_type, target_value, key FROM metadata \
                     WHERE value_type = 'string' AND key >= ?1 AND key < ?2",
                )
                .map_err(|e| sql_err(path, e))?;
            let rows = stmt
                .query_map(rusqlite::params![prefix, upper], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| sql_err(path, e))?;
            for row in rows {
                let (tt, tv, key) = row.map_err(|e| sql_err(path, e))?;
                let Some((tk, signer, sk)) = parse_key(&key) else {
                    continue;
                };
                let (test_key, signer, storage_key) =
                    (tk.to_owned(), signer.to_owned(), sk.to_owned());
                let unit = (tt, tv, test_key.clone());
                if !wanted.contains(&unit) {
                    continue;
                }
                let Ok(target_type) = TargetType::from_str(&unit.0) else {
                    continue;
                };
                let target =
                    Target::from_parts(target_type, (!unit.1.is_empty()).then(|| unit.1.clone()));
                let hint = parse_key_hint(&key);
                by_unit.entry(unit).or_default().push(StoredEnvelope {
                    target: target_label(&target),
                    key,
                    test_key,
                    signer,
                    storage_key,
                    issued: hint.as_ref().map(|h| h.issued),
                    tree: hint.and_then(|h| h.tree),
                    bytes: Vec::new(),
                    error: None,
                });
            }
        }
        let mut chosen_keys = BTreeSet::new();
        for ((tt, tv, _), mut cands) in by_unit {
            cands.sort_by(|a, b| a.key.cmp(&b.key));
            for i in choose(&cands) {
                if let Some(e) = cands.get(i) {
                    chosen_keys.insert((tt.clone(), tv.clone(), e.key.clone()));
                }
            }
        }
        Ok(chosen_keys)
    }

    /// Every stored attestation on any target.
    pub fn all(&self) -> Result<Vec<StoredEnvelope>, GitError> {
        self.all_reading(|_| true)
    }

    /// [`Reader::all`], reading only the values whose key `read` accepts
    /// (the others are listed with `bytes` empty and `error` unset), sorted
    /// by (target, key).
    pub fn all_reading(
        &self,
        read: impl Fn(&str) -> bool,
    ) -> Result<Vec<StoredEnvelope>, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "reader.all");
        let prefix = format!("{KEY_PREFIX}:");
        let upper = format!("{KEY_PREFIX};");
        let rows = self.rows(
            "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
             FROM metadata WHERE key >= ?1 AND key < ?2 AND value_type = 'string'",
            &[&prefix, &upper],
        )?;
        let mut out: Vec<StoredEnvelope> = rows
            .into_iter()
            .filter_map(|r| self.decode_reading(r, &read))
            .collect();
        out.sort_by(|a, b| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
        Ok(out)
    }
}

/// One stored object as [`Reader::objects`] reads it: its id, the kind it is
/// filed under, and its base64 text or why it cannot be read.
pub type ObjectText = (String, ObjectKind, Result<Vec<u8>, String>);

/// What [`Reader::object_size_rows`] found under an object id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectSizeRow {
    /// Fetched and kept in the row: the text's length.
    Inline(u64),
    /// Fetched as a blob reference: the blob's id.
    Blob(String),
    /// A promised row: held, not fetched yet.
    NotFetched,
    /// A row whose value is not a string (`get_objects` cannot read it).
    NotAString,
}

/// One stored format-3 object as [`Reader::object_rows`] lists it (value
/// not read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRow {
    /// The kind its key files it under.
    pub kind: ObjectKind,
    /// Its id, 64 lowercase hex.
    pub id: String,
    /// When it was last put or fetched here (git-meta's `last_timestamp`,
    /// milliseconds since the epoch): the orphan rule's grace period and
    /// the state TTL count from it.
    pub put_at: i64,
    /// Whether its value is here (a promised row's is not).
    pub fetched: bool,
}

thread_local! {
    /// The queries [`Reader`]s ran on this thread ([`reader_queries`]).
    static READER_QUERIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many store queries [`Reader`]s have run on the calling thread so far
/// (one per unit listed, one per whole-store scan). For tests that check a
/// read is targeted rather than a scan; not part of the API.
#[doc(hidden)]
pub fn reader_queries() -> u64 {
    READER_QUERIES.with(|n| n.get())
}

// ---- tree snapshots -----------------------------------------------------------

/// A metadata commit's tree as git-meta parses it, minus the entries it
/// cannot read.
struct Snapshot {
    parsed: ParsedTree,
}

/// What a metadata commit's tree holds, read from its paths alone: the keys
/// of its string values and of its whole-key tombstones (git-meta's tree
/// layout: `<target>/<key segments>/__value` and
/// `<target>/__tombstones/<key segments>/__deleted`, a key's segments being
/// its `:`-separated parts), plus what [`Snapshot`] records about entries
/// git-meta cannot read. No blob is read: parsing values ([`Snapshot`]) reads
/// every attestation of the tree, which on a large store is most of the
/// cost of a fetch or push.
#[derive(Clone)]
struct KeySnapshot {
    tree: String,
    values: BTreeSet<Key>,
    /// The blob of each string value.
    value_blobs: BTreeMap<Key, String>,
    tombstones: BTreeSet<Key>,
    /// The blob of each whole-key tombstone (its deletion record).
    tombstone_blobs: BTreeMap<Key, String>,
    /// The blob of each stored input manifest, by input root.
    manifest_blobs: BTreeMap<String, String>,
    /// The blob of each stored format-3 object, by key
    /// (`vci:object:<kind>:<id>`).
    object_blobs: BTreeMap<String, String>,
    /// Entries of a target git-meta reads that are neither a string value
    /// nor a whole-key deletion record (a set or list value, or a member
    /// deletion record), by path: only git-meta's own merge reads those.
    others: Vec<String>,
    /// First entry whose mode is not `100644`, whose key is invalid, or whose
    /// path is not git-meta's canonical path for its key (triggers fallback
    /// in `materialize_lazy`).
    non_canonical: Option<String>,
    bad: Vec<String>,
    clean_tree: Option<String>,
}

/// A git directory of its own in which git-meta serializes the store (see
/// [`AttestStore::serialize_with_git_meta`]), so that git-meta's commit
/// lands on a copy of `refs/<ns>/local/main` and the repository's ref
/// moves only once vci checked it: `objects` and `git-meta.sqlite` are
/// symbolic links to the repository's (SQLite resolves the link, so its
/// write-ahead log and locks are the store's own), `config` names the
/// session's namespace and identity, and `refs/<ns>/local/*` are copies of
/// the repository's refs. Removed when dropped; one a killed process left
/// is removed by the next serialization.
struct ScratchGitDir {
    dir: Utf8PathBuf,
}

impl ScratchGitDir {
    fn create(
        store_dir: &Utf8Path,
        db: &Utf8Path,
        session: &Session,
        object_format: Option<&str>,
        refs: &BTreeMap<String, String>,
    ) -> Result<Self, GitError> {
        let dir = store_dir.join(format!("{SCRATCH_PREFIX}{}", std::process::id()));
        Self::remove(&dir);
        let scratch = ScratchGitDir { dir };
        let err = |what: &str, e: std::io::Error| {
            GitError::Meta(format!(
                "making the scratch git directory {} for git-meta's serialization: {what}: {e}",
                scratch.dir
            ))
        };
        let real = |p: Utf8PathBuf| std::fs::canonicalize(&p).map_err(|e| err(p.as_str(), e));
        let objects = real(store_dir.join("objects"))?;
        let db = real(db.to_owned())?;
        std::fs::create_dir_all(scratch.dir.join("refs").join("heads"))
            .map_err(|e| err("refs", e))?;
        std::fs::write(scratch.dir.join("HEAD"), "ref: refs/heads/main\n")
            .map_err(|e| err("HEAD", e))?;
        // A config value, quoted as git's config syntax reads it.
        let quote = |v: &str| {
            let mut q = String::from("\"");
            for c in v.chars().filter(|c| !c.is_control()) {
                if c == '"' || c == '\\' {
                    q.push('\\');
                }
                q.push(c);
            }
            q.push('"');
            q
        };
        let mut config = String::new();
        config.push_str("[core]\n");
        match object_format {
            Some(f) => {
                config.push_str("\trepositoryformatversion = 1\n\tbare = true\n");
                config.push_str(&format!("[extensions]\n\tobjectformat = {}\n", quote(f)));
            }
            None => config.push_str("\trepositoryformatversion = 0\n\tbare = true\n"),
        }
        config.push_str(&format!(
            "[user]\n\tname = {}\n\temail = {}\n[meta]\n\tnamespace = {}\n",
            quote(session.name()),
            quote(session.email()),
            quote(session.namespace())
        ));
        std::fs::write(scratch.dir.join("config"), config).map_err(|e| err("config", e))?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&objects, scratch.dir.join("objects"))
                .map_err(|e| err("objects", e))?;
            std::os::unix::fs::symlink(&db, scratch.dir.join(STORE_FILE))
                .map_err(|e| err(STORE_FILE, e))?;
        }
        #[cfg(not(unix))]
        {
            let _ = (&objects, &db);
            return Err(err(
                "symbolic links",
                std::io::Error::other("not supported on this platform"),
            ));
        }
        for (name, oid) in refs {
            let path = scratch.dir.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| err(name, e))?;
            }
            std::fs::write(&path, format!("{oid}\n")).map_err(|e| err(name, e))?;
        }
        Ok(scratch)
    }

    /// The refs under `prefix` (`refs/<ns>/local/`) git-meta left here:
    /// name -> commit (loose refs: this directory has no packed refs).
    fn refs(&self, prefix: &str) -> Result<BTreeMap<String, String>, GitError> {
        let mut out = BTreeMap::new();
        let mut dirs = vec![(
            self.dir.join(prefix.trim_end_matches('/')),
            prefix.to_owned(),
        )];
        while let Some((dir, name)) = dirs.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(GitError::Meta(format!(
                        "reading the refs git-meta wrote in {dir}: {e}"
                    )));
                }
            };
            for e in entries.flatten() {
                let file = e.file_name().to_string_lossy().into_owned();
                let full = format!("{name}{file}");
                let path = dir.join(&file);
                let Ok(kind) = e.file_type() else {
                    continue;
                };
                if kind.is_dir() {
                    dirs.push((path, format!("{full}/")));
                } else if kind.is_file()
                    && !file.ends_with(".lock")
                    && let Ok(text) = std::fs::read_to_string(&path)
                    && is_oid(text.trim())
                {
                    out.insert(full, text.trim().to_owned());
                }
            }
        }
        Ok(out)
    }

    /// Remove `dir`, its symbolic links first (never followed).
    fn remove(dir: &Utf8Path) {
        let _ = std::fs::remove_file(dir.join("objects"));
        let _ = std::fs::remove_file(dir.join(STORE_FILE));
        let _ = std::fs::remove_dir_all(dir);
    }
}

impl Drop for ScratchGitDir {
    fn drop(&mut self) {
        Self::remove(&self.dir);
    }
}

/// How long a deletion record is kept before a push or `vci prune` drops it
/// (see [`AttestStore::drop_old_deletion_records`]) when the command line
/// set no window ([`set_deletion_records_keep`], `[store]
/// deletion_records_hours`); `VCI_DELETION_RECORDS_KEEP_SECS` wins over
/// both.
///
/// 24 hours from 2.7.20 to 2.9; 6 since 2.10: on 6 November vex's
/// metadata tree held 148,423 attestation deletion records, 145,306 of them
/// written in the 24 hours before (each run's superseded attestations,
/// most deleted within hours of being issued) and 22,897 in the last 6, so
/// the window, not the drop, decided the tree's size. A record only stops a
/// clone whose history does not reach the deletion from bringing the value
/// back (a merge with any clone whose history has the value deletes it
/// without one); such a value is superseded, expired or unreferenced, and
/// the next `vci prune` deletes it again.
const DELETION_RECORDS_KEEP_SECS: i64 = 6 * 60 * 60;
/// The message of the commit without parents `vci push --rewrite-history`
/// publishes (see [`AttestStore::rewritten_base`]).
const REWRITE_MESSAGE: &str = "vci: metadata history rewritten (vci push --rewrite-history)";
/// The trailer of such a commit naming the local metadata commit whose tree
/// it publishes (2.10, see [`AttestStore::rewritten_base`]).
const REWRITE_SOURCE: &str = "Rewrite-of";
/// How many deletion records past the window make a push drop them (`vci
/// prune` drops any); `VCI_DELETION_RECORDS_DROP_AT`. 20,000 until 2.9.
const DELETION_RECORDS_DROP_AT: i64 = 2_000;

/// The window [`set_deletion_records_keep`] set, in seconds; negative while
/// unset.
static DELETION_RECORDS_KEEP: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-1);

/// Set how long this process keeps deletion records before a push or `vci
/// prune` drops them (`[store] deletion_records_hours`, resolved by the
/// command line); `VCI_DELETION_RECORDS_KEEP_SECS` still wins.
pub fn set_deletion_records_keep(window: Duration) {
    DELETION_RECORDS_KEEP.store(
        i64::try_from(window.as_secs()).unwrap_or(i64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// The deletion-record window in milliseconds: `VCI_DELETION_RECORDS_KEEP_SECS`,
/// else what [`set_deletion_records_keep`] set, else
/// [`DELETION_RECORDS_KEEP_SECS`].
fn deletion_records_keep_ms() -> i64 {
    let secs = std::env::var("VCI_DELETION_RECORDS_KEEP_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or_else(|| {
            let set = DELETION_RECORDS_KEEP.load(std::sync::atomic::Ordering::Relaxed);
            if set >= 0 {
                set
            } else {
                DELETION_RECORDS_KEEP_SECS
            }
        });
    secs.max(0).saturating_mul(1000)
}

/// The deletion records of the local store: how many there are, how many
/// are older than the window, and of those how many wait for their
/// deletion to be published ([`AttestStore::deletion_record_counts`]), or
/// were dropped ([`AttestStore::drop_deletion_records`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeletionRecords {
    pub total: usize,
    pub old: usize,
    /// Of the old ones, those kept because their deletion is not published
    /// yet: the local metadata tree, or the remote tip this clone last
    /// fetched or pushed, still holds the value (see
    /// [`AttestStore::drop_deletion_records`]).
    pub unpublished: usize,
    /// Rows removed from the store (by a drop; 0 when counted).
    pub dropped: usize,
    /// The window, in seconds.
    pub window_secs: i64,
}

/// What [`AttestStore::compact_store`] did to the local store's file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Compacted {
    /// git-meta's log rows removed (older than the last materialization
    /// and than a day).
    pub log_rows: usize,
    /// The file's size before and after, when it was vacuumed.
    pub vacuumed: Option<(u64, u64)>,
}

/// Free the pages of a SQLite file once they are a quarter of it and at
/// least 16 MiB: `PRAGMA incremental_vacuum` when the file is in
/// incremental mode, else the one `VACUUM` that puts it there (later ones
/// are then incremental). Returns the file's size in bytes before and after
/// when it freed anything.
/// Inspect freelist statistics on `db`. Returns `Some((before_bytes,
/// is_incremental))` when the database meets the vacuum threshold (>= 16 MiB
/// and >= 25% of total pages), or `None` when no vacuum is needed.
fn sqlite_vacuum_plan(db: &rusqlite::Connection) -> rusqlite::Result<Option<(u64, bool)>> {
    let pragma = |name: &str| -> rusqlite::Result<i64> {
        db.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
    };
    let free = pragma("freelist_count")?.max(0) as u64;
    // SQLite's maximum page size is 64 KiB, so fewer than 256 free pages can
    // never reach the 16 MiB threshold; bail out in 1 PRAGMA instead of 3.
    if free < 256 {
        return Ok(None);
    }
    let page = pragma("page_size")?.max(0) as u64;
    if free * page < 16 * 1024 * 1024 {
        return Ok(None);
    }
    let pages = pragma("page_count")?.max(0) as u64;
    if free * 4 < pages {
        return Ok(None);
    }
    Ok(Some((pages * page, pragma("auto_vacuum")? == 2)))
}

pub(crate) fn compact_sqlite(db: &rusqlite::Connection) -> rusqlite::Result<Option<(u64, u64)>> {
    let Some((before, incremental)) = sqlite_vacuum_plan(db)? else {
        return Ok(None);
    };
    if incremental {
        // It frees a page a step: stepped to the end, not run once.
        let mut stmt = db.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    } else {
        db.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
    }
    let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let page = db
        .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))?
        .max(0) as u64;
    let after = db
        .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))?
        .max(0) as u64
        * page;
    Ok(Some((before, after)))
}

/// Nanoseconds `put_manifest` spent in each of its parts.
static PUT_NS: [std::sync::atomic::AtomicU64; 4] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

/// A tree entry's mode, kind and object id, owned.
type OwnedTreeEntry = (Vec<u8>, Vec<u8>, Vec<u8>);

/// A path's change between two trees: the mode it had, and the blob ids it
/// had before and after (all zeros: absent).
type PathChange = (String, String, String);

/// How many commits the kept tree listing may be behind the tree to list
/// for its difference to be taken instead of listing anew (see
/// [`AttestStore::cached_tree_listing`]).
const TREE_CACHE_MAX_BEHIND: u64 = 40;

/// git-meta's tree layout names (pinned with the crate version).
const VALUE_BLOB: &str = "__value";
const TOMBSTONE_DIR: &str = "__tombstones";
const TOMBSTONE_BLOB: &str = "__deleted";
const SET_DIR: &str = "__set";
const LIST_DIR: &str = "__list";

/// The key a git-meta tree path names, as [`KeySnapshot`] classifies it.
#[derive(Debug, PartialEq, Eq)]
enum PathKey {
    Value(String),
    Tombstone(String),
    Other,
}

fn classify_key_parts(key_parts: &[&str]) -> PathKey {
    let reserved = |segs: &[&str]| {
        segs.iter()
            .any(|s| [VALUE_BLOB, TOMBSTONE_DIR, TOMBSTONE_BLOB, SET_DIR, LIST_DIR].contains(s))
    };
    match key_parts.split_last() {
        Some((&VALUE_BLOB, segs)) if !segs.is_empty() && !reserved(segs) => {
            PathKey::Value(segs.join(":"))
        }
        Some((&TOMBSTONE_BLOB, rest))
            if rest.first() == Some(&TOMBSTONE_DIR) && rest.len() >= 2 && !reserved(&rest[1..]) =>
        {
            PathKey::Tombstone(rest[1..].join(":"))
        }
        _ => PathKey::Other,
    }
}

fn classify_key_parts_into(key_parts: &[&str], out: &mut String) -> Option<bool> {
    let reserved = |segs: &[&str]| {
        segs.iter()
            .any(|s| [VALUE_BLOB, TOMBSTONE_DIR, TOMBSTONE_BLOB, SET_DIR, LIST_DIR].contains(s))
    };
    let write_joined = |segs: &[&str], buf: &mut String| {
        buf.clear();
        for (i, s) in segs.iter().enumerate() {
            if i > 0 {
                buf.push(':');
            }
            buf.push_str(s);
        }
    };
    match key_parts.split_last() {
        Some((&VALUE_BLOB, segs)) if !segs.is_empty() && !reserved(segs) => {
            write_joined(segs, out);
            Some(false)
        }
        Some((&TOMBSTONE_BLOB, rest))
            if rest.first() == Some(&TOMBSTONE_DIR) && rest.len() >= 2 && !reserved(&rest[1..]) =>
        {
            write_joined(&rest[1..], out);
            Some(true)
        }
        _ => None,
    }
}

/// A `--full-tree -r -z` ls-tree record: (mode, type, oid, path bytes).
type TreeRecord<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn iter_ls_tree(out: &[u8]) -> impl Iterator<Item = TreeRecord<'_>> {
    out.split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .filter_map(|rec| {
            let tab = rec.iter().position(|b| *b == b'\t')?;
            let (meta, path) = (&rec[..tab], &rec[tab + 1..]);
            let mut f = meta.split(|b| *b == b' ');
            Some((f.next()?, f.next()?, f.next()?, path))
        })
}

fn split_ls_tree(out: &[u8]) -> Vec<TreeRecord<'_>> {
    iter_ls_tree(out).collect()
}

// ---- writing and exchange -----------------------------------------------------

/// Whether a push publishes the local metadata as one commit without
/// parents ([`AttestStore::push_impl`]).
#[derive(Debug, Clone, Copy)]
enum Rewrite {
    /// Never: one commit on top of the remote's tip (`vci push`).
    Never,
    /// Always (`vci push --rewrite-history`).
    Always,
    /// When the history the attempt fetched holds more than this many
    /// commits (`vci prune` past `[store] history_max_commits`).
    LongerThan(u64),
}

/// What one fetch-and-merge round found.
struct Round {
    found: bool,
    /// When this round's `git fetch` finished observing the remote ref.
    fetched_at: std::time::Instant,
    /// Keys with a local deletion record before the merge: the only keys a
    /// push may drop from the remote tip.
    deleted_here: BTreeSet<Key>,
    /// The remote tip commit and its parsed tree snapshot when listed during
    /// this round, so `push_impl` can reuse it without re-walking the tree.
    tip_snap: Option<(String, KeySnapshot)>,
    /// Exact count of metadata tombstones in the store after the round when
    /// known (e.g. `Some(0)` lets `push_impl` skip `drop_old_deletion_records`).
    tombstone_count: Option<usize>,
    /// Minimum timestamp among metadata tombstones when known (lets
    /// `push_impl` skip `drop_old_deletion_records` when none are expired).
    tombstone_min_ts: Option<i64>,
    /// Exact count of stored attestations after the round when known without
    /// an extra SQLite open (`vci fetch` prints it directly).
    attestation_count: Option<usize>,
    /// Known OID of `local_ref` at the end of the round (saves a `read_ref`
    /// in `push_impl`).
    local_now: Option<String>,
    /// Known OID of the remote tracking ref at the end of the round (saves a
    /// `read_ref` in `push_impl`).
    tip_now: Option<String>,
    /// Whether `tip_now`'s tree was already verified complete during this round.
    tip_complete: bool,
    /// Whether `local_now` was just serialized with sole parent `tip_now`
    /// (lets `push_impl` skip `rebase_onto`).
    local_parent_is_tip: bool,
}

/// What a merge from the trees' paths ([`AttestStore::materialize_lazy`])
/// did.
struct Materialized {
    /// Entries changed (values taken, deletion records applied, values
    /// deleted).
    changed: usize,
    /// Whether it merged two histories (else a fast-forward).
    merged: bool,
    /// Values taken whose blobs are not here (promised rows).
    promised: usize,
    /// Attestations the tree dropped without a deletion record.
    without_record: usize,
    /// Whether `last_materialized` was updated with no concurrent modifications
    /// (so `local_ref` already reflects every store row).
    up_to_date: bool,
    /// Commit OID `local_ref` was moved to.
    to_commit: String,
    /// Whether `to_commit` already has `tip` as its sole parent (linearized for push).
    parent_is_tip: bool,
}

struct PublishedDeletions {
    published: Vec<Key>,
    unpublished: usize,
    unpublished_keys: Vec<Key>,
    /// Tree paths to remove from `local` when `local` is `Some` and the caller
    /// asked for them (collected directly from `local`'s tree listing without
    /// recomputing SHA-1 sharded `tombstone_path`s).
    remove_paths: Vec<String>,
}

struct DisjointMergeMeta {
    tree_oid: String,
    tree_eq_local: bool,
    tree_listing: Option<Vec<u8>>,
}

struct MergeFromPathsOutcome {
    commit: String,
    rebased: Option<String>,
    merge_meta: Option<DisjointMergeMeta>,
}

/// Messages collected along an exchange.
#[derive(Default)]
struct Report {
    warnings: Vec<String>,
    notes: Vec<String>,
}

impl Report {
    fn warn(&mut self, w: String) {
        if !self.warnings.contains(&w) {
            self.warnings.push(w);
        }
    }
    fn note(&mut self, n: String) {
        if !self.notes.contains(&n) {
            self.notes.push(n);
        }
    }
}

/// `git fetch` of a ref the remote does not have: the remote has no metadata
/// yet (git says "couldn't find remote ref", older versions capitalise it).
fn is_missing_remote_ref(e: &GitError) -> bool {
    let text = e.to_string().to_ascii_lowercase();
    text.contains("couldn't find remote ref") || text.contains("could not find remote ref")
}

/// What [`AttestStore::unsendable`] found.
#[derive(Debug, Default)]
struct Unsendable {
    /// Values the remote does not have (any more).
    gone: Vec<Key>,
    /// Values that could not be fetched for another reason, with it.
    stuck: Vec<(Key, Option<String>)>,
}

/// A fetch of object ids the server refused because it does not have them
/// (any more): not reachable from its refs, or never there.
fn is_unavailable_object(text: &str) -> bool {
    text.contains("not our ref")
        || text.contains("unadvertised object")
        || text.contains("no such object")
}

/// The object a failed `git push` named as one it could not read (git
/// tried its lazy fetch, which vci disables): `fatal: could not fetch <oid>
/// from promisor remote`.
fn unreadable_object(stderr: &str) -> Option<String> {
    stderr
        .lines()
        .find_map(|l| {
            l.strip_prefix("fatal: could not fetch ")
                .or_else(|| l.strip_prefix("fatal: unable to read "))
        })
        .and_then(|l| l.split_whitespace().next())
        .filter(|o| is_oid(o))
        .map(str::to_owned)
}

fn is_ref_race(e: &GitError) -> bool {
    let text = e.to_string();
    text.contains("cannot lock ref")
        || text.contains("Unable to create") && text.contains(".lock")
        || text.contains("but expected")
        || matches!(e, GitError::Meta(m) if m.contains("lock"))
}

fn parse_tombstone_json(bytes: &[u8]) -> Option<Tombstone> {
    let s = bytes.trim_ascii();
    if let Some(rest) = s.strip_prefix(b"{\"timestamp\":")
        && let Some(inner) = rest.strip_suffix(b"\"}")
        && let Some(comma) = inner.iter().position(|&b| b == b',')
        && let Some(email_bytes) = inner[comma + 1..].strip_prefix(b"\"email\":\"")
        && !email_bytes
            .iter()
            .any(|&b| b == b'"' || b == b'\\' || b < 0x20)
        && let Ok(ts_str) = std::str::from_utf8(&inner[..comma])
        && let Ok(timestamp) = ts_str.parse::<i64>()
        && let Ok(email) = std::str::from_utf8(email_bytes)
    {
        return Some(Tombstone {
            timestamp,
            email: email.to_owned(),
        });
    }
    if let Some(rest) = s.strip_prefix(b"{\"email\":\"")
        && let Some(inner) = rest.strip_suffix(b"}")
        && let Some(q) = inner.iter().position(|&b| b == b'"')
        && let Some(ts_bytes) = inner[q + 1..].strip_prefix(b",\"timestamp\":")
        && !inner[..q].iter().any(|&b| b == b'\\' || b < 0x20)
        && let Ok(ts_str) = std::str::from_utf8(ts_bytes)
        && let Ok(timestamp) = ts_str.parse::<i64>()
        && let Ok(email) = std::str::from_utf8(&inner[..q])
    {
        return Some(Tombstone {
            timestamp,
            email: email.to_owned(),
        });
    }
    serde_json::from_slice::<Tombstone>(bytes).ok()
}

pub(crate) fn manifest_roots_on(
    path: &Utf8Path,
    db: &rusqlite::Connection,
) -> Result<BTreeSet<String>, GitError> {
    let prefix = format!("{MANIFEST_PREFIX}:");
    let upper = format!("{MANIFEST_PREFIX};");
    let ty = TargetType::Project.as_str();
    let mut stmt = db
        .prepare_cached(
            "SELECT key FROM metadata
             WHERE target_type = ?1 AND target_value = '' AND key >= ?2 AND key < ?3",
        )
        .map_err(|e| sql_err(path, e))?;
    let rows = stmt
        .query_map(rusqlite::params![ty, prefix, upper], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|e| sql_err(path, e))?;
    let mut out = BTreeSet::new();
    for r in rows {
        let key = r.map_err(|e| sql_err(path, e))?;
        if let Some(root) = parse_manifest_key(&key) {
            out.insert(root.to_owned());
        }
    }
    Ok(out)
}

pub(crate) fn object_rows_on(
    path: &Utf8Path,
    db: &rusqlite::Connection,
) -> Result<Vec<ObjectRow>, GitError> {
    let prefix = format!("{OBJECT_PREFIX}:");
    let upper = format!("{OBJECT_PREFIX};");
    let ty = TargetType::Project.as_str();
    let mut stmt = db
        .prepare_cached(
            "SELECT key, last_timestamp, is_promised FROM metadata
             WHERE target_type = ?1 AND target_value = '' AND key >= ?2 AND key < ?3
               AND value_type = 'string'",
        )
        .map_err(|e| sql_err(path, e))?;
    let rows = stmt
        .query_map(rusqlite::params![ty, prefix, upper], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, bool>(2)?,
            ))
        })
        .map_err(|e| sql_err(path, e))?;
    let mut out = Vec::new();
    for r in rows {
        let (key, put_at, promised) = r.map_err(|e| sql_err(path, e))?;
        if let Some((kind, id)) = parse_object_key(&key) {
            out.push(ObjectRow {
                kind,
                id: id.to_owned(),
                put_at,
                fetched: !promised,
            });
        }
    }
    out.sort_by(|a, b| (a.kind as u8, &a.id).cmp(&(b.kind as u8, &b.id)));
    Ok(out)
}

pub(crate) fn run_state_keys_on(
    path: &Utf8Path,
    db: &rusqlite::Connection,
    prefix: &str,
) -> Result<Vec<String>, GitError> {
    let ty = TargetType::Project.as_str();
    // Every prefix vci asks for ends in `:`, whose successor is `;`; one
    // without a successor (empty) is every key from it on.
    let upper = prefix_upper(prefix);
    let mut stmt = db
        .prepare_cached(if upper.is_some() {
            RUN_STATE_KEYS_SQL
        } else {
            "SELECT key FROM metadata
             WHERE target_type = ?1 AND target_value = '' AND key >= ?2 AND ?3 IS NULL
               AND value_type = 'string'
             ORDER BY key"
        })
        .map_err(|e| sql_err(path, e))?;
    let rows = stmt
        .query_map(rusqlite::params![ty, prefix, upper], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|e| sql_err(path, e))?;
    let mut out = Vec::new();
    for r in rows {
        let key = r.map_err(|e| sql_err(path, e))?;
        if key.starts_with(prefix) && vci_store::parse_run_state_key(&key).is_some() {
            out.push(key);
        }
    }
    Ok(out)
}

pub(crate) fn attestation_hints_on(
    path: &Utf8Path,
    db: &rusqlite::Connection,
) -> Result<BTreeSet<String>, GitError> {
    let prefix = format!("{KEY_PREFIX}:");
    let upper = format!("{KEY_PREFIX};");
    let mut stmt = db
        .prepare_cached(
            "SELECT key FROM metadata WHERE key >= ?1 AND key < ?2 AND value_type = 'string'",
        )
        .map_err(|e| sql_err(path, e))?;
    let rows = stmt
        .query_map(rusqlite::params![prefix, upper], |r| r.get::<_, String>(0))
        .map_err(|e| sql_err(path, e))?;
    let mut out = BTreeSet::new();
    for r in rows {
        let key = r.map_err(|e| sql_err(path, e))?;
        if parse_key(&key).is_some()
            && let Some(h) = vci_store::parse_key_hint(&key)
        {
            out.insert(vci_store::hint_segment(&h));
        }
    }
    Ok(out)
}

const BLOB_REF_MAGIC: &[u8; 8] = b"VCIBR1\0\0";
const MAX_BLOB_REF_ENTRIES: usize = 100_000;
static BLOB_REF_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn parse_blob_ref_cache(data: &[u8]) -> HashMap<String, String> {
    if data.len() < 20 || &data[..8] != BLOB_REF_MAGIC {
        return HashMap::new();
    }
    let body_end = data.len() - 8;
    let stored_hash = u64::from_le_bytes(data[body_end..].try_into().unwrap_or([0; 8]));
    if fnv1a_64(&data[..body_end]) != stored_hash {
        return HashMap::new();
    }
    let count = u32::from_le_bytes(data[8..12].try_into().unwrap_or([0; 4])) as usize;
    if count > MAX_BLOB_REF_ENTRIES {
        return HashMap::new();
    }
    let mut out = HashMap::with_capacity(count);
    let mut pos = 12;
    for _ in 0..count {
        if pos + 2 > body_end {
            return HashMap::new();
        }
        let oid_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + oid_len + 4 > body_end {
            return HashMap::new();
        }
        let Ok(oid) = std::str::from_utf8(&data[pos..pos + oid_len]) else {
            return HashMap::new();
        };
        pos += oid_len;
        let val_len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4])) as usize;
        pos += 4;
        if pos + val_len > body_end {
            return HashMap::new();
        }
        let Ok(val) = std::str::from_utf8(&data[pos..pos + val_len]) else {
            return HashMap::new();
        };
        pos += val_len;
        out.insert(oid.to_owned(), val.to_owned());
    }
    if pos != body_end {
        return HashMap::new();
    }
    out
}

const MEMO_MAGIC: &[u8; 8] = b"VCIMM1\0\0";
const MAX_MEMO_ENTRIES: usize = 100_000;
const MEMO_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const MEMO_REFRESH_MS: i64 = 24 * 60 * 60 * 1000;
static MEMO_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

type MemoEntries = BTreeMap<(String, String), (String, i64)>;

fn parse_memo_cache(data: &[u8]) -> Option<MemoEntries> {
    if data.len() < 20 || &data[..8] != MEMO_MAGIC {
        return None;
    }
    let body_end = data.len() - 8;
    let stored_hash = u64::from_le_bytes(data[body_end..].try_into().ok()?);
    if fnv1a_64(&data[..body_end]) != stored_hash {
        return None;
    }
    let count = u32::from_le_bytes(data[8..12].try_into().ok()?) as usize;
    if count > MAX_MEMO_ENTRIES {
        return None;
    }
    let mut out = BTreeMap::new();
    let mut pos = 12;
    for _ in 0..count {
        if body_end - pos < 2 {
            return None;
        }
        let tree_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if body_end - pos < tree_len {
            return None;
        }
        let tree16 = std::str::from_utf8(&data[pos..pos + tree_len]).ok()?;
        pos += tree_len;
        if body_end - pos < 2 {
            return None;
        }
        let tk_len = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if body_end - pos < tk_len {
            return None;
        }
        let test_key = std::str::from_utf8(&data[pos..pos + tk_len]).ok()?;
        pos += tk_len;
        if body_end - pos < 4 {
            return None;
        }
        let key_len = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        if body_end - pos < key_len {
            return None;
        }
        let key = std::str::from_utf8(&data[pos..pos + key_len]).ok()?;
        pos += key_len;
        if body_end - pos < 8 {
            return None;
        }
        let at = i64::from_le_bytes(data[pos..pos + 8].try_into().ok()?);
        pos += 8;
        out.insert(
            (tree16.to_owned(), test_key.to_owned()),
            (key.to_owned(), at),
        );
    }
    if pos != body_end {
        return None;
    }
    Some(out)
}

impl<'a> AttestStore<'a> {
    pub fn new(repo: &'a Repo) -> Self {
        AttestStore { repo }
    }

    /// Share one git-meta session and one store connection among the writes
    /// made while the guard lives (2.7.15: storing a vex Rails run's 1,018
    /// units opened three sessions and three connections each, and read
    /// every earlier attestation of the unit, 33 s in all).
    pub fn batch(&self) -> Result<BatchGuard, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "batch");
        let root = self.repo.root().to_owned();
        let open = BATCH.with(|b| {
            b.borrow_mut().as_mut().map(|c| {
                if c.root == root {
                    c.depth += 1;
                    true
                } else {
                    false
                }
            })
        });
        match open {
            Some(true) => {
                return Ok(BatchGuard {
                    root: Some(root),
                    _not_send: std::marker::PhantomData,
                });
            }
            Some(false) => {
                return Ok(BatchGuard {
                    root: None,
                    _not_send: std::marker::PhantomData,
                });
            }
            None => {}
        }
        let email = self.config_email();
        // Defer taking/opening the RW SQLite connection until the first write
        // inside `in_batch`. Read-only queries run between `batch()` and the
        // first write (e.g. `collect_objects`'s `gc_keys` scan inside
        // `drop_superseded`'s `gc_batch`) can then reuse `SHARED_RW` directly
        // without opening a second SQLite handle, and zero-write batches cost
        // zero SQLite work.
        BATCH.with(|b| {
            *b.borrow_mut() = Some(BatchConns {
                root: root.clone(),
                email,
                session: None,
                db: None,
                lazy_init: true,
                needs_schema_init: false,
                session_lock: None,
                staged: None,
                depth: 1,
                open: false,
                sync_deferred: false,
                tables: BatchTables::default(),
                stamps: Vec::new(),
                cover_trigger_dropped: false,
                pending_rm_logs: Vec::new(),
                broken: None,
            })
        });
        Ok(BatchGuard {
            root: Some(root),
            _not_send: std::marker::PhantomData,
        })
    }

    /// Run `f` inside this thread's batch of this repository: on the
    /// batch's connection, in its transaction (opened by the first write),
    /// in a savepoint of its own that a failure rolls back. `f` adds the
    /// keys it wrote to the stamps. `None` when no such batch is open, or
    /// it has no connection: the caller writes through git-meta.
    fn in_batch<T>(
        &self,
        f: impl FnOnce(
            &rusqlite::Connection,
            BatchTables,
            &mut BatchSession<'_, '_>,
            &mut Vec<BatchStamp>,
        ) -> Result<T, GitError>,
    ) -> Option<Result<T, GitError>> {
        self.in_batch_with_hint(0, f)
    }

    fn in_batch_with_hint<T>(
        &self,
        bulk_rm_items: usize,
        f: impl FnOnce(
            &rusqlite::Connection,
            BatchTables,
            &mut BatchSession<'_, '_>,
            &mut Vec<BatchStamp>,
        ) -> Result<T, GitError>,
    ) -> Option<Result<T, GitError>> {
        BATCH.with(|b| {
            let mut b = b.borrow_mut();
            let c = b.as_mut().filter(|c| c.root == self.repo.root())?;
            let BatchConns {
                email,
                session,
                db,
                lazy_init,
                needs_schema_init,
                session_lock,
                staged,
                open,
                sync_deferred,
                tables,
                stamps,
                cover_trigger_dropped,
                pending_rm_logs,
                broken,
                ..
            } = c;
            if let Some(why) = broken {
                return Some(Err(GitError::Store(why.clone())));
            }
            if db.is_none() && *lazy_init {
                *lazy_init = false;
                if bulk_rm_items >= STAGED_WARM_BATCH_MIN_ITEMS
                    && session.is_none()
                    && let Some((path, conn, tmp, pre_stamp, lock)) =
                        self.try_open_staged_warm_batch(bulk_rm_items)
                {
                    *db = Some((path, conn));
                    *needs_schema_init = false;
                    *session_lock = Some(lock);
                    *staged = Some((tmp, pre_stamp));
                } else {
                    match self.open_db_rw_for_bulk() {
                        Ok((path, conn, schema_init, lock)) => {
                            *db = Some((path, conn));
                            *needs_schema_init = schema_init;
                            *session_lock = lock;
                        }
                        Err(e) => return Some(Err(e)),
                    }
                }
            }
            let (path, db) = db.as_mut()?;
            let is_staged = staged.is_some();
            let was_open = *open;
            let defer_sync = !was_open && !is_staged && store_sync_mode() == "NORMAL";
            if !was_open && *needs_schema_init {
                // `open_db_rw_for_bulk` already configured `synchronous = OFF`,
                // `journal_mode = WAL`, `wal_autocheckpoint = 0`, `temp_store =
                // MEMORY`, `cache_size = -65536`, and `foreign_keys = ON`.
                let init_res = db
                    .execute_batch("BEGIN IMMEDIATE")
                    .and_then(|()| db.execute_batch(GIT_META_SCHEMA_V6_TABLES_SQL))
                    .and_then(|()| db.execute_batch(GIT_META_SCHEMA_V6_INDEXES_SQL))
                    .and_then(|()| db.execute_batch("SAVEPOINT vci_write"));
                if let Err(e) = init_res {
                    if !db.is_autocommit() {
                        let _ = db.execute_batch("ROLLBACK");
                    }
                    if defer_sync {
                        let _ = db.pragma_update(None, "synchronous", "NORMAL");
                    }
                    *open = false;
                    return Some(Err(write_err(e)));
                }
                *needs_schema_init = false;
                *tables = BatchTables::default();
                *sync_deferred = defer_sync;
            } else {
                let begin = if was_open {
                    if is_staged {
                        ""
                    } else {
                        "SAVEPOINT vci_write"
                    }
                } else if is_staged {
                    "BEGIN IMMEDIATE"
                } else if defer_sync {
                    // The savepoints' journal in memory, a page cache that holds
                    // the whole batch, autocheckpoint disabled, and WAL header
                    // sync deferred until `BatchGuard::finish`/`finish_and_compact`
                    // restores `PRAGMA synchronous = NORMAL` right before
                    // `PRAGMA wal_checkpoint(TRUNCATE)` (avoiding a duplicate
                    // `fsync(wal)` while preserving full durability on return).
                    "PRAGMA synchronous = OFF; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -65536; PRAGMA wal_autocheckpoint = 0; BEGIN IMMEDIATE; SAVEPOINT vci_write"
                } else {
                    // The savepoints' journal in memory, a page cache that
                    // holds the whole batch, and autocheckpoint disabled so
                    // COMMIT does not trigger a checkpoint right before
                    // BatchGuard::end runs `PRAGMA wal_checkpoint(TRUNCATE)`.
                    "PRAGMA temp_store = MEMORY; PRAGMA cache_size = -65536; PRAGMA wal_autocheckpoint = 0; BEGIN IMMEDIATE; SAVEPOINT vci_write"
                };
                if !begin.is_empty()
                    && let Err(e) = db.execute_batch(begin)
                {
                    if !db.is_autocommit() {
                        let _ = db.execute_batch("ROLLBACK");
                    }
                    if defer_sync {
                        let _ = db.pragma_update(None, "synchronous", "NORMAL");
                    }
                    *open = false;
                    return Some(Err(write_err(e)));
                }
                if !was_open {
                    *tables = BatchTables::inspect(db);
                    *sync_deferred = defer_sync;
                }
            }
            *open = true;
            let mut written = Vec::new();
            let prev_rm_logs_len = pending_rm_logs.len();
            let prev_cover_dropped = *cover_trigger_dropped;
            let mut ctx = BatchSession {
                store: self,
                email: email.as_str(),
                session,
                cover_trigger_dropped,
                pending_rm_logs,
                is_staged,
            };
            let mut out = f(db, *tables, &mut ctx, &mut written);
            if is_staged {
                if let Err(e) = &out {
                    pending_rm_logs.truncate(prev_rm_logs_len);
                    *cover_trigger_dropped = prev_cover_dropped;
                    let _ = db.execute_batch("ROLLBACK");
                    *open = false;
                    *broken = Some(format!(
                        "{path}: staged write batch aborted ({e}); live database left untouched"
                    ));
                    return Some(out);
                }
            } else {
                let end = match &out {
                    Ok(_) => db.execute_batch("RELEASE vci_write"),
                    Err(_) => {
                        pending_rm_logs.truncate(prev_rm_logs_len);
                        *cover_trigger_dropped = prev_cover_dropped;
                        db.execute_batch("ROLLBACK TO vci_write; RELEASE vci_write")
                    }
                };
                if let (Err(e), Ok(_)) = (end, &out) {
                    out = Err(write_err(e));
                }
            }
            if db.is_autocommit() {
                // SQLite ended the transaction itself (an I/O error, a full
                // disk): the batch's earlier writes are gone with it.
                *open = false;
                *broken = Some(format!(
                    "{path}: the write batch's transaction was rolled back{}",
                    match &out {
                        Err(e) => format!(" ({e})"),
                        Ok(_) => String::new(),
                    }
                ));
                return Some(Err(GitError::Store(broken.clone().unwrap_or_default())));
            }
            if out.is_ok() {
                stamps.extend(written);
            }
            Some(out)
        })
    }

    /// Run a read query on this thread's open write batch connection for this
    /// repository when the batch already has an active transaction, so the
    /// query sees uncommitted writes from earlier phases of the same batch.
    pub(crate) fn query_in_open_batch<T>(
        &self,
        f: impl FnOnce(&Utf8Path, &rusqlite::Connection) -> Result<T, GitError>,
    ) -> Option<Result<T, GitError>> {
        BATCH.with(|b| {
            let b = b.borrow();
            let c = b
                .as_ref()
                .filter(|c| c.root == self.repo.root() && c.open && c.broken.is_none())?;
            let (path, db) = c.db.as_ref()?;
            Some(f(path, db))
        })
    }

    /// Prune `metadata_log` rows older than both the safe materialization
    /// floor and 24 hours inside this thread's already-open write batch
    /// transaction (if one is active). Avoids a separate write transaction
    /// and WAL close-checkpoint in [`Self::compact_store`].
    pub fn compact_log_in_batch(&self) -> Result<usize, GitError> {
        let already_open = BATCH.with(|b| {
            b.borrow()
                .as_ref()
                .is_some_and(|c| c.root == self.repo.root() && c.open && c.broken.is_none())
        });
        if !already_open {
            return Ok(0);
        }
        let path = self.db_path()?;
        match self.in_batch(|db, _, _, _| {
            let Some(m) = Self::compact_log_floor(&path, db)? else {
                return Ok(0);
            };
            let cutoff = m.min(now_ms() - 24 * 60 * 60 * 1000);
            db.execute("DELETE FROM metadata_log WHERE timestamp < ?1", [cutoff])
                .map_err(|e| sql_err(&path, e))
        }) {
            Some(r) => r,
            None => Ok(0),
        }
    }

    /// The batch's session (this repository's, on this thread), or a new
    /// one.
    fn write_session(&self) -> Result<std::rc::Rc<Session>, GitError> {
        let shared = BATCH.with(|b| {
            b.borrow()
                .as_ref()
                .filter(|c| c.root == self.repo.root())
                .and_then(|c| c.session.clone())
        });
        match shared {
            Some(s) => Ok(s),
            None => {
                let s = std::rc::Rc::new(self.session()?);
                let opened_db = self.db_rw().ok().flatten();
                BATCH.with(|b| {
                    if let Some(c) = b.borrow_mut().as_mut()
                        && c.root == self.repo.root()
                    {
                        if c.session.is_none() {
                            c.session = Some(s.clone());
                        }
                        if c.lazy_init {
                            c.lazy_init = false;
                            if c.db.is_none() {
                                c.db = opened_db;
                            }
                        }
                    }
                });
                Ok(s)
            }
        }
    }

    fn db_path(&self) -> Result<Utf8PathBuf, GitError> {
        self.store_path()
    }

    /// The repository's git-meta store, `<common git dir>/git-meta.sqlite`
    /// (2.7.33): one per repository, shared by the main worktree and every
    /// linked one (`git worktree add`), as the metadata refs are. In the
    /// main worktree (or a clone without linked worktrees) that is
    /// `.git/git-meta.sqlite`, the path it always was. A linked worktree's
    /// own store left by an earlier vci (`.git/worktrees/<name>/
    /// git-meta.sqlite`) becomes the shared one when there is none yet and
    /// no process has it open, else it is left alone, unused, and a note
    /// says so once.
    pub fn store_path(&self) -> Result<Utf8PathBuf, GitError> {
        Ok(self.store_dir()?.join(STORE_FILE))
    }

    /// The directory of the store and of vci's files beside it (its lock
    /// files and materialization markers): the common git directory.
    fn store_dir(&self) -> Result<Utf8PathBuf, GitError> {
        let Some(common) = self.repo.linked_common() else {
            return self.repo.git_dir();
        };
        self.leave_worktree_store(&common);
        Ok(common)
    }

    /// In a linked worktree, what to do with its own store left by a vci
    /// before 2.7.33 (see [`AttestStore::store_path`]). Never fails: the
    /// shared store is used whatever happens here.
    fn leave_worktree_store(&self, common: &Utf8Path) {
        let Ok(own) = self.repo.git_dir() else {
            return;
        };
        self.leave_worktree_store_with(&own, common);
    }

    fn leave_worktree_store_with(&self, own: &Utf8Path, common: &Utf8Path) {
        let own = own.to_owned();
        let old = own.join(STORE_FILE);
        // The usual case: no store of its own (any more).
        if !std::fs::metadata(&old).is_ok_and(|m| m.len() > 0) {
            return;
        }
        let new = common.join(STORE_FILE);
        // One attempt per process and worktree to take it over: a
        // process holding the exchange lock never waits on it again.
        static TRIED: std::sync::Mutex<BTreeSet<Utf8PathBuf>> =
            std::sync::Mutex::new(BTreeSet::new());
        let first = TRIED
            .lock()
            .map(|mut t| t.insert(own.clone()))
            .unwrap_or(false);
        if first && !new.exists() {
            match self.adopt_worktree_store(&own, common) {
                Ok(true) => {
                    store_note(format!(
                        "moved this worktree's git-meta store {old} to {new}: every worktree of this repository now shares that one"
                    ));
                    return;
                }
                // In use (a vci before 2.7.33 in this worktree), or it
                // could not be moved: the shared store is made anew,
                // and the restore from refs/meta/local/main fills it.
                Ok(false) | Err(_) => return,
            }
        }
        if !new.exists() {
            return;
        }
        let marker = own.join(format!("{STORE_FILE}.vci-unused"));
        if marker.exists() {
            return;
        }
        let note = format!(
            "{old} is no longer used: every worktree of this repository now shares the git-meta store {new}; the old file (with its -wal and -shm files) can be deleted"
        );
        let _ = std::fs::write(&marker, format!("{note}\n"));
        store_note(note);
    }

    /// Move a linked worktree's own store (`own/git-meta.sqlite`) to the
    /// common git directory, under the exchange lock and both stores'
    /// session locks, when no shared store exists and no connection has the
    /// old one open. `Ok(false)` when it was left where it is.
    fn adopt_worktree_store(&self, own: &Utf8Path, common: &Utf8Path) -> Result<bool, GitError> {
        let old = own.join(STORE_FILE);
        let new = common.join(STORE_FILE);
        let _exchange = self.lock_file(common.join(EXCHANGE_LOCK))?;
        let _shared = self.lock_file(common.join(SESSION_LOCK))?;
        let _own = self.lock_file(own.join(SESSION_LOCK))?;
        if new.exists() {
            return Ok(false);
        }
        {
            // Exclusive locking from the first access: SQLite takes an
            // exclusive lock on the file, which it cannot while any other
            // connection has it open (a WAL connection holds a shared lock
            // from open to close); then everything in the -wal file is
            // written back, so the database file alone is the store.
            use rusqlite::OpenFlags;
            let db = rusqlite::Connection::open_with_flags(
                &old,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| sql_err(&old, e))?;
            db.busy_timeout(Duration::ZERO)
                .map_err(|e| sql_err(&old, e))?;
            let held = db
                .query_row("PRAGMA locking_mode = EXCLUSIVE", [], |_| Ok(()))
                .and_then(|()| db.execute_batch("BEGIN EXCLUSIVE; COMMIT;"))
                .and_then(|()| {
                    db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        r.get::<_, i64>(0)
                    })
                });
            if !matches!(held, Ok(0)) {
                return Ok(false);
            }
        }
        let wal = own.join(format!("{STORE_FILE}-wal"));
        if std::fs::metadata(&wal).is_ok_and(|m| m.len() > 0) {
            return Ok(false);
        }
        // Never over a store that appeared after all (a `git meta` command
        // takes no vci lock): a hard link fails when the name exists.
        match std::fs::hard_link(&old, &new) {
            Ok(()) => {
                let _ = std::fs::remove_file(&old);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(_) => {
                if new.exists() {
                    return Ok(false);
                }
                std::fs::rename(&old, &new)
                    .map_err(|e| GitError::Store(format!("cannot move {old} to {new}: {e}")))?;
            }
        }
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(own.join(format!("{STORE_FILE}{suffix}")));
        }
        // What describes the moved store moves with it: the tips it
        // materialized (any marker of another store is stale now), and
        // git-meta's history-index checkpoint.
        let markers = |dir: &Utf8Path| -> Vec<Utf8PathBuf> {
            dir.read_dir_utf8()
                .map(|rd| {
                    rd.filter_map(Result::ok)
                        .filter(|e| e.file_name().starts_with(MATERIALIZED_PREFIX))
                        .map(|e| e.path().to_owned())
                        .collect()
                })
                .unwrap_or_default()
        };
        for m in markers(common) {
            let _ = std::fs::remove_file(m);
        }
        for m in markers(own) {
            if let Some(name) = m.file_name() {
                let _ = std::fs::rename(&m, common.join(name));
            }
        }
        let index = own.join(INDEX_STATE_FILE);
        if index.exists() && std::fs::hard_link(&index, common.join(INDEX_STATE_FILE)).is_ok() {
            let _ = std::fs::remove_file(&index);
        }
        Ok(true)
    }

    fn lock_file(&self, path: Utf8PathBuf) -> Result<std::fs::File, GitError> {
        use std::io::Write as _;
        let mut lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| GitError::Store(format!("cannot create lock file {path}: {e}")))?;
        // Who holds it is written into the file once held (2.7.32: an agent
        // in another worktree waited on a push for minutes, told nothing);
        // waiting is announced, repeated, and bounded (VCI_LOCK_TIMEOUT_SECS,
        // default 600; 0 waits forever).
        let name = path.file_name().unwrap_or("lock").to_owned();
        let holder = || {
            std::fs::read_to_string(&path)
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        let timeout = std::env::var("VCI_LOCK_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(600);
        let started = std::time::Instant::now();
        let mut told = None::<std::time::Instant>;
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(GitError::Store(format!("cannot lock {path}: {e}")));
                }
            }
            let waited = started.elapsed().as_secs();
            if timeout > 0 && waited >= timeout {
                return Err(GitError::Store(format!(
                    "gave up after {waited} s waiting for the lock {name} held by another vci in this repository ({}); VCI_LOCK_TIMEOUT_SECS sets the wait",
                    holder()
                )));
            }
            if told.is_none_or(|t| t.elapsed().as_secs() >= 30) {
                eprintln!(
                    "vci: waiting for another vci in this repository to finish its fetch or push ({}){}",
                    holder(),
                    if waited > 0 {
                        format!("; {waited} s so far")
                    } else {
                        String::new()
                    }
                );
                told = Some(std::time::Instant::now());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let exe = std::env::args().next().unwrap_or_else(|| "vci".to_owned());
        let args: Vec<String> = std::env::args().skip(1).take(3).collect();
        let _ = lock.set_len(0);
        let _ = write!(
            lock,
            "pid {} {exe} {} since {}",
            std::process::id(),
            args.join(" "),
            now_ms() / 1000
        );
        let _ = lock.flush();
        Ok(lock)
    }

    /// Open (creating if needed) the git-meta session.
    ///
    /// git-meta migrates a new or old database schema on open, outside a
    /// transaction, so two processes opening a fresh store at once can fail
    /// ("duplicate column name"). vci processes take a lock file around the
    /// open, and retry in case another git-meta client migrated concurrently.
    /// Resolve `user.email` from git config without opening a `git_meta_lib::Session`
    /// (matching `git-meta-lib`'s `git_utils::get_email` default `"unknown"`).
    fn config_email(&self) -> String {
        self.repo
            .gix_repo()
            .and_then(|r| {
                r.config_snapshot()
                    .string("user.email")
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "unknown".to_owned())
    }

    fn session(&self) -> Result<Session, GitError> {
        // git-meta keeps its store in the git directory of the repository
        // it opens: a linked worktree's session is opened on the common one
        // (2.7.33), so its store and git-meta's own files are the shared
        // ones. The objects and refs it reads and writes are shared anyway.
        let at = match self.repo.linked_common() {
            Some(common) => common,
            None => self.repo.root().to_owned(),
        };
        self.session_at(&at)
    }

    /// A git-meta session on the repository at `at` (this one's, or a
    /// scratch git directory sharing its store: see [`ScratchGitDir`]).
    fn session_at(&self, at: &Utf8Path) -> Result<Session, GitError> {
        Self::clear_ro_scope();
        Self::clear_rw_cache();
        let dir = self.store_dir()?;
        let _lock = self.lock_file(dir.join(SESSION_LOCK))?;
        let store_file = dir.join(STORE_FILE);
        invalidate_hydrate_cache(Some(&store_file));
        let _ = Self::init_fresh_store_wal(&store_file)?;
        let started = std::time::Instant::now();
        let busy_budget = Duration::from_secs(5);
        let mut attempt = 0u32;
        loop {
            match Session::open(at.as_std_path()) {
                Ok(s) => return Ok(s),
                Err(e) => {
                    let msg = e.to_string().to_ascii_lowercase();
                    let is_busy = msg.contains("locked")
                        || msg.contains("busy")
                        || msg.contains("sqlite_busy");
                    if is_busy {
                        if started.elapsed() >= busy_budget {
                            return Err(meta_err(e));
                        }
                        backoff(attempt, 10, 200);
                    } else {
                        if attempt >= 4 {
                            return Err(meta_err(e));
                        }
                        std::thread::sleep(Duration::from_millis(20 * u64::from(attempt + 1)));
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    /// Serializes fetches and pushes of one repository (all its worktrees:
    /// the metadata refs are shared), so two of them never race on
    /// `refs/<ns>/local/main` or the tracking ref.
    fn exchange_lock(&self) -> Result<std::fs::File, GitError> {
        // The store directory is the common one; asked first, so that a
        // worktree's old store is taken over before this lock is held.
        self.lock_file(self.store_dir()?.join(EXCHANGE_LOCK))
    }

    /// A reader over the local store. When the repository has no git-meta
    /// store yet, the reader is empty and nothing is created.
    pub fn reader(&self) -> Result<Reader, GitError> {
        Reader::open(self.repo.root(), self.db_path()?)
    }

    /// Store `bytes` for `test_id` under the signer's key in the local
    /// git-meta store ([`AttestStore::store_path`]). Nothing is serialized or
    /// pushed; the user's index, HEAD and working tree are never touched.
    /// Storing identical bytes again is a no-op; different bytes under the
    /// same key replace the old envelope.
    pub fn put(
        &self,
        test_id: &str,
        signer: &str,
        storage_key: &str,
        bytes: &[u8],
    ) -> Result<StoredEnvelope, GitError> {
        let _s = vci_core::span!(debug, "vci.git_meta", op = "put", bytes = bytes.len());
        self.put_hinted(test_id, signer, storage_key, None, bytes)
    }

    /// [`AttestStore::put`] with the key's hint (vci 2.2: when the
    /// attestation was issued and the tree it was made on). An attestation
    /// of the same unit, signer and storage key stored under another hint
    /// (an earlier one of the same inputs) is replaced, as the same key was
    /// before.
    pub fn put_hinted(
        &self,
        test_id: &str,
        signer: &str,
        storage_key: &str,
        hint: Option<&KeyHint>,
        bytes: &[u8],
    ) -> Result<StoredEnvelope, GitError> {
        let _s = vci_core::span!(
            debug,
            "vci.git_meta",
            op = "put_hinted",
            bytes = bytes.len()
        );
        let tk = vci_core::test_key(test_id);
        let target = target_for(test_id);
        let key = self.put_keyed(&target, &tk, signer, storage_key, hint, bytes)?;
        Ok(StoredEnvelope {
            target: target_label(&target),
            key,
            test_key: tk,
            signer: signer.to_owned(),
            storage_key: storage_key.to_owned(),
            issued: hint.map(|h| h.issued),
            tree: hint.and_then(|h| h.tree.clone()),
            bytes: bytes.to_vec(),
            error: None,
        })
    }

    /// [`AttestStore::put_hinted`] for the unit with test key `test_key` on
    /// `target` (a unit known by its key alone: the attestation store
    /// trait's `put`). Returns the key the value is stored under.
    pub(crate) fn put_keyed(
        &self,
        target: &Target,
        test_key: &str,
        signer: &str,
        storage_key: &str,
        hint: Option<&KeyHint>,
        bytes: &[u8],
    ) -> Result<String, GitError> {
        validate::signer_id(signer)?;
        validate::hex_id("storage_key", storage_key)?;
        let text = std::str::from_utf8(bytes).map_err(|_| GitError::Invalid {
            what: "envelope",
            value: String::new(),
            reason: "must be UTF-8",
        })?;
        validate::hex_id("test_key", test_key)?;
        if let Some(r) = self.in_batch(|db, tables, session, written| {
            batch_put(
                db,
                tables,
                session,
                (target, test_key, signer, storage_key),
                hint,
                text,
                written,
            )
        }) {
            return r;
        }
        // Keys alone (2.7.15: their values, read through a new `git
        // cat-file`, were never used).
        let same_inputs: Vec<StoredEnvelope> = self
            .reader()?
            .candidates_on(target, test_key, |_| false)?
            .into_iter()
            .filter(|e| e.signer == signer && e.storage_key == storage_key)
            .collect();
        let key = match hint {
            Some(h) => attestation_key_hinted(test_key, signer, storage_key, h),
            // No hint: the same inputs' existing key, whatever its hint
            // (a rewrite in place), else the plain key.
            None => same_inputs
                .first()
                .map(|e| e.key.clone())
                .unwrap_or_else(|| attestation_key(test_key, signer, storage_key)),
        };
        // The same inputs stored under another hint: replaced.
        let others: Vec<StoredEnvelope> =
            same_inputs.into_iter().filter(|e| e.key != key).collect();
        if !others.is_empty() {
            self.remove_envelopes(others)?;
        }
        let session = self.write_session()?;
        let handle = session.target(target);
        let current = handle.get_value(&key).ok().flatten();
        if current != Some(MetaValue::String(text.to_owned())) {
            handle.set(&key, text).map_err(meta_err)?;
            self.stamp_written([(target, key.as_str())])?;
        }
        Ok(key)
    }

    /// All stored envelopes, or only those for one test id.
    pub fn list(&self, test_id: Option<&str>) -> Result<Vec<StoredEnvelope>, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "list");
        let r = self.reader()?;
        match test_id {
            Some(id) => r.candidates(id),
            None => r.all(),
        }
    }

    /// Read the values of `envs` (listed without them, see
    /// [`Reader::candidates_reading`]) in one pass: one scan of the store for
    /// their rows and one `git cat-file` batch for their blobs (2.7.23: a
    /// plan read vex's 4,100 candidates one by one, about 3 s). An envelope
    /// whose value cannot be read gets [`StoredEnvelope::error`], as a read
    /// one by one would.
    pub fn read_values<'e>(
        &self,
        envs: impl IntoIterator<Item = &'e mut StoredEnvelope>,
    ) -> Result<(), GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "read_values");
        let envs: Vec<&mut StoredEnvelope> = envs.into_iter().collect();
        if envs.is_empty() {
            return Ok(());
        }
        let timed = vci_core::metrics::on();
        let mut t = std::time::Instant::now();
        let mut part = |what: &str| {
            if timed {
                vci_core::metrics::record_secs(
                    &format!("read values: {what}"),
                    t.elapsed().as_secs_f64(),
                );
            }
            t = std::time::Instant::now();
        };
        let mut keys: BTreeSet<(String, String, String)> = BTreeSet::new();
        for e in &envs {
            let t = Target::parse(&e.target).map_err(meta_err)?;
            keys.insert((
                t.target_type().as_str().to_owned(),
                t.value().unwrap_or("").to_owned(),
                e.key.clone(),
            ));
        }
        // (is_git_ref, is_promised, value) by key, through the reader's
        // connection (read-only: a plan runs from a read-only .git too).
        let mut rows: BTreeMap<(String, String, String), (bool, bool, String)> = BTreeMap::new();
        // Promised rows whose blobs this plan may read before hydrate
        // resolves them: the blob id comes from the metadata tree, not from
        // the row (a promised row's value is empty).
        let mut promised_oids: BTreeMap<(String, String, String), String> = BTreeMap::new();
        let mut uncached_promised: Vec<((String, String, String), Target, String)> = Vec::new();
        let read_promised = reads_promised_blobs(self.repo.root());
        for KeyStringRow {
            target_type: ty_s,
            target_value: tv,
            key: raw_key,
            value,
            is_git_ref,
            is_promised,
        } in self.reader()?.string_rows_for_keys(&keys)?
        {
            let key = (ty_s.clone(), tv.clone(), raw_key.clone());
            if read_promised
                && is_promised
                && let Ok(ty) = TargetType::from_str(&ty_s)
            {
                let target = if ty == TargetType::Project {
                    Target::project()
                } else {
                    Target::from_parts(ty, Some(tv))
                };
                if let Some(oid) = cached_snapshot_blob(self.repo.root(), &target, &raw_key) {
                    if is_oid(&oid) {
                        promised_oids.insert(key.clone(), oid);
                    }
                } else {
                    uncached_promised.push((key.clone(), target, raw_key));
                }
            }
            rows.insert(key, (is_git_ref, is_promised, value));
        }
        // Resolve promised rows without listing the whole metadata tree when
        // KEY_SNAPSHOTS is empty (warm plan with prefetch stamp hit): walk
        // only the 3–4 tree objects along each key's canonical path via one
        // shared gix BlobReader, then reuse that same BlobReader for the
        // blob reads below.
        let mut gix_reader: Option<crate::gix_read::BlobReader> = None;
        if !uncached_promised.is_empty() {
            let mut fallback: Vec<((String, String, String), Target, String)> = Vec::new();
            let root_tree = local_meta_commit_fast(self).and_then(|local| {
                gix_reader = crate::gix_read::BlobReader::open(self.repo.root());
                gix_reader.as_mut()?.commit_tree_id(&local)
            });
            if let (Some(reader), Some(root_tree)) = (gix_reader.as_mut(), root_tree) {
                for (key, target, raw_key) in uncached_promised {
                    match git_meta_lib::tree_paths::tree_path(&target, &raw_key)
                        .ok()
                        .and_then(|p| reader.lookup_blob_in_tree(root_tree, &p))
                    {
                        Some(Some(oid)) if is_oid(&oid) => {
                            promised_oids.insert(key, oid);
                        }
                        Some(_) => {}
                        None => fallback.push((key, target, raw_key)),
                    }
                }
            } else {
                fallback = uncached_promised;
            }
            for (key, target, raw_key) in fallback {
                if let Some(oid) = snapshot_blob(self.repo.root(), &target, &raw_key)
                    && is_oid(&oid)
                {
                    promised_oids.insert(key, oid);
                }
            }
        }
        part("scan the store's rows");
        let mut oids: BTreeSet<String> = rows
            .values()
            .filter(|(is_ref, promised, _)| *is_ref && !*promised)
            .map(|(_, _, v)| v.trim().to_owned())
            .filter(|o| is_oid(o))
            .collect();
        oids.extend(promised_oids.values().cloned());
        let blobs = if let Some(mut reader) = gix_reader {
            match reader.read_blobs(&oids) {
                Some(b) => b,
                None => self.read_blobs(&oids)?,
            }
        } else {
            self.read_blobs(&oids)?
        };
        part(&format!("read {} blobs", blobs.len()));
        for e in envs {
            let t = Target::parse(&e.target).map_err(meta_err)?;
            let key = (
                t.target_type().as_str().to_owned(),
                t.value().unwrap_or("").to_owned(),
                e.key.clone(),
            );
            let raw: Result<String, String> = match rows.get(&key) {
                None => Err("the store no longer holds this key".to_owned()),
                Some((_, true, _)) => match promised_oids.get(&key).and_then(|o| blobs.get(o)) {
                    Some(b) => Ok(stored_blob_text(b)),
                    None => Err(NOT_FETCHED.to_owned()),
                },
                Some((true, _, v)) => match blobs.get(v.trim()) {
                    Some(b) => Ok(stored_blob_text(b)),
                    None => Err(format!(
                        "blob {} is missing from the object database",
                        v.trim()
                    )),
                },
                Some((false, _, v)) => Ok(v.clone()),
            };
            match raw {
                Ok(s) => {
                    e.bytes = unwrap_stored_string(s).into_bytes();
                    e.error = None;
                }
                Err(err) => e.error = Some(err),
            }
        }
        part("decode");
        Ok(())
    }

    /// Delete one envelope (git-meta writes a tombstone, which `push`
    /// publishes). Returns whether it existed.
    pub fn remove(&self, e: &StoredEnvelope) -> Result<bool, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "remove");
        let target = Target::parse(&e.target).map_err(meta_err)?;
        let removed = self
            .session()?
            .target(&target)
            .remove(&e.key)
            .map_err(meta_err)?;
        if removed {
            self.stamp_written([(&target, e.key.as_str())])?;
        }
        Ok(removed)
    }

    /// Delete the envelopes of `test_id` signed by `signer` that `keep`
    /// rejects (one session; git-meta tombstones, published by `push`).
    /// Returns the deleted envelopes.
    pub fn remove_for_signer(
        &self,
        test_id: &str,
        signer: &str,
        keep: impl Fn(&StoredEnvelope) -> bool,
    ) -> Result<Vec<StoredEnvelope>, GitError> {
        let doomed: Vec<StoredEnvelope> = self
            .list(Some(test_id))?
            .into_iter()
            .filter(|e| e.signer == signer && !keep(e))
            .collect();
        self.remove_envelopes(doomed)
    }

    /// Delete these envelopes (one session; git-meta tombstones, published
    /// by `push`). Returns the ones that existed.
    pub fn remove_envelopes(
        &self,
        doomed: Vec<StoredEnvelope>,
    ) -> Result<Vec<StoredEnvelope>, GitError> {
        let _s = vci_core::span!(
            info,
            "vci.git_meta",
            op = "remove_envelopes",
            count = doomed.len()
        );
        if doomed.is_empty() {
            return Ok(doomed);
        }
        let bulk_hint = doomed.len();
        let mut doomed = Some(doomed);
        let batched = self.in_batch_with_hint(bulk_hint, |db, tables, session, written| {
            let now = now_ms();
            let batch_doomed = doomed.take().unwrap_or_default();
            let mut targets = Vec::with_capacity(batch_doomed.len());
            for e in &batch_doomed {
                targets.push(Target::parse(&e.target).map_err(meta_err)?);
            }
            let items: Vec<(&Target, &str)> = targets
                .iter()
                .zip(&batch_doomed)
                .map(|(t, e)| (t, e.key.as_str()))
                .collect();
            let hits = remove_keys_batch(db, tables, session, &items, now)?;
            let mut slots: Vec<Option<StoredEnvelope>> =
                batch_doomed.into_iter().map(Some).collect();
            let mut target_slots: Vec<Option<Target>> = targets.into_iter().map(Some).collect();
            let mut removed = Vec::with_capacity(hits.len());
            for (idx, rowid) in hits {
                if let (Some(e), Some(target)) = (slots[idx].take(), target_slots[idx].take()) {
                    if let Some(rowid) = rowid {
                        written.push(BatchStamp {
                            target,
                            key: e.key.clone(),
                            log_rowid: Some(rowid),
                            log_ts: Some(now),
                        });
                    }
                    removed.push(e);
                }
            }
            Ok(removed)
        });
        if let Some(r) = batched {
            return r;
        }
        let doomed = doomed.unwrap_or_default();
        let session = self.write_session()?;
        let mut removed = Vec::new();
        let mut targets = Vec::new();
        for e in doomed {
            let target = Target::parse(&e.target).map_err(meta_err)?;
            if session.target(&target).remove(&e.key).map_err(meta_err)? {
                targets.push(target);
                removed.push(e);
            }
        }
        self.stamp_written(
            targets
                .iter()
                .zip(&removed)
                .map(|(t, e)| (t, e.key.as_str())),
        )?;
        Ok(removed)
    }

    /// Store an input manifest's encoded `bytes` under its `root` (target
    /// `project`, key `vci:manifest:<root>`) unless the store already holds
    /// exactly those bytes. Returns whether a value was written. The caller
    /// guarantees `bytes` decode to a manifest whose root is `root` (a
    /// reader recomputes it anyway).
    pub fn put_manifest(&self, root: &str, bytes: &[u8]) -> Result<bool, GitError> {
        let _s = vci_core::span!(
            debug,
            "vci.git_meta",
            op = "put_manifest",
            bytes = bytes.len()
        );
        let clock = |i: usize, since: std::time::Instant| {
            PUT_NS[i].fetch_add(
                since.elapsed().as_nanos() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        };
        let t = std::time::Instant::now();
        validate::hex_id("input root", root)?;
        let text = std::str::from_utf8(bytes).map_err(|_| GitError::Invalid {
            what: "manifest",
            value: String::new(),
            reason: "must be UTF-8",
        })?;
        let key = manifest_key(root);
        let batched = self.in_batch(|db, tables, session, written| {
            clock(0, t);
            let t = std::time::Instant::now();
            let project = Target::project();
            let same = current_is(db, session, &project, &key, text)?;
            clock(1, t);
            if same {
                return Ok(false);
            }
            let t = std::time::Instant::now();
            let now = now_ms();
            let rowid = set_string(db, tables, &project, &key, text, session.email(), now)?;
            written.push(BatchStamp {
                target: project,
                key: key.clone(),
                log_rowid: Some(rowid),
                log_ts: Some(now),
            });
            clock(2, t);
            Ok(true)
        });
        if let Some(r) = batched {
            return r;
        }
        let session = self.write_session()?;
        let handle = session.target(&Target::project());
        clock(0, t);
        let t = std::time::Instant::now();
        let current = handle.get_value(&key).ok().flatten();
        clock(1, t);
        if current == Some(MetaValue::String(text.to_owned())) {
            return Ok(false);
        }
        let t = std::time::Instant::now();
        handle.set(&key, text).map_err(meta_err)?;
        clock(2, t);
        let t = std::time::Instant::now();
        self.stamp_written([(&Target::project(), key.as_str())])?;
        clock(3, t);
        Ok(true)
    }

    /// The time `put_manifest` spent in its parts since the process started
    /// (session, read the current value, set, stamp), in seconds, for
    /// `VCI_TIMING` lines.
    pub fn put_manifest_seconds() -> [f64; 4] {
        let g = |i: usize| PUT_NS[i].load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e9;
        [g(0), g(1), g(2), g(3)]
    }

    /// The stored input manifest with this root (see [`Reader::manifest`]).
    pub fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, GitError> {
        self.reader()?.manifest(root)
    }

    /// The roots of every stored input manifest.
    pub fn manifests(&self) -> Result<Vec<String>, GitError> {
        self.reader()?.manifest_roots()
    }

    /// The stored input manifest with this root, decoded (its base manifest
    /// read from the store when it has one): `None` when not stored, `Err`
    /// with why when it cannot be read or decoded.
    pub fn manifest_decoded(
        &self,
        root: &str,
    ) -> Result<Option<Result<vci_core::InputManifest, String>>, GitError> {
        let reader = self.reader()?;
        let Some(m) = reader.manifest(root)? else {
            return Ok(None);
        };
        Ok(Some(match m.error {
            Some(e) => Err(e),
            None => decode_manifest(&reader, &m.bytes),
        }))
    }

    /// Delete the stored input manifest with this root (a tombstone, which
    /// `push` publishes). Returns whether it existed.
    pub fn remove_manifest(&self, root: &str) -> Result<bool, GitError> {
        validate::hex_id("input root", root)?;
        let key = manifest_key(root);
        if let Some(r) = self.in_batch(|db, tables, session, written| {
            let project = Target::project();
            let now = now_ms();
            let removed = remove_key(db, tables, &project, &key, session.email(), now)?;
            if let Some(rowid) = removed {
                written.push(BatchStamp {
                    target: project,
                    key: key.clone(),
                    log_rowid: Some(rowid),
                    log_ts: Some(now),
                });
            }
            Ok(removed.is_some())
        }) {
            return r;
        }
        let removed = self
            .session()?
            .target(&Target::project())
            .remove(&key)
            .map_err(meta_err)?;
        if removed {
            self.stamp_written([(&Target::project(), key.as_str())])?;
        }
        Ok(removed)
    }

    /// Delete the stored input manifests with these roots, in one session
    /// (tombstones, which `push` publishes). Returns how many existed. A
    /// root that is not one is an error before anything is deleted.
    pub fn remove_manifests<'r>(
        &self,
        roots: impl IntoIterator<Item = &'r str>,
    ) -> Result<usize, GitError> {
        let mut keys = Vec::new();
        for root in roots {
            validate::hex_id("input root", root)?;
            keys.push(manifest_key(root));
        }
        self.remove_project_keys(keys)
    }

    /// Delete these keys of the `project` target in one session (tombstones,
    /// which `push` publishes). Returns how many existed.
    fn remove_project_keys(&self, keys: Vec<String>) -> Result<usize, GitError> {
        if keys.is_empty() {
            return Ok(0);
        }
        let bulk_hint = keys.len();
        let batched = self.in_batch_with_hint(bulk_hint, |db, tables, session, written| {
            let project = Target::project();
            let now = now_ms();
            let items: Vec<(&Target, &str)> = keys.iter().map(|k| (&project, k.as_str())).collect();
            let hits = remove_keys_batch(db, tables, session, &items, now)?;
            for &(idx, rowid) in &hits {
                if let Some(rowid) = rowid {
                    written.push(BatchStamp {
                        target: project.clone(),
                        key: keys[idx].clone(),
                        log_rowid: Some(rowid),
                        log_ts: Some(now),
                    });
                }
            }
            Ok(hits.len())
        });
        if let Some(r) = batched {
            return r;
        }
        let session = self.write_session()?;
        let project = Target::project();
        let mut removed = Vec::new();
        for key in keys {
            if session.target(&project).remove(&key).map_err(meta_err)? {
                removed.push(key);
            }
        }
        if !removed.is_empty() {
            self.stamp_written(removed.iter().map(|k| (&project, k.as_str())))?;
        }
        Ok(removed.len())
    }

    /// How many attestations are stored (values not read).
    pub fn count(&self) -> Result<usize, GitError> {
        self.reader()?.count()
    }

    // ---- format-3 objects (vci 2.9) --------------------------------------

    /// Store format-3 objects (see the module docs), each given as its kind,
    /// its id (the BLAKE3 of its bytes, which the caller computed and
    /// checked) and its base64 text, under `vci:object:<kind>:<id>` on the
    /// `project` target. An object already stored with these bytes is not
    /// written again, but its row's time of last write moves to now, so
    /// that its grace period restarts (an orphan collection elsewhere cannot
    /// take an object a run just put). Returns how many were not stored
    /// before.
    pub fn put_objects(&self, objects: &[(ObjectKind, String, String)]) -> Result<usize, GitError> {
        let _s = vci_core::span!(
            info,
            "vci.git_meta",
            op = "put_objects",
            count = objects.len()
        );
        if objects.is_empty() {
            return Ok(0);
        }
        let project = Target::project();
        let batched = self.in_batch(|db, tables, session, written| {
            let now = now_ms();
            let mut new = 0;
            for (kind, id, text) in objects {
                let key = object_key(*kind, id);
                if current_is(db, session, &project, &key, text)? {
                    touch_sql(db, &project, &key, now).map_err(write_err)?;
                } else {
                    let rowid = set_string(db, tables, &project, &key, text, session.email(), now)?;
                    written.push(BatchStamp {
                        target: project.clone(),
                        key,
                        log_rowid: Some(rowid),
                        log_ts: Some(now),
                    });
                    new += 1;
                }
            }
            Ok(new)
        });
        if let Some(r) = batched {
            return r;
        }
        let session = self.write_session()?;
        let handle = session.target(&project);
        let mut stored = Vec::new();
        let mut same = Vec::new();
        for (kind, id, text) in objects {
            let key = object_key(*kind, id);
            let current = handle.get_value(&key).ok().flatten();
            if current == Some(MetaValue::String(text.clone())) {
                same.push(key);
            } else {
                handle.set(&key, text.as_str()).map_err(meta_err)?;
                stored.push(key);
            }
        }
        if !stored.is_empty() {
            self.stamp_written(stored.iter().map(|k| (&project, k.as_str())))?;
        }
        if !same.is_empty() {
            let Some((path, db)) = self.db_rw()? else {
                return Err(GitError::Store(
                    "the git-meta store is gone right after a write".to_owned(),
                ));
            };
            let now = now_ms();
            for key in &same {
                touch_sql(&db, &project, key, now).map_err(|e| sql_err(&path, e))?;
            }
        }
        Ok(stored.len())
    }

    /// Delete the stored objects with these keys (`vci:object:<kind>:<id>`,
    /// as [`vci_store::key::object_key`] spells them) in one session
    /// (tombstones, which `push` publishes). The caller applied the orphan
    /// rule or the state TTL; nothing is checked here. Returns how many
    /// existed.
    pub fn remove_object_keys(&self, keys: Vec<String>) -> Result<usize, GitError> {
        self.remove_project_keys(keys)
    }

    /// Store run-state links (vci 2.10: [`vci_store::key::run_state_key`],
    /// each with its state id as the value) on the `project` target, inside
    /// the batch when one is open, as [`AttestStore::put_objects`] stores
    /// objects. A link already stored is left as it is. Returns how many
    /// were not stored before.
    pub fn put_run_state_links(&self, links: &[(String, String)]) -> Result<usize, GitError> {
        if links.is_empty() {
            return Ok(0);
        }
        let project = Target::project();
        let batched = self.in_batch(|db, tables, session, written| {
            let now = now_ms();
            let mut new = 0;
            for (key, state) in links {
                if !current_is(db, session, &project, key, state)? {
                    let rowid = set_string(db, tables, &project, key, state, session.email(), now)?;
                    written.push(BatchStamp {
                        target: project.clone(),
                        key: key.clone(),
                        log_rowid: Some(rowid),
                        log_ts: Some(now),
                    });
                    new += 1;
                }
            }
            Ok(new)
        });
        if let Some(r) = batched {
            return r;
        }
        let session = self.write_session()?;
        let handle = session.target(&project);
        let mut stored = Vec::new();
        for (key, state) in links {
            let current = handle.get_value(key).ok().flatten();
            if current != Some(MetaValue::String(state.clone())) {
                handle.set(key, state.as_str()).map_err(meta_err)?;
                stored.push(key.clone());
            }
        }
        if !stored.is_empty() {
            self.stamp_written(stored.iter().map(|k| (&project, k.as_str())))?;
        }
        Ok(stored.len())
    }

    /// Store run-object links (vci 2.11: [`vci_store::key::run_object_key`])
    /// on the `project` target, inside the batch when one is open, as
    /// [`AttestStore::put_run_state_links`] stores run-state links. The
    /// value is `1` (never read; one blob for every link). A link already
    /// stored is left as it is. Returns how many were not stored before.
    pub fn put_run_object_links(&self, keys: &[String]) -> Result<usize, GitError> {
        let links: Vec<(String, String)> =
            keys.iter().map(|k| (k.clone(), "1".to_owned())).collect();
        self.put_run_state_links(&links)
    }

    /// Delete these keys of the `project` target (objects, run links), each
    /// only when its row was last put or fetched before `before` (ms since
    /// the epoch), checked in the same write transaction as the delete, so
    /// that a row a run put or named again after a collection began
    /// (`put_objects` moves an existing object's time to now) stays.
    /// Tombstones, which `push` publishes. Returns how many were removed and
    /// how many were left because they had been written since.
    pub fn remove_project_keys_untouched(
        &self,
        keys: Vec<String>,
        before: i64,
    ) -> Result<(usize, usize), GitError> {
        if keys.is_empty() {
            return Ok((0, 0));
        }
        // One write transaction (the batch's), in chunks of savepoints: a
        // savepoint's statement journal is scanned at the end of each
        // statement inside it, so one savepoint around 87,000 removals took
        // 281 s instead of about 3.
        let guard = self.batch()?;
        let mut out = (0, 0);
        for chunk in keys.chunks(REMOVE_CHUNK) {
            let r = self.in_batch(|db, tables, session, written| {
                let project = Target::project();
                let now = now_ms();
                let (mut n, mut touched) = (0, 0);
                // Bulk-read `(key, last_timestamp)` in 64-key chunks and hand
                // all untouched keys to `remove_keys_batch` instead of running
                // 5 per-key statements in a loop.
                const CHECK_CHUNK: usize = 64;
                let mut untouched: Vec<&str> = Vec::with_capacity(chunk.len());
                let project_ty = TargetType::Project.as_str();
                for sub in chunk.chunks(CHECK_CHUNK) {
                    let mut sql = String::from(
                        "SELECT key, last_timestamp FROM metadata \
                         WHERE target_type = ?1 AND target_value = '' AND key IN (",
                    );
                    for i in 0..sub.len() {
                        if i > 0 {
                            sql.push(',');
                        }
                        use std::fmt::Write as _;
                        let _ = write!(sql, "?{}", i + 2);
                    }
                    sql.push(')');
                    let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + sub.len());
                    params.push(&project_ty);
                    for k in sub {
                        params.push(k);
                    }
                    let mut stmt = db.prepare(&sql).map_err(write_err)?;
                    let mut rows = stmt.query(params.as_slice()).map_err(write_err)?;
                    let mut found: HashMap<String, i64> = HashMap::with_capacity(sub.len());
                    while let Some(row) = rows.next().map_err(write_err)? {
                        let k: String = row.get(0).map_err(write_err)?;
                        let at: i64 = row.get(1).map_err(write_err)?;
                        found.insert(k, at);
                    }
                    for k in sub {
                        match found.get(k.as_str()) {
                            None => {}
                            Some(&at) if at >= before => touched += 1,
                            Some(_) => untouched.push(k.as_str()),
                        }
                    }
                }
                if !untouched.is_empty() {
                    let items: Vec<(&Target, &str)> =
                        untouched.iter().map(|&k| (&project, k)).collect();
                    let hits = remove_keys_batch(db, tables, session, &items, now)?;
                    for (idx, rowid) in hits {
                        if let Some(rowid) = rowid {
                            written.push(BatchStamp {
                                target: project.clone(),
                                key: untouched[idx].to_owned(),
                                log_rowid: Some(rowid),
                                log_ts: Some(now),
                            });
                        }
                        n += 1;
                    }
                }
                Ok((n, touched))
            });
            match r {
                Some(r) => {
                    let (n, t) = r?;
                    out.0 += n;
                    out.1 += t;
                }
                // No batch could be opened on this thread (another
                // repository's is): nothing is removed.
                None => break,
            }
        }
        guard.finish()?;
        Ok(out)
    }

    /// Delete these run-state links in one session (tombstones, which
    /// `push` publishes). Returns how many existed.
    pub fn remove_run_state_keys(&self, keys: Vec<String>) -> Result<usize, GitError> {
        self.remove_project_keys(keys)
    }

    /// The ids of every format-3 object a stored attestation names (its
    /// statement's hdr and tables and its descriptor's shape:
    /// [`vci_store::key::record_object_refs`]), from every attestation's
    /// value in one pass; `None` when one cannot be decided, because its
    /// value cannot be read or is a record whose statement or descriptor
    /// does not parse: it might name any object, so a collector then keeps
    /// every object. A value not fetched yet is undecided too, unless
    /// `fetched_only`: the merge's put-back reads only what this clone
    /// relied on (a promised row is skipped, as for manifests), while the
    /// orphan scan has fetched every attestation first and keeps every
    /// object when one still is not here. A state object is in no signed
    /// field and is never named.
    pub fn referenced_objects(
        &self,
        fetched_only: bool,
    ) -> Result<Option<BTreeSet<String>>, GitError> {
        let mut out = BTreeSet::new();
        for e in self.list(None)? {
            if e.not_fetched() {
                if fetched_only {
                    continue;
                }
                return Ok(None);
            }
            if e.error.is_some() {
                return Ok(None);
            }
            match vci_store::key::record_object_refs(&e.bytes) {
                ObjectRefs::Named(ids) => out.extend(ids),
                ObjectRefs::FormatOne => {}
                ObjectRefs::Unknown => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    // ---- lazy values -----------------------------------------------------

    /// Fetch the values of the stored attestations of these units that were
    /// not fetched yet (see the module docs), then those of the input
    /// manifests the units' attestations reference: at most two `git fetch`
    /// of object ids, whatever the number of units. Nothing is done (and
    /// nothing locked or written) when no value is missing. A fetch that
    /// fails leaves the values unread ([`Hydration::error`]): their units
    /// run.
    pub fn hydrate_units<'s>(
        &self,
        test_ids: impl IntoIterator<Item = &'s str>,
    ) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "hydrate_units");
        self.hydrate_units_choosing(test_ids, |c| (0..c.len()).collect())
    }

    /// Download the blobs a plan is likely to read, without the listed unit
    /// ids: every promised hinted attestation, and on a small store every
    /// promised manifest and format-3 object. The rows stay promised, so a
    /// later [`AttestStore::hydrate_units_choosing`] still marks only the
    /// rows the plan chose, and an unchosen envelope stays unread. A store
    /// with more hinted rows than [`PREFETCH_MANIFESTS_AND_OBJECTS_MAX`]
    /// does nothing here; the plan fetches the chosen envelopes after
    /// listing, as before.
    pub fn prefetch_ahead(&self) -> Result<Hydration, GitError> {
        self.prefetch_ahead_notifying(&|| {})
    }

    /// Start the value remote's protocol v2 advertisement. The object ids
    /// are not needed yet, so this overlaps the repository id and prefetch
    /// setup. A remote that is not HTTPS is left to `git fetch`.
    pub fn begin_prefetch_advertisement(&self) {
        let Ok(remote) = self.value_remote() else {
            return;
        };
        let Ok(Some(url)) = self.remote_url(&remote) else {
            return;
        };
        crate::fetch_blob::begin(self.repo.root(), &url);
    }

    /// Download prefetch blobs: the early advertisement's connection when
    /// that pack holds every wanted id, otherwise `git fetch`.
    ///
    /// Returns `Ok(Some(n))` when every wanted object was verified in memory to
    /// have landed inside the newly indexed packfile under
    /// `<common_dir>/objects/pack` (avoiding redundant `.idx` scans and loose
    /// `statx` probes in [`Self::prefetch_ahead_notifying`]), or `Ok(None)`
    /// when a fallback path handled the download.
    fn fetch_prefetched_blobs(
        &self,
        remote: &str,
        oids: &[&String],
        packs_before: &BTreeSet<Utf8PathBuf>,
    ) -> Result<Option<usize>, GitError> {
        if let Ok(indexed_oids) = self.fetch_blobs_advertised(remote, oids) {
            if let Some(indexed) = indexed_oids {
                let mut wanted_ids = BTreeSet::new();
                let mut landed = 0usize;
                let mut all_valid_hex = true;
                for o in oids {
                    if let Ok(id) = gix::ObjectId::from_hex(o.as_bytes()) {
                        if wanted_ids.insert(id) && indexed.contains(&id) {
                            landed += 1;
                        }
                    } else {
                        all_valid_hex = false;
                    }
                }
                if all_valid_hex && landed == wanted_ids.len() {
                    return Ok(Some(landed));
                }
            }
            let wanted: BTreeSet<String> = oids.iter().map(|o| (*o).clone()).collect();
            let landed = self.oids_in_new_packs(&wanted, packs_before).unwrap_or(0);
            if landed == wanted.len() {
                return Ok(Some(landed));
            }
            let present = self.present(&wanted).map(|s| s.len()).unwrap_or(0);
            if present == wanted.len() {
                return Ok(None);
            }
        }
        self.fetch_blobs_unpacked(remote, oids, true)?;
        Ok(None)
    }

    /// Index a packfile received over protocol v2 into `.git/objects/pack`.
    ///
    /// Disables `.rev` generation (`pack.writeReverseIndex=false`) and skips
    /// redundant `fsync` on derived `.idx` metadata (`-derived-metadata` under
    /// `NORMAL`, `none` under `OFF`), keeping `.pack` durably `fsync`ed under
    /// `NORMAL` (1 pack fsync total) while preserving full stock-git
    /// compatibility and promisor markers.
    fn index_pack_bytes(&self, pack: &[u8], promisor: bool) -> Result<(), GitError> {
        self.index_pack_bytes_opts(pack, promisor, store_sync_mode() != "OFF")
    }

    fn index_pack_bytes_opts(
        &self,
        pack: &[u8],
        promisor: bool,
        sync: bool,
    ) -> Result<(), GitError> {
        if crate::gix_read::index_self_contained_pack(self.repo.root(), pack, promisor, sync)
            .is_some()
        {
            return Ok(());
        }
        self.index_pack_bytes_git(pack, promisor, sync)
    }

    fn index_pack_bytes_git(
        &self,
        pack: &[u8],
        promisor: bool,
        sync: bool,
    ) -> Result<(), GitError> {
        let fsync_cfg = if sync {
            "core.fsync=-derived-metadata"
        } else {
            "core.fsync=none"
        };
        let mut cmd = self.repo.git().args([
            "-c",
            "pack.writeReverseIndex=false",
            "-c",
            fsync_cfg,
            "index-pack",
            "--stdin",
            "--fix-thin",
        ]);
        if promisor {
            cmd = cmd.arg("--promisor");
        }
        cmd.run_with_stdin(pack)?;
        crate::gix_read::refresh_repo_scope(self.repo.root());
        Ok(())
    }

    /// Index the pack from the advertisement started by
    /// [`AttestStore::begin_prefetch_advertisement`]. Returns the set of
    /// indexed object IDs when indexed in-process, or `None` when `git
    /// index-pack` was used as fallback.
    fn fetch_blobs_advertised(
        &self,
        remote: &str,
        oids: &[&String],
    ) -> Result<Option<HashSet<gix::ObjectId>>, GitError> {
        let Some(pending) = crate::fetch_blob::take(self.repo.root()) else {
            return Err(GitError::Meta(
                "no blob advertisement is waiting".to_owned(),
            ));
        };
        let ids: Vec<String> = oids.iter().map(|o| (*o).clone()).collect();
        let pack = pending.fetch_pack(&ids).map_err(GitError::Meta)?;
        self.ensure_no_lazy_fetch_remote()?;
        let _ = remote;
        // Downloaded promisor blobs are a re-fetchable local cache of objects
        // already durable on the remote; atomic rename into `objects/pack`
        // before `.idx` creation preserves consistency without an extra fsync.
        if let Some(indexed) = crate::gix_read::index_self_contained_pack_returning_oids(
            self.repo.root(),
            &pack,
            true,
            false,
        ) {
            return Ok(Some(indexed));
        }
        self.index_pack_bytes_git(&pack, true, false)?;
        Ok(None)
    }

    /// Drop an advertisement that prefetch will not use.
    fn drop_prefetch_advertisement(&self) {
        let _ = crate::fetch_blob::take(self.repo.root());
    }

    /// [`AttestStore::prefetch_ahead`], calling `started` just before
    /// `git fetch`, or when this prefetch returns without fetching.
    pub fn prefetch_ahead_notifying(
        &self,
        started: &(dyn Fn() + Sync),
    ) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "prefetch_ahead");
        let _ro = self.ro_scope();
        let _gix = crate::gix_read::repo_scope(self.repo.root());
        // Early returns still have to release a plan that is waiting to
        // start listing and the probes.
        struct NotifyOnDrop<'a> {
            started: &'a (dyn Fn() + Sync),
            armed: bool,
        }
        impl Drop for NotifyOnDrop<'_> {
            fn drop(&mut self) {
                if self.armed {
                    (self.started)();
                }
            }
        }
        let mut notify = NotifyOnDrop {
            started,
            armed: true,
        };
        struct DropAdvert<'a> {
            store: &'a AttestStore<'a>,
        }
        impl Drop for DropAdvert<'_> {
            fn drop(&mut self) {
                self.store.drop_prefetch_advertisement();
            }
        }
        let _advert = DropAdvert { store: self };
        let reader = self.reader()?;
        if !reader.has_promised()? {
            return Ok(Hydration::default());
        }
        // Fast path: if every hinted/manifest/object blob for the current
        // `local_ref` commit was already verified to live in `.git/objects/pack`
        // and neither `local_ref`, the pack directory, nor the promised-row set
        // has gained new entries since (enforced by SQLite triggers on
        // `metadata`), skip locking, snapshotting, and ODB re-scanning.
        if let Some((stamped_commit, stamped_sig)) = reader.prefetch_stamp_ro()
            && let Ok(store_dir) = self.store_dir()
            && crate::gix_read::pack_dir_signature_for_common_dir(store_dir.as_std_path())
                .as_deref()
                == Some(stamped_sig.as_str())
        {
            let local_ref = format!("refs/{}/local/main", self.namespace()?);
            let loose_matches = std::fs::read_to_string(store_dir.join(&local_ref))
                .ok()
                .is_some_and(|s| s.trim() == stamped_commit);
            if loose_matches
                || self.read_ref(&local_ref).ok().flatten().as_deref()
                    == Some(stamped_commit.as_str())
            {
                return Ok(Hydration::default());
            }
        }
        drop(reader);
        let _lock = self.exchange_lock()?;
        let remote = self.value_remote()?;
        let ctx = self.hydrate_ctx()?;
        let hinted: Vec<Key> = ctx
            .promised
            .iter()
            .filter(|k| parse_key(&k.key).is_some() && parse_key_hint(&k.key).is_some())
            .cloned()
            .collect();
        if hinted.is_empty() || hinted.len() > PREFETCH_MANIFESTS_AND_OBJECTS_MAX {
            if hinted.is_empty()
                && let Ok(Some(local)) = self.read_ref(&ctx.local_ref)
                && let Ok(store_dir) = self.store_dir()
                && let Some(sig) =
                    crate::gix_read::pack_dir_signature_for_common_dir(store_dir.as_std_path())
            {
                self.record_prefetch_stamp(&local, &sig);
            }
            return Ok(Hydration::default());
        }
        let rest: Vec<Key> = ctx
            .promised
            .iter()
            .filter(|k| {
                k.target_type == TargetType::Project
                    && (parse_manifest_key(&k.key).is_some() || parse_object_key(&k.key).is_some())
            })
            .cloned()
            .collect();
        let prefetch_rest = rest.len() <= PREFETCH_MANIFESTS_AND_OBJECTS_MAX;
        let Some(local) = self.read_ref(&ctx.local_ref)? else {
            return Ok(Hydration {
                unresolved: hinted.len(),
                error: Some(format!("{} does not exist", ctx.local_ref)),
                ..Default::default()
            });
        };
        let snap = self.snapshot_keys(&local)?;
        remember_snapshot(self.repo.root(), &local, &snap);
        let oids: BTreeSet<String> = hinted
            .iter()
            .filter_map(|k| snap.value_blobs.get(k).cloned())
            .collect();
        if oids.is_empty() {
            return Ok(Hydration::default());
        }
        let extra: BTreeSet<String> = if prefetch_rest {
            rest.iter()
                .filter_map(|k| snap.value_blobs.get(k).cloned())
                .filter(|o| !oids.contains(o))
                .collect()
        } else {
            BTreeSet::new()
        };
        // One fetch: this download overlaps listing and the probes, and a
        // second `git fetch` beside it contended with those processes. A
        // failure is retried by the plan's own hydrate, which still fetches
        // the chosen envelopes and the objects beside them separately.
        //
        // Ask git to fetch the blobs rather than asking the object database
        // which of them are already here. The in-process present check
        // yields once for every missing object, and beside listing that
        // stall is tens of milliseconds. `git fetch --stdin` of objects
        // this clone already holds returns without a round trip; of a
        // missing object it downloads it. The downloaded count is the
        // requested objects that landed in pack indexes this fetch added,
        // so a later prefetch that finds them already here reports zero.
        let mut all = oids.clone();
        all.extend(extra.iter().cloned());
        let fetch_started_at = std::time::Instant::now();
        let list: Vec<&String> = all.iter().collect();
        let packs_before = if list.is_empty() {
            BTreeSet::new()
        } else {
            self.pack_idx_paths().unwrap_or_default()
        };
        // Listing and the probes may start now: the remaining work is the
        // fetch itself, which is meant to overlap them.
        notify.armed = false;
        started();
        let (verified_landed, error) = if list.is_empty() {
            (None, None)
        } else {
            VALUE_ROUND_TRIPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match self.fetch_prefetched_blobs(&remote, &list, &packs_before) {
                Ok(landed) => (landed, None),
                Err(e) => (None, Some(e.to_string())),
            }
        };
        let all_landed_in_new_pack = verified_landed.is_some_and(|n| n == all.len());
        let fetched = match verified_landed {
            Some(n) => n,
            None => self.oids_in_new_packs(&all, &packs_before).unwrap_or(0),
        };
        let mut post_sig: Option<String> = None;
        if !list.is_empty() {
            if let Ok(store_dir) = self.store_dir()
                && let Some((sig, pack_count)) =
                    crate::gix_read::pack_dir_signature_and_count_for_common_dir(
                        store_dir.as_std_path(),
                    )
            {
                if pack_count >= PACKS_BEFORE_REPACK {
                    self.consolidate_packs();
                } else {
                    post_sig = Some(sig);
                }
            } else {
                self.consolidate_packs();
            }
        }
        // Hydrate after listing reads these blobs from the object database.
        // Verify they are all inside `.git/objects/pack` and stamp `(local,
        // pack_sig)` so subsequent warm plans skip this scan cleanly.
        if error.is_none()
            && all_landed_in_new_pack
            && let Ok(store_dir) = self.store_dir()
            && let Some(sig) = post_sig.clone().or_else(|| {
                crate::gix_read::pack_dir_signature_for_common_dir(store_dir.as_std_path())
            })
        {
            record_verified_prefetch_pack(store_dir.as_std_path(), sig, all.clone());
        }
        if error.is_none()
            && prefetch_rest
            && (all_landed_in_new_pack
                || crate::gix_read::all_objects_in_packs(self.repo.root(), &all) == Some(true))
            && let Some(sig) = post_sig.or_else(|| {
                self.store_dir().ok().and_then(|d| {
                    crate::gix_read::pack_dir_signature_for_common_dir(d.as_std_path())
                })
            })
        {
            self.record_prefetch_stamp(&local, &sig);
        } else if !all_landed_in_new_pack {
            let _ = self.present(&all);
        }
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "prefetch {} hinted value(s) and {} object(s) ({} blob(s) downloaded): {:.2}s",
                hinted.len(),
                extra.len(),
                fetched,
                fetch_started_at.elapsed().as_secs_f64()
            );
        }
        Ok(Hydration {
            fetched,
            error,
            ..Default::default()
        })
    }

    fn record_prefetch_stamp(&self, local_commit: &str, pack_sig: &str) {
        let Ok(Some((_, mut db))) = self.db_rw() else {
            return;
        };
        let Ok(tx) = db.transaction() else {
            return;
        };
        let has_table = tx
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vci_prefetch_stamp'",
                [],
                |_| Ok(()),
            )
            .is_ok();
        if !has_table && Self::prefetch_stamp_schema(&tx).is_err() {
            return;
        }
        let _ = tx.execute("DELETE FROM vci_prefetch_stamp", []);
        let _ = tx.execute(
            "INSERT INTO vci_prefetch_stamp (local_commit, pack_sig) VALUES (?1, ?2)",
            rusqlite::params![local_commit, pack_sig],
        );
        let _ = tx.commit();
    }

    fn prefetch_stamp_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vci_prefetch_stamp (
               local_commit TEXT NOT NULL, pack_sig TEXT NOT NULL);
             CREATE TRIGGER IF NOT EXISTS vci_prefetch_stamp_ins
               AFTER INSERT ON metadata WHEN NEW.is_promised = 1
               BEGIN DELETE FROM vci_prefetch_stamp; END;
             CREATE TRIGGER IF NOT EXISTS vci_prefetch_stamp_upd
               AFTER UPDATE OF is_promised ON metadata WHEN NEW.is_promised = 1
               BEGIN DELETE FROM vci_prefetch_stamp; END;",
        )
    }

    /// [`AttestStore::hydrate_units`], fetching the input manifests of only
    /// the attestations `choose` picks among each unit's (by index into the
    /// unit's stored attestations, every one fetched by then): a plan checks
    /// a unit's newest attestation first and reads the others' manifests
    /// only when it fails, so it fetches the newest's here and the rest in a
    /// second round ([`AttestStore::hydrate_manifests`]) for the units that
    /// need them (2.1.13: vex's Rails jobs fetched 12,000 manifests to read
    /// 2,000).
    pub fn hydrate_units_choosing<'s>(
        &self,
        test_ids: impl IntoIterator<Item = &'s str>,
        choose: impl Fn(&[StoredEnvelope]) -> Vec<usize>,
    ) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "hydrate_units_choosing");
        self.hydrate_units_with_objects(test_ids, choose, &BTreeSet::new())
    }

    /// [`AttestStore::hydrate_units_choosing`] and, in the same round trip
    /// as the envelopes, the stored format-3 objects among `objects` not
    /// fetched yet (2.10.1, [`vci_store::Prefetch::UnitsWithObjects`]): in a
    /// `git fetch` of their own, so that their failure is never the
    /// units', and only when the envelopes are fetched (a guess never
    /// costs a round trip of its own). The [`Hydration`] counts the units'
    /// values only.
    pub fn hydrate_units_with_objects<'s>(
        &self,
        test_ids: impl IntoIterator<Item = &'s str>,
        choose: impl Fn(&[StoredEnvelope]) -> Vec<usize>,
        objects: &BTreeSet<&str>,
    ) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "hydrate_units_with_objects");
        let _ro = self.ro_scope();
        let _gix = crate::gix_read::repo_scope(self.repo.root());
        let ids: BTreeSet<&str> = test_ids.into_iter().collect();
        if ids.is_empty() {
            return Ok(Hydration::default());
        }
        let wanted: BTreeSet<(String, String, String)> = ids
            .iter()
            .map(|id| {
                let t = target_for(id);
                (
                    t.target_type().as_str().to_owned(),
                    t.value().unwrap_or("").to_owned(),
                    vci_core::test_key(id),
                )
            })
            .collect();
        // Fast read-only pre-check on a single SQLite connection before taking
        // `exchange_lock`, reading git config, or opening `db_rw`: if none of
        // the chosen candidates for `wanted` are promised and no manifests are
        // promised, hydration is a guaranteed no-op (warm `vci plan` case where
        // only unchosen older attestations remain `is_promised = 1`).
        let reader = self.reader()?;
        let pre_info = reader.borrow_db()?.and_then(|(path, db)| {
            hydrate_stamp_for_ro(&db).map(|(s, ep)| (path.to_owned(), s, ep))
        });
        let cached_state = pre_info
            .as_ref()
            .and_then(|(path, stamp, _)| lookup_hydrate_state(path, stamp));
        let mut cache_hit = cached_state.is_some();
        let mut resolved_roots_memo = cached_state
            .as_ref()
            .map(|c| c.resolved_manifest_roots.clone())
            .unwrap_or_default();
        let mut resolved_bases_memo = cached_state
            .as_ref()
            .map(|c| c.resolved_manifest_bases.clone())
            .unwrap_or_default();
        let mut memo_grew = false;

        let promised_arc: std::sync::Arc<BTreeSet<Key>> = match cached_state.as_ref() {
            Some(c) => std::sync::Arc::clone(&c.promised),
            None => std::sync::Arc::new(reader.promised_keys_ro()?),
        };
        let cache_noop = |roots_memo: BTreeMap<(String, String, String), Option<String>>,
                          bases_memo: BTreeMap<String, Option<String>>,
                          cache_hit: bool,
                          memo_grew: bool,
                          promised: &std::sync::Arc<BTreeSet<Key>>| {
            if (!cache_hit || memo_grew)
                && let Some((path, stamp, read_epoch)) = pre_info.as_ref()
            {
                store_hydrate_state(
                    path,
                    *read_epoch,
                    CachedHydrateState::new(
                        stamp.clone(),
                        (**promised).clone(),
                        roots_memo,
                        bases_memo,
                    ),
                );
            }
        };
        if promised_arc.is_empty() {
            cache_noop(
                resolved_roots_memo,
                resolved_bases_memo,
                cache_hit,
                memo_grew,
                &promised_arc,
            );
            return Ok(Hydration::default());
        }
        let manifests_promised_ro = match cached_state.as_ref() {
            Some(c) => c.manifests_promised,
            None => promised_arc.iter().any(|k| {
                k.target_type == TargetType::Project && parse_manifest_key(&k.key).is_some()
            }),
        };
        let mut chosen_full_ro: Option<BTreeSet<(String, String, String)>> = None;
        if !manifests_promised_ro {
            let wanted_with_promised: BTreeSet<(String, String, String)> =
                match cached_state.as_ref() {
                    Some(c) => wanted
                        .iter()
                        .filter(|u| c.promised_units.contains(*u))
                        .cloned()
                        .collect(),
                    None => promised_arc
                        .iter()
                        .filter_map(|k| {
                            let (tk, _, _) = parse_key(&k.key)?;
                            let unit = (
                                k.target_type.as_str().to_owned(),
                                k.target_value.clone(),
                                tk.to_owned(),
                            );
                            wanted.contains(&unit).then_some(unit)
                        })
                        .collect(),
                };
            if wanted_with_promised.is_empty() {
                cache_noop(
                    resolved_roots_memo,
                    resolved_bases_memo,
                    cache_hit,
                    memo_grew,
                    &promised_arc,
                );
                return Ok(Hydration::default());
            }
            let chosen_ro = reader.choose_candidates_bulk(&wanted_with_promised, &choose)?;
            let any_chosen_promised = chosen_ro.iter().any(|(tt, tv, key)| {
                TargetType::from_str(tt).ok().is_some_and(|target_type| {
                    promised_arc.contains(&Key {
                        target_type,
                        target_value: tv.clone(),
                        key: key.clone(),
                    })
                })
            });
            if !any_chosen_promised {
                cache_noop(
                    resolved_roots_memo,
                    resolved_bases_memo,
                    cache_hit,
                    memo_grew,
                    &promised_arc,
                );
                return Ok(Hydration::default());
            }
            if wanted_with_promised.len() == wanted.len() {
                chosen_full_ro = Some(chosen_ro);
            }
        } else {
            // Even when older unchosen manifests remain `is_promised = 1`,
            // hydration is still a guaranteed no-op whenever every chosen
            // candidate for `wanted` and every manifest / base manifest those
            // chosen candidates reference is already resolved locally.
            let chosen_ro = reader.choose_candidates_bulk(&wanted, &choose)?;
            if chosen_ro.is_empty() {
                cache_noop(
                    resolved_roots_memo,
                    resolved_bases_memo,
                    cache_hit,
                    memo_grew,
                    &promised_arc,
                );
                return Ok(Hydration::default());
            }
            let any_chosen_promised = chosen_ro.iter().any(|(tt, tv, key)| {
                TargetType::from_str(tt).ok().is_some_and(|target_type| {
                    promised_arc.contains(&Key {
                        target_type,
                        target_value: tv.clone(),
                        key: key.clone(),
                    })
                })
            });
            if !any_chosen_promised {
                let before_roots_len = resolved_roots_memo.len();
                let roots = self.resolve_chosen_manifest_roots_cached(
                    &reader,
                    &chosen_ro,
                    &mut resolved_roots_memo,
                )?;
                if resolved_roots_memo.len() != before_roots_len {
                    memo_grew = true;
                }
                let any_root_promised = match cached_state.as_ref() {
                    Some(c) => roots.iter().any(|r| c.promised_manifests.contains(r)),
                    None => {
                        let promised_manifests: BTreeSet<&str> = promised_arc
                            .iter()
                            .filter(|k| k.target_type == TargetType::Project)
                            .filter_map(|k| parse_manifest_key(&k.key))
                            .collect();
                        roots
                            .iter()
                            .any(|r| promised_manifests.contains(r.as_str()))
                    }
                };
                if !any_root_promised {
                    if roots.is_empty() {
                        cache_noop(
                            resolved_roots_memo,
                            resolved_bases_memo,
                            cache_hit,
                            memo_grew,
                            &promised_arc,
                        );
                        return Ok(Hydration::default());
                    }
                    let before_bases_len = resolved_bases_memo.len();
                    let bases = self.resolve_manifest_bases_cached(
                        &reader,
                        &roots,
                        &mut resolved_bases_memo,
                    )?;
                    if resolved_bases_memo.len() != before_bases_len {
                        memo_grew = true;
                    }
                    let any_base_promised = match cached_state.as_ref() {
                        Some(c) => bases.iter().any(|b| c.promised_manifests.contains(b)),
                        None => {
                            let promised_manifests: BTreeSet<&str> = promised_arc
                                .iter()
                                .filter(|k| k.target_type == TargetType::Project)
                                .filter_map(|k| parse_manifest_key(&k.key))
                                .collect();
                            bases
                                .iter()
                                .any(|b| promised_manifests.contains(b.as_str()))
                        }
                    };
                    if !any_base_promised {
                        cache_noop(
                            resolved_roots_memo,
                            resolved_bases_memo,
                            cache_hit,
                            memo_grew,
                            &promised_arc,
                        );
                        return Ok(Hydration::default());
                    }
                }
            }
            chosen_full_ro = Some(chosen_ro);
        }
        cache_hit = false;
        let _ = cache_hit;
        drop(reader);
        // Each part's time under VCI_TIMING (2.7.8: 23 s a vex plan, about
        // 5 of them fetching).
        let timed = vci_core::metrics::on();
        let mut t = std::time::Instant::now();
        let mut part = |what: &str| {
            if timed {
                vci_core::metrics::record_secs(
                    &format!("hydrate: {what}"),
                    t.elapsed().as_secs_f64(),
                );
            }
            t = std::time::Instant::now();
        };
        let _lock = self.exchange_lock()?;
        part("wait for the exchange lock");
        let remote = self.value_remote()?;
        // Reuse the RO pre-check snapshot when the exact same pooled SQLite
        // connection reports an unchanged `PRAGMA data_version` and epoch
        // after taking `exchange_lock` (zero concurrent writes in between).
        let reader = self.reader()?;
        let post_info = reader.borrow_db()?.and_then(|(path, db)| {
            hydrate_stamp_for_ro(&db).map(|(s, ep)| (path.to_owned(), s, ep))
        });
        let unchanged = matches!(
            (&pre_info, &post_info),
            (Some((p1, s1, _)), Some((p2, s2, _))) if p1 == p2 && s1 == s2
        );
        let mut ctx = if unchanged {
            HydrateCtx {
                promised: (*promised_arc).clone(),
                local_ref: format!("refs/{}/local/main", self.namespace()?),
                snap: None,
            }
        } else {
            self.hydrate_ctx()?
        };
        part("read the promised rows");
        // `choose` sees the candidates as stored (values not read): keys
        // with a hint (vci 2.2) say enough to pick the newest.
        let chosen_keys = match (unchanged, chosen_full_ro) {
            (true, Some(c)) => c,
            _ => reader.choose_candidates_bulk(&wanted, &choose)?,
        };
        drop(reader);
        part("choose the candidates");
        // A small store's later rounds are mostly the wait for the next
        // `git fetch`. Those blobs ride beside the envelopes when there
        // are few of them; a failure leaves them for the rounds below.
        let rest = ctx
            .promised
            .iter()
            .filter(|k| {
                k.target_type == TargetType::Project
                    && (parse_manifest_key(&k.key).is_some() || parse_object_key(&k.key).is_some())
            })
            .count();
        let prefetch_rest = rest > 0 && rest <= PREFETCH_MANIFESTS_AND_OBJECTS_MAX;
        let wanted_ref: HashSet<(&str, &str, &str)> = wanted
            .iter()
            .map(|(tt, tv, tk)| (tt.as_str(), tv.as_str(), tk.as_str()))
            .collect();
        let chosen_ref: HashSet<(&str, &str, &str)> = chosen_keys
            .iter()
            .map(|(tt, tv, k)| (tt.as_str(), tv.as_str(), k.as_str()))
            .collect();
        let (mut out, _) = self.hydrate_with_beside_local(
            &mut ctx,
            &remote,
            |k| {
                chosen_ref.contains(&(
                    k.target_type.as_str(),
                    k.target_value.as_str(),
                    k.key.as_str(),
                )) && parse_key(&k.key).is_some_and(|(tk, _, _)| {
                    wanted_ref.contains(&(k.target_type.as_str(), k.target_value.as_str(), tk))
                })
            },
            |k| {
                k.target_type == TargetType::Project
                    && ((prefetch_rest
                        && (parse_manifest_key(&k.key).is_some()
                            || parse_object_key(&k.key).is_some()))
                        || parse_object_key(&k.key).is_some_and(|(_, id)| objects.contains(id)))
            },
            |k| {
                parse_key(&k.key).is_some_and(|(tk, _, _)| {
                    wanted_ref.contains(&(k.target_type.as_str(), k.target_value.as_str(), tk))
                }) || (!prefetch_rest
                    && k.target_type == TargetType::Project
                    && (parse_object_key(&k.key).is_some() || parse_manifest_key(&k.key).is_some()))
            },
        )?;
        part("fetch the chosen envelopes");
        // Name reads exist so a later fetch can bring the manifests those
        // envelopes reference. A small store already fetched every promised
        // manifest beside the envelopes (above); a store whose manifests
        // are here has nothing left for that fetch. Reading 272 envelopes
        // then named nothing the hydrate still had to download (the CI
        // demo plan spent 127 to 159 ms on the read, and the manifest
        // fetch that followed was 0 ms). Unchosen attestations stay
        // unfetched either way: this only skips the name read.
        let manifests_promised = ctx
            .promised
            .iter()
            .any(|k| k.target_type == TargetType::Project && parse_manifest_key(&k.key).is_some());
        if !manifests_promised {
            if vci_core::metrics::on() {
                vci_core::timing_line!(
                    "hydrate: {} chosen, every manifest already here, names not read",
                    chosen_keys.len()
                );
            }
            if let Ok(reader) = self.reader()
                && let Ok(Some((path, db))) = reader.borrow_db()
                && let Some((final_stamp, final_epoch)) = hydrate_stamp_for_ro(&db)
            {
                store_hydrate_state(
                    path,
                    final_epoch,
                    CachedHydrateState::new(
                        final_stamp,
                        ctx.promised,
                        resolved_roots_memo,
                        resolved_bases_memo,
                    ),
                );
            }
            return Ok(out);
        }
        // The manifest each chosen attestation names, remembered by its
        // blob id when read before (2.7.19); only the others are read.
        let reader = self.reader()?;
        let roots = self.resolve_chosen_manifest_roots_cached(
            &reader,
            &chosen_keys,
            &mut resolved_roots_memo,
        )?;
        drop(reader);
        part("read the chosen envelopes' manifest names");
        if !roots.is_empty() {
            out.add(self.hydrate_with(&mut ctx, &remote, |k| {
                k.target_type == TargetType::Project
                    && parse_manifest_key(&k.key).is_some_and(|r| roots.contains(r))
            })?);
            part("fetch the manifests");
            let reader = self.reader()?;
            let bases =
                self.resolve_manifest_bases_cached(&reader, &roots, &mut resolved_bases_memo)?;
            drop(reader);
            if !bases.is_empty() {
                out.add(self.hydrate_with(&mut ctx, &remote, |k| {
                    k.target_type == TargetType::Project
                        && parse_manifest_key(&k.key).is_some_and(|r| bases.contains(r))
                })?);
            }
            part("fetch the base manifests");
        }
        if let Ok(reader) = self.reader()
            && let Ok(Some((path, db))) = reader.borrow_db()
            && let Some((final_stamp, final_epoch)) = hydrate_stamp_for_ro(&db)
        {
            store_hydrate_state(
                path,
                final_epoch,
                CachedHydrateState::new(
                    final_stamp,
                    ctx.promised,
                    resolved_roots_memo,
                    resolved_bases_memo,
                ),
            );
        }
        Ok(out)
    }

    fn resolve_chosen_manifest_roots_cached(
        &self,
        reader: &Reader,
        chosen_keys: &BTreeSet<(String, String, String)>,
        memo: &mut BTreeMap<(String, String, String), Option<String>>,
    ) -> Result<BTreeSet<String>, GitError> {
        let mut roots = BTreeSet::new();
        let mut missing: BTreeSet<(String, String, String)> = BTreeSet::new();
        for k in chosen_keys {
            match memo.get(k) {
                Some(Some(r)) => {
                    roots.insert(r.clone());
                }
                Some(None) => {}
                None => {
                    missing.insert(k.clone());
                }
            }
        }
        if missing.is_empty() {
            return Ok(roots);
        }
        let blob_of = reader.value_blob_ids(&missing);
        let oids: BTreeSet<String> = blob_of.values().cloned().collect();
        let known = self.blob_refs("manifest", &oids);
        let mut unread: BTreeSet<(String, String, String)> = BTreeSet::new();
        for k in &missing {
            match blob_of.get(k).and_then(|o| known.get(o)) {
                // "" records an envelope that names no manifest.
                Some(r) if r.is_empty() => {
                    memo.insert(k.clone(), None);
                }
                Some(r) => {
                    memo.insert(k.clone(), Some(r.clone()));
                    roots.insert(r.clone());
                }
                None => {
                    unread.insert(k.clone());
                }
            }
        }
        let mut learnt = BTreeMap::new();
        if !unread.is_empty() {
            if vci_core::metrics::on() {
                vci_core::timing_line!(
                    "hydrate: {} chosen, {} named by a blob read before, {} to read",
                    chosen_keys.len(),
                    chosen_keys.len() - unread.len(),
                    unread.len()
                );
            }
            // Every unread key already in `blob_of` has a known non-promised
            // git blob OID: read those blobs directly without scanning SQLite.
            // Only keys absent from `blob_of` (inline values) need a SQLite
            // lookup.
            let mut unread_oids: BTreeSet<String> = BTreeSet::new();
            let mut inline_unread: Vec<&(String, String, String)> = Vec::new();
            for k in &unread {
                if let Some(oid) = blob_of.get(k) {
                    unread_oids.insert(oid.clone());
                } else {
                    inline_unread.push(k);
                }
            }
            if !unread_oids.is_empty() {
                let blobs = self.read_blobs(&unread_oids)?;
                for k in &unread {
                    let Some(oid) = blob_of.get(k) else {
                        continue;
                    };
                    let Some(b) = blobs.get(oid) else {
                        continue;
                    };
                    let r = if vci_core::is_frame(b) {
                        None
                    } else if !b
                        .iter()
                        .copied()
                        .find(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
                        .is_some_and(|c| c == b'"')
                    {
                        envelope_manifest_ref(b)
                    } else {
                        let bytes = unwrap_stored_string(stored_blob_text(b)).into_bytes();
                        envelope_manifest_ref(&bytes)
                    };
                    learnt.insert(oid.clone(), r.clone().unwrap_or_default());
                    memo.insert(k.clone(), r.clone());
                    if let Some(r) = r {
                        roots.insert(r);
                    }
                }
            }
            if !inline_unread.is_empty() {
                let mut inline_rows: Vec<((String, String, String), String)> = Vec::new();
                if inline_unread.len() <= 250
                    && let Ok(Some((db_path, db))) = reader.borrow_db()
                {
                    let mut tuple_list = String::with_capacity(inline_unread.len() * 8);
                    let mut params: Vec<&dyn rusqlite::ToSql> =
                        Vec::with_capacity(inline_unread.len() * 3);
                    for (i, (tt, tv, key)) in inline_unread.iter().enumerate() {
                        if i > 0 {
                            tuple_list.push(',');
                        }
                        tuple_list.push_str("(?,?,?)");
                        params.push(tt);
                        params.push(tv);
                        params.push(key);
                    }
                    let sql = format!(
                        "SELECT target_type, target_value, key, value FROM metadata \
                         WHERE value_type = 'string' AND is_promised = 0 AND is_git_ref = 0 \
                         AND (target_type, target_value, key) IN (VALUES {tuple_list})"
                    );
                    let mut stmt = db.prepare(&sql).map_err(|e| sql_err(db_path, e))?;
                    let rows = stmt
                        .query_map(rusqlite::params_from_iter(params), |r| {
                            Ok((
                                (
                                    r.get::<_, String>(0)?,
                                    r.get::<_, String>(1)?,
                                    r.get::<_, String>(2)?,
                                ),
                                r.get::<_, String>(3)?,
                            ))
                        })
                        .map_err(|e| sql_err(db_path, e))?;
                    for row in rows {
                        inline_rows.push(row.map_err(|e| sql_err(db_path, e))?);
                    }
                } else {
                    let prefix = format!("{KEY_PREFIX}:");
                    let upper = format!("{KEY_PREFIX};");
                    for row in reader.rows(
                        "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                         FROM metadata WHERE value_type = 'string' AND is_promised = 0 AND is_git_ref = 0 \
                         AND key >= ?1 AND key < ?2",
                        &[&prefix, &upper],
                    )? {
                        let k = (
                            row.target.target_type().as_str().to_owned(),
                            row.target.value().unwrap_or("").to_owned(),
                            row.key.clone(),
                        );
                        if !unread.contains(&k) || blob_of.contains_key(&k) {
                            continue;
                        }
                        inline_rows.push((k, row.value));
                    }
                }
                for (k, val) in inline_rows {
                    let bytes = unwrap_stored_string(val).into_bytes();
                    let r = envelope_manifest_ref(&bytes);
                    memo.insert(k, r.clone());
                    if let Some(r) = r {
                        roots.insert(r);
                    }
                }
            }
        }
        self.put_blob_refs("manifest", &learnt);
        Ok(roots)
    }

    fn resolve_manifest_bases(
        &self,
        reader: &Reader,
        roots: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, GitError> {
        let mut memo = BTreeMap::new();
        self.resolve_manifest_bases_cached(reader, roots, &mut memo)
    }

    fn resolve_manifest_bases_cached(
        &self,
        reader: &Reader,
        roots: &BTreeSet<String>,
        memo: &mut BTreeMap<String, Option<String>>,
    ) -> Result<BTreeSet<String>, GitError> {
        let mut bases = BTreeSet::new();
        let mut missing: BTreeSet<String> = BTreeSet::new();
        for r in roots {
            match memo.get(r) {
                Some(Some(b)) => {
                    bases.insert(b.clone());
                }
                Some(None) => {}
                None => {
                    missing.insert(r.clone());
                }
            }
        }
        if missing.is_empty() {
            return Ok(bases);
        }
        // Remembered by the manifest's blob id when read before (2.7.19).
        let project = TargetType::Project.as_str().to_owned();
        let keys: BTreeSet<(String, String, String)> = missing
            .iter()
            .map(|r| (project.clone(), String::new(), manifest_key(r)))
            .collect();
        let blob_of = reader.value_blob_ids(&keys);
        let oids: BTreeSet<String> = blob_of.values().cloned().collect();
        let known = self.blob_refs("base", &oids);
        let mut learnt = BTreeMap::new();
        for r in &missing {
            let oid = blob_of.get(&(project.clone(), String::new(), manifest_key(r)));
            if let Some(b) = oid.and_then(|o| known.get(o)) {
                if !b.is_empty() {
                    memo.insert(r.clone(), Some(b.clone()));
                    bases.insert(b.clone());
                } else {
                    memo.insert(r.clone(), None);
                }
                continue;
            }
            if let Some(m) = reader.manifest(r)?
                && m.error.is_none()
                && let Ok(b) = vci_core::InputManifest::compact_base(&m.bytes)
            {
                if let Some(o) = oid {
                    learnt.insert(o.clone(), b.clone().unwrap_or_default());
                }
                memo.insert(r.clone(), b.clone());
                if let Some(b) = b {
                    bases.insert(b);
                }
            }
        }
        self.put_blob_refs("base", &learnt);
        Ok(bases)
    }

    /// Fetch the base manifests (vci 2.1.8: the entries a run's units share,
    /// stored once and named by each unit's manifest) of the stored
    /// manifests among `roots` that have one, when not fetched yet.
    fn hydrate_bases_with(
        &self,
        ctx: &mut HydrateCtx,
        remote: &str,
        roots: &BTreeSet<String>,
    ) -> Result<Hydration, GitError> {
        let reader = self.reader()?;
        let bases = self.resolve_manifest_bases(&reader, roots)?;
        drop(reader);
        if bases.is_empty() {
            return Ok(Hydration::default());
        }
        self.hydrate_with(ctx, remote, |k| {
            k.target_type == TargetType::Project
                && parse_manifest_key(&k.key).is_some_and(|r| bases.contains(r))
        })
    }

    /// Fetch the stored input manifests with these roots that were not
    /// fetched yet (see [`AttestStore::hydrate_units`]).
    pub fn hydrate_manifests<'s>(
        &self,
        roots: impl IntoIterator<Item = &'s str>,
    ) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "hydrate_manifests");
        let roots: BTreeSet<&str> = roots.into_iter().collect();
        if roots.is_empty() {
            return Ok(Hydration::default());
        }
        let reader = self.reader()?;
        if let Some((path, db)) = reader.borrow_db()?
            && let Some((stamp, _)) = hydrate_stamp_for_ro(&db)
            && let Some(cached) = lookup_hydrate_state(path, &stamp)
            && !cached.manifests_promised
        {
            return Ok(Hydration::default());
        }
        if reader.promised()? == 0 {
            return Ok(Hydration::default());
        }
        drop(reader);
        let _lock = self.exchange_lock()?;
        let remote = self.value_remote()?;
        let mut ctx = self.hydrate_ctx()?;
        let mut out = self.hydrate_with(&mut ctx, &remote, |k| {
            k.target_type == TargetType::Project
                && parse_manifest_key(&k.key).is_some_and(|r| roots.contains(r))
        })?;
        let owned: BTreeSet<String> = roots.iter().map(|r| (*r).to_owned()).collect();
        out.add(self.hydrate_bases_with(&mut ctx, &remote, &owned)?);
        Ok(out)
    }

    /// Fetch the stored format-3 objects with these ids that were not
    /// fetched yet, whatever their kind, in one `git fetch` of object ids
    /// (see [`AttestStore::hydrate_units`]; the objects of a plan's
    /// candidates are a few per run).
    pub fn hydrate_objects<'s>(
        &self,
        ids: impl IntoIterator<Item = &'s str>,
    ) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "hydrate_objects");
        let ids: BTreeSet<&str> = ids.into_iter().collect();
        if ids.is_empty() {
            return Ok(Hydration::default());
        }
        let reader = self.reader()?;
        if let Some((path, db)) = reader.borrow_db()?
            && let Some((stamp, _)) = hydrate_stamp_for_ro(&db)
            && let Some(cached) = lookup_hydrate_state(path, &stamp)
            && !ids.iter().any(|id| cached.promised_objects.contains(*id))
        {
            return Ok(Hydration::default());
        }
        if reader.promised()? == 0 {
            return Ok(Hydration::default());
        }
        drop(reader);
        let _lock = self.exchange_lock()?;
        let remote = self.value_remote()?;
        self.hydrate_locked(&remote, |k| {
            k.target_type == TargetType::Project
                && parse_object_key(&k.key).is_some_and(|(_, id)| ids.contains(id))
        })
    }

    /// The format-3 objects the metadata commit that added each of these
    /// records also added (2.10.1), for the records not fetched yet (the
    /// runs another clone published, which this clone never read): a run's
    /// records, objects and run-state link are published by one
    /// serialization, so the commit that added a record added the run's
    /// hdr, tables, shape and state objects that were new then. One `git
    /// log -1` of a record's path from the commit whose materialization
    /// wrote its row (its `promised_commit`: the walk ends among the commits
    /// that fetch brought) and one `git diff-tree` of the commit found, per
    /// distinct key hint (a run's), for at most `ADDED_WITH_HINTS` (8) hints,
    /// in parallel; a commit that added more than `ADDED_WITH_OBJECTS` (64)
    /// objects (a rewritten history) names none, and so does a merge. Best
    /// effort, local only (nothing is fetched: a commit or tree this clone
    /// lacks names nothing), and within `ADDED_WITH_TIME` (300 ms) in all: a
    /// lookup still running then (a walk to a record published hundreds of
    /// commits ago) is stopped and its run names nothing. One list per
    /// record, in order.
    pub fn objects_added_with(
        &self,
        records: &[&StoredEnvelope],
    ) -> Vec<Vec<(ObjectKind, String)>> {
        let mut out = vec![Vec::new(); records.len()];
        // The records still promised, by hint: the first of each hint
        // stands for its run, with the commit its row came with.
        let Ok(Some((_, db))) = self.db_rw() else {
            return out;
        };
        let mut by_hint: BTreeMap<String, (String, String, Vec<usize>)> = BTreeMap::new();
        // Hints whose run was looked up (its first promised record stands
        // for it), and how many rows were asked about.
        let mut checked: BTreeSet<String> = BTreeSet::new();
        let mut lookups = 0usize;
        {
            let Ok(mut stmt) = db.prepare_cached(
                "SELECT promised_commit FROM metadata
                 WHERE target_type = ?1 AND target_value = ?2 AND key = ?3 AND is_promised = 1",
            ) else {
                return out;
            };
            for (i, r) in records.iter().enumerate() {
                // A value read here is fetched.
                if matches!(r.state(), vci_store::ValueState::Read(_)) {
                    continue;
                }
                let Some(hint) = vci_store::parse_key_hint(&r.key) else {
                    continue;
                };
                let hint = vci_store::hint_segment(&hint);
                if let Some((_, _, members)) = by_hint.get_mut(&hint) {
                    members.push(i);
                    continue;
                }
                if by_hint.len() >= ADDED_WITH_HINTS
                    || lookups >= ADDED_WITH_LOOKUPS
                    || checked.contains(&hint)
                {
                    continue;
                }
                let Ok(target) = Target::parse(&r.target) else {
                    continue;
                };
                lookups += 1;
                // `None`: not promised (set aside by the plan, or fetched
                // since it was listed), the next record of the run is asked.
                let Some(commit) = stmt
                    .query_row(
                        rusqlite::params![
                            target.target_type().as_str(),
                            target.value().unwrap_or(""),
                            r.key
                        ],
                        |row| row.get::<_, Option<String>>(0),
                    )
                    .ok()
                else {
                    continue;
                };
                checked.insert(hint.clone());
                let Some(commit) = commit.filter(|c| is_oid(c)) else {
                    continue;
                };
                let Ok(p) = git_meta_lib::tree_paths::tree_path(&target, &r.key) else {
                    continue;
                };
                by_hint.insert(hint, (commit, p, vec![i]));
            }
        }
        drop(db);
        if by_hint.is_empty() {
            return out;
        }
        // Every lookup shares one deadline (they run in parallel): one that
        // runs past it is stopped and names nothing.
        let started = std::time::Instant::now();
        let deadline = started + ADDED_WITH_TIME;
        let past_deadline = || std::time::Instant::now() >= deadline;
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let within = |out: Result<Option<Vec<u8>>, GitError>| -> Option<Vec<u8>> {
            match out {
                Ok(Some(b)) => Some(b),
                Ok(None) => {
                    stopped.store(true, std::sync::atomic::Ordering::Relaxed);
                    None
                }
                Err(_) => None,
            }
        };
        let added = |from: &str, record_path: &str| -> Option<Vec<(ObjectKind, String)>> {
            let commit = within(
                self.repo
                    .git()
                    .args(["log", "-1", "--format=%H", from, "--", record_path])
                    .env("GIT_NO_LAZY_FETCH", "1")
                    .run_with_stdin_until(b"", &past_deadline),
            )?;
            let commit = String::from_utf8(commit).ok()?;
            let commit = commit.trim();
            if !is_oid(commit) {
                return None;
            }
            let listing = within(
                self.repo
                    .git()
                    .args([
                        "diff-tree",
                        "-r",
                        "-z",
                        "--root",
                        "--no-commit-id",
                        "--name-only",
                        "--diff-filter=A",
                        commit,
                        "--",
                        "project",
                    ])
                    .env("GIT_NO_LAZY_FETCH", "1")
                    .run_with_stdin_until(b"", &past_deadline),
            )?;
            let mut objects = Vec::new();
            for p in listing.split(|b| *b == 0) {
                let Ok(p) = std::str::from_utf8(p) else {
                    continue;
                };
                let parts: Vec<&str> = p.split('/').collect();
                let Ok((TargetType::Project, _, key_parts)) = parse_path_parts(&parts) else {
                    continue;
                };
                if let PathKey::Value(k) = classify_key_parts(key_parts)
                    && let Some((kind, id)) = parse_object_key(&k)
                {
                    objects.push((kind, id.to_owned()));
                    if objects.len() > ADDED_WITH_OBJECTS {
                        return None;
                    }
                }
            }
            Some(objects)
        };
        let groups: Vec<(String, String, Vec<usize>)> = by_hint.into_values().collect();
        let found: Vec<Option<Vec<(ObjectKind, String)>>> = std::thread::scope(|s| {
            let handles: Vec<_> = groups
                .iter()
                .map(|(c, p, _)| s.spawn(|| added(c, p)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        if stopped.load(std::sync::atomic::Ordering::Relaxed) && vci_core::metrics::on() {
            vci_core::timing_line!(
                "round 2: the publishing commits' lookup stopped at its deadline ({} run(s)): {:.2}s",
                groups.len(),
                started.elapsed().as_secs_f64()
            );
        }
        for ((_, _, members), objects) in groups.iter().zip(found) {
            for &i in members {
                out[i] = objects.clone().unwrap_or_default();
            }
        }
        out
    }

    /// Fetch every stored attestation not fetched yet (input manifests
    /// excluded): what reading the whole store (`vci prune`) needs. On a
    /// large store that is most of what a full fetch used to download.
    pub fn hydrate_attestations(&self) -> Result<Hydration, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "hydrate_attestations");
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let _ro_scope = self.ro_scope();
        let has_promised = match self.db_ro()? {
            None => false,
            Some((path, ro)) => ro
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM metadata WHERE is_promised = 1)",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(|e| sql_err(&path, e))?,
        };
        if !has_promised {
            return Ok(Hydration::default());
        }
        let _lock = self.exchange_lock()?;
        let remote = self.value_remote()?;
        self.hydrate_locked(&remote, |k| parse_key(&k.key).is_some())
    }

    /// Before supersession deletes the stored input manifests among `roots`
    /// that no stored attestation references: fetch, in one batch, the
    /// attestations not fetched yet that could reference one of them, and
    /// return the roots that cannot be decided (keep them): a manifest that
    /// cannot be read, or one an attestation still not fetched could
    /// reference. Any other root is referenced by the readable attestations
    /// or by none (an attestation [`StoredEnvelope::not_fetched`] then
    /// cannot reference it).
    ///
    /// Which attestations could: one referencing a manifest was made by a
    /// unit that observed exactly the manifest's inputs, its own path among
    /// them (its test file, or the files of its package directory), so it is
    /// stored on the `project` target or on a path target at or above a
    /// path the manifest lists. (Were a unit's path ever missing from its
    /// own inputs, a manifest still referenced could go: its unit runs,
    /// and is attested again.)
    pub fn hydrate_manifest_referrers(
        &self,
        roots: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, GitError> {
        let is_attestation = |k: &Key| parse_key(&k.key).is_some();
        if roots.is_empty() || !self.promised_keys()?.iter().any(is_attestation) {
            return Ok(BTreeSet::new());
        }
        let _ = self.hydrate_manifests(roots.iter().map(String::as_str))?;
        let mut undecided = BTreeSet::new();
        let mut scopes: Vec<(&String, BTreeSet<String>)> = Vec::new();
        let reader = self.reader()?;
        for r in roots {
            let decoded = reader
                .manifest(r)?
                .filter(|m| m.error.is_none())
                .and_then(|m| decode_manifest(&reader, &m.bytes).ok());
            let Some(m) = decoded else {
                undecided.insert(r.clone());
                continue;
            };
            let mut paths = BTreeSet::new();
            for e in &m.entries {
                let p = e.path.as_str();
                paths.extend(p.match_indices('/').map(|(i, _)| p[..i].to_owned()));
                paths.insert(p.to_owned());
            }
            scopes.push((r, paths));
        }
        drop(reader);
        let may_reference = |k: &Key, paths: &BTreeSet<String>| {
            is_attestation(k)
                && (k.target_type == TargetType::Project
                    || k.target_type == TargetType::Path && paths.contains(&k.target_value))
        };
        let could = |k: &Key| scopes.iter().any(|(_, p)| may_reference(k, p));
        if self.promised_keys()?.iter().any(could) {
            let _lock = self.exchange_lock()?;
            if let Ok(remote) = self.value_remote() {
                self.hydrate_locked(&remote, could)?;
            }
        }
        let still = self.promised_keys()?;
        for (r, paths) in &scopes {
            if still.iter().any(|k| may_reference(k, paths)) {
                undecided.insert((*r).clone());
            }
        }
        Ok(undecided)
    }

    /// The metadata remote values are fetched from: the primary git-meta
    /// remote, the one `vci fetch` fetched them from.
    fn value_remote(&self) -> Result<String, GitError> {
        let remotes = self.remotes()?;
        remotes
            .iter()
            .find(|r| r.2 && !r.3)
            .map(|r| r.0.clone())
            .ok_or_else(|| {
                GitError::NoMetaRemote(
                    "no git-meta remote is configured to fetch values from; run `vci fetch`"
                        .to_owned(),
                )
            })
    }

    /// [`AttestStore::hydrate_units`]'s work for the promised rows `wanted`
    /// selects, the exchange lock held: their blobs are the ones at their
    /// keys' paths in `refs/<ns>/local/main` (a promised row stands for
    /// exactly that value), fetched from `remote` when missing, and each row
    /// whose blob is now here becomes a reference to it.
    fn hydrate_locked(
        &self,
        remote: &str,
        wanted: impl Fn(&Key) -> bool,
    ) -> Result<Hydration, GitError> {
        let mut ctx = self.hydrate_ctx()?;
        self.hydrate_with(&mut ctx, remote, wanted)
    }

    /// What the hydrations of one exchange read once (2.1.13: each of a
    /// plan's three rounds listed the store's promised rows and the whole
    /// local metadata tree, 12 s of a vex Rails job's 24 s value fetch).
    fn hydrate_ctx(&self) -> Result<HydrateCtx, GitError> {
        Ok(HydrateCtx {
            promised: self.promised_keys()?,
            local_ref: format!("refs/{}/local/main", self.namespace()?),
            snap: None,
        })
    }

    /// [`AttestStore::hydrate_locked`] with the rows and tree `ctx` holds;
    /// the rows resolved leave `ctx` (a later round does not ask for them).
    fn hydrate_with(
        &self,
        ctx: &mut HydrateCtx,
        remote: &str,
        wanted: impl Fn(&Key) -> bool,
    ) -> Result<Hydration, GitError> {
        Ok(self.hydrate_with_beside(ctx, remote, wanted, |_| false)?.0)
    }

    /// [`AttestStore::hydrate_with`] for the rows `wanted` selects and, in
    /// the same round trip, the rows `beside` selects that `wanted` does not
    /// ([`AttestStore::fetch_blobs_beside`]: a `git fetch` of their own,
    /// whose failure is never `wanted`'s). The first [`Hydration`] counts
    /// `wanted`'s rows, the second `beside`'s (2.10.1).
    fn hydrate_with_beside(
        &self,
        ctx: &mut HydrateCtx,
        remote: &str,
        wanted: impl Fn(&Key) -> bool,
        beside: impl Fn(&Key) -> bool,
    ) -> Result<(Hydration, Hydration), GitError> {
        self.hydrate_with_beside_local(ctx, remote, wanted, beside, |_| false)
    }

    /// Like [`AttestStore::hydrate_with_beside`], plus `local_only`: additional
    /// promised rows that are folded into the same single RW SQLite commit when
    /// their blobs are already present in the local object database (never
    /// triggering a network fetch for them). This folds already-prefetched
    /// fallback envelopes and `vci:object:*` rows into Round 1's single RW
    /// transaction so Round 2 hits the RO fast path with zero extra commits.
    fn hydrate_with_beside_local(
        &self,
        ctx: &mut HydrateCtx,
        remote: &str,
        wanted: impl Fn(&Key) -> bool,
        beside: impl Fn(&Key) -> bool,
        local_only: impl Fn(&Key) -> bool,
    ) -> Result<(Hydration, Hydration), GitError> {
        let started = std::time::Instant::now();
        let mut promised: Vec<Key> = Vec::new();
        let mut extra: Vec<Key> = Vec::new();
        let mut local_extra: Vec<Key> = Vec::new();
        for k in &ctx.promised {
            if wanted(k) {
                promised.push(k.clone());
            } else if beside(k) {
                extra.push(k.clone());
            } else if local_only(k) {
                local_extra.push(k.clone());
            }
        }
        // `beside` and `local_only` ride on `wanted`'s hydration only.
        if promised.is_empty() {
            return Ok((Hydration::default(), Hydration::default()));
        }
        if ctx.snap.is_none() {
            let Some(local) = self.read_ref(&ctx.local_ref)? else {
                return Ok((
                    Hydration {
                        unresolved: promised.len(),
                        error: Some(format!("{} does not exist", ctx.local_ref)),
                        ..Default::default()
                    },
                    Hydration::default(),
                ));
            };
            ctx.snap = Some(match cached_snapshot(self.repo.root(), &local) {
                Some(snap) => snap,
                None => {
                    let snap = self.snapshot_keys(&local)?;
                    remember_snapshot(self.repo.root(), &local, &snap);
                    std::sync::Arc::new(snap)
                }
            });
        }
        let snap = ctx.snap.as_ref().expect("snapshot read above");
        let blobs_of = |keys: &[Key]| -> BTreeMap<Key, String> {
            keys.iter()
                .filter_map(|k| snap.value_blobs.get(k).map(|o| (k.clone(), o.clone())))
                .collect()
        };
        let blobs = blobs_of(&promised);
        let extra_blobs = blobs_of(&extra);
        let local_blobs = blobs_of(&local_extra);
        let oids: BTreeSet<String> = blobs.values().cloned().collect();
        let extra_oids: BTreeSet<String> = extra_blobs
            .values()
            .filter(|o| !oids.contains(*o))
            .cloned()
            .collect();
        let mut local_oids: BTreeSet<String> = local_blobs
            .values()
            .filter(|o| !oids.contains(*o) && !extra_oids.contains(*o))
            .cloned()
            .collect();
        if local_oids.len() > PREFETCH_MANIFESTS_AND_OBJECTS_MAX {
            local_oids = self
                .store_dir()
                .ok()
                .map(|dir| verified_in_prefetch_pack(dir.as_std_path(), &local_oids))
                .unwrap_or_default();
        }
        let (have, fetched, error, extra_fetched, extra_error) =
            self.ensure_blobs_beside_with_local(remote, &oids, &extra_oids, &local_oids)?;
        let mut out = Hydration {
            fetched,
            error,
            ..Default::default()
        };
        let mut beside_out = Hydration {
            fetched: extra_fetched,
            error: extra_error,
            ..Default::default()
        };
        let resolve: Vec<(&Key, &String)> = blobs
            .iter()
            .chain(extra_blobs.iter())
            .chain(local_blobs.iter())
            .filter(|(_, o)| have.contains(*o))
            .collect();
        out.unresolved =
            promised.len() - blobs.keys().filter(|k| have.contains(&blobs[*k])).count();
        beside_out.unresolved =
            extra.len() - extra_blobs.values().filter(|o| have.contains(*o)).count();
        if !resolve.is_empty()
            && let Some((path, db)) = self.db_rw_keeping_ro()?
        {
            // Resolving `is_promised = 0` for blobs already written into
            // `objects/pack` is a rebuildable cache update: commit under
            // `wal_autocheckpoint = 0; synchronous = OFF`, restore defaults,
            // and stash the RW connection so an immediately following write
            // batch (e.g. `vci prune`) reuses the same connection and flushes
            // everything in one `wal_checkpoint(TRUNCATE)`. If no batch
            // follows, dropping `Repo` closes the stashed connection and
            // SQLite's close-checkpoint truncates the WAL cleanly.
            let restore_sync = store_sync_mode() == "NORMAL";
            if restore_sync {
                let _ =
                    db.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA synchronous = OFF;");
            }
            let tx = db.unchecked_transaction().map_err(|e| sql_err(&path, e))?;
            {
                let mut stmt = tx
                    .prepare_cached(
                        "UPDATE metadata SET value = ?4, value_type = 'string', is_git_ref = 1, is_promised = 0
                         WHERE target_type = ?1 AND target_value = ?2 AND key = ?3 AND is_promised = 1",
                    )
                    .map_err(|e| sql_err(&path, e))?;
                for (k, oid) in &resolve {
                    let n = stmt
                        .execute(rusqlite::params![
                            k.target_type.as_str(),
                            k.target_value,
                            k.key,
                            oid
                        ])
                        .map_err(|e| sql_err(&path, e))?;
                    if blobs.contains_key(*k) {
                        out.resolved += n;
                    } else if extra_blobs.contains_key(*k) {
                        beside_out.resolved += n;
                    }
                }
            }
            tx.commit().map_err(|e| sql_err(&path, e))?;
            invalidate_hydrate_cache(Some(&path));
            if restore_sync {
                let _ = db.execute_batch(
                    "PRAGMA synchronous = NORMAL; PRAGMA wal_autocheckpoint = 1000;",
                );
            }
            Self::stash_rw(path, db);
        }
        let resolved: Vec<Key> = resolve.iter().map(|(k, _)| (*k).clone()).collect();
        for k in &resolved {
            ctx.promised.remove(k);
        }
        if vci_core::metrics::on() {
            if !promised.is_empty() {
                vci_core::timing_line!(
                    "fetch {} value(s) ({} blob(s) downloaded): {:.2}s",
                    out.resolved,
                    out.fetched,
                    started.elapsed().as_secs_f64()
                );
            }
            if !extra.is_empty() {
                vci_core::timing_line!(
                    "fetch {} object(s) beside them ({} blob(s) downloaded{}): {:.2}s",
                    beside_out.resolved,
                    beside_out.fetched,
                    match beside_out.error.as_deref() {
                        Some(e) if e.contains(BESIDE_STOPPED) =>
                            ", the fetch stopped after its grace",
                        Some(_) => ", the fetch failed",
                        None => "",
                    },
                    started.elapsed().as_secs_f64()
                );
            }
        }
        Ok((out, beside_out))
    }

    /// The objects reachable from `commit` but not from `tip` (the remote's,
    /// when it has one) that this clone does not have: what a push of
    /// `commit` would have to send without being able to read it.
    fn missing_for_push(
        &self,
        commit: &str,
        tip: Option<&str>,
    ) -> Result<BTreeSet<String>, GitError> {
        if let Some(missing) =
            crate::gix_read::missing_objects_for_push(self.repo.root(), commit, tip)
        {
            return Ok(missing);
        }
        let mut git = self.repo.git().args([
            "rev-list",
            "--objects",
            "--missing=print",
            "--no-object-names",
            commit,
        ]);
        if let Some(t) = tip {
            git = git.arg(format!("^{t}"));
        }
        let out = git.env("GIT_NO_LAZY_FETCH", "1").run_str()?;
        Ok(out
            .lines()
            .filter_map(|l| l.strip_prefix('?'))
            .map(|o| o.trim().to_owned())
            .filter(|o| !o.is_empty())
            .collect())
    }

    /// Keep one read-only SQLite connection cached on this thread for the
    /// lifetime of the returned guard so multi-step operations (`fetch`,
    /// `push`) do not re-open `.sqlite`/`-wal`/`-shm` and re-query
    /// `sqlite_master` on every read helper. Cleared automatically whenever
    /// any read-write connection opens so WAL checkpoints and `VACUUM` are
    /// never blocked by a cached reader.
    fn ro_scope(&self) -> RoScopeGuard {
        let Ok(path) = self.db_path() else {
            return RoScopeGuard { active: false };
        };
        let active = RO_SCOPE.with(|s| {
            let mut s = s.borrow_mut();
            match s.as_mut() {
                Some(state) if state.path == path => {
                    state.depth += 1;
                    true
                }
                Some(_) => false,
                None => {
                    *s = Some(RoScopeState {
                        path,
                        file_id: None,
                        has_all_four: false,
                        conn: None,
                        depth: 1,
                    });
                    true
                }
            }
        });
        RoScopeGuard { active }
    }

    fn clear_ro_scope() {
        RO_SCOPE.with(|s| {
            if let Some(state) = s.borrow_mut().as_mut() {
                state.conn = None;
            }
        });
        SHARED_RO.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    fn clear_rw_cache() {
        SHARED_RW.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    fn stash_rw(path: Utf8PathBuf, conn: rusqlite::Connection) {
        let _ = conn.pragma_update(None, "query_only", true);
        let file_id = std::fs::metadata(&path)
            .ok()
            .and_then(|m| sqlite_file_id_from_meta(&m));
        SHARED_RW.with(|cell| {
            *cell.borrow_mut() = Some(CachedRwConn {
                path,
                file_id,
                conn,
            });
        });
    }

    /// Checkpoint and truncate `.git/git-meta.sqlite-wal` when non-empty.
    ///
    /// Used at the end of `push` so deferred WAL frames from a preceding
    /// `BatchGuard::finish_without_checkpoint()`, `record_post_serialize_meta`,
    /// or `drop_old_deletion_records` are flushed durably and `-wal` is left at
    /// `0 B`. When `-wal` is absent or already `0 B` (e.g., no-op pushes), this
    /// does a single `stat` with zero SQLite opens and zero fsyncs.
    fn truncate_wal_if_nonempty(&self) {
        let Ok(path) = self.db_path() else {
            return;
        };
        let wal_path = format!("{path}-wal");
        if !std::fs::metadata(&wal_path).is_ok_and(|m| m.len() > 0) {
            return;
        }
        Self::clear_ro_scope();
        let Ok(Some((path, db))) = self.db_rw() else {
            return;
        };
        Self::checkpoint_wal_durable(&path, &db, false);
        let _ = db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        );
        Self::stash_rw(path, db);
    }

    /// Whether `db` has finished `git-meta-lib`'s schema migrations (current
    /// schema version 6, or all 4 core tables present for `db_ro`/`db_rw`).
    fn db_schema_ready(db: &rusqlite::Connection) -> bool {
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
            .unwrap_or(0)
            >= GIT_META_SCHEMA_VERSION
    }

    fn sync_wal_file(path: &Utf8Path) {
        let wal_path = format!("{path}-wal");
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&wal_path) {
            let _ = f.sync_data();
        }
    }

    /// Restore `PRAGMA synchronous = NORMAL` when `restore_sync` is set and
    /// run a single `PRAGMA wal_checkpoint(TRUNCATE)`. If a concurrent reader
    /// prevents checkpointing every WAL frame (`busy != 0 || checkpointed < log`),
    /// sync `-wal` directly so frames committed under `synchronous = OFF` remain
    /// durable on disk.
    fn checkpoint_wal_durable(path: &Utf8Path, db: &rusqlite::Connection, restore_sync: bool) {
        if restore_sync {
            let _ = db.pragma_update(None, "synchronous", "NORMAL");
        }
        let _ = db.busy_timeout(Duration::from_millis(100));
        let res = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        });
        if restore_sync && !matches!(res, Ok((0, log, ckpt)) if ckpt >= log) {
            Self::sync_wal_file(path);
        }
    }

    /// Initialize a brand-new, empty `git-meta.sqlite` directly in WAL mode
    /// with `git-meta-lib` 0.1.13's v6 schema in one transaction + one
    /// `wal_checkpoint(TRUNCATE)` (`3` fsyncs instead of `git-meta-lib`'s
    /// `DELETE`-mode switch + 6 unbatched migrations + close checkpoint).
    ///
    /// Caller must hold `SESSION_LOCK`. Returns `Ok(true)` if the schema was
    /// created here, `Ok(false)` if an existing store was already present.
    /// Atomically publish a cold-initialized SQLite database built in a sibling
    /// temp file (`journal_mode = OFF; locking_mode = EXCLUSIVE`): switch its
    /// header to WAL mode, close the sole connection (leaving 0 B WAL with no
    /// `-wal`/`-shm` sidecars), `fdatasync` the file (under `NORMAL`), rename it
    /// into `dest`, and `fsync` the parent directory (`2` fsyncs total, zero WAL
    /// double-write, 100% crash-atomic).
    fn publish_staged_wal_db(
        db: rusqlite::Connection,
        tmp: tempfile::NamedTempFile,
        dest: &Utf8Path,
        sync: bool,
    ) -> Result<(), GitError> {
        db.execute_batch("PRAGMA locking_mode = NORMAL; PRAGMA journal_mode = WAL;")
            .map_err(|e| sql_err(dest, e))?;
        drop(db);
        if sync {
            tmp.as_file().sync_data().map_err(GitError::Io)?;
        }
        tmp.persist(dest).map_err(|e| GitError::Io(e.error))?;
        if sync
            && let Some(dir) = dest.parent()
            && let Ok(f) = std::fs::File::open(dir)
        {
            let _ = f.sync_all();
        }
        Ok(())
    }

    /// Try to open an idle warm `git-meta.sqlite` for a bulk-remove batch via
    /// a sibling staged copy (`journal_mode = MEMORY; locking_mode = EXCLUSIVE;
    /// synchronous = OFF`), avoiding WAL double-write + checkpoint read-back.
    /// Returns `None` (falling back cleanly to in-place WAL) whenever the DB
    /// is too small/large, has non-empty `-wal`, has any concurrent opener
    /// (`-shm` remains after dropping this thread's cached connections or
    /// `SESSION_LOCK` is contended), or fails schema/stamp checks.
    #[cfg(unix)]
    fn try_open_staged_warm_batch(
        &self,
        bulk_rm_items: usize,
    ) -> Option<(
        Utf8PathBuf,
        rusqlite::Connection,
        tempfile::NamedTempFile,
        LiveDbStamp,
        std::fs::File,
    )> {
        let path = self.db_path().ok()?;
        let meta = std::fs::metadata(&path).ok()?;
        let db_len = meta.len();
        if db_len <= 8192
            || db_len > STAGED_WARM_BATCH_MAX_DB_BYTES
            || db_len > (bulk_rm_items as u64).saturating_mul(32 * 1024)
        {
            return None;
        }
        let wal_path = format!("{path}-wal");
        if std::fs::metadata(&wal_path).is_ok_and(|m| m.len() > 0) {
            return None;
        }
        let lock = self.try_session_lock()?;
        // Reset NO_CKPT_ON_CLOSE = false on every cached connection on this
        // thread before dropping them so SQLite cleanly unlinks `-wal` and
        // `-shm` when this thread was the sole holder (0 fsyncs when `-wal` is
        // 0 B). If any other thread or process still holds the DB open, `-shm`
        // stays on disk and we fall back to in-place WAL.
        RO_SCOPE.with(|s| {
            if let Some(state) = s.borrow_mut().as_mut()
                && let Some(conn) = state.conn.take()
            {
                let _ = conn.set_db_config(
                    rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                    false,
                );
            }
        });
        SHARED_RO.with(|cell| {
            if let Some(cached) = cell.borrow_mut().take() {
                let _ = cached.conn.set_db_config(
                    rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                    false,
                );
            }
        });
        SHARED_RW.with(|cell| {
            if let Some(cached) = cell.borrow_mut().take() {
                let _ = cached.conn.set_db_config(
                    rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                    false,
                );
            }
        });
        let shm_path = format!("{path}-shm");
        if std::path::Path::new(&wal_path).exists() || std::path::Path::new(&shm_path).exists() {
            return None;
        }
        let pre_stamp = read_live_db_stamp(&path)?;
        pre_stamp.file_id?;
        let parent = path.parent()?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".git-meta.sqlite.stage.")
            .tempfile_in(parent)
            .ok()?;
        {
            use std::io::{Seek as _, SeekFrom, Write as _};
            let mut src = std::fs::File::open(path.as_std_path()).ok()?;
            std::io::copy(&mut src, tmp.as_file_mut()).ok()?;
            // Clear WAL header version bytes [18..20] (2,2 -> 1,1) on the
            // private staged copy so SQLite opens it directly without
            // creating/unlinking transient `-wal`/`-shm` sidecars;
            // `publish_staged_wal_db` restores `journal_mode = WAL` before
            // `fdatasync` + atomic rename.
            tmp.as_file_mut().seek(SeekFrom::Start(18)).ok()?;
            tmp.as_file_mut().write_all(&[1u8, 1u8]).ok()?;
        }
        // Re-verify live DB was untouched during copy.
        if read_live_db_stamp(&path) != Some(pre_stamp)
            || std::path::Path::new(&wal_path).exists()
            || std::path::Path::new(&shm_path).exists()
        {
            return None;
        }
        let db = rusqlite::Connection::open(tmp.path()).ok()?;
        apply_sqlite_mmap(&db);
        db.execute_batch(
            "PRAGMA synchronous = OFF;
             PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA journal_mode = OFF;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -65536;
             PRAGMA foreign_keys = ON;",
        )
        .ok()?;
        if !Self::db_schema_ready(&db) || !sqlite_ro_tables(&db).is_ok_and(|(_, all_four)| all_four)
        {
            return None;
        }
        Some((path, db, tmp, pre_stamp, lock))
    }

    #[cfg(not(unix))]
    fn try_open_staged_warm_batch(
        &self,
        _bulk_rm_items: usize,
    ) -> Option<(
        Utf8PathBuf,
        rusqlite::Connection,
        tempfile::NamedTempFile,
        LiveDbStamp,
        std::fs::File,
    )> {
        None
    }

    /// Non-blocking acquire of `SESSION_LOCK` for staged warm-batch eligibility.
    fn try_session_lock(&self) -> Option<std::fs::File> {
        let dir = self.store_dir().ok()?;
        let p = dir.join(SESSION_LOCK);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&p)
            .ok()?;
        file.try_lock().ok()?;
        Some(file)
    }

    /// Re-verify `dest` has not been modified or opened concurrently since
    /// `try_open_staged_warm_batch` copied it, then atomically publish `tmp`.
    /// Fail-closed: if `dest` changed or `-wal`/`-shm` appeared, drops `db` and
    /// `tmp` without touching `dest`.
    fn publish_staged_warm_batch(
        db: rusqlite::Connection,
        tmp: tempfile::NamedTempFile,
        dest: &Utf8Path,
        pre_stamp: LiveDbStamp,
        sync: bool,
    ) -> Result<(), GitError> {
        let wal_path = format!("{dest}-wal");
        let shm_path = format!("{dest}-shm");
        for attempt in 0..10 {
            let stamp_ok = read_live_db_stamp(dest) == Some(pre_stamp);
            let wal_exists = std::path::Path::new(&wal_path).exists();
            let shm_exists = std::path::Path::new(&shm_path).exists();
            if stamp_ok && !wal_exists && !shm_exists {
                return Self::publish_staged_wal_db(db, tmp, dest, sync);
            }
            if !stamp_ok || std::fs::metadata(&wal_path).is_ok_and(|m| m.len() > 0) || attempt == 9
            {
                drop(db);
                drop(tmp);
                return Err(GitError::Store(format!(
                    "{dest}: concurrent store access detected during staged bulk batch; live database left untouched"
                )));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        unreachable!()
    }

    fn init_fresh_store_wal(path: &Utf8Path) -> Result<bool, GitError> {
        // An initialized v6 schema is > 64 KiB; skip opening on warm stores.
        if std::fs::metadata(path).is_ok_and(|m| m.len() > 8192) {
            return Ok(false);
        }
        invalidate_hydrate_cache(Some(path));
        let restore_sync = store_sync_mode() == "NORMAL";
        if !path.exists()
            && let Some(parent) = path.parent()
            && let Ok(tmp) = tempfile::Builder::new()
                .prefix(".git-meta.sqlite.init.")
                .tempfile_in(parent)
        {
            let db = rusqlite::Connection::open(tmp.path()).map_err(|e| sql_err(path, e))?;
            db.execute_batch(
                "PRAGMA synchronous = OFF;
                 PRAGMA journal_mode = OFF;
                 PRAGMA locking_mode = EXCLUSIVE;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -65536;
                 PRAGMA foreign_keys = ON;",
            )
            .map_err(|e| sql_err(path, e))?;
            let tx =
                rusqlite::Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Immediate)
                    .map_err(|e| sql_err(path, e))?;
            tx.execute_batch(GIT_META_SCHEMA_V6_TABLES_SQL)
                .map_err(|e| sql_err(path, e))?;
            tx.execute_batch(GIT_META_SCHEMA_V6_INDEXES_SQL)
                .map_err(|e| sql_err(path, e))?;
            tx.commit().map_err(|e| sql_err(path, e))?;
            Self::publish_staged_wal_db(db, tmp, path, restore_sync)?;
            return Ok(true);
        }
        let db = rusqlite::Connection::open(path).map_err(|e| sql_err(path, e))?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(|e| sql_err(path, e))?;
        let version: i32 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|e| sql_err(path, e))?;
        let objects: i64 = db
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .map_err(|e| sql_err(path, e))?;
        if version != 0 || objects != 0 {
            return Ok(false);
        }
        db.execute_batch(
            "PRAGMA synchronous = OFF;
             PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -65536;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| sql_err(path, e))?;
        let tx =
            rusqlite::Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| sql_err(path, e))?;
        tx.execute_batch(GIT_META_SCHEMA_V6_TABLES_SQL)
            .map_err(|e| sql_err(path, e))?;
        tx.execute_batch(GIT_META_SCHEMA_V6_INDEXES_SQL)
            .map_err(|e| sql_err(path, e))?;
        tx.commit().map_err(|e| sql_err(path, e))?;
        Self::checkpoint_wal_durable(path, &db, restore_sync);
        Ok(true)
    }

    /// Open `git-meta.sqlite` for a bulk write transaction (`BatchGuard`).
    fn open_db_rw_for_bulk(
        &self,
    ) -> Result<
        (
            Utf8PathBuf,
            rusqlite::Connection,
            bool,
            Option<std::fs::File>,
        ),
        GitError,
    > {
        let (path, db, needs_schema_init, _staged, lock) =
            self.open_db_rw_for_bulk_with_staging(false, 0)?;
        Ok((path, db, needs_schema_init, lock))
    }

    /// Open `git-meta.sqlite` for a bulk write transaction (`mark_values_gated`).
    ///
    /// On a ready store (`user_version >= 6`), returns `(path, db, false, None, None)`
    /// without taking `SESSION_LOCK`. On a brand-new absent store when
    /// `allow_staged_tmp` is true, takes `SESSION_LOCK` and opens a sibling temp
    /// file (`journal_mode = OFF; locking_mode = EXCLUSIVE`) so the caller writes
    /// schema + bulk rows once and atomically publishes a clean WAL-mode DB via
    /// [`AttestStore::publish_staged_wal_db`] (`2` fsyncs, `0 B` WAL, zero WAL
    /// double-write). Legacy (`0 < user_version < 6`) stores are upgraded via
    /// `self.session()`.
    #[allow(clippy::type_complexity)]
    fn open_db_rw_for_bulk_with_staging(
        &self,
        allow_staged_tmp: bool,
        expected_rows: usize,
    ) -> Result<
        (
            Utf8PathBuf,
            rusqlite::Connection,
            bool,
            Option<tempfile::NamedTempFile>,
            Option<std::fs::File>,
        ),
        GitError,
    > {
        Self::clear_ro_scope();
        let path = self.db_path()?;
        invalidate_hydrate_cache(Some(&path));
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.len() > 8192
        {
            let file_id = sqlite_file_id_from_meta(&meta);
            let cached = SHARED_RW.with(|cell| {
                let mut slot = cell.borrow_mut();
                let matches = slot
                    .as_ref()
                    .is_some_and(|c| c.path == path && c.file_id == file_id);
                if matches { slot.take() } else { None }
            });
            if let Some(CachedRwConn { path, conn, .. }) = cached {
                let _ = conn.set_db_config(
                    rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                    false,
                );
                conn.pragma_update(None, "query_only", false)
                    .map_err(|e| sql_err(&path, e))?;
                let sync = store_sync_mode();
                conn.pragma_update(None, "synchronous", sync)
                    .map_err(|e| sql_err(&path, e))?;
                if expected_rows >= 128 {
                    let _ = conn.pragma_update(None, "cache_size", -16384i64);
                }
                if Self::db_schema_ready(&conn) {
                    return Ok((path, conn, false, None, None));
                }
            }
            Self::clear_rw_cache();
            let db = rusqlite::Connection::open(&path).map_err(|e| sql_err(&path, e))?;
            db.busy_timeout(Duration::from_secs(5))
                .map_err(|e| sql_err(&path, e))?;
            apply_sqlite_mmap(&db);
            let sync = store_sync_mode();
            db.pragma_update(None, "synchronous", sync)
                .map_err(|e| sql_err(&path, e))?;
            if expected_rows >= 128 {
                let _ = db.pragma_update(None, "cache_size", -16384i64);
            }
            if Self::db_schema_ready(&db) {
                let tables: i64 = db
                    .query_row(
                        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('metadata', 'tombstones', 'metadata_log', 'sync_state')",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| sql_err(&path, e))?;
                if tables >= 4 {
                    return Ok((path, db, false, None, None));
                }
            }
        } else {
            Self::clear_rw_cache();
        }

        let lock = self.lock_file(self.store_dir()?.join(SESSION_LOCK))?;
        if allow_staged_tmp
            && !path.exists()
            && let Some(parent) = path.parent()
            && let Ok(tmp) = tempfile::Builder::new()
                .prefix(".git-meta.sqlite.init.")
                .tempfile_in(parent)
        {
            let db = rusqlite::Connection::open(tmp.path()).map_err(|e| sql_err(&path, e))?;
            let staged_pragmas = if expected_rows >= 256 {
                "PRAGMA page_size = 16384;
                 PRAGMA synchronous = OFF;
                 PRAGMA journal_mode = OFF;
                 PRAGMA locking_mode = EXCLUSIVE;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -65536;
                 PRAGMA foreign_keys = ON;"
            } else {
                "PRAGMA synchronous = OFF;
                 PRAGMA journal_mode = OFF;
                 PRAGMA locking_mode = EXCLUSIVE;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -65536;
                 PRAGMA foreign_keys = ON;"
            };
            db.execute_batch(staged_pragmas)
                .map_err(|e| sql_err(&path, e))?;
            return Ok((path, db, true, Some(tmp), Some(lock)));
        }
        let db = rusqlite::Connection::open(&path).map_err(|e| sql_err(&path, e))?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(|e| sql_err(&path, e))?;
        let version: i32 = db
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .map_err(|e| sql_err(&path, e))?;
        let objects: i64 = db
            .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .map_err(|e| sql_err(&path, e))?;
        if version == 0 && objects == 0 {
            db.execute_batch(
                "PRAGMA synchronous = OFF;
                 PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA cache_size = -65536;
                 PRAGMA foreign_keys = ON;",
            )
            .map_err(|e| sql_err(&path, e))?;
            return Ok((path, db, true, None, Some(lock)));
        }
        if version >= GIT_META_SCHEMA_VERSION {
            let sync = store_sync_mode();
            db.pragma_update(None, "synchronous", sync)
                .map_err(|e| sql_err(&path, e))?;
            let tables: i64 = db
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('metadata', 'tombstones', 'metadata_log', 'sync_state')",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| sql_err(&path, e))?;
            if tables >= 4 {
                drop(lock);
                return Ok((path, db, false, None, None));
            }
        }
        // Legacy or partially initialized store: delegate migration to git-meta-lib.
        drop(db);
        drop(lock);
        let _ = self.session()?;
        let (path, db) = self
            .db_rw()?
            .ok_or_else(|| GitError::Store("the git-meta store does not exist".to_owned()))?;
        Ok((path, db, false, None, None))
    }

    /// A read-write connection to the store, `None` when there is none yet.
    fn db_rw(&self) -> Result<Option<(Utf8PathBuf, rusqlite::Connection)>, GitError> {
        Self::clear_ro_scope();
        self.db_rw_inner()
    }

    fn db_rw_keeping_ro(&self) -> Result<Option<(Utf8PathBuf, rusqlite::Connection)>, GitError> {
        self.db_rw_inner()
    }

    fn db_rw_inner(&self) -> Result<Option<(Utf8PathBuf, rusqlite::Connection)>, GitError> {
        let path = self.db_path()?;
        invalidate_hydrate_cache(Some(&path));
        let meta = match std::fs::metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::clear_rw_cache();
                return Ok(None);
            }
            Err(e) => return Err(GitError::Store(format!("cannot read {path}: {e}"))),
            Ok(m) => m,
        };
        let file_id = sqlite_file_id_from_meta(&meta);
        let cached = SHARED_RW.with(|cell| {
            let mut slot = cell.borrow_mut();
            let matches = slot
                .as_ref()
                .is_some_and(|c| c.path == path && c.file_id == file_id);
            if matches { slot.take() } else { None }
        });
        if let Some(CachedRwConn { path, conn, .. }) = cached {
            let _ = conn.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                false,
            );
            conn.pragma_update(None, "query_only", false)
                .map_err(|e| sql_err(&path, e))?;
            let sync = store_sync_mode();
            conn.pragma_update(None, "synchronous", sync)
                .map_err(|e| sql_err(&path, e))?;
            return Ok(Some((path, conn)));
        }
        let db = rusqlite::Connection::open(&path).map_err(|e| sql_err(&path, e))?;
        db.busy_timeout(Duration::from_secs(5))
            .map_err(|e| sql_err(&path, e))?;
        apply_sqlite_mmap(&db);
        // As git-meta's own connection (WAL, so safe): without it every
        // stamp after a write synced the disk, twice or more per unit
        // stored (2.4.1: a vex job's store took 9.6 s on one runner, 35.8
        // on another).
        // On CI (`CI` set, as GitHub Actions does) or with
        // VCI_STORE_SYNC=off, no sync at all (2.7.27): the store is a cache
        // there, and a merge's commit of 15,000 rows waited 6 s for the
        // runner's disk.
        let sync = store_sync_mode();
        db.pragma_update(None, "synchronous", sync)
            .map_err(|e| sql_err(&path, e))?;
        let tables: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('metadata', 'tombstones', 'metadata_log', 'sync_state')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&path, e))?;
        Ok((tables >= 4).then_some((path, db)))
    }

    /// A read-only connection to the store, `None` when there is none yet.
    fn db_ro(&self) -> Result<Option<(Utf8PathBuf, PooledRo)>, GitError> {
        let path = self.db_path()?;
        Ok(open_shared_ro(&path, true)?.map(|db| (path, db)))
    }

    /// The local commit the store is known to cover (2.7.5): every value of
    /// it is a row or a deletion record here. Recorded in the store itself,
    /// so a new or replaced store has none, and cleared by triggers on any
    /// deletion of a row or a deletion record (the only ways the store stops
    /// covering a commit it covered). `None` when unknown.
    fn covered_commit(&self) -> Option<String> {
        // Fast path: check `vci_cover` and `vci_cover_gone` read-only so we do
        // not open a read-write connection or run DDL when nothing was deleted.
        match self.db_ro() {
            Ok(None) => return None,
            Ok(Some((_, ro))) => {
                let local = ro
                    .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| {
                        r.get::<_, String>(0)
                    })
                    .ok()
                    .filter(|o| is_oid(o))?;
                let has_gone: bool = ro
                    .query_row("SELECT EXISTS (SELECT 1 FROM vci_cover_gone)", [], |r| {
                        r.get(0)
                    })
                    .ok()?;
                if !has_gone {
                    return Some(local);
                }
                // Even when `vci_cover_gone` has trigger rows (e.g. from
                // `collect_objects` or `prune` deletes that immediately wrote
                // tombstones), verify read-only whether any deleted key is
                // actually missing from both `metadata` and `tombstones`. When
                // `!lost`, the store still covers `local` — return without
                // opening `db_rw()` or writing a `DELETE FROM vci_cover_gone`.
                let lost: Option<bool> = ro
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM vci_cover_gone g \
                         WHERE NOT EXISTS (SELECT 1 FROM metadata m WHERE m.target_type = g.target_type \
                           AND m.target_value = g.target_value AND m.key = g.key) \
                         AND NOT EXISTS (SELECT 1 FROM tombstones t WHERE t.tombstone_type = 'metadata' \
                           AND t.target_type = g.target_type AND t.target_value = g.target_value \
                           AND t.key = g.key))",
                        [],
                        |r| r.get(0),
                    )
                    .ok();
                if lost == Some(false) {
                    return Some(local);
                }
            }
            Err(_) => {}
        }
        let (_, db) = self.db_rw().ok()??;
        Self::covered_commit_on(&db)
    }

    fn has_uncovered_loss_on(db: &rusqlite::Connection) -> rusqlite::Result<bool> {
        db.query_row(
            "SELECT EXISTS (SELECT 1 FROM vci_cover_gone g \
             WHERE NOT EXISTS (SELECT 1 FROM metadata m WHERE m.target_type = g.target_type \
               AND m.target_value = g.target_value AND m.key = g.key) \
             AND NOT EXISTS (SELECT 1 FROM tombstones t WHERE t.tombstone_type = 'metadata' \
               AND t.target_type = g.target_type AND t.target_value = g.target_value \
               AND t.key = g.key))",
            [],
            |r| r.get(0),
        )
    }

    fn covered_commit_on(db: &rusqlite::Connection) -> Option<String> {
        Self::cover_schema(db).ok()?;
        let local = db
            .query_row("SELECT local FROM vci_cover LIMIT 1", [], |r| {
                r.get::<_, String>(0)
            })
            .ok()
            .filter(|o| is_oid(o))?;
        // A key deleted since that has neither a row nor a deletion record
        // now: the store no longer covers the commit.
        let lost = Self::has_uncovered_loss_on(db).ok()?;
        if lost {
            let _ = db.execute_batch("DELETE FROM vci_cover; DELETE FROM vci_cover_gone;");
            return None;
        }
        let _ = db.execute("DELETE FROM vci_cover_gone", []);
        Some(local)
    }

    /// Read the store file through once, in the background (2.7.25): a CI
    /// job restores it from a cache, cold, and the first scans of it paid
    /// about a second each on vex's runners (150 MB) while the fetch's
    /// network round trips left the disk idle.
    pub fn warm_in_background(&self) {
        let Ok(path) = self.db_path() else {
            return;
        };
        std::thread::spawn(move || {
            if let Ok(mut f) = std::fs::File::open(path) {
                let mut buf = vec![0u8; 1 << 20];
                while matches!(f.read(&mut buf), Ok(n) if n > 0) {}
            }
        });
    }

    fn has_store_file(&self) -> bool {
        self.db_path()
            .ok()
            .and_then(|p| std::fs::metadata(&p).ok())
            .is_some_and(|m| m.len() > 0)
    }

    fn memo_cache_path(&self) -> Option<Utf8PathBuf> {
        let dir = self.store_dir().ok()?;
        Some(dir.join("vci-memo.v1"))
    }

    /// The attestations that passed for units on the tree whose id starts
    /// with `tree16`, as a plan run on that tree remembered them (2.7.29):
    /// test key -> the git-meta key of the passing attestation. A plan whose
    /// base commit has that tree (a pull request's: master's plan ran on
    /// it) reads those first: the job whose cache it restored fetched them,
    /// and they are the likeliest to pass. A hint for the order of reading
    /// only; every candidate is verified as before.
    pub fn passing_on(&self, tree16: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if !self.has_store_file() {
            return out;
        }
        if let Some(path) = self.memo_cache_path() {
            match std::fs::read(&path) {
                Ok(data) => {
                    if let Some(entries) = parse_memo_cache(&data) {
                        for ((t, tk), (key, _)) in entries {
                            if t == tree16 {
                                out.insert(tk, key);
                            }
                        }
                    }
                    return out;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return out,
            }
        }
        // Fallback for stores cached by earlier vci versions that populated
        // `vci_memo` inside `git-meta.sqlite`: read-only, zero DDL/writes.
        let Ok(Some((_, db))) = self.db_ro() else {
            return out;
        };
        let Ok(mut stmt) = db.prepare("SELECT test_key, key FROM vci_memo WHERE tree16 = ?1")
        else {
            return out;
        };
        if let Ok(rows) = stmt.query_map([tree16], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            out.extend(rows.flatten());
        }
        out
    }

    /// Remember the attestations that passed on tree `tree16` (see
    /// [`AttestStore::passing_on`]): (test key, git-meta key) pairs.
    /// Kept in an atomic checksummed sidecar (`<store_dir>/vci-memo.v1`)
    /// rather than `git-meta.sqlite` so read-only `vci plan` incurs zero
    /// SQLite write transactions or fsyncs.
    pub fn remember_passing(&self, tree16: &str, items: &[(String, String)]) {
        if items.is_empty() || tree16.len() > u16::MAX as usize || !self.has_store_file() {
            return;
        }
        let Some(path) = self.memo_cache_path() else {
            return;
        };
        let Some(dir) = path.parent() else {
            return;
        };
        let now = now_ms();
        let cutoff = now.saturating_sub(MEMO_TTL_MS);
        let refresh_before = now.saturating_sub(MEMO_REFRESH_MS);

        let (mut entries, had_valid_file) = match std::fs::read(&path) {
            Ok(data) => match parse_memo_cache(&data) {
                Some(e) => (e, true),
                None => (BTreeMap::new(), false),
            },
            Err(_) => (BTreeMap::new(), false),
        };
        // A week of trees is plenty: a base older than that is rare.
        let before_len = entries.len();
        entries.retain(|_, (_, at)| *at >= cutoff);
        let mut changed = entries.len() != before_len;

        // An entry that already says this is left alone; its timestamp is
        // refreshed once it is a day old, well inside the week it is kept for.
        for (tk, key) in items {
            if tk.len() > u16::MAX as usize || key.len() > u32::MAX as usize {
                continue;
            }
            let k = (tree16.to_owned(), tk.clone());
            match entries.get(&k) {
                Some((old_key, old_at)) if old_key == key && *old_at >= refresh_before => {}
                _ => {
                    entries.insert(k, (key.clone(), now));
                    changed = true;
                }
            }
        }
        if !changed && (had_valid_file || entries.is_empty()) {
            return;
        }
        if entries.len() > MAX_MEMO_ENTRIES {
            let mut by_age: Vec<((String, String), (String, i64))> = entries.into_iter().collect();
            by_age.sort_by_key(|a| std::cmp::Reverse(a.1.1));
            by_age.truncate(MAX_MEMO_ENTRIES);
            entries = by_age.into_iter().collect();
        }
        let est_bytes: usize = 20
            + entries
                .iter()
                .map(|((t, tk), (k, _))| 16 + t.len() + tk.len() + k.len())
                .sum::<usize>();
        let mut buf = Vec::with_capacity(est_bytes);
        buf.extend_from_slice(MEMO_MAGIC);
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for ((t, tk), (k, at)) in &entries {
            buf.extend_from_slice(&(t.len() as u16).to_le_bytes());
            buf.extend_from_slice(t.as_bytes());
            buf.extend_from_slice(&(tk.len() as u16).to_le_bytes());
            buf.extend_from_slice(tk.as_bytes());
            buf.extend_from_slice(&(k.len() as u32).to_le_bytes());
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(&at.to_le_bytes());
        }
        let hash = fnv1a_64(&buf);
        buf.extend_from_slice(&hash.to_le_bytes());
        let seq = MEMO_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(".vci-memo.tmp.{}.{seq}", std::process::id()));
        if std::fs::write(&tmp, &buf).is_err() || std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Whether `name` was flagged in this store (see [`AttestStore::set_flag`]).
    /// Strictly read-only: missing store or missing `vci_flags` table returns
    /// `false` with zero DDL, zero write locks, and zero fsyncs.
    pub fn flag(&self, name: &str) -> bool {
        let Ok(Some((_, db))) = self.db_ro() else {
            return false;
        };
        db.query_row(
            "SELECT 1 FROM vci_flags WHERE name = ?1",
            [name],
            |_| Ok(()),
        )
        .is_ok()
    }

    /// Remember `name` in this store (2.7.22): a fact about this checkout's
    /// plans that a later plan reads before it has read any attestation (a
    /// CI cache carries the store), such as that a plan needed the
    /// application booted.
    pub fn set_flag(&self, name: &str) {
        if self.flag(name) {
            return;
        }
        let Ok(Some((_, db))) = self.db_rw() else {
            return;
        };
        if Self::flag_schema(&db).is_err() {
            return;
        }
        let _ = db.execute("INSERT OR IGNORE INTO vci_flags (name) VALUES (?1)", [name]);
    }

    fn flag_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        db.execute_batch("CREATE TABLE IF NOT EXISTS vci_flags (name TEXT PRIMARY KEY);")
    }

    /// Record `vci_complete` and/or `vci_cover` in a single SQLite connection
    /// and transaction (avoids multiple opens/commits at the end of a fetch).
    fn record_post_materialize_meta(&self, complete: Option<&str>, covered: Option<&str>) {
        self.record_post_materialize_meta_opts(complete, covered, true);
    }

    fn sqlite_structural_state(db: &rusqlite::Connection) -> Option<(i64, i64, i64)> {
        let schema_ver: i64 = db
            .pragma_query_value(None, "schema_version", |r| r.get(0))
            .ok()?;
        let page_count: i64 = db
            .pragma_query_value(None, "page_count", |r| r.get(0))
            .ok()?;
        let freelist_count: i64 = db
            .pragma_query_value(None, "freelist_count", |r| r.get(0))
            .ok()?;
        Some((schema_ver, page_count, freelist_count))
    }

    /// Checkpoint and truncate `-wal` after a rebuildable cache-marker
    /// transaction (`sync_state.last_materialized`, `vci_complete`, `vci_cover`)
    /// committed under `synchronous = OFF; wal_autocheckpoint = 0`.
    ///
    /// When `-wal` was empty before the transaction AND the transaction made no
    /// structural changes (`schema_version`, `page_count`, and `freelist_count`
    /// all unchanged — i.e. pure in-place leaf-page updates to rebuildable cache
    /// tables with zero authoritative data in `-wal`), run `wal_checkpoint(TRUNCATE)`
    /// before restoring `synchronous = NORMAL` so `-wal` returns to `0 B` without
    /// paying 3 extra durable fsyncs (`-wal`, `.git`, `.sqlite`). Whenever prior
    /// WAL frames existed or structural state changed (DDL or multi-page frees),
    /// fall back to full [`AttestStore::checkpoint_wal_durable`].
    fn checkpoint_rebuildable_markers(
        path: &Utf8Path,
        db: &rusqlite::Connection,
        restore_sync: bool,
        had_prior_wal: bool,
        structural_unchanged: bool,
    ) {
        if !had_prior_wal && structural_unchanged {
            let _ = db.busy_timeout(Duration::from_millis(100));
            let _ = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            });
            if restore_sync {
                let _ = db.pragma_update(None, "synchronous", "NORMAL");
            }
        } else {
            Self::checkpoint_wal_durable(path, db, restore_sync);
        }
    }

    fn record_post_materialize_meta_opts(
        &self,
        complete: Option<&str>,
        covered: Option<&str>,
        checkpoint_after: bool,
    ) {
        if complete.is_none() && covered.is_none() {
            return;
        }
        let Ok(Some((path, mut db))) = self.db_rw() else {
            return;
        };
        let restore_sync = store_sync_mode() == "NORMAL";
        if restore_sync {
            let _ = db.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA synchronous = OFF;");
        }
        if !checkpoint_after {
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
        }
        let wal_path = format!("{path}-wal");
        let mut had_prior_wal = true;
        let mut structural_unchanged = false;
        if let Ok(tx) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            had_prior_wal = std::fs::metadata(&wal_path).is_ok_and(|m| m.len() > 0);
            let pre_state = (!had_prior_wal && checkpoint_after)
                .then(|| Self::sqlite_structural_state(&tx))
                .flatten();
            if Self::record_post_materialize_meta_in_tx(&tx, complete, covered).is_ok() {
                let post_state = pre_state
                    .is_some()
                    .then(|| Self::sqlite_structural_state(&tx))
                    .flatten();
                structural_unchanged = pre_state.is_some() && pre_state == post_state;
                let _ = tx.commit();
            }
        }
        if checkpoint_after {
            Self::checkpoint_rebuildable_markers(
                &path,
                &db,
                restore_sync,
                had_prior_wal,
                structural_unchanged,
            );
            let _ = db.pragma_update(None, "wal_autocheckpoint", 1000);
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
        } else if restore_sync {
            let _ = db.pragma_update(None, "synchronous", "NORMAL");
        }
        Self::stash_rw(path, db);
    }

    fn record_post_materialize_meta_in_tx(
        tx: &rusqlite::Connection,
        complete: Option<&str>,
        covered: Option<&str>,
    ) -> rusqlite::Result<()> {
        if let Some(c) = complete {
            Self::mark_complete_in_tx(tx, c)?;
        }
        if let Some(c) = covered {
            Self::cover_schema(tx)?;
            tx.execute("DELETE FROM vci_cover", [])?;
            tx.execute("DELETE FROM vci_cover_gone", [])?;
            tx.execute("INSERT INTO vci_cover (local) VALUES (?1)", [c])?;
        }
        Ok(())
    }

    /// Record that the store covers `commit` (see
    /// [`AttestStore::covered_commit`]).
    fn set_covered_commit(&self, commit: &str) {
        self.record_post_materialize_meta_opts(None, Some(commit), true);
    }

    fn set_covered_commit_opts(&self, commit: &str, checkpoint: bool) {
        self.record_post_materialize_meta_opts(None, Some(commit), checkpoint);
    }

    fn blob_ref_cache_path(&self, kind: &str) -> Option<Utf8PathBuf> {
        if kind.is_empty()
            || !kind
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        let dir = self.store_dir().ok()?;
        Some(dir.join(format!("vci-blob-ref-{kind}.v1")))
    }

    /// Load the rebuildable per-kind content-addressed blob cache from
    /// `<store_dir>/vci-blob-ref-<kind>.v1`. Kept outside `git-meta.sqlite`
    /// so read-only commands (such as `vci prune --dry-run`) never mutate or
    /// fsync the authoritative SQLite store.
    pub(crate) fn blob_ref_map(&self, kind: &str) -> HashMap<String, String> {
        let Some(path) = self.blob_ref_cache_path(kind) else {
            return HashMap::new();
        };
        let Ok(data) = std::fs::read(&path) else {
            return HashMap::new();
        };
        parse_blob_ref_cache(&data)
    }

    /// What blobs name, remembered by blob id (2.7.19): `kind` "manifest"
    /// maps an attestation's blob to its input manifest's root, "base" a
    /// manifest's blob to its base manifest's root ("" for none). A blob
    /// never changes, so neither does what it names; a plan read 2,000
    /// envelopes and 2,000 manifests only for these (6 s on vex's runners).
    fn blob_refs(&self, kind: &str, oids: &BTreeSet<String>) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if oids.is_empty() {
            return out;
        }
        let cached = self.blob_ref_map(kind);
        for oid in oids {
            if let Some(r) = cached.get(oid) {
                out.insert(oid.clone(), r.clone());
            }
        }
        out
    }

    pub(crate) fn put_blob_refs(&self, kind: &str, refs: &BTreeMap<String, String>) {
        if refs.is_empty() {
            return;
        }
        let merged = self.blob_ref_map(kind);
        self.put_blob_refs_with_base(kind, merged, refs);
    }

    pub(crate) fn put_blob_refs_with_base(
        &self,
        kind: &str,
        mut merged: HashMap<String, String>,
        refs: &BTreeMap<String, String>,
    ) {
        if refs.is_empty() {
            return;
        }
        let Some(path) = self.blob_ref_cache_path(kind) else {
            return;
        };
        let Some(dir) = path.parent() else {
            return;
        };
        let mut changed = false;
        for (o, r) in refs {
            if merged.get(o) != Some(r) {
                changed = true;
                break;
            }
        }
        if !changed {
            return;
        }
        if merged.len() + refs.len() > MAX_BLOB_REF_ENTRIES {
            let keep_old = MAX_BLOB_REF_ENTRIES.saturating_sub(refs.len());
            let mut bounded =
                HashMap::with_capacity(refs.len().min(MAX_BLOB_REF_ENTRIES) + keep_old);
            for (o, r) in merged.into_iter().take(keep_old) {
                bounded.insert(o, r);
            }
            merged = bounded;
        }
        for (o, r) in refs {
            if merged.len() >= MAX_BLOB_REF_ENTRIES && !merged.contains_key(o) {
                break;
            }
            if o.len() <= u16::MAX as usize && r.len() <= u32::MAX as usize {
                merged.insert(o.clone(), r.clone());
            }
        }
        let est_bytes: usize = 20
            + merged
                .iter()
                .map(|(o, r)| 6 + o.len() + r.len())
                .sum::<usize>();
        let mut buf = Vec::with_capacity(est_bytes);
        buf.extend_from_slice(BLOB_REF_MAGIC);
        buf.extend_from_slice(&(merged.len() as u32).to_le_bytes());
        for (o, r) in &merged {
            buf.extend_from_slice(&(o.len() as u16).to_le_bytes());
            buf.extend_from_slice(o.as_bytes());
            buf.extend_from_slice(&(r.len() as u32).to_le_bytes());
            buf.extend_from_slice(r.as_bytes());
        }
        let hash = fnv1a_64(&buf);
        buf.extend_from_slice(&hash.to_le_bytes());
        let seq = BLOB_REF_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = dir.join(format!(
            ".vci-blob-ref-{kind}.tmp.{}.{seq}",
            std::process::id()
        ));
        if std::fs::write(&tmp, &buf).is_err() || std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// 2.7.20: a deleted row or deletion record is noted in `vci_cover_gone`
    /// rather than clearing the cover outright: git-meta's removal deletes
    /// the row and writes its deletion record in one savepoint, so a store
    /// that supersedes attestations (every vex master run) still covers its
    /// commit, and each pull request job restoring that store spent 25 s
    /// checking it again. The cover holds while every noted key still has a
    /// row or a deletion record (see [`AttestStore::covered_commit`]).
    fn cover_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        let state: i64 = db.query_row(
            "SELECT COALESCE(SUM(CASE WHEN name IN ('vci_cover_rows', 'vci_cover_tombstones') THEN 100 ELSE 1 END), 0)
             FROM sqlite_master
             WHERE name IN (
               'vci_cover', 'vci_cover_gone', 'vci_cover_gone_rows',
               'vci_cover_gone_records', 'vci_cover_other_records',
               'vci_cover_gone_key', 'vci_tombstones_ts',
               'vci_cover_rows', 'vci_cover_tombstones'
             )",
            [],
            |r| r.get(0),
        )?;
        if state == 7 {
            return Ok(());
        }
        if state >= 100 {
            db.execute_batch(
                "DROP TRIGGER IF EXISTS vci_cover_rows;
                 DROP TRIGGER IF EXISTS vci_cover_tombstones;",
            )?;
        }
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vci_cover (local TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS vci_cover_gone (
               target_type TEXT NOT NULL, target_value TEXT NOT NULL, key TEXT NOT NULL);
             CREATE TRIGGER IF NOT EXISTS vci_cover_gone_rows AFTER DELETE ON metadata
               BEGIN INSERT INTO vci_cover_gone VALUES (OLD.target_type, OLD.target_value, OLD.key); END;
             CREATE TRIGGER IF NOT EXISTS vci_cover_gone_records AFTER DELETE ON tombstones
               WHEN OLD.tombstone_type = 'metadata'
               BEGIN INSERT INTO vci_cover_gone VALUES (OLD.target_type, OLD.target_value, OLD.key); END;
             CREATE TRIGGER IF NOT EXISTS vci_cover_other_records AFTER DELETE ON tombstones
               WHEN OLD.tombstone_type != 'metadata'
               BEGIN DELETE FROM vci_cover; END;",
        )?;
        // 2.10: a dropped deletion record is forgotten here by its key, one
        // statement per record; without an index each one scanned the rows
        // the same merge's deletions had just noted. The first fetch of a
        // CI cache saved before `vci prune` rewrote vex's history deleted
        // 23,300 values and dropped 103,700 records: 190 s of a 224 s
        // fetch (37 s with the index). Last, so a store that cannot take it
        // still has the triggers.
        db.execute_batch(
            "CREATE INDEX IF NOT EXISTS vci_cover_gone_key
               ON vci_cover_gone (target_type, target_value, key);
             CREATE INDEX IF NOT EXISTS vci_tombstones_ts
               ON tombstones (tombstone_type, timestamp);",
        )
    }

    /// git-meta's `apply_tombstone` for each of `items` (key, email,
    /// timestamp), in order, in one transaction on this store's own
    /// connection (2.7.9: called once per record, each its own commit, a vex
    /// plan's merge applied 8,500 in 8.4 s). The same statements as
    /// git-meta's. `false` when the store could not be opened directly (the
    /// caller then applies them through git-meta).
    fn apply_tombstones_in_tx(
        tx: &rusqlite::Transaction<'_>,
        path: &Utf8Path,
        items: &[(&Key, &str, i64)],
        metadata_disjoint: bool,
        tombstones_empty: bool,
    ) -> Result<(), GitError> {
        let e = |err| sql_err(path, err);
        let has_metadata = if metadata_disjoint {
            false
        } else {
            tx.query_row("SELECT EXISTS (SELECT 1 FROM metadata)", [], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(e)?
        };
        let has_set_members: bool = if tombstones_empty {
            false
        } else {
            tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM tombstones WHERE tombstone_type = 'set_member')",
                [],
                |r| r.get::<_, bool>(0),
            )
            .map_err(e)?
        };
        let can_bulk_delete_metadata = if has_metadata && !has_set_members && items.len() >= 16 {
            let has_lists: bool = tx
                .query_row("SELECT EXISTS (SELECT 1 FROM list_values)", [], |r| {
                    r.get::<_, bool>(0)
                })
                .map_err(e)?;
            let has_sets: bool = if has_lists {
                true
            } else {
                tx.query_row("SELECT EXISTS (SELECT 1 FROM set_values)", [], |r| {
                    r.get::<_, bool>(0)
                })
                .map_err(e)?
            };
            !has_lists && !has_sets
        } else {
            false
        };
        let timed = vci_core::metrics::on();
        // Fast path for batches with no list_values/set_values/set_member
        // side-table rows: bulk DELETE from metadata (when non-empty) plus
        // multi-row INSERTs cut SQLite VM setup overhead across hundreds or
        // thousands of tombstones.
        if (!has_metadata || can_bulk_delete_metadata) && !has_set_members && items.len() >= 16 {
            const CHUNK: usize = 128;
            let build_del_sql = |n: usize| -> String {
                let mut sql = String::from(
                    "DELETE FROM metadata WHERE (target_type, target_value, key) IN (VALUES ",
                );
                for i in 0..n {
                    if i > 0 {
                        sql.push(',');
                    }
                    let b = i * 3;
                    use std::fmt::Write as _;
                    let _ = write!(sql, "(?{},?{},?{})", b + 1, b + 2, b + 3);
                }
                sql.push(')');
                sql
            };
            let build_tomb_sql = |n: usize| -> String {
                let mut sql = String::from(
                    "INSERT INTO tombstones (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email) VALUES ",
                );
                for i in 0..n {
                    if i > 0 {
                        sql.push(',');
                    }
                    let b = i * 5;
                    use std::fmt::Write as _;
                    let _ = write!(
                        sql,
                        "('metadata',?{},?{},?{},'','',?{},?{})",
                        b + 1,
                        b + 2,
                        b + 3,
                        b + 4,
                        b + 5
                    );
                }
                sql.push_str(
                    " ON CONFLICT(tombstone_type, target_type, target_value, key, entry_id) DO UPDATE \
                     SET timestamp = excluded.timestamp, email = excluded.email",
                );
                sql
            };
            let build_log_sql = |n: usize| -> String {
                let mut sql = String::from(
                    "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) VALUES ",
                );
                for i in 0..n {
                    if i > 0 {
                        sql.push(',');
                    }
                    let b = i * 5;
                    use std::fmt::Write as _;
                    let _ = write!(
                        sql,
                        "(?{},?{},?{},'','','rm',?{},?{})",
                        b + 1,
                        b + 2,
                        b + 3,
                        b + 4,
                        b + 5
                    );
                }
                sql
            };
            let mut full_del = None;
            let mut full_tomb = None;
            let mut full_log = None;
            let mut params_del: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(CHUNK * 3);
            let mut params_tomb: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(CHUNK * 5);
            let mut params_log: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(CHUNK * 5);
            let mut del_secs = 0f64;
            let mut put_secs = 0f64;
            let mut log_secs = 0f64;
            for chunk in items.chunks(CHUNK) {
                params_del.clear();
                params_tomb.clear();
                params_log.clear();
                for (k, email, ts) in chunk {
                    let ty: &&str = match k.target_type.as_str() {
                        "project" => &"project",
                        "path" => &"path",
                        "commit" => &"commit",
                        "branch" => &"branch",
                        "change-id" => &"change-id",
                        _ => &"project",
                    };
                    if has_metadata {
                        params_del.push(ty);
                        params_del.push(&k.target_value);
                        params_del.push(&k.key);
                    }
                    params_tomb.push(ty);
                    params_tomb.push(&k.target_value);
                    params_tomb.push(&k.key);
                    params_tomb.push(ts);
                    params_tomb.push(email);

                    params_log.push(ty);
                    params_log.push(&k.target_value);
                    params_log.push(&k.key);
                    params_log.push(email);
                    params_log.push(ts);
                }
                if chunk.len() == CHUNK {
                    if has_metadata {
                        if full_del.is_none() {
                            full_del = Some(tx.prepare(&build_del_sql(CHUNK)).map_err(e)?);
                        }
                        let t = timed.then(std::time::Instant::now);
                        full_del
                            .as_mut()
                            .unwrap()
                            .execute(params_del.as_slice())
                            .map_err(e)?;
                        if let Some(t) = t {
                            del_secs += t.elapsed().as_secs_f64();
                        }
                    }
                    if full_tomb.is_none() {
                        full_tomb = Some(tx.prepare(&build_tomb_sql(CHUNK)).map_err(e)?);
                        full_log = Some(tx.prepare(&build_log_sql(CHUNK)).map_err(e)?);
                    }
                    let t = timed.then(std::time::Instant::now);
                    full_tomb
                        .as_mut()
                        .unwrap()
                        .execute(params_tomb.as_slice())
                        .map_err(e)?;
                    if let Some(t) = t {
                        put_secs += t.elapsed().as_secs_f64();
                    }
                    let t = timed.then(std::time::Instant::now);
                    full_log
                        .as_mut()
                        .unwrap()
                        .execute(params_log.as_slice())
                        .map_err(e)?;
                    if let Some(t) = t {
                        log_secs += t.elapsed().as_secs_f64();
                    }
                } else {
                    if has_metadata {
                        let t = timed.then(std::time::Instant::now);
                        tx.prepare(&build_del_sql(chunk.len()))
                            .map_err(e)?
                            .execute(params_del.as_slice())
                            .map_err(e)?;
                        if let Some(t) = t {
                            del_secs += t.elapsed().as_secs_f64();
                        }
                    }
                    let t = timed.then(std::time::Instant::now);
                    tx.prepare(&build_tomb_sql(chunk.len()))
                        .map_err(e)?
                        .execute(params_tomb.as_slice())
                        .map_err(e)?;
                    if let Some(t) = t {
                        put_secs += t.elapsed().as_secs_f64();
                    }
                    let t = timed.then(std::time::Instant::now);
                    tx.prepare(&build_log_sql(chunk.len()))
                        .map_err(e)?
                        .execute(params_log.as_slice())
                        .map_err(e)?;
                    if let Some(t) = t {
                        log_secs += t.elapsed().as_secs_f64();
                    }
                }
            }
            if timed {
                vci_core::timing_line!(
                    "apply records: find 0.00s, delete rows {:.2}s, delete members 0.00s, put {:.2}s, log {:.2}s",
                    del_secs,
                    put_secs,
                    log_secs
                );
            }
            return Ok(());
        }
        let mut find = if has_metadata {
            Some(
                tx.prepare_cached(
                    "SELECT rowid FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key = ?3",
                )
                .map_err(e)?,
            )
        } else {
            None
        };
        let mut del_list = if has_metadata {
            Some(
                tx.prepare_cached("DELETE FROM list_values WHERE metadata_id = ?1")
                    .map_err(e)?,
            )
        } else {
            None
        };
        let mut del_set = if has_metadata {
            Some(
                tx.prepare_cached("DELETE FROM set_values WHERE metadata_id = ?1")
                    .map_err(e)?,
            )
        } else {
            None
        };
        let mut del_row = if has_metadata {
            Some(
                tx.prepare_cached("DELETE FROM metadata WHERE rowid = ?1")
                    .map_err(e)?,
            )
        } else {
            None
        };
        let mut del_members = if has_set_members {
            Some(
                tx.prepare_cached(
                    "DELETE FROM tombstones WHERE tombstone_type = 'set_member' AND target_type = ?1 AND target_value = ?2 AND key = ?3",
                )
                .map_err(e)?,
            )
        } else {
            None
        };
        let mut put = tx
            .prepare_cached(
                "INSERT INTO tombstones (tombstone_type, target_type, target_value, key, entry_id, value, timestamp, email)
                 VALUES ('metadata', ?1, ?2, ?3, '', '', ?4, ?5)
                 ON CONFLICT(tombstone_type, target_type, target_value, key, entry_id) DO UPDATE
                 SET timestamp = excluded.timestamp, email = excluded.email",
            )
            .map_err(e)?;
        let mut log = tx
            .prepare_cached(
                "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp)
                 VALUES (?1, ?2, ?3, '', '', 'rm', ?4, ?5)",
            )
            .map_err(e)?;
        let mut spent = [0f64; 5];
        for (k, email, ts) in items {
            let ty = k.target_type.as_str();
            let value = k.target_value.as_str();
            if let Some(find_stmt) = find.as_mut() {
                let t = timed.then(std::time::Instant::now);
                let id: Option<i64> = find_stmt
                    .query_row(rusqlite::params![ty, value, k.key], |r| r.get(0))
                    .map(Some)
                    .or_else(|err| match err {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        other => Err(other),
                    })
                    .map_err(e)?;
                if let Some(t) = t {
                    spent[0] += t.elapsed().as_secs_f64();
                }
                let t = timed.then(std::time::Instant::now);
                if let Some(id) = id {
                    if let Some(s) = del_list.as_mut() {
                        s.execute([id]).map_err(e)?;
                    }
                    if let Some(s) = del_set.as_mut() {
                        s.execute([id]).map_err(e)?;
                    }
                    if let Some(s) = del_row.as_mut() {
                        s.execute([id]).map_err(e)?;
                    }
                }
                if let Some(t) = t {
                    spent[1] += t.elapsed().as_secs_f64();
                }
            }
            if let Some(del_m) = del_members.as_mut() {
                let t = timed.then(std::time::Instant::now);
                del_m
                    .execute(rusqlite::params![ty, value, k.key])
                    .map_err(e)?;
                if let Some(t) = t {
                    spent[2] += t.elapsed().as_secs_f64();
                }
            }
            let t = timed.then(std::time::Instant::now);
            put.execute(rusqlite::params![ty, value, k.key, ts, email])
                .map_err(e)?;
            if let Some(t) = t {
                spent[3] += t.elapsed().as_secs_f64();
            }
            let t = timed.then(std::time::Instant::now);
            log.execute(rusqlite::params![ty, value, k.key, email, ts])
                .map_err(e)?;
            if let Some(t) = t {
                spent[4] += t.elapsed().as_secs_f64();
            }
        }
        if timed {
            vci_core::timing_line!(
                "apply records: find {:.2}s, delete rows {:.2}s, delete members {:.2}s, put {:.2}s, log {:.2}s",
                spent[0],
                spent[1],
                spent[2],
                spent[3],
                spent[4]
            );
        }
        Ok(())
    }

    fn apply_tombstones_batch(&self, items: &[(&Key, &str, i64)]) -> Result<bool, GitError> {
        let Some((path, mut db)) = self.db_rw()? else {
            return Ok(false);
        };
        let e = |err| sql_err(&path, err);
        let tx = db.transaction().map_err(e)?;
        Self::apply_tombstones_in_tx(&tx, &path, items, false, false)?;
        let t = std::time::Instant::now();
        tx.commit().map_err(e)?;
        if vci_core::metrics::on() {
            vci_core::timing_line!("apply records: commit {:.2}s", t.elapsed().as_secs_f64());
        }
        Ok(true)
    }

    /// Stamps the store's log entry of each key just written (its latest)
    /// with the time now, after the write was committed.
    ///
    /// git-meta stamps a write with the time it was asked for, before the
    /// write waits for the store's lock, and its incremental serialization
    /// takes the rows stamped after the last materialization marker. A
    /// serialization running alongside (`vci push` or `git meta push` in
    /// another thread or process) takes its own time first, reads the
    /// modified rows (not this one, not committed yet), serializes them, and
    /// sets the marker to its time, which is later than this row's stamp:
    /// the row is never "modified since" a marker again, and never
    /// published (`serialize_checked` even finds nothing to serialize). This
    /// stamp is taken once the write is committed, so a serialization whose
    /// read missed the row took its time before the commit, and the row
    /// stays newer than its marker; one whose read had the row serialized
    /// it. (A stamp that is already newer is left alone.)
    fn stamp_written<'k>(
        &self,
        written: impl IntoIterator<Item = (&'k Target, &'k str)>,
    ) -> Result<(), GitError> {
        let mut written = written.into_iter().peekable();
        if written.peek().is_none() {
            return Ok(());
        }
        let written: Vec<(&Target, &str)> = written.collect();
        // The batch's connection when there is one (2.7.15); while its
        // transaction is open, once it has committed (2.8).
        let shared = BATCH.with(|b| {
            let mut b = b.borrow_mut();
            match b.as_mut() {
                Some(c) if c.root == self.repo.root() && c.open => {
                    c.stamps.extend(written.iter().map(|(t, k)| BatchStamp {
                        target: (*t).clone(),
                        key: (*k).to_owned(),
                        log_rowid: None,
                        log_ts: None,
                    }));
                    Some(Ok(()))
                }
                Some(c) if c.root == self.repo.root() => {
                    c.db.as_mut()
                        .map(|(path, db)| Self::stamp_on(path, db, &written))
                }
                _ => None,
            }
        });
        if let Some(r) = shared {
            return r;
        }
        let Some((path, mut db)) = self.db_rw()? else {
            return Err(GitError::Store(
                "the git-meta store is gone right after a write".to_owned(),
            ));
        };
        Self::stamp_on(&path, &mut db, &written)
    }

    /// Deduplicate a batch's stamps to the latest write per `(target, key)`,
    /// preserving the semantics of `ORDER BY timestamp DESC, rowid DESC LIMIT 1`.
    fn dedup_batch_stamps<'s>(stamps: &'s [BatchStamp]) -> Vec<DedupStamp<'s>> {
        if stamps.is_empty() {
            return Vec::new();
        }
        let mut dedup: HashMap<(&'s str, &'s str, &'s str), usize> =
            HashMap::with_capacity(stamps.len());
        for (i, s) in stamps.iter().enumerate() {
            let k = (
                s.target.target_type().as_str(),
                s.target.value().unwrap_or(""),
                s.key.as_str(),
            );
            dedup.insert(k, i);
        }
        dedup
            .into_iter()
            .map(|((ty, val, key), i)| DedupStamp {
                ty,
                val,
                key,
                log_rowid: stamps[i].log_rowid,
                log_ts: stamps[i].log_ts,
            })
            .collect()
    }

    fn apply_batch_stamps(
        path: &Utf8Path,
        db: &rusqlite::Connection,
        dedup: &[DedupStamp<'_>],
        now: i64,
    ) -> Result<(), GitError> {
        let mut rowids: Vec<i64> = Vec::with_capacity(dedup.len());
        let mut by_key: Option<rusqlite::CachedStatement<'_>> = None;
        for s in dedup {
            if let Some(id) = s.log_rowid {
                if s.log_ts.is_none_or(|t| t < now) {
                    rowids.push(id);
                }
            } else {
                let stmt = match by_key.as_mut() {
                    Some(s) => s,
                    None => by_key.insert(
                        db.prepare_cached(
                            "UPDATE metadata_log SET timestamp = ?1
                             WHERE rowid = (
                                 SELECT rowid FROM metadata_log
                                 WHERE target_type = ?2 AND target_value = ?3 AND key = ?4
                                 ORDER BY timestamp DESC, rowid DESC LIMIT 1
                             ) AND timestamp < ?1",
                        )
                        .map_err(|e| sql_err(path, e))?,
                    ),
                };
                stmt.execute(rusqlite::params![now, s.ty, s.val, s.key])
                    .map_err(|e| sql_err(path, e))?;
            }
        }
        if rowids.is_empty() {
            return Ok(());
        }
        rowids.sort_unstable();
        rowids.dedup();
        // Collapse contiguous rowid runs (the common case for batch inserts/
        // removals) into cached `BETWEEN` / `=` statements so SQLite executes
        // a single B-tree range scan per run with zero dynamic SQL parsing.
        let mut single: Option<rusqlite::CachedStatement<'_>> = None;
        let mut range: Option<rusqlite::CachedStatement<'_>> = None;
        let mut i = 0;
        while i < rowids.len() {
            let lo = rowids[i];
            let mut hi = lo;
            while i + 1 < rowids.len() && rowids[i + 1] == hi + 1 {
                i += 1;
                hi = rowids[i];
            }
            if lo == hi {
                let stmt = match single.as_mut() {
                    Some(s) => s,
                    None => single.insert(
                        db.prepare_cached(
                            "UPDATE metadata_log SET timestamp = ?1 WHERE rowid = ?2 AND timestamp < ?1",
                        )
                        .map_err(|e| sql_err(path, e))?,
                    ),
                };
                stmt.execute(rusqlite::params![now, lo])
                    .map_err(|e| sql_err(path, e))?;
            } else {
                let stmt = match range.as_mut() {
                    Some(s) => s,
                    None => range.insert(
                        db.prepare_cached(
                            "UPDATE metadata_log SET timestamp = ?1 WHERE rowid BETWEEN ?2 AND ?3 AND timestamp < ?1",
                        )
                        .map_err(|e| sql_err(path, e))?,
                    ),
                };
                stmt.execute(rusqlite::params![now, lo, hi])
                    .map_err(|e| sql_err(path, e))?;
            }
            i += 1;
        }
        Ok(())
    }

    /// Stamp a batch's `metadata_log` rows inside the still-open batch write
    /// transaction before `COMMIT`, protected by a savepoint so a refused
    /// stamp rolls back only the timestamp updates while allowing the batch's
    /// writes to commit.
    fn stamp_batch_in_tx(
        path: &Utf8Path,
        db: &rusqlite::Connection,
        dedup: &[DedupStamp<'_>],
        now: i64,
    ) -> Result<(), GitError> {
        let needs_update = dedup
            .iter()
            .any(|s| s.log_rowid.is_none() || s.log_ts.is_none_or(|t| t < now));
        if !needs_update {
            return Ok(());
        }
        db.execute_batch("SAVEPOINT vci_stamp")
            .map_err(|e| sql_err(path, e))?;
        let res = Self::apply_batch_stamps(path, db, dedup, now);
        match res {
            Ok(()) => db
                .execute_batch("RELEASE vci_stamp")
                .map_err(|e| sql_err(path, e)),
            Err(e) => {
                let _ = db.execute_batch("ROLLBACK TO vci_stamp; RELEASE vci_stamp");
                Err(e)
            }
        }
    }

    fn stamp_on(
        path: &Utf8Path,
        db: &mut rusqlite::Connection,
        written: &[(&Target, &str)],
    ) -> Result<(), GitError> {
        if written.is_empty() {
            return Ok(());
        }
        let now = now_ms();
        let tx = db.transaction().map_err(|e| sql_err(path, e))?;
        {
            let mut stmt = tx
                .prepare(
                    "UPDATE metadata_log SET timestamp = ?1
                     WHERE rowid = (
                         SELECT rowid FROM metadata_log
                         WHERE target_type = ?2 AND target_value = ?3 AND key = ?4
                         ORDER BY timestamp DESC, rowid DESC LIMIT 1
                     ) AND timestamp < ?1",
                )
                .map_err(|e| sql_err(path, e))?;
            for (target, key) in written {
                stmt.execute(rusqlite::params![
                    now,
                    target.target_type().as_str(),
                    target.value().unwrap_or(""),
                    key
                ])
                .map_err(|e| sql_err(path, e))?;
            }
        }
        tx.commit().map_err(|e| sql_err(path, e))
    }

    /// The store's value rows (promised ones included, side-remote imports
    /// excluded, as git-meta's serialization reads them): key -> (time of the
    /// last write, promised).
    fn store_rows(&self) -> Result<BTreeMap<Key, (i64, bool)>, GitError> {
        let Some((path, db)) = self.db_rw()? else {
            return Ok(BTreeMap::new());
        };
        let mut stmt = db
            .prepare(
                "SELECT target_type, target_value, key, last_timestamp, is_promised
                 FROM metadata WHERE source_ref IS NULL",
            )
            .map_err(|e| sql_err(&path, e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            })
            .map_err(|e| sql_err(&path, e))?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (ty, value, key, ts, promised) = r.map_err(|e| sql_err(&path, e))?;
            if let Ok(target_type) = TargetType::from_str(&ty) {
                out.insert(
                    Key {
                        target_type,
                        target_value: value,
                        key,
                    },
                    (ts, promised),
                );
            }
        }
        Ok(out)
    }

    /// The keys of the store's promised rows.
    fn promised_keys(&self) -> Result<BTreeSet<Key>, GitError> {
        let Some((path, db)) = self.db_ro()? else {
            return Ok(BTreeSet::new());
        };
        let mut stmt = db
            .prepare_cached(
                "SELECT target_type, target_value, key FROM metadata
                 WHERE source_ref IS NULL AND is_promised = 1",
            )
            .map_err(|e| sql_err(&path, e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| sql_err(&path, e))?;
        let mut out = BTreeSet::new();
        for r in rows {
            let (ty, value, key) = r.map_err(|e| sql_err(&path, e))?;
            if let Ok(target_type) = TargetType::from_str(&ty) {
                out.insert(Key {
                    target_type,
                    target_value: value,
                    key,
                });
            }
        }
        Ok(out)
    }

    /// Whether the store has no value row at all (or cannot say: `false`).
    fn store_has_no_rows(&self) -> bool {
        let Ok(Some((_, db))) = self.db_ro() else {
            return false;
        };
        db.query_row("SELECT NOT EXISTS (SELECT 1 FROM metadata)", [], |r| {
            r.get::<_, bool>(0)
        })
        .unwrap_or(false)
    }

    /// Lazily open a `git_meta_lib::Session` on demand so hot fetch/push paths
    /// that read via `db_ro()` and write via coalesced `db_rw()` transactions
    /// pay zero `Session::open` / migration / duplicate-connection overhead.
    fn ensure_session<'s>(&self, slot: &'s mut Option<Session>) -> Result<&'s Session, GitError> {
        if slot.is_none() {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.session_open");
            *slot = Some(self.session()?);
        }
        Ok(slot.as_ref().expect("initialized above"))
    }

    fn ro_last_materialized(
        db: &rusqlite::Connection,
        path: &Utf8Path,
    ) -> Result<Option<i64>, GitError> {
        use rusqlite::OptionalExtension as _;
        db.prepare_cached("SELECT last_materialized FROM sync_state WHERE id = 1")
            .and_then(|mut st| st.query_row([], |r| r.get::<_, Option<i64>>(0)).optional())
            .map(|r| r.flatten())
            .map_err(|e| sql_err(path, e))
    }

    fn ro_has_filter_rules(db: &rusqlite::Connection, path: &Utf8Path) -> Result<bool, GitError> {
        db.prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM metadata \
             WHERE target_type = 'project' AND target_value = '' \
               AND key IN ('local:meta:filter', 'meta:filter') \
               AND value_type = 'set')",
        )
        .and_then(|mut st| st.query_row([], |r| r.get::<_, bool>(0)))
        .map_err(|e| sql_err(path, e))
    }

    fn ro_has_prune_rules(db: &rusqlite::Connection, path: &Utf8Path) -> Result<bool, GitError> {
        db.prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM metadata \
             WHERE target_type = 'project' AND target_value = '' \
               AND key IN ('meta:prune:max-keys', 'meta:prune:max-size'))",
        )
        .and_then(|mut st| st.query_row([], |r| r.get::<_, bool>(0)))
        .map_err(|e| sql_err(path, e))
    }

    fn ro_has_object_max_size_override(
        db: &rusqlite::Connection,
        path: &Utf8Path,
    ) -> Result<bool, GitError> {
        db.prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM metadata \
             WHERE target_type = 'project' AND target_value = '' \
               AND key IN ('local:meta:sqlite:object-max-size', 'meta:sqlite:object-max-size'))",
        )
        .and_then(|mut st| st.query_row([], |r| r.get::<_, bool>(0)))
        .map_err(|e| sql_err(path, e))
    }

    fn ro_modified_keys_since(
        db: &rusqlite::Connection,
        path: &Utf8Path,
        since: i64,
    ) -> Result<BTreeSet<(TargetType, String, String)>, GitError> {
        let mut stmt = db
            .prepare_cached(
                "SELECT DISTINCT target_type, target_value, key FROM metadata_log WHERE timestamp > ?1",
            )
            .map_err(|e| sql_err(path, e))?;
        let rows = stmt
            .query_map([since], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| sql_err(path, e))?;
        let mut out = BTreeSet::new();
        for row in rows {
            let (tt, tv, key) = row.map_err(|e| sql_err(path, e))?;
            if let Ok(tt) = TargetType::from_str(&tt) {
                out.insert((tt, tv, key));
            }
        }
        Ok(out)
    }

    fn ro_all_tombstones(
        db: &rusqlite::Connection,
        path: &Utf8Path,
    ) -> Result<BTreeMap<Key, Tombstone>, GitError> {
        let mut stmt = db
            .prepare_cached(
                "SELECT target_type, target_value, key, timestamp, email \
                 FROM tombstones WHERE tombstone_type = 'metadata'",
            )
            .map_err(|e| sql_err(path, e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(|e| sql_err(path, e))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (tt, tv, key, timestamp, email) = row.map_err(|e| sql_err(path, e))?;
            if let Ok(target_type) = TargetType::from_str(&tt) {
                out.insert(
                    Key {
                        target_type,
                        target_value: tv,
                        key,
                    },
                    Tombstone { timestamp, email },
                );
            }
        }
        Ok(out)
    }

    /// Record `sync_state.last_materialized`, `vci_complete`, and `vci_cover`
    /// in a single `BEGIN IMMEDIATE` transaction after fast serialization so
    /// `serialize_checked` opens SQLite once instead of checking `known_complete`
    /// and `covered_commit` on separate RO connections first.
    fn record_post_serialize_meta(
        &self,
        serialized_at: i64,
        prev_oid: Option<&str>,
        new_oid: Option<&str>,
        carry_complete: bool,
        local_complete_hint: Option<&str>,
        checkpoint_after: bool,
    ) {
        let Ok(Some((path, db))) = self.db_rw() else {
            return;
        };
        // All three fields (`sync_state.last_materialized`, `vci_complete`,
        // `vci_cover`) are idempotent/rebuildable post-serialize markers:
        // committing them to the checksummed WAL with `wal_autocheckpoint = 0`
        // and `synchronous = OFF` avoids a double WAL sync cycle. When no
        // `materialize_lazy` follows (`checkpoint_after`), flush and truncate
        // the WAL once on this same connection so deferred frames (e.g. from
        // `BatchGuard::finish_without_checkpoint`) leave `0 B` WAL on exit.
        let restore_sync = store_sync_mode() == "NORMAL";
        if restore_sync {
            let _ = db.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA synchronous = OFF;");
        }
        if !checkpoint_after {
            // Prevent SQLite's implicit close-checkpoint when `db` drops as the
            // last open connection before an immediately following materialize.
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
        }
        let wal_path = format!("{path}-wal");
        let mut had_prior_wal = true;
        let mut structural_unchanged = false;
        if let Ok(tx) =
            rusqlite::Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Immediate)
        {
            had_prior_wal = std::fs::metadata(&wal_path).is_ok_and(|m| m.len() > 0);
            let pre_state = (!had_prior_wal && checkpoint_after)
                .then(|| Self::sqlite_structural_state(&tx))
                .flatten();
            let _ = tx.execute(
                "UPDATE sync_state SET last_materialized = MAX(COALESCE(last_materialized, 0), ?1) WHERE id = 1",
                [serialized_at],
            );
            if let Some(now) = new_oid {
                let (mark_complete, mark_covered) = match prev_oid {
                    Some(prev) => (
                        carry_complete
                            && (local_complete_hint == Some(prev)
                                || Self::known_complete_on(&tx, prev)),
                        Self::covered_commit_on(&tx).as_deref() == Some(prev),
                    ),
                    None => {
                        // Initial root commit built directly from this store's
                        // rows: covered unless `vci_cover_gone` shows a key
                        // deleted without a tombstone. Leave `vci_complete`
                        // unset until a fetch verifies the ODB trees exist
                        // (loose objects can be lost independently of SQLite).
                        let lost = Self::cover_schema(&tx).is_ok()
                            && Self::has_uncovered_loss_on(&tx).unwrap_or(true);
                        (false, !lost)
                    }
                };
                if mark_complete || mark_covered {
                    let _ = Self::record_post_materialize_meta_in_tx(
                        &tx,
                        mark_complete.then_some(now),
                        mark_covered.then_some(now),
                    );
                }
            }
            let post_state = pre_state
                .is_some()
                .then(|| Self::sqlite_structural_state(&tx))
                .flatten();
            structural_unchanged = pre_state.is_some() && pre_state == post_state;
            let _ = tx.commit();
        }
        if checkpoint_after {
            Self::checkpoint_rebuildable_markers(
                &path,
                &db,
                restore_sync,
                had_prior_wal,
                structural_unchanged,
            );
            let _ = db.pragma_update(None, "wal_autocheckpoint", 1000);
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
        } else if restore_sync {
            let _ = db.pragma_update(None, "synchronous", "NORMAL");
        }
        Self::stash_rw(path, db);
    }

    /// Point the store's rows for `entries` (key -> blob id in `commit`'s
    /// tree) at those values, reading none that is not here: a blob in the
    /// object database is stored as git-meta's merge stores the value (up to
    /// `inline_max` bytes in the row, a larger one as a reference to the
    /// blob), a missing one as a promised row. Like git-meta's own write of a
    /// value, it replaces the row and deletes a deletion record of the key;
    /// unlike it, nothing is logged as a local change (the tree already
    /// holds the value). Returns how many rows are promised.
    fn mark_values(
        &self,
        entries: &BTreeMap<Key, String>,
        commit: &str,
        now: i64,
        inline_max: usize,
    ) -> Result<usize, GitError> {
        Ok(self
            .mark_values_gated(entries, commit, now, inline_max, false, true, |_| Ok(true))?
            .unwrap_or(0))
    }

    /// [`AttestStore::mark_values`], its rows committed only when `gate`
    /// (called once, after they are written and before the commit) says so:
    /// `Ok(None)` when it said no and nothing was written. The merge from
    /// paths writes them while the deletion records it applies next are
    /// fetched (2.11: a round trip less before a fresh clone's first
    /// plan), and keeps the store as it was when they cannot be read.
    ///
    /// When `always_tx` is true, opens the single `BEGIN IMMEDIATE` transaction
    /// even when `entries` is empty so `gate` can apply tombstones, dropped
    /// deletion records, tree listing, coverage, and `last_materialized` in
    /// one coalesced transaction.
    #[allow(clippy::too_many_arguments)]
    fn mark_values_gated(
        &self,
        entries: &BTreeMap<Key, String>,
        commit: &str,
        now: i64,
        inline_max: usize,
        always_tx: bool,
        checkpoint: bool,
        gate: impl FnOnce(
            Option<(&rusqlite::Transaction<'_>, &Utf8Path, bool, bool, bool)>,
        ) -> Result<bool, GitError>,
    ) -> Result<Option<usize>, GitError> {
        if entries.is_empty() && !always_tx {
            return Ok(gate(None)?.then_some(0));
        }
        let (sizes, read) = if entries.is_empty() {
            (BTreeMap::new(), BTreeMap::new())
        } else {
            let oids: BTreeSet<String> = entries.values().cloned().collect();
            match crate::gix_read::present_sizes_and_read_small(self.repo.root(), &oids, inline_max)
            {
                Some(found) => (found.sizes, found.small),
                None => {
                    let sizes = self.present_sizes(&oids)?;
                    let small: BTreeSet<String> = sizes
                        .iter()
                        .filter(|(_, n)| usize::try_from(**n).is_ok_and(|n| n <= inline_max))
                        .map(|(o, _)| o.clone())
                        .collect();
                    let read = self.read_blobs(&small)?;
                    (sizes, read)
                }
            }
        };
        let (path, db, needs_schema_init, staged_tmp, _session_lock) =
            self.open_db_rw_for_bulk_with_staging(true, entries.len())?;
        // Defer WAL header sync from `COMMIT` to the single immediately
        // following `PRAGMA wal_checkpoint(TRUNCATE)` (with `synchronous =
        // NORMAL` restored) and disable autocheckpoint while `synchronous =
        // OFF` so cold and incremental fetches pay one WAL+DB sync cycle
        // (`3` SQLite fsyncs) and never write unsynced pages to the main DB.
        let defer_sync = store_sync_mode() == "NORMAL";
        if defer_sync && !needs_schema_init {
            let _ = db.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA synchronous = OFF;");
        }
        // Taken for writing at once (waiting for another writer as any
        // write does), so that what is read below is what is written over.
        let tx =
            rusqlite::Transaction::new_unchecked(&db, rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| sql_err(&path, e))?;
        if needs_schema_init {
            // Create only tables first so bulk `metadata`, `tombstones`, and
            // `metadata_log` inserts run with zero secondary index maintenance;
            // `GIT_META_SCHEMA_V6_INDEXES_SQL` builds all secondary indexes,
            // cover triggers, and `user_version = 6` in one sorted pass right
            // before `COMMIT` inside this same transaction.
            tx.execute_batch(GIT_META_SCHEMA_V6_TABLES_SQL)
                .map_err(|e| sql_err(&path, e))?;
        }
        // A table without a row has none of a key to delete (a fresh
        // clone's first merge: ~95,000 rows, three deletes each).
        let holds = |table: &str| -> Result<bool, GitError> {
            tx.query_row(&format!("SELECT EXISTS (SELECT 1 FROM {table})"), [], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(|e| sql_err(&path, e))
        };
        let store_was_empty = needs_schema_init || matches!(holds("metadata"), Ok(false));
        let prior_state_empty = needs_schema_init
            || (store_was_empty
                && matches!(holds("tombstones"), Ok(false))
                && matches!(holds("metadata_log"), Ok(false)));
        let deletes: Vec<&str> = if entries.is_empty() || needs_schema_init {
            Vec::new()
        } else {
            [
                (
                    "list_values",
                    "DELETE FROM list_values WHERE metadata_id IN
                     (SELECT rowid FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key = ?3)",
                ),
                (
                    "set_values",
                    "DELETE FROM set_values WHERE metadata_id IN
                     (SELECT rowid FROM metadata WHERE target_type = ?1 AND target_value = ?2 AND key = ?3)",
                ),
                (
                    "tombstones",
                    "DELETE FROM tombstones WHERE tombstone_type = 'metadata'
                     AND target_type = ?1 AND target_value = ?2 AND key = ?3",
                ),
            ]
            .into_iter()
            .filter_map(|(table, sql)| match holds(table) {
                Ok(false) => None,
                _ => Some(sql),
            })
            .collect()
        };
        let mut promised = 0;
        if entries.is_empty() {
            // No metadata rows to insert; `gate` still gets the open tx.
        } else if deletes.is_empty() && entries.len() >= 16 {
            const CHUNK: usize = 128;
            let build_upsert_sql = |n: usize| -> String {
                let mut sql = String::with_capacity(256 + n * 48);
                sql.push_str(
                    "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised, promised_commit, source_ref) VALUES ",
                );
                for i in 0..n {
                    if i > 0 {
                        sql.push(',');
                    }
                    let b = 1 + i * 7;
                    use std::fmt::Write as _;
                    let _ = write!(
                        sql,
                        "(?{},?{},?{},?{},'string',?1,?{},?{},?{},NULL)",
                        b + 1,
                        b + 2,
                        b + 3,
                        b + 4,
                        b + 5,
                        b + 6,
                        b + 7,
                    );
                }
                if !needs_schema_init {
                    sql.push_str(
                        " ON CONFLICT(target_type, target_value, key) DO UPDATE \
                         SET value = excluded.value, value_type = 'string', last_timestamp = excluded.last_timestamp, \
                             is_git_ref = excluded.is_git_ref, is_promised = excluded.is_promised, \
                             promised_commit = excluded.promised_commit, source_ref = NULL",
                    );
                }
                sql
            };
            let rows: Vec<(&Key, std::borrow::Cow<'_, str>, bool, bool)> = entries
                .iter()
                .map(|(k, oid)| -> Result<_, GitError> {
                    let here = sizes.contains_key(oid);
                    promised += usize::from(!here);
                    let inline = read
                        .get(oid)
                        .and_then(|b| {
                            let s = String::from_utf8_lossy(b);
                            (s.len() <= inline_max).then(|| serde_json::to_string(s.as_ref()))
                        })
                        .transpose()
                        .map_err(|e| GitError::Store(format!("encoding a value: {e}")))?;
                    let (value, git_ref) = match (inline, here) {
                        (Some(json), _) => (std::borrow::Cow::Owned(json), false),
                        (None, true) => (std::borrow::Cow::Borrowed(oid.as_str()), true),
                        (None, false) => (std::borrow::Cow::Borrowed(""), false),
                    };
                    Ok((k, value, git_ref, !here))
                })
                .collect::<Result<_, _>>()?;
            let mut full_stmt = None;
            let commit_some: Option<&str> = Some(commit);
            let commit_none: Option<&str> = None;
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + CHUNK * 7);
            for chunk in rows.chunks(CHUNK) {
                params.clear();
                params.push(&now);
                for (k, value, git_ref, is_promised) in chunk {
                    let ty: &&str = match k.target_type.as_str() {
                        "project" => &"project",
                        "path" => &"path",
                        "commit" => &"commit",
                        "branch" => &"branch",
                        "change-id" => &"change-id",
                        _ => &"project",
                    };
                    params.push(ty);
                    params.push(&k.target_value);
                    params.push(&k.key);
                    params.push(value);
                    params.push(git_ref);
                    params.push(is_promised);
                    params.push(if *is_promised {
                        &commit_some
                    } else {
                        &commit_none
                    });
                }
                if chunk.len() == CHUNK {
                    if full_stmt.is_none() {
                        full_stmt = Some(
                            tx.prepare(&build_upsert_sql(CHUNK))
                                .map_err(|e| sql_err(&path, e))?,
                        );
                    }
                    full_stmt
                        .as_mut()
                        .unwrap()
                        .execute(params.as_slice())
                        .map_err(|e| sql_err(&path, e))?;
                } else {
                    tx.prepare(&build_upsert_sql(chunk.len()))
                        .map_err(|e| sql_err(&path, e))?
                        .execute(params.as_slice())
                        .map_err(|e| sql_err(&path, e))?;
                }
            }
        } else {
            let mut upsert = tx
                .prepare_cached(
                    "INSERT INTO metadata (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised, promised_commit, source_ref)
                     VALUES (?1, ?2, ?3, ?4, 'string', ?5, ?6, ?7, ?8, NULL)
                     ON CONFLICT(target_type, target_value, key) DO UPDATE
                     SET value = excluded.value, value_type = 'string', last_timestamp = excluded.last_timestamp,
                         is_git_ref = excluded.is_git_ref, is_promised = excluded.is_promised,
                         promised_commit = excluded.promised_commit, source_ref = NULL",
                )
                .map_err(|e| sql_err(&path, e))?;
            let mut del_stmts: Vec<rusqlite::CachedStatement<'_>> = deletes
                .iter()
                .map(|sql| tx.prepare_cached(sql).map_err(|e| sql_err(&path, e)))
                .collect::<Result<_, _>>()?;
            for (k, oid) in entries {
                let here = sizes.contains_key(oid);
                promised += usize::from(!here);
                // git-meta's parse reads a value blob as (lossy) UTF-8, and its
                // merge keeps a value of up to its size limit in the row, as JSON.
                let inline = read
                    .get(oid)
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .filter(|s| s.len() <= inline_max)
                    .map(|s| serde_json::to_string(&s))
                    .transpose()
                    .map_err(|e| GitError::Store(format!("encoding a value: {e}")))?;
                let (value, git_ref) = match (&inline, here) {
                    (Some(json), _) => (json.as_str(), false),
                    (None, true) => (oid.as_str(), true),
                    (None, false) => ("", false),
                };
                let (ty, tv, key) = (k.target_type.as_str(), &k.target_value, &k.key);
                upsert
                    .execute(rusqlite::params![
                        ty,
                        tv,
                        key,
                        value,
                        now,
                        git_ref,
                        !here,
                        if here { None } else { Some(commit) },
                    ])
                    .map_err(|e| sql_err(&path, e))?;
                for stmt in &mut del_stmts {
                    stmt.execute(rusqlite::params![ty, tv, key])
                        .map_err(|e| sql_err(&path, e))?;
                }
            }
        }
        // Dropped without a commit (a gate that fails or says no): rolled
        // back.
        if !gate(Some((
            &tx,
            &path,
            store_was_empty,
            prior_state_empty,
            needs_schema_init,
        )))? {
            drop(tx);
            if staged_tmp.is_none() && defer_sync {
                let _ = db.pragma_update(None, "synchronous", "NORMAL");
            }
            drop(db);
            drop(staged_tmp);
            return Ok(None);
        }
        if needs_schema_init {
            tx.execute_batch(GIT_META_SCHEMA_V6_INDEXES_SQL)
                .map_err(|e| sql_err(&path, e))?;
        }
        tx.commit().map_err(|e| sql_err(&path, e))?;
        if let Some(tmp) = staged_tmp {
            Self::publish_staged_wal_db(db, tmp, &path, defer_sync)?;
        } else if checkpoint {
            Self::checkpoint_wal_durable(&path, &db, defer_sync);
        } else {
            if defer_sync {
                let _ = db.pragma_update(None, "synchronous", "NORMAL");
                Self::sync_wal_file(&path);
            }
            let _ = db.set_db_config(
                rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
                true,
            );
        }
        Ok(Some(promised))
    }

    /// Which of `oids` the local object database holds (nothing is fetched:
    /// `GIT_NO_LAZY_FETCH`).
    fn present(&self, oids: &BTreeSet<String>) -> Result<BTreeSet<String>, GitError> {
        Ok(self.present_sizes(oids)?.into_keys().collect())
    }

    /// The size of each blob of `oids` the local object database holds
    /// (nothing is fetched).
    ///
    /// Two steps, because `git cat-file --batch-check` asked about an object
    /// the repository does not hold tries the promisor remote first, and with
    /// lazy fetching off (`GIT_NO_LAZY_FETCH`) git before 2.45 then dies
    /// (`fatal: could not fetch <oid> from promisor remote`; Ubuntu 24.04's
    /// 2.43 does) instead of answering `missing`. `git rev-list
    /// --missing=allow-any` never fetches on any version, and with
    /// `--ignore-missing` an absent object named on its input is left out
    /// instead of being a `bad object`: it lists what is present, and only
    /// that is then asked for.
    pub(crate) fn present_sizes(
        &self,
        oids: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, u64>, GitError> {
        if oids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut input = Vec::new();
        for o in oids {
            if !is_oid(o) {
                return Err(GitError::Parse(format!("not an object id: {o:?}")));
            }
            input.extend_from_slice(o.as_bytes());
            input.push(b'\n');
        }
        if std::env::var_os("VCI_PRESENT_WITH_GIT").is_none()
            && let Some(sizes) = self.present_sizes_in_process(oids)
        {
            return Ok(sizes);
        }
        let listed = self
            .repo
            .git()
            .args([
                "rev-list",
                "--objects",
                "--no-walk",
                "--missing=allow-any",
                "--ignore-missing",
                "--stdin",
            ])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_with_stdin(&input)?;
        let mut input = Vec::new();
        for l in String::from_utf8_lossy(&listed).lines() {
            let o = l.split(' ').next().unwrap_or("");
            if oids.contains(o) {
                input.extend_from_slice(o.as_bytes());
                input.push(b'\n');
            }
        }
        if input.is_empty() {
            return Ok(BTreeMap::new());
        }
        let out = self
            .repo
            .git()
            .args([
                "cat-file",
                "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            ])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_with_stdin(&input)?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .filter_map(|l| {
                let mut f = l.split(' ');
                match (f.next(), f.next(), f.next().map(str::parse::<u64>)) {
                    (Some(o), Some("blob"), Some(Ok(n))) if oids.contains(o) => {
                        Some((o.to_owned(), n))
                    }
                    _ => None,
                }
            })
            .collect())
    }

    /// [`AttestStore::present_sizes`] read in this process from the object
    /// database as it is now (2.11): the pack indexes are read once, and an
    /// object they do not hold is absent at once. git itself reads the pack
    /// directory again for every object it does not find before it says
    /// so, and a fresh clone's first fetch asked about the ~95,000 values
    /// of a store shaped like vex's, none of them here: 8 s of `git
    /// rev-list` in a 20 s plan. Nothing is ever fetched. `None` (the
    /// repository or an object cannot be read here) sends the caller to
    /// git.
    fn present_sizes_in_process(&self, oids: &BTreeSet<String>) -> Option<BTreeMap<String, u64>> {
        crate::gix_read::present_blob_sizes(self.repo.root(), oids)
    }

    /// Try to fetch `oids` in one protocol v2 session (`fetch_v2::try_fetch_blobs`).
    /// Returns `true` when the fast path fetched and indexed the pack(s), or
    /// `false` when the caller should fall back to `git fetch`.
    fn try_fetch_blobs_v2(&self, remote: &str, oids: &[&String]) -> bool {
        if oids.is_empty() {
            return true;
        }
        let Ok(Some(remote_url)) = self.remote_url(remote) else {
            return false;
        };
        let oid_strs: Vec<&str> = oids.iter().map(|o| o.as_str()).collect();
        let mut ensure_promisor = || self.ensure_no_lazy_fetch_remote();
        // Downloaded promisor blobs are a re-fetchable local cache of objects
        // already durable on the remote; atomic rename into `objects/pack`
        // before `.idx` creation preserves consistency without an extra fsync.
        let index_pack =
            |pack: &[u8], promisor: bool| self.index_pack_bytes_opts(pack, promisor, false);
        crate::fetch_v2::try_fetch_blobs(
            self.repo.root(),
            remote,
            &remote_url,
            &oid_strs,
            &mut ensure_promisor,
            &index_pack,
        )
        .is_some()
    }

    /// Download the blobs `oids` from `remote` as a blobless clone fetches a
    /// value it reads (`git fetch --filter=blob:none --stdin`, in batches).
    fn fetch_blobs(&self, remote: &str, oids: &[&String]) -> Result<(), GitError> {
        VALUE_ROUND_TRIPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let out = self.fetch_blobs_unpacked(remote, oids, true);
        // Each fetch adds a pack: merged once they near gix's slots.
        self.consolidate_packs();
        out
    }

    /// [`AttestStore::fetch_blobs`] of `oids` and, at the same time, of
    /// `beside` (2.10.1): one round trip for both. For small `beside` sets
    /// (up to [`BESIDE_COALESCE_MAX`] and fitting inside one [`FETCH_BLOB_BATCH`]),
    /// `oids` and `beside` are deduplicated into one combined fetch first, and
    /// any failure falls back to fetching `oids` alone so a failure of `beside`
    /// is never `oids`'s. Larger `beside` sets run in a separate grace-bounded
    /// `git fetch` (`BESIDE_GRACE_MIN`) so a massive guessed set cannot stall
    /// `oids`. Nothing is fetched without `oids`. Returns the first's outcome,
    /// then the second's.
    fn fetch_blobs_beside(
        &self,
        remote: &str,
        oids: &[&String],
        beside: &[&String],
    ) -> (Result<(), GitError>, Result<(), GitError>) {
        if oids.is_empty() {
            return (Ok(()), Ok(()));
        }
        if beside.is_empty() {
            return (self.fetch_blobs(remote, oids), Ok(()));
        }
        VALUE_ROUND_TRIPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        if beside.len() <= BESIDE_COALESCE_MAX && oids.len() + beside.len() <= FETCH_BLOB_BATCH {
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            let mut combined: Vec<&String> = Vec::with_capacity(oids.len() + beside.len());
            for o in oids.iter().chain(beside.iter()) {
                if seen.insert(o.as_str()) {
                    combined.push(*o);
                }
            }
            let combined_res = if self.try_fetch_blobs_v2(remote, &combined) {
                Ok(())
            } else {
                self.fetch_objects_retrying(remote, &combined, false)
            };
            match combined_res {
                Ok(()) => {
                    self.consolidate_packs();
                    return (Ok(()), Ok(()));
                }
                Err(side_err) => {
                    // A failure of `beside` (e.g. a guessed object no longer
                    // served by the remote) must never fail `oids`.
                    let main = self.fetch_blobs_unpacked(remote, oids, true);
                    self.consolidate_packs();
                    return (main, Err(side_err));
                }
            }
        }

        // The promisor remote is configured before either process starts.
        if let Err(e) = self.ensure_no_lazy_fetch_remote() {
            let again = GitError::Meta(e.to_string());
            return (Err(e), Err(again));
        }
        // When the second must end: set once the first ended.
        let stop_at: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
        let stop = || {
            stop_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some_and(|at| std::time::Instant::now() >= at)
        };
        let out = std::thread::scope(|s| {
            let extra = s.spawn(|| self.fetch_objects_until(remote, beside, &stop));
            let started = std::time::Instant::now();
            let main = self.fetch_blobs_unpacked(remote, oids, true);
            let grace = started.elapsed().max(BESIDE_GRACE_MIN);
            *stop_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(std::time::Instant::now() + grace);
            let extra = extra
                .join()
                .unwrap_or_else(|p| std::panic::resume_unwind(p));
            (main, extra)
        });
        self.consolidate_packs();
        out
    }

    /// The blobs `oids` from `remote` ([`AttestStore::fetch_objects`]: in
    /// batches of [`FETCH_BLOB_BATCH`], one `git fetch` at a time), tried
    /// once, until `stop` says so: the `git fetch` under way is then
    /// stopped ([`crate::cmd::Git::run_with_stdin_until`]) and no other
    /// starts, and it fails as [`BESIDE_STOPPED`].
    fn fetch_objects_until(
        &self,
        remote: &str,
        oids: &[&String],
        stop: &dyn Fn() -> bool,
    ) -> Result<(), GitError> {
        for batch in oids.chunks(FETCH_BLOB_BATCH) {
            if stop() {
                return Err(GitError::Meta(BESIDE_STOPPED.to_owned()));
            }
            let mut input = Vec::new();
            for o in batch {
                input.extend_from_slice(o.as_bytes());
                input.push(b'\n');
            }
            let done = self
                .filtered_fetch(remote, "blob:none")?
                .args(["-c", "fetch.negotiationAlgorithm=noop"])
                .args([
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--recurse-submodules=no",
                    "--filter=blob:none",
                    "--stdin",
                    remote,
                ])
                .run_with_stdin_until(&input, stop)?;
            if done.is_none() {
                return Err(GitError::Meta(BESIDE_STOPPED.to_owned()));
            }
            crate::gix_read::refresh_repo_scope(self.repo.root());
        }
        Ok(())
    }

    /// The `git fetch` processes of [`AttestStore::fetch_blobs`], without
    /// consolidating the packs they add; with `retry`, each process that
    /// fails is run once more.
    fn fetch_blobs_unpacked(
        &self,
        remote: &str,
        oids: &[&String],
        retry: bool,
    ) -> Result<(), GitError> {
        if self.try_fetch_blobs_v2(remote, oids) {
            return Ok(());
        }
        // Several `git fetch` processes at once (since 2.1.11): the server
        // packs each want list on its own, so a plan's 8,000 values come in
        // a quarter of the time with four connections. VCI_FETCH_JOBS sets
        // how many (1: one after the other, as before).
        let jobs = fetch_jobs();
        if jobs <= 1 || oids.len() <= FETCH_BLOB_PARALLEL_MIN {
            for batch in oids.chunks(FETCH_BLOB_BATCH) {
                self.fetch_objects_retrying(remote, batch, retry)?;
            }
            return Ok(());
        }
        self.ensure_no_lazy_fetch_remote()?;
        let per = oids
            .len()
            .div_ceil(jobs)
            .clamp(FETCH_BLOB_PARALLEL_MIN, FETCH_BLOB_BATCH);
        let batches: Vec<&[&String]> = oids.chunks(per).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<Result<(), GitError>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..jobs.min(batches.len()))
                .map(|_| {
                    let (next, batches) = (&next, &batches);
                    s.spawn(move || {
                        loop {
                            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(b) = batches.get(i) else {
                                return Ok(());
                            };
                            self.fetch_objects_retrying(remote, b, retry)?;
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect()
        });
        results.into_iter().collect()
    }

    /// Merge the packs a batched fetch left (one per `git fetch`) into
    /// fewer, as git-meta does after its own batched fetches: gix (which
    /// git-meta reads the object database with) sizes its pack slots when
    /// a repository is opened, 32 at least, and once the packs outnumber
    /// them every read fails with "The slotmap turned out to be too small"
    /// (2.1.15: a laptop clone with 74 packs after a fetch of 10,000
    /// values could not materialize what it had just downloaded). A
    /// geometric repack is proportional to what was added; a git without
    /// it, or one that cannot repack, is not a reason to fail the fetch.
    fn consolidate_packs(&self) {
        // Only when the packs come near gix's 32 slots (2.3.1): a git
        // without a geometric repack (2.43, Ubuntu's) repacks the whole
        // repository instead, several seconds on vex's runners after each
        // batched fetch of a plan, which added a few packs at a time.
        if self.pack_count().is_some_and(|n| n < PACKS_BEFORE_REPACK) {
            return;
        }
        let repack = |args: &[&str]| {
            self.repo
                .git()
                .args(["-c", "gc.auto=0", "repack"])
                .args(args)
                .output_described()
                .map(|(_, out)| out.status.success())
                .unwrap_or(false)
        };
        if !repack(&["--geometric=2", "-d", "-q"]) {
            match self.merge_small_packs() {
                Ok(_) => {}
                Err(e) => store_note(format!(
                    "the object database has {} packs, and neither a geometric repack nor merging its small packs worked ({e}); reads may fail once there are more than 32 (`git repack -A -d` merges them all, which can take minutes)",
                    self.pack_count().unwrap_or(0)
                )),
            }
        }
    }

    /// The fallback of [`AttestStore::consolidate_packs`] (2.11): merge the
    /// packs of at most [`SMALL_PACK_BYTES`] each, the smallest first and
    /// at most [`SMALL_PACKS_TOTAL_MAX`] in all, into one pack, with
    /// `git pack-objects` of exactly their objects (listed from their
    /// indexes: no traversal, so it works in a partial clone on any git and
    /// keeps every object, those no ref reaches included, as `repack -A`
    /// did), then delete them. The new pack is a promisor pack when one of
    /// them was. A pack with a `.keep` file is left alone, and nothing is
    /// done while a multi-pack index exists (deleting a pack it names is
    /// `git repack`'s job). Returns how many packs were merged.
    fn pack_dir(&self) -> Result<Utf8PathBuf, GitError> {
        if let Some(dir) = crate::gix_read::pack_dir(self.repo.root()) {
            return Ok(dir);
        }
        let dir = self
            .repo
            .git()
            .args([
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "objects/pack",
            ])
            .run_str()?;
        Ok(Utf8PathBuf::from(dir.trim()))
    }

    fn merge_small_packs(&self) -> Result<usize, GitError> {
        let dir = self.pack_dir()?;
        if dir.join("multi-pack-index").exists() {
            return Err(GitError::Meta(
                "a multi-pack index exists; leaving the packs to `git repack`".to_owned(),
            ));
        }
        let mut packs: Vec<(u64, Utf8PathBuf)> = Vec::new();
        for e in std::fs::read_dir(&dir)?.flatten() {
            let Ok(path) = Utf8PathBuf::from_path_buf(e.path()) else {
                continue;
            };
            if path.extension() != Some("pack") || path.with_extension("keep").exists() {
                continue;
            }
            if !path.with_extension("idx").exists() {
                continue;
            }
            let size = e.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
            if size <= SMALL_PACK_BYTES {
                packs.push((size, path));
            }
        }
        packs.sort();
        let mut total = 0u64;
        let chosen: Vec<Utf8PathBuf> = packs
            .into_iter()
            .take_while(|(size, _)| {
                total = total.saturating_add(*size);
                total <= SMALL_PACKS_TOTAL_MAX
            })
            .map(|(_, p)| p)
            .collect();
        if chosen.len() < 2 {
            return Ok(0);
        }
        let mut oids = String::new();
        let mut promisor = false;
        for p in &chosen {
            let idx = std::fs::read(p.with_extension("idx"))?;
            let listing = self.repo.git().arg("show-index").run_with_stdin(&idx)?;
            for line in String::from_utf8_lossy(&listing).lines() {
                if let Some(oid) = line.split_whitespace().nth(1) {
                    oids.push_str(oid);
                    oids.push('\n');
                }
            }
            promisor |= p.with_extension("promisor").exists();
        }
        let out = self
            .repo
            .git()
            .args(["pack-objects", "-q", "--delta-base-offset"])
            .arg(dir.join("pack").as_str())
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_with_stdin(oids.as_bytes())?;
        let hash = String::from_utf8_lossy(&out).trim().to_owned();
        if !is_oid(&hash) {
            return Err(GitError::Parse(format!(
                "git pack-objects printed {hash:?}"
            )));
        }
        let new = dir.join(format!("pack-{hash}.pack"));
        if promisor {
            std::fs::write(new.with_extension("promisor"), b"")?;
        }
        for p in &chosen {
            if *p == new {
                continue;
            }
            // The pack itself last: a reader that lists the packs between
            // two of these finds the index of every pack it sees.
            for ext in ["promisor", "bitmap", "rev", "mtimes", "idx", "pack"] {
                let _ = std::fs::remove_file(p.with_extension(ext));
            }
        }
        Ok(chosen.len())
    }

    /// Pack index files in this repository's object database.
    fn pack_idx_paths(&self) -> Result<BTreeSet<Utf8PathBuf>, GitError> {
        let dir = self.pack_dir()?;
        let mut out = BTreeSet::new();
        let Ok(entries) = std::fs::read_dir(dir.as_std_path()) else {
            return Ok(out);
        };
        for e in entries.flatten() {
            let Ok(path) = Utf8PathBuf::from_path_buf(e.path()) else {
                continue;
            };
            if path.extension() == Some("idx") {
                out.insert(path);
            }
        }
        Ok(out)
    }

    /// How many of `oids` sit in pack indexes that were not in `before`.
    /// Used after a prefetch fetch: listing those new indexes does not walk
    /// the object database for misses, so it stays cheap beside listing.
    fn oids_in_new_packs(
        &self,
        oids: &BTreeSet<String>,
        before: &BTreeSet<Utf8PathBuf>,
    ) -> Result<usize, GitError> {
        let after = self.pack_idx_paths()?;
        let mut found = BTreeSet::new();
        let hash_len = oids.iter().next().map(|o| o.len() / 2).unwrap_or(20);
        let one_hash = oids.iter().all(|o| o.len() == hash_len * 2);
        for idx in after.difference(before) {
            // The index already names every object this pack holds.
            // `git verify-pack -v` walks the pack as well, about 8 ms per
            // listing of the prefetch pack. An index this reader cannot
            // parse still goes through git.
            if one_hash && let Some(listed) = crate::pack_idx::oids(idx, hash_len) {
                for oid in listed {
                    if oids.contains(&oid) {
                        found.insert(oid);
                    }
                }
                continue;
            }
            let listed = self
                .repo
                .git()
                .args(["verify-pack", "-v"])
                .arg(idx.as_str())
                .run()?;
            for line in String::from_utf8_lossy(&listed).lines() {
                let oid = line.split(' ').next().unwrap_or("");
                if oids.contains(oid) {
                    found.insert(oid.to_owned());
                }
            }
        }
        Ok(found.len())
    }

    /// How many packs the object database has, when that can be read.
    fn pack_count(&self) -> Option<usize> {
        let dir = self.pack_dir().ok()?;
        let n = std::fs::read_dir(dir.as_std_path())
            .ok()?
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".pack"))
            .count();
        Some(n)
    }

    /// `git fetch --stdin` of the objects `oids` (blobs, or a tree with its
    /// subtrees) from `remote`, values left out, without negotiation: what
    /// git's own lazy fetch runs, except that `remote` is a promisor for
    /// this command only (see the module docs).
    fn fetch_objects(&self, remote: &str, oids: &[&String]) -> Result<(), GitError> {
        self.fetch_objects_retrying(remote, oids, true)
    }

    /// [`AttestStore::fetch_objects`], run once more after a failure only
    /// with `retry`.
    fn fetch_objects_retrying(
        &self,
        remote: &str,
        oids: &[&String],
        retry: bool,
    ) -> Result<(), GitError> {
        let mut input = Vec::new();
        for o in oids {
            input.extend_from_slice(o.as_bytes());
            input.push(b'\n');
        }
        let fetch = || {
            self.filtered_fetch(remote, "blob:none")?
                .args(["-c", "fetch.negotiationAlgorithm=noop"])
                .args([
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--recurse-submodules=no",
                    "--filter=blob:none",
                    "--stdin",
                    remote,
                ])
                .run_with_stdin(&input)
        };
        // Once more after a transfer given up as crawling (see
        // `filtered_fetch`) or any other failure.
        match fetch() {
            Err(_) if retry => {
                fetch()?;
            }
            r => {
                r?;
            }
        }
        crate::gix_read::refresh_repo_scope(self.repo.root());
        Ok(())
    }

    /// The start of a `git fetch` from `remote` with `--filter` (the caller
    /// adds `fetch`, its options and `--filter=<filter>`): `remote` named a
    /// promisor on the command line, so git neither records it as one in
    /// the repository's configuration (which would make it the remote of
    /// every lazy fetch) nor refuses the objects it leaves out; the
    /// repository's own promisor is [`NO_LAZY_FETCH_REMOTE`], configured
    /// first so `git gc` and `git fsck` accept the objects left out.
    fn filtered_fetch(&self, remote: &str, filter: &str) -> Result<crate::cmd::Git, GitError> {
        self.ensure_no_lazy_fetch_remote()?;
        // No `gc --auto` after a metadata fetch (2.1.15): it detaches and
        // repacks the object database while the serialization and push that
        // follow read and write it; the user's own git runs it later.
        // A transfer that crawls (under 4 KB/s for 30 s) is given up (2.7.31:
        // one fetch of 2,055 manifests from GitHub took 218 s on a master
        // plan that otherwise takes 7 s); the callers that can retry do.
        Ok(self.repo.git().args([
            "-c".to_owned(),
            format!("remote.{remote}.promisor=true"),
            "-c".to_owned(),
            format!("remote.{remote}.partialclonefilter={filter}"),
            "-c".to_owned(),
            "gc.auto=0".to_owned(),
            "-c".to_owned(),
            "http.lowSpeedLimit=4096".to_owned(),
            "-c".to_owned(),
            "http.lowSpeedTime=30".to_owned(),
        ]))
    }

    /// Configure [`NO_LAZY_FETCH_REMOTE`] as the repository's promisor
    /// remote unless it is (see the module docs).
    fn ensure_no_lazy_fetch_remote(&self) -> Result<(), GitError> {
        let section = format!("remote.{NO_LAZY_FETCH_REMOTE}");
        if let Some(val) =
            crate::gix_read::config_get(self.repo.root(), &format!("{section}.promisor"))
        {
            if val.as_deref() == Some("true") {
                return Ok(());
            }
            self.config_set_entries(&[
                ("remote", Some(NO_LAZY_FETCH_REMOTE), "skipFetchAll", "true"),
                (
                    "remote",
                    Some(NO_LAZY_FETCH_REMOTE),
                    "skipDefaultUpdate",
                    "true",
                ),
                ("remote", Some(NO_LAZY_FETCH_REMOTE), "promisor", "true"),
            ])?;
            return Ok(());
        }
        let root = self.repo.root().to_owned();
        let stamp = config_stamp(self.repo);
        if let Some(stamp) = stamp.as_ref()
            && let Some(cached) = meta_cache()
                .no_lazy_fetch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&root)
            && cached.stamp == *stamp
            && cached.value
        {
            return Ok(());
        }
        if self.config_get(&format!("{section}.promisor"))?.as_deref() == Some("true") {
            if let Some(before) = stamp
                && config_stamp(self.repo).as_ref() == Some(&before)
            {
                meta_cache()
                    .no_lazy_fetch
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        root,
                        CachedBool {
                            stamp: before,
                            value: true,
                        },
                    );
            }
            return Ok(());
        }
        self.config_set_entries(&[
            ("remote", Some(NO_LAZY_FETCH_REMOTE), "skipFetchAll", "true"),
            (
                "remote",
                Some(NO_LAZY_FETCH_REMOTE),
                "skipDefaultUpdate",
                "true",
            ),
            ("remote", Some(NO_LAZY_FETCH_REMOTE), "promisor", "true"),
        ])?;
        if let Some(after) = config_stamp(self.repo) {
            meta_cache()
                .no_lazy_fetch
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    root,
                    CachedBool {
                        stamp: after,
                        value: true,
                    },
                );
        }
        Ok(())
    }

    /// Make `commit`'s whole tree present (not its values): a commit fetched
    /// without trees (`--filter=tree:0`), or one whose trees a fetch left
    /// out because the server counted them as reachable from a commit whose
    /// trees this clone never fetched, gets its tree and subtrees in one
    /// fetch of the tree's id. Nothing is fetched when they are here.
    fn complete_tree(&self, remote: &str, commit: &str) -> Result<(), GitError> {
        if self.complete_tree_deferred(remote, commit)? {
            self.mark_complete(commit);
        }
        Ok(())
    }

    /// Verify (and if necessary fetch) `commit`'s whole tree without writing
    /// to SQLite. Returns `Ok(true)` when `commit` was just verified complete
    /// and is not yet recorded in `vci_complete` so the caller may either
    /// coalesce the `vci_complete` write into a later transaction or persist
    /// it via [`Self::mark_complete`].
    fn complete_tree_deferred(&self, remote: &str, commit: &str) -> Result<bool, GitError> {
        // Checked complete before (2.7.19): trees the refs reach stay.
        // Read `vci_complete` once on a read-only connection to answer both
        // `known_complete` and `complete_by_diff` without opening a RW DB.
        let complete = self.complete_commits_ro();
        if complete.iter().any(|c| c == commit) {
            return Ok(false);
        }
        if !complete.is_empty() && self.complete_by_diff_with(commit, &complete) {
            return Ok(true);
        }
        self.complete_tree_walk(remote, commit)?;
        Ok(true)
    }

    /// Commits recorded complete in `vci_complete` on a read-only connection,
    /// without creating tables or touching the WAL.
    fn complete_commits_ro(&self) -> Vec<String> {
        let Ok(Some((_, db))) = self.db_ro() else {
            return Vec::new();
        };
        let Ok(mut stmt) = db.prepare("SELECT commit_id FROM vci_complete") else {
            return Vec::new();
        };
        stmt.query_map([], |r| r.get::<_, String>(0))
            .ok()
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Whether `commit`'s tree is complete, from a walk of the objects it
    /// reaches that the commits recorded complete (and still named by a
    /// metadata ref: a CI cache keeps the refs' trees, not every tree it once
    /// had) do not reach: only the new trees are visited (2.7.19: listing
    /// the whole tree took 1.3-4.9 s a fetch on vex's 490,000 objects).
    /// `false` sends the caller to the full check.
    fn complete_by_diff_with(&self, commit: &str, complete: &[String]) -> bool {
        if complete.is_empty() {
            return false;
        }
        let named: BTreeSet<String> =
            if let Some(refs) = crate::gix_read::refs_under(self.repo.root(), "refs/meta/") {
                refs.into_values().collect()
            } else {
                let Ok(refs) = self
                    .repo
                    .git()
                    .args(["for-each-ref", "--format=%(objectname)", "refs/meta/"])
                    .run_str()
                else {
                    return false;
                };
                refs.lines().map(|l| l.trim().to_owned()).collect()
            };
        // Ancestors only: a descendant's trees being complete says nothing
        // about this commit's (a first fetch takes the older commits without
        // their trees).
        let known: Vec<&String> = complete
            .iter()
            .filter(|c| named.contains(c.as_str()))
            .filter(|c| c.as_str() != commit && self.is_ancestor(c, commit).unwrap_or(false))
            .collect();
        if known.is_empty() {
            return false;
        }
        // Fast path: if diffing from any known-complete ancestor visits only
        // locally present subtrees (skipping equal subtrees in O(1)), then
        // `commit`'s tree is complete without spawning `git rev-list`.
        if known
            .iter()
            .any(|k| crate::gix_read::diff_commits_raw(self.repo.root(), Some(k), commit).is_some())
        {
            return true;
        }
        // The objects `commit` reaches that the complete commits do not:
        // its new trees, however many; a `diff-tree` against one of them
        // took 14 s on vex once hundreds of pushes separated them (2.7.27).
        let mut git = self.repo.git().args([
            "rev-list",
            "--objects",
            "--missing=print",
            "--no-object-names",
            "--filter=blob:none",
            commit,
            "--not",
        ]);
        for c in known {
            git = git.arg(c);
        }
        match git.env("GIT_NO_LAZY_FETCH", "1").run_str() {
            Ok(out) => !out.lines().any(|l| l.starts_with('?')),
            Err(_) => false,
        }
    }

    /// Whether this store recorded `commit`'s tree as complete.
    fn known_complete(&self, commit: &str) -> bool {
        let Ok(Some((_, db))) = self.db_ro() else {
            return false;
        };
        db.query_row(
            "SELECT 1 FROM vci_complete WHERE commit_id = ?1",
            [commit],
            |_| Ok(()),
        )
        .is_ok()
    }

    fn known_complete_on(db: &rusqlite::Connection, commit: &str) -> bool {
        db.query_row(
            "SELECT 1 FROM vci_complete WHERE commit_id = ?1",
            [commit],
            |_| Ok(()),
        )
        .is_ok()
    }

    fn mark_complete_in_tx(tx: &rusqlite::Connection, commit: &str) -> rusqlite::Result<()> {
        Self::complete_schema(tx)?;
        tx.execute(
            "INSERT OR REPLACE INTO vci_complete (commit_id, at) VALUES (?1, ?2)",
            rusqlite::params![commit, now_ms()],
        )?;
        let count: i64 = tx.query_row("SELECT count(*) FROM vci_complete", [], |r| r.get(0))?;
        if count > 64 {
            // The newest few are what later fetches ask about.
            tx.execute(
                "DELETE FROM vci_complete WHERE commit_id NOT IN \
                 (SELECT commit_id FROM vci_complete ORDER BY at DESC LIMIT 64)",
                [],
            )?;
        }
        Ok(())
    }

    fn mark_complete(&self, commit: &str) {
        let Ok(Some((_, mut db))) = self.db_rw() else {
            return;
        };
        let Ok(tx) = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) else {
            return;
        };
        if Self::mark_complete_in_tx(&tx, commit).is_ok() {
            let _ = tx.commit();
        }
    }

    fn complete_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vci_complete (commit_id TEXT PRIMARY KEY, at INTEGER NOT NULL);",
        )
    }

    fn complete_tree_walk(&self, remote: &str, commit: &str) -> Result<(), GitError> {
        // The commit's own record (`<commit>^{tree}` wants the tree there).
        let tree = match crate::gix_read::commit_tree(self.repo.root(), commit) {
            Some(Some(t)) => t,
            _ => {
                let raw = self
                    .repo
                    .git()
                    .args(["cat-file", "commit", commit])
                    .env("GIT_NO_LAZY_FETCH", "1")
                    .run_str()?;
                raw.lines()
                    .next()
                    .and_then(|l| l.strip_prefix("tree "))
                    .filter(|t| is_oid(t))
                    .ok_or_else(|| GitError::Parse(format!("no tree in commit {commit}")))?
                    .to_owned()
            }
        };
        // Which trees are missing, by `rev-list --missing=print`, which never
        // asks the promisor (2.7.6: `ls-tree -r -d` did on git before 2.44,
        // about 11 s each time it met a missing subtree on vex's runners,
        // twice a fetch).
        // (A root tree that is not here fails the walk.)
        let missing = || -> Result<BTreeSet<String>, GitError> {
            Ok(self
                .missing_trees(&tree)
                .unwrap_or_else(|_| BTreeSet::from([tree.clone()])))
        };
        let mut gone = missing()?;
        if gone.is_empty() {
            return Ok(());
        }
        // A fetch of the tree's id can leave subtrees out (2.1.15: GitHub
        // served vex's 108,000-tree tip without 12 of them, twice in CI and
        // on a laptop, and served each of the 12 when asked by id): fetch
        // the missing ones by id until none is.
        for _ in 0..=COMPLETE_TREE_ROUNDS {
            self.fetch_objects(remote, &gone.iter().collect::<Vec<_>>())?;
            gone = missing()?;
            if gone.is_empty() {
                return Ok(());
            }
        }
        Err(GitError::Meta(format!(
            "the tree of metadata commit {commit} is incomplete after fetching it from {remote}"
        )))
    }

    /// The subtrees of `tree` this clone does not have (values left out).
    fn missing_trees(&self, tree: &str) -> Result<BTreeSet<String>, GitError> {
        if let Some(missing) = crate::gix_read::missing_trees(self.repo.root(), tree) {
            return Ok(missing);
        }
        let out = self
            .repo
            .git()
            .args([
                "rev-list",
                "--objects",
                "--missing=print",
                "--no-object-names",
                "--filter=blob:none",
                tree,
            ])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_str()?;
        Ok(out
            .lines()
            .filter_map(|l| l.strip_prefix('?'))
            .map(|o| o.trim().to_owned())
            .filter(|o| is_oid(o))
            .collect())
    }

    /// Make the blobs `oids` present, fetching the missing ones from
    /// `remote`: (the ones present now, how many were downloaded, why the
    /// fetch failed).
    fn ensure_blobs(
        &self,
        remote: &str,
        oids: &BTreeSet<String>,
    ) -> Result<(BTreeSet<String>, usize, Option<String>), GitError> {
        self.ensure_blobs_with(remote, oids, true)
    }

    /// [`AttestStore::ensure_blobs`]; without `consolidate`, the packs the
    /// fetch adds are left for a later fetch to merge (one that runs while
    /// other threads read the object database).
    fn ensure_blobs_with(
        &self,
        remote: &str,
        oids: &BTreeSet<String>,
        consolidate: bool,
    ) -> Result<(BTreeSet<String>, usize, Option<String>), GitError> {
        if let Ok(store_dir) = self.store_dir()
            && all_verified_in_prefetch_pack(store_dir.as_std_path(), oids)
        {
            return Ok((oids.clone(), 0, None));
        }
        let mut have = self.present(oids)?;
        let missing: BTreeSet<String> = oids.difference(&have).cloned().collect();
        if missing.is_empty() {
            return Ok((have, 0, None));
        }
        let missing_list: Vec<&String> = missing.iter().collect();
        let fetched = if consolidate {
            self.fetch_blobs(remote, &missing_list)
        } else {
            VALUE_ROUND_TRIPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.fetch_blobs_unpacked(remote, &missing_list, true)
        };
        let error = fetched.err().map(|e| e.to_string());
        let now = self.present(&missing)?;
        let fetched = now.len();
        have.extend(now);
        Ok((have, fetched, error))
    }

    /// [`AttestStore::ensure_blobs`] of `oids` and, in the same round trip,
    /// of `beside` ([`AttestStore::fetch_blobs_beside`]): (the blobs of
    /// either present now, how many of `oids` were downloaded, why their
    /// fetch failed, the same two for `beside`).
    #[allow(clippy::type_complexity)]
    fn ensure_blobs_beside_with_local(
        &self,
        remote: &str,
        oids: &BTreeSet<String>,
        beside: &BTreeSet<String>,
        local_only: &BTreeSet<String>,
    ) -> Result<
        (
            BTreeSet<String>,
            usize,
            Option<String>,
            usize,
            Option<String>,
        ),
        GitError,
    > {
        if beside.is_empty() && local_only.is_empty() {
            let (have, fetched, error) = self.ensure_blobs(remote, oids)?;
            return Ok((have, fetched, error, 0, None));
        }
        let main_and_beside: BTreeSet<String> = oids.union(beside).cloned().collect();
        if let Ok(store_dir) = self.store_dir()
            && let Some(verified_local) = verified_in_prefetch_pack_with_local(
                store_dir.as_std_path(),
                &main_and_beside,
                local_only,
            )
        {
            if local_only.is_empty() {
                return Ok((main_and_beside, 0, None, 0, None));
            }
            let mut have = main_and_beside;
            let unverified_local: BTreeSet<String> =
                local_only.difference(&verified_local).cloned().collect();
            have.extend(verified_local);
            if !unverified_local.is_empty() {
                have.extend(self.present(&unverified_local)?);
            }
            return Ok((have, 0, None, 0, None));
        }
        let all: BTreeSet<String> = main_and_beside.union(local_only).cloned().collect();
        let mut have = self.present(&all)?;
        let missing: Vec<&String> = oids.iter().filter(|o| !have.contains(*o)).collect();
        let extra: Vec<&String> = beside.iter().filter(|o| !have.contains(*o)).collect();
        // `beside` only rides on a round trip `oids` makes anyway, and
        // `local_only` never triggers any network fetch.
        if missing.is_empty() {
            return Ok((have, 0, None, 0, None));
        }
        let (main, side) = self.fetch_blobs_beside(remote, &missing, &extra);
        let now = self.present(&missing.iter().chain(&extra).map(|o| (*o).clone()).collect())?;
        let fetched = missing.iter().filter(|o| now.contains(**o)).count();
        let extra_fetched = extra.iter().filter(|o| now.contains(**o)).count();
        have.extend(now);
        Ok((
            have,
            fetched,
            main.err().map(|e| e.to_string()),
            extra_fetched,
            side.err().map(|e| e.to_string()),
        ))
    }

    /// The contents of the blobs `oids` that can be read.
    fn read_blobs(&self, oids: &BTreeSet<String>) -> Result<BTreeMap<String, Vec<u8>>, GitError> {
        if oids.is_empty() {
            return Ok(BTreeMap::new());
        }
        if let Some(blobs) = crate::gix_read::read_blobs(self.repo.root(), oids) {
            return Ok(blobs);
        }
        let mut out = BTreeMap::new();
        // Only what the object database holds is asked for (2.6.2): `git
        // cat-file` before 2.44 dies on an object the clone lacks, and each
        // start costs seconds in a large repository.
        let wanted: Vec<String> = oids.iter().cloned().collect();
        let present = present_objects(self.repo.root(), &wanted)?;
        let mut cat = CatFile::start(self.repo.root())?;
        for o in oids.iter().filter(|o| present.contains(*o)) {
            match cat.blob(o) {
                Ok(b) => {
                    out.insert(o.clone(), b);
                }
                Err((true, _)) => {}
                Err((false, _)) => cat = CatFile::start(self.repo.root())?,
            }
        }
        Ok(out)
    }

    /// Every blob of `commit`'s tree.
    fn tree_blobs(&self, commit: &str) -> Result<BTreeSet<String>, GitError> {
        let listing = if let Some(Some(tree)) =
            crate::gix_read::commit_tree(self.repo.root(), commit)
            && let Some(l) = crate::gix_read::ls_tree_recursive(self.repo.root(), &tree)
        {
            l
        } else {
            self.repo
                .git()
                .args(["ls-tree", "-r", "-z", "--full-tree"])
                .arg(format!("{commit}^{{tree}}"))
                .run()?
        };
        Ok(split_ls_tree(&listing)
            .into_iter()
            .filter(|(_, kind, _, _)| *kind == b"blob")
            .map(|(_, _, oid, _)| String::from_utf8_lossy(oid).into_owned())
            .collect())
    }

    /// Fetch every blob git-meta's own merge of these commits reads (it
    /// reads every value of the trees it merges, through gix, which never
    /// fetches a missing object).
    fn hydrate_trees(&self, remote: &str, commits: &[&str]) -> Result<usize, GitError> {
        let mut oids = BTreeSet::new();
        for c in commits {
            self.complete_tree(remote, c)?;
            oids.extend(self.tree_blobs(c)?);
        }
        let (have, fetched, error) = self.ensure_blobs(remote, &oids)?;
        if let Some(e) = error
            && have.len() < oids.len()
        {
            return Err(GitError::Meta(format!(
                "fetching the {} value(s) git-meta's merge reads: {e}",
                oids.len() - have.len()
            )));
        }
        Ok(fetched)
    }

    /// The empty tree's id (written if needed).
    fn empty_tree(&self) -> Result<String, GitError> {
        parse_oid(&self.repo.git().args(["mktree", "-z"]).run_with_stdin(b"")?)
    }

    // ---- remotes ---------------------------------------------------------

    /// The metadata namespace (`meta.namespace`, default `meta`).
    fn namespace(&self) -> Result<String, GitError> {
        if let Some(val) = crate::gix_read::config_get(self.repo.root(), "meta.namespace") {
            return Ok(val
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "meta".to_owned()));
        }
        let root = self.repo.root().to_owned();
        let stamp = config_stamp(self.repo);
        if let Some(stamp) = stamp.as_ref()
            && let Some(cached) = meta_cache()
                .namespaces
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&root)
            && cached.stamp == *stamp
        {
            return Ok(cached.value.clone());
        }
        let ns = self
            .config_get("meta.namespace")?
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "meta".to_owned());
        // Cache only when config stayed the same across the git read.
        if let Some(before) = stamp
            && config_stamp(self.repo).as_ref() == Some(&before)
        {
            meta_cache()
                .namespaces
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    root,
                    CachedNamespace {
                        stamp: before,
                        value: ns.clone(),
                    },
                );
        }
        Ok(ns)
    }

    fn config_get(&self, key: &str) -> Result<Option<String>, GitError> {
        if let Some(val) = crate::gix_read::config_get(self.repo.root(), key) {
            return Ok(val);
        }
        let (describe, out) = self
            .repo
            .git()
            .args(["config", "--get", key])
            .output_described()?;
        match out.status.code() {
            Some(0) => Ok(Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())),
            Some(1) => Ok(None),
            _ => Err(command_error(&describe, &out)),
        }
    }

    fn invalidate_meta_config_cache(&self) {
        let root = self.repo.root();
        let cache = meta_cache();
        cache
            .namespaces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(root);
        cache
            .remotes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(root);
        cache
            .no_lazy_fetch
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(root);
    }

    fn invalidate_config_cache(&self) {
        // The stamp check also drops a stale entry. Clearing here covers a
        // write whose config files this process cannot fingerprint.
        crate::gix_read::refresh_config_scope(self.repo.root());
        self.invalidate_meta_config_cache();
    }

    fn config_set_entries(
        &self,
        entries: &[(&str, Option<&str>, &str, &str)],
    ) -> Result<(), GitError> {
        if crate::gix_read::config_set_entries(self.repo.root(), entries).is_some() {
            // `gix_read::config_set_entries` already patched the cached
            // `config_repo` in memory (or invalidated it on fallback).
            self.invalidate_meta_config_cache();
            return Ok(());
        }
        for (section, sub, key, value) in entries {
            let full_key = match sub {
                Some(s) => format!("{section}.{s}.{key}"),
                None => format!("{section}.{key}"),
            };
            self.repo.git().args(["config", &full_key, value]).run()?;
        }
        self.invalidate_config_cache();
        Ok(())
    }

    /// `(name, url, meta, side)` for every configured remote.
    fn remotes(&self) -> Result<Vec<(String, String, bool, bool)>, GitError> {
        if let Some(remotes) = crate::gix_read::remotes_config(self.repo.root()) {
            return Ok(remotes);
        }
        let root = self.repo.root().to_owned();
        let stamp = config_stamp(self.repo);
        if let Some(stamp) = stamp.as_ref()
            && let Some(cached) = meta_cache()
                .remotes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&root)
            && cached.stamp == *stamp
        {
            return Ok(cached.value.clone());
        }
        let remotes = self.remotes_uncached()?;
        // Cache only when config stayed the same across the git read.
        if let Some(before) = stamp
            && config_stamp(self.repo).as_ref() == Some(&before)
        {
            meta_cache()
                .remotes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    root,
                    CachedRemotes {
                        stamp: before,
                        value: remotes.clone(),
                    },
                );
        }
        Ok(remotes)
    }

    fn remotes_uncached(&self) -> Result<Vec<(String, String, bool, bool)>, GitError> {
        if let Some(remotes) = crate::gix_read::remotes_config(self.repo.root()) {
            return Ok(remotes);
        }
        let (describe, out) = self
            .repo
            .git()
            .args([
                "config",
                "-z",
                "--get-regexp",
                r"^remote\..*\.(url|meta|metaside)$",
            ])
            .output_described()?;
        if out.status.code() == Some(1) {
            return Ok(Vec::new());
        }
        if !out.status.success() {
            return Err(command_error(&describe, &out));
        }
        let mut map: BTreeMap<String, (String, bool, bool)> = Default::default();
        for rec in out.stdout.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let rec = String::from_utf8_lossy(rec);
            let (k, v) = rec.split_once('\n').unwrap_or((&rec, ""));
            let Some(rest) = k.strip_prefix("remote.") else {
                continue;
            };
            let Some((name, field)) = rest.rsplit_once('.') else {
                continue;
            };
            let e = map.entry(name.to_owned()).or_default();
            let truthy = matches!(v.trim(), "true" | "yes" | "on" | "1" | "");
            match field {
                "url" => e.0 = v.to_owned(),
                "meta" => e.1 = truthy,
                "metaside" => e.2 = truthy,
                _ => {}
            }
        }
        Ok(map.into_iter().map(|(n, (u, m, s))| (n, u, m, s)).collect())
    }

    /// Resolve (and if needed configure) the git-meta remote to exchange
    /// attestations with, and return its name.
    ///
    /// * `None`: the first primary metadata remote (`remote.<name>.meta =
    ///   true`); with none configured, one named `meta` is configured from the
    ///   `url:` in `.git-meta`, else from `origin`'s URL. A `.git-meta` URL
    ///   comes from the checkout, so it must be an https, http, ssh, git or
    ///   file URL, an scp-like address or a path (no remote helpers such as
    ///   `fd::` or `ext::`).
    /// * `Some(name)` of a metadata remote: that remote.
    /// * `Some(name)` of another remote (such as `origin`), or a URL / path: a
    ///   metadata remote with that URL (configured if there is none).
    pub fn ensure_remote(&self, spec: Option<&str>) -> Result<String, GitError> {
        if let Some(s) = spec {
            validate::remote(s)?;
        }
        let remotes = self.remotes()?;
        let url = match spec {
            None => {
                if let Some((n, ..)) = remotes
                    .iter()
                    .find(|r| r.2 && !r.3)
                    .or_else(|| remotes.iter().find(|r| r.2))
                {
                    return Ok(n.clone());
                }
                let from_file = match self.repo.work_tree() {
                    Some(root) => read_setup_url(&root.join(SETUP_FILE))?,
                    None => None,
                };
                if let Some(u) = &from_file {
                    validate::setup_url(u)?;
                }
                match from_file.or_else(|| {
                    remotes
                        .iter()
                        .find(|r| r.0 == "origin" && !r.1.is_empty())
                        .map(|r| r.1.clone())
                }) {
                    Some(u) => u,
                    None => {
                        return Err(GitError::NoMetaRemote(format!(
                            "no git-meta remote is configured, there is no {SETUP_FILE} file and no origin remote; run `vci init --meta-url <url>` or `git meta remote add <url>`"
                        )));
                    }
                }
            }
            Some(s) => match remotes.iter().find(|r| r.0 == s) {
                Some((n, _, true, _)) => return Ok(n.clone()),
                Some((_, u, false, _)) if !u.is_empty() => u.clone(),
                Some(_) => {
                    return Err(GitError::NoMetaRemote(format!("remote {s:?} has no URL")));
                }
                None => s.to_owned(),
            },
        };
        if let Some((n, ..)) = remotes.iter().find(|r| r.2 && r.1 == url) {
            return Ok(n.clone());
        }
        self.add_remote(&url, &remotes)
    }

    /// The names of the configured git remotes (metadata remotes or not).
    pub fn remote_names(&self) -> Result<Vec<String>, GitError> {
        Ok(self.remotes()?.into_iter().map(|r| r.0).collect())
    }

    /// The URL of a configured remote.
    pub fn remote_url(&self, name: &str) -> Result<Option<String>, GitError> {
        Ok(self
            .remotes()?
            .into_iter()
            .find(|r| r.0 == name)
            .map(|r| r.1))
    }

    /// Configure a metadata remote for `url` the way `git meta remote add`
    /// does (minus its starter commit; never as a promisor remote, see the
    /// module docs).
    fn add_remote(
        &self,
        url: &str,
        remotes: &[(String, String, bool, bool)],
    ) -> Result<String, GitError> {
        let taken = |n: &str| remotes.iter().any(|r| r.0 == n);
        let name = [DEFAULT_REMOTE_NAME.to_owned(), "vci-meta".to_owned()]
            .into_iter()
            .chain((2..100).map(|i| format!("vci-meta-{i}")))
            .find(|n| !taken(n))
            .ok_or_else(|| GitError::NoMetaRemote("no free remote name".into()))?;
        let side = remotes.iter().any(|r| r.2 && !r.3);
        let ns = self.namespace()?;
        let tracking = if side {
            format!("refs/{ns}/remotes/{name}/main")
        } else {
            format!("refs/{ns}/remotes/main")
        };
        let fetch_spec = format!("+refs/{ns}/main:{tracking}");
        let mut entries = vec![
            ("remote", Some(name.as_str()), "url", url),
            ("remote", Some(name.as_str()), "fetch", fetch_spec.as_str()),
            ("remote", Some(name.as_str()), "meta", "true"),
        ];
        if side {
            entries.push(("remote", Some(name.as_str()), "metaside", "true"));
        }
        if self
            .config_get(&format!("remote.{NO_LAZY_FETCH_REMOTE}.promisor"))?
            .as_deref()
            != Some("true")
        {
            entries.push(("remote", Some(NO_LAZY_FETCH_REMOTE), "skipFetchAll", "true"));
            entries.push((
                "remote",
                Some(NO_LAZY_FETCH_REMOTE),
                "skipDefaultUpdate",
                "true",
            ));
            entries.push(("remote", Some(NO_LAZY_FETCH_REMOTE), "promisor", "true"));
        }
        self.config_set_entries(&entries)?;
        Ok(name)
    }

    /// The local tracking ref of a metadata remote.
    /// The file recording the tip of `tracking` last materialized into this
    /// repository's store (in the common git directory, next to the store).
    fn materialized_marker(&self, tracking: &str) -> Result<Utf8PathBuf, GitError> {
        let name: String = tracking
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        Ok(self
            .store_dir()?
            .join(format!("{MATERIALIZED_PREFIX}{name}")))
    }

    /// The file listing the tips noted before fetches that did not finish
    /// their merge, beside `marker` (see [`UNMERGED_SUFFIX`]).
    fn unmerged_tips_file(marker: &Utf8Path) -> Utf8PathBuf {
        Utf8PathBuf::from(format!("{marker}{UNMERGED_SUFFIX}"))
    }

    fn tracking_ref(&self, name: &str, ns: &str) -> Result<String, GitError> {
        let side = self.remotes()?.iter().any(|r| r.0 == name && r.2 && r.3);
        Ok(if side {
            format!("refs/{ns}/remotes/{name}/main")
        } else {
            format!("refs/{ns}/remotes/main")
        })
    }

    fn read_ref(&self, refname: &str) -> Result<Option<String>, GitError> {
        if let Some(oid) = crate::gix_read::read_ref_commit(self.repo.root(), refname) {
            return Ok(oid);
        }
        let (describe, out) = self
            .repo
            .git()
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{refname}^{{commit}}"))
            .output_described()?;
        if out.status.success() {
            return parse_oid(&out.stdout).map(Some);
        }
        if out.status.code() == Some(1) {
            return Ok(None);
        }
        Err(command_error(&describe, &out))
    }

    fn read_refs(&self, refnames: &[&str]) -> Result<Vec<Option<String>>, GitError> {
        if let Some(oids) = crate::gix_read::read_refs_commits(self.repo.root(), refnames) {
            return Ok(oids);
        }
        refnames.iter().map(|r| self.read_ref(r)).collect()
    }

    fn commit_tree_oid(&self, commit: &str) -> Result<String, GitError> {
        if let Some(Some(tree)) = crate::gix_read::commit_tree(self.repo.root(), commit) {
            return Ok(tree);
        }
        self.repo.tree_of(commit)
    }

    /// Delete each of `refnames` that names an object this clone lacks (or
    /// one that is not a commit), with a warning (2.10).
    ///
    /// Such a ref (a CI cache restored with its refs but not every object
    /// they name, a copy made by hand) failed every `git fetch` (git checks
    /// every ref: `fatal: bad object refs/meta/local/main`) and every
    /// serialization, so the clone could neither fetch nor push until the
    /// ref was removed by hand. The store holds the values: without the
    /// local ref, the next serialization writes the whole store as a new
    /// local metadata commit, merged with the remote's tip as any local
    /// history is; without the tracking ref, the fetch takes the remote's
    /// tip again. One `git cat-file` for all of them when they are fine.
    fn drop_unreadable_refs(&self, refnames: &[&str], report: &mut Report) -> Result<(), GitError> {
        if let Some(bad) = crate::gix_read::unreadable_refs(self.repo.root(), refnames) {
            for (refname, named) in bad {
                self.cas_ref(
                    &refname,
                    None,
                    &named,
                    "vci: drop a ref naming an object this clone lacks",
                )?;
                report.warn(format!(
                    "{refname} named {named}, which this clone does not have (a cache restored without it?): deleted it, as every fetch and push failed on it"
                ));
            }
            return Ok(());
        }
        let input: String = refnames.iter().map(|r| format!("{r}\n")).collect();
        let out = self
            .repo
            .git()
            .args(["cat-file", "--batch-check=%(objecttype)"])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_with_stdin(input.as_bytes())?;
        let types: Vec<String> = String::from_utf8_lossy(&out)
            .lines()
            .map(str::to_owned)
            .collect();
        for (i, refname) in refnames.iter().enumerate() {
            if types.get(i).map(String::as_str) == Some("commit") {
                continue;
            }
            // Missing (no such ref, or its object is not here), or not a
            // commit: the ref's own value, when there is one.
            let (_, raw) = self
                .repo
                .git()
                .args(["rev-parse", "--verify", "--quiet", refname])
                .env("GIT_NO_LAZY_FETCH", "1")
                .output_described()?;
            if !raw.status.success() {
                continue;
            }
            let Ok(named) = parse_oid(&raw.stdout) else {
                continue;
            };
            if self.read_ref(refname)?.is_some() {
                continue;
            }
            self.cas_ref(
                refname,
                None,
                &named,
                "vci: drop a ref naming an object this clone lacks",
            )?;
            report.warn(format!(
                "{refname} named {named}, which this clone does not have (a cache restored without it?): deleted it, as every fetch and push failed on it"
            ));
        }
        Ok(())
    }

    fn update_ref(&self, refname: &str, new: &str, why: &str) -> Result<(), GitError> {
        if crate::gix_read::update_ref(self.repo.root(), refname, new, why).is_some() {
            return Ok(());
        }
        self.repo
            .git()
            .args(["update-ref", "-m", why, refname, new])
            .run()?;
        Ok(())
    }

    /// Point `refname` at `new` if it still points at `old` (`None`: delete).
    fn cas_ref(
        &self,
        refname: &str,
        new: Option<&str>,
        old: &str,
        why: &str,
    ) -> Result<(), GitError> {
        if let Some(res) = crate::gix_read::cas_ref(self.repo.root(), refname, new, old, why) {
            return res.map_err(GitError::Meta);
        }
        let git = self.repo.git();
        match new {
            Some(n) => git.args(["update-ref", "-m", why, refname, n, old]).run()?,
            None => git
                .args(["update-ref", "-m", why, "-d", refname, old])
                .run()?,
        };
        Ok(())
    }

    fn is_ancestor(&self, a: &str, b: &str) -> Result<bool, GitError> {
        if let Some(ans) = crate::gix_read::is_ancestor(self.repo.root(), a, b) {
            return Ok(ans);
        }
        let (describe, out) = self
            .repo
            .git()
            .args(["merge-base", "--is-ancestor", a, b])
            .output_described()?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(command_error(&describe, &out)),
        }
    }

    /// Parse `commit`'s tree as git-meta does, leaving out entries git-meta
    /// cannot read (a name that is not UTF-8 fails git-meta's whole parse; a
    /// target it cannot serialize fails every later serialization).
    /// The keys `commit`'s tree holds, from its paths (see [`KeySnapshot`]).
    fn snapshot_keys(&self, commit: &str) -> Result<KeySnapshot, GitError> {
        Ok(self.snapshot_keys_with_preloaded(commit, None, true)?.0)
    }

    /// Snapshot `commit`'s keys without writing `vci_tree_listing` to SQLite,
    /// returning `(snap, Some((commit, tree, listing)))` when the listing was
    /// freshly computed so the caller can persist it inside an existing write
    /// transaction.
    #[allow(clippy::type_complexity)]
    fn snapshot_keys_deferred(
        &self,
        commit: &str,
    ) -> Result<(KeySnapshot, Option<(String, String, Vec<u8>)>), GitError> {
        self.snapshot_keys_with_preloaded(commit, None, false)
    }

    #[allow(clippy::type_complexity)]
    fn snapshot_keys_with_preloaded(
        &self,
        commit: &str,
        preloaded: Option<(&str, &[u8])>,
        persist_listing: bool,
    ) -> Result<(KeySnapshot, Option<(String, String, Vec<u8>)>), GitError> {
        if preloaded.is_none()
            && let Some(snap) = cached_snapshot(self.repo.root(), commit)
        {
            return Ok((snap.as_ref().clone(), None));
        }
        let owned_listing: Option<Vec<u8>>;
        let (tree, listing): (String, &[u8]) = match preloaded {
            Some((tree, listing)) => {
                if persist_listing {
                    self.store_tree_listing(commit, tree, listing);
                }
                owned_listing = None;
                (tree.to_owned(), listing)
            }
            None => {
                let tree = self.commit_tree_oid(commit)?;
                // The listing of the tree listed last time, brought up to date by
                // the difference between the two (2.7.31: `ls-tree -r` of vex's
                // 50,000 entries took about a second on every fetch; the entries
                // that change between two fetches are a few hundred).
                let l = match self.cached_tree_listing(commit, &tree, persist_listing) {
                    Some(l) => l,
                    None => {
                        let l = match crate::gix_read::ls_tree_recursive(self.repo.root(), &tree) {
                            Some(l) => l,
                            None => self
                                .repo
                                .git()
                                .args(["ls-tree", "-r", "-z", "--full-tree", &tree])
                                .run()?,
                        };
                        if persist_listing {
                            self.store_tree_listing(commit, &tree, &l);
                        }
                        l
                    }
                };
                owned_listing = Some(l);
                (tree, owned_listing.as_deref().unwrap_or(&[]))
            }
        };
        let records = split_ls_tree(listing);
        let mut bad = Vec::new();
        let mut kept = Vec::with_capacity(records.len());
        let mut values = BTreeSet::new();
        let mut value_blobs = BTreeMap::new();
        let mut tombstones = BTreeSet::new();
        let mut tombstone_blobs = BTreeMap::new();
        let mut manifest_blobs = BTreeMap::new();
        let mut object_blobs = BTreeMap::new();
        let mut others = Vec::new();
        let mut non_canonical: Option<String> = None;
        let mut parts: Vec<&str> = Vec::with_capacity(8);
        // Cache `TargetType -> value -> Option<base_path>` so target parsing
        // and SHA-1 sharding run once per unique target without per-entry key
        // clones on cache hit.
        let mut target_base_cache: std::collections::HashMap<
            TargetType,
            std::collections::HashMap<String, Option<String>>,
        > = std::collections::HashMap::new();
        for (mode, _, oid, path) in &records {
            let oid_str = || String::from_utf8_lossy(oid).into_owned();
            let reason = match std::str::from_utf8(path) {
                Err(_) => Some("name is not UTF-8"),
                Ok(p) => {
                    parts.clear();
                    parts.extend(p.split('/'));
                    match parse_path_parts(&parts) {
                        Ok((ty, value, key_parts)) => {
                            let base_opt = if let Some(cached) = target_base_cache
                                .get(&ty)
                                .and_then(|by_val| by_val.get(value.as_str()))
                            {
                                cached.as_deref()
                            } else {
                                let computed = if valid_target(&ty, &value) {
                                    let target = Target::from_parts(
                                        ty.clone(),
                                        (!value.is_empty()).then(|| value.clone()),
                                    );
                                    Some(git_meta_lib::tree_paths::tree_base_path(&target))
                                } else {
                                    None
                                };
                                target_base_cache
                                    .entry(ty.clone())
                                    .or_default()
                                    .entry(value.clone())
                                    .or_insert(computed)
                                    .as_deref()
                            };
                            let Some(base) = base_opt else {
                                bad.push(format!(
                                    "{} (target git-meta cannot serialize)",
                                    String::from_utf8_lossy(path)
                                ));
                                kept.push(false);
                                continue;
                            };
                            let key = |key: String| Key {
                                target_type: ty.clone(),
                                target_value: value.clone(),
                                key,
                            };
                            match classify_key_parts(key_parts) {
                                PathKey::Value(k) => {
                                    let k = key(k);
                                    if non_canonical.is_none() {
                                        if *mode != b"100644" {
                                            non_canonical = Some(format!(
                                                "{p} (A 000000 -> {})",
                                                String::from_utf8_lossy(mode)
                                            ));
                                        } else {
                                            let is_canon = p
                                                .strip_prefix(base)
                                                .and_then(|r| r.strip_prefix('/'))
                                                .and_then(|r| r.strip_suffix("__value"))
                                                .and_then(|r| r.strip_suffix('/'))
                                                .is_some_and(|seg| {
                                                    matches_key_segments(seg, &k.key)
                                                        && git_meta_lib::types::validate_key(&k.key)
                                                            .is_ok()
                                                });
                                            if !is_canon {
                                                let target = k.to_target();
                                                let canonical = guarded(
                                                    "building a git-meta tree path",
                                                    || {
                                                        git_meta_lib::tree_paths::tree_path(
                                                            &target, &k.key,
                                                        )
                                                    },
                                                );
                                                if canonical.ok().as_deref() != Some(p) {
                                                    non_canonical = Some(format!(
                                                        "{p} (not the path git-meta writes for its key)"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    if k.target_type == TargetType::Project
                                        && let Some(root) = parse_manifest_key(&k.key)
                                    {
                                        manifest_blobs.insert(root.to_owned(), oid_str());
                                    }
                                    if k.target_type == TargetType::Project
                                        && parse_object_key(&k.key).is_some()
                                    {
                                        object_blobs.insert(k.key.clone(), oid_str());
                                    }
                                    value_blobs.insert(k.clone(), oid_str());
                                    values.insert(k);
                                }
                                PathKey::Tombstone(k) => {
                                    let k = key(k);
                                    if non_canonical.is_none() {
                                        if *mode != b"100644" {
                                            non_canonical = Some(format!(
                                                "{p} (A 000000 -> {})",
                                                String::from_utf8_lossy(mode)
                                            ));
                                        } else {
                                            let is_canon = p
                                                .strip_prefix(base)
                                                .and_then(|r| r.strip_prefix('/'))
                                                .and_then(|r| r.strip_prefix("__tombstones"))
                                                .and_then(|r| r.strip_prefix('/'))
                                                .and_then(|r| r.strip_suffix("__deleted"))
                                                .and_then(|r| r.strip_suffix('/'))
                                                .is_some_and(|seg| {
                                                    matches_key_segments(seg, &k.key)
                                                        && git_meta_lib::types::validate_key(&k.key)
                                                            .is_ok()
                                                });
                                            if !is_canon {
                                                let target = k.to_target();
                                                let canonical = guarded(
                                                    "building a git-meta tree path",
                                                    || {
                                                        git_meta_lib::tree_paths::tombstone_path(
                                                            &target, &k.key,
                                                        )
                                                    },
                                                );
                                                if canonical.ok().as_deref() != Some(p) {
                                                    non_canonical = Some(format!(
                                                        "{p} (not the path git-meta writes for its key)"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    tombstone_blobs.insert(k.clone(), oid_str());
                                    tombstones.insert(k);
                                }
                                PathKey::Other => others.push(p.to_owned()),
                            }
                            None
                        }
                        Err(_) => None,
                    }
                }
            };
            match reason {
                Some(r) => {
                    bad.push(format!("{} ({r})", String::from_utf8_lossy(path)));
                    kept.push(false);
                }
                None => kept.push(true),
            }
        }
        let clean_tree = if bad.is_empty() {
            None
        } else {
            let inproc = (|| -> Option<String> {
                let mut upserts: Vec<(&[u8], &str, &str)> = Vec::new();
                for ((mode, _kind, oid, path), _) in records.iter().zip(&kept).filter(|(_, k)| **k)
                {
                    let mode_s = std::str::from_utf8(mode).ok()?;
                    let oid_s = std::str::from_utf8(oid).ok()?;
                    upserts.push((*path, mode_s, oid_s));
                }
                crate::gix_read::write_tree_entries(self.repo.root(), None, &upserts, &[])
            })();
            match inproc {
                Some(t) => Some(t),
                None => {
                    let mut keep: Vec<u8> = Vec::new();
                    for ((mode, kind, oid, path), _) in
                        records.iter().zip(&kept).filter(|(_, k)| **k)
                    {
                        keep.extend_from_slice(mode);
                        keep.push(b' ');
                        keep.extend_from_slice(kind);
                        keep.push(b' ');
                        keep.extend_from_slice(oid);
                        keep.push(b'\t');
                        keep.extend_from_slice(path);
                        keep.push(0);
                    }
                    let dir = tempfile::tempdir()?;
                    let index = dir.path().join("index");
                    self.repo
                        .git()
                        .args(["update-index", "-z", "--index-info"])
                        .env("GIT_INDEX_FILE", &index)
                        .run_with_stdin(&keep)?;
                    let t = self
                        .repo
                        .git()
                        .args(["write-tree", "--missing-ok"])
                        .env("GIT_INDEX_FILE", &index)
                        .run()?;
                    Some(parse_oid(&t)?)
                }
            }
        };
        let tree_for_defer = tree.clone();
        let snap = KeySnapshot {
            tree,
            values,
            value_blobs,
            tombstones,
            tombstone_blobs,
            manifest_blobs,
            object_blobs,
            others,
            non_canonical,
            bad,
            clean_tree,
        };
        remember_snapshot(self.repo.root(), commit, &snap);
        let deferred = if !persist_listing {
            owned_listing.map(|l| (commit.to_owned(), tree_for_defer, l))
        } else {
            None
        };
        Ok((snap, deferred))
    }

    /// The `ls-tree -r -z` listing of `tree` (`commit`'s), from the one the
    /// store keeps (see [`AttestStore::snapshot_keys`]): as kept when it is
    /// `tree`'s, else brought up to date by `git diff-tree` from the tree it
    /// is of, when that one's commit is within [`TREE_CACHE_MAX_BEHIND`]
    /// commits (2.7.32: a diff across an evening of pushes took 6 s where a
    /// listing takes 0.9), and kept as `tree`'s. `None` when there is none
    /// or the difference is not worth taking: the caller lists the tree.
    fn cached_tree_listing(&self, commit: &str, tree: &str, persist: bool) -> Option<Vec<u8>> {
        let (_, db) = self.db_ro().ok()??;
        let (at_commit, at_tree, listing): (String, String, Vec<u8>) = db
            .query_row(
                "SELECT commit_id, tree, listing FROM vci_tree_listing LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok()?;
        drop(db);
        if !is_oid(&at_tree) || listing.is_empty() {
            return None;
        }
        if at_tree == tree {
            return Some(listing);
        }
        // Close enough to diff?
        let behind = match crate::gix_read::rev_list_count_range(
            self.repo.root(),
            &at_commit,
            commit,
            TREE_CACHE_MAX_BEHIND,
        ) {
            Some(n) => n,
            None => self
                .repo
                .git()
                .args(["rev-list", "--count"])
                .arg(format!("{at_commit}..{commit}"))
                .env("GIT_NO_LAZY_FETCH", "1")
                .run_str()
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()?,
        };
        if behind > TREE_CACHE_MAX_BEHIND {
            return None;
        }
        let raw = match crate::gix_read::diff_trees_raw(self.repo.root(), Some(&at_tree), tree) {
            Some(r) => r,
            None => self
                .repo
                .git()
                .args([
                    "diff-tree",
                    "-r",
                    "-z",
                    "--raw",
                    "--no-renames",
                    &at_tree,
                    tree,
                ])
                .env("GIT_NO_LAZY_FETCH", "1")
                .run()
                .ok()?,
        };
        let changes = Self::tree_changes(&raw)?;
        // path -> (mode, kind, oid)
        let mut rows: BTreeMap<Vec<u8>, OwnedTreeEntry> = split_ls_tree(&listing)
            .into_iter()
            .map(|(m, k, o, p)| (p.to_vec(), (m.to_vec(), k.to_vec(), o.to_vec())))
            .collect();
        for ([status, _, new_mode, oid], p) in changes {
            if status == "D" {
                rows.remove(p);
                continue;
            }
            if !is_oid(oid) {
                return None;
            }
            let kind: &[u8] = if new_mode == "160000" {
                b"commit"
            } else {
                b"blob"
            };
            rows.insert(
                p.to_vec(),
                (
                    new_mode.as_bytes().to_vec(),
                    kind.to_vec(),
                    oid.as_bytes().to_vec(),
                ),
            );
        }
        let mut out = Vec::with_capacity(listing.len() + 1024);
        for (p, (m, k, o)) in &rows {
            out.extend_from_slice(m);
            out.push(b' ');
            out.extend_from_slice(k);
            out.push(b' ');
            out.extend_from_slice(o);
            out.push(b'\t');
            out.extend_from_slice(p);
            out.push(0);
        }
        if persist {
            self.store_tree_listing(commit, tree, &out);
        }
        Some(out)
    }

    /// Keep `tree`'s (`commit`'s) `ls-tree -r -z` listing in the store (see
    /// [`AttestStore::cached_tree_listing`]), replacing the one kept.
    fn store_tree_listing(&self, commit: &str, tree: &str, listing: &[u8]) {
        let Ok(Some((_, mut db))) = self.db_rw() else {
            return;
        };
        let has_table: bool = db
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vci_tree_listing')",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if !has_table && Self::tree_cache_schema(&db).is_err() {
            return;
        }
        if let Ok(tx) = db.transaction() {
            let _ = tx.execute("DELETE FROM vci_tree_listing", []);
            let _ = tx.execute(
                "INSERT INTO vci_tree_listing (commit_id, tree, listing) VALUES (?1, ?2, ?3)",
                rusqlite::params![commit, tree, listing],
            );
            let _ = tx.commit();
        }
    }

    fn tree_cache_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vci_tree_listing (
               commit_id TEXT NOT NULL, tree TEXT NOT NULL, listing BLOB NOT NULL);",
        )
    }

    /// Parse `commit`'s tree as git-meta does (reading every value), leaving
    /// out entries git-meta cannot read.
    fn snapshot(&self, session: &Session, commit: &str) -> Result<Snapshot, GitError> {
        let KeySnapshot {
            tree, clean_tree, ..
        } = self.snapshot_keys(commit)?;
        let id = clean_tree.as_deref().unwrap_or(&tree);
        let oid = gix::ObjectId::from_hex(id.as_bytes())
            .map_err(|e| GitError::Parse(format!("object id {id}: {e}")))?;
        let mut parsed = guarded("parsing a git-meta tree", || {
            parse_tree(session.repo(), oid, "")
        })?;
        parsed.values.retain(|k, _| valid_key(k));
        parsed.tombstones.retain(|k, _| valid_key(k));
        parsed.set_tombstones.retain(|(k, _), _| valid_key(k));
        parsed.list_tombstones.retain(|(k, _), _| valid_key(k));
        Ok(Snapshot { parsed })
    }

    /// Delete store rows (values, deletion records) whose target git-meta
    /// cannot serialize: one such row (left by an earlier fetch of a
    /// malformed tree) fails every serialization. Returns how many.
    fn purge_unserializable_rows(&self) -> Result<usize, GitError> {
        let Some((path, ro)) = self.db_ro()? else {
            return Ok(0);
        };
        let tables: i64 = ro
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('metadata', 'tombstones')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&path, e))?;
        if tables < 2 {
            return Ok(0);
        }
        let bad = |conn: &rusqlite::Connection, table: &str| -> Result<Vec<i64>, GitError> {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT rowid, target_type, target_value FROM {table}"
                ))
                .map_err(|e| sql_err(&path, e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| sql_err(&path, e))?;
            let mut out = Vec::new();
            for r in rows {
                let (id, ty, value) = r.map_err(|e| sql_err(&path, e))?;
                let ok = TargetType::from_str(&ty).is_ok_and(|ty| valid_target(&ty, &value));
                if !ok {
                    out.push(id);
                }
            }
            Ok(out)
        };
        let values = bad(&ro, "metadata")?;
        let deletions = bad(&ro, "tombstones")?;
        if values.is_empty() && deletions.is_empty() {
            return Ok(0);
        }
        drop(ro);
        let Some((path, db)) = self.db_rw()? else {
            return Ok(0);
        };
        let tx = db.unchecked_transaction().map_err(|e| sql_err(&path, e))?;
        for id in &values {
            for sql in [
                "DELETE FROM list_values WHERE metadata_id = ?1",
                "DELETE FROM set_values WHERE metadata_id = ?1",
                "DELETE FROM metadata WHERE rowid = ?1",
            ] {
                tx.execute(sql, [id]).map_err(|e| sql_err(&path, e))?;
            }
        }
        for id in &deletions {
            tx.execute("DELETE FROM tombstones WHERE rowid = ?1", [id])
                .map_err(|e| sql_err(&path, e))?;
        }
        tx.commit().map_err(|e| sql_err(&path, e))?;
        Ok(values.len() + deletions.len())
    }

    /// Make the store cover `refs/<ns>/local/main`: copy in every value of
    /// that ref the store has neither a row nor a deletion record for (a new,
    /// emptied or replaced `.git/git-meta.sqlite`), and apply the ref's
    /// deletion records that are newer than the store's row. Without this,
    /// git-meta's serialization (a commit on top of that ref, built from the
    /// store alone) would delete those values for everyone on the next push.
    /// Returns how many entries were applied.
    fn cover_local_ref(
        &self,
        session: &mut Option<Session>,
        remote: &str,
        local_ref: &str,
        checkpoint: bool,
    ) -> Result<usize, GitError> {
        let Some(local) = self.read_ref(local_ref)? else {
            return Ok(0);
        };
        // 2.7.5: known to cover it already (a vex job restoring a cached
        // store spent up to 26 s here finding nothing to restore).
        if self.covered_commit().as_deref() == Some(local.as_str()) {
            return Ok(0);
        }
        let (n, covered_in_tx) =
            self.cover_local_ref_full(session, remote, local_ref, &local, checkpoint)?;
        if !covered_in_tx {
            self.set_covered_commit_opts(&local, checkpoint);
        }
        Ok(n)
    }

    fn cover_local_ref_full(
        &self,
        session: &mut Option<Session>,
        remote: &str,
        local_ref: &str,
        local: &str,
        checkpoint: bool,
    ) -> Result<(usize, bool), GitError> {
        let local = local.to_owned();
        // Promised rows are rows: the store holds those values, unread.
        let rows: BTreeMap<Key, i64> = self
            .store_rows()?
            .into_iter()
            .map(|(k, (ts, _))| (k, ts))
            .collect();
        let deleted: BTreeSet<Key> = self.deletion_records_ro()?;
        // The usual case, decided from the tree's paths alone: the store
        // holds (or deleted) every value of the ref, and every deletion the
        // ref records is one the store made itself (no row, a deletion
        // record), so nothing is restored and no value needs reading. A
        // deletion record for a key the store still holds needs its
        // timestamp, read below.
        let (keys, _) = self.snapshot_keys_with_preloaded(&local, None, false)?;
        if keys
            .tombstones
            .iter()
            .all(|k| !rows.contains_key(k) && deleted.contains(k))
            && keys
                .values
                .iter()
                .all(|k| rows.contains_key(k) || deleted.contains(k))
        {
            return Ok((0, false));
        }
        if !keys.others.is_empty() {
            // A set or list value: git-meta parses the tree, every value
            // read, so every blob of it must be here first.
            let _ = self.ensure_session(session)?;
            self.hydrate_trees(remote, &[&local])?;
            let fresh = self.session()?;
            return Ok((
                self.cover_local_ref_parsed(&fresh, &local, &rows, &deleted)?,
                false,
            ));
        }
        // From the paths: a value the store lacks becomes a row pointing at
        // the ref's blob (promised when the blob is not here); only the
        // deletion records that may apply are read (tiny blobs, fetched in
        // one batch when missing).
        let missing: BTreeMap<Key, String> = keys
            .value_blobs
            .iter()
            .filter(|(k, _)| !rows.contains_key(*k) && !deleted.contains(*k))
            .map(|(k, o)| (k.clone(), o.clone()))
            .collect();
        let candidates: BTreeMap<&Key, &String> = keys
            .tombstone_blobs
            .iter()
            .filter(|(k, _)| rows.contains_key(*k) || !deleted.contains(*k))
            .collect();
        let oids: BTreeSet<String> = candidates.values().map(|o| (*o).clone()).collect();
        let (read, error) = if oids.is_empty() {
            (BTreeMap::new(), None)
        } else if let Some(mut read) = crate::gix_read::read_blobs(self.repo.root(), &oids) {
            if read.len() == oids.len() {
                (read, None)
            } else {
                let missing_oids: BTreeSet<String> = oids
                    .iter()
                    .filter(|o| !read.contains_key(*o))
                    .cloned()
                    .collect();
                let (_, _, error) = self.ensure_blobs(remote, &missing_oids)?;
                read.extend(self.read_blobs(&missing_oids)?);
                (read, error)
            }
        } else {
            let (_, _, error) = self.ensure_blobs(remote, &oids)?;
            let read = self.read_blobs(&oids)?;
            (read, error)
        };
        let mut deletions: Vec<(&Key, Tombstone)> = Vec::new();
        let mut skipped_tombstones = 0usize;
        for (k, oid) in candidates {
            // git-meta's parse skips a record it cannot read.
            let Some(t) = read
                .get(oid)
                .and_then(|b| serde_json::from_slice::<Tombstone>(b).ok())
            else {
                if let Some(e) = &error {
                    return Err(GitError::Meta(format!(
                        "fetching the deletion records of {local_ref}: {e}"
                    )));
                }
                skipped_tombstones += 1;
                continue;
            };
            let applies = match rows.get(k) {
                Some(ts) => *ts < t.timestamp,
                None => !deleted.contains(k),
            };
            if applies {
                deletions.push((k, t));
            }
        }
        if missing.is_empty() && deletions.is_empty() {
            return Ok((0, false));
        }
        let inline_max = if let Some((db_path, ro)) = self.db_ro()? {
            if Self::ro_has_object_max_size_override(&ro, &db_path)? {
                let s = self.ensure_session(session)?;
                guarded("reading the store", || s.store().object_max_size())?
            } else {
                git_meta_lib::types::GIT_REF_THRESHOLD
            }
        } else {
            git_meta_lib::types::GIT_REF_THRESHOLD
        };
        let batch: Vec<(&Key, &str, i64)> = deletions
            .iter()
            .map(|(k, t)| (*k, t.email.as_str(), t.timestamp))
            .collect();
        let missing_disjoint = !deletions.iter().any(|(k, _)| missing.contains_key(*k));
        let keys_has_filter = keys.values.iter().any(|k| {
            k.target_type == TargetType::Project
                && (k.key == "meta:filter" || k.key == "local:meta:filter")
        });
        let can_mark_materialized = keys.bad.is_empty()
            && keys.others.is_empty()
            && keys.non_canonical.is_none()
            && !keys_has_filter
            && skipped_tombstones == 0
            && missing_disjoint;
        // Taken before the write transaction opens (minus 1 ms) so any
        // concurrent writer landing after our commit stamps `> cover_ts` and
        // is guaranteed to be serialized on the next push/fetch.
        let cover_ts = now_ms().saturating_sub(1);
        let mut covered_in_tx = false;
        self.mark_values_gated(
            &missing,
            &local,
            now_ms(),
            inline_max,
            true,
            checkpoint,
            |tx_ctx| {
                if let Some((tx, path, store_was_empty, prior_state_empty, schema_init)) = tx_ctx {
                    if !batch.is_empty() {
                        Self::apply_tombstones_in_tx(
                            tx,
                            path,
                            &batch,
                            store_was_empty && missing_disjoint,
                            prior_state_empty,
                        )?;
                    }
                    let cover_ok = if schema_init {
                        tx.execute("DELETE FROM vci_cover", []).is_ok()
                            && tx.execute("DELETE FROM vci_cover_gone", []).is_ok()
                            && tx
                                .execute("INSERT INTO vci_cover (local) VALUES (?1)", [&local])
                                .is_ok()
                    } else {
                        Self::record_post_materialize_meta_in_tx(tx, None, Some(&local)).is_ok()
                    };
                    if cover_ok {
                        covered_in_tx = true;
                    }
                    if prior_state_empty && can_mark_materialized {
                        let _ = tx.execute(
                            "UPDATE sync_state SET last_materialized = ?1 WHERE id = 1",
                            [cover_ts],
                        );
                    }
                }
                Ok(true)
            },
        )?;
        Ok((missing.len() + deletions.len(), covered_in_tx))
    }

    /// [`AttestStore::cover_local_ref`] for a ref holding entries only
    /// git-meta's parse reads (every blob of it present).
    fn cover_local_ref_parsed(
        &self,
        session: &Session,
        local: &str,
        rows: &BTreeMap<Key, i64>,
        deleted: &BTreeSet<Key>,
    ) -> Result<usize, GitError> {
        let store = session.store();
        let snap = self.snapshot(session, local)?;
        let missing: BTreeMap<Key, TreeValue> = snap
            .parsed
            .values
            .iter()
            .filter(|(k, _)| !rows.contains_key(*k) && !deleted.contains(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let set_t: BTreeMap<(Key, String), String> = snap
            .parsed
            .set_tombstones
            .iter()
            .filter(|((k, _), _)| missing.contains_key(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let list_t: BTreeMap<(Key, String), Tombstone> = snap
            .parsed
            .list_tombstones
            .iter()
            .filter(|((k, _), _)| missing.contains_key(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let deletions: Vec<(&Key, &Tombstone)> = snap
            .parsed
            .tombstones
            .iter()
            .filter(|(k, t)| match rows.get(*k) {
                Some(ts) => *ts < t.timestamp,
                None => !deleted.contains(*k),
            })
            .collect();
        if missing.is_empty() && deletions.is_empty() {
            return Ok(0);
        }
        let now = now_ms();
        let email = session.email().to_owned();
        guarded("restoring values into the store", || {
            store.apply_tree(&missing, &BTreeMap::new(), &set_t, &list_t, &email, now)
        })?;
        for (k, t) in &deletions {
            guarded("applying a deletion record", || {
                store.apply_tombstone(&k.to_target(), &k.key, &t.email, t.timestamp)
            })?;
        }
        Ok(missing.len() + deletions.len())
    }

    /// Every key the store has a deletion record for, read directly over `db_ro()`.
    fn deletion_records_ro(&self) -> Result<BTreeSet<Key>, GitError> {
        Ok(self.deletion_records_ro_with_min_ts()?.0)
    }

    /// Every key the store has a deletion record for, plus the minimum
    /// timestamp across all metadata tombstones (so `push_impl` can skip
    /// `drop_old_deletion_records` without reopening SQLite when none are old).
    fn deletion_records_ro_with_min_ts(&self) -> Result<(BTreeSet<Key>, Option<i64>), GitError> {
        let Some((path, db)) = self.db_ro()? else {
            return Ok((BTreeSet::new(), None));
        };
        let mut stmt = db
            .prepare_cached(
                "SELECT target_type, target_value, key, timestamp FROM tombstones WHERE tombstone_type = 'metadata'",
            )
            .map_err(|e| sql_err(&path, e))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(|e| sql_err(&path, e))?;
        let mut out = BTreeSet::new();
        let mut min_ts: Option<i64> = None;
        for row in rows {
            let (tt, tv, key, ts) = row.map_err(|e| sql_err(&path, e))?;
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
            if let Ok(target_type) = TargetType::from_str(&tt) {
                out.insert(Key {
                    target_type,
                    target_value: tv,
                    key,
                });
            }
        }
        Ok((out, min_ts))
    }

    /// vci attestation keys the store holds a value for (fetched or not).
    fn attestation_keys(&self) -> Result<BTreeSet<Key>, GitError> {
        Ok(self
            .store_rows()?
            .into_keys()
            .filter(|k| parse_key(&k.key).is_some())
            .collect())
    }

    /// Serialize the store onto `local_ref`: vci's own incremental
    /// serialization ([`AttestStore::serialize_changed`]), or git-meta's,
    /// which is refused when the new commit would drop a value the previous
    /// one held without the store having a deletion record for it: a filter
    /// rule that excludes or routes the key elsewhere, or a store that does
    /// not match the ref. Publishing such a commit would delete the value
    /// for everyone.
    ///
    /// `local_ref` only ever moves to a commit that passed that check
    /// (2.10): git-meta serializes onto a copy of it in a scratch git
    /// directory, and the ref moves (compare-and-swap) once the commit is
    /// checked, so a process killed at any instant, or a step that fails,
    /// leaves it at the previous commit or at a checked one (see
    /// [`AttestStore::serialize_with_git_meta`]).
    fn serialize_checked(
        &self,
        session: &mut Option<Session>,
        local_ref: &str,
        prev_hint: Option<&str>,
        local_complete_hint: Option<&str>,
        commit_parent_override: Option<&str>,
        checkpoint_after: bool,
    ) -> Result<(bool, Option<String>, bool), GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "serialize_checked");
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        self.recover_serialize_journal()?;
        let prev = match prev_hint {
            Some(p) => Some(p.to_owned()),
            None => self.read_ref(local_ref)?,
        };
        let (used_fast, fast_serialized_at, fast_commit) =
            self.serialize_checked_inner(session, local_ref, prev.clone(), commit_parent_override)?;
        let current = match fast_commit {
            Some(c) => Some(c),
            None if used_fast => prev.clone(),
            None => self.read_ref(local_ref)?,
        };
        // A commit built from a store that covered the previous one (its
        // values from the store's rows, the subtrees it reuses from that
        // commit) is covered too (2.7.5); likewise, an incremental tree built
        // on a known-complete previous commit is complete, and an initial root
        // commit (`prev == None`) built directly from this store's rows is
        // both complete (when fast-serialized locally) and covered (unless a
        // key was deleted without a tombstone). Coalesce
        // `sync_state.last_materialized`, `vci_complete`, and `vci_cover` into
        // ONE SQLite transaction when `local_ref` moved.
        if let Some(now) = current.as_deref()
            && prev.as_deref() != Some(now)
        {
            if let Some(ts) = fast_serialized_at {
                self.record_post_serialize_meta(
                    ts,
                    prev.as_deref(),
                    Some(now),
                    used_fast,
                    local_complete_hint,
                    checkpoint_after,
                );
            } else {
                let (mark_complete, mark_covered) = match prev.as_deref() {
                    Some(prev_oid) => (
                        used_fast
                            && (local_complete_hint == Some(prev_oid)
                                || self.known_complete(prev_oid)),
                        self.covered_commit().as_deref() == Some(prev_oid),
                    ),
                    None => {
                        let lost = self
                            .db_rw()
                            .ok()
                            .flatten()
                            .and_then(|(_, db)| {
                                Self::cover_schema(&db).ok()?;
                                Self::has_uncovered_loss_on(&db).ok()
                            })
                            .unwrap_or(true);
                        (false, !lost)
                    }
                };
                self.record_post_materialize_meta_opts(
                    mark_complete.then_some(now),
                    mark_covered.then_some(now),
                    checkpoint_after,
                );
            }
            return Ok((true, current, used_fast));
        }
        if let Some(ts) = fast_serialized_at {
            self.record_post_serialize_meta(ts, None, None, false, None, checkpoint_after);
        }
        Ok((false, current, false))
    }

    fn serialize_checked_inner(
        &self,
        session: &mut Option<Session>,
        local_ref: &str,
        prev: Option<String>,
        commit_parent_override: Option<&str>,
    ) -> Result<(bool, Option<i64>, Option<String>), GitError> {
        // Reuse one RO SQLite connection across filter-rule check, modified-key
        // check, and fast incremental serialization.
        let _ro_scope = self.ro_scope();
        // With filter rules (meta:filter, local:meta:filter), git-meta's
        // incremental serialization keeps the untouched targets' subtrees as
        // they are, so a rule that excludes vci's keys would leave the
        // published values in place but silently leave new ones out: the
        // full serialization applies the rules to everything, and the check
        // below then refuses the commit that drops values.
        let full = if let Some((db_path, ro)) = self.db_ro()? {
            if Self::ro_has_filter_rules(&ro, &db_path)? {
                let s = self.ensure_session(session)?;
                !guarded("reading git-meta filter rules", || {
                    git_meta_lib::tree::filter::parse_filter_rules(s.store())
                })?
                .is_empty()
            } else {
                false
            }
        } else {
            false
        };
        // Nothing changed in the store since it was last serialized or
        // materialized: the ref already holds it. (git-meta's serialization
        // with no modified rows rebuilds, and hashes, the whole tree.)
        let mut pre_keys: Option<BTreeSet<(TargetType, String, String)>> = None;
        if !full
            && prev.is_some()
            && let Some((db_path, ro)) = self.db_ro()?
            && let Some(since) = Self::ro_last_materialized(&ro, &db_path)?
        {
            let keys = Self::ro_modified_keys_since(&ro, &db_path, since)?;
            if keys.is_empty() {
                return Ok((false, None, None));
            }
            pre_keys = Some(keys);
        }
        // Cold clone with no local metadata commit yet and an empty SQLite
        // store: nothing to serialize, so skip creating a scratch git dir and
        // running git-meta's serializer.
        if !full && prev.is_none() && self.store_is_empty()? {
            return Ok((false, None, None));
        }
        // Incremental: only the targets with rows modified since the last
        // materialization are rebuilt (the rest of the tree is reused by
        // object id); a full serialization hashes every value of the store
        // again, most of the cost of a fetch or push on a large store. The
        // check below still refuses a commit that drops a value.
        let t = std::time::Instant::now();
        let fast = if full {
            Ok(None)
        } else {
            self.serialize_changed(
                session,
                local_ref,
                prev.as_deref(),
                pre_keys,
                commit_parent_override,
            )
        };
        match fast {
            Ok(Some((n, serialized_at, commit))) => {
                if vci_core::metrics::on() {
                    vci_core::timing_line!(
                        "serialize {n} changed entr{} onto the local metadata: {:.2}s",
                        if n == 1 { "y" } else { "ies" },
                        t.elapsed().as_secs_f64()
                    );
                }
                // Only keys with a row or a deletion record were written:
                // no value was dropped without one, and no value not fetched
                // fell out (the check below is for git-meta's rebuild).
                return Ok((true, Some(serialized_at), commit));
            }
            other => {
                if let Err(e) = other
                    && std::env::var_os("VCI_TIMING").is_some()
                {
                    eprintln!(
                        "vci: serializing the changed entries failed ({e}); git-meta serializes"
                    );
                }
            }
        }
        drop(_ro_scope);
        let s = self.ensure_session(session)?;
        let deleted = self.deletion_records_ro()?;
        let promised = self.promised_keys()?;
        self.serialize_with_git_meta(s, local_ref, prev.as_deref(), full, &deleted, &promised)?;
        Ok((false, None, None))
    }

    /// git-meta's serialization of the store (`full`: every target, its
    /// `serialize_full`), checked before `local_ref` moves from `prev`.
    ///
    /// git-meta writes the configured ref itself (`refs/<ns>/local/main`,
    /// whatever it held) and only then marks the store serialized, and vci
    /// used to check the commit after that: a process killed in between, or
    /// a step after git-meta's ref update that failed, left the ref at a
    /// commit nobody checked. On 6 November 2026 a laptop's push in vex hit
    /// the second: vci's own serialization had moved the ref when the
    /// store's marker write failed (an error the fetch retried as a lock
    /// race, most likely `database is locked`), git-meta then
    /// serialized the same 31 changes again, rebuilding the `project`
    /// target from the rows it holds values for, moved the ref to a commit
    /// without the 4,484 manifests and objects the clone had never fetched,
    /// and failed on the same marker write; the check that grafts them back
    /// never ran, the retried fetch took the ref as it was, the merge
    /// carried the loss on, and every push after it refused to delete them.
    ///
    /// So git-meta runs in a scratch git directory of its own
    /// (`<common git dir>/vci-serialize-<pid>`, see [`ScratchGitDir`]): its
    /// `objects` and `git-meta.sqlite` are symbolic links to this
    /// repository's (SQLite resolves the link, so the write-ahead log is the
    /// store's own), its `config` names the session's namespace and
    /// identity, and its `refs/<ns>/local/*` are copies of this
    /// repository's. git-meta builds its commit on the copy of `local_ref`;
    /// the values it dropped that the store holds without having fetched
    /// them are grafted back, one it dropped without a deletion record
    /// refuses the serialization, and only then does `local_ref` move, from
    /// `prev` (compare-and-swap), and a filter rule's destination ref with
    /// it. git-meta marks the store serialized before that: the marker it
    /// had is kept in a journal until the ref moved, and put back when it
    /// did not (refused, failed, or killed: see
    /// [`AttestStore::recover_serialize_journal`]), so the rows git-meta
    /// read are serialized again next time instead of never published.
    fn serialize_with_git_meta(
        &self,
        session: &Session,
        local_ref: &str,
        prev: Option<&str>,
        full: bool,
        deleted: &BTreeSet<Key>,
        promised: &BTreeSet<Key>,
    ) -> Result<(), GitError> {
        let ns = session.namespace().to_owned();
        let prefix = format!("refs/{ns}/local/");
        if !local_ref.starts_with(&prefix) {
            return Err(GitError::Meta(format!(
                "{local_ref} is not a git-meta local ref of namespace {ns}"
            )));
        }
        let marker = guarded("reading the store", || {
            session.store().get_last_materialized()
        })?;
        self.remove_stale_scratch_dirs();
        let originals = self.refs_under(&prefix)?;
        if originals.get(local_ref).map(String::as_str) != prev {
            // Moved since the serialization read it (a ref race: the caller
            // tries again).
            return Err(GitError::Meta(format!(
                "{local_ref} moved while serializing: it is at {} but expected {}",
                originals.get(local_ref).map_or("nothing", String::as_str),
                prev.unwrap_or("nothing")
            )));
        }
        let scratch = self.scratch_git_dir(session, &originals)?;
        self.begin_serialize_journal(marker)?;
        let moved = self.serialize_on_scratch(
            &scratch, local_ref, prev, full, deleted, promised, &originals,
        );
        drop(scratch);
        match moved {
            Ok(()) => {
                // A journal that cannot be ended is recovered by the next
                // serialization (which then serializes again what this one
                // published: harmless).
                let _ = self.end_serialize_journal(false);
                Ok(())
            }
            Err(e) => {
                let _ = self.end_serialize_journal(true);
                Err(e)
            }
        }
    }

    /// git-meta's serialization in `scratch`, checked, then `local_ref`
    /// (and the filter rules' destination refs git-meta moved) moved here
    /// (see [`AttestStore::serialize_with_git_meta`]). `originals`: this
    /// repository's `refs/<ns>/local/*` when the scratch directory was made.
    #[allow(clippy::too_many_arguments)]
    fn serialize_on_scratch(
        &self,
        scratch: &ScratchGitDir,
        local_ref: &str,
        prev: Option<&str>,
        full: bool,
        deleted: &BTreeSet<Key>,
        promised: &BTreeSet<Key>,
        originals: &BTreeMap<String, String>,
    ) -> Result<(), GitError> {
        {
            let _s = vci_core::span!(
                info,
                "vci.git_meta",
                op = "serialize.git_meta_lib",
                full = full
            );
            let s = self.session_at(&scratch.dir)?;
            let _ = guarded("serializing the git-meta store", || {
                if full {
                    s.serialize_full()
                } else {
                    s.serialize()
                }
            })?;
        }
        failpoint("serialize-after-git-meta");
        let prefix = local_ref
            .rsplit_once('/')
            .map_or_else(String::new, |(p, _)| format!("{p}/"));
        let written = scratch.refs(&prefix)?;
        let new = written.get(local_ref).cloned();
        let target = match (prev, new) {
            (_, None) => None,
            (Some(p), Some(n)) if p == n => None,
            // No commit before: nothing it could drop.
            (None, Some(n)) => Some(n),
            (Some(p), Some(n)) => {
                Some(self.check_serialization(local_ref, p, &n, deleted, promised)?)
            }
        };
        // A filter rule's destination refs (`refs/<ns>/local/<dest>`) that
        // git-meta moved; vci never publishes them.
        for (name, oid) in &written {
            if name == local_ref || originals.get(name) == Some(oid) {
                continue;
            }
            self.cas_ref(
                name,
                Some(oid),
                originals.get(name).map_or(ABSENT_REF, String::as_str),
                "git-meta: serialize",
            )?;
        }
        if let Some(t) = target {
            self.cas_ref(
                local_ref,
                Some(&t),
                prev.unwrap_or(ABSENT_REF),
                "git-meta: serialize (checked by vci)",
            )?;
        }
        Ok(())
    }

    /// The commit to publish for git-meta's serialization `new` of the
    /// store onto `prev`: `new` with the values grafted back that it
    /// dropped and the store holds without having fetched them (git-meta
    /// rebuilds a changed target's subtree from the rows it holds values
    /// for); an error when it dropped a value the store has no deletion
    /// record for (nothing is moved, nothing published).
    fn check_serialization(
        &self,
        local_ref: &str,
        prev: &str,
        new: &str,
        deleted: &BTreeSet<Key>,
        promised: &BTreeSet<Key>,
    ) -> Result<String, GitError> {
        let before = self.snapshot_keys(prev)?;
        let after = self.snapshot_keys(new)?.values;
        let (graft, dropped): (Vec<&Key>, Vec<&Key>) = before
            .values
            .difference(&after)
            .filter(|k| !deleted.contains(*k))
            .partition(|k| promised.contains(*k));
        if let Some(first) = dropped.first() {
            return Err(GitError::Meta(format!(
                "serializing the local git-meta store would drop {} value(s) of {local_ref} that it has no deletion record for (first: {} {}); a meta:filter rule (`git meta get project meta:filter`, `local:meta:filter`) probably excludes or routes them. Nothing was published",
                dropped.len(),
                target_label(&first.to_target()),
                first.key
            )));
        }
        if graft.is_empty() {
            return Ok(new.to_owned());
        }
        // Put them back at the blobs the previous commit held (the values
        // those rows stand for), without reading them.
        let entries: Vec<(&Key, &String)> = graft
            .iter()
            .filter_map(|k| before.value_blobs.get(*k).map(|o| (*k, o)))
            .collect();
        self.graft_commit(new, &entries)
    }

    /// This repository's refs under `prefix` (`refs/<ns>/local/`): name ->
    /// commit.
    fn refs_under(&self, prefix: &str) -> Result<BTreeMap<String, String>, GitError> {
        if let Some(refs) = crate::gix_read::refs_under(self.repo.root(), prefix) {
            return Ok(refs
                .into_iter()
                .filter(|(name, oid)| is_oid(oid) && name.starts_with(prefix))
                .collect());
        }
        let out = self
            .repo
            .git()
            .args(["for-each-ref", "--format=%(objectname) %(refname)", prefix])
            .run_str()?;
        Ok(out
            .lines()
            .filter_map(|l| {
                let (oid, name) = l.split_once(' ')?;
                (is_oid(oid) && name.starts_with(prefix)).then(|| (name.to_owned(), oid.to_owned()))
            })
            .collect())
    }

    /// A new scratch git directory for git-meta's serialization (see
    /// [`AttestStore::serialize_with_git_meta`]) holding `refs`.
    fn scratch_git_dir(
        &self,
        session: &Session,
        refs: &BTreeMap<String, String>,
    ) -> Result<ScratchGitDir, GitError> {
        let store_dir = self.store_dir()?;
        let object_format = self
            .config_get("extensions.objectformat")
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        ScratchGitDir::create(
            &store_dir,
            &self.db_path()?,
            session,
            object_format.as_deref(),
            refs,
        )
    }

    /// Remove the scratch git directories left by serializations whose
    /// process died (only one serialization runs at a time: they hold the
    /// exchange lock).
    fn remove_stale_scratch_dirs(&self) {
        let Ok(dir) = self.store_dir() else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().starts_with(SCRATCH_PREFIX)
                && let Ok(p) = Utf8PathBuf::from_path_buf(e.path())
            {
                ScratchGitDir::remove(&p);
            }
        }
    }

    fn serialize_journal_schema(db: &rusqlite::Connection) -> rusqlite::Result<()> {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS vci_serialize_pending (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 marker INTEGER,
                 since INTEGER NOT NULL
             );",
        )
    }

    /// Record the store's serialization marker before git-meta serializes
    /// (see [`AttestStore::serialize_with_git_meta`]).
    fn begin_serialize_journal(&self, marker: Option<i64>) -> Result<(), GitError> {
        let Some((path, db)) = self.db_rw()? else {
            return Ok(());
        };
        Self::serialize_journal_schema(&db).map_err(|e| sql_err(&path, e))?;
        db.execute(
            "INSERT OR REPLACE INTO vci_serialize_pending (id, marker, since) VALUES (1, ?1, ?2)",
            rusqlite::params![marker, now_ms()],
        )
        .map_err(|e| sql_err(&path, e))?;
        Ok(())
    }

    /// End the journal; with `restore`, put back the marker it recorded
    /// first (git-meta's serialization did not reach the local ref), in
    /// one transaction.
    fn end_serialize_journal(&self, restore: bool) -> Result<(), GitError> {
        let Some((path, mut db)) = self.db_rw()? else {
            return Ok(());
        };
        let e = |err| sql_err(&path, err);
        Self::serialize_journal_schema(&db).map_err(e)?;
        let tx = db.transaction().map_err(e)?;
        if restore {
            tx.execute(
                "UPDATE sync_state SET last_materialized =
                     (SELECT marker FROM vci_serialize_pending WHERE id = 1)
                 WHERE id = 1 AND EXISTS (SELECT 1 FROM vci_serialize_pending WHERE id = 1)",
                [],
            )
            .map_err(e)?;
        }
        tx.execute("DELETE FROM vci_serialize_pending", [])
            .map_err(e)?;
        tx.commit().map_err(e)
    }

    /// Before serializing: a journal left by a serialization whose process
    /// died (or that could not end it) means git-meta may have marked the
    /// store serialized for a commit `refs/<ns>/local/main` never got. The
    /// marker goes back to the one recorded (or stays, when it is older),
    /// so those rows are serialized again; the scratch directories left
    /// are removed. Returns whether there was one.
    fn recover_serialize_journal(&self) -> Result<bool, GitError> {
        if let Some((path, ro)) = self.db_ro()? {
            let e = |err| sql_err(&path, err);
            let exists: i64 = ro
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_serialize_pending'",
                    [],
                    |r| r.get(0),
                )
                .map_err(e)?;
            if exists == 0 {
                return Ok(false);
            }
            let has_row: bool = ro
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM vci_serialize_pending WHERE id = 1)",
                    [],
                    |r| r.get(0),
                )
                .map_err(e)?;
            if !has_row {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
        let Some((path, mut db)) = self.db_rw()? else {
            return Ok(false);
        };
        let e = |err| sql_err(&path, err);
        let exists: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_serialize_pending'",
                [],
                |r| r.get(0),
            )
            .map_err(e)?;
        if exists == 0 {
            return Ok(false);
        }
        let marker: Option<Option<i64>> = match db.query_row(
            "SELECT marker FROM vci_serialize_pending WHERE id = 1",
            [],
            |r| r.get::<_, Option<i64>>(0),
        ) {
            Ok(m) => Some(m),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(err) => return Err(e(err)),
        };
        let Some(marker) = marker else {
            return Ok(false);
        };
        let tx = db.transaction().map_err(e)?;
        tx.execute(
            "UPDATE sync_state SET last_materialized = CASE
                 WHEN ?1 IS NULL OR last_materialized IS NULL THEN NULL
                 ELSE min(last_materialized, ?1) END
             WHERE id = 1",
            [marker],
        )
        .map_err(e)?;
        tx.execute("DELETE FROM vci_serialize_pending", [])
            .map_err(e)?;
        tx.commit().map_err(e)?;
        drop(db);
        self.remove_stale_scratch_dirs();
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "serialize: recovered the journal of a serialization that did not finish: 0s"
            );
        }
        Ok(true)
    }

    /// Whether the local SQLite store holds neither metadata rows nor
    /// deletion records (cold clone before any local writes or materialize).
    fn store_is_empty(&self) -> Result<bool, GitError> {
        let Some((db_path, db)) = self.db_ro()? else {
            return Ok(true);
        };
        let empty: bool = db
            .query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM metadata) \
                 AND NOT EXISTS (SELECT 1 FROM tombstones)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| sql_err(&db_path, e))?;
        Ok(empty)
    }

    /// git-meta's incremental serialization, for the entries vci writes,
    /// without rebuilding every changed target: the local metadata commit's
    /// tree with only the keys modified since the last serialization
    /// written again, each as git-meta writes it (a value's path holds the
    /// row's string, or the blob it names; a deletion record's path holds
    /// `{"timestamp","email"}`; a path without a row or record is
    /// removed), then the store marked serialized as of before it read.
    ///
    /// git-meta rebuilds a changed target's subtree from every row it
    /// holds: one new input manifest made it read and write every manifest
    /// on the `project` target (18 s a push on vex, with thousands). The
    /// result is the same tree when the local ref holds what the store
    /// held at the last serialization, which git-meta's incremental mode
    /// assumes too. With no local metadata commit yet, every row is
    /// written onto an empty tree: the same commit git-meta's first
    /// serialization builds, as one pack rather than a loose object per
    /// entry. Returns how many entries were written, or `None` when
    /// git-meta must serialize (a local commit with no marker yet, prune
    /// rules, a set or list value, a value not fetched, a row gone
    /// without a deletion record; or `VCI_SERIALIZE=git-meta`).
    fn serialize_changed(
        &self,
        session: &mut Option<Session>,
        local_ref: &str,
        prev: Option<&str>,
        pre_keys: Option<BTreeSet<(TargetType, String, String)>>,
        commit_parent_override: Option<&str>,
    ) -> Result<Option<(usize, i64, Option<String>)>, GitError> {
        if std::env::var_os("VCI_SERIALIZE").is_some_and(|v| v == "git-meta") {
            return Ok(None);
        }
        let Some((db_path, db)) = self.db_ro()? else {
            return Ok(None);
        };
        if Self::ro_has_prune_rules(&db, &db_path)? {
            let s = self.ensure_session(session)?;
            if guarded("reading git-meta prune rules", || {
                git_meta_lib::prune::read_prune_rules(s.store())
            })?
            .is_some()
            {
                return Ok(None);
            }
        }
        // As git-meta does: the marker is the time before the store is
        // read, minus 1 ms so a concurrent `put` + `stamp_written` landing in
        // the same wall-clock millisecond after our snapshot still satisfies
        // `metadata_log.timestamp > last_materialized` on the next push.
        let now = now_ms().saturating_sub(1);
        type MetaKey = (TargetType, String, String);
        type MetaRow = (String, String, i64, i64);
        let mut by_oid: Vec<(String, String)> = Vec::new();
        let mut by_bytes: Vec<(String, Vec<u8>)> = Vec::new();
        let mut removed: Vec<String> = Vec::new();

        let target_paths = |tt: &TargetType, tv: &str, key: &str| -> Option<(String, String)> {
            let target = if *tt == TargetType::Project {
                Target::project()
            } else {
                Target::parse(&format!("{}:{tv}", tt.as_str())).ok()?
            };
            let vpath = git_meta_lib::tree_paths::tree_path(&target, key).ok()?;
            let dpath = git_meta_lib::tree_paths::tombstone_path(&target, key).ok()?;
            Some((vpath, dpath))
        };

        let mut deleted: BTreeMap<MetaKey, Tombstone> = BTreeMap::new();
        let mut rows_map: BTreeMap<MetaKey, MetaRow> = BTreeMap::new();
        let incremental_keys: Option<BTreeSet<MetaKey>> = if let Some(prev_oid) = prev {
            let keys_opt = match pre_keys {
                Some(k) => Some(k),
                None => match Self::ro_last_materialized(&db, &db_path)? {
                    Some(since) => Some(Self::ro_modified_keys_since(&db, &db_path, since)?),
                    None => None,
                },
            };
            if let Some(keys) = keys_opt {
                if keys.is_empty() {
                    drop(db);
                    return Ok(Some((0, now, None)));
                }
                // Fetch ONLY the modified rows and their tombstones in bulk
                // (chunks of 250 tuples = 750 bind parameters) rather than
                // scanning the entire `tombstones` table.
                let key_list: Vec<&MetaKey> = keys.iter().collect();
                for chunk in key_list.chunks(250) {
                    let mut tuple_list = String::with_capacity(chunk.len() * 8);
                    for i in 0..chunk.len() {
                        if i > 0 {
                            tuple_list.push(',');
                        }
                        tuple_list.push_str("(?,?,?)");
                    }
                    let owned_tt: Vec<&str> = chunk.iter().map(|(tt, _, _)| tt.as_str()).collect();
                    let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(chunk.len() * 3);
                    for (i, (_, tv, key)) in chunk.iter().enumerate() {
                        params.push(&owned_tt[i]);
                        params.push(tv);
                        params.push(key);
                    }
                    let sql = format!(
                        "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                         FROM metadata WHERE (target_type, target_value, key) IN (VALUES {tuple_list})"
                    );
                    let mut stmt = db.prepare(&sql).map_err(|e| sql_err(&db_path, e))?;
                    let rows = stmt
                        .query_map(rusqlite::params_from_iter(params.iter().copied()), |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, String>(4)?,
                                r.get::<_, i64>(5)?,
                                r.get::<_, i64>(6)?,
                            ))
                        })
                        .map_err(|e| sql_err(&db_path, e))?;
                    for row in rows {
                        let (tt, tv, key, value, vt, git_ref, promised) =
                            row.map_err(|e| sql_err(&db_path, e))?;
                        let Ok(tt) = TargetType::from_str(&tt) else {
                            return Ok(None);
                        };
                        rows_map.insert((tt, tv, key), (value, vt, git_ref, promised));
                    }
                    drop(stmt);
                    let tomb_sql = format!(
                        "SELECT target_type, target_value, key, timestamp, email \
                         FROM tombstones WHERE tombstone_type = 'metadata' \
                         AND (target_type, target_value, key) IN (VALUES {tuple_list})"
                    );
                    let mut tstmt = db.prepare(&tomb_sql).map_err(|e| sql_err(&db_path, e))?;
                    let trows = tstmt
                        .query_map(rusqlite::params_from_iter(params.iter().copied()), |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, i64>(3)?,
                                r.get::<_, String>(4)?,
                            ))
                        })
                        .map_err(|e| sql_err(&db_path, e))?;
                    for row in trows {
                        let (tt, tv, key, timestamp, email) =
                            row.map_err(|e| sql_err(&db_path, e))?;
                        let Ok(tt) = TargetType::from_str(&tt) else {
                            return Ok(None);
                        };
                        deleted.insert((tt, tv, key), Tombstone { timestamp, email });
                    }
                }
                drop(db);
                Some(keys)
            } else {
                // `prev` exists, `last_materialized` is NULL: compute the exact
                // minimal diff of `metadata` + `tombstones` against `prev`'s
                // snapshot in-process, failing closed to `git-meta` on any
                // foreign/non-canonical tree entries, non-string values,
                // missing promised values, or genuine value drops without a
                // deletion record.
                let all_tombstones = Self::ro_all_tombstones(&db, &db_path)?;
                let mut all_rows: BTreeMap<Key, MetaRow> = BTreeMap::new();
                let mut stmt = db
                    .prepare(
                        "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                         FROM metadata",
                    )
                    .map_err(|e| sql_err(&db_path, e))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                        ))
                    })
                    .map_err(|e| sql_err(&db_path, e))?;
                for row in rows {
                    let (tt, tv, key, value, vt, git_ref, promised) =
                        row.map_err(|e| sql_err(&db_path, e))?;
                    let Ok(tt) = TargetType::from_str(&tt) else {
                        return Ok(None);
                    };
                    if vt != "string" || (promised == 0 && git_ref != 0 && !is_oid(&value)) {
                        return Ok(None);
                    }
                    all_rows.insert(
                        Key {
                            target_type: tt,
                            target_value: tv,
                            key,
                        },
                        (value, vt, git_ref, promised),
                    );
                }
                drop(stmt);
                drop(db);

                let before = self.snapshot_keys_deferred(prev_oid)?.0;
                if !before.others.is_empty()
                    || !before.bad.is_empty()
                    || before.non_canonical.is_some()
                {
                    return Ok(None);
                }
                for (k, (_, _, _, promised)) in &all_rows {
                    if *promised != 0 && !before.value_blobs.contains_key(k) {
                        return Ok(None);
                    }
                }
                for k in &before.values {
                    if !all_rows.contains_key(k) && !all_tombstones.contains_key(k) {
                        return Ok(None);
                    }
                }
                let is_sha1 = prev_oid.len() == 40;
                for (k, (value, _, git_ref, promised)) in &all_rows {
                    if *promised != 0 {
                        continue;
                    }
                    let Some((vpath, _)) = target_paths(&k.target_type, &k.target_value, &k.key)
                    else {
                        return Ok(None);
                    };
                    if *git_ref != 0 {
                        if before.value_blobs.get(k).map(String::as_str) != Some(value.as_str()) {
                            by_oid.push((vpath, value.clone()));
                        }
                    } else {
                        let raw =
                            serde_json::from_str::<String>(value).unwrap_or_else(|_| value.clone());
                        let same = is_sha1
                            && gix::objs::compute_hash(
                                gix::hash::Kind::Sha1,
                                gix::objs::Kind::Blob,
                                raw.as_bytes(),
                            )
                            .ok()
                            .is_some_and(|id| {
                                before.value_blobs.get(k).map(String::as_str)
                                    == Some(id.to_hex().to_string().as_str())
                            });
                        if !same {
                            by_bytes.push((vpath, raw.into_bytes()));
                        }
                    }
                }
                for k in &before.values {
                    if !all_rows.contains_key(k) {
                        let Some((vpath, _)) =
                            target_paths(&k.target_type, &k.target_value, &k.key)
                        else {
                            return Ok(None);
                        };
                        removed.push(vpath);
                    }
                }
                for (k, t) in &all_tombstones {
                    let same = tombstone_blob_id(t, prev_oid).is_some_and(|oid| {
                        before.tombstone_blobs.get(k).map(String::as_str) == Some(oid.as_str())
                    });
                    if !same {
                        let Ok(bytes) = serde_json::to_vec(t) else {
                            return Ok(None);
                        };
                        let Some((_, dpath)) =
                            target_paths(&k.target_type, &k.target_value, &k.key)
                        else {
                            return Ok(None);
                        };
                        by_bytes.push((dpath, bytes));
                    }
                }
                for k in &before.tombstones {
                    if !all_tombstones.contains_key(k) {
                        let Some((_, dpath)) =
                            target_paths(&k.target_type, &k.target_value, &k.key)
                        else {
                            return Ok(None);
                        };
                        removed.push(dpath);
                    }
                }
                if by_oid.is_empty() && by_bytes.is_empty() && removed.is_empty() {
                    return Ok(Some((0, now, None)));
                }
                None
            }
        } else {
            deleted = Self::ro_all_tombstones(&db, &db_path)?
                .into_iter()
                .map(|(k, t)| ((k.target_type, k.target_value, k.key), t))
                .collect();
            // No commit yet: scan the whole metadata table once.
            let mut keys = BTreeSet::new();
            let mut stmt = db
                .prepare(
                    "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                     FROM metadata",
                )
                .map_err(|e| sql_err(&db_path, e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                })
                .map_err(|e| sql_err(&db_path, e))?;
            for row in rows {
                let (tt, tv, key, value, vt, git_ref, promised) =
                    row.map_err(|e| sql_err(&db_path, e))?;
                let Ok(tt) = TargetType::from_str(&tt) else {
                    return Ok(None);
                };
                let k = (tt, tv, key);
                keys.insert(k.clone());
                rows_map.insert(k, (value, vt, git_ref, promised));
            }
            drop(stmt);
            drop(db);
            for k in deleted.keys() {
                keys.insert(k.clone());
            }
            if keys.is_empty() {
                return Ok(None);
            }
            Some(keys)
        };
        if let Some(keys) = incremental_keys {
            let mut maybe_dropped_vpaths: Vec<String> = Vec::new();
            let mut promised_vpaths: Vec<String> = Vec::new();
            for k in &keys {
                let (tt, tv, key) = k;
                let Some((vpath, dpath)) = target_paths(tt, tv, key) else {
                    return Ok(None);
                };
                match rows_map.remove(k) {
                    Some((value, vt, git_ref, promised)) => {
                        if vt != "string" {
                            return Ok(None);
                        }
                        if promised != 0 {
                            if prev.is_some() {
                                promised_vpaths.push(vpath);
                            } else {
                                return Ok(None);
                            }
                        } else if git_ref != 0 {
                            if !is_oid(&value) {
                                return Ok(None);
                            }
                            by_oid.push((vpath, value));
                        } else {
                            let raw = serde_json::from_str::<String>(&value).unwrap_or(value);
                            by_bytes.push((vpath, raw.into_bytes()));
                        }
                    }
                    // A row gone without a deletion record (e.g. a purged key or
                    // an expired tombstone dropped after deletion): only fail
                    // closed to git-meta when `vpath` actually exists in `prev`.
                    None if !deleted.contains_key(k) => {
                        if prev.is_some() {
                            maybe_dropped_vpaths.push(vpath);
                        } else {
                            return Ok(None);
                        }
                    }
                    None => {
                        // On a brand-new root commit (`prev.is_none()`), the tree
                        // starts empty so deleting a path is a pure no-op.
                        if prev.is_some() {
                            removed.push(vpath);
                        }
                    }
                }
                match deleted.get(k) {
                    Some(t) => {
                        let Ok(bytes) = serde_json::to_vec(t) else {
                            return Ok(None);
                        };
                        by_bytes.push((dpath, bytes));
                    }
                    None => {
                        if prev.is_some() {
                            removed.push(dpath);
                        }
                    }
                }
            }
            if let Some(prev_oid) = prev {
                if !maybe_dropped_vpaths.is_empty() {
                    let Some(existing) = crate::gix_read::tree_entries_exist(
                        self.repo.root(),
                        prev_oid,
                        &maybe_dropped_vpaths,
                    ) else {
                        return Ok(None);
                    };
                    if !existing.is_empty() {
                        return Ok(None);
                    }
                }
                if !promised_vpaths.is_empty() {
                    let Some(existing) = crate::gix_read::tree_entries_exist(
                        self.repo.root(),
                        prev_oid,
                        &promised_vpaths,
                    ) else {
                        return Ok(None);
                    };
                    if existing.len() != promised_vpaths.len() {
                        return Ok(None);
                    }
                }
            }
            if by_oid.is_empty() && by_bytes.is_empty() && removed.is_empty() {
                return Ok(Some((0, now, None)));
            }
        }
        let n = by_oid.len() + by_bytes.len() + removed.len();
        // Write blobs, changed subtrees, and the commit directly in-process
        // (producing a single packfile v2 for batches > 16 objects, or fast
        // loose objects with a reused deflate stream for tiny updates) to
        // avoid spawning `git fast-import` + `git update-ref -d`. Very large
        // batches keep `git fast-import` so memory stays bounded.
        const GIX_SERIALIZE_MAX_ENTRIES: usize = 16_384;
        if n <= GIX_SERIALIZE_MAX_ENTRIES {
            let msg = format!("vci: serialize {n} change(s)");
            if let Some(res) = crate::gix_read::write_tree_and_commit_with_parent(
                self.repo.root(),
                prev,
                commit_parent_override,
                &by_oid,
                &by_bytes,
                &removed,
                &msg,
                now_ms() / 1000,
            ) {
                if let Some(ref commit) = res {
                    self.cas_ref(
                        local_ref,
                        Some(commit),
                        prev.unwrap_or(ABSENT_REF),
                        "vci: serialize",
                    )?;
                }
                return Ok(Some((n, now, res)));
            }
        }
        // One `git fast-import` writes the blobs, the trees on their paths
        // and the commit as a single pack (2.7.28: through gix each was a
        // loose object, tens of thousands for a run's 8,000 entries on
        // git-meta's deep paths, 10 s on vex's runners); gix when it fails.
        let t = std::time::Instant::now();
        let imported = self.fast_import_commit(prev, &by_oid, &by_bytes, &removed, n);
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "serialize: fast-import {}: {:.2}s",
                match &imported {
                    Ok(Some(_)) => "wrote the commit",
                    Ok(None) => "had nothing to write",
                    Err(_) => "failed; gix writes",
                },
                t.elapsed().as_secs_f64()
            );
        }
        match imported {
            Ok(Some(commit)) => {
                self.cas_ref(
                    local_ref,
                    Some(&commit),
                    prev.unwrap_or(ABSENT_REF),
                    "vci: serialize",
                )?;
                return Ok(Some((n, now, Some(commit))));
            }
            Ok(None) => {
                return Ok(Some((n, now, None)));
            }
            Err(_) => {}
        }
        // The gix fallback edits the previous tree. A first commit that
        // fast-import could not write is left to git-meta.
        let Some(prev) = prev else {
            return Ok(None);
        };
        // The new blobs and the trees on their paths, written through gix
        // (only the subtrees that change; 2,000 entries through a git
        // index took 5 s on a laptop).
        let s = self.ensure_session(session)?;
        let repo = s.repo();
        let gerr =
            |e: &dyn std::fmt::Display| GitError::Meta(format!("writing the metadata tree: {e}"));
        let prev_tree_id = repo
            .rev_parse_single(format!("{prev}^{{tree}}").as_str())
            .map_err(|e| gerr(&e))?
            .detach();
        let mut editor = repo.edit_tree(prev_tree_id).map_err(|e| gerr(&e))?;
        for path in &removed {
            // A path the tree does not have is left alone.
            let _ = editor.remove(path.as_str());
        }
        for (path, oid) in &by_oid {
            let id = gix::ObjectId::from_hex(oid.as_bytes()).map_err(|e| gerr(&e))?;
            editor
                .upsert(path.as_str(), gix::objs::tree::EntryKind::Blob, id)
                .map_err(|e| gerr(&e))?;
        }
        for (path, bytes) in &by_bytes {
            let id = repo.write_blob(bytes).map_err(|e| gerr(&e))?.detach();
            editor
                .upsert(path.as_str(), gix::objs::tree::EntryKind::Blob, id)
                .map_err(|e| gerr(&e))?;
        }
        let tree = editor.write().map_err(|e| gerr(&e))?.detach().to_string();
        let prev_tree = prev_tree_id.to_string();
        let mut new_commit = None;
        if tree != prev_tree {
            let parent = commit_parent_override.unwrap_or(prev);
            let mut git = self.repo.git().args([
                "commit-tree",
                "--no-gpg-sign",
                &tree,
                "-p",
                parent,
                "-m",
                &format!("vci: serialize {n} change(s)"),
            ]);
            for (k, v) in IDENTITY {
                git = git.env(k, v);
            }
            let commit = parse_oid(&git.run()?)?;
            self.cas_ref(local_ref, Some(&commit), prev, "vci: serialize")?;
            new_commit = Some(commit);
        }
        Ok(Some((n, now, new_commit)))
    }

    /// Mark the store serialized as of `now`, once the local ref holds
    /// Write a commit on `prev` with `by_oid` (path -> existing blob),
    /// `by_bytes` (path -> content) and `removed` applied, through one `git
    /// fast-import`: `Ok(None)` when the tree is unchanged, `Err` when
    /// fast-import failed (the caller writes through gix instead).
    fn fast_import_commit(
        &self,
        prev: Option<&str>,
        by_oid: &[(String, String)],
        by_bytes: &[(String, Vec<u8>)],
        removed: &[String],
        n: usize,
    ) -> Result<Option<String>, GitError> {
        use std::io::Write as _;
        // C-quoted when fast-import needs it (a quote, a backslash, a
        // control character, or a leading/trailing space).
        fn quote(p: &str) -> String {
            let plain = !p.is_empty()
                && !p.starts_with(' ')
                && !p.ends_with(' ')
                && p.bytes()
                    .all(|b| b >= 0x20 && b != b'"' && b != b'\\' && b != 0x7f);
            if plain {
                return p.to_owned();
            }
            let mut q = String::from("\"");
            for b in p.bytes() {
                match b {
                    b'"' => q.push_str("\\\""),
                    b'\\' => q.push_str("\\\\"),
                    b'\n' => q.push_str("\\n"),
                    0x20..=0x7e => q.push(b as char),
                    _ => q.push_str(&format!("\\{b:03o}")),
                }
            }
            q.push('"');
            q
        }
        let tmp_ref = format!("refs/vci/serialize-{}", std::process::id());
        let (name, email) = {
            let get = |k: &str| IDENTITY.iter().find(|(key, _)| *key == k).map(|(_, v)| *v);
            (
                get("GIT_COMMITTER_NAME").unwrap_or("vci"),
                get("GIT_COMMITTER_EMAIL").unwrap_or("vci@localhost"),
            )
        };
        let when = now_ms() / 1000;
        let msg = format!("vci: serialize {n} change(s)");
        let (status, stderr) = {
            use std::io::Read as _;
            let _s = vci_core::span!(
                info,
                "vci.git.spawn",
                subcommand = "fast-import",
                entries = n
            );
            let mut child = std::process::Command::new("git")
                .args(["-c", "gc.auto=0", "fast-import", "--quiet", "--done"])
                .current_dir(self.repo.root())
                .env("GIT_NO_LAZY_FETCH", "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| GitError::Meta(format!("starting git fast-import: {e}")))?;
            let mut out_pipe = child
                .stdout
                .take()
                .ok_or_else(|| GitError::Meta("git fast-import: no stdout".to_owned()))?;
            let mut err_pipe = child
                .stderr
                .take()
                .ok_or_else(|| GitError::Meta("git fast-import: no stderr".to_owned()))?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| GitError::Meta("git fast-import: no stdin".to_owned()))?;
            let (write_res, stderr) = std::thread::scope(|s| {
                let out_t = s.spawn(move || {
                    let mut buf = Vec::new();
                    let _ = out_pipe.read_to_end(&mut buf);
                });
                let err_t = s.spawn(move || {
                    let mut buf = Vec::new();
                    let _ = err_pipe.read_to_end(&mut buf);
                    buf
                });
                let mut w = std::io::BufWriter::with_capacity(64 * 1024, stdin);
                let write_res: std::io::Result<()> = (|| {
                    write!(
                        w,
                        "commit {tmp_ref}\ncommitter {name} <{email}> {when} +0000\ndata {}\n{msg}\n",
                        msg.len()
                    )?;
                    if let Some(prev) = prev {
                        writeln!(w, "from {prev}")?;
                    }
                    for path in removed {
                        writeln!(w, "D {}", quote(path))?;
                    }
                    for (path, oid) in by_oid {
                        writeln!(w, "M 100644 {oid} {}", quote(path))?;
                    }
                    for (path, bytes) in by_bytes {
                        write!(w, "M 100644 inline {}\ndata {}\n", quote(path), bytes.len())?;
                        w.write_all(bytes)?;
                        w.write_all(b"\n")?;
                    }
                    w.write_all(b"done\n")?;
                    w.flush()
                })();
                drop(w);
                let _ = out_t.join();
                let stderr = err_t.join().unwrap_or_default();
                (write_res, stderr)
            });
            let status = child
                .wait()
                .map_err(|e| GitError::Meta(format!("waiting for git fast-import: {e}")))?;
            if let Err(e) = write_res
                && status.success()
            {
                return Err(GitError::Meta(format!("feeding git fast-import: {e}")));
            }
            (status, stderr)
        };
        if !status.success() {
            return Err(GitError::Meta(format!(
                "git fast-import failed: {}",
                String::from_utf8_lossy(&stderr).trim()
            )));
        }
        crate::gix_read::refresh_repo_scope(self.repo.root());
        let commit = self.read_ref(&tmp_ref)?;
        if crate::gix_read::delete_ref(self.repo.root(), &tmp_ref).is_none() {
            let _ = self.repo.git().args(["update-ref", "-d", &tmp_ref]).run();
        }
        let Some(commit) = commit else {
            return Err(GitError::Meta("git fast-import wrote no commit".to_owned()));
        };
        if let Some(prev) = prev
            && self.commit_tree_oid(&commit)? == self.commit_tree_oid(prev)?
        {
            return Ok(None);
        }
        Ok(Some(commit))
    }

    /// `commit` with `entries` (key -> blob id) put back into its tree,
    /// none of the blobs read; the same commit otherwise (parents, message,
    /// author). Returns the new commit; no ref moves.
    fn graft_commit(&self, commit: &str, entries: &[(&Key, &String)]) -> Result<String, GitError> {
        let mut paths = Vec::new();
        for (k, oid) in entries {
            let p = guarded("building a git-meta tree path", || {
                git_meta_lib::tree_paths::tree_path(&k.to_target(), &k.key)
            })?;
            paths.push((p, oid.as_str()));
        }
        let tree = self.tree_with(Some(&format!("{commit}^{{tree}}")), &paths, &[])?;
        if let Some(c) = crate::gix_read::write_commit_with_tree(self.repo.root(), commit, &tree) {
            return Ok(c);
        }
        let raw = self.repo.git().args(["cat-file", "commit", commit]).run()?;
        let mut lines = raw.splitn(2, |b| *b == b'\n');
        let (Some(first), Some(rest)) = (lines.next(), lines.next()) else {
            return Err(GitError::Parse(format!("commit {commit} has no header")));
        };
        if !first.starts_with(b"tree ") {
            return Err(GitError::Parse(format!(
                "commit {commit} does not start with its tree"
            )));
        }
        let mut obj = format!("tree {tree}\n").into_bytes();
        obj.extend_from_slice(rest);
        let c = self
            .repo
            .git()
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .run_with_stdin(&obj)?;
        parse_oid(&c)
    }

    /// Write the tree `base` (a tree-ish; `None`: empty) with `entries`
    /// (path -> blob id) added or replaced and the paths of `removed` taken
    /// out (a path it does not hold is left alone), none of the blobs read.
    fn tree_with(
        &self,
        base: Option<&str>,
        entries: &[(String, &str)],
        removed: &[String],
    ) -> Result<String, GitError> {
        let base_oid = base.map(|b| b.strip_suffix("^{tree}").unwrap_or(b));
        let upserts: Vec<(&[u8], &str, &str)> = entries
            .iter()
            .map(|(p, oid)| (p.as_bytes(), "100644", *oid))
            .collect();
        let removed_bytes: Vec<&[u8]> = removed.iter().map(String::as_bytes).collect();
        if let Some(t) = crate::gix_read::write_tree_entries(
            self.repo.root(),
            base_oid,
            &upserts,
            &removed_bytes,
        ) {
            return Ok(t);
        }
        let dir = tempfile::tempdir()?;
        let index = dir.path().join("index");
        if let Some(b) = base {
            self.repo
                .git()
                .args(["read-tree", b])
                .env("GIT_INDEX_FILE", &index)
                .run()?;
        }
        let mut info = Vec::new();
        // Mode 0 takes the path out of the index.
        for path in removed {
            info.extend_from_slice(
                format!("0 0000000000000000000000000000000000000000\t{path}").as_bytes(),
            );
            info.push(0);
        }
        for (path, oid) in entries {
            info.extend_from_slice(format!("100644 blob {oid}\t{path}").as_bytes());
            info.push(0);
        }
        self.repo
            .git()
            .args(["update-index", "-z", "--index-info"])
            .env("GIT_INDEX_FILE", &index)
            .run_with_stdin(&info)?;
        let t = self
            .repo
            .git()
            .args(["write-tree", "--missing-ok"])
            .env("GIT_INDEX_FILE", &index)
            .run()?;
        parse_oid(&t)
    }

    /// The values `tip` (the remote's tip, which `local` contains) holds
    /// that `local` does not and this store has no deletion record for: key
    /// -> the tip's blob. Found from the trees' difference (`git diff-tree`,
    /// whose cost is what differs, not the size of the trees), so a fetch
    /// pays nothing when nothing was lost.
    fn lost_values(&self, tip: &str, local: &str) -> Result<BTreeMap<Key, String>, GitError> {
        let raw = match crate::gix_read::diff_commits_raw(self.repo.root(), Some(tip), local) {
            Some(r) => r,
            None => self
                .repo
                .git()
                .args([
                    "diff-tree",
                    "-r",
                    "-z",
                    "--no-renames",
                    "--diff-filter=D",
                    tip,
                    local,
                ])
                .run()?,
        };
        let mut lost = BTreeMap::new();
        let mut fields = raw.split(|b| *b == 0);
        while let Some(head) = fields.next() {
            if head.is_empty() {
                continue;
            }
            let Some(path) = fields.next() else {
                break;
            };
            let Some(head) = head
                .strip_prefix(b":")
                .and_then(|h| std::str::from_utf8(h).ok())
            else {
                continue;
            };
            let f: Vec<&str> = head.split(' ').collect();
            let [_, _, old_oid, _, "D"] = f.as_slice() else {
                continue;
            };
            // Only what git-meta reads as a string value at its own path.
            if let Ok(Some((key, false))) = Self::classify_change("D", "100644", "000000", path)
                && is_oid(old_oid)
            {
                lost.insert(key, (*old_oid).to_owned());
            }
        }
        if lost.is_empty() {
            return Ok(lost);
        }
        let recorded = self.deletion_records_of(lost.keys())?;
        lost.retain(|k, _| !recorded.contains(k));
        Ok(lost)
    }

    /// Which of `keys` the store holds a deletion record for.
    fn deletion_records_of<'k>(
        &self,
        keys: impl Iterator<Item = &'k Key>,
    ) -> Result<BTreeSet<Key>, GitError> {
        self.keys_in(
            keys,
            "SELECT 1 FROM tombstones WHERE tombstone_type = 'metadata' \
             AND target_type = ?1 AND target_value = ?2 AND key = ?3",
        )
    }

    /// Which of `keys` the store holds a row for (promised ones included,
    /// side-remote imports excluded, as [`AttestStore::store_rows`]).
    fn rows_of<'k>(&self, keys: impl Iterator<Item = &'k Key>) -> Result<BTreeSet<Key>, GitError> {
        self.keys_in(
            keys,
            "SELECT 1 FROM metadata WHERE target_type = ?1 AND target_value = ?2 \
             AND key = ?3 AND source_ref IS NULL",
        )
    }

    /// Which of `keys` `sql` (a lookup by target type, value and key) finds.
    fn keys_in<'k>(
        &self,
        keys: impl Iterator<Item = &'k Key>,
        sql: &str,
    ) -> Result<BTreeSet<Key>, GitError> {
        let Some((path, db)) = self.db_ro()? else {
            return Ok(BTreeSet::new());
        };
        let mut stmt = db.prepare(sql).map_err(|e| sql_err(&path, e))?;
        let mut out = BTreeSet::new();
        for k in keys {
            let found = stmt
                .exists(rusqlite::params![
                    k.target_type.as_str(),
                    k.target_value,
                    k.key
                ])
                .map_err(|e| sql_err(&path, e))?;
            if found {
                out.insert(k.clone());
            }
        }
        Ok(out)
    }

    /// Put `entries` (key -> blob id: values of `remote`'s `remote_ref`
    /// that `local`, the tip of `local_ref`, lost without this store
    /// deleting them) back into the local metadata, without reading them:
    /// a commit on top of `local` whose tree holds each at the remote's
    /// blob (and no deletion record of it, which the store does not have
    /// either), then a row for each key the store has none for, pointing at
    /// that blob (promised when it is not here, as a fetch makes it).
    /// Returns the new commit, now the tip of `local_ref`, and the note
    /// that says so.
    ///
    /// 2.10: on 6 November 2026 a vex laptop's local metadata commit had
    /// lost 4,484 manifests and objects the remote held (see
    /// [`AttestStore::serialize_with_git_meta`]), the merges after it kept
    /// them out, and every push refused to delete them for everyone until
    /// the store was reset by hand. The published tree must hold every
    /// value of the remote's tip except those this store deleted (has a
    /// deletion record for); a value lost otherwise is put back.
    fn restore_lost_values(
        &self,
        local_ref: &str,
        local: &str,
        entries: &BTreeMap<Key, String>,
        remote: &str,
        remote_ref: &str,
    ) -> Result<(String, String), GitError> {
        let Some((first, _)) = entries.first_key_value() else {
            return Ok((local.to_owned(), String::new()));
        };
        let note = format!(
            "restored {} value(s) of {remote}'s {remote_ref} that this store had lost without deleting them (first: {} {})",
            entries.len(),
            target_label(&first.to_target()),
            first.key
        );
        let mut paths = Vec::with_capacity(entries.len());
        let mut records = Vec::with_capacity(entries.len());
        for (k, oid) in entries {
            let target = k.to_target();
            paths.push((
                guarded("building a git-meta tree path", || {
                    git_meta_lib::tree_paths::tree_path(&target, &k.key)
                })?,
                oid.as_str(),
            ));
            records.push(guarded("building a git-meta tree path", || {
                git_meta_lib::tree_paths::tombstone_path(&target, &k.key)
            })?);
        }
        let tree = self.tree_with(Some(&format!("{local}^{{tree}}")), &paths, &records)?;
        let msg = format!(
            "vci: restore {} value(s) of {remote}'s {remote_ref} lost without a deletion record",
            entries.len()
        );
        let commit = match crate::gix_read::write_commit(
            self.repo.root(),
            &tree,
            &[local],
            &format!("{msg}\n"),
            now_ms() / 1000,
        ) {
            Some(c) => c,
            None => {
                let mut git = self.repo.git().args([
                    "commit-tree",
                    "--no-gpg-sign",
                    &tree,
                    "-p",
                    local,
                    "-m",
                    &msg,
                ]);
                for (k, v) in IDENTITY {
                    git = git.env(k, v);
                }
                parse_oid(&git.run()?)?
            }
        };
        let was_covered = self.covered_commit().as_deref() == Some(local);
        self.cas_ref(
            local_ref,
            Some(&commit),
            local,
            "vci: restore values lost without a deletion record",
        )?;
        // Trees written here on `local`'s: complete when it was.
        if self.known_complete(local) {
            self.mark_complete(&commit);
        }
        let rows = self.rows_of(entries.keys())?;
        let missing: BTreeMap<Key, String> = entries
            .iter()
            .filter(|(k, _)| !rows.contains(*k))
            .map(|(k, o)| (k.clone(), o.clone()))
            .collect();
        if !missing.is_empty() {
            let session = self.session()?;
            let inline_max = guarded("reading the store", || session.store().object_max_size())?;
            drop(session);
            self.mark_values(&missing, &commit, now_ms(), inline_max)?;
        }
        if was_covered {
            self.set_covered_commit(&commit);
        }
        Ok((commit, note))
    }

    /// Warnings about project-target settings that affect attestations for
    /// everyone who exchanges metadata with this repository.
    fn settings_warnings(&self, session: &mut Option<Session>, report: &mut Report) {
        if let Ok(Some((db_path, ro))) = self.db_ro()
            && !Self::ro_has_prune_rules(&ro, &db_path).unwrap_or(true)
            && !Self::ro_has_filter_rules(&ro, &db_path).unwrap_or(true)
        {
            return;
        }
        let Ok(s) = self.ensure_session(session) else {
            return;
        };
        let store = s.store();
        let mut prune = Vec::new();
        for k in PRUNE_KEYS {
            if let Ok(Some(v)) = store.get(&Target::project(), k) {
                let v: String = serde_json::from_str(&v.value).unwrap_or(v.value);
                prune.push(format!("{k} = {v}"));
            }
        }
        if !prune.is_empty() {
            report.warn(format!(
                "git-meta auto-prune is configured in this repository's shared metadata ({}): every `git meta serialize` or `git meta push`, by anyone, then drops the least recently written keys, attestations included, from the remote and from every store that fetches it. Pruned attestations only make their units run until attested again (vci's own push never prunes). To turn it off: `git meta rm project meta:prune:max-keys` (and max-size), then `git meta push`",
                prune.join(", ")
            ));
        }
        match git_meta_lib::tree::filter::parse_filter_rules(store) {
            Err(e) => report.warn(format!("cannot read git-meta filter rules: {e}")),
            Ok(rules) => {
                let sample = attestation_key(&"0".repeat(64), &"0".repeat(16), &"0".repeat(64));
                match git_meta_lib::tree::filter::classify_key(&sample, &rules) {
                    Some(d) if d == ["main"] => {}
                    other => report.warn(format!(
                        "a git-meta filter rule (meta:filter or local:meta:filter on the project target) {} vci's attestation keys; vci refuses to fetch or push while serializing would drop them",
                        match other {
                            None => "excludes".to_owned(),
                            Some(d) => format!("routes to {} instead of main", d.join(",")),
                        }
                    )),
                }
            }
        }
    }

    /// Fetch the remote's `refs/<ns>/main` into its tracking ref (its
    /// commits and trees, no values: see the module docs), serialize local
    /// values, and materialize the remote's into the local store (git-meta's
    /// merge, done from the trees' paths). Same refs and result as `git meta
    /// pull`.
    pub fn fetch(&self, remote: Option<&str>) -> Result<FetchOutcome, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "fetch");
        self.fetch_ahead(remote, None)
    }

    /// [`AttestStore::fetch`] beside a plan that tells `ahead` which units
    /// it reads first (vci 2.11, [`vci_store::Exchange::fetch_ahead`]): once
    /// the fetched tip's keys are listed, the values of the candidates the
    /// plan will choose among them, then the verdict objects those values
    /// name, are downloaded in a thread of their own while the merge runs
    /// (two round trips that a fresh clone's plan made one after the other
    /// after the fetch). Only blobs are downloaded there: the store's rows
    /// are the merge's, and the plan's own fetches find the blobs here and
    /// download nothing. Best effort: a failure there is the plan's to meet
    /// again, as before.
    pub fn fetch_ahead(
        &self,
        remote: Option<&str>,
        ahead: Option<&vci_store::ReadsAhead>,
    ) -> Result<FetchOutcome, GitError> {
        let (outcome, _) = self.fetch_ahead_inner(remote, ahead, false)?;
        Ok(outcome)
    }

    /// Like [`AttestStore::fetch_ahead`], also returning the stored attestation
    /// count without an extra SQLite open when the fetch already populated the
    /// cold store from `tip_snap`.
    pub fn fetch_ahead_with_count(
        &self,
        remote: Option<&str>,
        ahead: Option<&vci_store::ReadsAhead>,
    ) -> Result<(FetchOutcome, usize), GitError> {
        let (outcome, count) = self.fetch_ahead_inner(remote, ahead, true)?;
        let count = match count {
            Some(n) => n,
            None => self.reader()?.count()?,
        };
        Ok((outcome, count))
    }

    fn fetch_ahead_inner(
        &self,
        remote: Option<&str>,
        ahead: Option<&vci_store::ReadsAhead>,
        want_count: bool,
    ) -> Result<(FetchOutcome, Option<usize>), GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "fetch_ahead");
        // However the fetch ends, the plan's units are no longer waited
        // for.
        struct Close<'r>(Option<&'r vci_store::ReadsAhead>);
        impl Drop for Close<'_> {
            fn drop(&mut self) {
                if let Some(a) = self.0 {
                    a.close();
                }
            }
        }
        let _close = Close(ahead);
        let _lock = self.exchange_lock()?;
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let name = {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.ensure_remote");
            self.ensure_remote(remote)?
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut report = Report::default();
            let fetched = std::thread::scope(|scope| {
                // Closed before the scope waits for the thread below.
                let _closing = Close(ahead);
                self.fetch_named_ahead(&name, &mut report, false, ahead.map(|a| (scope, a)))
            });
            match fetched {
                Ok(round) => {
                    return Ok((
                        FetchOutcome {
                            remote: name,
                            found: round.found,
                            warnings: report.warnings,
                            notes: report.notes,
                        },
                        if want_count {
                            round.attestation_count
                        } else {
                            None
                        },
                    ));
                }
                Err(e) if attempt < FETCH_ATTEMPTS && is_ref_race(&e) => {
                    backoff(attempt, 20, 500);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn fetch_named(
        &self,
        name: &str,
        report: &mut Report,
        for_push: bool,
    ) -> Result<Round, GitError> {
        self.fetch_named_ahead(name, report, for_push, None)
    }

    /// [`AttestStore::fetch_named`], downloading in a thread of `scope` what
    /// `ahead` says the plan reads first (see [`AttestStore::fetch_ahead`]).
    fn fetch_named_ahead<'scope, 'env>(
        &'env self,
        name: &'env str,
        report: &mut Report,
        for_push: bool,
        ahead: Option<(
            &'scope std::thread::Scope<'scope, 'env>,
            &'env vci_store::ReadsAhead,
        )>,
    ) -> Result<Round, GitError> {
        let _ro_scope = self.ro_scope();
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let ns = self.namespace()?;
        let remote_ref = format!("refs/{ns}/main");
        let local_ref = format!("refs/{ns}/local/main");
        let remotes = self.remotes()?;
        let tracking = if remotes.iter().any(|r| r.0 == name && r.2 && r.3) {
            format!("refs/{ns}/remotes/{name}/main")
        } else {
            format!("refs/{ns}/remotes/main")
        };
        // A ref naming a commit this clone lacks fails every `git fetch`
        // (see [`AttestStore::drop_unreadable_refs`]).
        {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.drop_unreadable_refs");
            self.drop_unreadable_refs(&[&local_ref, &tracking], report)?;
        }
        // git-meta imports a side remote's values as rows of their own
        // (never serialized, the local ref left alone), not as a merge.
        let side = remotes
            .iter()
            .any(|r| r.3 && tracking == format!("refs/{ns}/remotes/{}/main", r.0));
        // Commits and trees only (a tree's paths are its keys): values are
        // fetched when read (see the module docs). The first fetch of the
        // tracking ref takes the commits alone (`tree:0`) and then the tip's
        // tree: the history is complete (never shallow) without
        // downloading the trees of every commit in it. Later ones take the
        // commits since the tip they have, with their trees, so the local
        // metadata commit and the remote's keep the history (and the merge
        // bases' trees) they share.
        // The tip this clone last fetched, read before `git fetch`
        // force-updates the tracking ref: the base of a merge with a
        // rewritten history (see [`AttestStore::rewritten_base`]).
        let mut initial_refs = self.read_refs(&[&tracking, &local_ref])?;
        let local_initial = initial_refs.pop().flatten();
        let fetched_before = initial_refs.pop().flatten();
        let first = fetched_before.is_none();
        // A tip materialized into this store last time needs no listing
        // (1.7 s for vex's 200k entries, on every plan): it was clean, or
        // the marker would name the sanitized commit made on top of it. It
        // is listed below when the merge runs after all. (2.10: also the
        // commit this clone's last push published, see `push_impl`.)
        let marker = self.materialized_marker(&tracking)?;
        let previous = std::fs::read_to_string(&marker)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| is_oid(s));
        // 2.10: the tips this clone had before a `git fetch` moved the
        // tracking ref, while no fetch since finished its merge, newest
        // first; noted before this one's `git fetch` moves it again. The
        // marker says what the last finished fetch or push had; a fetch
        // killed (or failing) between its `git fetch` and the end of its
        // merge leaves the tracking ref at a tip nothing here was merged
        // with, and when that tip was a rewritten history, the tip before
        // it (this clone's own last push, say) was known nowhere else: the
        // next merge took an older base, and what this clone had pushed
        // since looked like its own additions, published again after
        // another clone deleted them.
        let unmerged_file = Self::unmerged_tips_file(&marker);
        let mut unmerged = if side {
            Vec::new()
        } else {
            read_tips(&unmerged_file)
        };
        if !side
            && let Some(before) = &fetched_before
            && previous.as_ref() != Some(before)
            && !unmerged.contains(before)
        {
            unmerged.insert(0, before.clone());
            unmerged.truncate(UNMERGED_TIPS_MAX);
            write_tips(&unmerged_file, &unmerged);
        }
        let refspec = format!("+{remote_ref}:{tracking}");
        // One round trip: fetch the ref, and read "not there yet" from git's
        // own error (an `ls-remote` first would be a second round trip, about
        // half a second against GitHub).
        let fetch = |filter: &str| -> Result<Vec<u8>, GitError> {
            self.filtered_fetch(name, filter)?
                .args([
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--no-write-fetch-head",
                    "--recurse-submodules=no",
                ])
                .arg(format!("--filter={filter}"))
                .arg(name)
                .arg(&refspec)
                .run()
        };
        // Each step's time under VCI_TIMING (2.1.14: a job's push spent 28 s
        // here before its 3.5 s materialize, in no step the log named).
        let timed = vci_core::metrics::on();
        let step = |what: &str, since: std::time::Instant| {
            if timed {
                vci_core::metrics::record_secs(
                    &format!("fetch: {what}"),
                    since.elapsed().as_secs_f64(),
                );
            }
        };
        // The local metadata commit's tree first (2.7.0): a store restored
        // from a CI cache that left out trees vci wrote (vex, Oct 21-22:
        // every pull request job's fetch and push failed for 18 hours on
        // `ls-tree` of the cached local commit, `could not fetch <tree> from
        // promisor remote`). A commit that was pushed is on the remote, so
        // its trees are fetched by id like the tip's, before the fetch
        // (git 2.56's fetch itself dies on them: `should_include_obj should
        // only be called on existing objects`).
        //
        // On a cold DB (`!has_store_file()` and `!for_push && !side`), defer
        // this full-tree walk past `try_cold_fetch` (which only sends commit
        // OIDs, never walking `local`'s tree): if `cold_ff` fast-forwards
        // `local_ref` directly to the complete `tip`, walking `local`'s entire
        // tree is unnecessary; fallback to stock `git fetch` or non-`cold_ff`
        // paths still complete `local` before touching it.
        let mut deferred_local_complete: Option<String> = None;
        let mut pending_local_complete_check = false;
        if let Some(local) = local_initial.as_deref() {
            if !self.has_store_file() && !for_push && !side {
                pending_local_complete_check = true;
            } else {
                let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.complete_local_tree");
                let t = std::time::Instant::now();
                match self.complete_tree_deferred(name, local) {
                    Ok(true) => deferred_local_complete = Some(local.to_owned()),
                    Ok(false) => {}
                    Err(e) => report.warn(format!(
                        "the local metadata commit {local} names trees this clone lacks and {name} did not serve: {e}"
                    )),
                }
                step("complete the local commit's tree", t);
            }
        }
        let t = std::time::Instant::now();
        let mut have_commits: Vec<&str> = Vec::with_capacity(2);
        if let Some(prev) = fetched_before.as_deref() {
            have_commits.push(prev);
        }
        if !side
            && let Some(local) = local_initial.as_deref()
            && !have_commits.contains(&local)
        {
            have_commits.push(local);
        }
        let coalesced = if let Ok(Some(remote_url)) = self.remote_url(name) {
            let mut ensure_promisor = || self.ensure_no_lazy_fetch_remote();
            let index_pack = |pack: &[u8], promisor: bool| self.index_pack_bytes(pack, promisor);
            crate::fetch_v2::try_cold_fetch(
                self.repo.root(),
                name,
                &remote_url,
                &remote_ref,
                &have_commits,
                ahead.is_none(),
                store_sync_mode() != "OFF",
                &mut ensure_promisor,
                &index_pack,
            )
        } else {
            None
        };
        let mut preloaded_listing: Option<(String, String, Vec<u8>)> = None;
        let mut preloaded_tombstones: HashMap<String, Vec<u8>> = HashMap::new();
        let mut tip_complete = false;
        let mut fetched_tip: Option<String> = None;
        let found = match coalesced {
            Some(crate::fetch_v2::ColdFetchOutcome::MissingRef) => false,
            Some(crate::fetch_v2::ColdFetchOutcome::Fetched {
                tip,
                tree_listing,
                tombstone_blobs,
            }) => {
                if fetched_before.as_deref() != Some(tip.as_str()) {
                    self.update_ref(&tracking, &tip, "vci: coalesced metadata fetch")?;
                }
                if let Some((tree, listing)) = tree_listing {
                    preloaded_listing = Some((tip.clone(), tree, listing));
                    tip_complete = true;
                }
                preloaded_tombstones = tombstone_blobs;
                fetched_tip = Some(tip);
                true
            }
            None => {
                if pending_local_complete_check && let Some(local) = local_initial.as_deref() {
                    pending_local_complete_check = false;
                    let _s =
                        vci_core::span!(debug, "vci.git_meta", op = "fetch.complete_local_tree");
                    let t_local = std::time::Instant::now();
                    match self.complete_tree_deferred(name, local) {
                        Ok(true) => deferred_local_complete = Some(local.to_owned()),
                        Ok(false) => {}
                        Err(e) => report.warn(format!(
                            "the local metadata commit {local} names trees this clone lacks and {name} did not serve: {e}"
                        )),
                    }
                    step("complete the local commit's tree", t_local);
                }
                let mut fetched = fetch(if first { "tree:0" } else { "blob:none" });
                if first && matches!(&fetched, Err(e) if e.to_string().contains("filter")) {
                    // A server that refuses tree filters (`uploadpackfilter.tree.allow
                    // = false`) still serves blobless fetches.
                    fetched = fetch("blob:none");
                }
                match fetched {
                    Ok(_) => {
                        crate::gix_read::refresh_repo_scope(self.repo.root());
                        true
                    }
                    Err(e) if is_missing_remote_ref(&e) => false,
                    Err(e) => return Err(e),
                }
            }
        };
        let fetched_at = std::time::Instant::now();
        step("git fetch (commits and trees)", t);
        // When the remote definitively confirmed its ref does not exist (never
        // on a transient network error), prune any stale local tracking ref so
        // later push rounds do not mistake the absent remote ref for a moved
        // tip and loop `MOVED_SKIPS` times.
        if !found && let Some(stale) = fetched_before.as_deref() {
            self.cas_ref(&tracking, None, stale, "vci: remote metadata ref absent")?;
        }
        failpoint("fetch-after-git-fetch");
        if found && fetched_tip.is_none() {
            fetched_tip = self.read_ref(&tracking)?;
        }
        // Verify tip tree completeness; if `try_cold_fetch` already decoded
        // the tip pack's complete tree in memory, reuse it directly without
        // reopening the ODB or re-walking the tree.
        if found
            && !tip_complete
            && let Some(tip) = fetched_tip.clone()
        {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.complete_tip_tree");
            let t = std::time::Instant::now();
            if deferred_local_complete.as_deref() == Some(tip.as_str()) || self.known_complete(&tip)
            {
                tip_complete = true;
            } else if let Some((tree, listing)) =
                crate::gix_read::commit_ls_tree_recursive(self.repo.root(), &tip)
            {
                preloaded_listing = Some((tip, tree, listing));
                tip_complete = true;
            } else {
                self.complete_tree(name, &tip)?;
                tip_complete = true;
            }
            step("complete the tip's tree", t);
        }
        // Lazily open `git_meta_lib::Session` only if an existing SQLite store
        // needs migration (`user_version < 6`), or if a later fallback requires
        // it. On a brand-new clone (`!has_store_file()`), skip eager session
        // creation so `materialize_lazy` / `cover_local_ref` creates the WAL v6
        // schema and writes all rows in ONE bulk transaction + checkpoint.
        let db_ready_before_session = self
            .db_ro()?
            .is_some_and(|(_, ro)| Self::db_schema_ready(&ro));
        if !db_ready_before_session && self.has_store_file() {
            Self::clear_ro_scope();
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.session_open");
            let _ = self.session()?;
        }
        let purged = if db_ready_before_session {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.purge_pre");
            self.purge_unserializable_rows()?
        } else {
            0
        };
        if purged > 0 {
            report.warn(format!(
                "removed {purged} entr{} from the local git-meta store whose target git-meta cannot serialize (left by an earlier fetch of a malformed tree)",
                if purged == 1 { "y" } else { "ies" }
            ));
        }
        let mut session: Option<Session> = None;
        let mut tip_snap: Option<KeySnapshot> = None;
        let mut deferred_listing: Option<(String, String, Vec<u8>)> = None;
        let raw_tip = if found { fetched_tip } else { None };
        let db_empty_before = self.store_is_empty()?;
        let store_empty = local_initial.is_none() && db_empty_before;
        // Also when the tip is the local metadata commit (this clone, or the
        // job whose cache it restored, pushed it): nothing to merge, so
        // nothing to list (2.7.24: the marker named the tip before that
        // push, and every CI plan listed the tip, 0.85 s).
        let unchanged = raw_tip.is_some() && (raw_tip == previous || raw_tip == local_initial);
        if unchanged && let Some((c, _, _)) = preloaded_listing.take() {
            self.mark_complete(&c);
        }
        let mut sanitized_tip: Option<String> = None;
        if found
            && !unchanged
            && let Some(tip) = raw_tip.clone()
        {
            let t = std::time::Instant::now();
            let snap = {
                let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.snapshot_keys");
                let pre = preloaded_listing
                    .take()
                    .and_then(|(c, tree, listing)| (c == tip).then_some((tree, listing)));
                if !side && let Some((tree, listing)) = pre {
                    // Defer `vci_tree_listing` persistence so `materialize_lazy`
                    // writes it inside `mark_values_gated`'s single SQLite txn.
                    let (snap, _) = self.snapshot_keys_with_preloaded(
                        &tip,
                        Some((tree.as_str(), listing.as_slice())),
                        false,
                    )?;
                    deferred_listing = Some((tip.clone(), tree, listing));
                    snap
                } else {
                    self.snapshot_keys_with_preloaded(
                        &tip,
                        pre.as_ref().map(|(t, l)| (t.as_str(), l.as_slice())),
                        true,
                    )?
                    .0
                }
            };
            step("list the tip's keys", t);
            if let Some(clean) = &snap.clean_tree {
                // Merge a copy of the tip without what git-meta cannot read:
                // a commit on top of it, so a push stays a fast-forward. It is
                // made the same way every time (same tree, parent, identity
                // and date), so later fetches merge the same commit.
                let commit_time = match crate::gix_read::commit_info(self.repo.root(), &tip) {
                    Some(Some(info)) => Some(info.committer_time),
                    _ => None,
                };
                let commit = match commit_time.and_then(|ts| {
                    crate::gix_read::write_commit(
                        self.repo.root(),
                        clean,
                        &[tip.as_str()],
                        "vci: leave out entries git-meta cannot read\n",
                        ts,
                    )
                }) {
                    Some(c) => c,
                    None => {
                        let date = match commit_time {
                            Some(ts) => format!("@{ts} +0000"),
                            None => self
                                .repo
                                .git()
                                .args(["log", "-1", "--format=@%ct +0000", &tip])
                                .run_str()?,
                        };
                        let mut git = self.repo.git().args([
                            "commit-tree",
                            "--no-gpg-sign",
                            clean,
                            "-p",
                            &tip,
                            "-m",
                            "vci: leave out entries git-meta cannot read",
                        ]);
                        for (k, v) in IDENTITY {
                            git = git.env(k, v);
                        }
                        let git = git
                            .env("GIT_AUTHOR_DATE", &date)
                            .env("GIT_COMMITTER_DATE", &date);
                        parse_oid(&git.run()?)?
                    }
                };
                self.cas_ref(
                    &tracking,
                    Some(&commit),
                    &tip,
                    "vci: sanitize fetched metadata",
                )?;
                sanitized_tip = Some(commit);
                report.warn(format!(
                    "ignored {} entr{} of {name}'s {remote_ref} that git-meta cannot read (first: {}); a vci push publishes the tree without them",
                    snap.bad.len(),
                    if snap.bad.len() == 1 { "y" } else { "ies" },
                    snap.bad[0]
                ));
            }
            if !side && let Some((scope, ahead)) = ahead {
                let blobs = snap.value_blobs.clone();
                scope.spawn(move || self.download_ahead(name, ahead, &blobs));
            }
            tip_snap = Some(snap);
        }
        let full = std::env::var_os("VCI_MATERIALIZE").is_some_and(|v| v == "full");
        let tip_now_pre = if found {
            sanitized_tip.as_deref().or(raw_tip.as_deref())
        } else {
            None
        };
        let mut cold_ff = if !for_push
            && !side
            && found
            && !unchanged
            && db_empty_before
            && !full
            && let (Some(local_oid), Some(tip_oid), Some(snap)) =
                (local_initial.as_deref(), tip_now_pre, tip_snap.as_ref())
        {
            self.cold_ancestor_ff_check(local_oid, tip_oid, snap)
                .map(|(del_m, del_o)| (local_oid.to_owned(), del_m, del_o))
        } else {
            None
        };
        if pending_local_complete_check
            && cold_ff.is_none()
            && let Some(local) = local_initial.as_deref()
        {
            pending_local_complete_check = false;
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.complete_local_tree");
            let t_local = std::time::Instant::now();
            match self.complete_tree_deferred(name, local) {
                Ok(true) => deferred_local_complete = Some(local.to_owned()),
                Ok(false) => {}
                Err(e) => report.warn(format!(
                    "the local metadata commit {local} names trees this clone lacks and {name} did not serve: {e}"
                )),
            }
            step("complete the local commit's tree", t_local);
        }
        let t = std::time::Instant::now();
        // When `serialize_checked` or `materialize_lazy` follows in this round,
        // defer the WAL checkpoint on `cover_local_ref` so we do not flush two
        // 3-fsync SQLite checkpoints back-to-back; `fetch_named_ahead` and
        // `push_impl` call `truncate_wal_if_nonempty()` before returning.
        let checkpoint_cover =
            (!found || unchanged || raw_tip.is_none()) && (store_empty || cold_ff.is_some());
        let mut restored = if local_initial.is_none() || cold_ff.is_some() {
            0
        } else {
            self.cover_local_ref(&mut session, name, &local_ref, checkpoint_cover)?
        };
        step("cover the local ref", t);
        if restored > 0 {
            report.note(format!(
                "restored {restored} entr{} of {local_ref} into this repository's git-meta store, which did not hold them (a new or replaced .git/git-meta.sqlite)",
                if restored == 1 { "y" } else { "ies" }
            ));
        }
        // Only a push reads them (2.7.23: 0.4-2.5 s on vex's runners, for
        // the push's check of what it would delete).
        let t = std::time::Instant::now();
        let (deleted_here, tombstone_min_ts_ro) = if for_push {
            if store_empty {
                (BTreeSet::new(), None)
            } else {
                self.deletion_records_ro_with_min_ts()?
            }
        } else {
            (BTreeSet::new(), None)
        };
        step("read the store's deletion records", t);
        // Taken before the serialization reads the store (see below).
        let serialized_as_of = now_ms();
        // When pushing on top of a fetched primary tip that `local_initial`
        // already descends from (e.g. `push_inc_after_prune`, where `prune`
        // committed dropped tombstones onto `tip` and `collect_objects` wrote
        // more deletions), serialize directly with `parent = tip` so
        // `rebase_onto` becomes an instant no-op (zero extra commit, cas_ref,
        // or `mark_complete` SQLite transaction).
        let push_parent_override = if for_push && !side && found {
            match (
                sanitized_tip.as_deref().or(raw_tip.as_deref()),
                local_initial.as_deref(),
            ) {
                (Some(tip), Some(prev))
                    if prev != tip && self.is_ancestor(tip, prev).unwrap_or(false) =>
                {
                    Some(tip)
                }
                _ => None,
            }
        } else {
            None
        };
        let t = std::time::Instant::now();
        let mut serialized_local: Option<String> = None;
        let mut local_parent_is_tip = false;
        if !store_empty && cold_ff.is_none() {
            let (moved, new_local, used_parent_override) = self.serialize_checked(
                &mut session,
                &local_ref,
                local_initial.as_deref(),
                deferred_local_complete.as_deref(),
                push_parent_override,
                !found || unchanged,
            )?;
            if moved {
                deferred_local_complete = None;
                serialized_local = new_local;
                local_parent_is_tip = used_parent_override && push_parent_override.is_some();
            } else if new_local.is_some() {
                serialized_local = new_local;
            }
        }
        step("serialize the local metadata", t);
        // Materializing a side remote's tip is skipped when it is the one
        // materialized into this store last time (and nothing had to be
        // restored into the store, which would mean it is not that store any
        // more).
        let tip_now = if found {
            sanitized_tip.or_else(|| raw_tip.clone())
        } else {
            None
        };
        // Nor is there anything to merge when the local metadata commit
        // descends from the fetched tip (this clone pushed it, or merged it
        // before, and stored more since): a merge took 5 s on a laptop to
        // change nothing.
        let local_now = if store_empty {
            None
        } else if let Some((local_oid, _, _)) = &cold_ff {
            Some(local_oid.clone())
        } else if let Some(c) = serialized_local.clone() {
            Some(c)
        } else {
            self.read_ref(&local_ref)?
        };
        let descends = match (tip_now.as_deref(), local_now.as_deref()) {
            (Some(tip), Some(l)) if restored == 0 && cold_ff.is_none() => {
                local_parent_is_tip || tip == l || self.is_ancestor(tip, l).unwrap_or(false)
            }
            _ => false,
        };
        // (2.10: the primary remote's only when the local commit descends
        // from it. The marker alone also skipped it when the local commit no
        // longer did, a local ref deleted and serialized again, say, and
        // every push then refused: "does not contain ... after
        // materializing".)
        let materialized = if side {
            tip_now
                .as_deref()
                .is_some_and(|tip| restored == 0 && previous.as_deref() == Some(tip))
        } else {
            descends
        };
        let mut cold_lazy_done = false;
        let mut lazy_to_commit: Option<String> = None;
        if found && !materialized {
            if tip_snap.is_none()
                && let Some(tip) = &tip_now
            {
                let t = std::time::Instant::now();
                let snap = self.snapshot_keys(tip)?;
                step("list the tip's keys", t);
                tip_snap = Some(snap);
            }
            // The merge from paths knows what it dropped; only git-meta's
            // full merge needs the store's attestation keys listed before
            // and after (2.7.23: 1.1-1.9 s each on vex's runners).
            let t = std::time::Instant::now();
            let before = (side || full || tip_snap.is_none())
                .then(|| self.attestation_keys())
                .transpose()?;
            step("list the store's attestation keys", t);
            let t = std::time::Instant::now();
            let (mut manifests_before, mut objects_before): (BTreeSet<String>, BTreeSet<String>) =
                if side || store_empty {
                    (BTreeSet::new(), BTreeSet::new())
                } else if let Some((_, del_m, del_o)) = &cold_ff {
                    (del_m.clone(), del_o.clone())
                } else if let Some((db_path, ro)) = self.db_ro()? {
                    (
                        manifest_roots_on(&db_path, &ro)?,
                        object_rows_on(&db_path, &ro)?
                            .into_iter()
                            .map(|r| object_key(r.kind, &r.id))
                            .collect(),
                    )
                } else {
                    (BTreeSet::new(), BTreeSet::new())
                };
            step("list the store's manifests and objects", t);
            let mut local_before = if store_empty {
                None
            } else if let Some((local_oid, _, _)) = &cold_ff {
                Some(local_oid.clone())
            } else {
                self.read_ref(&local_ref)?
            };
            let started = std::time::Instant::now();
            // From the trees' paths (see `materialize_lazy`); git-meta's
            // materialize, which reads every value of the trees it merges,
            // imports side remotes and is the fallback for anything else.
            // `VCI_MATERIALIZE=full` (tests): git-meta's merge, every value
            // fetched and read, to compare with.
            // The tips this clone last had from the remote, newest first
            // (the tracking ref before this fetch, those noted before
            // fetches that did not finish, the marker): a merge with a
            // history rewritten since then takes the first one its local
            // commit has as the base (see [`AttestStore::rewritten_base`]).
            let last_fetched: Vec<String> = fetched_before
                .iter()
                .chain(unmerged.iter())
                .chain(previous.iter())
                .fold(Vec::new(), |mut v, c| {
                    if !v.contains(c) {
                        v.push(c.clone());
                    }
                    v
                });
            let mut lazy = match (&tip_now, &tip_snap) {
                (Some(tip), Some(snap)) if !side && !full => {
                    let listing_ref = deferred_listing
                        .as_ref()
                        .filter(|(c, _, _)| c == tip)
                        .map(|(c, t, l)| (c.as_str(), t.as_str(), l.as_slice()));
                    match self.materialize_lazy(
                        &mut session,
                        name,
                        &local_ref,
                        &tracking,
                        tip,
                        snap,
                        tip_complete,
                        deferred_local_complete.as_deref(),
                        store_empty,
                        cold_ff.as_ref().map(|(l, _, _)| l.as_str()),
                        listing_ref,
                        &preloaded_tombstones,
                        &last_fetched,
                        for_push && !side,
                        report,
                    ) {
                        Ok(m) => m,
                        Err(e) => {
                            report.note(format!(
                                "merging {name}'s {remote_ref} from its paths failed ({e}); merged it in full, every value read"
                            ));
                            None
                        }
                    }
                }
                _ => None,
            };
            // If cold-DB ancestor fast-forward aborted (e.g. a concurrent
            // writer populated the store before `BEGIN IMMEDIATE`, or a
            // sibling tracking ref forced fallback), restore `local_ref` and
            // run the standard path so no local entry or fallback invariant
            // is ever skipped.
            if cold_ff.is_some() && lazy.is_none() {
                cold_ff = None;
                if pending_local_complete_check && let Some(local) = local_initial.as_deref() {
                    let _s =
                        vci_core::span!(debug, "vci.git_meta", op = "fetch.complete_local_tree");
                    let t_local = std::time::Instant::now();
                    match self.complete_tree_deferred(name, local) {
                        Ok(true) => deferred_local_complete = Some(local.to_owned()),
                        Ok(false) => {}
                        Err(e) => report.warn(format!(
                            "the local metadata commit {local} names trees this clone lacks and {name} did not serve: {e}"
                        )),
                    }
                    step("complete the local commit's tree", t_local);
                }
                restored = self.cover_local_ref(&mut session, name, &local_ref, false)?;
                if restored > 0 {
                    report.note(format!(
                        "restored {restored} entr{} of {local_ref} into this repository's git-meta store, which did not hold them (a new or replaced .git/git-meta.sqlite)",
                        if restored == 1 { "y" } else { "ies" }
                    ));
                }
                let (moved, _, _) = self.serialize_checked(
                    &mut session,
                    &local_ref,
                    local_initial.as_deref(),
                    deferred_local_complete.as_deref(),
                    None,
                    false,
                )?;
                if moved {
                    deferred_local_complete = None;
                }
                if let Some((db_path, ro)) = self.db_ro()? {
                    manifests_before = manifest_roots_on(&db_path, &ro)?;
                    objects_before = object_rows_on(&db_path, &ro)?
                        .into_iter()
                        .map(|r| object_key(r.kind, &r.id))
                        .collect();
                } else {
                    manifests_before.clear();
                    objects_before.clear();
                }
                local_before = self.read_ref(&local_ref)?;
                if let (Some(tip), Some(snap)) = (&tip_now, &tip_snap) {
                    let listing_ref = deferred_listing
                        .as_ref()
                        .filter(|(c, _, _)| c == tip)
                        .map(|(c, t, l)| (c.as_str(), t.as_str(), l.as_slice()));
                    lazy = self
                        .materialize_lazy(
                            &mut session,
                            name,
                            &local_ref,
                            &tracking,
                            tip,
                            snap,
                            tip_complete,
                            deferred_local_complete.as_deref(),
                            false,
                            None,
                            listing_ref,
                            &preloaded_tombstones,
                            &last_fetched,
                            for_push && !side,
                            report,
                        )
                        .unwrap_or(None);
                }
            }
            let cold_ff_active = cold_ff.is_some();
            if lazy.is_none() {
                if let Some((c, tree, listing)) = deferred_listing.take() {
                    self.store_tree_listing(&c, &tree, &listing);
                }
                if let Some(tip) = &tip_now {
                    let mut commits = vec![tip.clone()];
                    if !side && let Some(l) = self.read_ref(&local_ref)? {
                        if let Some(b) = self.merge_base(&l, tip)? {
                            commits.push(b);
                        }
                        commits.push(l);
                    }
                    let commits: Vec<&str> = commits.iter().map(String::as_str).collect();
                    self.hydrate_trees(name, &commits)?;
                }
                let suffix = tracking
                    .strip_prefix(&format!("refs/{ns}/"))
                    .unwrap_or(&tracking)
                    .to_owned();
                // git-meta's materialize marks the store materialized as of
                // its time without reading what was modified, which would
                // leave out a row another writer stored since the
                // serialization above read the store (`vci run` beside this
                // fetch): it is pinned to the time that serialization is
                // marked as of (or the time before it read, when it had
                // nothing to do), so such a row stays newer than the marker
                // and the serialization that follows takes it, while the
                // rows the merge writes (the tree holds them) do not. A fresh
                // session reads the blobs just fetched.
                let marker = {
                    let s = self.ensure_session(&mut session)?;
                    guarded("reading the store", || s.store().get_last_materialized())?
                };
                session = None;
                let as_of = marker.map_or(serialized_as_of, |m| m.max(serialized_as_of));
                let pinned = self.session()?.with_timestamp(as_of);
                let _ = guarded("materializing fetched metadata", || {
                    pinned.materialize(Some(&suffix))
                })?;
                drop(pinned);
            }
            if vci_core::metrics::on() {
                let how = match &lazy {
                    Some(m) => format!(
                        "from paths{}, {} changed entr{}, {} not fetched",
                        if m.merged { ", a merge" } else { "" },
                        m.changed,
                        if m.changed == 1 { "y" } else { "ies" },
                        m.promised
                    ),
                    None => "full".to_owned(),
                };
                vci_core::timing_line!(
                    "materialize ({how}): {:.2}s",
                    started.elapsed().as_secs_f64()
                );
            }
            let t = std::time::Instant::now();
            let purged_post = if lazy.is_none() {
                let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.purge_post");
                self.purge_unserializable_rows()?
            } else {
                0
            };
            if purged_post > 0 {
                report.warn(
                    "removed entries the merge wrote that git-meta cannot serialize".to_owned(),
                );
            }
            step("purge what git-meta cannot serialize", t);
            let t = std::time::Instant::now();
            // On a cold non-merged lazy fetch into an initially empty store,
            // every live manifest/object blob in `tip` was just written as a
            // value (never tombstoned) and nothing existed beforehand to drop
            // (or for `cold_ff`, no manifest/object key was deleted between
            // `local_initial` and `tip`).
            let skip_restore = lazy.as_ref().is_some_and(|m| !m.merged)
                && (local_before.is_none() || cold_ff_active)
                && manifests_before.is_empty()
                && objects_before.is_empty();
            let mut restored_refs = 0usize;
            if !side && !skip_restore {
                let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.restore_referenced");
                let empty_blobs = BTreeMap::new();
                let remote_manifest_blobs = tip_snap
                    .as_ref()
                    .map_or(&empty_blobs, |s| &s.manifest_blobs);
                let remote_object_blobs =
                    tip_snap.as_ref().map_or(&empty_blobs, |s| &s.object_blobs);
                let back = self.restore_referenced_manifests(
                    &mut session,
                    name,
                    &manifests_before,
                    local_before.as_deref(),
                    remote_manifest_blobs,
                )?;
                restored_refs += back;
                if back > 0 {
                    report.note(format!(
                        "put back {back} input manifest(s) that attestations here reference, which a `vci prune` or supersession elsewhere deleted; the next `vci push` publishes them"
                    ));
                }
                let back = self.restore_referenced_objects(
                    &mut session,
                    name,
                    &objects_before,
                    local_before.as_deref(),
                    remote_object_blobs,
                )?;
                restored_refs += back;
                if back > 0 {
                    report.note(format!(
                        "put back {back} object(s) that attestations here reference, which a `vci prune` or supersession elsewhere deleted; the next `vci push` publishes them"
                    ));
                }
            }
            step("put back manifests and objects attestations reference", t);
            // Materialize may have applied tombstones or legacy deletes. When
            // `materialize_lazy` left the store completely up to date with no
            // concurrent modifications, no restored refs, and no filter rules,
            // `local_ref` already holds every store row so re-serializing is a
            // guaranteed no-op.
            let tip_has_filter = tip_snap.as_ref().is_some_and(|s| {
                s.values.iter().any(|k| {
                    k.target_type == TargetType::Project
                        && (k.key == "meta:filter" || k.key == "local:meta:filter")
                })
            });
            let cold_db_synced_to_tip = lazy.is_none()
                && !side
                && db_empty_before
                && purged_post == 0
                && tip_now.is_some()
                && self.read_ref(&local_ref).ok().flatten() == tip_now
                && self.db_ro().ok().flatten().is_some_and(|(db_path, ro)| {
                    Self::ro_last_materialized(&ro, &db_path)
                        .ok()
                        .flatten()
                        .is_some_and(|since| {
                            Self::ro_modified_keys_since(&ro, &db_path, since)
                                .is_ok_and(|m| m.is_empty())
                        })
                });
            let skip_post_serialize = (lazy.as_ref().is_some_and(|m| m.up_to_date)
                || cold_db_synced_to_tip)
                && restored_refs == 0
                && !tip_has_filter
                && if store_empty || cold_ff_active {
                    true
                } else if let Ok(Some((db_path, ro))) = self.db_ro() {
                    match Self::ro_has_filter_rules(&ro, &db_path) {
                        Ok(false) => true,
                        Ok(true) => self
                            .ensure_session(&mut session)
                            .and_then(|s| {
                                guarded("reading git-meta filter rules", || {
                                    git_meta_lib::tree::filter::parse_filter_rules(s.store())
                                })
                            })
                            .is_ok_and(|r| r.is_empty()),
                        Err(_) => false,
                    }
                } else {
                    false
                };
            let t = std::time::Instant::now();
            let post_serialize_moved = if !skip_post_serialize {
                let moved = self
                    .serialize_checked(
                        &mut session,
                        &local_ref,
                        None,
                        deferred_local_complete.as_deref(),
                        None,
                        true,
                    )?
                    .0;
                if moved {
                    deferred_local_complete = None;
                }
                moved
            } else {
                false
            };
            step("serialize after the merge", t);
            let t = std::time::Instant::now();
            let adopted_tip = if lazy.as_ref().is_none_or(|m| m.merged)
                && !side
                && let Some(tip) = &tip_now
            {
                self.adopt_equal_tip(&local_ref, tip)?
            } else {
                false
            };
            step("adopt an equal tip", t);
            let t = std::time::Instant::now();
            let implicit = match (&lazy, &before) {
                (Some(m), _) => m.without_record,
                (None, Some(before)) => {
                    let after = self.attestation_keys()?;
                    let empty_deleted = BTreeSet::new();
                    let remote_deleted =
                        tip_snap.as_ref().map_or(&empty_deleted, |s| &s.tombstones);
                    before
                        .difference(&after)
                        .filter(|k| !remote_deleted.contains(*k))
                        .count()
                }
                (None, None) => 0,
            };
            step("list the store's attestation keys again", t);
            if implicit > 0 {
                report.warn(format!(
                    "{implicit} attestation(s) were dropped from {name}'s {remote_ref} without a deletion record (git-meta's auto-prune does this) and are gone from this store too; their units run until attested again"
                ));
            }
            if let Some(tip) = &tip_now {
                write_tips(&marker, std::slice::from_ref(tip));
                let _ = std::fs::remove_file(&unmerged_file);
            }
            if let Some(m) = lazy {
                cold_lazy_done = (store_empty || cold_ff_active) && !m.merged && restored_refs == 0;
                if !post_serialize_moved && !adopted_tip && m.parent_is_tip {
                    local_parent_is_tip = true;
                }
                lazy_to_commit = if post_serialize_moved {
                    None
                } else if adopted_tip {
                    tip_now.clone()
                } else {
                    Some(m.to_commit)
                };
                deferred_local_complete = None;
            }
        } else {
            if let Some((c, tree, listing)) = deferred_listing.take() {
                self.store_tree_listing(&c, &tree, &listing);
            }
            if found
                && !side
                && let Some(tip) = &tip_now
            {
                // Nothing to merge: the local commit contains the tip, which is
                // then the newest tip this store has (2.10: noted, so that a
                // later merge with a rewritten history takes it as the base
                // even when a fetch is killed before then).
                if descends && previous.as_ref() != Some(tip) {
                    write_tips(&marker, std::slice::from_ref(tip));
                }
                if !unmerged.is_empty() {
                    let _ = std::fs::remove_file(&unmerged_file);
                }
            }
        }
        // 2.10: values of the fetched tip the local metadata commit lost
        // without this store deleting them are put back, so this clone's
        // plans can read them again (a push does it in its own check, which
        // lists both trees anyway). Never fails the fetch.
        if !for_push
            && !side
            && let Some(tip) = tip_now.as_deref()
            && lazy_to_commit.as_deref() != Some(tip)
        {
            let t = std::time::Instant::now();
            match self.restore_lost_since(&local_ref, tip, name, &remote_ref) {
                Ok(Some(note)) => report.note(note),
                Ok(None) => {}
                Err(e) => report.warn(format!(
                    "checking {local_ref} for values of {name}'s {remote_ref} it lost without a deletion record failed: {e}"
                )),
            }
            step("restore values lost without a deletion record", t);
        }
        let tip_has_settings_or_filter = tip_snap.as_ref().is_some_and(|s| {
            s.values.iter().any(|k| {
                k.target_type == TargetType::Project
                    && (PRUNE_KEYS.contains(&k.key.as_str())
                        || k.key == "meta:filter"
                        || k.key == "local:meta:filter")
            })
        });
        let t = std::time::Instant::now();
        if !cold_lazy_done || tip_has_settings_or_filter {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "fetch.settings_warnings");
            self.settings_warnings(&mut session, report);
        }
        step("settings warnings", t);
        let attestation_count = if cold_lazy_done {
            tip_snap.as_ref().map(|s| {
                s.values
                    .iter()
                    .filter(|k| parse_key(&k.key).is_some())
                    .count()
            })
        } else if !found && store_empty {
            Some(0)
        } else {
            None
        };
        let round_tip_snap = match (tip_now.as_ref(), tip_snap) {
            (Some(t), Some(s)) if raw_tip.as_deref() == Some(t.as_str()) => Some((t.clone(), s)),
            _ => None,
        };
        let (tombstone_count, tombstone_min_ts) = if for_push && (!found || materialized) {
            (Some(deleted_here.len()), tombstone_min_ts_ro)
        } else {
            (None, None)
        };
        // Exact post-round `local_ref` OID when no merge/post-serialize/restore
        // moved it after `local_now` was observed, or when `materialize_lazy`
        // left `local_ref` at `lazy_to_commit` without post-serialization.
        let round_local_now = if for_push && (!found || materialized) {
            local_now
        } else if for_push && local_parent_is_tip {
            lazy_to_commit
        } else {
            None
        };
        let round_local_parent_is_tip =
            local_parent_is_tip && round_local_now.is_some() && tip_now.is_some();
        if let Some(c) = deferred_local_complete.take() {
            self.mark_complete(&c);
        }
        if !for_push {
            self.truncate_wal_if_nonempty();
        }
        Ok(Round {
            found,
            fetched_at,
            deleted_here,
            tip_snap: round_tip_snap,
            tombstone_count,
            tombstone_min_ts,
            attestation_count,
            local_now: round_local_now,
            tip_now: if found { tip_now } else { None },
            tip_complete,
            local_parent_is_tip: round_local_parent_is_tip,
        })
    }

    /// The download of [`AttestStore::fetch_ahead`]: once `ahead` names the
    /// plan's units (or never, once the fetch closes it), the blobs of the
    /// candidates its `choose` picks among each unit's keys in `blobs` (the
    /// fetched tip's values, key -> blob id), then the blobs of the objects
    /// `objects_of` finds in those values, one `git fetch` each, the packs
    /// left for a later fetch to merge. Nothing else is touched.
    fn download_ahead(
        &self,
        remote: &str,
        ahead: &vci_store::ReadsAhead,
        blobs: &BTreeMap<Key, String>,
    ) {
        let Some(units) = ahead.wait() else {
            return;
        };
        let started = std::time::Instant::now();
        // Each unit's candidates as the store will list them: its keys under
        // its target, in key order.
        // (target type, target value, test key) -> its keys and blob ids.
        type Unit = (TargetType, String, String);
        let mut by_unit: BTreeMap<Unit, Vec<(&Key, &String)>> = BTreeMap::new();
        for id in &units.test_ids {
            let t = target_for(id);
            by_unit.insert(
                (
                    t.target_type().clone(),
                    t.value().unwrap_or("").to_owned(),
                    vci_core::test_key(id),
                ),
                Vec::new(),
            );
        }
        for (k, oid) in blobs {
            let Some((tk, _, _)) = parse_key(&k.key) else {
                continue;
            };
            if let Some(v) =
                by_unit.get_mut(&(k.target_type.clone(), k.target_value.clone(), tk.to_owned()))
            {
                v.push((k, oid));
            }
        }
        let mut chosen: BTreeSet<String> = BTreeSet::new();
        for (cands, (target_type, target_value, _)) in by_unit.values().zip(by_unit.keys()) {
            let target = if *target_type == TargetType::Project {
                Target::project()
            } else {
                Target::from_parts(target_type.clone(), Some(target_value.clone()))
            };
            let envs: Vec<StoredEnvelope> = cands
                .iter()
                .filter_map(|(k, _)| {
                    let (tk, signer, sk) = parse_key(&k.key)?;
                    let hint = parse_key_hint(&k.key);
                    Some(StoredEnvelope {
                        target: target_label(&target),
                        key: k.key.clone(),
                        test_key: tk.to_owned(),
                        signer: signer.to_owned(),
                        storage_key: sk.to_owned(),
                        issued: hint.as_ref().map(|h| h.issued),
                        tree: hint.and_then(|h| h.tree),
                        bytes: Vec::new(),
                        error: None,
                    })
                })
                .collect();
            for i in (units.choose)(&envs) {
                if let Some((_, oid)) = cands.get(i) {
                    chosen.insert((*oid).clone());
                }
            }
        }
        let Ok((have, _, error)) = self.ensure_blobs_with(remote, &chosen, false) else {
            return;
        };
        let values_secs = started.elapsed().as_secs_f64();
        // The verdict objects the values name.
        let read = self.read_blobs(&have).unwrap_or_default();
        let mut objects: BTreeSet<String> = BTreeSet::new();
        for b in read.values() {
            let text = String::from_utf8_lossy(b);
            let value: String = serde_json::from_str(&text).unwrap_or_else(|_| text.into_owned());
            for (kind, id) in (units.objects_of)(value.as_bytes()) {
                let key = Key {
                    target_type: TargetType::Project,
                    target_value: String::new(),
                    key: object_key(kind, &id),
                };
                if let Some(oid) = blobs.get(&key) {
                    objects.insert(oid.clone());
                }
            }
        }
        let objects_out = self.ensure_blobs_with(remote, &objects, false);
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "fetch ahead: {} candidate value(s) of {} unit(s){}: {:.2}s; {} object(s) they name{}: {:.2}s",
                chosen.len(),
                by_unit.len(),
                if error.is_some() {
                    ", the fetch failed"
                } else {
                    ""
                },
                values_secs,
                objects.len(),
                match &objects_out {
                    Ok((_, _, None)) => "",
                    _ => ", the fetch failed",
                },
                started.elapsed().as_secs_f64() - values_secs
            );
        }
    }

    /// [`AttestStore::restore_lost_values`] for what `local_ref` lost of
    /// `tip` (the tip of `remote`'s `remote_ref`, fetched and merged): the
    /// note, when anything was restored. Nothing to do when the local
    /// commit is the tip or does not contain it.
    fn restore_lost_since(
        &self,
        local_ref: &str,
        tip: &str,
        remote: &str,
        remote_ref: &str,
    ) -> Result<Option<String>, GitError> {
        let Some(local) = self.read_ref(local_ref)? else {
            return Ok(None);
        };
        if local == tip || !self.is_ancestor(tip, &local)? {
            return Ok(None);
        }
        let lost = self.lost_values(tip, &local)?;
        if lost.is_empty() {
            return Ok(None);
        }
        let (_, note) = self.restore_lost_values(local_ref, &local, &lost, remote, remote_ref)?;
        Ok(Some(note))
    }

    /// Delete the store's deletion records of `keys` inside an open write
    /// transaction using chunked bulk `VALUES` deletes.
    fn delete_deletion_records_in_tx(
        tx: &rusqlite::Connection,
        path: &Utf8Path,
        keys: &[Key],
    ) -> Result<(), GitError> {
        if keys.is_empty() {
            return Ok(());
        }
        let e = |err| sql_err(path, err);
        let _ = Self::cover_schema(tx);
        // Bulk-delete tombstones and forget any `vci_cover_gone` entries they
        // trigger (a record dropped on purpose does not end coverage; 2.7.31).
        const CHUNK: usize = 64;
        let build_sql = |prefix: &str, n: usize| -> String {
            let mut sql = String::from(prefix);
            for i in 0..n {
                if i > 0 {
                    sql.push(',');
                }
                let b = i * 3;
                use std::fmt::Write as _;
                let _ = write!(sql, "(?{},?{},?{})", b + 1, b + 2, b + 3);
            }
            sql.push(')');
            sql
        };
        let mut full_del = None;
        let mut full_forget = None;
        let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(CHUNK * 3);
        for chunk in keys.chunks(CHUNK) {
            params.clear();
            for k in chunk {
                let ty: &&str = match k.target_type.as_str() {
                    "project" => &"project",
                    "path" => &"path",
                    "commit" => &"commit",
                    "branch" => &"branch",
                    "change-id" => &"change-id",
                    _ => &"project",
                };
                params.push(ty);
                params.push(&k.target_value);
                params.push(&k.key);
            }
            if chunk.len() == CHUNK {
                if full_del.is_none() {
                    full_del = Some(
                        tx.prepare(&build_sql(
                            "DELETE FROM tombstones WHERE tombstone_type = 'metadata' AND (target_type, target_value, key) IN (VALUES ",
                            CHUNK,
                        ))
                        .map_err(e)?,
                    );
                    full_forget = Some(
                        tx.prepare(&build_sql(
                            "DELETE FROM vci_cover_gone WHERE (target_type, target_value, key) IN (VALUES ",
                            CHUNK,
                        ))
                        .map_err(e)?,
                    );
                }
                full_del
                    .as_mut()
                    .unwrap()
                    .execute(params.as_slice())
                    .map_err(e)?;
                full_forget
                    .as_mut()
                    .unwrap()
                    .execute(params.as_slice())
                    .map_err(e)?;
            } else {
                tx.prepare(&build_sql(
                    "DELETE FROM tombstones WHERE tombstone_type = 'metadata' AND (target_type, target_value, key) IN (VALUES ",
                    chunk.len(),
                ))
                .map_err(e)?
                .execute(params.as_slice())
                .map_err(e)?;
                tx.prepare(&build_sql(
                    "DELETE FROM vci_cover_gone WHERE (target_type, target_value, key) IN (VALUES ",
                    chunk.len(),
                ))
                .map_err(e)?
                .execute(params.as_slice())
                .map_err(e)?;
            }
        }
        Ok(())
    }

    /// Delete the store's deletion records of `keys` (in one transaction).
    fn delete_deletion_records(&self, keys: &[Key]) -> Result<(), GitError> {
        if keys.is_empty() {
            return Ok(());
        }
        let Some((path, mut db)) = self.db_rw()? else {
            return Ok(());
        };
        let e = |err| sql_err(&path, err);
        let tx = db.transaction().map_err(e)?;
        Self::delete_deletion_records_in_tx(&tx, &path, keys)?;
        tx.commit().map_err(e)
    }

    /// How many deletion records the local store holds, how many of them
    /// are older than the window, and how many of those wait for their
    /// deletion to be published (`vci prune --dry-run`; a prune drops the
    /// rest: [`AttestStore::drop_deletion_records`]). Zeros without a
    /// store.
    fn tombstone_count_and_min_ts(
        path: &Utf8Path,
        db: &rusqlite::Connection,
    ) -> Result<(usize, Option<i64>), GitError> {
        let (total, min_ts): (i64, Option<i64>) = db
            .query_row(
                "SELECT count(*), min(timestamp) FROM tombstones WHERE tombstone_type = 'metadata'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| sql_err(path, e))?;
        Ok((usize::try_from(total).unwrap_or(0), min_ts))
    }

    pub fn deletion_record_counts(&self) -> Result<DeletionRecords, GitError> {
        let window_ms = deletion_records_keep_ms();
        let mut out = DeletionRecords {
            window_secs: window_ms / 1000,
            ..DeletionRecords::default()
        };
        let Some((path, db)) = self.db_ro()? else {
            return Ok(out);
        };
        let cutoff = now_ms() - window_ms;
        let (total, min_ts) = Self::tombstone_count_and_min_ts(&path, &db)?;
        out.total = total;
        if total == 0 || min_ts.is_some_and(|m| m >= cutoff) {
            return Ok(out);
        }
        let (old, _) = Self::old_deletion_records(&path, &db, cutoff)?;
        out.old = old.len();
        if !old.is_empty() {
            let ns = self.namespace()?;
            let local_ref = format!("refs/{ns}/local/main");
            let remote_ref = format!("refs/{ns}/remotes/main");
            let mut refs = self.read_refs(&[&local_ref, &remote_ref])?;
            let tip = refs.pop().flatten();
            let local = refs.pop().flatten();
            out.unpublished = self
                .published_deletions_on(Some(&db), old, local.as_deref(), tip.as_deref(), false)?
                .unpublished;
        }
        Ok(out)
    }

    /// Drop the deletion records older than the window whose deletion is
    /// published from the store and the local metadata tree now, whatever
    /// their number (`vci prune`; a push drops them once there are
    /// [`DELETION_RECORDS_DROP_AT`]); the next push publishes the drop.
    ///
    /// A record goes only once the local metadata tree no longer holds its
    /// value (the deletion was serialized) and neither does the remote tip
    /// this clone last fetched or pushed (it was published there, or never
    /// was there). Dropping every record past the window, as `vci prune`
    /// first did, left the store without the value or a record of its
    /// deletion for one a prune or a run had written and nothing had
    /// serialized yet (with `[store] deletion_records_hours = 0`, the
    /// records the prune had just written), while the local tree still
    /// held the value: every serialization after it refused to drop the
    /// value without a record (no push or fetch from that clone again),
    /// or, past the default window, a later merge put the value back; and
    /// the push of a deletion serialized but never published put it back
    /// too, as a value the local metadata lost without a record.
    pub fn drop_deletion_records(&self) -> Result<DeletionRecords, GitError> {
        let window_ms = deletion_records_keep_ms();
        let cutoff = now_ms() - window_ms;
        // Fail-closed read-only pre-check before acquiring `exchange_lock()`
        // or opening git refs: if the store does not exist or holds no
        // metadata tombstone older than `cutoff`, there is nothing to drop.
        match self.db_ro()? {
            None => {
                return Ok(DeletionRecords {
                    window_secs: window_ms / 1000,
                    ..DeletionRecords::default()
                });
            }
            Some((path, ro)) => {
                let (total, min_ts) = Self::tombstone_count_and_min_ts(&path, &ro)?;
                if total == 0 || min_ts.is_some_and(|m| m >= cutoff) {
                    return Ok(DeletionRecords {
                        window_secs: window_ms / 1000,
                        total,
                        ..DeletionRecords::default()
                    });
                }
            }
        }
        let _lock = self.exchange_lock()?;
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let ns = self.namespace()?;
        let local_ref = format!("refs/{ns}/local/main");
        let remote_ref = format!("refs/{ns}/remotes/main");
        let mut refs = self.read_refs(&[&local_ref, &remote_ref])?;
        let tip = refs.pop().flatten();
        let local = refs.pop().flatten();
        let (out, _) =
            self.drop_old_deletion_records(&local_ref, local.as_deref(), tip.as_deref(), Some(1))?;
        Ok(out)
    }

    /// Delete intentional expired deletion records inside an open write
    /// transaction without firing `vci_cover_gone_records` per row (for bulk
    /// batches `>= 16`). SQLite DDL is transactional, so `DROP TRIGGER` /
    /// `CREATE TRIGGER` inside `BEGIN IMMEDIATE` / `SAVEPOINT` is atomic and
    /// automatically rolled back on error, avoiding N trigger inserts into
    /// `vci_cover_gone`, N index updates on `vci_cover_gone_key`, and an
    /// immediate `DELETE FROM vci_cover_gone` of those same N rows.
    fn delete_expired_tombstones_in_tx(
        db: &rusqlite::Connection,
        path: &Utf8Path,
        old: &[Key],
        unpublished: usize,
        unpublished_keys_in_same_tx: Option<&[Key]>,
        had_unparseable: bool,
        cutoff: i64,
    ) -> Result<usize, GitError> {
        let e = |err| sql_err(path, err);
        let bypass_trigger = old.len() >= 16;
        if bypass_trigger {
            db.execute_batch("DROP TRIGGER IF EXISTS vci_cover_gone_records;")
                .map_err(e)?;
        }
        let mut dropped = 0usize;
        if unpublished == 0 && !had_unparseable {
            dropped = db
                .execute(
                    "DELETE FROM tombstones WHERE tombstone_type = 'metadata' AND timestamp < ?1",
                    [cutoff],
                )
                .map_err(e)?;
        } else if let Some(excl) = unpublished_keys_in_same_tx
            && !had_unparseable
            && !excl.is_empty()
            && excl.len() < old.len()
            && excl.len() <= 250
        {
            // Inside the same `BEGIN IMMEDIATE` transaction that enumerated
            // `tombstones WHERE timestamp < cutoff`, excluding the smaller
            // `unpublished` set via one `NOT IN (VALUES ...)` replaces
            // multiple 250-tuple `IN (VALUES ...)` scans (all 3 columns are
            // `NOT NULL` in the v6 schema).
            let mut sql = String::from(
                "DELETE FROM tombstones WHERE tombstone_type = 'metadata' \
                 AND timestamp < ?1 AND (target_type, target_value, key) NOT IN (VALUES ",
            );
            for i in 0..excl.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?,?)");
            }
            sql.push(')');
            let owned_tt: Vec<&str> = excl.iter().map(|k| k.target_type.as_str()).collect();
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + excl.len() * 3);
            params.push(&cutoff);
            for (i, k) in excl.iter().enumerate() {
                params.push(&owned_tt[i]);
                params.push(&k.target_value);
                params.push(&k.key);
            }
            dropped = db
                .prepare(&sql)
                .map_err(e)?
                .execute(rusqlite::params_from_iter(params))
                .map_err(e)?;
        } else if old.len() >= 16 {
            // Bulk-delete in 250-tuple chunks (751 bind params, using
            // `idx_tombstones_target`) instead of one prepared `DELETE` per
            // expired tombstone when some expired records are still
            // unpublished (e.g. `vci prune --superseded` with newly superseded
            // keys).
            for chunk in old.chunks(250) {
                let mut sql = String::from(
                    "DELETE FROM tombstones WHERE tombstone_type = 'metadata' \
                     AND timestamp < ?1 AND (target_type, target_value, key) IN (VALUES ",
                );
                for i in 0..chunk.len() {
                    if i > 0 {
                        sql.push(',');
                    }
                    sql.push_str("(?,?,?)");
                }
                sql.push(')');
                let owned_tt: Vec<&str> = chunk.iter().map(|k| k.target_type.as_str()).collect();
                let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(1 + chunk.len() * 3);
                params.push(&cutoff);
                for (i, k) in chunk.iter().enumerate() {
                    params.push(&owned_tt[i]);
                    params.push(&k.target_value);
                    params.push(&k.key);
                }
                dropped += db
                    .prepare(&sql)
                    .map_err(e)?
                    .execute(rusqlite::params_from_iter(params))
                    .map_err(e)?;
            }
        } else {
            let mut del = db
                .prepare_cached(
                    "DELETE FROM tombstones WHERE tombstone_type = 'metadata' \
                     AND target_type = ?1 AND target_value = ?2 AND key = ?3 AND timestamp < ?4",
                )
                .map_err(e)?;
            for k in old {
                dropped += del
                    .execute(rusqlite::params![
                        k.target_type.as_str(),
                        k.target_value,
                        k.key,
                        cutoff
                    ])
                    .map_err(e)?;
            }
        }
        if bypass_trigger {
            db.execute_batch(
                "CREATE TRIGGER IF NOT EXISTS vci_cover_gone_records AFTER DELETE ON tombstones
                 WHEN OLD.tombstone_type = 'metadata'
                 BEGIN INSERT INTO vci_cover_gone VALUES (OLD.target_type, OLD.target_value, OLD.key); END;",
            )
            .map_err(e)?;
        } else {
            // Dropped on purpose: not a loss of coverage (see
            // `delete_deletion_records`).
            db.execute("DELETE FROM vci_cover_gone", []).map_err(e)?;
        }
        Ok(dropped)
    }

    /// Drop old published deletion records inside this thread's already-open
    /// write batch transaction (`vci prune`), returning `Ok(None)` when no
    /// batch is open or when the rare `git-meta` `Session` tree-edit fallback
    /// is required (the caller then runs [`Self::drop_deletion_records`] after
    /// committing the batch).
    ///
    /// When the local metadata tree changes, the compare-and-swap ref update
    /// is returned as [`PendingLocalRef`] (holding the exchange lock) so the
    /// caller applies it immediately after the batch commits.
    pub fn drop_deletion_records_in_batch(
        &self,
    ) -> Result<Option<(DeletionRecords, Option<PendingLocalRef>)>, GitError> {
        let window_ms = deletion_records_keep_ms();
        let cutoff = now_ms() - window_ms;
        // Fail-closed indexed pre-check before acquiring `exchange_lock()`,
        // resolving refs, or opening a savepoint. If this thread's write batch
        // already holds an open `BEGIN IMMEDIATE` connection (`c.db`), query
        // it directly; if the batch has not opened a RW connection yet
        // (`c.db` is `None`), use a read-only check so a no-op prune never
        // opens a RW handle or touches the WAL.
        enum BatchPrecheck {
            NotOpen,
            Checked((usize, Option<i64>)),
            NeedRoCheck,
        }
        let precheck: Result<BatchPrecheck, GitError> = BATCH.with(|b| {
            let borrow = b.borrow();
            let Some(c) = borrow.as_ref() else {
                return Ok(BatchPrecheck::NotOpen);
            };
            if c.root != self.repo.root() || c.broken.is_some() {
                return Ok(BatchPrecheck::NotOpen);
            }
            match &c.db {
                Some((db_path, db)) => Ok(BatchPrecheck::Checked(
                    Self::tombstone_count_and_min_ts(db_path, db)?,
                )),
                None => Ok(BatchPrecheck::NeedRoCheck),
            }
        });
        let (total, min_ts) = match precheck? {
            BatchPrecheck::NotOpen => return Ok(None),
            BatchPrecheck::Checked(v) => v,
            BatchPrecheck::NeedRoCheck => match self.db_ro()? {
                None => (0, None),
                Some((ro_path, ro)) => Self::tombstone_count_and_min_ts(&ro_path, &ro)?,
            },
        };
        if total == 0 || min_ts.is_some_and(|m| m >= cutoff) {
            return Ok(Some((
                DeletionRecords {
                    window_secs: window_ms / 1000,
                    total,
                    ..DeletionRecords::default()
                },
                None,
            )));
        }
        let path = self.db_path()?;
        let lock = self.exchange_lock()?;
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let ns = self.namespace()?;
        let local_ref = format!("refs/{ns}/local/main");
        let remote_ref = format!("refs/{ns}/remotes/main");
        let mut refs = self.read_refs(&[&local_ref, &remote_ref])?;
        let tip = refs.pop().flatten();
        let local = refs.pop().flatten();

        // Sentinel error used solely to roll back the `vci_write` savepoint
        // cleanly when `gix_read::write_tree_and_commit` returns `None`.
        const FALLBACK_SENTINEL: &str = "__vci_drop_deletion_records_fallback__";

        let res = self.in_batch_with_hint(total, |db, _, _, _| {
            let mut out = DeletionRecords {
                window_secs: window_ms / 1000,
                total,
                ..DeletionRecords::default()
            };
            let (old, had_unparseable) = Self::old_deletion_records(&path, db, cutoff)?;
            out.old = old.len();
            if old.is_empty() {
                return Ok((out, None));
            }
            let PublishedDeletions {
                published: old,
                unpublished,
                unpublished_keys,
                remove_paths,
            } = self.published_deletions_on(
                Some(db),
                old,
                local.as_deref(),
                tip.as_deref(),
                local.is_some(),
            )?;
            out.unpublished = unpublished;
            if old.is_empty() {
                return Ok((out, None));
            }
            let _ = Self::cover_schema(db);
            // Check coverage inside the open write transaction. Earlier
            // removals in the same batch wrote tombstones alongside every
            // metadata delete, so `covered_commit_on` sees `lost == false`
            // and clears `vci_cover_gone`; any trigger rows added by the
            // deletes below belong solely to these intentional drops.
            let was_covered =
                local.is_some() && Self::covered_commit_on(db).as_deref() == local.as_deref();
            let was_complete = local
                .as_deref()
                .is_some_and(|l| Self::known_complete_on(db, l));
            out.dropped = Self::delete_expired_tombstones_in_tx(
                db,
                &path,
                &old,
                unpublished,
                Some(&unpublished_keys),
                had_unparseable,
                cutoff,
            )?;
            let Some(local_oid) = local.as_deref() else {
                return Ok((out, None));
            };
            if remove_paths.is_empty() {
                if was_covered {
                    let _ = Self::record_post_materialize_meta_in_tx(db, None, Some(local_oid));
                }
                return Ok((out, None));
            }
            let msg = format!(
                "vci: drop {} deletion record(s) older than the retention window",
                out.dropped
            );
            match crate::gix_read::write_tree_and_commit(
                self.repo.root(),
                Some(local_oid),
                &[],
                &[],
                &remove_paths,
                &msg,
                now_ms() / 1000,
            ) {
                Some(Some(commit)) => {
                    let _ = Self::record_post_materialize_meta_in_tx(
                        db,
                        was_complete.then_some(commit.as_str()),
                        was_covered.then_some(commit.as_str()),
                    );
                    Ok((out, Some(commit)))
                }
                Some(None) => {
                    if was_covered {
                        let _ = Self::record_post_materialize_meta_in_tx(db, None, Some(local_oid));
                    }
                    Ok((out, None))
                }
                None => Err(GitError::Store(FALLBACK_SENTINEL.to_owned())),
            }
        });
        match res {
            None => Ok(None),
            Some(Err(GitError::Store(msg))) if msg == FALLBACK_SENTINEL => Ok(None),
            Some(Err(e)) => Err(e),
            Some(Ok((out, new_commit))) => {
                let pending = match (local, new_commit) {
                    (Some(old), Some(new)) => Some(PendingLocalRef {
                        _lock: lock,
                        local_ref,
                        old,
                        new,
                    }),
                    _ => None,
                };
                Ok(Some((out, pending)))
            }
        }
    }

    /// The keys of the store's deletion records stamped before `cutoff`, and
    /// whether any matching row had an unparseable `target_type`.
    fn old_deletion_records(
        path: &Utf8Path,
        db: &rusqlite::Connection,
        cutoff: i64,
    ) -> Result<(Vec<Key>, bool), GitError> {
        let e = |err| sql_err(path, err);
        let mut stmt = db
            .prepare(
                "SELECT target_type, target_value, key FROM tombstones \
                 WHERE tombstone_type = 'metadata' AND timestamp < ?1",
            )
            .map_err(e)?;
        let rows = stmt
            .query_map([cutoff], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        let mut out = Vec::new();
        let mut had_unparseable = false;
        for row in rows.flatten() {
            let (ty, value, key) = row;
            match TargetType::from_str(&ty) {
                Ok(target_type) => out.push(Key {
                    target_type,
                    target_value: value,
                    key,
                }),
                Err(_) => had_unparseable = true,
            }
        }
        Ok((out, had_unparseable))
    }

    /// The `--full-tree -r -z` tree listing of `commit`, checking
    /// `vci_tree_listing` on `db` first by `commit_id` (skipping a `gix` ODB
    /// open and `commit_tree_oid` when the cached commit matches directly).
    fn tree_listing_for_commit_on(
        &self,
        db: Option<&rusqlite::Connection>,
        commit: &str,
    ) -> Result<Vec<u8>, GitError> {
        let cached_row = |conn: &rusqlite::Connection| -> Option<(String, String, Vec<u8>)> {
            conn.query_row(
                "SELECT commit_id, tree, listing FROM vci_tree_listing LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok()
        };
        let cached = match db {
            Some(conn) => cached_row(conn),
            None => self
                .db_rw()
                .ok()
                .flatten()
                .and_then(|(_, c)| cached_row(&c)),
        };
        if let Some((at_commit, _, listing)) = &cached
            && at_commit == commit
            && !listing.is_empty()
        {
            return Ok(listing.clone());
        }
        let tree = self.commit_tree_oid(commit)?;
        if let Some((_, at_tree, listing)) = cached
            && at_tree == tree
            && !listing.is_empty()
        {
            return Ok(listing);
        }
        if let Some(l) = self.cached_tree_listing(commit, &tree, false) {
            return Ok(l);
        }
        match crate::gix_read::ls_tree_recursive(self.repo.root(), &tree) {
            Some(l) => Ok(l),
            None => self
                .repo
                .git()
                .args(["ls-tree", "-r", "-z", "--full-tree", &tree])
                .run(),
        }
    }

    /// Of the deletion records `old`, those whose deletion is published
    /// (neither the local metadata commit `local` nor the remote tip `tip`
    /// holds the value: the deletion was serialized, and the remote no
    /// longer has the value or never had it), how many others there are, and
    /// (when `need_remove_paths` is true and `local` is `Some`) the exact
    /// tree paths of those published tombstones in `local`'s tree.
    fn tombstone_dir_prefix(path: &[u8]) -> Option<&[u8]> {
        if path.starts_with(b"__tombstones/") {
            Some(b"__tombstones")
        } else {
            path.windows(14)
                .position(|w| w == b"/__tombstones/")
                .map(|i| &path[..i + 13])
        }
    }

    fn published_deletions_on(
        &self,
        db: Option<&rusqlite::Connection>,
        old: Vec<Key>,
        local: Option<&str>,
        tip: Option<&str>,
        need_remove_paths: bool,
    ) -> Result<PublishedDeletions, GitError> {
        let mut old_by_target: HashMap<(&str, &str), usize> = HashMap::new();
        let mut target_key_maps: Vec<HashMap<&str, usize>> = Vec::new();
        for (idx, k) in old.iter().enumerate() {
            let tid = *old_by_target
                .entry((k.target_type.as_str(), k.target_value.as_str()))
                .or_insert_with(|| {
                    let id = target_key_maps.len();
                    target_key_maps.push(HashMap::new());
                    id
                });
            target_key_maps[tid].insert(k.key.as_str(), idx);
        }
        let mut held = vec![false; old.len()];
        let mut local_listing: Option<Vec<u8>> = None;
        let mut local_tombstones: Vec<(usize, (usize, usize), Option<usize>)> = Vec::new();
        let mut dir_ranges: Vec<(usize, usize)> = Vec::new();
        let mut dir_total: Vec<usize> = Vec::new();

        let mut commits: Vec<&str> = Vec::with_capacity(2);
        if let Some(l) = local {
            commits.push(l);
        }
        if let Some(t) = tip
            && !commits.contains(&t)
        {
            commits.push(t);
        }
        let mut key_buf = String::with_capacity(64);
        for c in commits {
            let collect_local_tombs = need_remove_paths && local == Some(c);
            if !collect_local_tombs && let Some(snap) = cached_snapshot(self.repo.root(), c) {
                for (i, k) in old.iter().enumerate() {
                    if !held[i] && snap.values.contains(k) {
                        held[i] = true;
                    }
                }
                continue;
            }
            let listing = self.tree_listing_for_commit_on(db, c)?;
            let listing_base = listing.as_ptr() as usize;
            let mut dir_index: HashMap<&[u8], usize> = HashMap::new();
            let mut parts: Vec<&str> = Vec::with_capacity(8);
            // Entries in `ls-tree` are sorted by path, so all entries under the
            // same `<type>/.../<target>/__target__/` prefix are contiguous.
            // Cache the last resolved target prefix to skip repeated
            // `parse_path_parts`, `String` allocation, `valid_target`, and
            // `old_by_target` lookups across adjacent entries.
            let mut last_target_prefix: Option<(&[u8], Option<usize>)> = None;
            for (_, _, _, path) in iter_ls_tree(&listing) {
                // Count EVERY entry under any `.../__tombstones/` directory on
                // `local` (including unexpired, unpublished, set/list, or
                // unparseable paths) so subtree removal collapses a directory
                // ONLY when 100% of its entries are being dropped.
                let dir_id = if collect_local_tombs {
                    Self::tombstone_dir_prefix(path).map(|dir| {
                        let id = match dir_index.get(dir) {
                            Some(&id) => id,
                            None => {
                                let id = dir_total.len();
                                dir_index.insert(dir, id);
                                let start = dir.as_ptr() as usize - listing_base;
                                dir_ranges.push((start, start + dir.len()));
                                dir_total.push(0);
                                id
                            }
                        };
                        dir_total[id] += 1;
                        id
                    })
                } else {
                    None
                };
                let is_value = path.ends_with(b"/__value");
                let is_tomb = collect_local_tombs && path.ends_with(b"/__deleted");
                if !is_value && !is_tomb {
                    continue;
                }
                let Ok(p) = std::str::from_utf8(path) else {
                    continue;
                };
                let cached_hit = last_target_prefix.and_then(|(pfx, tid)| {
                    if path.len() > pfx.len() && path.starts_with(pfx) {
                        Some((tid, &p[pfx.len()..]))
                    } else {
                        None
                    }
                });
                let (tid, key_parts_slice) = if let Some((opt_tid, rest)) = cached_hit {
                    let Some(tid) = opt_tid else {
                        continue;
                    };
                    parts.clear();
                    parts.extend(rest.split('/'));
                    (tid, parts.as_slice())
                } else {
                    parts.clear();
                    parts.extend(p.split('/'));
                    let target_pfx = p
                        .find("/__target__/")
                        .map(|i| &path[..i + "/__target__/".len()]);
                    let Ok((ty, value, key_parts)) = parse_path_parts(&parts) else {
                        if let Some(pfx) = target_pfx {
                            last_target_prefix = Some((pfx, None));
                        }
                        continue;
                    };
                    let opt_tid = if valid_target(&ty, &value) {
                        old_by_target.get(&(ty.as_str(), value.as_str())).copied()
                    } else {
                        None
                    };
                    if let Some(pfx) = target_pfx {
                        last_target_prefix = Some((pfx, opt_tid));
                    }
                    let Some(tid) = opt_tid else {
                        continue;
                    };
                    (tid, key_parts)
                };
                let keys_for_target = &target_key_maps[tid];
                match classify_key_parts_into(key_parts_slice, &mut key_buf) {
                    Some(false) => {
                        if let Some(&idx) = keys_for_target.get(key_buf.as_str()) {
                            held[idx] = true;
                        }
                    }
                    Some(true) if is_tomb => {
                        if let Some(&idx) = keys_for_target.get(key_buf.as_str()) {
                            let start = path.as_ptr() as usize - listing_base;
                            local_tombstones.push((idx, (start, start + path.len()), dir_id));
                        }
                    }
                    _ => {}
                }
            }
            drop(dir_index);
            if collect_local_tombs {
                local_listing = Some(listing);
            }
        }
        drop(old_by_target);

        let mut unpublished_keys = Vec::new();
        let mut published = Vec::with_capacity(old.len());
        for (i, k) in old.into_iter().enumerate() {
            if held[i] {
                unpublished_keys.push(k);
            } else {
                published.push(k);
            }
        }
        let remove_paths = if need_remove_paths
            && !local_tombstones.is_empty()
            && !published.is_empty()
            && let Some(listing) = local_listing.as_deref()
        {
            let mut by_dir: Vec<Vec<(usize, usize)>> = vec![Vec::new(); dir_total.len()];
            let mut ungrouped: Vec<String> = Vec::new();
            for (idx, range, dir_id) in local_tombstones {
                if held[idx] {
                    continue;
                }
                match dir_id {
                    Some(id) => by_dir[id].push(range),
                    None => {
                        if let Ok(s) = std::str::from_utf8(&listing[range.0..range.1]) {
                            ungrouped.push(s.to_owned());
                        }
                    }
                }
            }
            let mut out = ungrouped;
            for (id, ranges) in by_dir.into_iter().enumerate() {
                if ranges.is_empty() {
                    continue;
                }
                let (ds, de) = dir_ranges[id];
                if dir_total[id] == ranges.len()
                    && let Ok(dir_str) = std::str::from_utf8(&listing[ds..de])
                    && !dir_str.is_empty()
                {
                    out.push(dir_str.to_owned());
                } else {
                    for (ps, pe) in ranges {
                        if let Ok(s) = std::str::from_utf8(&listing[ps..pe]) {
                            out.push(s.to_owned());
                        }
                    }
                }
            }
            out
        } else {
            Vec::new()
        };
        Ok(PublishedDeletions {
            published,
            unpublished: unpublished_keys.len(),
            unpublished_keys,
            remove_paths,
        })
    }

    /// How many commits the metadata history fetched from the primary
    /// remote holds (`refs/<ns>/remotes/main` and its ancestors: what a
    /// clone's first fetch downloads the commits of, and every later one
    /// the trees of what is new); `None` before the first fetch.
    pub fn history_commits(&self) -> Result<Option<u64>, GitError> {
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let ns = self.namespace()?;
        let Some(tip) = self.read_ref(&format!("refs/{ns}/remotes/main"))? else {
            return Ok(None);
        };
        self.commit_count(&tip).map(Some)
    }

    /// How many commits `commit`'s history holds (in-process via `gix`,
    /// falling back to `git rev-list --count`; a fetch takes every commit,
    /// never a shallow history).
    fn commit_count(&self, commit: &str) -> Result<u64, GitError> {
        if let Some(n) = crate::gix_read::rev_list_count(self.repo.root(), commit) {
            return Ok(n);
        }
        let n = self
            .repo
            .git()
            .args(["rev-list", "--count", commit])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_str()?;
        n.trim()
            .parse::<u64>()
            .map_err(|_| GitError::Meta(format!("counting the commits of {commit}: {n:?}")))
    }

    /// Keep the local store's file small (`vci prune`): remove git-meta's
    /// log rows older than both the last materialization (an incremental
    /// serialization reads only the rows after it) and a day, then free the
    /// pages once they are a quarter of the file ([`compact_sqlite`]). On
    /// vex a developer's store had grown to 1.8 GB, a fresh clone's to 390
    /// MB, two thirds of it deletion records and the log of applying them.
    ///
    /// The last materialization is the one a serialization journal recorded
    /// when there is one (`serialize_with_git_meta`): git-meta moves the
    /// marker before vci checks its commit, and a serialization killed or
    /// failing in between (or under way in another process) puts it back,
    /// so the rows after the recorded one are serialized again and must
    /// still be here then; a journal that recorded no marker keeps every
    /// row. The marker, the journal and the removal are one write
    /// transaction.
    /// Safe `metadata_log` retention floor (`min(last_materialized,
    /// pending_journal_marker)`): `None` when no materialization marker
    /// exists or an active journal recorded no marker.
    fn compact_log_floor(
        path: &Utf8Path,
        db: &rusqlite::Connection,
    ) -> Result<Option<i64>, GitError> {
        let e = |err| sql_err(path, err);
        let marker: Option<i64> = db
            .query_row(
                "SELECT last_materialized FROM sync_state WHERE id = 1",
                [],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten();
        let journal: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'vci_serialize_pending'",
                [],
                |r| r.get(0),
            )
            .map_err(e)?;
        // `None`: no journal; `Some(None)`: one that recorded no marker.
        let pending: Option<Option<i64>> = if journal == 0 {
            None
        } else {
            match db.query_row(
                "SELECT marker FROM vci_serialize_pending WHERE id = 1",
                [],
                |r| r.get::<_, Option<i64>>(0),
            ) {
                Ok(m) => Some(m),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(err) => return Err(e(err)),
            }
        };
        Ok(match (marker, pending) {
            (Some(m), None) => Some(m),
            (Some(m), Some(Some(p))) => Some(m.min(p)),
            (None, _) | (_, Some(None)) => None,
        })
    }

    pub fn compact_store(&self) -> Result<Compacted, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "compact_store");
        let mut out = Compacted::default();
        // Fast path on a read-only connection: skip opening a RW connection
        // (and its WAL close-checkpoint) when no `metadata_log` rows qualify,
        // the freelist is below the vacuum threshold, and the WAL is already
        // empty.
        let Some((path, ro)) = self.db_ro()? else {
            return Ok(out);
        };
        let e_ro = |err| sql_err(&path, err);
        let has_old_log = if let Some(m) = Self::compact_log_floor(&path, &ro)? {
            let cutoff = m.min(now_ms() - 24 * 60 * 60 * 1000);
            ro.query_row(
                "SELECT EXISTS (SELECT 1 FROM metadata_log WHERE timestamp < ?1)",
                [cutoff],
                |r| r.get::<_, bool>(0),
            )
            .map_err(e_ro)?
        } else {
            false
        };
        let needs_vacuum = sqlite_vacuum_plan(&ro).map_err(e_ro)?.is_some();
        let wal_empty = std::fs::metadata(format!("{path}-wal")).is_ok_and(|m| m.len() == 0)
            || !std::path::Path::new(&format!("{path}-wal")).exists();
        drop(ro);
        if !has_old_log && !needs_vacuum && wal_empty {
            return Ok(out);
        }
        let Some((path, mut db)) = self.db_rw()? else {
            return Ok(out);
        };
        let e = |err| sql_err(&path, err);
        if has_old_log {
            let tx = db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(e)?;
            if let Some(m) = Self::compact_log_floor(&path, &tx)? {
                let cutoff = m.min(now_ms() - 24 * 60 * 60 * 1000);
                out.log_rows = tx
                    .execute("DELETE FROM metadata_log WHERE timestamp < ?1", [cutoff])
                    .map_err(e)?;
            }
            tx.commit().map_err(e)?;
        }
        out.vacuumed = compact_sqlite(&db).map_err(e)?;
        Ok(out)
    }

    /// Remove the deletion records older than the retention window whose
    /// deletion is published (see [`AttestStore::drop_deletion_records`];
    /// `tip`: the remote tip this clone last fetched or pushed) from the
    /// store and from the tree of `local` (the tip of `local_ref`), as a
    /// commit on top of it, once there are at least `at` past the window
    /// (`None`: [`DELETION_RECORDS_DROP_AT`]): the new commit (`None` when
    /// the tree did not change), how many rows went and how many past the
    /// window wait for their deletion to be published.
    ///
    /// 2.7.20: vex's metadata tree held 465,000 entries, 431,000 of them
    /// deletion records written in the week before (each run's superseded
    /// attestations and manifests), and every fetch, merge and push listed,
    /// fetched and checked all of them. A record only keeps a stale clone
    /// from bringing the deleted value back; git's history already deletes
    /// it in a merge with any clone that saw the value (three-way, and
    /// git-meta's own merge drops a record one side dropped). A value that
    /// comes back anyway is an attestation that has expired or been
    /// superseded, or a manifest: harmless, and deleted again by the next
    /// `vci prune`.
    fn drop_old_deletion_records(
        &self,
        local_ref: &str,
        local: Option<&str>,
        tip: Option<&str>,
        at: Option<usize>,
    ) -> Result<(DeletionRecords, Option<String>), GitError> {
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let at = at.unwrap_or_else(|| {
            std::env::var("VCI_DELETION_RECORDS_DROP_AT")
                .ok()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(DELETION_RECORDS_DROP_AT)
                .max(1) as usize
        });
        let window_ms = deletion_records_keep_ms();
        let mut out = DeletionRecords {
            window_secs: window_ms / 1000,
            ..DeletionRecords::default()
        };
        let cutoff = now_ms() - window_ms;
        // Read-only pre-check: steady-state stores and prunes/pushes below
        // `at` (or with no published old tombstones) return without opening a
        // read-write connection or triggering a WAL close-checkpoint.
        let Some((path, ro)) = self.db_ro()? else {
            return Ok((out, None));
        };
        let (total, min_ts) = Self::tombstone_count_and_min_ts(&path, &ro)?;
        out.total = total;
        if out.total < at || min_ts.is_some_and(|m| m >= cutoff) {
            return Ok((out, None));
        }
        let (old, had_unparseable) = Self::old_deletion_records(&path, &ro, cutoff)?;
        out.old = old.len();
        if old.len() < at {
            return Ok((out, None));
        }
        let PublishedDeletions {
            published: old,
            unpublished,
            unpublished_keys: _,
            remove_paths,
        } = self.published_deletions_on(Some(&ro), old, local, tip, local.is_some())?;
        out.unpublished = unpublished;
        drop(ro);
        if old.is_empty() {
            return Ok((out, None));
        }
        let Some((path, mut db)) = self.db_rw()? else {
            return Ok((out, None));
        };
        let e = |err| sql_err(&path, err);
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(e)?;
        let _ = Self::cover_schema(&tx);
        // Check coverage inside the write transaction; `covered_commit_on`
        // also clears `vci_cover_gone` (either because nothing was lost or
        // because coverage was dropped), so any rows the trigger adds during
        // the deletes below belong solely to these intentional drops.
        let was_covered = local.is_some() && Self::covered_commit_on(&tx).as_deref() == local;
        let was_complete = local.is_some_and(|l| Self::known_complete_on(&tx, l));
        out.dropped = Self::delete_expired_tombstones_in_tx(
            &tx,
            &path,
            &old,
            unpublished,
            None,
            had_unparseable,
            cutoff,
        )?;
        let Some(local) = local else {
            tx.commit().map_err(e)?;
            return Ok((out, None));
        };
        if remove_paths.is_empty() {
            if was_covered {
                let _ = Self::record_post_materialize_meta_in_tx(&tx, None, Some(local));
            }
            tx.commit().map_err(e)?;
            return Ok((out, None));
        }
        let msg = format!(
            "vci: drop {} deletion record(s) older than the retention window",
            out.dropped
        );
        // Fast path: rewrite only the affected subtrees and commit in-process
        // (avoids opening a `git-meta` `Session`, loose `edit_tree` writes,
        // and spawning `git commit-tree`), and record `vci_complete` /
        // `vci_cover` inside the same SQLite transaction before one `COMMIT`.
        let commit = match crate::gix_read::write_tree_and_commit(
            self.repo.root(),
            Some(local),
            &[],
            &[],
            &remove_paths,
            &msg,
            now_ms() / 1000,
        ) {
            Some(Some(c)) => c,
            Some(None) => {
                if was_covered {
                    let _ = Self::record_post_materialize_meta_in_tx(&tx, None, Some(local));
                }
                tx.commit().map_err(e)?;
                return Ok((out, None));
            }
            None => {
                tx.commit().map_err(e)?;
                drop(db);
                let session = self.session()?;
                let repo = session.repo();
                let gerr = |err: &dyn std::fmt::Display| {
                    GitError::Meta(format!("writing the metadata tree: {err}"))
                };
                let prev_tree = repo
                    .rev_parse_single(format!("{local}^{{tree}}").as_str())
                    .map_err(|err| gerr(&err))?
                    .detach();
                let mut editor = repo.edit_tree(prev_tree).map_err(|err| gerr(&err))?;
                for p in &remove_paths {
                    let _ = editor.remove(p.as_str());
                }
                let tree = editor
                    .write()
                    .map_err(|err| gerr(&err))?
                    .detach()
                    .to_string();
                if tree == prev_tree.to_string().as_str() {
                    if was_covered {
                        self.set_covered_commit(local);
                    }
                    return Ok((out, None));
                }
                let mut git = self.repo.git().args([
                    "commit-tree",
                    "--no-gpg-sign",
                    &tree,
                    "-p",
                    local,
                    "-m",
                    &msg,
                ]);
                for (k, v) in IDENTITY {
                    git = git.env(k, v);
                }
                let commit = parse_oid(&git.run()?)?;
                self.cas_ref(
                    local_ref,
                    Some(&commit),
                    local,
                    "vci: drop old deletion records",
                )?;
                let mark_complete = was_complete.then_some(commit.as_str());
                let covered = was_covered.then_some(commit.as_str());
                self.record_post_materialize_meta(mark_complete, covered);
                return Ok((out, Some(commit)));
            }
        };
        // Built from a complete tree, so complete: checked by its difference
        // from an older commit, it would list every record dropped (25 s for
        // vex's 360,000). Commit the SQLite transaction first so `local_ref`
        // never advances ahead of SQLite on a commit failure.
        let mark_complete = was_complete.then_some(commit.as_str());
        let covered = was_covered.then_some(commit.as_str());
        let _ = Self::record_post_materialize_meta_in_tx(&tx, mark_complete, covered);
        tx.commit().map_err(e)?;
        self.cas_ref(
            local_ref,
            Some(&commit),
            local,
            "vci: drop old deletion records",
        )?;
        Ok((out, Some(commit)))
    }

    /// The merge base of two commits, `None` when they share no history.
    fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>, GitError> {
        if let Some(base) = crate::gix_read::merge_base(self.repo.root(), a, b) {
            return Ok(base);
        }
        let (describe, out) = self
            .repo
            .git()
            .args(["merge-base", a, b])
            .output_described()?;
        match out.status.code() {
            Some(0) => parse_oid(&out.stdout).map(Some),
            Some(1) => Ok(None),
            _ => Err(command_error(&describe, &out)),
        }
    }

    /// Merge the fetched tip `tip` (whose tree `tip_snap` lists) into the
    /// store from the trees' paths, with the result of git-meta's
    /// materialize and without reading a value: git-meta's merge rules
    /// decide between values by equality only (a string conflict goes to
    /// the local side), so blob ids stand in for the values.
    ///
    /// * No local metadata commit (a clone's first fetch): every entry of the
    ///   tip is taken, as git-meta's fast-forward from nothing does.
    /// * `refs/<ns>/local/main` an ancestor of `tip` (the store, just
    ///   serialized onto it, holds exactly its tree): what `git diff-tree`
    ///   says changed is taken, as git-meta's fast-forward does.
    /// * Otherwise git-meta's three-way merge (two-way when the commits share
    ///   no history) of the trees' entries makes a merge commit, and what
    ///   differs between the local commit and it is taken. A remote whose
    ///   history was rewritten since this clone last fetched it is merged
    ///   three-way on the first of `last_fetched` (the tips this clone last
    ///   had from it) that the local commit contains (2.10, see
    ///   [`AttestStore::rewritten_base`]).
    ///
    /// A value taken becomes a row pointing at its blob (promised when the
    /// blob is not here, see [`AttestStore::mark_values`]); deletion records
    /// are read (fetched in one batch when missing): the changed ones, and
    /// every other one the store holds differently is set back to the
    /// tree's, as git-meta's fast-forward does; a value the tree no longer
    /// has is deleted (git-meta's legacy delete, unless a merge keeps a
    /// deletion record for it); the local ref moves to the tip or the merge,
    /// and the store is marked materialized. The caller never asks for a
    /// side remote's tip, which git-meta imports instead of merging.
    ///
    /// `Ok(None)` applies nothing and leaves the merge to git-meta: another
    /// ref git-meta would materialize with this one, or an entry this does
    /// not read the way git-meta's parse does (a set or list value, a path
    /// that is not where git-meta writes its key, a mode change; noted in
    /// `report`).
    /// Check whether a cold-DB incremental fetch whose `local_ref` (`local_oid`)
    /// is an ancestor of `tip` can materialize `tip` directly in ONE SQLite
    /// transaction instead of first restoring `local_oid` via `cover_local_ref`
    /// and then applying a second fast-forward transaction.
    ///
    /// Returns `Some((deleted_manifests, deleted_objects))` only when every
    /// invariant holds fail-closed:
    /// - `tip_snap` is clean (`bad`, `others`, `non_canonical` empty, no filter rules)
    /// - `local_oid` is an ancestor of `tip`
    /// - `diff_commits_raw(local_oid, tip)` classifies cleanly with no filter
    ///   key changes, no re-spelled value deletes, and no implicit value
    ///   deletes missing from `tip_snap.tombstones`.
    fn cold_ancestor_ff_check(
        &self,
        local_oid: &str,
        tip: &str,
        tip_snap: &KeySnapshot,
    ) -> Option<(BTreeSet<String>, BTreeSet<String>)> {
        if !tip_snap.bad.is_empty()
            || !tip_snap.others.is_empty()
            || tip_snap.non_canonical.is_some()
        {
            return None;
        }
        if tip_snap.values.iter().any(|k| {
            k.target_type == TargetType::Project
                && (k.key == "meta:filter" || k.key == "local:meta:filter")
        }) {
            return None;
        }
        if !self.is_ancestor(local_oid, tip).unwrap_or(false) {
            return None;
        }
        let raw = crate::gix_read::diff_commits_raw(self.repo.root(), Some(local_oid), tip)?;
        let changes = Self::tree_changes(&raw)?;
        let mut deleted_manifests = BTreeSet::new();
        let mut deleted_objects = BTreeSet::new();
        for ([status, old_mode, new_mode, _oid], path) in changes {
            let (key, tombstone) = match Self::classify_change(status, old_mode, new_mode, path) {
                Ok(Some(c)) => c,
                Ok(None) => continue,
                Err(_) => return None,
            };
            if key.target_type == TargetType::Project
                && (key.key == "meta:filter" || key.key == "local:meta:filter")
            {
                return None;
            }
            if status == "D" && !tombstone {
                if tip_snap.values.contains(&key) || !tip_snap.tombstones.contains(&key) {
                    return None;
                }
                if key.target_type == TargetType::Project {
                    if let Some(root) = parse_manifest_key(&key.key) {
                        deleted_manifests.insert(root.to_owned());
                    } else if let Some((kind, _)) = parse_object_key(&key.key)
                        && kind != ObjectKind::State
                    {
                        deleted_objects.insert(key.key);
                    }
                }
            }
        }
        Some((deleted_manifests, deleted_objects))
    }

    /// Verify in one lightweight scan over a merged tree's `ls-tree -r -z`
    /// listing (when `merged_tree == local_tree`) that:
    /// 1. Every entry is a regular `100644` blob with a valid canonical path
    ///    (otherwise fall back to `snapshot_keys_with_preloaded`),
    /// 2. Every tombstone blob in the tree already matches `held` by blob OID
    ///    (guaranteeing `restamp` is empty), and
    /// 3. No tombstone key also holds a live `/__value` entry in the tree
    ///    (guaranteeing `settle_value_and_record` is `None`).
    fn verify_zero_change_merge(listing: &[u8], held: &BTreeMap<Key, Tombstone>) -> bool {
        let mut parts: Vec<&str> = Vec::with_capacity(8);
        let mut key_buf = String::with_capacity(64);
        let mut tomb_keys: HashSet<Key> = HashSet::new();
        let mut tomb_targets: HashSet<(TargetType, String)> = HashSet::new();

        for (mode, kind, oid_bytes, path) in iter_ls_tree(listing) {
            if kind != b"blob" || mode != b"100644" {
                return false;
            }
            if !path.ends_with(b"/__deleted") {
                continue;
            }
            let Ok(p) = std::str::from_utf8(path) else {
                return false;
            };
            let Ok(oid) = std::str::from_utf8(oid_bytes) else {
                return false;
            };
            parts.clear();
            parts.extend(p.split('/'));
            let Ok((ty, value, key_parts)) = parse_path_parts(&parts) else {
                return false;
            };
            if !valid_target(&ty, &value) {
                return false;
            }
            if classify_key_parts_into(key_parts, &mut key_buf) != Some(true) {
                return false;
            }
            let k = Key {
                target_type: ty,
                target_value: value,
                key: key_buf.clone(),
            };
            if !held
                .get(&k)
                .is_some_and(|t| tombstone_blob_id(t, oid).as_deref() == Some(oid))
            {
                return false;
            }
            tomb_targets.insert((k.target_type.clone(), k.target_value.clone()));
            tomb_keys.insert(k);
        }

        if tomb_keys.is_empty() {
            return true;
        }

        for (_, _, _, path) in iter_ls_tree(listing) {
            if !path.ends_with(b"/__value") {
                continue;
            }
            let Ok(p) = std::str::from_utf8(path) else {
                return false;
            };
            parts.clear();
            parts.extend(p.split('/'));
            let Ok((ty, value, key_parts)) = parse_path_parts(&parts) else {
                return false;
            };
            if !tomb_targets.contains(&(ty.clone(), value.clone())) {
                continue;
            }
            if !valid_target(&ty, &value) {
                return false;
            }
            if classify_key_parts_into(key_parts, &mut key_buf) == Some(false)
                && tomb_keys.contains(&Key {
                    target_type: ty,
                    target_value: value,
                    key: key_buf.clone(),
                })
            {
                return false;
            }
        }
        true
    }

    /// Lightweight metadata-only SQLite commit + durable WAL checkpoint for a
    /// zero-change `materialize_lazy` round (`values`, `tombstones`, `restamp`,
    /// `removed`, and `dropped_records` all empty on a warm store).
    ///
    /// Skips `mark_values_gated` staging/empty-store probes, avoids rewriting
    /// the `vci_tree_listing` BLOB when its `tree` OID is unchanged, and uses
    /// an O(1) `SELECT EXISTS` probe on `metadata_log` instead of
    /// `ro_modified_keys_since`.
    fn materialize_zero_change_tx(
        &self,
        now: i64,
        since: Option<i64>,
        effective_listing: Option<(&str, &str, &[u8])>,
        mark_complete_oid: Option<&str>,
        covered_oid: Option<&str>,
    ) -> Result<bool, GitError> {
        let _s = vci_core::span!(debug, "vci.git_meta", op = "materialize.zero_change_tx");
        let (path, mut db, schema_init, _tmp, _session_lock) =
            self.open_db_rw_for_bulk_with_staging(false, 0)?;
        let e = |err| sql_err(&path, err);
        let defer_sync = store_sync_mode() == "NORMAL";
        db.pragma_update(None, "wal_autocheckpoint", 0).map_err(e)?;
        if defer_sync {
            db.pragma_update(None, "synchronous", "OFF").map_err(e)?;
        }
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(e)?;
        if let Some((c, tree, listing)) = effective_listing
            && (schema_init || Self::tree_cache_schema(&tx).is_ok())
        {
            let same_tree = !schema_init
                && tx
                    .query_row("SELECT tree FROM vci_tree_listing LIMIT 1", [], |r| {
                        r.get::<_, String>(0)
                    })
                    .ok()
                    .as_deref()
                    == Some(tree);
            if same_tree {
                let _ = tx.execute("UPDATE vci_tree_listing SET commit_id = ?1", [c]);
            } else {
                if !schema_init {
                    let _ = tx.execute("DELETE FROM vci_tree_listing", []);
                }
                let _ = tx.execute(
                    "INSERT INTO vci_tree_listing (commit_id, tree, listing) VALUES (?1, ?2, ?3)",
                    rusqlite::params![c, tree, listing],
                );
            }
        }
        if let Some(c) = mark_complete_oid
            && (schema_init || Self::complete_schema(&tx).is_ok())
        {
            let _ = tx.execute(
                "INSERT OR REPLACE INTO vci_complete (commit_id, at) VALUES (?1, ?2)",
                rusqlite::params![c, now],
            );
        }
        if let Some(c) = covered_oid
            && (schema_init
                || (Self::cover_schema(&tx).is_ok()
                    && tx.execute("DELETE FROM vci_cover", []).is_ok()
                    && tx.execute("DELETE FROM vci_cover_gone", []).is_ok()))
        {
            let _ = tx.execute("INSERT INTO vci_cover (local) VALUES (?1)", [c]);
        }
        let others: bool = tx
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM metadata_log WHERE timestamp > ?1)",
                [since.unwrap_or(0)],
                |r| r.get(0),
            )
            .map_err(e)?;
        if !others {
            tx.execute(
                "UPDATE sync_state SET last_materialized = ?1 WHERE id = 1",
                [now],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Self::checkpoint_wal_durable(&path, &db, defer_sync);
        let _ = db.pragma_update(None, "wal_autocheckpoint", 1000);
        let _ = db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        );
        Self::stash_rw(path, db);
        Ok(!others)
    }

    #[allow(clippy::too_many_arguments)]
    fn materialize_lazy(
        &self,
        session: &mut Option<Session>,
        remote: &str,
        local_ref: &str,
        tracking: &str,
        tip: &str,
        tip_snap: &KeySnapshot,
        tip_complete: bool,
        local_complete_hint: Option<&str>,
        store_empty_hint: bool,
        cold_ancestor_ff: Option<&str>,
        deferred_listing: Option<(&str, &str, &[u8])>,
        preloaded_tombstones: &HashMap<String, Vec<u8>>,
        last_fetched: &[String],
        linear_parent_tip: bool,
        report: &mut Report,
    ) -> Result<Option<Materialized>, GitError> {
        let cold_from_empty = store_empty_hint || cold_ancestor_ff.is_some();
        // Taken before anything is read: a row another writer stores from
        // here on is newer than the merge and stays to be serialized.
        let now = now_ms();
        let (since, held, inline_max) = if let Some((db_path, ro)) = self.db_ro()? {
            let since = Self::ro_last_materialized(&ro, &db_path)?;
            let held = if cold_from_empty {
                BTreeMap::new()
            } else {
                Self::ro_all_tombstones(&ro, &db_path)?
            };
            let inline_max = if Self::ro_has_object_max_size_override(&ro, &db_path)? {
                let s = self.ensure_session(session)?;
                guarded("reading the store", || s.store().object_max_size())?
            } else {
                git_meta_lib::types::GIT_REF_THRESHOLD
            };
            (since, held, inline_max)
        } else if !self.has_store_file() {
            // Brand-new store: `mark_values_gated` will create the WAL v6
            // schema and materialize every row in a single bulk transaction.
            (
                None,
                BTreeMap::new(),
                git_meta_lib::types::GIT_REF_THRESHOLD,
            )
        } else {
            let s = self.ensure_session(session)?;
            let st = s.store();
            let since = guarded("reading the store", || st.get_last_materialized())?;
            let held = if cold_from_empty {
                BTreeMap::new()
            } else {
                guarded("reading the store", || st.get_all_tombstones())?
                    .into_iter()
                    .map(|t| {
                        (
                            Key {
                                target_type: t.target_type,
                                target_value: t.target_value,
                                key: t.key,
                            },
                            Tombstone {
                                timestamp: t.timestamp,
                                email: t.email,
                            },
                        )
                    })
                    .collect()
            };
            let inline_max = guarded("reading the store", || st.object_max_size())?;
            (since, held, inline_max)
        };
        // git-meta materializes every ref whose name starts with the
        // tracking ref's; any other such ref takes the full path.
        let dir = tracking.rsplit_once('/').map_or(tracking, |(d, _)| d);
        let has_sibling = if let Some(refs) = crate::gix_read::refs_under(self.repo.root(), dir) {
            refs.keys()
                .any(|r| r != tracking && r.starts_with(tracking))
        } else {
            let refs = self
                .repo
                .git()
                .args(["for-each-ref", "--format=%(refname)", dir])
                .run_str()?;
            refs.lines()
                .any(|r| r != tracking && r.starts_with(tracking))
        };
        if has_sibling {
            return Ok(None);
        }
        let mut fallback = |why: String| -> Result<Option<Materialized>, GitError> {
            report.note(format!(
                "merged the fetched metadata in full, every value read: {why} is not merged from paths"
            ));
            Ok(None)
        };
        let local = if store_empty_hint {
            None
        } else if let Some(l) = cold_ancestor_ff {
            Some(l.to_owned())
        } else {
            self.read_ref(local_ref)?
        };
        // Every entry the merged commit has that the local one did not is
        // written into the store below (a row, or a deletion record), and
        // the rest it shares with the local commit: a store that covered
        // that one covers the merged one too (2.7.7; see
        // [`AttestStore::covered_commit`]).
        let was_covered = if cold_ancestor_ff.is_some() {
            true
        } else {
            match &local {
                Some(l) => self.covered_commit().as_deref() == Some(l.as_str()),
                None => true,
            }
        };
        // A fast-forward takes only what changed (a changed set or list entry
        // falls back below); taking a whole tree or merging two reads them
        // all.
        let set_or_list = |first: &String| format!("{first} (a git-meta set or list entry)");
        // Each part's time under VCI_TIMING (2.7.4: a merge of 27 changed
        // entries took 23 s on vex's runners, as long as one of thousands).
        let timed = vci_core::metrics::on();
        let mut t = std::time::Instant::now();
        let mut part = |what: &str| {
            if timed {
                vci_core::metrics::record_secs(
                    &format!("materialize: {what}"),
                    t.elapsed().as_secs_f64(),
                );
            }
            t = std::time::Instant::now();
        };
        // The tip this clone last fetched, when the merge took it as the
        // base of a rewritten history.
        let mut rebased: Option<String> = None;
        let mut merge_meta: Option<DisjointMergeMeta> = None;
        let (from_commit, mut to_commit, merged) = if cold_ancestor_ff.is_some() {
            (None, tip.to_owned(), false)
        } else {
            match &local {
                None if !tip_snap.others.is_empty() => {
                    return fallback(set_or_list(&tip_snap.others[0]));
                }
                None => (None, tip.to_owned(), false),
                Some(l) if self.is_ancestor(l, tip)? => (Some(l.clone()), tip.to_owned(), false),
                Some(l) => match self.merge_from_paths(
                    remote,
                    l,
                    tip,
                    tip_snap,
                    last_fetched,
                    linear_parent_tip,
                ) {
                    Err(e) => {
                        if timed {
                            vci_core::timing_line!("materialize: merging from paths failed: {e}");
                        }
                        return Err(e);
                    }
                    Ok(Err(why)) => return fallback(why),
                    Ok(Ok(outcome)) => {
                        rebased = outcome.rebased;
                        merge_meta = outcome.merge_meta;
                        (Some(l.clone()), outcome.commit, true)
                    }
                },
            }
        };
        part(if merged { "merge commit" } else { "base" });
        // Zero-change merge fast-path: when `merge_disjoint_and_commit` proved
        // `merged_tree == local_tree`, returned `tree_listing` directly from
        // its already-open ODB, and a lightweight single pass confirms no key
        // has both value+tombstone and every tombstone matches `held` by OID,
        // skip `snapshot_keys_deferred`, `diff_commits_raw`, `restamp`, and
        // `mark_values_gated` completely.
        if merged
            && rebased.is_none()
            && !cold_from_empty
            && let Some(local_oid) = local.as_deref()
            && let Some(meta) = &merge_meta
            && meta.tree_eq_local
            && let Some(listing) = meta.tree_listing.as_deref()
            && Self::verify_zero_change_merge(listing, &held)
        {
            let mark_complete_oid = if (tip_complete || self.known_complete(tip))
                && (local_complete_hint == Some(local_oid) || self.known_complete(local_oid))
            {
                Some(to_commit.as_str())
            } else {
                None
            };
            let covered_oid = was_covered.then_some(to_commit.as_str());
            let effective_listing = Some((to_commit.as_str(), meta.tree_oid.as_str(), listing));
            let up_to_date = self.materialize_zero_change_tx(
                now,
                since,
                effective_listing,
                mark_complete_oid,
                covered_oid,
            )?;
            if local_oid != to_commit {
                self.cas_ref(local_ref, Some(&to_commit), local_oid, "vci: materialize")?;
            }
            part("zero-change fast-path");
            return Ok(Some(Materialized {
                changed: 0,
                merged: true,
                promised: 0,
                without_record: 0,
                up_to_date,
                to_commit,
                parent_is_tip: linear_parent_tip,
            }));
        }
        let merged_snap;
        let mut merged_deferred_listing: Option<(String, String, Vec<u8>)> = None;
        // How many values the merge left out for their deletion records.
        let mut settled = 0;
        let to_snap = if merged {
            let (mut snap, mut deferred) = match merge_meta.take() {
                Some(DisjointMergeMeta {
                    tree_oid,
                    tree_listing: Some(listing),
                    ..
                }) => {
                    let (snap, _) = self.snapshot_keys_with_preloaded(
                        &to_commit,
                        Some((&tree_oid, &listing)),
                        false,
                    )?;
                    (snap, Some((to_commit.clone(), tree_oid, listing)))
                }
                _ => self.snapshot_keys_deferred(&to_commit)?,
            };
            if let Some((commit, n)) =
                self.settle_value_and_record(remote, &to_commit, &snap, tip_snap)?
            {
                settled = n;
                to_commit = commit;
                let (s2, d2) = self.snapshot_keys_deferred(&to_commit)?;
                snap = s2;
                deferred = d2;
            }
            merged_deferred_listing = deferred;
            merged_snap = snap;
            &merged_snap
        } else {
            tip_snap
        };
        let effective_listing: Option<(&str, &str, &[u8])> = merged_deferred_listing
            .as_ref()
            .map(|(c, t, l)| (c.as_str(), t.as_str(), l.as_slice()))
            .or(deferred_listing);
        part("list the merged tree's keys");
        let mut values: std::borrow::Cow<'_, BTreeMap<Key, String>> =
            std::borrow::Cow::Owned(BTreeMap::new());
        let mut changed_tombstones: std::borrow::Cow<'_, BTreeMap<Key, String>> =
            std::borrow::Cow::Owned(BTreeMap::new());
        let mut removed: Vec<Key> = Vec::new();
        let mut dropped_records: Vec<Key> = Vec::new();
        // On a cold fetch from nothing whose snapshot already validated every
        // entry's mode, key, and canonical git-meta path, borrow `to_snap`'s
        // parsed maps directly instead of walking the tree or cloning all keys.
        if from_commit.is_none()
            && !merged
            && to_snap.bad.is_empty()
            && to_snap.others.is_empty()
            && to_snap.non_canonical.is_none()
        {
            values = std::borrow::Cow::Borrowed(&to_snap.value_blobs);
            changed_tombstones = std::borrow::Cow::Borrowed(&to_snap.tombstone_blobs);
        } else {
            let raw = {
                let _s =
                    vci_core::span!(debug, "vci.git_meta", op = "materialize.diff_commits_raw");
                match crate::gix_read::diff_commits_raw(
                    self.repo.root(),
                    from_commit.as_deref(),
                    &to_commit,
                ) {
                    Some(r) => r,
                    None => {
                        let from_tree = match &from_commit {
                            None => self.empty_tree()?,
                            Some(l) => format!("{l}^{{tree}}"),
                        };
                        self.repo
                            .git()
                            .args(["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id"])
                            .arg(&from_tree)
                            .arg(format!("{to_commit}^{{tree}}"))
                            .run()?
                    }
                }
            };
            let Some(changes) = Self::tree_changes(&raw) else {
                return fallback("git diff-tree output".to_owned());
            };
            let values_mut = values.to_mut();
            let tombs_mut = changed_tombstones.to_mut();
            for ([status, old_mode, new_mode, oid], path) in changes {
                let (key, tombstone) = match Self::classify_change(status, old_mode, new_mode, path)
                {
                    Err(why) => return fallback(why),
                    Ok(None) => continue,
                    Ok(Some(c)) => c,
                };
                if status == "D" && tombstone {
                    // A deletion record the tree no longer has: the value is set
                    // again (the value's own change sets it), or the record was
                    // dropped (2.7.20: a push drops the old ones), and is dropped
                    // here too rather than stamped as a new deletion.
                    if !to_snap.values.contains(&key) {
                        dropped_records.push(key);
                    }
                } else if status == "D" {
                    // The tree no longer has the value. Still holding it (under
                    // another spelling of its path) is not something to guess.
                    if to_snap.values.contains(&key) {
                        return fallback(String::from_utf8_lossy(path).into_owned());
                    }
                    removed.push(key);
                } else if tombstone {
                    tombs_mut.insert(key, oid.to_owned());
                } else {
                    if !to_snap.values.contains(&key) {
                        return fallback(String::from_utf8_lossy(path).into_owned());
                    }
                    values_mut.insert(key, oid.to_owned());
                }
            }
        }
        // In one tree a value wins over a deletion record of its key.
        if changed_tombstones
            .keys()
            .any(|k| to_snap.values.contains(k) || values.contains_key(k))
        {
            changed_tombstones
                .to_mut()
                .retain(|k, _| !to_snap.values.contains(k) && !values.contains_key(k));
        }
        // git-meta's fast-forward applies every deletion record of the tree,
        // not only the changed ones: a record this store holds with another
        // time or email than the tree's is set back to the tree's. (A value
        // deleted by an earlier merge was stamped with that merge's own time
        // and email, git-meta's legacy delete below, until the next merge.)
        // Compared by blob id first, the blob git-meta writes for the stored
        // record, so only a record that differs is read.
        part("diff-tree and classify");
        let restamp: BTreeMap<Key, String> = {
            let skip: BTreeSet<&Key> = removed.iter().chain(changed_tombstones.keys()).collect();
            to_snap
                .tombstone_blobs
                .iter()
                .filter(|(k, oid)| {
                    !to_snap.values.contains(*k)
                        && !skip.contains(*k)
                        && !held
                            .get(*k)
                            .is_some_and(|t| tombstone_blob_id(t, oid).as_deref() == Some(oid))
                })
                .map(|(k, o)| (k.clone(), o.clone()))
                .collect()
        };
        let oids: BTreeSet<String> = changed_tombstones
            .values()
            .chain(restamp.values())
            .cloned()
            .collect();
        part("read the stored deletion records and compare");
        // Into a store without a row or a local commit (a fresh clone's
        // first merge), the deletion records are fetched (one round trip)
        // while the values' rows are written, and the rows committed once
        // the records are read (2.11: a fresh clone's first fetch of a store
        // shaped like vex's wrote ~95,000 rows for 1.2 s after a round trip
        // for its 9,240 records). Into any other, they are fetched first,
        // as before, so that the store is not held for writing during a
        // fetch while other writers may use it. Either way, records that
        // cannot be fetched or read leave the store as it was.
        let overlap =
            cold_from_empty || (local.is_none() && held.is_empty() && self.store_has_no_rows());
        let mut cold_ff_aborted = false;
        enum Records {
            Read(BTreeMap<Key, Tombstone>, Vec<(Key, Tombstone)>),
            Unreadable(String),
            NotFetched(String),
        }
        let email = session
            .as_ref()
            .map_or_else(|| self.config_email(), |s| s.email().to_owned());
        // The values deleted now are stamped after the tree's records, as
        // git-meta does; a merge keeps the deletion record its tree holds.
        // (A fast-forward stamps them with this merge's time and email even
        // when the tree holds a record, as git-meta's does, and the next
        // merge sets them back to the tree's: 3,099 records on every vex
        // plan, which 2.7.22 makes a cheap update.)
        let legacy: Vec<&Key> = removed
            .iter()
            .filter(|k| !(merged && to_snap.tombstones.contains(*k)))
            .collect();
        let mark_complete_oid = if (tip_complete || self.known_complete(tip))
            && (!merged
                || local
                    .as_deref()
                    .is_none_or(|l| local_complete_hint == Some(l) || self.known_complete(l)))
        {
            Some(to_commit.as_str())
        } else {
            None
        };
        let covered_oid = was_covered.then_some(to_commit.as_str());

        // General zero-change SQLite fast-path: whenever no values, tombstones,
        // restamps, removals, or dropped records need to be applied to a warm
        // store, skip spawning threads and `mark_values_gated` probes and fold
        // the metadata-only markers in one lightweight transaction.
        if values.is_empty()
            && changed_tombstones.is_empty()
            && restamp.is_empty()
            && removed.is_empty()
            && dropped_records.is_empty()
            && !cold_from_empty
            && let Some(local_oid) = local.as_deref()
        {
            if settled > 0 {
                report.note(format!(
                    "the merge held both a value and a deletion record of {settled} key(s); the record, the newer change, was kept"
                ));
            }
            if let Some(base) = &rebased {
                report.note(format!(
                    "{remote}'s metadata history was rewritten since this clone last fetched it: merged it on the tip this clone last fetched ({}), so the {} value(s) deleted there since are deleted here too",
                    &base[..base.len().min(12)],
                    removed.len()
                ));
            }
            let up_to_date = self.materialize_zero_change_tx(
                now,
                since,
                effective_listing,
                mark_complete_oid,
                covered_oid,
            )?;
            if local_oid != to_commit {
                self.cas_ref(local_ref, Some(&to_commit), local_oid, "vci: materialize")?;
            }
            part("zero-change metadata commit");
            return Ok(Some(Materialized {
                changed: 0,
                merged,
                promised: 0,
                without_record: 0,
                up_to_date,
                to_commit,
                parent_is_tip: merged && linear_parent_tip,
            }));
        }

        let mut tombstones_applied_in_tx = false;
        let mut dropped_applied_in_tx = false;
        let mut listing_written_in_tx = false;
        let mut post_meta_written_in_tx: Option<bool> = None;
        let mut records: Option<Records> = None;
        let mut tombstones_count = 0usize;
        let mut restamped_count = 0usize;
        let mut fetch_secs = 0.0;
        let promised = {
            let _s = vci_core::span!(
                debug,
                "vci.git_meta",
                op = "materialize.mark_and_read_tombstones"
            );
            let parse_tombstones =
                |blobs: BTreeMap<String, Vec<u8>>| -> HashMap<String, Tombstone> {
                    blobs
                        .into_iter()
                        .filter_map(|(oid, b)| parse_tombstone_json(&b).map(|t| (oid, t)))
                        .collect()
                };
            // Fast path: consume any tombstone blobs already decoded in memory
            // (e.g. `fetch_v2` cold fetch) or already present locally in the
            // scoped thread-local ODB (`< 1500` blobs) inline on the current
            // thread. This avoids spawning an OS thread and avoids
            // `open_isolated_odb()` (`into_arc()` creating a second `gix` ODB
            // store that re-opens `objects/pack` and every `.idx` file). If any
            // tombstone blobs are missing locally, only the missing set is
            // fetched on the background thread overlapping `mark_values_gated`.
            let mut inline_preloaded = None;
            let mut partial_local: Option<(
                HashMap<String, Tombstone>,
                BTreeSet<String>,
                std::time::Instant,
            )> = None;
            if oids.is_empty() {
                inline_preloaded = Some((
                    Ok((BTreeSet::new(), 0usize, None)),
                    Some(HashMap::new()),
                    std::time::Duration::ZERO,
                ));
            } else {
                let t = std::time::Instant::now();
                let mut parsed: HashMap<String, Tombstone> = HashMap::with_capacity(oids.len());
                let mut remaining: Vec<&str> = Vec::new();
                for o in &oids {
                    if let Some(bytes) = preloaded_tombstones.get(o) {
                        if let Some(ts) = parse_tombstone_json(bytes) {
                            parsed.insert(o.clone(), ts);
                        }
                    } else {
                        remaining.push(o.as_str());
                    }
                }
                if remaining.is_empty() {
                    inline_preloaded =
                        Some((Ok((oids.clone(), 0usize, None)), Some(parsed), t.elapsed()));
                } else if remaining.len() < 1500
                    && let Some((local_parsed, missing_vec)) =
                        crate::gix_read::read_blobs_parallel_map(
                            self.repo.root(),
                            &remaining,
                            &parse_tombstone_json,
                        )
                {
                    parsed.extend(local_parsed);
                    if missing_vec.is_empty() {
                        inline_preloaded =
                            Some((Ok((oids.clone(), 0usize, None)), Some(parsed), t.elapsed()));
                    } else {
                        partial_local = Some((parsed, missing_vec.into_iter().collect(), t));
                    }
                }
            }
            // Capture the scoped `OdbHandleArc` on the main thread only when a
            // large batch (`>= 1500` blobs) actually runs on the worker thread.
            let shared_odb = if inline_preloaded.is_none() && partial_local.is_none() {
                crate::gix_read::open_isolated_odb(self.repo.root().as_std_path())
            } else {
                None
            };
            std::thread::scope(|s| {
                let mut fetched = inline_preloaded;
                let mut fetching = if fetched.is_none() {
                    let oids_ref = &oids;
                    let parse_ref = &parse_tombstones;
                    Some(s.spawn(move || {
                        if let Some((mut parsed, missing, t)) = partial_local {
                            let res = self.ensure_blobs_with(remote, &missing, false).map(
                                |(mut have, fetched_n, err)| {
                                    if let Ok(extra) = self.read_blobs(&missing) {
                                        parsed.extend(parse_ref(extra));
                                    }
                                    have.extend(
                                        oids_ref.iter().filter(|o| !missing.contains(*o)).cloned(),
                                    );
                                    (have, fetched_n, err)
                                },
                            );
                            return (res, Some(parsed), t.elapsed());
                        }
                        let t = std::time::Instant::now();
                        // Consume any tombstone blobs already decoded in memory by
                        // `fetch_v2` (zero ODB I/O, zero second decompression).
                        let mut parsed: HashMap<String, Tombstone> =
                            HashMap::with_capacity(oids_ref.len());
                        let mut remaining: Vec<&str> = Vec::new();
                        for o in oids_ref {
                            if let Some(bytes) = preloaded_tombstones.get(o) {
                                if let Some(ts) = parse_tombstone_json(bytes) {
                                    parsed.insert(o.clone(), ts);
                                }
                            } else {
                                remaining.push(o.as_str());
                            }
                        }
                        if remaining.is_empty() {
                            return (Ok((oids_ref.clone(), 0, None)), Some(parsed), t.elapsed());
                        }
                        // Fast path: read and parse remaining locally-present
                        // tombstone blobs directly over the shared `OdbHandleArc`
                        // without allocating an intermediate `BTreeMap<String, Vec<u8>>`.
                        let local_read = match shared_odb.as_ref() {
                            Some(odb) => crate::gix_read::read_blobs_map_with_odb(
                                odb,
                                &remaining,
                                &parse_tombstone_json,
                            ),
                            None => crate::gix_read::read_blobs_parallel_map(
                                self.repo.root(),
                                &remaining,
                                &parse_tombstone_json,
                            ),
                        };
                        if let Some((local_parsed, missing_vec)) = local_read {
                            parsed.extend(local_parsed);
                            if missing_vec.is_empty() {
                                return (
                                    Ok((oids_ref.clone(), 0, None)),
                                    Some(parsed),
                                    t.elapsed(),
                                );
                            }
                            let missing: BTreeSet<String> = missing_vec.into_iter().collect();
                            let res = self.ensure_blobs_with(remote, &missing, false).map(
                                |(mut have, fetched_n, err)| {
                                    if let Ok(extra) = self.read_blobs(&missing) {
                                        parsed.extend(parse_ref(extra));
                                    }
                                    have.extend(
                                        oids_ref.iter().filter(|o| !missing.contains(*o)).cloned(),
                                    );
                                    (have, fetched_n, err)
                                },
                            );
                            return (res, Some(parsed), t.elapsed());
                        }
                        let res = self.ensure_blobs_with(remote, oids_ref, false);
                        let parsed = if res.is_ok() {
                            self.read_blobs(oids_ref).ok().map(parse_ref)
                        } else {
                            None
                        };
                        (res, parsed, t.elapsed())
                    }))
                } else {
                    None
                };
                if !overlap && let Some(h) = fetching.take() {
                    fetched = Some(h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)));
                }
                self.mark_values_gated(
                    &values,
                    &to_commit,
                    now,
                    inline_max,
                    true,
                    true,
                    |tx_ctx| {
                    let (got, pre_parsed, took) = match (fetched, fetching) {
                        (Some(f), _) => f,
                        (None, Some(h)) => {
                            h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))
                        }
                        (None, None) => unreachable!("the deletion records' fetch is joined once"),
                    };
                    fetch_secs = took.as_secs_f64();
                    let (have, _, error) = got?;
                    if let Some(e) = error
                        && changed_tombstones.values().any(|o| !have.contains(o))
                    {
                        records = Some(Records::NotFetched(e));
                        return Ok(false);
                    }
                    let parsed = match pre_parsed {
                        Some(map) => map,
                        None => parse_tombstones(self.read_blobs(&oids)?),
                    };
                    let mut tomb_refs: Vec<(&Key, &Tombstone)> =
                        Vec::with_capacity(changed_tombstones.len());
                    for (k, oid) in changed_tombstones.as_ref() {
                        let Some(t) = parsed.get(oid) else {
                            records = Some(Records::Unreadable(format!(
                                "the deletion record of {} {} (unreadable)",
                                target_label(&k.to_target()),
                                k.key
                            )));
                            return Ok(false);
                        };
                        tomb_refs.push((k, t));
                    }
                    // git-meta's parse skips a record it cannot read.
                    let restamp_refs: Vec<(&Key, &Tombstone)> = restamp
                        .iter()
                        .filter_map(|(k, oid)| parsed.get(oid).map(|t| (k, t)))
                        .filter(|(k, t)| held.get(*k) != Some(*t))
                        .collect();
                    tombstones_count = tomb_refs.len();
                    restamped_count = restamp_refs.len();
                    // Coalesce EVERY post-fetch SQLite write (tombstones,
                    // dropped deletion records, tree listing cache,
                    // `vci_complete`, `vci_cover`, and `sync_state`) into this
                    // ONE transaction — whether `values` is empty or non-empty,
                    // and whether the store started empty or warm.
                    if let Some((tx, db_path, store_was_empty, prior_state_empty, schema_init)) =
                        tx_ctx
                    {
                        if cold_ancestor_ff.is_some() && !prior_state_empty {
                            cold_ff_aborted = true;
                            return Ok(false);
                        }
                        let batch: Vec<(&Key, &str, i64)> = tomb_refs
                            .iter()
                            .map(|(k, t)| (*k, t.email.as_str(), t.timestamp))
                            .chain(
                                restamp_refs
                                    .iter()
                                    .map(|(k, t)| (*k, t.email.as_str(), t.timestamp)),
                            )
                            .chain(legacy.iter().map(|k| (*k, email.as_str(), now)))
                            .collect();
                        if !batch.is_empty() {
                            let _s = vci_core::span!(
                                debug,
                                "vci.git_meta",
                                op = "materialize.apply_tombstones"
                            );
                            let metadata_disjoint = store_was_empty && legacy.is_empty();
                            Self::apply_tombstones_in_tx(
                                tx,
                                db_path,
                                &batch,
                                metadata_disjoint,
                                prior_state_empty,
                            )?;
                        }
                        tombstones_applied_in_tx = true;
                        if !dropped_records.is_empty() {
                            Self::delete_deletion_records_in_tx(tx, db_path, &dropped_records)?;
                        }
                        dropped_applied_in_tx = true;
                        if let Some((c, tree, listing)) = effective_listing
                            && (schema_init || Self::tree_cache_schema(tx).is_ok())
                        {
                            let same_tree = !schema_init
                                && tx
                                    .query_row(
                                        "SELECT tree FROM vci_tree_listing LIMIT 1",
                                        [],
                                        |r| r.get::<_, String>(0),
                                    )
                                    .ok()
                                    .as_deref()
                                    == Some(tree);
                            let ok = if same_tree {
                                tx.execute("UPDATE vci_tree_listing SET commit_id = ?1", [c])
                                    .is_ok()
                            } else {
                                if !schema_init {
                                    let _ = tx.execute("DELETE FROM vci_tree_listing", []);
                                }
                                tx.execute(
                                    "INSERT INTO vci_tree_listing (commit_id, tree, listing) VALUES (?1, ?2, ?3)",
                                    rusqlite::params![c, tree, listing],
                                )
                                .is_ok()
                            };
                            if ok {
                                listing_written_in_tx = true;
                            }
                        }
                        let complete_ok = match mark_complete_oid {
                            Some(c) => {
                                (schema_init || Self::complete_schema(tx).is_ok())
                                    && tx
                                        .execute(
                                            "INSERT OR REPLACE INTO vci_complete (commit_id, at) VALUES (?1, ?2)",
                                            rusqlite::params![c, now],
                                        )
                                        .is_ok()
                            }
                            None => true,
                        };
                        let cover_ok = match covered_oid {
                            Some(c) => {
                                (schema_init
                                    || (Self::cover_schema(tx).is_ok()
                                        && tx.execute("DELETE FROM vci_cover", []).is_ok()
                                        && tx.execute("DELETE FROM vci_cover_gone", []).is_ok()))
                                    && tx
                                        .execute("INSERT INTO vci_cover (local) VALUES (?1)", [c])
                                        .is_ok()
                            }
                            None => true,
                        };
                        let others_res = if prior_state_empty {
                            Ok(false)
                        } else if tomb_refs.is_empty()
                            && removed.is_empty()
                            && restamp_refs.is_empty()
                        {
                            tx.query_row(
                                "SELECT EXISTS (SELECT 1 FROM metadata_log WHERE timestamp > ?1)",
                                [since.unwrap_or(0)],
                                |r| r.get::<_, bool>(0),
                            )
                            .map_err(|e| sql_err(db_path, e))
                        } else {
                            let ours: BTreeSet<&Key> = tomb_refs
                                .iter()
                                .map(|(k, _)| *k)
                                .chain(removed.iter())
                                .chain(restamp_refs.iter().map(|(k, _)| *k))
                                .collect();
                            Self::ro_modified_keys_since(tx, db_path, since.unwrap_or(0)).map(
                                |modified| {
                                    modified.into_iter().any(|(target_type, target_value, key)| {
                                        !ours.contains(&Key {
                                            target_type,
                                            target_value,
                                            key,
                                        })
                                    })
                                },
                            )
                        };
                        if complete_ok
                            && cover_ok
                            && let Ok(others) = others_res
                        {
                            let sync_ok = if !others {
                                tx.execute(
                                    "UPDATE sync_state SET last_materialized = ?1 WHERE id = 1",
                                    [now],
                                )
                                .is_ok()
                            } else {
                                true
                            };
                            if sync_ok {
                                post_meta_written_in_tx = Some(!others);
                            }
                        }
                    }
                    // Only materialize owned `BTreeMap` / `Vec` copies when
                    // the transaction did not already apply both tombstones
                    // and post-meta (rare fallback path).
                    if tombstones_applied_in_tx && post_meta_written_in_tx.is_some() {
                        records = Some(Records::Read(BTreeMap::new(), Vec::new()));
                    } else {
                        let tombstones: BTreeMap<Key, Tombstone> = tomb_refs
                            .into_iter()
                            .map(|(k, t)| (k.clone(), t.clone()))
                            .collect();
                        let restamped: Vec<(Key, Tombstone)> = restamp_refs
                            .into_iter()
                            .map(|(k, t)| (k.clone(), t.clone()))
                            .collect();
                        records = Some(Records::Read(tombstones, restamped));
                    }
                    Ok(true)
                })
            })
        }?;
        if cold_ff_aborted {
            return Ok(None);
        }
        let (tombstones, restamped, promised) = match (records, promised) {
            (Some(Records::Read(t, r)), Some(p)) => (t, r, p),
            (Some(Records::Unreadable(why)), _) => return fallback(why),
            (Some(Records::NotFetched(e)), _) => {
                return Err(GitError::Meta(format!(
                    "fetching the deletion records of {tracking}: {e}"
                )));
            }
            _ => {
                return Err(GitError::Meta(format!(
                    "merging {tracking} from its paths: the deletion records were not read"
                )));
            }
        };
        let changed = values.len() + tombstones_count + removed.len() + dropped_records.len();
        part(&format!(
            "mark the changed values and fetch and read changed deletion records (the fetch {fetch_secs:.2}s)"
        ));
        // (A fast-forward stamps a value whose record the tree holds too,
        // as git-meta's does; that one was not dropped without a record.)
        // A merge on the tip this clone last fetched before a rewrite
        // deletes what the remote deleted since, whose records passed the
        // window before the rewrite: said in a note below instead.
        let without_record = if rebased.is_some() {
            0
        } else {
            legacy
                .iter()
                .filter(|k| !to_snap.tombstones.contains(*k) && parse_key(&k.key).is_some())
                .count()
        };
        if settled > 0 {
            report.note(format!(
                "the merge held both a value and a deletion record of {settled} key(s); the record, the newer change, was kept"
            ));
        }
        if let Some(base) = &rebased {
            report.note(format!(
                "{remote}'s metadata history was rewritten since this clone last fetched it: merged it on the tip this clone last fetched ({}), so the {} value(s) deleted there since are deleted here too",
                &base[..base.len().min(12)],
                removed.len()
            ));
        }
        // In git-meta's order: the tree's records, the restamped ones, then
        // the values deleted now; in one transaction (2.7.9). When `values`
        // was empty, `mark_values_gated` did not open a transaction so we apply
        // them here.
        if !tombstones_applied_in_tx {
            let batch: Vec<(&Key, &str, i64)> = tombstones
                .iter()
                .map(|(k, t)| (k, t.email.as_str(), t.timestamp))
                .chain(
                    restamped
                        .iter()
                        .map(|(k, t)| (k, t.email.as_str(), t.timestamp)),
                )
                .chain(legacy.iter().map(|k| (*k, email.as_str(), now)))
                .collect();
            if !batch.is_empty()
                && !{
                    let _s =
                        vci_core::span!(debug, "vci.git_meta", op = "materialize.apply_tombstones");
                    self.apply_tombstones_batch(&batch)?
                }
            {
                let s = self.ensure_session(session)?;
                for (k, mail, ts) in &batch {
                    guarded("applying a deletion record", || {
                        s.store().apply_tombstone(&k.to_target(), &k.key, mail, *ts)
                    })?;
                }
            }
        }
        if !dropped_applied_in_tx && !dropped_records.is_empty() {
            self.delete_deletion_records(&dropped_records)?;
        }
        if !listing_written_in_tx && let Some((c, tree, listing)) = effective_listing {
            self.store_tree_listing(c, tree, listing);
        }
        part(&format!(
            "apply {} deletion record(s), {} restamped, {} deleted, {} dropped",
            tombstones_count,
            restamped_count,
            legacy.len(),
            dropped_records.len()
        ));
        match &local {
            Some(l) if *l == to_commit => {}
            Some(l) => self.cas_ref(local_ref, Some(&to_commit), l, "vci: materialize")?,
            None => self.cas_ref(local_ref, Some(&to_commit), "", "vci: materialize")?,
        }
        // The tip itself, or a commit git built from the tip's and the
        // local commit's trees: complete when they are (2.7.23).
        let up_to_date = if let Some(u) = post_meta_written_in_tx {
            u
        } else {
            let _s = vci_core::span!(debug, "vci.git_meta", op = "materialize.post_ref_meta");
            self.record_post_materialize_meta(mark_complete_oid, covered_oid);
            let ours: BTreeSet<&Key> = tombstones
                .keys()
                .chain(removed.iter())
                .chain(restamped.iter().map(|(k, _)| k))
                .collect();
            let s = self.ensure_session(session)?;
            let others = guarded("reading the store", || {
                s.store().get_modified_since(since.unwrap_or(0))
            })?
            .into_iter()
            .any(|m| {
                !ours.contains(&Key {
                    target_type: m.target_type,
                    target_value: m.target_value,
                    key: m.key,
                })
            });
            if !others {
                guarded("recording the materialization", || {
                    s.store().set_last_materialized(now)
                })?;
            }
            !others
        };
        part("move the ref and record the materialization");
        Ok(Some(Materialized {
            changed,
            merged,
            promised,
            without_record,
            up_to_date,
            to_commit,
            parent_is_tip: merged && linear_parent_tip,
        }))
    }

    /// git-meta's merge of the local metadata commit `local` and the fetched
    /// tip `tip` (three-way on their merge base, two-way without one), on
    /// the trees' entries with blob ids standing in for the values, written
    /// as a merge commit (parents `local` and `tip`) without reading a
    /// value: the commit, and the tip this clone last fetched when it was
    /// the base (a rewritten history, see [`AttestStore::rewritten_base`]).
    /// `Ok(Err(why))` when a tree holds what only git-meta's own merge
    /// reads.
    fn merge_from_paths(
        &self,
        remote: &str,
        local: &str,
        tip: &str,
        tip_snap: &KeySnapshot,
        last_fetched: &[String],
        linear_parent_tip: bool,
    ) -> Result<Result<MergeFromPathsOutcome, String>, GitError> {
        use git_meta_lib::tree::merge::{
            merge_tombstones, three_way_merge, two_way_merge_no_common_ancestor,
        };
        let (base, rebased) = match self.merge_base(local, tip)? {
            Some(b) => (Some(b), None),
            None => match self.rewritten_base(remote, local, tip, last_fetched) {
                Some(b) => (Some(b.clone()), Some(b)),
                None => (None, None),
            },
        };
        // 2.7.10: when no path changed on both sides since the merge base,
        // the merge is each side's changes on the base (git-meta's merge
        // agrees: a key only one side touched takes that side's state), and
        // git builds it from the changed subtrees alone. A vex job spent
        // 18 s a round reading every key of three trees for a few thousand
        // changes. Any path both sides changed takes git-meta's merge below.
        if let Some(b) = &base
            && let Some((commit, merge_meta)) =
                self.merge_disjoint(b, local, tip, linear_parent_tip)?
        {
            return Ok(Ok(MergeFromPathsOutcome {
                commit,
                rebased,
                merge_meta,
            }));
        }
        LAST_MERGE.with(|m| m.set(Some("git-meta")));
        let ours = self.snapshot_keys(local)?;
        let base_snap = match &base {
            Some(b) => {
                // The first fetch of a tracking ref takes commits without
                // their trees (only the tip's).
                self.complete_tree(remote, b)?;
                Some(self.snapshot_keys(b)?)
            }
            None => None,
        };
        if let Some(first) = ours
            .others
            .first()
            .or_else(|| tip_snap.others.first())
            .or_else(|| base_snap.as_ref().and_then(|b| b.others.first()))
        {
            return Ok(Err(format!("{first} (a git-meta set or list entry)")));
        }
        let values = |s: &KeySnapshot| -> BTreeMap<Key, TreeValue> {
            s.value_blobs
                .iter()
                .map(|(k, o)| (k.clone(), TreeValue::String(o.clone())))
                .collect()
        };
        let tombstones = |s: &KeySnapshot| -> BTreeMap<Key, Tombstone> {
            s.tombstone_blobs
                .iter()
                .map(|(k, o)| {
                    (
                        k.clone(),
                        Tombstone {
                            timestamp: 0,
                            email: o.clone(),
                        },
                    )
                })
                .collect()
        };
        let (mut merged_values, mut merged_tombstones) = match &base_snap {
            Some(b) => {
                let (mv, _) = guarded("merging metadata", || {
                    three_way_merge(&values(b), &values(&ours), &values(tip_snap), 0, 0)
                })?;
                let mt = merge_tombstones(
                    &tombstones(b),
                    &tombstones(&ours),
                    &tombstones(tip_snap),
                    &mv,
                );
                (mv, mt)
            }
            None => {
                let (mut mv, mut mt, _) = two_way_merge_no_common_ancestor(
                    &values(&ours),
                    &tombstones(&ours),
                    &values(tip_snap),
                    &tombstones(tip_snap),
                );
                // 2.10: the tip's deletion record of an attestation wins
                // over the local value. git-meta's merge without a common
                // ancestor keeps the local side of every conflict, so a
                // clone that still held the history before a rewrite
                // (`vci prune` rewrites it once it is long) published again
                // every attestation deleted since its last fetch: on vex,
                // whose runs delete 145,000 a day, thousands a stale CI
                // cache. An attestation's key is never written twice (its
                // storage key is the digest of what was signed, its hint
                // the issue time), so a record of it was written after the
                // value: the deletion is the newer change.
                //
                // A manifest or an object is keyed by its content, so a
                // later run may put it again after the record: the tip's
                // record wins only over a value this store did not write or
                // fetch after the record was made (the record's time
                // against the row's; an object put again moves its row to
                // now, and a manifest or object an attestation here
                // references is put back after the merge anyway). Before,
                // the local value always won, and a clone without a base
                // published again every manifest and object the rewrite's
                // prune had deleted, until the next prune.
                let mut content: BTreeMap<&Key, &String> = BTreeMap::new();
                for (k, o) in &tip_snap.tombstone_blobs {
                    if !ours.value_blobs.contains_key(k) || tip_snap.value_blobs.contains_key(k) {
                        continue;
                    }
                    if parse_key(&k.key).is_some() {
                        mv.remove(k);
                        mt.insert(
                            k.clone(),
                            Tombstone {
                                timestamp: 0,
                                email: o.clone(),
                            },
                        );
                    } else if k.target_type == TargetType::Project
                        && (parse_manifest_key(&k.key).is_some()
                            || parse_object_key(&k.key).is_some())
                    {
                        content.insert(k, o);
                    }
                }
                for k in self.deleted_after_written(remote, &content)? {
                    mv.remove(k);
                    mt.insert(
                        k.clone(),
                        Tombstone {
                            timestamp: 0,
                            email: content[k].clone(),
                        },
                    );
                }
                (mv, mt)
            }
        };
        // A value whose blob this clone never had (a promised row: the
        // remote's value, never written here) that the merge keeps although
        // the tip no longer holds it takes the tip's state instead. git-meta
        // keeps the local side of a conflict, and a two-way merge (the
        // remote's history rewritten) keeps every local value; but this one
        // was never local, the remote dropped it, and a push could not
        // publish a blob it does not have (once the remote's gc removed
        // it, nobody can).
        let unsure: BTreeSet<String> = merged_values
            .iter()
            .filter_map(|(k, v)| match v {
                TreeValue::String(o) if tip_snap.value_blobs.get(k) != Some(o) => Some(o.clone()),
                _ => None,
            })
            .collect();
        let here = self.present(&unsure)?;
        let never_had: Vec<Key> = merged_values
            .iter()
            .filter(|(_, v)| matches!(v, TreeValue::String(o) if unsure.contains(o) && !here.contains(o)))
            .map(|(k, _)| k.clone())
            .collect();
        for k in never_had {
            merged_values.remove(&k);
            if let Some(o) = tip_snap.value_blobs.get(&k) {
                merged_values.insert(k, TreeValue::String(o.clone()));
            } else if let Some(o) = tip_snap.tombstone_blobs.get(&k) {
                merged_tombstones.insert(
                    k,
                    Tombstone {
                        timestamp: 0,
                        email: o.clone(),
                    },
                );
            }
        }
        let mut entries: Vec<(String, &str)> = Vec::new();
        for (k, v) in &merged_values {
            let TreeValue::String(oid) = v else {
                return Ok(Err("a git-meta set or list value".to_owned()));
            };
            let Ok(p) = git_meta_lib::tree_paths::tree_path(&k.to_target(), &k.key) else {
                return Ok(Err(format!("{} {}", target_label(&k.to_target()), k.key)));
            };
            entries.push((p, oid));
        }
        for (k, t) in &merged_tombstones {
            let Ok(p) = git_meta_lib::tree_paths::tombstone_path(&k.to_target(), &k.key) else {
                return Ok(Err(format!("{} {}", target_label(&k.to_target()), k.key)));
            };
            entries.push((p, &t.email));
        }
        let tree = self.tree_with(None, &entries, &[])?;
        let parents: &[&str] = if linear_parent_tip {
            &[tip]
        } else {
            &[local, tip]
        };
        let commit = match crate::gix_read::write_commit(
            self.repo.root(),
            &tree,
            parents,
            "materialize\n",
            now_ms() / 1000,
        ) {
            Some(c) => c,
            None => {
                let mut git = self
                    .repo
                    .git()
                    .args(["commit-tree", "--no-gpg-sign", &tree]);
                for p in parents {
                    git = git.args(["-p", p]);
                }
                git = git.args(["-m", "materialize"]);
                for (k, v) in IDENTITY {
                    git = git.env(k, v);
                }
                parse_oid(&git.run()?)?
            }
        };
        Ok(Ok(MergeFromPathsOutcome {
            commit,
            rebased,
            merge_meta: None,
        }))
    }

    /// The merge commit `merged` (whose tree `snap` lists; `tip_snap`, the
    /// fetched tip's) without the values whose deletion record its tree
    /// also holds where the record is the newer change, and how many it
    /// left out; `None` when there are none (2.10).
    ///
    /// An attestation's record always is: its key is never written twice
    /// (its storage key is the digest of what was signed, its hint the
    /// issue time), so the record was written after the value. A
    /// manifest's or an object's (keyed by content: a later run may put it
    /// again) when the store's row was written no later than the record
    /// (see [`AttestStore::deleted_after_written`]). Any other key, and a
    /// key the tip itself holds both of (published so by an older client;
    /// the push's check would put the value back), keep the value, as
    /// git-meta's parse does.
    ///
    /// A merge on a base older than what this clone last had from the
    /// remote (its last push lost to a kill, say) takes what it had since
    /// for its own additions, and the tip's records of them for the tip's:
    /// the merged tree held both, the value won, and the push published
    /// again what another clone had deleted (or undid this clone's own
    /// deletion of a value the tip held).
    fn settle_value_and_record(
        &self,
        remote: &str,
        merged: &str,
        snap: &KeySnapshot,
        tip_snap: &KeySnapshot,
    ) -> Result<Option<(String, usize)>, GitError> {
        let mut drop: Vec<&Key> = Vec::new();
        let mut content: BTreeMap<&Key, &String> = BTreeMap::new();
        for (k, record) in &snap.tombstone_blobs {
            if !snap.values.contains(k)
                || (tip_snap.values.contains(k) && tip_snap.tombstones.contains(k))
            {
                continue;
            }
            if parse_key(&k.key).is_some() {
                drop.push(k);
            } else if k.target_type == TargetType::Project
                && (parse_manifest_key(&k.key).is_some() || parse_object_key(&k.key).is_some())
            {
                content.insert(k, record);
            }
        }
        drop.extend(self.deleted_after_written(remote, &content)?);
        if drop.is_empty() {
            return Ok(None);
        }
        let mut removed = Vec::with_capacity(drop.len());
        for k in &drop {
            let Ok(p) = git_meta_lib::tree_paths::tree_path(&k.to_target(), &k.key) else {
                continue;
            };
            removed.push(p);
        }
        let tree = self.tree_with(Some(&format!("{merged}^{{tree}}")), &[], &removed)?;
        let commit = if let Some(Some(info)) =
            crate::gix_read::commit_info(self.repo.root(), merged)
            && let Some(c) = crate::gix_read::write_commit(
                self.repo.root(),
                &tree,
                &info.parents.iter().map(String::as_str).collect::<Vec<_>>(),
                "materialize\n",
                now_ms() / 1000,
            ) {
            c
        } else {
            let parents = self
                .repo
                .git()
                .args(["rev-list", "--parents", "-n", "1", merged])
                .run_str()?;
            let mut git = self
                .repo
                .git()
                .args(["commit-tree", "--no-gpg-sign", &tree]);
            for p in parents.split_whitespace().skip(1) {
                git = git.args(["-p", p]);
            }
            for (k, v) in IDENTITY {
                git = git.env(k, v);
            }
            parse_oid(&git.args(["-m", "materialize"]).run()?)?
        };
        Ok(Some((commit, drop.len())))
    }

    /// Of `records` (a key of the local metadata and the blob of the
    /// fetched tip's deletion record of it), the keys whose row in the
    /// store was last written (put, or fetched) no later than the record's
    /// time: the record is the newer change. A record that cannot be
    /// fetched or read, or a key without a row, is left out (the local
    /// value is kept, as before 2.10).
    fn deleted_after_written<'k>(
        &self,
        remote: &str,
        records: &BTreeMap<&'k Key, &String>,
    ) -> Result<Vec<&'k Key>, GitError> {
        use rusqlite::OptionalExtension as _;
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let oids: BTreeSet<String> = records.values().map(|o| (*o).clone()).collect();
        let _ = self.ensure_blobs(remote, &oids)?;
        let read = self.read_blobs(&oids)?;
        let Some((path, db)) = self.db_ro()? else {
            return Ok(Vec::new());
        };
        let mut stmt = db
            .prepare(
                "SELECT last_timestamp FROM metadata
                 WHERE target_type = ?1 AND target_value = ?2 AND key = ?3 AND source_ref IS NULL",
            )
            .map_err(|e| sql_err(&path, e))?;
        let mut out = Vec::new();
        for (k, o) in records {
            let Some(deleted) = read
                .get(*o)
                .and_then(|b| serde_json::from_slice::<Tombstone>(b).ok())
            else {
                continue;
            };
            let written: Option<i64> = stmt
                .query_row(
                    rusqlite::params![k.target_type.as_str(), k.target_value, k.key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sql_err(&path, e))?;
            if written.is_some_and(|w| w <= deleted.timestamp) {
                out.push(*k);
            }
        }
        Ok(out)
    }

    /// The base of a merge of the local metadata commit `local` with a
    /// fetched tip `tip` it shares no history with, when `tip`'s history
    /// was rewritten since this clone last fetched (`vci push
    /// --rewrite-history`, which `vci prune` runs once the history is long:
    /// a root of `tip`'s history is such a commit). The rewrite published a
    /// tree that descends from every tip before it, so a value this clone
    /// had from such a tip that the new one lacks was deleted there, and the
    /// merge deletes it here too. The first of these that this clone has,
    /// with its tree here:
    ///
    /// * a rewrite commit of `tip`'s history made from a commit `local`
    ///   contains (its message names it, see [`REWRITE_SOURCE`]): the
    ///   rewrite published exactly what this clone had there (2.10: its
    ///   own `vci prune`'s rewrite, killed after the push landed and before
    ///   the local metadata commit moved to it);
    /// * then each of `last_fetched` (the tips this clone last had from the
    ///   remote, newest first: the tracking ref before this fetch moved it,
    ///   those noted before fetches that did not finish their merge, then
    ///   the marker, which names the tip of the last finished fetch or the
    ///   commit of the last push) that `local` contains, or that is a
    ///   rewrite made from a commit `local` contains.
    ///
    /// 2.10: without a base, git-meta's merge keeps every local value, and a
    /// clone that last fetched before a rewrite published again every value
    /// deleted there since whose deletion record had passed the window: a
    /// CI cache saved before the rewrite did it again each time it was
    /// restored (on vex a day-old cache held about 34,000 attestations,
    /// most superseded within the day, and the manifests and objects
    /// pruned since). A base older than what this clone last had is as
    /// bad: what it had since (its own pushes) are then its own additions.
    /// (Equal trees are not enough: a value added and deleted again, its
    /// record dropped, gives a tree an older commit had.) `None` (a clone
    /// that never fetched, a tip from another history, a base that cannot
    /// be read): the merge stays two-way.
    fn rewritten_base(
        &self,
        remote: &str,
        local: &str,
        tip: &str,
        last_fetched: &[String],
    ) -> Option<String> {
        // The commits without parents `tip` reaches that a rewrite made.
        let roots: Vec<String> = self
            .repo
            .git()
            .args(["log", "--max-parents=0", "--format=%H %s", tip])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_str()
            .ok()?
            .lines()
            .filter_map(|l| {
                let (c, subject) = l.split_once(' ')?;
                (subject.trim() == REWRITE_MESSAGE && is_oid(c)).then(|| c.to_owned())
            })
            .collect();
        if roots.is_empty() {
            return None;
        }
        let made_here = |c: &str| {
            self.rewrite_source(c)
                .is_some_and(|s| self.is_ancestor(&s, local).unwrap_or(false))
        };
        let usable = |c: &str| self.complete_tree(remote, c).is_ok();
        for c in &roots {
            if made_here(c) && usable(c) {
                return Some(c.clone());
            }
        }
        last_fetched
            .iter()
            .filter(|c| is_oid(c))
            .find(|c| (self.is_ancestor(c, local).unwrap_or(false) || made_here(c)) && usable(c))
            .cloned()
    }

    /// The commit the rewrite commit `commit` (one `vci push
    /// --rewrite-history` made) publishes the tree of, as its message
    /// names it (2.10) and when it has the same tree; `None` for any other
    /// commit, or one an earlier vci made.
    fn rewrite_source(&self, commit: &str) -> Option<String> {
        if let Some(Some(info)) = crate::gix_read::commit_info(self.repo.root(), commit) {
            let mut lines = info.message.lines();
            let subject = lines.next().unwrap_or("");
            if subject.trim() != REWRITE_MESSAGE {
                return None;
            }
            let source = lines.find_map(|l| {
                l.trim()
                    .strip_prefix(REWRITE_SOURCE)
                    .and_then(|r| r.strip_prefix(':'))
                    .map(|o| o.trim().to_owned())
                    .filter(|o| is_oid(o))
            })?;
            let source_tree = match crate::gix_read::commit_tree(self.repo.root(), &source) {
                Some(Some(t)) => t,
                Some(None) => return None,
                None => self
                    .repo
                    .git()
                    .args(["rev-parse", "--verify", "--quiet"])
                    .arg(format!("{source}^{{tree}}"))
                    .env("GIT_NO_LAZY_FETCH", "1")
                    .run_str()
                    .ok()?
                    .trim()
                    .to_owned(),
            };
            return (source_tree == info.tree).then_some(source);
        }
        let out = self
            .repo
            .git()
            .args(["log", "-1", "--format=%T%x00%s%x00%b", commit])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_str()
            .ok()?;
        let mut f = out.splitn(3, '\0');
        let (tree, subject, body) = (f.next()?, f.next()?, f.next()?);
        if subject.trim() != REWRITE_MESSAGE {
            return None;
        }
        let source = body.lines().find_map(|l| {
            l.trim()
                .strip_prefix(REWRITE_SOURCE)
                .and_then(|r| r.strip_prefix(':'))
                .map(|o| o.trim().to_owned())
                .filter(|o| is_oid(o))
        })?;
        let source_tree = self
            .repo
            .git()
            .args(["rev-parse", "--verify", "--quiet"])
            .arg(format!("{source}^{{tree}}"))
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_str()
            .ok()?;
        (source_tree.trim() == tree.trim()).then_some(source)
    }

    /// [`AttestStore::merge_from_paths`] when `local` and `tip` changed
    /// disjoint sets of paths since `base`: the merge commit (parents
    /// `local`, `tip`) of `git merge-tree`'s tree, or `None` when a path
    /// changed on both sides or git could not merge (git-meta's merge
    /// then decides).
    fn merge_disjoint(
        &self,
        base: &str,
        local: &str,
        tip: &str,
        linear_parent_tip: bool,
    ) -> Result<Option<(String, Option<DisjointMergeMeta>)>, GitError> {
        let parents: &[&str] = if linear_parent_tip {
            &[tip]
        } else {
            &[local, tip]
        };
        if let Some(res) = crate::gix_read::merge_disjoint_and_commit(
            self.repo.root(),
            base,
            local,
            tip,
            parents,
            "materialize\n",
            now_ms() / 1000,
        ) {
            match res {
                crate::gix_read::DisjointMergeResult::Conflict { differing } => {
                    if vci_core::metrics::on() {
                        vci_core::timing_line!(
                            "materialize: {differing} path(s) changed differently on both sides; git-meta merges"
                        );
                    }
                    return Ok(None);
                }
                crate::gix_read::DisjointMergeResult::Merged {
                    commit_oid,
                    tree_oid,
                    tree_eq_local,
                    tree_listing,
                    both_count,
                    differing_records,
                } => {
                    if both_count > 0 && vci_core::metrics::on() {
                        vci_core::timing_line!(
                            "materialize: {both_count} path(s) both sides changed take ours ({differing_records} deletion record(s) they wrote differently)"
                        );
                    }
                    LAST_MERGE.with(|m| m.set(Some("git")));
                    return Ok(Some((
                        commit_oid,
                        Some(DisjointMergeMeta {
                            tree_oid,
                            tree_eq_local,
                            tree_listing,
                        }),
                    )));
                }
            }
        }
        // path -> the blob id it had before the change and has after it
        // (all zeros: absent).
        let changed = |to: &str| -> Result<Option<BTreeMap<Vec<u8>, PathChange>>, GitError> {
            let stdout = match crate::gix_read::diff_commits_raw(self.repo.root(), Some(base), to) {
                Some(raw) => raw,
                None => {
                    let (_, out) = self
                        .repo
                        .git()
                        .args([
                            "diff-tree",
                            "-r",
                            "-z",
                            "--no-renames",
                            "--no-commit-id",
                            base,
                            to,
                        ])
                        .env("GIT_NO_LAZY_FETCH", "1")
                        .output_described()?;
                    if !out.status.success() {
                        return Ok(None);
                    }
                    out.stdout
                }
            };
            // `:<mode> <mode> <old> <new> <status>\0<path>\0` per entry.
            let mut m = BTreeMap::new();
            let mut it = stdout.split(|b| *b == 0).filter(|p| !p.is_empty());
            while let Some(meta) = it.next() {
                let Some(path) = it.next() else {
                    return Ok(None);
                };
                let meta = String::from_utf8_lossy(meta);
                let mut f = meta.split_whitespace();
                let (Some(old_mode), Some(old), Some(new)) = (f.next(), f.nth(1), f.next()) else {
                    return Ok(None);
                };
                m.insert(
                    path.to_vec(),
                    (
                        old_mode.trim_start_matches(':').to_owned(),
                        old.to_owned(),
                        new.to_owned(),
                    ),
                );
            }
            Ok(Some(m))
        };
        let (Some(ours), Some(theirs)) = (changed(local)?, changed(tip)?) else {
            return Ok(None);
        };
        // The paths both sides changed. One they left different takes ours
        // when it is a deletion record (both of a run's jobs delete the same
        // superseded attestations, each stamping the record with its own
        // time; 2.7.28: 2,054 such paths sent every push of a vex run to
        // git-meta's merge of three listed trees, 6 s), as git-meta's merge
        // does; any other takes git-meta's merge.
        let both: Vec<(&Vec<u8>, &PathChange)> = ours
            .iter()
            .filter(|(p, _)| theirs.contains_key(*p))
            .collect();
        let is_record =
            |p: &[u8]| p.ends_with(b"/__deleted") && p.windows(14).any(|w| w == b"/__tombstones/");
        let differing = both
            .iter()
            .filter(|(p, o)| theirs.get(*p).is_some_and(|t| t.2 != o.2))
            .count();
        if both
            .iter()
            .any(|(p, o)| theirs.get(*p).is_some_and(|t| t.2 != o.2) && !is_record(p))
        {
            if vci_core::metrics::on() {
                vci_core::timing_line!(
                    "materialize: {differing} path(s) changed differently on both sides; git-meta merges"
                );
            }
            return Ok(None);
        }
        // Every path both sides changed is put back to the base's state in
        // the tip's tree before git merges, so that each path changed on one
        // side only: ours. git then merges trees alone, without reading a
        // blob, which a blobless clone may not have (2.7.34 wrote ours into
        // the tip for the records that differed, and left a path both sides
        // changed the same way to git: git 2.43, Ubuntu 24.04's and vex's
        // runners', reads the base's blob for a path both sides deleted when
        // both sides also added a path, whatever `-X no-renames` says, and
        // every such merge on vex failed on a missing blob, 8 to 55 s, then
        // took git-meta's merge, 10 to 67 s). The edited tree is given a
        // commit (git 2.43 merges commits only), never pushed. `no-renames`
        // besides: a metadata tree has no renames, and looking for them
        // reads blobs too.
        let theirs_commit = if both.is_empty() {
            tip.to_owned()
        } else {
            // Through git's index, not a gix tree editor: the base's blob at
            // a path both sides deleted (a superseded attestation's value)
            // was never fetched by this clone, and the editor refuses to
            // name an object it cannot find; `update-index --index-info`
            // and `write-tree --missing-ok` take any id.
            let dir = tempfile::tempdir()?;
            let index = dir.path().join("index");
            self.repo
                .git()
                .args(["read-tree", &format!("{tip}^{{tree}}")])
                .env("GIT_INDEX_FILE", &index)
                .env("GIT_NO_LAZY_FETCH", "1")
                .run()?;
            let mut info: Vec<u8> = Vec::new();
            for (p, (old_mode, old, _)) in &both {
                if old.chars().all(|c| c == '0') {
                    info.extend_from_slice(b"0 0000000000000000000000000000000000000000\t");
                } else {
                    info.extend_from_slice(old_mode.as_bytes());
                    info.push(b' ');
                    info.extend_from_slice(old.as_bytes());
                    info.push(b'\t');
                }
                info.extend_from_slice(p);
                info.push(0);
            }
            self.repo
                .git()
                .args(["update-index", "-z", "--index-info"])
                .env("GIT_INDEX_FILE", &index)
                .run_with_stdin(&info)?;
            if vci_core::metrics::on() {
                vci_core::timing_line!(
                    "materialize: {} path(s) both sides changed take ours ({differing} deletion record(s) they wrote differently)",
                    both.len()
                );
            }
            let edited = parse_oid(
                &self
                    .repo
                    .git()
                    .args(["write-tree", "--missing-ok"])
                    .env("GIT_INDEX_FILE", &index)
                    .run()?,
            )?;
            let mut git = self.repo.git().args([
                "commit-tree",
                "--no-gpg-sign",
                &edited,
                "-p",
                tip,
                "-m",
                "the tip as the base at the paths both sides changed",
            ]);
            for (k, v) in IDENTITY {
                git = git.env(k, v);
            }
            parse_oid(&git.run()?)?
        };
        let (_, out) = self
            .repo
            .git()
            .args([
                "merge-tree",
                "--write-tree",
                "--no-messages",
                "-X",
                "no-renames",
                "--merge-base",
                base,
                local,
                &theirs_commit,
            ])
            .env("GIT_NO_LAZY_FETCH", "1")
            .output_described()?;
        if !out.status.success() {
            if vci_core::metrics::on() {
                vci_core::timing_line!(
                    "materialize: git merge-tree did not merge ({}); git-meta merges",
                    String::from_utf8_lossy(&out.stderr)
                        .lines()
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
            }
            return Ok(None);
        }
        let Some(tree) = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .map(str::trim)
            .filter(|t| is_oid(t))
            .map(str::to_owned)
        else {
            return Ok(None);
        };
        LAST_MERGE.with(|m| m.set(Some("git")));
        let mut git = self
            .repo
            .git()
            .args(["commit-tree", "--no-gpg-sign", &tree]);
        for p in parents {
            git = git.args(["-p", p]);
        }
        git = git.args(["-m", "materialize"]);
        for (k, v) in IDENTITY {
            git = git.env(k, v);
        }
        Ok(Some((parse_oid(&git.run()?)?, None)))
    }

    /// Put back the stored input manifests this merge left deleted although
    /// an attestation in the store references them, from the tree that
    /// still has them (the fetched tip, whose manifest blobs are
    /// `tip_blobs`, or `local_before`, the local metadata commit before the
    /// merge). Two clones cross that way: one
    /// deletes a manifest no attestation it knows of references (`vci
    /// prune`, supersession), while the other publishes, or holds, an
    /// attestation referencing it; git-meta's merge then keeps the deletion
    /// (one side deleted, the other left the value alone), and the
    /// attestation would run its unit until re-attested. Only manifests
    /// deleted in the store that the store held before the merge or the tip
    /// holds are candidates, so a merge that deletes no manifest reads no
    /// attestation; the bytes put back must decode to a manifest with the
    /// root they are stored under. Returns how many were put back.
    fn restore_referenced_manifests(
        &self,
        session: &mut Option<Session>,
        remote: &str,
        before: &BTreeSet<String>,
        local_before: Option<&str>,
        tip_blobs: &BTreeMap<String, String>,
    ) -> Result<usize, GitError> {
        let timed = vci_core::metrics::on();
        let mut t = std::time::Instant::now();
        let mut part = |what: &str| {
            if timed {
                vci_core::metrics::record_secs(
                    &format!("put back: {what}"),
                    t.elapsed().as_secs_f64(),
                );
            }
            t = std::time::Instant::now();
        };
        if before.is_empty() && tip_blobs.is_empty() {
            return Ok(0);
        }
        // Range-scan only deleted project manifest tombstones that have no live
        // row in `metadata`, avoiding `Session::open()` and full tombstone scans.
        let mut candidates = BTreeSet::new();
        if let Some((db_path, ro)) = self.db_ro()? {
            let prefix = format!("{MANIFEST_PREFIX}:");
            let upper = format!("{MANIFEST_PREFIX};");
            let mut stmt = ro
                .prepare_cached(
                    "SELECT t.key FROM tombstones t \
                     WHERE t.tombstone_type = 'metadata' AND t.target_type = 'project' \
                       AND t.target_value = '' AND t.key >= ?1 AND t.key < ?2 \
                       AND NOT EXISTS (SELECT 1 FROM metadata m WHERE m.target_type = 'project' \
                         AND m.target_value = '' AND m.key = t.key)",
                )
                .map_err(|e| sql_err(&db_path, e))?;
            let rows = stmt
                .query_map(rusqlite::params![prefix, upper], |r| r.get::<_, String>(0))
                .map_err(|e| sql_err(&db_path, e))?;
            for row in rows {
                let key = row.map_err(|e| sql_err(&db_path, e))?;
                if let Some(r) = parse_manifest_key(&key)
                    && (before.contains(r) || tip_blobs.contains_key(r))
                {
                    candidates.insert(r.to_owned());
                }
            }
        }
        if candidates.is_empty() {
            return Ok(0);
        }
        // Which attestations reference them needs every attestation read:
        // fetch the ones not fetched yet (rare: a merge just deleted a
        // manifest). One that still cannot be read might reference any of
        // them, so then every candidate is put back (an unreferenced
        // manifest only takes space until `vci prune`).
        // What an attestation's blob names is cached (2.7.19); only the
        // attestations not seen before are fetched and read (all of them
        // cost vex's plans 5.7 s whenever master pruned a manifest).
        part(&format!("find the deleted ones ({})", candidates.len()));
        let referenced = self.referenced_manifests(remote, &candidates)?;
        part(&format!(
            "read what attestations reference ({})",
            referenced.len()
        ));
        let mut back = 0;
        let project = Target::project();
        let mut put_back: Vec<String> = Vec::new();
        // Each manifest's blob in the tip and in the local commit before the
        // merge, read in one batch with one store reader (2.7.20: a process
        // and a store open per manifest took vex's CI jobs about 44 s when
        // master's prune deleted manifests attestations still reference).
        let wanted: Vec<&String> = candidates.intersection(&referenced).collect();
        if wanted.is_empty() {
            return Ok(0);
        }
        let mut local_blobs: BTreeMap<String, String> = BTreeMap::new();
        if let Some(local) = local_before {
            let prefix = guarded("building a git-meta tree path", || {
                git_meta_lib::tree_paths::tree_path(&Target::project(), &manifest_key(wanted[0]))
            })?;
            // project/<key path>/__value: list the manifests' directory.
            let dir = prefix
                .trim_end_matches(&format!("/{VALUE_BLOB}"))
                .rsplit_once('/')
                .map(|(d, _)| d.to_owned())
                .unwrap_or_default();
            let listing = self
                .repo
                .git()
                .args(["ls-tree", "-r", "-z", local, "--"])
                .arg(&dir)
                .run()?;
            for (_, kind, oid, path) in split_ls_tree(&listing) {
                if kind != b"blob" {
                    continue;
                }
                let path = String::from_utf8_lossy(path);
                if let Some(rest) = path.strip_prefix(&format!("{dir}/"))
                    && let Some(root) = rest.strip_suffix(&format!("/{VALUE_BLOB}"))
                {
                    local_blobs.insert(root.to_owned(), String::from_utf8_lossy(oid).into_owned());
                }
            }
        }
        let oids: BTreeSet<String> = wanted
            .iter()
            .flat_map(|r| [tip_blobs.get(*r), local_blobs.get(*r)])
            .flatten()
            .cloned()
            .collect();
        let bytes = self.read_blobs(&oids)?;
        let reader = self.reader()?;
        let s = self.ensure_session(session)?;
        let handle = s.target(&project);
        for root in wanted {
            let key = manifest_key(root);
            for oid in [tip_blobs.get(root), local_blobs.get(root)]
                .into_iter()
                .flatten()
            {
                let Some(b) = bytes.get(oid) else {
                    continue;
                };
                if !decode_manifest(&reader, b).is_ok_and(|m| m.root() == *root) {
                    continue;
                }
                let Ok(text) = String::from_utf8(b.clone()) else {
                    continue;
                };
                guarded("putting back an input manifest", || {
                    handle.set(&key, text.as_str())
                })?;
                put_back.push(key.clone());
                back += 1;
                break;
            }
        }
        drop(reader);
        self.stamp_written(put_back.iter().map(|k| (&project, k.as_str())))?;
        part(&format!("put back {back}"));
        Ok(back)
    }

    /// [`AttestStore::restore_referenced_manifests`] for format-3 objects
    /// (`docs/CONTRACTS.md`'s put-back rule applied to objects, by id): put
    /// back the objects this merge left deleted although an attestation in
    /// the store names them (its statement's hdr and tables, its
    /// descriptor's shape), from the tip's blobs (`tip_blobs`, by key) or
    /// the local commit before the merge. Only objects whose key the store
    /// held before (`before`) or the tip holds are candidates, and the
    /// bytes put back must be the base64 of bytes whose BLAKE3 is the id
    /// they are stored under. A state object is in no signed field, so it
    /// is never put back: `prune_state_objects` deleted it on purpose, or it
    /// was an orphan. Returns how many were put back.
    fn restore_referenced_objects(
        &self,
        session: &mut Option<Session>,
        remote: &str,
        before: &BTreeSet<String>,
        local_before: Option<&str>,
        tip_blobs: &BTreeMap<String, String>,
    ) -> Result<usize, GitError> {
        if before.is_empty() && tip_blobs.is_empty() {
            return Ok(0);
        }
        let mut candidates: BTreeMap<String, (ObjectKind, String)> = BTreeMap::new();
        if let Some((db_path, ro)) = self.db_ro()? {
            let prefix = format!("{OBJECT_PREFIX}:");
            let upper = format!("{OBJECT_PREFIX};");
            let mut stmt = ro
                .prepare_cached(
                    "SELECT t.key FROM tombstones t \
                     WHERE t.tombstone_type = 'metadata' AND t.target_type = 'project' \
                       AND t.target_value = '' AND t.key >= ?1 AND t.key < ?2 \
                       AND NOT EXISTS (SELECT 1 FROM metadata m WHERE m.target_type = 'project' \
                         AND m.target_value = '' AND m.key = t.key)",
                )
                .map_err(|e| sql_err(&db_path, e))?;
            let rows = stmt
                .query_map(rusqlite::params![prefix, upper], |r| r.get::<_, String>(0))
                .map_err(|e| sql_err(&db_path, e))?;
            for row in rows {
                let key = row.map_err(|e| sql_err(&db_path, e))?;
                if (before.contains(&key) || tip_blobs.contains_key(&key))
                    && let Some((kind, id)) = parse_object_key(&key)
                    && kind != ObjectKind::State
                {
                    let id = id.to_owned();
                    candidates.insert(key, (kind, id));
                }
            }
        }
        if candidates.is_empty() {
            return Ok(0);
        }
        let keys = self.reader()?.gc_keys()?;
        // 2.11: a record whose run wrote no run-object links (a vci before
        // 2.11, such as a laptop or a pinned workflow still on 2.10) and
        // whose value is not here may name any of them. While there is one,
        // every removal of this clone's that the remote's tip does not
        // have yet (its tip still holds the object) is put back: such a
        // record here at the collection kept it from removing any hdr,
        // tables or shape object, and one another clone published since
        // this one fetched may name an object this push removed. (An
        // object the remote has already removed is put back only if a
        // record read here or a live link names it, as below: a `vci
        // prune` elsewhere is not undone.)
        let legacy_unread =
            !crate::gc::unread_legacy(&keys.records, &keys.run_object_links).is_empty();
        let own_removal = |k: &String| legacy_unread && tip_blobs.contains_key(k);
        // Which attestations name them needs every attestation this clone
        // holds read (one it never fetched is not one its plans relied on,
        // as for manifests); one that cannot be read might name any of
        // them, so then every candidate is put back.
        let mut referenced = self.referenced_objects(true)?;
        // 2.11: and every object a run-object link of a run with a record
        // here names (keys only): a record another clone pushed since this
        // one fetched, whose value is not here, names its objects through
        // its run's links, so an object this clone's push removed and that
        // record names is put back.
        if let Some(r) = referenced.as_mut() {
            r.extend(crate::gc::live_named(
                &keys,
                now_ms() / 1000,
                crate::gc::run_grace_secs(),
            ));
        }
        drop(keys);
        let wanted: Vec<&String> = candidates
            .iter()
            .filter(|(k, (_, id))| {
                own_removal(k) || referenced.as_ref().is_none_or(|r| r.contains(id))
            })
            .map(|(k, _)| k)
            .collect();
        if wanted.is_empty() {
            return Ok(0);
        }
        // The objects' directory of the local commit before the merge,
        // `project/vci/object`, listed once (as the manifests' is).
        let mut local_blobs: BTreeMap<String, String> = BTreeMap::new();
        if let Some(local) = local_before {
            let prefix = guarded("building a git-meta tree path", || {
                git_meta_lib::tree_paths::tree_path(&Target::project(), wanted[0])
            })?;
            // project/vci/object/<kind>/<id>/__value: drop the last three parts.
            let dir = prefix
                .trim_end_matches(&format!("/{VALUE_BLOB}"))
                .rsplitn(3, '/')
                .last()
                .map(str::to_owned)
                .unwrap_or_default();
            let listing = self
                .repo
                .git()
                .args(["ls-tree", "-r", "-z", local, "--"])
                .arg(&dir)
                .run()?;
            for (_, kind, oid, path) in split_ls_tree(&listing) {
                if kind != b"blob" {
                    continue;
                }
                let path = String::from_utf8_lossy(path);
                if let Some(rest) = path.strip_prefix(&format!("{dir}/"))
                    && let Some(rest) = rest.strip_suffix(&format!("/{VALUE_BLOB}"))
                    && let Some((kind, id)) = rest.split_once('/')
                {
                    local_blobs.insert(
                        format!("{OBJECT_PREFIX}:{kind}:{id}"),
                        String::from_utf8_lossy(oid).into_owned(),
                    );
                }
            }
        }
        let oids: BTreeSet<String> = wanted
            .iter()
            .flat_map(|k| [tip_blobs.get(*k), local_blobs.get(*k)])
            .flatten()
            .cloned()
            .collect();
        // A lazy (blobless) clone, as every CI job's is, never fetched the
        // value of an object only another clone's record names: it is
        // fetched from the remote's tip here (only the ones not here), or
        // the object could not be put back and the push would publish its
        // removal.
        let from_tip: BTreeSet<String> = wanted
            .iter()
            .filter(|k| local_blobs.get(**k).is_none_or(|o| !oids.contains(o)))
            .filter_map(|k| tip_blobs.get(*k))
            .cloned()
            .collect();
        let (present, _, fetch_error) = self.ensure_blobs(remote, &from_tip)?;
        let bytes = self.read_blobs(&oids)?;
        let project = Target::project();
        let s = self.ensure_session(session)?;
        let handle = s.target(&project);
        let mut put_back: Vec<String> = Vec::new();
        for key in wanted {
            let (_, id) = &candidates[key];
            for oid in [tip_blobs.get(key), local_blobs.get(key)]
                .into_iter()
                .flatten()
            {
                let Some(b) = bytes.get(oid) else {
                    continue;
                };
                let Ok(text) = std::str::from_utf8(b) else {
                    continue;
                };
                let is_id = vci_store::object_from_base64(text)
                    .is_ok_and(|o| vci_core::objects::hex32(&vci_core::object_id(&o)) == *id);
                if !is_id {
                    continue;
                }
                guarded("putting back an object", || handle.set(key, text))?;
                put_back.push(key.clone());
                break;
            }
        }
        // An object a record names whose value is on the remote's tip but
        // could not be fetched: publishing this merge would remove it, so
        // nothing is (the push fails as a whole; the removal stays local
        // and the next push puts it back or publishes it).
        let put: BTreeSet<&String> = put_back.iter().collect();
        let unread = candidates
            .keys()
            .filter(|k| !put.contains(k))
            .filter(|k| {
                own_removal(k)
                    || referenced
                        .as_ref()
                        .is_none_or(|r| r.contains(&candidates[*k].1))
            })
            .filter(|k| {
                tip_blobs
                    .get(*k)
                    .is_some_and(|o| !present.contains(o) && !bytes.contains_key(o))
            })
            .count();
        if unread > 0 {
            return Err(GitError::Meta(format!(
                "cannot put back {unread} object(s) that attestations name, which this store removed and {remote}'s refs/meta/main holds: fetching their values failed ({}); nothing was pushed",
                fetch_error.as_deref().unwrap_or("not in the fetched pack")
            )));
        }
        self.stamp_written(put_back.iter().map(|k| (&project, k.as_str())))?;
        Ok(put_back.len())
    }

    /// The input manifests among `candidates` that a stored attestation
    /// references: every candidate when an attestation cannot be read (it
    /// might reference any of them).
    fn referenced_manifests(
        &self,
        remote: &str,
        candidates: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, GitError> {
        type K = (String, String, String);
        let triple = |r: &Row| -> K {
            (
                r.target.target_type().as_str().to_owned(),
                r.target.value().unwrap_or("").to_owned(),
                r.key.clone(),
            )
        };
        let prefix = format!("{KEY_PREFIX}:");
        let upper = format!("{KEY_PREFIX};");
        let sql = "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised \
                   FROM metadata WHERE key >= ?1 AND key < ?2";
        // What each attestation names, from the cache in one indexed join
        // (2.7.23: two scans of the store, 0.7-1.4 s a fetch on vex's
        // runners); only the ones not cached are read below.
        let mut referenced = BTreeSet::new();
        let mut unread: BTreeSet<K> = BTreeSet::new();
        let mut blob_of: BTreeMap<K, String> = BTreeMap::new();
        if let Some((path, db)) = self.db_ro()? {
            let cached = self.blob_ref_map("manifest");
            let mut stmt = db
                .prepare_cached(
                    "SELECT target_type, target_value, key, value, is_git_ref, is_promised \
                     FROM metadata WHERE key >= ?1 AND key < ?2 AND value_type = 'string'",
                )
                .map_err(|e| sql_err(&path, e))?;
            let rows = stmt
                .query_map(rusqlite::params![prefix, upper], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, bool>(5)?,
                    ))
                })
                .map_err(|e| sql_err(&path, e))?;
            for row in rows {
                let (t, v, k, value, is_ref, promised) = row.map_err(|e| sql_err(&path, e))?;
                if parse_key(&k).is_none() {
                    continue;
                }
                let named = if is_ref {
                    cached.get(value.trim())
                } else {
                    None
                };
                match named {
                    Some(r) if r.is_empty() => {}
                    Some(r) => {
                        referenced.insert(r.clone());
                    }
                    None if promised => {}
                    None => {
                        let key = (t, v, k);
                        if is_ref && is_oid(value.trim()) {
                            blob_of.insert(key.clone(), value.trim().to_owned());
                        }
                        unread.insert(key);
                    }
                }
            }
        }
        if unread.is_empty() {
            return Ok(referenced);
        }
        // Only the attestations this clone holds are read: one it never
        // fetched (a promised row, or a blob not here) is not one its plans
        // relied on, and a manifest it references that is not put back only
        // makes its unit run (2.7.20: fetching them cost a CI plan 2 s or
        // more whenever master deleted a manifest).
        let _ = (remote, candidates);
        let reader = self.reader()?;
        let mut learnt = BTreeMap::new();
        for row in reader.rows(sql, &[&prefix, &upper])? {
            let k = triple(&row);
            if !unread.contains(&k) || row.is_promised {
                continue;
            }
            let Some(e) = reader.decode_reading(row, |_| true) else {
                continue;
            };
            if e.error.is_some() {
                continue;
            }
            let r = envelope_manifest_ref(&e.bytes);
            if let Some(o) = blob_of.get(&k) {
                learnt.insert(o.clone(), r.clone().unwrap_or_default());
            }
            if let Some(r) = r {
                referenced.insert(r);
            }
        }
        drop(reader);
        self.put_blob_refs("manifest", &learnt);
        Ok(referenced)
    }

    /// After git-meta merged `tip` into the local metadata commit: when the
    /// merge commit holds exactly the tip's tree (nothing local that the tip
    /// lacks, such as after the remote's history was rewritten), point the
    /// local ref at the tip itself. The next fetch is then a fast-forward
    /// (merged incrementally) instead of another merge, and a push has
    /// nothing to send rather than the old history merged back in.
    fn adopt_equal_tip(&self, local_ref: &str, tip: &str) -> Result<bool, GitError> {
        let Some(local) = self.read_ref(local_ref)? else {
            return Ok(false);
        };
        if local == tip {
            return Ok(false);
        }
        if self.commit_tree_oid(&local)? != self.commit_tree_oid(tip)? {
            return Ok(false);
        }
        self.cas_ref(
            local_ref,
            Some(tip),
            &local,
            "vci: the merge holds exactly the fetched tip",
        )?;
        Ok(true)
    }

    /// The records of `git diff-tree -r -z` raw output: `[status, old mode,
    /// new mode, new object id]` and the path. `None` when the output does
    /// not have that shape.
    fn tree_changes(raw: &[u8]) -> Option<Vec<([&str; 4], &[u8])>> {
        let mut out = Vec::new();
        let mut fields = raw.split(|b| *b == 0);
        while let Some(head) = fields.next() {
            if head.is_empty() {
                // The output ends with a NUL.
                continue;
            }
            let head = std::str::from_utf8(head.strip_prefix(b":")?).ok()?;
            let path = fields.next().filter(|p| !p.is_empty())?;
            let mut parts = head.split(' ');
            let (Some(old_mode), Some(new_mode), Some(_old_oid), Some(new_oid), Some(status), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return None;
            };
            out.push(([status, old_mode, new_mode, new_oid], path));
        }
        Some(out)
    }

    /// Like [`Self::tree_changes`], also returning `old object id` as
    /// `[status, old mode, new mode, old object id, new object id]`.
    fn tree_changes_with_old(raw: &[u8]) -> Option<Vec<([&str; 5], &[u8])>> {
        let mut out = Vec::new();
        let mut fields = raw.split(|b| *b == 0);
        while let Some(head) = fields.next() {
            if head.is_empty() {
                continue;
            }
            let head = std::str::from_utf8(head.strip_prefix(b":")?).ok()?;
            let path = fields.next().filter(|p| !p.is_empty())?;
            let mut parts = head.split(' ');
            let (Some(old_mode), Some(new_mode), Some(old_oid), Some(new_oid), Some(status), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return None;
            };
            out.push(([status, old_mode, new_mode, old_oid, new_oid], path));
        }
        Some(out)
    }

    /// How the store takes one changed tree entry, read the way git-meta's
    /// tree parse reads it: `Ok(Some((key, is a deletion record)))` for a
    /// string value or a whole-key deletion record added or modified (a
    /// value also deleted: status `D`), `Ok(None)` for what the merge
    /// ignores (a path naming no target, which git-meta's parse skips too,
    /// or a deletion record removed: the store keeps its own), and `Err`
    /// naming the entry for anything else.
    fn classify_change(
        status: &str,
        old_mode: &str,
        new_mode: &str,
        path: &[u8],
    ) -> Result<Option<(Key, bool)>, String> {
        let mut base_cache = HashMap::new();
        Self::classify_change_cached(status, old_mode, new_mode, path, &mut base_cache)
    }

    fn classify_change_cached(
        status: &str,
        old_mode: &str,
        new_mode: &str,
        path: &[u8],
        base_cache: &mut HashMap<(TargetType, String), String>,
    ) -> Result<Option<(Key, bool)>, String> {
        let Ok(p) = std::str::from_utf8(path) else {
            return Err(format!(
                "{} (name is not UTF-8)",
                String::from_utf8_lossy(path)
            ));
        };
        let parts: Vec<&str> = p.split('/').collect();
        let Ok((ty, value, key_parts)) = parse_path_parts(&parts) else {
            return Ok(None);
        };
        if !valid_target(&ty, &value) {
            return Err(format!("{p} (target git-meta cannot serialize)"));
        }
        let (key, tombstone) = match classify_key_parts(key_parts) {
            PathKey::Value(k) => (k, false),
            PathKey::Tombstone(k) => (k, true),
            PathKey::Other => {
                return Err(format!("{p} (not a string value or a deletion record)"));
            }
        };
        let key = Key {
            target_type: ty,
            target_value: value,
            key,
        };
        let cache_key = (key.target_type.clone(), key.target_value.clone());
        let base = if let Some(b) = base_cache.get(&cache_key) {
            b.as_str()
        } else {
            let target = key.to_target();
            let computed = git_meta_lib::tree_paths::tree_base_path(&target);
            base_cache.entry(cache_key).or_insert(computed).as_str()
        };
        let is_canon = if tombstone {
            p.strip_prefix(base)
                .and_then(|r| r.strip_prefix('/'))
                .and_then(|r| r.strip_prefix("__tombstones"))
                .and_then(|r| r.strip_prefix('/'))
                .and_then(|r| r.strip_suffix("__deleted"))
                .and_then(|r| r.strip_suffix('/'))
                .is_some_and(|seg| {
                    matches_key_segments(seg, &key.key)
                        && git_meta_lib::types::validate_key(&key.key).is_ok()
                })
        } else {
            p.strip_prefix(base)
                .and_then(|r| r.strip_prefix('/'))
                .and_then(|r| r.strip_suffix("__value"))
                .and_then(|r| r.strip_suffix('/'))
                .is_some_and(|seg| {
                    matches_key_segments(seg, &key.key)
                        && git_meta_lib::types::validate_key(&key.key).is_ok()
                })
        };
        if !is_canon {
            let target = key.to_target();
            let canonical = guarded("building a git-meta tree path", || {
                if tombstone {
                    git_meta_lib::tree_paths::tombstone_path(&target, &key.key)
                } else {
                    git_meta_lib::tree_paths::tree_path(&target, &key.key)
                }
            });
            if canonical.ok().as_deref() != Some(p) {
                return Err(format!("{p} (not the path git-meta writes for its key)"));
            }
        }
        match (status, old_mode, new_mode) {
            ("A", "000000", "100644") | ("M", "100644", "100644") => Ok(Some((key, tombstone))),
            ("D", "100644", "000000") => Ok(Some((key, tombstone))),
            _ => Err(format!("{p} ({status} {old_mode} -> {new_mode})")),
        }
    }

    /// Fetch and merge, then push the local metadata commit as one
    /// fast-forward commit on the remote tip (git-meta's push), retrying from
    /// the fetch when the remote moved in the meantime.
    pub fn push(&self, remote: Option<&str>) -> Result<PushOutcome, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "push");
        self.push_with_hook(remote, |_| {})
    }

    /// [`AttestStore::push`], publishing the local metadata as a single
    /// commit without parents (with a lease on the tip fetched): the
    /// remote's history then holds only the values the tree still has, so a
    /// fetch downloads the current attestations rather than every version
    /// ever published (`vci prune` only writes tombstones; the pruned values
    /// stay in the history until this). Other clones' next fetch merges onto
    /// the new history.
    pub fn push_rewriting_history(&self, remote: Option<&str>) -> Result<PushOutcome, GitError> {
        self.push_impl(remote, |_| {}, Rewrite::Always)
    }

    /// `push_rewriting_history`, calling `before_push(attempt)` right
    /// before each `git push` (tests: a concurrent writer in that window).
    #[doc(hidden)]
    pub fn push_rewriting_history_with_hook(
        &self,
        remote: Option<&str>,
        before_push: impl FnMut(u32),
    ) -> Result<PushOutcome, GitError> {
        self.push_impl(remote, before_push, Rewrite::Always)
    }

    /// [`AttestStore::push_rewriting_history`] when the remote's history,
    /// as each attempt's fetch finds it, holds more than `max_commits`
    /// commits, else [`AttestStore::push`] (2.10: `vci prune` past `[store]
    /// history_max_commits`). Counted after the fetch, not before: a clone
    /// that last fetched before another one rewrote the history (vex's two
    /// hourly attest jobs prune at the same time) pushes on top of that
    /// rewrite instead of rewriting it again, which dropped the first
    /// rewrite and what was pushed on it from the history; and of two
    /// rewrites racing, the one whose lease fails merges the other and
    /// pushes on top of it. [`PushOutcome::rewritten`] says which it did.
    pub fn push_rewriting_history_longer_than(
        &self,
        remote: Option<&str>,
        max_commits: u32,
    ) -> Result<PushOutcome, GitError> {
        self.push_impl(remote, |_| {}, Rewrite::LongerThan(u64::from(max_commits)))
    }

    /// `push_rewriting_history_longer_than`, calling `before_push(attempt)`
    /// right before each `git push` (tests: a concurrent writer in that
    /// window).
    #[doc(hidden)]
    pub fn push_rewriting_history_longer_than_with_hook(
        &self,
        remote: Option<&str>,
        max_commits: u32,
        before_push: impl FnMut(u32),
    ) -> Result<PushOutcome, GitError> {
        self.push_impl(
            remote,
            before_push,
            Rewrite::LongerThan(u64::from(max_commits)),
        )
    }

    /// `push`, calling `before_push(attempt)` right before each `git push`.
    /// Exists so tests can simulate a concurrent writer landing in that
    /// window.
    #[doc(hidden)]
    pub fn push_with_hook(
        &self,
        remote: Option<&str>,
        before_push: impl FnMut(u32),
    ) -> Result<PushOutcome, GitError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "push_with_hook");
        self.push_impl(remote, before_push, Rewrite::Never)
    }

    fn push_impl(
        &self,
        remote: Option<&str>,
        mut before_push: impl FnMut(u32),
        rewrite: Rewrite,
    ) -> Result<PushOutcome, GitError> {
        let _lock = self.exchange_lock()?;
        let _gix_scope = crate::gix_read::repo_scope(self.repo.root());
        let name = self.ensure_remote(remote)?;
        if self.remotes()?.iter().any(|r| r.0 == name && r.3) {
            // git-meta materializes a side remote's values without
            // re-serializing them, so the local metadata commit never contains
            // its tip: publishing goes to the primary metadata remote only.
            return Err(GitError::NoMetaRemote(format!(
                "{name} is a side git-meta remote (remote.{name}.metaside = true); vci pushes to the primary git-meta remote only"
            )));
        }
        let _ro_scope = self.ro_scope();
        let ns = self.namespace()?;
        let local_ref = format!("refs/{ns}/local/main");
        let remote_ref = format!("refs/{ns}/main");
        let tracking = self.tracking_ref(&name, &ns)?;
        let mut last = String::new();
        // Notes of a round that started over (see below).
        let mut carried: Vec<String> = Vec::new();
        // Whether a failed push already fetched every deletion record of
        // the pushed tree this clone lacks (see below).
        let mut fetched_tombstones = false;
        let done = |status, report: Report, rewritten: bool| {
            self.truncate_wal_if_nonempty();
            PushOutcome {
                remote: name.clone(),
                status,
                warnings: report.warnings,
                notes: report.notes,
                rewritten,
            }
        };
        let mut attempt: u32 = 0;
        // Rounds that merged again because the remote moved, without
        // pushing (2.7.3: they no longer count as attempts).
        let mut moved_skips: u32 = 0;
        while attempt < PUSH_ATTEMPTS {
            attempt += 1;
            let mut report = Report {
                notes: std::mem::take(&mut carried),
                ..Report::default()
            };
            let timing = vci_core::metrics::on();
            let t = std::time::Instant::now();
            let round = match self.fetch_named(&name, &mut report, true) {
                Ok(r) => r,
                Err(e) if is_ref_race(&e) && attempt < PUSH_ATTEMPTS => {
                    last = e.to_string();
                    backoff(attempt, 20, 1000);
                    continue;
                }
                Err(e) => return Err(e),
            };
            if timing {
                vci_core::timing_line!(
                    "push: fetch and materialize {name}'s metadata: {:.2}s",
                    t.elapsed().as_secs_f64()
                );
            }
            let pre_check_span = vci_core::span!(info, "vci.git_meta", op = "push.pre_check");
            let t = std::time::Instant::now();
            let round_local_oid = round.local_now.clone();
            let local = match round.local_now {
                Some(l) => l,
                None => match self.read_ref(&local_ref)? {
                    Some(l) => l,
                    None => return Ok(done(PushStatus::NothingStored, report, false)),
                },
            };
            let tip = if round.found {
                match round.tip_now {
                    Some(t) => Some(t),
                    None => self.read_ref(&tracking)?,
                }
            } else {
                None
            };
            let mut last_remote_check = round.fetched_at;
            // Whether this round publishes one commit without parents:
            // decided on the history this round fetched (2.10), so that a
            // clone that last fetched before another one rewrote the
            // history pushes on top of that rewrite rather than rewriting
            // it again, and a round after a failed lease (another clone's
            // rewrite landed first) does the same.
            let rewrite_now = match (rewrite, tip.as_deref()) {
                (Rewrite::Never, _) | (Rewrite::LongerThan(_), None) => false,
                (Rewrite::Always, _) => true,
                (Rewrite::LongerThan(max), Some(t)) => {
                    let n = self.commit_count(t)?;
                    if n <= max {
                        report.note(format!(
                            "{name}'s {remote_ref} history holds {n} commit(s), not more than {max}: pushed on top of it rather than as one commit"
                        ));
                    }
                    n > max
                }
            };
            // Checked before the checks and the fetch of what the pack needs
            // (2.7.17: about 18 s on vex, wasted on every round that then
            // found the tip moved), only when `fetch_named` spent real time
            // after `git fetch` finished so fast pushes skip the extra
            // `ls-remote` round trip.
            //
            // 2.7.1: a push onto a tip the remote has moved past is rejected,
            // but only after git sent the whole metadata history: git takes
            // the remote's advertised tip as the common base only when this
            // clone has it, and it does not have a tip pushed since its
            // fetch (vex: about 70 s for each such attempt, 7 s for a push
            // that lands). One `ls-remote` first; when the tip moved, merge
            // onto the new one straight away.
            //
            // 2.7.3: such a round is not an attempt (a busy evening's jobs
            // pushed faster than a round's fetch and merge, 40 to 75 s, and
            // a job gave up after ten rounds without one rejected push);
            // after MOVED_SKIPS of them it pushes anyway.
            if moved_skips < MOVED_SKIPS && last_remote_check.elapsed() >= MOVE_CHECK_MIN_ELAPSED {
                let moved = self
                    .remote_tip_moved(&name, &remote_ref, tip.as_deref())
                    .unwrap_or(false);
                last_remote_check = std::time::Instant::now();
                if moved {
                    moved_skips += 1;
                    attempt -= 1;
                    last = format!("{name}'s {remote_ref} moved since this round's fetch");
                    if timing {
                        vci_core::timing_line!(
                            "push: {remote_ref} moved since the fetch ({moved_skips} of {MOVED_SKIPS}); merging again before pushing"
                        );
                    }
                    carried = std::mem::take(&mut report.notes);
                    continue;
                }
            }
            // Only the records whose deletion the tip just fetched already
            // has (see `drop_deletion_records`): this push publishes the
            // others first. Skip the SQLite open when the round already proved
            // the store holds zero deletion records or none older than the
            // retention window.
            let drop_cutoff = now_ms() - deletion_records_keep_ms();
            let no_expired_tombstones = round.tombstone_count == Some(0)
                || (round.tombstone_count.is_some()
                    && round.tombstone_min_ts.is_some_and(|m| m >= drop_cutoff));
            let mut local = if no_expired_tombstones {
                local
            } else {
                match self.drop_old_deletion_records(&local_ref, Some(&local), tip.as_deref(), None)
                {
                    Ok((d, commit)) => {
                        if d.dropped > 0 {
                            report.note(format!(
                                "dropped {} deletion record(s) older than the retention window from the metadata tree",
                                d.dropped
                            ));
                        }
                        commit.unwrap_or(local)
                    }
                    Err(e) => {
                        report.warn(format!("dropping old deletion records failed: {e}"));
                        local
                    }
                }
            };
            if let Some(tip) = &tip
                && *tip == local
                && round.found
                && !rewrite_now
            {
                return Ok(done(PushStatus::UpToDate, report, false));
            }
            // Fast path for incremental non-rewrite pushes: diffing `tip..local`
            // walks `local -> ... -> tip` (proving `tip` is an ancestor of
            // `local`), proves `theirs.values \ ours.values` has no unrecorded
            // deletions, and checks every added/modified blob is locally
            // present in one `gix` ODB open, avoiding a separate `is_ancestor`,
            // two full `snapshot_keys` scans, and `vci_tree_listing` rewrites.
            // Any deletion outside `round.deleted_here`, unusual mode, or
            // missing blob falls through to the full check below.
            let (incremental_ok, mut cached_push_missing) = if let Some(tip) = &tip
                && !rewrite_now
            {
                self.incremental_push_check_and_missing(tip, &local, &round.deleted_here)?
            } else {
                (false, None)
            };
            if !incremental_ok
                && let Some(tip) = &tip
                && !self.is_ancestor(tip, &local)?
            {
                // Materialize always merges the tip in; pushing a tree
                // that lacks the remote's values would delete them for
                // everyone else, so refuse.
                return Err(GitError::Meta(format!(
                    "{local_ref} does not contain {tracking} after materializing; not pushing"
                )));
            }
            let pre_check_done = if incremental_ok {
                true
            } else {
                self.subtree_diff_push_pre_check(
                    &local_ref,
                    &mut local,
                    tip.as_deref(),
                    &name,
                    &remote_ref,
                    &round.deleted_here,
                    rewrite_now,
                    &mut report,
                    &mut cached_push_missing,
                )?
            };
            if !pre_check_done {
                let mut theirs_snap = None;
                // Listed once for both checks below (2.7.12: twice before,
                // about 3.5 s each on vex's 180,000-entry tree).
                let mut ours_snap = self.snapshot_keys(&local)?;
                if let Some(tip) = &tip {
                    // Every value of the remote tip must still be there, unless
                    // this store deleted it (vci prune, git meta rm). One the
                    // local metadata lost otherwise is put back, at the remote's
                    // blob (2.10; before, the push refused, and every push
                    // after it, until the store was reset by hand).
                    let theirs_keys = match round.tip_snap {
                        Some((c, snap)) if c == *tip => snap,
                        _ => self.snapshot_keys(tip)?,
                    };
                    let lost: BTreeMap<Key, String> = theirs_keys
                        .values
                        .difference(&ours_snap.values)
                        .filter(|k| !round.deleted_here.contains(*k))
                        .filter_map(|k| {
                            theirs_keys
                                .value_blobs
                                .get(k)
                                .map(|o| (k.clone(), o.clone()))
                        })
                        .collect();
                    if !lost.is_empty() {
                        let (restored, note) = self.restore_lost_values(
                            &local_ref,
                            &local,
                            &lost,
                            &name,
                            &remote_ref,
                        )?;
                        report.note(note);
                        local = restored;
                        ours_snap = self.snapshot_keys(&local)?;
                    }
                    let theirs = &theirs_keys.values;
                    let dropped: Vec<&Key> = theirs
                        .difference(&ours_snap.values)
                        .filter(|k| !round.deleted_here.contains(*k))
                        .collect();
                    if let Some(first) = dropped.first() {
                        return Err(GitError::Meta(format!(
                            "pushing would delete {} value(s) of {name}'s {remote_ref} that this store never deleted (first: {} {}); not pushing",
                            dropped.len(),
                            target_label(&first.to_target()),
                            first.key
                        )));
                    }
                    theirs_snap = Some(theirs_keys);
                }
                // Every value the push sends must be here: one this clone never
                // fetched (a promised row) is fetched now, and one the remote no
                // longer has (deleted and garbage-collected there) cannot be
                // published by anyone, so it is deleted here (a deletion record,
                // as the remote's own history says) and the round starts over.
                // A commit without parents (`--rewrite-history`) sends its
                // whole tree: every value must be here.
                let unsendable =
                    self.unsendable(&name, &ours_snap, theirs_snap.as_ref(), !rewrite_now)?;
                if let Some((first, why)) = unsendable.stuck.first() {
                    return Err(GitError::Meta(format!(
                        "the local metadata holds {} value(s) this clone never fetched that {name} did not serve (first: {} {}){}; not pushing (`vci fetch` and push again)",
                        unsendable.stuck.len(),
                        target_label(&first.to_target()),
                        first.key,
                        why.as_ref().map(|w| format!(": {w}")).unwrap_or_default()
                    )));
                }
                if let Some(first) = unsendable.gone.first() {
                    if attempt == PUSH_ATTEMPTS {
                        return Err(GitError::Meta(format!(
                            "the local metadata still holds {} value(s) {name} no longer has (first: {} {}); not pushing",
                            unsendable.gone.len(),
                            target_label(&first.to_target()),
                            first.key
                        )));
                    }
                    let session = self.session()?;
                    let targets: Vec<Target> = unsendable.gone.iter().map(Key::to_target).collect();
                    for (k, t) in unsendable.gone.iter().zip(&targets) {
                        session.target(t).remove(&k.key).map_err(meta_err)?;
                    }
                    self.stamp_written(
                        unsendable
                            .gone
                            .iter()
                            .zip(&targets)
                            .map(|(k, t)| (t, k.key.as_str())),
                    )?;
                    report.note(format!(
                        "deleted {} value(s) this clone never fetched that {name} no longer has (deleted there and garbage-collected; first: {} {}): no push can publish them",
                        unsendable.gone.len(),
                        target_label(&first.to_target()),
                        first.key
                    ));
                    carried = std::mem::take(&mut report.notes);
                    continue;
                }
            }
            if timing {
                vci_core::timing_line!(
                    "push: check what the push would delete and what it sends: {:.2}s",
                    t.elapsed().as_secs_f64()
                );
            }
            let t = std::time::Instant::now();
            let already_parented =
                round.local_parent_is_tip && round_local_oid.as_deref() == Some(local.as_str());
            let rebased = if already_parented {
                local
            } else if let Some(tip) = &tip {
                match self.rebase_onto(&local_ref, &local, tip) {
                    Ok(Some(new_oid)) => new_oid,
                    Ok(None) => local,
                    Err(e) if is_ref_race(&e) && attempt < PUSH_ATTEMPTS => {
                        last = e.to_string();
                        backoff(attempt, 20, 1000);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                local
            };
            // A rewrite's commit without parents is made beside the local
            // metadata commit, which moves to it only once the push has
            // landed (2.10). Moved before, a round whose lease failed
            // (another clone pushed in between) merged the new tip into a
            // commit that shares no history with it, where the local side
            // wins: a manifest or object that clone had just deleted was
            // published again.
            let pushed = if rewrite_now {
                self.orphan_commit(&rebased)?
            } else {
                rebased.clone()
            };
            if timing {
                vci_core::timing_line!(
                    "push: put the local metadata on top of {name}'s: {:.2}s",
                    t.elapsed().as_secs_f64()
                );
            }
            // What the pack sends must be readable here: git asked which
            // objects of the commit the remote's tip does not reach are
            // missing (a value or deletion record this clone holds as a key
            // only, which the remote's tip no longer reaches after a round's
            // merge), and they are fetched first; pack-objects would
            // otherwise try the lazy fetch vci disables and fail.
            let t = std::time::Instant::now();
            // The tip's tree must be complete here, not only when it was
            // fetched: git excludes the tip's objects from the pack by
            // walking its tree, and stops silently under a subtree it
            // cannot read, so the values under it would be packed, and a
            // value this clone never fetched fails the push (2.1.16: three
            // vex jobs lost their attestations to `could not fetch <a
            // concurrent job's deletion record> from promisor remote`).
            if let Some(tip) = tip.as_deref()
                && !round.tip_complete
            {
                self.complete_tree(&name, tip)?;
            }
            let mut missing = if let Some((checked_local, cached)) = cached_push_missing
                && checked_local == pushed
            {
                cached
            } else {
                match crate::gix_read::push_missing_objects(
                    self.repo.root(),
                    &pushed,
                    tip.as_deref(),
                ) {
                    Some(m) => m,
                    None => {
                        let mut m = self.missing_for_push(&pushed, tip.as_deref())?;
                        m.extend(self.changed_blobs_missing(&pushed, tip.as_deref())?);
                        m.extend(self.changed_targets_blobs_missing(&pushed, tip.as_deref())?);
                        m
                    }
                }
            };
            // Deletion records the store holds are written back first: their
            // content is the store's row, so a record whose blob this clone
            // lost (2.2.4: vex jobs failed ten pushes on their own deletion
            // records, stamped minutes earlier and absent from the remote)
            // is rewritten instead of fetched from a remote that never had it.
            if !missing.is_empty() {
                for o in self.rewrite_tombstone_blobs(&missing)? {
                    missing.remove(&o);
                }
            }
            if !missing.is_empty() {
                let (have, fetched, error) = self.ensure_blobs(&name, &missing)?;
                let still: Vec<&String> = missing.iter().filter(|o| !have.contains(*o)).collect();
                if let Some(first) = still.first() {
                    return Err(GitError::Meta(format!(
                        "the push needs {} object(s) this clone never fetched that {name} did not serve (first: {first}){}; not pushing (`vci fetch` and push again)",
                        still.len(),
                        error.map(|e| format!(": {e}")).unwrap_or_default()
                    )));
                }
                if timing {
                    vci_core::timing_line!(
                        "push: fetch {} object(s) the pack needs ({fetched} downloaded): {:.2}s",
                        missing.len(),
                        t.elapsed().as_secs_f64()
                    );
                }
            }
            #[allow(dropping_copy_types)]
            drop(pre_check_span);
            // Again right before pushing (2.7.18): the checks and the fetch
            // above take about 18 s on vex, long enough for a run's other
            // job to push in between, and a push that is then rejected has
            // already sent its pack. Skip the extra `ls-remote` round trip
            // when the round has been fast and no missing blobs were fetched.
            if moved_skips < MOVED_SKIPS
                && (!missing.is_empty() || last_remote_check.elapsed() >= MOVE_CHECK_MIN_ELAPSED)
                && self
                    .remote_tip_moved(&name, &remote_ref, tip.as_deref())
                    .unwrap_or(false)
            {
                moved_skips += 1;
                attempt -= 1;
                last = format!("{name}'s {remote_ref} moved since this round's fetch");
                if timing {
                    vci_core::timing_line!(
                        "push: {remote_ref} moved while checking ({moved_skips} of {MOVED_SKIPS}); merging again before pushing"
                    );
                }
                carried = std::mem::take(&mut report.notes);
                continue;
            }
            let t = std::time::Instant::now();
            before_push(attempt);
            // `--no-thin`: a thin pack deltifies against the remote's
            // versions of the values, which a blobless clone does not have
            // (git would try to download each).
            //
            // `pack.useSparse=false` (2.1.17): git builds a push's pack with
            // `pack-objects --sparse` by default (since 2.27), a path-based
            // walk of the tip's tree that git documents as packing extra
            // objects in some tree shapes, while the check above walks the
            // objects fully (`rev-list`) and so found nothing missing. On
            // vex's 100,000-entry metadata tree every master attest job
            // since 2.1.15 failed all ten attempts on a value the tip held
            // and this clone never fetched (`could not fetch ... from
            // promisor remote`); pull request jobs, whose trees differ
            // less, pushed. The full walk takes about a second here.
            //
            // `gc.auto=0` and (for local filesystem remotes without a custom
            // `remote.<name>.receivepack`) `--receive-pack=git -c
            // receive.autogc=false receive-pack` avoid spawning an extra
            // `git gc --auto --quiet` child inside local bare remotes on every
            // metadata push.
            let remote_url = self.remote_url(&name).ok().flatten();
            let direct_push = remote_url.as_deref().and_then(|url| {
                crate::fetch_v2::try_local_push(
                    self.repo.root(),
                    &name,
                    url,
                    &pushed,
                    &remote_ref,
                    tip.as_deref(),
                    rewrite_now,
                    store_sync_mode() != "OFF",
                )
            });
            let finish_push = |status: PushStatus, mut report: Report| -> Result<_, GitError> {
                self.update_ref(&tracking, &pushed, "vci push")?;
                failpoint("push-after-git-push");
                let mut moved = pushed == rebased;
                if pushed != rebased {
                    match self.cas_ref(
                        &local_ref,
                        Some(&pushed),
                        &rebased,
                        "vci push --rewrite-history",
                    ) {
                        Ok(()) => moved = true,
                        Err(e) => report.warn(format!(
                            "published {pushed} as one commit, but {local_ref} could not move to it ({e}); the next fetch merges it"
                        )),
                    }
                }
                // 2.10: the commit published is the newest tip this store
                // has: the marker names it (2.7.24 left it on the tip
                // before the push, which a later fetch's merge with a
                // rewritten history then took as its base: what this push
                // published counted as this clone's own additions, and was
                // published again after another clone deleted it; and the
                // tip before a rewrite stayed what vex's cache step kept
                // the tree of, 25 MB more a cache). Not when the local
                // metadata commit is elsewhere: the marker would skip the
                // merge that brings it the published commit.
                if moved {
                    let marker = self.materialized_marker(&tracking)?;
                    write_tips(&marker, std::slice::from_ref(&pushed));
                    let _ = std::fs::remove_file(Self::unmerged_tips_file(&marker));
                }
                Ok(done(status, report, rewrite_now))
            };
            if let Some(outcome) = direct_push {
                if timing {
                    vci_core::timing_line!(
                        "push: direct receive-pack (attempt {attempt}): {:.2}s",
                        t.elapsed().as_secs_f64()
                    );
                }
                match outcome {
                    crate::fetch_v2::DirectPushOutcome::Pushed => {
                        return finish_push(PushStatus::Pushed, report);
                    }
                    crate::fetch_v2::DirectPushOutcome::UpToDate => {
                        return finish_push(PushStatus::UpToDate, report);
                    }
                    crate::fetch_v2::DirectPushOutcome::Rejected(detail) => {
                        last = detail;
                        if attempt < PUSH_ATTEMPTS {
                            backoff(attempt, 20, 1000);
                        }
                        continue;
                    }
                }
            }
            let mut git = self.repo.git().args([
                "-c",
                "gc.auto=0",
                "-c",
                "pack.useSparse=false",
                "push",
                "--porcelain",
                "--no-thin",
                "--no-verify",
                "--recurse-submodules=no",
            ]);
            if let Some(remote_url) = remote_url.as_deref()
                && crate::fetch_v2::is_local_remote_url(self.repo.root(), remote_url)
                && matches!(
                    crate::gix_read::config_get(
                        self.repo.root(),
                        &format!("remote.{name}.receivepack"),
                    ),
                    Some(None)
                )
            {
                git = git.arg("--receive-pack=git -c receive.autogc=false receive-pack");
            }
            if rewrite_now {
                // Only on top of the tip this round fetched.
                git = git.arg(format!(
                    "--force-with-lease={remote_ref}:{}",
                    tip.as_deref().unwrap_or("")
                ));
            }
            let (describe, out) = git
                .arg(&name)
                .arg(format!("{pushed}:{remote_ref}"))
                .output_described()?;
            if timing {
                vci_core::timing_line!(
                    "push: git push (attempt {attempt}): {:.2}s",
                    t.elapsed().as_secs_f64()
                );
            }
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let status = if stdout.lines().any(|l| l.starts_with("=\t")) {
                    PushStatus::UpToDate
                } else {
                    PushStatus::Pushed
                };
                return finish_push(status, report);
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let rejected: Vec<&str> = stdout.lines().filter(|l| l.starts_with("!\t")).collect();
            // A pack that could not be built or unpacked (an object missing
            // here) fails the same way on every attempt.
            if rejected.is_empty() || rejected.iter().any(|l| l.contains("unpacker error")) {
                // git builds the pack against the remote's refs this clone
                // has: when the remote's tip moved since this round's fetch
                // (another job's push landed in between), it has none, so
                // the pack would hold the whole tree, and pack-objects
                // walks into a value this clone never fetched (2.1.15: a vex
                // job lost 1,025 attestations to `could not fetch ... from
                // promisor remote`). Another round fetches the new tip,
                // merges and pushes on top of it, as after a rejection.
                let stderr = String::from_utf8_lossy(&out.stderr);
                if unreadable_object(&stderr).is_some() && attempt < PUSH_ATTEMPTS {
                    let moved = self.remote_tip_moved(&name, &remote_ref, tip.as_deref())?;
                    last = format!(
                        "the pack needed an object this clone could not read ({remote_ref} {} since this round's fetch; {})",
                        if moved { "moved" } else { "did not move" },
                        self.push_diagnosis(&pushed, tip.as_deref(), &stderr)
                    );
                    vci_core::timing_line!("push attempt {attempt} failed: {last}: 0s");
                    // 2.1.18: the object git named is fetched by id (every
                    // such object on vex was served by id afterwards) and
                    // the push tried again at once; only an object the
                    // remote does not serve waits for another round.
                    // 2.2.9: the first such failure fetches, in one batch,
                    // every deletion record of the pushed tree this clone
                    // lacks (another job's, merged in; a vex job hit
                    // thousands, one per attempt), then tries again.
                    // 2.6.3: every object the pack needs that this clone
                    // lacks, as git itself lists them (`rev-list --objects
                    // --missing=print <pushed> --not <tip>`), fetched by
                    // id in batches until none is missing. The deletion
                    // records alone (2.2.9) left a vex job failing ten
                    // attempts, one record each, on records the store held
                    // only as placeholders.
                    if !fetched_tombstones {
                        fetched_tombstones = true;
                        let t = std::time::Instant::now();
                        let fetched =
                            self.fetch_missing_for_push(&name, &pushed, tip.as_deref())?;
                        vci_core::timing_line!(
                            "push: fetch the {fetched} object(s) the pack needs: {:.2}s",
                            t.elapsed().as_secs_f64()
                        );
                        if fetched > 0 {
                            report.note(format!(
                                "push attempt {attempt}: {last}; fetched the {fetched} object(s) the push needed that this clone lacked and trying again"
                            ));
                            continue;
                        }
                        let missing = self.missing_tombstone_blobs(&pushed)?;
                        if !missing.is_empty() {
                            let (_, fetched, _) = self.ensure_blobs(&name, &missing)?;
                            if fetched > 0 {
                                report.note(format!(
                                    "push attempt {attempt}: {last}; fetched {fetched} of the {} deletion record(s) this clone lacked and trying again",
                                    missing.len()
                                ));
                                continue;
                            }
                        }
                    }
                    if let Some(o) = unreadable_object(&stderr) {
                        let one: BTreeSet<String> = [o.clone()].into_iter().collect();
                        if self.rewrite_tombstone_blobs(&one)?.contains(&o) {
                            report.note(format!(
                                "push attempt {attempt}: {last}; wrote {o} back from the store's deletion record and trying again"
                            ));
                            continue;
                        }
                        if !rewrite_now && self.replace_lost_tombstone(&local_ref, &pushed, &o)? {
                            report.note(format!(
                                "push attempt {attempt}: {last}; replaced the lost deletion record {o} with a new one for the same key and trying again"
                            ));
                            continue;
                        }
                        let (have, fetched, _) = self.ensure_blobs(&name, &one)?;
                        if have.contains(&o) {
                            report.note(format!(
                                "push attempt {attempt}: {last}; fetched {o} ({fetched} downloaded) and trying again"
                            ));
                            continue;
                        }
                    }
                    report.note(format!(
                        "push attempt {attempt}: {last}; fetching and trying again"
                    ));
                    backoff(attempt, 20, 1000);
                    continue;
                }
                // Not a ref rejection (unreachable remote, auth...): no retry.
                // The last of the attempts above ends here too: its
                // diagnosis goes with the error (the notes of a push that
                // fails are never printed).
                if unreadable_object(&stderr).is_some() {
                    return Err(GitError::Meta(format!(
                        "{} ({})",
                        command_error(&describe, &out),
                        self.push_diagnosis(&pushed, tip.as_deref(), &stderr)
                    )));
                }
                return Err(command_error(&describe, &out));
            }
            last = rejected.join("; ");
            if attempt < PUSH_ATTEMPTS {
                backoff(attempt, 20, 1000);
            }
        }
        Err(GitError::PushRejected {
            remote: name,
            attempts: PUSH_ATTEMPTS,
            detail: last,
        })
    }

    /// The blobs `pushed`'s tree holds at paths where it differs from
    /// `tip`'s (every blob of the tree without a tip) that this clone does
    /// not have: what the pack must send, found by comparing the trees
    /// (`git diff-tree`) rather than by git's object walk, which stops
    /// silently under a subtree it cannot read.
    ///
    /// And `tip`'s blobs at the paths `pushed` modifies (2.6.5): a push over
    /// https always builds a thin pack (git's https helper ignores
    /// `--no-thin`), whose delta search takes the tip's object at each
    /// modified path as a base and first fetches every one this clone
    /// lacks from the promisor, which vci's has no URL. Every vex full run
    /// since 2.6.2 rewrote a few thousand deletion records and failed ten
    /// pushes on `could not fetch <the tip's old record> from promisor
    /// remote`, one record an attempt.
    fn changed_blobs_missing(
        &self,
        pushed: &str,
        tip: Option<&str>,
    ) -> Result<BTreeSet<String>, GitError> {
        let blobs: BTreeSet<String> = if let Some(raw) =
            crate::gix_read::diff_commits_raw(self.repo.root(), tip, pushed)
        {
            let mut set = BTreeSet::new();
            let mut it = raw.split(|b| *b == 0);
            while let Some(head) = it.next() {
                if head.is_empty() {
                    continue;
                }
                let Some(_path) = it.next() else {
                    break;
                };
                let Some(head) = head
                    .strip_prefix(b":")
                    .and_then(|h| std::str::from_utf8(h).ok())
                else {
                    continue;
                };
                let mut f = head.split(' ');
                let (_, _, old, new, status) = (f.next(), f.next(), f.next(), f.next(), f.next());
                if matches!(status, Some("A" | "M")) {
                    if let Some(n) = new.filter(|o| is_oid(o)) {
                        set.insert(n.to_owned());
                    }
                    if status == Some("M")
                        && let Some(o) = old.filter(|o| is_oid(o))
                    {
                        set.insert(o.to_owned());
                    }
                }
            }
            set
        } else {
            let mut git =
                self.repo
                    .git()
                    .args(["diff-tree", "-r", "--no-commit-id", "--diff-filter=AM"]);
            git = match tip {
                Some(t) => git.arg(t).arg(pushed),
                None => git.arg("--root").arg(pushed),
            };
            let out = git.env("GIT_NO_LAZY_FETCH", "1").run_str()?;
            out.lines()
                .filter_map(|l| {
                    // :<mode> <mode> <old> <new> <status>\t<path>
                    let mut f = l.strip_prefix(':')?.split_whitespace();
                    let (_, _, old, new) = (f.next()?, f.next()?, f.next()?, f.next()?);
                    let based = f.next() == Some("M") && is_oid(old);
                    Some(
                        [
                            is_oid(new).then(|| new.to_owned()),
                            based.then(|| old.to_owned()),
                        ]
                        .into_iter()
                        .flatten(),
                    )
                })
                .flatten()
                .collect()
        };
        if blobs.is_empty() {
            return Ok(blobs);
        }
        let have = self.present(&blobs)?;
        Ok(blobs.difference(&have).cloned().collect())
    }

    /// The blobs of every deletion record in `pushed`'s tree that this
    /// clone does not have.
    /// The objects a push of `pushed` needs that this clone lacks (reachable
    /// from it, not from `tip`, the remote's tip as last fetched), listed by
    /// git without fetching any, then fetched by id from `remote`; again
    /// while a round finds more (a fetched tree names its own objects), at
    /// most four rounds. Returns how many were fetched.
    fn fetch_missing_for_push(
        &self,
        remote: &str,
        pushed: &str,
        tip: Option<&str>,
    ) -> Result<usize, GitError> {
        let mut total = 0;
        for _ in 0..4 {
            let missing: Vec<String> = if let Some(t) = tip
                && let Some(m) =
                    crate::gix_read::missing_objects_direct_child(self.repo.root(), t, pushed)
            {
                m
            } else {
                let mut git = self.repo.git().args([
                    "rev-list",
                    "--objects",
                    "--missing=print",
                    "--no-object-names",
                    pushed,
                ]);
                if let Some(t) = tip {
                    git = git.args(["--not", t]);
                }
                let out = git.env("GIT_NO_LAZY_FETCH", "1").run_str()?;
                out.lines()
                    .filter_map(|l| l.strip_prefix('?'))
                    .filter(|o| is_oid(o))
                    .map(str::to_owned)
                    .collect()
            };
            if missing.is_empty() {
                break;
            }
            let refs: Vec<&String> = missing.iter().collect();
            if self.fetch_blobs(remote, &refs).is_err() {
                break;
            }
            let wanted: BTreeSet<String> = missing.iter().cloned().collect();
            let now: Vec<String> = wanted.iter().cloned().collect();
            let have = match crate::gix_read::present_objects(
                self.repo.root(),
                now.iter().map(String::as_str),
            ) {
                Some(p) => p.len(),
                None => crate::repo::present_count(self.repo.root(), &now),
            };
            let still = now.len().saturating_sub(have);
            let got = missing.len().saturating_sub(still);
            total += got;
            if got == 0 {
                break;
            }
        }
        Ok(total)
    }

    fn missing_tombstone_blobs(&self, pushed: &str) -> Result<BTreeSet<String>, GitError> {
        let blobs: BTreeSet<String> = if let Some(Some(tree)) =
            crate::gix_read::commit_tree(self.repo.root(), pushed)
            && let Some(t) = crate::gix_read::tombstone_blobs_in_tree(self.repo.root(), &tree)
        {
            t
        } else {
            let listing = self
                .repo
                .git()
                .args(["ls-tree", "-r", "-z", "--full-tree", pushed])
                .env("GIT_NO_LAZY_FETCH", "1")
                .run()?;
            split_ls_tree(&listing)
                .into_iter()
                .filter(|(_, kind, _, p)| {
                    *kind == b"blob" && p.windows(14).any(|w| w == b"/__tombstones/")
                })
                .map(|(_, _, o, _)| String::from_utf8_lossy(o).into_owned())
                .filter(|o| is_oid(o))
                .collect()
        };
        if blobs.is_empty() {
            return Ok(blobs);
        }
        let have = self.present(&blobs)?;
        Ok(blobs.difference(&have).cloned().collect())
    }

    /// Replace, in `pushed` (the tip of `local_ref`), a deletion record
    /// whose blob `oid` this clone lost and the store no longer holds, with
    /// a new deletion record of the same keys (stamped now): the same
    /// deletion, later, which git-meta's merge treats alike (2.2.8: a vex
    /// job failed ten pushes on its own deletion record of minutes before,
    /// with no row left to write it back from). Only when every path that
    /// holds `oid` is a deletion record's; moves `local_ref` only if it is
    /// still at `pushed`. Returns whether it replaced anything.
    fn replace_lost_tombstone(
        &self,
        local_ref: &str,
        pushed: &str,
        oid: &str,
    ) -> Result<bool, GitError> {
        if self.read_ref(local_ref)?.as_deref() != Some(pushed) {
            return Ok(false);
        }
        let listing = self
            .repo
            .git()
            .args(["ls-tree", "-r", "-z", "--full-tree", pushed])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run()?;
        let paths: Vec<String> = split_ls_tree(&listing)
            .into_iter()
            .filter(|(_, kind, o, _)| *kind == b"blob" && *o == oid.as_bytes())
            .map(|(_, _, _, p)| String::from_utf8_lossy(p).into_owned())
            .collect();
        if paths.is_empty() || paths.iter().any(|p| !p.contains("/__tombstones/")) {
            return Ok(false);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let t = Tombstone {
            timestamp: now,
            email: "unknown".to_owned(),
        };
        let bytes = serde_json::to_vec(&t).map_err(|e| GitError::Parse(e.to_string()))?;
        let blob = match crate::gix_read::write_blobs(self.repo.root(), &[bytes.as_slice()])
            .and_then(|mut v| v.pop())
        {
            Some(oid) => oid,
            None => parse_oid(
                &self
                    .repo
                    .git()
                    .args(["hash-object", "-w", "--stdin"])
                    .run_with_stdin(&bytes)?,
            )?,
        };
        let entries: Vec<(String, &str)> =
            paths.iter().map(|p| (p.clone(), blob.as_str())).collect();
        let tree = self.tree_with(Some(pushed), &entries, &[])?;
        let commit = if let Some(Some(info)) =
            crate::gix_read::commit_info(self.repo.root(), pushed)
            && let Some(c) = crate::gix_read::write_commit(
                self.repo.root(),
                &tree,
                &info.parents.iter().map(String::as_str).collect::<Vec<_>>(),
                "vci: replace a deletion record this clone lost\n",
                now_ms() / 1000,
            ) {
            c
        } else {
            let parents = self
                .repo
                .git()
                .args(["rev-list", "--parents", "-n", "1", pushed])
                .run_str()?;
            let mut git = self
                .repo
                .git()
                .args(["commit-tree", "--no-gpg-sign", &tree]);
            for p in parents.split_whitespace().skip(1) {
                git = git.arg("-p").arg(p);
            }
            git = git.args(["-m", "vci: replace a deletion record this clone lost"]);
            for (k, v) in IDENTITY {
                git = git.env(k, v);
            }
            parse_oid(&git.run()?)?
        };
        self.cas_ref(
            local_ref,
            Some(&commit),
            pushed,
            "vci: replace a deletion record this clone lost",
        )?;
        // `pushed`'s tree with blobs written here: complete when it was.
        if self.known_complete(pushed) {
            self.mark_complete(&commit);
        }
        Ok(true)
    }

    /// Write back, from the store's rows, the blobs of the deletion records
    /// among `wanted` that this clone does not have: a deletion record's
    /// blob is exactly its row (`{"timestamp":..,"email":..}`, as git-meta
    /// serializes it). Returns the object ids written.
    fn rewrite_tombstone_blobs(
        &self,
        wanted: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>, GitError> {
        let mut written = BTreeSet::new();
        let Some(like) = wanted.iter().next() else {
            return Ok(written);
        };
        let session = self.session()?;
        let records = guarded("reading the store", || session.store().get_all_tombstones())?;
        drop(session);
        let mut to_write: Vec<(String, Vec<u8>)> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for r in records {
            let t = Tombstone {
                timestamp: r.timestamp,
                email: r.email.clone(),
            };
            let Some(id) = tombstone_blob_id(&t, like) else {
                continue;
            };
            if !wanted.contains(&id) || !seen.insert(id.clone()) {
                continue;
            }
            let Ok(bytes) = serde_json::to_vec(&t) else {
                continue;
            };
            to_write.push((id, bytes));
        }
        if to_write.is_empty() {
            return Ok(written);
        }
        let payloads: Vec<&[u8]> = to_write.iter().map(|(_, b)| b.as_slice()).collect();
        if let Some(oids) = crate::gix_read::write_blobs(self.repo.root(), &payloads) {
            for ((expected, _), actual) in to_write.iter().zip(oids) {
                if actual == *expected {
                    written.insert(actual);
                }
            }
            return Ok(written);
        }
        for (id, bytes) in to_write {
            let out = self
                .repo
                .git()
                .args(["hash-object", "-w", "--stdin"])
                .run_with_stdin(&bytes)?;
            if String::from_utf8_lossy(&out).trim() == id {
                written.insert(id);
            }
        }
        Ok(written)
    }

    /// Every deletion record `pushed` holds under the targets (or, outside
    /// a target, the key directories) where it differs from `tip` that this
    /// clone does not have, unchanged entries included.
    ///
    /// vci 2.2.1: two jobs that supersede the same attestations each write a
    /// deletion record for the same keys; the second to push merges the
    /// first's records, which it never downloaded, into targets its own
    /// attestations changed, and `git push` then failed on one of them
    /// (`could not fetch <record> from promisor remote`) although the
    /// remote's tip holds it: every vex master attest that lost its
    /// attestations, and pull request jobs racing another full run. A
    /// retry that fetched the object it named fixed one record per attempt
    /// of about a thousand. A changed target's deletion records are few
    /// and tiny: all of them are made present before the push.
    fn changed_targets_blobs_missing(
        &self,
        pushed: &str,
        tip: Option<&str>,
    ) -> Result<BTreeSet<String>, GitError> {
        let Some(tip) = tip else {
            return Ok(BTreeSet::new());
        };
        let mut dirs: BTreeSet<String> = BTreeSet::new();
        let mut record_path = |p: &str| {
            let dir = match p.find("/__target__/") {
                Some(i) => p[..i + "/__target__".len()].to_owned(),
                None => match p.rsplit_once('/') {
                    Some((d, _)) => d.to_owned(),
                    None => return,
                },
            };
            dirs.insert(dir);
        };
        if let Some(raw) = crate::gix_read::diff_commits_raw(self.repo.root(), Some(tip), pushed) {
            let mut it = raw.split(|b| *b == 0);
            while let Some(head) = it.next() {
                if head.is_empty() {
                    continue;
                }
                if let Some(p) = it.next() {
                    record_path(&String::from_utf8_lossy(p));
                }
            }
        } else {
            let out = self
                .repo
                .git()
                .args([
                    "diff-tree",
                    "-r",
                    "--no-commit-id",
                    "--name-only",
                    "-z",
                    tip,
                    pushed,
                ])
                .env("GIT_NO_LAZY_FETCH", "1")
                .run()?;
            for p in out.split(|b| *b == 0).filter(|p| !p.is_empty()) {
                record_path(&String::from_utf8_lossy(p));
            }
        }
        if dirs.is_empty() {
            return Ok(BTreeSet::new());
        }
        let mut blobs: BTreeSet<String> = BTreeSet::new();
        if let Some(Some(tree)) = crate::gix_read::commit_tree(self.repo.root(), pushed)
            && let Some(listing) = crate::gix_read::ls_tree_recursive(self.repo.root(), &tree)
        {
            for (_, kind, oid, path) in split_ls_tree(&listing) {
                let tombstone = path.windows(14).any(|w| w == b"/__tombstones/");
                if kind == b"blob" && tombstone {
                    let p = String::from_utf8_lossy(path);
                    if dirs.iter().any(|d| p.starts_with(d.as_str())) {
                        let o = String::from_utf8_lossy(oid).into_owned();
                        if is_oid(&o) {
                            blobs.insert(o);
                        }
                    }
                }
            }
        } else {
            let dirs: Vec<String> = dirs.into_iter().collect();
            for chunk in dirs.chunks(500) {
                let listing = self
                    .repo
                    .git()
                    .args(["ls-tree", "-r", "-z", "--full-tree", pushed, "--"])
                    .args(chunk)
                    .env("GIT_NO_LAZY_FETCH", "1")
                    .run()?;
                for (_, kind, oid, path) in split_ls_tree(&listing) {
                    // Deletion records only (every object such a push failed
                    // on was one): other attestations' envelopes in the target
                    // stay unread.
                    let tombstone = path.windows(14).any(|w| w == b"/__tombstones/");
                    if kind == b"blob" && tombstone {
                        let o = String::from_utf8_lossy(oid).into_owned();
                        if is_oid(&o) {
                            blobs.insert(o);
                        }
                    }
                }
            }
        }
        if blobs.is_empty() {
            return Ok(blobs);
        }
        let have = self.present(&blobs)?;
        Ok(blobs.difference(&have).cloned().collect())
    }

    /// For the note of a push whose pack needed an object this clone could
    /// not read: which object git named, whether this clone can read it
    /// now, whether `tip`'s tree is complete, and how many objects of
    /// `pushed` are missing here when nothing is excluded.
    fn push_diagnosis(&self, pushed: &str, tip: Option<&str>, stderr: &str) -> String {
        let base = self.push_diagnosis_base(pushed, tip, stderr);
        // 2.6.4: what the remote says its tip is, against what this round
        // merged onto (a vex job's pack held objects the tip it merged onto
        // already had, ten attempts running).
        let remote = self.value_remote().unwrap_or_default();
        let advertised =
            match crate::gix_read::ls_remote_local_ref(self.repo.root(), &remote, "refs/meta/main")
            {
                Some(resolved) => resolved.filter(|o| is_oid(o)),
                None => self
                    .repo
                    .git()
                    .args(["ls-remote", "--", &remote, "refs/meta/main"])
                    .run_str()
                    .ok()
                    .and_then(|o| o.split_whitespace().next().map(str::to_owned))
                    .filter(|o| is_oid(o)),
            };
        let about_remote = match &advertised {
            None => "the remote's tip could not be listed".to_owned(),
            Some(a) => {
                let here = self.repo.has_object(a).unwrap_or(false);
                let same = tip == Some(a.as_str());
                let below = here && self.is_ancestor(a, pushed).unwrap_or(false);
                let needs = if here {
                    self.repo
                        .git()
                        .args([
                            "rev-list",
                            "--objects",
                            "--missing=print",
                            "--no-object-names",
                            pushed,
                            "--not",
                            a,
                        ])
                        .env("GIT_NO_LAZY_FETCH", "1")
                        .run_str()
                        .map(|o| {
                            let lines: Vec<&str> = o.lines().collect();
                            format!(
                                "{} object(s) to send against it, {} of them not here",
                                lines.len(),
                                lines.iter().filter(|l| l.starts_with('?')).count()
                            )
                        })
                        .unwrap_or_else(|e| format!("rev-list failed: {e}"))
                } else {
                    "not here".to_owned()
                };
                format!(
                    "the remote's refs/meta/main is {a} ({}, {}, {}; {needs})",
                    if here {
                        "present here"
                    } else {
                        "NOT present here"
                    },
                    if same {
                        "the tip this round merged onto"
                    } else {
                        "NOT the tip this round merged onto"
                    },
                    if below {
                        "an ancestor of the pushed commit"
                    } else {
                        "NOT an ancestor of the pushed commit"
                    },
                )
            }
        };
        format!("{base}; {about_remote}")
    }

    fn push_diagnosis_base(&self, pushed: &str, tip: Option<&str>, stderr: &str) -> String {
        let named = unreadable_object(stderr);
        let readable = named.as_deref().map(|o| {
            // Not `git cat-file -t`: git before 2.44 asks the promisor for
            // an object it lacks (18 s a time on vex's runners).
            let read = match self.repo.has_object(o) {
                Ok(true) => "present".to_owned(),
                Ok(false) => "unreadable (not in this clone's object database)".to_owned(),
                Err(e) => format!("unreadable ({})", e.to_string().replace('\n', " ")),
            };
            // A loose object file git cannot read is corrupt or still
            // being written; none at all means the object was never here.
            let loose = self
                .repo
                .common_git_dir()
                .map(|d| d.join("objects").join(&o[..2]).join(&o[2..]))
                .ok()
                .and_then(|p| std::fs::metadata(p).ok().map(|m| m.len()));
            match loose {
                Some(n) => format!("{read}; a loose object file of {n} bytes exists"),
                None => format!("{read}; no loose object file"),
            }
        });
        let tip_complete = tip.map(|t| {
            self.repo
                .git()
                .args(["ls-tree", "-r", "-d", "--full-tree", t])
                .env("GIT_NO_LAZY_FETCH", "1")
                .run()
                .is_ok()
        });
        let missing_all = self
            .repo
            .git()
            .args([
                "rev-list",
                "--objects",
                "--missing=print",
                "--no-object-names",
                pushed,
            ])
            .env("GIT_NO_LAZY_FETCH", "1")
            .run_str()
            .map(|o| o.lines().filter(|l| l.starts_with('?')).count());
        format!(
            "object {}: {}; the tip's tree is {}; {} object(s) of the pushed commit are not here",
            named.as_deref().unwrap_or("?"),
            readable.as_deref().unwrap_or("?"),
            match tip_complete {
                Some(true) => "complete",
                Some(false) => "INCOMPLETE",
                None => "absent",
            },
            missing_all
                .map(|n| n.to_string())
                .unwrap_or_else(|_| "?".to_owned())
        )
    }

    /// Whether `remote_ref` on `remote` is no longer at `tip` (resolves
    /// standard local-path remotes in-process via `gix`, falling back to one
    /// `git ls-remote` round trip for non-local or non-standard remotes).
    fn remote_tip_moved(
        &self,
        remote: &str,
        remote_ref: &str,
        tip: Option<&str>,
    ) -> Result<bool, GitError> {
        if let Some(now) =
            crate::gix_read::ls_remote_local_ref(self.repo.root(), remote, remote_ref)
        {
            return Ok(now.as_deref() != tip);
        }
        let out = self
            .repo
            .git()
            .args(["ls-remote", "--", remote, remote_ref])
            .run_str()?;
        let now = out
            .lines()
            .find_map(|l| l.split_whitespace().next())
            .filter(|o| is_oid(o))
            .map(str::to_owned);
        Ok(now.as_deref() != tip)
    }

    /// The values of `ours` (the local metadata commit's tree) a push would
    /// send whose blobs are not here even after fetching them (in one batch)
    /// from the metadata remote they came from (`remote` when there is
    /// none): every value whose blob this clone never fetched, or with
    /// `on_theirs` only those `theirs` (the remote's tip, when it has one)
    /// does not hold (a commit on top of it sends nothing it holds). Split
    /// into the ones the remote said it does not have (deleted there, and
    /// not a value of `theirs`) and the others, with why their fetch failed.
    /// Fast-path verification for an incremental non-rewrite push (`tip` is an
    /// ancestor of `local`): diffs `tip..local` directly and returns `Ok(true)`
    /// iff no value key outside `deleted_here` was removed and every added or
    /// modified blob OID is locally present. Returns `Ok(false)` to fall back
    /// to the full `snapshot_keys` + `unsendable` path on any deletion outside
    /// `deleted_here`, non-regular mode, non-canonical path, or missing blob.
    /// Combined incremental push validation and pack missing-object collection
    /// in a single `gix` ODB open + `diff_tree_pair` pass.
    ///
    /// Returns `(true, Some((local, missing)))` when `local` is a linear chain
    /// (<= 16 commits) above `tip`, no value outside `deleted_here` was
    /// removed, and every added/modified blob is locally present; falls back
    /// to [`Self::incremental_push_check`] (returning `(ok, None)`) on merge
    /// commits or longer chains.
    fn incremental_push_check_and_missing(
        &self,
        tip: &str,
        local: &str,
        deleted_here: &BTreeSet<Key>,
    ) -> Result<IncrementalPushCheck, GitError> {
        let Some((raw, all_new_present, missing)) =
            crate::gix_read::incremental_push_diff_and_missing(self.repo.root(), tip, local)
        else {
            return Ok((self.incremental_push_check(tip, local, deleted_here)?, None));
        };
        if !all_new_present {
            return Ok((false, None));
        }
        let Some(changes) = Self::tree_changes(&raw) else {
            return Ok((false, None));
        };
        let mut base_cache: HashMap<(TargetType, String), String> = HashMap::new();
        for ([status, old_mode, new_mode, _new_oid], path) in changes {
            if (status == "A" || status == "M") && new_mode == "100644" {
                continue;
            }
            if status == "D" && old_mode == "100644" {
                match Self::classify_change_cached(
                    status,
                    old_mode,
                    new_mode,
                    path,
                    &mut base_cache,
                ) {
                    Ok(None) | Ok(Some((_, true))) => continue,
                    Ok(Some((key, false))) if deleted_here.contains(&key) => continue,
                    _ => return Ok((false, None)),
                }
            }
            return Ok((false, None));
        }
        Ok((true, Some((local.to_owned(), missing))))
    }

    fn incremental_push_check(
        &self,
        tip: &str,
        local: &str,
        deleted_here: &BTreeSet<Key>,
    ) -> Result<bool, GitError> {
        if !self.is_ancestor(tip, local)? {
            return Ok(false);
        }
        let Some(raw) = crate::gix_read::diff_commits_raw(self.repo.root(), Some(tip), local)
        else {
            return Ok(false);
        };
        let Some(changes) = Self::tree_changes(&raw) else {
            return Ok(false);
        };
        let mut base_cache: HashMap<(TargetType, String), String> = HashMap::new();
        let mut changed_oids: BTreeSet<String> = BTreeSet::new();
        for ([status, old_mode, new_mode, new_oid], path) in changes {
            if (status == "A" || status == "M") && new_mode == "100644" {
                changed_oids.insert(new_oid.to_owned());
            } else if status == "D" && old_mode == "100644" {
                match Self::classify_change_cached(
                    status,
                    old_mode,
                    new_mode,
                    path,
                    &mut base_cache,
                ) {
                    Ok(None) | Ok(Some((_, true))) => {}
                    Ok(Some((key, false))) if deleted_here.contains(&key) => {}
                    _ => return Ok(false),
                }
            } else {
                return Ok(false);
            }
        }
        if changed_oids.is_empty() {
            return Ok(true);
        }
        let here = self.present(&changed_oids)?;
        Ok(here.len() == changed_oids.len())
    }

    /// Changed-subtree `push.pre_check` when [`Self::incremental_push_check_and_missing`]
    /// did not already prove the push clean (e.g. first push with `tip == None`,
    /// `--rewrite-history`, or a commit with lost values to restore).
    ///
    /// Returns:
    /// - `Ok(true)` when deletion safety (including restoring any lost values)
    ///   and local blob presence are completely proven without full-tree
    ///   `snapshot_keys` walks.
    /// - `Err(e)` when pushing would still delete a remote value not in
    ///   `deleted_here` (exact same error format as the full check) or when
    ///   restoring lost values fails.
    /// - `Ok(false)` (fail-closed) on any non-regular mode, unparseable path,
    ///   unreadable tree, or locally-missing blob that needs the full
    ///   `snapshot_keys` + `unsendable` fetch/gone handling.
    #[allow(clippy::too_many_arguments)]
    fn subtree_diff_push_pre_check(
        &self,
        local_ref: &str,
        local: &mut String,
        tip: Option<&str>,
        remote_name: &str,
        remote_ref: &str,
        deleted_here: &BTreeSet<Key>,
        rewrite_now: bool,
        report: &mut Report,
        cached_push_missing: &mut Option<(String, BTreeSet<String>)>,
    ) -> Result<bool, GitError> {
        let Some(tip) = tip else {
            // First push (`tip == None`): verify every tree & blob in `local`
            // exists locally in one ODB walk, skipping full `snapshot_keys`
            // + `vci_tree_listing` writes (and skipping `push_missing_objects`
            // when `local` is a root commit).
            let Some((all_present, is_root)) =
                crate::gix_read::all_commit_tree_objects_present(self.repo.root(), local)
            else {
                return Ok(false);
            };
            if !all_present {
                return Ok(false);
            }
            if is_root {
                *cached_push_missing = Some((local.clone(), BTreeSet::new()));
            }
            return Ok(true);
        };

        // Diff only changed subtrees between `tip` and `local` (identical
        // subtree OIDs short-circuit in O(1) inside `diff_tree_pair`).
        let scan_diff = |cur_local: &str| -> Option<(BTreeMap<Key, String>, BTreeSet<String>)> {
            let raw = crate::gix_read::diff_commits_raw(self.repo.root(), Some(tip), cur_local)?;
            let changes = Self::tree_changes_with_old(&raw)?;
            let mut base_cache: HashMap<(TargetType, String), String> = HashMap::new();
            let mut lost: BTreeMap<Key, String> = BTreeMap::new();
            let mut changed_new_oids: BTreeSet<String> = BTreeSet::new();
            for ([status, old_mode, new_mode, old_oid, new_oid], path) in changes {
                if (status == "A" || status == "M") && new_mode == "100644" {
                    if !is_oid(new_oid) {
                        return None;
                    }
                    changed_new_oids.insert(new_oid.to_owned());
                } else if status == "D" && old_mode == "100644" {
                    match Self::classify_change_cached(
                        status,
                        old_mode,
                        new_mode,
                        path,
                        &mut base_cache,
                    ) {
                        Ok(None) | Ok(Some((_, true))) => {}
                        Ok(Some((key, false))) => {
                            if !deleted_here.contains(&key) {
                                if !is_oid(old_oid) {
                                    return None;
                                }
                                lost.insert(key, old_oid.to_owned());
                            }
                        }
                        Err(_) => return None,
                    }
                } else {
                    return None;
                }
            }
            Some((lost, changed_new_oids))
        };

        let Some((lost, mut changed_new_oids)) = scan_diff(local) else {
            return Ok(false);
        };
        if !lost.is_empty() {
            let (restored, note) =
                self.restore_lost_values(local_ref, local, &lost, remote_name, remote_ref)?;
            report.note(note);
            *local = restored;
            let Some((still_lost, updated_new_oids)) = scan_diff(local) else {
                return Ok(false);
            };
            if let Some(first) = still_lost.keys().next() {
                return Err(GitError::Meta(format!(
                    "pushing would delete {} value(s) of {remote_name}'s {remote_ref} that this store never deleted (first: {} {}); not pushing",
                    still_lost.len(),
                    target_label(&first.to_target()),
                    first.key
                )));
            }
            changed_new_oids = updated_new_oids;
        }

        if rewrite_now {
            // A parentless rewrite commit sends its entire tree: every tree &
            // blob in `local` must be present locally.
            return Ok(matches!(
                crate::gix_read::all_commit_tree_objects_present(self.repo.root(), local),
                Some((true, _))
            ));
        }

        if changed_new_oids.is_empty() {
            return Ok(true);
        }
        let here = self.present(&changed_new_oids)?;
        Ok(here.len() == changed_new_oids.len())
    }

    fn unsendable(
        &self,
        remote: &str,
        ours: &KeySnapshot,
        theirs: Option<&KeySnapshot>,
        on_theirs: bool,
    ) -> Result<Unsendable, GitError> {
        let sent_already: BTreeSet<&String> = theirs
            .filter(|_| on_theirs)
            .map(|t| {
                t.value_blobs
                    .values()
                    .chain(t.tombstone_blobs.values())
                    .collect()
            })
            .unwrap_or_default();
        let need: BTreeSet<String> = ours
            .value_blobs
            .values()
            .chain(ours.tombstone_blobs.values())
            .filter(|o| !sent_already.contains(o))
            .cloned()
            .collect();
        let here = self.present(&need)?;
        let missing: BTreeSet<String> = need.difference(&here).cloned().collect();
        let mut out = Unsendable::default();
        if missing.is_empty() {
            return Ok(out);
        }
        let from = self.value_remote().unwrap_or_else(|_| remote.to_owned());
        let list: Vec<&String> = missing.iter().collect();
        let mut why: BTreeMap<&String, String> = BTreeMap::new();
        if let Err(e) = self.fetch_blobs(&from, &list) {
            let e = e.to_string();
            if is_unavailable_object(&e) && list.len() > 1 && list.len() <= 100 {
                // One object the server does not have fails the whole
                // batch: ask for each alone to tell which.
                for o in &list {
                    if let Err(e) = self.fetch_objects(&from, &[o]) {
                        why.insert(o, e.to_string());
                    }
                }
            } else {
                why.extend(list.iter().map(|o| (*o, e.clone())));
            }
        }
        let now = self.present(&missing)?;
        for (k, o) in &ours.value_blobs {
            if !missing.contains(o) || now.contains(o) {
                continue;
            }
            let reason = why.get(o).cloned();
            let held_there = theirs.is_some_and(|t| t.values.contains(k));
            if !held_there && reason.as_deref().is_some_and(is_unavailable_object) {
                out.gone.push(k.clone());
            } else {
                out.stuck.push((k.clone(), reason));
            }
        }
        if out.gone.is_empty() && out.stuck.is_empty() {
            // A deletion record's blob is what is missing.
            if let Some(o) = missing.iter().find(|o| !now.contains(*o)) {
                return Err(GitError::Meta(format!(
                    "a deletion record of the local metadata ({o}) is not here and {from} did not serve it{}",
                    why.get(o).map(|w| format!(": {w}")).unwrap_or_default()
                )));
            }
        }
        Ok(out)
    }

    /// A commit without parents holding `local`'s tree (`local` itself when
    /// it has none); no ref moves (see [`AttestStore::push_impl`]). Its
    /// message names `local` ([`REWRITE_SOURCE`], 2.10), so that a clone
    /// killed after the push landed, before its local metadata commit moved
    /// to it, merges what follows on it (see
    /// [`AttestStore::rewritten_base`]).
    fn orphan_commit(&self, local: &str) -> Result<String, GitError> {
        let info = crate::gix_read::commit_info(self.repo.root(), local).flatten();
        let tree = match info {
            Some(ref i) if i.parents.is_empty() => return Ok(local.to_owned()),
            Some(i) => i.tree,
            None => {
                let parents = self
                    .repo
                    .git()
                    .args(["rev-list", "--parents", "-n", "1", local])
                    .run_str()?;
                if parents.split_whitespace().count() == 1 {
                    return Ok(local.to_owned());
                }
                let tree = self
                    .repo
                    .git()
                    .args(["rev-parse", "--verify"])
                    .arg(format!("{local}^{{tree}}"))
                    .run()?;
                parse_oid(&tree)?
            }
        };
        let msg = format!("{REWRITE_MESSAGE}\n\n{REWRITE_SOURCE}: {local}\n");
        let commit = match crate::gix_read::write_commit(
            self.repo.root(),
            &tree,
            &[],
            &msg,
            now_ms() / 1000,
        ) {
            Some(c) => c,
            None => {
                let mut git = self
                    .repo
                    .git()
                    .args(["commit-tree", "--no-gpg-sign", &tree, "-m", REWRITE_MESSAGE])
                    .arg("-m")
                    .arg(format!("{REWRITE_SOURCE}: {local}"));
                for (k, v) in IDENTITY {
                    git = git.env(k, v);
                }
                parse_oid(&git.run()?)?
            }
        };
        if self.known_complete(local) {
            self.mark_complete(&commit);
        }
        Ok(commit)
    }

    /// Rewrite `local_ref` as a single commit with `local`'s tree on top of
    /// `tip` (git-meta keeps metadata history linear). A no-op when `local`
    /// already is such a commit.
    fn rebase_onto(
        &self,
        local_ref: &str,
        local: &str,
        tip: &str,
    ) -> Result<Option<String>, GitError> {
        let info = crate::gix_read::commit_info(self.repo.root(), local).flatten();
        let (tree, message) = match info {
            Some(ref i) if i.parents.len() == 1 && i.parents[0] == tip => return Ok(None),
            Some(i) => (i.tree, i.message),
            None => {
                let parents = self
                    .repo
                    .git()
                    .args(["rev-list", "--parents", "-n", "1", local])
                    .run_str()?;
                let parents: Vec<&str> = parents.split_whitespace().skip(1).collect();
                if parents == [tip] {
                    return Ok(None);
                }
                let tree = self
                    .repo
                    .git()
                    .args(["rev-parse", "--verify"])
                    .arg(format!("{local}^{{tree}}"))
                    .run()?;
                let tree = parse_oid(&tree)?;
                let message = self
                    .repo
                    .git()
                    .args(["log", "-1", "--format=%B", local])
                    .run_str()?;
                (tree, message)
            }
        };
        let msg = if message.trim().is_empty() {
            "git-meta: serialize"
        } else {
            message.as_str()
        };
        let commit = match crate::gix_read::write_commit(
            self.repo.root(),
            &tree,
            &[tip],
            msg,
            now_ms() / 1000,
        ) {
            Some(c) => c,
            None => {
                let mut git = self.repo.git().args([
                    "commit-tree",
                    "--no-gpg-sign",
                    &tree,
                    "-p",
                    tip,
                    "-m",
                    msg,
                ]);
                for (k, v) in IDENTITY {
                    git = git.env(k, v);
                }
                parse_oid(&git.run()?)?
            }
        };
        self.cas_ref(
            local_ref,
            Some(&commit),
            local,
            "vci: rebase metadata for push",
        )?;
        // `local`'s tree exactly: complete/covered when it was (2.7.32: this is
        // the commit a job's cache leaves as the local metadata commit, and
        // every job restoring the cache walked its tree, 1.9 s on vex).
        let complete = self.known_complete(local);
        let covered = self.covered_commit().as_deref() == Some(local);
        if complete || covered {
            self.record_post_materialize_meta(
                complete.then_some(commit.as_str()),
                covered.then_some(commit.as_str()),
            );
        }
        Ok(Some(commit))
    }
}

/// The `url:` of a `.git-meta` file (`None` when the file does not exist).
pub fn read_setup_url(path: &Utf8Path) -> Result<Option<String>, GitError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("url:") else {
            continue;
        };
        let v = rest.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(v)
            .trim();
        if !v.is_empty() {
            return Ok(Some(v.to_owned()));
        }
    }
    Err(GitError::NoMetaRemote(format!(
        "{path} has no `url:` entry"
    )))
}

/// Sleep a random duration in `[base, base + min(base * 2^attempt, cap))` ms,
/// so contending writers spread out instead of retrying in lockstep.
fn backoff(attempt: u32, base_ms: u64, cap_ms: u64) {
    use std::hash::{BuildHasher, Hasher};
    // RandomState is seeded randomly per instance: a dependency-free RNG.
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let window = (base_ms << attempt.min(10)).min(cap_ms).max(1);
    std::thread::sleep(Duration::from_millis(base_ms + random % window));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_paths_name_values_and_tombstones() {
        let c = |p: &str| classify_key_parts(&p.split('/').collect::<Vec<_>>());
        assert_eq!(
            c("vci:attestation/ab12/cd34/ef56/__value"),
            PathKey::Value("vci:attestation:ab12:cd34:ef56".into())
        );
        assert_eq!(
            c("__tombstones/vci:attestation/ab12/cd34/ef56/__deleted"),
            PathKey::Tombstone("vci:attestation:ab12:cd34:ef56".into())
        );
        for other in [
            "__value",
            "k/__set/member",
            "k/__list/0",
            "k/__tombstones/member",
            "__tombstones/__deleted",
            "k/__tombstones/x/__value",
        ] {
            assert_eq!(c(other), PathKey::Other, "{other}");
        }
    }

    #[test]
    fn diff_tree_records() {
        let (a, b) = ("1".repeat(40), "2".repeat(40));
        let raw = format!(
            ":100644 100644 {a} {b} M\0path/src/a.ts/__target__/k/__value\0:000000 100644 {z} {b} A\0project/k/__value\0",
            z = "0".repeat(40)
        );
        let got = AttestStore::tree_changes(raw.as_bytes()).unwrap();
        assert_eq!(
            got,
            vec![
                (
                    ["M", "100644", "100644", b.as_str()],
                    &b"path/src/a.ts/__target__/k/__value"[..]
                ),
                (
                    ["A", "000000", "100644", b.as_str()],
                    &b"project/k/__value"[..]
                ),
            ]
        );
        assert_eq!(AttestStore::tree_changes(b"").unwrap(), vec![]);
        for bad in [
            &b"100644 100644 a b M\0p\0"[..],
            b":100644 100644 a b\0p\0",
            b":100644 100644 a b M\0",
        ] {
            assert_eq!(AttestStore::tree_changes(bad), None);
        }
    }

    #[test]
    fn changed_entries_read_like_git_meta() {
        let key = attestation_key(&"ab".repeat(32), "0123456789abcdef", &"cd".repeat(32));
        let target = Target::path("src/a.test.ts");
        let value = git_meta_lib::tree_paths::tree_path(&target, &key).unwrap();
        let deleted = git_meta_lib::tree_paths::tombstone_path(&target, &key).unwrap();
        let k = Key {
            target_type: TargetType::Path,
            target_value: "src/a.test.ts".into(),
            key: key.clone(),
        };
        let c = |st, old, new, p: &str| AttestStore::classify_change(st, old, new, p.as_bytes());
        assert_eq!(
            c("A", "000000", "100644", &value),
            Ok(Some((k.clone(), false)))
        );
        assert_eq!(
            c("M", "100644", "100644", &value),
            Ok(Some((k.clone(), false)))
        );
        assert_eq!(
            c("D", "100644", "000000", &value),
            Ok(Some((k.clone(), false)))
        );
        assert_eq!(
            c("A", "000000", "100644", &deleted),
            Ok(Some((k.clone(), true)))
        );
        assert_eq!(
            c("D", "100644", "000000", &deleted),
            Ok(Some((k.clone(), true)))
        );
        let project = git_meta_lib::tree_paths::tree_path(&Target::project(), "owner").unwrap();
        assert_eq!(
            c("A", "000000", "100644", &project),
            Ok(Some((
                Key {
                    target_type: TargetType::Project,
                    target_value: String::new(),
                    key: "owner".into(),
                },
                false
            )))
        );
        // git-meta's parse skips a path that names no target.
        assert_eq!(c("A", "000000", "100644", "README"), Ok(None));
        // Everything else is merged by git-meta.
        for (st, old, new, p) in [
            ("A", "000000", "100755", value.as_str()),
            ("A", "000000", "120000", value.as_str()),
            ("T", "100644", "120000", value.as_str()),
            ("M", "100755", "100644", value.as_str()),
            ("A", "000000", "100644", "project/meta/filter/__set/0123"),
            ("A", "000000", "100644", "project/notes/__list/0001-ab"),
            ("A", "000000", "100644", "project/__x/__value"),
            ("A", "000000", "100644", "project/k"),
            ("A", "000000", "100644", "path/ab/__target__/k/__value"),
            (
                "A",
                "000000",
                "100644",
                "path/~src/a.test.ts/__target__/k/__value",
            ),
        ] {
            assert!(c(st, old, new, p).is_err(), "{st} {old} {new} {p}");
        }
        assert!(
            AttestStore::classify_change("A", "000000", "100644", b"project/k\xff/__value")
                .is_err()
        );
    }

    #[test]
    fn a_prefix_upper_bound_is_above_every_key_of_the_prefix_and_no_other() {
        assert_eq!(
            prefix_upper("vci:run-state:").as_deref(),
            Some("vci:run-state;")
        );
        assert_eq!(prefix_upper("a\u{D7FF}").as_deref(), Some("a\u{E000}"));
        assert_eq!(prefix_upper(""), None);
        assert_eq!(prefix_upper("a\u{10FFFF}"), None);
        let p = "vci:run-state:ab:";
        let u = prefix_upper(p).unwrap();
        for k in [
            "vci:run-state:ab:",
            "vci:run-state:ab:ff",
            "vci:run-state:ab:\u{10FFFF}",
        ] {
            assert!(k >= p && k < u.as_str(), "{k}");
        }
        for k in [
            "vci:run-state:ab",
            "vci:run-state:ab;",
            "vci:run-state:ac:",
            "vci:run-state:a",
        ] {
            assert!(!(k >= p && k < u.as_str()), "{k}");
        }
    }

    /// 2.10.0: the run-state lookup is a range of the (target, key) index on
    /// git-meta's own schema. It was a `substr` test of every `project`
    /// row's key (`SEARCH ... (target_type=? AND target_value=?)`), 3 ms a
    /// lookup on vex's 32,358 rows and 4.1 s for a plan that asked for its
    /// 1,117 runs.
    #[test]
    fn the_run_state_lookup_is_a_key_range_of_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(dir.path().canonicalize().unwrap()).unwrap();
        let out = std::process::Command::new("git")
            .current_dir(&root)
            .args(["init", "-q"])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success());
        let repo = Repo::discover(&root).unwrap();
        let st = AttestStore::new(&repo);
        st.put("src/a.test.ts", "0123456789abcdef", &"1".repeat(64), b"{}")
            .unwrap();
        let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
        let plan: Vec<String> = db
            .prepare(&format!("EXPLAIN QUERY PLAN {RUN_STATE_KEYS_SQL}"))
            .unwrap()
            .query_map(
                rusqlite::params!["project", "vci:run-state:", "vci:run-state;"],
                |r| r.get::<_, String>(3),
            )
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|d| d.contains("key>? AND key<?")),
            "not a key range: {plan:?}"
        );
        assert!(
            !plan.iter().any(|d| d.contains("TEMP B-TREE")),
            "sorted apart from the index: {plan:?}"
        );
    }

    /// The fallback of the geometric repack (2.11) merges the small packs
    /// into one, keeps every object they held (one no ref reaches too:
    /// 2.2.2's `-a -d` deleted such a value), keeps a promisor pack a
    /// promisor pack, and leaves a large pack and a kept one alone.
    #[test]
    fn the_fallback_merges_only_the_small_packs_and_keeps_every_object() {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(dir.path().canonicalize().unwrap()).unwrap();
        let git = |args: &[&str], input: Option<&str>| -> String {
            use std::io::Write;
            let mut c = std::process::Command::new("git");
            c.current_dir(&root)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut ch = c.spawn().unwrap();
            if let Some(i) = input {
                ch.stdin.take().unwrap().write_all(i.as_bytes()).unwrap();
            }
            let out = ch.wait_with_output().unwrap();
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        git(&["init", "-q"], None);
        let base = git(
            &["commit-tree", &git(&["mktree"], Some("")), "-m", "base"],
            None,
        );
        git(&["update-ref", "refs/heads/main", &base], None);
        let packdir = root.join(".git/objects/pack");
        let packs = || -> Vec<Utf8PathBuf> {
            let mut v: Vec<Utf8PathBuf> = std::fs::read_dir(&packdir)
                .unwrap()
                .flatten()
                .filter_map(|e| Utf8PathBuf::from_path_buf(e.path()).ok())
                .filter(|p| p.extension() == Some("pack"))
                .collect();
            v.sort();
            v
        };
        // Five small packs of one value each (none reachable from a ref),
        // the second a promisor pack, the third kept.
        let mut values = Vec::new();
        for i in 0..5 {
            let v = git(
                &["hash-object", "-w", "--stdin"],
                Some(&format!("value {i}")),
            );
            let before = packs();
            git(
                &["pack-objects", "-q", packdir.join("pack").as_str()],
                Some(&format!("{v}\n")),
            );
            let new = packs().into_iter().find(|p| !before.contains(p)).unwrap();
            if i == 1 {
                std::fs::write(new.with_extension("promisor"), b"").unwrap();
            }
            if i == 2 {
                std::fs::write(new.with_extension("keep"), b"").unwrap();
            }
            values.push(v);
        }
        git(&["prune-packed"], None);
        assert_eq!(packs().len(), 5);
        let repo = Repo::discover(&root).unwrap();
        let store = AttestStore::new(&repo);
        assert_eq!(store.merge_small_packs().unwrap(), 4);
        let after = packs();
        assert_eq!(after.len(), 2, "{after:?}");
        let promisors = after
            .iter()
            .filter(|p| p.with_extension("promisor").exists())
            .count();
        assert_eq!(promisors, 1, "the merged pack is a promisor pack");
        for v in &values {
            assert_eq!(git(&["cat-file", "-t", v], None), "blob", "{v} was lost");
        }
        // Nothing left to merge: one small pack and a kept one.
        assert_eq!(store.merge_small_packs().unwrap(), 0);
    }

    /// 2.6.2: a stored value whose blob the object database lacks (an
    /// interrupted fetch, a refetch) is unreadable without restarting `git
    /// cat-file` for every such value: "missing" keeps the process, and once
    /// the process has died (git before 2.44 dies trying the promisor), the
    /// values the database holds are known and the others fail at once.
    #[test]
    fn values_missing_from_the_object_database_do_not_restart_cat_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(dir.path().canonicalize().unwrap()).unwrap();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}");
        };
        run(&["init", "-q"]);
        std::fs::write(root.join("a"), "a").unwrap();
        run(&["add", "a"]);
        run(&["commit", "-q", "-m", "a"]);
        let repo = Repo::discover(&root).unwrap();
        let st = AttestStore::new(&repo);
        let ids: Vec<String> = (0..6).map(|i| format!("src/t{i}.test.ts")).collect();
        for (i, id) in ids.iter().enumerate() {
            let v = format!("{{\"v\":{i}}}");
            st.put(
                id,
                "0123456789abcdef",
                &format!("{:064x}", i + 1),
                v.as_bytes(),
            )
            .unwrap();
        }
        // As a fetch leaves them: each value a blob the row names. The
        // first three name blobs the object database lacks.
        let db = rusqlite::Connection::open(root.join(".git/git-meta.sqlite")).unwrap();
        let rows: Vec<(i64, String)> = db
            .prepare("SELECT rowid, value FROM metadata WHERE key LIKE 'vci:attestation:%' ORDER BY rowid")
            .unwrap()
            .query_map([], |x| Ok((x.get(0)?, x.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), ids.len());
        for (n, (rowid, value)) in rows.iter().enumerate() {
            let raw: String = serde_json::from_str(value).unwrap_or(value.clone());
            let oid = if n < 3 {
                format!("{:040x}", n + 1)
            } else {
                let out = std::process::Command::new("git")
                    .current_dir(&root)
                    .args(["hash-object", "-w", "--stdin"])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .and_then(|mut c| {
                        use std::io::Write as _;
                        c.stdin.take().unwrap().write_all(raw.as_bytes())?;
                        c.wait_with_output()
                    })
                    .unwrap();
                String::from_utf8(out.stdout).unwrap().trim().to_owned()
            };
            db.execute(
                "UPDATE metadata SET value = ?1, is_git_ref = 1 WHERE rowid = ?2",
                rusqlite::params![oid, rowid],
            )
            .unwrap();
        }
        drop(db);
        let missing: BTreeSet<String> = {
            let r = st.reader().unwrap();
            ids.iter()
                .filter(|id| r.candidates(id).unwrap()[0].error.is_some())
                .cloned()
                .collect()
        };
        assert_eq!(missing.len(), 3, "{missing:?}");
        // In-process `gix` reads present and missing values without starting `git cat-file`.
        {
            let r = st.reader().unwrap();
            for id in &ids {
                let c = r.candidates(id).unwrap();
                assert_eq!(
                    c[0].error.is_some(),
                    missing.contains(id),
                    "{id}: {:?}",
                    c[0].error
                );
            }
            assert!(
                r.blobs.borrow().is_none(),
                "gix served every read without starting git cat-file"
            );
        }
        // Fallback `git cat-file` path: one process serves every read, and if
        // it dies the present values are learnt once without restarting it for
        // missing values.
        let r = st.reader().unwrap();
        *r.gix_blobs.borrow_mut() = Some(None);
        for id in &ids {
            let c = r.candidates(id).unwrap();
            assert_eq!(
                c[0].error.is_some(),
                missing.contains(id),
                "{id}: {:?}",
                c[0].error
            );
        }
        assert!(
            r.blobs.borrow().is_some(),
            "one git cat-file served every read"
        );
        assert!(r.present.borrow().is_none());
        // A process that died: the present values are learnt once, and a
        // missing one then fails without a new process.
        if let Some(c) = r.blobs.borrow_mut().as_mut() {
            let _ = c.child.kill();
            let _ = c.child.wait();
        }
        assert!(
            r.candidates(&ids[4]).unwrap()[0].error.is_some(),
            "the dead process"
        );
        assert!(
            r.present.borrow().is_some(),
            "learnt after the process died"
        );
        assert!(r.blobs.borrow().is_none());
        assert!(r.candidates(&ids[0]).unwrap()[0].error.is_some());
        assert!(
            r.blobs.borrow().is_none(),
            "no process started for a missing value"
        );
        assert!(
            r.candidates(&ids[5]).unwrap()[0].error.is_none(),
            "a present value still reads"
        );
    }

    #[test]
    fn tombstone_blob_ids_are_git_metas() {
        let t = Tombstone {
            timestamp: 1792185565887,
            email: "test@example.com".into(),
        };
        // `printf '{"timestamp":1792185565887,"email":"test@example.com"}' | git hash-object --stdin`
        let id = "d23a30604540207f251a99661cfbc79cd5a5fb72";
        assert_eq!(tombstone_blob_id(&t, id).as_deref(), Some(id));
        assert_eq!(tombstone_blob_id(&t, &"ab".repeat(32)), None);
    }

    /// vci-store's `target_label` (every backend's `by.target`) is
    /// git-meta's `Target` label for every unit.
    #[test]
    fn target_label_parity() {
        for id in [
            ".",
            "a",
            "ab",
            "abc",
            "rs#lib",
            "src/a.test.ts",
            "/abs",
            "a//b",
            "a/./b",
            "../x",
            "a/../b",
            "rust/core#test:it",
            "x\0y",
        ] {
            assert_eq!(
                vci_store::key::target_label(id),
                target_label(&target_for(id)),
                "{id:?}"
            );
        }
    }

    /// vci-store's argument checks word their errors as vci-git's do.
    #[test]
    fn invalid_wording_parity() {
        for s in ["XYZ", "0123456789ABCDEF", "0123456789abcdeg", ""] {
            assert_eq!(
                vci_store::key::check_signer(s).unwrap_err().to_string(),
                validate::signer_id(s).unwrap_err().to_string(),
                "{s:?}"
            );
        }
        for s in ["XYZ", "a", "AB", "a/b", &"a".repeat(129)] {
            assert_eq!(
                vci_store::key::check_hex("storage_key", s)
                    .unwrap_err()
                    .to_string(),
                validate::hex_id("storage_key", s).unwrap_err().to_string(),
                "{s:?}"
            );
        }
        assert!(vci_store::key::check_signer("0123456789abcdef").is_ok());
        assert!(vci_store::key::check_hex("input root", "ab").is_ok());
    }

    #[test]
    fn targets() {
        let p = |id: &str| target_label(&target_for(id));
        assert_eq!(p("src/b.test.ts"), "path:src/b.test.ts");
        assert_eq!(p("demo/go-app/pkg"), "path:demo/go-app/pkg");
        assert_eq!(p("rust#lib"), "path:rust");
        assert_eq!(p("rust#test:it"), "path:rust");
        // git-meta cannot hold these as path targets.
        for id in [".", ".#lib", "rs#lib", "a", "go", ""] {
            assert_eq!(p(id), "project", "{id}");
        }
    }

    #[test]
    fn serializable_targets() {
        assert!(valid_target(&TargetType::Project, ""));
        assert!(valid_target(&TargetType::Path, "src/a.ts"));
        assert!(valid_target(&TargetType::Commit, "abc123"));
        assert!(!valid_target(&TargetType::Path, "ab"));
        assert!(!valid_target(&TargetType::Commit, "€12"));
        assert!(!valid_target(&TargetType::Path, "a\0bc"));
    }

    #[test]
    fn setup_file() {
        let t = tempfile::tempdir().unwrap();
        let p = Utf8PathBuf::from_path_buf(t.path().join(".git-meta")).unwrap();
        assert_eq!(read_setup_url(&p).unwrap(), None);
        std::fs::write(
            &p,
            "# metadata\nurl: \"git@github.com:o/r.git\"\ndepth: 5\n",
        )
        .unwrap();
        assert_eq!(
            read_setup_url(&p).unwrap().as_deref(),
            Some("git@github.com:o/r.git")
        );
        std::fs::write(&p, "depth: 5\n").unwrap();
        assert!(read_setup_url(&p).is_err());
    }

    #[test]
    fn config_env_overrides_fingerprint_and_invalidate() {
        let stamp_of = |pairs: &[(&str, &str)]| -> Option<Vec<u8>> {
            let mut out = Vec::new();
            push_config_env_overrides(&mut out, |k| {
                pairs
                    .iter()
                    .find(|(ek, _)| *ek == k)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            })?;
            Some(out)
        };
        let empty = stamp_of(&[]).unwrap();
        let quote_false = stamp_of(&[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.quotePath"),
            ("GIT_CONFIG_VALUE_0", "false"),
        ])
        .unwrap();
        let quote_true = stamp_of(&[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.quotePath"),
            ("GIT_CONFIG_VALUE_0", "true"),
        ])
        .unwrap();
        let with_params = stamp_of(&[("GIT_CONFIG_PARAMETERS", "'remote.meta.url=x'")]).unwrap();
        assert_ne!(empty, quote_false);
        assert_ne!(quote_false, quote_true);
        assert_ne!(empty, with_params);
        assert_eq!(stamp_of(&[("GIT_CONFIG_COUNT", "bad")]), None);
        assert_eq!(stamp_of(&[("GIT_CONFIG_COUNT", "257")]), None);
    }

    #[test]
    fn finish_and_compact_incremental_vacuum_leaves_zero_wal_and_normal_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@example.com"]);
        std::fs::write(root.join("README.md"), "hi\n").unwrap();
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-q", "-m", "init"]);

        let repo = Repo::discover(&root).unwrap();
        let store = AttestStore::new(&repo);
        let db_path = store.db_path().unwrap();
        AttestStore::init_fresh_store_wal(&db_path).unwrap();

        // Put the DB into `auto_vacuum = INCREMENTAL` mode and seed > 18 MiB of
        // rows so deleting them inside a batch crosses `sqlite_vacuum_plan`'s
        // 16 MiB + 25% freelist threshold.
        {
            let db = rusqlite::Connection::open(&db_path).unwrap();
            db.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
                .unwrap();
            let tx = db.unchecked_transaction().unwrap();
            let payload = format!("\"{}\"", "A".repeat(64 * 1024));
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO metadata \
                         (target_type, target_value, key, value, value_type, last_timestamp, is_git_ref, is_promised) \
                         VALUES ('project', '', ?1, ?2, 'string', 1, 0, 0)",
                    )
                    .unwrap();
                for i in 0..320usize {
                    stmt.execute(rusqlite::params![
                        manifest_key(&format!("{i:064x}")),
                        payload
                    ])
                    .unwrap();
                }
            }
            tx.commit().unwrap();
            let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        clear_thread_sqlite_caches_for_root(&root);

        let batch = store.batch().unwrap();
        let keys: Vec<String> = (0..320usize).map(|i| format!("{i:064x}")).collect();
        for k in &keys {
            store.remove_manifest(k).unwrap();
        }
        let (_warnings, outcome) = batch.finish_and_compact().unwrap();

        match outcome {
            BatchCompactOutcome::Done(Some((before, after))) => {
                assert!(
                    after < before,
                    "incremental_vacuum should shrink DB: before={before} after={after}"
                );
            }
            other => panic!("expected Done(Some((before, after))), got {other:?}"),
        }

        // WAL must be truncated to 0 B (or absent) and integrity check must pass.
        let wal_path = format!("{db_path}-wal");
        let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert_eq!(wal_len, 0, "WAL must be 0 B after finish_and_compact");

        // Verify the stashed RW connection restored `PRAGMA synchronous = NORMAL`
        // when normal sync mode is active.
        if store_sync_mode() == "NORMAL" {
            let sync_val: i64 = SHARED_RW.with(|cell| {
                cell.borrow()
                    .as_ref()
                    .expect("stashed RW conn")
                    .conn
                    .pragma_query_value(None, "synchronous", |r| r.get(0))
                    .unwrap()
            });
            assert_eq!(sync_val, 1, "synchronous must be restored to NORMAL (1)");
        }

        clear_thread_sqlite_caches_for_root(&root);
        let check_db = rusqlite::Connection::open(&db_path).unwrap();
        let integrity: String = check_db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
    }

    #[test]
    fn hydrate_units_with_objects_r2_memoization_and_invalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = Utf8PathBuf::from_path_buf(tmp.path().join("bare.git")).unwrap();
        let work = Utf8PathBuf::from_path_buf(tmp.path().join("work")).unwrap();
        let consumer = Utf8PathBuf::from_path_buf(tmp.path().join("consumer")).unwrap();
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let run_git = |dir: &Utf8Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} in {} failed: {}",
                args,
                dir,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&bare, &["init", "--bare", "-q"]);
        run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
        run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        run_git(&work, &["init", "-q", "-b", "main"]);
        run_git(&work, &["config", "user.name", "Test"]);
        run_git(&work, &["config", "user.email", "test@example.com"]);
        std::fs::write(work.join("a.txt"), "hello\n").unwrap();
        run_git(&work, &["add", "a.txt"]);
        run_git(&work, &["commit", "-q", "-m", "init"]);
        run_git(&work, &["remote", "add", "origin", bare.as_str()]);
        run_git(&work, &["push", "-q", "-u", "origin", "main"]);
        run_git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);

        // Publish two units' attestations + an object blob from `work`.
        let work_repo = Repo::discover(&work).unwrap();
        let work_store = AttestStore::new(&work_repo);
        let obj_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let signer_id = "0123456789abcdef";
        let storage_key = "fedcba9876543210";
        work_store
            .put(
                "tests/a.test.ts",
                signer_id,
                storage_key,
                br#"{"v":1,"unit":"a"}"#,
            )
            .unwrap();
        work_store
            .put(
                "tests/b.test.ts",
                signer_id,
                storage_key,
                br#"{"v":1,"unit":"b"}"#,
            )
            .unwrap();
        work_store
            .put_objects(&[(
                ObjectKind::Hdr,
                obj_id.to_owned(),
                r#"{"hdr":true}"#.to_owned(),
            )])
            .unwrap();
        work_store.push(Some("origin")).unwrap();

        // Clone lazily into `consumer` and fetch metadata only (rows are promised).
        run_git(
            &Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap(),
            &[
                "clone",
                "-q",
                "--no-local",
                "--filter=blob:none",
                bare.as_str(),
                consumer.as_str(),
            ],
        );
        let cons_repo = Repo::discover(&consumer).unwrap();
        let cons_store = AttestStore::new(&cons_repo);
        assert!(cons_store.fetch(Some("origin")).unwrap().found);

        // Mirror `vci plan`: main thread already holds a pooled RO connection
        // (opened during `passing_memos`) while the background R1 thread runs
        // `hydrate_units_with_objects`.
        let _ = cons_store.reader().unwrap().borrow_db().unwrap();

        // R1 on a background thread: hydrate unit A (+ beside objects/manifests
        // because small store), mirroring `vci plan`'s background R1 thread.
        let consumer_bg = consumer.clone();
        let h1 = std::thread::spawn(move || {
            let bg_repo = Repo::discover(&consumer_bg).unwrap();
            let bg_store = AttestStore::new(&bg_repo);
            let bg_objs: BTreeSet<&str> = [obj_id].into_iter().collect();
            bg_store
                .hydrate_units_with_objects(
                    ["tests/a.test.ts"],
                    |cands| (0..cands.len()).collect(),
                    &bg_objs,
                )
                .unwrap()
        })
        .join()
        .unwrap();
        assert_eq!(h1.error, None);
        assert!(h1.resolved >= 1);

        // Cache populated by the background R1 thread must be hit cross-thread
        // from the main thread's RO connection and show zero promised
        // objects/manifests, while unit B remains in `promised_units`.
        let objs: BTreeSet<&str> = [obj_id].into_iter().collect();
        let db_path = cons_store.db_path().unwrap();
        let stamp_after_r1 = {
            let reader = cons_store.reader().unwrap();
            let (_, db) = reader.borrow_db().unwrap().unwrap();
            hydrate_stamp_for_ro(&db).unwrap().0
        };
        let cached = lookup_hydrate_state(&db_path, &stamp_after_r1)
            .expect("R1 on background thread must populate HYDRATE_STATE_CACHE for main thread");
        assert!(!cached.manifests_promised);
        assert!(cached.promised_objects.is_empty());
        assert!(
            !cached
                .promised_units
                .iter()
                .any(|(_, _, tk)| tk == &vci_core::test_key("tests/a.test.ts"))
        );
        assert!(
            cached
                .promised_units
                .iter()
                .any(|(_, _, tk)| tk == &vci_core::test_key("tests/b.test.ts"))
        );

        // R2 for unit A (already hydrated) must hit the memoized cache with zero
        // SQLite fetches and return Hydration::default().
        let h2 = cons_store
            .hydrate_units_with_objects(
                ["tests/a.test.ts"],
                |cands| (0..cands.len()).collect(),
                &objs,
            )
            .unwrap();
        assert_eq!(h2, Hydration::default());

        // Hydrating an already-resolved object must also hit the memoized cache.
        let h_obj = cons_store.hydrate_objects([obj_id]).unwrap();
        assert_eq!(h_obj, Hydration::default());

        // External SQLite write (separate connection) changes the WAL/SHM or DB
        // change-counter stamp, invalidating the cached entry immediately.
        {
            let ext = rusqlite::Connection::open(&db_path).unwrap();
            ext.execute(
                "UPDATE metadata SET is_promised = 1 WHERE key LIKE 'vci:object:%'",
                [],
            )
            .unwrap();
        }
        let stamp_after_ext = {
            let reader = cons_store.reader().unwrap();
            let (_, db) = reader.borrow_db().unwrap().unwrap();
            hydrate_stamp_for_ro(&db).unwrap().0
        };
        assert_ne!(
            stamp_after_r1, stamp_after_ext,
            "external write must change cross-thread HydrateStamp"
        );
        assert!(
            lookup_hydrate_state(&db_path, &stamp_after_ext).is_none(),
            "cache must miss after external SQLite write"
        );

        // In-process store write (`put`) must also bump `HYDRATE_CACHE_EPOCH` and
        // invalidate any cached entry immediately.
        let h3 = cons_store
            .hydrate_units_with_objects(
                ["tests/b.test.ts"],
                |cands| (0..cands.len()).collect(),
                &objs,
            )
            .unwrap();
        assert_eq!(h3.error, None);
        assert!(h3.resolved >= 1);
        let stamp_before_put = {
            let reader = cons_store.reader().unwrap();
            let (_, db) = reader.borrow_db().unwrap().unwrap();
            hydrate_stamp_for_ro(&db).unwrap().0
        };
        assert!(lookup_hydrate_state(&db_path, &stamp_before_put).is_some());
        cons_store
            .put(
                "tests/c.test.ts",
                signer_id,
                storage_key,
                br#"{"v":1,"unit":"c"}"#,
            )
            .unwrap();
        assert!(
            lookup_hydrate_state(&db_path, &stamp_before_put).is_none(),
            "in-process store write must invalidate HYDRATE_STATE_CACHE"
        );
    }

    #[test]
    fn hydrate_cache_isolated_across_concurrent_other_repo_invalidations() {
        let target_path = Utf8PathBuf::from("/tmp/vci-test-isolated-target.sqlite");
        let stamp = HydrateStamp {
            file_id: Some((1, 1)),
            db_len: 4096,
            db_change_counter: 7,
            wal_state: None,
            shm_hdr: None,
        };
        let read_epoch = hydrate_epoch_for(&target_path).unwrap();

        // Simulate parallel tests invalidating and inserting other repos'
        // hydrate entries between `read_epoch` sample and `store_hydrate_state`.
        for i in 0..32 {
            let other = Utf8PathBuf::from(format!("/tmp/vci-test-other-{i}.sqlite"));
            invalidate_hydrate_cache(Some(&other));
            let ep = hydrate_epoch_for(&other).unwrap();
            store_hydrate_state(
                &other,
                ep,
                CachedHydrateState::new(
                    stamp.clone(),
                    BTreeSet::new(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                ),
            );
        }

        // Storing `target_path` with its earlier `read_epoch` must still succeed
        // because none of the other paths' invalidations bumped `target_path`.
        store_hydrate_state(
            &target_path,
            read_epoch,
            CachedHydrateState::new(
                stamp.clone(),
                BTreeSet::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        );
        assert!(
            lookup_hydrate_state(&target_path, &stamp).is_some(),
            "other-repo invalidations must not block or evict target_path"
        );

        // Invalidating `target_path` itself must still clear it immediately
        // and reject a stale `read_epoch` write.
        invalidate_hydrate_cache(Some(&target_path));
        assert!(lookup_hydrate_state(&target_path, &stamp).is_none());
        store_hydrate_state(
            &target_path,
            read_epoch,
            CachedHydrateState::new(
                stamp.clone(),
                BTreeSet::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        );
        assert!(
            lookup_hydrate_state(&target_path, &stamp).is_none(),
            "stale read_epoch for target_path must not publish after self-invalidation"
        );
    }

    #[test]
    fn serialize_changed_fails_closed_on_unrecorded_drop_both_with_and_without_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let work = Utf8PathBuf::from_path_buf(tmp.path().join("work")).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&work)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {:?}", out.stderr);
        };
        run_git(&["init", "-q", "-b", "main"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@example.com"]);
        std::fs::write(work.join("a.txt"), "hi\n").unwrap();
        run_git(&["add", "a.txt"]);
        run_git(&["commit", "-q", "-m", "init"]);

        let repo = Repo::discover(&work).unwrap();
        let store = AttestStore::new(&repo);
        let e = store
            .put(
                "src/a.rs",
                "0123456789abcdef",
                "1111111111111111111111111111111111111111111111111111111111111111",
                br#"{"v":1}"#,
            )
            .unwrap();
        store
            .put(
                "src/a.rs",
                "0123456789abcdef",
                "2222222222222222222222222222222222222222222222222222222222222222",
                br#"{"v":2}"#,
            )
            .unwrap();
        let mut sess = None;
        let local_ref = "refs/meta/local/main";
        let (_, first_oid, _) = store
            .serialize_checked(&mut sess, local_ref, None, None, None, true)
            .unwrap();
        let prev = first_oid.expect("first serialize writes commit");

        // Delete row directly from SQLite WITHOUT inserting a tombstone.
        let db_path = store.db_path().unwrap();
        {
            let conn = rusqlite::Connection::open(db_path.as_std_path()).unwrap();
            let lm: i64 = conn
                .query_row(
                    "SELECT COALESCE(last_materialized, 0) FROM sync_state",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute(
                "DELETE FROM metadata WHERE target_type = 'path' AND target_value = 'src/a.rs' AND key = ?1",
                [&e.key],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO metadata_log (target_type, target_value, key, value, value_type, operation, email, timestamp) \
                 VALUES ('path', 'src/a.rs', ?1, '', '', 'rm', 'test@example.com', ?2)",
                rusqlite::params![&e.key, lm + 10],
            )
            .unwrap();
        }
        // 1. Incremental path (`last_materialized` set) MUST return Ok(None) (fail-closed).
        let fast_inc = store
            .serialize_changed(&mut sess, local_ref, Some(&prev), None, None)
            .unwrap();
        assert!(
            fast_inc.is_none(),
            "incremental serialize_changed must fail closed on unrecorded drop"
        );
        // 2. Full-diff path (`last_materialized = NULL`) MUST also return Ok(None) (fail-closed).
        {
            let conn = rusqlite::Connection::open(db_path.as_std_path()).unwrap();
            conn.execute(
                "UPDATE sync_state SET last_materialized = NULL WHERE id = 1",
                [],
            )
            .unwrap();
        }
        let fast_null = store
            .serialize_changed(&mut sess, local_ref, Some(&prev), None, None)
            .unwrap();
        assert!(
            fast_null.is_none(),
            "NULL-marker serialize_changed must fail closed on unrecorded drop"
        );
        // 3. `serialize_checked` must refuse the unrecorded drop via `check_serialization`.
        let err = store
            .serialize_checked(&mut sess, local_ref, Some(&prev), None, None, true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("would drop") && err.contains("no deletion record"),
            "expected check_serialization refusal, got: {err}"
        );
    }
}
