//! git-meta as a [`vci_store::AttestationStore`]: the store every vci has
//! used so far, behind the trait every backend implements.
//!
//! [`GitMetaStore`] delegates to [`AttestStore`], whose behaviour and messages
//! are unchanged, and adds what the trait asks of a store shared by many
//! threads: a pool of [`Reader`]s (a reader owns a SQLite connection and a
//! `git cat-file` process, so it is `Send` but not `Sync`). Each concurrent
//! caller takes one reader from the pool and gives it back, so a plan's
//! verifying threads keep one reader each, as the plan's own per-thread
//! readers did before.
//!
//! Pool rules:
//!
//! * a reader opened while the repository has no git-meta store
//!   ([`Reader::has_store`] false) is dropped, never pooled: it would read
//!   nothing for the rest of the process, even after a fetch creates the
//!   store;
//! * the pool is emptied after every [`AttestationStore::prefetch`],
//!   [`Exchange::fetch`] and [`Exchange::push`]: a reader keeps a
//!   `git cat-file` process, and what it learnt about the object database,
//!   from before the download;
//! * a reader in use while the pool is emptied is dropped when it comes
//!   back.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use git_meta_lib::{Target, TargetType};
use gix::objs::Find as _;
use vci_core::ObjectKind;
use vci_store::key::object_key;
use vci_store::select::Selection;
use vci_store::{
    AttestationStore, BackendFactory, BatchEnd, Caps, EMPTY_VALUE, Exchange, FetchOutcome,
    Hydration, MAX_OBJECTS_ANSWER, ManifestRef, NOT_FETCHED, NewAttestation, NewObject,
    OBJECT_GRACE, ObjectSize, OpenContext, Prefetch, PushMode, PushOutcome, StoreError,
    StoreStatus, StoredEnvelope, StoredManifest, StoredObject, WriteBatch, key,
};

use crate::GitError;
use crate::meta::{AttestStore, BatchGuard, ObjectRow, ObjectSizeRow, Reader, now_ms};
use crate::repo::Repo;

/// The backend's name ([`AttestationStore::kind`]).
const KIND: &str = "git-meta";

/// Where the attestations are exchanged ([`Exchange::exchange_point`]).
const EXCHANGE_POINT: &str = "refs/meta/main";

impl From<GitError> for StoreError {
    /// [`GitError::Invalid`] becomes [`StoreError::Invalid`] field for field;
    /// every other error is kept whole as [`StoreError::Backend`], so its
    /// text is unchanged and [`StoreError::downcast_backend`] gets it back
    /// (for example [`GitError::NoMetaRemote`]).
    fn from(e: GitError) -> Self {
        match e {
            GitError::Invalid {
                what,
                value,
                reason,
            } => StoreError::Invalid {
                what,
                value,
                reason,
            },
            other => StoreError::Backend(Box::new(other)),
        }
    }
}

/// The readers not in use, and the pool's generation: emptying the pool
/// starts a new one, and a reader taken out in an older generation is not
/// put back.
#[derive(Default)]
struct Pool {
    generation: u64,
    readers: Vec<Reader>,
}

/// The attestation store of one repository, kept by git-meta in
/// `<common git dir>/git-meta.sqlite` (`.git/git-meta.sqlite`, shared by
/// every linked worktree since 2.7.33: [`AttestStore::store_path`]) and
/// exchanged on `refs/meta/main` (see [`crate::meta`]). One value serves
/// every thread of a process.
pub struct GitMetaStore {
    repo: Repo,
    readers: Mutex<Pool>,
}

impl std::fmt::Debug for GitMetaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitMetaStore")
            .field("root", &self.repo.root())
            .field("pooled_readers", &self.pooled_readers())
            .finish()
    }
}

impl GitMetaStore {
    /// The store of `repo`. Nothing is opened or created until it is used.
    pub fn new(repo: Repo) -> Self {
        GitMetaStore {
            repo,
            readers: Mutex::new(Pool::default()),
        }
    }

    /// The repository whose store this is.
    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    /// The concrete git-meta store, for what the trait does not cover
    /// (`vci init`'s remote set-up, the e2e helpers).
    pub fn attest_store(&self) -> AttestStore<'_> {
        AttestStore::new(&self.repo)
    }

    /// How many readers the pool holds now (for tests).
    #[doc(hidden)]
    pub fn pooled_readers(&self) -> usize {
        self.pool().readers.len()
    }

    fn pool(&self) -> MutexGuard<'_, Pool> {
        self.readers.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run `f` with a reader from the pool (or a new one), and give the
    /// reader back afterwards when it read a store and `f` succeeded.
    fn with_reader<T>(
        &self,
        f: impl FnOnce(&Reader) -> Result<T, GitError>,
    ) -> Result<T, StoreError> {
        let (generation, pooled) = {
            let mut pool = self.pool();
            (pool.generation, pool.readers.pop())
        };
        let reader = match pooled {
            Some(r) => r,
            None => self.attest_store().reader()?,
        };
        let out = f(&reader);
        if out.is_ok() && reader.has_store() {
            let mut pool = self.pool();
            if pool.generation == generation {
                pool.readers.push(reader);
            }
        }
        Ok(out?)
    }

    /// Drop every pooled reader (after a download: see the module docs).
    fn refresh_readers(&self) {
        let old = {
            let mut pool = self.pool();
            pool.generation += 1;
            std::mem::take(&mut pool.readers)
        };
        // Their `git cat-file` processes end outside the lock.
        drop(old);
    }

    /// The stored objects the orphan rule would remove now, among `among`
    /// (every object when `None`): first every attestation not fetched yet
    /// is fetched (any of them could name an object: a run's records are
    /// stored on every path target), then every value is read once and the
    /// ids they name collected (`AttestStore::referenced_objects`); an
    /// object no record names, put more than [`OBJECT_GRACE`] ago, goes.
    /// One that cannot be decided keeps every object (an empty answer), as
    /// `orphan_manifests` does. State objects are in no signed field, so
    /// they are never orphans here: `prune_state_objects` removes them.
    fn orphans(&self, among: Option<&BTreeSet<&str>>) -> Result<Vec<ObjectRow>, StoreError> {
        let st = self.attest_store();
        let hydrated = st.hydrate_attestations();
        self.refresh_readers();
        hydrated?;
        let Some(referenced) = st.referenced_objects(false)? else {
            return Ok(Vec::new());
        };
        self.orphans_with_referenced(&referenced, among)
    }

    /// Filter the store's current object rows against an already-computed set
    /// of `referenced` object ids, applying the non-state and [`OBJECT_GRACE`]
    /// rules without re-reading every attestation value.
    fn orphans_with_referenced(
        &self,
        referenced: &BTreeSet<String>,
        among: Option<&BTreeSet<&str>>,
    ) -> Result<Vec<ObjectRow>, StoreError> {
        let cutoff = now_ms().saturating_sub(millis(OBJECT_GRACE));
        Ok(self
            .with_reader(Reader::object_rows)?
            .into_iter()
            .filter(|r| r.kind != ObjectKind::State)
            .filter(|r| r.put_at < cutoff)
            .filter(|r| !referenced.contains(&r.id))
            .filter(|r| among.is_none_or(|a| a.contains(r.id.as_str())))
            .collect())
    }

    /// List (and when `!dry_run`, remove in one write session) the orphan
    /// objects given an already-computed set of `referenced` object ids from
    /// a full-store attestation scan in this process. Queries the store's
    /// current object rows and applies [`OBJECT_GRACE`] and the non-state
    /// filter, avoiding a redundant second `reader.all` scan during
    /// `vci prune`.
    ///
    /// Returns `(orphan_ids, removed_count)` where `orphan_ids` is sorted
    /// and deduplicated and `removed_count` is `0` when `dry_run` is true.
    pub fn prune_orphan_objects_with_referenced(
        &self,
        referenced: &BTreeSet<String>,
        dry_run: bool,
    ) -> Result<(Vec<String>, usize), StoreError> {
        let rows = self.orphans_with_referenced(referenced, None)?;
        self.finish_orphan_prune(rows, dry_run)
    }

    /// List (and when `!dry_run`, remove in one write session) the orphan
    /// objects using a single full-store scan (`vci prune --objects`),
    /// avoiding a second scan inside [`AttestationStore::remove_objects`].
    pub fn prune_orphan_objects(&self, dry_run: bool) -> Result<(Vec<String>, usize), StoreError> {
        let rows = self.orphans(None)?;
        self.finish_orphan_prune(rows, dry_run)
    }

    fn finish_orphan_prune(
        &self,
        rows: Vec<ObjectRow>,
        dry_run: bool,
    ) -> Result<(Vec<String>, usize), StoreError> {
        let mut ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
        ids.sort();
        ids.dedup();
        if dry_run || rows.is_empty() {
            return Ok((ids, 0));
        }
        let keys: Vec<String> = rows.iter().map(|r| object_key(r.kind, &r.id)).collect();
        let removed = if keys.len() > 1 {
            self.with_batch(|st| st.remove_object_keys(keys))?
        } else {
            self.attest_store().remove_object_keys(keys)?
        };
        Ok((ids, removed))
    }

    /// Run a write closure inside a git-meta write batch (joining any outer
    /// batch already open on this thread), committing once when this call
    /// opens the outermost batch.
    fn with_batch<T>(
        &self,
        f: impl FnOnce(&AttestStore<'_>) -> Result<T, GitError>,
    ) -> Result<T, StoreError> {
        let st = self.attest_store();
        let guard = st.batch()?;
        let out = f(&st)?;
        let _warnings = guard.finish()?;
        Ok(out)
    }

    /// Scan every stored attestation in parallel (using per-worker `gix` ODB
    /// handles when eligible, falling back to [`AttestStore::list`]), running
    /// `f(state, &env, bytes)` on each record's decoded bytes without retaining
    /// `env.bytes` in memory.
    ///
    /// Returned envelopes are sorted by `(target, key)` (matching
    /// [`AttestationStore::read_all`]), with `env.bytes` empty and
    /// `env.error` populated identically to [`AttestationStore::read_all`].
    pub fn scan_all_with<S, T: Send>(
        &self,
        init: impl Fn() -> S + Sync,
        f: impl Fn(&mut S, &StoredEnvelope, &[u8]) -> T + Sync,
    ) -> Result<Vec<(StoredEnvelope, T)>, StoreError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "scan_all");
        if let Some(rows) = self.load_all_rows()?
            && let Some(done) =
                self.scan_rows_parallel(rows, &init, &|state, env, bytes| f(state, env, bytes))
        {
            return Ok(done);
        }
        let mut all = self.attest_store().list(None)?;
        all.iter_mut().for_each(settle);
        let mut state = init();
        Ok(all
            .into_iter()
            .map(|mut e| {
                let val = f(&mut state, &e, &e.bytes);
                e.bytes = Vec::new();
                (e, val)
            })
            .collect())
    }

    /// Load every attestation metadata row from SQLite without reading git
    /// blobs yet, returning `None` when the caller should fall back to
    /// [`AttestStore::list`].
    fn load_all_rows(&self) -> Result<Option<Vec<(StoredEnvelope, RawValue)>>, StoreError> {
        if crate::meta::reads_promised_blobs(self.repo.root())
            || crate::gix_read::has_scrubbed_git_env()
        {
            return Ok(None);
        }
        let db_path = self.attest_store().store_path()?;
        let Some(opened) = open_sqlite_readonly(&db_path) else {
            return Ok(None);
        };
        let Some(db) = opened else {
            return Ok(Some(Vec::new()));
        };
        let prefix = format!("{}:", key::KEY_PREFIX);
        let len = prefix.len() as i64;
        let Ok(mut stmt) = db.prepare(
            "SELECT target_type, target_value, key, value, value_type, is_git_ref, is_promised
             FROM metadata WHERE substr(key, 1, ?1) = ?2",
        ) else {
            return Ok(None);
        };
        let Ok(rows) = stmt.query_map(rusqlite::params![len, prefix], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, bool>(5)?,
                r.get::<_, bool>(6)?,
            ))
        }) else {
            return Ok(None);
        };
        let mut out = Vec::new();
        for row in rows {
            let Ok((ty, target_value, row_key, value, value_type, is_git_ref, is_promised)) = row
            else {
                return Ok(None);
            };
            let Ok(ty) = TargetType::from_str(&ty) else {
                continue;
            };
            if value_type != "string" {
                continue;
            }
            let Some((tk, signer, sk)) = key::parse_key(&row_key) else {
                continue;
            };
            let test_key = tk.to_owned();
            let signer = signer.to_owned();
            let storage_key = sk.to_owned();
            let target = if ty == TargetType::Project {
                Target::project()
            } else {
                Target::from_parts(ty, Some(target_value))
            };
            let hint = vci_store::parse_key_hint(&row_key);
            let env = StoredEnvelope {
                target: crate::meta::target_label(&target),
                key: row_key,
                test_key,
                signer,
                storage_key,
                issued: hint.as_ref().map(|h| h.issued),
                tree: hint.and_then(|h| h.tree),
                bytes: Vec::new(),
                error: None,
            };
            let raw = if is_promised {
                RawValue::Promised
            } else if is_git_ref {
                RawValue::Blob(value.trim().to_owned())
            } else {
                RawValue::Inline(value)
            };
            out.push((env, raw));
        }
        Ok(Some(out))
    }

    /// Decode `rows` across worker threads (each with its own `gix` ODB
    /// handle and decompression buffer) using dynamic work stealing. Returns
    /// `None` if an ODB error requires falling back to `git cat-file`.
    fn scan_rows_parallel<S, T: Send>(
        &self,
        rows: Vec<(StoredEnvelope, RawValue)>,
        init: &(impl Fn() -> S + Sync),
        f: &(impl Fn(&mut S, &mut StoredEnvelope, &[u8]) -> T + Sync),
    ) -> Option<Vec<(StoredEnvelope, T)>> {
        if rows.is_empty() {
            return Some(Vec::new());
        }
        let has_blobs = rows.iter().any(|(_, v)| matches!(v, RawValue::Blob(_)));
        let base_odb = if has_blobs {
            Some(open_odb(self.repo.root())?)
        } else {
            None
        };
        let total = rows.len();
        let workers = if total < 4 {
            1
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .min(total)
                .min(8)
        };
        let mut results: Vec<(StoredEnvelope, T)> = if workers <= 1 {
            let mut odb = base_odb;
            let mut buf = Vec::new();
            let mut str_scratch = String::new();
            let mut state = init();
            let mut out = Vec::with_capacity(total);
            for (mut env, raw) in rows {
                let val = process_raw_row(
                    &mut odb,
                    &mut buf,
                    &mut str_scratch,
                    &mut state,
                    &mut env,
                    raw,
                    f,
                )?;
                out.push((env, val));
            }
            out
        } else {
            let slots: Vec<Mutex<Option<(StoredEnvelope, RawValue)>>> =
                rows.into_iter().map(|r| Mutex::new(Some(r))).collect();
            let next = AtomicUsize::new(0);
            let fallback = AtomicBool::new(false);
            let chunks: Vec<Vec<(StoredEnvelope, T)>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        let mut odb = base_odb.clone();
                        let slots = &slots;
                        let next = &next;
                        let fallback = &fallback;
                        scope.spawn(move || {
                            let mut buf = Vec::new();
                            let mut str_scratch = String::new();
                            let mut state = init();
                            let mut local = Vec::new();
                            loop {
                                if fallback.load(Ordering::Relaxed) {
                                    break;
                                }
                                let idx = next.fetch_add(1, Ordering::Relaxed);
                                if idx >= slots.len() {
                                    break;
                                }
                                let Some((mut env, raw)) =
                                    slots[idx].lock().unwrap_or_else(|p| p.into_inner()).take()
                                else {
                                    continue;
                                };
                                match process_raw_row(
                                    &mut odb,
                                    &mut buf,
                                    &mut str_scratch,
                                    &mut state,
                                    &mut env,
                                    raw,
                                    f,
                                ) {
                                    Some(val) => local.push((env, val)),
                                    None => {
                                        fallback.store(true, Ordering::Relaxed);
                                        break;
                                    }
                                }
                            }
                            local
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("scan_rows_parallel worker panicked"))
                    .collect()
            });
            if fallback.load(Ordering::Relaxed) {
                return None;
            }
            let mut merged = Vec::with_capacity(total);
            for chunk in chunks {
                merged.extend(chunk);
            }
            merged
        };
        results.sort_by(|(a, _), (b, _)| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
        Some(results)
    }

    /// Remove the run-state links ([`vci_store::key::run_state_key`]) of
    /// runs no stored attestation's key carries the hint of any more: one
    /// range query of the links and, only when there is one, one of the
    /// attestation keys (values not read). Returns how many were removed.
    fn prune_run_state_links(&self) -> Result<usize, StoreError> {
        let all = format!("{}:", vci_store::RUN_STATE_PREFIX);
        let links = self.with_reader(|r| r.run_state_keys(&all))?;
        if links.is_empty() {
            return Ok(0);
        }
        let runs = self.with_reader(Reader::attestation_hints)?;
        let stale: Vec<String> = links
            .into_iter()
            .filter(|k| {
                vci_store::parse_run_state_key(k)
                    .is_some_and(|(_, h, _)| !runs.contains(&vci_store::hint_segment(&h)))
            })
            .collect();
        if stale.is_empty() {
            return Ok(0);
        }
        if stale.len() > 1 {
            self.with_batch(|st| st.remove_run_state_keys(stale))
        } else {
            Ok(self.attest_store().remove_run_state_keys(stale)?)
        }
    }
}

enum RawValue {
    Promised,
    Blob(String),
    Inline(String),
}

fn open_sqlite_readonly(path: &camino::Utf8Path) -> Option<Option<rusqlite::Connection>> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
        Ok(m) if m.len() == 0 => return Some(None),
        Ok(_) => {}
    }
    use rusqlite::OpenFlags;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let has_table = |c: &rusqlite::Connection| -> rusqlite::Result<bool> {
        c.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'metadata'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)
    };
    let try_open = |spec: &str| -> rusqlite::Result<(rusqlite::Connection, bool)> {
        let c = rusqlite::Connection::open_with_flags(spec, flags)?;
        c.busy_timeout(Duration::from_secs(5))?;
        let t = has_table(&c)?;
        Ok((c, t))
    };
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
    let opened = try_open(&uri(false))
        .or_else(|_| try_open(&uri(true)))
        .ok()?;
    Some(opened.1.then_some(opened.0))
}

fn open_odb(root: &camino::Utf8Path) -> Option<gix::OdbHandleArc> {
    let repo = gix::open_opts(root.as_std_path(), gix::open::Options::isolated()).ok()?;
    if repo.object_hash() != gix::hash::Kind::Sha1 {
        return None;
    }
    let mut odb = repo.objects.into_arc().ok()?;
    odb.refresh_never();
    Some(odb)
}

fn unwrap_stored_bytes<'a>(raw: &'a [u8], scratch: &'a mut String) -> &'a [u8] {
    match std::str::from_utf8(raw) {
        Ok(s) => {
            if !s
                .trim_start_matches([' ', '\t', '\n', '\r'])
                .starts_with('"')
            {
                return raw;
            }
            if let Ok(unwrapped) = serde_json::from_str::<String>(s) {
                *scratch = unwrapped;
                return scratch.as_bytes();
            }
            raw
        }
        Err(_) => {
            *scratch = String::from_utf8_lossy(raw).into_owned();
            if scratch
                .trim_start_matches([' ', '\t', '\n', '\r'])
                .starts_with('"')
                && let Ok(unwrapped) = serde_json::from_str::<String>(scratch)
            {
                *scratch = unwrapped;
            }
            scratch.as_bytes()
        }
    }
}

fn process_raw_row<S, T>(
    odb: &mut Option<gix::OdbHandleArc>,
    buf: &mut Vec<u8>,
    str_scratch: &mut String,
    state: &mut S,
    env: &mut StoredEnvelope,
    raw: RawValue,
    f: &(impl Fn(&mut S, &mut StoredEnvelope, &[u8]) -> T + Sync),
) -> Option<T> {
    match raw {
        RawValue::Promised => {
            env.set_error(NOT_FETCHED);
            Some(f(state, env, &[]))
        }
        RawValue::Inline(s) => {
            let bytes = unwrap_stored_bytes(s.as_bytes(), str_scratch);
            if bytes.is_empty() {
                env.set_error(EMPTY_VALUE);
                Some(f(state, env, &[]))
            } else {
                Some(f(state, env, bytes))
            }
        }
        RawValue::Blob(oid) => {
            let id = gix::ObjectId::from_hex(oid.as_bytes()).ok()?;
            let odb = odb.as_mut()?;
            buf.clear();
            match odb.try_find(&id, buf) {
                Ok(Some(data)) if data.kind == gix::objs::Kind::Blob => {
                    let bytes = unwrap_stored_bytes(data.data, str_scratch);
                    if bytes.is_empty() {
                        env.set_error(EMPTY_VALUE);
                        Some(f(state, env, &[]))
                    } else {
                        Some(f(state, env, bytes))
                    }
                }
                Ok(Some(data)) => {
                    env.set_error(format!("{oid} is a {} (expected blob)", data.kind));
                    Some(f(state, env, &[]))
                }
                Ok(None) => {
                    env.set_error(format!("blob {oid} is missing from the object database"));
                    Some(f(state, env, &[]))
                }
                Err(_) => None,
            }
        }
    }
}

/// `d` as milliseconds, saturating.
fn millis(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The trait's "either bytes or an error" for an entry a git-meta read
/// filled in: an error leaves no bytes, and empty bytes are
/// [`EMPTY_VALUE`] (vci never stores them).
fn settle(e: &mut StoredEnvelope) {
    match &e.error {
        Some(_) => e.bytes.clear(),
        None if e.bytes.is_empty() => e.set_error(EMPTY_VALUE),
        None => {}
    }
}

impl AttestationStore for GitMetaStore {
    fn kind(&self) -> &'static str {
        KIND
    }

    /// `.git/git-meta.sqlite` in the main worktree; in a linked one, the
    /// common git directory's store it shares (2.7.33), by its path.
    fn location(&self) -> String {
        match self.repo.linked_common() {
            Some(common) => format!(
                "{common}/git-meta.sqlite, shared by every worktree of the repository (exchanged on {EXCHANGE_POINT})"
            ),
            None => format!(".git/git-meta.sqlite (exchanged on {EXCHANGE_POINT})"),
        }
    }

    /// Lazy values, hints kept, format-3 objects kept as base64 string
    /// values; no listing columns (the hint is the key: STORE-V2 section
    /// 2.2).
    fn caps(&self) -> Caps {
        Caps::LOCAL
            .with_lazy_values(true)
            .with_hints(true)
            .with_objects(true)
    }

    fn status(&self) -> Result<StoreStatus, StoreError> {
        let exists = self.with_reader(|r| Ok(r.has_store()))?;
        Ok(if exists {
            StoreStatus::Ready {
                schema_version: None,
            }
        } else {
            StoreStatus::Absent {
                advice: "run `vci fetch`".to_owned(),
            }
        })
    }

    fn list_units(&self, test_ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
        self.with_reader(|r| {
            test_ids
                .iter()
                .map(|id| r.candidates_reading(id, |_| false))
                .collect()
        })
    }

    fn list_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
        self.with_reader(|r| r.all_reading(|_| false))
    }

    fn read_values(&self, envs: &mut [&mut StoredEnvelope]) -> Result<(), StoreError> {
        self.attest_store()
            .read_values(envs.iter_mut().map(|e| &mut **e))?;
        for e in envs.iter_mut() {
            settle(e);
        }
        Ok(())
    }

    fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, StoreError> {
        self.with_reader(|r| r.manifest(root))
    }

    fn manifest_roots(&self) -> Result<Vec<String>, StoreError> {
        self.with_reader(Reader::manifest_roots)
    }

    fn put(&self, att: &NewAttestation<'_>) -> Result<StoredEnvelope, StoreError> {
        att.validate()?;
        let target = match att.target.strip_prefix("path:") {
            Some(p) => Target::path(p),
            None => Target::project(),
        };
        let key = self.attest_store().put_keyed(
            &target,
            &att.test_key,
            att.signer,
            att.storage_key,
            att.hint,
            att.envelope,
        )?;
        Ok(att.stored(key))
    }

    fn put_manifest(&self, root: &str, bytes: &[u8]) -> Result<bool, StoreError> {
        vci_store::key::check_hex("input root", root)?;
        if bytes.is_empty() {
            return Err(StoreError::invalid("manifest", "", "must not be empty"));
        }
        Ok(self.attest_store().put_manifest(root, bytes)?)
    }

    fn remove(&self, doomed: Vec<StoredEnvelope>) -> Result<Vec<StoredEnvelope>, StoreError> {
        if doomed.is_empty() {
            return Ok(doomed);
        }
        if doomed.len() > 1 {
            self.with_batch(|st| st.remove_envelopes(doomed))
        } else {
            Ok(self.attest_store().remove_envelopes(doomed)?)
        }
    }

    fn remove_manifests(&self, roots: &[&str]) -> Result<usize, StoreError> {
        for root in roots {
            key::check_hex("input root", root)?;
        }
        if roots.is_empty() {
            return Ok(0);
        }
        if roots.len() > 1 {
            self.with_batch(|st| st.remove_manifests(roots.iter().copied()))
        } else {
            Ok(self
                .attest_store()
                .remove_manifests(roots.iter().copied())?)
        }
    }

    /// One listing of the object keys and one lookup per object held, on a
    /// pooled reader; the base64 text decoded here. An object not fetched
    /// yet (a lazy row: `Prefetch::Objects` first), whose blob is missing
    /// or whose text is not base64 is left out.
    fn get_objects(&self, ids: &[&str]) -> Result<Vec<StoredObject>, StoreError> {
        let mut wanted: Vec<&str> = Vec::with_capacity(ids.len());
        for id in ids {
            key::check_object_id(id)?;
            if !wanted.contains(id) {
                wanted.push(id);
            }
        }
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let texts = self.with_reader(|r| r.objects(&wanted))?;
        let mut out = Vec::with_capacity(texts.len());
        let mut total = 0usize;
        for (id, kind, text) in texts {
            let Ok(text) = text else {
                continue;
            };
            // Decoded, base64 is three quarters of the text: refused before
            // the decode allocates past the bound.
            if total + text.len() / 4 * 3 > MAX_OBJECTS_ANSWER {
                return Err(StoreError::invalid(
                    "objects",
                    &format!("{} ids", wanted.len()),
                    "the answer would be over the bound of one get_objects",
                ));
            }
            let Some(bytes) = std::str::from_utf8(&text)
                .ok()
                .and_then(|t| vci_store::object_from_base64(t).ok())
            else {
                continue;
            };
            total += bytes.len();
            out.push(StoredObject { id, kind, bytes });
        }
        Ok(out)
    }

    /// The object rows on a pooled reader (four index lookups an id, values
    /// not read), then one `git rev-list` and `git cat-file --batch-check`
    /// for the sizes of the fetched values kept as blobs (none fetched):
    /// held with [`vci_store::base64_decoded_bound`] of the text's length;
    /// held, size unknown, for a value not fetched yet (or a blob the
    /// object database lacks, or one whose size git cannot say); absent
    /// when no kind's row holds the id.
    fn object_sizes(&self, ids: &[&str]) -> Result<Vec<ObjectSize>, StoreError> {
        for id in ids {
            key::check_object_id(id)?;
        }
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self.with_reader(|r| r.object_size_rows(ids))?;
        let oids: BTreeSet<String> = rows
            .iter()
            .flatten()
            .filter_map(|r| match r {
                ObjectSizeRow::Blob(oid) => Some(oid.clone()),
                _ => None,
            })
            .collect();
        // Best effort: a size git cannot give is unknown, not an error.
        let blobs = self.attest_store().present_sizes(&oids).unwrap_or_default();
        Ok(rows
            .into_iter()
            .map(|r| match r {
                None => ObjectSize::Absent,
                Some(ObjectSizeRow::Inline(len)) => {
                    ObjectSize::Held(Some(vci_store::base64_decoded_bound(len)))
                }
                Some(ObjectSizeRow::Blob(oid)) => {
                    ObjectSize::Held(blobs.get(&oid).map(|n| vci_store::base64_decoded_bound(*n)))
                }
                Some(ObjectSizeRow::NotFetched | ObjectSizeRow::NotAString) => {
                    ObjectSize::Held(None)
                }
            })
            .collect())
    }

    /// Every object validated first (its id computed from its bytes), then
    /// `AttestStore::put_objects` with the base64 text of each: inside a
    /// batch on its connection, else through git-meta.
    fn put_objects(&self, objects: &[NewObject<'_>]) -> Result<usize, StoreError> {
        let mut items = Vec::with_capacity(objects.len());
        for o in objects {
            let id = o.validate()?;
            items.push((o.kind, id, vci_store::object_to_base64(o.bytes)));
        }
        Ok(self.attest_store().put_objects(&items)?)
    }

    /// The orphan rule applied at once ([`GitMetaStore::orphans`], which
    /// fetches every attestation not fetched yet and reads every value),
    /// then the orphans among `ids` deleted (tombstones, published by the
    /// next push). Inside a batch the scan reads the store as committed
    /// before the batch, so a record the batch removed still counts as a
    /// referrer: its objects go at a later call.
    fn remove_objects(&self, ids: &[&str]) -> Result<usize, StoreError> {
        for id in ids {
            key::check_object_id(id)?;
        }
        if ids.is_empty() {
            return Ok(0);
        }
        let among: BTreeSet<&str> = ids.iter().copied().collect();
        let keys: Vec<String> = self
            .orphans(Some(&among))?
            .iter()
            .map(|r| object_key(r.kind, &r.id))
            .collect();
        if keys.is_empty() {
            return Ok(0);
        }
        if keys.len() > 1 {
            self.with_batch(|st| st.remove_object_keys(keys))
        } else {
            Ok(self.attest_store().remove_object_keys(keys)?)
        }
    }

    /// [`GitMetaStore::orphans`] over every object, their ids sorted.
    fn orphan_objects(&self) -> Result<Vec<String>, StoreError> {
        let mut ids: Vec<String> = self.orphans(None)?.into_iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// Every state object whose row was last put or fetched here more than
    /// `older_than` ago, deleted whatever names it (values not read; the
    /// listing of the object keys on a pooled reader). Then the run-state
    /// links of runs that have no record left here (no attestation key
    /// carries their hint): a link outlives its state object while the
    /// run's records stay, so that the plan can say the state expired, and
    /// goes with the run's last record. Returns how many state objects
    /// were removed.
    fn prune_state_objects(&self, older_than: Duration) -> Result<usize, StoreError> {
        let cutoff = now_ms().saturating_sub(millis(older_than));
        let keys: Vec<String> = self
            .with_reader(Reader::object_rows)?
            .iter()
            .filter(|r| r.kind == ObjectKind::State && r.put_at < cutoff)
            .map(|r| object_key(r.kind, &r.id))
            .collect();
        let removed = if keys.is_empty() {
            0
        } else if keys.len() > 1 {
            self.with_batch(|st| st.remove_object_keys(keys))?
        } else {
            self.attest_store().remove_object_keys(keys)?
        };
        // Housekeeping: a link left behind costs a key, never a verdict, so
        // a failure here is not the prune's.
        let _ = self.prune_run_state_links();
        Ok(removed)
    }

    /// The state object of each record's run from the run-state links
    /// ([`vci_store::key::run_state_key`]): the key's hint and the shape
    /// give the link's prefix, and its first key the state id. One key
    /// lookup per distinct run, on a pooled reader; values not read (a link
    /// not fetched yet names its state as well). `None` for a record whose
    /// key has no hint or whose run wrote no link (a vci before 2.10).
    fn run_state_objects(
        &self,
        runs: &[vci_store::RunOf<'_>],
    ) -> Result<Vec<Option<String>>, StoreError> {
        let prefixes: Vec<Option<String>> = runs
            .iter()
            .map(|r| {
                let hint = vci_store::parse_key_hint(&r.record.key)?;
                key::is_object_id(r.shape).then(|| vci_store::run_state_prefix(r.shape, &hint))
            })
            .collect();
        let distinct: BTreeSet<&str> = prefixes.iter().flatten().map(String::as_str).collect();
        if distinct.is_empty() {
            return Ok(vec![None; runs.len()]);
        }
        let found: BTreeMap<&str, Option<String>> = self.with_reader(|r| {
            distinct
                .iter()
                .map(|p| {
                    let state = r.run_state_keys(p)?.into_iter().find_map(|k| {
                        vci_store::parse_run_state_key(&k).map(|(_, _, s)| s.to_owned())
                    });
                    Ok((*p, state))
                })
                .collect()
        })?;
        Ok(prefixes
            .iter()
            .map(|p| p.as_deref().and_then(|p| found.get(p).cloned().flatten()))
            .collect())
    }

    /// From keys alone (2.10.1 / 2.11): the objects of every run-object
    /// link (`vci:run-object:<hint>:<signer>:<kind>:<id>`, written by runs
    /// since 2.11 — covers hdr, tables, shape and state even when reused
    /// across commits, with zero git subprocesses) and every run-state link
    /// that carries the record's hint, on one pooled reader; and, only for
    /// older records with no run-object links, the objects the metadata
    /// commit that added the record added ([`AttestStore::objects_added_with`]).
    /// Best effort: a lookup that fails names nothing.
    fn run_objects(
        &self,
        records: &[&StoredEnvelope],
    ) -> Result<Vec<Vec<(ObjectKind, String)>>, StoreError> {
        let hints: Vec<Option<String>> = records
            .iter()
            .map(|r| vci_store::parse_key_hint(&r.key).map(|h| vci_store::hint_segment(&h)))
            .collect();
        if hints.iter().all(Option::is_none) {
            return Ok(vec![Vec::new(); records.len()]);
        }
        let (state_links, object_links) = self
            .with_reader(|r| {
                let state = r.run_state_keys(&format!("{}:", vci_store::RUN_STATE_PREFIX))?;
                let objs = r.run_object_links()?;
                Ok((state, objs))
            })
            .unwrap_or_default();
        let mut by_hint: BTreeMap<String, Vec<(ObjectKind, String)>> = BTreeMap::new();
        for k in &state_links {
            if let Some((shape, hint, state)) = vci_store::parse_run_state_key(k) {
                let objects = by_hint.entry(vci_store::hint_segment(&hint)).or_default();
                for o in [
                    (ObjectKind::Shape, shape.to_owned()),
                    (ObjectKind::State, state.to_owned()),
                ] {
                    if !objects.contains(&o) {
                        objects.push(o);
                    }
                }
            }
        }
        let mut by_hint_signer: BTreeMap<(String, String), Vec<(ObjectKind, String)>> =
            BTreeMap::new();
        for (k, _) in &object_links {
            if let Some((hint, signer, kind, id)) = vci_store::parse_run_object_key(k) {
                let objects = by_hint_signer
                    .entry((hint.to_owned(), signer.to_owned()))
                    .or_default();
                let o = (kind, id.to_owned());
                if !objects.contains(&o) {
                    objects.push(o);
                }
            }
        }
        let mut out: Vec<Vec<(ObjectKind, String)>> = Vec::with_capacity(records.len());
        let mut unlinked_indices: Vec<usize> = Vec::new();
        let mut unlinked_records: Vec<&StoredEnvelope> = Vec::new();
        for (i, (r, h)) in records.iter().zip(&hints).enumerate() {
            let mut objects: Vec<(ObjectKind, String)> = Vec::new();
            if let Some(h) = h {
                if let Some(linked) = by_hint_signer.get(&(h.clone(), r.signer.clone())) {
                    objects.extend(linked.iter().cloned());
                } else {
                    unlinked_indices.push(i);
                    unlinked_records.push(r);
                }
                if let Some(state_objs) = by_hint.get(h) {
                    for o in state_objs {
                        if !objects.contains(o) {
                            objects.push(o.clone());
                        }
                    }
                }
            }
            out.push(objects);
        }
        if !unlinked_records.is_empty() && by_hint_signer.is_empty() {
            let added = self.attest_store().objects_added_with(&unlinked_records);
            for (idx, objs) in unlinked_indices.into_iter().zip(added) {
                for o in objs {
                    if !out[idx].contains(&o) {
                        out[idx].push(o);
                    }
                }
            }
        }
        Ok(out)
    }

    /// A run-state link per distinct hint (inside the open batch, with the
    /// run's objects), so that [`AttestationStore::run_state_objects`]
    /// finds the run's state object from its records' keys.
    fn put_run_state(
        &self,
        shape: &str,
        hints: &[vci_store::KeyHint],
        state: &str,
    ) -> Result<usize, StoreError> {
        key::check_object_id(shape)?;
        key::check_object_id(state)?;
        let keys: BTreeSet<String> = hints
            .iter()
            .map(|h| vci_store::run_state_key(shape, h, state))
            .collect();
        let links: Vec<(String, String)> =
            keys.into_iter().map(|k| (k, state.to_owned())).collect();
        Ok(self.attest_store().put_run_state_links(&links)?)
    }

    /// A run-object link per hint and object (inside the open batch, with
    /// the run's objects and records), so that
    /// [`AttestationStore::collect_objects`] finds from keys alone which
    /// objects the run's records may name.
    fn put_run_objects(
        &self,
        hints: &[vci_store::KeyHint],
        signer: &str,
        objects: &[(ObjectKind, &str)],
    ) -> Result<usize, StoreError> {
        key::check_signer(signer)?;
        for (_, id) in objects {
            key::check_object_id(id)?;
        }
        let keys: BTreeSet<String> = hints
            .iter()
            .flat_map(|h| {
                objects
                    .iter()
                    .map(move |(k, id)| vci_store::run_object_key(h, signer, *k, id))
            })
            .collect();
        let keys: Vec<String> = keys.into_iter().collect();
        Ok(self.attest_store().put_run_object_links(&keys)?)
    }

    /// [`crate::gc::decide`] over the store's keys (one listing each of the
    /// attestation keys, the run links and the object rows, on a pooled
    /// reader), reading the values of the legacy records only when every
    /// one is here (local reads, at most [`crate::gc::LEGACY_READS_MAX`]);
    /// then what it chose removed, each only if its row was not written
    /// since the listing began ([`AttestStore::remove_project_keys_untouched`]).
    fn collect_objects(
        &self,
        state_older_than: Duration,
    ) -> Result<vci_store::Collected, StoreError> {
        let began = now_ms();
        let keys = self.with_reader(Reader::gc_keys)?;
        let ttl = i64::try_from(state_older_than.as_secs()).unwrap_or(i64::MAX);
        let d = crate::gc::decide(
            &keys,
            began / 1000,
            ttl,
            crate::gc::run_grace_secs(),
            |legacy| {
                let wanted: BTreeSet<&str> = legacy.iter().copied().collect();
                let read = self
                    .with_reader(|r| r.all_reading(|k| wanted.contains(k)))
                    .ok()?;
                let mut out = BTreeSet::new();
                for e in read.iter().filter(|e| wanted.contains(e.key.as_str())) {
                    if e.error.is_some() || e.bytes.is_empty() {
                        return None;
                    }
                    match key::record_object_refs(&e.bytes) {
                        key::ObjectRefs::Named(ids) => out.extend(ids),
                        key::ObjectRefs::FormatOne => {}
                        key::ObjectRefs::Unknown => return None,
                    }
                }
                Some(out)
            },
        );
        drop(keys);
        let mut d = d;
        let deferred = crate::gc::cap(&mut d, crate::gc::removals_max());
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "collect objects: list the keys and decide: {:.2}s ({} objects, {} state objects, {} links to remove)",
                (now_ms() - began) as f64 / 1000.0,
                d.objects.len(),
                d.state.len(),
                d.links.len()
            );
        }
        let st = self.attest_store();
        let mut out = vci_store::Collected {
            legacy: d.legacy,
            legacy_unread: d.legacy_unread,
            blocked: d.blocked,
            deferred,
            ..vci_store::Collected::default()
        };
        let (n, t) = st.remove_project_keys_untouched(d.objects, began)?;
        out.objects = n;
        out.touched += t;
        let (n, t) = st.remove_project_keys_untouched(d.state, began)?;
        out.state = n;
        out.touched += t;
        let (n, t) = st.remove_project_keys_untouched(d.links, began)?;
        out.links = n;
        out.touched += t;
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "collect objects: remove: {:.2}s",
                (now_ms() - began) as f64 / 1000.0
            );
        }
        self.refresh_readers();
        Ok(out)
    }

    /// git-meta's log rows older than the last materialization (or the
    /// one an open serialization journal recorded) and a day, then the
    /// free pages ([`AttestStore::compact_store`]). The pooled
    /// readers are dropped first: an open read keeps `VACUUM` from running.
    fn compact(&self) -> Result<Option<(u64, u64)>, StoreError> {
        self.refresh_readers();
        Ok(self.attest_store().compact_store()?.vacuumed)
    }

    /// One pooled reader and one targeted query per unit, values read with
    /// it (what `AttestStore::list(Some(id))` does), never the default's
    /// scan of every row plus a `git cat-file` per call: supersession calls
    /// this once per unit from worker threads.
    fn read_units(&self, test_ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
        let mut units = self.with_reader(|r| {
            test_ids
                .iter()
                .map(|id| r.candidates_reading(id, |_| true))
                .collect::<Result<Vec<_>, _>>()
        })?;
        units.iter_mut().flatten().for_each(settle);
        Ok(units)
    }

    /// Every record and its value in one pass (parallel `gix` blob reads when
    /// eligible, falling back to `AttestStore::list(None)`).
    fn read_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "reader.all");
        if let Some(rows) = self.load_all_rows()?
            && let Some(done) = self.scan_rows_parallel(rows, &|| (), &|_, env, bytes| {
                if env.error.is_none() {
                    env.bytes = bytes.to_vec();
                }
            })
        {
            return Ok(done.into_iter().map(|(e, ())| e).collect());
        }
        let mut all = self.attest_store().list(None)?;
        all.iter_mut().for_each(settle);
        Ok(all)
    }

    fn count(&self) -> Result<usize, StoreError> {
        self.with_reader(Reader::count)
    }

    fn manifests(&self, roots: &[&str]) -> Result<Vec<Option<StoredManifest>>, StoreError> {
        self.with_reader(|r| roots.iter().map(|root| r.manifest(root)).collect())
    }

    /// vci's supersession clean-up as it was (`drop_orphan_manifests`):
    /// first fetch the attestations not fetched yet that could reference
    /// one of `roots` ([`AttestStore::hydrate_manifest_referrers`]; the roots
    /// it cannot decide are kept), then read every attestation. One that is
    /// still not fetched cannot reference a decided root and is skipped; any
    /// other unreadable value, or a payload whose `manifestRef` is unknown,
    /// makes the answer empty.
    fn orphan_manifests(&self, roots: &[&str]) -> Result<Vec<String>, StoreError> {
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: BTreeSet<String> = roots.iter().map(|r| (*r).to_owned()).collect();
        let st = self.attest_store();
        let undecided = st.hydrate_manifest_referrers(&wanted);
        self.refresh_readers();
        let undecided = undecided?;
        let mut referenced = BTreeSet::new();
        for e in st.list(None)? {
            if e.not_fetched() {
                continue;
            }
            if e.error.is_some() {
                return Ok(Vec::new());
            }
            match vci_store::key::envelope_manifest_ref(&e.bytes) {
                ManifestRef::Root(r) => {
                    referenced.insert(r);
                }
                ManifestRef::Inline => {}
                ManifestRef::Unknown => return Ok(Vec::new()),
            }
        }
        Ok(wanted
            .difference(&referenced)
            .filter(|r| !undecided.contains(*r))
            .cloned()
            .collect())
    }

    /// Writes share one git-meta session and one store connection, and are
    /// one transaction on it (2.8): durable, and visible to other readers,
    /// once the batch finishes.
    fn batch(&self) -> Result<WriteBatch, StoreError> {
        Ok(WriteBatch::deferred(Box::new(GitBatch(
            self.attest_store().batch()?,
        ))))
    }

    /// The values not fetched yet that `what` names, in batched `git fetch`
    /// of object ids (`AttestStore::hydrate_*`); then the reader pool is
    /// emptied.
    fn prefetch(&self, what: Prefetch<'_>) -> Result<Hydration, StoreError> {
        let st = self.attest_store();
        let out = match what {
            Prefetch::Units {
                test_ids,
                choose: Some(choose),
            } => st.hydrate_units_choosing(test_ids.iter().copied(), |c| choose(c)),
            Prefetch::Units {
                test_ids,
                choose: None,
            } => st.hydrate_units(test_ids.iter().copied()),
            Prefetch::Manifests { roots } => st.hydrate_manifests(roots.iter().copied()),
            Prefetch::Attestations => st.hydrate_attestations(),
            Prefetch::Objects { ids } => {
                // The plan is reading objects whose blobs prefetch already
                // brought in. Hydrate is resolving those rows beside the
                // verdicts; waiting for the exchange lock here would put
                // that resolve back on the plan's critical path.
                if crate::meta::reads_promised_blobs(self.repo.root()) {
                    Ok(Hydration::default())
                } else {
                    st.hydrate_objects(ids.iter().copied())
                }
            }
            Prefetch::UnitsWithObjects {
                test_ids,
                choose,
                objects,
            } => {
                let objects: BTreeSet<&str> = objects
                    .iter()
                    .copied()
                    .filter(|id| key::is_object_id(id))
                    .collect();
                match choose {
                    Some(choose) => st.hydrate_units_with_objects(
                        test_ids.iter().copied(),
                        |c| choose(c),
                        &objects,
                    ),
                    None => st.hydrate_units_with_objects(
                        test_ids.iter().copied(),
                        |c| (0..c.len()).collect(),
                        &objects,
                    ),
                }
            }
            _ => Ok(Hydration::default()),
        };
        self.refresh_readers();
        Ok(out?)
    }

    fn prefetch_ahead(&self) -> Result<Hydration, StoreError> {
        let out = self.attest_store().prefetch_ahead()?;
        self.refresh_readers();
        Ok(out)
    }

    fn prefetch_ahead_notifying(
        &self,
        started: &(dyn Fn() + Sync),
    ) -> Result<Hydration, StoreError> {
        let out = self.attest_store().prefetch_ahead_notifying(started)?;
        self.refresh_readers();
        Ok(out)
    }

    fn begin_prefetch_advertisement(&self) {
        self.attest_store().begin_prefetch_advertisement();
    }

    /// Reads the store file ([`AttestStore::store_path`]) through once on a
    /// thread.
    fn warm(&self) {
        self.attest_store().warm_in_background();
    }

    fn passing_on(&self, tree16: &str) -> BTreeMap<String, String> {
        self.attest_store().passing_on(tree16)
    }

    fn remember_passing(&self, tree16: &str, items: &[(String, String)]) {
        self.attest_store().remember_passing(tree16, items);
    }

    fn flag(&self, name: &str) -> bool {
        self.attest_store().flag(name)
    }

    fn set_flag(&self, name: &str) {
        self.attest_store().set_flag(name);
    }

    /// `put_manifest seconds: session …, read current …, set …, stamp …`
    /// (since the process started), the line vci has always printed.
    fn timing_report(&self) -> Vec<String> {
        let pm = AttestStore::put_manifest_seconds();
        vec![format!(
            "put_manifest seconds: session {:.1}, read current {:.1}, set {:.1}, stamp {:.1}",
            pm[0], pm[1], pm[2], pm[3]
        )]
    }

    fn exchange(&self) -> Option<&dyn Exchange> {
        Some(self)
    }
}

impl Exchange for GitMetaStore {
    fn exchange_point(&self) -> &str {
        EXCHANGE_POINT
    }

    /// The remote's URL without credentials
    /// ([`vci_store::select::redact_credentials`]): a git remote's URL, not
    /// a store's, so its path is shown, where
    /// [`vci_store::select::redact`] hides a libSQL server's.
    fn remote_location(&self, remote: &str) -> Option<String> {
        self.attest_store()
            .remote_url(remote)
            .ok()
            .flatten()
            .map(|u| vci_store::select::redact_credentials(&u))
    }

    /// [`AttestStore::fetch`]; then the reader pool is emptied.
    fn fetch(&self, remote: Option<&str>) -> Result<FetchOutcome, StoreError> {
        let out = self.attest_store().fetch(remote);
        self.refresh_readers();
        Ok(out?)
    }

    /// [`AttestStore::fetch_ahead`]; then the reader pool is emptied.
    fn fetch_ahead(
        &self,
        remote: Option<&str>,
        ahead: &vci_store::ReadsAhead,
    ) -> Result<FetchOutcome, StoreError> {
        let out = self.attest_store().fetch_ahead(remote, Some(ahead));
        self.refresh_readers();
        Ok(out?)
    }

    /// [`AttestStore::push`], [`AttestStore::push_rewriting_history`] or
    /// [`AttestStore::push_rewriting_history_longer_than`]; then the
    /// reader pool is emptied.
    fn push(&self, remote: Option<&str>, mode: PushMode) -> Result<PushOutcome, StoreError> {
        let st = self.attest_store();
        let out = match mode {
            PushMode::Merge => st.push(remote),
            PushMode::RewriteHistory => st.push_rewriting_history(remote),
            PushMode::RewriteHistoryLongerThan(max) => {
                st.push_rewriting_history_longer_than(remote, max)
            }
            _ => {
                return Err(StoreError::Unsupported {
                    backend: KIND,
                    operation: "this kind of push",
                });
            }
        };
        self.refresh_readers();
        Ok(out?)
    }
}

/// An open git-meta write batch ([`AttestStore::batch`]): while it lives,
/// this thread's writes share one session and one store connection, in one
/// transaction.
struct GitBatch(BatchGuard);

impl BatchEnd for GitBatch {
    /// Commits the batch's transaction and stamps its writes, then closes
    /// the shared session and connection. Stamping fails only after the
    /// commit: a warning.
    fn finish(self: Box<Self>) -> Result<Vec<String>, StoreError> {
        Ok(self.0.finish()?)
    }
}

/// Opens the git-meta store of one repository (`VCI_STORE=git-meta`, the
/// default).
#[derive(Debug, Clone)]
pub struct GitMetaFactory {
    repo: Repo,
}

impl GitMetaFactory {
    /// The factory for `repo`'s store.
    pub fn new(repo: Repo) -> Self {
        GitMetaFactory { repo }
    }
}

impl BackendFactory for GitMetaFactory {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn summary(&self) -> &'static str {
        "git-meta in .git/git-meta.sqlite (shared by the repository's worktrees), exchanged on refs/meta/main by vci fetch and vci push (the default)"
    }

    /// The store of the factory's repository. git-meta has no settings of
    /// its own in the selection; nothing is opened until the first call.
    fn open(
        &self,
        _sel: &Selection,
        _cx: &OpenContext,
    ) -> Result<Arc<dyn AttestationStore>, StoreError> {
        Ok(Arc::new(GitMetaStore::new(self.repo.clone())))
    }
}
