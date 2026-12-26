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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use git_meta_lib::{Target, TargetType};
use gix::objs::{Exists as _, FindHeader as _};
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
    /// Shared read-only `gix` ODB handle reused across parallel scans
    /// (`scan_all_with`, `read_all`, `collect_objects`); cleared whenever
    /// [`Self::refresh_readers`] runs after a fetch/prefetch/push.
    odb: Mutex<Option<gix::OdbHandleArc>>,
}

impl std::fmt::Debug for GitMetaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitMetaStore")
            .field("root", &self.repo.root())
            .field("pooled_readers", &self.pooled_readers())
            .finish()
    }
}

fn is_format3_attestation_key(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("vci:attestation:") else {
        return false;
    };
    let mut parts = rest.split(':');
    let (Some(_), Some(_), Some(_), Some(hint), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    hint.contains('.')
}

impl GitMetaStore {
    /// The store of `repo`. Nothing is opened or created until it is used.
    pub fn new(repo: Repo) -> Self {
        GitMetaStore {
            repo,
            readers: Mutex::new(Pool::default()),
            odb: Mutex::new(None),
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
        if let Ok(mut odb) = self.odb.lock() {
            *odb = None;
        }
        // Their `git cat-file` processes end outside the lock.
        drop(old);
    }

    fn hydration_needs_reader_refresh(
        out: &Result<Hydration, GitError>,
        epoch_before: u64,
    ) -> bool {
        if crate::meta::store_mutation_epoch() != epoch_before {
            return true;
        }
        match out {
            Ok(h) => h.fetched > 0 || h.resolved > 0 || h.error.is_some(),
            Err(_) => true,
        }
    }

    /// Return a cached `gix` ODB handle backed by a single shared
    /// `Arc<gix::odb::Store>`, opening it once per store lifecycle (and
    /// reopening after [`Self::refresh_readers`]).
    fn shared_odb(&self) -> Option<gix::OdbHandleArc> {
        {
            let guard = self.odb.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(odb) = guard.as_ref() {
                return Some(odb.clone());
            }
        }
        let opened = open_odb(self.repo.root())?;
        let mut guard = self.odb.lock().unwrap_or_else(|p| p.into_inner());
        Some(guard.get_or_insert(opened).clone())
    }

    /// Fetch from `remote` and return the local attestation count alongside
    /// the outcome without opening a second SQLite reader when the fetch
    /// already computed the count.
    pub fn fetch_with_count(
        &self,
        remote: Option<&str>,
    ) -> Result<(FetchOutcome, usize), StoreError> {
        let out = self.attest_store().fetch_ahead_with_count(remote, None);
        self.refresh_readers();
        let (outcome, count) = out?;
        Ok((outcome, count))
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

    /// Plan orphan object removals given an already-computed set of
    /// `referenced` object ids, returning `(sorted_dedup_ids, keys_to_remove)`.
    pub fn plan_orphan_object_keys_with_referenced(
        &self,
        referenced: &BTreeSet<String>,
    ) -> Result<(Vec<String>, Vec<String>), StoreError> {
        let rows = self.orphans_with_referenced(referenced, None)?;
        Ok(Self::split_orphan_rows(rows))
    }

    /// Plan orphan object removals using a single full-store scan
    /// (`vci prune --objects`), returning `(sorted_dedup_ids, keys_to_remove)`.
    pub fn plan_orphan_object_keys(&self) -> Result<(Vec<String>, Vec<String>), StoreError> {
        let rows = self.orphans(None)?;
        Ok(Self::split_orphan_rows(rows))
    }

    /// Remove previously planned object keys, joining any outer write batch
    /// open on this thread.
    pub fn remove_planned_object_keys(&self, keys: Vec<String>) -> Result<usize, StoreError> {
        if keys.is_empty() {
            return Ok(0);
        }
        if keys.len() > 1 {
            self.with_batch(|st| st.remove_object_keys(keys))
        } else {
            Ok(self.attest_store().remove_object_keys(keys)?)
        }
    }

    /// Prune expired `metadata_log` rows inside the thread's already-open
    /// write batch transaction, avoiding a second write transaction and WAL
    /// close-checkpoint in [`Self::compact`].
    pub fn compact_log_in_batch(&self) -> Result<usize, StoreError> {
        Ok(self.attest_store().compact_log_in_batch()?)
    }

    fn split_orphan_rows(rows: Vec<ObjectRow>) -> (Vec<String>, Vec<String>) {
        let mut ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
        ids.sort();
        ids.dedup();
        let keys: Vec<String> = rows.iter().map(|r| object_key(r.kind, &r.id)).collect();
        (ids, keys)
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
        let (ids, keys) = Self::split_orphan_rows(rows);
        if dry_run || keys.is_empty() {
            return Ok((ids, 0));
        }
        let removed = self.remove_planned_object_keys(keys)?;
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

    /// Like [`Self::scan_all_with`], but caches per-blob decoded results keyed
    /// by immutable git blob OID in the rebuildable sidecar cache
    /// (`<store_dir>/vci-blob-ref-<cache_kind>.v1`).
    ///
    /// Before accepting any cached entry for a blob OID, verifies via
    /// `odb.exists(&id)` (pack-index lookup without zlib decompression or
    /// delta-chain traversal) that the object is still present in the local
    /// git ODB; because git SHA-1 hashes the `"blob <len>\0"` header and only
    /// verified blobs are written to the cache, a present cached OID is
    /// guaranteed to be the exact same blob. Missing objects fall through to
    /// the full read path so errors match [`Self::scan_all_with`] identically.
    /// Promised and inline rows are never served from the blob cache.
    pub fn scan_all_cached<S, T: Send>(
        &self,
        cache_kind: &str,
        init: impl Fn() -> S + Sync,
        f: impl Fn(&mut S, &StoredEnvelope, &[u8]) -> T + Sync,
        encode_cache: impl Fn(&T) -> Option<String> + Sync,
        decode_cache: impl Fn(&str) -> Option<T> + Sync,
    ) -> Result<Vec<(StoredEnvelope, T)>, StoreError> {
        let _s = vci_core::span!(info, "vci.git_meta", op = "scan_all");
        if let Some(done) =
            self.scan_rows_cached(cache_kind, None, &init, &f, &encode_cache, &decode_cache)?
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

    /// Cached parallel scan over attestation rows (optionally filtered to
    /// `wanted` keys), returning `Ok(None)` when the caller should fall back
    /// to [`AttestStore::list`] / [`Reader::all_reading`].
    fn scan_rows_cached<S, T: Send>(
        &self,
        cache_kind: &str,
        wanted: Option<&BTreeSet<&str>>,
        init: &(impl Fn() -> S + Sync),
        f: &(impl Fn(&mut S, &StoredEnvelope, &[u8]) -> T + Sync),
        encode_cache: &(impl Fn(&T) -> Option<String> + Sync),
        decode_cache: &(impl Fn(&str) -> Option<T> + Sync),
    ) -> Result<Option<Vec<(StoredEnvelope, T)>>, StoreError> {
        let Some((rows, cached_map)) = self.load_all_rows_cached(Some(cache_kind), wanted)? else {
            return Ok(None);
        };
        let has_blobs = rows.iter().any(|(_, v, _)| matches!(v, RawValue::Blob(_)));
        let local_odb = if has_blobs {
            crate::gix_read::open_isolated_local_odb(self.repo.root().as_std_path())
        } else {
            None
        };
        if has_blobs && local_odb.is_none() {
            return Ok(None);
        }
        let mut hits: Vec<(StoredEnvelope, T)> = Vec::new();
        let mut misses: Vec<(StoredEnvelope, RawValue)> = Vec::with_capacity(rows.len());
        for (env, raw, cached) in rows {
            if let (RawValue::Blob(oid), Some(odb), Some(s)) =
                (&raw, local_odb.as_ref(), cached.as_deref())
                && let Ok(id) = gix::ObjectId::from_hex(oid.as_bytes())
                && odb.exists(&id)
                && let Some(val) = decode_cache(s)
            {
                hits.push((env, val));
                continue;
            }
            misses.push((env, raw));
        }
        if misses.is_empty() {
            hits.sort_by(|(a, _), (b, _)| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
            return Ok(Some(hits));
        }
        let Some(decoded_with_oids) = self.scan_rows_with_local_or_parallel(
            misses,
            local_odb,
            true,
            init,
            &|state, env, bytes| f(state, env, bytes),
        ) else {
            return Ok(None);
        };
        let mut to_store: BTreeMap<String, String> = BTreeMap::new();
        let mut decoded = Vec::with_capacity(decoded_with_oids.len());
        for (env, oid, val) in decoded_with_oids {
            if env.error.is_none()
                && let Some(oid) = oid
                && let Some(encoded) = encode_cache(&val)
            {
                to_store.insert(oid, encoded);
            }
            decoded.push((env, val));
        }
        if !to_store.is_empty() {
            self.attest_store()
                .put_blob_refs_with_base(cache_kind, cached_map, &to_store);
        }
        if hits.is_empty() {
            return Ok(Some(decoded));
        }
        hits.extend(decoded);
        hits.sort_by(|(a, _), (b, _)| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
        Ok(Some(hits))
    }

    /// Load attestation metadata rows from SQLite (plus optional cached
    /// blob payloads for `cache_kind` from the sidecar cache) without reading
    /// git blobs.
    #[allow(clippy::type_complexity)]
    fn load_all_rows_cached(
        &self,
        cache_kind: Option<&str>,
        wanted: Option<&BTreeSet<&str>>,
    ) -> Result<
        Option<(
            Vec<(StoredEnvelope, RawValue, Option<String>)>,
            std::collections::HashMap<String, String>,
        )>,
        StoreError,
    > {
        let _s = vci_core::span!(debug, "vci.git_meta", op = "scan_all.load_rows");
        if crate::meta::reads_promised_blobs(self.repo.root())
            || crate::gix_read::has_scrubbed_git_env()
        {
            return Ok(None);
        }
        let st = self.attest_store();
        let db_path = st.store_path()?;
        let Ok(opened) = crate::meta::borrow_shared_ro(&db_path) else {
            return Ok(None);
        };
        let Some(db) = opened else {
            return Ok(Some((Vec::new(), std::collections::HashMap::new())));
        };
        let prefix = format!("{}:", key::KEY_PREFIX);
        let upper = format!("{};", key::KEY_PREFIX);
        let Ok(mut stmt) = db.prepare(
            "SELECT target_type, target_value, key, value, is_git_ref, is_promised
             FROM metadata WHERE key >= ?1 AND key < ?2 AND value_type = 'string'",
        ) else {
            return Ok(None);
        };
        let Ok(rows) = stmt.query_map(rusqlite::params![prefix, upper], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, bool>(4)?,
                r.get::<_, bool>(5)?,
            ))
        }) else {
            return Ok(None);
        };
        let mut raw_rows = Vec::new();
        for row in rows {
            let Ok(tuple) = row else {
                return Ok(None);
            };
            raw_rows.push(tuple);
        }
        let cached_map = cache_kind
            .map(|kind| st.blob_ref_map(kind))
            .unwrap_or_default();
        let mut out = Vec::with_capacity(raw_rows.len());
        for (ty, target_value, row_key, value, is_git_ref, is_promised) in raw_rows {
            if let Some(filter) = wanted
                && !filter.contains(row_key.as_str())
            {
                continue;
            }
            let Ok(ty) = TargetType::from_str(&ty) else {
                continue;
            };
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
            let (raw, cached) = if is_promised {
                (RawValue::Promised, None)
            } else if is_git_ref {
                let oid = value.trim().to_owned();
                let hit = cached_map.get(oid.as_str()).cloned();
                (RawValue::Blob(oid), hit)
            } else {
                (RawValue::Inline(value), None)
            };
            out.push((env, raw, cached));
        }
        Ok(Some((out, cached_map)))
    }

    fn load_all_rows(&self) -> Result<Option<Vec<(StoredEnvelope, RawValue)>>, StoreError> {
        let Some((rows, _)) = self.load_all_rows_cached(None, None)? else {
            return Ok(None);
        };
        Ok(Some(
            rows.into_iter().map(|(env, raw, _)| (env, raw)).collect(),
        ))
    }

    /// Decode `rows` across worker threads sharing one `Arc<gix::odb::Store>`
    /// (each worker holds a cloned lightweight handle + decompression buffer)
    /// using dynamic work stealing. Returns `None` if an ODB error requires
    /// falling back to `git cat-file`.
    fn scan_rows_parallel<S, T: Send>(
        &self,
        rows: Vec<(StoredEnvelope, RawValue)>,
        init: &(impl Fn() -> S + Sync),
        f: &(impl Fn(&mut S, &mut StoredEnvelope, &[u8]) -> T + Sync),
    ) -> Option<Vec<(StoredEnvelope, T)>> {
        let has_blobs = rows.iter().any(|(_, v)| matches!(v, RawValue::Blob(_)));
        let local_odb = if has_blobs {
            Some(crate::gix_read::open_isolated_local_odb(
                self.repo.root().as_std_path(),
            )?)
        } else {
            None
        };
        self.scan_rows_with_local_or_parallel(rows, local_odb, true, init, f)
            .map(|done| done.into_iter().map(|(env, _, val)| (env, val)).collect())
    }

    fn scan_rows_with_local_or_parallel<S, T: Send>(
        &self,
        mut rows: Vec<(StoredEnvelope, RawValue)>,
        mut local_odb: Option<gix::OdbHandle>,
        sort_by_size: bool,
        init: &(impl Fn() -> S + Sync),
        f: &(impl Fn(&mut S, &mut StoredEnvelope, &[u8]) -> T + Sync),
    ) -> Option<Vec<(StoredEnvelope, Option<String>, T)>> {
        const SORT_BY_SIZE_MIN_ROWS: usize = 32;
        if rows.is_empty() {
            return Some(Vec::new());
        }
        let total = rows.len();
        let avail_par = || -> usize {
            static AVAIL_PAR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            *AVAIL_PAR.get_or_init(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
            })
        };
        let mut workers = if total < 4 {
            1
        } else {
            avail_par().min(total).min(8)
        };
        let needs_size_sort = sort_by_size
            && rows.iter().any(|(env, raw)| {
                matches!(raw, RawValue::Blob(_)) && !is_format3_attestation_key(&env.key)
            });
        if needs_size_sort
            && workers > 1
            && total >= SORT_BY_SIZE_MIN_ROWS
            && let Some(odb) = local_odb.as_ref()
        {
            let mut total_bytes = 0u64;
            let mut sized: Vec<(u64, StoredEnvelope, RawValue)> = rows
                .into_iter()
                .map(|(env, raw)| {
                    let sz = match &raw {
                        RawValue::Blob(oid) => gix::ObjectId::from_hex(oid.as_bytes())
                            .ok()
                            .and_then(|id| odb.try_header(&id).ok().flatten())
                            .map(|h| h.size)
                            .unwrap_or(0),
                        RawValue::Inline(s) => s.len() as u64,
                        RawValue::Promised => 0,
                    };
                    total_bytes = total_bytes.saturating_add(sz);
                    (sz, env, raw)
                })
                .collect();
            if total < 128 && total_bytes < 128 * 1024 {
                workers = 1;
            } else {
                sized.sort_by_key(|a| std::cmp::Reverse(a.0));
            }
            rows = sized.into_iter().map(|(_, env, raw)| (env, raw)).collect();
        }
        if workers <= 1 {
            let mut buf = Vec::new();
            let mut str_scratch = String::new();
            let mut state = init();
            let mut out = Vec::with_capacity(total);
            for (mut env, raw) in rows {
                let (oid, val) = process_raw_row(
                    &mut local_odb,
                    &mut buf,
                    &mut str_scratch,
                    &mut state,
                    &mut env,
                    raw,
                    f,
                )?;
                out.push((env, oid, val));
            }
            out.sort_by(|(a, _, _), (b, _, _)| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
            return Some(out);
        }
        let base_odb = if local_odb.is_some() {
            Some(self.shared_odb()?)
        } else {
            None
        };
        self.scan_rows_parallel_with_odb(rows, base_odb, false, init, f)
    }

    fn scan_rows_parallel_with_odb<S, T: Send>(
        &self,
        mut rows: Vec<(StoredEnvelope, RawValue)>,
        base_odb: Option<gix::OdbHandleArc>,
        sort_by_size: bool,
        init: &(impl Fn() -> S + Sync),
        f: &(impl Fn(&mut S, &mut StoredEnvelope, &[u8]) -> T + Sync),
    ) -> Option<Vec<(StoredEnvelope, Option<String>, T)>> {
        // Skip the serial `odb.try_header` pre-sort pass on tiny scans where
        // work-stealing alone suffices; keep it on larger scans where a few
        // multi-megabyte format-1 blobs can dominate tail latency if they land
        // at the end of SQLite's sorted scan order.
        const SORT_BY_SIZE_MIN_ROWS: usize = 32;
        let _s = vci_core::span!(
            debug,
            "vci.git_meta",
            op = "scan_all.parallel",
            rows = rows.len()
        );
        if rows.is_empty() {
            return Some(Vec::new());
        }
        let total = rows.len();
        let avail_par = || -> usize {
            static AVAIL_PAR: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            *AVAIL_PAR.get_or_init(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
            })
        };
        let mut workers = if total < 4 {
            1
        } else {
            avail_par().min(total).min(8)
        };
        let needs_size_sort = sort_by_size
            && rows.iter().any(|(env, raw)| {
                matches!(raw, RawValue::Blob(_)) && !is_format3_attestation_key(&env.key)
            });
        if needs_size_sort
            && workers > 1
            && total >= SORT_BY_SIZE_MIN_ROWS
            && let Some(odb) = base_odb.as_ref()
        {
            let mut total_bytes = 0u64;
            let mut sized: Vec<(u64, StoredEnvelope, RawValue)> = rows
                .into_iter()
                .map(|(env, raw)| {
                    let sz = match &raw {
                        RawValue::Blob(oid) => gix::ObjectId::from_hex(oid.as_bytes())
                            .ok()
                            .and_then(|id| odb.try_header(&id).ok().flatten())
                            .map(|h| h.size)
                            .unwrap_or(0),
                        RawValue::Inline(s) => s.len() as u64,
                        RawValue::Promised => 0,
                    };
                    total_bytes = total_bytes.saturating_add(sz);
                    (sz, env, raw)
                })
                .collect();
            if total < 128 && total_bytes < 128 * 1024 {
                // Tiny total payload (e.g. 41 small format-3 attestations):
                // reading sequentially on the caller thread avoids OS thread
                // spawn and mutex contention overhead.
                workers = 1;
            } else {
                sized.sort_by_key(|a| std::cmp::Reverse(a.0));
            }
            rows = sized.into_iter().map(|(_, env, raw)| (env, raw)).collect();
        }
        let mut results: Vec<(StoredEnvelope, Option<String>, T)> = if workers <= 1 {
            let mut odb = base_odb;
            let mut buf = Vec::new();
            let mut str_scratch = String::new();
            let mut state = init();
            let mut out = Vec::with_capacity(total);
            for (mut env, raw) in rows {
                let (oid, val) = process_raw_row(
                    &mut odb,
                    &mut buf,
                    &mut str_scratch,
                    &mut state,
                    &mut env,
                    raw,
                    f,
                )?;
                out.push((env, oid, val));
            }
            out
        } else {
            let queue = Mutex::new(rows.into_iter());
            let fallback = AtomicBool::new(false);
            let chunks: Vec<Vec<(StoredEnvelope, Option<String>, T)>> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = (0..workers)
                        .map(|_| {
                            let mut odb = base_odb.clone();
                            let queue = &queue;
                            let fallback = &fallback;
                            scope.spawn(move || {
                                let mut buf = Vec::new();
                                let mut str_scratch = String::new();
                                let mut state = init();
                                let mut local = Vec::with_capacity(total / workers + 4);
                                loop {
                                    if fallback.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    let next_item = {
                                        let mut q = queue.lock().unwrap_or_else(|p| p.into_inner());
                                        q.next()
                                    };
                                    let Some((mut env, raw)) = next_item else {
                                        break;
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
                                        Some((oid, val)) => local.push((env, oid, val)),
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
        results.sort_by(|(a, _, _), (b, _, _)| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
        Some(results)
    }
}

enum RawValue {
    Promised,
    Blob(String),
    Inline(String),
}

fn open_odb(root: &camino::Utf8Path) -> Option<gix::OdbHandleArc> {
    crate::gix_read::open_isolated_odb(root.as_std_path())
}

fn unwrap_stored_bytes<'a>(raw: &'a [u8], scratch: &'a mut String) -> &'a [u8] {
    let starts_quote = raw
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        == Some(&b'"');
    if !starts_quote && raw.is_ascii() {
        return raw;
    }
    match std::str::from_utf8(raw) {
        Ok(s) => {
            if !starts_quote {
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
            if starts_quote && let Ok(unwrapped) = serde_json::from_str::<String>(scratch) {
                *scratch = unwrapped;
            }
            scratch.as_bytes()
        }
    }
}

fn process_raw_row<O: gix::objs::Find, S, T>(
    odb: &mut Option<O>,
    buf: &mut Vec<u8>,
    str_scratch: &mut String,
    state: &mut S,
    env: &mut StoredEnvelope,
    raw: RawValue,
    f: &(impl Fn(&mut S, &mut StoredEnvelope, &[u8]) -> T + Sync),
) -> Option<(Option<String>, T)> {
    match raw {
        RawValue::Promised => {
            env.set_error(NOT_FETCHED);
            Some((None, f(state, env, &[])))
        }
        RawValue::Inline(s) => {
            let bytes = unwrap_stored_bytes(s.as_bytes(), str_scratch);
            if bytes.is_empty() {
                env.set_error(EMPTY_VALUE);
                Some((None, f(state, env, &[])))
            } else {
                Some((None, f(state, env, bytes)))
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
                        Some((Some(oid), f(state, env, &[])))
                    } else {
                        Some((Some(oid), f(state, env, bytes)))
                    }
                }
                Ok(Some(data)) => {
                    env.set_error(format!("{oid} is a {} (expected blob)", data.kind));
                    Some((Some(oid), f(state, env, &[])))
                }
                Ok(None) => {
                    env.set_error(format!("blob {oid} is missing from the object database"));
                    Some((Some(oid), f(state, env, &[])))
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
        self.with_reader(Reader::all_meta)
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
        let all_links_prefix = format!("{}:", vci_store::RUN_STATE_PREFIX);
        let st = self.attest_store();
        let (keys, stale_links) = match st.query_in_open_batch(|path, db| {
            let keys: Vec<String> = crate::meta::object_rows_on(path, db)?
                .iter()
                .filter(|row| row.kind == ObjectKind::State && row.put_at < cutoff)
                .map(|row| object_key(row.kind, &row.id))
                .collect();
            let links = crate::meta::run_state_keys_on(path, db, &all_links_prefix)?;
            let stale_links = if links.is_empty() {
                Vec::new()
            } else {
                let runs = crate::meta::attestation_hints_on(path, db)?;
                links
                    .into_iter()
                    .filter(|k| {
                        vci_store::parse_run_state_key(k)
                            .is_some_and(|(_, h, _)| !runs.contains(&vci_store::hint_segment(&h)))
                    })
                    .collect()
            };
            Ok((keys, stale_links))
        }) {
            Some(res) => res?,
            None => self.with_reader(|r| {
                let keys: Vec<String> = r
                    .object_rows()?
                    .iter()
                    .filter(|row| row.kind == ObjectKind::State && row.put_at < cutoff)
                    .map(|row| object_key(row.kind, &row.id))
                    .collect();
                let links = r.run_state_keys(&all_links_prefix)?;
                let stale_links = if links.is_empty() {
                    Vec::new()
                } else {
                    let runs = r.attestation_hints()?;
                    links
                        .into_iter()
                        .filter(|k| {
                            vci_store::parse_run_state_key(k).is_some_and(|(_, h, _)| {
                                !runs.contains(&vci_store::hint_segment(&h))
                            })
                        })
                        .collect()
                };
                Ok((keys, stale_links))
            })?,
        };
        let total_writes = keys.len() + stale_links.len();
        if total_writes == 0 {
            return Ok(0);
        }
        if total_writes > 1 {
            self.with_batch(|st| {
                let removed = if keys.is_empty() {
                    0
                } else {
                    st.remove_object_keys(keys)?
                };
                // Housekeeping: a link left behind costs a key, never a verdict,
                // so a failure here is not the prune's (each call runs inside
                // its own savepoint).
                if !stale_links.is_empty() {
                    let _ = st.remove_run_state_keys(stale_links);
                }
                Ok(removed)
            })
        } else if !keys.is_empty() {
            Ok(st.remove_object_keys(keys)?)
        } else {
            let _ = st.remove_run_state_keys(stale_links);
            Ok(0)
        }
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
        let now_secs = began / 1000;
        let ttl = i64::try_from(state_older_than.as_secs()).unwrap_or(i64::MAX);
        let grace_secs = crate::gc::run_grace_secs();
        let legacy_reads_max = crate::gc::legacy_reads_max();
        if let Some(clean) =
            self.with_reader(|r| r.check_gc_clean(now_secs, ttl, grace_secs, legacy_reads_max))?
        {
            if vci_core::metrics::on() {
                vci_core::timing_line!(
                    "collect objects: clean gate: {:.2}s (0 objects, 0 state objects, 0 links to remove)",
                    (now_ms() - began) as f64 / 1000.0,
                );
            }
            return Ok(clean);
        }
        let (keys, db_snap) = self.with_reader(Reader::gc_keys_with_snapshot)?;
        let d = crate::gc::decide(&keys, now_secs, ttl, grace_secs, |legacy| {
            let wanted: BTreeSet<&str> = legacy.iter().copied().collect();
            if let Ok(Some(done)) = self.scan_rows_cached(
                "obj_refs_v1",
                Some(&wanted),
                &|| (),
                &|_, env, bytes| {
                    if env.error.is_some() || bytes.is_empty() {
                        None
                    } else {
                        Some(key::record_object_refs(bytes))
                    }
                },
                &|refs| {
                    refs.as_ref().map(|r| match r {
                        key::ObjectRefs::FormatOne => "f".to_owned(),
                        key::ObjectRefs::Unknown => "u".to_owned(),
                        key::ObjectRefs::Named(ids) => format!("n:{}", ids.join(",")),
                    })
                },
                &|s| match s {
                    "f" => Some(Some(key::ObjectRefs::FormatOne)),
                    "u" => Some(Some(key::ObjectRefs::Unknown)),
                    rest => rest.strip_prefix("n:").map(|ids| {
                        let v = if ids.is_empty() {
                            Vec::new()
                        } else {
                            ids.split(',').map(str::to_owned).collect()
                        };
                        Some(key::ObjectRefs::Named(v))
                    }),
                },
            ) {
                let mut out = BTreeSet::new();
                for (_, refs) in done {
                    match refs? {
                        key::ObjectRefs::Named(ids) => out.extend(ids),
                        key::ObjectRefs::FormatOne => {}
                        key::ObjectRefs::Unknown => return None,
                    }
                }
                return Some(out);
            }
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
        });
        let mut d = d;
        let deferred = crate::gc::cap(&mut d, crate::gc::removals_max());
        let clean_bounds = (deferred == 0)
            .then(|| compute_gc_clean_bounds(&keys, &d.state, &d.links, now_secs, grace_secs));
        drop(keys);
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
        let planned_removals = d.objects.len() + d.state.len() + d.links.len();
        if planned_removals > 0 {
            let guard = st.batch()?;
            let (n, t) = st.remove_project_keys_untouched(d.objects, began)?;
            out.objects = n;
            out.touched += t;
            let (n, t) = st.remove_project_keys_untouched(d.state, began)?;
            out.state = n;
            out.touched += t;
            let (n, t) = st.remove_project_keys_untouched(d.links, began)?;
            out.links = n;
            out.touched += t;
            let actual_removals = out.objects + out.state + out.links;
            if deferred == 0
                && out.touched == 0
                && actual_removals == planned_removals
                && let (Some(snap), Some((state_min_newest, grace_min_issued))) =
                    (db_snap, clean_bounds)
            {
                st.stamp_gc_clean(
                    snap,
                    actual_removals,
                    crate::meta::GcCleanStamp {
                        state_min_newest,
                        grace_min_issued,
                        legacy: out.legacy,
                        legacy_unread: out.legacy_unread,
                        blocked: out.blocked,
                        legacy_reads_max,
                    },
                );
            }
            let _ = guard.finish()?;
            self.refresh_readers();
        } else if deferred == 0
            && out.touched == 0
            && let (Some(snap), Some((state_min_newest, grace_min_issued))) =
                (db_snap, clean_bounds)
        {
            st.stamp_gc_clean(
                snap,
                0,
                crate::meta::GcCleanStamp {
                    state_min_newest,
                    grace_min_issued,
                    legacy: out.legacy,
                    legacy_unread: out.legacy_unread,
                    blocked: out.blocked,
                    legacy_reads_max,
                },
            );
        }
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "collect objects: remove: {:.2}s",
                (now_ms() - began) as f64 / 1000.0
            );
        }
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
        self.with_reader(|r| r.manifests_batch(roots))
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
        let epoch_before = crate::meta::store_mutation_epoch();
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
        if Self::hydration_needs_reader_refresh(&out, epoch_before) {
            self.refresh_readers();
        }
        Ok(out?)
    }

    fn prefetch_ahead(&self) -> Result<Hydration, StoreError> {
        let epoch_before = crate::meta::store_mutation_epoch();
        let out = self.attest_store().prefetch_ahead();
        if Self::hydration_needs_reader_refresh(&out, epoch_before) {
            self.refresh_readers();
        }
        Ok(out?)
    }

    fn prefetch_ahead_notifying(
        &self,
        started: &(dyn Fn() + Sync),
    ) -> Result<Hydration, StoreError> {
        let epoch_before = crate::meta::store_mutation_epoch();
        let out = self.attest_store().prefetch_ahead_notifying(started);
        if Self::hydration_needs_reader_refresh(&out, epoch_before) {
            self.refresh_readers();
        }
        Ok(out?)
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
        if let Some(hit) = self.attest_store().passing_on_memo_file(tree16) {
            return hit;
        }
        self.with_reader(|r| Ok(r.passing_on_db(tree16)))
            .unwrap_or_default()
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
        self.refresh_readers();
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

/// Compute `(state_min_newest, grace_min_issued)` over the surviving live keys
/// after a clean GC pass so `vci_gc_clean` fails closed the instant any
/// surviving state object reaches its TTL or any grace-kept recordless link
/// reaches `grace_secs`.
fn compute_gc_clean_bounds(
    keys: &crate::gc::Keys,
    removed_state: &[String],
    removed_links: &[String],
    now_secs: i64,
    grace_secs: i64,
) -> (i64, i64) {
    let removed_state_set: std::collections::HashSet<&str> =
        removed_state.iter().map(String::as_str).collect();
    let removed_links_set: std::collections::HashSet<&str> =
        removed_links.iter().map(String::as_str).collect();
    let mut record_families: std::collections::HashSet<(String, &str)> =
        std::collections::HashSet::new();
    let mut record_hints: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (k, _) in &keys.records {
        let Some((_, signer, _)) = vci_store::parse_key(k) else {
            continue;
        };
        if let Some(h) = vci_store::parse_key_hint(k) {
            let seg = vci_store::hint_segment(&h);
            record_families.insert((seg.clone(), signer));
            record_hints.insert(seg);
        }
    }
    let hint_issued_secs = |seg: &str| -> Option<i64> {
        let (issued, _) = seg.split_once('.')?;
        i64::from_str_radix(issued, 16).ok()
    };
    let grace_cutoff = now_secs.saturating_sub(grace_secs);
    let mut grace_min_issued = i64::MAX;
    let mut state_newest: std::collections::HashMap<&str, i64> = std::collections::HashMap::new();
    for k in &keys.run_object_links {
        if removed_links_set.contains(k.as_str()) {
            continue;
        }
        let Some((hint, signer, kind, id)) = vci_store::parse_run_object_key(k) else {
            continue;
        };
        let has_rec = record_families.contains(&(hint.to_owned(), signer));
        let issued = hint_issued_secs(hint);
        if !has_rec {
            if let Some(t) = issued
                && t > grace_cutoff
            {
                grace_min_issued = grace_min_issued.min(t);
            } else {
                continue;
            }
        }
        if kind == vci_core::ObjectKind::State {
            let t = issued.unwrap_or(i64::MAX);
            let e = state_newest.entry(id).or_insert(i64::MIN);
            *e = (*e).max(t);
        }
    }
    for k in &keys.run_state_links {
        if removed_links_set.contains(k.as_str()) {
            continue;
        }
        let Some((_, hint, state)) = vci_store::parse_run_state_key(k) else {
            continue;
        };
        let seg = vci_store::hint_segment(&hint);
        let has_rec = record_hints.contains(&seg);
        let issued = hint_issued_secs(&seg);
        if !has_rec {
            if let Some(t) = issued
                && t > grace_cutoff
            {
                grace_min_issued = grace_min_issued.min(t);
            } else {
                continue;
            }
        }
        let t = issued.unwrap_or(i64::MAX);
        let e = state_newest.entry(state).or_insert(i64::MIN);
        *e = (*e).max(t);
    }
    let mut state_min_newest = i64::MAX;
    for o in &keys.objects {
        if o.kind != vci_core::ObjectKind::State {
            continue;
        }
        let obj_key = key::object_key(o.kind, &o.id);
        if removed_state_set.contains(obj_key.as_str()) {
            continue;
        }
        let newest = state_newest.get(o.id.as_str()).copied().unwrap_or(i64::MIN);
        state_min_newest = state_min_newest.min(newest);
    }
    (state_min_newest, grace_min_issued)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::AtomicUsize;

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_repo(dir: &std::path::Path) -> Repo {
        git(dir, &["init", "-b", "main"]);
        git(dir, &["config", "user.email", "t@example.com"]);
        git(dir, &["config", "user.name", "T"]);
        std::fs::write(dir.join("a.txt"), "hello\n").unwrap();
        git(dir, &["add", "a.txt"]);
        git(dir, &["commit", "-m", "init"]);
        Repo::discover(camino::Utf8Path::from_path(dir).unwrap()).unwrap()
    }

    #[test]
    fn scan_all_cached_populates_serves_warm_hits_and_detects_missing_blob() {
        let td = tempfile::tempdir().unwrap();
        let repo = init_repo(td.path());
        let store = GitMetaStore::new(repo.clone());

        // Write one blob-backed row (`is_git_ref = 1`) and one inline row.
        let signer = "a".repeat(16);
        let sk_big = "11".repeat(32);
        let big_payload = format!(r#"{{"pad":"{}"}}"#, "x".repeat(20_000));
        store
            .put(&NewAttestation::for_test(
                "src/big.test.ts",
                &signer,
                &sk_big,
                None,
                big_payload.as_bytes(),
            ))
            .unwrap();
        let blob_oid = {
            let mut child = Command::new("git")
                .args(["hash-object", "-w", "--stdin"])
                .current_dir(td.path())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            {
                use std::io::Write as _;
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(big_payload.as_bytes())
                    .unwrap();
            }
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        {
            let db_path = store.attest_store().store_path().unwrap();
            let db = rusqlite::Connection::open(db_path.as_std_path()).unwrap();
            db.execute(
                "UPDATE metadata SET value = ?1, is_git_ref = 1 WHERE key LIKE '%11111111%'",
                rusqlite::params![blob_oid],
            )
            .unwrap();
        }
        store.refresh_readers();

        // Also write a small inline payload to ensure inline rows are decoded and never broken.
        let sk_small = "22".repeat(32);
        let small_payload = br#"{"small":true}"#;
        store
            .put(&NewAttestation::for_test(
                "src/small.test.ts",
                &signer,
                &sk_small,
                None,
                small_payload,
            ))
            .unwrap();

        // Cold scan: decodes both records and populates `vci_blob_ref` for the blob row.
        let cold_calls = AtomicUsize::new(0);
        let cold = store
            .scan_all_cached(
                "test_cache_v1",
                || (),
                |_, env, bytes| {
                    cold_calls.fetch_add(1, Ordering::SeqCst);
                    (env.error.clone(), bytes.len())
                },
                |(err, len)| err.is_none().then(|| len.to_string()),
                |s| s.parse::<usize>().ok().map(|n| (None, n)),
            )
            .unwrap();
        assert_eq!(cold.len(), 2);
        assert_eq!(cold_calls.load(Ordering::SeqCst), 2);

        // Warm scan: blob row hits cache without invoking `f`; result matches `scan_all_with` identically.
        let warm_calls = AtomicUsize::new(0);
        let warm = store
            .scan_all_cached(
                "test_cache_v1",
                || (),
                |_, env, bytes| {
                    warm_calls.fetch_add(1, Ordering::SeqCst);
                    (env.error.clone(), bytes.len())
                },
                |(err, len)| err.is_none().then(|| len.to_string()),
                |s| s.parse::<usize>().ok().map(|n| (None, n)),
            )
            .unwrap();
        let baseline = store
            .scan_all_with(|| (), |_, env, bytes| (env.error.clone(), bytes.len()))
            .unwrap();
        assert_eq!(warm.len(), baseline.len());
        for ((we, wv), (be, bv)) in warm.iter().zip(baseline.iter()) {
            assert_eq!(we.key, be.key);
            assert_eq!(we.error, be.error);
            assert_eq!(wv, bv);
        }
        // Only the inline row (not the cached blob row) invoked `f` on warm scan.
        assert_eq!(warm_calls.load(Ordering::SeqCst), 1);

        // Delete the loose git blob from `.git/objects` and refresh ODB: cached entry
        // must NOT be trusted because `odb.exists(&id)` is now false; both cached and
        // uncached scans must report the same missing-blob error.
        let loose = td
            .path()
            .join(".git/objects")
            .join(&blob_oid[..2])
            .join(&blob_oid[2..]);
        assert!(loose.exists());
        std::fs::remove_file(&loose).unwrap();
        store.refresh_readers();
        let after_del = store
            .scan_all_cached(
                "test_cache_v1",
                || (),
                |_, env, bytes| (env.error.clone(), bytes.len()),
                |(err, len)| err.is_none().then(|| len.to_string()),
                |s| s.parse::<usize>().ok().map(|n| (None, n)),
            )
            .unwrap();
        let uncached_del = store
            .scan_all_with(|| (), |_, env, bytes| (env.error.clone(), bytes.len()))
            .unwrap();
        for ((ae, av), (ue, uv)) in after_del.iter().zip(uncached_del.iter()) {
            assert_eq!(ae.key, ue.key);
            assert_eq!(ae.error, ue.error);
            assert_eq!(av, uv);
        }
        assert!(
            after_del.iter().any(|(e, _)| e.error.is_some()),
            "missing blob must surface an error even when vci_blob_ref has an entry"
        );
    }

    #[test]
    fn fetch_with_count_matches_store_count() {
        let td = tempfile::tempdir().unwrap();
        let bare = td.path().join("bare.git");
        let a = td.path().join("a");
        let b = td.path().join("b");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&a).unwrap();
        git(&bare, &["init", "--bare", "-b", "main"]);
        let repo_a = init_repo(&a);
        git(&a, &["remote", "add", "origin", bare.to_str().unwrap()]);
        git(&a, &["push", "-u", "origin", "main"]);

        let store_a = GitMetaStore::new(repo_a);
        let signer = "b".repeat(16);
        for i in 1..=3u8 {
            let sk = format!("{i:02x}").repeat(32);
            store_a
                .put(&NewAttestation::for_test(
                    &format!("src/t{i}.test.ts"),
                    &signer,
                    &sk,
                    None,
                    br#"{"ok":true}"#,
                ))
                .unwrap();
        }
        store_a.push(None, PushMode::Merge).unwrap();

        git(
            td.path(),
            &["clone", bare.to_str().unwrap(), b.to_str().unwrap()],
        );
        let repo_b = Repo::discover(camino::Utf8Path::from_path(&b).unwrap()).unwrap();
        let store_b = GitMetaStore::new(repo_b);
        let (out, count) = store_b.fetch_with_count(None).unwrap();
        assert!(out.found);
        assert_eq!(count, 3);
        assert_eq!(count, store_b.count().unwrap());

        // Second fetch (warm noop) also returns the exact same count.
        let (out2, count2) = store_b.fetch_with_count(None).unwrap();
        assert!(out2.found);
        assert_eq!(count2, 3);
    }
}
