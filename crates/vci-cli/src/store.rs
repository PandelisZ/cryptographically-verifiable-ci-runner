//! The attestation store a command uses: one [`AttestationStore`] per
//! repository per process, shared by every thread (`vci ci`'s plan and run
//! use the same one).
//!
//! The backends this vci was built with are registered in [`factories`].
//! Which one a repository uses is resolved once per process
//! ([`vci_store::select::resolve`]): `VCI_STORE`, else the scheme of
//! `VCI_STORE_URL`, else `[store] backend` in the working tree's
//! `vci.toml`, else the scheme of its `[store] url`, else git-meta. A store
//! that cannot be selected or opened is a [`FailedStore`], whose every call
//! fails, so commands fail open through their usual error paths. Opening
//! does no I/O: a `[store] token_command` runs only when the store first
//! connects ([`vci_store::credential`]), so a command that never reads the
//! store never runs it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use camino::Utf8PathBuf;
use vci_git::{GitMetaFactory, Repo};
use vci_store::select::{self, Secret, Selection};
use vci_store::{AttestationStore, BackendFactory, FailedStore, OpenContext};

/// The values of [`select::NEVER_TO_CHILDREN`] this process was started
/// with, taken out of its environment by [`take_secrets`].
static SECRETS: OnceLock<BTreeMap<&'static str, Secret>> = OnceLock::new();

/// The vci command running (`plan`, `run`, ...), for [`OpenContext::command`].
static COMMAND: OnceLock<&'static str> = OnceLock::new();

/// The store of each repository this process opened, by root.
static STORES: Mutex<BTreeMap<Utf8PathBuf, Opened>> = Mutex::new(BTreeMap::new());

/// The kind of the first store this process opened, for the metrics log.
static USED: OnceLock<&'static str> = OnceLock::new();

/// A repository's store, and the selection it was opened with.
#[derive(Clone)]
struct Opened {
    store: Arc<dyn AttestationStore>,
    /// `None` when the selection could not be resolved (the store is then
    /// a [`FailedStore`]).
    selection: Option<Selection>,
}

/// Take every [`select::NEVER_TO_CHILDREN`] variable (`VCI_STORE`,
/// `VCI_STORE_URL`, `VCI_STORE_TOKEN`) out
/// of this process's environment, keeping its value in memory, so that no
/// test, adapter probe, hook, git command or token command vci starts
/// inherits it. Later calls do nothing. The environment the process started
/// with keeps it, readable by any process of the same user
/// (`/proc/<pid>/environ`, `ps eww`): this cannot hide it from a test that
/// goes looking (docs/REFERENCE.md, "What vci cannot hide from a test").
///
/// # Safety
///
/// It changes the process environment ([`std::env::remove_var`]): call it
/// while no other thread exists, first thing in `main`.
pub unsafe fn take_secrets() {
    SECRETS.get_or_init(|| {
        let mut kept = BTreeMap::new();
        for &name in select::NEVER_TO_CHILDREN {
            if let Some(v) = std::env::var_os(name) {
                // SAFETY: the caller guarantees that this process has no
                // other thread yet (this function's contract).
                unsafe { std::env::remove_var(name) };
                let v = v.to_string_lossy();
                kept.insert(
                    name,
                    if name == select::ENV_TOKEN {
                        Secret::opaque(v)
                    } else {
                        Secret::new(v)
                    },
                );
            }
        }
        kept
    });
}

/// The environment as store selection reads it: the variables
/// [`take_secrets`] took out answer from the kept values, every other one
/// from the environment.
pub fn env_lookup(name: &str) -> Option<String> {
    if select::NEVER_TO_CHILDREN.contains(&name) {
        return SECRETS
            .get()
            .and_then(|kept| kept.get(name))
            .map(|s| s.expose().to_owned());
    }
    std::env::var(name).ok()
}

/// Name the running command, for the stores this process opens.
pub fn set_command(name: &'static str) {
    let _ = COMMAND.set(name);
}

/// Whether [`set_command`] recorded `name` as the running command.
pub(crate) fn command_is(name: &str) -> bool {
    COMMAND.get().copied() == Some(name)
}

/// Every backend this vci can open, git-meta first. One left out of the
/// build (a cargo feature turned off) is a [`vci_store::MissingBackend`],
/// which says so when asked to open.
pub fn factories(repo: &Repo) -> Vec<Box<dyn BackendFactory>> {
    vec![
        Box::new(GitMetaFactory::new(repo.clone())),
        #[cfg(feature = "sqlite")]
        Box::new(vci_store_sqlite::SqliteFactory),
        #[cfg(not(feature = "sqlite"))]
        Box::new(vci_store::MissingBackend {
            kind: "sqlite",
            feature: "sqlite",
        }),
        #[cfg(feature = "postgres")]
        Box::new(vci_store_postgres::PostgresFactory),
        #[cfg(not(feature = "postgres"))]
        Box::new(vci_store::MissingBackend {
            kind: "postgres",
            feature: "postgres",
        }),
        #[cfg(feature = "libsql")]
        Box::new(vci_store_libsql::LibsqlFactory),
        #[cfg(not(feature = "libsql"))]
        Box::new(vci_store::MissingBackend {
            kind: "libsql",
            feature: "libsql",
        }),
    ]
}

/// What a backend may need from `repo` to open its store, for `command`.
/// The repository id is asked of git only when a backend needs it.
pub fn open_context(repo: &Repo, command: &str) -> OpenContext {
    let (git_dir, has_verified_git_dir) = match repo.git_dir() {
        Ok(d) => (d.into_std_path_buf(), true),
        Err(_) => (repo.root().join(".git").into_std_path_buf(), false),
    };
    let git_common_dir = if has_verified_git_dir {
        repo.common_git_dir()
            .map(camino::Utf8PathBuf::into_std_path_buf)
            .unwrap_or_else(|_| common_dir(&git_dir))
    } else {
        common_dir(&git_dir)
    };
    if has_verified_git_dir {
        crate::metrics::cache_git_common_dir(repo.root().as_std_path(), &git_common_dir);
    }
    let id_of = repo.clone();
    let id: Arc<OnceLock<Result<String, String>>> = Arc::default();
    OpenContext {
        repo_root: repo.root().to_path_buf().into_std_path_buf(),
        git_dir,
        git_common_dir,
        repo_id: Arc::new(move || {
            id.get_or_init(|| id_of.repo_id().map_err(|e| e.to_string()))
                .clone()
        }),
        jobs: jobs(),
        command: command.to_owned(),
        long_running: command == "prune",
    }
}

/// The git directory every worktree of the repository shares: for a linked
/// worktree, the one its `commondir` file names (git's own rule), else
/// `git_dir` itself.
fn common_dir(git_dir: &Path) -> PathBuf {
    match crate::config::read_small_file_to_string(&git_dir.join("commondir")) {
        Ok(s) if !s.trim().is_empty() => {
            let named = Path::new(s.trim_end_matches(['\n', '\r']));
            let dir = if named.is_absolute() {
                named.to_owned()
            } else {
                git_dir.join(named)
            };
            dir.canonicalize().unwrap_or(dir)
        }
        _ => git_dir.to_owned(),
    }
}

/// Process-wide memoized CPU count (`std::thread::available_parallelism()`).
///
/// Delegates to [`vci_git::available_parallelism_cached`] so `vci-cli` and
/// `vci-git` share a single `OnceLock` instead of running two separate Linux
/// cgroup v2 `/proc/self/cgroup` + ancestor `/sys/fs/cgroup/.../cpu.max` walks
/// (~28 syscalls each) in the same process, while keeping `VCI_JOBS`
/// overrides dynamic in [`jobs`].
pub(crate) fn available_parallelism() -> usize {
    vci_git::available_parallelism_cached()
}

/// `VCI_JOBS`, else one per CPU: how many threads use the store at once.
fn jobs() -> usize {
    jobs_with(&|k| std::env::var(k).ok())
}

fn jobs_with(env: &dyn Fn(&str) -> Option<String>) -> usize {
    env("VCI_JOBS")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(available_parallelism)
}

/// The attestation store of `repo`, opened once per process and shared.
/// Opening never fails: a store that cannot be selected or opened is a
/// [`FailedStore`]. The selection's warnings are printed when it is
/// opened.
pub fn for_repo(repo: &Repo) -> Arc<dyn AttestationStore> {
    opened(repo).store
}

/// The settings `repo`'s store was opened with ([`for_repo`]), with where
/// each came from; `None` when they could not be resolved.
pub fn selection_of(repo: &Repo) -> Option<Selection> {
    opened(repo).selection
}

/// The warnings about `repo`'s store selection (settings overridden or
/// ignored), for the plan's warnings: [`for_repo`] printed them.
pub fn warnings_of(repo: &Repo) -> Vec<String> {
    selection_of(repo).map(|s| s.warnings).unwrap_or_default()
}

/// The kind of the first store this process opened, if it opened one.
pub fn used_kind() -> Option<&'static str> {
    USED.get().copied()
}

fn opened(repo: &Repo) -> Opened {
    let mut stores = STORES.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(o) = stores.get(repo.root()) {
        return o.clone();
    }
    let o = open(repo, &env_lookup);
    for w in o.selection.iter().flat_map(|s| &s.warnings) {
        eprintln!("vci: warning: {w}");
    }
    let _ = USED.set(o.store.kind());
    stores.insert(repo.root().to_owned(), o.clone());
    o
}

/// Resolve `repo`'s store from `env` and the working tree's `[store]`, and
/// open it.
fn open(repo: &Repo, env: &dyn Fn(&str) -> Option<String>) -> Opened {
    // The context first: it asks git for the git directory once, and the
    // factories' copies of `repo` keep the answer.
    let cx = open_context(repo, COMMAND.get().copied().unwrap_or("vci"));
    let factories = factories(repo);
    let factories: Vec<&dyn BackendFactory> = factories.iter().map(AsRef::as_ref).collect();
    let file = crate::config::working_tree_store(repo.root());
    // The backend asked for, to name a store that fails: an unreadable
    // `[store]` names none unless the environment does.
    let wanted = match &file {
        Ok(f) => select::requested_kind(env, f.as_ref()),
        Err(_) => {
            let named = [select::ENV_STORE, select::ENV_STORE_URL]
                .iter()
                .any(|k| env(k).is_some_and(|v| !v.trim().is_empty()));
            if named {
                select::requested_kind(env, None)
            } else {
                "unknown".to_owned()
            }
        }
    };
    let sel = match file.and_then(|f| select::resolve(env, f.as_ref())) {
        Ok(sel) => sel,
        Err(e) => {
            return Opened {
                store: Arc::new(FailedStore::for_request(&factories, &wanted, &e)),
                selection: None,
            };
        }
    };
    // git-meta's deletion records: how long a push or `vci prune` keeps
    // them (`[store] deletion_records_hours`, since 2.10).
    if sel.kind.value == "git-meta" {
        vci_git::meta::set_deletion_records_keep(std::time::Duration::from_secs(
            u64::from(sel.deletion_records_hours.value) * 3600,
        ));
    }
    let store = vci_store::open(&factories, &sel, &cx)
        .unwrap_or_else(|e| Arc::new(FailedStore::for_request(&factories, &sel.kind.value, &e)));
    let store = telemetry_wrap(store);
    Opened {
        store,
        selection: Some(sel),
    }
}

/// Wrap the opened store for OTEL when the binary was built with `otel`.
fn telemetry_wrap(store: Arc<dyn AttestationStore>) -> Arc<dyn AttestationStore> {
    #[cfg(feature = "otel")]
    {
        if vci_telemetry::enabled() {
            return vci_telemetry::instrument(store);
        }
    }
    store
}

/// Close every store this process opened (their pooled connections and
/// `git cat-file` processes), as vci did before stores were shared: called
/// once the command is done.
pub fn close_all() {
    let stores = std::mem::take(&mut *STORES.lock().unwrap_or_else(|p| p.into_inner()));
    drop(stores);
}

/// An in-memory [`AttestationStore`] for unit tests of the code that uses
/// a store. Its batches can be deferred (writes applied only when the
/// batch finishes, as PostgreSQL's are) and made to fail, and its
/// capabilities can claim shared writes.
#[cfg(test)]
pub mod mem {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use vci_core::ObjectKind;
    use vci_store::{
        AttestationStore, BatchEnd, Caps, Columns, Finished, GONE, NewAttestation, NewObject,
        StoreError, StoredEnvelope, StoredManifest, StoredObject, WriteBatch, key,
    };

    /// What the store holds.
    #[derive(Default)]
    struct Data {
        /// Attestations by key: (target, bytes).
        attestations: BTreeMap<String, (String, Vec<u8>)>,
        /// The listing columns of the attestations put with some, by key.
        columns: BTreeMap<String, Columns>,
        /// Manifests by root.
        manifests: BTreeMap<String, Vec<u8>>,
        /// Format-3 objects by id: kind, bytes, when put.
        objects: BTreeMap<String, (ObjectKind, Vec<u8>, std::time::Instant)>,
    }

    impl Data {
        /// The keys of the slot `key` is in.
        fn same_slot(&self, key: &str) -> Vec<String> {
            let slot = key::parse_key(key);
            self.attestations
                .keys()
                .filter(|k| key::parse_key(k) == slot)
                .cloned()
                .collect()
        }

        fn put(
            &mut self,
            key: String,
            target: String,
            bytes: Vec<u8>,
            columns: Option<Box<Columns>>,
        ) {
            for k in self.same_slot(&key) {
                self.attestations.remove(&k);
                self.columns.remove(&k);
            }
            if let Some(c) = columns {
                self.columns.insert(key.clone(), *c);
            }
            self.attestations.insert(key, (target, bytes));
        }

        /// Whether a stored attestation's columns name `id`.
        fn referenced(&self, id: &str) -> bool {
            self.columns
                .values()
                .any(|c| c.object_ids().any(|o| o == id))
        }
    }

    /// A write waiting for its deferred batch to finish.
    enum Op {
        Put(String, String, Vec<u8>, Option<Box<Columns>>),
        Manifest(String, Vec<u8>),
        Remove(String),
        Objects(Vec<(ObjectKind, String, Vec<u8>)>),
    }

    #[derive(Default)]
    struct State {
        data: Mutex<Data>,
        /// The writes of the open deferred batch.
        pending: Mutex<Option<Vec<Op>>>,
        shared: AtomicBool,
        deferred: AtomicBool,
        /// Whether the store keeps objects and columns
        /// ([`Caps::objects`], [`Caps::columns`]).
        objects: AtomicBool,
        fail: Mutex<Option<String>>,
        /// A warning every batch's `finish` gives after applying its writes.
        warn: Mutex<Option<String>>,
        /// A test whose writes every batch loses alone (the rest stored):
        /// `finish_partial` names its attestations as lost.
        lose: Mutex<Option<String>>,
        writes: AtomicUsize,
        batches: AtomicUsize,
        /// How many times `columns` and `get_objects` were called: what a
        /// server would answer with a request each.
        columns_calls: AtomicUsize,
        object_reads: AtomicUsize,
        /// How many values `read_values` was asked for.
        values_read: AtomicUsize,
        /// How many records `columns` was asked about, how many times
        /// `object_sizes` was called, and how many bytes `get_objects`
        /// answered.
        column_records: AtomicUsize,
        size_asks: AtomicUsize,
        object_bytes: AtomicUsize,
        /// Objects `get_objects` leaves out although they are stored, as a
        /// backend does with a value it cannot decode.
        unreadable: Mutex<std::collections::BTreeSet<String>>,
    }

    impl State {
        /// Queue `op` in the open deferred batch, or give it back.
        fn queue(&self, op: Op) -> Option<Op> {
            match self.pending.lock().unwrap().as_mut() {
                Some(q) => {
                    q.push(op);
                    None
                }
                None => Some(op),
            }
        }

        fn apply(&self, op: Op) {
            let mut d = self.data.lock().unwrap();
            match op {
                Op::Put(k, t, b, c) => d.put(k, t, b, c),
                Op::Manifest(r, b) => {
                    d.manifests.insert(r, b);
                }
                Op::Remove(k) => {
                    d.attestations.remove(&k);
                    d.columns.remove(&k);
                }
                Op::Objects(objects) => {
                    let now = std::time::Instant::now();
                    for (kind, id, bytes) in objects {
                        d.objects.insert(id, (kind, bytes, now));
                    }
                }
            }
        }
    }

    /// The in-memory store. Clones share their contents.
    #[derive(Clone, Default)]
    pub struct MemStore {
        state: Arc<State>,
    }

    impl MemStore {
        /// An empty store: local, immediate batches.
        pub fn new() -> Self {
            Self::default()
        }

        /// Claim [`Caps::shared_writes`] (a shared server).
        pub fn shared(self, v: bool) -> Self {
            self.state.shared.store(v, Ordering::SeqCst);
            self
        }

        /// Make [`AttestationStore::batch`] deferred: writes are applied
        /// when the batch finishes.
        pub fn deferred(self, v: bool) -> Self {
            self.state.deferred.store(v, Ordering::SeqCst);
            self
        }

        /// Keep format-3 objects and listing columns ([`Caps::objects`],
        /// [`Caps::columns`]), as the SQL stores do; the orphan rule
        /// without its grace.
        pub fn objects(self, v: bool) -> Self {
            self.state.objects.store(v, Ordering::SeqCst);
            self
        }

        /// The stored objects' ids.
        pub fn object_ids(&self) -> Vec<String> {
            let d = self.state.data.lock().unwrap();
            d.objects.keys().cloned().collect()
        }

        /// The listing columns of the attestation stored under `key`, when
        /// it was put with some.
        pub fn columns_of(&self, key: &str) -> Option<Columns> {
            let d = self.state.data.lock().unwrap();
            d.columns.get(key).cloned()
        }

        /// The stored bytes of the attestation under `key`.
        pub fn value_of(&self, key: &str) -> Option<Vec<u8>> {
            let d = self.state.data.lock().unwrap();
            d.attestations.get(key).map(|(_, b)| b.clone())
        }

        /// Make every batch's `finish` fail with `why` (and lose its
        /// writes), or succeed again with `None`.
        pub fn failing(self, why: Option<&str>) -> Self {
            *self.state.fail.lock().unwrap() = why.map(str::to_owned);
            self
        }

        /// Make every batch lose the writes of `test_id` alone and store the
        /// rest, as a store that writes a batch as several transactions
        /// can (`finish` then fails the whole batch), or not with `None`.
        pub fn losing(self, test_id: Option<&str>) -> Self {
            *self.state.lose.lock().unwrap() = test_id.map(str::to_owned);
            self
        }

        /// Make every batch's `finish` store its writes and then warn
        /// `what` (a failure after the commit, such as git-meta's log
        /// re-stamp), or not warn again with `None`.
        pub fn warning(self, what: Option<&str>) -> Self {
            *self.state.warn.lock().unwrap() = what.map(str::to_owned);
            self
        }

        /// How many write methods were called (`put`, `put_manifest`,
        /// `remove`, `remove_manifests`), and batches opened.
        pub fn writes(&self) -> usize {
            self.state.writes.load(Ordering::SeqCst) + self.state.batches.load(Ordering::SeqCst)
        }

        /// How many times [`AttestationStore::columns`] was called (a
        /// request each on a server).
        /// How many values `read_values` was asked for, in all.
        pub fn values_read(&self) -> usize {
            self.state.values_read.load(Ordering::SeqCst)
        }

        pub fn columns_calls(&self) -> usize {
            self.state.columns_calls.load(Ordering::SeqCst)
        }

        /// How many times [`AttestationStore::get_objects`] was called (a
        /// request each on a server).
        pub fn object_reads(&self) -> usize {
            self.state.object_reads.load(Ordering::SeqCst)
        }

        /// How many records [`AttestationStore::columns`] was asked about.
        pub fn column_records(&self) -> usize {
            self.state.column_records.load(Ordering::SeqCst)
        }

        /// How many times [`AttestationStore::object_sizes`] was called.
        pub fn size_asks(&self) -> usize {
            self.state.size_asks.load(Ordering::SeqCst)
        }

        /// How many bytes [`AttestationStore::get_objects`] answered.
        pub fn object_bytes(&self) -> usize {
            self.state.object_bytes.load(Ordering::SeqCst)
        }

        /// Keep the object `id` stored but leave it out of every
        /// `get_objects` answer, as a backend does with a value that does
        /// not decode (not base64).
        pub fn make_unreadable(&self, id: &str) {
            self.state.unreadable.lock().unwrap().insert(id.to_owned());
        }

        /// The stored attestations' keys.
        pub fn keys(&self) -> Vec<String> {
            let d = self.state.data.lock().unwrap();
            d.attestations.keys().cloned().collect()
        }

        /// The stored manifests' roots.
        pub fn roots(&self) -> Vec<String> {
            let d = self.state.data.lock().unwrap();
            d.manifests.keys().cloned().collect()
        }

        fn wrote(&self) {
            self.state.writes.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The end of a [`MemStore`] batch.
    struct MemBatch(Arc<State>);

    impl BatchEnd for MemBatch {
        fn finish(self: Box<Self>) -> Result<Vec<String>, StoreError> {
            let f = self.finish_partial()?;
            if f.lost_count() > 0 {
                return Err(f.into_error().unwrap());
            }
            Ok(f.warnings)
        }

        fn finish_partial(self: Box<Self>) -> Result<Finished, StoreError> {
            let warnings: Vec<String> = self.0.warn.lock().unwrap().iter().cloned().collect();
            let mut done = Finished::stored(warnings);
            let Some(ops) = self.0.pending.lock().unwrap().take() else {
                return Ok(done);
            };
            if let Some(why) = self.0.fail.lock().unwrap().clone() {
                return Err(StoreError::unavailable("memory", why));
            }
            // The losing test's writes: lost alone.
            let losing = self.0.lose.lock().unwrap().as_deref().map(key::test_key);
            let of_losing = |k: &str| {
                losing
                    .as_deref()
                    .is_some_and(|tk| key::parse_key(k).is_some_and(|(t, _, _)| t == tk))
            };
            let mut lost = Vec::new();
            let ops: Vec<Op> = ops
                .into_iter()
                .filter(|op| match op {
                    Op::Put(k, ..) if of_losing(k) => {
                        lost.push(k.clone());
                        false
                    }
                    Op::Remove(k) => !of_losing(k),
                    _ => true,
                })
                .collect();
            if !lost.is_empty() {
                done.lose(lost, StoreError::unavailable("memory", "a write timed out"));
            }
            // Objects, then manifests, then attestations, then removals
            // (the contract's order for a deferred batch).
            let (mut objects, mut manifests, mut puts, mut removals) =
                (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            for op in ops {
                match op {
                    Op::Objects(..) => objects.push(op),
                    Op::Manifest(..) => manifests.push(op),
                    Op::Put(..) => puts.push(op),
                    Op::Remove(..) => removals.push(op),
                }
            }
            for op in objects
                .into_iter()
                .chain(manifests)
                .chain(puts)
                .chain(removals)
            {
                self.0.apply(op);
            }
            Ok(done)
        }
    }

    impl AttestationStore for MemStore {
        fn kind(&self) -> &'static str {
            "memory"
        }

        fn caps(&self) -> Caps {
            let objects = self.state.objects.load(Ordering::SeqCst);
            Caps::LOCAL
                .with_shared_writes(self.state.shared.load(Ordering::SeqCst))
                .with_objects(objects)
                .with_columns(objects)
        }

        fn list_units(&self, test_ids: &[&str]) -> Result<Vec<Vec<StoredEnvelope>>, StoreError> {
            let d = self.state.data.lock().unwrap();
            Ok(test_ids
                .iter()
                .map(|id| {
                    let prefix = key::unit_prefix(&key::test_key(id));
                    d.attestations
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .filter_map(|(k, (t, _))| StoredEnvelope::from_key(t.clone(), k))
                        .collect()
                })
                .collect())
        }

        fn list_all(&self) -> Result<Vec<StoredEnvelope>, StoreError> {
            let d = self.state.data.lock().unwrap();
            let mut all: Vec<StoredEnvelope> = d
                .attestations
                .iter()
                .filter_map(|(k, (t, _))| StoredEnvelope::from_key(t.clone(), k))
                .collect();
            all.sort_by(|a, b| (&a.target, &a.key).cmp(&(&b.target, &b.key)));
            Ok(all)
        }

        fn read_values(&self, envs: &mut [&mut StoredEnvelope]) -> Result<(), StoreError> {
            self.state
                .values_read
                .fetch_add(envs.len(), Ordering::SeqCst);
            let d = self.state.data.lock().unwrap();
            for e in envs.iter_mut() {
                match d.attestations.get(&e.key) {
                    Some((_, b)) => e.set_value(b.clone()),
                    None => e.set_error(GONE),
                }
            }
            Ok(())
        }

        fn manifest(&self, root: &str) -> Result<Option<StoredManifest>, StoreError> {
            let d = self.state.data.lock().unwrap();
            Ok(d.manifests
                .get(root)
                .map(|b| StoredManifest::with_bytes(root, b.clone())))
        }

        fn manifest_roots(&self) -> Result<Vec<String>, StoreError> {
            Ok(self.roots())
        }

        fn put(&self, att: &NewAttestation<'_>) -> Result<StoredEnvelope, StoreError> {
            self.wrote();
            att.validate()?;
            let key = match att.hinted_key() {
                Some(k) => k,
                None => {
                    let d = self.state.data.lock().unwrap();
                    d.same_slot(&att.plain_key())
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| att.plain_key())
                }
            };
            let columns = att
                .columns
                .filter(|_| self.state.objects.load(Ordering::SeqCst))
                .map(|c| Box::new(c.clone()));
            let op = Op::Put(
                key.clone(),
                att.target.clone(),
                att.envelope.to_vec(),
                columns,
            );
            if let Some(op) = self.state.queue(op) {
                self.state.apply(op);
            }
            Ok(att.stored(key))
        }

        fn get_objects(&self, ids: &[&str]) -> Result<Vec<StoredObject>, StoreError> {
            self.state.object_reads.fetch_add(1, Ordering::SeqCst);
            for id in ids {
                key::check_object_id(id)?;
            }
            if !self.state.objects.load(Ordering::SeqCst) {
                return Err(self.objects_unsupported());
            }
            let d = self.state.data.lock().unwrap();
            let unreadable = self.state.unreadable.lock().unwrap();
            let mut seen = std::collections::BTreeSet::new();
            let out: Vec<StoredObject> = ids
                .iter()
                .filter(|id| seen.insert(**id) && !unreadable.contains(**id))
                .filter_map(|id| {
                    d.objects.get(*id).map(|(kind, bytes, _)| StoredObject {
                        id: (*id).to_owned(),
                        kind: *kind,
                        bytes: bytes.clone(),
                    })
                })
                .collect();
            self.state
                .object_bytes
                .fetch_add(out.iter().map(|o| o.bytes.len()).sum(), Ordering::SeqCst);
            Ok(out)
        }

        fn object_sizes(&self, ids: &[&str]) -> Result<Vec<vci_store::ObjectSize>, StoreError> {
            self.state.size_asks.fetch_add(1, Ordering::SeqCst);
            for id in ids {
                key::check_object_id(id)?;
            }
            if !self.state.objects.load(Ordering::SeqCst) {
                return Err(self.objects_unsupported());
            }
            let d = self.state.data.lock().unwrap();
            Ok(ids
                .iter()
                .map(|id| match d.objects.get(*id) {
                    Some((_, bytes, _)) => vci_store::ObjectSize::Held(Some(bytes.len() as u64)),
                    None => vci_store::ObjectSize::Absent,
                })
                .collect())
        }

        fn put_objects(&self, objects: &[NewObject<'_>]) -> Result<usize, StoreError> {
            self.wrote();
            let mut items = Vec::with_capacity(objects.len());
            for o in objects {
                items.push((o.kind, o.validate()?, o.bytes.to_vec()));
            }
            if !self.state.objects.load(Ordering::SeqCst) {
                return Err(self.objects_unsupported());
            }
            let new = {
                let d = self.state.data.lock().unwrap();
                items
                    .iter()
                    .filter(|(_, id, _)| !d.objects.contains_key(id))
                    .count()
            };
            if let Some(op) = self.state.queue(Op::Objects(items)) {
                self.state.apply(op);
            }
            Ok(new)
        }

        fn remove_objects(&self, ids: &[&str]) -> Result<usize, StoreError> {
            for id in ids {
                key::check_object_id(id)?;
            }
            if !self.state.objects.load(Ordering::SeqCst) {
                return Err(self.objects_unsupported());
            }
            self.wrote();
            let mut d = self.state.data.lock().unwrap();
            let doomed: Vec<String> = ids
                .iter()
                .filter(|id| d.objects.contains_key(**id) && !d.referenced(id))
                .map(|id| (*id).to_owned())
                .collect();
            for id in &doomed {
                d.objects.remove(id);
            }
            Ok(doomed.len())
        }

        fn orphan_objects(&self) -> Result<Vec<String>, StoreError> {
            if !self.state.objects.load(Ordering::SeqCst) {
                return Err(self.objects_unsupported());
            }
            let d = self.state.data.lock().unwrap();
            Ok(d.objects
                .keys()
                .filter(|id| !d.referenced(id))
                .cloned()
                .collect())
        }

        fn prune_state_objects(
            &self,
            older_than: std::time::Duration,
        ) -> Result<usize, StoreError> {
            if !self.state.objects.load(Ordering::SeqCst) {
                return Err(self.objects_unsupported());
            }
            self.wrote();
            let mut d = self.state.data.lock().unwrap();
            let doomed: Vec<String> = d
                .objects
                .iter()
                .filter(|(_, (kind, _, at))| {
                    *kind == ObjectKind::State && at.elapsed() >= older_than
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in &doomed {
                d.objects.remove(id);
            }
            Ok(doomed.len())
        }

        fn columns(&self, envs: &[&StoredEnvelope]) -> Result<Vec<Columns>, StoreError> {
            self.state.columns_calls.fetch_add(1, Ordering::SeqCst);
            self.state
                .column_records
                .fetch_add(envs.len(), Ordering::SeqCst);
            let d = self.state.data.lock().unwrap();
            Ok(envs
                .iter()
                .map(|e| d.columns.get(&e.key).cloned().unwrap_or_default())
                .collect())
        }

        fn put_manifest(&self, root: &str, bytes: &[u8]) -> Result<bool, StoreError> {
            self.wrote();
            key::check_hex("input root", root)?;
            let changed =
                self.state.data.lock().unwrap().manifests.get(root) != Some(&bytes.to_vec());
            if let Some(op) = self
                .state
                .queue(Op::Manifest(root.to_owned(), bytes.to_vec()))
            {
                self.state.apply(op);
            }
            Ok(changed)
        }

        fn remove(&self, doomed: Vec<StoredEnvelope>) -> Result<Vec<StoredEnvelope>, StoreError> {
            self.wrote();
            let mut removed = Vec::new();
            for e in doomed {
                let existed = self
                    .state
                    .data
                    .lock()
                    .unwrap()
                    .attestations
                    .contains_key(&e.key);
                let deferred = self.state.queue(Op::Remove(e.key.clone())).is_none();
                if deferred {
                    removed.push(e);
                } else if existed {
                    self.state.apply(Op::Remove(e.key.clone()));
                    removed.push(e);
                }
            }
            Ok(removed)
        }

        fn remove_manifests(&self, roots: &[&str]) -> Result<usize, StoreError> {
            self.wrote();
            let mut d = self.state.data.lock().unwrap();
            Ok(roots
                .iter()
                .filter(|r| d.manifests.remove(**r).is_some())
                .count())
        }

        fn batch(&self) -> Result<WriteBatch, StoreError> {
            self.state.batches.fetch_add(1, Ordering::SeqCst);
            let end = Box::new(MemBatch(self.state.clone()));
            Ok(if self.state.deferred.load(Ordering::SeqCst) {
                *self.state.pending.lock().unwrap() = Some(Vec::new());
                WriteBatch::deferred(end)
            } else {
                WriteBatch::immediate(end)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_repo() -> (tempfile::TempDir, Repo) {
        let t = tempfile::tempdir().unwrap();
        let out = std::process::Command::new("git")
            .args(["init", "-q"])
            .arg(t.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "git init: {out:?}");
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = Repo::discover(&root).unwrap();
        (t, repo)
    }

    /// git-meta is the store, opened once per repository.
    #[test]
    fn the_store_is_git_meta_and_shared() {
        let (_t, repo) = git_repo();
        let a = for_repo(&repo);
        let b = for_repo(&repo.clone());
        assert_eq!(a.kind(), "git-meta");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(a.exchange().is_some());
    }

    #[test]
    fn every_backend_is_registered() {
        let (_t, repo) = git_repo();
        let kinds: Vec<&str> = factories(&repo).iter().map(|f| f.kind()).collect();
        assert_eq!(kinds, ["git-meta", "sqlite", "postgres", "libsql"]);
    }

    #[test]
    fn the_context_names_the_git_directories() {
        let (_t, repo) = git_repo();
        let cx = open_context(&repo, "prune");
        let git_dir = repo.git_dir().unwrap().into_std_path_buf();
        assert_eq!(cx.git_dir, git_dir);
        assert_eq!(cx.git_common_dir, git_dir);
        assert_eq!(cx.repo_root, repo.root().as_std_path());
        assert!(cx.long_running);
        assert_eq!(cx.command, "prune");
        assert!(!open_context(&repo, "plan").long_running);
        // No commit yet: no repository id, asked only now.
        assert!((cx.repo_id)().is_err());
    }

    #[test]
    fn a_linked_worktree_shares_the_common_dir() {
        let t = tempfile::tempdir().unwrap();
        let common = t.path().join("repo/.git");
        let wt = common.join("worktrees/w");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join("commondir"), "../..\n").unwrap();
        assert_eq!(common_dir(&wt), common.canonicalize().unwrap());
        assert_eq!(common_dir(&common), common);
    }

    /// Variables never taken out read from the environment.
    #[test]
    fn env_lookup_reads_other_variables() {
        assert_eq!(env_lookup("PATH"), std::env::var("PATH").ok());
        assert_eq!(env_lookup("VCI_STORE_URL"), None);
    }

    fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: BTreeMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| vars.get(k).cloned()
    }

    /// Selection: the environment over the working tree's `[store]` over
    /// git-meta; what cannot be selected or opened is a failed store that
    /// says why and never prints a URL's password.
    #[test]
    fn the_store_is_selected_from_the_environment_and_vci_toml() {
        let (t, repo) = git_repo();
        let o = open(&repo, &env_of(&[]));
        assert_eq!(o.store.kind(), "git-meta");
        let sel = o.selection.unwrap();
        assert_eq!(sel.kind.source, select::Source::Default);
        assert!(sel.warnings.is_empty());

        let o = open(&repo, &env_of(&[("VCI_STORE", "nope")]));
        assert_eq!(o.store.kind(), "unknown");
        let e = o.store.status().unwrap_err().to_string();
        assert!(
            e.contains("\"nope\"") && e.contains("git-meta, sqlite, postgres, libsql"),
            "{e}"
        );

        // A libsql:// URL selects libsql; neither its token nor
        // VCI_STORE_TOKEN reaches a message.
        let o = open(
            &repo,
            &env_of(&[
                (
                    "VCI_STORE_URL",
                    "libsql://db-org.turso.io?authToken=s3cret-q",
                ),
                ("VCI_STORE_TOKEN", "s3cret-env"),
            ]),
        );
        assert_eq!(o.store.kind(), "libsql");
        let sel = o.selection.unwrap();
        let all = format!("{} {sel:?} {:?}", o.store.location(), sel.describe());
        assert!(!all.contains("s3cret"), "{all}");
        assert!(
            o.store
                .location()
                .starts_with("libsql://db-org.turso.io namespace "),
            "{all}"
        );

        let o = open(&repo, &env_of(&[("VCI_STORE", "postgres")]));
        assert_eq!(o.store.kind(), "postgres");
        assert!(o.selection.is_none());
        let e = o.store.status().unwrap_err().to_string();
        assert!(e.contains("VCI_STORE_URL"), "{e}");

        let url = "postgres://u:s3cret@127.0.0.1:1/x";
        for env in [vec![("VCI_STORE", url)], vec![("VCI_STORE_URL", url)]] {
            let o = open(&repo, &env_of(&env));
            let e = o.store.status().unwrap_err().to_string();
            let all = format!("{e} {} {:?}", o.store.location(), o.selection);
            assert!(!all.contains("s3cret"), "{all}");
        }
        // A libpq string in VCI_STORE is refused without being quoted back.
        let o = open(
            &repo,
            &env_of(&[("VCI_STORE", "host=127.0.0.1 password='s3cret x'")]),
        );
        let e = o.store.status().unwrap_err().to_string();
        assert!(e.contains("not printed") && !e.contains("s3cret"), "{e}");
        // With git-meta selected, the warning about an ignored VCI_STORE_URL
        // shows no part of a password, however the string writes it.
        for url in [
            "host=db.example password = s3cret-kv",
            "host=db.example password='s3cret kv'",
            "postgress://u:s3cr/et@db.example/x",
            "postgress://u:s3cr?et@db.example/x",
        ] {
            let o = open(&repo, &env_of(&[("VCI_STORE_URL", url)]));
            assert_eq!(o.store.kind(), "git-meta");
            let sel = o.selection.unwrap();
            let all = format!("{:?} {sel:?}", sel.warnings);
            assert_eq!(sel.warnings.len(), 1, "{all}");
            for part in ["s3cr", " kv", "et@"] {
                assert!(!all.contains(part), "{part} in {all}");
            }
        }

        std::fs::write(
            t.path().join("vci.toml"),
            "[policy]\nbroken = 1\n\n[store]\nbackend = \"sqlite\"\n",
        )
        .unwrap();
        let o = open(&repo, &env_of(&[("VCI_STORE", "git-meta")]));
        assert_eq!(o.store.kind(), "git-meta");
        let sel = o.selection.unwrap();
        assert_eq!(sel.kind.source, select::Source::Env("VCI_STORE"));
        assert_eq!(sel.warnings.len(), 1, "{:?}", sel.warnings);
        assert!(sel.warnings[0].contains("overridden"), "{:?}", sel.warnings);

        std::fs::write(
            t.path().join("vci.toml"),
            "[store.postgres]\npassword = \"planted\"\n",
        )
        .unwrap();
        let o = open(&repo, &env_of(&[]));
        assert!(o.selection.is_none());
        let e = o.store.status().unwrap_err().to_string();
        assert!(
            e.contains("store.postgres.password") && !e.contains("planted"),
            "{e}"
        );

        std::fs::write(t.path().join("vci.toml"), "[store]\nbackend = 5\n").unwrap();
        let o = open(&repo, &env_of(&[]));
        assert_eq!(o.store.kind(), "unknown");
        let e = o.store.status().unwrap_err().to_string();
        assert!(e.contains("vci.toml (line 2)"), "{e}");
    }

    /// The test store keeps one record per slot, and a deferred batch's
    /// writes appear only when it finishes, or never when it fails.
    #[test]
    fn the_memory_store_defers_and_fails_batches() {
        use vci_store::KeyHint;
        let signer = "0123456789abcdef";
        let h = |issued| KeyHint { issued, tree: None };
        let s = mem::MemStore::new().deferred(true);
        let b = s.batch().unwrap();
        assert!(b.defers_writes());
        s.put_manifest("aa", b"{}").unwrap();
        s.put_for_test("src/a.test.ts", signer, "abcd", Some(&h(1)), b"one")
            .unwrap();
        assert!(s.keys().is_empty() && s.roots().is_empty());
        b.finish().unwrap();
        assert_eq!(s.keys().len(), 1);
        assert_eq!(s.roots(), ["aa"]);
        // The same slot again, with a newer hint: one record.
        s.put_for_test("src/a.test.ts", signer, "abcd", Some(&h(2)), b"two")
            .unwrap();
        assert_eq!(s.keys().len(), 1);
        assert!(s.keys()[0].ends_with(":2.-"), "{:?}", s.keys());

        let s = s.failing(Some("down"));
        let b = s.batch().unwrap();
        s.put_for_test("src/b.test.ts", signer, "abcd", None, b"x")
            .unwrap();
        let e = b.finish().unwrap_err();
        assert_eq!(e.to_string(), "memory store unavailable: down");
        assert_eq!(s.keys().len(), 1, "a failed batch writes nothing");
        assert!(s.writes() > 0);
        assert!(!s.caps().shared_writes);
        assert!(s.shared(true).caps().shared_writes);
    }

    #[test]
    fn available_parallelism_memoizes_and_vci_jobs_overrides_dynamically() {
        let expected = std::thread::available_parallelism().map_or(1, |n| n.get());
        assert!(expected >= 1);
        let first = available_parallelism();
        assert_eq!(first, expected);
        assert_eq!(first, vci_git::available_parallelism_cached());
        // Concurrent readers across both crates always observe the exact shared value.
        let results: Vec<(usize, usize)> = std::thread::scope(|s| {
            (0..8)
                .map(|_| {
                    s.spawn(|| {
                        (
                            available_parallelism(),
                            vci_git::available_parallelism_cached(),
                        )
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        assert!(
            results
                .iter()
                .all(|&(cli_n, git_n)| cli_n == expected && git_n == expected)
        );

        // `VCI_JOBS` overrides remain dynamic on every call while invalid/unset
        // values fall back to the memoized CPU count.
        assert_eq!(jobs_with(&env_of(&[("VCI_JOBS", "1")])), 1);
        assert_eq!(jobs_with(&env_of(&[("VCI_JOBS", " 7 ")])), 7);
        assert_eq!(jobs_with(&env_of(&[("VCI_JOBS", "3")])), 3);
        for fallback in [
            vec![],
            vec![("VCI_JOBS", "")],
            vec![("VCI_JOBS", "0")],
            vec![("VCI_JOBS", "-2")],
            vec![("VCI_JOBS", "not-a-number")],
        ] {
            assert_eq!(jobs_with(&env_of(&fallback)), expected, "{fallback:?}");
        }
    }

    #[test]
    fn open_context_populates_metrics_common_dir_cache_isolated_per_repo() {
        let (_t1, repo1) = git_repo();
        let (_t2, repo2) = git_repo();

        let cx1 = open_context(&repo1, "plan");
        let cx2 = open_context(&repo2, "push");
        assert_ne!(cx1.git_common_dir, cx2.git_common_dir);

        let hit1 =
            crate::metrics::lookup_cached_git_common_dir_for_test(repo1.root().as_std_path())
                .expect("repo1 cached");
        let hit2 =
            crate::metrics::lookup_cached_git_common_dir_for_test(repo2.root().as_std_path())
                .expect("repo2 cached");
        assert_eq!(hit1.as_std_path(), cx1.git_common_dir.as_path());
        assert_eq!(hit2.as_std_path(), cx2.git_common_dir.as_path());
        assert_ne!(hit1, hit2);

        // An unrelated temp directory is never served from another repo's entry.
        let non_git = tempfile::tempdir().unwrap();
        assert_eq!(
            crate::metrics::lookup_cached_git_common_dir_for_test(non_git.path()),
            None
        );
    }

    #[test]
    fn open_context_reuses_repo_common_git_dir_for_linked_worktree() {
        let (_t, main_repo) = git_repo();
        let wt_parent = tempfile::tempdir().unwrap();
        let wt_dir = wt_parent.path().join("linked-wt");
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(main_repo.root().as_str())
            .args(["worktree", "add", "-q", "-b", "wt-branch"])
            .arg(&wt_dir)
            .status()
            .unwrap();
        assert!(st.success(), "git worktree add failed");

        let wt_utf8 = camino::Utf8PathBuf::from_path_buf(wt_dir.canonicalize().unwrap()).unwrap();
        let wt_repo = Repo::discover(&wt_utf8).unwrap();
        let main_ctx = open_context(&main_repo, "plan");
        let wt_ctx = open_context(&wt_repo, "plan");

        assert_ne!(wt_ctx.git_dir, main_ctx.git_dir);
        assert_eq!(wt_ctx.git_common_dir, main_ctx.git_common_dir);
        assert_eq!(wt_ctx.git_common_dir, common_dir(&wt_ctx.git_dir));
    }
}
