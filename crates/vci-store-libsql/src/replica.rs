//! The replica mode: reads come from a local file, synced from the server
//! when the store is first used and again at each later prefetch; writes go
//! to the server, and through to the file once they are stored.
//! `docs/STORE-BACKENDS.md` section 18, "The replica mode".
//!
//! * **The file** is a SQLite store file ([`vci_store_sqlite`], under the
//!   name `libsql`), by default `<git common dir>/vci-store.libsql`. Beside
//!   it, `<file>.sync` says which server and namespace it copies, up to
//!   which entry of the server's change log, that entry's fingerprint and
//!   when the namespace was created. A file without one is not a replica (a
//!   local-mode store, say), and a file that is not a database is not one
//!   either: neither is read or written, and the store is unavailable until
//!   `VCI_STORE_REPLICA` names another file.
//! * **The sync** is one request (after the statement's description, a
//!   handle's first request, which is bounded by the connect timeout):
//!   the namespace's schema version (a newer one is refused) and
//!   everything the change log names since the last sync, in one
//!   snapshot, plus format-3 objects, attestation columns and `gone`
//!   rows by `seq`. Everything is
//!   read when the file is new, belongs to another server or namespace, is
//!   older than the log, or when the log no longer holds the entry the file
//!   was synced to as it was (the namespace was dropped and created again,
//!   or restored to an earlier point). It is applied in one transaction, so
//!   a reader never sees half of it. A sync that fails (the server
//!   unreachable, a deadline run out) leaves the file as it was: the plan,
//!   `vci run`, `vci ci`, `vci explain` and `vci verify` read it as it is
//!   with a warning (a stale replica only makes units run), while `vci
//!   store`, `vci fetch`, `vci push` and `vci prune`, which are about the
//!   store itself, fail; they also fail on a replica they cannot keep (a
//!   directory vci cannot write, a sync that cannot be written to the
//!   file), whether or not the server holds anything yet.
//! * **Reads** come from the file, a snapshot taken at its sync. Before
//!   the caller's first prefetch, `read_values` syncs what changed first,
//!   so a key removed since it was listed reads as gone (section 4); after
//!   a prefetch, the file as that prefetch synced it.
//! * **Writes** are the remote mode's, then the same writes to the file.
//!   They need a usable replica (a file vci can keep beside its server). A
//!   write that cannot be written through leaves this handle reading from
//!   the server for the rest of the process, so it still reads its own
//!   writes; the next sync brings them to the file.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use libsql::Value as V;
use serde_json::json;
use vci_core::ObjectKind;
use vci_store::timing::Step;
use vci_store::{
    AttestationStore, Columns, KeyHint, NewAttestation, NewObject, StoreError, StoredEnvelope, key,
    object_from_base64, object_kind,
};
use vci_store_sqlite::{SqliteOptions, SqliteStore};

use crate::batch::{After, Pending};
use crate::conn::{Fail, KIND, READ, col_int, col_text, col_value};
use crate::remote::Remote;

/// The commands for which a replica that cannot be synced is an error:
/// they report on or change the store itself (`vci store info`, fetch,
/// push, prune), so a stale file would answer for a server that was not
/// asked.
const STRICT_COMMANDS: &[&str] = &["store", "fetch", "push", "prune"];

/// The replica of one remote handle.
pub(crate) struct Replica {
    pub(crate) remote: Arc<Remote>,
    pub(crate) path: PathBuf,
    opts: SqliteOptions,
    /// Read the file as it is when a sync fails (with a warning), rather
    /// than fail.
    stale_ok: bool,
    local: OnceLock<Result<SqliteStore, String>>,
    /// One sync of this handle at a time. The file itself is locked
    /// across handles and processes (`with_replica_lock`).
    syncing: Mutex<()>,
    /// `<file>.sync` is known to exist.
    marked: AtomicBool,
    /// The file's directory was found writable.
    writable_dir: OnceLock<()>,
    /// The caller has prefetched: reads may come from the file as that
    /// prefetch synced it (section 4's snapshot), until the next one.
    prefetched: AtomicBool,
    /// A write could not be written through: reads go to the server.
    degraded: AtomicBool,
    write_through_warned: AtomicBool,
    resync_warned: AtomicBool,
}

/// What the sync found on the server.
#[derive(Default)]
struct Changes {
    /// The change log's last entry.
    seq: i64,
    /// Entries up to this one were dropped from the log.
    floor: i64,
    /// The namespace's format-3 counter (`vci_schema.seq`, STORE-V2
    /// section 2.1): the position every write transaction stamps on the
    /// rows it touches; 0 on a namespace without the format-3 layout.
    seq2: i64,
    /// `gone` rows up to this `seq` were purged: a file whose format-3
    /// cursor is older missed deletions and syncs everything.
    gone_floor: i64,
    /// The keys whose `gone` rows are past the cursor: removed on the
    /// server. Object ids in `gone` land in [`Changes::gone_objects`].
    removed: BTreeSet<String>,
    /// Object ids whose `gone` rows are past the cursor.
    gone_objects: BTreeSet<String>,
    /// The fingerprint of the entry the file was synced to, as the log
    /// holds it now (`None`: gone, or the file was synced to none).
    mark_then: Option<String>,
    /// The fingerprint of the log's last entry.
    mark_now: Option<String>,
    /// When the namespace was created.
    epoch: Option<i64>,
    /// The attestations of the slots touched: key, target, value.
    attestations: Vec<(String, String, Result<Vec<u8>, String>)>,
    /// The slots touched, as `test key:signer:storage key`.
    slots: BTreeSet<String>,
    /// The manifests touched: root, value.
    manifests: Vec<(String, Result<Vec<u8>, String>)>,
    /// The roots touched.
    roots: BTreeSet<String>,
    /// Objects touched: id, kind, bytes.
    objects: Vec<(String, ObjectKind, Vec<u8>)>,
    /// Attestation columns by key (format-3 listing pre-filter).
    columns: BTreeMap<String, Columns>,
}

/// What `<file>.sync`'s `v` says: which values the vci that synced the
/// file could read. 1 (2.8.1 and before) read only values stored as they
/// are; 2 (2.8.2) reads zstd frames too; 3 (2.9) syncs format-3 records
/// and deletions by `seq` beside the log (`seq2`); 4 syncs objects and
/// attestation columns into the replica file. A sync leaves out a
/// value it cannot read (its unit runs) yet moves the mark past it, so
/// the changes after the mark never bring it back: a file whose sidecar
/// has an older `v` (or none) is synced in full once, and has every value
/// this vci reads. A vci that reads a new encoding raises it.
const SYNC_FORMAT: i64 = 4;

/// `<file>.sync`: which server and namespace the file copies, and up to
/// which entry of its log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sidecar {
    /// [`SYNC_FORMAT`] of the vci that synced the file (0: none said).
    format: i64,
    source: String,
    seq: i64,
    /// The fingerprint of entry `seq` (its time, slot or root).
    mark: Option<String>,
    /// When the namespace was created.
    epoch: Option<i64>,
    /// The format-3 cursor: `vci_schema.seq` as of the sync (0: none).
    seq2: i64,
}

/// Why a sync did not happen.
enum SyncFail {
    /// The server could not be asked (or answered with an error).
    Server(StoreError),
    /// The file could not be brought up to date or marked.
    File(String),
}

/// `<file>.sync`.
fn sidecar(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".sync");
    PathBuf::from(s)
}

/// `<file>.lock`: the exclusive lock of one replica file.
fn lock_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".lock");
    PathBuf::from(s)
}

/// In-process mutex for `path`. Unix `flock` (and [`File::lock`]) is
/// per-process, so two threads of one process would both take the file
/// lock; this mutex serializes them, and the file lock serializes
/// processes that share the default replica path.
fn replica_mutex(path: &Path) -> Arc<Mutex<()>> {
    static MAP: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut map = MAP
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    map.entry(key)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Run `f` while this process and every other hold `path`'s replica lock.
/// Waits at most `timeout` for the file lock (the store's busy timeout).
fn with_replica_lock<T>(
    path: &Path,
    timeout: Duration,
    f: impl FnOnce() -> T,
) -> Result<T, String> {
    let mutex = replica_mutex(path);
    let _thread = mutex.lock().unwrap_or_else(PoisonError::into_inner);
    let lock_file = open_lock_file(path)?;
    lock_exclusive(&lock_file, timeout)
        .map_err(|e| format!("cannot lock the replica {}: {e}", lock_path(path).display()))?;
    let out = f();
    let _ = lock_file.unlock();
    Ok(out)
}

fn open_lock_file(path: &Path) -> Result<File, String> {
    let lock = lock_path(path);
    if let Some(dir) = lock.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot keep the replica {}: {e}", path.display()))?;
    }
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock)
        .map_err(|e| format!("cannot open {}: {e}", lock.display()))
}

fn lock_exclusive(file: &File, timeout: Duration) -> std::io::Result<()> {
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                if start.elapsed() >= timeout {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "replica file lock",
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
}

impl Replica {
    pub(crate) fn new(
        remote: Arc<Remote>,
        path: PathBuf,
        opts: SqliteOptions,
        command: &str,
    ) -> Replica {
        Replica {
            remote,
            path,
            opts,
            stale_ok: !STRICT_COMMANDS.contains(&command),
            local: OnceLock::new(),
            syncing: Mutex::new(()),
            marked: AtomicBool::new(false),
            writable_dir: OnceLock::new(),
            prefetched: AtomicBool::new(false),
            degraded: AtomicBool::new(false),
            write_through_warned: AtomicBool::new(false),
            resync_warned: AtomicBool::new(false),
        }
    }

    /// The replica, synced the first time it is asked for.
    pub(crate) fn local(&self) -> Result<&SqliteStore, StoreError> {
        self.local
            .get_or_init(|| self.open_and_sync())
            .as_ref()
            .map_err(|e| StoreError::unavailable(KIND, e.clone()))
    }

    /// Whether reads go to the server (a write could not be written
    /// through, so the file lacks it).
    pub(crate) fn degraded(&self) -> bool {
        self.degraded.load(Ordering::Relaxed)
    }

    /// Before a write: the file is a usable replica, and one vci can keep
    /// (its directory takes `<file>.sync`), so a file that is not a
    /// replica, or a directory vci cannot write, refuses the write instead
    /// of leaving the file behind the server. Nothing is created here: the
    /// write marks the file once the server stored it.
    pub(crate) fn writable(&self) -> Result<(), StoreError> {
        self.local()?;
        if self.marked.load(Ordering::Relaxed) || self.writable_dir.get().is_some() {
            return Ok(());
        }
        self.probe(true)
            .map_err(|e| StoreError::unavailable(KIND, e))
    }

    /// Whether vci can write in the file's directory: a probe file, made
    /// there and removed at once. With `create`, the directory is made
    /// first when missing (a write is about to make the file there);
    /// without, nothing else is made, and a missing directory is judged by
    /// the nearest one above it, where it would be made.
    fn probe(&self, create: bool) -> Result<(), String> {
        let side = sidecar(&self.path);
        let dir = side
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let cannot = |at: &Path, e: std::io::Error| {
            format!(
                "the replica {} cannot be kept: cannot write in {}: {e}",
                self.path.display(),
                at.display()
            )
        };
        let at = if create {
            std::fs::create_dir_all(dir).map_err(|e| cannot(dir, e))?;
            dir
        } else {
            dir.ancestors()
                .find(|d| d.as_os_str().is_empty() || d.is_dir())
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
        };
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let name = side.file_name().map_or_else(
            || "vci-replica".into(),
            |n| n.to_string_lossy().into_owned(),
        );
        let probe = at.join(format!(
            "{name}.{}.{}.probe",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&probe, b"")
            .and_then(|()| std::fs::remove_file(&probe))
            .map_err(|e| cannot(at, e))?;
        if at == dir {
            let _ = self.writable_dir.set(());
        }
        Ok(())
    }

    /// A prefetch: the first use syncs (that is the opening sync); every
    /// later one syncs what changed since, so the next prefetch of data
    /// picks up other writers' changes (`docs/STORE-BACKENDS.md` section
    /// 4). A failed sync again is a warning, once.
    pub(crate) fn prefetch(&self) -> Result<(), StoreError> {
        self.prefetched.store(true, Ordering::Relaxed);
        let first = self.local.get().is_none();
        let store = self.local()?;
        if first || self.degraded() {
            return Ok(());
        }
        self.resync(store)
    }

    /// The file for a read that must see what the server holds now, as a
    /// remote handle's read without a prefetch does: before the caller's
    /// first prefetch, the changes since the last sync are synced first
    /// (one request when there are none), so a key another writer removed
    /// since it was listed reads as gone (section 4, `read_values`). After
    /// a prefetch, the file as that prefetch synced it.
    pub(crate) fn current(&self) -> Result<&SqliteStore, StoreError> {
        let first = self.local.get().is_none();
        let store = self.local()?;
        if !first && !self.degraded() && !self.prefetched.load(Ordering::Relaxed) {
            self.resync(store)?;
        }
        Ok(store)
    }

    /// Sync `store` again: a failure is a warning, once, and the file is
    /// read as it is; for the commands about the store itself, an error.
    fn resync(&self, store: &SqliteStore) -> Result<(), StoreError> {
        match self.sync(store) {
            Ok(()) => {}
            Err(SyncFail::Server(e)) if !self.stale_ok => return Err(e),
            Err(SyncFail::File(e)) if !self.stale_ok => {
                return Err(StoreError::unavailable(
                    KIND,
                    format!("the replica {} cannot be kept: {e}", self.path.display()),
                ));
            }
            Err(SyncFail::Server(e)) => self.warn_resync(&e.to_string()),
            Err(SyncFail::File(e)) => self.warn_resync(&e),
        }
        Ok(())
    }

    fn warn_resync(&self, why: &str) {
        if !self.resync_warned.swap(true, Ordering::Relaxed) {
            eprintln!(
                "vci: warning: cannot sync the libsql replica {} from {} again: {why}; reading the replica as it is",
                self.path.display(),
                self.remote.conn.display()
            );
        }
    }

    /// The source this file copies, as `<file>.sync` names it.
    fn source(&self) -> Result<String, StoreError> {
        Ok(format!(
            "{} namespace {}",
            self.remote.conn.display(),
            self.remote.ns()?
        ))
    }

    fn read_sidecar(&self) -> Option<Sidecar> {
        let text = std::fs::read_to_string(sidecar(&self.path)).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).ok()?;
        Some(Sidecar {
            format: v["v"].as_i64().unwrap_or(0),
            source: v["source"].as_str()?.to_owned(),
            seq: v["seq"].as_i64()?,
            mark: v["mark"].as_str().map(str::to_owned),
            epoch: v["epoch"].as_i64(),
            seq2: v["seq2"].as_i64().unwrap_or(0),
        })
    }

    fn write_sidecar(&self, s: &Sidecar) -> std::io::Result<()> {
        let side = sidecar(&self.path);
        if let Some(dir) = side.parent() {
            std::fs::create_dir_all(dir)?;
        }
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let tmp = side.with_extension(format!(
            "sync.{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let body = json!({
            "v": SYNC_FORMAT,
            "source": s.source,
            "seq": s.seq,
            "mark": s.mark,
            "epoch": s.epoch,
            "seq2": s.seq2,
        })
        .to_string();
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &side)
    }

    fn open_store(&self) -> SqliteStore {
        SqliteStore::open_path(&self.path, self.opts)
    }

    /// Open the file and bring it up to date (see the module docs).
    fn open_and_sync(&self) -> Result<SqliteStore, String> {
        let store = self.open_store();
        let found = self.read_sidecar();
        let exists = self.path.exists();
        if exists && found.is_none() {
            return Err(format!(
                "{} is not a replica (it has no {}): it may be a local libsql store; set $VCI_STORE_REPLICA to another file",
                self.path.display(),
                sidecar(&self.path).display()
            ));
        }
        if exists && let Err(e) = store.status() {
            return Err(format!(
                "the replica {} cannot be read ({e}): remove it, or set $VCI_STORE_REPLICA to another file",
                self.path.display()
            ));
        }
        let source = self.source().map_err(|e| e.to_string())?;
        let same = found.as_ref().is_some_and(|s| s.source == source);
        if !self.stale_ok {
            // The commands about the store say whether this replica can
            // be kept, before the sync finds anything to write (an empty
            // namespace writes nothing).
            self.probe(false)?;
        }
        match self.sync(&store) {
            Ok(()) => Ok(store),
            Err(SyncFail::Server(e)) if exists && !same => Err(format!(
                "{} copies another store, and syncing it from {source} failed: {e}",
                self.path.display()
            )),
            Err(SyncFail::Server(e)) if !self.stale_ok => Err(format!(
                "cannot sync the replica {} from {}: {e}",
                self.path.display(),
                self.remote.conn.display()
            )),
            Err(SyncFail::Server(e)) => {
                eprintln!(
                    "vci: warning: cannot sync the libsql replica {} from {}: {e}; reading the replica as it is",
                    self.path.display(),
                    self.remote.conn.display()
                );
                Ok(store)
            }
            Err(SyncFail::File(e)) if !self.stale_ok => Err(format!(
                "the replica {} cannot be kept: {e}",
                self.path.display()
            )),
            Err(SyncFail::File(e)) => {
                eprintln!(
                    "vci: warning: cannot apply the sync of the libsql replica {}: {e}; reading the replica as it is",
                    self.path.display()
                );
                Ok(store)
            }
        }
    }

    /// Bring `store` (this replica's file) up to date with the server: the
    /// changes since the entry `<file>.sync` names, or everything.
    /// Apply, sidecar updates and write-through of one replica file run
    /// one at a time: a snapshot applied after a later write-through, or
    /// a sidecar advanced past a row the file never got, would leave that
    /// row missing until a full sync. The server request itself is not
    /// under that lock; if the sidecar moved while it was in flight, the
    /// sync starts again from the new mark.
    fn sync(&self, store: &SqliteStore) -> Result<(), SyncFail> {
        let _one = self.syncing.lock().unwrap_or_else(PoisonError::into_inner);
        let deadline = Instant::now() + self.opts.busy_timeout;
        loop {
            if self.sync_once(store)? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(SyncFail::File(
                    "the replica changed while it was being synced".into(),
                ));
            }
        }
    }

    /// One fetch and, if `<file>.sync` is still the mark the fetch used,
    /// one apply. `Ok(false)`: the sidecar moved, try again.
    fn sync_once(&self, store: &SqliteStore) -> Result<bool, SyncFail> {
        let source = self.source().map_err(SyncFail::Server)?;
        let found = self.read_sidecar();
        let exists = self.path.exists();
        let same = found.as_ref().filter(|s| s.source == source);
        let step = Step::start(KIND);
        let last = same.map_or(0, |s| s.seq);
        let last2 = same.map_or(0, |s| s.seq2);
        let mut full = last == 0 && last2 == 0;
        let mut changes = self.changes(last, last2, full).map_err(SyncFail::Server)?;
        if let (Some(c), Some(s)) = (&changes, same)
            && !full
            && (c.floor > last
                || c.seq < last
                // The entry synced to is still in the log (none is dropped
                // above the floor) and must be the same one.
                || (c.floor < last && c.mark_then != s.mark)
                || c.epoch.is_none()
                || c.epoch != s.epoch
                || s.format < SYNC_FORMAT
                // The format-3 cursor is older than the `gone` purge
                // horizon (deletions it never saw were purged), or past
                // the counter (restored to an earlier point).
                || c.gone_floor > last2
                || c.seq2 < last2)
        {
            // Older than the log, or the log is not the one the file was
            // synced from (dropped and created again, restored), or synced
            // by a vci that left out values this one reads: all.
            full = true;
            changes = self.changes(0, 0, true).map_err(SyncFail::Server)?;
        }
        with_replica_lock(&self.path, self.opts.busy_timeout, || {
            if self.read_sidecar() != found {
                return Ok(false);
            }
            let Some(changes) = changes else {
                // The server holds nothing for this namespace (its tables are
                // gone, or were never made): neither does the file.
                if exists {
                    self.reconcile_to_nothing(store, &source)?;
                }
                return Ok(true);
            };
            // The file is a replica from its first write on; an interrupted
            // full sync is done again in full.
            let before = if full {
                Sidecar {
                    source: source.clone(),
                    ..Sidecar::default()
                }
            } else {
                same.cloned().unwrap_or_default()
            };
            self.write_sidecar(&before).map_err(|e| {
                SyncFail::File(format!(
                    "cannot write {}: {e}",
                    sidecar(&self.path).display()
                ))
            })?;
            self.marked.store(true, Ordering::Relaxed);
            let (na, nm) = (changes.attestations.len(), changes.manifests.len());
            apply_changes(store, &changes, full).map_err(|e| SyncFail::File(e.to_string()))?;
            let after = Sidecar {
                format: SYNC_FORMAT,
                source,
                seq: changes.seq,
                mark: changes.mark_now.clone(),
                epoch: changes.epoch,
                seq2: changes.seq2,
            };
            if let Err(e) = self.write_sidecar(&after) {
                eprintln!(
                    "vci: warning: cannot write {}: {e}; the next sync reads the same changes again",
                    sidecar(&self.path).display()
                );
            }
            step.done(format_args!(
                "sync replica: {na} attestation(s), {nm} manifest(s), {}",
                if full { "everything" } else { "changes" }
            ));
            Ok(true)
        })
        .map_err(SyncFail::File)?
    }

    /// The server holds nothing for the namespace: empty the file, which
    /// stays a replica of it (from entry 0).
    fn reconcile_to_nothing(&self, store: &SqliteStore, source: &str) -> Result<(), SyncFail> {
        let empty = Sidecar {
            source: source.to_owned(),
            ..Sidecar::default()
        };
        self.write_sidecar(&empty).map_err(|e| {
            SyncFail::File(format!(
                "cannot write {}: {e}",
                sidecar(&self.path).display()
            ))
        })?;
        self.marked.store(true, Ordering::Relaxed);
        apply_changes(store, &Changes::default(), true).map_err(|e| SyncFail::File(e.to_string()))
    }

    /// What changed on the server since log entry `last` and format-3
    /// position `last2` (everything when `full`); `None` when the server
    /// holds nothing for this namespace. The namespace's schema version
    /// comes with it: a newer one is refused. The statement for a
    /// namespace with the format-3 layout is sent first (the attestations
    /// and `gone` rows past `last2` come in the same request as the log's):
    /// refused by a namespace without the layout (a column or the `gone`
    /// table missing), the plain one follows, so a 2.9 replica of a 2.8
    /// namespace costs one more request a sync until the namespace is
    /// upgraded, and one of a 2.9 namespace none.
    fn changes(&self, last: i64, last2: i64, full: bool) -> Result<Option<Changes>, StoreError> {
        let t = self.remote.ready()?;
        let ns = self.remote.ns()?.to_owned();
        let params = vec![V::Integer(last), V::Integer(i64::from(full)), V::Text(ns)];
        let with_seq = {
            let mut with = params.clone();
            with.push(V::Integer(last2));
            with
        };
        // Prefer the version already known on this handle (no status
        // request). A new handle tries `sync_v2` first; after `--finish`
        // that names dropped tables and the finished statement follows
        // (one more request that once, then remembered via the header).
        let known_finished = self.remote.known_finished();
        let mut v2 = true;
        let mut r = if self.remote.v2_known_no() {
            v2 = false;
            self.remote.query(READ, &t.sync, params.clone())
        } else if known_finished {
            self.remote.query(READ, &t.sync_finished, with_seq.clone())
        } else {
            self.remote.query(READ, &t.sync_v2, with_seq.clone())
        };
        // sync_v2 names manifests/log: after `--finish` those tables are
        // gone (`no such table`), so the finished statement follows.
        if v2
            && !known_finished
            && match &r {
                Err(Fail::Store(e)) => {
                    let lower = e.to_string().to_ascii_lowercase();
                    lower.contains("no such table")
                }
                _ => false,
            }
        {
            r = self.remote.query(READ, &t.sync_finished, with_seq.clone());
        }
        if v2
            && match &r {
                Err(Fail::Absent) => true,
                Err(Fail::Store(e)) => e
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("no such column"),
                Ok(_) => false,
            }
        {
            v2 = false;
            r = self.remote.query(READ, &t.sync, params);
        }
        let rows = match r {
            Ok(rows) => rows,
            Err(Fail::Absent) => return Ok(None),
            Err(Fail::Store(e)) => return Err(e),
        };
        self.remote.found_v2(v2);
        let mut c = Changes::default();
        let mut version = None;
        for row in rows {
            if row.len() < 7 {
                continue;
            }
            match col_int(&row[0]) {
                Some(0) => {
                    version = col_int(&row[4]);
                    c.mark_then = col_text(&row[1]);
                    c.mark_now = col_text(&row[2]);
                    c.epoch = col_int(&row[3]);
                    c.seq = col_int(&row[5]).unwrap_or(0);
                    c.floor = col_int(&row[6]).unwrap_or(0);
                    c.seq2 = row.get(7).and_then(col_int).unwrap_or(0);
                    c.gone_floor = row.get(8).and_then(col_int).unwrap_or(0);
                }
                Some(1) => {
                    if let (Some(k), Some(t)) = (col_text(&row[1]), col_text(&row[2])) {
                        c.attestations.push((k, t, col_value(&row[3], &row[4])));
                    }
                }
                // A row written by `seq`: its slot ends as the server has
                // it, like a slot the log names.
                Some(5) => {
                    if let (Some(k), Some(t)) = (col_text(&row[1]), col_text(&row[2])) {
                        if let Some((tk, s, x)) = key::parse_key(&k) {
                            c.slots.insert(format!("{tk}:{s}:{x}"));
                        }
                        c.attestations.push((k, t, col_value(&row[3], &row[4])));
                    }
                }
                Some(6) => {
                    // Attestation key and/or object id in the gone row.
                    c.removed.extend(col_text(&row[1]));
                    c.gone_objects.extend(col_text(&row[2]));
                }
                Some(2) => c.slots.extend(col_text(&row[1])),
                Some(3) => {
                    if let Some(r) = col_text(&row[1]) {
                        c.manifests.push((r, col_value(&row[3], &row[4])));
                    }
                }
                Some(4) => c.roots.extend(col_text(&row[1])),
                Some(7) => {
                    // id, kind as text, bytes (base64 text or blob).
                    if let (Some(id), Some(kind_s)) = (col_text(&row[1]), col_text(&row[2])) {
                        let kind = kind_s.parse::<u8>().ok().and_then(object_kind);
                        let bytes = match &row[3] {
                            V::Text(s) => object_from_base64(s).ok(),
                            V::Blob(b) => Some(b.clone()),
                            _ => None,
                        };
                        if let (Some(kind), Some(bytes)) = (kind, bytes) {
                            c.objects.push((id, kind, bytes));
                        }
                    }
                }
                Some(8) => {
                    if let Some(k) = col_text(&row[1]) {
                        let cols = columns_from_sync_row(&row);
                        c.columns.insert(k, cols);
                    }
                }
                _ => {}
            }
        }
        match version {
            None => Ok(None),
            Some(v) => {
                self.remote.found_version(v)?;
                Ok(Some(c))
            }
        }
    }

    /// Make the file a replica before it is first written: when the server
    /// held nothing for this namespace at the sync, the file does not exist
    /// yet and has no `<file>.sync`; it gets one at entry 0, so the next
    /// sync reads everything.
    fn mark(&self) -> Result<(), StoreError> {
        if self.marked.load(Ordering::Relaxed) || self.read_sidecar().is_some() {
            self.marked.store(true, Ordering::Relaxed);
            return Ok(());
        }
        let source = self.source()?;
        self.write_sidecar(&Sidecar {
            source,
            ..Sidecar::default()
        })
        .map_err(|e| {
            StoreError::unavailable(
                KIND,
                format!("cannot write {}: {e}", sidecar(&self.path).display()),
            )
        })?;
        self.marked.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// The same writes as `p`, to the file (after the server stored them).
    /// A failure is a warning, and this handle reads from the server from
    /// then on (the file lacks the write); the next sync reads them from
    /// the server.
    pub(crate) fn write_through(&self, p: &Pending) {
        if self.degraded() {
            return;
        }
        let Some(Ok(store)) = self.local.get() else {
            return;
        };
        let r = with_replica_lock(&self.path, self.opts.busy_timeout, || {
            (|| -> Result<(), StoreError> {
                self.mark()?;
                let b = store.batch()?;
                if !p.objects.is_empty() {
                    let objs: Vec<NewObject<'_>> = p
                        .objects
                        .values()
                        .map(|(kind, bytes)| NewObject::new(*kind, bytes))
                        .collect();
                    store.put_objects(&objs)?;
                }
                for (root, (_, bytes)) in &p.manifests {
                    store.put_manifest(root, bytes)?;
                }
                let mut gone: Vec<StoredEnvelope> = p
                    .removals
                    .iter()
                    .filter_map(|k| StoredEnvelope::from_key("project", k))
                    .collect();
                if !p.emptied.is_empty() {
                    for e in store.list_all()? {
                        if p.emptied.contains(&(
                            e.test_key.clone(),
                            e.signer.clone(),
                            e.storage_key.clone(),
                        )) {
                            gone.push(e);
                        }
                    }
                }
                if !gone.is_empty() {
                    store.remove(gone)?;
                }
                if !p.object_removals.is_empty() {
                    // The server already applied the orphan rule; the local
                    // put_at was not aged with it, so forget without re-checking.
                    let ids: Vec<&str> = p.object_removals.iter().map(String::as_str).collect();
                    let _ = store.forget_objects(&ids)?;
                }
                for r in p.attestations.values() {
                    put_copy(store, &r.key, &r.target, &r.value, r.columns.as_ref())?;
                }
                // SQLite's batch warns of nothing after its commit.
                b.finish().map(drop)
            })()
        })
        .unwrap_or_else(|e| Err(StoreError::unavailable(KIND, e)));
        if let Err(e) = r {
            self.degraded.store(true, Ordering::Relaxed);
            if !self.write_through_warned.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "vci: warning: cannot write through to the libsql replica {}: {e}; reading from {} for the rest of this command, and the next sync brings the writes to the replica",
                    self.path.display(),
                    self.remote.conn.display()
                );
            }
        }
    }

    /// The hook a batch of this replica runs after each write.
    pub(crate) fn after(self: &Arc<Self>) -> After {
        let me = Arc::clone(self);
        Arc::new(move |p: &Pending| me.write_through(p))
    }
}

/// Store a record under exactly `key`: its hint makes the same key, and an
/// unhinted put of a slot keeps (or makes) the plain key. `columns` when
/// the sync brought listing columns for this key.
fn put_copy(
    store: &SqliteStore,
    k: &str,
    target: &str,
    bytes: &[u8],
    columns: Option<&Columns>,
) -> Result<(), StoreError> {
    let Some(mut e) = StoredEnvelope::from_key(target, k) else {
        return Ok(());
    };
    e.set_value(bytes.to_vec());
    let hint: Option<KeyHint> = key::parse_key_hint(k);
    let mut att = NewAttestation::copy_of(&e, hint.as_ref());
    if let Some(c) = columns {
        att = att.with_columns(c);
    }
    store.put(&att)?;
    Ok(())
}

/// Listing columns packed into sync row kind 8.
fn columns_from_sync_row(row: &[V]) -> Columns {
    let mut cols = Columns {
        format: col_int(&row[2]).and_then(|n| u8::try_from(n).ok()),
        commit: col_text(&row[3]),
        platform: col_text(&row[4]),
        state: col_text(&row[5]),
        duration_ms: col_int(&row[6]).and_then(|n| u64::try_from(n).ok()),
        expires: col_int(&row[7]),
        ..Columns::default()
    };
    if let Some(packed) = col_text(row.get(8).unwrap_or(&V::Null)) {
        let mut parts = packed.split(char::from(1));
        cols.hdr = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
        cols.tables = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
        cols.shape = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
        cols.state_obj = parts.next().filter(|s| !s.is_empty()).map(str::to_owned);
    }
    cols
}

/// Apply what the server sent, in one transaction of the file. Each slot
/// touched ends as the server has it (its other keys removed, or every key
/// when the server holds none), and each root touched too; after a sync of
/// everything, so does every slot and root of the file (other handles may
/// be reading it, so it is reconciled in place, never replaced). Objects
/// and columns land in the file so format-3 plans read them locally.
fn apply_changes(store: &SqliteStore, c: &Changes, full: bool) -> Result<(), StoreError> {
    let b = store.batch()?;
    let remote_keys: BTreeMap<String, &String> = c
        .attestations
        .iter()
        .filter_map(|(k, _, _)| {
            let (t, s, x) = key::parse_key(k)?;
            Some((format!("{t}:{s}:{x}"), k))
        })
        .collect();
    let gone: Vec<StoredEnvelope> = store
        .list_all()?
        .into_iter()
        .filter(|e| {
            let slot = format!("{}:{}:{}", e.test_key, e.signer, e.storage_key);
            let kept = remote_keys.get(&slot).is_some_and(|k| **k == e.key);
            !kept && (full || c.slots.contains(&slot) || c.removed.contains(&e.key))
        })
        .collect();
    if !gone.is_empty() {
        store.remove(gone)?;
    }
    for (root, value) in &c.manifests {
        if let Ok(bytes) = value
            && !bytes.is_empty()
        {
            store.put_manifest(root, bytes)?;
        }
    }
    if !c.objects.is_empty() {
        let objs: Vec<NewObject<'_>> = c
            .objects
            .iter()
            .filter(|(id, kind, bytes)| {
                // Drop a row whose bytes do not hash to the id the server
                // named (fail-open: the plan fetches from the server).
                NewObject::new(*kind, bytes).validate().ok().as_deref() == Some(id.as_str())
            })
            .map(|(_, kind, bytes)| NewObject::new(*kind, bytes))
            .collect();
        if !objs.is_empty() {
            store.put_objects(&objs)?;
        }
    }
    if !c.gone_objects.is_empty() {
        // Server `gone` rows: drop locally without grace/orphan re-check
        // (the local put_at is not aged when the conformance world ages
        // the server, and the peer already decided these ids are gone).
        let ids: Vec<&str> = c.gone_objects.iter().map(String::as_str).collect();
        let _ = store.forget_objects(&ids)?;
    }
    for (k, target, value) in &c.attestations {
        match value {
            Ok(bytes) if !bytes.is_empty() => put_copy(store, k, target, bytes, c.columns.get(k))?,
            // A value this vci cannot read is left out: its unit runs (and
            // `orphan_manifests` asks the server, which still counts it).
            _ => {
                if let Some(e) = StoredEnvelope::from_key(target.clone(), k) {
                    store.remove(vec![e])?;
                }
            }
        }
    }
    let stored: BTreeSet<&str> = c
        .manifests
        .iter()
        .filter(|(_, v)| v.as_ref().is_ok_and(|b| !b.is_empty()))
        .map(|(r, _)| r.as_str())
        .collect();
    let mut gone: Vec<String> = if full {
        store.manifest_roots()?
    } else {
        c.roots.iter().cloned().collect()
    };
    gone.retain(|r| !stored.contains(r.as_str()));
    // A base goes once the manifests on it went: a few passes.
    for _ in 0..4 {
        if gone.is_empty() {
            break;
        }
        let roots: Vec<&str> = gone.iter().map(String::as_str).collect();
        if store.remove_manifests(&roots)? == 0 {
            break;
        }
        let left: BTreeSet<String> = store.manifest_roots()?.into_iter().collect();
        gone.retain(|r| left.contains(r));
    }
    b.finish().map(drop)
}
