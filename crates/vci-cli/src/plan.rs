//! `vci plan` / `vci explain` / `vci ci`: the verification algorithm.
//!
//! Default verdict is RUN. A test file is skipped only when one stored
//! candidate passes every check below, in order. Every error is caught per
//! candidate (or, for errors that affect everything, turns into "run all").

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use vci_attest::keyless::{IDENTITIES_FILE, Identities, TRUSTED_ROOT_FILE, TrustedRoot};
use vci_attest::{AllowedSigners, Envelope, Frame, VerifyError, verify_envelope};
use vci_core::objects::{hex32, parse_hex32};
use vci_core::{
    CasePrefixIndex, CheckoutCache, Descriptor, EXTERNALS_LAYER_VERSION, EntryKind, ExternalsLayer,
    Hdr, InputEntry, InputManifest, LAYER_SHAPE_VERSION, LayerShape, Mismatch, ObjectKind,
    Observation, PREDICATE_TYPE, PREDICATE_TYPE_V2, PREDICATE_TYPE_V3, RepoPath, ResolvedPredicate,
    Shape, ShapeEntry, ShapeObservations, State, Tables, VciPredicateV2, VciPredicateV3,
    check_layers_disjoint, env_value_hash, object_id,
};
use vci_git::Repo;
use vci_store::{
    AttestationStore, Choose, Prefetch, Record, StoreError, StoreStatus, StoredEnvelope,
    StoredManifest, ValueState, decode_record,
};

use crate::config::{ALLOWED_SIGNERS_FILE, CONFIG_FILE, Config, Libraries, Platform};
use crate::ctx::{Ctx, Project, TestFile, VciPredicate, mark_cross_project_ambiguity, open_repo};
use crate::envpolicy::{ChildEnvMap, lookup};
use crate::util::{glob_match, now_unix, parse_rfc3339, printable};

/// Allowed clock skew for `issued_at` in the future.
const CLOCK_SKEW_SECS: i64 = 300;

/// Prefix of the refusal `policy.rails_allow_db` waived before vci 1.4.0 (a
/// Rails test database server), as recorded in an attestation's `waived`.
/// Such an attestation is never accepted now.
const LEGACY_RAILS_NETWORK_DB_WAIVER: &str = "rails:network-db:";

/// One failed check, with expected vs actual for `explain`.
///
/// Convention for every check: `expected` is what the attestation recorded or
/// claims, `actual` is what CI computes from its own checkout, clock, policy
/// and environment now.
#[derive(Debug, Clone, Serialize)]
pub struct Failure {
    pub check: &'static str,
    /// Position of the check in the algorithm (higher = got further).
    #[serde(skip)]
    pub rank: u8,
    pub details: Vec<Detail>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Detail {
    pub what: String,
    pub expected: String,
    pub actual: String,
}

impl Failure {
    fn one(
        check: &'static str,
        rank: u8,
        what: impl Into<String>,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) -> Self {
        Self {
            check,
            rank,
            details: vec![Detail {
                what: what.into(),
                expected: expected.into(),
                actual: actual.into(),
            }],
        }
    }

    pub fn summary(&self) -> String {
        match self.details.first() {
            Some(d) if self.details.len() > 1 => {
                format!(
                    "{}: {} (+{} more)",
                    self.check,
                    d.what,
                    self.details.len() - 1
                )
            }
            Some(d) => format!("{}: {}", self.check, d.what),
            None => self.check.to_owned(),
        }
    }
}

/// Signer and time information for a candidate that got past the signature.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CandidateInfo {
    /// git-meta target the envelope was read from (`path:<p>` or `project`).
    pub target: String,
    /// git-meta key it was stored under (unverified, like the target).
    pub meta_key: String,
    pub principal: Option<String>,
    pub fingerprint: Option<String>,
    pub issued_at: Option<String>,
    pub expires_at: Option<String>,
    /// Differences the checks accepted only because of
    /// `policy.libraries = "any"` (a native library matched by library name,
    /// library versions not compared), for `explain`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accepted_by_policy: Vec<String>,
    /// Rails: the `rails_inputs` the attestation records (empty: made
    /// before 2.7.36, every input recorded), for `explain`.
    #[serde(skip)]
    pub rails_inputs: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    #[serde(flatten)]
    pub info: CandidateInfo,
    /// `None` = passed every check.
    pub failure: Option<Failure>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileVerdict {
    pub test_id: String,
    /// Relative to the project dir (what to pass to the runner).
    pub file: String,
    /// `[[projects]]` name; omitted in the single-project form.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub project: String,
    pub skip: bool,
    pub reason: String,
    /// The base policy's `libraries` for this file (omitted when "exact").
    #[serde(skip_serializing_if = "is_exact")]
    pub libraries: Libraries,
    /// Rails: the base vci.toml's `rails_inputs` and the globs it leaves
    /// out of manifests, for `explain`.
    #[serde(skip)]
    pub rails_inputs: Option<(crate::config::RailsInputs, Vec<String>)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<CandidateInfo>,
    #[serde(skip)]
    pub candidates: Vec<Candidate>,
    /// The candidate whose failure the reason names (the one that got
    /// furthest, [`best_candidate`]), by index into `candidates`; `None` when
    /// the unit skips or no candidate was checked.
    #[serde(skip)]
    pub best: Option<usize>,
    /// Index into [`PlanResult::projects`].
    #[serde(skip)]
    pub project_idx: usize,
}

/// Per-project part of a plan (what `vci ci` needs to run the remainder).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectPlan {
    /// Empty in the single-project form.
    pub name: String,
    /// Project dir relative to the repo root.
    pub path: String,
    pub adapter: String,
    /// Set when every test file of this project must run; the reason.
    pub run_all: Option<String>,
    /// The current ref matched `policy.no_skip_refs` and the policy names
    /// principals in `no_skip_refs_except`: only their attestations skip.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub no_skip_ref: Option<String>,
    /// The base policy's `no_skip_refs` match the current ref (whatever
    /// `no_skip_refs_except` says); `false` when the base policy could not be
    /// read. `vci ci --key` uses it to decide whether it may attest.
    #[serde(skip)]
    pub on_no_skip_ref: bool,
    /// The base policy's `no_skip_refs_except` (empty when the base policy
    /// could not be read).
    #[serde(skip)]
    pub no_skip_refs_except: Vec<String>,
    /// The base policy's `attest_on_any_ref` (empty when the base policy
    /// could not be read).
    #[serde(skip)]
    pub attest_on_any_ref: Vec<String>,
    #[serde(skip)]
    pub dir: camino::Utf8PathBuf,
    #[serde(skip)]
    pub child_env: Option<ChildEnvMap>,
    /// Policy settings the adapter runs tests with (`vci ci`).
    #[serde(skip)]
    pub adapter_options: vci_adapter::AdapterOptions,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanResult {
    pub base_ref: Option<String>,
    pub base_commit: Option<String>,
    /// Set when everything (every project) must run; the reason.
    pub run_all: Option<String>,
    /// Configuration problems that do not change the verdicts (also printed
    /// to stderr).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub projects: Vec<ProjectPlan>,
    pub files: Vec<FileVerdict>,
    /// The `[[projects]]` form is in use.
    #[serde(skip)]
    pub multi: bool,
    /// The configuration [`PlanResult::projects`] were made from (the base
    /// commit's, or the working tree's when the base policy could not be
    /// read), in the same order: what `vci ci --key` runs and attests with.
    #[serde(skip)]
    pub config: Option<Config>,
    /// The base commit's allowed_signers, when they could be read: whom
    /// `vci ci --key`'s key signs as.
    #[serde(skip)]
    pub allowed: Option<AllowedSigners>,
    /// `--fetch` failed (the remote and why): only attestations already
    /// stored locally were used.
    #[serde(skip)]
    pub fetch_failed: Option<String>,
    /// [`AttestationStore::kind`] of the store the candidates were read
    /// from, for `explain`.
    #[serde(skip)]
    pub store_kind: &'static str,
    /// `vci plan --early`: the answer (set by the command once the plan is
    /// made, for its `--partition`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub early: Option<crate::early::EarlyAnswer>,
}

impl ProjectPlan {
    /// Name for messages: the project name, else its directory.
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.path.clone()
        } else {
            self.name.clone()
        }
    }
}

impl PlanResult {
    pub fn skipped(&self) -> impl Iterator<Item = &FileVerdict> {
        self.files.iter().filter(|f| f.skip)
    }
    pub fn to_run(&self) -> impl Iterator<Item = &FileVerdict> {
        self.files.iter().filter(|f| !f.skip)
    }
}

pub struct PlanOptions {
    pub base_ref: Option<String>,
    /// Only verify this test (explain).
    pub only: Option<String>,
    /// Fetch attestations first, as `vci fetch` does (`Some(None)`: the
    /// default remote), while the projects are probed; fail-open.
    pub fetch: Option<Option<String>>,
    /// `--project`: only these `[[projects]]` (empty: every project). The
    /// others are not listed, probed or verified.
    pub projects: Vec<String>,
    /// `--early` (2.12.0): plan before the toolchain is installed. A Rails
    /// project whose base policy says `toolchain = "declared"` is verified
    /// against what the checkout declares ([`crate::early`]); every other
    /// project runs everything. Nothing is written to the store.
    pub early: bool,
}

/// Resolve the base ref: explicit, `$VCI_BASE_REF`, `$GITHUB_BASE_REF`
/// (as `origin/<ref>` or `<ref>`), else `origin/HEAD`, `origin/main`,
/// `origin/master`, `main`, `master`.
pub(crate) fn resolve_base(
    repo: &Repo,
    explicit: Option<&str>,
) -> Result<(String, String), String> {
    let mut tries: Vec<String> = Vec::new();
    if let Some(r) = explicit {
        tries.push(r.to_owned());
    } else if let Ok(r) = std::env::var("VCI_BASE_REF").map(|s| s.trim().to_owned())
        && !r.is_empty()
    {
        tries.push(r);
    } else {
        if let Ok(r) = std::env::var("GITHUB_BASE_REF").map(|s| s.trim().to_owned())
            && !r.is_empty()
        {
            tries.push(format!("origin/{r}"));
            tries.push(r);
        }
        for r in [
            "origin/HEAD",
            "origin/main",
            "origin/master",
            "main",
            "master",
        ] {
            tries.push(r.to_owned());
        }
    }
    let mut last = String::new();
    for r in &tries {
        match repo.resolve(r) {
            Ok(sha) => return Ok((r.clone(), sha)),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!(
        "no base ref could be resolved (tried {}): {last}",
        tries.join(", ")
    ))
}

/// Trust comes from the base commit. When the base is HEAD itself or contains
/// it (e.g. `--base-ref HEAD`, or the pull request's head or merge commit), the
/// commit under test supplies its own `allowed_signers` and policy.
fn self_referential_base(repo: &Repo, base_ref: &str, base: &str) -> Option<String> {
    let head = repo.head_commit().ok()?;
    let contains_head =
        head == base || repo.merge_base(&head, base).ok().as_deref() == Some(head.as_str());
    contains_head.then(|| {
        format!(
            "the base commit {base} ({base_ref}) is HEAD or contains it, so allowed_signers and policy come from the commit under test and a change to them there would be trusted. In CI pass the target branch's commit (e.g. github.event.pull_request.base.sha) as --base-ref."
        )
    })
}

/// Keyless trust from the base commit: `.vci/identities.toml` and the
/// Sigstore trust root (`.vci/sigstore-trusted-root.json`).
pub(crate) struct KeylessTrust {
    pub identities: Result<Identities, String>,
    pub root: Result<TrustedRoot, String>,
}

/// Read keyless trust from files already read at the base commit: `None`
/// without an identities.toml there. A file that is invalid or unreadable
/// is a warning, and every keyless candidate then fails (its unit runs)
/// naming it.
fn load_keyless(
    identities_file: Result<Option<Vec<u8>>, vci_git::GitError>,
    root_file: Result<Option<Vec<u8>>, vci_git::GitError>,
    warnings: &mut Vec<String>,
) -> Option<KeylessTrust> {
    let read = |file: &str,
                got: Result<Option<Vec<u8>>, vci_git::GitError>|
     -> Result<Option<String>, String> {
        match got {
            Ok(Some(b)) => String::from_utf8(b)
                .map(Some)
                .map_err(|_| format!("{file} at base is not UTF-8")),
            Ok(None) => Ok(None),
            Err(e) => Err(format!("reading {file} at base: {e}")),
        }
    };
    let identities = match read(IDENTITIES_FILE, identities_file) {
        Ok(None) => return None,
        Ok(Some(t)) => {
            Identities::parse(&t).map_err(|e| format!("{IDENTITIES_FILE} at base is invalid: {e}"))
        }
        Err(e) => Err(e),
    };
    let root = match read(TRUSTED_ROOT_FILE, root_file) {
        Ok(None) => Err(format!(
            "{TRUSTED_ROOT_FILE} is missing at the base commit (write it with `gh attestation trusted-root > {TRUSTED_ROOT_FILE}`, or `vci init --oidc`)"
        )),
        Ok(Some(t)) => TrustedRoot::parse(&t)
            .map_err(|e| format!("{TRUSTED_ROOT_FILE} at base is invalid: {e}")),
        Err(e) => Err(e),
    };
    for e in [identities.as_ref().err(), root.as_ref().err()]
        .into_iter()
        .flatten()
    {
        let w = format!("{e}: attestations signed keylessly (vci --oidc) are not trusted");
        eprintln!("vci: warning: {w}");
        warnings.push(w);
    }
    Some(KeylessTrust { identities, root })
}

fn current_refs(repo: &Repo) -> Vec<String> {
    let mut refs = Vec::new();
    if let Ok(r) = std::env::var("GITHUB_REF")
        && !r.is_empty()
    {
        refs.push(r);
    }
    if let Ok(out) = std::process::Command::new("git")
        .args(["-C", repo.root().as_str(), "symbolic-ref", "-q", "HEAD"])
        .output()
        && out.status.success()
    {
        let r = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !r.is_empty() {
            refs.push(r);
        }
    }
    refs
}

type InputsCheckResult = (
    Vec<vci_core::External>,
    Vec<vci_core::EnvEntry>,
    Vec<Mismatch>,
    Vec<Detail>,
);
type LayerObsSlot = Arc<std::sync::OnceLock<Result<Arc<LayerObs>, String>>>;
type LayerTupleSlot = Arc<std::sync::OnceLock<Arc<LayerTupleCheck>>>;

/// Everything computed once per project.
struct Verifier<'a> {
    ctx: &'a Ctx,
    /// Where the candidates and their input manifests are stored.
    store: &'a dyn AttestationStore,
    /// This checkout's tree (clean checkout), to check candidates made on
    /// it first.
    head_tree: Option<String>,
    project: &'a Project,
    allowed: &'a AllowedSigners,
    /// Keyless trust from the base commit (`None`: no identities.toml).
    keyless: Option<&'a KeylessTrust>,
    now: i64,
    max_ttl: i64,
    repo_id: String,
    versions: vci_adapter::ToolVersions,
    child: ChildEnvMap,
    /// The current ref matched `policy.no_skip_refs`: only principals in
    /// `policy.no_skip_refs_except` are accepted.
    no_skip_ref: Option<String>,
    /// pytest: installed distributions and the uv.lock pins.
    python_externals: Option<PythonExternals>,
    /// Go: the build list (`go list -m -json all`).
    go_modules: Option<Result<vci_adapter::InstalledExternals, String>>,
    /// Cargo: the packages Cargo.lock pins.
    cargo_lock: Option<Result<vci_adapter::InstalledExternals, String>>,
    /// Rails: the gems of the bundle Bundler resolves in this checkout.
    rails_gems: Option<Result<vci_adapter::InstalledExternals, String>>,
    /// `vci plan --early`: the toolchain the checkout declares, compared
    /// instead of the probed one ([`crate::early::toolchain_diff`]).
    declared: Option<Arc<crate::early::Declared>>,
    /// Rails: the native libraries the application opens through FFI when it
    /// boots, resolved only when a candidate records one (the plan's only
    /// boot of the application: once per project, and none when no candidate
    /// records a native library).
    natives: std::sync::OnceLock<Result<vci_adapter::InstalledExternals, String>>,
    /// The input manifests candidates reference, read from the local store.
    manifests: ManifestLoader,
    /// The format-3 objects (hdr, tables, shape; state for the failure text)
    /// the plan's candidates name, loaded once for the whole plan.
    objects: &'a ObjectLoader,
    /// The checks of each hdr object that depend on nothing but the hdr and
    /// the checkout (its global manifest's root and rehash), made once per
    /// hdr id for this project (STORE-V2 section 1.5 step 6).
    hdr_checks: Mutex<HashMap<String, Result<(), Failure>>>,
    /// The checkout, each path observed once for the whole plan.
    checkout: &'a CheckoutCache,
    /// The git-ignored children of listed directories, found once per plan.
    ignored: &'a IgnoredChildren,
    /// The current global manifest per set of global observations (one set
    /// for every file of most projects): captured once.
    #[allow(clippy::type_complexity)]
    globals: Mutex<HashMap<Vec<(RepoPath, Observation)>, Result<Arc<InputManifest>, String>>>,
    /// Whether a manifest's paths collide under case folding, per input root
    /// (a manifest is used only once its root is the signed one).
    collisions: Mutex<HashMap<String, Result<(), String>>>,
    /// The checks of each shared base manifest, made once (see [`BaseCheck`]).
    base_checks: Mutex<HashMap<String, Arc<BaseCheck>>>,
    /// The case-folded prefixes and collisions of each shape group, made
    /// once per `(shape id, group)` (see [`GroupCase`]).
    group_cases: Mutex<HashMap<(String, u8), Arc<GroupCase>>>,
    /// The outcome of each candidate checked so far that no later round can
    /// change (see [`Outcome`]), by unit and key: a round after the first
    /// checks a unit's candidates again with the ones it read, and takes
    /// these from here instead of checking them a second time.
    outcomes: Mutex<HashMap<(String, String), Arc<Outcome>>>,
    /// What the checkout holds for the entries of each shape a format-3
    /// candidate names, observed once for every unit of its run where the
    /// rest of a unit's set does not matter (see [`ShapeObservations`]).
    shapes_seen: Mutex<HashMap<String, Arc<ShapeObservations>>>,
    /// Each unit's current global manifests ([`Verifier::globals_of`]).
    globals_by_unit: Mutex<HashMap<String, Arc<GlobalsNow>>>,
    /// What each descriptor (by tables id and descriptor bytes) observes
    /// (see [`SeenInputs`]).
    inputs_seen: Mutex<HashMap<DescriptorKey, Arc<SeenInputs>>>,
    /// Predicate v3: per-`LayerShape` single-flight observation memo (observed
    /// at most once per `LayerShape` id across all Rayon threads in this
    /// `vci plan`, giving strict O(1) verification reuse without thundering
    /// herd).
    layer_obs: Mutex<HashMap<String, LayerObsSlot>>,
    /// Predicate v3: per unique sorted layer-id tuple (len >= 2) single-flight
    /// disjointness and combined case-prefix memo.
    layer_tuples: Mutex<HashMap<Vec<String>, LayerTupleSlot>>,
    /// Count of fresh `LayerShape` observations performed during this plan
    /// (for metrics and O(1) memoization verification in tests).
    #[cfg_attr(not(test), allow(dead_code))]
    layer_obs_computes: std::sync::atomic::AtomicUsize,
    /// `VCI_PLAN_RECHECK=1`: no outcome is kept for a later round, no
    /// observation is shared between candidates and a unit's global
    /// manifests are made again in each round (every candidate checked in
    /// full each time, as 2.10.0 did), to compare.
    recheck: bool,
    /// Where the verdicts phase spends its time (`VCI_TIMING=1`).
    timers: Timers,
}

/// Memoized observation of one [`LayerShape`] against the current checkout.
struct LayerObs {
    /// Observed BLAKE3(`vci/layer-root/v1` || sorted observed entries).
    root: String,
    /// Case-folded directory prefix trie of the layer's paths.
    prefixes: CasePrefixIndex,
    /// Result of checking case collisions within this layer alone.
    collisions: Result<(), String>,
    /// Foreign Python extension shadows observed in this layer (when pytest).
    shadows: Vec<Detail>,
}

/// Memoized layer × layer disjointness and combined case-prefix trie for a
/// sorted tuple of `>= 2` [`LayerShape`] ids.
struct LayerTupleCheck {
    disjoint: Result<(), String>,
    prefixes: CasePrefixIndex,
    collisions: Result<(), String>,
}

/// What a format-3 candidate's set observes at HEAD, kept for every
/// candidate with the same descriptor over the same tables object (the
/// same unit attested by two runs of one shape): the root of the manifest
/// of the observation and, once a candidate whose signed root is another
/// needed them, the entries whose kind or exec bit is not the set's
/// ([`kind_mismatches`]). Both follow from the descriptor, the tables and
/// shape it names (by id: their bytes are checked against it) and the
/// checkout, which does not change during a plan.
struct SeenInputs {
    root: String,
    kinds: std::sync::OnceLock<Vec<Mismatch>>,
}

/// A descriptor as [`SeenInputs`] are kept by: its tables object's id and
/// its bytes (which name its shape).
type DescriptorKey = (String, Vec<u8>);

/// A candidate's outcome, kept for the rounds after the one that checked it
/// (2.10.1): what the check filled in and its result, with the BLAKE3 of
/// the value it checked (a value read again later is taken from here only
/// when it is the same). Kept only for a format-3 record whose checks read
/// nothing a later round can make readable: no value error, every hdr,
/// tables and shape object it names loaded, its global manifests made and
/// its inputs observed (the checkout cache keeps no failed observation). A
/// format-1 record (its manifest and base are fetched by the rounds) and a
/// candidate whose check panicked are checked again, as before.
struct Outcome {
    value: [u8; 32],
    info: CandidateInfo,
    result: Result<(), Failure>,
}

/// Nanoseconds spent in each part of checking candidates, summed over
/// threads (so the sum can exceed the wall time), and counts; printed with
/// `VCI_TIMING=1` after the verdicts phase.
#[derive(Default)]
pub(crate) struct Timers {
    candidates: std::sync::atomic::AtomicU64,
    /// Candidates whose outcome an earlier round kept ([`Outcome`]).
    reused: std::sync::atomic::AtomicU64,
    rehashed: std::sync::atomic::AtomicU64,
    signature: std::sync::atomic::AtomicU64,
    globals: std::sync::atomic::AtomicU64,
    manifest_read: std::sync::atomic::AtomicU64,
    manifest_decode: std::sync::atomic::AtomicU64,
    collisions: std::sync::atomic::AtomicU64,
    ignored: std::sync::atomic::AtomicU64,
    rehash: std::sync::atomic::AtomicU64,
    externals: std::sync::atomic::AtomicU64,
    envs: std::sync::atomic::AtomicU64,
}

impl Timers {
    fn add(field: &std::sync::atomic::AtomicU64, since: std::time::Instant) {
        field.fetch_add(
            since.elapsed().as_nanos() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn count(field: &std::sync::atomic::AtomicU64) {
        field.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn report(&self, label: &str) {
        if !vci_core::metrics::on() {
            return;
        }
        let g = |f: &std::sync::atomic::AtomicU64| {
            f.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e9
        };
        vci_core::timing_line!(
            "{label}: {} candidate(s) checked, {} rehashed; thread-seconds: signature {:.1}, globals {:.1}, manifest read {:.1}, manifest decode {:.1}, case collisions {:.1}, ignored children {:.1}, rehash {:.1}, externals {:.1}, env {:.1}",
            self.candidates.load(std::sync::atomic::Ordering::Relaxed),
            self.rehashed.load(std::sync::atomic::Ordering::Relaxed),
            g(&self.signature),
            g(&self.globals),
            g(&self.manifest_read),
            g(&self.manifest_decode),
            g(&self.collisions),
            g(&self.ignored),
            g(&self.rehash),
            g(&self.externals),
            g(&self.envs),
        );
    }
}

/// Why a referenced input manifest cannot be used, as the `what` and
/// `actual` of a failed check's detail.
pub(crate) type ManifestUnavailable = (String, String);

/// Decode the input manifest an attestation references (`manifestRef`)
/// from what `store` returned for it. Its root is not checked here: the
/// caller compares it with the signed `inputRoot`.
pub(crate) fn load_manifest(
    store: &dyn AttestationStore,
    root: &str,
    stored: Result<Option<StoredManifest>, StoreError>,
    base: impl FnOnce(&str) -> Result<Option<StoredManifest>, StoreError>,
) -> Result<InputManifest, ManifestUnavailable> {
    match stored {
        Err(e) => Err((
            format!("manifest {root} cannot be read from the store"),
            e.to_string(),
        )),
        // A lazy store may hold it elsewhere: `vci fetch` brings it.
        Ok(None) if store.caps().lazy_values => Err((
            format!("manifest {root} not in the store: run `vci fetch`"),
            format!("missing from the local {} store", store.kind()),
        )),
        Ok(None) => Err((
            format!("manifest {root} not in the store"),
            format!("missing from the {} store", store.kind()),
        )),
        Ok(Some(m)) => match m.error {
            Some(e) => Err((format!("manifest {root} unreadable"), e)),
            None => InputManifest::from_compact_with(&m.bytes, |b| match base(b) {
                Ok(Some(s)) if s.error.is_none() => Ok(s.bytes),
                Ok(Some(s)) => Err(vci_core::ManifestError::Compact(format!(
                    "base manifest {b} unreadable: {}",
                    s.error.unwrap_or_default()
                ))),
                Ok(None) => Err(vci_core::ManifestError::MissingBase(b.to_owned())),
                Err(e) => Err(vci_core::ManifestError::Compact(format!(
                    "base manifest {b}: {e}"
                ))),
            })
            .map_err(|e| (format!("manifest {root} corrupt"), e.to_string())),
        },
    }
}

/// Reads (once each) the input manifests a project's candidates reference.
/// The verifying threads read them from the store at once: the store is
/// called from many threads (git-meta keeps a reader per concurrent caller:
/// a manifest of a large application is megabytes, and reading them one at
/// a time behind one reader serialized the plan; 2.1.0: on vex's runners,
/// 2,004 manifests of 1.9 MB took 1,124 s under one lock).
#[derive(Default)]
struct ManifestLoader {
    #[allow(clippy::type_complexity)]
    cache: Mutex<BTreeMap<String, Result<Arc<InputManifest>, ManifestUnavailable>>>,
    /// Roots (a manifest's, or its base's) a read found not fetched yet: the
    /// plan fetches them after its first pass and checks their units again
    /// (see `hydrate_for_plan`).
    not_fetched: Mutex<BTreeSet<String>>,
    /// Base manifests as read from the store, by root: a base is shared by
    /// a run's units, so every candidate of a full vex plan read the same
    /// few bases again (2.3.3: half of 150 to 270 thread-seconds of
    /// manifest reads).
    #[allow(clippy::type_complexity)]
    bases: Mutex<BTreeMap<String, Result<Option<StoredManifest>, String>>>,
    /// Each manifest's base root, as read (2.7.30).
    base_of: Mutex<HashMap<String, String>>,
    /// The bases decoded on their own, for [`BaseCheck`].
    decoded_bases: Mutex<HashMap<String, Arc<InputManifest>>>,
}

impl ManifestLoader {
    /// The base manifest `root`, read once (`read` reads it from the store).
    fn base(
        &self,
        root: &str,
        read: impl FnOnce() -> Result<Option<StoredManifest>, StoreError>,
    ) -> Result<Option<StoredManifest>, StoreError> {
        if let Some(b) = self
            .bases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
        {
            return b.clone().map_err(StoreError::Other);
        }
        let got = read();
        // A base not fetched yet is read again after the plan fetches it.
        let keep = !matches!(&got, Ok(Some(m)) if m.not_fetched());
        if keep {
            self.bases.lock().unwrap_or_else(|p| p.into_inner()).insert(
                root.to_owned(),
                got.as_ref().map(Clone::clone).map_err(ToString::to_string),
            );
        }
        got
    }

    /// The roots reads found not fetched since the last call.
    /// The root of the base manifest `root`'s manifest shares, once read.
    fn base_root_of(&self, root: &str) -> Option<String> {
        self.base_of
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
            .cloned()
    }

    /// The base manifest `root`, decoded on its own (once).
    fn base_manifest(&self, root: &str) -> Option<Arc<InputManifest>> {
        if let Some(m) = self
            .decoded_bases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
        {
            return Some(m.clone());
        }
        let bytes = match self
            .bases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
        {
            Some(Ok(Some(s))) if s.error.is_none() => s.bytes.clone(),
            _ => return None,
        };
        let m = InputManifest::from_compact_with(&bytes, |b| {
            Err(vci_core::ManifestError::NeedsBase(b.to_owned()))
        })
        .ok()?;
        if m.root() != root {
            return None;
        }
        let m = Arc::new(m);
        self.decoded_bases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(root.to_owned(), m.clone());
        Some(m)
    }

    fn take_not_fetched(&self) -> BTreeSet<String> {
        std::mem::take(&mut *self.not_fetched.lock().unwrap_or_else(|p| p.into_inner()))
    }

    /// Forget every read that failed: the next read goes to the store
    /// again (after a round fetched more values).
    fn evict_errors(&self) {
        self.bases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, b| matches!(b, Ok(Some(m)) if m.error.is_none()));
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|_, r| r.is_ok());
    }

    /// Forget what was read for these roots (and for the manifests whose
    /// base is one of them): the next read goes to the store again.
    fn evict(&self, roots: &BTreeSet<String>) {
        self.bases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|root, _| !roots.contains(root));
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|root, r| {
            !roots.contains(root)
                && !matches!(r, Err((_, detail)) if roots.iter().any(|b| detail.contains(b.as_str())))
        });
    }

    /// The manifest is read from `store` and decoded with the cache
    /// unlocked (files are verified in parallel); two threads asking for the
    /// same root at once both read it, and the first decoding wins.
    fn load(
        &self,
        store: &dyn AttestationStore,
        root: &str,
        timers: &Timers,
    ) -> Result<Arc<InputManifest>, ManifestUnavailable> {
        let _s = vci_core::span!(debug, "vci.plan.load_manifest");
        if let Some(r) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
        {
            return r.clone();
        }
        let t_read = std::time::Instant::now();
        // The base too (vci 2.1.8).
        let stored = store.manifest(root).map(|m| {
            let base = m
                .as_ref()
                .filter(|m| m.error.is_none())
                .and_then(|m| InputManifest::compact_base(&m.bytes).ok().flatten())
                .map(|b| {
                    let got = self.base(&b, || store.manifest(&b));
                    (b, got)
                });
            (m, base)
        });
        Timers::add(&timers.manifest_read, t_read);
        let t_decode = std::time::Instant::now();
        let (stored, base) = match stored {
            Ok((m, base)) => (Ok(m), base),
            Err(e) => (Err(e), None),
        };
        if let Some((b, _)) = &base {
            self.base_of
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(root.to_owned(), b.clone());
        }
        {
            let mut missing = Vec::new();
            if let Ok(Some(m)) = &stored
                && m.not_fetched()
            {
                missing.push(root.to_owned());
            }
            if let Some((b, Ok(Some(s)))) = &base
                && s.not_fetched()
            {
                missing.push(b.clone());
            }
            if !missing.is_empty() {
                self.not_fetched
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .extend(missing);
            }
        }
        let r = load_manifest(store, root, stored, |b| match base {
            Some((root, stored)) if root == b => stored,
            _ => Ok(None),
        })
        .map(Arc::new);
        Timers::add(&timers.manifest_decode, t_decode);
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.entry(root.to_owned()).or_insert(r).clone()
    }
}

/// The verdict-object byte cap of a plan (STORE-V2 section 1.5): the hdr,
/// tables and shape objects its candidates name are loaded in
/// candidate-priority order up to this many bytes, and a candidate whose
/// objects would pass it fails `inputs` (the count is logged).
const VERDICT_OBJECT_BYTES: usize = 16 << 20;

/// A decoded format-3 object, shared by every candidate naming it.
#[derive(Clone)]
enum Object {
    Hdr(Arc<Hdr>),
    Tables(Arc<Tables>),
    Externals(Arc<ExternalsLayer>),
    Shape(Arc<Shape>),
    LayerShape(Arc<LayerShape>),
    State(Arc<State>),
}

impl Object {
    fn kind(&self) -> ObjectKind {
        match self {
            Object::Hdr(_) => ObjectKind::Hdr,
            Object::Tables(_) | Object::Externals(_) => ObjectKind::Tables,
            Object::Shape(_) | Object::LayerShape(_) => ObjectKind::Shape,
            Object::State(_) => ObjectKind::State,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Object::Hdr(_) => "hdr",
            Object::Tables(_) => "tables",
            Object::Externals(_) => "externals layer",
            Object::Shape(_) => "shape",
            Object::LayerShape(_) => "layer shape",
            Object::State(_) => "state",
        }
    }
}

/// Why a format-3 object a candidate names is not at hand, as the `what`
/// and `actual` of the failed check's detail (`statement` for a hdr or
/// tables object, `inputs` for a shape).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectUnavailable {
    what: String,
    actual: String,
    /// The object was not loaded because the plan's verdict-object byte cap
    /// was reached before it (counted in the plan's metrics line).
    past_cap: bool,
}

#[derive(Default)]
struct ObjectCache {
    /// By id: the decoded object, or why it is not at hand. An id is decoded
    /// once for the whole plan; a candidate naming it with another kind than
    /// it decoded to fails on that (the kind byte inside the bytes decides).
    by_id: HashMap<String, Result<Object, ObjectUnavailable>>,
    /// The bytes of the hdr, tables and shape objects loaded so far, against
    /// [`VERDICT_OBJECT_BYTES`].
    verdict_bytes: usize,
    /// How many objects of each kind were loaded and decoded.
    loaded: [usize; 4],
    /// How many times object bytes were hashed and decoded: once per
    /// `(kind, id)` a round loads, however many candidates name it.
    #[cfg_attr(not(test), allow(dead_code))]
    decodes: usize,
    /// Every shape id a candidate named, loaded or not: the distinct runs
    /// the plan's candidates come from.
    shapes_named: BTreeSet<String>,
    /// The bytes of the state objects loaded after the verdicts
    /// ([`ObjectLoader::load_states`]), against the plan's [`StateBudget`].
    state_bytes: usize,
    /// The tables object each read format-3 candidate's statement names, by
    /// record key ([`preload_objects`]), for [`ObjectLoader::names_native_library`].
    tables_by_key: HashMap<String, String>,
}

/// Loads (once each) the format-3 objects a plan's candidates name
/// (STORE-V2 section 1.5 steps 5 and 9): the hdr and tables objects a
/// statement names and the shape its descriptor names, in one
/// `get_objects` per round ([`preload_objects`]), and on demand for an id
/// that was not in the round's batch; after the verdicts, the state
/// objects of the runs whose records the units that run failed on, within
/// the plan's [`StateBudget`] ([`ObjectLoader::load_states`]), for the
/// failure text only. Every object's BLAKE3 is recomputed and must be its
/// id; a mismatch, a missing object or a decode failure is kept as the
/// reason every candidate naming the object fails. Nothing here is trusted
/// beyond that: a store's kind column or key segment never chooses a
/// decoder (the kind byte inside the hashed bytes does), and a listing
/// column or run-state link only says which state object to load for the
/// text.
#[derive(Default)]
struct ObjectLoader {
    cache: Mutex<ObjectCache>,
    /// Candidates that failed because an object they name is past the
    /// verdict-object cap.
    past_cap: std::sync::atomic::AtomicUsize,
}

impl ObjectLoader {
    fn lock(&self) -> std::sync::MutexGuard<'_, ObjectCache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Decode `bytes` as the object `id` of `kind` and keep it (or why not).
    /// The id is checked first; then the decoder of the kind the caller
    /// expects, which refuses an object of another kind (bounded by the
    /// kind's size limit, outside the lock); then, for a verdict object,
    /// the byte cap. A later insert of an id already kept as loaded is a
    /// no-op, found before the bytes are hashed or decoded; one kept as
    /// unavailable is replaced (a round that fetched more may make it
    /// readable).
    #[cfg(test)]
    fn insert(&self, kind: ObjectKind, id: &str, bytes: &[u8]) {
        if matches!(self.lock().by_id.get(id), Some(Ok(_))) {
            return;
        }
        let decoded = self.decode(kind, id, bytes);
        self.keep(kind, id, bytes.len(), decoded);
    }

    /// `bytes` hashed and decoded as the object `id` of `kind` (outside the
    /// lock), not yet kept.
    fn decode(
        &self,
        kind: ObjectKind,
        id: &str,
        bytes: &[u8],
    ) -> Result<Object, ObjectUnavailable> {
        let _s =
            vci_core::span!(debug, "vci.plan.decode_object", kind = ?kind, bytes = bytes.len());
        self.lock().decodes += 1;
        let found = hex32(&object_id(bytes));
        if found != id {
            Err(ObjectUnavailable {
                what: format!("{kind} object {id} corrupt"),
                actual: format!("its BLAKE3 is {found}, not its id"),
                past_cap: false,
            })
        } else {
            let malformed = |e: vci_core::DecodeError| ObjectUnavailable {
                what: format!("{kind} object {id} malformed"),
                actual: e.to_string(),
                past_cap: false,
            };
            match kind {
                ObjectKind::Hdr => Hdr::decode(bytes).map(|h| Object::Hdr(Arc::new(h))),
                ObjectKind::Tables if bytes.get(3) == Some(&EXTERNALS_LAYER_VERSION) => {
                    ExternalsLayer::decode(bytes).map(|e| Object::Externals(Arc::new(e)))
                }
                ObjectKind::Tables => Tables::decode(bytes).map(|t| Object::Tables(Arc::new(t))),
                ObjectKind::Shape if bytes.get(3) == Some(&LAYER_SHAPE_VERSION) => {
                    LayerShape::decode(bytes).map(|l| Object::LayerShape(Arc::new(l)))
                }
                ObjectKind::Shape => Shape::decode(bytes).map(|s| Object::Shape(Arc::new(s))),
                ObjectKind::State => State::decode(bytes).map(|s| Object::State(Arc::new(s))),
            }
            .map_err(malformed)
        }
    }

    /// Keep `decoded`, the object `id` of `kind` and `len` bytes, unless the
    /// id is kept as loaded already; a verdict object only within the byte
    /// cap.
    fn keep(
        &self,
        kind: ObjectKind,
        id: &str,
        len: usize,
        decoded: Result<Object, ObjectUnavailable>,
    ) {
        let mut c = self.lock();
        if matches!(c.by_id.get(id), Some(Ok(_))) {
            return;
        }
        let decoded = match decoded {
            Ok(o) if kind != ObjectKind::State => {
                if c.verdict_bytes + len > VERDICT_OBJECT_BYTES {
                    Err(ObjectUnavailable {
                        what: format!("{kind} object {id} not loaded"),
                        actual: format!(
                            "{} bytes would pass the plan's verdict-object cap of {} bytes ({} loaded)",
                            len, VERDICT_OBJECT_BYTES, c.verdict_bytes
                        ),
                        past_cap: true,
                    })
                } else {
                    c.verdict_bytes += len;
                    c.loaded[kind as usize - 1] += 1;
                    Ok(o)
                }
            }
            Ok(o) => {
                c.loaded[kind as usize - 1] += 1;
                Ok(o)
            }
            Err(e) => Err(e),
        };
        c.by_id.insert(id.to_owned(), decoded);
    }

    /// Entry count of shared group `group` of shape `id` if already decoded in
    /// this plan's cache; `None` if ungrouped or not loaded.
    fn loaded_group_len(&self, id: &str, group: Option<u8>) -> Option<usize> {
        let g = group? as usize;
        let c = self.lock();
        match c.by_id.get(id) {
            Some(Ok(Object::Shape(s))) => s.groups.get(g).map(Vec::len),
            _ => None,
        }
    }

    /// Load the objects of `wanted` not loaded yet, in one `get_objects`
    /// (after a `Prefetch::Objects` on a lazy store), keeping each in the
    /// order given: the caller orders them by candidate priority, so that
    /// the byte cap falls on the least likely candidates. `wanted` names an
    /// object once per candidate (a run's 1,000 units name its one shape
    /// 1,000 times); each `(kind, id)` is hashed and decoded at its first
    /// place in the order only, and that result is kept again at each later
    /// place, as if it were decoded there: the same bytes under the same
    /// kind decode the same, and the cap is checked at every place, so that
    /// what is kept (an object, or the reason of the id's last place, with
    /// the cap's count at that place) is what an insert at every place
    /// would keep.
    fn load(&self, store: &dyn AttestationStore, timers: &Timers, wanted: &[(ObjectKind, String)]) {
        let _s = vci_core::span!(info, "vci.plan.load_objects", wanted = wanted.len());
        let mut ids: Vec<&str> = Vec::new();
        let mut asked: HashSet<&str> = HashSet::new();
        {
            let mut c = self.lock();
            for (kind, id) in wanted {
                if *kind == ObjectKind::Shape && !c.shapes_named.contains(id) {
                    c.shapes_named.insert(id.clone());
                }
                if !matches!(c.by_id.get(id), Some(Ok(_))) && asked.insert(id.as_str()) {
                    ids.push(id);
                }
            }
        }
        if ids.is_empty() {
            return;
        }
        let t_read = std::time::Instant::now();
        if store.caps().lazy_values {
            // A failure here leaves the objects missing: their candidates
            // fail, and a later round asks again.
            let _ = store.prefetch(Prefetch::Objects { ids: &ids });
        }
        let got = store.get_objects(&ids);
        Timers::add(&timers.manifest_read, t_read);
        let t_decode = std::time::Instant::now();
        match got {
            Ok(objects) => {
                let by_id: HashMap<&str, &[u8]> = objects
                    .iter()
                    .map(|o| (o.id.as_str(), o.bytes.as_slice()))
                    .collect();
                let mut decoded: HashMap<(ObjectKind, &str), Result<Object, ObjectUnavailable>> =
                    self.decode_first_places(wanted, &asked, &by_id);
                for (kind, id) in wanted {
                    if !asked.contains(id.as_str()) {
                        continue;
                    }
                    match by_id.get(id.as_str()) {
                        Some(bytes) => {
                            if matches!(self.lock().by_id.get(id), Some(Ok(_))) {
                                continue;
                            }
                            let d = decoded
                                .entry((*kind, id.as_str()))
                                .or_insert_with(|| self.decode(*kind, id, bytes))
                                .clone();
                            self.keep(*kind, id, bytes.len(), d);
                        }
                        None => {
                            let what = if store.caps().lazy_values {
                                format!("{kind} object {id} not in the store: run `vci fetch`")
                            } else {
                                format!("{kind} object {id} not in the store")
                            };
                            let mut c = self.lock();
                            if !matches!(c.by_id.get(id), Some(Ok(_))) {
                                c.by_id.insert(
                                    id.clone(),
                                    Err(ObjectUnavailable {
                                        what,
                                        actual: format!("missing from the {} store", store.kind()),
                                        past_cap: false,
                                    }),
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let mut c = self.lock();
                for (kind, id) in wanted {
                    if !matches!(c.by_id.get(id), Some(Ok(_))) {
                        c.by_id.insert(
                            id.clone(),
                            Err(ObjectUnavailable {
                                what: format!("{kind} object {id} cannot be read from the store"),
                                actual: e.to_string(),
                                past_cap: false,
                            }),
                        );
                    }
                }
            }
        }
        Timers::add(&timers.manifest_decode, t_decode);
    }

    /// [`ObjectLoader::decode`] of each asked id at its first place in
    /// `wanted` (the place [`ObjectLoader::load`] decodes it at), with the
    /// hashing and decoding of a large batch spread over the plan's threads:
    /// they are independent of each other and of the cache, which `load`
    /// then fills in order, so what it keeps is what decoding one at a time
    /// keeps. Empty for a small batch (`load` decodes as it goes).
    fn decode_first_places<'w>(
        &self,
        wanted: &'w [(ObjectKind, String)],
        asked: &HashSet<&str>,
        by_id: &HashMap<&str, &[u8]>,
    ) -> HashMap<(ObjectKind, &'w str), Result<Object, ObjectUnavailable>> {
        const PARALLEL_FROM: usize = 256;
        if by_id.len() < PARALLEL_FROM {
            return HashMap::new();
        }
        let mut first: HashSet<&str> = HashSet::new();
        let mut todo: Vec<(ObjectKind, &'w str, &[u8])> = Vec::new();
        for (kind, id) in wanted {
            if !asked.contains(id.as_str()) || !first.insert(id.as_str()) {
                continue;
            }
            if let Some(bytes) = by_id.get(id.as_str()) {
                todo.push((*kind, id.as_str(), bytes));
            }
        }
        let tctx = vci_core::trace::capture();
        let done: Vec<Result<Object, ObjectUnavailable>> = in_plan_pool(|| {
            todo.par_iter()
                .map(|(kind, id, bytes)| {
                    let _e = tctx.enter();
                    self.decode(*kind, id, bytes)
                })
                .collect()
        });
        todo.iter()
            .map(|(kind, id, _)| (*kind, *id))
            .zip(done)
            .collect()
    }

    /// The object `id`, expected to be of `kind`: from the cache, else
    /// loaded now (an id the round's batch did not name).
    fn get(
        &self,
        store: &dyn AttestationStore,
        timers: &Timers,
        kind: ObjectKind,
        id: &str,
    ) -> Result<Object, ObjectUnavailable> {
        let not_hex = || ObjectUnavailable {
            what: format!("{kind} object id {id:?}"),
            actual: "not 64 lowercase hex digits".to_owned(),
            past_cap: false,
        };
        if parse_hex32(id).is_none() {
            return Err(not_hex());
        }
        let cached = self.lock().by_id.get(id).cloned();
        let r = match cached {
            Some(r) => r,
            None => {
                self.load(store, timers, &[(kind, id.to_owned())]);
                self.lock()
                    .by_id
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| Err(not_hex()))
            }
        };
        match r {
            Ok(o) if o.kind() == kind => Ok(o),
            Ok(o) => Err(ObjectUnavailable {
                what: format!("{kind} object {id} is of another kind"),
                actual: format!("a {} object", o.kind()),
                past_cap: false,
            }),
            Err(e) => {
                if e.past_cap {
                    self.past_cap
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Err(e)
            }
        }
    }

    fn hdr(
        &self,
        store: &dyn AttestationStore,
        timers: &Timers,
        id: &str,
    ) -> Result<Arc<Hdr>, ObjectUnavailable> {
        match self.get(store, timers, ObjectKind::Hdr, id)? {
            Object::Hdr(h) => Ok(h),
            _ => unreachable!("get checks the kind"),
        }
    }

    fn tables(
        &self,
        store: &dyn AttestationStore,
        timers: &Timers,
        id: &str,
    ) -> Result<Arc<Tables>, ObjectUnavailable> {
        match self.get(store, timers, ObjectKind::Tables, id)? {
            Object::Tables(t) => Ok(t),
            other => Err(ObjectUnavailable {
                what: format!("tables object {id} is of another kind"),
                actual: format!("a {} object", other.type_name()),
                past_cap: false,
            }),
        }
    }

    fn externals_layer(
        &self,
        store: &dyn AttestationStore,
        timers: &Timers,
        id: &str,
    ) -> Result<Arc<ExternalsLayer>, ObjectUnavailable> {
        match self.get(store, timers, ObjectKind::Tables, id)? {
            Object::Externals(e) => Ok(e),
            other => Err(ObjectUnavailable {
                what: format!("externals layer object {id} is of another kind"),
                actual: format!("a {} object", other.type_name()),
                past_cap: false,
            }),
        }
    }

    fn shape(
        &self,
        store: &dyn AttestationStore,
        timers: &Timers,
        id: &str,
    ) -> Result<Arc<Shape>, ObjectUnavailable> {
        match self.get(store, timers, ObjectKind::Shape, id)? {
            Object::Shape(s) => Ok(s),
            other => Err(ObjectUnavailable {
                what: format!("shape object {id} is of another kind"),
                actual: format!("a {} object", other.type_name()),
                past_cap: false,
            }),
        }
    }

    fn layer_shape(
        &self,
        store: &dyn AttestationStore,
        timers: &Timers,
        id: &str,
    ) -> Result<Arc<LayerShape>, ObjectUnavailable> {
        match self.get(store, timers, ObjectKind::Shape, id)? {
            Object::LayerShape(l) => Ok(l),
            other => Err(ObjectUnavailable {
                what: format!("layer shape object {id} is of another kind"),
                actual: format!("a {} object", other.type_name()),
                past_cap: false,
            }),
        }
    }

    /// Load the state objects `ids` (most wanted first), for the failure
    /// text only (STORE-V2 section 1.5 step 9), within `budget`:
    ///
    /// - with a budget of no object or no byte, nothing is asked, fetched
    ///   or read: every id is over the budget;
    /// - only the first [`StateBudget::objects`] are asked for, the rest
    ///   over the budget; on a lazy store they are fetched in one
    ///   `Prefetch::Objects` (at most that many objects, each within the
    ///   state object's 16 MiB bound);
    /// - then [`AttestationStore::object_sizes`] says which the store holds
    ///   and how big they are, and they are read in order, as many at a
    ///   time as fit, within [`StateBudget::bytes`] (of every state object
    ///   this plan read): the first that would take the total past it is
    ///   not read, and neither is any after it. One whose size the store
    ///   cannot tell is read alone and kept only if it fits.
    ///
    /// Each id's outcome: loaded (its BLAKE3 is its id and it decodes as a
    /// state object); expired (the store says it does not hold it: its TTL
    /// removed it); over the budget; or unavailable (the store or the fetch
    /// failed, or the store holds a value it cannot answer, or it is corrupt
    /// or malformed), for which the text stays as it was. Never fails.
    fn load_states(
        &self,
        store: &dyn AttestationStore,
        ids: &[String],
        budget: StateBudget,
    ) -> HashMap<String, StateLoad> {
        let asked = if budget.bytes == 0 { 0 } else { budget.objects };
        let mut out: HashMap<String, StateLoad> = ids
            .iter()
            .skip(asked)
            .map(|id| (id.clone(), StateLoad::OverBudget))
            .collect();
        let take: Vec<&str> = ids
            .iter()
            .take(asked)
            .map(String::as_str)
            .filter(|id| parse_hex32(id).is_some())
            .collect();
        if take.is_empty() {
            return out;
        }
        if store.caps().lazy_values {
            // A failed fetch leaves values unread: they are unavailable.
            let _ = store.prefetch(Prefetch::Objects { ids: &take });
        }
        let sizes = match store.object_sizes(&take) {
            Ok(v) if v.len() == take.len() => v,
            _ => vec![vci_store::ObjectSize::Unknown; take.len()],
        };
        let mut stopped = false;
        let mut i = 0;
        while i < take.len() {
            if stopped {
                out.insert(take[i].to_owned(), StateLoad::OverBudget);
                i += 1;
                continue;
            }
            // The next read: the ids from here whose sizes fit the budget
            // (and one answer's bound), or one whose size is not known.
            let spent = self.lock().state_bytes;
            let mut batch: Vec<usize> = Vec::new();
            let mut planned = 0usize;
            while i < take.len() {
                match sizes[i] {
                    vci_store::ObjectSize::Absent => {
                        out.insert(take[i].to_owned(), StateLoad::Expired);
                        i += 1;
                    }
                    vci_store::ObjectSize::Held(Some(n)) => {
                        let n = usize::try_from(n).unwrap_or(usize::MAX);
                        if spent.saturating_add(planned).saturating_add(n) > budget.bytes {
                            stopped = true;
                            break;
                        }
                        if !batch.is_empty()
                            && planned.saturating_add(n) > vci_store::MAX_OBJECTS_ANSWER
                        {
                            break;
                        }
                        planned += n;
                        batch.push(i);
                        i += 1;
                    }
                    vci_store::ObjectSize::Held(None) | vci_store::ObjectSize::Unknown => {
                        if batch.is_empty() {
                            batch.push(i);
                            i += 1;
                        }
                        break;
                    }
                }
            }
            if batch.is_empty() {
                continue;
            }
            let want: Vec<&str> = batch.iter().map(|&j| take[j]).collect();
            let got: Vec<vci_store::StoredObject> = match store.get_objects(&want) {
                Ok(v) => v,
                // Over the answer's bound after all: one at a time.
                Err(StoreError::Invalid {
                    what: "objects", ..
                }) if want.len() > 1 => want
                    .iter()
                    .filter_map(|id| store.get_objects(&[id]).ok())
                    .flatten()
                    .collect(),
                Err(_) => Vec::new(),
            };
            let mut by_id: HashMap<&str, &[u8]> = got
                .iter()
                .map(|o| (o.id.as_str(), o.bytes.as_slice()))
                .collect();
            // A value bigger than its size said (or one whose size was not
            // known) that does not fit: it and every one after it are over.
            let mut over = false;
            for &j in &batch {
                let id = take[j];
                let load = match by_id.remove(id) {
                    // Held, or not known to be absent, but not answered:
                    // unreadable (not base64, not fetched), not expired.
                    None => StateLoad::Unavailable,
                    Some(_) if over => StateLoad::OverBudget,
                    Some(bytes) => {
                        let mut c = self.lock();
                        if c.state_bytes.saturating_add(bytes.len()) > budget.bytes {
                            over = true;
                            StateLoad::OverBudget
                        } else {
                            c.state_bytes += bytes.len();
                            drop(c);
                            match self.decode(ObjectKind::State, id, bytes) {
                                Ok(Object::State(st)) => {
                                    self.lock().loaded[ObjectKind::State as usize - 1] += 1;
                                    StateLoad::Loaded(st)
                                }
                                _ => StateLoad::Unavailable,
                            }
                        }
                    }
                };
                out.insert(id.to_owned(), load);
            }
            stopped |= over;
        }
        out
    }

    /// Whether a read format-3 candidate among `cands` names a loaded tables
    /// object that lists a native library (an external `native:<file>`):
    /// the hint that the plan will boot a Rails application for them
    /// ([`start_native_boots`]). Unsigned until the candidate is checked,
    /// and used for nothing else.
    fn names_native_library<'a>(&self, cands: impl Iterator<Item = &'a StoredEnvelope>) -> bool {
        let c = self.lock();
        cands
            .filter_map(|s| c.tables_by_key.get(&s.key))
            .any(|id| match c.by_id.get(id) {
                Some(Ok(Object::Tables(t))) => t
                    .externals
                    .iter()
                    .any(|e| e.name.starts_with(crate::externals::NATIVE_PREFIX)),
                Some(Ok(Object::Externals(ext))) => ext
                    .externals
                    .iter()
                    .any(|e| e.name.starts_with(crate::externals::NATIVE_PREFIX)),
                _ => false,
            })
    }

    /// The plan's metrics line (`VCI_TIMING=1`): objects loaded per kind,
    /// their bytes, the candidates past the cap and the distinct runs the
    /// candidates named.
    fn report(&self) {
        if !vci_core::metrics::on() {
            return;
        }
        let c = self.lock();
        vci_core::timing_line!(
            "objects: {} hdr, {} tables, {} shape, {} state, {} bytes, {} candidate(s) past the cap, {} distinct run(s)",
            c.loaded[0],
            c.loaded[1],
            c.loaded[2],
            c.loaded[3],
            c.verdict_bytes,
            self.past_cap.load(std::sync::atomic::Ordering::Relaxed),
            c.shapes_named.len()
        );
    }
}

/// The object ids one candidate names, with its rank in the verdict's order.
type RankedIds = ((bool, Option<i64>), ObjectIds);

/// Objects by kind and id.
type ObjectIds = Vec<(ObjectKind, String)>;

/// The verdict objects a format-3 record names (its hdr and tables, from
/// its statement, plus optional externals layer and layer shapes for v3,
/// and its shape, from its descriptor; whichever can be read), and its
/// externals-bearing tables id; `None` for any other value.
fn verdict_objects_of(bytes: &[u8]) -> Option<(ObjectIds, Option<String>)> {
    let Ok(Record::FormatThree(frame)) = decode_record(bytes) else {
        return None;
    };
    let mut ids = Vec::with_capacity(4);
    let mut tables = None;
    if let Ok(st) = serde_json::from_slice::<vci_attest::Statement>(&frame.statement) {
        match st.predicate_type.as_str() {
            PREDICATE_TYPE_V2 => {
                if let Ok(p) = serde_json::from_value::<VciPredicateV2>(st.predicate) {
                    tables = Some(p.tables.clone());
                    ids.push((ObjectKind::Hdr, p.hdr));
                    ids.push((ObjectKind::Tables, p.tables));
                }
            }
            PREDICATE_TYPE_V3 => {
                if let Ok(p) = serde_json::from_value::<VciPredicateV3>(st.predicate) {
                    tables = p.ext_layer.clone().or_else(|| Some(p.tables.clone()));
                    ids.push((ObjectKind::Hdr, p.hdr));
                    ids.push((ObjectKind::Tables, p.tables));
                    if let Some(ext) = p.ext_layer {
                        ids.push((ExternalsLayer::STORAGE_KIND, ext));
                    }
                    for layer in p.layers {
                        ids.push((LayerShape::STORAGE_KIND, layer.shape));
                    }
                }
            }
            _ => {}
        }
    }
    if let Ok(shape) = Descriptor::shape_id(&frame.descriptor) {
        ids.push((ObjectKind::Shape, hex32(&shape)));
    }
    Some((ids, tables))
}

/// The verdict objects (hdr, tables, shape) the format-3 candidates among
/// `cands` name, in candidate-priority order (the order [`Verifier::verdict`]
/// tries candidates: made on this checkout's tree first, then newest
/// issued), loaded in one batch (section 1.5 step 5). Only values that
/// were read and decode as frames name anything; a candidate whose
/// statement or descriptor does not parse is left to its check. No state
/// object is named or loaded here: only the units that run need one, for
/// their text, after the verdicts ([`name_changed_inputs`]), so a plan
/// that skips everything reads none.
fn preload_objects<'a>(
    store: &dyn AttestationStore,
    objects: &ObjectLoader,
    timers: &Timers,
    cands: impl Iterator<Item = &'a StoredEnvelope>,
    head_tree: Option<&str>,
) {
    let _s = vci_core::span!(info, "vci.plan.preload_objects");
    let head16: Option<String> = head_tree.map(|t| t.chars().take(16).collect());
    let mut ranked: Vec<RankedIds> = Vec::new();
    let mut tables_by_key: Vec<(String, String)> = Vec::new();
    for s in cands {
        if s.error.is_some() {
            continue;
        }
        let Some((ids, tables)) = verdict_objects_of(&s.bytes) else {
            continue;
        };
        if let Some(tables) = tables {
            tables_by_key.push((s.key.clone(), tables));
        }
        let same_tree = s.tree.is_some() && s.tree == head16;
        ranked.push(((same_tree, issued_hint(s)), ids));
    }
    if ranked.is_empty() {
        return;
    }
    objects.lock().tables_by_key.extend(tables_by_key);
    ranked.sort_by_key(|(rank, _)| std::cmp::Reverse(*rank));
    let wanted: Vec<(ObjectKind, String)> = ranked.into_iter().flat_map(|(_, ids)| ids).collect();
    objects.load(store, timers, &wanted);
}

/// The signer id ([`crate::keys::signer_id`]: the first 16 hex digits of
/// SHA-256 over the public key blob) of the key an SSHSIG verification
/// reports by its `SHA256:` fingerprint, which is the base64 of that same
/// digest: the key's signer segment in a store key must equal it (STORE-V2
/// section 1.5 step 4). `None` for a fingerprint of another form.
fn signer_id_of_fingerprint(fingerprint: &str) -> Option<String> {
    use base64::Engine as _;
    let b64 = fingerprint.strip_prefix("SHA256:")?;
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(b64)
        .ok()?;
    if digest.len() != 32 {
        return None;
    }
    Some(hex::encode(digest)[..16].to_owned())
}

/// What an entry's kind is called in the failure text when only the shape
/// is at hand (no attested size or hash).
fn kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Symlink => "symlink",
        EntryKind::Absent => "absent",
        EntryKind::DirListing => "dirListing",
        EntryKind::Dir => "directory",
        EntryKind::Excluded => "excluded",
        EntryKind::AutoloadMiss => "autoload lookup",
        EntryKind::AutoloadDir => "autoload directory",
    }
}

/// An entry as `vci explain` prints it (`expected`/`actual` of an
/// `entry:` detail): what [`InputManifest::diff_against_cache`] prints for
/// a format-1 record, so that the texts match where the state is loaded.
fn describe_entry(e: &InputEntry) -> String {
    match e.kind {
        EntryKind::Absent => "absent".to_owned(),
        EntryKind::File => format!("file exec={} size={} blake3={}", e.exec, e.size, e.hash),
        EntryKind::Symlink => format!("symlink size={} blake3={}", e.size, e.hash),
        EntryKind::DirListing => format!("dirListing entries={} blake3={}", e.size, e.hash),
        EntryKind::Dir => "directory".to_owned(),
        EntryKind::Excluded => "excluded (build output, not an input)".to_owned(),
        EntryKind::AutoloadDir => "an autoload directory (its listing is not an input)".to_owned(),
        EntryKind::AutoloadMiss if e.size == 0 => {
            "no file or directory defines the constant".to_owned()
        }
        EntryKind::AutoloadMiss => format!(
            "{} file(s) or directories define the constant, blake3={}",
            e.size, e.hash
        ),
    }
}

/// The label of a hash the failure text prints from a state object, which
/// nothing the signer signed binds (STORE-V2 section 1.5 step 9).
const UNSIGNED_LABEL: &str = "attested (unsigned, from the run's state object)";
/// The text when the attested hash is not at hand: the verdicts never load
/// a state object, and the pass after them ([`name_changed_inputs`]) adds
/// why it could not either (`attested hash not loaded: state expired`).
const HASH_NOT_LOADED: &str = "attested hash not loaded";
/// Why: the store names the run's state object and no longer holds it
/// (`[store] explain_hashes_days`).
const STATE_EXPIRED: &str = "state expired";
/// Why: the plan's [`StateBudget`] was spent on the state objects more
/// units needed.
const OVER_BUDGET: &str = "over the plan's budget";
/// Why: the store names no state object for the record's run (the run
/// wrote none, `explain_hashes = false`, or a vci before 2.10 wrote the
/// record on git-meta, which then kept no link to it).
const NO_STATE: &str = "no state object for the run";

/// How many state objects, and how many bytes of them, a plan loads after
/// its verdicts to name the changed inputs of the units that run (`[store]
/// plan_states`, `plan_states_mib`, or their `VCI_STORE_*` variables).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateBudget {
    pub objects: usize,
    pub bytes: usize,
}

impl Default for StateBudget {
    fn default() -> Self {
        StateBudget {
            objects: vci_store::select::DEFAULT_PLAN_STATES as usize,
            bytes: (vci_store::select::DEFAULT_PLAN_STATES_MIB as usize) << 20,
        }
    }
}

impl StateBudget {
    /// The budget `repo`'s store was opened with
    /// ([`crate::store::selection_of`]), else the defaults.
    fn of(repo: &Repo) -> Self {
        match crate::store::selection_of(repo) {
            Some(s) => StateBudget {
                objects: s.plan_states.value as usize,
                bytes: (s.plan_states_mib.value as usize) << 20,
            },
            None => StateBudget::default(),
        }
    }
}

/// What became of a state object the pass after the verdicts wanted
/// ([`ObjectLoader::load_states`]).
#[derive(Clone)]
enum StateLoad {
    Loaded(Arc<State>),
    /// The store says it does not hold it (any more):
    /// [`vci_store::ObjectSize::Absent`].
    Expired,
    /// Not asked for, or not read: the budget was spent.
    OverBudget,
    /// The store, the fetch or the object failed, or the store holds a
    /// value it cannot answer (not base64): the text stays.
    Unavailable,
}

/// Whether `f` is an `inputs` failure whose `entry:` text says the attested
/// hash was not loaded (and nothing more): the failures the pass after the
/// verdicts can name the changed input of.
fn hash_not_loaded(f: &Failure) -> bool {
    let plain = format!("({HASH_NOT_LOADED})");
    f.check == "inputs"
        && f.details.iter().any(|d| {
            d.what.starts_with("entry:")
                && (d.what.ends_with(&plain) || d.expected.ends_with(&plain))
        })
}

/// `f`'s "attested hash not loaded" texts, with why after them
/// (`attested hash not loaded: state expired`).
fn say_why_not_loaded(f: &mut Failure, why: &str) {
    let plain = format!("({HASH_NOT_LOADED})");
    let with = format!("({HASH_NOT_LOADED}: {why})");
    for d in &mut f.details {
        if d.what.starts_with("entry:") {
            d.what = d.what.replace(&plain, &with);
            d.expected = d.expected.replace(&plain, &with);
        }
    }
}

/// The `entry:` mismatches of a format-3 candidate whose observed root is
/// not the signed one (section 1.5 step 9): with the run's state object,
/// every observed entry whose attested value (by path) is not the observed
/// one, the attested value labelled [`UNSIGNED_LABEL`]; without it, every
/// entry whose observed kind or exec bit is not the shape's, and when no
/// entry differs that way one line saying the entries changed and the
/// attested hash was not loaded. Never empty: the root differs, so the
/// candidate fails `inputs` on an entry, which round 2 keys on. `set`: the
/// attested set, sorted (as a shape's entries are); `observed`: the
/// observed manifest's entries, sorted; `observed_root`: its root. An
/// observed entry is compared with the set's last entry at its path. (The
/// verdict makes it of its parts, [`kind_mismatches`] and
/// [`or_root_changed`], keeping the first for its descriptor.)
#[cfg_attr(not(test), allow(dead_code))]
fn entry_mismatches<'a>(
    set: impl IntoIterator<Item = &'a ShapeEntry>,
    observed: &[&InputEntry],
    state: Option<&State>,
    input_root: &str,
    observed_root: &str,
) -> Vec<Mismatch> {
    let out = match state {
        Some(st) => observed
            .iter()
            .filter_map(|o| state_mismatch(o, st))
            .collect(),
        None => kind_mismatches(set, observed),
    };
    or_root_changed(out, input_root, observed_root)
}

/// [`entry_mismatches`] without the state: every observed entry whose kind
/// or exec bit is not the set's (its last entry at the path), none when no
/// entry differs that way.
fn kind_mismatches<'a>(
    set: impl IntoIterator<Item = &'a ShapeEntry>,
    observed: &[&InputEntry],
) -> Vec<Mismatch> {
    let compared = |kind: EntryKind| !matches!(kind, EntryKind::AutoloadDir | EntryKind::Excluded);
    let mut out = Vec::new();
    // Both sorted by path: one walk finds each path's last set entry
    // (2.10.1; a map of a Rails unit's ~2,850 paths, made for each candidate
    // that failed, cost more than the rest of the comparison).
    let set: Vec<&ShapeEntry> = set.into_iter().collect();
    debug_assert!(set.windows(2).all(|w| w[0].path <= w[1].path));
    debug_assert!(observed.windows(2).all(|w| w[0].path <= w[1].path));
    let mut at = 0;
    for o in observed {
        if !compared(o.kind) {
            continue;
        }
        while at < set.len() && set[at].path < o.path {
            at += 1;
        }
        let last = set[at..].iter().take_while(|a| a.path == o.path).last();
        if let Some(a) = last
            && (a.kind != o.kind || a.exec != o.exec)
        {
            let exec = if a.kind == EntryKind::File {
                format!(" exec={}", a.exec)
            } else {
                String::new()
            };
            out.push(Mismatch {
                what: format!("entry:{}", o.path),
                expected: format!("{}{exec} changed ({HASH_NOT_LOADED})", kind_label(a.kind)),
                actual: describe_entry(o),
            });
        }
    }
    out
}

/// `out`, or when it is empty the one line saying the entries changed and
/// the attested hash was not loaded (see [`entry_mismatches`]).
fn or_root_changed(mut out: Vec<Mismatch>, input_root: &str, observed_root: &str) -> Vec<Mismatch> {
    if out.is_empty() {
        out.push(Mismatch {
            what: format!("entry: changed ({HASH_NOT_LOADED})"),
            expected: format!("input root {input_root}"),
            actual: format!(
                "input root {} (recomputed from the files at HEAD; which entries changed is known only from the run's state object, which is not at hand)",
                observed_root
            ),
        });
    }
    out
}

/// An observed entry against the values its run's state object lists for
/// its path ([`entry_mismatches`] with the state, one entry): `None` when
/// one of them is the observed value, or for a kind no one compares (an
/// autoload directory, an excluded path); otherwise the `entry:` mismatch,
/// the attested values labelled [`UNSIGNED_LABEL`], or saying the state
/// object does not list the path.
fn state_mismatch(o: &InputEntry, st: &State) -> Option<Mismatch> {
    if matches!(o.kind, EntryKind::AutoloadDir | EntryKind::Excluded) {
        return None;
    }
    let attested = st.lookup(&o.path);
    let same = |a: &InputEntry| {
        a.kind == o.kind && a.exec == o.exec && a.size == o.size && a.hash == o.hash
    };
    if attested.is_empty() {
        Some(Mismatch {
            what: format!("entry:{}", o.path),
            expected: format!(
                "changed ({HASH_NOT_LOADED}: the run's state object does not list the path)"
            ),
            actual: describe_entry(o),
        })
    } else if !attested.iter().any(same) {
        let values: Vec<String> = attested.iter().map(describe_entry).collect();
        Some(Mismatch {
            what: format!("entry:{}", o.path),
            expected: format!("{} ({UNSIGNED_LABEL})", values.join(" or ")),
            actual: describe_entry(o),
        })
    } else {
        None
    }
}

/// A mismatch as a failed check's detail.
fn detail_of(m: Mismatch) -> Detail {
    Detail {
        what: m.what,
        expected: m.expected,
        actual: m.actual,
    }
}

/// The children git ignores of the directories input manifests list, found
/// once per directory for the whole plan: what
/// [`crate::run::ignored_listing_children`] finds for one manifest (a
/// child the manifest names is never left out), with one `git check-ignore`
/// for the directories a manifest lists that no manifest listed before,
/// instead of one per manifest. The checkout does not change during a plan.
/// `None` for a directory git could not answer about (it exits 128 on a
/// child inside a submodule): a manifest that lists one is asked about as
/// before, alone.
#[derive(Default)]
struct IgnoredChildren {
    known: Mutex<HashMap<RepoPath, Option<Arc<Vec<String>>>>>,
    priming: (Mutex<bool>, std::sync::Condvar),
}

fn child_path(dir: &RepoPath, name: &str) -> String {
    if dir.is_root() {
        name.to_owned()
    } else {
        format!("{}/{name}", dir.as_str())
    }
}

impl IgnoredChildren {
    /// The children of `m`'s listed directories that git ignores and `m`
    /// does not name: left out of the listings when `m` is rehashed.
    fn of(&self, cache: &CheckoutCache, m: &InputManifest) -> Vec<RepoPath> {
        let dirs: Vec<&RepoPath> = m
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::DirListing)
            .map(|e| &e.path)
            .collect();
        if dirs.is_empty() {
            return vec![];
        }
        let ignored = self.known_for(cache, &dirs);
        let Some(ignored) = ignored else {
            // As before 2.1: one `git check-ignore` for this manifest's
            // children, and what git printed before it stopped.
            return crate::run::ignored_listing_children(
                &crate::run::Checkout::direct(cache.root()),
                m,
            );
        };
        let seen: HashSet<&str> = m.entries.iter().map(|e| e.path.as_str()).collect();
        let mut out: Vec<RepoPath> = dirs
            .iter()
            .zip(ignored)
            .flat_map(|(d, names)| names.iter().map(|n| child_path(d, n)).collect::<Vec<_>>())
            .filter(|c| !seen.contains(c.as_str()))
            .filter_map(|c| RepoPath::new(&c).ok())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// [`IgnoredChildren::of`] for the directories listed by the entries
    /// from index `from` on (a manifest's own, after a shared base's, whose
    /// part the caller has): what `m` names is never left out.
    fn of_from(&self, cache: &CheckoutCache, m: &InputManifest, from: usize) -> Vec<RepoPath> {
        let dirs: Vec<&RepoPath> = m.entries[from.min(m.entries.len())..]
            .iter()
            .filter(|e| e.kind == EntryKind::DirListing)
            .map(|e| &e.path)
            .collect();
        if dirs.is_empty() {
            return vec![];
        }
        let ignored = self.known_for(cache, &dirs);
        let Some(ignored) = ignored else {
            return self.of(cache, m);
        };
        let seen: HashSet<&str> = m.entries.iter().map(|e| e.path.as_str()).collect();
        let mut out: Vec<RepoPath> = dirs
            .iter()
            .zip(ignored)
            .flat_map(|(d, names)| names.iter().map(|n| child_path(d, n)).collect::<Vec<_>>())
            .filter(|c| !seen.contains(c.as_str()))
            .filter_map(|c| RepoPath::new(&c).ok())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Ask git about every listed directory of the shapes the plan already
    /// loaded, in one `git check-ignore`, before the verdict threads start.
    /// Each thread otherwise asks about the directories its own candidate
    /// lists, and the plan's skip-all verdicts ran twelve of those processes
    /// one after the other.
    fn prime(&self, cache: &CheckoutCache, dirs: &[RepoPath]) {
        if dirs.is_empty() {
            return;
        }
        let refs: Vec<&RepoPath> = dirs.iter().collect();
        let _ = self.known_for_inner(cache, &refs);
    }

    /// Run [`Self::prime`] on a background thread while letting concurrent
    /// [`Self::known_for`] callers wait for it so git is still invoked once.
    fn prime_async(
        self: &Arc<Self>,
        cache: Arc<CheckoutCache>,
        dirs: Vec<RepoPath>,
    ) -> std::thread::JoinHandle<()> {
        let mut g = self.priming.0.lock().unwrap_or_else(|p| p.into_inner());
        *g = true;
        drop(g);
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            struct Done<'a>(&'a IgnoredChildren);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    let mut g = self.0.priming.0.lock().unwrap_or_else(|p| p.into_inner());
                    *g = false;
                    self.0.priming.1.notify_all();
                }
            }
            let _done = Done(&me);
            me.prime(&cache, &dirs);
        })
    }

    fn wait_priming(&self) {
        let (lock, cv) = &self.priming;
        let mut g = lock.lock().unwrap_or_else(|p| p.into_inner());
        while *g {
            g = cv.wait(g).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// The ignored children of `dirs`, asking git only about directories
    /// this plan has not asked about yet. The lock is held to read and
    /// write the cache, and dropped while `git check-ignore` runs, so
    /// verdict threads do not wait on each other's git process.
    fn known_for(
        &self,
        cache: &CheckoutCache,
        dirs: &[&RepoPath],
    ) -> Option<Vec<Arc<Vec<String>>>> {
        self.wait_priming();
        self.known_for_inner(cache, dirs)
    }

    fn known_for_inner(
        &self,
        cache: &CheckoutCache,
        dirs: &[&RepoPath],
    ) -> Option<Vec<Arc<Vec<String>>>> {
        let missing: Vec<RepoPath> = {
            let known = self.known.lock().unwrap_or_else(|p| p.into_inner());
            let mut missing: Vec<RepoPath> = dirs
                .iter()
                .copied()
                .filter(|d| !known.contains_key(*d))
                .cloned()
                .collect();
            missing.sort();
            missing.dedup();
            missing
        };
        if !missing.is_empty() {
            let refs: Vec<&RepoPath> = missing.iter().collect();
            match Self::ask(cache, &refs) {
                Some(found) => {
                    let mut known = self.known.lock().unwrap_or_else(|p| p.into_inner());
                    for (d, names) in missing.into_iter().zip(found) {
                        known.entry(d).or_insert(Some(Arc::new(names)));
                    }
                }
                // Git stopped at a child of one of them: each directory
                // on its own, so that only those git cannot answer about
                // are asked about per manifest.
                None => {
                    for d in missing {
                        let names = Self::ask(cache, &[&d])
                            .and_then(|f| f.into_iter().next())
                            .map(Arc::new);
                        self.known
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .entry(d)
                            .or_insert(names);
                    }
                }
            }
        }
        let known = self.known.lock().unwrap_or_else(|p| p.into_inner());
        dirs.iter()
            .map(|d| known.get(*d).cloned().flatten())
            .collect()
    }

    /// The names git ignores among the children of each of `dirs`, in one
    /// `git check-ignore`; `None` when git did not answer (exit 0 or 1).
    fn ask(cache: &CheckoutCache, dirs: &[&RepoPath]) -> Option<Vec<Vec<String>>> {
        let mut owner: HashMap<String, (usize, String)> = HashMap::new();
        for (i, d) in dirs.iter().enumerate() {
            for name in cache.child_names(d) {
                owner.insert(child_path(d, &name), (i, name));
            }
        }
        let mut paths: Vec<String> = owner.keys().cloned().collect();
        paths.sort();
        let (ignored, answered) = crate::run::git_check_ignore(cache.root(), &paths);
        if !answered {
            return None;
        }
        let mut found = vec![Vec::new(); dirs.len()];
        for p in ignored {
            if let Some((i, name)) = owner.get(&p) {
                found[*i].push(name.clone());
            }
        }
        Some(found)
    }
}

/// [`best_candidate`]'s failure, of failures given with their candidate's
/// place in the store's order.
#[cfg(test)]
fn best_failure<'a>(failed: impl IntoIterator<Item = (usize, &'a Failure)>) -> Option<&'a Failure> {
    best_candidate(failed.into_iter().map(|(i, f)| (i, 0, f))).map(|(_, f)| f)
}

/// The failure a file's reason names when no candidate passes, with its
/// candidate's index: the one that got furthest, and of several that got
/// as far, the last in the store's order (`failed` is each failure with
/// its candidate's place in it and its index), as before 2.1, when
/// candidates were checked in the store's order.
fn best_candidate<'a>(
    failed: impl IntoIterator<Item = (usize, usize, &'a Failure)>,
) -> Option<(usize, &'a Failure)> {
    let mut failed: Vec<(usize, usize, &Failure)> = failed.into_iter().collect();
    failed.sort_by_key(|(i, _, _)| *i);
    failed
        .into_iter()
        .map(|(_, k, f)| (k, f))
        .max_by_key(|(_, f)| f.rank)
}

/// A unit's reason when no candidate passed: how many were checked, and the
/// failure of the one that got furthest.
fn no_valid_reason(candidates: usize, best: Option<&Failure>) -> String {
    format!(
        "no valid attestation ({candidates} candidates; best failed {})",
        best.map(Failure::summary).unwrap_or_default()
    )
}

/// When a candidate says it was issued, read from its payload before any
/// check, only to check the newest candidates first (each is still checked
/// in full); `None` when it cannot be read.
fn issued_hint(s: &StoredEnvelope) -> Option<i64> {
    if let Some(i) = s.issued {
        return Some(i);
    }
    #[derive(serde::Deserialize)]
    struct Statement {
        predicate: Issued,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Issued {
        issued_at: String,
    }
    if s.error.is_some() {
        return None;
    }
    let st: Statement = match decode_record(&s.bytes).ok()? {
        Record::FormatOne(bytes) => {
            let payload = Envelope::from_json(bytes).ok()?.payload_bytes().ok()?;
            serde_json::from_slice(&payload).ok()?
        }
        Record::FormatThree(frame) => serde_json::from_slice(&frame.statement).ok()?,
    };
    parse_rfc3339(&st.predicate.issued_at).ok()
}

/// Run `f` (which verifies files in parallel) on `VCI_JOBS` threads, by
/// default one per CPU; on the global pool if a pool cannot be made.
fn in_plan_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    let jobs = std::env::var("VCI_JOBS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    match rayon::ThreadPoolBuilder::new().num_threads(jobs).build() {
        Ok(pool) => pool.install(f),
        Err(_) => f(),
    }
}

impl Verifier<'_> {
    /// [`Verifier::natives`], from the booted application.
    fn natives(&self) -> &Result<vci_adapter::InstalledExternals, String> {
        self.natives.get_or_init(|| {
            self.store.set_flag(&natives_flag(&self.project.name));
            self.project
                .adapter
                .native_externals(&self.child.to_child_env())
                .map_err(|e| e.to_string())
                .and_then(|o| o.ok_or_else(|| "not enumerable".to_owned()))
        })
    }

    /// The current global manifest of `f` (`run::global_manifest`), captured
    /// through the plan's checkout cache once per set of global observations.
    /// `ignored`: leave out what the project's `rails_inputs`/`ignore_inputs`
    /// leave out (as `vci run` does since 2.7.36); without, every global
    /// input (as `vci run` recorded them before).
    fn global_now(&self, f: &TestFile, ignored: bool) -> Result<Arc<InputManifest>, String> {
        let mut obs =
            crate::global::observations(&self.ctx.root, self.project.adapter.as_ref(), &f.abs)
                .map_err(|e| format!("{e:#}"))?;
        if ignored {
            obs.retain(|(p, _)| self.project.ignored_input(p.as_str()).is_none());
        }
        if let Some(g) = self
            .globals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&obs)
        {
            return g.clone();
        }
        let g = InputManifest::capture_cached(
            self.checkout,
            &obs,
            vec![],
            &crate::run::global_env_keys(self.project.adapter.name()),
            lookup(&self.child),
        )
        .and_then(|m| m.check_case_collisions().map(|()| Arc::new(m)))
        .map_err(|e| format!("{:#}", anyhow::Error::from(e)));
        self.globals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(obs)
            .or_insert(g)
            .clone()
    }

    /// [`InputManifest::check_case_collisions`] of a manifest whose root is
    /// `root`, once per root.
    fn case_collisions(&self, root: &str, m: &InputManifest) -> Result<(), String> {
        if let Some(r) = self
            .collisions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
        {
            return r.clone();
        }
        let r = m.check_case_collisions().map_err(|e| e.to_string());
        self.collisions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(root.to_owned(), r.clone());
        r
    }
}

/// The checks of a shared base manifest, made once for every unit sharing
/// it (2.7.30): a vex unit's manifest is 2,700 shared entries and about 150
/// of its own, and every check walked all of them for each of 4,000
/// candidates (about 100 thread-seconds a plan). A unit's verdict checks
/// its own entries and combines them with these. Anything unusual (a base
/// that cannot be decoded, an own entry that shadows a base path) falls
/// back to the full check or runs the unit.
struct BaseCheck {
    /// The base's entries (an own entry is never one of them).
    set: HashSet<vci_core::InputEntry>,
    /// The base's entries that differ from the checkout (`entry:` ones).
    mismatches: Vec<vci_core::Mismatch>,
    /// What git ignores under the base's listed directories.
    extra: Vec<RepoPath>,
    /// The base's case-folded prefixes ([`InputManifest::case_prefix_index`]).
    prefixes: CasePrefixIndex,
    /// The base's own case collisions.
    collisions: Result<(), String>,
}

impl Verifier<'_> {
    /// The checks of base manifest `root`, made once (see [`BaseCheck`]);
    /// `None` when the base is not at hand (the full checks run).
    fn base_check(&self, root: &str) -> Option<Arc<BaseCheck>> {
        if let Some(b) = self
            .base_checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(root)
        {
            return Some(b.clone());
        }
        let base = self.manifests.base_manifest(root)?;
        let extra = self.ignored.of(self.checkout, &base);
        let mismatches: Vec<vci_core::Mismatch> = base
            .diff_against_cache(self.checkout, lookup(&self.child), &extra)
            .ok()?
            .into_iter()
            .filter(|m| m.what.starts_with("entry:"))
            .collect();
        let bc = Arc::new(BaseCheck {
            set: base.entries.iter().cloned().collect(),
            mismatches,
            extra,
            prefixes: base.case_prefix_index(),
            collisions: base.check_case_collisions().map_err(|e| e.to_string()),
        });
        self.base_checks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(root.to_owned(), bc.clone());
        Some(bc)
    }
}

/// The case-collision check of a shape group, made once for every format-3
/// candidate whose descriptor extends it (STORE-V2 section 1.5 step 8; the
/// format-3 counterpart of [`BaseCheck`]'s prefixes): a vex unit's set is
/// ~2,700 group entries and ~150 of its own, and folding every path of
/// every candidate cost 1.5 ms of the 2.9 ms a candidate's step 8 takes
/// (`tests/replay.rs`, the synthetic vex unit). A candidate folds its own
/// entries against these; a collision among them or with the group falls
/// back to the full check over its whole set.
struct GroupCase {
    /// The group's case-folded prefixes ([`InputManifest::case_prefix_index`]).
    prefixes: CasePrefixIndex,
    /// The group's own case collisions.
    collisions: Result<(), String>,
}

impl Verifier<'_> {
    /// The case-collision check of group `g` of the shape `shape_id`, made
    /// once (see [`GroupCase`]); `None` for a group the shape does not have.
    fn group_case(&self, shape_id: &str, g: u8, shape: &Shape) -> Option<Arc<GroupCase>> {
        let key = (shape_id.to_owned(), g);
        if let Some(c) = self
            .group_cases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            return Some(c.clone());
        }
        let group = shape.groups.get(g as usize)?;
        let entries: Vec<&ShapeEntry> =
            group.iter().filter_map(|&i| shape.entries.get(i)).collect();
        let (prefixes, collisions) = InputManifest::case_prefix_index_and_collisions_of(&entries);
        let gc = Arc::new(GroupCase {
            prefixes,
            collisions: collisions.map_err(|e| e.to_string()),
        });
        self.group_cases
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, gc.clone());
        Some(gc)
    }
}

/// A shape entry as an entry of a manifest of paths only (no attested size
/// or hash), for the checks that look at paths and kinds.
fn path_entry(e: &ShapeEntry) -> InputEntry {
    InputEntry {
        path: e.path.clone(),
        kind: e.kind,
        exec: e.exec,
        size: 0,
        hash: String::new(),
    }
}

/// What CI resolves Python externals against: the distributions installed in
/// the `uv run --locked` environment, and the `uv.lock` pins.
type PythonExternals = (
    Result<vci_adapter::InstalledExternals, String>,
    Result<Option<crate::externals::LockedPackages>, String>,
);

fn is_exact(l: &Libraries) -> bool {
    *l == Libraries::Exact
}

fn verdict_run(f: &TestFile, reason: &str) -> FileVerdict {
    FileVerdict {
        test_id: f.test_id.as_str().to_owned(),
        file: f.project_rel.clone(),
        project: String::new(),
        skip: false,
        reason: reason.to_owned(),
        libraries: Libraries::Exact,
        rails_inputs: None,
        by: None,
        candidates: vec![],
        best: None,
        project_idx: f.project,
    }
}

/// Top-level plan. Never fails: problems become `run_all` (for everything,
/// or for one project).
pub fn plan(opts: &PlanOptions) -> Result<PlanResult> {
    vci_telemetry::plan_phase("total", || {
        let t_plan = std::time::Instant::now();
        let r = plan_timed(opts);
        timing("plan total", t_plan);
        r
    })
}

fn plan_timed(opts: &PlanOptions) -> Result<PlanResult> {
    let (repo, root) = open_repo()?;
    let store = crate::store::for_repo(&repo);
    store.warm();
    let mut res = PlanResult {
        base_ref: None,
        base_commit: None,
        run_all: None,
        warnings: vec![],
        projects: vec![],
        files: vec![],
        multi: false,
        config: None,
        allowed: None,
        fetch_failed: None,
        store_kind: store.kind(),
        early: None,
    };
    // The store selection's warnings (printed when it was opened).
    res.warnings.extend(crate::store::warnings_of(&repo));
    // `--fetch`: fetch attestations while the projects are probed; joined
    // before the store is read (and before returning, whatever happens).
    // A store without an exchange has nothing to fetch.
    let mut fetch = match (opts.fetch.clone(), store.exchange().is_some()) {
        (Some(remote), true) => {
            let (store, from) = (store.clone(), remote.clone());
            // Told what the plan reads first once its units are listed
            // (`tell_ahead`), the fetch downloads it while it merges.
            let ahead = vci_store::ReadsAhead::default();
            let told = ahead.clone();
            let handle = std::thread::spawn(move || {
                let t = std::time::Instant::now();
                let r = crate::cmds::fetch_messages_ahead(&*store, from.as_deref(), Some(&told));
                timing("fetch attestations (--fetch, in the background)", t);
                r
            });
            Some((remote, handle, ahead))
        }
        (Some(Some(remote)), false) => {
            let w = format!(
                "the {} store has no remote: --fetch {} is ignored",
                store.kind(),
                crate::cmds::redact_userinfo(&remote)
            );
            eprintln!("vci: warning: {w}");
            res.warnings.push(w);
            None
        }
        (_, false) | (None, true) => None,
    };
    let out = plan_with(opts, repo, root, &*store, &mut res, &mut fetch);
    join_fetch(&mut fetch, &mut res);
    out.map(|()| res)
}

/// A `--fetch` running in the background: the remote asked for and the
/// thread fetching from it (its messages for stderr, or the error).
/// And what to tell it the plan reads first ([`tell_ahead`]).
type PendingFetch = Option<(
    Option<String>,
    std::thread::JoinHandle<Result<Vec<String>>>,
    vci_store::ReadsAhead,
)>;

/// Wait for a pending `--fetch` and report it as `vci fetch` does; a failure
/// is a warning (only attestations already stored locally are used).
fn join_fetch(fetch: &mut PendingFetch, res: &mut PlanResult) {
    let Some((remote, handle, ahead)) = fetch.take() else {
        return;
    };
    // Nothing more to tell it.
    ahead.close();
    let outcome = handle
        .join()
        .unwrap_or_else(|p| std::panic::resume_unwind(p));
    match outcome {
        Ok(lines) => {
            for l in lines {
                eprintln!("{l}");
            }
        }
        Err(e) => {
            let from = remote
                .as_deref()
                .map(|r| format!(" from {}", crate::cmds::redact_userinfo(r)))
                .unwrap_or_default();
            let w = format!(
                "could not fetch attestations{from}: {e:#}; only attestations already stored locally are used"
            );
            eprintln!("vci: warning: {w}");
            res.warnings.push(w.clone());
            res.fetch_failed = Some(w);
        }
    }
}

/// What one project needs before its files are verified, decided before the
/// projects are probed.
struct ProjectStart {
    child: ChildEnvMap,
    run_all: Option<String>,
    no_skip_ref: Option<String>,
    on_no_skip_ref: bool,
    /// Lines for stderr, printed in project order.
    notes: Vec<String>,
}

/// What probing one project found: its test files, its warnings, and (when
/// its files are to be verified) the toolchain and externals CI resolves.
struct Probed {
    files: Result<Vec<TestFile>, String>,
    warnings: Vec<String>,
    resolved: Option<Result<Resolved, String>>,
    /// The boot may be started from the round's tables objects
    /// ([`start_native_boots`]): a Rails project whose store has neither
    /// flag, [`natives_flag`] (the boot started already) nor
    /// [`unused_hint_flag`].
    boot_hint: bool,
}

/// The per-project part of a [`Verifier`] that shells out.
struct Resolved {
    repo_id: String,
    versions: vci_adapter::ToolVersions,
    max_ttl: i64,
    python_externals: Option<PythonExternals>,
    go_modules: Option<Result<vci_adapter::InstalledExternals, String>>,
    cargo_lock: Option<Result<vci_adapter::InstalledExternals, String>>,
    rails_gems: Option<Result<vci_adapter::InstalledExternals, String>>,
    /// `--early`: what the checkout declares, compared instead of a probe.
    declared: Option<Arc<crate::early::Declared>>,
}

/// `VCI_TIMING=1`: print how long a phase of the plan took, on stderr.
pub(crate) fn timing(what: &str, since: std::time::Instant) {
    if vci_core::metrics::on() {
        vci_core::metrics::record_secs(what, since.elapsed().as_secs_f64());
    }
}

/// The attestations a plan remembered passing on `head`'s tree, else on
/// `base`'s (test key -> attestation key; see
/// [`AttestationStore::passing_on`]).
fn passing_memos(
    store: &dyn AttestationStore,
    head: Option<&str>,
    base: Option<&str>,
) -> BTreeMap<String, String> {
    let _s = vci_core::span!(info, "vci.plan.passing_memos");
    let first16 = |t: &str| -> String { t.chars().take(16).collect() };
    let mut memos = base
        .map(|b| store.passing_on(&first16(b)))
        .unwrap_or_default();
    if let Some(h) = head {
        memos.extend(store.passing_on(&first16(h)));
    }
    memos
}

/// How many of a unit's newest candidates a plan reads before its first
/// verdict, besides the ones `choose_candidates` picks.
const READ_FIRST: usize = 2;

/// The store flag saying a plan of `project` compared native libraries.
fn natives_flag(project: &str) -> String {
    format!("plan:natives:{project}")
}

/// The store flag saying a plan of `project` started the boot from its
/// tables objects ([`start_native_boots`]) and no verdict compared a native
/// library: a later plan without [`natives_flag`] boots at its first
/// externals check again, as before 2.9, so that a store whose candidates
/// keep failing before that check (on their inputs, signer or toolchain)
/// pays for one unused boot, not one per plan.
fn unused_hint_flag(project: &str) -> String {
    format!("plan:natives-hint-unused:{project}")
}

/// List a project's test files and, with `resolve`, resolve its toolchain
/// and externals at the same time (both may shell out: uv, go, cargo, ruby;
/// pytest and Minitest files are listed without a process).
#[allow(clippy::too_many_arguments)]
fn probe_project(
    ctx: &Ctx,
    store: &dyn AttestationStore,
    idx: usize,
    project: &Project,
    child: &ChildEnvMap,
    resolve: bool,
    repo_id: &Result<String, String>,
    early: bool,
    resolve_after_listing: bool,
    store_reads: &std::sync::OnceLock<bool>,
    listed: &std::sync::mpsc::Sender<(usize, Result<Vec<TestFile>, String>)>,
) -> Probed {
    let _s = vci_core::span!(
        info,
        "vci.plan.probe_project",
        project = project.name.as_str()
    );
    let env = child.to_child_env();
    let tctx = vci_core::trace::capture();
    std::thread::scope(|s| {
        // Nothing stored can match a listed unit: no toolchain is resolved.
        let resolve_now = resolve && !resolve_after_listing;
        let resolving = resolve_now.then(|| {
            s.spawn(|| {
                let _e = tctx.enter();
                let _s = vci_core::span!(
                    info,
                    "vci.plan.resolve_toolchain",
                    project = project.name.as_str(),
                    adapter = project.adapter.name(),
                    early = early
                );
                let t = std::time::Instant::now();
                let r = if early {
                    resolve_declared(ctx, project, child, repo_id)
                } else {
                    resolve_project(ctx, project, &env, repo_id)
                };
                timing(
                    &format!("{}: resolve toolchain and externals", project.name),
                    t,
                );
                r
            })
        });
        // 2.7.22: a plan that compared native libraries last time booted the
        // application for them in the verdicts (about 3 s on vex), with
        // every verdict thread waiting; the boot is started here, beside
        // the fetch, and not waited for (2.7.26): the verdicts that need it
        // wait for what is left of it. The flag is the store's first answer
        // (its connection, a token command), so it is asked on a thread of
        // its own and the listing does not wait for it (2.9). A first plan
        // (no flag) starts the boot once its candidates are read
        // ([`start_native_boots`]), unless a plan before it started one that
        // way for nothing ([`unused_hint_flag`], asked on the same thread
        // only when the first flag is not set).
        let natives = (resolve_now && !early && project.adapter.name() == "rails").then(|| {
            s.spawn(|| {
                let _e = tctx.enter();
                let _s = vci_core::span!(
                    info,
                    "vci.plan.native_hint",
                    project = project.name.as_str()
                );
                // The flags are a store read (a token command on a server).
                // A plan that already knows it will run everything never
                // asks: the main thread publishes that once the trust files
                // are read.
                if !*store_reads.wait() {
                    return false;
                }
                if store.flag(&natives_flag(&project.name)) {
                    project.adapter.start_native_externals(&env);
                    false
                } else {
                    !store.flag(&unused_hint_flag(&project.name))
                }
            })
        });
        let t = std::time::Instant::now();
        let files = project
            .adapter
            .list_test_files(&env)
            .map_err(anyhow::Error::from)
            .and_then(|l| project.test_files(idx, l))
            .map_err(|e| format!("listing test files failed: {e:#}"));
        timing(&format!("{}: list test files", project.name), t);
        // The plan reads the stored values once every project has listed,
        // while the resolves still running finish.
        let _ = listed.send((idx, files.clone()));
        // What the project's configuration leaves out (Rails: test files of
        // the runner `runner` does not select), as `vci run` prints it.
        // The pytest warnings run the environment probe; with nothing
        // stored there is no toolchain to warn about.
        let warnings = if resolve_after_listing {
            Vec::new()
        } else {
            project.adapter.warnings(&env)
        };
        let resolved = resolving.map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)));
        let boot_hint = natives
            .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .unwrap_or(false);
        Probed {
            files,
            warnings,
            resolved,
            boot_hint,
        }
    })
}

/// The toolchain and the installed externals of a project, as CI resolves
/// them now.
fn resolve_project(
    ctx: &Ctx,
    project: &Project,
    env: &vci_adapter::ChildEnv,
    repo_id: &Result<String, String>,
) -> Result<Resolved, String> {
    (|| -> Result<Resolved> {
        // The probe is the wait. The repository id is one `git rev-list`,
        // read beside the probes rather than before they start.
        let versions = project.adapter.tool_versions_with_env(env)?;
        let repo_id = repo_id.clone().map_err(anyhow::Error::msg)?;
        let max_ttl = project.policy.max_ttl_secs()?;
        let python_externals = if project.adapter.name() == "pytest" {
            Some((
                project
                    .adapter
                    .installed_externals(env)
                    .map_err(|e| e.to_string())
                    .and_then(|o| o.ok_or_else(|| "not enumerable".to_owned())),
                crate::externals::uv_lock_packages(&project.dir, &ctx.root),
            ))
        } else {
            None
        };
        let listed = |name: &str| {
            (project.adapter.name() == name).then(|| {
                project
                    .adapter
                    .installed_externals(env)
                    .map_err(|e| e.to_string())
                    .and_then(|o| o.ok_or_else(|| "not enumerable".to_owned()))
            })
        };
        Ok(Resolved {
            repo_id,
            versions,
            max_ttl,
            python_externals,
            go_modules: listed("go"),
            cargo_lock: listed("cargo"),
            rails_gems: listed("rails"),
            declared: None,
        })
    })()
    .map_err(|e| format!("{e:#}"))
}

/// `--early`: what the checkout declares about a Rails project's toolchain
/// ([`crate::early::declare`]) instead of a probe; no process is started.
/// The gems the externals check reads are the lockfile's.
fn resolve_declared(
    ctx: &Ctx,
    project: &Project,
    child: &ChildEnvMap,
    repo_id: &Result<String, String>,
) -> Result<Resolved, String> {
    let repo_id = repo_id.clone()?;
    let max_ttl = project
        .policy
        .max_ttl_secs()
        .map_err(|e| format!("{e:#}"))?;
    // BUNDLE_GEMFILE where vci runs, or set for the tests.
    let gemfile = child
        .get("BUNDLE_GEMFILE")
        .map(|v| v.to_string_lossy().into_owned())
        .or_else(|| std::env::var("BUNDLE_GEMFILE").ok());
    let declared = Arc::new(crate::early::declare(
        &ctx.root,
        &project.dir,
        gemfile.as_deref(),
    ));
    Ok(Resolved {
        repo_id,
        versions: vci_adapter::ToolVersions::default(),
        max_ttl,
        python_externals: None,
        go_modules: None,
        cargo_lock: None,
        rails_gems: Some(crate::early::lock_gems(&declared)),
        declared: Some(declared),
    })
}

/// Start the boot of each Rails project whose read format-3 candidates name
/// a tables object listing a native library, before the verdicts (2.9): a
/// plan that has not compared native libraries before (no store flag, so
/// [`probe_project`] started nothing) would otherwise boot the application
/// at its first externals check, with every verdict thread waiting from
/// then on. Started, not waited for: the verdicts that compare a native
/// library wait for what is left of it, and an unused one is killed when
/// the adapter goes. A tables object lists what any unit of its run
/// recorded, so a candidate whose own descriptor names none may start a
/// boot no verdict reads; nothing is decided from it. Format 1 records
/// keep their natives in manifests the verdicts load, and boot at the
/// first check, as before. Only where `boot_hint` allows it (neither store
/// flag is set): a hinted boot that no verdict reads sets
/// [`unused_hint_flag`] after the verdicts, and later plans no longer start
/// one from the hint. Which projects were started this way.
/// Directory listings named by the format-3 shapes of the candidates this
/// plan has already read. One `git check-ignore` of those directories
/// before the verdicts replaces the per-candidate asks those verdicts
/// would otherwise serialize.
fn listing_dirs_of(
    objects: &ObjectLoader,
    store: &dyn AttestationStore,
    timers: &Timers,
    by_id: &BTreeMap<String, Vec<StoredEnvelope>>,
) -> Vec<RepoPath> {
    let mut dirs = BTreeSet::new();
    for cands in by_id.values() {
        for s in cands {
            if s.error.is_some() || s.bytes.is_empty() {
                continue;
            }
            let Ok(Record::FormatThree(frame)) = decode_record(&s.bytes) else {
                continue;
            };
            let Ok(shape_id) = Descriptor::shape_id(&frame.descriptor) else {
                continue;
            };
            let Ok(shape) = objects.shape(store, timers, &hex32(&shape_id)) else {
                continue;
            };
            for e in &shape.entries {
                if e.kind == EntryKind::DirListing {
                    dirs.insert(e.path.clone());
                }
            }
        }
    }
    dirs.into_iter().collect()
}

fn start_native_boots(
    ctx: &Ctx,
    res: &PlanResult,
    resolved: &[Option<Result<Resolved, String>>],
    boot_hint: &[bool],
    files: &[TestFile],
    by_id: &BTreeMap<String, Vec<StoredEnvelope>>,
    objects: &ObjectLoader,
) -> Vec<bool> {
    let mut hinted = vec![false; ctx.projects.len()];
    for (pi, project) in ctx.projects.iter().enumerate() {
        let rails = matches!(&resolved[pi], Some(Ok(r)) if r.rails_gems.is_some());
        let Some(child) = res.projects[pi].child_env.as_ref() else {
            continue;
        };
        if !rails || !boot_hint[pi] || res.projects[pi].run_all.is_some() {
            continue;
        }
        let cands = files
            .iter()
            .filter(|f| f.project == pi)
            .filter_map(|f| by_id.get(f.test_id.as_str()))
            .flatten();
        if objects.names_native_library(cands) {
            project
                .adapter
                .start_native_externals(&child.to_child_env());
            hinted[pi] = true;
        }
    }
    hinted
}

fn plan_with(
    opts: &PlanOptions,
    repo: Repo,
    root: camino::Utf8PathBuf,
    store: &dyn AttestationStore,
    res: &mut PlanResult,
    fetch: &mut PendingFetch,
) -> Result<()> {
    // 1. Policy and trust roots from the BASE commit.
    let t_base = std::time::Instant::now();
    let (base_ref, base) = match resolve_base(&repo, opts.base_ref.as_deref()) {
        Ok(x) => x,
        Err(e) => {
            res.run_all = Some(e);
            return fallback_listing(opts, res, repo, root);
        }
    };
    if let Some(w) = self_referential_base(&repo, &base_ref, &base) {
        eprintln!("vci: warning: {w}");
        res.warnings.push(w);
    }
    res.base_ref = Some(base_ref);
    res.base_commit = Some(base.clone());
    let config = match repo.show_file(&base, CONFIG_FILE) {
        Ok(Some(bytes)) => match std::str::from_utf8(&bytes)
            .map_err(anyhow::Error::from)
            .and_then(Config::parse)
        {
            Ok(c) => c,
            Err(e) => {
                res.run_all = Some(format!("{CONFIG_FILE} at base is invalid: {e:#}"));
                return fallback_listing(opts, res, repo, root);
            }
        },
        Ok(None) => {
            res.run_all = Some(format!("{CONFIG_FILE} is missing at the base commit"));
            return fallback_listing(opts, res, repo, root);
        }
        Err(e) => {
            res.run_all = Some(format!("reading {CONFIG_FILE} at base: {e}"));
            return fallback_listing(opts, res, repo, root);
        }
    };
    for w in config.warnings(&format!("{CONFIG_FILE} at the base commit")) {
        eprintln!("vci: warning: {w}");
        res.warnings.push(w);
    }
    // `--project`: the other projects are not listed, probed or verified
    // (their toolchains may be missing in this job).
    let mut config = config;
    config.select_projects(&opts.projects, &format!("{CONFIG_FILE} at the base commit"))?;
    res.multi = config.is_multi();
    // 2. Projects (base config), their test files and, for the projects
    // whose files are verified, the toolchain and externals CI resolves now.
    // Listing and resolving shell out (uv, go, cargo, ruby): every project is
    // probed at once (listing and resolving at the same time), while
    // `--fetch` runs; what they print is printed in project order.
    // The trust files, the refs and the repository id are read beside those
    // processes. Verdicts still wait for the trust files. A plan whose base
    // trusts nobody still skips nothing: the probes that ran are ignored.
    res.config = Some(config.clone());
    let ctx = match Ctx::new(repo, root.clone(), config) {
        Ok(c) => c,
        Err(e) => {
            res.run_all = Some(format!("{e:#}"));
            return Ok(());
        }
    };
    let multi_project = ctx.projects.len() > 1;
    let starts: Vec<ProjectStart> = ctx
        .projects
        .iter()
        .map(|p| ProjectStart {
            child: p.child_env(),
            run_all: res.run_all.clone(),
            no_skip_ref: None,
            on_no_skip_ref: false,
            notes: vec![],
        })
        .collect();
    // `--early`: a project the early plan cannot decide runs everything,
    // and is not listed or probed (its toolchain is not installed yet).
    let mut starts = starts;
    let mut not_early: Vec<bool> = vec![false; ctx.projects.len()];
    if opts.early {
        for (i, (p, start)) in ctx.projects.iter().zip(starts.iter_mut()).enumerate() {
            if let Some(why) = crate::early::undecidable(p.adapter.name(), p.policy.toolchain) {
                start.run_all.get_or_insert(why);
                not_early[i] = true;
            }
        }
    }
    let repo_id_slot = std::sync::OnceLock::<Result<String, String>>::new();
    // Nothing stored and nothing being fetched: no unit can be skipped, so
    // every unit runs whatever its toolchain is, and the toolchain probes
    // (go, cargo, ruby, uv: seconds on a cold CI runner) are not needed.
    // Listing still runs: a project whose listing fails runs everything
    // with that reason. The verdict phase then reports every unit as having
    // no attestation, where a failing probe used to make its project "run
    // everything" with the probe's error.
    // The store is asked only after the trust files are read: a plan whose
    // base trusts nobody runs everything and must not connect, run a token
    // command, or start the blob advertisement. Listing and resolving still
    // start after vci.toml. The trust files do not need the repository id,
    // so they are read first and a skip-all plan starts the blob
    // advertisement before that walk.
    let probes = starts.iter().any(|s| s.run_all.is_none());
    // Resolve flags stay as they were after vci.toml. A later run-all
    // reason still lists and resolves, as it did when those probes started
    // before the trust files were read.
    let resolve_now: Vec<bool> = starts.iter().map(|s| s.run_all.is_none()).collect();
    let mut files: Vec<TestFile> = Vec::new();
    // Set when the stored values were fetched beside the resolves.
    let mut hydrated = false;
    let mut hydrate_warning: Option<String> = None;
    let mut fetch_joined = false;
    // Hydrate resolving promised rows beside the reads and verdicts, after
    // prefetch has already brought those blobs in.
    let mut hydrate_beside: Option<std::thread::JoinHandle<Option<String>>> = None;
    let mut by_id: BTreeMap<String, Vec<StoredEnvelope>> = BTreeMap::new();
    // The candidates read only for the units the first pass cannot skip
    // (`hydrate_more`), by unit.
    let mut set_aside = SetAside::new();
    // The format-3 objects the candidates name, loaded once per plan.
    let objects = ObjectLoader::default();
    let load_timers = Timers::default();
    // Set when the candidate read ran beside the probes still finishing.
    let mut candidates_read = false;
    // Published once the trust files are read. Rails store flags wait for
    // it, so a run-all plan never reads the store from a probe thread.
    let store_reads = std::sync::OnceLock::<bool>::new();
    let trust = ctx.repo.show_files(
        &base,
        &[IDENTITIES_FILE, TRUSTED_ROOT_FILE, ALLOWED_SIGNERS_FILE],
    );
    let (identities_file, trusted_root_file, allowed_file) = match trust {
        Ok(files) => {
            let [identities_file, trusted_root_file, allowed_file]: [_; 3] =
                files.try_into().expect("three trust files");
            (identities_file, trusted_root_file, allowed_file)
        }
        Err(_) => (
            ctx.repo.show_file(&base, IDENTITIES_FILE),
            ctx.repo.show_file(&base, TRUSTED_ROOT_FILE),
            ctx.repo.show_file(&base, ALLOWED_SIGNERS_FILE),
        ),
    };
    let keyless = load_keyless(identities_file, trusted_root_file, &mut res.warnings);
    let allowed = match allowed_file {
        Ok(Some(bytes)) => match std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|t| AllowedSigners::parse(t).map_err(|e| e.to_string()))
        {
            Ok(a) => Some(a),
            Err(e) => {
                res.run_all = Some(format!("{ALLOWED_SIGNERS_FILE} at base is invalid: {e}"));
                None
            }
        },
        // Keyless signers only: no SSH key is trusted.
        Ok(None) if keyless.as_ref().is_some_and(|k| k.identities.is_ok()) => None,
        Ok(None) => {
            res.run_all = Some(format!(
                "{ALLOWED_SIGNERS_FILE} is missing at the base commit"
            ));
            None
        }
        Err(e) => {
            res.run_all = Some(format!("reading {ALLOWED_SIGNERS_FILE} at base: {e}"));
            None
        }
    };
    let refs = current_refs(&ctx.repo);
    res.allowed = allowed.clone();
    // Someone is trusted: an SSH key or a CI identity.
    let trusted = allowed.is_some() || keyless.as_ref().is_some_and(|k| k.identities.is_ok());
    timing("read the base commit's policy and signers", t_base);
    if let Some(why) = res.run_all.clone() {
        for start in &mut starts {
            start.run_all.get_or_insert_with(|| why.clone());
        }
    }
    for (p, start) in ctx.projects.iter().zip(starts.iter_mut()) {
        let matched = refs
            .iter()
            .find(|r| p.policy.no_skip_refs.iter().any(|g| glob_match(g, r)));
        start.on_no_skip_ref = matched.is_some();
        if start.run_all.is_none()
            && let Some(r) = matched
        {
            if p.policy.no_skip_refs_except.is_empty() {
                start.run_all = Some(format!("policy.no_skip_refs matches {r}"));
            } else {
                start.notes.push(format!(
                    "vci: note: {}policy.no_skip_refs matches {r}: only attestations by {} (policy.no_skip_refs_except) can skip",
                    if multi_project {
                        format!("{}: ", p.label())
                    } else {
                        String::new()
                    },
                    p.policy.no_skip_refs_except.join(", ")
                ));
                start.no_skip_ref = Some(r.clone());
            }
        }
    }
    // A plan that already knows it will run everything reads nothing
    // from the store and does not start the blob advertisement.
    let may_skip = probes && trusted && starts.iter().any(|s| s.run_all.is_none());
    let t_probe0 = std::time::Instant::now();
    let nothing_stored = may_skip
        && fetch.is_none()
        && matches!(store.status(), Ok(vci_store::StoreStatus::Absent { .. }));
    if nothing_stored {
        timing(
            "the store holds no attestation: stored values are not read",
            t_probe0,
        );
    }
    let _ = store_reads.set(may_skip && !nothing_stored);
    // The blob fetch's advertisement does not need the object ids. Start
    // it before the repository id and prefetch setup, and keep `git fetch`
    // as the fallback. A plan that verifies nothing does not start it.
    if may_skip && fetch.is_none() && store.caps().lazy_values && !nothing_stored {
        store.begin_prefetch_advertisement();
    }
    // The checkout does not change during a plan: each path is observed once
    // for every candidate of every file (and every project).
    let checkout = Arc::new(CheckoutCache::new(&ctx.root));
    let ignored = Arc::new(IgnoredChildren::default());
    let mut ignored_primed = false;
    let mut prime_handle: Option<std::thread::JoinHandle<()>> = None;
    let (probed,): (Vec<Probed>,) = std::thread::scope(|s| {
        // A panic before the trust read must still release a Rails probe
        // waiting to learn whether the store may be read, and a Go listing
        // waiting to learn whether the other listings go first.
        struct Release<'a>(&'a std::sync::OnceLock<bool>);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                let _ = self.0.set(false);
            }
        }
        let _release = Release(&store_reads);
        let (listed_tx, listed_rx) = std::sync::mpsc::channel();
        let (go_ready_tx, go_ready_rx) = std::sync::mpsc::channel::<bool>();
        let go_ready_rx = std::sync::Arc::new(std::sync::Mutex::new(go_ready_rx));
        let (go_gate_tx, go_gate_rx) = std::sync::mpsc::channel::<()>();
        let go_gate_rx = std::sync::Arc::new(std::sync::Mutex::new(go_gate_rx));
        let handles: Vec<_> = ctx
            .projects
            .iter()
            .zip(&starts)
            .enumerate()
            .map(|(i, (p, start))| {
                let resolve = resolve_now[i];
                let child = start.child.clone();
                let (ctx, repo_id_slot, store_reads) = (&ctx, &repo_id_slot, &store_reads);
                let (early, skip) = (opts.early, not_early[i]);
                let listed_tx = listed_tx.clone();
                let wait_go = p.adapter.name() == "go" && resolve_now[i] && !skip;
                let go_ready_rx = std::sync::Arc::clone(&go_ready_rx);
                let go_gate_rx = std::sync::Arc::clone(&go_gate_rx);
                s.spawn(move || {
                    if wait_go {
                        let ready = go_ready_rx.lock().unwrap_or_else(|e| e.into_inner());
                        let defer = ready.recv().unwrap_or(false);
                        drop(ready);
                        if defer {
                            let rx = go_gate_rx.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = rx.recv();
                        }
                    }
                    if skip {
                        let _ = listed_tx.send((i, Ok(Vec::new())));
                        return Probed {
                            files: Ok(Vec::new()),
                            warnings: Vec::new(),
                            resolved: None,
                            boot_hint: false,
                        };
                    }
                    let repo_id = repo_id_slot
                        .get_or_init(|| ctx.repo.repo_id().map_err(|e| format!("{e:#}")));
                    probe_project(
                        ctx,
                        store,
                        i,
                        p,
                        &child,
                        resolve,
                        repo_id,
                        early,
                        false,
                        store_reads,
                        &listed_tx,
                    )
                })
            })
            .collect();
        drop(listed_tx);
        // The repository id, while the probes run. Trust and the blob
        // advertisement already ran, so this walk no longer delays the
        // advertisement. The listing wait below is longer than this read.
        let _ = repo_id_slot.get_or_init(|| ctx.repo.repo_id().map_err(|e| format!("{e:#}")));
        // Keys are already local (`vci fetch`): download the hinted
        // envelopes, and on a small store the manifests and objects beside
        // them, while the projects list. Hydrate after listing then finds
        // those blobs here. `--fetch` is still bringing the keys, so that
        // plan keeps fetching values after listing.
        let (fetch_started_tx, fetch_started_rx) = std::sync::mpsc::channel();
        let ahead = (may_skip && fetch.is_none() && store.caps().lazy_values && !nothing_stored)
            .then(|| {
                let fetch_started_tx = fetch_started_tx.clone();
                s.spawn(move || {
                    let t = std::time::Instant::now();
                    let r = store.prefetch_ahead_notifying(&|| {
                        let _ = fetch_started_tx.send(());
                    });
                    timing("prefetch the stored values the plan may read", t);
                    r
                })
            });
        drop(fetch_started_tx);
        drop(fetch_started_rx);
        // `go list` is a burst of compiler work. Beside the blob fetch it
        // stretches that download, and on this plan the fetch is often the
        // last wait. The other projects list first; a Go project lists once
        // those listings are in, still beside the fetch. The listing itself
        // is unchanged. A plan that is not prefetching keeps starting every
        // project together. Dropping the gate releases a Go listing if the
        // other listings never arrive.
        let defer_go = ahead.is_some()
            && ctx
                .projects
                .iter()
                .zip(&starts)
                .any(|(p, start)| p.adapter.name() == "go" && start.run_all.is_none());
        let _ = go_ready_tx.send(defer_go);
        drop(go_ready_tx);
        // Every listing is in before any resolve has to finish: the stored
        // values a verdict reads can be fetched while the resolves run.
        // Hinted blobs may already be here from the prefetch beside listing.
        // A probe that panics drops its sender without sending; the join
        // below then resumes that panic, and nothing is fetched from a
        // partial listing.
        let mut listed: Vec<Option<Result<Vec<TestFile>, String>>> =
            (0..ctx.projects.len()).map(|_| None).collect();
        let go_waiting = ctx
            .projects
            .iter()
            .zip(&starts)
            .filter(|(p, start)| defer_go && p.adapter.name() == "go" && start.run_all.is_none())
            .count();
        let mut go_gate_tx = Some(go_gate_tx);
        for _ in 0..ctx.projects.len() {
            if go_gate_tx.is_some()
                && listed.iter().filter(|g| g.is_some()).count() >= ctx.projects.len() - go_waiting
            {
                go_gate_tx = None;
            }
            match listed_rx.recv() {
                Ok((i, got)) => listed[i] = Some(got),
                Err(_) => break,
            }
        }
        drop(go_gate_tx);
        if listed.iter().all(Option::is_some) {
            for ((p, start), got) in ctx.projects.iter().zip(&starts).zip(listed) {
                let mut run_all = start.run_all.clone();
                match got.expect("every listing arrived") {
                    Ok(f) => files.extend(f),
                    Err(e) => run_all = Some(e),
                }
                res.projects.push(ProjectPlan {
                    name: p.name.clone(),
                    path: p.rel.clone(),
                    adapter: p.adapter.name().to_owned(),
                    run_all,
                    no_skip_ref: start.no_skip_ref.clone(),
                    on_no_skip_ref: start.on_no_skip_ref,
                    no_skip_refs_except: p.policy.no_skip_refs_except.clone(),
                    attest_on_any_ref: p.policy.attest_on_any_ref.clone(),
                    dir: p.dir.clone(),
                    child_env: Some(start.child.clone()),
                    adapter_options: p.adapter_options.clone(),
                });
            }
            mark_cross_project_ambiguity(&mut files);
            if let Some(id) = &opts.only {
                files.retain(|f| f.test_id.as_str() == id);
            }
            // 3. Stored candidates from the store (git-meta: the local store,
            // which `vci fetch`, or `--fetch`, materializes the remote's
            // into). The fetch is told what this plan reads and joined
            // before the values are fetched; both overlap the resolves.
            tell_ahead(fetch, store, &ctx.repo, &files, res);
            join_fetch(fetch, res);
            fetch_joined = true;
            let mut prefetch_clean = false;
            if let Some(h) = ahead {
                match h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)) {
                    Ok(done) => {
                        prefetch_clean = done.error.is_none();
                        if let Some(e) = done.error {
                            let w = format!(
                                "could not prefetch stored attestation values: {e}; the plan fetches what it reads"
                            );
                            eprintln!("vci: warning: {w}");
                            res.warnings.push(w);
                        }
                    }
                    Err(e) => {
                        let w = format!(
                            "could not prefetch stored attestation values: {e:#}; the plan fetches what it reads"
                        );
                        eprintln!("vci: warning: {w}");
                        res.warnings.push(w);
                    }
                }
            }
            if !res.projects.iter().all(|p| p.run_all.is_some()) {
                // Prefetch left the blobs here and the rows promised. The
                // plan reads those blobs while hydrate resolves the rows,
                // beside the probe threads that are still finishing.
                if prefetch_clean && store.kind() == "git-meta" {
                    vci_git::meta::set_read_promised_blobs(ctx.repo.root(), true);
                    let ids: Vec<String> = verified_ids(&files, res)
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                    let choose = plan_chooser(store, &ctx.repo, res);
                    let root = ctx.repo.root().to_owned();
                    hydrate_beside = Some(std::thread::spawn(move || {
                        let t = std::time::Instant::now();
                        let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
                        let bg = match Repo::discover(&root) {
                            Ok(repo) => vci_git::GitMetaStore::new(repo),
                            Err(e) => {
                                return Some(format!(
                                    "could not fetch the stored attestation values this plan reads: {e}; units whose values were not fetched run"
                                ));
                            }
                        };
                        let warning = match bg.prefetch(Prefetch::Units {
                            test_ids: &id_refs,
                            choose: Some(&choose),
                        }) {
                            Ok(h) => h.error.map(|e| {
                                format!(
                                    "could not fetch {} stored attestation value(s): {e}; their units run",
                                    h.unresolved
                                )
                            }),
                            Err(e) => Some(format!(
                                "could not fetch the stored attestation values this plan reads: {e:#}; units whose values were not fetched run"
                            )),
                        };
                        timing("fetch the stored values the plan reads", t);
                        warning
                    }));
                    hydrated = true;
                } else {
                    // The main thread fetches the values while the probe
                    // threads finish resolving.
                    hydrate_warning = hydrate_plan_values(store, &ctx.repo, &files, res);
                    hydrated = true;
                }
            }
        }
        // The pytest probe is the local last wait. Hydrate and the candidate
        // read do not need its result, so they run before that probe is
        // joined, beside whatever resolve is still finishing.
        if fetch_joined && !res.projects.iter().all(|p| p.run_all.is_some()) {
            if let Some(job) = hydrate_beside.take() {
                hydrate_warning = job.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
            }
            if !hydrated {
                hydrate_for_plan(store, &ctx.repo, &files, res);
                hydrated = true;
            }
            let t_lookup = std::time::Instant::now();
            let looked_up = (|| -> Result<BTreeMap<String, Vec<StoredEnvelope>>, StoreError> {
                if let StoreStatus::Absent { advice } = store.status()? {
                    let w = absent_warning(store, &advice);
                    eprintln!("vci: warning: {w}");
                    res.warnings.push(w);
                }
                let mut seen = BTreeSet::new();
                let ids: Vec<&str> = files
                    .iter()
                    .map(|f| f.test_id.as_str())
                    .filter(|id| seen.insert(*id))
                    .collect();
                let listed = store.list_units(&ids)?;
                Ok(ids.into_iter().map(str::to_owned).zip(listed).collect())
            })();
            timing("look up the candidates", t_lookup);
            let looked_up = looked_up.and_then(|mut m| {
                let t = std::time::Instant::now();
                let head = ctx.repo.head_tree().ok();
                let base = res
                    .base_commit
                    .as_deref()
                    .and_then(|b| ctx.repo.tree_of(b).ok());
                let memos = passing_memos(store, head.as_deref(), base.as_deref());
                let read_first = if store.caps().remote_reads {
                    0
                } else {
                    READ_FIRST
                };
                let mut read: Vec<&mut StoredEnvelope> = Vec::new();
                for (id, cands) in m.iter_mut() {
                    let memo = cands
                        .first()
                        .and_then(|c| memos.get(&c.test_key))
                        .map(String::as_str);
                    let mut chosen: BTreeSet<usize> =
                        choose_candidates(cands, head.as_deref(), base.as_deref(), memo)
                            .into_iter()
                            .collect();
                    chosen.extend(newest_hinted_first(cands, read_first));
                    for (i, c) in cands.iter_mut().enumerate() {
                        if chosen.contains(&i) {
                            read.push(c);
                        } else {
                            c.mark_not_fetched();
                            set_aside
                                .entry(id.clone())
                                .or_default()
                                .insert(c.key.clone());
                        }
                    }
                }
                store.read_values(&mut read)?;
                timing("read the candidates", t);
                let t = std::time::Instant::now();
                preload_objects(
                    store,
                    &objects,
                    &load_timers,
                    m.values().flatten(),
                    head.as_deref(),
                );
                timing("load the verdict objects", t);
                Ok(m)
            });
            match looked_up {
                Ok(m) => {
                    by_id = m;
                    let dirs = listing_dirs_of(&objects, store, &load_timers, &by_id);
                    if !dirs.is_empty() {
                        prime_handle = Some(ignored.prime_async(Arc::clone(&checkout), dirs));
                    }
                    ignored_primed = true;
                }
                Err(e) => {
                    set_aside.clear();
                    let e = format!("reading attestations from {}: {e:#}", store.kind());
                    for p in res.projects.iter_mut() {
                        p.run_all.get_or_insert_with(|| e.clone());
                    }
                }
            }
            candidates_read = true;
        }
        let probed = handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect();
        (probed,)
    });
    let repo_id = repo_id_slot
        .into_inner()
        .unwrap_or_else(|| ctx.repo.repo_id().map_err(|e| format!("{e:#}")));
    let no_ssh_signers = AllowedSigners::default();
    let assembled = res.projects.len() == ctx.projects.len();
    let mut resolved: Vec<Option<Result<Resolved, String>>> = Vec::new();
    let mut boot_hint: Vec<bool> = Vec::new();
    for ((p, start), probed) in ctx.projects.iter().zip(starts).zip(probed) {
        for n in &start.notes {
            eprintln!("{n}");
        }
        let mut run_all = start.run_all;
        match probed.files {
            Ok(f) => {
                if !assembled {
                    files.extend(f);
                }
            }
            Err(e) => run_all = Some(e),
        }
        for w in probed.warnings {
            let w = if multi_project {
                format!("{}: {w}", p.label())
            } else {
                w
            };
            eprintln!("vci: warning: {w}");
            res.warnings.push(w);
        }
        // The probes started before the store was asked. An absent store
        // still verifies nothing, so a resolve that already ran is unused.
        if nothing_stored {
            resolved.push(None);
            boot_hint.push(false);
        } else {
            resolved.push(probed.resolved);
            boot_hint.push(probed.boot_hint);
        }
        if !assembled {
            res.projects.push(ProjectPlan {
                name: p.name.clone(),
                path: p.rel.clone(),
                adapter: p.adapter.name().to_owned(),
                run_all,
                no_skip_ref: start.no_skip_ref,
                on_no_skip_ref: start.on_no_skip_ref,
                no_skip_refs_except: p.policy.no_skip_refs_except.clone(),
                attest_on_any_ref: p.policy.attest_on_any_ref.clone(),
                dir: p.dir.clone(),
                child_env: Some(start.child),
                adapter_options: p.adapter_options.clone(),
            });
        }
    }
    if !assembled {
        mark_cross_project_ambiguity(&mut files);
        if let Some(id) = &opts.only {
            files.retain(|f| f.test_id.as_str() == id);
        }
    }

    if !fetch_joined {
        tell_ahead(fetch, store, &ctx.repo, &files, res);
        join_fetch(fetch, res);
    }
    if !candidates_read && !res.projects.iter().all(|p| p.run_all.is_some()) {
        // A fetch downloads keys, not values: fetch the values this plan
        // reads (the candidates of the units it verifies, then the input
        // manifests they reference) in one batch each.
        if !hydrated {
            hydrate_for_plan(store, &ctx.repo, &files, res);
        }
        let t_lookup = std::time::Instant::now();
        let looked_up = (|| -> Result<BTreeMap<String, Vec<StoredEnvelope>>, StoreError> {
            if let StoreStatus::Absent { advice } = store.status()? {
                let w = absent_warning(store, &advice);
                eprintln!("vci: warning: {w}");
                res.warnings.push(w);
            }
            // Keys first; the values in one batch below (2.7.23).
            let mut seen = BTreeSet::new();
            let ids: Vec<&str> = files
                .iter()
                .map(|f| f.test_id.as_str())
                .filter(|id| seen.insert(*id))
                .collect();
            let listed = store.list_units(&ids)?;
            Ok(ids.into_iter().map(str::to_owned).zip(listed).collect())
        })();
        timing("look up the candidates", t_lookup);
        let looked_up = looked_up.and_then(|mut m| {
            let t = std::time::Instant::now();
            // Only the candidates the verdict checks first are read (the
            // ones `hydrate_for_plan` chose); the rest are marked not read,
            // and `hydrate_more` reads them for the units not skipped
            // (2.7.23: a vex store held 18,700 fetched candidates, 340 MB,
            // for 4,100 the verdicts needed).
            let head = ctx.repo.head_tree().ok();
            let base = res
                .base_commit
                .as_deref()
                .and_then(|b| ctx.repo.tree_of(b).ok());
            let memos = passing_memos(store, head.as_deref(), base.as_deref());
            // On a server, only the candidates the prefetch read (2.8.2):
            // the newest few of every unit were a second request of 1,200
            // to 1,500 values (30 to 45 MB on vex's Turso) per plan, for the
            // few units whose first choice fails, which the next round reads
            // (`hydrate_more`, newer candidates first after an inputs
            // failure).
            let read_first = if store.caps().remote_reads {
                0
            } else {
                READ_FIRST
            };
            let mut read: Vec<&mut StoredEnvelope> = Vec::new();
            for (id, cands) in m.iter_mut() {
                let memo = cands
                    .first()
                    .and_then(|c| memos.get(&c.test_key))
                    .map(String::as_str);
                let mut chosen: BTreeSet<usize> =
                    choose_candidates(cands, head.as_deref(), base.as_deref(), memo)
                        .into_iter()
                        .collect();
                // And the few newest after them: when the newest fails (a
                // pull request attested the file on its own tree), the
                // one before it usually passes, without a second round.
                // A key without a hint sorts last (`issued` is `None`) and
                // is not one of those newest: when the unit has hinted
                // keys, reading it here would fetch an envelope the first
                // pass does not need.
                chosen.extend(newest_hinted_first(cands, read_first));
                for (i, c) in cands.iter_mut().enumerate() {
                    if chosen.contains(&i) {
                        read.push(c);
                    } else {
                        c.mark_not_fetched();
                        set_aside
                            .entry(id.clone())
                            .or_default()
                            .insert(c.key.clone());
                    }
                }
            }
            store.read_values(&mut read)?;
            timing("read the candidates", t);
            // The verdict objects of the format-3 candidates just read, in
            // one batch (STORE-V2 section 1.5 step 5).
            let t = std::time::Instant::now();
            preload_objects(
                store,
                &objects,
                &load_timers,
                m.values().flatten(),
                head.as_deref(),
            );
            timing("load the verdict objects", t);
            Ok(m)
        });
        match looked_up {
            Ok(m) => by_id = m,
            Err(e) => {
                set_aside.clear();
                let e = format!("reading attestations from {}: {e:#}", store.kind());
                for p in res.projects.iter_mut() {
                    p.run_all.get_or_insert_with(|| e.clone());
                }
            }
        }
    }
    let hinted = start_native_boots(&ctx, res, &resolved, &boot_hint, &files, &by_id, &objects);
    let now = now_unix();
    if !ignored_primed {
        let dirs = listing_dirs_of(&objects, store, &load_timers, &by_id);
        if !dirs.is_empty() {
            prime_handle = Some(ignored.prime_async(Arc::clone(&checkout), dirs));
        }
    }
    let head_tree = ctx.repo.head_tree().ok();
    let recheck = std::env::var_os("VCI_PLAN_RECHECK").is_some_and(|v| v == "1");
    let verifiers: Vec<Result<Verifier<'_>, String>> = ctx
        .projects
        .iter()
        .zip(resolved)
        .enumerate()
        .map(
            |(pi, (project, resolved))| match (&res.projects[pi].run_all, trusted, resolved) {
                (Some(r), _, _) => Err(r.clone()),
                (None, false, _) => Err("no trusted signers".to_owned()),
                (None, true, None) if nothing_stored => (|| -> Result<Resolved, String> {
                    // Nothing stored: no candidate is compared, so the
                    // toolchain is not needed; repo id and TTL still are.
                    Ok(Resolved {
                        repo_id: repo_id.clone()?,
                        versions: Default::default(),
                        max_ttl: project
                            .policy
                            .max_ttl_secs()
                            .map_err(|e| format!("{e:#}"))?,
                        python_externals: None,
                        go_modules: None,
                        cargo_lock: None,
                        rails_gems: None,
                        declared: None,
                    })
                })()
                .map(|r| Verifier {
                    ctx: &ctx,
                    store,
                    head_tree: head_tree.clone(),
                    project,
                    allowed: allowed.as_ref().unwrap_or(&no_ssh_signers),
                    keyless: keyless.as_ref(),
                    now,
                    max_ttl: r.max_ttl,
                    repo_id: r.repo_id,
                    versions: r.versions,
                    child: res.projects[pi].child_env.clone().unwrap_or_default(),
                    no_skip_ref: res.projects[pi].no_skip_ref.clone(),
                    python_externals: r.python_externals,
                    go_modules: r.go_modules,
                    cargo_lock: r.cargo_lock,
                    rails_gems: r.rails_gems,
                    declared: r.declared,
                    natives: std::sync::OnceLock::new(),
                    manifests: ManifestLoader::default(),
                    objects: &objects,
                    hdr_checks: Mutex::default(),
                    checkout: &checkout,
                    ignored: &ignored,
                    globals: Mutex::default(),
                    collisions: Mutex::default(),
                    base_checks: Mutex::default(),
                    group_cases: Mutex::default(),
                    outcomes: Mutex::default(),
                    shapes_seen: Mutex::default(),
                    globals_by_unit: Mutex::default(),
                    inputs_seen: Mutex::default(),
                    layer_obs: Mutex::default(),
                    layer_tuples: Mutex::default(),
                    layer_obs_computes: std::sync::atomic::AtomicUsize::new(0),
                    recheck,
                    timers: Timers::default(),
                })
                .map_err(|e| format!("{e:#}")),
                (None, true, None) => Err("internal: the project was not resolved".to_owned()),
                (None, true, Some(r)) => r.map(|r| Verifier {
                    ctx: &ctx,
                    store,
                    head_tree: head_tree.clone(),
                    project,
                    allowed: allowed.as_ref().unwrap_or(&no_ssh_signers),
                    keyless: keyless.as_ref(),
                    now,
                    max_ttl: r.max_ttl,
                    repo_id: r.repo_id,
                    versions: r.versions,
                    child: res.projects[pi].child_env.clone().unwrap_or_default(),
                    no_skip_ref: res.projects[pi].no_skip_ref.clone(),
                    python_externals: r.python_externals,
                    go_modules: r.go_modules,
                    cargo_lock: r.cargo_lock,
                    rails_gems: r.rails_gems,
                    declared: r.declared,
                    natives: std::sync::OnceLock::new(),
                    manifests: ManifestLoader::default(),
                    objects: &objects,
                    hdr_checks: Mutex::default(),
                    checkout: &checkout,
                    ignored: &ignored,
                    globals: Mutex::default(),
                    collisions: Mutex::default(),
                    base_checks: Mutex::default(),
                    group_cases: Mutex::default(),
                    outcomes: Mutex::default(),
                    shapes_seen: Mutex::default(),
                    globals_by_unit: Mutex::default(),
                    inputs_seen: Mutex::default(),
                    layer_obs: Mutex::default(),
                    layer_tuples: Mutex::default(),
                    layer_obs_computes: std::sync::atomic::AtomicUsize::new(0),
                    recheck,
                    timers: Timers::default(),
                }),
            },
        )
        .collect();
    // Every project's files at once, and each project's files in parallel
    // (`VCI_JOBS` threads; the checks rehash the checkout through the cache
    // and may boot a Rails application, once per project, for the native
    // libraries a candidate records), collected in project and file order.
    // Order runnable units so one representative of each large preloaded
    // shape starts first (warming its shared group checks and observations
    // while peer threads drain smaller units), followed by the rest.
    let t_verdicts = std::time::Instant::now();
    let tctx = vci_core::trace::capture();
    let head16: Option<String> = head_tree.as_deref().map(|t| t.chars().take(16).collect());
    let mut verdicts: Vec<Vec<Option<FileVerdict>>> = Vec::with_capacity(verifiers.len());
    let mut work: Vec<(u8, usize, usize, usize, &TestFile)> = Vec::new();
    let mut seen_large_group: HashSet<(usize, String, u8)> = HashSet::new();
    for (pi, verifier) in verifiers.iter().enumerate() {
        let mine: Vec<&TestFile> = files.iter().filter(|f| f.project == pi).collect();
        match verifier {
            Err(r) => {
                verdicts.push(mine.iter().map(|f| Some(verdict_run(f, r))).collect());
            }
            Ok(_) => {
                verdicts.push((0..mine.len()).map(|_| None).collect());
                for (fi, f) in mine.into_iter().enumerate() {
                    let top_group = by_id
                        .get(f.test_id.as_str())
                        .and_then(|cands| {
                            cands.iter().filter(|s| s.error.is_none()).max_by_key(|s| {
                                let same_tree = s.tree.is_some() && s.tree == head16;
                                (same_tree, issued_hint(s))
                            })
                        })
                        .and_then(|s| match decode_record(&s.bytes).ok()? {
                            Record::FormatThree(frame) => {
                                let (shape_id, group) =
                                    Descriptor::shape_and_group(&frame.descriptor).ok()?;
                                let g = group?;
                                let id = hex32(&shape_id);
                                let len = objects.loaded_group_len(&id, Some(g))?;
                                Some((id, g, len))
                            }
                            Record::FormatOne(_) => None,
                        });
                    let (tier, group_len) = match top_group {
                        Some((id, g, len)) if len >= 64 => {
                            if seen_large_group.insert((pi, id, g)) {
                                (0u8, len)
                            } else {
                                (2u8, len)
                            }
                        }
                        Some((_, _, len)) => (1u8, len),
                        None => (1u8, 0),
                    };
                    work.push((tier, group_len, pi, fi, f));
                }
            }
        }
    }
    work.sort_by_key(|&(tier, len, pi, fi, _)| (tier, std::cmp::Reverse(len), pi, fi));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<Mutex<Option<(usize, usize, FileVerdict)>>> =
        (0..work.len()).map(|_| Mutex::new(None)).collect();
    in_plan_pool(|| {
        let n_workers = rayon::current_num_threads().max(1);
        rayon::scope(|s| {
            for _ in 0..n_workers {
                s.spawn(|_| {
                    let _e = tctx.enter();
                    loop {
                        let wi = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if wi >= work.len() {
                            break;
                        }
                        let (_, _, pi, fi, f) = work[wi];
                        let Ok(v) = &verifiers[pi] else {
                            continue;
                        };
                        // A test id listed by two projects: both see the same
                        // candidates (they are ambiguous and run anyway).
                        let cands = by_id
                            .get(f.test_id.as_str())
                            .map(Vec::as_slice)
                            .unwrap_or_default();
                        let out = v.verdict(f, cands);
                        *results[wi].lock().unwrap_or_else(|p| p.into_inner()) =
                            Some((pi, fi, out));
                    }
                });
            }
        });
    });
    for slot in results {
        if let Some((pi, fi, out)) = slot.into_inner().unwrap_or_else(|p| p.into_inner()) {
            verdicts[pi][fi] = Some(out);
        }
    }
    let verdicts: Vec<Vec<FileVerdict>> = verdicts
        .into_iter()
        .map(|row| {
            row.into_iter()
                .map(|v| v.expect("verdict computed"))
                .collect()
        })
        .collect();
    timing("verdicts (rehash inputs, check candidates)", t_verdicts);
    if let Some(h) = prime_handle.take() {
        let _ = h.join();
    }
    if let Some(job) = hydrate_beside.take() {
        hydrate_warning = job.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
    }
    if hydrated {
        vci_git::meta::set_read_promised_blobs(ctx.repo.root(), false);
        if let Some(w) = hydrate_warning.take() {
            eprintln!("vci: warning: {w}");
            res.warnings.push(w);
        }
    }
    // The round trips to the remote for values from here on (2.10.1: a vex
    // plan made three, one after the other; see `round_two_objects`).
    let round_trips = vci_git::meta::value_round_trips();
    let mut verdicts = verdicts;
    let t = std::time::Instant::now();
    // A plan that verifies no project (or whose verified units all skipped /
    // had no candidates) needs no second-round hydrate, so it skips the memo
    // lookup (and on run-everything never connects or runs `token_command`).
    let needs_hydrate_more = verifiers.iter().enumerate().any(|(pi, v)| {
        v.is_ok()
            && verdicts[pi]
                .iter()
                .any(|out| !out.skip && !out.candidates.is_empty())
    });
    let memos = if needs_hydrate_more {
        let base = res
            .base_commit
            .as_deref()
            .and_then(|b| ctx.repo.tree_of(b).ok());
        passing_memos(store, head_tree.as_deref(), base.as_deref())
    } else {
        BTreeMap::new()
    };
    let budget = StateBudget::of(&ctx.repo);
    let current = hydrate_more(
        store,
        &files,
        &verifiers,
        &by_id,
        set_aside,
        &memos,
        &mut verdicts,
        res,
        Beside::new(budget, opts.only.is_some()),
    );
    timing("verdicts again for what was fetched meanwhile", t);
    // The changed input of each unit that runs, from its run's state object
    // (text only; nothing is asked when every unit skips).
    let t = std::time::Instant::now();
    let named = name_changed_inputs(
        store,
        &files,
        &verifiers,
        &by_id,
        &current,
        &mut verdicts,
        &objects,
        budget,
        opts.only.is_some(),
    );
    drop(current);
    if named.asked > 0 {
        timing("name the inputs that changed for the units that run", t);
        if vci_core::metrics::on() {
            vci_core::timing_line!(
                "changed inputs: {} candidate(s) without the attested hashes, {} named, {} state expired, {} over the budget, {} without a state object{}; state objects: {} wanted, {} loaded; runs: {} asked of {}; ask {:.3}s, load {:.3}s, details {:.3}s",
                named.asked,
                named.named,
                named.expired,
                named.over_budget,
                named.no_state,
                if named.failed {
                    " (the store could not say which)"
                } else {
                    ""
                },
                named.wanted,
                named.loaded,
                named.runs_asked,
                named.runs,
                named.ask.as_secs_f64(),
                named.load.as_secs_f64(),
                named.details.as_secs_f64()
            );
        }
    }
    objects.report();
    if store.caps().lazy_values && vci_core::metrics::on() {
        vci_core::timing_line!(
            "round trips for values after the first verdicts: {}",
            vci_git::meta::value_round_trips() - round_trips
        );
    }
    // What passed on this tree, for the plans whose base commit it is
    // (2.7.29; see `passing_memos`).
    // Not after an early plan: its skips trust the declared toolchain, and
    // a memo is read by full plans, which choose their candidates by it.
    if let Some(head) = head_tree.as_deref().filter(|_| !opts.early) {
        let t = std::time::Instant::now();
        let passed: Vec<(String, String)> = verdicts
            .iter()
            .flatten()
            .filter(|v| v.skip)
            .filter_map(|v| {
                v.by.as_ref()
                    .map(|b| (vci_core::test_key(&v.test_id), b.meta_key.clone()))
            })
            .collect();
        let n = passed.len();
        let head16: String = head.chars().take(16).collect();
        store.remember_passing(&head16, &passed);
        timing(
            &format!("remember the {n} attestation(s) that passed on this tree"),
            t,
        );
    }
    for (pi, (verifier, verdicts)) in verifiers.iter().zip(verdicts).enumerate() {
        // A boot the hint started that no verdict read (they failed before
        // the externals check): later plans do not start one from the hint.
        if hinted[pi] && verifier.as_ref().is_ok_and(|v| v.natives.get().is_none()) {
            store.set_flag(&unused_hint_flag(&res.projects[pi].name));
        }
        match verifier {
            Err(r) => {
                res.projects[pi].run_all.get_or_insert_with(|| r.clone());
            }
            Ok(v) => v
                .timers
                .report(&format!("{}: verdicts", res.projects[pi].name)),
        }
        res.files.extend(verdicts);
    }
    finish(res);
    Ok(())
}

/// The warning for a store that does not exist yet (`advice`: what creates
/// it). A lazy store's (git-meta's) is the one vci always printed.
fn absent_warning(store: &dyn AttestationStore, advice: &str) -> String {
    let kind = store.kind();
    if store.caps().lazy_values {
        format!(
            "no {kind} store in this repository: no attestations are available ({advice} first)"
        )
    } else {
        format!("no attestations are available in the {kind} store ({advice})")
    }
}

/// Fetch the stored values a plan of `files` reads that were not fetched yet
/// (lazy metadata: `vci fetch` downloads the keys only): the candidates of
/// the units of every project that is verified, and the manifests they
/// reference. A failure is a warning: the values not fetched read as such,
/// and their units run.
fn hydrate_for_plan(
    store: &dyn AttestationStore,
    repo: &Repo,
    files: &[TestFile],
    res: &mut PlanResult,
) {
    if let Some(w) = hydrate_plan_values(store, repo, files, res) {
        eprintln!("vci: warning: {w}");
        res.warnings.push(w);
    }
}

/// Fetch the stored values the plan reads. The warning is returned rather
/// than printed, so a fetch that ran beside the toolchain resolves can
/// print it after the probes' own warnings.
fn hydrate_plan_values(
    store: &dyn AttestationStore,
    repo: &Repo,
    files: &[TestFile],
    res: &PlanResult,
) -> Option<String> {
    let _s = vci_core::span!(info, "vci.plan.hydrate_for_plan", files = files.len());
    let t = std::time::Instant::now();
    let ids = verified_ids(files, res);
    let choose = plan_chooser(store, repo, res);
    let warning = match store.prefetch(Prefetch::Units {
        test_ids: &ids,
        choose: Some(&choose),
    }) {
        Ok(h) => h.error.map(|e| {
            format!(
                "could not fetch {} stored attestation value(s): {e}; their units run",
                h.unresolved
            )
        }),
        Err(e) => Some(format!(
            "could not fetch the stored attestation values this plan reads: {e:#}; units whose values were not fetched run"
        )),
    };
    timing("fetch the stored values the plan reads", t);
    warning
}

/// The units whose candidates the plan reads: those of every project that
/// is verified.
fn verified_ids<'f>(files: &'f [TestFile], res: &PlanResult) -> Vec<&'f str> {
    files
        .iter()
        .filter(|f| {
            res.projects
                .get(f.project)
                .is_some_and(|p| p.run_all.is_none())
        })
        .map(|f| f.test_id.as_str())
        .collect()
}

/// Which of a unit's candidates the plan reads first (`hydrate_for_plan`):
/// the envelopes and manifests of each unit's likeliest attestation(s)
/// only, chosen from the keys (vci 2.2 keys say when an attestation was
/// issued and on which tree): one made on this checkout's tree, else the
/// newest. A key without a hint does not say when it was issued, so it is
/// read in this first pass only when the unit has no hinted key; otherwise
/// the hint is enough to pick, and the unhinted envelopes wait for a later
/// round if the unit cannot skip. The verdict checks those first and the
/// plan fetches the rest only for the units it could not skip
/// (`hydrate_more`).
fn plan_chooser(
    store: &dyn AttestationStore,
    repo: &Repo,
    res: &PlanResult,
) -> impl Fn(&[StoredEnvelope]) -> Vec<usize> + Send + Sync + 'static {
    let head = repo.head_tree().ok();
    let base = res
        .base_commit
        .as_deref()
        .and_then(|b| repo.tree_of(b).ok());
    let memos = passing_memos(store, head.as_deref(), base.as_deref());
    move |cands: &[StoredEnvelope]| -> Vec<usize> {
        let memo = cands
            .first()
            .and_then(|c| memos.get(&c.test_key))
            .map(String::as_str);
        choose_candidates(cands, head.as_deref(), base.as_deref(), memo)
    }
}

/// Tell a `--fetch` running beside the plan what the plan reads first (its
/// units, how it chooses their candidates, and the verdict objects a
/// candidate's value names), so that it downloads them while it merges
/// (vci 2.11, [`vci_store::Exchange::fetch_ahead`]): a download only, the
/// plan then reads and decides as without it.
fn tell_ahead(
    fetch: &PendingFetch,
    store: &dyn AttestationStore,
    repo: &Repo,
    files: &[TestFile],
    res: &PlanResult,
) {
    let Some((_, _, ahead)) = fetch else {
        return;
    };
    // `VCI_FETCH_AHEAD=0`: nothing is told, the plan fetches what it reads
    // after the fetch, as 2.10 did (to compare).
    if res.projects.iter().all(|p| p.run_all.is_some())
        || std::env::var("VCI_FETCH_AHEAD").is_ok_and(|v| v.trim() == "0")
    {
        ahead.close();
        return;
    }
    ahead.set(vci_store::UnitsAhead {
        test_ids: verified_ids(files, res)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        choose: Box::new(plan_chooser(store, repo, res)),
        objects_of: Box::new(|bytes: &[u8]| {
            verdict_objects_of(bytes)
                .map(|(ids, _)| ids)
                .unwrap_or_default()
        }),
    });
}

/// How many candidates of one unit round 2 reads at most, the newest first
/// (`VCI_PLAN_CANDIDATES`, default 16; 0: every one, as before 2.10.3), and
/// how many in all: with `units` units to read for, each gets its share of
/// [`ROUND_CANDIDATES`], 2 at least. A pruned store holds 2 attestations of
/// a unit by each signer and the ones live branches' trees were attested
/// on, about 10 a unit on vex, so the cap only bites on a store nothing
/// prunes.
fn round_candidates(units: usize) -> usize {
    let a_unit = std::env::var("VCI_PLAN_CANDIDATES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(ROUND_CANDIDATES_A_UNIT);
    if a_unit == 0 {
        return usize::MAX;
    }
    (ROUND_CANDIDATES / units.max(1)).clamp(2.min(a_unit), a_unit)
}
const ROUND_CANDIDATES_A_UNIT: usize = 16;
const ROUND_CANDIDATES: usize = 16_384;

/// The candidates a plan set aside after its lookup
/// ([`StoredEnvelope::mark_not_fetched`]): it checks a unit's likeliest
/// candidates first and reads the others only for the units it cannot skip
/// (`hydrate_more`). Test id -> the keys set aside and not read yet.
type SetAside = BTreeMap<String, BTreeSet<String>>;

/// The rounds after the first pass (2, then at most 3), for the units it
/// could not skip. A round fetches what a lazy store does not hold here yet
/// (every candidate of a unit with one not fetched, and the input manifests
/// and bases the checks found not fetched; one batch each), reads again the
/// candidates without a value (the ones the plan set aside, and the ones
/// just fetched), and checks those units again. A unit whose newest
/// attestations fail and an older one matches (an input edited and
/// reverted, a branch rebased onto what was attested) is then skipped as
/// with every value read, whether the older value had to be fetched or was
/// here all along (a git-meta clone with its values fetched, SQLite,
/// PostgreSQL: 2.8.0; before, a round that fetched nothing ended the plan,
/// and those units ran). A unit whose newest attestation matches never gets
/// here. Bounded: a round that fetched nothing and whose read made no
/// candidate readable ends it. On a lazy store, round 2 fetches beside its
/// candidates, in the same round trip, the objects its verdicts and the
/// failure text after them will read ([`round_two_objects`], 2.10.1;
/// `beside`). Returns the candidates the rounds read again, by unit (the
/// others are as `by_id` holds them).
#[allow(clippy::too_many_arguments)]
fn hydrate_more(
    store: &dyn AttestationStore,
    files: &[TestFile],
    verifiers: &[Result<Verifier<'_>, String>],
    by_id: &BTreeMap<String, Vec<StoredEnvelope>>,
    mut set_aside: SetAside,
    memos: &BTreeMap<String, String>,
    verdicts: &mut [Vec<FileVerdict>],
    res: &mut PlanResult,
    beside: Beside,
) -> BTreeMap<String, Vec<StoredEnvelope>> {
    let _s = vci_core::span!(info, "vci.plan.hydrate_more");
    // A unit whose remembered attestation (the one that passed on the base
    // commit's tree, see `passing_memos`) was read and failed on its inputs
    // has changed inputs: it runs, and no older attestation is fetched or
    // read for it (2.7.32; a run's units not skipped cost 5-17 s of fetching
    // here for the rare reverted input). Units without a remembered
    // attestation are fetched for and read as before.
    let inputs_changed = |f: &TestFile, out: &FileVerdict| -> bool {
        let Some(k) = memos.get(&vci_core::test_key(f.test_id.as_str())) else {
            return false;
        };
        out.candidates.iter().any(|c| {
            c.info.meta_key == *k
                && c.failure.as_ref().is_some_and(|fl| {
                    fl.check == "inputs" && fl.details.iter().any(|d| d.what.starts_with("entry:"))
                })
        })
    };
    // The remembered attestation of a unit whose inputs changed, as read:
    // its key and when it was issued.
    let remembered = |f: &TestFile, cands: &[StoredEnvelope]| -> Option<Option<i64>> {
        let k = memos.get(&vci_core::test_key(f.test_id.as_str()))?;
        cands.iter().find(|c| c.key == *k).map(|c| c.issued)
    };
    // The keys never read for that reason: a unit whose inputs changed
    // since its remembered attestation reads only the candidates issued
    // after it (2.8.2), which a pull request's earlier push or another
    // branch made on the changed inputs, never the older ones.
    let mut older: BTreeSet<String> = BTreeSet::new();
    // The candidates as last read (the store's rows are re-read for the
    // units a round read again).
    let mut current: BTreeMap<String, Vec<StoredEnvelope>> = BTreeMap::new();
    for round in 2..=3 {
        // The units the first pass could not skip that have a candidate
        // without its value: set aside by the plan, or not fetched by a lazy
        // store. Every candidate of theirs is fetched (envelopes, manifests,
        // bases) in one batch each. A unit whose candidates were all read
        // needs only the manifests (or bases) its check found not fetched
        // (`roots`): reading every candidate's manifest again to look for
        // them took 13 s on a full vex run with nothing to fetch.
        let mut ids: BTreeSet<&str> = BTreeSet::new();
        let mut unread: BTreeSet<&str> = BTreeSet::new();
        for (pi, verdicts) in verdicts.iter().enumerate() {
            if verifiers[pi].is_err() {
                continue;
            }
            let mine: Vec<&TestFile> = files.iter().filter(|f| f.project == pi).collect();
            for (f, out) in mine.iter().zip(verdicts.iter()) {
                if out.skip || out.candidates.is_empty() {
                    continue;
                }
                let id = f.test_id.as_str();
                let cands = current
                    .get(id)
                    .or_else(|| by_id.get(id))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                if inputs_changed(f, out) {
                    // Only the candidates issued after the remembered one
                    // (none when it says nothing of when it was issued).
                    let since = remembered(f, cands).flatten();
                    let newer = |c: &StoredEnvelope| matches!((c.issued, since), (Some(i), Some(m)) if i > m);
                    older.extend(cands.iter().filter(|c| !newer(c)).map(|c| c.key.clone()));
                    let pending = cands.iter().any(|c| {
                        newer(c)
                            && (c.not_fetched()
                                || set_aside.get(id).is_some_and(|s| s.contains(&c.key)))
                    });
                    if !pending {
                        continue;
                    }
                }
                ids.insert(id);
                if set_aside.contains_key(id)
                    || cands
                        .iter()
                        .any(|c| c.not_fetched() && !older.contains(&c.key))
                {
                    unread.insert(id);
                }
            }
        }
        // Round 2 reads the newest hinted candidates of a unit only
        // (2.10.3): a store nothing prunes holds every attestation ever
        // made of a unit, and a plan that fetched and read them all for
        // every unit it could not skip took minutes (vex, 12 November
        // 2026: 180,033 values for 1,798 units, 125 a unit, 288 s). Older
        // hinted keys are never read: a unit only one of them covers
        // runs, and the plan says so. A key without a hint does not say
        // when it was issued, so it is not ranked as oldest here.
        if round == 2 {
            let cap = round_candidates(unread.len());
            let (mut units, mut left_out) = (0usize, 0usize);
            for id in &unread {
                let cands = current
                    .get(*id)
                    .or_else(|| by_id.get(*id))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let pending: Vec<&StoredEnvelope> = cands
                    .iter()
                    .filter(|c| {
                        !older.contains(&c.key)
                            && (c.not_fetched()
                                || set_aside.get(*id).is_some_and(|s| s.contains(&c.key)))
                    })
                    .collect();
                // Keys without a hint do not say when they were issued.
                // Ranking them as oldest would drop them unread, and a
                // unit only one of them covers would run. They stay in
                // this round; the cap applies to the hinted pending keys.
                let mut hinted: Vec<&StoredEnvelope> = pending
                    .iter()
                    .copied()
                    .filter(|c| c.issued.is_some())
                    .collect();
                if hinted.len() <= cap {
                    continue;
                }
                hinted.sort_by(|a, b| b.issued.cmp(&a.issued).then_with(|| a.key.cmp(&b.key)));
                units += 1;
                left_out += hinted.len() - cap;
                older.extend(hinted[cap..].iter().map(|c| c.key.clone()));
            }
            if left_out > 0 {
                let w = format!(
                    "the {} store holds more attestations of {units} unit(s) this plan could not skip than a plan reads ({cap} newest each after its first pass): {left_out} older one(s) were not read, and a unit only one of those covers runs; `vci prune`, then `vci push`, removes the superseded ones",
                    store.kind()
                );
                eprintln!("vci: warning: {w}");
                res.warnings.push(w);
            }
        }
        let roots: BTreeSet<String> = verifiers
            .iter()
            .flatten()
            .flat_map(|v| v.manifests.take_not_fetched())
            .collect();
        if ids.is_empty() || (unread.is_empty() && roots.is_empty()) {
            return current;
        }
        let t = std::time::Instant::now();
        let unread_ids: Vec<&str> = unread.iter().copied().collect();
        let root_ids: Vec<&str> = roots.iter().map(String::as_str).collect();
        let skip_older = |cands: &[StoredEnvelope]| -> Vec<usize> {
            (0..cands.len())
                .filter(|&i| !older.contains(&cands[i].key))
                .collect()
        };
        // Round 2 on a lazy store (2.10.1): beside the candidates, in the
        // same round trip, the objects the verdicts and the failure text
        // after them will read (see `round_two_objects`).
        let guessed: Vec<String> =
            if round == 2 && beside.on && store.caps().lazy_values && !unread_ids.is_empty() {
                let t = std::time::Instant::now();
                let g = round_two_objects(
                    store, files, verifiers, verdicts, by_id, &current, &ids, &unread, &older,
                    beside,
                );
                timing(
                    &format!(
                        "round {round}: {} object(s) to fetch beside the candidates",
                        g.len()
                    ),
                    t,
                );
                g
            } else {
                Vec::new()
            };
        let guessed: Vec<&str> = guessed.iter().map(String::as_str).collect();
        let choose = (!older.is_empty()).then_some(&skip_older as Choose<'_>);
        let units = if guessed.is_empty() {
            Prefetch::Units {
                test_ids: &unread_ids,
                choose,
            }
        } else {
            Prefetch::UnitsWithObjects {
                test_ids: &unread_ids,
                choose,
                objects: &guessed,
            }
        };
        let h = store.prefetch(units).and_then(|mut h| {
            h.add(store.prefetch(Prefetch::Manifests { roots: &root_ids })?);
            Ok(h)
        });
        let warning = match &h {
            Ok(h) => h.error.as_ref().map(|e| {
                format!(
                    "could not fetch {} stored attestation value(s) (round {round}): {e}; their units run",
                    h.unresolved
                )
            }),
            Err(e) => Some(format!(
                "could not fetch the stored attestation values the plan reads (round {round}): {e:#}; their units run"
            )),
        };
        if let Some(w) = warning {
            eprintln!("vci: warning: {w}");
            res.warnings.push(w);
        }
        let resolved = h.map(|h| h.resolved).unwrap_or(0);
        if resolved > 0 {
            for v in verifiers.iter().flatten() {
                v.manifests.evict(&roots);
                v.manifests.evict_errors();
            }
        }
        // Read again: after a fetch, every candidate without a value of the
        // units fetched for; with nothing fetched, the candidates the plan
        // set aside and has not read yet. A store that holds every value
        // here fetches nothing, and `resolved` counts only values that were
        // not fetched before (`Hydration`), so nothing fetched does not mean
        // nothing more is readable.
        let again: Vec<&str> = unread
            .iter()
            .copied()
            .filter(|id| resolved > 0 || set_aside.contains_key(*id))
            .collect();
        let only = (resolved == 0).then_some(&set_aside);
        let readable = read_again(store, &again, only, &older, by_id, &mut current, round);
        for id in &again {
            set_aside.remove(*id);
        }
        if resolved == 0 && readable == 0 {
            timing(
                &format!(
                    "round {round}: nothing more to fetch for {} unit(s) not skipped",
                    ids.len()
                ),
                t,
            );
            return current;
        }
        // The verdict objects of the candidates of the units checked again
        // (the ones just read, and the ones whose objects a round could not
        // load before), in one batch.
        if let Some(v) = verifiers.iter().flatten().next() {
            let cands = ids.iter().flat_map(|id| {
                current
                    .get(*id)
                    .or_else(|| by_id.get(*id))
                    .map(Vec::as_slice)
                    .unwrap_or_default()
            });
            preload_objects(store, v.objects, &v.timers, cands, v.head_tree.as_deref());
        }
        // Checked again with every candidate readable (the outcomes the
        // rounds before kept are taken as they were: see `Outcome`).
        let reused = || -> u64 {
            verifiers
                .iter()
                .flatten()
                .map(|v| v.timers.reused.load(std::sync::atomic::Ordering::Relaxed))
                .sum()
        };
        let reused_before = reused();
        let fresh = &current;
        let mut rechecked = 0usize;
        let tctx = vci_core::trace::capture();
        in_plan_pool(|| {
            verifiers
                .par_iter()
                .zip(verdicts.par_iter_mut())
                .enumerate()
                .for_each(|(pi, (verifier, verdicts))| {
                    let Ok(v) = verifier else { return };
                    let mine: Vec<&TestFile> = files.iter().filter(|f| f.project == pi).collect();
                    mine.par_iter()
                        .zip(verdicts.par_iter_mut())
                        .filter(|(f, out)| !out.skip && ids.contains(f.test_id.as_str()))
                        .for_each(|(f, out)| {
                            let _e = tctx.enter();
                            let cands = fresh
                                .get(f.test_id.as_str())
                                .or_else(|| by_id.get(f.test_id.as_str()))
                                .map(Vec::as_slice)
                                .unwrap_or_default();
                            *out = v.verdict(f, cands);
                        });
                });
        });
        for (pi, verdicts) in verdicts.iter().enumerate() {
            if verifiers[pi].is_ok() {
                rechecked += verdicts
                    .iter()
                    .filter(|o| !o.skip && !o.candidates.is_empty())
                    .count();
            }
        }
        let what = if resolved > 0 {
            format!("fetch {resolved} more value(s)")
        } else {
            format!("read {readable} candidate(s) set aside")
        };
        if vci_core::metrics::on() {
            // Not a step (no seconds): the round's line below keeps its key.
            vci_core::timing_line!(
                "round {round}: {} candidate outcome(s) kept from the rounds before",
                reused() - reused_before
            );
        }
        timing(
            &format!(
                "round {round}: {what} for {} unit(s) not skipped, check them again ({rechecked} still not)",
                ids.len()
            ),
            t,
        );
    }
    current
}

/// Whether round 2 fetches objects beside the candidates on a lazy store
/// ([`round_two_objects`]), and what the failure text after the verdicts
/// may load ([`name_changed_inputs`]'s budget and mode).
#[derive(Debug, Clone, Copy)]
struct Beside {
    /// `VCI_FETCH_BESIDE=0` turns it off: round 2 fetches the candidates
    /// alone, as 2.10.0 did (to compare).
    on: bool,
    budget: StateBudget,
    every_candidate: bool,
}

impl Beside {
    fn new(budget: StateBudget, every_candidate: bool) -> Self {
        let on = std::env::var("VCI_FETCH_BESIDE").map_or(true, |v| v.trim() != "0");
        Beside {
            on,
            budget,
            every_candidate,
        }
    }
}

/// At most this many hdr, tables and shape objects are guessed for round 2
/// ([`round_two_objects`]).
const ROUND_TWO_VERDICT_OBJECTS: usize = 64;

/// What round 2 fetches on a lazy store beside the candidates it reads, in
/// the same round trip (2.10.1; before, the candidates, then the verdict
/// objects they name, then the state objects after the verdicts were three
/// round trips one after the other, about 0.8 s each against GitHub). Ids
/// from keys alone ([`AttestationStore::run_objects`]: git-meta's
/// run-state links by the keys' hints, and the objects published with a
/// record); nothing here is a verdict (each object is checked against its
/// id when read):
///
/// - the hdr, tables and shape objects of the runs of the candidates the
///   round fetches, not loaded yet, at most [`ROUND_TWO_VERDICT_OBJECTS`];
/// - the state objects the failure text after the verdicts
///   ([`name_changed_inputs`]) could load: of the runs of the candidates it
///   would name for the units round 2 does not check again (their verdicts
///   stand), and of every candidate of the units it checks again (any of
///   them may become the one the reason names). A run's links by its hint
///   name every state object the text can ask of it, and maybe more. Only
///   when they are at most `[store] plan_states` (and `plan_states_mib` is
///   not 0): then every state object the text loads is among them, and a
///   plan still downloads at most `plan_states`; otherwise none is guessed
///   and the text fetches its own, as before.
#[allow(clippy::too_many_arguments)]
fn round_two_objects(
    store: &dyn AttestationStore,
    files: &[TestFile],
    verifiers: &[Result<Verifier<'_>, String>],
    verdicts: &[Vec<FileVerdict>],
    by_id: &BTreeMap<String, Vec<StoredEnvelope>>,
    current: &BTreeMap<String, Vec<StoredEnvelope>>,
    ids: &BTreeSet<&str>,
    unread: &BTreeSet<&str>,
    older: &BTreeSet<String>,
    beside: Beside,
) -> Vec<String> {
    let _s = vci_core::span!(info, "vci.plan.round_two_objects");
    let cands_of = |id: &str| -> &[StoredEnvelope] {
        current
            .get(id)
            .or_else(|| by_id.get(id))
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    let readable = |c: &StoredEnvelope| matches!(c.state(), ValueState::Read(_));
    // Every record the text after the verdicts could name, and whether the
    // round fetches it.
    let mut records: Vec<(&StoredEnvelope, bool)> = Vec::new();
    for (pi, vs) in verdicts.iter().enumerate() {
        if verifiers.get(pi).is_none_or(Result::is_err) {
            continue;
        }
        let mine = files.iter().filter(|f| f.project == pi);
        for (f, out) in mine.zip(vs.iter()) {
            let id = f.test_id.as_str();
            let cands = cands_of(id);
            if ids.contains(id) {
                // Checked again: any candidate read by the end of the rounds
                // may be the one the reason names (a candidate never read
                // for it, `older`, is not).
                for c in cands {
                    if readable(c) {
                        records.push((c, false));
                    } else if unread.contains(id) && !older.contains(&c.key) {
                        records.push((c, true));
                    }
                }
                continue;
            }
            let which: Vec<usize> = if beside.every_candidate {
                (0..out.candidates.len()).collect()
            } else if out.skip {
                Vec::new()
            } else {
                out.best.into_iter().collect()
            };
            for ci in which {
                let Some(c) = out.candidates.get(ci) else {
                    continue;
                };
                if !c.failure.as_ref().is_some_and(hash_not_loaded) {
                    continue;
                }
                if let Some(record) = cands
                    .iter()
                    .find(|s| s.key == c.info.meta_key && s.target == c.info.target)
                {
                    records.push((record, false));
                }
            }
        }
    }
    if !records.iter().any(|(_, fetched)| *fetched) {
        return Vec::new();
    }
    let envs: Vec<&StoredEnvelope> = records.iter().map(|(r, _)| *r).collect();
    let run_objects = match store.run_objects(&envs) {
        Ok(r) if r.len() == envs.len() => r,
        _ => return Vec::new(),
    };
    let mut out: Vec<String> = Vec::new();
    // The verdict objects of the records fetched, those not loaded yet.
    let loaded = |id: &str| {
        verifiers
            .iter()
            .flatten()
            .next()
            .is_some_and(|v| matches!(v.objects.lock().by_id.get(id), Some(Ok(_))))
    };
    for ((_, fetched), objects) in records.iter().zip(&run_objects) {
        if !fetched {
            continue;
        }
        for (kind, id) in objects {
            if *kind != ObjectKind::State
                && out.len() < ROUND_TWO_VERDICT_OBJECTS
                && !out.contains(id)
                && !loaded(id)
            {
                out.push(id.clone());
            }
        }
    }
    let budget = beside.budget;
    if budget.objects > 0 && budget.bytes > 0 {
        let states: BTreeSet<&String> = run_objects
            .iter()
            .flatten()
            .filter(|(k, _)| *k == ObjectKind::State)
            .map(|(_, id)| id)
            .collect();
        if states.len() <= budget.objects {
            out.extend(states.into_iter().cloned());
        }
    }
    out
}

/// What [`name_changed_inputs`] did (its `VCI_TIMING` line, and tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct NamedInputs {
    /// Candidates whose text said the attested hash was not loaded.
    asked: usize,
    /// Of them: named from their run's state object; left saying the
    /// state expired, was over the budget, or is named by nothing.
    named: usize,
    expired: usize,
    over_budget: usize,
    no_state: usize,
    /// Distinct state objects the runs asked about named, and loaded.
    wanted: usize,
    loaded: usize,
    /// Distinct runs (shape and key hint) of the candidates, and how many
    /// of them the store was asked about (within the budget).
    runs: usize,
    runs_asked: usize,
    /// The store could not say which state objects (the texts stay).
    failed: bool,
    /// Wall time asking the store which state objects, loading them, and
    /// making the details again.
    ask: std::time::Duration,
    load: std::time::Duration,
    details: std::time::Duration,
}

/// A candidate whose changed input the pass after the verdicts names
/// ([`ask_state_objects`]).
struct RunCandidate<'a> {
    record: &'a StoredEnvelope,
    /// Its descriptor's shape object, 64 hex.
    shape: &'a str,
    /// Whether it is the best candidate of a unit that runs (the one its
    /// reason names).
    best: bool,
}

/// What [`ask_state_objects`] found, per candidate in order: the state
/// object its run wrote (`None` too when its run was not asked) and whether
/// its run was asked; then the distinct state objects named, most wanted
/// first; how many runs the candidates come from, and how many were asked.
struct AskedStates {
    named: Vec<Option<String>>,
    asked: Vec<bool>,
    ids: Vec<String>,
    runs: usize,
    runs_asked: usize,
}

/// Which state object the runs of `cands` wrote, asked only for the runs
/// whose state objects `budget` can load. The candidates are grouped by
/// run (their shape and their key's hint, which give git-meta's run-state
/// link; a record without a hint is a run of its own), the runs ranked by
/// the units whose best candidate they hold, then by their candidates,
/// then the newest (equal ranks by shape and hint), and asked in that order
/// ([`AttestationStore::run_state_objects`]: once for the first
/// `budget.objects` runs, and only while fewer distinct state objects were
/// named, again for the next ones, twice as many each time) until
/// `budget.objects` are named. Nothing is asked with a budget of no object
/// or no byte. `None` when the store cannot say.
fn ask_state_objects(
    store: &dyn AttestationStore,
    cands: &[RunCandidate<'_>],
    budget: StateBudget,
) -> Option<AskedStates> {
    let _s = vci_core::span!(info, "vci.plan.ask_state_objects", candidates = cands.len());
    let mut by_run: BTreeMap<(&str, String), Vec<usize>> = BTreeMap::new();
    for (k, c) in cands.iter().enumerate() {
        let run = match vci_store::parse_key_hint(&c.record.key) {
            Some(h) => vci_store::hint_segment(&h),
            None => format!("key {}", c.record.key),
        };
        by_run.entry((c.shape, run)).or_default().push(k);
    }
    type Rank = (usize, usize, Option<i64>);
    let mut runs: Vec<(Rank, Vec<usize>)> = by_run
        .into_values()
        .map(|ks| {
            let rank = (
                ks.iter().filter(|&&k| cands[k].best).count(),
                ks.len(),
                ks.iter().filter_map(|&k| cands[k].record.issued).max(),
            );
            (rank, ks)
        })
        .collect();
    // Stable: equal ranks keep the (shape, hint) order.
    runs.sort_by_key(|r| std::cmp::Reverse(r.0));
    let mut out = AskedStates {
        named: vec![None; cands.len()],
        asked: vec![false; cands.len()],
        ids: Vec::new(),
        runs: runs.len(),
        runs_asked: 0,
    };
    let mut next = 0;
    let mut round = 0u32;
    while budget.objects > 0
        && budget.bytes > 0
        && next < runs.len()
        && out.ids.len() < budget.objects
    {
        // As many runs as the budget has room for, twice as many at each
        // round after one that named fewer (runs that wrote none: records
        // of a vci before 2.10 on git-meta, `explain_hashes = false`), so
        // that a store answering in a round trip is asked a few times.
        let room = (budget.objects - out.ids.len()).saturating_mul(1 << round.min(20));
        round += 1;
        let chunk = &runs[next..next.saturating_add(room).min(runs.len())];
        next += chunk.len();
        let ks: Vec<usize> = chunk
            .iter()
            .flat_map(|(_, ks)| ks.iter().copied())
            .collect();
        let asking: Vec<vci_store::RunOf<'_>> = ks
            .iter()
            .map(|&k| vci_store::RunOf {
                record: cands[k].record,
                shape: cands[k].shape,
            })
            .collect();
        let named = match store.run_state_objects(&asking) {
            Ok(n) if n.len() == ks.len() => n,
            _ => return None,
        };
        out.runs_asked += chunk.len();
        for (&k, id) in ks.iter().zip(named) {
            out.asked[k] = true;
            if let Some(id) = &id
                && !out.ids.contains(id)
            {
                out.ids.push(id.clone());
            }
            out.named[k] = id;
        }
    }
    Some(out)
}

/// After the verdicts and their rounds (STORE-V2 section 1.5 step 9, vci
/// 2.10): name the input that changed for the units that run. A format-3
/// record keeps no per-input hash (they are in its run's state object,
/// which no verdict reads), so the verdicts say `entry: changed (attested
/// hash not loaded)`; here, for the best candidate of each unit that runs
/// with that text (every such candidate of the unit `vci explain` asks
/// about, with `every_candidate`), the candidates are grouped by run (the
/// shape and the key's hint, which give git-meta's run-state link) and the
/// runs ranked: the most units' best candidates first (so `vci explain`
/// spends its budget on the candidate the plan names first), then the
/// most candidates, then the newest. Only the runs whose state objects can
/// be loaded are asked about, in that order
/// ([`AttestationStore::run_state_objects`]: the record's listing column,
/// or git-meta's run-state link; one call for as many runs as
/// `[store] plan_states`, more only while fewer state objects were named,
/// each for twice as many runs); the others are over the budget. The state objects are loaded once each, in the runs' order,
/// within `budget` ([`ObjectLoader::load_states`]), and each candidate's
/// `entry:` details are made again from its run's
/// ([`Verifier::entries_with_state`]), so that the reason reads as format
/// 1's did (`inputs: entry:<path> (+N more)`). Where the state is gone, past
/// the budget, or named by nothing, the text says so (`attested hash not
/// loaded: state expired`); any other failure leaves it as it was. Text
/// only: no verdict changes, and a plan in which every unit skips asks the
/// store nothing here.
#[allow(clippy::too_many_arguments)]
fn name_changed_inputs(
    store: &dyn AttestationStore,
    files: &[TestFile],
    verifiers: &[Result<Verifier<'_>, String>],
    by_id: &BTreeMap<String, Vec<StoredEnvelope>>,
    current: &BTreeMap<String, Vec<StoredEnvelope>>,
    verdicts: &mut [Vec<FileVerdict>],
    objects: &ObjectLoader,
    budget: StateBudget,
    every_candidate: bool,
) -> NamedInputs {
    let _s = vci_core::span!(info, "vci.plan.name_changed_inputs");
    /// One candidate to name: where its verdict is, its record, its shape,
    /// whether it is its unit's best.
    struct Pending<'a> {
        pi: usize,
        fi: usize,
        ci: usize,
        record: &'a StoredEnvelope,
        shape: String,
        best: bool,
    }
    let mut pending: Vec<Pending<'_>> = Vec::new();
    for (pi, vs) in verdicts.iter().enumerate() {
        if verifiers.get(pi).is_none_or(Result::is_err) {
            continue;
        }
        let mine = files.iter().filter(|f| f.project == pi);
        for (fi, (f, out)) in mine.zip(vs.iter()).enumerate() {
            let which: Vec<usize> = if every_candidate {
                (0..out.candidates.len()).collect()
            } else if out.skip {
                Vec::new()
            } else {
                out.best.into_iter().collect()
            };
            for ci in which {
                let Some(c) = out.candidates.get(ci) else {
                    continue;
                };
                if !c.failure.as_ref().is_some_and(hash_not_loaded) {
                    continue;
                }
                let id = f.test_id.as_str();
                let Some(record) = current.get(id).or_else(|| by_id.get(id)).and_then(|cands| {
                    cands
                        .iter()
                        .find(|s| s.key == c.info.meta_key && s.target == c.info.target)
                }) else {
                    continue;
                };
                if record.error.is_some() {
                    continue;
                }
                let Ok(Record::FormatThree(frame)) = decode_record(&record.bytes) else {
                    continue;
                };
                let Ok(shape) = Descriptor::shape_id(&frame.descriptor) else {
                    continue;
                };
                pending.push(Pending {
                    pi,
                    fi,
                    ci,
                    record,
                    shape: hex32(&shape),
                    best: !out.skip && out.best == Some(ci),
                });
            }
        }
    }
    let mut stats = NamedInputs {
        asked: pending.len(),
        ..NamedInputs::default()
    };
    if pending.is_empty() {
        return stats;
    }
    let t = std::time::Instant::now();
    let cands: Vec<RunCandidate<'_>> = pending
        .iter()
        .map(|p| RunCandidate {
            record: p.record,
            shape: &p.shape,
            best: p.best,
        })
        .collect();
    let Some(AskedStates {
        named,
        asked: asked_run,
        ids,
        runs,
        runs_asked,
    }) = ask_state_objects(store, &cands, budget)
    else {
        stats.failed = true;
        return stats;
    };
    stats.runs = runs;
    stats.runs_asked = runs_asked;
    stats.ask = t.elapsed();
    stats.wanted = ids.len();
    let t = std::time::Instant::now();
    let loads = objects.load_states(store, &ids, budget);
    stats.load = t.elapsed();
    stats.loaded = loads
        .values()
        .filter(|l| matches!(l, StateLoad::Loaded(_)))
        .count();
    // The details made again, once per run: the records of one run (one
    // project, shape and state object) together.
    let t = std::time::Instant::now();
    let mut remake: BTreeMap<(usize, &str, &str), Vec<usize>> = BTreeMap::new();
    for (k, id) in named.iter().enumerate() {
        if let Some(id) = id
            && matches!(loads.get(id), Some(StateLoad::Loaded(_)))
        {
            let p = &pending[k];
            remake
                .entry((p.pi, p.shape.as_str(), id.as_str()))
                .or_default()
                .push(k);
        }
    }
    let mut remade: HashMap<usize, Vec<Detail>> = HashMap::new();
    for ((pi, shape, id), ks) in remake {
        let (Some(Ok(v)), Some(StateLoad::Loaded(st))) = (verifiers.get(pi), loads.get(id)) else {
            continue;
        };
        let records: Vec<&StoredEnvelope> = ks.iter().map(|&k| pending[k].record).collect();
        // A panic is a bug in the text, never the plan's end.
        let made = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            in_plan_pool(|| v.entries_with_state(shape, st, &records))
        }));
        if let Ok(made) = made {
            for (k, d) in ks.into_iter().zip(made) {
                if let Some(d) = d {
                    remade.insert(k, d);
                }
            }
        }
    }
    stats.details = t.elapsed();
    for (k, p) in pending.iter().enumerate() {
        let Some(out) = verdicts.get_mut(p.pi).and_then(|v| v.get_mut(p.fi)) else {
            continue;
        };
        let Some(failure) = out
            .candidates
            .get_mut(p.ci)
            .and_then(|c| c.failure.as_mut())
        else {
            continue;
        };
        if let Some(details) = remade.remove(&k) {
            failure.details = details;
            stats.named += 1;
        } else {
            let why = match named[k].as_ref() {
                None if !asked_run[k] => Some(OVER_BUDGET),
                None => Some(NO_STATE),
                Some(id) => match loads.get(id) {
                    Some(StateLoad::Expired) => Some(STATE_EXPIRED),
                    Some(StateLoad::OverBudget) => Some(OVER_BUDGET),
                    _ => None,
                },
            };
            match why {
                Some(OVER_BUDGET) => stats.over_budget += 1,
                Some(STATE_EXPIRED) => stats.expired += 1,
                Some(_) => stats.no_state += 1,
                None => {}
            }
            if let Some(why) = why {
                say_why_not_loaded(failure, why);
            }
        }
        if !out.skip && out.best == Some(p.ci) {
            out.reason =
                no_valid_reason(out.candidates.len(), out.candidates[p.ci].failure.as_ref());
        }
    }
    stats
}

/// Read again, in one batch (2.7.23: one unit at a time took 9 s for 2,000
/// units on a laptop), the candidates of the units `ids` that hold no value
/// (as last read: `current`, else the lookup's `by_id`), only the ones
/// `only` holds for their unit when given, never the keys in `never`, and
/// keep them in `current`. Returns how many became readable: none when the
/// store cannot be read (those units' verdicts stand, and they run).
fn read_again(
    store: &dyn AttestationStore,
    ids: &[&str],
    only: Option<&SetAside>,
    never: &BTreeSet<String>,
    by_id: &BTreeMap<String, Vec<StoredEnvelope>>,
    current: &mut BTreeMap<String, Vec<StoredEnvelope>>,
    round: usize,
) -> usize {
    let _s = vci_core::span!(info, "vci.plan.read_again", units = ids.len());
    let t = std::time::Instant::now();
    let mut again: Vec<(String, Vec<StoredEnvelope>)> = ids
        .iter()
        .filter_map(|id| {
            current
                .get(*id)
                .or_else(|| by_id.get(*id))
                .map(|c| ((*id).to_owned(), c.clone()))
        })
        .collect();
    let readable = |c: &StoredEnvelope| matches!(c.state(), ValueState::Read(_));
    let count = |again: &[(String, Vec<StoredEnvelope>)]| -> usize {
        again
            .iter()
            .flat_map(|(_, c)| c)
            .filter(|c| readable(c))
            .count()
    };
    let before = count(&again);
    let mut refs: Vec<&mut StoredEnvelope> = again
        .iter_mut()
        .flat_map(|(id, c)| {
            let keys = only.map(|o| o.get(id.as_str()));
            c.iter_mut().filter(move |c| {
                !readable(c)
                    && !never.contains(&c.key)
                    && keys.is_none_or(|k| k.is_some_and(|k| k.contains(&c.key)))
            })
        })
        .collect();
    if refs.is_empty() {
        return 0;
    }
    let asked = refs.len();
    let read = store.read_values(&mut refs);
    drop(refs);
    timing(
        &format!(
            "round {round}: read {asked} candidate value(s) of {} unit(s) again",
            again.len()
        ),
        t,
    );
    if read.is_err() {
        return 0;
    }
    let after = count(&again);
    current.extend(again);
    after.saturating_sub(before)
}

/// A candidate in the order it is checked: (made on this checkout's tree,
/// issued), its place in the store's order, the envelope.
type RankedCandidate<'a> = ((bool, Option<i64>), usize, &'a StoredEnvelope);

/// Indices of a unit's candidates a first pass reads besides
/// [`choose_candidates`]: the `n` newest by the key's issue time. When the
/// unit has any hinted key, only hinted keys count: a key without a hint
/// has `issued == None` and would otherwise fill a slot the first pass
/// does not need.
fn newest_hinted_first(cands: &[StoredEnvelope], n: usize) -> Vec<usize> {
    if n == 0 {
        return Vec::new();
    }
    let hinted = cands.iter().any(|c| c.issued.is_some());
    let mut by_age: Vec<usize> = (0..cands.len())
        .filter(|&i| !hinted || cands[i].issued.is_some())
        .collect();
    by_age.sort_by_key(|&i| std::cmp::Reverse(cands[i].issued));
    by_age.truncate(n);
    by_age
}

/// Which of a unit's stored attestations a plan reads first (by index): the
/// ones whose key says they were made on `head` (this checkout's tree),
/// else the newest by the key's issue time (ties: all). A key without a
/// hint is included only when the unit has no hinted key: then the unit
/// reads them all, as before 2.2. When a hinted key exists, the hint is
/// enough to pick the first candidates, and a later round reads the
/// unhinted envelopes if the unit cannot skip.
fn choose_candidates(
    cands: &[StoredEnvelope],
    head: Option<&str>,
    base: Option<&str>,
    memo: Option<&str>,
) -> Vec<usize> {
    let _s = vci_core::span!(
        debug,
        "vci.plan.choose_candidates",
        candidates = cands.len()
    );
    let first16 = |t: &str| -> String { t.chars().take(16).collect() };
    let any_hinted = cands.iter().any(|c| c.issued.is_some());
    let unhinted = |cands: &[StoredEnvelope]| -> Vec<usize> {
        if any_hinted {
            Vec::new()
        } else {
            (0..cands.len()).collect()
        }
    };
    // The attestation a plan on this tree (or the base commit's) found
    // passing (2.7.29): read first, and alone among the hinted ones.
    if let Some(k) = memo
        && let Some(i) = cands.iter().position(|c| c.key == k)
    {
        let mut out = unhinted(cands);
        out.push(i);
        out.sort_unstable();
        out.dedup();
        return out;
    }
    let on_tree = |tree: Option<&str>| -> Vec<usize> {
        let Some(t16) = tree.map(first16) else {
            return Vec::new();
        };
        (0..cands.len())
            .filter(|&i| {
                cands[i].issued.is_some() && cands[i].tree.as_deref() == Some(t16.as_str())
            })
            .collect()
    };
    let mut out = unhinted(cands);
    let same_head = on_tree(head);
    // 2.7.27: a pull request's likeliest attestation is the one made on
    // its base commit's tree (master's), not the newest, which another
    // branch made on its own tree: a vex plan fetched 2,000 of those first,
    // then 6,000 more values in a second round (25 s).
    let same_base = if same_head.is_empty() {
        on_tree(base)
    } else {
        Vec::new()
    };
    if !same_head.is_empty() {
        out.extend(same_head);
    } else if !same_base.is_empty() {
        out.extend(same_base);
    } else if let Some(max) = cands.iter().filter_map(|c| c.issued).max() {
        out.extend((0..cands.len()).filter(|&i| cands[i].issued == Some(max)));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Fill in project names on verdicts; set the top-level `run_all` when every
/// project runs everything.
fn finish(res: &mut PlanResult) {
    for f in res.files.iter_mut() {
        if let Some(p) = res.projects.get(f.project_idx) {
            f.project = p.name.clone();
        }
    }
    if res.run_all.is_none()
        && !res.projects.is_empty()
        && res.projects.iter().all(|p| p.run_all.is_some())
    {
        res.run_all = res.projects[0].run_all.clone();
    }
    if let Some(r) = &res.run_all {
        for p in res.projects.iter_mut() {
            p.run_all.get_or_insert_with(|| r.clone());
        }
    }
}

/// When policy can't be read, still try to list files so the output names
/// them (everything runs).
fn fallback_listing(
    opts: &PlanOptions,
    res: &mut PlanResult,
    repo: Repo,
    root: camino::Utf8PathBuf,
) -> Result<()> {
    let reason = res.run_all.clone().unwrap_or_default();
    let mut config = crate::ctx::working_tree_config(&root).unwrap_or_default();
    config.select_projects(
        &opts.projects,
        &format!("{CONFIG_FILE} in the working tree"),
    )?;
    res.multi = config.is_multi();
    res.config = Some(config.clone());
    if let Ok(ctx) = Ctx::new(repo, root, config) {
        let mut files = Vec::new();
        for (i, p) in ctx.projects.iter().enumerate() {
            let child = p.child_env();
            if let Ok(f) = p
                .adapter
                .list_test_files(&child.to_child_env())
                .map_err(anyhow::Error::from)
                .and_then(|l| p.test_files(i, l))
            {
                files.extend(f);
            }
            res.projects.push(ProjectPlan {
                name: p.name.clone(),
                path: p.rel.clone(),
                adapter: p.adapter.name().to_owned(),
                run_all: Some(reason.clone()),
                no_skip_ref: None,
                on_no_skip_ref: false,
                no_skip_refs_except: vec![],
                attest_on_any_ref: vec![],
                dir: p.dir.clone(),
                child_env: Some(child),
                adapter_options: p.adapter_options.clone(),
            });
        }
        res.files = files.iter().map(|f| verdict_run(f, &reason)).collect();
    }
    finish(res);
    Ok(())
}

/// The current global manifest of a file, with every global input (what an
/// attestation made before 2.7.36 recorded) and without what the project's
/// `rails_inputs`/`ignore_inputs` leave out (the same when nothing is).
struct GlobalsNow {
    all: Result<Arc<InputManifest>, String>,
    ignored: Result<Arc<InputManifest>, String>,
}

impl Verifier<'_> {
    fn verdict(&self, f: &TestFile, cands: &[StoredEnvelope]) -> FileVerdict {
        let _s = vci_core::span!(debug, "vci.plan.verdict", candidates = cands.len());
        let mut out = verdict_run(f, "");
        out.libraries = self.project.policy.libraries_for(&f.project_rel);
        out.rails_inputs = self
            .project
            .rails_inputs
            .map(|m| (m, self.project.ignored_inputs.clone()));
        if f.ambiguous {
            out.reason =
                "listed under more than one runner project (or by more than one vci project)"
                    .into();
            return out;
        }
        if let Some(g) = self.project.policy.never_skip_match(&f.project_rel) {
            out.reason = format!("policy.never_skip matches {g:?}");
            return out;
        }
        if cands.is_empty() {
            out.reason = "no attestation".into();
            return out;
        }
        // Current global inputs are the same for every candidate: all of
        // them for an attestation made before 2.7.36, and without what the
        // project leaves out for one that records `rails_inputs`.
        let t = std::time::Instant::now();
        let global_now = self.globals_of(f);
        Timers::add(&self.timers.globals, t);
        // Newest first (by the issuedAt each says, unread ones last; ties
        // in store order): the first that passes is used, and a newer
        // attestation is the likelier to match this checkout.
        let head16: Option<String> = self
            .head_tree
            .as_deref()
            .map(|t| t.chars().take(16).collect());
        let mut cands: Vec<RankedCandidate<'_>> = cands
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let same_tree = s.tree.is_some() && s.tree == head16;
                ((same_tree, issued_hint(s)), i, s)
            })
            .collect();
        cands.sort_by_key(|(t, _, _)| std::cmp::Reverse(*t));
        // Each checked candidate's place in the store's order.
        let mut stored_at = Vec::with_capacity(cands.len());
        for (_, i, s) in cands {
            let mut info = CandidateInfo {
                target: s.target.clone(),
                meta_key: s.key.clone(),
                ..Default::default()
            };
            let r = match self.outcome_of(f, s) {
                Some(o) => {
                    Timers::count(&self.timers.reused);
                    info = CandidateInfo {
                        target: info.target,
                        meta_key: info.meta_key,
                        ..o.info.clone()
                    };
                    o.result.clone()
                }
                None => {
                    // Whether nothing a later round reads can change this
                    // outcome (see `Outcome`); a check clears it.
                    let mut lasting = s.error.is_none();
                    // Catch panics too: a bug in a check must never become
                    // a skip.
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.check(f, s, &global_now, &mut info, &mut lasting)
                    }))
                    .unwrap_or_else(|_| {
                        lasting = false;
                        Err(Failure::one("internal", 0, "panic while checking", "", ""))
                    });
                    if lasting {
                        self.keep_outcome(f, s, &info, &r);
                    }
                    r
                }
            };
            let passed = r.is_ok();
            stored_at.push(i);
            out.candidates.push(Candidate {
                info: info.clone(),
                failure: r.err(),
            });
            if passed {
                out.skip = true;
                out.reason = format!(
                    "attested by {} ({})",
                    info.principal.clone().unwrap_or_default(),
                    info.fingerprint.clone().unwrap_or_default()
                );
                if !info.accepted_by_policy.is_empty() {
                    out.reason.push_str(&format!(
                        "; policy.libraries = \"any\" accepted {} difference(s)",
                        info.accepted_by_policy.len()
                    ));
                }
                out.by = Some(info);
                return out;
            }
        }
        let best = best_candidate(
            stored_at
                .iter()
                .zip(&out.candidates)
                .enumerate()
                .filter_map(|(k, (i, c))| c.failure.as_ref().map(|f| (*i, k, f))),
        );
        out.reason = no_valid_reason(out.candidates.len(), best.map(|(_, f)| f));
        out.best = best.map(|(k, _)| k);
        out
    }

    /// [`GlobalsNow`] of `f`, made once for the plan's rounds (a round
    /// after the first checks the unit again): each `global_now` call lists
    /// the file's global observations from the checkout again.
    fn globals_of(&self, f: &TestFile) -> Arc<GlobalsNow> {
        let make = || {
            let all = self.global_now(f, false);
            Arc::new(GlobalsNow {
                ignored: if self.project.ignored_inputs.is_empty() {
                    all.clone()
                } else {
                    self.global_now(f, true)
                },
                all,
            })
        };
        if self.recheck {
            return make();
        }
        let kept = self
            .globals_by_unit
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(f.test_id.as_str())
            .cloned();
        if let Some(g) = kept {
            return g;
        }
        let g = make();
        // A failure is not kept: each round makes it again, as before.
        if g.all.is_ok() && g.ignored.is_ok() {
            self.globals_by_unit
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(f.test_id.as_str().to_owned(), g.clone());
        }
        g
    }

    /// The observations of the shape `shape_id` (of `len` entries and `groups`
    /// shared groups): new ones for each candidate with `VCI_PLAN_RECHECK=1`.
    fn shape_observations(
        &self,
        shape_id: &str,
        len: usize,
        groups: usize,
    ) -> Arc<ShapeObservations> {
        if self.recheck {
            return Arc::new(ShapeObservations::new_with_groups(len, groups));
        }
        self.shapes_seen
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(shape_id.to_owned())
            .or_insert_with(|| Arc::new(ShapeObservations::new_with_groups(len, groups)))
            .clone()
    }

    /// The outcome kept for candidate `s` of `f` by an earlier round, when
    /// its value is the one checked then.
    fn outcome_of(&self, f: &TestFile, s: &StoredEnvelope) -> Option<Arc<Outcome>> {
        if s.error.is_some() || self.recheck {
            return None;
        }
        let o = self
            .outcomes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(f.test_id.as_str().to_owned(), s.key.clone()))
            .cloned()?;
        (o.value == object_id(&s.bytes)).then_some(o)
    }

    /// Keep candidate `s`'s outcome for the later rounds (see [`Outcome`]).
    fn keep_outcome(
        &self,
        f: &TestFile,
        s: &StoredEnvelope,
        info: &CandidateInfo,
        result: &Result<(), Failure>,
    ) {
        if self.recheck {
            return;
        }
        let o = Arc::new(Outcome {
            value: object_id(&s.bytes),
            info: info.clone(),
            result: result.clone(),
        });
        self.outcomes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((f.test_id.as_str().to_owned(), s.key.clone()), o);
    }

    /// A keyless envelope: certificate chain and timestamp against the base
    /// trust root, signature, and identity against the base identities.toml.
    fn verify_keyless(
        &self,
        env: &Envelope,
        m: &vci_attest::keyless::SigstoreMaterial,
    ) -> Result<vci_attest::keyless::KeylessVerified, Failure> {
        let _s = vci_core::span!(debug, "vci.plan.verify_keyless");
        const EXPECTED: &str = "a Sigstore signature, certified and timestamped by an authority of base .vci/sigstore-trusted-root.json, by an identity in base .vci/identities.toml";
        let trust = self.keyless.ok_or_else(|| {
            Failure::one(
                "signer",
                3,
                format!("a keyless signature, and {IDENTITIES_FILE} is missing at the base commit"),
                EXPECTED,
                "no CI identity is trusted",
            )
        })?;
        let ids = trust
            .identities
            .as_ref()
            .map_err(|e| Failure::one("signer", 3, e.clone(), EXPECTED, e.clone()))?;
        let root = trust
            .root
            .as_ref()
            .map_err(|e| Failure::one("signer", 3, e.clone(), EXPECTED, e.clone()))?;
        vci_attest::keyless::verify_keyless(env, m, ids, root, self.now).map_err(|e| {
            let (check, rank, what) = match &e {
                VerifyError::Malformed(_) | VerifyError::WrongPayloadType(_) => {
                    ("envelope", 1, "envelope".to_owned())
                }
                VerifyError::UnknownIdentity(m) => ("signer", 3, m.clone()),
                VerifyError::Untrusted(m) => ("signature", 2, m.clone()),
                _ => ("signature", 2, "signature verification".to_owned()),
            };
            Failure::one(check, rank, what, EXPECTED, e.to_string())
        })
    }

    /// The checks of a hdr object's global manifest that depend on nothing
    /// but the hdr and the checkout (STORE-V2 section 1.5 step 6): its
    /// root is the attested `globalInputRoot`, and every entry rehashes
    /// the same at HEAD. Made once per hdr id for this project; a format-1
    /// candidate (no hdr id) runs them itself, as before.
    fn global_check(
        &self,
        hdr_id: Option<&str>,
        gm: &InputManifest,
        global_input_root: &str,
    ) -> Result<(), Failure> {
        let _s = vci_core::span!(debug, "vci.plan.global_check");
        if let Some(id) = hdr_id
            && let Some(r) = self
                .hdr_checks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(id)
        {
            return r.clone();
        }
        let r = (|| {
            if gm.root() != global_input_root {
                return Err(Failure::one(
                    "global-inputs",
                    14,
                    "globalInputRoot",
                    global_input_root.to_owned(),
                    format!("{} (recomputed from the attested manifest)", gm.root()),
                ));
            }
            let gextra = self.ignored.of(self.checkout, gm);
            let gdiff = gm
                .diff_against_cache(self.checkout, lookup(&self.child), &gextra)
                .map_err(|e| {
                    Failure::one("global-inputs", 14, "rehash", "re-hashable", e.to_string())
                })?;
            if !gdiff.is_empty() {
                return Err(Failure {
                    check: "global-inputs",
                    rank: 14,
                    details: gdiff
                        .into_iter()
                        .map(|m| Detail {
                            what: m.what,
                            expected: m.expected,
                            actual: m.actual,
                        })
                        .collect(),
                });
            }
            Ok(())
        })();
        if let Some(id) = hdr_id {
            self.hdr_checks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(id.to_owned(), r.clone());
        }
        r
    }

    /// The per-file inputs of a format-1 candidate: the manifest inline, or
    /// the stored one the attestation references (trusted only through the
    /// signed root), rehashed against the checkout. Returns the manifest
    /// and every mismatch (`entry:` and `env:`), as before store format 3.
    fn inputs_v1(&self, p: &VciPredicate) -> Result<(Arc<InputManifest>, Vec<Mismatch>), Failure> {
        let m: Arc<InputManifest> = match (&p.core.manifest, &p.core.manifest_ref) {
            (Some(m), _) => Arc::new(m.clone()),
            (None, Some(r)) => {
                self.manifests
                    .load(self.store, r, &self.timers)
                    .map_err(|(what, actual)| {
                        Failure::one(
                            "inputs",
                            15,
                            what,
                            format!(
                                "the input manifest, {} project {}",
                                self.store.kind(),
                                vci_store::manifest_key(r)
                            ),
                            actual,
                        )
                    })?
            }
            (None, None) => {
                return Err(Failure::one(
                    "statement",
                    4,
                    "manifest / manifestRef",
                    "neither",
                    "exactly one of manifest and manifestRef",
                ));
            }
        };
        if m.root() != p.core.input_root {
            return Err(Failure::one(
                "inputs",
                15,
                "inputRoot",
                p.core.input_root.clone(),
                format!("{} (recomputed from the attested manifest)", m.root()),
            ));
        }
        // Lookups instead of listings (2.5.0) only where the base policy
        // accepts what they leave out.
        self.autoload_policy(m.entries.iter().map(|e| e.kind))?;
        // The shared base's part of the checks, made once (2.7.30, see
        // `BaseCheck`); the entries after the base's are this unit's own.
        let base_check = self
            .manifests
            .base_root_of(&p.core.input_root)
            .and_then(|b| self.base_check(&b));
        let own_from = base_check
            .as_ref()
            .map(|bc| m.entries.iter().take_while(|e| bc.set.contains(e)).count())
            .unwrap_or(0);
        let t = std::time::Instant::now();
        let collisions = match &base_check {
            Some(bc) if bc.collisions.is_err() => bc.collisions.clone(),
            Some(bc) if !m.prefixes_collide_with(own_from, &bc.prefixes) => Ok(()),
            _ => self.case_collisions(&p.core.input_root, &m),
        };
        Timers::add(&self.timers.collisions, t);
        collisions.map_err(|e| Failure::one("inputs", 15, "case collisions", "none", e))?;
        let t = std::time::Instant::now();
        // (The base's part is borrowed: cloning its thousand paths for each
        // of 4,000 candidates cost more than the check.)
        let extra: std::borrow::Cow<'_, [RepoPath]> = match &base_check {
            Some(bc) => {
                let own = self.ignored.of_from(self.checkout, &m, own_from);
                if own.is_empty() {
                    std::borrow::Cow::Borrowed(&bc.extra)
                } else {
                    let mut e = bc.extra.clone();
                    e.extend(own);
                    e.sort();
                    e.dedup();
                    std::borrow::Cow::Owned(e)
                }
            }
            None => std::borrow::Cow::Owned(self.ignored.of(self.checkout, &m)),
        };
        Timers::add(&self.timers.ignored, t);
        Timers::count(&self.timers.rehashed);
        let t = std::time::Instant::now();
        let mut diff = m
            .diff_against_cache_from(self.checkout, lookup(&self.child), &extra, own_from)
            .map_err(|e| Failure::one("inputs", 15, "rehash", "re-hashable", e.to_string()))?;
        if let Some(bc) = &base_check {
            // The base's differences, except at paths this unit's own
            // entries took over.
            let own: HashSet<&str> = m.entries[own_from..]
                .iter()
                .map(|e| e.path.as_str())
                .collect();
            diff.extend(
                bc.mismatches
                    .iter()
                    .filter(|mm| {
                        mm.what
                            .strip_prefix("entry:")
                            .is_none_or(|p| !own.contains(p))
                    })
                    .cloned(),
            );
        }
        Timers::add(&self.timers.rehash, t);
        Ok((m, diff))
    }

    /// The per-file inputs of a format-3 candidate (STORE-V2 section 1.5
    /// step 8): the record's descriptor resolved against its tables object
    /// and the shape it names (a shape missing, mismatched or malformed, an
    /// index past either, fails `inputs`), its paths checked as a manifest's
    /// are (autoload lookups the policy forbids, case collisions, the
    /// children git ignores), every path observed at HEAD through the
    /// checkout cache, and the manifest of the observation with the
    /// attested externals and env, whose root must be the signed subject
    /// digest: the files are then exactly the attested ones. Returns that
    /// manifest and every mismatch: the `entry:` ones when the root
    /// differs (without the run's state object, which no verdict reads:
    /// the pass after the verdicts names them from it,
    /// [`Verifier::entries_with_state`]) and the `env:` ones of the
    /// attested env against the child environment.
    fn inputs_v2(
        &self,
        frame: &Frame,
        tables_id: &str,
        tables: &Tables,
        input_root: &str,
        check_foreign_shadows: bool,
        lasting: &mut bool,
    ) -> Result<InputsCheckResult, Failure> {
        let inputs = |what: String, expected: String, actual: String| {
            Failure::one("inputs", 15, what, expected, actual)
        };
        let shape_id = Descriptor::shape_id(&frame.descriptor).map_err(|e| {
            inputs(
                "descriptor".into(),
                "a descriptor naming the run's shape object".into(),
                e.to_string(),
            )
        })?;
        let shape_id = hex32(&shape_id);
        let shape = self
            .objects
            .shape(self.store, &self.timers, &shape_id)
            .map_err(|u| {
                // An object not at hand may be loaded by a later round.
                *lasting = false;
                inputs(
                    u.what,
                    format!("the shape object {shape_id} the descriptor names"),
                    u.actual,
                )
            })?;
        let descriptor = Descriptor::decode(&frame.descriptor, tables).map_err(|e| {
            inputs(
                "descriptor".into(),
                "a descriptor over the record's tables object".into(),
                e.to_string(),
            )
        })?;
        let resolved = descriptor.resolve_indices(&shape, tables).map_err(|e| {
            inputs(
                "descriptor".into(),
                format!("a descriptor over the shape object {shape_id} and the tables object"),
                e.to_string(),
            )
        })?;
        // The set, as the shape's entries (2.10.1: by index, not copies).
        let set = || resolved.set.iter().map(|&i| &shape.entries[i]);
        // Lookups instead of listings (2.5.0) only where the base policy
        // accepts what they leave out.
        self.autoload_policy(set().map(|e| e.kind))?;
        // The whole set as a manifest of paths, for a check that needs all
        // of them (made only then: it is ~2,850 clones on vex).
        let all_paths = || InputManifest {
            entries: set().map(path_entry).collect(),
            externals: vec![],
            env: vec![],
        };
        // Case collisions: the group's part once per (shape, group), the
        // own entries folded against it (see `GroupCase`); without a
        // group, or on a collision, the whole set.
        let t = std::time::Instant::now();
        let group_case = descriptor
            .group
            .and_then(|g| self.group_case(&shape_id, g, &shape));
        let collisions = match &group_case {
            Some(gc) if gc.collisions.is_err() => gc.collisions.clone(),
            Some(gc) => {
                let own = InputManifest {
                    entries: descriptor
                        .own
                        .iter()
                        .filter_map(|&i| shape.entries.get(i))
                        .map(path_entry)
                        .collect(),
                    externals: vec![],
                    env: vec![],
                };
                if own.entries.len() == descriptor.own.len()
                    && !own.prefixes_collide_with(0, &gc.prefixes)
                {
                    Ok(())
                } else {
                    self.case_collisions(input_root, &all_paths())
                }
            }
            None => self.case_collisions(input_root, &all_paths()),
        };
        Timers::add(&self.timers.collisions, t);
        collisions.map_err(|e| Failure::one("inputs", 15, "case collisions", "none", e))?;
        // The children git ignores under the listed directories (what the
        // listing hashes leave out): asked about the listings alone.
        let t = std::time::Instant::now();
        let listings = InputManifest {
            entries: set()
                .filter(|e| e.kind == EntryKind::DirListing)
                .map(path_entry)
                .collect(),
            externals: vec![],
            env: vec![],
        };
        let extra = self.ignored.of(self.checkout, &listings);
        Timers::add(&self.timers.ignored, t);
        Timers::count(&self.timers.rehashed);
        let t = std::time::Instant::now();
        // The files are not the attested ones: the candidate fails `inputs`
        // on its `entry:` mismatches (never empty) whatever its env, as
        // `check` would make the failure of them.
        let changed = |kinds: &[Mismatch], root: &str| Failure {
            check: "inputs",
            rank: 15,
            details: or_root_changed(kinds.to_vec(), input_root, root)
                .into_iter()
                .map(detail_of)
                .collect(),
        };
        // The same descriptor over the same tables observed before (2.10.1;
        // see `SeenInputs`).
        let key = (tables_id.to_owned(), frame.descriptor.clone());
        let seen_before = if self.recheck {
            None
        } else {
            self.inputs_seen
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&key)
                .cloned()
        };
        if let Some(seen) = &seen_before
            && seen.root != input_root
            && let Some(kinds) = seen.kinds.get()
        {
            Timers::add(&self.timers.rehash, t);
            return Err(changed(kinds, &seen.root));
        }
        // Observed at HEAD as `InputManifest::observe` observes the set,
        // through the shape's observations: what does not depend on the
        // rest of the set is observed once for every unit of the run
        // (2.10.1; see `ShapeObservations`).
        let seen = self.shape_observations(&shape_id, shape.entries.len(), shape.groups.len());
        if let Some(g) = descriptor.group
            && let Some(group) = shape.groups.get(g as usize)
        {
            seen.observe_group(&shape.entries, g as usize, group, self.checkout);
        }
        let observed = seen
            .observe(&shape.entries, &resolved.set, self.checkout, &extra)
            .map_err(|e| {
                // The checkout cache keeps no failed observation: the next
                // round observes the path again.
                *lasting = false;
                Failure::one("inputs", 15, "rehash", "re-hashable", e.to_string())
            })?;
        let mut sorted: Vec<&InputEntry> = observed.iter().map(|e| &**e).collect();
        sorted.sort();
        let seen = match seen_before {
            Some(seen) => seen,
            None => {
                let root =
                    InputManifest::root_of(sorted.clone(), &resolved.externals, &resolved.env);
                let seen = Arc::new(SeenInputs {
                    root,
                    kinds: std::sync::OnceLock::new(),
                });
                if !self.recheck {
                    self.inputs_seen
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(key, seen.clone());
                }
                seen
            }
        };
        if seen.root != input_root {
            let kinds = seen.kinds.get_or_init(|| kind_mismatches(set(), &sorted));
            Timers::add(&self.timers.rehash, t);
            return Err(changed(kinds, &seen.root));
        }
        let shadows = if check_foreign_shadows {
            foreign_extension_shadows_entries(&self.ctx.root, sorted.iter().copied())
        } else {
            Vec::new()
        };
        drop(sorted);
        drop(observed);
        Timers::add(&self.timers.rehash, t);
        let mut diff = Vec::new();
        // The attested env against the child environment, as the format-1
        // rehash compares it.
        let env = lookup(&self.child);
        for e in &resolved.env {
            let act = env_value_hash(env(&e.key).as_deref());
            if act != e.hash {
                let show = |h: &str| {
                    if h == vci_core::ABSENT_HASH {
                        "unset".to_owned()
                    } else {
                        format!("blake3={h}")
                    }
                };
                diff.push(Mismatch {
                    what: format!("env:{}", e.key),
                    expected: show(&e.hash),
                    actual: show(&act),
                });
            }
        }
        Ok((resolved.externals, resolved.env, diff, shadows))
    }

    /// Observe a [`LayerShape`] against `self.checkout` once per `layer_id`
    /// across the whole `vci plan` (unless `self.recheck` is true), caching
    /// its observed `layer_root`, case-prefix trie, collision check, and
    /// pytest foreign-extension shadows.
    fn layer_observation(
        &self,
        layer_id: &str,
        layer: &LayerShape,
        check_foreign_shadows: bool,
        lasting: &mut bool,
    ) -> Result<Arc<LayerObs>, Failure> {
        let compute = || -> Result<Arc<LayerObs>, String> {
            self.layer_obs_computes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let observed = InputManifest::observe_layer(&layer.entries, self.checkout)
                .map_err(|e| e.to_string())?;
            let root = InputManifest::layer_root_of(observed.iter().collect());
            let refs: Vec<&ShapeEntry> = layer.entries.iter().collect();
            let (prefixes, collisions) = InputManifest::case_prefix_index_and_collisions_of(&refs);
            let collisions = collisions.map_err(|e| e.to_string());
            let shadows = if check_foreign_shadows {
                foreign_extension_shadows_entries(&self.ctx.root, observed.iter())
            } else {
                Vec::new()
            };
            Ok(Arc::new(LayerObs {
                root,
                prefixes,
                collisions,
                shadows,
            }))
        };
        let res = if self.recheck {
            compute()
        } else {
            let slot = {
                let mut map = self.layer_obs.lock().unwrap_or_else(|p| p.into_inner());
                map.entry(layer_id.to_owned())
                    .or_insert_with(|| Arc::new(std::sync::OnceLock::new()))
                    .clone()
            };
            slot.get_or_init(compute).clone()
        };
        res.map_err(|e| {
            *lasting = false;
            Failure::one("inputs", 15, "rehash", "re-hashable", e)
        })
    }

    /// Check layer × layer path disjointness and combined case collisions once
    /// per unique sorted tuple of `>= 2` [`LayerShape`] ids.
    fn layer_tuple_check(
        &self,
        key: Vec<String>,
        layers: &[Arc<LayerShape>],
    ) -> Arc<LayerTupleCheck> {
        let compute = || {
            let refs: Vec<&LayerShape> = layers.iter().map(|l| l.as_ref()).collect();
            let disjoint = check_layers_disjoint(&refs).map_err(|e| e.to_string());
            let total: usize = layers.iter().map(|l| l.entries.len()).sum();
            let mut all: Vec<&ShapeEntry> = Vec::with_capacity(total);
            for l in layers {
                all.extend(l.entries.iter());
            }
            let (prefixes, collisions) = InputManifest::case_prefix_index_and_collisions_of(&all);
            Arc::new(LayerTupleCheck {
                disjoint,
                prefixes,
                collisions: collisions.map_err(|e| e.to_string()),
            })
        };
        if self.recheck {
            return compute();
        }
        let slot = {
            let mut map = self.layer_tuples.lock().unwrap_or_else(|p| p.into_inner());
            map.entry(key)
                .or_insert_with(|| Arc::new(std::sync::OnceLock::new()))
                .clone()
        };
        slot.get_or_init(compute).clone()
    }

    /// Predicate v3 composable orthogonal input layer verification:
    ///
    /// 1. Load & verify every referenced [`LayerShape`] (content hash + version-2
    ///    set-independent decoder).
    /// 2. Observe each layer ONCE per `vci plan` (`self.layer_obs`) and compare
    ///    `obs.root == layer_ref.root` in **O(1)** — immediately failing `inputs`
    ///    if any shared layer changed.
    /// 3. Load `own_shape` and decode/resolve `Descriptor` against `(tables,
    ///    ext_layer)`, checking `autoload_policy` on `own`.
    /// 4. Enforce strict path disjointness (layer × layer memoized per tuple;
    ///    own × layer via O(log |L|) binary search) and case-collision freedom.
    /// 5. Observe ONLY `own` entries (honoring `DirListing`, `Excluded`,
    ///    `AutoloadMiss`, `AutoloadDir`, and `extra_excluded`), compute
    ///    `own_root`, fold `(layers, own_root, externals, env)` into
    ///    `InputManifest::layered_root`, and require exact equality with the
    ///    signed `input_root`.
    #[allow(clippy::too_many_arguments)]
    fn inputs_v3(
        &self,
        frame: &Frame,
        p3: &VciPredicateV3,
        tables: &Tables,
        ext_layer: Option<&Arc<ExternalsLayer>>,
        input_root: &str,
        check_foreign_shadows: bool,
        lasting: &mut bool,
    ) -> Result<InputsCheckResult, Failure> {
        let inputs = |what: String, expected: String, actual: String| {
            Failure::one("inputs", 15, what, expected, actual)
        };
        Timers::count(&self.timers.rehashed);
        let t_rehash = std::time::Instant::now();

        // 1. Load every LayerShape referenced by the signed predicate.
        let mut layer_shapes: Vec<Arc<LayerShape>> = Vec::with_capacity(p3.layers.len());
        for lr in &p3.layers {
            let ls = self
                .objects
                .layer_shape(self.store, &self.timers, &lr.shape)
                .map_err(|u| {
                    *lasting = false;
                    inputs(
                        u.what,
                        format!("the layer shape object {} the statement names", lr.shape),
                        u.actual,
                    )
                })?;
            layer_shapes.push(ls);
        }

        // 2. O(1) memoized layer observation & fast-fail root check.
        let mut layer_obs_list: Vec<Arc<LayerObs>> = Vec::with_capacity(p3.layers.len());
        for (lr, ls) in p3.layers.iter().zip(&layer_shapes) {
            let obs = self.layer_observation(&lr.shape, ls, check_foreign_shadows, lasting)?;
            if obs.root != lr.root {
                Timers::add(&self.timers.rehash, t_rehash);
                return Err(Failure::one(
                    "inputs",
                    15,
                    format!("layer {}", lr.shape),
                    lr.root.clone(),
                    obs.root.clone(),
                ));
            }
            if let Err(e) = &obs.collisions {
                Timers::add(&self.timers.rehash, t_rehash);
                return Err(Failure::one(
                    "inputs",
                    15,
                    "case collisions",
                    "none",
                    e.clone(),
                ));
            }
            layer_obs_list.push(obs);
        }

        // 3. Load `own_shape` and decode/resolve descriptor against (tables, ext_layer).
        let shape_id = Descriptor::shape_id(&frame.descriptor).map_err(|e| {
            inputs(
                "descriptor".into(),
                "a descriptor naming the run's shape object".into(),
                e.to_string(),
            )
        })?;
        let shape_id = hex32(&shape_id);
        let own_shape = self
            .objects
            .shape(self.store, &self.timers, &shape_id)
            .map_err(|u| {
                *lasting = false;
                inputs(
                    u.what,
                    format!("the shape object {shape_id} the descriptor names"),
                    u.actual,
                )
            })?;
        let ext_slice = ext_layer.map_or(tables.externals.as_slice(), |e| e.externals.as_slice());
        let descriptor =
            Descriptor::decode_with_externals(&frame.descriptor, &tables.env_names, ext_slice)
                .map_err(|e| {
                    inputs(
                        "descriptor".into(),
                        "a descriptor over the record's tables and externals objects".into(),
                        e.to_string(),
                    )
                })?;
        let resolved = descriptor
            .resolve_indices_with_externals(&own_shape, &tables.env_names, ext_slice)
            .map_err(|e| {
                inputs(
                    "descriptor".into(),
                    format!("a descriptor over the shape object {shape_id} and tables"),
                    e.to_string(),
                )
            })?;
        let own_refs: Vec<&ShapeEntry> = resolved
            .set
            .iter()
            .map(|&i| &own_shape.entries[i])
            .collect();
        self.autoload_policy(own_refs.iter().map(|e| e.kind))?;

        // 4. Disjointness (layer × layer memoized per tuple; own × layer via binary search)
        //    and case-collision check (O(|own|) against memoized layer prefix trie).
        let t_coll = std::time::Instant::now();
        for o in &own_refs {
            for ls in &layer_shapes {
                if ls.contains_path(&o.path) {
                    Timers::add(&self.timers.collisions, t_coll);
                    return Err(inputs(
                        "layer overlap".into(),
                        "disjoint paths across layers and own entries".into(),
                        format!(
                            "entry path {:?} appears in both a layer and own",
                            o.path.as_str()
                        ),
                    ));
                }
            }
        }
        let full_collision_check = || -> Result<(), String> {
            let total: usize =
                layer_shapes.iter().map(|l| l.entries.len()).sum::<usize>() + own_refs.len();
            let mut all: Vec<&ShapeEntry> = Vec::with_capacity(total);
            for ls in &layer_shapes {
                all.extend(ls.entries.iter());
            }
            all.extend(own_refs.iter().copied());
            InputManifest::check_case_collisions_of(&all).map_err(|e| e.to_string())
        };
        let collisions: Result<(), String> = match layer_shapes.len() {
            0 => InputManifest::case_prefix_index_and_collisions_of(&own_refs)
                .1
                .map_err(|e| e.to_string()),
            1 => {
                if !InputManifest::prefixes_collide_with_of(&own_refs, &layer_obs_list[0].prefixes)
                {
                    Ok(())
                } else {
                    full_collision_check()
                }
            }
            _ => {
                let tuple_key: Vec<String> = p3.layers.iter().map(|lr| lr.shape.clone()).collect();
                let tuple = self.layer_tuple_check(tuple_key, &layer_shapes);
                if let Err(e) = &tuple.disjoint {
                    Timers::add(&self.timers.collisions, t_coll);
                    return Err(inputs(
                        "layer overlap".into(),
                        "disjoint paths across layers".into(),
                        e.clone(),
                    ));
                }
                if let Err(e) = &tuple.collisions {
                    Err(e.clone())
                } else if !InputManifest::prefixes_collide_with_of(&own_refs, &tuple.prefixes) {
                    Ok(())
                } else {
                    full_collision_check()
                }
            }
        };
        Timers::add(&self.timers.collisions, t_coll);
        collisions.map_err(|e| Failure::one("inputs", 15, "case collisions", "none", e))?;

        // 5. Observe ONLY `own` entries (full DirListing / Excluded / AutoloadMiss /
        //    AutoloadDir / extra_excluded handling).
        let t_ign = std::time::Instant::now();
        let listings = InputManifest {
            entries: own_refs
                .iter()
                .filter(|e| e.kind == EntryKind::DirListing)
                .map(|e| path_entry(e))
                .collect(),
            externals: vec![],
            env: vec![],
        };
        let extra = self.ignored.of(self.checkout, &listings);
        Timers::add(&self.timers.ignored, t_ign);

        let observed_own =
            InputManifest::observe_own(&own_refs, self.checkout, &extra).map_err(|e| {
                *lasting = false;
                Failure::one("inputs", 15, "rehash", "re-hashable", e.to_string())
            })?;
        let mut sorted_own: Vec<&InputEntry> = observed_own.iter().collect();
        sorted_own.sort();
        let own_root = InputManifest::layer_root_of(sorted_own.clone());

        // 6. Verify composite signed `input_root` (`vci/input-root/v2`).
        let layer_pairs: Vec<(&str, &str)> = p3
            .layers
            .iter()
            .zip(&layer_obs_list)
            .map(|(lr, obs)| (lr.shape.as_str(), obs.root.as_str()))
            .collect();
        let computed_root = InputManifest::layered_root(
            &layer_pairs,
            &own_root,
            &resolved.externals,
            &resolved.env,
        );
        if computed_root != input_root {
            let kinds = kind_mismatches(own_refs.iter().copied(), &sorted_own);
            Timers::add(&self.timers.rehash, t_rehash);
            return Err(Failure {
                check: "inputs",
                rank: 15,
                details: or_root_changed(kinds, input_root, &computed_root)
                    .into_iter()
                    .map(detail_of)
                    .collect(),
            });
        }

        // 7. Combine foreign extension shadows from layers (memoized) and own.
        let mut shadows = Vec::new();
        if check_foreign_shadows {
            for obs in &layer_obs_list {
                shadows.extend(obs.shadows.iter().cloned());
            }
            shadows.extend(foreign_extension_shadows_entries(
                &self.ctx.root,
                sorted_own.iter().copied(),
            ));
        }
        Timers::add(&self.timers.rehash, t_rehash);

        // 8. Check attested env against child environment.
        let mut diff = Vec::new();
        let env = lookup(&self.child);
        for e in &resolved.env {
            let act = env_value_hash(env(&e.key).as_deref());
            if act != e.hash {
                let show = |h: &str| {
                    if h == vci_core::ABSENT_HASH {
                        "unset".to_owned()
                    } else {
                        format!("blake3={h}")
                    }
                };
                diff.push(Mismatch {
                    what: format!("env:{}", e.key),
                    expected: show(&e.hash),
                    actual: show(&act),
                });
            }
        }
        Ok((resolved.externals, resolved.env, diff, shadows))
    }

    /// The `entry:` details of format-3 candidates' `inputs` failures made
    /// again with their run's state object (STORE-V2 section 1.5 step 9):
    /// `records` are records of one run, whose descriptors name the shape
    /// `shape_id` and whose run wrote `state`. Each unit's entries are the
    /// shape's entries its descriptor names (its group's and its own, as
    /// [`Descriptor::resolve`] takes them), observed at HEAD as the verdict
    /// observed them and compared with the values the state lists
    /// ([`state_mismatch`], what [`entry_mismatches`] gives with the state):
    /// the entries whose observation is the same for every unit (files,
    /// symlinks, absences, directory types: everything but listings and
    /// autoload lookups) once for the whole run, through the plan's
    /// checkout cache, and each unit's listings and autoload lookups with
    /// its own exclusions, ignored children and autoload directories, as
    /// its verdict observed them. A Rails unit names ~2,850 entries and
    /// a run's units share most of them, so this costs about one unit's
    /// observation per run rather than one per unit. Text only: the
    /// candidates failed already, nothing here changes a verdict. One per
    /// record, in order: `None` where the record does not decode, the
    /// observation fails, or no entry differs (the text then stays).
    fn entries_with_state(
        &self,
        shape_id: &str,
        state: &State,
        records: &[&StoredEnvelope],
    ) -> Vec<Option<Vec<Detail>>> {
        let _s = vci_core::span!(
            debug,
            "vci.plan.entries_with_state",
            records = records.len()
        );
        let none = || vec![None; records.len()];
        let Ok(shape) = self.objects.shape(self.store, &self.timers, shape_id) else {
            return none();
        };
        // Observed per unit: a listing (its exclusions and the children git
        // ignores are the unit's) and an autoload lookup (its autoload
        // directories are); the two constant kinds go with them.
        let per_unit = |k: EntryKind| {
            matches!(
                k,
                EntryKind::DirListing
                    | EntryKind::AutoloadMiss
                    | EntryKind::AutoloadDir
                    | EntryKind::Excluded
            )
        };
        let units: Vec<Option<(Vec<usize>, Vec<String>)>> = records
            .par_iter()
            .map(|s| self.unit_indices(s, &shape))
            .collect();
        // The other entries of every unit, observed once for the run.
        // (Marked, not sorted: a run of 2,000 units of 4,000 entries each
        // is 8 million indices.)
        let mut named = vec![false; shape.entries.len()];
        let mut unique_layers: BTreeSet<String> = BTreeSet::new();
        for (idx, layer_ids) in units.iter().flatten() {
            for &i in idx {
                named[i] = true;
            }
            for lid in layer_ids {
                unique_layers.insert(lid.clone());
            }
        }
        // Any shared LayerShape referenced by Predicate v3 failing units is
        // observed once and diffed against `state`.
        let layer_changed: HashMap<String, Vec<Detail>> = unique_layers
            .into_iter()
            .filter_map(|lid| {
                let ls = self
                    .objects
                    .layer_shape(self.store, &self.timers, &lid)
                    .ok()?;
                let observed = InputManifest::observe_layer(&ls.entries, self.checkout).ok()?;
                let details: Vec<Detail> = observed
                    .iter()
                    .filter_map(|o| state_mismatch(o, state).map(detail_of))
                    .collect();
                Some((lid, details))
            })
            .collect();
        let shared: Vec<usize> = (0..shape.entries.len())
            .filter(|&i| named[i] && !per_unit(shape.entries[i].kind))
            .collect();
        let set: Vec<ShapeEntry> = shared.iter().map(|&i| shape.entries[i].clone()).collect();
        let Ok(observed) = InputManifest::observe(&set, self.checkout, &[]) else {
            return none();
        };
        let changed: HashMap<usize, Detail> = shared
            .iter()
            .zip(&observed)
            .filter_map(|(&i, o)| state_mismatch(o, state).map(|m| (i, detail_of(m))))
            .collect();
        units
            .par_iter()
            .map(|entry| {
                let (idx, layer_ids) = entry.as_ref()?;
                let mut out: Vec<(usize, Detail)> = idx
                    .iter()
                    .filter_map(|i| changed.get(i).map(|d| (*i, d.clone())))
                    .collect();
                let own: Vec<usize> = idx
                    .iter()
                    .copied()
                    .filter(|&i| per_unit(shape.entries[i].kind))
                    .collect();
                if own.iter().any(|&i| {
                    matches!(
                        shape.entries[i].kind,
                        EntryKind::DirListing | EntryKind::AutoloadMiss
                    )
                }) {
                    let sub: Vec<ShapeEntry> =
                        own.iter().map(|&i| shape.entries[i].clone()).collect();
                    let listings = InputManifest {
                        entries: sub
                            .iter()
                            .filter(|e| e.kind == EntryKind::DirListing)
                            .map(path_entry)
                            .collect(),
                        externals: vec![],
                        env: vec![],
                    };
                    let extra = self.ignored.of(self.checkout, &listings);
                    let seen = InputManifest::observe(&sub, self.checkout, &extra).ok()?;
                    out.extend(
                        own.iter().zip(&seen).filter_map(|(&i, o)| {
                            state_mismatch(o, state).map(|m| (i, detail_of(m)))
                        }),
                    );
                }
                out.sort_by_key(|(i, _)| *i);
                let mut details: Vec<Detail> = out.into_iter().map(|(_, d)| d).collect();
                for lid in layer_ids {
                    if let Some(ld) = layer_changed.get(lid) {
                        details.extend(ld.iter().cloned());
                    }
                }
                if !layer_ids.is_empty() {
                    details.sort_by(|a, b| a.what.cmp(&b.what));
                }
                (!details.is_empty()).then_some(details)
            })
            .collect()
    }

    /// The shape entries a format-3 record's unit names, by index, sorted
    /// (plus any Predicate v3 layer shape ids): `None` when the record or
    /// its descriptor does not decode or an index is out of the shape.
    fn unit_indices(&self, s: &StoredEnvelope, shape: &Shape) -> Option<(Vec<usize>, Vec<String>)> {
        let Ok(Record::FormatThree(frame)) = decode_record(&s.bytes) else {
            return None;
        };
        let st: vci_attest::Statement = serde_json::from_slice(&frame.statement).ok()?;
        let (tables_id, ext_layer_id, layer_ids) = match st.predicate_type.as_str() {
            PREDICATE_TYPE_V2 => {
                let p: VciPredicateV2 = serde_json::from_value(st.predicate).ok()?;
                (p.tables, None, Vec::new())
            }
            PREDICATE_TYPE_V3 => {
                let p: VciPredicateV3 = serde_json::from_value(st.predicate).ok()?;
                let lids = p.layers.into_iter().map(|l| l.shape).collect();
                (p.tables, p.ext_layer, lids)
            }
            _ => return None,
        };
        let tables = self
            .objects
            .tables(self.store, &self.timers, &tables_id)
            .ok()?;
        let ext_layer = match ext_layer_id {
            Some(eid) => Some(
                self.objects
                    .externals_layer(self.store, &self.timers, &eid)
                    .ok()?,
            ),
            None => None,
        };
        let ext_slice = ext_layer
            .as_ref()
            .map_or(tables.externals.as_slice(), |e| e.externals.as_slice());
        let d = Descriptor::decode_with_externals(&frame.descriptor, &tables.env_names, ext_slice)
            .ok()?;
        let mut idx: Vec<usize> = match d.group {
            Some(g) => shape.groups.get(g as usize)?.clone(),
            None => Vec::new(),
        };
        idx.extend(d.own.iter().copied());
        idx.sort_unstable();
        idx.dedup();
        (idx.last().is_none_or(|&i| i < shape.entries.len())).then_some((idx, layer_ids))
    }

    /// Lookups instead of listings (2.5.0) only where the base policy
    /// accepts what they leave out.
    fn autoload_policy(&self, kinds: impl IntoIterator<Item = EntryKind>) -> Result<(), Failure> {
        if !self.project.policy.rails_autoload_lookups
            && kinds
                .into_iter()
                .any(|k| matches!(k, EntryKind::AutoloadMiss | EntryKind::AutoloadDir))
        {
            return Err(Failure::one(
                "inputs",
                15,
                "autoload lookups",
                "directory listings (policy.rails_autoload_lookups = true in the base branch's vci.toml accepts lookups)",
                "the attestation records the constants its tests looked up in autoload directories, not their listings",
            ));
        }
        Ok(())
    }

    /// `lasting`: cleared when the outcome depends on something a later
    /// round can make readable (see [`Outcome`]).
    fn check(
        &self,
        f: &TestFile,
        s: &StoredEnvelope,
        globals_now: &GlobalsNow,
        info: &mut CandidateInfo,
        lasting: &mut bool,
    ) -> Result<(), Failure> {
        let _s = vci_core::span!(debug, "vci.plan.check_candidate");
        // A value the store could not read (e.g. a blob missing from the
        // object database) only fails its own candidate.
        if let Some(e) = &s.error {
            return Err(Failure::one(
                "envelope",
                1,
                format!("value in the {} store", self.store.kind()),
                format!("unreadable: {e}"),
                "a readable DSSE envelope",
            ));
        }
        // The record's format, by its first byte: `{` a DSSE envelope JSON
        // (format 1), `v` a text frame (format 3, decoded under the rules
        // of STORE-V2 section 1.6); the store's columns never choose.
        let record = decode_record(&s.bytes).map_err(|e| {
            Failure::one(
                "envelope",
                1,
                "record",
                format!("unparseable: {e}"),
                "a DSSE envelope (format 1) or a vci3 frame (format 3)",
            )
        })?;
        // Envelope shape, and for a keyless envelope (a `sigstore` member)
        // its material: certificate, timestamp, signature and identity are
        // checked against the base identities.toml and trust root.
        let (env, material, frame) = match &record {
            Record::FormatOne(bytes) => {
                // Its manifest (and base) may be fetched by a later round.
                *lasting = false;
                let env = Envelope::from_json(bytes).map_err(|e| {
                    Failure::one(
                        "envelope",
                        1,
                        "envelope JSON",
                        format!("unparseable: {e}"),
                        "a DSSE envelope",
                    )
                })?;
                let material = vci_attest::keyless::material_from_json(bytes).map_err(|e| {
                    Failure::one(
                        "envelope",
                        1,
                        "envelope JSON",
                        format!("unparseable: {e}"),
                        "a DSSE envelope",
                    )
                })?;
                (env, material, None)
            }
            Record::FormatThree(frame) => (
                Envelope::from_frame(frame),
                frame.sigstore().cloned(),
                Some(frame),
            ),
        };
        Timers::count(&self.timers.candidates);
        let t_sig = std::time::Instant::now();
        // Signature over the statement bytes exactly as stored, and the
        // signer id the verified key or identity has.
        let (verified, signer_id) = match material {
            Some(m) => {
                let k = self.verify_keyless(&env, &m)?;
                let id = k.identity.signer_id();
                (k.verified, Some(id))
            }
            // Signature, namespace, signer trust (base allowed_signers).
            None => {
                let v = verify_envelope(&env, self.allowed, self.now).map_err(|e| {
                    let (check, rank) = match &e {
                        VerifyError::Malformed(_) | VerifyError::WrongPayloadType(_) => {
                            ("envelope", 1)
                        }
                        VerifyError::BadSignature(_) | VerifyError::NoSignatures => {
                            ("signature", 2)
                        }
                        VerifyError::WrongNamespace(_) => ("signature", 2),
                        VerifyError::UnknownSigner(_) | VerifyError::CertAuthorityRejected(_) => {
                            ("signer", 3)
                        }
                        VerifyError::SignerNotValidNow(_) => ("signer", 3),
                        VerifyError::Untrusted(_) => ("signature", 2),
                        VerifyError::UnknownIdentity(_) => ("signer", 3),
                    };
                    Failure::one(
                        check,
                        rank,
                        "signature verification",
                        "a valid signature by a key in base allowed_signers",
                        e.to_string(),
                    )
                })?;
                let id = signer_id_of_fingerprint(&v.fingerprint);
                (v, id)
            }
        };
        Timers::add(&self.timers.signature, t_sig);
        info.principal = Some(verified.principal.clone());
        info.fingerprint = Some(verified.fingerprint.clone());
        // The key's signer segment must be the verified key's signer id
        // (STORE-V2 section 1.5 step 4): a record copied under another
        // signer's slot is not that signer's, and would otherwise stay
        // there until that signer's history deleted it.
        let Some(signer_id) = signer_id else {
            // Unreachable with ssh-key's `SHA256:` fingerprints; a later
            // vci-attest that reports another form fails closed here, with
            // the fingerprint named rather than an empty expected id.
            return Err(Failure::one(
                "signer",
                3,
                "signer id (the store key's signer segment)",
                s.signer.clone(),
                format!(
                    "no signer id can be derived from fingerprint {}",
                    verified.fingerprint
                ),
            ));
        };
        if s.signer != signer_id {
            return Err(Failure::one(
                "signer",
                3,
                "signer id (the store key's signer segment)",
                s.signer.clone(),
                format!("{signer_id} (the signer id of the verified key)"),
            ));
        }
        if let Some(r) = &self.no_skip_ref
            && !self
                .project
                .policy
                .skips_on_no_skip_ref(&verified.principal)
        {
            return Err(no_skip_ref_failure(
                r,
                &verified.principal,
                &self.project.policy.no_skip_refs_except,
            ));
        }

        // Statement / predicate shape: the v1 predicate in a format-1
        // record, the v2 or v3 predicate (its hdr and tables objects by signed
        // id, STORE-V2 section 1.5 step 5) in a format-3 record.
        let st = &verified.statement;
        let predicate_type_ok = if frame.is_some() {
            st.predicate_type == PREDICATE_TYPE_V2 || st.predicate_type == PREDICATE_TYPE_V3
        } else {
            st.predicate_type == PREDICATE_TYPE
        };
        if !predicate_type_ok {
            let expected = if frame.is_some() {
                format!("{PREDICATE_TYPE_V2} or {PREDICATE_TYPE_V3}")
            } else {
                PREDICATE_TYPE.to_owned()
            };
            return Err(Failure::one(
                "statement",
                4,
                "predicateType",
                st.predicate_type.clone(),
                expected,
            ));
        }
        let unparseable = |e: serde_json::Error| {
            Failure::one(
                "statement",
                4,
                "predicate",
                format!("unparseable: {e}"),
                "a vci test predicate",
            )
        };
        /// The predicate as parsed, with the objects a v2/v3 one names.
        enum Owned {
            V1(Box<VciPredicate>),
            V2(Box<VciPredicateV2>, Arc<Hdr>, Arc<Tables>),
            V3(
                Box<VciPredicateV3>,
                Arc<Hdr>,
                Arc<Tables>,
                Option<Arc<ExternalsLayer>>,
            ),
        }
        let input_root: String;
        let owned: Owned = match frame {
            None => {
                let p: VciPredicate =
                    serde_json::from_value(st.predicate.clone()).map_err(unparseable)?;
                // The input manifest: inline (before vci 1.9.0) or by
                // reference to the signed input root, exactly one of them.
                match (&p.core.manifest, &p.core.manifest_ref) {
                    (Some(_), None) => {}
                    (None, Some(r)) if *r == p.core.input_root => {}
                    (None, Some(r)) => {
                        return Err(Failure::one(
                            "statement",
                            4,
                            "manifestRef",
                            r.clone(),
                            format!("{} (inputRoot)", p.core.input_root),
                        ));
                    }
                    (m, r) => {
                        return Err(Failure::one(
                            "statement",
                            4,
                            "manifest / manifestRef",
                            format!(
                                "{} and {}",
                                if m.is_some() {
                                    "manifest"
                                } else {
                                    "no manifest"
                                },
                                if r.is_some() {
                                    "manifestRef"
                                } else {
                                    "no manifestRef"
                                }
                            ),
                            "exactly one of manifest and manifestRef",
                        ));
                    }
                }
                let subject_ok = st.subject.len() == 1
                    && st.subject[0].name == p.core.test_id
                    && st.subject[0].digest.get("blake3") == Some(&p.core.input_root);
                if !subject_ok {
                    return Err(Failure::one(
                        "statement",
                        4,
                        "subject",
                        format!("{:?}", st.subject),
                        format!("{} blake3={}", p.core.test_id, p.core.input_root),
                    ));
                }
                input_root = p.core.input_root.clone();
                Owned::V1(Box::new(p))
            }
            Some(_) if st.predicate_type == PREDICATE_TYPE_V2 => {
                let p: VciPredicateV2 =
                    serde_json::from_value(st.predicate.clone()).map_err(unparseable)?;
                // The subject names the unit and its input root (a v2
                // statement carries the root nowhere else).
                let digest = (st.subject.len() == 1 && st.subject[0].name == p.test_id)
                    .then(|| st.subject[0].digest.get("blake3"))
                    .flatten()
                    .filter(|d| parse_hex32(d).is_some());
                let Some(digest) = digest else {
                    return Err(Failure::one(
                        "statement",
                        4,
                        "subject",
                        format!("{:?}", st.subject),
                        format!("{} blake3=<64 lowercase hex digits>", p.test_id),
                    ));
                };
                input_root = digest.clone();
                let object = |what: &'static str, id: &str, u: ObjectUnavailable| {
                    Failure::one(
                        "statement",
                        4,
                        u.what,
                        format!("the {what} object {id} the statement names"),
                        u.actual,
                    )
                };
                // An object not at hand may be loaded by a later round.
                let hdr = self
                    .objects
                    .hdr(self.store, &self.timers, &p.hdr)
                    .map_err(|u| {
                        *lasting = false;
                        object("hdr", &p.hdr, u)
                    })?;
                let tables = self
                    .objects
                    .tables(self.store, &self.timers, &p.tables)
                    .map_err(|u| {
                        *lasting = false;
                        object("tables", &p.tables, u)
                    })?;
                Owned::V2(Box::new(p), hdr, tables)
            }
            Some(_) => {
                let p: VciPredicateV3 =
                    serde_json::from_value(st.predicate.clone()).map_err(unparseable)?;
                let digest = (st.subject.len() == 1 && st.subject[0].name == p.test_id)
                    .then(|| st.subject[0].digest.get("blake3"))
                    .flatten()
                    .filter(|d| parse_hex32(d).is_some());
                let Some(digest) = digest else {
                    return Err(Failure::one(
                        "statement",
                        4,
                        "subject",
                        format!("{:?}", st.subject),
                        format!("{} blake3=<64 lowercase hex digits>", p.test_id),
                    ));
                };
                input_root = digest.clone();
                let object = |what: &'static str, id: &str, u: ObjectUnavailable| {
                    Failure::one(
                        "statement",
                        4,
                        u.what,
                        format!("the {what} object {id} the statement names"),
                        u.actual,
                    )
                };
                let hdr = self
                    .objects
                    .hdr(self.store, &self.timers, &p.hdr)
                    .map_err(|u| {
                        *lasting = false;
                        object("hdr", &p.hdr, u)
                    })?;
                let tables = self
                    .objects
                    .tables(self.store, &self.timers, &p.tables)
                    .map_err(|u| {
                        *lasting = false;
                        object("tables", &p.tables, u)
                    })?;
                let ext_layer = match &p.ext_layer {
                    Some(eid) => Some(
                        self.objects
                            .externals_layer(self.store, &self.timers, eid)
                            .map_err(|u| {
                                *lasting = false;
                                object("externals layer", eid, u)
                            })?,
                    ),
                    None => None,
                };
                Owned::V3(Box::new(p), hdr, tables, ext_layer)
            }
        };
        let p: ResolvedPredicate<'_> = match &owned {
            Owned::V1(p) => ResolvedPredicate::v1(p),
            Owned::V2(p, hdr, tables) => ResolvedPredicate::v2(p, &input_root, hdr, tables)
                .map_err(|e| {
                    Failure::one(
                        "statement",
                        4,
                        "waived",
                        format!("{:?}", p.waived),
                        format!("sorted distinct ids into the tables object's waiver table: {e}"),
                    )
                })?,
            Owned::V3(p, hdr, tables, _) => ResolvedPredicate::v3(p, &input_root, hdr, tables)
                .map_err(|e| {
                    Failure::one(
                        "statement",
                        4,
                        "predicate",
                        format!("v3 predicate validation failed: {e}"),
                        "valid v3 waived ids, layers and extLayer",
                    )
                })?,
        };
        info.issued_at = Some(p.issued_at().to_owned());
        info.expires_at = Some(p.expires_at().to_owned());
        info.rails_inputs = p.rails_inputs().to_owned();
        let global_now = if p.rails_inputs().is_empty() {
            &globals_now.all
        } else {
            &globals_now.ignored
        };

        // Expiry and TTL policy.
        let issued = parse_rfc3339(p.issued_at()).map_err(|e| {
            Failure::one(
                "expiry",
                5,
                "issuedAt",
                p.issued_at(),
                format!("RFC 3339 required ({e})"),
            )
        })?;
        let expires = parse_rfc3339(p.expires_at()).map_err(|e| {
            Failure::one(
                "expiry",
                5,
                "expiresAt",
                p.expires_at(),
                format!("RFC 3339 required ({e})"),
            )
        })?;
        if issued > self.now + CLOCK_SKEW_SECS {
            return Err(Failure::one(
                "expiry",
                5,
                "issuedAt",
                p.issued_at(),
                format!(
                    "now is {} (issuedAt must not be later)",
                    crate::util::rfc3339(self.now)
                ),
            ));
        }
        if expires <= self.now {
            return Err(Failure::one(
                "expiry",
                5,
                "expiresAt",
                p.expires_at(),
                format!(
                    "now is {} (expiresAt must be later)",
                    crate::util::rfc3339(self.now)
                ),
            ));
        }
        if expires - issued > self.max_ttl || expires < issued {
            return Err(Failure::one(
                "expiry",
                5,
                "ttl",
                format!("{}s", expires - issued),
                format!("<= {}s (policy.max_ttl)", self.max_ttl),
            ));
        }

        // Identity: repo, test, adapter, argv.
        if p.repo_id() != self.repo_id {
            return Err(Failure::one(
                "repo",
                6,
                "repoId",
                p.repo_id(),
                self.repo_id.clone(),
            ));
        }
        if p.test_id() != f.test_id.as_str() {
            return Err(Failure::one(
                "test-id",
                7,
                "testId",
                p.test_id(),
                f.test_id.as_str(),
            ));
        }
        let adapter = self.project.adapter.as_ref();
        if p.adapter() != adapter.name() {
            return Err(Failure::one(
                "adapter",
                8,
                "adapter",
                p.adapter(),
                adapter.name(),
            ));
        }
        let argv = adapter.canonical_argv(&self.project.rel, &f.project_rel);
        if p.argv() != argv
            || p.project_dir() != self.project.rel
            || p.runner_project() != f.runner_project
            || p.project_name() != self.project.name
        {
            return Err(Failure::one(
                "argv",
                9,
                "argv / project",
                format!(
                    "{:?} project {:?} runner project {:?} vci project {:?}",
                    p.argv(),
                    p.project_dir(),
                    p.runner_project(),
                    p.project_name()
                ),
                format!(
                    "{argv:?} project {:?} runner project {:?} vci project {:?}",
                    self.project.rel, f.runner_project, self.project.name
                ),
            ));
        }

        // Toolchain (adapter-specific tools; see Toolchain::diff).
        let tc = p.toolchain();
        let libraries = self.project.policy.libraries_for(&f.project_rel);
        // `vci plan --early`: the declared toolchain instead of the probed
        // one, and the same platform whatever the policy accepts.
        if let Some(d) = &self.declared {
            let env = self.project.file_env(&f.project_rel);
            let compared = |k: &str| {
                crate::envpolicy::list_matches(&env.hash, k)
                    || crate::envpolicy::list_matches(&env.builtin_hash, k)
                    || crate::envpolicy::list_matches(&env.loose_hash, k)
            };
            // A variable config/database.yml's ERB reads decides the
            // adapters only when the tests get it fixed, compared or not
            // at all (strict mode removes the unlisted ones).
            let db_var_decided = |k: &str| match env.classify(k) {
                crate::envpolicy::EnvClass::Set
                | crate::envpolicy::EnvClass::Hash
                | crate::envpolicy::EnvClass::BuiltinHash => true,
                crate::envpolicy::EnvClass::Stripped => env.mode == crate::config::EnvMode::Strict,
                crate::envpolicy::EnvClass::Ignore | crate::envpolicy::EnvClass::BuiltinIgnore => {
                    false
                }
            };
            let tdiff = crate::early::toolchain_diff(
                self.project.policy.allow_superuser_mismatch,
                libraries,
                tc,
                d,
                &compared,
                &db_var_decided,
            );
            if !tdiff.is_empty() {
                return Err(Failure {
                    check: "toolchain",
                    rank: 10,
                    details: tdiff
                        .into_iter()
                        .map(|(w, e, a)| Detail {
                            what: w.into(),
                            expected: e,
                            actual: a,
                        })
                        .collect(),
                });
            }
        }
        let now_tc = crate::run::toolchain_for(adapter.name(), &self.versions);
        let mut tdiff = if self.declared.is_some() {
            Vec::new()
        } else {
            toolchain_diff(&self.project.policy, libraries, tc, &now_tc)
        };
        if self.declared.is_none() {
            info.accepted_by_policy
                .extend(libraries_accepted(libraries, tc, &now_tc));
        }
        let platform = self.project.policy.platform_for(&f.project_rel);
        tdiff.extend(platform_diff(
            platform,
            &tc.os,
            &tc.arch,
            p.platform_specific(),
            std::env::consts::OS,
            std::env::consts::ARCH,
        ));
        if p.adapter() == "go" {
            tdiff.extend(go_arch_diff(
                platform,
                &tc.arch,
                p.arch_specific(),
                std::env::consts::ARCH,
            ));
        }
        // Cargo: target-dependent cfg predicates of the unit's code must
        // evaluate here as they did on the attesting host.
        if !p.cfg_predicates().is_empty() && tc.rust_cfg != now_tc.rust_cfg {
            for pred in p.cfg_predicates() {
                let differs =
                    vci_adapter::cfg_predicate_differs(pred, &tc.rust_cfg, &now_tc.rust_cfg)
                        .unwrap_or(true);
                if differs {
                    tdiff.push((
                        "cfg (code for another platform)",
                        format!("cfg({pred}) as on {}", tc.rust_host),
                        format!("evaluates differently on {}", now_tc.rust_host),
                    ));
                }
            }
        }
        if !tdiff.is_empty() {
            return Err(Failure {
                check: "toolchain",
                rank: 10,
                details: tdiff
                    .into_iter()
                    .map(|(w, e, a)| Detail {
                        what: w.into(),
                        expected: e,
                        actual: a,
                    })
                    .collect(),
            });
        }

        // Env configuration digest (base config).
        let fenv = self.project.file_env(&f.project_rel);
        let env_config_digest = p.env_config_digest();
        if *env_config_digest != *fenv.digest() {
            return Err(Failure::one(
                "env-config",
                11,
                "envConfigDigest (the [env] lists of the base vci.toml, or vci's built-in lists, differ from the attestation's; attestations made before vci 1.6.0 all differ once)",
                env_config_digest.into_owned(),
                fenv.digest(),
            ));
        }

        // Result. A pass with skipped tests counts only when the attestation
        // recorded the skips as waived (`result:skipped`), which the base
        // policy must still waive (below).
        let r = p.result();
        let waived = p.waived();
        let skips_waived = r.state == "passed"
            && r.failed == 0
            && waived
                .iter()
                .any(|w| w.starts_with(crate::run::RESULT_SKIPPED_TAINT));
        let no_tests_waived = r.state == "no-tests"
            && r.failed == 0
            && waived.contains(&crate::run::RESULT_NO_TESTS_TAINT);
        if !(r.is_pass() || skips_waived || no_tests_waived) || !p.tainted().is_empty() {
            return Err(Failure::one(
                "result",
                12,
                "result",
                format!(
                    "{} failed={} skipped={} tainted={:?}",
                    r.state,
                    r.failed,
                    r.skipped,
                    p.tainted()
                ),
                "passed, untainted (required; skipped tests only with policy.ignore_taints waiving result:skipped)",
            ));
        }
        // Declared inputs (`[[inputs]]`) must be exactly the base config's:
        // a declaration added later names files the attestation never hashed.
        let declared = self.project.extra_inputs(&f.project_rel);
        if p.declared_inputs() != declared.as_slice() {
            return Err(Failure::one(
                "inputs-config",
                12,
                "declared inputs ([[inputs]] extra)",
                format!("{:?}", p.declared_inputs()),
                format!("{declared:?} (base vci.toml)"),
            ));
        }
        // Taints waived by policy when the attestation was made must all
        // still be waived by the base commit's policy.
        let not_waived = not_waived(
            &self.project.policy,
            self.project.adapter.name(),
            &declared,
            &waived,
        );
        if !not_waived.is_empty() {
            return Err(Failure {
                check: "waived",
                rank: 12,
                details: not_waived,
            });
        }
        if p.tree_dirty() && !self.project.policy.allow_dirty {
            return Err(Failure::one(
                "dirty",
                13,
                "treeDirty",
                "true",
                "false required (policy.allow_dirty = false)",
            ));
        }

        // Global inputs: attested manifest is self-consistent, still matches
        // the checkout (once per hdr for a format-3 record), and the current
        // global input set is the same.
        let gm = p.global_manifest();
        let global_input_root = p.global_input_root();
        self.global_check(p.hdr_id(), &gm, &global_input_root)?;
        match global_now {
            Ok(now) if now.root() == *global_input_root => {}
            Ok(now) => {
                let attested: BTreeSet<&str> = gm.entries.iter().map(|e| e.path.as_str()).collect();
                let current: BTreeSet<&str> = now.entries.iter().map(|e| e.path.as_str()).collect();
                let added: Vec<&&str> = current.difference(&attested).collect();
                let removed: Vec<&&str> = attested.difference(&current).collect();
                return Err(Failure::one(
                    "global-inputs",
                    14,
                    format!("global input set (new: {added:?}, gone: {removed:?})"),
                    global_input_root.into_owned(),
                    now.root(),
                ));
            }
            Err(e) => {
                // Listing them again (the next round does) may succeed.
                *lasting = false;
                return Err(Failure::one(
                    "global-inputs",
                    14,
                    "computing current global inputs",
                    global_input_root.into_owned(),
                    format!("error: {e}"),
                ));
            }
        }

        // Per-file inputs: the manifest inline or by reference (format 1),
        // or the descriptor resolved and observed at HEAD (format 3); then
        // the mismatches of its files and its env.
        let is_pytest = adapter.name() == "pytest";
        enum CheckedInputs {
            V1(Arc<InputManifest>),
            V2 {
                externals: Vec<vci_core::External>,
                env: Vec<vci_core::EnvEntry>,
                shadows: Vec<Detail>,
            },
        }
        let (checked, diff) = match (&owned, frame) {
            (Owned::V1(p1), _) => {
                let (m, diff) = self.inputs_v1(p1)?;
                (CheckedInputs::V1(m), diff)
            }
            (Owned::V2(p2, _, tables), Some(frame)) => {
                let (externals, env, diff, shadows) =
                    self.inputs_v2(frame, &p2.tables, tables, &input_root, is_pytest, lasting)?;
                (
                    CheckedInputs::V2 {
                        externals,
                        env,
                        shadows,
                    },
                    diff,
                )
            }
            (Owned::V3(p3, _, tables, ext_layer), Some(frame)) => {
                let (externals, env, diff, shadows) = self.inputs_v3(
                    frame,
                    p3,
                    tables,
                    ext_layer.as_ref(),
                    &input_root,
                    is_pytest,
                    lasting,
                )?;
                (
                    CheckedInputs::V2 {
                        externals,
                        env,
                        shadows,
                    },
                    diff,
                )
            }
            (Owned::V2(..) | Owned::V3(..), None) => {
                unreachable!("a v2/v3 predicate comes from a frame")
            }
        };
        let (env_diff, file_diff): (Vec<_>, Vec<_>) =
            diff.into_iter().partition(|m| m.what.starts_with("env:"));
        // An attestation made before 2.0.2 recorded reads of built-in ignore
        // variables (PATH, HOME, VCI_*); those are not inputs under the base
        // policy now, so a difference in one is no difference.
        let required = fenv.required_keys(&self.child);
        let env_diff: Vec<_> = env_diff
            .into_iter()
            .filter(|m| {
                m.what
                    .strip_prefix("env:")
                    .is_none_or(|k| fenv.hashed_when_read(k) || required.contains(k))
            })
            .collect();
        if !file_diff.is_empty() {
            return Err(Failure {
                check: "inputs",
                rank: 15,
                details: file_diff
                    .into_iter()
                    .map(|m| Detail {
                        what: m.what,
                        expected: m.expected,
                        actual: m.actual,
                    })
                    .collect(),
            });
        }
        if is_pytest {
            let shadows = match &checked {
                CheckedInputs::V1(m) => foreign_extension_shadows(&self.ctx.root, m),
                CheckedInputs::V2 { shadows, .. } => shadows.clone(),
            };
            if !shadows.is_empty() {
                return Err(Failure {
                    check: "inputs",
                    rank: 15,
                    details: shadows,
                });
            }
        }
        let (m_externals, m_env): (&[vci_core::External], &[vci_core::EnvEntry]) = match &checked {
            CheckedInputs::V1(m) => (&m.externals, &m.env),
            CheckedInputs::V2 { externals, env, .. } => (externals, env),
        };

        // Externals: every attested package version must be what resolves now.
        let t_ext = std::time::Instant::now();
        let mut ext_diff = vec![];
        for e in m_externals {
            if e.name == crate::ctx::CONFIG_EXTERNAL {
                if e.version != self.project.config_hash {
                    ext_diff.push(Detail {
                        what: format!("external:{}", e.name),
                        expected: e.version.clone(),
                        actual: format!(
                            "{} (this project's settings in vci.toml changed: path, adapter, env or [[inputs]])",
                            self.project.config_hash
                        ),
                    });
                }
                continue;
            }
            let found = match (
                &self.python_externals,
                &self.go_modules,
                &self.cargo_lock,
                &self.rails_gems,
            ) {
                (Some((installed, locked)), _, _, _) => {
                    crate::externals::python_installed(installed, locked, &e.name, &e.version)
                }
                (None, Some(list), _, _) => {
                    crate::externals::go_installed(list, &e.name, &e.version)
                }
                (None, None, Some(lock), _) => {
                    crate::externals::cargo_locked(lock, &e.name, &e.version)
                }
                (None, None, None, Some(_))
                    if e.name.starts_with(crate::externals::NATIVE_PREFIX)
                        && self.declared.is_some() =>
                {
                    crate::early::native(&e.name, libraries).map(|note| {
                        if let Some(n) = note {
                            info.accepted_by_policy
                                .push(format!("external:{}: {n}", e.name));
                        }
                    })
                }
                (None, None, None, Some(_))
                    if e.name.starts_with(crate::externals::NATIVE_PREFIX) =>
                {
                    crate::externals::rails_native(self.natives(), &e.name, &e.version, libraries)
                        .map(|note| {
                            if let Some(n) = note {
                                info.accepted_by_policy
                                    .push(format!("external:{}: {n}", e.name));
                            }
                        })
                }
                (None, None, None, Some(bundle)) => {
                    crate::externals::rails_bundled(bundle, &e.name, &e.version)
                }
                (None, None, None, None) => {
                    crate::externals::installed(&self.project.dir, &e.name, &e.version)
                }
            };
            match found {
                Ok(()) => {}
                Err(actual) => ext_diff.push(Detail {
                    what: format!("external:{}", e.name),
                    expected: e.version.clone(),
                    actual,
                }),
            }
        }
        if !ext_diff.is_empty() {
            return Err(Failure {
                check: "externals",
                rank: 16,
                details: ext_diff,
            });
        }

        Timers::add(&self.timers.externals, t_ext);
        let t_env = std::time::Instant::now();
        // Env: values, and declared variables present now but not attested.
        // Name the variable and its class under the base policy.
        let classed = |what: &str| match what.strip_prefix("env:") {
            Some(k) => format!("{what} ({})", fenv.classify(k).label()),
            None => what.to_owned(),
        };
        if !env_diff.is_empty() {
            return Err(Failure {
                check: "env",
                rank: 17,
                details: env_diff
                    .into_iter()
                    .map(|m| Detail {
                        what: classed(&m.what),
                        expected: m.expected,
                        actual: m.actual,
                    })
                    .collect(),
            });
        }
        let attested_keys: BTreeSet<&str> = m_env.iter().map(|e| e.key.as_str()).collect();
        let missing: Vec<String> = fenv
            .required_keys(&self.child)
            .into_iter()
            .filter(|k| !attested_keys.contains(k.as_str()))
            .collect();
        if !missing.is_empty() {
            return Err(Failure {
                check: "env",
                rank: 17,
                details: missing
                    .into_iter()
                    .map(|k| Detail {
                        what: classed(&format!("env:{k}")),
                        expected: "not hashed".into(),
                        actual: "must be hashed (env config)".into(),
                    })
                    .collect(),
            });
        }
        Timers::add(&self.timers.envs, t_env);
        Ok(())
    }
}

/// OS/arch differences the platform policy does not accept, as
/// `(what, expected, actual)`. An attestation with platform-specific files
/// (Go files built only for some GOOS/GOARCH) needs the same OS and
/// architecture whatever the policy: another platform compiles other code.
pub fn platform_diff(
    platform: Platform,
    attested_os: &str,
    attested_arch: &str,
    platform_specific: &[String],
    os: &str,
    arch: &str,
) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    let files = platform_specific.join(" ");
    let specific = !platform_specific.is_empty();
    if attested_os != os {
        if platform >= Platform::SameOs {
            out.push(("os", attested_os.to_owned(), os.to_owned()));
        } else if specific {
            out.push((
                "os (platform-specific files)",
                format!("{attested_os} ({files})"),
                os.to_owned(),
            ));
        }
    }
    if attested_arch != arch {
        if platform >= Platform::Exact {
            out.push(("arch", attested_arch.to_owned(), arch.to_owned()));
        } else if specific {
            out.push((
                "arch (platform-specific files)",
                format!("{attested_arch} ({files})"),
                arch.to_owned(),
            ));
        }
    }
    out
}

/// Architectures (Rust's names) with 64-bit pointers and `int` and
/// little-endian byte order: a Go test's integer arithmetic, `unsafe`
/// layouts and byte order are the same on each of them.
const GO_LE64: &[&str] = &["x86_64", "aarch64", "riscv64", "loongarch64"];

/// Go: architecture differences the policy would accept but that can change
/// a test's result: another word size or byte order, or floating-point code
/// in the test's closure (`arch_specific`), which the compiler may evaluate
/// differently per architecture (arm64 fuses `x*y + z`, amd64 does not).
pub fn go_arch_diff(
    platform: Platform,
    attested_arch: &str,
    arch_specific: &[String],
    arch: &str,
) -> Vec<(&'static str, String, String)> {
    if attested_arch == arch || platform >= Platform::Exact {
        // Same architecture, or `platform_diff` already requires it.
        return vec![];
    }
    if !(GO_LE64.contains(&attested_arch) && GO_LE64.contains(&arch)) {
        return vec![(
            "arch (Go: word size or byte order may differ)",
            attested_arch.to_owned(),
            arch.to_owned(),
        )];
    }
    if !arch_specific.is_empty() {
        return vec![(
            "arch (floating-point code)",
            format!("{attested_arch} ({})", arch_specific.join("; ")),
            arch.to_owned(),
        )];
    }
    vec![]
}

/// File name suffixes of native extension modules on any platform.
const NATIVE_EXT: &[&str] = &[".so", ".pyd", ".dylib", ".sl"];

/// Native extension modules that another platform's interpreter would import
/// instead of an attested module (or that would satisfy an import that was
/// probed as missing).
///
/// The collector probes only the running interpreter's extension suffixes
/// (`x.cpython-314-darwin.so`, `x.abi3.so`, `x.so`), but CPython on Linux
/// tries `x.cpython-314-x86_64-linux-gnu.so` first, Windows `x.cp314-win_amd64.pyd`,
/// and so on. For every probed extension candidate, any file in that
/// directory named `<stem>.<anything>.so|.pyd` (or `<stem>.so|.pyd`) fails
/// the check.
pub fn foreign_extension_shadows(root: &camino::Utf8Path, m: &InputManifest) -> Vec<Detail> {
    foreign_extension_shadows_entries(root, m.entries.iter())
}

fn foreign_extension_shadows_entries<'a>(
    root: &camino::Utf8Path,
    entries: impl Iterator<Item = &'a InputEntry>,
) -> Vec<Detail> {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for e in entries {
        if e.kind != vci_core::EntryKind::Absent {
            continue;
        }
        let p = e.path.as_str();
        let (dir, name) = match p.rsplit_once('/') {
            Some((d, n)) => (d.to_owned(), n),
            None => (String::new(), p),
        };
        if !NATIVE_EXT.iter().any(|x| name.ends_with(x)) {
            continue;
        }
        let Some((stem, _)) = name.split_once('.') else {
            continue;
        };
        if !seen.insert((dir.clone(), stem.to_owned())) {
            continue;
        }
        let abs = if dir.is_empty() {
            root.to_owned()
        } else {
            root.join(&dir)
        };
        let Ok(rd) = std::fs::read_dir(&abs) else {
            continue;
        };
        let prefix = format!("{stem}.");
        let mut found: Vec<String> = rd
            .flatten()
            .filter_map(|d| d.file_name().into_string().ok())
            .filter(|n| n.starts_with(&prefix) && NATIVE_EXT.iter().any(|x| n.ends_with(x)))
            .collect();
        found.sort();
        for n in found {
            let rel = if dir.is_empty() {
                n.clone()
            } else {
                format!("{dir}/{n}")
            };
            out.push(Detail {
                what: format!("entry:{rel}"),
                expected: format!(
                    "no native extension named {stem} (an import of it was looked up here)"
                ),
                actual: "exists: another platform's interpreter would import it".into(),
            });
        }
    }
    out
}

/// A candidate signed by a trusted principal that the base policy does not
/// accept on the current ref (`policy.no_skip_refs` matches it and the
/// principal is not in `policy.no_skip_refs_except`).
fn no_skip_ref_failure(r: &str, principal: &str, except: &[String]) -> Failure {
    Failure::one(
        "signer",
        3,
        format!(
            "policy.no_skip_refs matches {r} and signer {principal} is not in no_skip_refs_except"
        ),
        format!("signed by {principal}"),
        format!(
            "on {r} only attestations by {} are accepted (policy.no_skip_refs_except in the base branch's vci.toml)",
            except.join(", ")
        ),
    )
}

/// Load the plan and print it in `format`.
/// Write the plan as JSON (what `--format json` prints) to `path`.
pub fn write_json(res: &PlanResult, path: &camino::Utf8Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| format!("creating {parent}"))?;
    }
    let mut bytes = serde_json::to_vec_pretty(res)?;
    bytes.push(b'\n');
    std::fs::write(path, bytes).with_context(|| format!("writing {path}"))
}

/// The early plan's answer for this plan (and partition): every unit of
/// the listed projects skipped (in the partition) and none running
/// everything.
pub fn early_answer(
    res: &PlanResult,
    split: Option<&crate::partition::Split>,
) -> crate::early::EarlyAnswer {
    let skipped = res.skipped().count();
    let mut why: Option<String> = res
        .run_all
        .as_ref()
        .map(|r| format!("running everything: {r}"));
    let run = match split {
        Some(s) => {
            let whole = res
                .projects
                .iter()
                .zip(&s.shares)
                .find(|(_, sh)| **sh == crate::partition::Share::Whole);
            if let Some((p, _)) = whole {
                why.get_or_insert_with(|| {
                    format!(
                        "{} runs everything: {}",
                        p.label(),
                        p.run_all
                            .as_deref()
                            .unwrap_or("its test files could not be listed")
                    )
                });
            }
            s.units() + usize::from(whole.is_some())
        }
        None => {
            if let Some(p) = res.projects.iter().find(|p| p.run_all.is_some()) {
                why.get_or_insert_with(|| {
                    format!(
                        "{} runs everything: {}",
                        p.label(),
                        p.run_all.as_deref().unwrap_or_default()
                    )
                });
            }
            res.to_run().count()
        }
    };
    if why.is_none() && run > 0 {
        why = Some(format!("{run} unit(s) to run"));
    }
    if why.is_none() && res.projects.is_empty() {
        why = Some("no project was planned".into());
    }
    crate::early::EarlyAnswer {
        skip_all: why.is_none() && run == 0,
        skipped,
        run,
        partition: split.map(|s| s.part.to_string()),
        why,
    }
}

/// `vci plan --early`: plan, answer, print. Never fails: a plan that cannot
/// be made answers "run" (exit 0).
pub fn early(
    opts: &PlanOptions,
    partition: Option<crate::partition::Partition>,
    format: &str,
    json_file: Option<&camino::Utf8Path>,
) -> i32 {
    let made = plan(opts).and_then(|mut res| {
        let root = open_repo()?.1;
        let split = partition.map(|p| crate::partition::Split::new(&res, p, root.as_std_path()));
        res.early = Some(early_answer(&res, split.as_ref()));
        Ok(res)
    });
    let res = match made {
        Ok(res) => res,
        Err(e) => {
            let why = format!("the plan failed: {e:#}");
            eprintln!("vci: warning: early plan: {why}");
            PlanResult {
                base_ref: None,
                base_commit: None,
                run_all: Some(why.clone()),
                warnings: vec![],
                projects: vec![],
                files: vec![],
                multi: false,
                config: None,
                allowed: None,
                fetch_failed: None,
                store_kind: "",
                early: Some(crate::early::EarlyAnswer {
                    skip_all: false,
                    skipped: 0,
                    run: 0,
                    partition: partition.map(|p| p.to_string()),
                    why: Some(why),
                }),
            }
        }
    };
    if let Some(f) = json_file
        && let Err(e) = write_json(&res, f)
    {
        eprintln!("vci: warning: early plan: {e:#}");
    }
    if let Some(w) = &res.fetch_failed
        && format != "json"
    {
        println!("::warning title=vci::{}", w.replace(['\r', '\n'], " "));
    }
    if let Err(e) = print(&res, format) {
        eprintln!("vci: warning: early plan: {e:#}");
    }
    0
}

/// The early answer's line of the text plan, and its outputs for GitHub.
fn early_lines(a: &crate::early::EarlyAnswer) -> (String, String) {
    let part = a
        .partition
        .as_deref()
        .map(|p| format!(" in partition {p}"))
        .unwrap_or_default();
    let text = if a.skip_all {
        format!(
            "early: skip all{part}: {} unit(s) skipped, nothing to run: the toolchain need not be set up",
            a.skipped
        )
    } else {
        format!(
            "early: run{part}: {}: set the toolchain up and run `vci ci`",
            printable(a.why.as_deref().unwrap_or("something may run"))
        )
    };
    let outputs = format!(
        "skip_all={}\nskipped_count={}\nrun_count={}\n",
        a.skip_all, a.skipped, a.run
    );
    (text, outputs)
}

pub fn print(res: &PlanResult, format: &str) -> Result<()> {
    match format {
        "json" => {
            println!("{}", serde_json::to_string_pretty(res)?);
        }
        "github" => {
            // Single project: files relative to the project dir (what the
            // runner takes). Several projects: repo-relative test ids, plus
            // `run_<name>=` per project with project-relative files.
            // The file lists are data for the runner: names as they are
            // (2.10's first cut escaped them, and a runner given
            // `src/t\tab.test.ts` found no such file and ran the others
            // only). A line break alone would end an output's line, and no
            // escaped form of it names the file: a file to run whose name
            // holds one runs everything instead (`run_all`, with a
            // warning), and a skipped one is left out of `skip=` (which
            // runs it, for a workflow that runs what is not skipped). The
            // notices' and warnings' text is [`printable`] (see
            // [`github_data`]).
            let breaks = |s: &str| s.contains(['\n', '\r']);
            fn name(multi: bool, f: &FileVerdict) -> &str {
                if multi { &f.test_id } else { &f.file }
            }
            let unlisted: Vec<&FileVerdict> = res
                .to_run()
                .filter(|f| breaks(name(res.multi, f)))
                .collect();
            let run: Vec<&str> = res
                .to_run()
                .map(|f| name(res.multi, f))
                .filter(|n| !breaks(n))
                .collect();
            let skip: Vec<&str> = res
                .skipped()
                .map(|f| name(res.multi, f))
                .filter(|n| !breaks(n))
                .collect();
            for f in res.skipped() {
                println!(
                    "::notice title=vci skip::{}",
                    github_data(&format!("{} {}", f.test_id, f.reason))
                );
            }
            if let Some(r) = &res.run_all {
                println!(
                    "::warning title=vci::{}",
                    github_data(&format!("running everything: {r}"))
                );
            }
            if let Some(first) = unlisted.first() {
                println!(
                    "::warning title=vci::{}",
                    github_data(&format!(
                        "running everything: {} test file(s) to run have a line break in their name, which an output line cannot hold (first: {})",
                        unlisted.len(),
                        first.test_id
                    ))
                );
            }
            let mut lines = format!(
                "run_all={}\nrun={}\nskip={}\n",
                res.run_all.is_some() || !unlisted.is_empty(),
                run.join(" "),
                skip.join(" ")
            );
            if let Some(a) = &res.early {
                let (text, outputs) = early_lines(a);
                println!("::notice title=vci early::{}", github_data(&text));
                lines.push_str(&outputs);
            }
            if res.multi {
                for (i, p) in res.projects.iter().enumerate() {
                    let files: Vec<&str> = res
                        .to_run()
                        .filter(|f| f.project_idx == i)
                        .map(|f| f.file.as_str())
                        .collect();
                    let all = p.run_all.is_some() || files.iter().any(|f| breaks(f));
                    let files: Vec<&str> = files.into_iter().filter(|f| !breaks(f)).collect();
                    lines.push_str(&format!(
                        "run_all_{0}={1}\nrun_{0}={2}\n",
                        printable(&p.name),
                        all,
                        files.join(" ")
                    ));
                }
            }
            print!("{lines}");
            if let Ok(p) = std::env::var("GITHUB_OUTPUT")
                && !p.is_empty()
            {
                use std::io::Write as _;
                let mut fh = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&p)
                    .with_context(|| format!("opening GITHUB_OUTPUT {p}"))?;
                fh.write_all(lines.as_bytes())?;
            }
        }
        _ => {
            // Every name, key and reason [`printable`]: one line per unit,
            // whatever a committed file name holds.
            match (&res.base_ref, &res.base_commit) {
                (Some(r), Some(c)) => println!("base: {} ({})", printable(r), printable(c)),
                _ => println!("base: none"),
            }
            if let Some(r) = &res.run_all {
                println!("running everything: {}", printable(r));
            } else if res.multi {
                for p in &res.projects {
                    if let Some(r) = &p.run_all {
                        println!(
                            "running everything in {}: {}",
                            printable(&p.name),
                            printable(r)
                        );
                    }
                }
            }
            for f in &res.files {
                let project = if res.multi {
                    format!(" [{}]", printable(&f.project))
                } else {
                    String::new()
                };
                println!(
                    "{} {}{project}  ({})",
                    if f.skip { "SKIP" } else { "RUN " },
                    printable(&f.test_id),
                    printable(&f.reason)
                );
            }
            for line in changed_inputs_lines(res, CHANGED_INPUTS_SHOWN) {
                println!("{line}");
            }
            println!("{}", summary_line(res));
            if let Some(a) = &res.early {
                println!("{}", early_lines(a).0);
            }
        }
    }
    Ok(())
}

/// `s` as the data of a GitHub workflow command (`::notice …::<data>`):
/// [`printable`], then `%` as `%25` so that GitHub's decoding (`%25`,
/// `%0D`, `%0A`) gives the text back as printed.
fn github_data(s: &str) -> String {
    printable(s).replace('%', "%25")
}

/// How many changed inputs the text plan's summary names.
const CHANGED_INPUTS_SHOWN: usize = 5;

/// The path an `entry:` detail names (`entry:<path>`), if it names one:
/// not the `entry: changed (attested hash not loaded…)` line.
fn changed_path(what: &str) -> Option<&str> {
    let p = what.strip_prefix("entry:")?;
    (!p.is_empty() && !p.starts_with(' ')).then_some(p)
}

/// The text plan's summary of what made units run on their inputs, before
/// its last line: the `top` inputs that changed (by the reasons' best
/// failures, `inputs` and `global-inputs`), each with how many of the
/// units that run it made run (a unit counts once per input, and for
/// every input that changed for it), most first; then how many units ran
/// on changed inputs the plan could not name (the attested hashes not
/// loaded). Nothing when no unit runs on its inputs. Operators read it to
/// find the file that makes most units run.
fn changed_inputs_lines(res: &PlanResult, top: usize) -> Vec<String> {
    let mut units_of: BTreeMap<&str, usize> = BTreeMap::new();
    let mut unnamed = 0usize;
    for f in res.to_run() {
        let Some(fl) = f
            .best
            .and_then(|b| f.candidates.get(b))
            .and_then(|c| c.failure.as_ref())
        else {
            continue;
        };
        if !matches!(fl.check, "inputs" | "global-inputs") {
            continue;
        }
        let paths: BTreeSet<&str> = fl
            .details
            .iter()
            .filter_map(|d| changed_path(&d.what))
            .collect();
        if paths.is_empty() {
            if fl.details.iter().any(|d| d.what.starts_with("entry:")) {
                unnamed += 1;
            }
            continue;
        }
        for p in paths {
            *units_of.entry(p).or_default() += 1;
        }
    }
    if units_of.is_empty() && unnamed == 0 {
        return Vec::new();
    }
    let mut ranked: Vec<(&str, usize)> = units_of.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let width = ranked
        .first()
        .map_or(1, |(_, n)| n.to_string().len())
        .max(unnamed.to_string().len());
    let mut out = Vec::new();
    if !ranked.is_empty() {
        let shown = ranked.len().min(top);
        out.push(if ranked.len() > shown {
            format!(
                "changed inputs, by the units each made run (top {shown} of {}):",
                ranked.len()
            )
        } else {
            "changed inputs, by the units each made run:".to_owned()
        });
        for (path, n) in ranked.into_iter().take(shown) {
            out.push(format!("  {n:>width$}  {}", printable(path)));
        }
    }
    if unnamed > 0 {
        out.push(format!(
            "  {unnamed:>width$}  unit(s) ran on changed inputs not named ({HASH_NOT_LOADED})"
        ));
    }
    out
}

/// The last line of the text plan. When a project runs everything (its
/// listing failed, a policy says so), the counts of listed files do not say
/// what runs, so the summary says it: `0 to skip, 0 to run` after a failed
/// listing would read as "nothing runs" although `vci ci` runs everything.
fn summary_line(res: &PlanResult) -> String {
    let skip = res.skipped().count();
    let run = res.to_run().count();
    if res.run_all.is_some() {
        return format!("{skip} to skip, running everything ({run} test files listed)");
    }
    let all: Vec<std::borrow::Cow<'_, str>> = res
        .projects
        .iter()
        .filter(|p| p.run_all.is_some())
        .map(|p| {
            printable(if p.name.is_empty() {
                p.path.as_str()
            } else {
                p.name.as_str()
            })
        })
        .collect();
    if all.is_empty() {
        format!("{skip} to skip, {run} to run")
    } else {
        format!(
            "{skip} to skip, {run} to run, and everything in {}",
            all.join(", ")
        )
    }
}

/// `vci explain`: every candidate and its first failed check.
/// Every name, key, reason and detail is [`printable`], as in the text plan.
pub fn explain(res: &PlanResult, test_id: &str) -> Result<i32> {
    let p = |s: &str| printable(s).into_owned();
    if let (Some(r), Some(c)) = (&res.base_ref, &res.base_commit) {
        println!("base: {} ({})", p(r), p(c));
    }
    if let Some(r) = &res.run_all {
        println!("{}: RUN, running everything: {}", p(test_id), p(r));
        return Ok(0);
    }
    let Some(f) = res.files.iter().find(|f| f.test_id == test_id) else {
        println!("{}: not a listed test file", p(test_id));
        return Ok(1);
    };
    println!(
        "{}: {} ({})",
        p(&f.test_id),
        if f.skip { "SKIP" } else { "RUN" },
        p(&f.reason)
    );
    if f.libraries == Libraries::Any {
        println!("{LIBRARIES_ANY_POLICY_LINE}");
    }
    if let Some((mode, ignored)) = &f.rails_inputs {
        println!("{}", rails_inputs_line(*mode, ignored));
    }
    for (i, c) in f.candidates.iter().enumerate() {
        println!(
            "candidate {}: {} {} {}",
            i + 1,
            res.store_kind,
            p(&c.info.target),
            p(&c.info.meta_key)
        );
        if let Some(who) = &c.info.principal {
            println!(
                "  signer: {} {}",
                p(who),
                p(c.info.fingerprint.as_deref().unwrap_or_default())
            );
        }
        if let (Some(a), Some(b)) = (&c.info.issued_at, &c.info.expires_at) {
            println!("  issued {}, expires {}", p(a), p(b));
        }
        for a in &c.info.accepted_by_policy {
            println!("  accepted by policy.libraries = \"any\": {}", p(a));
        }
        if f.rails_inputs.is_some() && c.info.issued_at.is_some() {
            if c.info.rails_inputs.is_empty() {
                println!(
                    "  recorded before rails_inputs (vci < 2.7.36): every file Rails read at boot is an input"
                );
            } else {
                println!("  recorded with rails_inputs = {:?}", c.info.rails_inputs);
            }
        }
        match &c.failure {
            None => println!("  all checks passed"),
            Some(fl) => {
                println!("  failed check: {}", fl.check);
                println!(
                    "    (expected: recorded in the attestation; actual: this checkout / CI now)"
                );
                for d in &fl.details {
                    println!("    {}", p(&d.what));
                    println!("      expected: {}", p(&d.expected));
                    println!("      actual:   {}", p(&d.actual));
                }
            }
        }
    }
    Ok(0)
}

/// The taints an attestation recorded as waived (`waived`) that the base
/// policy no longer waives, one detail each: `policy.ignore_taints` (or Go's
/// `policy.go_allow_net`) must match it, or for Cargo's
/// `cargo:undeclared-reads` the unit must still declare `[[inputs]]`. One
/// recorded under the removed `policy.rails_allow_db` never is.
fn not_waived<S: AsRef<str>>(
    policy: &crate::config::Policy,
    adapter: &str,
    declared: &[String],
    waived: &[S],
) -> Vec<Detail> {
    let mut out = Vec::new();
    for w in waived {
        let w = w.as_ref();
        let key = crate::run::taint_key(w);
        let why = if w.starts_with(LEGACY_RAILS_NETWORK_DB_WAIVER) {
            // Written by vci before 1.4.0 under policy.rails_allow_db (and by
            // a collector older than 0.5.0, whose version the toolchain no
            // longer matches anyway).
            "policy.rails_allow_db was removed in vci 1.4.0: attest the file again".to_owned()
        } else if (w.starts_with(vci_adapter::CARGO_UNDECLARED_TAINT) && !declared.is_empty())
            || policy.taint_waiver(adapter, w).is_some()
        {
            continue;
        } else if key == "vci" || key.starts_with("vci:") {
            format!("{key}: vci's own taints are never waived")
        } else {
            let mut why = format!(
                "not waived by the base policy: no policy.ignore_taints pattern matches {key} (ignore_taints = {:?})",
                policy.ignore_taints
            );
            if w.starts_with(vci_adapter::GO_NET_TAINT) {
                why.push_str(", and policy.go_allow_net = false");
            }
            if w.starts_with(vci_adapter::CARGO_UNDECLARED_TAINT) {
                why.push_str(", and no [[inputs]] declared for this unit in the base vci.toml");
            }
            why
        };
        out.push(Detail {
            what: format!("waived taint {key}"),
            expected: w.to_owned(),
            actual: why,
        });
    }
    out
}

/// The `vci explain` line for a Rails test file: the base vci.toml's
/// `rails_inputs` and what it leaves out of manifests.
pub fn rails_inputs_line(mode: crate::config::RailsInputs, ignored: &[String]) -> String {
    let list = if ignored.is_empty() {
        "nothing".to_owned()
    } else {
        printable(&ignored.join(", ")).into_owned()
    };
    match mode {
        crate::config::RailsInputs::Loose => format!(
            "inputs: rails_inputs = \"loose\" (base vci.toml; the default): not inputs: {list} (a change to them runs no test again here; a run that skips nothing runs them)"
        ),
        crate::config::RailsInputs::Strict => format!(
            "inputs: rails_inputs = \"strict\" (base vci.toml): every file the test's process read is an input; not inputs (ignore_inputs): {list}"
        ),
    }
}

/// The `vci explain` line for a test file whose base policy sets
/// `libraries = "any"`.
pub const LIBRARIES_ANY_POLICY_LINE: &str = "policy: libraries = \"any\" (base vci.toml): native libraries match by library name (it must be loaded here; file name and hash not compared), and the library versions of the toolchain (ruby: sqlite, yaml, tz; python: sqlite, openssl) are not compared (each must still be loaded on both sides or on neither)";

/// `ruby_libs` items that are library versions (`policy.libraries = "any"`
/// does not compare them). The others (`encoding`, `collector`, any new key)
/// are always compared.
const RUBY_LIBRARY_KEYS: &[&str] = &["sqlite", "yaml", "tz"];
/// `python_libs` items that are library versions.
const PYTHON_LIBRARY_KEYS: &[&str] = &["sqlite", "openssl"];

/// The `;`-separated `key=value` items of a `ruby_libs`/`python_libs` value
/// whose key is (`keep_library = true`) or is not in `keys`.
fn lib_items(libs: &str, keys: &[&str], keep_library: bool) -> String {
    libs.split(';')
        .filter(|i| !i.is_empty())
        .filter(|i| {
            let k = i.split_once('=').map_or(*i, |(k, _)| k);
            keys.contains(&k) == keep_library
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Each library key of `keys` in a `ruby_libs`/`python_libs` value, as
/// `key=<version>` when the library is loaded, or `key not loaded` when the
/// item is absent (Ruby: `SQLite3`/`Psych` not loaded), empty (Ruby's `tz=`
/// without TZInfo) or `none` (the pytest probe's failed `import sqlite3` /
/// `import ssl`). `policy.libraries = "any"` accepts another version, not a
/// missing library: the presence part of this is compared under "any" too.
fn lib_presence(libs: &str, keys: &[&str]) -> Vec<(bool, String)> {
    keys.iter()
        .map(|k| {
            let v = libs
                .split(';')
                .find_map(|i| i.split_once('=').filter(|(ik, _)| ik == k).map(|(_, v)| v));
            match v {
                Some(v) if !v.is_empty() && v != "none" => (true, format!("{k}={v}")),
                _ => (false, format!("{k} not loaded")),
            }
        })
        .collect()
}

/// Whether the same libraries of `keys` are loaded in `a` and `b` (their
/// versions aside).
fn same_libs_loaded(a: &str, b: &str, keys: &[&str]) -> bool {
    let (pa, pb) = (lib_presence(a, keys), lib_presence(b, keys));
    pa.iter().map(|p| p.0).eq(pb.iter().map(|p| p.0))
}

fn presence_str(libs: &str, keys: &[&str]) -> String {
    lib_presence(libs, keys)
        .into_iter()
        .map(|p| p.1)
        .collect::<Vec<_>>()
        .join(";")
}

/// A toolchain row `policy.libraries = "any"` relaxes.
struct LibRow<'a> {
    /// The row of `Toolchain::diff`.
    row: &'static str,
    /// The row reported for the non-library items, which are still compared.
    rest_row: &'static str,
    /// The row reported for a library loaded on one side only.
    loaded_row: &'static str,
    /// The library keys.
    keys: &'static [&'static str],
    /// Attested value.
    a: &'a str,
    /// Current value.
    b: &'a str,
}

/// The toolchain rows `policy.libraries = "any"` relaxes.
fn library_rows<'a>(
    tc: &'a vci_core::Toolchain,
    now_tc: &'a vci_core::Toolchain,
) -> [LibRow<'a>; 2] {
    [
        LibRow {
            row: vci_core::RUBY_LIBS_DIFF,
            rest_row: "ruby libraries except sqlite, yaml, tz (compared under policy.libraries = \"any\" too)",
            loaded_row: "ruby libraries: sqlite, yaml, tz loaded or not (policy.libraries = \"any\" accepts another version, not a missing library)",
            keys: RUBY_LIBRARY_KEYS,
            a: &tc.ruby_libs,
            b: &now_tc.ruby_libs,
        },
        LibRow {
            row: vci_core::PYTHON_LIBS_DIFF,
            rest_row: "python libraries except sqlite, openssl (compared under policy.libraries = \"any\" too)",
            loaded_row: "python libraries: sqlite, openssl loaded or not (policy.libraries = \"any\" accepts another version, not a missing library)",
            keys: PYTHON_LIBRARY_KEYS,
            a: &tc.python_libs,
            b: &now_tc.python_libs,
        },
    ]
}

/// Library version differences `policy.libraries = "any"` accepts, for
/// `explain` (empty under "exact").
pub(crate) fn libraries_accepted(
    libraries: Libraries,
    tc: &vci_core::Toolchain,
    now_tc: &vci_core::Toolchain,
) -> Vec<String> {
    if libraries != Libraries::Any {
        return vec![];
    }
    library_rows(tc, now_tc)
        .into_iter()
        .filter_map(|r| {
            // A library loaded on one side only is refused, not accepted.
            if !same_libs_loaded(r.a, r.b, r.keys) {
                return None;
            }
            let (a, b) = (lib_items(r.a, r.keys, true), lib_items(r.b, r.keys, true));
            (a != b).then(|| format!("{}: attested {a}, here {b} (versions not compared)", r.row))
        })
        .collect()
}

/// What the toolchain check compares, under the base `policy`: the tool
/// fields of [`vci_core::Toolchain::diff`], the exact Node version with
/// `policy.node_exact`, and the tests' privileges unless
/// `policy.allow_superuser_mismatch` (a privileges difference names that
/// key, so `vci plan` and `vci explain` say how it could be accepted).
/// Under `libraries` = "any" (the base policy for the file) the library
/// versions of `ruby libraries` and `python libraries` are not compared, but
/// whether each library is loaded is; their other items (encoding, collector
/// version) are compared exactly.
pub(crate) fn toolchain_diff(
    policy: &crate::config::Policy,
    libraries: Libraries,
    tc: &vci_core::Toolchain,
    now_tc: &vci_core::Toolchain,
) -> Vec<(&'static str, String, String)> {
    let mut tdiff = tc.diff(now_tc);
    if libraries == Libraries::Any {
        for r in library_rows(tc, now_tc) {
            if let Some(i) = tdiff.iter().position(|d| d.0 == r.row) {
                tdiff.remove(i);
                // Another version is accepted; a library loaded on one side
                // only (`sqlite=none`, a missing item, an empty `tz=`) is not.
                if !same_libs_loaded(r.a, r.b, r.keys) {
                    tdiff.push((
                        r.loaded_row,
                        presence_str(r.a, r.keys),
                        presence_str(r.b, r.keys),
                    ));
                }
                let (a, b) = (lib_items(r.a, r.keys, false), lib_items(r.b, r.keys, false));
                if a != b {
                    tdiff.push((r.rest_row, a, b));
                }
            }
        }
    }
    for d in &mut tdiff {
        if d.0 == vci_core::PRIVILEGES_DIFF {
            d.0 = "privileges (policy.allow_superuser_mismatch = true in the base branch's vci.toml accepts this; risky for tests that depend on file permissions)";
        }
    }
    if policy.allow_superuser_mismatch {
        tdiff.retain(|d| !d.0.starts_with(vci_core::PRIVILEGES_DIFF));
    }
    // policy.node_exact: the exact Node version, not only its major.
    if policy.node_exact && !tc.node.is_empty() && tc.node != now_tc.node {
        tdiff.push((
            "node (policy.node_exact)",
            tc.node.clone(),
            now_tc.node.clone(),
        ));
    }
    tdiff
}

#[cfg(test)]
mod tests {
    use super::*;
    use vci_core::{Observation, RepoPath};

    fn policy(toml: &str) -> crate::config::Policy {
        Config::parse(toml).unwrap().project_specs()[0]
            .policy
            .clone()
    }

    #[test]
    fn waived_taints_need_the_base_policy() {
        let waived: Vec<String> = ["child_process.execSync", "child_process.spawn", "fetch"]
            .map(String::from)
            .to_vec();
        let p = policy(
            "adapter = \"node-test\"\n[policy]\nignore_taints = [\"child_process.*\", \"fetch\"]\n",
        );
        assert!(not_waived(&p, "node-test", &[], &waived).is_empty());
        let p = policy("adapter = \"node-test\"\n[policy]\nignore_taints = [\"*\"]\n");
        assert!(not_waived(&p, "node-test", &[], &waived).is_empty());
        // The base dropped one pattern: that taint is named.
        let p =
            policy("adapter = \"node-test\"\n[policy]\nignore_taints = [\"child_process.*\"]\n");
        let d = not_waived(&p, "node-test", &[], &waived);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].what, "waived taint fetch");
        assert_eq!(d[0].expected, "fetch");
        assert!(
            d[0].actual
                .contains("no policy.ignore_taints pattern matches fetch"),
            "{}",
            d[0].actual
        );
        // No policy at all: every one.
        assert_eq!(
            not_waived(
                &policy("adapter = \"node-test\"\n"),
                "node-test",
                &[],
                &waived
            )
            .len(),
            3
        );
    }

    /// vci's own refusals recorded as waived: each by its key.
    #[test]
    fn outside_writes_and_skips_need_the_base_policy() {
        let waived: Vec<String> = [
            "outside-repository:/proc/sys/net/core/somaxconn",
            "wrote-inside-repository: web/node_modules/other.txt",
            "result:skipped:1 of 4",
        ]
        .map(String::from)
        .to_vec();
        let p = policy(
            "adapter = \"pytest\"\n[policy]\nignore_taints = [\"outside-repository\", \"wrote-inside-repository\", \"result:skipped\"]\n",
        );
        assert!(not_waived(&p, "pytest", &[], &waived).is_empty());
        let p = policy("adapter = \"pytest\"\n[policy]\nignore_taints = [\"*\"]\n");
        assert!(not_waived(&p, "pytest", &[], &waived).is_empty());
        let p =
            policy("adapter = \"pytest\"\n[policy]\nignore_taints = [\"outside-repository\"]\n");
        let d = not_waived(&p, "pytest", &[], &waived);
        let what: Vec<&str> = d.iter().map(|d| d.what.as_str()).collect();
        assert_eq!(
            what,
            [
                "waived taint wrote-inside-repository",
                "waived taint result:skipped"
            ]
        );
        assert_eq!(d[1].expected, "result:skipped:1 of 4");
    }

    #[test]
    fn go_net_is_waived_by_either_key_and_legacy_rails_never() {
        let net = vec!["go:net: the test links package net (...)".to_owned()];
        for toml in [
            "adapter = \"go\"\n[policy]\ngo_allow_net = true\n",
            "adapter = \"go\"\n[policy]\nignore_taints = [\"go:net\"]\n",
            "adapter = \"go\"\n[policy]\nignore_taints = [\"go\"]\n",
        ] {
            assert!(
                not_waived(&policy(toml), "go", &[], &net).is_empty(),
                "{toml}"
            );
        }
        let d = not_waived(&policy("adapter = \"go\"\n"), "go", &[], &net);
        assert!(
            d[0].actual.contains("policy.go_allow_net = false"),
            "{}",
            d[0].actual
        );
        let legacy = vec!["rails:network-db:postgresql".to_owned()];
        let all = policy("adapter = \"rails\"\n[policy]\nignore_taints = [\"*\"]\n");
        let d = not_waived(&all, "rails", &[], &legacy);
        assert!(
            d[0].actual.contains("rails_allow_db was removed"),
            "{}",
            d[0].actual
        );
        // vci's own taints are never waived (an attestation cannot carry one
        // vci wrote, but the check does not trust that).
        let d = not_waived(&all, "rails", &[], &["vci:missing-result".to_owned()]);
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn cargo_undeclared_reads_by_declaration_or_ignore_taints() {
        let w = vec!["cargo:undeclared-reads (x)".to_owned()];
        let none = policy("adapter = \"cargo\"\n");
        assert!(not_waived(&none, "cargo", &["testdata/**".to_owned()], &w).is_empty());
        let d = not_waived(&none, "cargo", &[], &w);
        assert!(
            d[0].actual.contains("no [[inputs]] declared"),
            "{}",
            d[0].actual
        );
        let ign =
            policy("adapter = \"cargo\"\n[policy]\nignore_taints = [\"cargo:undeclared-reads\"]\n");
        assert!(not_waived(&ign, "cargo", &[], &w).is_empty());
    }

    /// A CI runner that runs as root never accepted a laptop's attestation
    /// (`toolchain: privileges`); `policy.allow_superuser_mismatch` in the
    /// base vci.toml accepts that one difference and nothing else, and the
    /// failure names the key.
    #[test]
    fn superuser_mismatch_is_accepted_only_by_the_policy_key() {
        let laptop = vci_core::Toolchain {
            ruby: "3.4.9p82".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            ..Default::default()
        };
        let mut runner = laptop.clone();
        runner.superuser = true;
        let mut policy = crate::config::Policy::default();
        let d = toolchain_diff(&policy, Libraries::Exact, &laptop, &runner);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(
            d[0].0.contains("policy.allow_superuser_mismatch = true"),
            "{d:?}"
        );
        assert_eq!(d[0].1, "not root");
        assert_eq!(d[0].2, "root (effective uid 0)");
        policy.allow_superuser_mismatch = true;
        assert!(toolchain_diff(&policy, Libraries::Exact, &laptop, &runner).is_empty());
        assert!(toolchain_diff(&policy, Libraries::Exact, &runner, &laptop).is_empty());
        // Every other field is still compared.
        runner.ruby = "3.4.8p1".into();
        let d = toolchain_diff(&policy, Libraries::Exact, &laptop, &runner);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].0, "ruby");
    }

    fn rails_tc(libs: &str) -> vci_core::Toolchain {
        vci_core::Toolchain {
            ruby: "3.4.9p82".into(),
            ruby_engine: "ruby 3.4.9".into(),
            rails: "8.1.3.1".into(),
            bundler: "4.0.9".into(),
            ruby_test: "minitest 6.0.6".into(),
            ruby_libs: libs.into(),
            ruby_db: "sqlite3".into(),
            os: "macos".into(),
            arch: "aarch64".into(),
            ..Default::default()
        }
    }

    /// `policy.libraries = "any"`: Homebrew's and apt's builds (other SQLite,
    /// libyaml, zoneinfo) are accepted; everything else in the toolchain is
    /// still compared, and so are the non-library items of `ruby_libs`.
    #[test]
    fn libraries_any_drops_only_the_library_versions_ruby() {
        let policy = crate::config::Policy::default();
        let mac =
            rails_tc("sqlite=3.53.2;yaml=0.2.5;tz=zoneinfo 2025b;encoding=UTF-8/none;collector=42");
        let linux = vci_core::Toolchain {
            ruby_libs:
                "sqlite=3.45.1;yaml=0.2.2;tz=zoneinfo 2024a;encoding=UTF-8/none;collector=42".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            ..mac.clone()
        };
        let d = toolchain_diff(&policy, Libraries::Exact, &mac, &linux);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].0, "ruby libraries");
        assert!(toolchain_diff(&policy, Libraries::Any, &mac, &linux).is_empty());
        assert!(toolchain_diff(&policy, Libraries::Any, &linux, &mac).is_empty());
        let acc = libraries_accepted(Libraries::Any, &mac, &linux);
        assert_eq!(
            acc,
            [
                "ruby libraries: attested sqlite=3.53.2;yaml=0.2.5;tz=zoneinfo 2025b, here sqlite=3.45.1;yaml=0.2.2;tz=zoneinfo 2024a (versions not compared)"
            ]
        );
        assert!(libraries_accepted(Libraries::Exact, &mac, &linux).is_empty());
        assert!(libraries_accepted(Libraries::Any, &mac, &mac).is_empty());
        // Another Ruby: refused under both.
        let mut other = mac.clone();
        other.ruby = "3.4.8p72".into();
        for l in [Libraries::Exact, Libraries::Any] {
            let d = toolchain_diff(&policy, l, &mac, &other);
            assert_eq!(d.len(), 1, "{d:?}");
            assert_eq!(d[0].0, "ruby");
        }
        // Rails, Bundler, the database, the bundle: still compared.
        let mut other = linux.clone();
        other.rails = "8.1.3".into();
        other.ruby_db = "postgresql".into();
        other.ruby_gems.push("pg==1.6.0".into());
        let whats: Vec<&str> = toolchain_diff(&policy, Libraries::Any, &mac, &other)
            .iter()
            .map(|d| d.0)
            .collect();
        assert_eq!(whats, ["rails", "database", "gems (bundle)"]);
        // The encoding and the collector version are not libraries.
        for (k, v) in [
            ("encoding=UTF-8/none", "encoding=US-ASCII/none"),
            ("collector=42", "collector=43"),
        ] {
            let other = vci_core::Toolchain {
                ruby_libs: linux.ruby_libs.replace(k, v),
                ..linux.clone()
            };
            let d = toolchain_diff(&policy, Libraries::Any, &mac, &other);
            assert_eq!(d.len(), 1, "{d:?}");
            assert!(
                d[0].0.starts_with("ruby libraries except sqlite, yaml, tz"),
                "{d:?}"
            );
            assert!(d[0].1.contains(k) && d[0].2.contains(v), "{d:?}");
            assert!(!d[0].1.contains("sqlite"), "{d:?}");
        }
    }

    #[test]
    fn libraries_any_drops_only_the_library_versions_python() {
        let policy = crate::config::Policy::default();
        let brew = vci_core::Toolchain {
            python: "3.14.4".into(),
            implementation: "cpython".into(),
            pytest: "9.1.1".into(),
            python_libs: "sqlite=3.50.4;openssl=OpenSSL 3.5.1".into(),
            python_dists: vec!["pytest==9.1.1".into()],
            os: "macos".into(),
            arch: "aarch64".into(),
            ..Default::default()
        };
        let apt = vci_core::Toolchain {
            python_libs: "sqlite=3.45.1;openssl=OpenSSL 3.0.13".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            ..brew.clone()
        };
        let d = toolchain_diff(&policy, Libraries::Exact, &brew, &apt);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].0, "python libraries");
        assert!(toolchain_diff(&policy, Libraries::Any, &brew, &apt).is_empty());
        assert_eq!(libraries_accepted(Libraries::Any, &brew, &apt).len(), 1);
        // Another Python, another distribution set: refused under both.
        let mut other = apt.clone();
        other.python = "3.14.3".into();
        for l in [Libraries::Exact, Libraries::Any] {
            assert_eq!(toolchain_diff(&policy, l, &brew, &other)[0].0, "python");
        }
        let mut other = apt.clone();
        other.python_dists.push("six==1.17.0".into());
        let d = toolchain_diff(&policy, Libraries::Any, &brew, &other);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].0, "python distributions");
    }

    /// `policy.libraries = "any"` accepts another library version, not a
    /// library that is missing on one side: a Python built without `_sqlite3`
    /// or `_ssl` (`sqlite=none`, `openssl=none`), a Ruby process without
    /// SQLite3 (no `sqlite` item) or TZInfo (`tz=`), in either direction.
    #[test]
    fn libraries_any_still_requires_the_same_libraries_loaded() {
        let policy = crate::config::Policy::default();
        let py = |libs: &str| vci_core::Toolchain {
            python: "3.14.4".into(),
            implementation: "cpython".into(),
            pytest: "9.1.1".into(),
            python_libs: libs.into(),
            python_dists: vec!["pytest==9.1.1".into()],
            ..Default::default()
        };
        let dev = py("sqlite=3.50.4;openssl=OpenSSL 3.5.1");
        let ci = py("sqlite=none;openssl=none");
        for (a, b) in [(&dev, &ci), (&ci, &dev)] {
            let d = toolchain_diff(&policy, Libraries::Any, a, b);
            assert_eq!(d.len(), 1, "{d:?}");
            assert!(
                d[0].0
                    .starts_with("python libraries: sqlite, openssl loaded or not"),
                "{d:?}"
            );
            assert!(libraries_accepted(Libraries::Any, a, b).is_empty());
        }
        let d = toolchain_diff(&policy, Libraries::Any, &dev, &ci);
        assert_eq!(d[0].1, "sqlite=3.50.4;openssl=OpenSSL 3.5.1");
        assert_eq!(d[0].2, "sqlite not loaded;openssl not loaded");
        // Only one of them missing.
        let half = py("sqlite=3.45.1;openssl=none");
        let d = toolchain_diff(&policy, Libraries::Any, &dev, &half);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].2, "sqlite=3.45.1;openssl not loaded");
        // Missing on both sides: nothing to compare.
        assert!(toolchain_diff(&policy, Libraries::Any, &ci, &ci.clone()).is_empty());

        let mac =
            rails_tc("sqlite=3.53.2;yaml=0.2.5;tz=zoneinfo 2025b;encoding=UTF-8/none;collector=42");
        for libs in [
            // SQLite3 not loaded: no `sqlite` item; TZInfo not loaded: `tz=`.
            "tz=;encoding=UTF-8/none;collector=42",
            "yaml=0.2.2;tz=zoneinfo 2024a;encoding=UTF-8/none;collector=42",
            "sqlite=3.45.1;yaml=0.2.2;tz=;encoding=UTF-8/none;collector=42",
        ] {
            let other = rails_tc(libs);
            for (a, b) in [(&mac, &other), (&other, &mac)] {
                let d = toolchain_diff(&policy, Libraries::Any, a, b);
                assert_eq!(d.len(), 1, "{libs}: {d:?}");
                assert!(
                    d[0].0
                        .starts_with("ruby libraries: sqlite, yaml, tz loaded or not"),
                    "{d:?}"
                );
                assert!(libraries_accepted(Libraries::Any, a, b).is_empty());
            }
        }
        let d = toolchain_diff(
            &policy,
            Libraries::Any,
            &mac,
            &rails_tc("tz=;encoding=UTF-8/none;collector=42"),
        );
        assert_eq!(d[0].1, "sqlite=3.53.2;yaml=0.2.5;tz=zoneinfo 2025b");
        assert_eq!(d[0].2, "sqlite not loaded;yaml not loaded;tz not loaded");
        // Not loaded on either side, other versions of the rest: accepted.
        let a = rails_tc("yaml=0.2.5;tz=;encoding=UTF-8/none;collector=42");
        let b = rails_tc("yaml=0.2.2;tz=;encoding=UTF-8/none;collector=42");
        assert!(toolchain_diff(&policy, Libraries::Any, &a, &b).is_empty());
        assert_eq!(libraries_accepted(Libraries::Any, &a, &b).len(), 1);
    }

    /// Go: an attestation made on macOS arm64 is accepted on Linux x86_64
    /// under `platform = "any"` only when none of the test's repository files
    /// is built for specific platforms (`b_linux.go`, `//go:build darwin`).
    #[test]
    fn go_floating_point_and_word_size_need_the_same_architecture() {
        let none: Vec<String> = vec![];
        let fp = vec!["example.com/m/fm: floating point in fm.go".to_owned()];
        // No floating point: macOS arm64 -> Linux x86_64 is accepted.
        assert!(go_arch_diff(Platform::Any, "aarch64", &none, "x86_64").is_empty());
        let x = go_arch_diff(Platform::Any, "aarch64", &fp, "x86_64");
        assert_eq!(x.len(), 1, "{x:?}");
        assert_eq!(x[0].0, "arch (floating-point code)");
        assert!(x[0].1.contains("fm.go"), "{x:?}");
        assert!(!go_arch_diff(Platform::SameOs, "aarch64", &fp, "x86_64").is_empty());
        // Same architecture (another OS): fine.
        assert!(go_arch_diff(Platform::Any, "aarch64", &fp, "aarch64").is_empty());
        // Exact already demands the architecture (platform_diff reports it).
        assert!(go_arch_diff(Platform::Exact, "aarch64", &fp, "x86_64").is_empty());
        // 32-bit or big-endian on one side: never across architectures.
        assert!(!go_arch_diff(Platform::Any, "aarch64", &none, "x86").is_empty());
        assert!(!go_arch_diff(Platform::Any, "s390x", &none, "x86_64").is_empty());
    }

    #[test]
    fn platform_specific_go_files_need_the_same_platform() {
        let none: Vec<String> = vec![];
        let files = vec!["b/b_linux.go".to_owned()];
        let d = |p, f: &[String], os, arch| platform_diff(p, "macos", "aarch64", f, os, arch);
        assert!(d(Platform::Any, &none, "linux", "x86_64").is_empty());
        let x = d(Platform::Any, &files, "linux", "x86_64");
        assert_eq!(x.len(), 2, "{x:?}");
        assert_eq!(x[0].0, "os (platform-specific files)");
        assert!(x[0].1.contains("b/b_linux.go"), "{x:?}");
        assert_eq!(x[1].0, "arch (platform-specific files)");
        assert!(d(Platform::Any, &files, "macos", "aarch64").is_empty());
        // Same OS, other architecture: still refused for platform files.
        assert_eq!(d(Platform::Any, &files, "macos", "x86_64").len(), 1);
        assert!(d(Platform::Any, &none, "macos", "x86_64").is_empty());
        // Policies that already demand it report it once, as before.
        assert_eq!(d(Platform::SameOs, &files, "linux", "aarch64")[0].0, "os");
        assert_eq!(d(Platform::Exact, &none, "macos", "x86_64")[0].0, "arch");
        assert_eq!(d(Platform::SameOs, &none, "linux", "x86_64").len(), 1);
    }

    /// Regression: a failed listing (a broken member `Cargo.toml`) made the
    /// text plan end with `0 to skip, 0 to run` although everything runs.
    #[test]
    fn summary_says_everything_runs_when_listing_failed() {
        let project = |run_all: Option<&str>| ProjectPlan {
            name: String::new(),
            path: ".".into(),
            adapter: "cargo".into(),
            run_all: run_all.map(str::to_owned),
            no_skip_ref: None,
            on_no_skip_ref: false,
            no_skip_refs_except: vec![],
            attest_on_any_ref: vec![],
            dir: camino::Utf8PathBuf::from("/r"),
            child_env: None,
            adapter_options: Default::default(),
        };
        let mut res = PlanResult {
            base_ref: Some("main".into()),
            base_commit: Some("c".into()),
            run_all: Some("listing test files failed: could not parse cargo workspace".into()),
            warnings: vec![],
            projects: vec![project(Some("listing test files failed"))],
            files: vec![],
            multi: false,
            config: None,
            allowed: None,
            fetch_failed: None,
            store_kind: "git-meta",
            early: None,
        };
        let line = summary_line(&res);
        assert!(line.contains("running everything"), "{line}");
        assert!(!line.contains("0 to run"), "{line}");
        res.run_all = None;
        res.projects = vec![project(None)];
        assert_eq!(summary_line(&res), "0 to skip, 0 to run");
        res.multi = true;
        res.projects = vec![
            project(None),
            ProjectPlan {
                name: "rs".into(),
                ..project(Some("listing failed"))
            },
        ];
        assert!(summary_line(&res).contains("everything in rs"));
    }

    /// Regression: a macOS attestation probes `b.cpython-314-darwin.so`, but a
    /// Linux interpreter imports `b.cpython-314-x86_64-linux-gnu.so` before
    /// `b.py`; such a file must make the test run.
    #[test]
    fn foreign_platform_extensions_are_detected() {
        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        std::fs::create_dir_all(root.join("src/pkg")).unwrap();
        std::fs::write(root.join("src/b.py"), "").unwrap();
        let obs: Vec<(RepoPath, Observation)> = [
            "src/b.cpython-314-darwin.so",
            "src/b.abi3.so",
            "src/pkg/__init__.cpython-314-darwin.so",
            "src/c.py",
        ]
        .iter()
        .map(|p| (RepoPath::new(p).unwrap(), Observation::Probe))
        .collect();
        let m = InputManifest::capture(&root, &obs, vec![], &[]).unwrap();
        assert!(foreign_extension_shadows(&root, &m).is_empty());
        std::fs::write(root.join("src/b.cpython-314-x86_64-linux-gnu.so"), "").unwrap();
        std::fs::write(root.join("src/pkg/__init__.cp314-win_amd64.pyd"), "").unwrap();
        std::fs::write(root.join("src/bb.cpython-314-x86_64-linux-gnu.so"), "").unwrap();
        let d = foreign_extension_shadows(&root, &m);
        let whats: Vec<&str> = d.iter().map(|d| d.what.as_str()).collect();
        assert_eq!(
            whats,
            [
                "entry:src/b.cpython-314-x86_64-linux-gnu.so",
                "entry:src/pkg/__init__.cp314-win_amd64.pyd"
            ]
        );
    }

    /// A git repository at a temp dir with `files` committed on `main`.
    fn commit_repo(files: &[(&str, &str)]) -> (tempfile::TempDir, camino::Utf8PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        for (rel, body) in files {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&root)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@example.com",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "init.defaultBranch=main",
                ])
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
        };
        git(&["init", "-q"]);
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "base"]);
        (t, root)
    }

    fn plan_in(root: &camino::Utf8Path, projects: &[&str]) -> Result<PlanResult> {
        let opts = PlanOptions {
            base_ref: Some("HEAD".into()),
            only: None,
            fetch: None,
            projects: projects.iter().map(|p| p.to_string()).collect(),
            early: false,
        };
        let mut res = PlanResult {
            base_ref: None,
            base_commit: None,
            run_all: None,
            warnings: vec![],
            projects: vec![],
            files: vec![],
            multi: false,
            config: None,
            allowed: None,
            fetch_failed: None,
            store_kind: "git-meta",
            early: None,
        };
        let repo = Repo::discover(root).unwrap();
        let store = crate::store::for_repo(&repo);
        plan_with(&opts, repo, root.to_owned(), &*store, &mut res, &mut None).map(|()| res)
    }

    /// `--project b` of three projects: only b is listed and planned (a, a
    /// Cargo project whose Cargo.toml is invalid, is never touched); an
    /// unknown name names the configured projects; the single-project form
    /// has no names. (No allowed_signers: nothing is resolved, everything
    /// runs, which is all this needs.)
    #[test]
    fn plan_with_project_lists_only_that_project() {
        let toml = r#"[[projects]]
name = "a"
path = "a"
adapter = "cargo"

[[projects]]
name = "b"
path = "b"
adapter = "pytest"

[[projects]]
name = "c"
path = "c"
adapter = "pytest"
"#;
        let (_t, root) = commit_repo(&[
            ("vci.toml", toml),
            ("a/Cargo.toml", "[package\nthis is not toml\n"),
            ("a/tests/it.rs", "#[test]\nfn t() {}\n"),
            ("b/pytest.ini", "[pytest]\n"),
            ("b/tests/test_b1.py", "def test_b1():\n    pass\n"),
            ("b/tests/test_b2.py", "def test_b2():\n    pass\n"),
            ("c/pytest.ini", "[pytest]\n"),
            ("c/tests/test_c.py", "def test_c():\n    pass\n"),
        ]);
        let res = plan_in(&root, &["b"]).unwrap();
        assert!(res.multi);
        let names: Vec<&str> = res.projects.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["b"]);
        let ids: Vec<&str> = res.files.iter().map(|f| f.test_id.as_str()).collect();
        assert_eq!(ids, ["b/tests/test_b1.py", "b/tests/test_b2.py"]);
        assert!(
            res.files
                .iter()
                .all(|f| f.project == "b" && f.project_idx == 0)
        );
        assert!(
            !res.warnings
                .iter()
                .any(|w| w.contains("a:") || w.contains("cargo")),
            "{:?}",
            res.warnings
        );
        // What `vci ci --key` runs and attests with is the same selection.
        let cfg = res.config.as_ref().unwrap();
        assert_eq!(cfg.projects.len(), 1);
        assert_eq!(cfg.projects[0].name, "b");
        let text = {
            let mut lines: Vec<String> = res
                .files
                .iter()
                .map(|f| format!("{} [{}]", f.test_id, f.project))
                .collect();
            lines.push(summary_line(&res));
            lines.join("\n")
        };
        assert!(!text.contains("[a]") && !text.contains("[c]"), "{text}");

        // Without --project every project is planned (a's listing fails).
        let res = plan_in(&root, &[]).unwrap();
        let names: Vec<&str> = res.projects.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);

        let e = plan_in(&root, &["b", "web"]).err().unwrap().to_string();
        assert_eq!(
            e,
            "--project web: no such project in vci.toml at the base commit (its projects: a, b, c)"
        );

        let (_t, single) = commit_repo(&[
            ("vci.toml", "project = \".\"\nadapter = \"pytest\"\n"),
            ("tests/test_x.py", "def test_x():\n    pass\n"),
        ]);
        let e = plan_in(&single, &["b"]).err().unwrap().to_string();
        assert!(
            e.starts_with("--project b: vci.toml at the base commit has the single-project form"),
            "{e}"
        );
        assert_eq!(plan_in(&single, &[]).unwrap().projects.len(), 1);
    }

    #[test]
    fn a_signer_outside_no_skip_refs_except_names_itself_and_the_key() {
        let f = no_skip_ref_failure("refs/heads/main", "dev", &["github-actions".to_owned()]);
        assert_eq!(f.check, "signer");
        assert_eq!(
            f.summary(),
            "signer: policy.no_skip_refs matches refs/heads/main and signer dev is not in no_skip_refs_except"
        );
        assert!(f.details[0].actual.contains("github-actions"));
    }

    /// On a store that holds every value (nothing for a prefetch to fetch),
    /// the candidates the plan set aside are read again and counted as made
    /// readable; a key removed meanwhile reads as gone and counts for
    /// nothing; values already read are not read again; with the set-aside
    /// keys given, no other candidate is read; without them, every candidate
    /// without a value is.
    #[test]
    fn set_aside_candidates_are_read_again() {
        use vci_store::KeyHint;
        let store = crate::store::mem::MemStore::new();
        let id = "src/a.test.ts";
        for (issued, sk) in [(1, "aa"), (2, "bb"), (3, "cc"), (4, "dd")] {
            let hint = KeyHint { issued, tree: None };
            let envelope = format!("{{\"n\":{issued}}}");
            store
                .put_for_test(id, "0123456789abcdef", sk, Some(&hint), envelope.as_bytes())
                .unwrap();
        }
        // The two newest read (the older of them then unreadable), the two
        // oldest set aside.
        let mut listed = store.list_units(&[id]).unwrap().remove(0);
        assert_eq!(listed.len(), 4);
        let mut set_aside = SetAside::new();
        for (i, c) in listed.iter_mut().enumerate() {
            if i < 2 {
                c.mark_not_fetched();
                set_aside
                    .entry(id.to_owned())
                    .or_default()
                    .insert(c.key.clone());
            } else {
                store.read_values(&mut [c]).unwrap();
            }
        }
        listed[2].set_error("a blob missing");
        let gone = listed[1].clone();
        assert_eq!(store.remove(vec![gone.clone()]).unwrap().len(), 1);
        let by_id = BTreeMap::from([(id.to_owned(), listed)]);
        let mut current = BTreeMap::new();
        let read = |only, current: &mut BTreeMap<String, Vec<StoredEnvelope>>| {
            read_again(&store, &[id], only, &BTreeSet::new(), &by_id, current, 2)
        };
        assert_eq!(
            read_again(
                &store,
                &[],
                Some(&set_aside),
                &BTreeSet::new(),
                &by_id,
                &mut current,
                2
            ),
            0
        );
        assert!(current.is_empty());
        assert_eq!(read(Some(&set_aside), &mut current), 1);
        let states = |current: &BTreeMap<String, Vec<StoredEnvelope>>| -> Vec<String> {
            current[id]
                .iter()
                .map(|c| format!("{:?}", c.state()))
                .collect()
        };
        assert_eq!(
            states(&current),
            [
                format!("{:?}", ValueState::Read(b"{\"n\":1}")),
                format!("{:?}", ValueState::Unreadable(vci_store::GONE)),
                format!("{:?}", ValueState::Unreadable("a blob missing")),
                format!("{:?}", ValueState::Read(b"{\"n\":4}")),
            ]
        );
        assert_eq!(current[id][1].key, gone.key);
        // From what was last read, every candidate without a value: the
        // unreadable one reads now, the gone one is still gone.
        assert_eq!(read(None, &mut current), 1);
        assert_eq!(
            states(&current)[1..3],
            [
                format!("{:?}", ValueState::Unreadable(vci_store::GONE)),
                format!("{:?}", ValueState::Read(b"{\"n\":3}")),
            ]
        );
        assert_eq!(read(None, &mut current), 0);
    }

    /// The signer id the plan compares the key's signer segment with is
    /// derived from the SSHSIG verification's `SHA256:` fingerprint, and is
    /// `keys::signer_id` of the same key blob (both are SHA-256 of it).
    #[test]
    fn signer_id_follows_from_the_fingerprint() {
        use base64::Engine as _;
        use sha2::Digest as _;
        let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 0123456789abcdef0123456789abcdef";
        let digest = sha2::Sha256::digest(blob);
        let fp = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
        );
        assert_eq!(
            signer_id_of_fingerprint(&fp).as_deref(),
            Some(crate::keys::signer_id(blob).as_str())
        );
        assert_eq!(signer_id_of_fingerprint("MD5:aa:bb"), None);
        assert_eq!(signer_id_of_fingerprint("SHA256:AAAA"), None);
        assert_eq!(signer_id_of_fingerprint("oidc repo:a/b"), None);
    }

    /// An object is kept only under the id its bytes hash to, decoded by
    /// the kind byte inside them (a candidate expecting another kind fails),
    /// counted against the verdict-object cap unless it is a state object,
    /// and asked of the store once a candidate names it (a store without
    /// objects answers with its error).
    #[test]
    fn objects_are_checked_by_id_kind_and_cap() {
        use std::sync::atomic::Ordering;
        let loader = ObjectLoader::default();
        let timers = Timers::default();
        let store = crate::store::mem::MemStore::new();
        let tables = Tables {
            waivers: vec!["rails:net".into()],
            env_names: vec![],
            externals: vec![],
        };
        let bytes = tables.encode().unwrap();
        let id = hex32(&object_id(&bytes));
        loader.insert(ObjectKind::Tables, &id, &bytes);
        assert_eq!(
            loader.tables(&store, &timers, &id).unwrap().waivers,
            tables.waivers
        );
        let e = loader.hdr(&store, &timers, &id).unwrap_err();
        assert!(e.what.contains("is of another kind"), "{e:?}");
        assert_eq!(e.actual, "a tables object");
        // Under a wrong id: corrupt, whatever the bytes.
        let wrong = hex32(&[7; 32]);
        loader.insert(ObjectKind::Tables, &wrong, &bytes);
        let e = loader.tables(&store, &timers, &wrong).unwrap_err();
        assert!(
            e.what.contains("corrupt") && e.actual.contains(&id),
            "{e:?}"
        );
        // Bytes that do not decode under their own id: malformed.
        let junk = b"vo\x02\x01junk";
        let jid = hex32(&object_id(junk));
        loader.insert(ObjectKind::Tables, &jid, junk);
        let e = loader.tables(&store, &timers, &jid).unwrap_err();
        assert!(e.what.contains("malformed"), "{e:?}");
        // An id no round named: asked of the store now, which keeps none.
        let missing = hex32(&[9; 32]);
        let e = loader.tables(&store, &timers, &missing).unwrap_err();
        assert!(e.what.contains("cannot be read from the store"), "{e:?}");
        assert!(e.actual.contains("format-3 objects"), "{e:?}");
        let e = loader.tables(&store, &timers, "nope").unwrap_err();
        assert!(e.actual.contains("64 lowercase hex"), "{e:?}");
        // The cap: a verdict object past it is not kept, and the candidate
        // naming it is counted; a state object is outside the cap.
        let sb = Shape::default().encode().unwrap();
        let sid = hex32(&object_id(&sb));
        loader.lock().verdict_bytes = VERDICT_OBJECT_BYTES - sb.len() + 1;
        loader.insert(ObjectKind::Shape, &sid, &sb);
        let e = loader.shape(&store, &timers, &sid).unwrap_err();
        assert!(e.past_cap && e.what.contains("not loaded"), "{e:?}");
        assert_eq!(loader.past_cap.load(Ordering::Relaxed), 1);
        let stb = State::default().encode().unwrap();
        let stid = hex32(&object_id(&stb));
        loader.insert(ObjectKind::State, &stid, &stb);
        assert!(matches!(
            loader.lock().by_id.get(&stid),
            Some(Ok(Object::State(_)))
        ));
        assert_eq!(loader.lock().loaded, [0, 1, 0, 1]);
        // An unavailable object is replaced by a later load; a loaded one
        // stays.
        loader.lock().verdict_bytes = 0;
        loader.insert(ObjectKind::Shape, &sid, &sb);
        assert!(loader.shape(&store, &timers, &sid).is_ok());
        loader.insert(ObjectKind::Shape, &sid, b"vo\x03\x01junk");
        assert!(loader.shape(&store, &timers, &sid).is_ok());
        assert_eq!(loader.lock().verdict_bytes, sb.len());
    }

    /// A round's candidates name their run's objects once each (a run of
    /// 1,000 units names its one shape 1,000 times): each `(kind, id)` is
    /// hashed and decoded once, at its first place in the candidate order,
    /// and a later round naming it again decodes nothing. An id named under
    /// two kinds is still tried under each (the kind byte inside decides
    /// which loads), and an object past the cap at its first place stays
    /// out at its repeats.
    #[test]
    fn objects_named_by_many_candidates_are_decoded_once() {
        use vci_store::conformance::scenarios::Run3;
        let s = crate::store::mem::MemStore::new().objects(true);
        let run = Run3::build(&["src/a.ts", "src/b.ts"]);
        s.put_objects(&run.new_objects()).unwrap();
        let id = |i: usize| hex32(&object_id(&run.objects[i].1));
        let (hdr, tables, shape) = (id(0), id(1), id(2));
        let mut wanted = Vec::new();
        for _ in 0..1000 {
            wanted.push((ObjectKind::Hdr, hdr.clone()));
            wanted.push((ObjectKind::Tables, tables.clone()));
            wanted.push((ObjectKind::Shape, shape.clone()));
        }
        let timers = Timers::default();
        let loader = ObjectLoader::default();
        let reads = s.object_reads();
        loader.load(&s, &timers, &wanted);
        assert_eq!(s.object_reads(), reads + 1, "one read for the round");
        assert_eq!(loader.lock().decodes, 3);
        assert_eq!(loader.lock().loaded, [1, 1, 1, 0]);
        assert!(loader.hdr(&s, &timers, &hdr).is_ok());
        assert!(loader.tables(&s, &timers, &tables).is_ok());
        assert!(loader.shape(&s, &timers, &shape).is_ok());
        loader.load(&s, &timers, &wanted);
        assert_eq!(loader.lock().decodes, 3, "loaded already: nothing decoded");
        assert_eq!(s.object_reads(), reads + 1, "nor read");

        // The tables object named as a hdr first (a decode failure kept),
        // then as tables: tried under both kinds, once each.
        let loader = ObjectLoader::default();
        let twice = [
            (ObjectKind::Hdr, tables.clone()),
            (ObjectKind::Hdr, tables.clone()),
            (ObjectKind::Tables, tables.clone()),
            (ObjectKind::Tables, tables.clone()),
        ];
        loader.load(&s, &timers, &twice);
        assert_eq!(loader.lock().decodes, 2);
        assert!(loader.tables(&s, &timers, &tables).is_ok());

        // The cap decided at the shape's first place holds at its repeats.
        let loader = ObjectLoader::default();
        let shape_len = run.objects[2].1.len();
        loader.lock().verdict_bytes = VERDICT_OBJECT_BYTES - shape_len + 1;
        loader.load(
            &s,
            &timers,
            &[
                (ObjectKind::Shape, shape.clone()),
                (ObjectKind::Shape, shape.clone()),
            ],
        );
        assert_eq!(loader.lock().decodes, 1);
        let e = loader.shape(&s, &timers, &shape).unwrap_err();
        assert!(e.past_cap, "{e:?}");
    }

    /// Decoding each `(kind, id)` once keeps what an insert at every place
    /// of the round would keep: the same objects, bytes and counts, and for
    /// an id that fails under every kind it is named with, the reason of its
    /// last place. A shape past the cap at its first place, then named as
    /// tables, then as a shape again, stays "not loaded" past the cap (not
    /// the tables decode failure of its middle place), and its candidate is
    /// counted.
    #[test]
    fn a_round_keeps_what_an_insert_at_every_place_keeps() {
        use std::sync::atomic::Ordering;
        use vci_store::conformance::scenarios::Run3;
        let s = crate::store::mem::MemStore::new().objects(true);
        let run = Run3::build(&["src/a.ts", "src/b.ts"]);
        s.put_objects(&run.new_objects()).unwrap();
        let timers = Timers::default();
        let objs: Vec<(String, Vec<u8>)> = (0..3)
            .map(|i| {
                (
                    hex32(&object_id(&run.objects[i].1)),
                    run.objects[i].1.clone(),
                )
            })
            .collect();
        let shape = objs[2].0.clone();
        let shape_len = objs[2].1.len();
        let total: usize = objs.iter().map(|(_, b)| b.len()).sum();

        let loader = ObjectLoader::default();
        loader.lock().verdict_bytes = VERDICT_OBJECT_BYTES - shape_len + 1;
        loader.load(
            &s,
            &timers,
            &[
                (ObjectKind::Shape, shape.clone()),
                (ObjectKind::Tables, shape.clone()),
                (ObjectKind::Shape, shape.clone()),
            ],
        );
        assert_eq!(loader.lock().decodes, 2);
        let e = loader.shape(&s, &timers, &shape).unwrap_err();
        assert!(e.past_cap && e.what.contains("not loaded"), "{e:?}");
        assert_eq!(loader.past_cap.load(Ordering::Relaxed), 1);

        // Every round of three places over the three ids under the three
        // verdict kinds, from caps that refuse none, some or all of them.
        type Kept = (
            Vec<(String, Result<ObjectKind, ObjectUnavailable>)>,
            usize,
            [usize; 4],
        );
        let kept = |l: &ObjectLoader| -> Kept {
            let c = l.lock();
            let mut by_id: Vec<_> = c
                .by_id
                .iter()
                .map(|(id, r)| {
                    (
                        id.clone(),
                        r.as_ref().map(Object::kind).map_err(Clone::clone),
                    )
                })
                .collect();
            by_id.sort_by(|a, b| a.0.cmp(&b.0));
            (by_id, c.verdict_bytes, c.loaded)
        };
        let places: Vec<(ObjectKind, usize)> =
            [ObjectKind::Hdr, ObjectKind::Tables, ObjectKind::Shape]
                .into_iter()
                .flat_map(|k| (0..3).map(move |i| (k, i)))
                .collect();
        let starts = [
            0,
            VERDICT_OBJECT_BYTES - total,
            VERDICT_OBJECT_BYTES - shape_len + 1,
            VERDICT_OBJECT_BYTES - 1,
        ];
        let mut rounds = 0;
        for a in &places {
            for b in &places {
                for c in &places {
                    let wanted: Vec<(ObjectKind, String)> = [a, b, c]
                        .iter()
                        .map(|(k, i)| (*k, objs[*i].0.clone()))
                        .collect();
                    for start in starts {
                        let once = ObjectLoader::default();
                        once.lock().verdict_bytes = start;
                        once.load(&s, &timers, &wanted);
                        let every = ObjectLoader::default();
                        every.lock().verdict_bytes = start;
                        for (k, i) in [a, b, c] {
                            every.insert(*k, &objs[*i].0, &objs[*i].1);
                        }
                        assert_eq!(kept(&once), kept(&every), "{wanted:?} from {start}");
                        rounds += 1;
                    }
                }
            }
        }
        assert_eq!(rounds, 729 * 4);
    }

    /// A plan's first boot hint: a read candidate whose tables object lists
    /// a native library (`native:<file>`) names one; a candidate whose
    /// tables list none, whose tables are not loaded, or that was not read
    /// as a frame does not.
    #[test]
    fn a_tables_object_listing_a_native_library_is_the_boot_hint() {
        let loader = ObjectLoader::default();
        let tables = |names: &[&str]| Tables {
            waivers: vec![],
            env_names: vec![],
            externals: names
                .iter()
                .map(|n| vci_core::External {
                    name: (*n).into(),
                    version: "1".into(),
                })
                .collect(),
        };
        let mut ids = Vec::new();
        for t in [
            tables(&["native:libvips.42.dylib", "rack"]),
            tables(&["rack"]),
        ] {
            let bytes = t.encode().unwrap();
            let id = hex32(&object_id(&bytes));
            loader.insert(ObjectKind::Tables, &id, &bytes);
            ids.push(id);
        }
        let cand = |key: &str| StoredEnvelope {
            target: "t".into(),
            key: key.into(),
            test_key: String::new(),
            signer: String::new(),
            storage_key: String::new(),
            issued: None,
            tree: None,
            bytes: vec![],
            error: None,
        };
        {
            let mut c = loader.lock();
            c.tables_by_key.insert("vips".into(), ids[0].clone());
            c.tables_by_key.insert("plain".into(), ids[1].clone());
            c.tables_by_key.insert("unloaded".into(), hex32(&[5; 32]));
        }
        let (vips, plain, unloaded, unread) = (
            cand("vips"),
            cand("plain"),
            cand("unloaded"),
            cand("unread"),
        );
        assert!(loader.names_native_library([&plain, &vips].into_iter()));
        assert!(!loader.names_native_library([&plain, &unloaded, &unread].into_iter()));
        assert!(!loader.names_native_library(std::iter::empty()));
    }

    /// The `entry:` text of a format-3 candidate whose observed root is not
    /// the signed one: from the run's state object, each entry whose
    /// attested value (any of them, when the run saw several) is not the
    /// observed one, labelled unsigned; without it, the entries whose kind
    /// or exec bit changed, else one line saying the entries changed; a
    /// state object that does not list a path says so. Never empty.
    /// [`entry_mismatches`] of a manifest of observed entries against the
    /// attested root `"root"`.
    fn mismatches_of(
        set: &[ShapeEntry],
        m: &InputManifest,
        state: Option<&State>,
    ) -> Vec<Mismatch> {
        let sorted: Vec<&InputEntry> = m.entries.iter().collect();
        entry_mismatches(set, &sorted, state, "root", &m.root())
    }

    #[test]
    fn entry_text_from_the_state_object_or_without_it() {
        let path = |p: &str| RepoPath::new(p).unwrap();
        let file = |p: &str, hash: &str| InputEntry {
            path: path(p),
            kind: EntryKind::File,
            exec: false,
            size: 3,
            hash: hash.into(),
        };
        let set: Vec<ShapeEntry> = ["a.txt", "b.txt"]
            .iter()
            .map(|p| ShapeEntry {
                path: path(p),
                kind: EntryKind::File,
                exec: false,
            })
            .collect();
        let observed = InputManifest {
            entries: vec![file("a.txt", "aa"), file("b.txt", "bb")],
            externals: vec![],
            env: vec![],
        };
        let state = State {
            entries: vec![
                file("a.txt", "aa"),
                file("b.txt", "b0"),
                file("b.txt", "b1"),
            ],
        };
        let got = mismatches_of(&set, &observed, Some(&state));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].what, "entry:b.txt");
        assert_eq!(
            got[0].expected,
            format!(
                "file exec=false size=3 blake3=b0 or file exec=false size=3 blake3=b1 ({UNSIGNED_LABEL})"
            )
        );
        assert_eq!(got[0].actual, "file exec=false size=3 blake3=bb");
        let got = mismatches_of(&set, &observed, None);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].what, "entry: changed (attested hash not loaded)");
        assert_eq!(got[0].expected, "input root root");
        assert!(
            got[0]
                .actual
                .starts_with(&format!("input root {}", observed.root()))
        );
        let mut gone = observed.clone();
        gone.entries[1] = InputEntry::absent(path("b.txt"));
        let got = mismatches_of(&set, &gone, None);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].what, "entry:b.txt");
        assert_eq!(
            got[0].expected,
            "file exec=false changed (attested hash not loaded)"
        );
        assert_eq!(got[0].actual, "absent");
        let got = mismatches_of(&set, &gone, Some(&State::default()));
        assert_eq!(got.len(), 2);
        assert!(
            got[0].expected.contains("does not list the path"),
            "{got:?}"
        );
        assert!(got.iter().all(|m| m.what.starts_with("entry:")));
    }

    /// The verdicts' one batch of objects per round names and loads no
    /// state object, and asks the store for no column: only the units that
    /// run need one, after the verdicts, so a plan that skips everything
    /// reads none (2.10; 2.9.0 asked for every candidate's column per round
    /// and loaded up to 16 state objects during the verdicts).
    #[test]
    fn the_verdict_objects_load_names_no_state_object() {
        use vci_store::conformance::scenarios::Run3;
        use vci_store::{KeyHint, NewAttestation};
        let s = crate::store::mem::MemStore::new().objects(true);
        let run = Run3::build(&["src/a.ts", "src/b.ts"]);
        s.put_objects(&run.new_objects()).unwrap();
        let signer = "2".repeat(16);
        let mut stored = Vec::new();
        for (i, unit) in ["src/a.ts", "src/b.ts"].iter().enumerate() {
            let (bytes, columns) = run.record(unit, 1, 1);
            let hint = KeyHint {
                issued: 10 + i as i64,
                tree: None,
            };
            let att = NewAttestation::for_test(unit, &signer, "ab", Some(&hint), &bytes)
                .with_columns(&columns);
            let mut e = s.put(&att).unwrap();
            e.set_value(bytes);
            stored.push(e);
        }
        let objects = ObjectLoader::default();
        let timers = Timers::default();
        preload_objects(&s, &objects, &timers, stored.iter(), None);
        assert_eq!(s.columns_calls(), 0, "no columns call");
        assert_eq!(s.object_reads(), 1, "one batch of verdict objects");
        let c = objects.lock();
        assert_eq!(c.loaded[3], 0, "no state object");
        assert!(c.loaded[2] == 1, "the shape: {:?}", c.loaded);
        assert!(!c.by_id.contains_key(&run.ids.state));
    }

    /// The pass after the verdicts loads the state objects most wanted
    /// first, in one `get_objects`, within the budget's count (the rest
    /// over the budget, never asked for) and bytes (the first that does not
    /// fit, and every one after it, over the budget); one the store does
    /// not hold expired; nothing asked with a budget of none.
    #[test]
    fn state_objects_load_most_wanted_first_within_the_budget() {
        use vci_store::conformance::scenarios::Run3;
        let s = crate::store::mem::MemStore::new().objects(true);
        let one = Run3::build(&["src/a.ts"]);
        let two = Run3::build(&["src/b.ts", "src/c.ts"]);
        s.put_objects(&one.new_objects()).unwrap();
        s.put_objects(&two.new_objects()).unwrap();
        let gone = "e".repeat(64);
        let ids = vec![one.ids.state.clone(), gone.clone(), two.ids.state.clone()];
        let len = |r: &Run3| r.objects[3].1.len();
        let kind = |l: &HashMap<String, StateLoad>, id: &str| match l.get(id) {
            Some(StateLoad::Loaded(_)) => "loaded",
            Some(StateLoad::Expired) => "expired",
            Some(StateLoad::OverBudget) => "over",
            Some(StateLoad::Unavailable) => "unavailable",
            None => "none",
        };
        let big = StateBudget {
            objects: 8,
            bytes: 1 << 20,
        };
        let reads = s.object_reads();
        let loader = ObjectLoader::default();
        let l = loader.load_states(&s, &ids, big);
        assert_eq!(s.object_reads(), reads + 1, "one get_objects");
        assert_eq!(
            [kind(&l, &ids[0]), kind(&l, &gone), kind(&l, &ids[2])],
            ["loaded", "expired", "loaded"]
        );
        assert_eq!(loader.lock().state_bytes, len(&one) + len(&two));
        assert_eq!(loader.lock().loaded[3], 2);

        let loader = ObjectLoader::default();
        let l = loader.load_states(&s, &ids, StateBudget { objects: 1, ..big });
        assert_eq!(s.object_reads(), reads + 2);
        assert_eq!(
            [kind(&l, &ids[0]), kind(&l, &gone), kind(&l, &ids[2])],
            ["loaded", "over", "over"],
            "past the count: never asked for"
        );

        let loader = ObjectLoader::default();
        let l = loader.load_states(
            &s,
            &[two.ids.state.clone(), one.ids.state.clone()],
            StateBudget {
                objects: 8,
                bytes: len(&two) - 1,
            },
        );
        assert_eq!(
            [kind(&l, &two.ids.state), kind(&l, &one.ids.state)],
            ["over", "over"],
            "the first that does not fit, and every one after it"
        );
        assert_eq!(loader.lock().state_bytes, 0);

        let loader = ObjectLoader::default();
        let before = s.object_reads();
        let l = loader.load_states(&s, &ids, StateBudget { objects: 0, ..big });
        assert_eq!(s.object_reads(), before, "a budget of none asks nothing");
        assert!(ids.iter().all(|id| kind(&l, id) == "over"));
    }

    /// Two runs' state objects in a store with objects, their ids, and a
    /// name for what became of each.
    fn two_states() -> (crate::store::mem::MemStore, [String; 2], [usize; 2]) {
        use vci_store::conformance::scenarios::Run3;
        let s = crate::store::mem::MemStore::new().objects(true);
        let one = Run3::build(&["src/a.ts"]);
        let two = Run3::build(&["src/b.ts", "src/c.ts"]);
        s.put_objects(&one.new_objects()).unwrap();
        s.put_objects(&two.new_objects()).unwrap();
        (
            s,
            [one.ids.state.clone(), two.ids.state.clone()],
            [one.objects[3].1.len(), two.objects[3].1.len()],
        )
    }

    fn load_kind(l: &HashMap<String, StateLoad>, id: &str) -> &'static str {
        match l.get(id) {
            Some(StateLoad::Loaded(_)) => "loaded",
            Some(StateLoad::Expired) => "expired",
            Some(StateLoad::OverBudget) => "over",
            Some(StateLoad::Unavailable) => "unavailable",
            None => "none",
        }
    }

    /// 2.10.0: `plan_states_mib` bounds what is read, in order: with none,
    /// nothing is asked, sized or read; with room for the first state
    /// object only, the second is never read. 2.10's first cut read every
    /// object within the count in one `get_objects` (and fetched them on a
    /// lazy store), then dropped what did not fit, so a plan held
    /// `plan_states` x 16 MiB whatever `plan_states_mib` said.
    #[test]
    fn state_objects_are_read_within_the_byte_budget() {
        let (s, ids, len) = two_states();
        let (reads, sized) = (s.object_reads(), s.size_asks());
        let loader = ObjectLoader::default();
        let l = loader.load_states(
            &s,
            &ids,
            StateBudget {
                objects: 8,
                bytes: 0,
            },
        );
        assert_eq!(
            (s.object_reads(), s.size_asks()),
            (reads, sized),
            "no byte: nothing asked"
        );
        assert_eq!(
            [load_kind(&l, &ids[0]), load_kind(&l, &ids[1])],
            ["over", "over"]
        );

        let answered = s.object_bytes();
        let loader = ObjectLoader::default();
        let l = loader.load_states(
            &s,
            &ids,
            StateBudget {
                objects: 8,
                bytes: len[0],
            },
        );
        assert_eq!(
            [load_kind(&l, &ids[0]), load_kind(&l, &ids[1])],
            ["loaded", "over"]
        );
        assert_eq!(
            s.object_bytes() - answered,
            len[0],
            "only what fits is read"
        );
        assert_eq!(loader.lock().state_bytes, len[0]);
    }

    /// 2.10.0: a state object the store holds but cannot answer (a value
    /// that is not base64) is unavailable, and its text stays; only one the
    /// store says it does not hold is expired. 2.10's first cut called
    /// every object `get_objects` left out expired.
    #[test]
    fn an_unreadable_state_object_is_unavailable_not_expired() {
        let (s, ids, _) = two_states();
        s.make_unreadable(&ids[0]);
        let gone = "e".repeat(64);
        let loader = ObjectLoader::default();
        let l = loader.load_states(
            &s,
            &[ids[0].clone(), gone.clone(), ids[1].clone()],
            StateBudget {
                objects: 8,
                bytes: 1 << 20,
            },
        );
        assert_eq!(
            [
                load_kind(&l, &ids[0]),
                load_kind(&l, &gone),
                load_kind(&l, &ids[1])
            ],
            ["unavailable", "expired", "loaded"]
        );
    }

    /// 2.10.0: the runs asked which state object they wrote are only the
    /// ones whose state objects the budget can load, best first: the run
    /// that holds the most units' best candidates (the one `vci explain`'s
    /// reason names, over a run with more candidates or a lower state id),
    /// then the most candidates, then the newest. 2.10's first cut asked
    /// for every candidate's run (3 ms a run on vex's store) and loaded the
    /// state objects by how many candidates named them, then by id, so
    /// `vci explain` could spend its budget on other candidates and say
    /// "over the plan's budget" for the one its reason names.
    #[test]
    fn only_the_runs_the_budget_can_load_are_asked_the_best_candidates_first() {
        use vci_store::conformance::scenarios::Run3;
        use vci_store::{KeyHint, NewAttestation};
        let s = crate::store::mem::MemStore::new().objects(true);
        let run = Run3::build(&["src/a.ts"]);
        let signer = "2".repeat(16);
        // (unit, issued, state id): B's candidates from four runs, its best
        // from the run whose state id is the highest; A's and C's from one
        // run (two candidates, no best).
        let rows = [
            ("src/b.ts", 10, "1"),
            ("src/b.ts", 11, "2"),
            ("src/b.ts", 12, "3"),
            ("src/b.ts", 13, "4"),
            ("src/a.ts", 20, "5"),
            ("src/c.ts", 20, "5"),
        ];
        let mut stored = Vec::new();
        for (i, (unit, issued, state)) in rows.iter().enumerate() {
            let (bytes, mut columns) = run.record(unit, 1, 1);
            columns.state_obj = Some(state.repeat(64));
            let hint = KeyHint {
                issued: *issued,
                tree: None,
            };
            let sk = format!("{i:02x}");
            let att = NewAttestation::for_test(unit, &signer, &sk, Some(&hint), &bytes)
                .with_columns(&columns);
            stored.push(s.put(&att).unwrap());
        }
        let cands = |best: &[usize]| -> Vec<RunCandidate<'_>> {
            stored
                .iter()
                .enumerate()
                .map(|(k, e)| RunCandidate {
                    record: e,
                    shape: &run.ids.shape,
                    best: best.contains(&k),
                })
                .collect()
        };
        let budget = |objects| StateBudget {
            objects,
            bytes: 1 << 20,
        };

        // `vci explain` of B: B's best candidate (the fourth) first.
        let asked_before = s.column_records();
        let got = ask_state_objects(&s, &cands(&[3]), budget(1)).unwrap();
        assert_eq!(got.ids, vec!["4".repeat(64)]);
        assert_eq!((got.runs, got.runs_asked), (5, 1));
        assert_eq!(
            s.column_records() - asked_before,
            1,
            "only the best candidate's run is asked"
        );
        assert_eq!(got.asked, [false, false, false, true, false, false]);
        assert_eq!(got.named[3].as_deref(), Some("4".repeat(64).as_str()));
        assert!(
            got.named
                .iter()
                .enumerate()
                .all(|(k, n)| k == 3 || n.is_none())
        );

        // Room for two: then the run with two candidates.
        let got = ask_state_objects(&s, &cands(&[3]), budget(2)).unwrap();
        assert_eq!(got.ids, vec!["4".repeat(64), "5".repeat(64)]);
        assert_eq!(got.runs_asked, 2);

        // A plan: every candidate is a unit's best; the run with two units
        // first, then the newest.
        let got = ask_state_objects(&s, &cands(&[0, 1, 2, 3, 4, 5]), budget(3)).unwrap();
        assert_eq!(
            got.ids,
            vec!["5".repeat(64), "4".repeat(64), "3".repeat(64)]
        );

        // B's best candidate's run wrote no state object: the next runs are
        // asked, twice as many, and the first state object named is loaded
        // first.
        let (bytes, mut columns) = run.record("src/d.ts", 1, 1);
        columns.state_obj = None;
        let hint = KeyHint {
            issued: 30,
            tree: None,
        };
        let none = s
            .put(
                &NewAttestation::for_test("src/d.ts", &signer, "06", Some(&hint), &bytes)
                    .with_columns(&columns),
            )
            .unwrap();
        let mut with_none = cands(&[]);
        with_none.push(RunCandidate {
            record: &none,
            shape: &run.ids.shape,
            best: true,
        });
        let got = ask_state_objects(&s, &with_none, budget(1)).unwrap();
        assert_eq!((got.runs, got.runs_asked), (6, 3));
        assert_eq!(got.ids[0], "5".repeat(64));
        assert!(got.asked[6] && got.named[6].is_none());

        // A budget of no object or no byte asks nothing.
        let calls = s.columns_calls();
        for b in [
            budget(0),
            StateBudget {
                objects: 8,
                bytes: 0,
            },
        ] {
            let got = ask_state_objects(&s, &cands(&[3]), b).unwrap();
            assert!(got.ids.is_empty() && got.asked.iter().all(|a| !a));
            assert_eq!((got.runs, got.runs_asked), (5, 0));
        }
        assert_eq!(s.columns_calls(), calls, "nothing asked");
    }

    /// A store with listing columns names a record's run's state object by
    /// its `state_obj` column, in one `columns` call for every record
    /// (none for a column that names none).
    #[test]
    fn a_runs_state_object_is_named_by_the_records_column() {
        use vci_store::conformance::scenarios::Run3;
        use vci_store::{NewAttestation, RunOf};
        let s = crate::store::mem::MemStore::new().objects(true);
        let run = Run3::build(&["src/a.ts"]);
        let signer = "2".repeat(16);
        let mut stored = Vec::new();
        for (i, unit) in ["src/a.ts", "src/b.ts", "src/c.ts"].iter().enumerate() {
            let (bytes, mut columns) = run.record(unit, 1, 1);
            if i == 1 {
                columns.state_obj = None;
            }
            let att =
                NewAttestation::for_test(unit, &signer, "ab", None, &bytes).with_columns(&columns);
            stored.push(s.put(&att).unwrap());
        }
        let runs: Vec<RunOf<'_>> = stored
            .iter()
            .map(|e| RunOf {
                record: e,
                shape: &run.ids.shape,
            })
            .collect();
        assert_eq!(
            s.run_state_objects(&runs).unwrap(),
            vec![
                Some(run.ids.state.clone()),
                None,
                Some(run.ids.state.clone())
            ]
        );
        assert_eq!(s.columns_calls(), 1);
    }

    /// The `entry:` texts the verdicts give a format-3 candidate without
    /// its run's state object are the ones the pass after them can name;
    /// when it cannot, it says why after `attested hash not loaded`, in
    /// both forms (the one line for every entry, and an entry whose kind
    /// changed), and touches nothing else.
    #[test]
    fn a_text_without_the_attested_hash_says_why() {
        let path = |p: &str| RepoPath::new(p).unwrap();
        let set = vec![ShapeEntry {
            path: path("b.txt"),
            kind: EntryKind::File,
            exec: false,
        }];
        let file = InputManifest {
            entries: vec![InputEntry {
                path: path("b.txt"),
                kind: EntryKind::File,
                exec: false,
                size: 3,
                hash: "bb".into(),
            }],
            externals: vec![],
            env: vec![],
        };
        let gone = InputManifest {
            entries: vec![InputEntry::absent(path("b.txt"))],
            ..file.clone()
        };
        let failure = |m: &InputManifest| Failure {
            check: "inputs",
            rank: 15,
            details: mismatches_of(&set, m, None)
                .into_iter()
                .map(|m| Detail {
                    what: m.what,
                    expected: m.expected,
                    actual: m.actual,
                })
                .collect(),
        };
        let mut one = failure(&file);
        let mut kind = failure(&gone);
        assert!(hash_not_loaded(&one) && hash_not_loaded(&kind));
        say_why_not_loaded(&mut one, STATE_EXPIRED);
        say_why_not_loaded(&mut kind, OVER_BUDGET);
        assert_eq!(
            one.summary(),
            "inputs: entry: changed (attested hash not loaded: state expired)"
        );
        assert_eq!(one.details[0].expected, "input root root");
        assert_eq!(kind.summary(), "inputs: entry:b.txt");
        assert_eq!(
            kind.details[0].expected,
            "file exec=false changed (attested hash not loaded: over the plan's budget)"
        );
        assert_eq!(kind.details[0].actual, "absent");
        assert!(!hash_not_loaded(&one), "said once");
        let named = Failure::one("inputs", 15, "entry:b.txt", "file", "file");
        assert!(!hash_not_loaded(&named));
        let other = Failure::one(
            "statement",
            4,
            "entry: changed (attested hash not loaded)",
            "",
            "",
        );
        assert!(!hash_not_loaded(&other), "an inputs failure only");
    }

    /// The text plan's summary before its last line: the inputs that made
    /// the most units run (a unit once per input, for each of its inputs,
    /// from its best failure, `inputs` or `global-inputs`), most first and
    /// ties by path, at most `top`, then the units whose changed input
    /// could not be named; nothing from skipped units or other checks, and
    /// no lines at all when no unit runs on its inputs.
    #[test]
    fn the_text_plan_sums_up_the_inputs_that_made_units_run() {
        let unit = |id: &str, skip: bool, failure: Option<Failure>| FileVerdict {
            test_id: id.into(),
            file: id.into(),
            project: String::new(),
            skip,
            reason: String::new(),
            libraries: Libraries::Exact,
            rails_inputs: None,
            by: None,
            candidates: failure
                .iter()
                .map(|f| Candidate {
                    info: CandidateInfo::default(),
                    failure: Some(f.clone()),
                })
                .collect(),
            best: failure.as_ref().map(|_| 0),
            project_idx: 0,
        };
        let entries = |check: &'static str, paths: &[&str]| Failure {
            check,
            rank: 15,
            details: paths
                .iter()
                .map(|p| Detail {
                    what: format!("entry:{p}"),
                    expected: String::new(),
                    actual: String::new(),
                })
                .collect(),
        };
        let res = |files: Vec<FileVerdict>| PlanResult {
            base_ref: None,
            base_commit: None,
            run_all: None,
            warnings: vec![],
            projects: vec![],
            files,
            multi: false,
            config: None,
            allowed: None,
            fetch_failed: None,
            store_kind: "git-meta",
            early: None,
        };
        let not_loaded = Failure::one(
            "inputs",
            15,
            "entry: changed (attested hash not loaded: state expired)",
            "",
            "",
        );
        let plan = res(vec![
            unit("a", false, Some(entries("inputs", &["m.rb", "z.rb"]))),
            unit("b", false, Some(entries("inputs", &["m.rb", "m.rb"]))),
            unit(
                "c",
                false,
                Some(entries("global-inputs", &["Gemfile.lock"])),
            ),
            unit("d", false, Some(entries("inputs", &["a.rb"]))),
            unit("e", false, Some(not_loaded)),
            unit("f", true, Some(entries("inputs", &["m.rb"]))),
            unit("g", false, Some(Failure::one("signature", 2, "x", "", ""))),
            unit("h", false, None),
        ]);
        assert_eq!(
            changed_inputs_lines(&plan, 3),
            vec![
                "changed inputs, by the units each made run (top 3 of 4):".to_owned(),
                "  2  m.rb".to_owned(),
                "  1  Gemfile.lock".to_owned(),
                "  1  a.rb".to_owned(),
                "  1  unit(s) ran on changed inputs not named (attested hash not loaded)"
                    .to_owned(),
            ]
        );
        assert_eq!(
            changed_inputs_lines(&plan, 5)[0],
            "changed inputs, by the units each made run:"
        );
        let quiet = res(vec![
            unit("f", true, Some(entries("inputs", &["m.rb"]))),
            unit("h", false, None),
        ]);
        assert!(changed_inputs_lines(&quiet, 5).is_empty());
    }

    /// Candidates are checked newest first since 2.1, but the reason still
    /// names what it named before: the furthest failure, and of several as
    /// far, the last in the store's order.
    #[test]
    fn best_failure_ties_go_to_the_last_in_store_order() {
        let f = |rank, what: &str| Failure::one("inputs", rank, what, "", "");
        let (old, new, sig) = (f(13, "entry:old"), f(13, "entry:new"), f(2, "sig"));
        // Checked newest first: `new` (stored second), `old` (stored first),
        // `sig` (stored third).
        let checked = [(1, &new), (0, &old), (2, &sig)];
        assert_eq!(best_failure(checked).unwrap().details[0].what, "entry:new");
        let checked = [(0, &new), (1, &old), (2, &sig)];
        assert_eq!(best_failure(checked).unwrap().details[0].what, "entry:old");
        assert!(best_failure([]).is_none());
    }

    fn cand(issued: Option<i64>, tree: Option<&str>, sk: u8) -> StoredEnvelope {
        let tk = "aa".repeat(32);
        let signer = "0123456789abcdef";
        let storage = format!("{sk:02x}").repeat(32);
        let key = match issued {
            Some(i) => format!(
                "vci:attestation:{tk}:{signer}:{storage}:{:x}.{}",
                i,
                tree.unwrap_or("-")
            ),
            None => format!("vci:attestation:{tk}:{signer}:{storage}"),
        };
        StoredEnvelope::from_key("path:src/a.test.ts", &key).expect("key")
    }

    /// A unit whose keys all lack a hint still reads every candidate first.
    #[test]
    fn choose_candidates_reads_every_unhinted_key_when_none_is_hinted() {
        let cands = [cand(None, None, 1), cand(None, None, 2)];
        assert_eq!(choose_candidates(&cands, None, None, None), vec![0, 1]);
    }

    /// When a hinted key exists, the first pass picks from the hints and
    /// leaves the unhinted envelopes for a later round.
    #[test]
    fn choose_candidates_leaves_unhinted_keys_when_a_hint_can_pick() {
        let cands = [
            cand(None, None, 1),
            cand(Some(100), None, 2),
            cand(Some(200), Some("0123456789abcdef"), 3),
        ];
        assert_eq!(
            choose_candidates(&cands, Some("0123456789abcdef0000"), None, None),
            vec![2]
        );
        assert_eq!(choose_candidates(&cands, None, None, None), vec![2]);
        assert_eq!(
            choose_candidates(&cands, None, None, Some(&cands[1].key)),
            vec![1]
        );
        // The memo itself may be an unhinted key.
        assert_eq!(
            choose_candidates(&cands, None, None, Some(&cands[0].key)),
            vec![0]
        );
    }

    /// `READ_FIRST` takes the newest hinted keys, not an unhinted one whose
    /// issue time the key does not name.
    #[test]
    fn newest_hinted_first_does_not_fill_a_slot_with_an_unhinted_key() {
        let cands = [
            cand(None, None, 1),
            cand(Some(100), None, 2),
            cand(Some(200), None, 3),
        ];
        assert_eq!(newest_hinted_first(&cands, 2), vec![2, 1]);
        let only_unhinted = [cand(None, None, 1), cand(None, None, 2)];
        assert_eq!(newest_hinted_first(&only_unhinted, 2).len(), 2);
    }

    #[test]
    fn object_loader_enforces_version_isolation_and_native_boot_hint_on_externals_layer() {
        use vci_core::{External, ExternalsLayer, LayerShape};
        use vci_store::NewObject;

        let store = crate::store::mem::MemStore::new().objects(true);
        let ext = ExternalsLayer {
            externals: vec![
                External {
                    name: "native:libvips.42.dylib".into(),
                    version: "1".into(),
                },
                External {
                    name: "rack".into(),
                    version: "3.0.0".into(),
                },
            ],
        };
        let ext_bytes = ext.encode().unwrap();
        let ext_id = hex32(&object_id(&ext_bytes));

        let tables = Tables {
            waivers: vec![],
            env_names: vec![],
            externals: vec![],
        };
        let tables_bytes = tables.encode().unwrap();
        let tables_id = hex32(&object_id(&tables_bytes));

        let layer = LayerShape {
            entries: vec![ShapeEntry {
                path: RepoPath::new("shared/a.ts").unwrap(),
                kind: EntryKind::File,
                exec: false,
            }],
        };
        let layer_bytes = layer.encode().unwrap();
        let layer_id = hex32(&object_id(&layer_bytes));

        let shape = Shape {
            entries: layer.entries.clone(),
            groups: vec![],
        };
        let shape_bytes = shape.encode().unwrap();
        let shape_id = hex32(&object_id(&shape_bytes));

        store
            .put_objects(&[
                NewObject::new(ExternalsLayer::STORAGE_KIND, &ext_bytes),
                NewObject::new(ObjectKind::Tables, &tables_bytes),
                NewObject::new(LayerShape::STORAGE_KIND, &layer_bytes),
                NewObject::new(ObjectKind::Shape, &shape_bytes),
            ])
            .unwrap();

        let loader = ObjectLoader::default();
        let timers = Timers::default();
        assert_eq!(
            *loader.externals_layer(&store, &timers, &ext_id).unwrap(),
            ext
        );
        assert_eq!(*loader.tables(&store, &timers, &tables_id).unwrap(), tables);
        assert_eq!(
            *loader.layer_shape(&store, &timers, &layer_id).unwrap(),
            layer
        );
        assert_eq!(*loader.shape(&store, &timers, &shape_id).unwrap(), shape);

        // Zero version/kind confusion: requesting Tables id as ExternalsLayer or vice versa fails!
        assert!(loader.tables(&store, &timers, &ext_id).is_err());
        assert!(loader.externals_layer(&store, &timers, &tables_id).is_err());
        assert!(loader.shape(&store, &timers, &layer_id).is_err());
        assert!(loader.layer_shape(&store, &timers, &shape_id).is_err());

        // `names_native_library` inspects ExternalsLayer too.
        {
            let mut c = loader.lock();
            c.tables_by_key.insert("k_ext".into(), ext_id.clone());
            c.tables_by_key.insert("k_empty".into(), tables_id.clone());
        }
        let mk = |k: &str| StoredEnvelope {
            target: "t".into(),
            key: k.into(),
            test_key: String::new(),
            signer: String::new(),
            storage_key: String::new(),
            issued: None,
            tree: None,
            bytes: vec![],
            error: None,
        };
        let (c_ext, c_empty) = (mk("k_ext"), mk("k_empty"));
        assert!(loader.names_native_library([&c_ext].into_iter()));
        assert!(!loader.names_native_library([&c_empty].into_iter()));
    }

    #[test]
    fn verdict_objects_of_collects_predicate_v3_layers_and_externals() {
        use vci_core::{Frame, FrameSig, LayerRef, TestResult};

        let hdr = "11".repeat(32);
        let tables = "22".repeat(32);
        let ext = "33".repeat(32);
        let l1 = "44".repeat(32);
        let l2 = "55".repeat(32);
        let own_shape = [0x66u8; 32];
        let v3 = VciPredicateV3 {
            arch_specific: vec![],
            argv: vec!["test".into()],
            cfg_predicates: vec![],
            commit: "a".repeat(40),
            declared_inputs: vec![],
            entries_root: "aa".repeat(32),
            expires_at: "2027-01-01T00:00:00Z".into(),
            ext_layer: Some(ext.clone()),
            hdr: hdr.clone(),
            issued_at: "2026-12-23T00:00:00Z".into(),
            layers: vec![
                LayerRef {
                    shape: l1.clone(),
                    root: "bb".repeat(32),
                },
                LayerRef {
                    shape: l2.clone(),
                    root: "cc".repeat(32),
                },
            ],
            platform_specific: vec![],
            result: TestResult {
                state: "passed".into(),
                tests: 1,
                failed: 0,
                skipped: 0,
                duration_ms: 10,
            },
            tables: tables.clone(),
            tainted: vec![],
            test_id: "t.test.ts".into(),
            tree: None,
            tree_dirty: false,
            waived: vec![],
        };
        let mut digest = BTreeMap::new();
        digest.insert("blake3".into(), "dd".repeat(32));
        let stmt = vci_attest::Statement::new(
            vec![vci_attest::Subject {
                name: "t.test.ts".into(),
                digest,
            }],
            PREDICATE_TYPE_V3,
            serde_json::to_value(&v3).unwrap(),
        );
        let desc = Descriptor {
            shape: own_shape,
            ..Descriptor::default()
        }
        .encode(&Tables::default())
        .unwrap();
        let frame = Frame {
            statement: vci_core::sorted_compact_json(&stmt).unwrap().into_bytes(),
            keyid: String::new(),
            descriptor: desc,
            sig: FrameSig::SshSig(vec![1, 2, 3]),
        };
        let bytes = frame.encode().unwrap().into_bytes();
        let (ids, tbl) = verdict_objects_of(&bytes).unwrap();
        assert_eq!(tbl.as_deref(), Some(ext.as_str()));
        assert_eq!(
            ids,
            vec![
                (ObjectKind::Hdr, hdr),
                (ObjectKind::Tables, tables),
                (ObjectKind::Tables, ext),
                (ObjectKind::Shape, l1),
                (ObjectKind::Shape, l2),
                (ObjectKind::Shape, hex32(&own_shape)),
            ]
        );
    }

    #[test]
    fn verifier_inputs_v3_o1_shared_layer_memoization_and_adversarial_soundness() {
        use std::fs;
        use std::process::Command;
        use std::sync::atomic::Ordering;
        use vci_core::{
            External, ExternalsLayer, Frame, FrameSig, LayerRef, LayerShape, LayeredRun,
            TestResult, UnitInputs,
        };
        use vci_store::NewObject;

        let tmp = tempfile::tempdir().unwrap();
        let root = camino::Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            root.join("vci.toml"),
            "project = \".\"\nadapter = \"node-test\"\n[policy]\nrails_autoload_lookups = true\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("shared")).unwrap();
        fs::create_dir_all(root.join("fixtures")).unwrap();
        fs::create_dir_all(root.join("models")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        for i in 0..80 {
            fs::write(root.join(format!("shared/f{i:03}.js")), format!("// {i}\n")).unwrap();
        }
        fs::write(root.join("fixtures/a.json"), "{}\n").unwrap();
        fs::write(root.join("models/user.rb"), "class User; end\n").unwrap();

        let n_units = 50usize;
        let cache = CheckoutCache::new(&root);
        let mut manifests = Vec::with_capacity(n_units);
        let exts = vec![External {
            name: "pkg-a".into(),
            version: "1.0.0".into(),
        }];
        for u in 0..n_units {
            let tf = format!("tests/u{u:03}.test.js");
            fs::write(root.join(&tf), format!("// unit {u}\n")).unwrap();
            let mut obs = Vec::with_capacity(84);
            for i in 0..80 {
                obs.push((
                    RepoPath::new(&format!("shared/f{i:03}.js")).unwrap(),
                    Observation::Read,
                ));
            }
            obs.push((RepoPath::new("fixtures").unwrap(), Observation::ReadDir));
            obs.push((
                RepoPath::new("models/.vci-autoload").unwrap(),
                Observation::AutoloadDir,
            ));
            obs.push((
                RepoPath::new(".vci-autoload/ghost").unwrap(),
                Observation::AutoloadMiss,
            ));
            obs.push((RepoPath::new(&tf).unwrap(), Observation::Read));
            manifests.push(
                InputManifest::capture_cached(&cache, &obs, exts.clone(), &[], |_| None).unwrap(),
            );
        }

        let units: Vec<UnitInputs<'_>> = manifests
            .iter()
            .map(|m| UnitInputs {
                header: 0,
                group: Some("g"),
                manifest: m,
                waived: &[],
            })
            .collect();
        let layered = LayeredRun::build(&units).unwrap();
        assert_eq!(layered.layers.len(), 1);
        let shared_layer = &layered.layers[0];
        let ext_layer = layered.externals.as_ref().unwrap();
        let tables = &layered.tables[0];

        let put_all = |store: &crate::store::mem::MemStore| {
            store
                .put_objects(&[
                    NewObject::new(ObjectKind::Tables, &tables.bytes),
                    NewObject::new(ExternalsLayer::STORAGE_KIND, &ext_layer.bytes),
                    NewObject::new(LayerShape::STORAGE_KIND, &shared_layer.bytes),
                    NewObject::new(ObjectKind::Shape, &layered.own_shape.bytes),
                ])
                .unwrap();
        };

        let store = crate::store::mem::MemStore::new().objects(true);
        put_all(&store);

        let repo = vci_git::Repo::discover(&root).unwrap();
        let cfg = Config::parse(&fs::read_to_string(root.join("vci.toml")).unwrap()).unwrap();
        let ctx = Ctx::new(repo, root.clone(), cfg).unwrap();
        let allowed = AllowedSigners::parse("").unwrap();
        let ignored = IgnoredChildren::default();

        let make_frame_and_pred = |ui: usize| -> (Frame, VciPredicateV3, String) {
            let rec = &layered.units[ui];
            let desc = rec
                .descriptor
                .encode_with_externals(&tables.value.env_names, &ext_layer.value.externals)
                .unwrap();
            let frame = Frame {
                statement: vec![],
                keyid: String::new(),
                descriptor: desc,
                sig: FrameSig::SshSig(vec![]),
            };
            let p3 = VciPredicateV3 {
                arch_specific: vec![],
                argv: vec![],
                cfg_predicates: vec![],
                commit: "a".repeat(40),
                declared_inputs: vec![],
                entries_root: manifests[ui].entries_root(),
                expires_at: "2027-01-01T00:00:00Z".into(),
                ext_layer: Some(hex32(&ext_layer.id)),
                hdr: "11".repeat(32),
                issued_at: "2026-12-23T00:00:00Z".into(),
                layers: rec
                    .layers
                    .iter()
                    .map(|(id, r)| LayerRef {
                        shape: hex32(id),
                        root: r.clone(),
                    })
                    .collect(),
                platform_specific: vec![],
                result: TestResult {
                    state: "passed".into(),
                    tests: 1,
                    failed: 0,
                    skipped: 0,
                    duration_ms: 5,
                },
                tables: hex32(&tables.id),
                tainted: vec![],
                test_id: format!("tests/u{ui:03}.test.js"),
                tree: None,
                tree_dirty: false,
                waived: vec![],
            };
            (frame, p3, rec.input_root.clone())
        };

        fn make_verifier<'a>(
            ctx: &'a Ctx,
            allowed: &'a AllowedSigners,
            ignored: &'a IgnoredChildren,
            store: &'a dyn AttestationStore,
            objects: &'a ObjectLoader,
            checkout: &'a CheckoutCache,
        ) -> Verifier<'a> {
            Verifier {
                ctx,
                store,
                head_tree: None,
                project: &ctx.projects[0],
                allowed,
                keyless: None,
                now: 0,
                max_ttl: 3600,
                repo_id: "r".into(),
                versions: Default::default(),
                child: Default::default(),
                no_skip_ref: None,
                python_externals: None,
                go_modules: None,
                cargo_lock: None,
                rails_gems: None,
                declared: None,
                natives: std::sync::OnceLock::new(),
                manifests: ManifestLoader::default(),
                objects,
                hdr_checks: Mutex::default(),
                checkout,
                ignored,
                globals: Mutex::default(),
                collisions: Mutex::default(),
                base_checks: Mutex::default(),
                group_cases: Mutex::default(),
                outcomes: Mutex::default(),
                shapes_seen: Mutex::default(),
                globals_by_unit: Mutex::default(),
                inputs_seen: Mutex::default(),
                layer_obs: Mutex::default(),
                layer_tuples: Mutex::default(),
                layer_obs_computes: std::sync::atomic::AtomicUsize::new(0),
                recheck: false,
                timers: Timers::default(),
            }
        }

        let ext_arc = Arc::new(ext_layer.value.clone());

        // 1. O(1) shared-layer verification memoization across all 50 units!
        let objects = ObjectLoader::default();
        let ck = CheckoutCache::new(&root);
        let v = make_verifier(&ctx, &allowed, &ignored, &store, &objects, &ck);
        for ui in 0..n_units {
            let (frame, p3, iroot) = make_frame_and_pred(ui);
            let mut lasting = true;
            let (got_ext, _, diff, _) = v
                .inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting,
                )
                .unwrap();
            assert!(lasting);
            assert!(diff.is_empty());
            assert_eq!(got_ext, exts);
        }
        assert_eq!(
            v.layer_obs_computes.load(Ordering::Relaxed),
            1,
            "shared LayerShape must be observed exactly ONCE across all 50 units"
        );

        // 2. Boundary soundness: adding a file to DirListing fails inputs_v3!
        fs::write(root.join("fixtures/added.json"), "{}\n").unwrap();
        {
            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &store, &objects, &ck);
            let (frame, p3, iroot) = make_frame_and_pred(0);
            let mut lasting = true;
            assert!(
                v.inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting
                )
                .is_err(),
                "adding file to DirListing directory must fail verification"
            );
        }
        fs::remove_file(root.join("fixtures/added.json")).unwrap();

        // 3. Boundary soundness: adding a matching file to AutoloadDir invalidates AutoloadMiss!
        fs::write(root.join("models/ghost.rb"), "class Ghost; end\n").unwrap();
        {
            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &store, &objects, &ck);
            let (frame, p3, iroot) = make_frame_and_pred(0);
            let mut lasting = true;
            assert!(
                v.inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting
                )
                .is_err(),
                "adding file matching AutoloadMiss must fail verification"
            );
        }
        fs::remove_file(root.join("models/ghost.rb")).unwrap();

        // 4. Editing a file inside the shared layer invalidates ALL 50 units with O(1) reuse!
        fs::write(root.join("shared/f000.js"), "// X\n").unwrap();
        {
            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &store, &objects, &ck);
            for ui in 0..n_units {
                let (frame, p3, iroot) = make_frame_and_pred(ui);
                let mut lasting = true;
                assert!(
                    v.inputs_v3(
                        &frame,
                        &p3,
                        &tables.value,
                        Some(&ext_arc),
                        &iroot,
                        false,
                        &mut lasting
                    )
                    .is_err()
                );
            }
            assert_eq!(
                v.layer_obs_computes.load(Ordering::Relaxed),
                1,
                "invalidated LayerShape must also be observed ONCE across all 50 fast-fails"
            );
        }
        fs::write(root.join("shared/f000.js"), "// 0\n").unwrap();

        // 5. Adversarial: mismatched layer_root fails inputs_v3!
        {
            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &store, &objects, &ck);
            let (frame, mut p3, iroot) = make_frame_and_pred(0);
            p3.layers[0].root = "ff".repeat(32);
            let mut lasting = true;
            assert!(
                v.inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting
                )
                .is_err()
            );
        }

        // 6. Adversarial: missing LayerShape object in store fails inputs_v3!
        {
            let empty_store = crate::store::mem::MemStore::new().objects(true);
            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &empty_store, &objects, &ck);
            let (frame, p3, iroot) = make_frame_and_pred(0);
            let mut lasting = true;
            assert!(
                v.inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting
                )
                .is_err()
            );
            assert!(!lasting);
        }

        // 7. Adversarial: tampered LayerShape bytes returned under expected id fails inputs_v3!
        {
            let empty_store = crate::store::mem::MemStore::new().objects(true);
            let mut tampered = shared_layer.bytes.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            let lid = hex32(&shared_layer.id);
            let objects = ObjectLoader::default();
            objects.insert(LayerShape::STORAGE_KIND, &lid, &tampered);
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &empty_store, &objects, &ck);
            let (frame, p3, iroot) = make_frame_and_pred(0);
            let mut lasting = true;
            let err = v
                .inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting,
                )
                .unwrap_err();
            assert!(
                err.summary().contains("corrupt"),
                "expected corrupt object failure, got: {}",
                err.summary()
            );
        }

        // 8. Adversarial: kind/version confusion (Shape v1 ID named in layers[].shape) fails!
        {
            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &store, &objects, &ck);
            let (frame, mut p3, iroot) = make_frame_and_pred(0);
            p3.layers[0].shape = hex32(&layered.own_shape.id);
            let mut lasting = true;
            assert!(
                v.inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting
                )
                .is_err()
            );
        }

        // 9. Adversarial: overlapping path between two LayerShapes fails inputs_v3!
        {
            let overlap_ls = LayerShape {
                entries: vec![ShapeEntry {
                    path: RepoPath::new("shared/f000.js").unwrap(),
                    kind: EntryKind::File,
                    exec: false,
                }],
            };
            let overlap_bytes = overlap_ls.encode().unwrap();
            let overlap_id = hex32(&object_id(&overlap_bytes));
            let ck = CheckoutCache::new(&root);
            let obs = InputManifest::observe_layer(&overlap_ls.entries, &ck).unwrap();
            let overlap_root = InputManifest::layer_root_of(obs.iter().collect());

            let overlap_store = crate::store::mem::MemStore::new().objects(true);
            put_all(&overlap_store);
            overlap_store
                .put_objects(&[NewObject::new(LayerShape::STORAGE_KIND, &overlap_bytes)])
                .unwrap();

            let objects = ObjectLoader::default();
            let v = make_verifier(&ctx, &allowed, &ignored, &overlap_store, &objects, &ck);
            let (frame, mut p3, iroot) = make_frame_and_pred(0);
            p3.layers.push(LayerRef {
                shape: overlap_id,
                root: overlap_root,
            });
            p3.layers.sort_by(|a, b| a.shape.cmp(&b.shape));
            let mut lasting = true;
            let err = v
                .inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting,
                )
                .unwrap_err();
            assert!(
                err.summary().contains("layer overlap"),
                "expected layer overlap error, got: {}",
                err.summary()
            );
        }

        // 10. Adversarial: case collision between LayerShape and own fails inputs_v3!
        {
            let coll_path = RepoPath::new("shared/F000.js").unwrap();
            let mut coll_shape = layered.own_shape.value.clone();
            coll_shape.entries.push(ShapeEntry {
                path: coll_path.clone(),
                kind: EntryKind::File,
                exec: false,
            });
            coll_shape.entries.sort();
            let coll_shape_bytes = coll_shape.encode().unwrap();
            let coll_shape_id = object_id(&coll_shape_bytes);
            let coll_idx = coll_shape
                .entries
                .binary_search(&ShapeEntry {
                    path: coll_path,
                    kind: EntryKind::File,
                    exec: false,
                })
                .unwrap();

            let coll_store = crate::store::mem::MemStore::new().objects(true);
            put_all(&coll_store);
            coll_store
                .put_objects(&[NewObject::new(ObjectKind::Shape, &coll_shape_bytes)])
                .unwrap();

            let mut desc = Descriptor {
                shape: coll_shape_id,
                group: None,
                own: vec![coll_idx],
                env_read: vec![],
                env_values: vec![],
                externals: vec![0],
                extras: vec![],
            };
            desc.own.sort();
            let desc_bytes = desc
                .encode_with_externals(&tables.value.env_names, &ext_layer.value.externals)
                .unwrap();
            let (mut frame, p3, iroot) = make_frame_and_pred(0);
            frame.descriptor = desc_bytes;

            let objects = ObjectLoader::default();
            let ck = CheckoutCache::new(&root);
            let v = make_verifier(&ctx, &allowed, &ignored, &coll_store, &objects, &ck);
            let mut lasting = true;
            let err = v
                .inputs_v3(
                    &frame,
                    &p3,
                    &tables.value,
                    Some(&ext_arc),
                    &iroot,
                    false,
                    &mut lasting,
                )
                .unwrap_err();
            assert!(
                err.summary().contains("case collisions"),
                "expected case collisions error, got: {}",
                err.summary()
            );
        }
    }

    /// Reproducible scaled benchmark (`21`, `200`, `1,000` units) comparing
    /// Format 3 / Predicate v2 (`Run::build` + `Verifier::inputs_v2`) against
    /// Composable Input Layers / Predicate v3 (`LayeredRun::build` +
    /// `Verifier::inputs_v3`) on identical on-disk trees and in-memory stores.
    ///
    /// Run with:
    /// `cargo test --release -p vci-cli --bin vci -- plan::tests::bench_composable_layers_scale --ignored --nocapture`
    #[test]
    #[ignore = "benchmark: run explicitly with --release --ignored --nocapture"]
    fn bench_composable_layers_scale() {
        use std::io::Write;
        use std::process::{Command, Stdio};
        use std::time::Instant;
        use vci_core::objects::{ExternalsLayer, LayeredRun, Run, UnitInputs, hex32};
        use vci_core::{
            External, FrameSig, InputManifest, LayerRef, ObjectKind, RepoPath, TestResult,
            VciPredicateV3,
        };
        use vci_store::NewObject;

        fn gzip_len(blobs: &[&[u8]]) -> usize {
            let mut total = 0usize;
            for b in blobs {
                let mut child = Command::new("gzip")
                    .arg("-6")
                    .arg("-c")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("gzip");
                child.stdin.as_mut().unwrap().write_all(b).unwrap();
                let out = child.wait_with_output().unwrap();
                assert!(out.status.success());
                total += out.stdout.len();
            }
            total
        }

        fn median_ms(mut samples: Vec<f64>) -> f64 {
            samples.sort_by(|a, b| a.total_cmp(b));
            samples[samples.len() / 2]
        }

        struct ScaleCfg {
            name: &'static str,
            n_units: usize,
            n_boot: usize,
            n_subsystems: usize,
            sub_files: usize,
            n_externals: usize,
            n_own: usize,
            shards: usize,
            commits: usize,
        }

        let configs = [
            ScaleCfg {
                name: "21_units_demo_like",
                n_units: 21,
                n_boot: 40,
                n_subsystems: 3,
                sub_files: 15,
                n_externals: 80,
                n_own: 5,
                shards: 3,
                commits: 5,
            },
            ScaleCfg {
                name: "200_units_medium",
                n_units: 200,
                n_boot: 200,
                n_subsystems: 4,
                sub_files: 60,
                n_externals: 250,
                n_own: 8,
                shards: 8,
                commits: 10,
            },
            ScaleCfg {
                name: "1000_units_monorepo",
                n_units: 1000,
                n_boot: 250,
                n_subsystems: 4,
                sub_files: 80,
                n_externals: 350,
                n_own: 8,
                shards: 8,
                commits: 10,
            },
        ];

        for cfg in &configs {
            let td = tempfile::tempdir().unwrap();
            let root = camino::Utf8PathBuf::from_path_buf(td.path().to_path_buf()).unwrap();
            assert!(
                Command::new("git")
                    .args(["init", "-q"])
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
            std::fs::write(
                root.join("vci.toml"),
                "project = \".\"\nadapter = \"node-test\"\n",
            )
            .unwrap();
            std::fs::create_dir_all(root.join("boot")).unwrap();
            for s in 0..cfg.n_subsystems {
                std::fs::create_dir_all(root.join(format!("sub_{s}"))).unwrap();
            }
            std::fs::create_dir_all(root.join("units")).unwrap();

            let mut boot_paths = Vec::with_capacity(cfg.n_boot);
            for i in 0..cfg.n_boot {
                let rel = format!("boot/b_{i:04}.rb");
                let content = format!("# boot file {i:04}\n{}", "x".repeat(256));
                std::fs::write(root.join(&rel), &content).unwrap();
                boot_paths.push((RepoPath::new(&rel).unwrap(), vci_core::Observation::Read));
            }
            let mut sub_paths = Vec::with_capacity(cfg.n_subsystems);
            for s in 0..cfg.n_subsystems {
                let mut v = Vec::with_capacity(cfg.sub_files);
                for j in 0..cfg.sub_files {
                    let rel = format!("sub_{s}/m_{j:04}.rb");
                    let content = format!("# sub {s} mod {j:04}\n{}", "y".repeat(256));
                    std::fs::write(root.join(&rel), &content).unwrap();
                    v.push((RepoPath::new(&rel).unwrap(), vci_core::Observation::Read));
                }
                sub_paths.push(v);
            }
            let externals: Vec<External> = (0..cfg.n_externals)
                .map(|i| External {
                    name: format!("pkg:gem/dep-{i:04}"),
                    version: format!("1.{}.0", i % 20),
                })
                .collect();
            let env_names = vec!["TZ".to_string(), "RAILS_ENV".to_string()];

            let cap_cache = CheckoutCache::new(&root);
            let mut manifests = Vec::with_capacity(cfg.n_units);
            for u in 0..cfg.n_units {
                let sub = u % cfg.n_subsystems;
                let mut obs = Vec::with_capacity(cfg.n_boot + cfg.sub_files + cfg.n_own);
                obs.extend(boot_paths.iter().cloned());
                obs.extend(sub_paths[sub].iter().cloned());
                for k in 0..cfg.n_own {
                    let rel = format!("units/u_{u:04}_{k}.rb");
                    let content = format!("# unit {u} own {k}\n");
                    std::fs::write(root.join(&rel), &content).unwrap();
                    obs.push((RepoPath::new(&rel).unwrap(), vci_core::Observation::Read));
                }
                manifests.push(
                    InputManifest::capture_cached(
                        &cap_cache,
                        &obs,
                        externals.clone(),
                        &env_names,
                        |k| match k {
                            "TZ" => Some("UTC".into()),
                            "RAILS_ENV" => Some("test".into()),
                            _ => None,
                        },
                    )
                    .unwrap(),
                );
            }

            let unit_inputs: Vec<UnitInputs<'_>> = manifests
                .iter()
                .map(|m| UnitInputs {
                    header: 0,
                    group: None,
                    manifest: m,
                    waived: &[],
                })
                .collect();

            // 1. Build time (median of 5)
            let mut v2_build_ms = Vec::new();
            let mut v3_build_ms = Vec::new();
            for _ in 0..5 {
                let t0 = Instant::now();
                let _ = Run::build(&unit_inputs).unwrap();
                v2_build_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

                let t1 = Instant::now();
                let _ = LayeredRun::build(&unit_inputs).unwrap();
                v3_build_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
            }

            let v2_run = Run::build(&unit_inputs).unwrap();
            let v3_run = LayeredRun::build(&unit_inputs).unwrap();

            let v2_descs: Vec<Vec<u8>> = v2_run
                .units
                .iter()
                .map(|u| u.descriptor.encode(&v2_run.tables[0].value).unwrap())
                .collect();
            let v3_ext_ref = v3_run.externals.as_ref().unwrap();
            let v3_descs: Vec<Vec<u8>> = v3_run
                .units
                .iter()
                .map(|u| {
                    u.descriptor
                        .encode_with_externals(
                            &v3_run.tables[0].value.env_names,
                            &v3_ext_ref.value.externals,
                        )
                        .unwrap()
                })
                .collect();

            // Single-run verdict objects (excluding hdr, identical in v2 & v3)
            let v2_single_blobs: Vec<&[u8]> = v2_run
                .tables
                .iter()
                .map(|t| t.bytes.as_slice())
                .chain(std::iter::once(v2_run.shape.bytes.as_slice()))
                .collect();
            let v2_single_raw: usize = v2_single_blobs.iter().map(|b| b.len()).sum();
            let v2_single_gz = gzip_len(&v2_single_blobs);
            let v2_desc_bytes: usize = v2_descs.iter().map(Vec::len).sum();

            let mut v3_single_blobs: Vec<&[u8]> = v3_run
                .tables
                .iter()
                .map(|t| t.bytes.as_slice())
                .chain(std::iter::once(v3_run.own_shape.bytes.as_slice()))
                .collect();
            if let Some(ext) = &v3_run.externals {
                v3_single_blobs.push(ext.bytes.as_slice());
            }
            for l in &v3_run.layers {
                v3_single_blobs.push(l.bytes.as_slice());
            }
            let v3_single_raw: usize = v3_single_blobs.iter().map(|b| b.len()).sum();
            let v3_single_gz = gzip_len(&v3_single_blobs);
            let v3_desc_bytes: usize = v3_descs.iter().map(Vec::len).sum();

            // 2. Mixed-subsystem sharded CI runs (contiguous chunks so every shard spans all subsystems)
            let mut v2_shard_objs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            let mut v3_shard_objs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            let chunk = cfg.n_units.div_ceil(cfg.shards);
            for s in 0..cfg.shards {
                let lo = s * chunk;
                let hi = ((s + 1) * chunk).min(cfg.n_units);
                if lo >= hi {
                    continue;
                }
                let slice = &unit_inputs[lo..hi];
                let r2 = Run::build(slice).unwrap();
                for t in r2.tables {
                    v2_shard_objs.insert(t.id, t.bytes);
                }
                v2_shard_objs.insert(r2.shape.id, r2.shape.bytes);

                let r3 = LayeredRun::build(slice).unwrap();
                for t in r3.tables {
                    v3_shard_objs.insert(t.id, t.bytes);
                }
                if let Some(e) = r3.externals {
                    v3_shard_objs.insert(e.id, e.bytes);
                }
                for l in r3.layers {
                    v3_shard_objs.insert(l.id, l.bytes);
                }
                v3_shard_objs.insert(r3.own_shape.id, r3.own_shape.bytes);
            }
            let v2_shard_refs: Vec<&[u8]> = v2_shard_objs.values().map(Vec::as_slice).collect();
            let v3_shard_refs: Vec<&[u8]> = v3_shard_objs.values().map(Vec::as_slice).collect();
            let v2_shard_raw: usize = v2_shard_refs.iter().map(|b| b.len()).sum();
            let v3_shard_raw: usize = v3_shard_refs.iter().map(|b| b.len()).sum();
            let v2_shard_gz = gzip_len(&v2_shard_refs);
            let v3_shard_gz = gzip_len(&v3_shard_refs);

            // 3. Multi-commit sequence: each commit adds 1 new file in subsystem `sidx` (changing Shape!)
            //    and re-runs units in `sidx` alongside a canary unit from other subsystems.
            let mut v2_mc_objs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            let mut v3_mc_objs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
            for t in &v2_run.tables {
                v2_mc_objs.insert(t.id, t.bytes.clone());
            }
            v2_mc_objs.insert(v2_run.shape.id, v2_run.shape.bytes.clone());
            for t in &v3_run.tables {
                v3_mc_objs.insert(t.id, t.bytes.clone());
            }
            if let Some(e) = &v3_run.externals {
                v3_mc_objs.insert(e.id, e.bytes.clone());
            }
            for l in &v3_run.layers {
                v3_mc_objs.insert(l.id, l.bytes.clone());
            }
            v3_mc_objs.insert(v3_run.own_shape.id, v3_run.own_shape.bytes.clone());

            for c in 1..=cfg.commits {
                let sidx = c % cfg.n_subsystems;
                let mut mc_manifests = Vec::new();
                let new_rel = format!("sub_{sidx}/added_c{c}.rb");
                std::fs::write(root.join(&new_rel), format!("# c{c}\n")).unwrap();
                let added = InputManifest::capture_cached(
                    &cap_cache,
                    &[(
                        RepoPath::new(&new_rel).unwrap(),
                        vci_core::Observation::Read,
                    )],
                    vec![],
                    &[],
                    |_| None,
                )
                .unwrap();
                let new_entry = added.entries[0].clone();
                std::fs::remove_file(root.join(&new_rel)).unwrap();

                for (u, base) in manifests.iter().enumerate() {
                    if u % cfg.n_subsystems == sidx {
                        let mut m = base.clone();
                        m.entries.push(new_entry.clone());
                        m.entries.sort_by(|a, b| a.path.cmp(&b.path));
                        mc_manifests.push(m);
                    } else if u < cfg.n_subsystems * 2 {
                        mc_manifests.push(base.clone());
                    }
                }
                let mc_in: Vec<UnitInputs<'_>> = mc_manifests
                    .iter()
                    .map(|m| UnitInputs {
                        header: 0,
                        group: None,
                        manifest: m,
                        waived: &[],
                    })
                    .collect();
                let r2 = Run::build(&mc_in).unwrap();
                for t in r2.tables {
                    v2_mc_objs.insert(t.id, t.bytes);
                }
                v2_mc_objs.insert(r2.shape.id, r2.shape.bytes);

                let r3 = LayeredRun::build(&mc_in).unwrap();
                for t in r3.tables {
                    v3_mc_objs.insert(t.id, t.bytes);
                }
                if let Some(e) = r3.externals {
                    v3_mc_objs.insert(e.id, e.bytes);
                }
                for l in r3.layers {
                    v3_mc_objs.insert(l.id, l.bytes);
                }
                v3_mc_objs.insert(r3.own_shape.id, r3.own_shape.bytes);
            }
            let v2_mc_refs: Vec<&[u8]> = v2_mc_objs.values().map(Vec::as_slice).collect();
            let v3_mc_refs: Vec<&[u8]> = v3_mc_objs.values().map(Vec::as_slice).collect();
            let v2_mc_raw: usize = v2_mc_refs.iter().map(|b| b.len()).sum();
            let v3_mc_raw: usize = v3_mc_refs.iter().map(|b| b.len()).sum();
            let v2_mc_gz = gzip_len(&v2_mc_refs);
            let v3_mc_gz = gzip_len(&v3_mc_refs);

            // 4. Real on-disk Verifier::inputs_v2 vs Verifier::inputs_v3
            let store_v2 = crate::store::mem::MemStore::new().objects(true);
            store_v2
                .put_objects(&[
                    NewObject::new(ObjectKind::Tables, &v2_run.tables[0].bytes),
                    NewObject::new(ObjectKind::Shape, &v2_run.shape.bytes),
                ])
                .unwrap();

            let store_v3 = crate::store::mem::MemStore::new().objects(true);
            store_v3
                .put_objects(&[
                    NewObject::new(ObjectKind::Tables, &v3_run.tables[0].bytes),
                    NewObject::new(ObjectKind::Shape, &v3_run.own_shape.bytes),
                ])
                .unwrap();
            if let Some(e) = &v3_run.externals {
                store_v3
                    .put_objects(&[NewObject::new(ExternalsLayer::STORAGE_KIND, &e.bytes)])
                    .unwrap();
            }
            for l in &v3_run.layers {
                store_v3
                    .put_objects(&[NewObject::new(LayerShape::STORAGE_KIND, &l.bytes)])
                    .unwrap();
            }

            let v2_frames: Vec<(Frame, String)> = v2_descs
                .into_iter()
                .zip(&manifests)
                .map(|(desc, m)| {
                    (
                        Frame {
                            statement: vec![],
                            keyid: String::new(),
                            descriptor: desc,
                            sig: FrameSig::SshSig(vec![]),
                        },
                        m.root(),
                    )
                })
                .collect();
            let v2_tables_id = hex32(&v2_run.tables[0].id);

            let v3_ext_arc = Arc::new(v3_ext_ref.value.clone());
            let v3_frames: Vec<(Frame, VciPredicateV3, String)> = v3_run
                .units
                .iter()
                .zip(v3_descs)
                .enumerate()
                .map(|(ui, (rec, desc))| {
                    let frame = Frame {
                        statement: vec![],
                        keyid: String::new(),
                        descriptor: desc,
                        sig: FrameSig::SshSig(vec![]),
                    };
                    let p3 = VciPredicateV3 {
                        arch_specific: vec![],
                        argv: vec![],
                        cfg_predicates: vec![],
                        commit: "a".repeat(40),
                        declared_inputs: vec![],
                        entries_root: manifests[ui].entries_root(),
                        expires_at: "2027-01-01T00:00:00Z".into(),
                        ext_layer: Some(hex32(&v3_ext_ref.id)),
                        hdr: "11".repeat(32),
                        issued_at: "2026-12-23T00:00:00Z".into(),
                        layers: rec
                            .layers
                            .iter()
                            .map(|(id, r)| LayerRef {
                                shape: hex32(id),
                                root: r.clone(),
                            })
                            .collect(),
                        platform_specific: vec![],
                        result: TestResult {
                            state: "passed".into(),
                            tests: 1,
                            failed: 0,
                            skipped: 0,
                            duration_ms: 5,
                        },
                        tables: hex32(&v3_run.tables[0].id),
                        tainted: vec![],
                        test_id: format!("u{ui:04}"),
                        tree: None,
                        tree_dirty: false,
                        waived: vec![],
                    };
                    (frame, p3, rec.input_root.clone())
                })
                .collect();

            let repo = vci_git::Repo::discover(&root).unwrap();
            let vci_cfg =
                Config::parse(&std::fs::read_to_string(root.join("vci.toml")).unwrap()).unwrap();
            let ctx = Ctx::new(repo, root.clone(), vci_cfg).unwrap();
            let allowed = AllowedSigners::parse("").unwrap();
            let ignored = IgnoredChildren::default();

            fn mk_verifier<'a>(
                ctx: &'a Ctx,
                allowed: &'a AllowedSigners,
                ignored: &'a IgnoredChildren,
                store: &'a dyn AttestationStore,
                objects: &'a ObjectLoader,
                checkout: &'a CheckoutCache,
            ) -> Verifier<'a> {
                Verifier {
                    ctx,
                    store,
                    head_tree: None,
                    project: &ctx.projects[0],
                    allowed,
                    keyless: None,
                    now: 0,
                    max_ttl: 3600,
                    repo_id: "r".into(),
                    versions: Default::default(),
                    child: Default::default(),
                    no_skip_ref: None,
                    python_externals: None,
                    go_modules: None,
                    cargo_lock: None,
                    rails_gems: None,
                    declared: None,
                    natives: std::sync::OnceLock::new(),
                    manifests: ManifestLoader::default(),
                    objects,
                    hdr_checks: Mutex::default(),
                    checkout,
                    ignored,
                    globals: Mutex::default(),
                    collisions: Mutex::default(),
                    base_checks: Mutex::default(),
                    group_cases: Mutex::default(),
                    outcomes: Mutex::default(),
                    shapes_seen: Mutex::default(),
                    globals_by_unit: Mutex::default(),
                    inputs_seen: Mutex::default(),
                    layer_obs: Mutex::default(),
                    layer_tuples: Mutex::default(),
                    layer_obs_computes: std::sync::atomic::AtomicUsize::new(0),
                    recheck: false,
                    timers: Timers::default(),
                }
            }

            let run_v2_pass = |expect_ok: usize| -> f64 {
                let objects = ObjectLoader::default();
                let ck = CheckoutCache::new(&root);
                let v = mk_verifier(&ctx, &allowed, &ignored, &store_v2, &objects, &ck);
                let t0 = Instant::now();
                let ok_cnt: usize = v2_frames
                    .par_iter()
                    .filter(|(frame, iroot)| {
                        let mut lasting = true;
                        v.inputs_v2(
                            frame,
                            &v2_tables_id,
                            &v2_run.tables[0].value,
                            iroot,
                            false,
                            &mut lasting,
                        )
                        .is_ok()
                    })
                    .count();
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(ok_cnt, expect_ok);
                dt
            };

            let run_v3_pass = |expect_ok: usize| -> (f64, usize) {
                let objects = ObjectLoader::default();
                let ck = CheckoutCache::new(&root);
                let v = mk_verifier(&ctx, &allowed, &ignored, &store_v3, &objects, &ck);
                let t0 = Instant::now();
                let ok_cnt: usize = v3_frames
                    .par_iter()
                    .filter(|(frame, p3, iroot)| {
                        let mut lasting = true;
                        v.inputs_v3(
                            frame,
                            p3,
                            &v3_run.tables[0].value,
                            Some(&v3_ext_arc),
                            iroot,
                            false,
                            &mut lasting,
                        )
                        .is_ok()
                    })
                    .count();
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                assert_eq!(ok_cnt, expect_ok);
                (
                    dt,
                    v.layer_obs_computes
                        .load(std::sync::atomic::Ordering::Relaxed),
                )
            };

            // Warm page cache once
            let _ = run_v2_pass(cfg.n_units);
            let _ = run_v3_pass(cfg.n_units);

            // All-skip (5 iterations)
            let v2_skip_ms = median_ms((0..5).map(|_| run_v2_pass(cfg.n_units)).collect());
            let mut v3_skip_samples = Vec::new();
            let mut v3_skip_computes = 0;
            for _ in 0..5 {
                let (dt, c) = run_v3_pass(cfg.n_units);
                v3_skip_samples.push(dt);
                v3_skip_computes = c;
            }
            let v3_skip_ms = median_ms(v3_skip_samples);

            // 1 subsystem file edited
            let sub0_path = root.join("sub_0/m_0000.rb");
            let sub0_orig = std::fs::read(&sub0_path).unwrap();
            std::fs::write(&sub0_path, b"# edited sub_0\n").unwrap();
            let expect_sub_ok = (0..cfg.n_units)
                .filter(|u| u % cfg.n_subsystems != 0)
                .count();
            let v2_sub_ms = median_ms((0..5).map(|_| run_v2_pass(expect_sub_ok)).collect());
            let v3_sub_ms = median_ms((0..5).map(|_| run_v3_pass(expect_sub_ok).0).collect());
            std::fs::write(&sub0_path, &sub0_orig).unwrap();

            // 1 shared boot file edited
            let boot0_path = root.join("boot/b_0000.rb");
            let boot0_orig = std::fs::read(&boot0_path).unwrap();
            std::fs::write(&boot0_path, b"# edited boot\n").unwrap();
            let v2_boot_ms = median_ms((0..5).map(|_| run_v2_pass(0)).collect());
            let mut v3_boot_samples = Vec::new();
            let mut v3_boot_computes = 0;
            for _ in 0..5 {
                let (dt, c) = run_v3_pass(0);
                v3_boot_samples.push(dt);
                v3_boot_computes = c;
            }
            let v3_boot_ms = median_ms(v3_boot_samples);
            std::fs::write(&boot0_path, &boot0_orig).unwrap();

            println!(
                "BENCH {} (units={}, boot={}, subs={}x{}, ext={}, own={}):",
                cfg.name,
                cfg.n_units,
                cfg.n_boot,
                cfg.n_subsystems,
                cfg.sub_files,
                cfg.n_externals,
                cfg.n_own
            );
            println!(
                "  build_ms:       v2={:.2} ms  v3={:.2} ms  (ratio={:.2}x)",
                median_ms(v2_build_ms.clone()),
                median_ms(v3_build_ms.clone()),
                median_ms(v3_build_ms) / median_ms(v2_build_ms)
            );
            println!(
                "  single_run:     v2={} objs / {} B raw / {} B gz (desc={} B) | v3={} objs ({} layers) / {} B raw / {} B gz (desc={} B)",
                v2_single_blobs.len(),
                v2_single_raw,
                v2_single_gz,
                v2_desc_bytes,
                v3_single_blobs.len(),
                v3_run.layers.len(),
                v3_single_raw,
                v3_single_gz,
                v3_desc_bytes
            );
            println!(
                "  {}_shards:      v2={} objs / {} B raw / {} B gz | v3={} objs / {} B raw / {} B gz (raw={:+.1}%, gz={:+.1}%)",
                cfg.shards,
                v2_shard_objs.len(),
                v2_shard_raw,
                v2_shard_gz,
                v3_shard_objs.len(),
                v3_shard_raw,
                v3_shard_gz,
                (v3_shard_raw as f64 / v2_shard_raw as f64 - 1.0) * 100.0,
                (v3_shard_gz as f64 / v2_shard_gz as f64 - 1.0) * 100.0
            );
            println!(
                "  {}_commits:     v2={} objs / {} B raw / {} B gz | v3={} objs / {} B raw / {} B gz (raw={:+.1}%, gz={:+.1}%)",
                cfg.commits,
                v2_mc_objs.len(),
                v2_mc_raw,
                v2_mc_gz,
                v3_mc_objs.len(),
                v3_mc_raw,
                v3_mc_gz,
                (v3_mc_raw as f64 / v2_mc_raw as f64 - 1.0) * 100.0,
                (v3_mc_gz as f64 / v2_mc_gz as f64 - 1.0) * 100.0
            );
            println!(
                "  verify_skip:    v2={:.2} ms  v3={:.2} ms  (speedup={:.2}x, layer_computes={})",
                v2_skip_ms,
                v3_skip_ms,
                v2_skip_ms / v3_skip_ms,
                v3_skip_computes
            );
            println!(
                "  verify_sub0:    v2={:.2} ms  v3={:.2} ms  (speedup={:.2}x)",
                v2_sub_ms,
                v3_sub_ms,
                v2_sub_ms / v3_sub_ms
            );
            println!(
                "  verify_boot0:   v2={:.2} ms  v3={:.2} ms  (speedup={:.2}x, layer_computes={})",
                v2_boot_ms,
                v3_boot_ms,
                v2_boot_ms / v3_boot_ms,
                v3_boot_computes
            );
        }
    }
}
