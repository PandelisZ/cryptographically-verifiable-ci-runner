//! The cargo lane and the execution pool.
//!
//! One `cargo` runs at a time (cargo locks the build directory): the lane, a
//! single thread, makes every cargo invocation of a run in order:
//!
//! 1. warm-up builds grouping requested workspace members that share identical
//!    Cargo invocation settings ([`BuildConfigKey`]) and compatible feature
//!    unification ([`graphs_compatible`]) into one parallel
//!    `cargo test --locked --no-run --message-format=json -p <pkg1> -p <pkg2> ...`
//!    call (packages whose feature unification would differ, such as `fb`
//!    enabling feature `x` on `fa`, are placed in separate warm-up groups so
//!    each package builds with its exact solo feature set). A warm-up failure
//!    is not fatal: each unit then falls back to its own build;
//! 2. per unit, reuse the warm-up compiler-artifact and build-script JSON
//!    messages (sliced strictly to that unit's own target and dependency
//!    closure) to construct its [`exec::Spec`] directly without spawning
//!    another `cargo test --no-run`. Units whose warm-up failed, whose target
//!    was not emitted by `cargo test --no-run` (such as a bench target), or
//!    that are `#doc` (doctests cannot be built without running them) fall
//!    back to per-unit `cargo test --manifest-path <pkg>/Cargo.toml <target>`.
//!
//! Each prepared unit goes to the execution pool (`VCI_CARGO_JOBS` threads,
//! default the number of CPUs), which runs its test executable (see
//! [`exec`]) and prints its output as one block when it is done. Units that
//! reuse warm-up artifacts are dispatched to the pool before `#doc` or
//! fallback builds so test binaries execute concurrently with `rustdoc --test`.
//! A unit whose build fails, or whose executable is missing or cannot be
//! started, is refused with a taint; the others proceed.
//!
//! Units are analysed once every test of the run has run (by as many
//! threads): the walks of package directories, shared by the units of the
//! run, then follow every unit's own test, as they did when each unit was
//! analysed right after it ran alone, and do not depend on which units ran
//! first.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};

use super::{
    Artifact, ArtifactDocMeta, BuildRun, CargoAdapter, Dependency, LIB_KINDS, Locked, Package,
    ParsedMessage, PkgId, RunCtx, UnitKind, cfgexpr, child_vars, default_features, exe_name, exec,
    has_custom_rustdoc_config, is_rustup_proxy, lock, manifest_arg, parse_message_line,
    parse_pkgid, parse_unit, receipt, rustc_info, rustc_sysroot, split_messages, unit_result,
};
use crate::pytest::{NativeBinaryIdentity, native_binary_identity_at};
use crate::vitest::describe;
use crate::{AdapterError, ChildEnv, Observed};

/// What is left to do for a unit after the cargo lane.
enum Step {
    /// Run the test executable.
    Exec(exec::Spec),
    /// It ran in the lane (doctests), or its build failed: (exit code,
    /// harness output, milliseconds).
    Ran {
        code: Option<i32>,
        text: String,
        elapsed: u64,
    },
    /// Nothing to run or analyse (not a unit id).
    Done { code: Option<i32> },
}

/// A unit as the cargo lane hands it to the execution pool.
struct Prepared {
    idx: usize,
    o: Observed,
    arts: Vec<Artifact>,
    runs: Vec<BuildRun>,
    /// Output so far (the cargo invocations).
    block: Vec<u8>,
    step: Step,
}

/// A unit after the execution pool, before its analysis.
struct Ran {
    /// The exit code `cargo test` would have had.
    code: Option<i32>,
    o: Observed,
    arts: Vec<Artifact>,
    runs: Vec<BuildRun>,
    /// Whether there is anything to analyse (not for an id that is not a
    /// unit).
    analyse: bool,
}

/// Cargo invocation settings that must match for two packages to share one
/// parallel warm-up build.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct BuildConfigKey {
    workspace_root: Utf8PathBuf,
    target_dir: Utf8PathBuf,
    cargo_flags: Vec<String>,
    env: Vec<(String, String)>,
}

impl BuildConfigKey {
    fn for_run(ctx: &RunCtx, env: &ChildEnv) -> Self {
        let mut vars = child_vars(env);
        vars.sort();
        Self {
            workspace_root: ctx.ws.root.clone(),
            target_dir: ctx.target_dir.clone(),
            cargo_flags: vec!["--locked".into()],
            env: vars,
        }
    }
}

/// Feature request placed on a dependency package.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct FeatureReq {
    default_features: bool,
    features: BTreeSet<String>,
}

impl FeatureReq {
    /// Merge `other` into `self`; returns `true` if `self` grew.
    fn merge(&mut self, other: &Self) -> bool {
        let mut changed = false;
        if other.default_features && !self.default_features {
            self.default_features = true;
            changed = true;
        }
        for f in &other.features {
            if self.features.insert(f.clone()) {
                changed = true;
            }
        }
        changed
    }
}

/// Exact feature-unification and lockfile reachability summary for one
/// workspace member built alone (`cargo test --manifest-path <pkg>/Cargo.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PkgFeatureGraph {
    /// Workspace member lockfile index -> enabled features (target: normal + dev).
    pub(super) target_member_feats: BTreeMap<usize, BTreeSet<String>>,
    /// Workspace member lockfile index -> enabled features (host: build + proc-macro).
    pub(super) host_member_feats: BTreeMap<usize, BTreeSet<String>>,
    /// Direct non-workspace dependency lockfile index -> feature request (target).
    pub(super) target_ext_reqs: BTreeMap<usize, FeatureReq>,
    /// Direct non-workspace dependency lockfile index -> feature request (host).
    pub(super) host_ext_reqs: BTreeMap<usize, FeatureReq>,
    /// For each direct non-workspace dependency, every lockfile index reachable
    /// from it through `Cargo.lock` (including itself).
    pub(super) ext_reach: BTreeMap<usize, BTreeSet<usize>>,
    /// Weak feature requests (`dep?/feat`) on inactive optional dependencies:
    /// target lockfile index -> requested feature names.
    pub(super) weak_reqs: BTreeMap<usize, BTreeSet<String>>,
    /// Every lockfile index reachable when testing this member alone.
    pub(super) reach: BTreeSet<usize>,
}

/// Result of statically analysing a workspace member's feature graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MemberGraph {
    /// Feature unification could not be proven statically (e.g. unparseable
    /// target cfg or ambiguous lockfile edge): warm up alone.
    Opaque,
    Resolved(PkgFeatureGraph),
}

/// One package candidate to place into a warm-up group.
#[derive(Debug, Clone)]
struct WarmUpItem {
    pkg_rel: String,
    canon_dir: Utf8PathBuf,
    pkg_spec: String,
    config: BuildConfigKey,
    graph: MemberGraph,
}

/// A group of packages safe to warm up in a single `cargo test --no-run` call.
#[derive(Debug, Clone)]
struct WarmUpGroup {
    items: Vec<WarmUpItem>,
}

/// Output captured from one successful warm-up `cargo test --no-run` call
/// (or a verified `RootTest` receipt).
struct WarmedBatch {
    arts: Vec<Artifact>,
    runs: Vec<BuildRun>,
    rustc_used: Option<String>,
    used_sysroot: Option<Utf8PathBuf>,
    cargo_mtime_unchanged: bool,
}

/// Warm-up lookup entry for one package directory.
struct WarmedPkg {
    batch_idx: usize,
    is_solo: bool,
    from_receipt: bool,
    graph: Option<PkgFeatureGraph>,
}

/// Verified `#doc` receipt entry ready for direct `rustdoc --test` execution
/// without acquiring Cargo's target-dir lock.
struct WarmedDoc {
    graph: PkgFeatureGraph,
    arts: Vec<Artifact>,
    runs: Vec<BuildRun>,
    rustc_used: Option<String>,
    used_sysroot: Option<Utf8PathBuf>,
    doc_spec: receipt::DocSpec,
    cargo_mtime_unchanged: bool,
}

/// All warm-up build outputs available for `prepare()` to reuse.
#[derive(Default)]
pub(super) struct Warmed {
    batches: Vec<WarmedBatch>,
    by_dir: BTreeMap<Utf8PathBuf, WarmedPkg>,
    docs_by_dir: BTreeMap<Utf8PathBuf, WarmedDoc>,
}

impl Warmed {
    /// Register one package whose build artifacts and metadata were verified
    /// against an on-disk [`super::receipt::BuildReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert_verified_pkg(
        &mut self,
        canon_dir: Utf8PathBuf,
        graph: PkgFeatureGraph,
        arts: Vec<Artifact>,
        runs: Vec<BuildRun>,
        rustc_used: Option<String>,
        used_sysroot: Option<Utf8PathBuf>,
        cargo_mtime_unchanged: bool,
    ) {
        let batch_idx = self.batches.len();
        self.batches.push(WarmedBatch {
            arts,
            runs,
            rustc_used,
            used_sysroot,
            cargo_mtime_unchanged,
        });
        self.by_dir.insert(
            canon_dir,
            WarmedPkg {
                batch_idx,
                is_solo: true,
                from_receipt: true,
                graph: Some(graph),
            },
        );
    }

    /// Register one package whose `#doc` artifacts and `rustdoc --test`
    /// invocation were verified against an on-disk `DocTest` receipt.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert_verified_doc(
        &mut self,
        canon_dir: Utf8PathBuf,
        graph: PkgFeatureGraph,
        arts: Vec<Artifact>,
        runs: Vec<BuildRun>,
        rustc_used: Option<String>,
        used_sysroot: Option<Utf8PathBuf>,
        doc_spec: receipt::DocSpec,
        cargo_mtime_unchanged: bool,
    ) {
        self.docs_by_dir.insert(
            canon_dir,
            WarmedDoc {
                graph,
                arts,
                runs,
                rustc_used,
                used_sysroot,
                doc_spec,
                cargo_mtime_unchanged,
            },
        );
    }

    #[cfg(test)]
    pub(super) fn has_verified_doc(&self, canon_dir: &Utf8Path) -> bool {
        self.docs_by_dir.contains_key(canon_dir)
    }

    #[cfg(test)]
    pub(super) fn doc_mtime_unchanged(&self, canon_dir: &Utf8Path) -> Option<bool> {
        self.docs_by_dir
            .get(canon_dir)
            .map(|d| d.cargo_mtime_unchanged)
    }
}

/// Fresh build outputs captured during `run_units` that can be persisted as
/// [`super::receipt::BuildReceipt`] entries once every unit of the package
/// passes without taints.
pub(super) struct FreshBuildRecord {
    pub(super) canon_dir: Utf8PathBuf,
    pub(super) graph: PkgFeatureGraph,
    pub(super) arts: Vec<Artifact>,
    pub(super) runs: Vec<BuildRun>,
    pub(super) rustc_used: Option<String>,
    pub(super) is_root_test: bool,
    pub(super) doc_spec: Option<receipt::DocSpec>,
}

/// Whether artifact `a` is the test harness of `kind`.
fn is_unit_target(a: &Artifact, kind: &UnitKind) -> bool {
    let is = |k: &str| a.kind.iter().any(|x| x == k);
    let named = |k: &str, n: &str| is(k) && a.target_name == n;
    a.test_profile
        && a.executable.is_some()
        && match kind {
            UnitKind::Lib => LIB_KINDS.iter().any(|k| is(k)),
            UnitKind::Doc => false,
            UnitKind::Bin(n) => named("bin", n),
            UnitKind::Test(n) => named("test", n),
            UnitKind::Example(n) => named("example", n),
            UnitKind::Bench(n) => named("bench", n),
        }
}

pub(super) fn is_lib_like(a: &Artifact) -> bool {
    LIB_KINDS.iter().any(|k| a.kind.iter().any(|x| x == k))
}

pub(super) fn is_custom_build(a: &Artifact) -> bool {
    a.kind.iter().any(|x| x == "custom-build")
}

fn is_bin(a: &Artifact) -> bool {
    a.kind.iter().any(|x| x == "bin")
}

/// Whether an artifact of the unit's own package belongs to `kind`.
fn keep_own_artifact(a: &Artifact, kind: &UnitKind) -> bool {
    if is_unit_target(a, kind) {
        return true;
    }
    if a.test_profile {
        return false;
    }
    if is_custom_build(a) {
        return true;
    }
    match kind {
        UnitKind::Lib | UnitKind::Doc => false,
        UnitKind::Bin(_) | UnitKind::Example(_) => is_lib_like(a),
        UnitKind::Test(_) | UnitKind::Bench(_) => is_lib_like(a) || is_bin(a),
    }
}

/// Parse one `Cargo.lock` `dependencies` entry: `name`, `name ver`, or
/// `name ver (source)`.
fn parse_lock_dep(spec: &str) -> (&str, Option<&str>, Option<&str>) {
    let Some((name, rest)) = spec.split_once(' ') else {
        return (spec, None, None);
    };
    match rest.split_once(' ') {
        Some((ver, src)) => (
            name,
            Some(ver),
            Some(
                src.strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(src),
            ),
        ),
        None => (name, Some(rest), None),
    }
}

/// Unique index in `lock` matching a `Cargo.lock` dependency spec.
fn resolve_lock_dep(lock: &[Locked], spec: &str) -> Option<usize> {
    let (name, ver, src) = parse_lock_dep(spec);
    let mut found = None;
    for (i, l) in lock.iter().enumerate() {
        if l.name != name {
            continue;
        }
        if let Some(v) = ver
            && l.version != v
        {
            continue;
        }
        if let Some(s) = src
            && l.source != s
        {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(i);
    }
    found
}

/// Unique index in `lock` matching a parsed Cargo `package_id`.
pub(super) fn resolve_pkgid_in_lock(lock: &[Locked], pid: &PkgId) -> Option<usize> {
    let mut found = None;
    for (i, l) in lock.iter().enumerate() {
        if l.name != pid.name || l.version != pid.version {
            continue;
        }
        let src_ok = match &pid.source {
            None => l.source.is_empty(),
            Some(src) => {
                !l.source.is_empty()
                    && l.source.split('#').next() == Some(src.split('#').next().unwrap_or(src))
            }
        };
        if !src_ok {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(i);
    }
    found
}

/// Unique index in `lock` for a workspace member package.
pub(super) fn member_lock_index(pkg: &Package, lock: &[Locked]) -> Option<usize> {
    let mut found = None;
    for (i, l) in lock.iter().enumerate() {
        if l.name == pkg.name && l.version == pkg.version && l.source.is_empty() {
            if found.is_some() {
                return None;
            }
            found = Some(i);
        }
    }
    found
}

/// Evaluate a dependency's `target` filter on the probed host.
fn eval_dep_target(target: Option<&str>, host: &str, rust_cfg: &[String]) -> Result<bool, ()> {
    let Some(t) = target else {
        return Ok(true);
    };
    if t == host {
        return Ok(true);
    }
    if let Some(pred) = t.strip_prefix("cfg(").and_then(|s| s.strip_suffix(')')) {
        return cfgexpr::holds(pred, rust_cfg).map_err(|_| ());
    }
    Ok(false)
}

/// Every workspace member's `(name, version)` pair.
fn all_workspace_member_pkgs(ctx: &RunCtx) -> BTreeSet<(String, String)> {
    let members: BTreeSet<&str> = ctx
        .ws
        .meta
        .workspace_members
        .iter()
        .map(String::as_str)
        .collect();
    ctx.ws
        .meta
        .packages
        .iter()
        .filter(|p| members.contains(p.id.as_str()) && !p.name.is_empty())
        .map(|p| (p.name.clone(), p.version.clone()))
        .collect()
}

/// Compute the scoped set of in-repository `(name, version)` packages that
/// must be cleaned in `target/vci` before building `files`: every workspace
/// member named by `files` plus every workspace member and in-repo path
/// package reachable via normal, build, and (for the requested root members
/// only) dev dependencies, including paths routed through external crates via
/// `[patch]`.
///
/// Falls back conservatively to all workspace members if a requested member
/// cannot be located unambiguously in `Cargo.lock`.
pub(super) fn clean_packages_for_units(
    files: &[String],
    project_dir: &Utf8Path,
    ctx: &RunCtx,
) -> BTreeSet<(String, String)> {
    if files.is_empty() {
        return BTreeSet::new();
    }

    let mut root_pkg_idxs: Vec<usize> = Vec::new();
    for f in files {
        let Some((pkg_rel, _)) = parse_unit(f) else {
            continue;
        };
        let canon_dir = ctx.canon(&project_dir.join(&pkg_rel));
        if let Some(&pkg_idx) = ctx.members.get(&canon_dir) {
            root_pkg_idxs.push(pkg_idx);
        }
    }
    if root_pkg_idxs.is_empty() {
        return BTreeSet::new();
    }

    let mut member_pkg_by_lock: BTreeMap<usize, usize> = BTreeMap::new();
    let mut member_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &pkg_idx in ctx.members.values() {
        let pkg = &ctx.ws.meta.packages[pkg_idx];
        member_by_name
            .entry(pkg.name.as_str())
            .or_default()
            .push(pkg_idx);
        if let Some(li) = member_lock_index(pkg, &ctx.lock) {
            member_pkg_by_lock.insert(li, pkg_idx);
        }
    }

    let mut out: BTreeSet<(String, String)> = BTreeSet::new();
    let mut visited_members: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut visited_lock: BTreeSet<usize> = BTreeSet::new();
    let mut member_queue: Vec<(usize, bool)> =
        root_pkg_idxs.into_iter().map(|i| (i, true)).collect();
    let mut lock_queue: Vec<usize> = Vec::new();

    while !member_queue.is_empty() || !lock_queue.is_empty() {
        while let Some((pkg_idx, is_root)) = member_queue.pop() {
            if !visited_members.insert((pkg_idx, is_root)) {
                continue;
            }
            let pkg = &ctx.ws.meta.packages[pkg_idx];
            if !pkg.name.is_empty() {
                out.insert((pkg.name.clone(), pkg.version.clone()));
            }
            let owner_lock_idx = member_lock_index(pkg, &ctx.lock);
            for dep in &pkg.dependencies {
                if dep.kind.as_deref() == Some("dev") && !is_root {
                    continue;
                }
                if eval_dep_target(
                    dep.target.as_deref(),
                    &ctx.probe.versions.rust_host,
                    &ctx.probe.versions.rust_cfg,
                ) == Ok(false)
                {
                    continue;
                }
                if let Some(path) = &dep.path {
                    let dir = ctx.canon(Utf8Path::new(path));
                    if let Some(&child_pkg_idx) = ctx.members.get(&dir) {
                        member_queue.push((child_pkg_idx, false));
                        continue;
                    }
                }
                let Some(owner_li) = owner_lock_idx else {
                    return all_workspace_member_pkgs(ctx);
                };
                let mut matched_lock = false;
                for spec in &ctx.lock[owner_li].dependencies {
                    let (spec_name, _, _) = parse_lock_dep(spec);
                    if spec_name != dep.name {
                        continue;
                    }
                    matched_lock = true;
                    match resolve_lock_dep(&ctx.lock, spec) {
                        Some(dep_li) => {
                            if let Some(&child_pkg_idx) = member_pkg_by_lock.get(&dep_li) {
                                member_queue.push((child_pkg_idx, false));
                            } else {
                                lock_queue.push(dep_li);
                            }
                        }
                        None => {
                            if let Some(ms) = member_by_name.get(dep.name.as_str()) {
                                for &m in ms {
                                    member_queue.push((m, false));
                                }
                            }
                            for (i, l) in ctx.lock.iter().enumerate() {
                                if l.name == dep.name {
                                    lock_queue.push(i);
                                }
                            }
                        }
                    }
                }
                // Optional or inactive deps may not appear in the owner's
                // lockfile entry; if a workspace member matches by name and
                // path wasn't resolved above, leave it out unless it's a path
                // dep (which could still be enabled by features).
                if !matched_lock && dep.path.is_some() {
                    if let Some(ms) = member_by_name.get(dep.name.as_str()) {
                        for &m in ms {
                            member_queue.push((m, false));
                        }
                    }
                    for (i, l) in ctx.lock.iter().enumerate() {
                        if l.name == dep.name && l.source.is_empty() {
                            lock_queue.push(i);
                        }
                    }
                }
            }
        }
        while let Some(lock_idx) = lock_queue.pop() {
            if !visited_lock.insert(lock_idx) {
                continue;
            }
            if let Some(&child_pkg_idx) = member_pkg_by_lock.get(&lock_idx) {
                member_queue.push((child_pkg_idx, false));
                continue;
            }
            let l = &ctx.lock[lock_idx];
            if l.source.is_empty() && !l.name.is_empty() {
                out.insert((l.name.clone(), l.version.clone()));
            }
            for spec in &l.dependencies {
                match resolve_lock_dep(&ctx.lock, spec) {
                    Some(next_idx) => lock_queue.push(next_idx),
                    None => {
                        let (name, _, _) = parse_lock_dep(spec);
                        for (i, cand) in ctx.lock.iter().enumerate() {
                            if cand.name == name {
                                lock_queue.push(i);
                            }
                        }
                    }
                }
            }
        }
    }

    out
}

/// Resolve a workspace member's declared dependency edge to its unique
/// `Cargo.lock` index.
fn resolve_member_dep(
    owner_lock_idx: usize,
    dep: &Dependency,
    lock: &[Locked],
    member_by_dir: &BTreeMap<Utf8PathBuf, usize>,
    canon: &impl Fn(&Utf8Path) -> Utf8PathBuf,
) -> Option<usize> {
    if let Some(path) = &dep.path {
        let dir = canon(Utf8Path::new(path));
        if let Some(&idx) = member_by_dir.get(&dir) {
            return Some(idx);
        }
    }
    let owner = lock.get(owner_lock_idx)?;
    let mut found = None;
    for spec in &owner.dependencies {
        let idx = resolve_lock_dep(lock, spec)?;
        let l = &lock[idx];
        if l.name != dep.name {
            continue;
        }
        if dep.path.is_some() {
            if !l.source.is_empty() {
                continue;
            }
        } else if let Some(s) = &dep.source
            && l.source.split('#').next() != Some(s.split('#').next().unwrap_or(s))
        {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(idx);
    }
    found
}

struct ExpandedMemberFeatures {
    enabled_feats: BTreeSet<String>,
    enabled_opt_deps: BTreeSet<String>,
    dep_extra_feats: BTreeMap<String, BTreeSet<String>>,
    dep_weak_feats: BTreeMap<String, BTreeSet<String>>,
}

/// Expand `req` through `pkg`'s `[features]` table.
fn expand_member_features(pkg: &Package, req: &FeatureReq) -> ExpandedMemberFeatures {
    let opt_dep_keys: BTreeSet<&str> = pkg
        .dependencies
        .iter()
        .filter(|d| d.optional)
        .map(|d| d.rename.as_deref().unwrap_or(d.name.as_str()))
        .collect();
    let mut enabled_feats = BTreeSet::new();
    let mut enabled_opt_deps = BTreeSet::new();
    let mut dep_extra_feats: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut dep_weak_feats: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut todo: Vec<String> = req.features.iter().cloned().collect();
    if req.default_features && pkg.features.contains_key("default") {
        todo.push("default".to_owned());
    }
    while let Some(f) = todo.pop() {
        if !enabled_feats.insert(f.clone()) {
            continue;
        }
        if opt_dep_keys.contains(f.as_str()) && !pkg.features.contains_key(&f) {
            enabled_opt_deps.insert(f.clone());
        }
        for item in pkg.features.get(&f).into_iter().flatten() {
            if let Some(dep_k) = item.strip_prefix("dep:") {
                enabled_opt_deps.insert(dep_k.to_owned());
            } else if let Some((dep_k, sub_f)) = item.split_once("?/") {
                dep_weak_feats
                    .entry(dep_k.to_owned())
                    .or_default()
                    .insert(sub_f.to_owned());
            } else if let Some((dep_k, sub_f)) = item.split_once('/') {
                if opt_dep_keys.contains(dep_k) {
                    enabled_opt_deps.insert(dep_k.to_owned());
                    if pkg.features.contains_key(dep_k) {
                        todo.push(dep_k.to_owned());
                    }
                }
                dep_extra_feats
                    .entry(dep_k.to_owned())
                    .or_default()
                    .insert(sub_f.to_owned());
            } else {
                todo.push(item.clone());
            }
        }
    }
    ExpandedMemberFeatures {
        enabled_feats,
        enabled_opt_deps,
        dep_extra_feats,
        dep_weak_feats,
    }
}

/// Transitive `Cargo.lock` closure reachable from `start` (including `start`).
fn lock_transitive_closure(lock: &[Locked], start: usize) -> Option<BTreeSet<usize>> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(idx) = stack.pop() {
        if !seen.insert(idx) {
            continue;
        }
        for spec in &lock.get(idx)?.dependencies {
            let dep_idx = resolve_lock_dep(lock, spec)?;
            if !seen.contains(&dep_idx) {
                stack.push(dep_idx);
            }
        }
    }
    Some(seen)
}

/// Shared workspace graph inputs for [`analyze_member_graph`].
pub(super) struct GraphCtx<'a, F> {
    pub(super) packages: &'a [Package],
    pub(super) member_pkg_by_lock: &'a BTreeMap<usize, usize>,
    pub(super) member_lock_by_dir: &'a BTreeMap<Utf8PathBuf, usize>,
    pub(super) lock: &'a [Locked],
    pub(super) host: &'a str,
    pub(super) rust_cfg: &'a [String],
    pub(super) canon: &'a F,
}

/// Statically compute a workspace member's solo feature-unification graph and
/// transitive lockfile reachability.
pub(super) fn analyze_member_graph<F: Fn(&Utf8Path) -> Utf8PathBuf>(
    root_pkg_idx: usize,
    g: &GraphCtx<'_, F>,
) -> MemberGraph {
    analyze_member_graph_impl(
        root_pkg_idx,
        FeatureReq {
            default_features: true,
            features: BTreeSet::new(),
        },
        true,
        g,
    )
}

/// Statically compute a workspace member's non-root library dependency
/// feature-unification graph for a specific enabled feature set (no dev
/// dependencies; proc-macro crates build their normal dependencies on host).
pub(super) fn analyze_member_dep_graph<F: Fn(&Utf8Path) -> Utf8PathBuf>(
    root_pkg_idx: usize,
    enabled_feats: &BTreeSet<String>,
    g: &GraphCtx<'_, F>,
) -> MemberGraph {
    analyze_member_graph_impl(
        root_pkg_idx,
        FeatureReq {
            default_features: false,
            features: enabled_feats.clone(),
        },
        false,
        g,
    )
}

fn analyze_member_graph_impl<F: Fn(&Utf8Path) -> Utf8PathBuf>(
    root_pkg_idx: usize,
    root_req: FeatureReq,
    include_root_dev: bool,
    g: &GraphCtx<'_, F>,
) -> MemberGraph {
    let Some(root_lock_idx) = member_lock_index(&g.packages[root_pkg_idx], g.lock) else {
        return MemberGraph::Opaque;
    };
    let mut graph = PkgFeatureGraph::default();
    graph.reach.insert(root_lock_idx);

    let mut target_member_reqs: BTreeMap<usize, FeatureReq> = BTreeMap::new();
    let mut host_member_reqs: BTreeMap<usize, FeatureReq> = BTreeMap::new();
    target_member_reqs.insert(root_lock_idx, root_req);

    let mut worklist: Vec<(usize, bool)> = vec![(root_lock_idx, false)];
    let mut expanded_cache: BTreeMap<(usize, bool), ExpandedMemberFeatures> = BTreeMap::new();

    while let Some((m_lock_idx, is_host)) = worklist.pop() {
        let Some(&pkg_idx) = g.member_pkg_by_lock.get(&m_lock_idx) else {
            return MemberGraph::Opaque;
        };
        let pkg = &g.packages[pkg_idx];
        let req = if is_host {
            host_member_reqs
                .get(&m_lock_idx)
                .cloned()
                .unwrap_or_default()
        } else {
            target_member_reqs
                .get(&m_lock_idx)
                .cloned()
                .unwrap_or_default()
        };
        let exp = expand_member_features(pkg, &req);
        if is_host {
            graph
                .host_member_feats
                .insert(m_lock_idx, exp.enabled_feats.clone());
        } else {
            graph
                .target_member_feats
                .insert(m_lock_idx, exp.enabled_feats.clone());
        }
        let is_root = include_root_dev && m_lock_idx == root_lock_idx && !is_host;
        let is_proc_macro = pkg
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| k == "proc-macro"));

        for dep in &pkg.dependencies {
            let dep_is_host = match dep.kind.as_deref() {
                None => is_host || (!is_root && is_proc_macro),
                Some("dev") => {
                    if !is_root {
                        continue;
                    }
                    false
                }
                Some("build") => true,
                Some(_) => return MemberGraph::Opaque,
            };
            match eval_dep_target(dep.target.as_deref(), g.host, g.rust_cfg) {
                Ok(false) => continue,
                Ok(true) => {}
                Err(()) => return MemberGraph::Opaque,
            }
            let dep_key = dep.rename.as_deref().unwrap_or(dep.name.as_str());
            if dep.optional && !exp.enabled_opt_deps.contains(dep_key) {
                continue;
            }
            let Some(target_lock_idx) =
                resolve_member_dep(m_lock_idx, dep, g.lock, g.member_lock_by_dir, g.canon)
            else {
                return MemberGraph::Opaque;
            };
            let mut child_req = FeatureReq {
                default_features: dep.uses_default_features,
                features: dep.features.iter().cloned().collect(),
            };
            if let Some(extra) = exp.dep_extra_feats.get(dep_key) {
                child_req.features.extend(extra.iter().cloned());
            }
            if let Some(weak) = exp.dep_weak_feats.get(dep_key) {
                child_req.features.extend(weak.iter().cloned());
            }
            graph.reach.insert(target_lock_idx);
            if g.member_pkg_by_lock.contains_key(&target_lock_idx) {
                let reqs = if dep_is_host {
                    &mut host_member_reqs
                } else {
                    &mut target_member_reqs
                };
                let entry = reqs.get_mut(&target_lock_idx);
                let enqueue = match entry {
                    None => {
                        reqs.insert(target_lock_idx, child_req);
                        true
                    }
                    Some(existing) => existing.merge(&child_req),
                };
                if enqueue {
                    worklist.push((target_lock_idx, dep_is_host));
                }
            } else {
                let ext_reqs = if dep_is_host {
                    &mut graph.host_ext_reqs
                } else {
                    &mut graph.target_ext_reqs
                };
                ext_reqs
                    .entry(target_lock_idx)
                    .or_default()
                    .merge(&child_req);
                if !graph.ext_reach.contains_key(&target_lock_idx) {
                    let Some(closure) = lock_transitive_closure(g.lock, target_lock_idx) else {
                        return MemberGraph::Opaque;
                    };
                    graph.reach.extend(closure.iter().copied());
                    graph.ext_reach.insert(target_lock_idx, closure);
                }
            }
        }
        expanded_cache.insert((m_lock_idx, is_host), exp);
    }

    // Collect weak feature requests (`dep?/feat`) for optional dependencies
    // that remained inactive after the fixed point: another package in the
    // same batch that activates that dependency would unify these features.
    for ((m_lock_idx, is_host), exp) in &expanded_cache {
        if exp.dep_weak_feats.is_empty() {
            continue;
        }
        let pkg = &g.packages[g.member_pkg_by_lock[m_lock_idx]];
        let is_root = include_root_dev && *m_lock_idx == root_lock_idx && !*is_host;
        for dep in &pkg.dependencies {
            if !dep.optional {
                continue;
            }
            if dep.kind.as_deref() == Some("dev") && !is_root {
                continue;
            }
            match eval_dep_target(dep.target.as_deref(), g.host, g.rust_cfg) {
                Ok(false) => continue,
                Ok(true) => {}
                Err(()) => return MemberGraph::Opaque,
            }
            let dep_key = dep.rename.as_deref().unwrap_or(dep.name.as_str());
            if exp.enabled_opt_deps.contains(dep_key) {
                continue;
            }
            let Some(weak) = exp.dep_weak_feats.get(dep_key) else {
                continue;
            };
            let Some(target_lock_idx) =
                resolve_member_dep(*m_lock_idx, dep, g.lock, g.member_lock_by_dir, g.canon)
            else {
                return MemberGraph::Opaque;
            };
            graph
                .weak_reqs
                .entry(target_lock_idx)
                .or_default()
                .extend(weak.iter().cloned());
        }
    }

    MemberGraph::Resolved(graph)
}

/// Whether building two workspace members in one `cargo test -p A -p B`
/// invocation is guaranteed to unify identical features for every crate
/// reachable from `a` and every crate reachable from `b` as building each
/// alone.
fn graphs_compatible(a: &PkgFeatureGraph, b: &PkgFeatureGraph) -> bool {
    for &idx in a.reach.intersection(&b.reach) {
        let a_tm = a.target_member_feats.get(&idx);
        let b_tm = b.target_member_feats.get(&idx);
        let a_hm = a.host_member_feats.get(&idx);
        let b_hm = b.host_member_feats.get(&idx);
        if (a_tm.is_some() || b_tm.is_some() || a_hm.is_some() || b_hm.is_some())
            && (a_tm != b_tm || a_hm != b_hm)
        {
            return false;
        }
        let a_te = a.target_ext_reqs.get(&idx);
        let b_te = b.target_ext_reqs.get(&idx);
        let a_he = a.host_ext_reqs.get(&idx);
        let b_he = b.host_ext_reqs.get(&idx);
        if (a_te.is_some() || b_te.is_some() || a_he.is_some() || b_he.is_some())
            && (a_te != b_te || a_he != b_he)
        {
            return false;
        }
    }
    // An external crate exclusive to one member whose transitive closure enters
    // the other member's reach could request extra features on the shared
    // crate (external manifests are not loaded in `--no-deps` metadata).
    for (&ext_idx, ext_closure) in &a.ext_reach {
        if !b.reach.contains(&ext_idx) && !ext_closure.is_disjoint(&b.reach) {
            return false;
        }
    }
    for (&ext_idx, ext_closure) in &b.ext_reach {
        if !a.reach.contains(&ext_idx) && !ext_closure.is_disjoint(&a.reach) {
            return false;
        }
    }
    let weak_ok = |weak: &BTreeMap<usize, BTreeSet<String>>, other: &PkgFeatureGraph| -> bool {
        for (target_idx, feats) in weak {
            if !other.reach.contains(target_idx) {
                continue;
            }
            let is_member = other.target_member_feats.contains_key(target_idx)
                || other.host_member_feats.contains_key(target_idx);
            if is_member {
                let tm_ok = other
                    .target_member_feats
                    .get(target_idx)
                    .is_none_or(|enabled| feats.is_subset(enabled));
                let hm_ok = other
                    .host_member_feats
                    .get(target_idx)
                    .is_none_or(|enabled| feats.is_subset(enabled));
                if !tm_ok || !hm_ok {
                    return false;
                }
            } else {
                let has_t = other.target_ext_reqs.contains_key(target_idx);
                let has_h = other.host_ext_reqs.contains_key(target_idx);
                let t_ok = other
                    .target_ext_reqs
                    .get(target_idx)
                    .is_none_or(|req| feats.is_subset(&req.features));
                let h_ok = other
                    .host_ext_reqs
                    .get(target_idx)
                    .is_none_or(|req| feats.is_subset(&req.features));
                if (!has_t && !has_h) || !t_ok || !h_ok {
                    return false;
                }
            }
        }
        true
    };
    weak_ok(&a.weak_reqs, b) && weak_ok(&b.weak_reqs, a)
}

/// Partition `items` into warm-up groups whose members share identical
/// [`BuildConfigKey`] and pairwise-compatible feature unification.
fn partition_warm_up_groups(items: Vec<WarmUpItem>) -> Vec<WarmUpGroup> {
    let mut groups: Vec<WarmUpGroup> = Vec::new();
    for item in items {
        let MemberGraph::Resolved(ref cand) = item.graph else {
            groups.push(WarmUpGroup { items: vec![item] });
            continue;
        };
        let target_group = groups.iter_mut().find(|g| {
            g.items[0].config == item.config
                && g.items.iter().all(|existing| match &existing.graph {
                    MemberGraph::Resolved(eg) => graphs_compatible(cand, eg),
                    MemberGraph::Opaque => false,
                })
        });
        match target_group {
            Some(g) => g.items.push(item),
            None => groups.push(WarmUpGroup { items: vec![item] }),
        }
    }
    groups
}

/// Slice a warm-up batch's `(arts, runs)` to the exact artifacts and build
/// script runs that `cargo test --manifest-path <pkg>/Cargo.toml <kind>`
/// produces for `(pkg, kind)`. Returns `None` when anything required is
/// missing or ambiguous so the caller falls back to a per-unit build.
fn slice_unit_artifacts(
    pkg: &Package,
    kind: &UnitKind,
    batch: &WarmedBatch,
    is_solo: bool,
    graph: Option<&PkgFeatureGraph>,
    lock: &[Locked],
) -> Option<(Vec<Artifact>, Vec<BuildRun>)> {
    if *kind == UnitKind::Doc {
        return None;
    }
    let reach = if is_solo { None } else { Some(&graph?.reach) };

    let mut unit_arts = Vec::new();
    for a in &batch.arts {
        if a.package_id == pkg.id {
            if keep_own_artifact(a, kind) {
                unit_arts.push(a.clone());
            }
            continue;
        }
        if let Some(reach) = reach {
            let pid = parse_pkgid(&a.package_id)?;
            let idx = resolve_pkgid_in_lock(lock, &pid)?;
            if reach.contains(&idx) && !a.test_profile && (is_lib_like(a) || is_custom_build(a)) {
                unit_arts.push(a.clone());
            }
        } else {
            unit_arts.push(a.clone());
        }
    }

    let mut unit_runs = Vec::new();
    for r in &batch.runs {
        if r.package_id == pkg.id {
            unit_runs.push(r.clone());
            continue;
        }
        if let Some(reach) = reach {
            let pid = parse_pkgid(&r.package_id)?;
            let idx = resolve_pkgid_in_lock(lock, &pid)?;
            if reach.contains(&idx) {
                unit_runs.push(r.clone());
            }
        } else {
            unit_runs.push(r.clone());
        }
    }

    // The unit's own test harness executable must be present.
    let has_harness = unit_arts
        .iter()
        .any(|a| a.package_id == pkg.id && is_unit_target(a, kind));
    if !has_harness {
        return None;
    }

    // Integration tests and benches expect every default-enabled binary target
    // of the package (`CARGO_BIN_EXE_<name>`).
    if matches!(kind, UnitKind::Test(_) | UnitKind::Bench(_)) {
        let defaults = default_features(pkg);
        for t in &pkg.targets {
            if !t.kind.iter().any(|k| k == "bin") {
                continue;
            }
            if !t.required_features.iter().all(|f| defaults.contains(f)) {
                continue;
            }
            let found_bin = unit_arts.iter().any(|a| {
                a.package_id == pkg.id
                    && !a.test_profile
                    && is_bin(a)
                    && a.target_name == t.name
                    && a.executable.is_some()
            });
            if !found_bin {
                return None;
            }
        }
    }

    Some((unit_arts, unit_runs))
}

fn package_spec(pkg: &Package, lock: &[Locked]) -> String {
    let same_name = lock.iter().filter(|l| l.name == pkg.name).count();
    if !pkg.name.is_empty() && same_name == 1 {
        pkg.name.clone()
    } else {
        pkg.id.clone()
    }
}

struct OverlapCtx {
    has_opaque: bool,
    dirty_names: BTreeSet<String>,
    warm_up_reach: BTreeSet<usize>,
}

impl OverlapCtx {
    fn new(
        dirty_to_clean: &BTreeSet<(String, String)>,
        warm_up_items: &[WarmUpItem],
        fallback_cargo: &[(Utf8PathBuf, MemberGraph)],
        has_opaque_fallback: bool,
        ctx: &RunCtx,
    ) -> Self {
        let mut has_opaque = has_opaque_fallback;
        let mut dirty_names: BTreeSet<String> = BTreeSet::new();
        let mut warm_up_reach: BTreeSet<usize> = BTreeSet::new();

        for (name, ver) in dirty_to_clean {
            dirty_names.insert(name.clone());
            dirty_names.insert(name.replace('-', "_"));
            let pid = PkgId {
                name: name.clone(),
                version: ver.clone(),
                source: None,
            };
            if let Some(li) = resolve_pkgid_in_lock(&ctx.lock, &pid) {
                warm_up_reach.insert(li);
            } else {
                has_opaque = true;
            }
        }
        let mut record_member = |canon_dir: &Utf8Path, graph: &MemberGraph| {
            if let Some(&pkg_idx) = ctx.members.get(canon_dir) {
                let pkg = &ctx.ws.meta.packages[pkg_idx];
                dirty_names.insert(pkg.name.clone());
                dirty_names.insert(pkg.name.replace('-', "_"));
                for t in &pkg.targets {
                    dirty_names.insert(t.name.replace('-', "_"));
                }
            }
            match graph {
                MemberGraph::Resolved(g) => warm_up_reach.extend(g.reach.iter().copied()),
                MemberGraph::Opaque => has_opaque = true,
            }
        };
        for item in warm_up_items {
            record_member(&item.canon_dir, &item.graph);
        }
        for (canon_dir, graph) in fallback_cargo {
            record_member(canon_dir, graph);
        }
        Self {
            has_opaque,
            dirty_names,
            warm_up_reach,
        }
    }

    fn can_overlap(
        &self,
        arts: &[Artifact],
        graph: Option<&PkgFeatureGraph>,
        cargo_mtime_unchanged: bool,
    ) -> bool {
        if self.has_opaque {
            return false;
        }
        let Some(graph) = graph else {
            return false;
        };
        for a in arts {
            if self.dirty_names.contains(&a.target_name.replace('-', "_")) {
                return false;
            }
            let Some(pid) = parse_pkgid(&a.package_id) else {
                return false;
            };
            if self.dirty_names.contains(&pid.name)
                || self.dirty_names.contains(&pid.name.replace('-', "_"))
            {
                return false;
            }
        }
        graph.reach.is_disjoint(&self.warm_up_reach) || cargo_mtime_unchanged
    }
}

/// An eligible pure-leaf `#doc` unit that can launch direct `rustdoc --test`
/// immediately when `warm_up_group` streams its non-test `lib` artifact.
struct PendingStreamDoc {
    pkg_idx: usize,
    lock_idx: usize,
    canon_dir: Utf8PathBuf,
    pkg_dir: Utf8PathBuf,
    graph: PkgFeatureGraph,
    rustdoc: Utf8PathBuf,
    rustdoc_id: NativeBinaryIdentity,
}

/// A completed direct `rustdoc --test` overlapped with `warm_up_group`.
struct StreamedDocResult {
    canon_dir: Utf8PathBuf,
    graph: PkgFeatureGraph,
    lib_art: Artifact,
    doc_spec: receipt::DocSpec,
    ran: exec::Ran,
    rustc_used: Option<String>,
}

fn manifest_text_has_no_lints_or_profiles(text: &str, check_workspace_lints: bool) -> bool {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return false;
    };
    if table.contains_key("lints") || table.contains_key("profile") {
        return false;
    }
    if check_workspace_lints
        && table
            .get("workspace")
            .and_then(toml::Value::as_table)
            .is_some_and(|w| w.contains_key("lints"))
    {
        return false;
    }
    true
}

fn manifest_has_no_lints_or_profiles(path: &Utf8Path, check_workspace_lints: bool) -> bool {
    let Ok(text) = std::fs::read_to_string(path.as_std_path()) else {
        return false;
    };
    manifest_text_has_no_lints_or_profiles(&text, check_workspace_lints)
}

fn build_leaf_doc_spec(
    pending: &PendingStreamDoc,
    art: &Artifact,
    meta: &ArtifactDocMeta,
    ctx: &RunCtx,
) -> Option<receipt::DocSpec> {
    let edition = meta.edition.as_deref().filter(|s| !s.is_empty())?;
    let src_path = meta.src_path.as_ref()?;
    let rlib = art
        .filenames
        .iter()
        .find(|f| f.as_str().ends_with(".rlib"))?;
    let crate_name = art.target_name.replace('-', "_");
    if crate_name.is_empty() {
        return None;
    }
    let test_src = src_path
        .strip_prefix(&ctx.ws.root)
        .map(Utf8Path::as_str)
        .unwrap_or(src_path.as_str())
        .to_owned();
    let deps_dir = ctx.target_dir.join("debug").join("deps");
    let args = vec![
        format!("--edition={edition}"),
        "--crate-type".into(),
        "lib".into(),
        "--color".into(),
        "auto".into(),
        "--crate-name".into(),
        crate_name.clone(),
        "--test".into(),
        test_src,
        "--test-run-directory".into(),
        pending.pkg_dir.to_string(),
        "--extern".into(),
        format!("{crate_name}={rlib}"),
        "-L".into(),
        format!("dependency={deps_dir}"),
        "-C".into(),
        "embed-bitcode=no".into(),
        "--check-cfg".into(),
        "cfg(docsrs,test)".into(),
        "--check-cfg".into(),
        "cfg(feature, values())".into(),
        "--error-format".into(),
        "json".into(),
    ];
    Some(receipt::DocSpec {
        rustdoc: pending.rustdoc.clone(),
        rustdoc_id: pending.rustdoc_id.clone(),
        args,
        crate_name,
    })
}

fn group_may_compile_doc(group: &WarmUpGroup, pending: &PendingStreamDoc) -> bool {
    group.items.iter().any(|item| {
        item.canon_dir == pending.canon_dir
            || match &item.graph {
                MemberGraph::Resolved(g) => g.reach.contains(&pending.lock_idx),
                MemberGraph::Opaque => false,
            }
    })
}

impl CargoAdapter {
    /// Build and run `files` (unit ids relative to the project dir): the
    /// cargo lane on this thread, the execution pool on others. Per unit, in
    /// order: the exit code `cargo test` would have had, and the
    /// observations (analysed when `collect`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_units(
        &self,
        files: &[String],
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        pre_warmed: Option<Warmed>,
        already_verified: &BTreeSet<(String, String)>,
        dirty_to_clean: &BTreeSet<(String, String)>,
        fresh_out: Option<&mut Vec<FreshBuildRecord>>,
    ) -> Result<Vec<(Option<i32>, Observed)>, AdapterError> {
        let _span = vci_core::span!(
            info,
            "vci.cargo.run_units",
            units = files.len(),
            collect = collect
        );

        // Zero-thread fast path for single-unit receipt-hit runs (e.g. warm 1u):
        // avoids GraphCtx construction, worker thread spawn, mpsc channel, and
        // a second analyse_all thread pool. If the unit has external crates,
        // pre-verify them concurrently with test execution so verify_registry is
        // hidden behind `execute`.
        if files.len() == 1
            && dirty_to_clean.is_empty()
            && let Some(ref warmed) = pre_warmed
            && let Some((pkg_rel, kind)) = parse_unit(&files[0])
        {
            let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
            let fast_prepared = if kind == UnitKind::Doc {
                warmed
                    .docs_by_dir
                    .contains_key(&canon_dir)
                    .then(|| self.try_prepare_verified_doc(0, &files[0], env, ctx, collect, warmed))
                    .flatten()
            } else {
                warmed
                    .by_dir
                    .get(&canon_dir)
                    .filter(|e| e.from_receipt)
                    .and_then(|_| self.try_prepare_warmed(0, &files[0], env, ctx, collect, warmed))
            };
            if let Some(p) = fast_prepared {
                let has_external = collect
                    && p.arts.iter().any(|a| {
                        parse_pkgid(&a.package_id)
                            .and_then(|id| id.source)
                            .is_some()
                    });
                let (mut ran, block) = if has_external {
                    let ext_arts = p.arts.clone();
                    std::thread::scope(|sc| {
                        let pre = sc.spawn(|| self.preverify_external_artifacts(&ext_arts, ctx));
                        let out = Self::execute(p, env);
                        let _ = pre.join();
                        out
                    })
                } else {
                    Self::execute(p, env)
                };
                let _ = std::io::stderr().write_all(&block);
                if collect && ran.analyse {
                    self.analyse(&mut ran.o, &ran.arts, &ran.runs, ctx);
                }
                return Ok(vec![(ran.code, ran.o)]);
            }
        }

        let results: Mutex<Vec<Option<Ran>>> = Mutex::new(files.iter().map(|_| None).collect());
        let workers = exec::pool_size().min(files.len()).max(1);
        let (tx, rx) = mpsc::channel::<Prepared>();
        let rx = Mutex::new(rx);
        let mut fresh_records: Vec<FreshBuildRecord> = Vec::new();
        let builds_done = AtomicBool::new(false);
        let needs_proxy_env = ctx.cargo_exe.1
            && ctx.proxy_env.get().is_none()
            && (files
                .iter()
                .any(|f| parse_unit(f).is_some_and(|(_, k)| k != UnitKind::Doc))
                || pre_warmed
                    .as_ref()
                    .is_some_and(|w| !w.docs_by_dir.is_empty()));
        // Pre-collect unique external artifacts from receipt-verified builds so
        // `verify_registry` runs concurrently with test execution on warm runs.
        let preverify_arts: Vec<Artifact> = if collect
            && dirty_to_clean.is_empty()
            && let Some(ref warmed) = pre_warmed
        {
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            for batch in &warmed.batches {
                for art in &batch.arts {
                    if parse_pkgid(&art.package_id)
                        .and_then(|id| id.source)
                        .is_some()
                        && seen.insert(art.manifest_path.clone())
                    {
                        out.push(art.clone());
                    }
                }
            }
            for doc in warmed.docs_by_dir.values() {
                for art in &doc.arts {
                    if parse_pkgid(&art.package_id)
                        .and_then(|id| id.source)
                        .is_some()
                        && seen.insert(art.manifest_path.clone())
                    {
                        out.push(art.clone());
                    }
                }
            }
            out
        } else {
            Vec::new()
        };
        let lane = std::thread::scope(|s| {
            if needs_proxy_env {
                s.spawn(|| {
                    let _ = self.resolve_proxy_env(env, ctx);
                });
            }
            if !preverify_arts.is_empty() {
                let arts_ref = &preverify_arts;
                s.spawn(move || {
                    self.preverify_external_artifacts(arts_ref, ctx);
                });
            }
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        // One worker waits for the next unit at a time.
                        let next = lock(&rx).recv();
                        let Ok(p) = next else { break };
                        let idx = p.idx;
                        let (mut ran, block) = Self::execute(p, env);
                        let _ = std::io::stderr().write_all(&block);
                        // Once all cargo builds for this run have completed,
                        // analyse immediately on the worker thread so fast
                        // units overlap analysis with long-running `#doc` units
                        // and avoid spawning a second `analyse_all` thread pool.
                        if collect && ran.analyse && builds_done.load(Ordering::Acquire) {
                            self.analyse(&mut ran.o, &ran.arts, &ran.runs, ctx);
                            ran.analyse = false;
                        }
                        lock(&results)[idx] = Some(ran);
                    }
                });
            }
            let r = self.lane(
                files,
                env,
                ctx,
                collect,
                pre_warmed,
                already_verified,
                dirty_to_clean,
                &mut fresh_records,
                &builds_done,
                &tx,
            );
            drop(tx);
            r
        });
        lane?;
        if let Some(out) = fresh_out {
            out.extend(fresh_records);
        }
        let mut results: Vec<Ran> = results
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .into_iter()
            .zip(files)
            .map(|(r, f)| {
                r.unwrap_or_else(|| {
                    // Defensive: a worker that panicked panics the scope
                    // above, so every unit has a result here.
                    let mut o = Observed {
                        shared_group: None,
                        test_id: f.clone(),
                        ..Default::default()
                    };
                    o.taints.push("cargo: the unit was not run".into());
                    o.result = Some(unit_result("", false, 0));
                    Ran {
                        code: Some(101),
                        o,
                        arts: vec![],
                        runs: vec![],
                        analyse: false,
                    }
                })
            })
            .collect();
        if collect && results.iter().any(|r| r.analyse) {
            let _span = vci_core::span!(info, "vci.cargo.analyse_all", units = results.len());
            // Analyse any remaining units that finished before `builds_done`
            // (e.g. Phase 1 units overlapped with Phase 2 builds).
            let queue = Mutex::new(results.iter_mut());
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            let Some(r) = lock(&queue).next() else { break };
                            if r.analyse {
                                self.analyse(&mut r.o, &r.arts, &r.runs, ctx);
                            }
                        }
                    });
                }
            });
        }
        Ok(results.into_iter().map(|r| (r.code, r.o)).collect())
    }

    /// The cargo lane: dispatch overlap-safe receipt-verified units (including
    /// direct `rustdoc --test` `#doc` units) to the execution pool BEFORE
    /// `cargo clean -p` and `warm_up`, run clean + grouped warm-up builds for
    /// dirty packages concurrently on this thread, then dispatch newly warmed
    /// units and any remaining `#doc` or fallback builds.
    #[allow(clippy::too_many_arguments)]
    fn lane(
        &self,
        files: &[String],
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        pre_warmed: Option<Warmed>,
        already_verified: &BTreeSet<(String, String)>,
        dirty_to_clean: &BTreeSet<(String, String)>,
        fresh_records: &mut Vec<FreshBuildRecord>,
        builds_done: &AtomicBool,
        tx: &mpsc::Sender<Prepared>,
    ) -> Result<(), AdapterError> {
        let mut member_pkg_by_lock: BTreeMap<usize, usize> = BTreeMap::new();
        let mut member_lock_by_dir: BTreeMap<Utf8PathBuf, usize> = BTreeMap::new();
        for (dir, &pkg_idx) in &ctx.members {
            if let Some(lock_idx) = member_lock_index(&ctx.ws.meta.packages[pkg_idx], &ctx.lock) {
                member_pkg_by_lock.insert(lock_idx, pkg_idx);
                member_lock_by_dir.insert(dir.clone(), lock_idx);
            }
        }
        let canon = |p: &Utf8Path| ctx.canon(p);
        let gctx = GraphCtx {
            packages: &ctx.ws.meta.packages,
            member_pkg_by_lock: &member_pkg_by_lock,
            member_lock_by_dir: &member_lock_by_dir,
            lock: &ctx.lock,
            host: &ctx.probe.versions.rust_host,
            rust_cfg: &ctx.probe.versions.rust_cfg,
            canon: &canon,
        };

        let mut warmed = pre_warmed.unwrap_or_default();
        let warm_up_items = self.collect_warm_up_items(files, env, ctx, &warmed, &gctx);
        let warm_up_dirs: BTreeSet<&Utf8Path> = warm_up_items
            .iter()
            .map(|i| i.canon_dir.as_path())
            .collect();
        let mut fallback_cargo: Vec<(Utf8PathBuf, MemberGraph)> = Vec::new();
        let mut has_opaque_fallback = false;
        let mut seen_fallback: BTreeSet<Utf8PathBuf> = BTreeSet::new();
        for f in files {
            let Some((pkg_rel, kind)) = parse_unit(f) else {
                continue;
            };
            let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
            let will_run_cargo = if kind == UnitKind::Doc {
                !warmed.docs_by_dir.contains_key(&canon_dir)
            } else {
                !warmed.by_dir.contains_key(&canon_dir)
                    && !warm_up_dirs.contains(canon_dir.as_path())
            };
            if !will_run_cargo || !seen_fallback.insert(canon_dir.clone()) {
                continue;
            }
            if let Some(&pkg_idx) = ctx.members.get(&canon_dir) {
                let graph = analyze_member_graph(pkg_idx, &gctx);
                fallback_cargo.push((canon_dir, graph));
            } else {
                has_opaque_fallback = true;
            }
        }
        let has_build_work = !dirty_to_clean.is_empty()
            || !warm_up_items.is_empty()
            || !fallback_cargo.is_empty()
            || has_opaque_fallback;
        if !has_build_work {
            builds_done.store(true, Ordering::Release);
        }
        let mut dispatched = vec![false; files.len()];

        // Phase 1: Dispatch verified `#doc` units (longest-job-first) and
        // verified non-doc units that can safely overlap with `clean`,
        // `warm_up`, and any Phase 3 fallback `cargo` builds. Direct
        // `rustdoc --test` and verified test executables never acquire Cargo's
        // `.cargo-lock`.
        if !warmed.by_dir.is_empty() || !warmed.docs_by_dir.is_empty() {
            let overlap = has_build_work.then(|| {
                OverlapCtx::new(
                    dirty_to_clean,
                    &warm_up_items,
                    &fallback_cargo,
                    has_opaque_fallback,
                    ctx,
                )
            });
            let mut early_docs: Vec<Prepared> = Vec::new();
            let mut early_bins: Vec<Prepared> = Vec::new();
            for (idx, unit) in files.iter().enumerate() {
                if let Some((pkg_rel, kind)) = parse_unit(unit) {
                    let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
                    if kind == UnitKind::Doc {
                        if let Some(doc) = warmed.docs_by_dir.get(&canon_dir)
                            && overlap.as_ref().is_none_or(|ov| {
                                ov.can_overlap(
                                    &doc.arts,
                                    Some(&doc.graph),
                                    doc.cargo_mtime_unchanged,
                                )
                            })
                            && let Some(p) =
                                self.try_prepare_verified_doc(idx, unit, env, ctx, collect, &warmed)
                        {
                            dispatched[idx] = true;
                            early_docs.push(p);
                        }
                    } else if let Some(entry) = warmed.by_dir.get(&canon_dir)
                        && entry.from_receipt
                    {
                        let batch = &warmed.batches[entry.batch_idx];
                        if overlap.as_ref().is_none_or(|ov| {
                            ov.can_overlap(
                                &batch.arts,
                                entry.graph.as_ref(),
                                batch.cargo_mtime_unchanged,
                            )
                        }) && let Some(p) =
                            self.try_prepare_warmed(idx, unit, env, ctx, collect, &warmed)
                        {
                            dispatched[idx] = true;
                            early_bins.push(p);
                        }
                    }
                }
            }
            for p in early_docs.into_iter().chain(early_bins) {
                if tx.send(p).is_err() {
                    return Ok(());
                }
            }
        }

        // Phase 2: Clean dirty packages and compile them on the lane thread
        // concurrently with any Phase 1 units already running in the pool.
        if !dirty_to_clean.is_empty() {
            let block = self.clean(dirty_to_clean, env, ctx, false)?;
            let _ = std::io::stderr().write_all(&block);
        }
        let mut pending_docs =
            self.collect_streamable_docs(files, env, ctx, &warmed, &warm_up_items, &gctx);
        let mut streamed_docs: BTreeMap<Utf8PathBuf, StreamedDocResult> = BTreeMap::new();
        self.warm_up_items(
            warm_up_items,
            env,
            ctx,
            collect,
            &mut warmed,
            fresh_records,
            &mut pending_docs,
            &mut streamed_docs,
        )?;

        // Phase 3:
        // 1. Dispatch newly warmed units (just built in Phase 2) and any
        //    overlapped `#doc` units already completed during warm-up.
        // 2. Run `self.prepare` for all remaining non-warmed / uncached `#doc` /
        //    fallback units so every `cargo` build exits before any held-back
        //    verified unit runs.
        // 3. Dispatch held-back verified units (`#doc` first, then binaries).
        let mut deferred: Vec<(usize, &str)> = Vec::new();
        let mut held_back_docs: Vec<Prepared> = Vec::new();
        let mut held_back_bins: Vec<Prepared> = Vec::new();
        let mut phase3_ready: Vec<Prepared> = Vec::new();
        for (idx, unit) in files.iter().enumerate() {
            if dispatched[idx] {
                continue;
            }
            let Some((pkg_rel, kind)) = parse_unit(unit) else {
                deferred.push((idx, unit.as_str()));
                continue;
            };
            let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
            if kind == UnitKind::Doc {
                if let Some(p) =
                    self.try_prepare_verified_doc(idx, unit, env, ctx, collect, &warmed)
                {
                    held_back_docs.push(p);
                } else if let Some(done) = streamed_docs.remove(&canon_dir) {
                    phase3_ready
                        .push(self.prepare_streamed_doc(idx, unit, &pkg_rel, done, ctx, collect));
                } else {
                    deferred.push((idx, unit.as_str()));
                }
            } else if let Some(entry) = warmed.by_dir.get(&canon_dir) {
                if let Some(p) = self.try_prepare_warmed(idx, unit, env, ctx, collect, &warmed) {
                    if entry.from_receipt {
                        held_back_bins.push(p);
                    } else {
                        phase3_ready.push(p);
                    }
                } else {
                    deferred.push((idx, unit.as_str()));
                }
            } else {
                deferred.push((idx, unit.as_str()));
            }
        }
        if deferred.is_empty() {
            // No more cargo builds remain: allow workers to analyse inline as
            // soon as each unit finishes executing.
            builds_done.store(true, Ordering::Release);
        }
        for p in phase3_ready {
            if tx.send(p).is_err() {
                return Ok(());
            }
        }
        for (idx, unit) in deferred {
            let p = self.prepare(
                idx,
                unit,
                env,
                ctx,
                collect,
                &gctx,
                already_verified,
                fresh_records,
            )?;
            if tx.send(p).is_err() {
                // Every worker is gone (they panicked); the scope reports it.
                return Ok(());
            }
        }
        builds_done.store(true, Ordering::Release);
        for p in held_back_docs.into_iter().chain(held_back_bins) {
            if tx.send(p).is_err() {
                break;
            }
        }
        Ok(())
    }

    fn collect_warm_up_items<F: Fn(&Utf8Path) -> Utf8PathBuf>(
        &self,
        files: &[String],
        env: &ChildEnv,
        ctx: &RunCtx,
        warmed: &Warmed,
        gctx: &GraphCtx<'_, F>,
    ) -> Vec<WarmUpItem> {
        let config = BuildConfigKey::for_run(ctx, env);
        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for f in files {
            let Some((pkg_rel, kind)) = parse_unit(f) else {
                continue;
            };
            if kind == UnitKind::Doc {
                continue;
            }
            let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
            if warmed.by_dir.contains_key(&canon_dir) {
                continue;
            }
            let Some(&pkg_idx) = ctx.members.get(&canon_dir) else {
                continue;
            };
            if !seen.insert(canon_dir.clone()) {
                continue;
            }
            let pkg = &ctx.ws.meta.packages[pkg_idx];
            let graph = analyze_member_graph(pkg_idx, gctx);
            items.push(WarmUpItem {
                pkg_rel,
                canon_dir,
                pkg_spec: package_spec(pkg, &ctx.lock),
                config: config.clone(),
                graph,
            });
        }
        items
    }

    /// Identify unverified `#doc` units that belong to pure zero-dep,
    /// zero-feature, zero-build-script library crates and whose non-test `lib`
    /// artifact will be compiled by `warm_up_items`. Returns empty (fail-closed
    /// to `cargo test --doc`) whenever any custom rustdoc/rustc/profile/lints
    /// config could affect `rustdoc --test` arguments.
    fn collect_streamable_docs<F: Fn(&Utf8Path) -> Utf8PathBuf>(
        &self,
        files: &[String],
        env: &ChildEnv,
        ctx: &RunCtx,
        warmed: &Warmed,
        warm_up_items: &[WarmUpItem],
        gctx: &GraphCtx<'_, F>,
    ) -> BTreeMap<String, PendingStreamDoc> {
        let mut out = BTreeMap::new();
        if !cfg!(unix)
            || warm_up_items.is_empty()
            || ctx.has_build_dir
            || receipt::build_cache_disabled(env)
            || !ctx.probe.rustflags.is_empty()
            || !ctx.config.taints.is_empty()
        {
            return out;
        }
        let cfg_files = &ctx.shared_ctx.cargo_configs(env).files;
        if has_custom_rustdoc_config(env, cfg_files) {
            return out;
        }
        let root_manifest_ok = match ctx
            .ws
            .root_manifest_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
        {
            Some(text) => manifest_text_has_no_lints_or_profiles(text, true),
            None => manifest_has_no_lints_or_profiles(&ctx.ws.root.join("Cargo.toml"), true),
        };
        if !root_manifest_ok {
            return out;
        }
        let rustdoc = ctx.probe.sysroot.join("bin").join(exe_name("rustdoc"));
        let Some(rustdoc_id) = native_binary_identity_at(rustdoc.as_std_path()) else {
            return out;
        };
        if is_rustup_proxy(&rustdoc_id) {
            return out;
        }
        for f in files {
            let Some((pkg_rel, kind)) = parse_unit(f) else {
                continue;
            };
            if kind != UnitKind::Doc {
                continue;
            }
            let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
            if warmed.docs_by_dir.contains_key(&canon_dir) {
                continue;
            }
            let Some(&pkg_idx) = ctx.members.get(&canon_dir) else {
                continue;
            };
            let pkg = &ctx.ws.meta.packages[pkg_idx];
            if out.contains_key(&pkg.id)
                || !pkg.dependencies.is_empty()
                || !pkg.features.is_empty()
                || pkg
                    .targets
                    .iter()
                    .any(|t| t.kind.iter().any(|k| k == "custom-build"))
            {
                continue;
            }
            let lib_targets: Vec<_> = pkg
                .targets
                .iter()
                .filter(|t| t.kind.iter().any(|k| LIB_KINDS.contains(&k.as_str())))
                .collect();
            if lib_targets.len() != 1
                || !lib_targets[0].doctest
                || lib_targets[0].kind.len() != 1
                || lib_targets[0].kind[0] != "lib"
            {
                continue;
            }
            let manifest_path = Utf8Path::new(&pkg.manifest_path);
            let Some(pkg_dir) = manifest_path.parent() else {
                continue;
            };
            if !manifest_has_no_lints_or_profiles(manifest_path, false) {
                continue;
            }
            let Some(lock_idx) = member_lock_index(pkg, &ctx.lock) else {
                continue;
            };
            let MemberGraph::Resolved(graph) = analyze_member_graph(pkg_idx, gctx) else {
                continue;
            };
            let will_compile = warm_up_items.iter().any(|item| {
                item.canon_dir == canon_dir
                    || match &item.graph {
                        MemberGraph::Resolved(g) => g.reach.contains(&lock_idx),
                        MemberGraph::Opaque => false,
                    }
            });
            if !will_compile {
                continue;
            }
            out.insert(
                pkg.id.clone(),
                PendingStreamDoc {
                    pkg_idx,
                    lock_idx,
                    canon_dir,
                    pkg_dir: pkg_dir.to_owned(),
                    graph,
                    rustdoc: rustdoc.clone(),
                    rustdoc_id: rustdoc_id.clone(),
                },
            );
        }
        out
    }

    fn leaf_doc_exec_spec(
        &self,
        pkg: &Package,
        doc_spec: &receipt::DocSpec,
        env: &ChildEnv,
        ctx: &RunCtx,
    ) -> exec::Spec {
        let sysroot = &ctx.probe.sysroot;
        let te = exec::TestEnv {
            cargo_exe: ctx.cargo_exe.0.clone(),
            pkg: pkg.fields(),
            bins: vec![],
            out_dir: None,
            script_env: vec![],
            linked_paths: vec![],
            root_output: ctx.target_dir.join("debug"),
            sysroot_libdir: sysroot
                .join("lib/rustlib")
                .join(&ctx.probe.versions.rust_host)
                .join("lib"),
            rustup_lib: ctx.cargo_exe.1.then(|| sysroot.join("lib")),
            crate_name: Some(doc_spec.crate_name.clone()),
            config_env: ctx.config_env.clone(),
            proxy_env: self.resolve_proxy_env(env, ctx).to_vec(),
        };
        let var = |k: &str| Self::child_var_raw(env, k);
        exec::Spec {
            exe: doc_spec.rustdoc.clone(),
            args: doc_spec.args.clone(),
            cwd: ctx.ws.root.clone(),
            vars: te.vars(std::env::consts::OS, &var),
        }
    }

    fn prepare_streamed_doc(
        &self,
        idx: usize,
        unit: &str,
        pkg_rel: &str,
        done: StreamedDocResult,
        ctx: &RunCtx,
        collect: bool,
    ) -> Prepared {
        let mut o = Observed {
            shared_group: None,
            test_id: unit.to_owned(),
            root: self.project_dir.to_string(),
            adapter: "cargo".into(),
            collector: "cargo".into(),
            runner_version: ctx.probe.versions.runner.clone(),
            ..Default::default()
        };
        if collect && let Some(used) = done.rustc_used {
            o.runner_version = used;
        }
        let mut block = format!(
            "vci: overlapped doc-test: cargo test --locked --manifest-path {} --doc\n",
            manifest_arg(pkg_rel),
        )
        .into_bytes();
        block.extend_from_slice(done.ran.header.as_bytes());
        block.extend_from_slice(&done.ran.stderr);
        block.extend_from_slice(done.ran.stdout.as_bytes());
        Prepared {
            idx,
            o,
            arts: vec![done.lib_art],
            runs: vec![],
            block,
            step: Step::Ran {
                code: Some(0),
                text: done.ran.stdout,
                elapsed: done.ran.elapsed_ms,
            },
        }
    }

    /// Warm-up builds of requested packages with non-doc units, grouped by
    /// identical build config and compatible feature unification so compatible
    /// workspace members compile in one parallel `cargo test --no-run -p ...`
    /// invocation. Captures each successful batch's JSON messages for
    /// [`Self::try_prepare_warmed`].
    #[allow(clippy::too_many_arguments)]
    fn warm_up_items(
        &self,
        items: Vec<WarmUpItem>,
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        warmed: &mut Warmed,
        fresh_records: &mut Vec<FreshBuildRecord>,
        pending_docs: &mut BTreeMap<String, PendingStreamDoc>,
        streamed_docs: &mut BTreeMap<Utf8PathBuf, StreamedDocResult>,
    ) -> Result<(), AdapterError> {
        let groups = partition_warm_up_groups(items);
        if groups.is_empty() {
            return Ok(());
        }
        let _span = vci_core::span!(info, "vci.cargo.warm_up", groups = groups.len());
        for group in groups {
            if !self.warm_up_group(
                &group,
                env,
                ctx,
                collect,
                warmed,
                fresh_records,
                pending_docs,
                streamed_docs,
            )? {
                break;
            }
        }
        Ok(())
    }

    /// Run one warm-up group (`--manifest-path` when solo, `-p ...` when
    /// multi-package); returns `false` only when a temporary directory cannot
    /// be created.
    #[allow(clippy::too_many_arguments)]
    fn warm_up_group(
        &self,
        group: &WarmUpGroup,
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        warmed: &mut Warmed,
        fresh_records: &mut Vec<FreshBuildRecord>,
        pending_docs: &mut BTreeMap<String, PendingStreamDoc>,
        streamed_docs: &mut BTreeMap<Utf8PathBuf, StreamedDocResult>,
    ) -> Result<bool, AdapterError> {
        let is_solo = group.items.len() == 1;
        let _span = vci_core::span!(
            info,
            "vci.cargo.warm_up_group",
            packages = group.items.len(),
            solo = is_solo
        );
        let mut retried = false;
        loop {
            let tmp = match tempfile::Builder::new().prefix("vci-cargotmp-").tempdir() {
                Ok(t) => t,
                Err(e) => {
                    let _ = writeln!(
                        std::io::stderr(),
                        "vci: no warm-up build: creating a temporary directory: {e}"
                    );
                    return Ok(false);
                }
            };
            let mut cmd = self.direct_cargo_cmd(env, ctx);
            cmd.args(["test", "--locked", "--no-run"]);
            if is_solo {
                cmd.arg("--manifest-path")
                    .arg(manifest_arg(&group.items[0].pkg_rel));
            } else {
                for item in &group.items {
                    cmd.arg("-p").arg(&item.pkg_spec);
                }
            }
            cmd.arg("--message-format=json")
                .arg("--target-dir")
                .arg(ctx.target_dir.as_str())
                .env("TMPDIR", tmp.path());

            let stream_docs = !retried
                && pending_docs
                    .values()
                    .any(|p| group_may_compile_doc(group, p));
            let stream_json = stream_docs || (collect && !retried);
            let (status, stderr_bytes, arts, runs, spec_docs) = if stream_json {
                cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
                let mut child = cmd.spawn().map_err(|e| self.not_installed("cargo", e))?;
                let mut child_stdout = child.stdout.take().expect("piped stdout");
                let mut child_stderr = child.stderr.take().expect("piped stderr");
                let mut arts = Vec::new();
                let mut runs = Vec::new();
                let (stderr_bytes, spec_docs) = std::thread::scope(|sc| {
                    let stderr_handle = sc.spawn(move || {
                        let mut buf = Vec::new();
                        let _ = child_stderr.read_to_end(&mut buf);
                        buf
                    });
                    // While `cargo test --no-run` compiles, pre-warm immutable
                    // in-repo package manifests and directory digests (for
                    // `receipt_write`) off the critical path.
                    let prewarm_handle = collect.then(|| {
                        let dirs: Vec<Utf8PathBuf> =
                            group.items.iter().map(|i| i.canon_dir.clone()).collect();
                        sc.spawn(move || {
                            for dir in dirs {
                                let _ = ctx.dir_digest_full(&dir);
                                let _ = ctx.manifest_scan(&dir.join("Cargo.toml"));
                            }
                        })
                    });
                    let mut doc_handles = Vec::new();
                    let mut ext_handles = Vec::new();
                    let mut seen_ext: BTreeSet<Utf8PathBuf> = BTreeSet::new();
                    let reader = BufReader::new(&mut child_stdout);
                    for line in reader.lines() {
                        let Ok(line) = line else { break };
                        match parse_message_line(&line) {
                            ParsedMessage::Artifact(art, meta) => {
                                if collect
                                    && parse_pkgid(&art.package_id)
                                        .and_then(|id| id.source)
                                        .is_some()
                                    && seen_ext.insert(art.manifest_path.clone())
                                {
                                    let ext_art = art.clone();
                                    ext_handles.push(sc.spawn(move || {
                                        self.preverify_external_artifact(&ext_art, ctx);
                                    }));
                                }
                                if stream_docs
                                    && !art.test_profile
                                    && !art.fresh
                                    && art.kind.len() == 1
                                    && art.kind[0] == "lib"
                                    && meta.crate_types.len() == 1
                                    && meta.crate_types[0] == "lib"
                                    && meta.doctest
                                    && art.features.is_empty()
                                    && let Some(pending) = pending_docs.remove(&art.package_id)
                                    && let Some(doc_spec) =
                                        build_leaf_doc_spec(&pending, &art, &meta, ctx)
                                {
                                    let pkg = &ctx.ws.meta.packages[pending.pkg_idx];
                                    let lib_art = art.clone();
                                    doc_handles.push(sc.spawn(move || {
                                        let _ds = vci_core::span!(
                                            info,
                                            "vci.cargo.overlapped_doc",
                                            crate_name = doc_spec.crate_name.clone()
                                        );
                                        let spec =
                                            self.leaf_doc_exec_spec(pkg, &doc_spec, env, ctx);
                                        match exec::run(&spec, env) {
                                            Ok(ran) if ran.success => Some(StreamedDocResult {
                                                canon_dir: pending.canon_dir,
                                                graph: pending.graph,
                                                lib_art,
                                                doc_spec,
                                                ran,
                                                rustc_used: None,
                                            }),
                                            _ => None,
                                        }
                                    }));
                                }
                                arts.push(art);
                            }
                            ParsedMessage::BuildRun(r) => runs.push(r),
                            ParsedMessage::OtherJson | ParsedMessage::Text => {}
                        }
                    }
                    let stderr_bytes = stderr_handle
                        .join()
                        .unwrap_or_else(|e| std::panic::resume_unwind(e));
                    if let Some(h) = prewarm_handle {
                        h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
                    }
                    for h in ext_handles {
                        h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
                    }
                    let mut done = Vec::new();
                    for h in doc_handles {
                        if let Some(res) = h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
                        {
                            done.push(res);
                        }
                    }
                    (stderr_bytes, done)
                });
                let status = child.wait().map_err(|e| self.not_installed("cargo", e))?;
                (status, stderr_bytes, arts, runs, spec_docs)
            } else {
                let out = cmd.output().map_err(|e| self.not_installed("cargo", e))?;
                let (arts, runs, _) = split_messages(&String::from_utf8_lossy(&out.stdout));
                (out.status, out.stderr, arts, runs, Vec::new())
            };

            let mut block = format!(
                "vci: warm-up build: {} (exit {})\n",
                describe(&cmd),
                status
                    .code()
                    .map_or_else(|| "signal".to_owned(), |c| c.to_string())
            )
            .into_bytes();
            block.extend_from_slice(&stderr_bytes);
            if collect && !retried {
                let reused = self.reused_repo_packages(&arts, ctx);
                if !reused.is_empty() {
                    retried = true;
                    block.extend_from_slice(
                        format!(
                            "vci: cargo reused {} from an earlier build; rebuilding it\n",
                            reused
                                .iter()
                                .map(|(n, v)| format!("{n}@{v}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                        .as_bytes(),
                    );
                    block.extend(self.clean(&reused, env, ctx, true)?);
                    let _ = std::io::stderr().write_all(&block);
                    continue;
                }
            }
            if !status.success() {
                block.extend_from_slice(
                    b"vci: the warm-up build failed; each unit's own build compiles what it needs\n",
                );
            } else {
                let (rustc_used_val, used_sysroot) = if collect {
                    rustc_info(&ctx.target_dir, Some(&ctx.probe.sysroot))
                } else {
                    (
                        None,
                        rustc_sysroot(&ctx.target_dir, Some(&ctx.probe.sysroot)),
                    )
                };
                let sysroot_matches = used_sysroot
                    .as_deref()
                    .is_none_or(|s| s == ctx.probe.sysroot);
                if sysroot_matches {
                    for mut res in spec_docs {
                        res.rustc_used = rustc_used_val.clone();
                        if collect {
                            fresh_records.push(FreshBuildRecord {
                                canon_dir: res.canon_dir.clone(),
                                graph: res.graph.clone(),
                                arts: vec![res.lib_art.clone()],
                                runs: vec![],
                                rustc_used: rustc_used_val.clone(),
                                is_root_test: false,
                                doc_spec: Some(res.doc_spec.clone()),
                            });
                        }
                        streamed_docs.insert(res.canon_dir.clone(), res);
                    }
                }
                if collect {
                    for item in &group.items {
                        if let MemberGraph::Resolved(g) = &item.graph {
                            fresh_records.push(FreshBuildRecord {
                                canon_dir: item.canon_dir.clone(),
                                graph: g.clone(),
                                arts: arts.clone(),
                                runs: runs.clone(),
                                rustc_used: rustc_used_val.clone(),
                                is_root_test: true,
                                doc_spec: None,
                            });
                        }
                    }
                }
                let batch_idx = warmed.batches.len();
                warmed.batches.push(WarmedBatch {
                    arts,
                    runs,
                    rustc_used: rustc_used_val,
                    used_sysroot,
                    cargo_mtime_unchanged: true,
                });
                for item in &group.items {
                    let graph = match &item.graph {
                        MemberGraph::Resolved(g) => Some(g.clone()),
                        MemberGraph::Opaque => None,
                    };
                    warmed.by_dir.insert(
                        item.canon_dir.clone(),
                        WarmedPkg {
                            batch_idx,
                            is_solo,
                            from_receipt: false,
                            graph,
                        },
                    );
                }
            }
            let _ = std::io::stderr().write_all(&block);
            return Ok(true);
        }
    }

    /// Prepare one unit directly from a successful warm-up build, avoiding a
    /// redundant per-unit `cargo test --no-run --message-format=json` call.
    /// Returns `None` for doctests, invalid unit ids, or any unit not cleanly
    /// satisfied by the warm-up output (the caller then runs [`Self::prepare`]).
    fn try_prepare_warmed(
        &self,
        idx: usize,
        unit: &str,
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        warmed: &Warmed,
    ) -> Option<Prepared> {
        let (pkg_rel, kind) = parse_unit(unit)?;
        if kind == UnitKind::Doc {
            return None;
        }
        let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
        let entry = warmed.by_dir.get(&canon_dir)?;
        let pkg = ctx.member(&self.project_dir, &pkg_rel)?;
        let batch = &warmed.batches[entry.batch_idx];
        let (arts, runs) = slice_unit_artifacts(
            pkg,
            &kind,
            batch,
            entry.is_solo,
            entry.graph.as_ref(),
            &ctx.lock,
        )?;
        if collect && !self.reused_repo_packages(&arts, ctx).is_empty() {
            return None;
        }
        let spec = self
            .exec_spec(
                &pkg_rel,
                &kind,
                &arts,
                &runs,
                env,
                ctx,
                batch.used_sysroot.as_deref(),
            )
            .ok()?;
        let mut o = Observed {
            shared_group: None,
            test_id: unit.to_owned(),
            root: self.project_dir.to_string(),
            adapter: "cargo".into(),
            collector: "cargo".into(),
            runner_version: ctx.probe.versions.runner.clone(),
            ..Default::default()
        };
        if collect && let Some(used) = &batch.rustc_used {
            o.runner_version = used.clone();
        }
        let sel = kind.selector().join(" ");
        let tag = if entry.from_receipt {
            "reused verified build"
        } else {
            "reused warm-up build"
        };
        let block = format!(
            "vci: {tag}: cargo test --locked --manifest-path {} {} --no-run\n",
            manifest_arg(&pkg_rel),
            sel,
        )
        .into_bytes();
        Some(Prepared {
            idx,
            o,
            arts,
            runs,
            block,
            step: Step::Exec(spec),
        })
    }

    /// Prepare a `#doc` unit directly from a verified `DocTest` receipt so
    /// `rustdoc --test` executes in the worker pool without acquiring Cargo's
    /// target-dir lock.
    fn try_prepare_verified_doc(
        &self,
        idx: usize,
        unit: &str,
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        warmed: &Warmed,
    ) -> Option<Prepared> {
        let (pkg_rel, kind) = parse_unit(unit)?;
        if kind != UnitKind::Doc {
            return None;
        }
        let canon_dir = ctx.canon(&self.project_dir.join(&pkg_rel));
        let doc = warmed.docs_by_dir.get(&canon_dir)?;
        if collect && !self.reused_repo_packages(&doc.arts, ctx).is_empty() {
            return None;
        }
        let spec = self.doc_exec_spec(&pkg_rel, doc, env, ctx).ok()?;
        let mut o = Observed {
            shared_group: None,
            test_id: unit.to_owned(),
            root: self.project_dir.to_string(),
            adapter: "cargo".into(),
            collector: "cargo".into(),
            runner_version: ctx.probe.versions.runner.clone(),
            ..Default::default()
        };
        if collect && let Some(used) = &doc.rustc_used {
            o.runner_version = used.clone();
        }
        let block = format!(
            "vci: reused verified build: cargo test --locked --manifest-path {} --doc\n",
            manifest_arg(&pkg_rel),
        )
        .into_bytes();
        Some(Prepared {
            idx,
            o,
            arts: doc.arts.clone(),
            runs: doc.runs.clone(),
            block,
            step: Step::Exec(spec),
        })
    }

    /// The cargo lane's per-unit fallback build (`--no-run`), or its doctests.
    #[allow(clippy::too_many_arguments)]
    fn prepare<F: Fn(&Utf8Path) -> Utf8PathBuf>(
        &self,
        idx: usize,
        unit: &str,
        env: &ChildEnv,
        ctx: &RunCtx,
        collect: bool,
        gctx: &GraphCtx<'_, F>,
        already_verified: &BTreeSet<(String, String)>,
        fresh_records: &mut Vec<FreshBuildRecord>,
    ) -> Result<Prepared, AdapterError> {
        let _span = vci_core::span!(info, "vci.cargo.prepare", unit = unit.to_owned());
        let mut p = Prepared {
            idx,
            o: Observed {
                shared_group: None,
                test_id: unit.to_owned(),
                root: self.project_dir.to_string(),
                adapter: "cargo".into(),
                collector: "cargo".into(),
                runner_version: ctx.probe.versions.runner.clone(),
                ..Default::default()
            },
            arts: vec![],
            runs: vec![],
            block: vec![],
            step: Step::Done { code: Some(1) },
        };
        let Some((pkg_rel, kind)) = parse_unit(unit) else {
            p.o.taints.push(format!("cargo: {unit:?} is not a unit id"));
            p.o.result = Some(unit_result("", false, 0));
            p.block = format!("vci: {unit:?} is not a cargo unit\n").into_bytes();
            return Ok(p);
        };
        let doc = kind == UnitKind::Doc;
        let mut retried = false;
        loop {
            let tmp = match tempfile::Builder::new().prefix("vci-cargotmp-").tempdir() {
                Ok(t) => t,
                Err(e) => {
                    let msg = format!("creating a temporary directory for the build: {e}");
                    p.block
                        .extend_from_slice(format!("vci: {unit}: {msg}\n").as_bytes());
                    p.o.taints.push(format!("cargo: {msg}"));
                    p.o.result = Some(unit_result("", false, 0));
                    p.step = Step::Done { code: Some(101) };
                    return Ok(p);
                }
            };
            let mut cmd = self.direct_cargo_cmd(env, ctx);
            cmd.args(["test", "--locked", "--manifest-path"])
                .arg(manifest_arg(&pkg_rel))
                .args(kind.selector());
            if !doc {
                cmd.arg("--no-run");
            } else if collect
                && cfg!(unix)
                && !receipt::build_cache_disabled(env)
                && !ctx.has_build_dir
            {
                cmd.arg("-v");
            }
            cmd.arg("--message-format=json")
                .arg("--target-dir")
                .arg(ctx.target_dir.as_str())
                .env("TMPDIR", tmp.path());
            let started = std::time::Instant::now();
            let out = cmd.output().map_err(|e| self.not_installed("cargo", e))?;
            let elapsed = started.elapsed().as_millis() as u64;
            let stdout = String::from_utf8_lossy(&out.stdout);
            let (arts, runs, text) = split_messages(&stdout);
            p.block.extend_from_slice(
                format!(
                    "vci: {} (exit {})\n",
                    describe(&cmd),
                    out.status
                        .code()
                        .map_or_else(|| "signal".to_owned(), |c| c.to_string())
                )
                .as_bytes(),
            );
            p.block.extend_from_slice(&out.stderr);
            p.block.extend_from_slice(text.as_bytes());
            let mut used_sysroot: Option<Utf8PathBuf> = None;
            if collect {
                // A crate of the repository vci did not clean at the start
                // of the run (a path dependency outside the workspace, a
                // crate vendored in the repository) and that cargo reused:
                // clean it and build the unit again, once.
                let reused = self.reused_repo_packages(&arts, ctx);
                if !reused.is_empty() && !retried {
                    retried = true;
                    p.block.extend_from_slice(
                        format!(
                            "vci: cargo reused {} from an earlier build; rebuilding it and running {unit} again\n",
                            reused
                                .iter()
                                .map(|(n, v)| format!("{n}@{v}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                        .as_bytes(),
                    );
                    p.block.extend(self.clean(&reused, env, ctx, true)?);
                    continue;
                }
                // The rustc cargo actually built with; `vci run` refuses the
                // unit if it is not the one probed (and recorded in the
                // toolchain).
                let (used, sys) = rustc_info(&ctx.target_dir, Some(&ctx.probe.sysroot));
                used_sysroot = sys;
                if let Some(used_ver) = &used {
                    p.o.runner_version = used_ver.clone();
                }
                if doc
                    && out.status.success()
                    && let Some(canon_dir) = Some(ctx.canon(&self.project_dir.join(&pkg_rel)))
                    && let Some(&pkg_idx) = ctx.members.get(&canon_dir)
                {
                    let pkg = &ctx.ws.meta.packages[pkg_idx];
                    let doc_spec = receipt::parse_rustdoc_invocation(
                        &String::from_utf8_lossy(&out.stderr),
                        env,
                    );
                    if (doc_spec.is_some()
                        || !already_verified.contains(&(pkg.name.clone(), pkg.version.clone())))
                        && let MemberGraph::Resolved(g) = analyze_member_graph(pkg_idx, gctx)
                    {
                        fresh_records.push(FreshBuildRecord {
                            canon_dir,
                            graph: g,
                            arts: arts.clone(),
                            runs: runs.clone(),
                            rustc_used: used,
                            is_root_test: false,
                            doc_spec,
                        });
                    }
                }
            }
            p.step = if doc || !out.status.success() {
                Step::Ran {
                    code: out.status.code(),
                    text,
                    elapsed,
                }
            } else {
                let sys = used_sysroot
                    .or_else(|| rustc_sysroot(&ctx.target_dir, Some(&ctx.probe.sysroot)));
                match self.exec_spec(&pkg_rel, &kind, &arts, &runs, env, ctx, sys.as_deref()) {
                    Ok(spec) => Step::Exec(spec),
                    Err(e) => {
                        p.block
                            .extend_from_slice(format!("vci: {unit}: {e}\n").as_bytes());
                        p.o.taints.push(format!("cargo: {e}"));
                        Step::Ran {
                            code: Some(101),
                            text: String::new(),
                            elapsed: 0,
                        }
                    }
                }
            };
            p.arts = arts;
            p.runs = runs;
            return Ok(p);
        }
    }

    /// How to run the unit's test executable: the one its own build
    /// reported, with what `cargo test` adds to the environment.
    #[allow(clippy::too_many_arguments)]
    fn exec_spec(
        &self,
        pkg_rel: &str,
        kind: &UnitKind,
        arts: &[Artifact],
        runs: &[BuildRun],
        env: &ChildEnv,
        ctx: &RunCtx,
        used_sysroot: Option<&Utf8Path>,
    ) -> Result<exec::Spec, String> {
        let pkg = ctx
            .member(&self.project_dir, pkg_rel)
            .ok_or_else(|| format!("no workspace member has the package directory {pkg_rel}"))?;
        let manifest = Utf8PathBuf::from(&pkg.manifest_path);
        let dir = manifest
            .parent()
            .ok_or_else(|| format!("{manifest} has no directory"))?
            .to_owned();
        let pkg_dir = ctx.canon(&dir);
        let own: Vec<&Artifact> = arts
            .iter()
            .filter(|a| {
                a.manifest_path
                    .parent()
                    .is_some_and(|d| ctx.canon(d) == pkg_dir)
            })
            .collect();
        let unit = own
            .iter()
            .find(|a| is_unit_target(a, kind))
            .ok_or_else(|| {
                format!(
                    "the build of {pkg_rel}#{} reported no test executable for it",
                    kind.id()
                )
            })?;
        let exe = unit.executable.clone().expect("is_unit_target checks it");
        // Integration tests and benches: the package's binaries.
        let bins = if matches!(kind, UnitKind::Test(_) | UnitKind::Bench(_)) {
            own.iter()
                .filter(|a| !a.test_profile && a.kind.iter().any(|k| k == "bin"))
                .filter_map(|a| Some((a.target_name.clone(), a.executable.clone()?)))
                .collect()
        } else {
            vec![]
        };
        let script = runs.iter().rev().find(|r| r.package_id == unit.package_id);
        // rustup's toolchain (the probe's) for the proxy's library
        // directory; the rustc cargo built with for the sysroot's (cargo
        // started by rustup's proxy can find another rustc on PATH).
        let sysroot = &ctx.probe.sysroot;
        let used_sysroot = used_sysroot.unwrap_or(sysroot);
        let te = exec::TestEnv {
            cargo_exe: ctx.cargo_exe.0.clone(),
            pkg: pkg.fields(),
            bins,
            out_dir: script.map(|r| r.out_dir.clone()),
            script_env: script.map(|r| r.env.clone()).unwrap_or_default(),
            linked_paths: runs
                .iter()
                .flat_map(|r| r.linked_paths.iter().cloned())
                .collect(),
            root_output: ctx.target_dir.join("debug"),
            sysroot_libdir: used_sysroot
                .join("lib/rustlib")
                .join(&ctx.probe.versions.rust_host)
                .join("lib"),
            rustup_lib: ctx.cargo_exe.1.then(|| sysroot.join("lib")),
            crate_name: None,
            config_env: ctx.config_env.clone(),
            proxy_env: self.resolve_proxy_env(env, ctx).to_vec(),
        };
        let var = |k: &str| Self::child_var_raw(env, k);
        Ok(exec::Spec {
            exe,
            args: vec![],
            cwd: dir,
            vars: te.vars(std::env::consts::OS, &var),
        })
    }

    /// How to run a verified `#doc` unit directly via `rustdoc --test`, with
    /// the exact environment `cargo test --doc` passes.
    fn doc_exec_spec(
        &self,
        pkg_rel: &str,
        doc: &WarmedDoc,
        env: &ChildEnv,
        ctx: &RunCtx,
    ) -> Result<exec::Spec, String> {
        let pkg = ctx
            .member(&self.project_dir, pkg_rel)
            .ok_or_else(|| format!("no workspace member has the package directory {pkg_rel}"))?;
        let script = doc.runs.iter().rev().find(|r| r.package_id == pkg.id);
        let sysroot = &ctx.probe.sysroot;
        let used_sysroot = doc.used_sysroot.as_deref().unwrap_or(sysroot);
        let te = exec::TestEnv {
            cargo_exe: ctx.cargo_exe.0.clone(),
            pkg: pkg.fields(),
            bins: vec![],
            out_dir: script.map(|r| r.out_dir.clone()),
            script_env: script.map(|r| r.env.clone()).unwrap_or_default(),
            linked_paths: doc
                .runs
                .iter()
                .flat_map(|r| r.linked_paths.iter().cloned())
                .collect(),
            root_output: ctx.target_dir.join("debug"),
            sysroot_libdir: used_sysroot
                .join("lib/rustlib")
                .join(&ctx.probe.versions.rust_host)
                .join("lib"),
            rustup_lib: ctx.cargo_exe.1.then(|| sysroot.join("lib")),
            crate_name: Some(doc.doc_spec.crate_name.clone()),
            config_env: ctx.config_env.clone(),
            proxy_env: self.resolve_proxy_env(env, ctx).to_vec(),
        };
        let var = |k: &str| Self::child_var_raw(env, k);
        Ok(exec::Spec {
            exe: doc.doc_spec.rustdoc.clone(),
            args: doc.doc_spec.args.clone(),
            cwd: ctx.ws.root.clone(),
            vars: te.vars(std::env::consts::OS, &var),
        })
    }

    /// The execution pool's part of one unit: run it. Returns what is left
    /// to analyse, with the exit code `cargo test` would have had (101 for a
    /// failed test executable, whatever its own status), and the unit's
    /// output.
    fn execute(p: Prepared, env: &ChildEnv) -> (Ran, Vec<u8>) {
        let _span = vci_core::span!(info, "vci.cargo.execute", unit = p.o.test_id.clone());
        let Prepared {
            mut o,
            arts,
            runs,
            mut block,
            step,
            ..
        } = p;
        let code = match step {
            Step::Done { code } => {
                let ran = Ran {
                    code,
                    o,
                    arts,
                    runs,
                    analyse: false,
                };
                return (ran, block);
            }
            Step::Ran {
                code,
                text,
                elapsed,
            } => {
                o.result = Some(unit_result(&text, code == Some(0), elapsed));
                code
            }
            Step::Exec(spec) => match exec::run(&spec, env) {
                Ok(r) => {
                    block.extend_from_slice(r.header.as_bytes());
                    block.extend_from_slice(&r.stderr);
                    block.extend_from_slice(r.stdout.as_bytes());
                    o.result = Some(unit_result(&r.stdout, r.success, r.elapsed_ms));
                    if r.success { Some(0) } else { Some(101) }
                }
                Err(e) => {
                    let msg = format!("cannot run the test executable {}: {e}", spec.exe);
                    block.extend_from_slice(format!("vci: {msg}\n").as_bytes());
                    o.taints.push(format!("cargo: {msg}"));
                    o.result = Some(unit_result("", false, 0));
                    Some(101)
                }
            },
        };
        let ran = Ran {
            code,
            o,
            arts,
            runs,
            analyse: true,
        };
        (ran, block)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::process::Command;

    use super::*;
    use crate::Adapter as _;

    fn pkg(
        name: &str,
        features: &[(&str, &[&str])],
        deps: Vec<Dependency>,
        targets: Vec<super::super::Target>,
    ) -> Package {
        Package {
            id: format!("path+file:///ws/{name}#0.1.0"),
            name: name.into(),
            version: "0.1.0".into(),
            manifest_path: format!("/ws/{name}/Cargo.toml"),
            targets,
            features: features
                .iter()
                .map(|(k, v)| ((*k).into(), v.iter().map(|s| (*s).to_owned()).collect()))
                .collect(),
            dependencies: deps,
            authors: vec![],
            description: None,
            homepage: None,
            repository: None,
            license: None,
            license_file: None,
            rust_version: None,
            readme: None,
        }
    }

    fn dep_path(
        name: &str,
        features: &[&str],
        uses_default: bool,
        kind: Option<&str>,
    ) -> Dependency {
        Dependency {
            name: name.into(),
            kind: kind.map(str::to_owned),
            rename: None,
            optional: false,
            uses_default_features: uses_default,
            features: features.iter().map(|s| (*s).to_owned()).collect(),
            target: None,
            path: Some(format!("/ws/{name}")),
            source: None,
        }
    }

    fn dep_ext(name: &str, features: &[&str], uses_default: bool, optional: bool) -> Dependency {
        Dependency {
            name: name.into(),
            kind: None,
            rename: None,
            optional,
            uses_default_features: uses_default,
            features: features.iter().map(|s| (*s).to_owned()).collect(),
            target: None,
            path: None,
            source: Some("registry+https://github.com/rust-lang/crates.io-index".into()),
        }
    }

    fn locked_path(name: &str, deps: &[&str]) -> Locked {
        Locked {
            name: name.into(),
            version: "0.1.0".into(),
            source: String::new(),
            checksum: String::new(),
            dependencies: deps.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn locked_ext(name: &str, ver: &str, deps: &[&str]) -> Locked {
        Locked {
            name: name.into(),
            version: ver.into(),
            source: "registry+https://github.com/rust-lang/crates.io-index".into(),
            checksum: "abc".into(),
            dependencies: deps.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn base_cfg() -> BuildConfigKey {
        BuildConfigKey {
            workspace_root: "/ws".into(),
            target_dir: "/ws/target/vci".into(),
            cargo_flags: vec!["--locked".into()],
            env: vec![],
        }
    }

    fn make_groups(
        pkgs: &[Package],
        lock: &[Locked],
        configs: Option<&[BuildConfigKey]>,
    ) -> Vec<Vec<String>> {
        let mut by_lock = BTreeMap::new();
        let mut by_dir = BTreeMap::new();
        for (i, p) in pkgs.iter().enumerate() {
            if let Some(li) = member_lock_index(p, lock) {
                by_lock.insert(li, i);
                let dir = Utf8Path::new(&p.manifest_path).parent().unwrap().to_owned();
                by_dir.insert(dir, li);
            }
        }
        let canon = |p: &Utf8Path| p.to_owned();
        let host = "x86_64-unknown-linux-gnu";
        let rust_cfg = vec!["target_os=\"linux\"".to_owned(), "unix".to_owned()];
        let gctx = GraphCtx {
            packages: pkgs,
            member_pkg_by_lock: &by_lock,
            member_lock_by_dir: &by_dir,
            lock,
            host,
            rust_cfg: &rust_cfg,
            canon: &canon,
        };
        let items: Vec<WarmUpItem> = pkgs
            .iter()
            .enumerate()
            .map(|(i, p)| WarmUpItem {
                pkg_rel: p.name.clone(),
                canon_dir: Utf8Path::new(&p.manifest_path).parent().unwrap().to_owned(),
                pkg_spec: package_spec(p, lock),
                config: configs.map_or_else(base_cfg, |c| c[i].clone()),
                graph: analyze_member_graph(i, &gctx),
            })
            .collect();
        partition_warm_up_groups(items)
            .into_iter()
            .map(|g| g.items.into_iter().map(|it| it.pkg_rel).collect())
            .collect()
    }

    #[test]
    fn compatible_workspace_members_share_one_warm_up_group() {
        let pkgs = [
            pkg("a", &[], vec![], vec![]),
            pkg("b", &[], vec![], vec![]),
            pkg("c", &[], vec![], vec![]),
            pkg(
                "d",
                &[],
                vec![
                    dep_path("a", &[], true, None),
                    dep_ext("hex", &[], true, false),
                ],
                vec![],
            ),
        ];
        let lock = [
            locked_path("a", &[]),
            locked_path("b", &[]),
            locked_path("c", &[]),
            locked_path("d", &["a", "hex"]),
            locked_ext("hex", "0.4.3", &[]),
        ];
        assert_eq!(
            make_groups(&pkgs, &lock, None),
            vec![vec!["a", "b", "c", "d"]]
        );
    }

    #[test]
    fn conflicting_feature_unification_splits_warm_up_groups() {
        // Case 1: fb enables feature `x` on workspace member `fa`.
        let pkgs = [
            pkg("fa", &[("x", &[])], vec![], vec![]),
            pkg("fb", &[], vec![dep_path("fa", &["x"], true, None)], vec![]),
            pkg("indep", &[], vec![], vec![]),
        ];
        let lock = [
            locked_path("fa", &[]),
            locked_path("fb", &["fa"]),
            locked_path("indep", &[]),
        ];
        assert_eq!(
            make_groups(&pkgs, &lock, None),
            vec![vec!["fa", "indep"], vec!["fb"]]
        );

        // Case 2: two packages enable different features on a shared external crate.
        let pkgs = [
            pkg(
                "pa",
                &[],
                vec![dep_ext("tokio", &["rt"], false, false)],
                vec![],
            ),
            pkg(
                "pb",
                &[],
                vec![dep_ext("tokio", &["rt", "net"], false, false)],
                vec![],
            ),
            pkg(
                "pc",
                &[],
                vec![dep_ext("tokio", &["rt"], false, false)],
                vec![],
            ),
        ];
        let lock = [
            locked_path("pa", &["tokio"]),
            locked_path("pb", &["tokio"]),
            locked_path("pc", &["tokio"]),
            locked_ext("tokio", "1.0.0", &[]),
        ];
        assert_eq!(
            make_groups(&pkgs, &lock, None),
            vec![vec!["pa", "pc"], vec!["pb"]]
        );

        // Case 3: default-features = false vs true on a workspace member with default features.
        let pkgs = [
            pkg(
                "base",
                &[("default", &["std"]), ("std", &[])],
                vec![],
                vec![],
            ),
            pkg(
                "nostd",
                &[],
                vec![dep_path("base", &[], false, None)],
                vec![],
            ),
        ];
        let lock = [locked_path("base", &[]), locked_path("nostd", &["base"])];
        assert_eq!(
            make_groups(&pkgs, &lock, None),
            vec![vec!["base"], vec!["nostd"]]
        );

        // Case 4: exclusive external crates reaching a shared transitive crate.
        let pkgs = [
            pkg("e1", &[], vec![dep_ext("ext_a", &[], true, false)], vec![]),
            pkg("e2", &[], vec![dep_ext("ext_b", &[], true, false)], vec![]),
        ];
        let lock = [
            locked_path("e1", &["ext_a"]),
            locked_path("e2", &["ext_b"]),
            locked_ext("ext_a", "1.0.0", &["shared"]),
            locked_ext("ext_b", "1.0.0", &["shared"]),
            locked_ext("shared", "1.0.0", &[]),
        ];
        assert_eq!(
            make_groups(&pkgs, &lock, None),
            vec![vec!["e1"], vec!["e2"]]
        );

        // Case 5: weak dependency feature (`opt?/extra`) on an inactive optional
        // dep conflicts with another member that activates `opt` without `extra`.
        let pkgs = [
            pkg(
                "w1",
                &[("default", &["opt?/extra"])],
                vec![dep_ext("opt", &[], true, true)],
                vec![],
            ),
            pkg("w2", &[], vec![dep_ext("opt", &[], true, false)], vec![]),
        ];
        let lock = [
            locked_path("w1", &["opt"]),
            locked_path("w2", &["opt"]),
            locked_ext("opt", "1.0.0", &[]),
        ];
        assert_eq!(
            make_groups(&pkgs, &lock, None),
            vec![vec!["w1"], vec!["w2"]]
        );
    }

    #[test]
    fn distinct_build_config_keys_never_share_a_warm_up_group() {
        let pkgs = [
            pkg("a", &[], vec![], vec![]),
            pkg("b", &[], vec![], vec![]),
            pkg("c", &[], vec![], vec![]),
        ];
        let lock = [
            locked_path("a", &[]),
            locked_path("b", &[]),
            locked_path("c", &[]),
        ];
        let mut alt_flags = base_cfg();
        alt_flags.cargo_flags.push("--all-features".into());
        let mut alt_env = base_cfg();
        alt_env
            .env
            .push(("RUSTFLAGS".into(), "-Copt-level=1".into()));
        let configs = [base_cfg(), alt_flags, alt_env];
        assert_eq!(
            make_groups(&pkgs, &lock, Some(&configs)),
            vec![vec!["a"], vec!["b"], vec!["c"]]
        );
    }

    #[test]
    fn slice_unit_artifacts_isolates_per_unit_and_falls_back_when_missing() {
        let art = |pkg_id: &str, kind: &str, name: &str, test_profile: bool, exe: Option<&str>| {
            Artifact {
                package_id: pkg_id.into(),
                manifest_path: Utf8PathBuf::from(format!("/ws/{name}/Cargo.toml")),
                kind: vec![kind.into()],
                filenames: vec![],
                features: vec![],
                fresh: false,
                target_name: name.into(),
                test_profile,
                executable: exe.map(Utf8PathBuf::from),
            }
        };
        let target = |kind: &str, name: &str| super::super::Target {
            name: name.into(),
            kind: vec![kind.into()],
            test: true,
            doctest: false,
            required_features: vec![],
        };
        let pkg_a = pkg("a", &[], vec![], vec![target("lib", "a")]);
        let pkg_b = pkg(
            "b",
            &[],
            vec![dep_path("a", &[], true, None)],
            vec![
                target("lib", "b"),
                target("bin", "btool"),
                target("test", "it"),
            ],
        );
        let pkg_c = pkg("c", &[], vec![], vec![target("lib", "c")]);
        let lock = [
            locked_path("a", &[]),
            locked_path("b", &["a"]),
            locked_path("c", &[]),
        ];
        let pkgs = [pkg_a.clone(), pkg_b.clone(), pkg_c.clone()];
        let mut by_lock = BTreeMap::new();
        let mut by_dir = BTreeMap::new();
        for (i, p) in pkgs.iter().enumerate() {
            let li = member_lock_index(p, &lock).unwrap();
            by_lock.insert(li, i);
            by_dir.insert(
                Utf8Path::new(&p.manifest_path).parent().unwrap().to_owned(),
                li,
            );
        }
        let canon = |p: &Utf8Path| p.to_owned();
        let gctx = GraphCtx {
            packages: &pkgs,
            member_pkg_by_lock: &by_lock,
            member_lock_by_dir: &by_dir,
            lock: &lock,
            host: "x86_64-unknown-linux-gnu",
            rust_cfg: &[],
            canon: &canon,
        };
        let MemberGraph::Resolved(ga) = analyze_member_graph(0, &gctx) else {
            panic!("expected resolved graph for a");
        };
        let MemberGraph::Resolved(gb) = analyze_member_graph(1, &gctx) else {
            panic!("expected resolved graph for b");
        };

        let batch = WarmedBatch {
            arts: vec![
                art(&pkg_a.id, "lib", "a", false, None),
                art(&pkg_a.id, "lib", "a", true, Some("/t/a-1")),
                art(&pkg_b.id, "lib", "b", false, None),
                art(&pkg_b.id, "bin", "btool", false, Some("/t/btool")),
                art(&pkg_b.id, "test", "it", true, Some("/t/it-1")),
                art(&pkg_c.id, "custom-build", "build-script-build", false, None),
                art(&pkg_c.id, "lib", "c", true, Some("/t/c-1")),
            ],
            runs: vec![BuildRun {
                package_id: pkg_c.id.clone(),
                linked_libs: vec![],
                linked_paths: vec![],
                out_dir: "/t/build/c/out".into(),
                env: vec![],
            }],
            rustc_used: None,
            used_sysroot: None,
            cargo_mtime_unchanged: true,
        };

        // `a#lib` gets ONLY its own test harness (not `b`, not `c`, not `c`'s build run).
        let (a_arts, a_runs) =
            slice_unit_artifacts(&pkg_a, &UnitKind::Lib, &batch, false, Some(&ga), &lock).unwrap();
        assert_eq!(a_arts.len(), 1);
        assert_eq!(
            a_arts[0].executable.as_deref(),
            Some(Utf8Path::new("/t/a-1"))
        );
        assert!(a_runs.is_empty());

        // `b#test:it` gets `a`'s non-test lib, `b`'s non-test lib, `btool` bin, and `it` harness; not `c`.
        let (b_arts, b_runs) = slice_unit_artifacts(
            &pkg_b,
            &UnitKind::Test("it".into()),
            &batch,
            false,
            Some(&gb),
            &lock,
        )
        .unwrap();
        let names: Vec<(&str, bool)> = b_arts
            .iter()
            .map(|a| (a.target_name.as_str(), a.test_profile))
            .collect();
        assert_eq!(
            names,
            vec![("a", false), ("b", false), ("btool", false), ("it", true)]
        );
        assert!(b_runs.is_empty());

        // Missing target (e.g., bench not built by `cargo test --no-run`) -> None (fallback).
        assert!(
            slice_unit_artifacts(
                &pkg_b,
                &UnitKind::Bench("speed".into()),
                &batch,
                false,
                Some(&gb),
                &lock,
            )
            .is_none()
        );
        // Doctests never reuse warm-up artifacts.
        assert!(
            slice_unit_artifacts(&pkg_a, &UnitKind::Doc, &batch, false, Some(&ga), &lock).is_none()
        );

        // Missing required bin for integration test -> None (fallback).
        let batch_no_bin = WarmedBatch {
            arts: batch
                .arts
                .iter()
                .filter(|a| a.target_name != "btool")
                .cloned()
                .collect(),
            runs: vec![],
            rustc_used: None,
            used_sysroot: None,
            cargo_mtime_unchanged: true,
        };
        assert!(
            slice_unit_artifacts(
                &pkg_b,
                &UnitKind::Test("it".into()),
                &batch_no_bin,
                false,
                Some(&gb),
                &lock,
            )
            .is_none()
        );
    }

    /// Write an executable shell script from a child process so this
    /// multi-threaded test binary never holds a write fd on the script's inode
    /// across a sibling thread's `fork()` (which otherwise races with `execve`
    /// and triggers `ETXTBSY` / "Text file busy" on Linux).
    #[cfg(unix)]
    fn write_executable_script(path: &Utf8Path, body: &str) {
        let st = Command::new("sh")
            .args([
                "-c",
                r#"printf '%s' "$2" > "$1" && chmod 755 "$1""#,
                "_",
                path.as_str(),
                body,
            ])
            .status()
            .unwrap();
        assert!(st.success(), "failed to create test script {path}");
    }

    #[cfg(unix)]
    #[test]
    fn multi_package_workspace_warms_once_reuses_artifacts_and_isolates_depinfo() {
        if Command::new("cargo").arg("--version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::create_dir_all(ws.join("b/src")).unwrap();
        std::fs::create_dir_all(ws.join("c/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"a\", \"b\", \"c\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/src/lib.rs"),
            "pub fn one() -> u32 { 1 }\n#[test] fn t_a() { assert_eq!(one(), 1); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n[dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("b/src/lib.rs"),
            "#[test] fn t_b() { assert_eq!(a::one(), 1); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("c/Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("c/src/lib.rs"),
            "#[test] fn t_c() { assert_eq!(2 + 2, 4); }\n",
        )
        .unwrap();
        let st = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap();
        assert!(st.success());

        // Wrap cargo to record every `cargo test` invocation made by the run.
        let real_cargo = Command::new("which").arg("cargo").output().unwrap().stdout;
        let real_cargo = String::from_utf8_lossy(&real_cargo).trim().to_owned();
        let log = root.join("cargo.log");
        let wrapper = root.join("cargo-wrap");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"test\" ]; then echo \"$*\" >> {log}; fi\nexec {real_cargo} \"$@\"\n"
            ),
        );

        let adapter = CargoAdapter {
            raw_project_dir: ws.clone(),
            project_dir: ws.clone(),
            cargo: wrapper.into_string().into(),
            probe: std::sync::OnceLock::new(),
            workspace: std::sync::OnceLock::new(),
            warmed: std::sync::OnceLock::new(),
            lock_bytes: std::sync::OnceLock::new(),
            lock_parsed: std::sync::OnceLock::new(),
            shared_ctx: super::super::Memo::default(),
            bg_cache_writer: super::super::CargoBgCacheWriter::default(),
        };
        let mut env_vars: Vec<(OsString, OsString)> =
            vec![("CARGO_NET_OFFLINE".into(), "true".into())];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                env_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(env_vars);
        let units = vec!["a#lib".into(), "b#lib".into(), "c#lib".into()];
        let out = adapter.run_collect(&units, &env).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.files.len(), 3);
        for o in &out.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
            assert!(
                o.result.as_ref().unwrap().is_pass(),
                "{}: {:?}",
                o.test_id,
                o.result
            );
        }

        // Exactly ONE `cargo test` invocation for all 3 packages!
        let invocations: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            invocations.len(),
            1,
            "expected 1 parallel warm-up cargo test call and 0 redundant prepare() calls, got: {invocations:?}"
        );
        assert!(
            invocations[0].contains("-p a")
                && invocations[0].contains("-p b")
                && invocations[0].contains("-p c"),
            "unexpected warm-up args: {}",
            invocations[0]
        );

        // Dep-info / package inputs must stay isolated per unit (never cross-contaminated).
        let a_mods = &out.files[0].modules;
        let b_mods = &out.files[1].modules;
        let c_mods = &out.files[2].modules;
        assert!(a_mods.contains(&ws.join("a/src/lib.rs")));
        assert!(!a_mods.contains(&ws.join("b/src/lib.rs")));
        assert!(!a_mods.contains(&ws.join("c/src/lib.rs")));
        assert!(b_mods.contains(&ws.join("b/src/lib.rs")));
        assert!(b_mods.contains(&ws.join("a/src/lib.rs")));
        assert!(!b_mods.contains(&ws.join("c/src/lib.rs")));
        assert!(c_mods.contains(&ws.join("c/src/lib.rs")));
        assert!(!c_mods.contains(&ws.join("a/src/lib.rs")));
        assert!(!c_mods.contains(&ws.join("b/src/lib.rs")));

        // Fallback when one package fails to compile: passing units still build
        // and pass via per-unit fallback while the broken unit fails cleanly.
        std::fs::write(&log, "").unwrap();
        std::fs::write(ws.join("c/src/lib.rs"), "pub fn broken( { }\n").unwrap();
        let out = adapter.run_collect(&units, &env).unwrap();
        assert_ne!(out.exit_code, Some(0));
        assert!(out.files[0].result.as_ref().unwrap().is_pass());
        assert!(out.files[1].result.as_ref().unwrap().is_pass());
        assert!(!out.files[2].result.as_ref().unwrap().is_pass());
        let fallback_calls: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            fallback_calls.len(),
            4,
            "1 failed batch warm-up + 3 per-unit fallbacks: {fallback_calls:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn conflicting_feature_packages_warm_up_separately_and_reuse_artifacts() {
        if Command::new("cargo").arg("--version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("fa/src")).unwrap();
        std::fs::create_dir_all(ws.join("fb/src")).unwrap();
        std::fs::create_dir_all(ws.join("fc/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"fa\", \"fb\", \"fc\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fa/Cargo.toml"),
            "[package]\nname = \"fa\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n[features]\nx = []\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fa/src/lib.rs"),
            "pub fn has_x() -> bool { cfg!(feature = \"x\") }\n#[test] fn plain() { assert!(!has_x()); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fb/Cargo.toml"),
            "[package]\nname = \"fb\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n[dependencies]\nfa = { path = \"../fa\", features = [\"x\"] }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fb/src/lib.rs"),
            "#[test] fn unified() { assert!(fa::has_x()); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fc/Cargo.toml"),
            "[package]\nname = \"fc\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fc/src/lib.rs"),
            "#[test] fn indep() { assert_eq!(1 + 1, 2); }\n",
        )
        .unwrap();
        let st = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap();
        assert!(st.success());

        let real_cargo = Command::new("which").arg("cargo").output().unwrap().stdout;
        let real_cargo = String::from_utf8_lossy(&real_cargo).trim().to_owned();
        let log = root.join("cargo.log");
        let wrapper = root.join("cargo-wrap");
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"test\" ]; then echo \"$*\" >> {log}; fi\nexec {real_cargo} \"$@\"\n"
            ),
        );

        let adapter = CargoAdapter {
            raw_project_dir: ws.clone(),
            project_dir: ws.clone(),
            cargo: wrapper.into_string().into(),
            probe: std::sync::OnceLock::new(),
            workspace: std::sync::OnceLock::new(),
            warmed: std::sync::OnceLock::new(),
            lock_bytes: std::sync::OnceLock::new(),
            lock_parsed: std::sync::OnceLock::new(),
            shared_ctx: super::super::Memo::default(),
            bg_cache_writer: super::super::CargoBgCacheWriter::default(),
        };
        let mut env_vars: Vec<(OsString, OsString)> =
            vec![("CARGO_NET_OFFLINE".into(), "true".into())];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                env_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(env_vars);
        let units = vec!["fa#lib".into(), "fb#lib".into(), "fc#lib".into()];
        let out = adapter.run_collect(&units, &env).unwrap();
        assert_eq!(out.exit_code, Some(0));
        for o in &out.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
            assert!(
                o.result.as_ref().unwrap().is_pass(),
                "{}: {:?}",
                o.test_id,
                o.result
            );
        }

        // Group 1: `-p fa -p fc` (compatible); Group 2: `--manifest-path fb/Cargo.toml` (conflicting `fa/x`).
        // Zero redundant per-unit prepare() calls!
        let invocations: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            invocations.len(),
            2,
            "expected 2 warm-up groups ([fa, fc] and [fb]) and 0 redundant prepare() calls: {invocations:?}"
        );
        assert!(
            invocations[0].contains("-p fa") && invocations[0].contains("-p fc"),
            "first group should batch compatible fa + fc: {}",
            invocations[0]
        );
        assert!(
            invocations[1].contains("--manifest-path fb/Cargo.toml"),
            "second group should warm conflicting fb alone: {}",
            invocations[1]
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_clean_cleans_only_transitive_deps_and_rebuilds_stale_mtime_dep() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_owned()).unwrap();
        let ws = root.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"core_dep\", \"mid\", \"mid_dev\", \"app_dev\", \"app\", \"unrelated\"]\n",
        )
        .unwrap();

        let mk = |name: &str, deps: &str, src: &str| {
            std::fs::create_dir_all(ws.join(name).join("src")).unwrap();
            std::fs::write(
                ws.join(name).join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{deps}"
                ),
            )
            .unwrap();
            std::fs::write(ws.join(name).join("src/lib.rs"), src).unwrap();
        };

        mk("core_dep", "", "pub fn answer() -> u32 { 42 }\n");
        mk("mid_dev", "", "pub fn helper() -> u32 { 1 }\n");
        mk(
            "mid",
            "[dependencies]\ncore_dep = { path = \"../core_dep\" }\n[dev-dependencies]\nmid_dev = { path = \"../mid_dev\" }\n",
            "pub fn value() -> u32 { core_dep::answer() }\n#[cfg(test)] mod t { #[test] fn m() { assert_eq!(mid_dev::helper(), 1); } }\n",
        );
        mk("app_dev", "", "pub fn expected() -> u32 { 42 }\n");
        mk(
            "app",
            "[dependencies]\nmid = { path = \"../mid\" }\n[dev-dependencies]\napp_dev = { path = \"../app_dev\" }\n",
            "#[test] fn check() { assert_eq!(mid::value(), app_dev::expected()); }\n",
        );
        mk(
            "unrelated",
            "",
            "pub fn other() -> u32 { 7 }\n#[test] fn u() { assert_eq!(other(), 7); }\n",
        );

        assert!(
            std::process::Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        let log = root.join("clean.log");
        let wrapper = root.join("cargo-wrap");
        let real_cargo = Command::new("which").arg("cargo").output().unwrap().stdout;
        let real_cargo = String::from_utf8_lossy(&real_cargo).trim().to_owned();
        write_executable_script(
            &wrapper,
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"clean\" ]; then echo \"$*\" >> {log}; fi\nexec {real_cargo} \"$@\"\n"
            ),
        );

        let adapter = CargoAdapter {
            raw_project_dir: ws.clone(),
            project_dir: ws.clone(),
            cargo: wrapper.into_string().into(),
            probe: std::sync::OnceLock::new(),
            workspace: std::sync::OnceLock::new(),
            warmed: std::sync::OnceLock::new(),
            lock_bytes: std::sync::OnceLock::new(),
            lock_parsed: std::sync::OnceLock::new(),
            shared_ctx: super::super::Memo::default(),
            bg_cache_writer: super::super::CargoBgCacheWriter::default(),
        };
        let mut env_vars: Vec<(OsString, OsString)> =
            vec![("CARGO_NET_OFFLINE".into(), "true".into())];
        for k in [
            "PATH",
            "HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
        ] {
            if let Some(v) = std::env::var_os(k) {
                env_vars.push((k.into(), v));
            }
        }
        let env: ChildEnv = Some(env_vars);

        // 1) First run: target/vci does not exist yet -> `cargo clean` is skipped!
        let out1 = adapter
            .run_collect(&["app#lib".into(), "unrelated#lib".into()], &env)
            .unwrap();
        assert_eq!(out1.exit_code, Some(0));
        assert!(
            !log.exists(),
            "cargo clean should be skipped when target/vci does not exist yet"
        );
        // Verify unrelated built at least one compiled artifact under target/vci
        // (supports both classic `debug/deps/` and newer `debug/build/<pkg>/` layouts).
        fn find_unrelated_artifacts(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().filter_map(Result::ok) {
                let path = entry.path();
                if path.is_dir() {
                    find_unrelated_artifacts(&path, out);
                } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && ((name.starts_with("libunrelated-") && name.ends_with(".rlib"))
                        || (name.starts_with("unrelated-") && !name.ends_with(".d")))
                {
                    out.push(path);
                }
            }
        }
        let mut unrelated_artifacts = Vec::new();
        find_unrelated_artifacts(
            ws.join("target/vci").as_std_path(),
            &mut unrelated_artifacts,
        );
        assert!(
            !unrelated_artifacts.is_empty(),
            "expected compiled artifacts for unrelated under target/vci"
        );

        // 2) Second run (target/vci exists) on `app#lib` only:
        //    cleans ONLY app, app_dev, core_dep, mid — NOT unrelated or mid_dev!
        let out2 = adapter.run_collect(&["app#lib".into()], &env).unwrap();
        assert_eq!(out2.exit_code, Some(0));
        let clean_lines: Vec<String> = std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(clean_lines.len(), 1, "{clean_lines:?}");
        let line = &clean_lines[0];
        for must in ["-p app", "-p app_dev", "-p core_dep", "-p mid"] {
            assert!(line.contains(must), "missing {must} in `{line}`");
        }
        for must_not in ["-p unrelated", "-p mid_dev"] {
            assert!(
                !line.contains(must_not),
                "unexpected {must_not} in `{line}`"
            );
        }
        assert!(
            unrelated_artifacts.iter().all(|p| p.exists()),
            "unrelated crate's compiled artifacts must survive scoped clean: {unrelated_artifacts:?}"
        );

        // 3) Soundness: mutate transitive dep `core_dep/src/lib.rs` with an OLDER
        //    mtime so mtime-only Cargo incremental builds would miss it; scoped
        //    `cargo clean -p` MUST rebuild `core_dep` and fail `app#lib`.
        let core_lib = ws.join("core_dep/src/lib.rs");
        std::fs::write(&core_lib, "pub fn answer() -> u32 { 99 }\n").unwrap();
        assert!(
            std::process::Command::new("touch")
                .args(["-t", "202001010000", core_lib.as_str()])
                .status()
                .unwrap()
                .success()
        );
        let out3 = adapter.run_collect(&["app#lib".into()], &env).unwrap();
        assert_ne!(
            out3.exit_code,
            Some(0),
            "app#lib must fail after older-mtime edit to transitive workspace dep core_dep"
        );
    }

    #[test]
    fn overlap_ctx_enforces_name_disjointness_mtime_stability_and_opaque_guard() {
        let mk_art = |pkg_id: &str, target_name: &str| Artifact {
            package_id: pkg_id.into(),
            manifest_path: "/ws/Cargo.toml".into(),
            kind: vec!["lib".into()],
            filenames: vec![],
            features: vec![],
            fresh: false,
            target_name: target_name.into(),
            test_profile: false,
            executable: None,
        };
        let mut a_graph = PkgFeatureGraph::default();
        a_graph.reach.insert(0);
        let mut c_graph = PkgFeatureGraph::default();
        c_graph.reach.insert(2);

        let a_art = mk_art("path+file:///ws/a#0.1.0", "a");
        let c_art = mk_art("path+file:///ws/c#0.1.0", "c");
        let collide_art = mk_art("path+file:///ws/my-dep#0.1.0", "my_dep");

        // Dirty leaf `d` (reach = {0, 1}, i.e., `d` depends on `a`; `c` is independent at 2).
        let ov = OverlapCtx {
            has_opaque: false,
            dirty_names: BTreeSet::from(["d".into(), "my-dep".into(), "my_dep".into()]),
            warm_up_reach: BTreeSet::from([0, 1]),
        };

        // Shared dependency `a`: overlaps when mtime unchanged, held back when touched.
        assert!(ov.can_overlap(std::slice::from_ref(&a_art), Some(&a_graph), true));
        assert!(!ov.can_overlap(std::slice::from_ref(&a_art), Some(&a_graph), false));

        // Independent clean crate `c`: overlaps even if its mtime was touched.
        assert!(ov.can_overlap(std::slice::from_ref(&c_art), Some(&c_graph), true));
        assert!(ov.can_overlap(std::slice::from_ref(&c_art), Some(&c_graph), false));

        // Crate-name collision (hyphen vs underscore): never overlaps.
        assert!(!ov.can_overlap(&[collide_art], Some(&c_graph), true));

        // Opaque warm-up graph: conservatively holds back all units.
        let ov_opaque = OverlapCtx {
            has_opaque: true,
            dirty_names: BTreeSet::new(),
            warm_up_reach: BTreeSet::new(),
        };
        assert!(!ov_opaque.can_overlap(&[c_art], Some(&c_graph), true));
    }

    #[cfg(unix)]
    #[test]
    fn streamed_cold_doc_overlaps_warm_up_matches_stock_cargo_and_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::create_dir_all(ws.join("b/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"a\", \"b\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/src/lib.rs"),
            "/// ```\n/// assert_eq!(a::add(2, 3), 5);\n/// ```\npub fn add(x: i32, y: i32) -> i32 { x + y }\n#[test] fn t_a() { assert_eq!(add(1, 2), 3); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("b/Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n[dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("b/src/lib.rs"),
            "#[test] fn t_b() { assert_eq!(a::add(4, 5), 9); }\n",
        )
        .unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        let mk_env = |extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = vec![
                ("CARGO_NET_OFFLINE".into(), "true".into()),
                ("XDG_CACHE_HOME".into(), root.join("xdg").as_str().into()),
            ];
            for k in [
                "PATH",
                "HOME",
                "CARGO_HOME",
                "RUSTUP_HOME",
                "RUSTUP_TOOLCHAIN",
            ] {
                if let Some(v) = std::env::var_os(k) {
                    vars.push((k.into(), v));
                }
            }
            for (k, v) in extra {
                vars.push(((*k).into(), (*v).into()));
            }
            Some(vars)
        };

        let units: Vec<String> = ["a#doc", "a#lib", "b#lib"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // 1. Cold run with overlapped leaf `#doc`: should pass, write DocTest
        //    receipt, and match VCI_CARGO_BUILD_CACHE=0 stock `cargo test --doc`.
        let env = mk_env(&[]);
        let a1 = CargoAdapter::new(&ws);
        let out_cold = a1.run_collect(&units, &env).unwrap();
        assert_eq!(out_cold.exit_code, Some(0));
        assert!(out_cold.files.iter().all(|o| o.taints.is_empty()));

        // Stock uncached `cargo test --doc` parity.
        let off_env = mk_env(&[("VCI_CARGO_BUILD_CACHE", "0")]);
        let a_stock = CargoAdapter::new(&ws);
        let out_stock = a_stock.run_collect(&units, &off_env).unwrap();
        assert_eq!(out_stock.exit_code, Some(0));
        for (o1, o2) in out_cold.files.iter().zip(out_stock.files.iter()) {
            assert_eq!(o1.test_id, o2.test_id);
            assert_eq!(o1.modules, o2.modules, "modules mismatch on {}", o1.test_id);
            assert_eq!(
                o1.externals, o2.externals,
                "externals mismatch on {}",
                o1.test_id
            );
            assert_eq!(
                o1.runner_version, o2.runner_version,
                "runner_version mismatch on {}",
                o1.test_id
            );
            assert_eq!(o1.taints, o2.taints, "taints mismatch on {}", o1.test_id);
        }

        // 2. Failing doctest MUST fail closed (falls back to cargo test --doc,
        //    reports non-zero exit, never a false pass).
        let _ = std::fs::remove_dir_all(ws.join("target"));
        std::fs::write(
            ws.join("a/src/lib.rs"),
            "/// ```\n/// assert_eq!(a::add(2, 3), 999);\n/// ```\npub fn add(x: i32, y: i32) -> i32 { x + y }\n#[test] fn t_a() { assert_eq!(add(1, 2), 3); }\n",
        )
        .unwrap();
        let a_fail = CargoAdapter::new(&ws);
        let out_fail = a_fail.run_collect(&units, &env).unwrap();
        assert_ne!(
            out_fail.exit_code,
            Some(0),
            "failing doctest must fail closed"
        );
        let doc_obs = out_fail
            .files
            .iter()
            .find(|o| o.test_id == "a#doc")
            .unwrap();
        assert!(doc_obs.result.as_ref().unwrap().failed > 0);

        // 3. Crate with `[lints]` table or RUSTDOCFLAGS fails closed out of
        //    streamable doc synthesis.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lints.rust]\nmissing_docs = \"allow\"\n",
        )
        .unwrap();
        assert!(!manifest_has_no_lints_or_profiles(
            &ws.join("a/Cargo.toml"),
            false
        ));
        let rd_env = mk_env(&[("RUSTDOCFLAGS", "-Dwarnings")]);
        assert!(has_custom_rustdoc_config(&rd_env, &[]));
    }
}
