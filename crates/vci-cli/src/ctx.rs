//! Shared context: repository, config, projects (each with its adapter), the
//! predicate and its storage key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use anyhow::{Context, Result, bail};
use camino::{Utf8Path, Utf8PathBuf};
use vci_adapter::Adapter;
use vci_core::{RepoPath, ResolvedPredicate};
use vci_git::Repo;

use crate::config::{CONFIG_FILE, Config, EnvConfig, InputsConfig, Policy};
use crate::envpolicy::{ChildEnvMap, FileEnv, build_child_env};

/// The signed v1 predicate: `vci_core::VciPredicate`, the one definition
/// (vci-cli's own copy, which serialised identically, is gone since the
/// plan reads records of both versions through [`ResolvedPredicate`]).
pub use vci_core::VciPredicate;

/// Storage key for an attestation: everything that must match for two
/// attestations to be interchangeable. Re-running with identical inputs
/// replaces (renews) the stored envelope.
///
/// Computed over the resolved view of either predicate version (STORE-V2
/// section 1.6 rule 7): every value comes from the decoded fields, never
/// from bytes, so a writer's serialisation choices cannot move a slot, and
/// a v1 and a v2 record of the same facts key the same slot. The waived
/// list enters sorted and distinct ([`ResolvedPredicate::waived_canonical`]),
/// the only form a v2 statement can carry; a v1 record whose list repeated
/// a string or was unsorted (most of the Rails sample: 1,163 of 1,175
/// units) therefore keys another slot than vci 2.8 gave it, and its 2.8
/// record stays beside the new one as a second candidate until supersession
/// or expiry removes it (section 5.1; fail-open, one more candidate per
/// such test). Every other part of the key is spelled as 2.8 spelled it.
pub fn storage_key(p: &ResolvedPredicate<'_>) -> String {
    let tc = p.toolchain();
    let global_input_root = p.global_input_root();
    let env_config_digest = p.env_config_digest();
    let mut parts = vec![
        "vci/storage-key/v1",
        p.repo_id(),
        p.test_id(),
        p.input_root(),
        &global_input_root,
        &env_config_digest,
        tc.node.as_str(),
        tc.vitest.as_str(),
        tc.vite.as_str(),
        tc.os.as_str(),
        tc.arch.as_str(),
    ];
    let argv = p.argv().join("\0");
    parts.push(&argv);
    // Fields added after v1 only join the key when set, so Vitest keys in the
    // single-project form are unchanged.
    let dists = if tc.python_dists.is_empty() {
        String::new()
    } else {
        vci_core::blake3_hex(tc.python_dists.join("\n").as_bytes())
    };
    let go_env = if tc.go_env.is_empty() {
        String::new()
    } else {
        vci_core::blake3_hex(tc.go_env.join("\n").as_bytes())
    };
    let platform_specific = p.platform_specific().join("\0");
    let arch_specific = p.arch_specific().join("\0");
    let waived = p.waived_canonical().join("\0");
    let rust_cfg = if tc.rust_cfg.is_empty() {
        String::new()
    } else {
        vci_core::blake3_hex(tc.rust_cfg.join("\n").as_bytes())
    };
    let cfg_predicates = p.cfg_predicates().join("\0");
    let ruby_gems = if tc.ruby_gems.is_empty() {
        String::new()
    } else {
        vci_core::blake3_hex(tc.ruby_gems.join("\n").as_bytes())
    };
    let declared_inputs = p.declared_inputs().join("\0");
    let extra = [
        ("python", tc.python.as_str()),
        ("implementation", tc.implementation.as_str()),
        ("pytest", tc.pytest.as_str()),
        ("python_libs", tc.python_libs.as_str()),
        ("python_dists", &dists),
        ("go", tc.go.as_str()),
        ("go_env", &go_env),
        ("go_arch_level", tc.go_arch_level.as_str()),
        ("platform_specific", &platform_specific),
        ("arch_specific", &arch_specific),
        ("waived", &waived),
        ("rust", tc.rust.as_str()),
        ("cargo", tc.cargo.as_str()),
        ("rust_host", tc.rust_host.as_str()),
        ("rust_cfg", &rust_cfg),
        ("cfg_predicates", &cfg_predicates),
        ("declared_inputs", &declared_inputs),
        ("ruby", tc.ruby.as_str()),
        ("ruby_engine", tc.ruby_engine.as_str()),
        ("rails", tc.rails.as_str()),
        ("bundler", tc.bundler.as_str()),
        ("ruby_test", tc.ruby_test.as_str()),
        ("ruby_libs", tc.ruby_libs.as_str()),
        ("ruby_db", tc.ruby_db.as_str()),
        ("ruby_gems", &ruby_gems),
        ("project", p.project_name()),
        ("superuser", if tc.superuser { "1" } else { "" }),
        (
            "adapter",
            if p.adapter() == "vitest" {
                ""
            } else {
                p.adapter()
            },
        ),
    ];
    let extra: Vec<String> = extra
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    for e in &extra {
        parts.push(e);
    }
    vci_core::blake3_hex(parts.join("\n").as_bytes())
}

fn resolve_cwd_uncached() -> Result<Utf8PathBuf> {
    Utf8PathBuf::from_path_buf(std::env::current_dir()?)
        .map_err(|p| anyhow::anyhow!("current directory is not UTF-8: {p:?}"))
}

fn cwd_with_cache(cache: &std::sync::OnceLock<Utf8PathBuf>) -> Result<Utf8PathBuf> {
    if let Some(cached) = cache.get() {
        return Ok(cached.clone());
    }
    let resolved = resolve_cwd_uncached()?;
    let _ = cache.set(resolved.clone());
    Ok(resolved)
}

pub fn cwd() -> Result<Utf8PathBuf> {
    // Production `vci` never calls `std::env::set_current_dir`; keep tests live
    // in case a test changes the process working directory.
    #[cfg(not(test))]
    {
        static CWD: std::sync::OnceLock<Utf8PathBuf> = std::sync::OnceLock::new();
        cwd_with_cache(&CWD)
    }
    #[cfg(test)]
    {
        resolve_cwd_uncached()
    }
}

const MAX_KNOWN_CANONICAL_ROOTS: usize = 64;

fn known_canonical_roots() -> &'static RwLock<Vec<Utf8PathBuf>> {
    static ROOTS: RwLock<Vec<Utf8PathBuf>> = RwLock::new(Vec::new());
    &ROOTS
}

fn record_known_canonical_root(root: &Utf8Path) {
    if let Ok(roots) = known_canonical_roots().read()
        && roots.iter().any(|r| r == root)
    {
        return;
    }
    if let Ok(mut roots) = known_canonical_roots().write() {
        if roots.iter().any(|r| r == root) {
            return;
        }
        if roots.len() >= MAX_KNOWN_CANONICAL_ROOTS {
            roots.clear();
        }
        roots.push(root.to_owned());
    }
}

fn is_known_canonical_root(root: &Utf8Path) -> bool {
    known_canonical_roots()
        .read()
        .is_ok_and(|roots| roots.iter().any(|r| r == root))
}

/// Extract a clean slash-separated relative suffix when `path` lies strictly
/// under `repo_root` with no empty, `.`, or `..` segments. Returns `Some("")`
/// when `path == repo_root`, or `None` if the caller must fall back to full
/// `canonicalize_utf8()`.
#[cfg(target_os = "linux")]
fn clean_relative_under_root<'a>(repo_root: &Utf8Path, path: &'a Utf8Path) -> Option<&'a str> {
    if !repo_root.is_absolute() || !path.is_absolute() {
        return None;
    }
    let root_s = repo_root.as_str();
    let path_s = path.as_str();
    if path_s == root_s {
        return Some("");
    }
    let rel = if root_s == "/" {
        path_s.strip_prefix('/')?
    } else {
        let rest = path_s.strip_prefix(root_s)?;
        rest.strip_prefix('/')?
    };
    if rel.is_empty() {
        return None;
    }
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(rel)
}

/// Canonicalize `path` given an already-canonical `repo_root`.
///
/// On Linux, verifies only the relative segments beneath `repo_root` via
/// `lstat` (`symlink_metadata`) instead of walking `readlink` across every
/// ancestor above `repo_root`. Immediately falls back fail-closed to full
/// `path.canonicalize_utf8()` on any symlink component, `.` / `..` / empty
/// segment, `ENOENT`, non-directory intermediate, or path outside `repo_root`.
pub(crate) fn canonicalize_under_known_root(
    repo_root: &Utf8Path,
    path: &Utf8Path,
) -> std::io::Result<Utf8PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let Some(rel) = clean_relative_under_root(repo_root, path) else {
            return path.canonicalize_utf8();
        };
        if rel.is_empty() {
            if crate::global::readonly_plan_snapshot_mode() && is_known_canonical_root(repo_root) {
                return Ok(repo_root.to_owned());
            }
            return match std::fs::symlink_metadata(repo_root) {
                Ok(meta) if !meta.file_type().is_symlink() => Ok(repo_root.to_owned()),
                _ => path.canonicalize_utf8(),
            };
        }
        let mut cur = repo_root.to_owned();
        let mut parts = rel.split('/').peekable();
        while let Some(seg) = parts.next() {
            let parent = cur.clone();
            cur.push(seg);
            let is_last = parts.peek().is_none();
            if let Some(entry) =
                crate::global::cached_dir_entry_if_loaded(parent.as_std_path(), seg)
            {
                match entry {
                    Some(crate::global::EntryKind::Directory) => continue,
                    Some(crate::global::EntryKind::RegularFile) if is_last => continue,
                    Some(crate::global::EntryKind::RegularFile) | None => {
                        return path.canonicalize_utf8();
                    }
                    Some(crate::global::EntryKind::Other) => {}
                }
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return path.canonicalize_utf8();
                }
                Ok(meta) if !is_last && !meta.file_type().is_dir() => {
                    return path.canonicalize_utf8();
                }
                Ok(_) => {}
                Err(_) => return path.canonicalize_utf8(),
            }
        }
        Ok(cur)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = repo_root;
        path.canonicalize_utf8()
    }
}

#[cfg(target_os = "linux")]
fn is_clean_ancestor_of_linux_getcwd(cwd: &Utf8Path, candidate: &Utf8Path) -> bool {
    !cwd.as_str().contains(" (deleted)") && clean_relative_under_root(candidate, cwd).is_some()
}

#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum ProjectDirFast {
    Dir(Utf8PathBuf),
    Missing,
    Fallback,
}

#[cfg(target_os = "linux")]
#[cfg_attr(not(test), allow(dead_code))]
fn compute_preload_parents(
    root: &Utf8Path,
    specs: &[crate::config::ProjectSpec],
    snapshot_mode: bool,
) -> BTreeSet<Utf8PathBuf> {
    compute_preload_parents_mode(root, specs, snapshot_mode, false)
}

#[cfg(target_os = "linux")]
fn compute_preload_parents_mode(
    root: &Utf8Path,
    specs: &[crate::config::ProjectSpec],
    snapshot_mode: bool,
    is_recheck: bool,
) -> BTreeSet<Utf8PathBuf> {
    if !snapshot_mode && specs.len() < 2 {
        return BTreeSet::new();
    }
    let mut children_by_parent: BTreeMap<Utf8PathBuf, BTreeSet<String>> = BTreeMap::new();
    let mut vitest_dirs: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    for spec in specs {
        let dir = if spec.rel == "." {
            root.to_owned()
        } else {
            root.join(&spec.rel)
        };
        if spec.adapter == "vitest" {
            vitest_dirs.insert(dir.clone());
        }
        if spec.rel == "." {
            continue;
        }
        if let Some(rel) = clean_relative_under_root(root, &dir)
            && !rel.is_empty()
        {
            let mut cur = root.to_owned();
            for seg in rel.split('/') {
                children_by_parent
                    .entry(cur.clone())
                    .or_default()
                    .insert(seg.to_owned());
                cur.push(seg);
            }
        }
    }
    if snapshot_mode {
        // In single-shot read-only plan snapshot mode, every project's
        // `global::observations` lists every ancestor directory from
        // `project_dir` up to `repo_root`, so preloading all non-vitest
        // ancestor parents (and `repo_root` itself when a non-vitest project
        // lives at `.`) shifts those listings earlier at zero extra
        // `getdents64` cost, seeds `repo_root`'s open dir-fd for wave
        // `newfstatat` probing, and elides per-segment `symlink_metadata`
        // `statx` calls even for single-project plans. Exclude vitest project
        // roots so `VitestAdapter`'s `vitest-stat-memo-v1` bridge still runs
        // first.
        let mut out: BTreeSet<Utf8PathBuf> = children_by_parent
            .into_keys()
            .filter(|parent| !vitest_dirs.contains(parent))
            .collect();
        if !vitest_dirs.contains(root) && !specs.is_empty() {
            out.insert(root.to_owned());
        }
        out
    } else if is_recheck {
        // In multi-project recheck mode (`StampWave` active), every sibling
        // project's `global::observations` walks every ancestor directory from
        // `project_dir` up to `repo_root`. Preloading all non-vitest ancestor
        // parents once seeds `dir_stat_cache` + `StampWave` for every sibling
        // project at zero extra `getdents64` cost while eliding per-segment
        // intermediate `lstat` calls in nested monorepos.
        children_by_parent
            .into_keys()
            .filter(|parent| !vitest_dirs.contains(parent))
            .collect()
    } else {
        children_by_parent
            .into_iter()
            .filter_map(|(parent, kids)| (kids.len() >= 2).then_some(parent))
            .collect()
    }
}

#[cfg(target_os = "linux")]
fn verify_project_dir_under_known_root(
    repo_root: &Utf8Path,
    path: &Utf8Path,
    verified_dirs: &mut BTreeSet<Utf8PathBuf>,
    loaded_snaps: &mut BTreeMap<Utf8PathBuf, crate::global::DirSnapshot>,
    preload_parents: &BTreeSet<Utf8PathBuf>,
    snapshot_mode: bool,
) -> ProjectDirFast {
    let Some(rel) = clean_relative_under_root(repo_root, path) else {
        return ProjectDirFast::Fallback;
    };
    if rel.is_empty() {
        if snapshot_mode
            && preload_parents.contains(repo_root)
            && !loaded_snaps.contains_key(repo_root)
            && let Some(snap) = crate::global::cached_dir_snapshot(repo_root.as_std_path())
        {
            loaded_snaps.insert(repo_root.to_owned(), snap);
        }
        if verified_dirs.contains(repo_root)
            || (snapshot_mode && is_known_canonical_root(repo_root))
        {
            verified_dirs.insert(repo_root.to_owned());
            return ProjectDirFast::Dir(repo_root.to_owned());
        }
        return match std::fs::symlink_metadata(repo_root) {
            Ok(meta) if meta.file_type().is_dir() => {
                verified_dirs.insert(repo_root.to_owned());
                ProjectDirFast::Dir(repo_root.to_owned())
            }
            _ => ProjectDirFast::Fallback,
        };
    }
    let mut cur = repo_root.to_owned();
    let mut parts = rel.split('/').peekable();
    while let Some(seg) = parts.next() {
        let parent = cur.clone();
        cur.push(seg);
        let is_last = parts.peek().is_none();
        if verified_dirs.contains(&cur) {
            if is_last {
                return ProjectDirFast::Dir(cur);
            }
            continue;
        }
        if let Some(snap) = loaded_snaps.get(&parent) {
            match snap.get(std::ffi::OsStr::new(seg)) {
                Some(&crate::global::EntryKind::Directory) => {
                    verified_dirs.insert(cur.clone());
                    if is_last {
                        return ProjectDirFast::Dir(cur);
                    }
                    continue;
                }
                None => return ProjectDirFast::Missing,
                Some(&crate::global::EntryKind::RegularFile | &crate::global::EntryKind::Other) => {
                    return ProjectDirFast::Fallback;
                }
            }
        }
        if let Some(entry) = crate::global::cached_dir_entry_if_loaded(parent.as_std_path(), seg) {
            match entry {
                Some(crate::global::EntryKind::Directory) => {
                    verified_dirs.insert(cur.clone());
                    if is_last {
                        return ProjectDirFast::Dir(cur);
                    }
                    continue;
                }
                None => return ProjectDirFast::Missing,
                Some(crate::global::EntryKind::RegularFile | crate::global::EntryKind::Other) => {
                    return ProjectDirFast::Fallback;
                }
            }
        }
        if preload_parents.contains(&parent)
            && let Some(snap) = crate::global::cached_dir_snapshot(parent.as_std_path())
        {
            let entry = snap.get(std::ffi::OsStr::new(seg)).copied();
            loaded_snaps.insert(parent, snap);
            match entry {
                Some(crate::global::EntryKind::Directory) => {
                    verified_dirs.insert(cur.clone());
                    if is_last {
                        return ProjectDirFast::Dir(cur);
                    }
                    continue;
                }
                None => return ProjectDirFast::Missing,
                Some(crate::global::EntryKind::RegularFile | crate::global::EntryKind::Other) => {
                    return ProjectDirFast::Fallback;
                }
            }
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(res) = crate::global::lstat_under_cached_dir_fd(cur.as_std_path()) {
            match res {
                Ok(st) if st.is_dir => {
                    verified_dirs.insert(cur.clone());
                    if is_last {
                        return ProjectDirFast::Dir(cur);
                    }
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return ProjectDirFast::Missing;
                }
                _ => return ProjectDirFast::Fallback,
            }
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {
                verified_dirs.insert(cur.clone());
                if is_last {
                    return ProjectDirFast::Dir(cur);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return ProjectDirFast::Missing;
            }
            _ => return ProjectDirFast::Fallback,
        }
    }
    ProjectDirFast::Fallback
}

/// Discover the repository containing the current directory.
pub fn open_repo() -> Result<(Repo, Utf8PathBuf)> {
    let cur = cwd()?;
    let repo = Repo::discover(&cur).context("finding the git repository")?;
    let raw_root = repo.root();
    #[cfg(target_os = "linux")]
    if is_clean_ancestor_of_linux_getcwd(&cur, raw_root) {
        let root = raw_root.to_owned();
        record_known_canonical_root(&root);
        return Ok((repo, root));
    }
    #[cfg(unix)]
    if crate::global::readonly_plan_snapshot_mode() && is_known_canonical_root(raw_root) {
        let root = raw_root.to_owned();
        return Ok((repo, root));
    }
    let root = raw_root
        .canonicalize_utf8()
        .with_context(|| format!("canonicalising {raw_root}"))?;
    record_known_canonical_root(&root);
    Ok((repo, root))
}

/// Read `vci.toml` from the working tree (defaults if missing).
pub fn working_tree_config(root: &Utf8Path) -> Result<Config> {
    #[cfg(unix)]
    let snapshot_mode = crate::global::readonly_plan_snapshot_mode();
    #[cfg(not(unix))]
    let snapshot_mode = false;
    working_tree_config_mode(root, snapshot_mode)
}

fn working_tree_config_mode(root: &Utf8Path, snapshot_mode: bool) -> Result<Config> {
    let p = root.join(CONFIG_FILE);
    #[cfg(unix)]
    let read_res = if snapshot_mode {
        if let Some((_, text)) =
            crate::externals::file_cache::lookup_shared_utf8_snapshot(p.as_std_path())
        {
            Ok((*text).to_owned())
        } else {
            match crate::externals::file_cache::read_regular_file_direct_no_stat(p.as_std_path()) {
                Ok(text) => {
                    crate::externals::file_cache::store_shared_utf8_snapshot_no_fp(
                        p.as_std_path(),
                        std::sync::Arc::from(text.as_str()),
                    );
                    Ok(text)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(e),
                Err(_) => std::fs::read_to_string(&p),
            }
        }
    } else {
        match crate::externals::file_cache::read_regular_file_direct_fp(p.as_std_path()) {
            Ok((_, text)) => Ok(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(e),
            Err(_) => std::fs::read_to_string(&p),
        }
    };
    #[cfg(not(unix))]
    let read_res = {
        let _ = snapshot_mode;
        std::fs::read_to_string(&p)
    };
    let text = match read_res {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("vci: no {CONFIG_FILE} in {root}; using defaults");
            return Ok(Config::default());
        }
        Err(e) => return Err(e.into()),
    };
    Config::parse(&text).with_context(|| format!("in {p}"))
}

/// A listed test file.
#[derive(Debug, Clone)]
pub struct TestFile {
    /// Repo-relative path: the attestation test id.
    pub test_id: RepoPath,
    /// Relative to the project dir (what the runner is given).
    pub project_rel: String,
    pub abs: Utf8PathBuf,
    pub runner_project: String,
    /// Listed under more than one runner project, or by more than one vci
    /// project: never attestable, never skipped.
    pub ambiguous: bool,
    /// Index into [`Ctx::projects`].
    pub project: usize,
}

/// One project of `vci.toml` with its adapter.
pub struct Project {
    /// `[[projects]]` name; empty in the single-project form.
    pub name: String,
    /// Project dir relative to the repo root ("." for the root).
    pub rel: String,
    /// Canonical absolute project dir.
    pub dir: Utf8PathBuf,
    pub policy: Policy,
    pub env: EnvConfig,
    /// `[[inputs]]` declarations of this project.
    pub inputs: Vec<InputsConfig>,
    pub adapter: Box<dyn Adapter>,
    /// The settings the adapter was made with (`vci ci` makes it again).
    pub adapter_options: vci_adapter::AdapterOptions,
    /// [`Project::config_hash`], computed once.
    pub config_hash: String,
    /// Rails: the `rails_inputs` setting (`None` for the other adapters).
    pub rails_inputs: Option<crate::config::RailsInputs>,
    /// Rails: the `rails_zygote` setting (2.12.0).
    pub rails_zygote: vci_adapter::RailsZygote,
    /// Rails: the `rails_worker_files` setting (`None`: 1).
    pub rails_worker_files: Option<u32>,
    /// The globs (relative to the project dir) whose paths are left out of
    /// this project's manifests ([`crate::config::ignored_inputs`]).
    pub ignored_inputs: Vec<String>,
    /// Whether `vci run` said which inputs it leaves out (once per project).
    pub ignored_noted: std::sync::atomic::AtomicBool,
}

/// The external a unit's attestation records its project's configuration
/// under (2.7.0), version [`Project::config_hash`].
pub const CONFIG_EXTERNAL: &str = "vci:config";

impl Project {
    /// What of `vci.toml` a test of this project runs under: its directory,
    /// adapter and adapter settings, environment and declared inputs. Not
    /// the policy (who may skip what, read from the base commit at plan
    /// time), not comments or formatting, not other projects. Before 2.7.0
    /// the whole file was an input of every test, so any edit to it ran
    /// every test of every project again.
    ///
    /// Rails' `rails_inputs` and `ignore_inputs` (2.7.36) join it when they
    /// are not the default (`"strict"`, or any `ignore_inputs`): a unit
    /// recorded in another mode, or with another list, is not accepted. The
    /// default leaves the hash as 2.7.33 computed it, so an attestation
    /// made before 2.7.36 (whose manifests keep every input, a superset of
    /// what loose mode records) stays usable until it is attested again.
    pub fn config_hash_of(
        rel: &str,
        adapter: &str,
        options: &vci_adapter::AdapterOptions,
        env: &EnvConfig,
        inputs: &[InputsConfig],
        rails_inputs: Option<crate::config::RailsInputs>,
        ignore_inputs: &[String],
    ) -> String {
        let mut text = format!(
            "vci-config-v1\n{rel}\n{adapter}\n{options:?}\n{}\n{}",
            serde_json::to_string(env).unwrap_or_default(),
            serde_json::to_string(inputs).unwrap_or_default()
        );
        if let Some(mode) = rails_inputs
            && (mode != crate::config::RailsInputs::Loose || !ignore_inputs.is_empty())
        {
            text.push_str(&format!(
                "\nrails_inputs={}\nignore_inputs={}",
                mode.as_str(),
                serde_json::to_string(ignore_inputs).unwrap_or_default()
            ));
        }
        vci_core::blake3_hex(text.as_bytes())
    }
}

impl Project {
    /// Name for messages: the project name, else its directory.
    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.rel.clone()
        } else {
            self.name.clone()
        }
    }

    /// Repo-relative test id of a project-relative path (`.` names the
    /// project dir itself: a Go module's root package). A Cargo unit
    /// `<package dir>#<target>` keeps its `#<target>` suffix on the
    /// repo-relative package dir (`crates/a#lib`, `.#lib` for a package at
    /// the repository root).
    pub fn test_id(&self, project_rel: &str) -> Result<RepoPath> {
        if self.adapter.name() == "cargo"
            && let Some((dir, target)) = project_rel.rsplit_once('#')
        {
            let dir = self.test_id(if dir.is_empty() { "." } else { dir })?;
            return Ok(RepoPath::new(&format!("{}#{target}", dir.as_str()))?);
        }
        let joined = if project_rel == "." || project_rel.is_empty() {
            self.rel.clone()
        } else if self.rel == "." {
            project_rel.to_owned()
        } else {
            format!("{}/{project_rel}", self.rel)
        };
        Ok(RepoPath::new(&joined)?)
    }

    /// The `[env]` configuration plus the variables the adapter declares
    /// itself (node-test: `NODE_ENV` and the test script's assignments), as
    /// `hash` patterns.
    pub fn effective_env(&self) -> EnvConfig {
        let mut env = self.env.clone();
        for k in self.adapter.declared_env() {
            if !env.hash.contains(&k) {
                env.hash.push(k);
            }
        }
        env
    }

    /// Add this project's built-in lists and adapter to a policy.
    fn with_builtins(&self, f: FileEnv) -> FileEnv {
        f.with_builtins(self.adapter.builtin_hash(), self.adapter.builtin_ignore())
            .with_loose_hash(self.adapter.loose_hash())
            .with_adapter(self.adapter.name())
    }

    /// Effective env configuration for a test file of this project.
    pub fn file_env(&self, project_rel: &str) -> FileEnv {
        self.with_builtins(FileEnv::for_file(&self.effective_env(), project_rel))
    }

    /// Effective env configuration for any file of this project (every
    /// `[[env.files]]` entry applies): what decides the child environment.
    pub fn project_env(&self) -> FileEnv {
        self.with_builtins(FileEnv::for_project(&self.effective_env()))
    }

    /// The item of [`Project::ignored_inputs`] that leaves the repository
    /// path `path` out of this project's manifests, if any.
    pub fn ignored_input(&self, path: &str) -> Option<&str> {
        crate::config::ignored_input(&self.ignored_inputs, &self.rel, path)
    }

    /// Whether the collector should record autoload lookups instead of
    /// directory listings: `policy.rails_autoload_lookups`, or the lookup
    /// records are left out anyway (`rails_inputs = "loose"`, or
    /// `.vci-autoload` in `ignore_inputs`), when the listings would be the
    /// only trace of the autoload directories left.
    pub fn autoload_lookups(&self) -> bool {
        self.policy.rails_autoload_lookups
            || self
                .ignored_inputs
                .iter()
                .any(|g| g == vci_adapter::AUTOLOAD_INPUTS)
    }

    /// `[[inputs]] extra` globs declared for a project-relative test id.
    pub fn extra_inputs(&self, project_rel: &str) -> Vec<String> {
        crate::config::extra_inputs(&self.inputs, project_rel)
    }

    /// The environment this project's test processes get.
    pub fn child_env(&self) -> ChildEnvMap {
        let mut child = build_child_env(&self.project_env(), std::env::vars_os());
        // What the adapter sets for every test process is what the tests
        // see, so it is what is hashed (it wins over `set`: the test script's
        // own `NAME=value` assignments are what a plain run sees).
        for (k, v) in self.adapter.forced_env() {
            child.set(&k, v.into());
        }
        child
    }

    /// Turn the runner's listing into test files of this project (project
    /// index `idx`), one per test id; a file listed under several runner
    /// projects is marked ambiguous.
    pub fn test_files(
        &self,
        idx: usize,
        listed: Vec<vci_adapter::ListedFile>,
    ) -> Result<Vec<TestFile>> {
        let mut by_id: BTreeMap<String, TestFile> = BTreeMap::new();
        for f in listed {
            // A Cargo unit is `<package dir>#<target>`; the package dir may be
            // the project dir itself.
            let rel = match f.abs.strip_prefix(self.adapter.project_dir()) {
                Ok(r) => r.as_str().to_owned(),
                Err(_) => f
                    .abs
                    .as_str()
                    .strip_prefix(self.adapter.project_dir().as_str())
                    .filter(|r| r.starts_with('#'))
                    .map(|r| format!(".{r}"))
                    .with_context(|| format!("listed test {} is outside the project dir", f.abs))?,
            };
            // A Go module's root package is the project dir itself.
            let rel = if rel.is_empty() { ".".to_owned() } else { rel };
            let test_id = self.test_id(&rel)?;
            let key = test_id.as_str().to_owned();
            match by_id.get_mut(&key) {
                Some(existing) => existing.ambiguous = true,
                None => {
                    by_id.insert(
                        key,
                        TestFile {
                            test_id,
                            project_rel: rel,
                            abs: f.abs,
                            runner_project: f.project,
                            ambiguous: false,
                            project: idx,
                        },
                    );
                }
            }
        }
        Ok(by_id.into_values().collect())
    }
}

/// Mark every test id listed by more than one project as ambiguous (in all
/// of them), so test ids stay unambiguous across projects.
pub fn mark_cross_project_ambiguity(files: &mut [TestFile]) {
    let mut seen: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for f in files.iter() {
        seen.entry(f.test_id.as_str().to_owned())
            .or_default()
            .insert(f.project);
    }
    for f in files.iter_mut() {
        if seen.get(f.test_id.as_str()).is_some_and(|s| s.len() > 1) {
            f.ambiguous = true;
        }
    }
}

pub struct Ctx {
    pub repo: Repo,
    pub root: Utf8PathBuf,
    pub projects: Vec<Project>,
    _dir_fd_scope: crate::global::ScopedDirFdGuard,
    _snapshot_single_shot: crate::global::ScopedSnapshotSingleShotGuard,
    _stamp_wave: crate::externals::file_cache::StampWaveGuard,
    _uv_lock_wave: crate::externals::file_cache::UvLockWaveGuard,
}

impl Ctx {
    pub fn new(repo: Repo, root: Utf8PathBuf, config: Config) -> Result<Self> {
        let mut projects = Vec::new();
        let specs = config.project_specs();
        let is_recheck = crate::global::is_readonly_plan_recheck_cli();
        let stamp_wave = if is_recheck {
            crate::externals::file_cache::enter_stamp_wave()
        } else {
            crate::externals::file_cache::StampWaveGuard::empty()
        };
        #[cfg(target_os = "linux")]
        let root_is_canonical = is_known_canonical_root(&root)
            || root.canonicalize_utf8().ok().as_deref() == Some(root.as_path());
        #[cfg(target_os = "linux")]
        let snapshot_mode = crate::global::readonly_plan_snapshot_mode();
        #[cfg(target_os = "linux")]
        let mut loaded_snaps: BTreeMap<Utf8PathBuf, crate::global::DirSnapshot> = BTreeMap::new();
        #[cfg(target_os = "linux")]
        let dir_fd_scope = if root_is_canonical && !snapshot_mode {
            let preload_root =
                !specs.is_empty() && !specs.iter().any(|s| s.rel == "." && s.adapter == "vitest");
            let (guard, preloaded) = crate::global::register_scoped_dir_fd_with_preload_snap(
                root.as_std_path(),
                preload_root,
            );
            if let Some((_, snap)) = preloaded {
                loaded_snaps.insert(root.clone(), snap);
            }
            guard
        } else {
            crate::global::ScopedDirFdGuard::empty()
        };
        #[cfg(not(target_os = "linux"))]
        let dir_fd_scope = crate::global::ScopedDirFdGuard::empty();
        #[cfg(target_os = "linux")]
        let snapshot_single_shot = if root_is_canonical && snapshot_mode && specs.len() >= 3 {
            crate::global::verify_single_shot_snapshot_root(root.as_std_path())
        } else {
            crate::global::ScopedSnapshotSingleShotGuard::empty()
        };
        #[cfg(not(target_os = "linux"))]
        let snapshot_single_shot = crate::global::ScopedSnapshotSingleShotGuard::empty();
        #[cfg(target_os = "linux")]
        let mut verified_dirs: BTreeSet<Utf8PathBuf> = BTreeSet::new();
        #[cfg(target_os = "linux")]
        let preload_parents: BTreeSet<Utf8PathBuf> = if root_is_canonical {
            compute_preload_parents_mode(&root, &specs, snapshot_mode, is_recheck)
        } else {
            BTreeSet::new()
        };
        for spec in specs {
            let dir = if spec.rel == "." {
                root.clone()
            } else {
                root.join(&spec.rel)
            };
            let what = if spec.name.is_empty() {
                "project dir".to_owned()
            } else {
                format!("project {:?} dir", spec.name)
            };
            // A project this checkout does not have (a branch from before
            // the base's config added it) has no test files to run or skip:
            // the others are planned as usual. 2.6.5 ran everything of every
            // project when one directory was missing.
            #[cfg(target_os = "linux")]
            let resolved_fast = if root_is_canonical {
                verify_project_dir_under_known_root(
                    &root,
                    &dir,
                    &mut verified_dirs,
                    &mut loaded_snaps,
                    &preload_parents,
                    snapshot_mode,
                )
            } else {
                ProjectDirFast::Fallback
            };
            #[cfg(target_os = "linux")]
            let dir = match resolved_fast {
                ProjectDirFast::Dir(d) => d,
                ProjectDirFast::Missing => {
                    eprintln!(
                        "vci: warning: {what} {dir} is not in this checkout; its tests are not listed"
                    );
                    continue;
                }
                ProjectDirFast::Fallback => {
                    if !dir.exists() {
                        eprintln!(
                            "vci: warning: {what} {dir} is not in this checkout; its tests are not listed"
                        );
                        continue;
                    }
                    if !dir.is_dir() {
                        bail!("{what} {dir} is not a directory");
                    }
                    let dir = if root_is_canonical {
                        canonicalize_under_known_root(&root, &dir)?
                    } else {
                        dir.canonicalize_utf8()?
                    };
                    if !dir.starts_with(&root) {
                        bail!("{what} {dir} is outside the repository {root}");
                    }
                    dir
                }
            };
            #[cfg(not(target_os = "linux"))]
            let dir = {
                if !dir.exists() {
                    eprintln!(
                        "vci: warning: {what} {dir} is not in this checkout; its tests are not listed"
                    );
                    continue;
                }
                if !dir.is_dir() {
                    bail!("{what} {dir} is not a directory");
                }
                let dir = dir.canonicalize_utf8()?;
                if !dir.starts_with(&root) {
                    bail!("{what} {dir} is outside the repository {root}");
                }
                dir
            };
            let options = spec.adapter_options();
            let adapter = vci_adapter::adapter_for_with(&spec.adapter, &dir, &options)?;
            let config_hash = Project::config_hash_of(
                &spec.rel,
                &spec.adapter,
                &options,
                &spec.env,
                &spec.inputs,
                spec.rails_inputs,
                &spec.ignore_inputs,
            );
            let ignored_inputs = spec.ignored_inputs();
            projects.push(Project {
                config_hash,
                rails_inputs: spec.rails_inputs,
                rails_zygote: spec.rails_zygote,
                rails_worker_files: spec.rails_worker_files,
                ignored_inputs,
                ignored_noted: Default::default(),
                adapter_options: options,
                name: spec.name,
                rel: spec.rel,
                dir,
                policy: spec.policy,
                env: spec.env,
                inputs: spec.inputs,
                adapter,
            });
        }
        #[cfg(target_os = "linux")]
        let uv_lock_wave = if !snapshot_mode && !is_recheck && projects.len() >= 2 {
            let absent_dirs: Vec<std::path::PathBuf> = loaded_snaps
                .iter()
                .filter_map(|(dir, snap)| {
                    let no_uv_lock = matches!(
                        snap.get(std::ffi::OsStr::new("uv.lock")),
                        None | Some(&crate::global::EntryKind::Directory)
                    );
                    if no_uv_lock
                        && crate::global::cached_dir_snapshot_with_fp(dir.as_std_path())
                            .is_some_and(|(fp, _)| fp.is_some())
                    {
                        Some(dir.as_std_path().to_path_buf())
                    } else {
                        None
                    }
                })
                .collect();
            crate::externals::file_cache::enter_uv_lock_wave(
                root.as_std_path(),
                projects.len(),
                absent_dirs,
            )
        } else {
            crate::externals::file_cache::UvLockWaveGuard::empty()
        };
        #[cfg(not(target_os = "linux"))]
        let uv_lock_wave = {
            let _ = is_recheck;
            crate::externals::file_cache::UvLockWaveGuard::empty()
        };
        Ok(Self {
            repo,
            root,
            projects,
            _dir_fd_scope: dir_fd_scope,
            _snapshot_single_shot: snapshot_single_shot,
            _stamp_wave: stamp_wave,
            _uv_lock_wave: uv_lock_wave,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use vci_attest::{Envelope, Statement};
    use vci_core::{
        EntryKind, InputEntry, InputManifest, Predicate, Tables, TestResult, Toolchain, object_id,
    };

    use super::*;
    use crate::config::RailsInputs;

    /// The storage key as vci 2.8.1 computed it (`ctx.rs` at e6244e7): the
    /// waived list joined as signed, repeats and order kept.
    fn key_2_8_1(p: &VciPredicate) -> String {
        let tc = &p.core.toolchain;
        let mut parts = vec![
            "vci/storage-key/v1",
            p.core.repo_id.as_str(),
            p.core.test_id.as_str(),
            p.core.input_root.as_str(),
            p.core.global_input_root.as_str(),
            p.env_config_digest.as_str(),
            tc.node.as_str(),
            tc.vitest.as_str(),
            tc.vite.as_str(),
            tc.os.as_str(),
            tc.arch.as_str(),
        ];
        let argv = p.core.argv.join("\0");
        parts.push(&argv);
        let hashed = |list: &[String]| {
            if list.is_empty() {
                String::new()
            } else {
                vci_core::blake3_hex(list.join("\n").as_bytes())
            }
        };
        let dists = hashed(&tc.python_dists);
        let go_env = hashed(&tc.go_env);
        let platform_specific = p.platform_specific.join("\0");
        let arch_specific = p.arch_specific.join("\0");
        let waived = p.waived.join("\0");
        let rust_cfg = hashed(&tc.rust_cfg);
        let cfg_predicates = p.cfg_predicates.join("\0");
        let ruby_gems = hashed(&tc.ruby_gems);
        let declared_inputs = p.declared_inputs.join("\0");
        let extra = [
            ("python", tc.python.as_str()),
            ("implementation", tc.implementation.as_str()),
            ("pytest", tc.pytest.as_str()),
            ("python_libs", tc.python_libs.as_str()),
            ("python_dists", &dists),
            ("go", tc.go.as_str()),
            ("go_env", &go_env),
            ("go_arch_level", tc.go_arch_level.as_str()),
            ("platform_specific", &platform_specific),
            ("arch_specific", &arch_specific),
            ("waived", &waived),
            ("rust", tc.rust.as_str()),
            ("cargo", tc.cargo.as_str()),
            ("rust_host", tc.rust_host.as_str()),
            ("rust_cfg", &rust_cfg),
            ("cfg_predicates", &cfg_predicates),
            ("declared_inputs", &declared_inputs),
            ("ruby", tc.ruby.as_str()),
            ("ruby_engine", tc.ruby_engine.as_str()),
            ("rails", tc.rails.as_str()),
            ("bundler", tc.bundler.as_str()),
            ("ruby_test", tc.ruby_test.as_str()),
            ("ruby_libs", tc.ruby_libs.as_str()),
            ("ruby_db", tc.ruby_db.as_str()),
            ("ruby_gems", &ruby_gems),
            ("project", p.project_name.as_str()),
            ("superuser", if tc.superuser { "1" } else { "" }),
            (
                "adapter",
                if p.core.adapter == "vitest" {
                    ""
                } else {
                    p.core.adapter.as_str()
                },
            ),
        ];
        let extra: Vec<String> = extra
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        for e in &extra {
            parts.push(e);
        }
        vci_core::blake3_hex(parts.join("\n").as_bytes())
    }

    /// The key of `p` through its v2 form: the hdr and tables objects of a
    /// run holding this unit (the waiver table its distinct waived
    /// strings), the v2 statement `to_v2` makes, and the view over them.
    fn key_through_v2(p: &VciPredicate) -> String {
        let hdr = p.hdr().expect("hdr");
        let hdr_id = object_id(&hdr.encode().expect("hdr encodes"));
        let mut waivers = p.waived.clone();
        waivers.sort();
        waivers.dedup();
        let tables = Tables {
            waivers,
            env_names: vec![],
            externals: vec![],
        };
        let tables_id = object_id(&tables.encode().expect("tables encode"));
        let v2 = p
            .to_v2(&hdr_id, &tables_id, &tables, &p.core.input_root)
            .expect("to_v2");
        let view = ResolvedPredicate::v2(&v2, &p.core.input_root, &hdr, &tables).expect("view");
        assert_eq!(view.version(), 2);
        storage_key(&view)
    }

    /// Whether the signed waived list is already sorted and distinct (then
    /// the 2.8.1 key and this key agree).
    fn canonical(waived: &[String]) -> bool {
        waived.windows(2).all(|w| w[0] < w[1])
    }

    fn sample_predicate(adapter: &str, waived: &[&str]) -> VciPredicate {
        let manifest = InputManifest {
            entries: vec![InputEntry {
                path: RepoPath::new("test/a_test.rb").unwrap(),
                kind: EntryKind::File,
                exec: false,
                size: 10,
                hash: "ab".repeat(32),
            }],
            ..Default::default()
        };
        VciPredicate {
            core: Predicate {
                tool_version: "2.9.0".into(),
                adapter: adapter.into(),
                test_id: "test/a_test.rb".into(),
                argv: vec!["bin/rails".into(), "test".into()],
                repo_id: "0123456789abcdef0123456789abcdef01234567".into(),
                commit: "2cb18b86448f1a5d47490e33330b721398073236".into(),
                tree_dirty: false,
                tree: None,
                toolchain: Toolchain {
                    ruby: "3.4.1".into(),
                    rails: "8.0.1".into(),
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    ..Default::default()
                },
                global_input_root: manifest.root(),
                input_root: manifest.root(),
                manifest: None,
                manifest_ref: Some(manifest.root()),
                global_manifest: manifest.clone(),
                result: TestResult {
                    state: "passed".into(),
                    tests: 1,
                    failed: 0,
                    skipped: 0,
                    duration_ms: 5,
                },
                tainted: vec![],
                issued_at: "2026-10-28T04:11:29Z".into(),
                expires_at: "2026-11-11T04:11:29Z".into(),
            },
            env_config_digest: vci_core::blake3_hex(b"env config"),
            project_dir: ".".into(),
            runner_project: String::new(),
            project_name: "api".into(),
            platform_specific: vec![],
            arch_specific: vec![],
            waived: waived.iter().map(|w| w.to_string()).collect(),
            cfg_predicates: vec![],
            declared_inputs: vec![],
            env_set: vec![],
            rails_inputs: "loose".into(),
            ignored_inputs: vec![],
        }
    }

    /// The key over the v1 view equals the key over the v2 view of the same
    /// facts (STORE-V2 section 1.6 rule 7), and equals 2.8.1's key exactly
    /// when the signed waived list was already sorted and distinct (section
    /// 5.1's exception), over a synthetic sample that always runs.
    #[test]
    fn storage_key_is_the_same_over_both_views_and_moves_only_for_a_non_canonical_waived_list() {
        for (adapter, waived, moves) in [
            ("rails", &[][..], false),
            ("rails", &["rails:network-db:a"][..], false),
            (
                "cargo",
                &["cargo:undeclared-reads", "cargo:undeclared-reads"][..],
                true,
            ),
            ("rails", &["t:b", "t:a"][..], true),
            ("rails", &["t:a", "t:b", "t:c"][..], false),
            ("go", &["go:net:x", "go:net:x", "go:net:y"][..], true),
        ] {
            let p = sample_predicate(adapter, waived);
            let v1 = storage_key(&ResolvedPredicate::v1(&p));
            assert_eq!(v1, key_through_v2(&p), "{adapter} {waived:?}");
            assert_eq!(v1 != key_2_8_1(&p), moves, "{adapter} {waived:?}");
            assert_eq!(!canonical(&p.waived), moves, "{adapter} {waived:?}");
        }
        // Two lists of the same strings in another order or with repeats
        // key one slot; a list of other strings keys another.
        let a = storage_key(&ResolvedPredicate::v1(&sample_predicate(
            "rails",
            &["t:b", "t:a"],
        )));
        let b = storage_key(&ResolvedPredicate::v1(&sample_predicate(
            "rails",
            &["t:a", "t:b", "t:a"],
        )));
        let c = storage_key(&ResolvedPredicate::v1(&sample_predicate("rails", &["t:a"])));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    /// The same over the real units of `VCI_PAIRS` (the 1,175-unit sample
    /// STORE-V2 was measured on; skipped without it), and how many of
    /// their keys move from 2.8.1's because the waived list enters sorted
    /// and distinct: STORE-V2-DECISIONS.md says 1,163 of 1,175 (their slots are
    /// re-created once; the old rows expire).
    #[test]
    fn storage_key_over_the_real_sample_matches_both_views_and_counts_the_moved_slots() {
        let Some(path) = std::env::var_os("VCI_PAIRS") else {
            eprintln!("SKIPPED: VCI_PAIRS is not set");
            return;
        };
        let text = std::fs::read_to_string(&path).expect("VCI_PAIRS readable");
        let file: BTreeMap<String, Vec<(String, String, String)>> =
            serde_json::from_str(&text).expect("pairs JSON");
        let pairs = &file["pairs"];
        let (mut moved, mut repeated, mut unsorted) = (0usize, 0usize, 0usize);
        for (i, (env_s, _, _)) in pairs.iter().enumerate() {
            let envelope = Envelope::from_json(env_s.as_bytes()).expect("envelope");
            let payload = envelope.payload_bytes().expect("payload");
            let statement: Statement = serde_json::from_slice(&payload).expect("statement");
            let p: VciPredicate =
                serde_json::from_value(statement.predicate).expect("v1 predicate");
            let v1 = storage_key(&ResolvedPredicate::v1(&p));
            assert_eq!(v1, key_through_v2(&p), "unit {i} ({})", p.core.test_id);
            let old = key_2_8_1(&p);
            assert_eq!(v1 != old, !canonical(&p.waived), "unit {i}");
            if v1 != old {
                moved += 1;
            }
            let mut sorted = p.waived.clone();
            sorted.sort();
            if sorted.windows(2).any(|w| w[0] == w[1]) {
                repeated += 1;
            }
            if sorted != p.waived {
                unsorted += 1;
            }
        }
        eprintln!(
            "storage keys: {moved} of {} v1 records key another slot under 2.9 than under 2.8.1 (the waived list enters sorted and distinct: {repeated} repeat a string, {unsorted} are unsorted); the 2.8 rows stay as second candidates until they expire",
            pairs.len()
        );
        if pairs.len() == 1175 {
            assert_eq!((moved, repeated, unsorted), (1163, 1158, 1163));
        }
    }

    /// `rails_inputs` and `ignore_inputs` join the config hash only when not
    /// the default, so loose mode without a list hashes as 2.7.33 did (its
    /// strict attestations stay usable), and the other settings do not mix.
    #[test]
    fn rails_inputs_join_the_config_hash_unless_default() {
        let opts = vci_adapter::AdapterOptions::default();
        let env = EnvConfig::default();
        let h = |mode: Option<RailsInputs>, list: &[String]| {
            Project::config_hash_of(".", "rails", &opts, &env, &[], mode, list)
        };
        let before = {
            let text = format!(
                "vci-config-v1\n.\nrails\n{opts:?}\n{}\n{}",
                serde_json::to_string(&env).unwrap(),
                serde_json::to_string::<Vec<InputsConfig>>(&vec![]).unwrap()
            );
            vci_core::blake3_hex(text.as_bytes())
        };
        assert_eq!(h(Some(RailsInputs::Loose), &[]), before);
        assert_eq!(h(None, &[]), before);
        let strict = h(Some(RailsInputs::Strict), &[]);
        let listed = h(
            Some(RailsInputs::Loose),
            &["config/credentials/**".to_owned()],
        );
        let strict_listed = h(
            Some(RailsInputs::Strict),
            &["config/credentials/**".to_owned()],
        );
        let all = [before, strict, listed, strict_listed];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn canonicalize_under_known_root_matches_canonicalize_and_fails_closed() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let root = base.join("repo");
        let outside = base.join("repo2");
        std::fs::create_dir_all(root.join("demo/app/sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("demo/app/file.txt"), "hello").unwrap();
        std::fs::write(outside.join("ext.txt"), "outside").unwrap();

        // Symlinks: leaf inside, intermediate dir inside, escaping outside, dangling.
        symlink(root.join("demo/app/file.txt"), root.join("demo/leaf_link")).unwrap();
        symlink(root.join("demo/app"), root.join("demo/dir_link")).unwrap();
        symlink(&outside, root.join("demo/escape_link")).unwrap();
        symlink(root.join("does_not_exist"), root.join("demo/dangling_link")).unwrap();

        let cases = [
            root.clone(),
            root.join("demo"),
            root.join("demo/app"),
            root.join("demo/app/file.txt"),
            root.join("demo/leaf_link"),
            root.join("demo/dir_link"),
            root.join("demo/dir_link/file.txt"),
            root.join("demo/escape_link"),
            root.join("demo/escape_link/ext.txt"),
            root.join("demo/app/../app/file.txt"),
            root.join("demo/../../repo2/ext.txt"),
            root.join("demo/./app/file.txt"),
            Utf8PathBuf::from(format!("{}/demo//app/", root)),
            outside.join("ext.txt"),
        ];
        for p in &cases {
            let expected = p.canonicalize_utf8().unwrap();
            let got = canonicalize_under_known_root(&root, p).unwrap();
            assert_eq!(got, expected, "mismatch for {p}");
        }

        // Error cases (`ENOENT`, dangling symlink, trailing slash on file, missing/..).
        let err_cases = [
            root.join("demo/missing"),
            root.join("demo/missing/sub"),
            root.join("demo/dangling_link"),
            root.join("demo/missing/../app"),
            Utf8PathBuf::from(format!("{}/demo/app/file.txt/", root)),
            Utf8PathBuf::from(format!("{}/demo/app/file.txt/child", root)),
            outside.join("no_such_file"),
        ];
        for p in &err_cases {
            let exp_err = p.canonicalize_utf8().unwrap_err();
            let got_err = canonicalize_under_known_root(&root, p).unwrap_err();
            assert_eq!(
                got_err.kind(),
                exp_err.kind(),
                "error kind mismatch for {p}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ctx_new_resolves_sibling_projects_missing_dirs_and_symlink_escapes() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let root = base.join("repo");
        let outside = base.join("outside_proj");
        std::fs::create_dir_all(root.join("demo/p1")).unwrap();
        std::fs::create_dir_all(root.join("demo/p2")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("demo/not_a_dir"), "plain file").unwrap();
        symlink(root.join("demo/p1"), root.join("demo/p1_link")).unwrap();
        symlink(&outside, root.join("demo/escape_proj")).unwrap();

        let status = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        assert!(status.success());

        // Sibling projects + missing dir (skipped with warning) + in-repo symlink.
        let cfg = Config::parse(
            r#"
[[projects]]
name = "p1"
path = "demo/p1"
adapter = "pytest"

[[projects]]
name = "p2"
path = "demo/p2"
adapter = "pytest"

[[projects]]
name = "missing"
path = "demo/absent"
adapter = "pytest"

[[projects]]
name = "sym_in"
path = "demo/p1_link"
adapter = "pytest"
"#,
        )
        .unwrap();
        let repo = Repo::discover(&root).unwrap();
        let ctx = Ctx::new(repo, root.clone(), cfg).unwrap();
        assert_eq!(ctx.projects.len(), 3);
        assert_eq!(ctx.projects[0].dir, root.join("demo/p1"));
        assert_eq!(ctx.projects[1].dir, root.join("demo/p2"));
        assert_eq!(ctx.projects[2].dir, root.join("demo/p1"));

        // Escaping symlink must fail closed.
        let escape_cfg = Config::parse(
            r#"
[[projects]]
name = "esc"
path = "demo/escape_proj"
adapter = "pytest"
"#,
        )
        .unwrap();
        let repo = Repo::discover(&root).unwrap();
        let err = Ctx::new(repo, root.clone(), escape_cfg)
            .err()
            .expect("escaping symlink must fail");
        assert!(
            err.to_string().contains("outside the repository"),
            "unexpected error: {err}"
        );

        // Regular file as project dir must fail closed.
        let file_cfg = Config::parse(
            r#"
[[projects]]
name = "f"
path = "demo/not_a_dir"
adapter = "pytest"
"#,
        )
        .unwrap();
        let repo = Repo::discover(&root).unwrap();
        let err = Ctx::new(repo, root.clone(), file_cfg)
            .err()
            .expect("non-dir project path must fail");
        assert!(
            err.to_string().contains("not a directory"),
            "unexpected error: {err}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn is_clean_ancestor_of_linux_getcwd_accepts_ancestors_and_rejects_unsafe_paths() {
        let cwd = Utf8Path::new("/tmp/work/repo/sub/dir");
        assert!(is_clean_ancestor_of_linux_getcwd(cwd, cwd));
        assert!(is_clean_ancestor_of_linux_getcwd(
            cwd,
            Utf8Path::new("/tmp/work/repo")
        ));
        assert!(is_clean_ancestor_of_linux_getcwd(cwd, Utf8Path::new("/")));

        // Sibling, child, non-clean, relative, or deleted cwd must fail closed.
        assert!(!is_clean_ancestor_of_linux_getcwd(
            cwd,
            Utf8Path::new("/tmp/work/repo2")
        ));
        assert!(!is_clean_ancestor_of_linux_getcwd(
            cwd,
            Utf8Path::new("/tmp/work/repo/sub/dir/deeper")
        ));
        assert!(!is_clean_ancestor_of_linux_getcwd(
            cwd,
            Utf8Path::new("relative/repo")
        ));
        assert!(!is_clean_ancestor_of_linux_getcwd(
            Utf8Path::new("/tmp/work/repo (deleted)"),
            Utf8Path::new("/tmp/work")
        ));
        assert!(!is_clean_ancestor_of_linux_getcwd(
            Utf8Path::new("/tmp/work/repo/../repo"),
            Utf8Path::new("/tmp/work")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn working_tree_config_reads_regular_file_symlink_and_missing() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();

        // Missing vci.toml returns defaults.
        let def = working_tree_config(&root).unwrap();
        assert_eq!(def.project_specs().len(), 1);

        // Regular vci.toml file.
        let target = root.join("real_vci.toml");
        std::fs::write(
            &target,
            "[[projects]]\nname = \"a\"\npath = \"a\"\nadapter = \"pytest\"\n",
        )
        .unwrap();
        std::fs::copy(&target, root.join(CONFIG_FILE)).unwrap();
        let reg = working_tree_config(&root).unwrap();
        assert_eq!(reg.project_specs()[0].name, "a");

        // Symlinked vci.toml falls back cleanly and parses identically.
        std::fs::remove_file(root.join(CONFIG_FILE)).unwrap();
        symlink(&target, root.join(CONFIG_FILE)).unwrap();
        let sym = working_tree_config(&root).unwrap();
        assert_eq!(sym.project_specs()[0].name, "a");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compute_preload_parents_and_verify_project_dir_snapshot_mode() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let py_dir = root.join("demo/py-app");
        let real_target = root.join("real_target");
        std::fs::create_dir_all(&py_dir).unwrap();
        std::fs::create_dir_all(&real_target).unwrap();
        std::fs::write(root.join("demo/not_a_dir"), "file\n").unwrap();
        symlink(&real_target, root.join("demo/sym_dir")).unwrap();

        let cfg_single: Config = toml::from_str(
            "[[projects]]\nname = \"py\"\npath = \"demo/py-app\"\nadapter = \"pytest\"\n",
        )
        .unwrap();
        let specs_single = cfg_single.project_specs();
        // Single-project live mode does not preload; snapshot mode preloads root & demo.
        assert!(compute_preload_parents(&root, &specs_single, false).is_empty());
        let snap_pre = compute_preload_parents(&root, &specs_single, true);
        assert!(snap_pre.contains(&root));
        assert!(snap_pre.contains(&root.join("demo")));

        // Vitest project root is never preloaded so `VitestAdapter`'s bridge still runs first.
        let cfg_vitest: Config = toml::from_str(
            "[[projects]]\nname = \"web\"\npath = \".\"\nadapter = \"vitest\"\n\
             [[projects]]\nname = \"sub\"\npath = \"sub/app\"\nadapter = \"pytest\"\n",
        )
        .unwrap();
        let vitest_pre = compute_preload_parents(&root, &cfg_vitest.project_specs(), true);
        assert!(!vitest_pre.contains(&root));
        assert!(vitest_pre.contains(&root.join("sub")));

        // Root project fast path in snapshot mode with known canonical root.
        record_known_canonical_root(&root);
        let mut verified = BTreeSet::new();
        let mut loaded_snaps = BTreeMap::new();
        assert_eq!(
            verify_project_dir_under_known_root(
                &root,
                &root,
                &mut verified,
                &mut loaded_snaps,
                &snap_pre,
                true,
            ),
            ProjectDirFast::Dir(root.clone())
        );
        assert!(loaded_snaps.contains_key(&root));

        // Existing nested dir resolves via preload; absent dir folds directly to Missing.
        assert_eq!(
            verify_project_dir_under_known_root(
                &root,
                &py_dir,
                &mut verified,
                &mut loaded_snaps,
                &snap_pre,
                true,
            ),
            ProjectDirFast::Dir(py_dir.clone())
        );
        assert!(loaded_snaps.contains_key(&root.join("demo")));
        assert_eq!(
            verify_project_dir_under_known_root(
                &root,
                &root.join("demo/no_such_app"),
                &mut verified,
                &mut loaded_snaps,
                &snap_pre,
                true,
            ),
            ProjectDirFast::Missing
        );

        // Regular file and symlink fail closed to Fallback.
        assert_eq!(
            verify_project_dir_under_known_root(
                &root,
                &root.join("demo/not_a_dir"),
                &mut verified,
                &mut loaded_snaps,
                &snap_pre,
                true,
            ),
            ProjectDirFast::Fallback
        );
        assert_eq!(
            verify_project_dir_under_known_root(
                &root,
                &root.join("demo/sym_dir"),
                &mut verified,
                &mut loaded_snaps,
                &snap_pre,
                true,
            ),
            ProjectDirFast::Fallback
        );
    }

    #[test]
    fn cwd_once_lock_cache_matches_live_cwd_and_reuses_cached_value() {
        let live = resolve_cwd_uncached().unwrap();
        assert_eq!(cwd().unwrap(), live);

        let lock = std::sync::OnceLock::new();
        assert!(lock.get().is_none());
        let first = cwd_with_cache(&lock).unwrap();
        assert_eq!(first, live);
        assert_eq!(lock.get(), Some(&live));

        // Subsequent calls return the cached value from `OnceLock`.
        let second = cwd_with_cache(&lock).unwrap();
        assert_eq!(second, live);

        // Pre-populated `OnceLock` returns its cached path without querying OS cwd.
        let seeded = std::sync::OnceLock::new();
        let synthetic = Utf8PathBuf::from("/synthetic/vci/cwd");
        seeded.set(synthetic.clone()).unwrap();
        assert_eq!(cwd_with_cache(&seeded).unwrap(), synthetic);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn canonicalize_under_known_root_reuses_dir_stat_cache_and_fails_closed_on_symlinks() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let app = root.join("demo/app");
        let target_dir = root.join("target_dir");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        let regular = app.join("file.txt");
        let target_file = target_dir.join("real.txt");
        std::fs::write(&regular, "ok\n").unwrap();
        std::fs::write(&target_file, "real\n").unwrap();
        let sym_file = app.join("link.txt");
        let sym_dir = root.join("demo/link_dir");
        symlink(&target_file, &sym_file).unwrap();
        symlink(&target_dir, &sym_dir).unwrap();

        // Seed `dir_stat_cache` for root, demo, and demo/app.
        assert!(crate::global::cached_dir_snapshot(root.as_std_path()).is_some());
        assert!(crate::global::cached_dir_snapshot(root.join("demo").as_std_path()).is_some());
        assert!(crate::global::cached_dir_snapshot(app.as_std_path()).is_some());

        assert_eq!(canonicalize_under_known_root(&root, &app).unwrap(), app);
        assert_eq!(
            canonicalize_under_known_root(&root, &regular).unwrap(),
            regular
        );
        // Symlinks (leaf and intermediate) must resolve to their canonical targets.
        assert_eq!(
            canonicalize_under_known_root(&root, &sym_file).unwrap(),
            target_file
        );
        assert_eq!(
            canonicalize_under_known_root(&root, &sym_dir.join("real.txt")).unwrap(),
            target_file
        );
        // Missing path and non-dir intermediate fail closed with I/O errors.
        assert!(canonicalize_under_known_root(&root, &app.join("missing.txt")).is_err());
        assert!(canonicalize_under_known_root(&root, &regular.join("child")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn working_tree_config_mode_reuses_snapshot_cache_and_stays_live_in_run_mode() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cfg_path = root.join(CONFIG_FILE);
        std::fs::write(&cfg_path, "adapter = \"pytest\"\n").unwrap();

        // Warm `shared_utf8_cache` as `config::working_tree_store_mode` does in snapshot mode.
        let _ = crate::externals::file_cache::read_file_to_string_no_stat_mode(
            cfg_path.as_std_path(),
            true,
        )
        .unwrap();
        let snap_cfg = working_tree_config_mode(&root, true).unwrap();
        assert_eq!(snap_cfg.project_specs()[0].adapter, "pytest");

        // Mutate `vci.toml`: snapshot mode keeps the cached snapshot; live mode sees the update.
        std::fs::write(&cfg_path, "adapter = \"go\"\n").unwrap();
        let snap_cfg2 = working_tree_config_mode(&root, true).unwrap();
        assert_eq!(snap_cfg2.project_specs()[0].adapter, "pytest");
        let live_cfg = working_tree_config_mode(&root, false).unwrap();
        assert_eq!(live_cfg.project_specs()[0].adapter, "go");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compute_preload_parents_mode_recheck_includes_nested_ancestors() {
        let root = Utf8PathBuf::from("/repo");
        let cfg_nested = Config::parse(
            r#"
[[projects]]
name = "a"
path = "packages/backend/services/a"
adapter = "pytest"

[[projects]]
name = "b"
path = "packages/backend/services/b"
adapter = "pytest"
"#,
        )
        .unwrap();
        let specs = cfg_nested.project_specs();

        // Live run mode only preloads shared fanout parents (`services`).
        let live_pre = compute_preload_parents_mode(&root, &specs, false, false);
        assert!(live_pre.contains(&root.join("packages/backend/services")));
        assert!(!live_pre.contains(&root.join("packages/backend")));

        // Multi-project recheck mode (`StampWave`) preloads all intermediate
        // ancestor directories once for cross-project reuse.
        let recheck_pre = compute_preload_parents_mode(&root, &specs, false, true);
        assert!(recheck_pre.contains(&root));
        assert!(recheck_pre.contains(&root.join("packages")));
        assert!(recheck_pre.contains(&root.join("packages/backend")));
        assert!(recheck_pre.contains(&root.join("packages/backend/services")));

        // Single-project recheck still returns empty.
        let cfg_single = Config::parse("adapter = \"pytest\"\n").unwrap();
        assert!(
            compute_preload_parents_mode(&root, &cfg_single.project_specs(), false, true)
                .is_empty()
        );
    }
}
