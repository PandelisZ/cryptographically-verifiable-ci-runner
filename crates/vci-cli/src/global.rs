//! Global inputs of a test file: things every test depends on that the
//! collectors do not report per file (lockfiles, package.json, tsconfig chain,
//! runner config and what it imports) plus the test's own snapshot
//! files. Present files are recorded as reads, missing ones as probes, so that
//! creating one later also changes the global input root.
//!
//! Also the per-module context ([`module_context_with`]): the nearest
//! `package.json` and `tsconfig.json` of every module a test loaded, which
//! drive how its imports resolve (`imports`, `exports`, `main`, `type`) and
//! how it is transformed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::Value;
use vci_adapter::Adapter;
use vci_core::{Observation, RepoPath};

use crate::util::strip_jsonc;

const PACKAGE_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    ".npmrc",
];

const CODE_EXTS: &[&str] = &[
    ".ts", ".mts", ".cts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".json",
];

enum ConfigRefTarget {
    File(Utf8PathBuf),
    Directory,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum AncestorProbeSet {
    RubyVersion,
    PythonProject,
    GoProject,
    CargoProject,
    PackageFiles,
}

struct Collector<'a> {
    repo_root: &'a Utf8Path,
    out: BTreeMap<RepoPath, Observation>,
    visited: BTreeSet<Utf8PathBuf>,
    #[cfg(unix)]
    dir_cache: dir_stat_cache::LocalDirCache,
    #[cfg(unix)]
    obs_cacheable: bool,
    #[cfg(unix)]
    direct_file_deps: Vec<(std::path::PathBuf, dir_stat_cache::FileFingerprint)>,
}

impl<'a> Collector<'a> {
    #[cfg(any(not(unix), test))]
    fn new(repo_root: &'a Utf8Path) -> Self {
        #[cfg(unix)]
        {
            Self::new_at_mode(
                repo_root,
                dir_stat_cache::now_unix_secs(),
                false,
                dir_stat_cache::readonly_plan_snapshot_mode(),
            )
        }
        #[cfg(not(unix))]
        {
            Self {
                repo_root,
                out: BTreeMap::new(),
                visited: BTreeSet::new(),
            }
        }
    }

    #[cfg(unix)]
    fn new_at_mode(
        repo_root: &'a Utf8Path,
        now_sec: i64,
        check_vitest_bridge: bool,
        snapshot_mode: bool,
    ) -> Self {
        Self {
            repo_root,
            out: BTreeMap::new(),
            visited: BTreeSet::new(),
            dir_cache: dir_stat_cache::LocalDirCache::new_at_mode(
                now_sec,
                check_vitest_bridge,
                snapshot_mode,
            ),
            obs_cacheable: true,
            direct_file_deps: Vec::new(),
        }
    }

    #[cfg(unix)]
    fn with_vitest_bridge_root(mut self, root: &Utf8Path) -> Self {
        self.dir_cache.set_vitest_bridge_root(root.as_std_path());
        self
    }

    fn is_snapshot_mode(&self) -> bool {
        #[cfg(unix)]
        {
            self.dir_cache.snapshot_mode()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    #[cfg(unix)]
    fn record_direct_file_dep(
        &mut self,
        path: std::path::PathBuf,
        fp: dir_stat_cache::FileFingerprint,
    ) {
        if let Some((_, existing)) = self.direct_file_deps.iter().find(|(p, _)| *p == path) {
            if *existing != fp {
                self.obs_cacheable = false;
            }
            return;
        }
        self.direct_file_deps.push((path, fp));
    }

    fn observe(&mut self, abs: &Utf8Path) -> Result<bool> {
        self.observe_with_exists(abs, None)
    }

    fn observe_with_exists(&mut self, abs: &Utf8Path, known_exists: Option<bool>) -> Result<bool> {
        let rp = RepoPath::from_abs(self.repo_root, abs)
            .with_context(|| format!("global input {abs} is outside the repository"))?;
        let exists = match known_exists {
            Some(e) => e,
            None => {
                #[cfg(unix)]
                {
                    let std_path = abs.as_std_path();
                    let snap_mode = self.dir_cache.snapshot_mode();
                    if let Some(cached_exists) = self
                        .dir_cache
                        .lookup_loaded_parent_exists_under(std_path, self.repo_root.as_std_path())
                    {
                        cached_exists
                    } else if snap_mode
                        && let Some(cached_exists) =
                            dir_stat_cache::lookup_direct_exists_snapshot(std_path)
                    {
                        cached_exists
                    } else if snap_mode {
                        let res = dir_stat_cache::direct_exists_sf().run_or_wait(
                            std_path.to_path_buf(),
                            || dir_stat_cache::lookup_direct_exists_snapshot(std_path),
                            || {
                                #[cfg(all(
                                    target_os = "linux",
                                    any(target_arch = "x86_64", target_arch = "aarch64")
                                ))]
                                let fast_lstat = self.dir_cache.lstat_under_open_dir_fd(
                                    std_path,
                                    self.repo_root.as_std_path(),
                                );
                                #[cfg(all(
                                    target_os = "linux",
                                    any(target_arch = "x86_64", target_arch = "aarch64")
                                ))]
                                if let Some(res) = fast_lstat {
                                    return match res {
                                        Ok(st) if !st.is_symlink => {
                                            dir_stat_cache::store_direct_exists_snapshot(
                                                std_path, true,
                                            );
                                            Some(true)
                                        }
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                            dir_stat_cache::store_direct_exists_snapshot(
                                                std_path, false,
                                            );
                                            Some(false)
                                        }
                                        Ok(_) | Err(_) => None,
                                    };
                                }
                                #[cfg(all(
                                    target_os = "linux",
                                    any(target_arch = "x86_64", target_arch = "aarch64")
                                ))]
                                {
                                    match crate::externals::file_cache::lstat_nofollow_path(
                                        std_path,
                                    ) {
                                        Ok(st) if !st.is_symlink => {
                                            dir_stat_cache::store_direct_exists_snapshot(
                                                std_path, true,
                                            );
                                            Some(true)
                                        }
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                            dir_stat_cache::store_direct_exists_snapshot(
                                                std_path, false,
                                            );
                                            Some(false)
                                        }
                                        Ok(_) | Err(_) => None,
                                    }
                                }
                                #[cfg(not(all(
                                    target_os = "linux",
                                    any(target_arch = "x86_64", target_arch = "aarch64")
                                )))]
                                match std::fs::symlink_metadata(std_path) {
                                    Ok(lmeta) if !lmeta.file_type().is_symlink() => {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, true,
                                        );
                                        Some(true)
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, false,
                                        );
                                        Some(false)
                                    }
                                    Ok(_) | Err(_) => None,
                                }
                            },
                        );
                        match res {
                            Some(e) => e,
                            None => {
                                // Symlink or transient error: fail closed to live `exists()` and never cache.
                                self.obs_cacheable = false;
                                abs.exists()
                            }
                        }
                    } else {
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        let fast_lstat = self
                            .dir_cache
                            .lstat_under_open_dir_fd(std_path, self.repo_root.as_std_path());
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        if let Some(res) = fast_lstat {
                            match res {
                                Ok(st) if st.is_file => {
                                    if snap_mode {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, true,
                                        );
                                    } else if let Some(fp) = st.file_fp {
                                        if fp.is_racy(self.dir_cache.now_sec()) {
                                            self.obs_cacheable = false;
                                        } else {
                                            self.record_direct_file_dep(std_path.to_path_buf(), fp);
                                        }
                                    } else {
                                        self.obs_cacheable = false;
                                    }
                                    true
                                }
                                Ok(st) if !st.is_symlink => {
                                    self.obs_cacheable = false;
                                    if snap_mode {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, true,
                                        );
                                    }
                                    true
                                }
                                Ok(_) => {
                                    // Symlink: fail closed to live `exists()` and never cache.
                                    self.obs_cacheable = false;
                                    abs.exists()
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    self.obs_cacheable = false;
                                    if snap_mode {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, false,
                                        );
                                    }
                                    false
                                }
                                Err(_) => {
                                    self.obs_cacheable = false;
                                    abs.exists()
                                }
                            }
                        } else {
                            match crate::externals::file_cache::lstat_nofollow_path(std_path) {
                                Ok(st) if st.is_file => {
                                    if snap_mode {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, true,
                                        );
                                    } else if let Some(fp) = st.file_fp {
                                        if fp.is_racy(self.dir_cache.now_sec()) {
                                            self.obs_cacheable = false;
                                        } else {
                                            self.record_direct_file_dep(std_path.to_path_buf(), fp);
                                        }
                                    } else {
                                        self.obs_cacheable = false;
                                    }
                                    true
                                }
                                Ok(st) if !st.is_symlink => {
                                    self.obs_cacheable = false;
                                    if snap_mode {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, true,
                                        );
                                    }
                                    true
                                }
                                Ok(_) => {
                                    // Symlink: fail closed to live `exists()` and never cache.
                                    self.obs_cacheable = false;
                                    abs.exists()
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    self.obs_cacheable = false;
                                    if snap_mode {
                                        dir_stat_cache::store_direct_exists_snapshot(
                                            std_path, false,
                                        );
                                    }
                                    false
                                }
                                Err(_) => {
                                    self.obs_cacheable = false;
                                    abs.exists()
                                }
                            }
                        }
                        #[cfg(not(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )))]
                        match std::fs::symlink_metadata(std_path) {
                            Ok(lmeta) if lmeta.file_type().is_file() => {
                                if snap_mode {
                                    dir_stat_cache::store_direct_exists_snapshot(std_path, true);
                                } else {
                                    let fp = dir_stat_cache::FileFingerprint::from_meta(&lmeta);
                                    if fp.is_racy(self.dir_cache.now_sec()) {
                                        self.obs_cacheable = false;
                                    } else {
                                        self.record_direct_file_dep(std_path.to_path_buf(), fp);
                                    }
                                }
                                true
                            }
                            Ok(lmeta) if !lmeta.file_type().is_symlink() => {
                                self.obs_cacheable = false;
                                if snap_mode {
                                    dir_stat_cache::store_direct_exists_snapshot(std_path, true);
                                }
                                true
                            }
                            Ok(_) => {
                                // Symlink: fail closed to live `exists()` and never cache.
                                self.obs_cacheable = false;
                                abs.exists()
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                self.obs_cacheable = false;
                                if snap_mode {
                                    dir_stat_cache::store_direct_exists_snapshot(std_path, false);
                                }
                                false
                            }
                            Err(_) => {
                                self.obs_cacheable = false;
                                abs.exists()
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    abs.exists()
                }
            }
        };
        let obs = if exists {
            Observation::Read
        } else {
            Observation::Probe
        };
        self.out.insert(rp, obs);
        Ok(exists)
    }

    /// Observe a fixed set of ancestor files (`RUBY_VERSION_FILES`,
    /// `GO_PROJECT_FILES`, `PYTHON_PROJECT_FILES`, `CARGO_PROJECT_FILES`,
    /// `PACKAGE_FILES`) inside `dir`, reusing a stat-validated shared cache
    /// across projects and ecosystems (e.g. `rails` + `rspec` on `demo/` and
    /// `repo_root/`) when every entry resolves purely from `dir`'s snapshot.
    fn observe_ancestor_set(
        &mut self,
        dir: &Utf8Path,
        set: AncestorProbeSet,
        names: &[&str],
        nested_filter: Option<fn(&str) -> bool>,
    ) -> Result<()> {
        #[cfg(unix)]
        {
            let snap_mode = self.dir_cache.snapshot_mode();
            if snap_mode
                && let Some(cached) =
                    dir_stat_cache::lookup_ancestor_set(self.repo_root, dir, set, None, true)
            {
                for (rp, obs) in cached.iter() {
                    self.out.insert(rp.clone(), *obs);
                }
                return Ok(());
            }
            if !snap_mode
                && let Some((fp, racy)) = self.dir_cache.dir_meta(dir.as_std_path())
                && !racy
                && let Some(cached) =
                    dir_stat_cache::lookup_ancestor_set(self.repo_root, dir, set, fp, false)
            {
                for (rp, obs) in cached.iter() {
                    self.out.insert(rp.clone(), *obs);
                }
                return Ok(());
            }
            let mut entries: Vec<(RepoPath, Observation)> = Vec::with_capacity(names.len());
            let mut all_pure = true;
            for n in names {
                let (known, pure) =
                    self.dir_cache
                        .exists_under_pure(dir.as_std_path(), n, nested_filter);
                if !pure {
                    all_pure = false;
                }
                let abs = dir.join(n);
                if all_pure && let Some(exists) = known {
                    let rp = RepoPath::from_abs(self.repo_root, &abs)
                        .with_context(|| format!("global input {abs} is outside the repository"))?;
                    let obs = if exists {
                        Observation::Read
                    } else {
                        Observation::Probe
                    };
                    entries.push((rp.clone(), obs));
                    self.out.insert(rp, obs);
                } else {
                    all_pure = false;
                    self.observe_with_exists(&abs, known)?;
                }
            }
            if all_pure
                && let Some((fp, racy)) = self.dir_cache.dir_meta(dir.as_std_path())
                && (!racy || snap_mode)
            {
                dir_stat_cache::store_ancestor_set(
                    self.repo_root,
                    dir,
                    set,
                    fp,
                    Arc::from(entries),
                );
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = set;
            for n in names {
                self.observe_in_dir(dir, n, nested_filter)?;
            }
            Ok(())
        }
    }

    fn observe_in_dir(
        &mut self,
        dir: &Utf8Path,
        rel: &str,
        nested_filter: Option<fn(&str) -> bool>,
    ) -> Result<bool> {
        #[cfg(unix)]
        let known = self
            .dir_cache
            .exists_under(dir.as_std_path(), rel, nested_filter);
        #[cfg(not(unix))]
        let known = {
            let _ = nested_filter;
            None
        };
        self.observe_with_exists(&dir.join(rel), known)
    }

    fn observe_under(
        &mut self,
        base: &Utf8Path,
        abs: &Utf8Path,
        nested_filter: Option<fn(&str) -> bool>,
    ) -> Result<bool> {
        #[cfg(unix)]
        let known = abs.strip_prefix(base).ok().and_then(|rel| {
            self.dir_cache
                .exists_under(base.as_std_path(), rel.as_str(), nested_filter)
        });
        #[cfg(not(unix))]
        let known = {
            let _ = (base, nested_filter);
            None
        };
        self.observe_with_exists(abs, known)
    }

    fn observe_under_or_if_parent_cached(
        &mut self,
        base: &Utf8Path,
        abs: &Utf8Path,
        nested_filter: Option<fn(&str) -> bool>,
    ) -> Result<bool> {
        #[cfg(unix)]
        {
            if let Ok(rel) = abs.strip_prefix(base) {
                let known =
                    self.dir_cache
                        .exists_under(base.as_std_path(), rel.as_str(), nested_filter);
                return self.observe_with_exists(abs, known);
            }
            self.observe_if_parent_cached(abs)
        }
        #[cfg(not(unix))]
        {
            let _ = (base, nested_filter);
            self.observe(abs)
        }
    }

    fn has_local_dir(&self, dir: &Utf8Path) -> bool {
        #[cfg(unix)]
        {
            self.dir_cache.has_dir(dir.as_std_path())
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            false
        }
    }

    fn observe_if_parent_cached(&mut self, abs: &Utf8Path) -> Result<bool> {
        self.observe_with_exists(abs, None)
    }

    fn path_exists_if_parent_cached(&mut self, abs: &Utf8Path) -> bool {
        #[cfg(unix)]
        if let Some(exists) = self
            .dir_cache
            .lookup_loaded_parent_exists_under(abs.as_std_path(), self.repo_root.as_std_path())
        {
            return exists;
        }
        #[cfg(unix)]
        {
            self.obs_cacheable = false;
        }
        abs.exists()
    }

    fn is_file_cached(&mut self, abs: &Utf8Path, load_parent: bool) -> bool {
        #[cfg(unix)]
        {
            let entry = if load_parent {
                if self
                    .dir_cache
                    .lookup_loaded_ancestor_absent(abs.as_std_path(), self.repo_root.as_std_path())
                {
                    Some(None)
                } else {
                    match (abs.parent(), abs.file_name()) {
                        (Some(parent), Some(name)) => {
                            self.dir_cache.entry_kind(parent.as_std_path(), name)
                        }
                        _ => None,
                    }
                }
            } else {
                self.dir_cache.lookup_loaded_parent_kind_or_ancestor_absent(
                    abs.as_std_path(),
                    self.repo_root.as_std_path(),
                )
            };
            if let Some(entry) = entry {
                match entry {
                    Some(dir_stat_cache::EntryKind::RegularFile) => return true,
                    Some(dir_stat_cache::EntryKind::Directory) | None => return false,
                    Some(dir_stat_cache::EntryKind::Other) => {}
                }
            }
            self.obs_cacheable = false;
        }
        #[cfg(not(unix))]
        let _ = load_parent;
        abs.is_file()
    }

    fn is_dir_cached(&mut self, abs: &Utf8Path) -> bool {
        #[cfg(unix)]
        if let Some(entry) = self.dir_cache.lookup_loaded_parent_kind_or_ancestor_absent(
            abs.as_std_path(),
            self.repo_root.as_std_path(),
        ) {
            match entry {
                Some(dir_stat_cache::EntryKind::Directory) => return true,
                Some(dir_stat_cache::EntryKind::RegularFile) | None => return false,
                Some(dir_stat_cache::EntryKind::Other) => {}
            }
        }
        #[cfg(unix)]
        {
            self.obs_cacheable = false;
        }
        abs.is_dir()
    }

    fn observe_tree_in_dir(&mut self, dir: &Utf8Path, name: &str) -> Result<()> {
        let abs = dir.join(name);
        #[cfg(unix)]
        if let Some(entry) = self.dir_cache.entry_kind(dir.as_std_path(), name) {
            match entry {
                None => {
                    self.observe_with_exists(&abs, Some(false))?;
                    return Ok(());
                }
                Some(dir_stat_cache::EntryKind::RegularFile) => {
                    self.observe_with_exists(&abs, Some(true))?;
                    return Ok(());
                }
                Some(dir_stat_cache::EntryKind::Directory | dir_stat_cache::EntryKind::Other) => {}
            }
        }
        self.observe_tree(&abs)
    }

    /// A whole directory tree: the directory listings and every file (a
    /// missing directory is a probe). Symlinks are recorded as reads.
    fn observe_tree(&mut self, dir: &Utf8Path) -> Result<()> {
        let mut stack = vec![dir.to_owned()];
        let mut n = 0usize;
        while let Some(d) = stack.pop() {
            n += 1;
            if n > 10_000 {
                bail!("{dir} has more than 10000 entries");
            }
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let is_dir = crate::externals::file_cache::lstat_nofollow_path(d.as_std_path())
                .is_ok_and(|st| st.is_dir);
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            let is_dir = std::fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir());
            if !is_dir {
                self.observe(&d)?;
                continue;
            }
            let rp = RepoPath::from_abs(self.repo_root, &d)
                .with_context(|| format!("global input {d} is outside the repository"))?;
            self.out.insert(rp, Observation::ReadDir);
            for e in std::fs::read_dir(&d).with_context(|| format!("listing {d}"))? {
                let e = e?;
                let p = Utf8PathBuf::from_path_buf(e.path())
                    .map_err(|p| anyhow::anyhow!("non-UTF-8 path {}", p.display()))?;
                stack.push(p);
            }
        }
        Ok(())
    }

    fn read_tsconfig_extends(&mut self, file: &Utf8Path) -> Result<Arc<[String]>> {
        #[cfg(unix)]
        {
            let (exts, dep) = dir_stat_cache::read_tsconfig_extends_with_dep_mode(
                file,
                self.dir_cache.now_sec(),
                self.dir_cache.snapshot_mode(),
            )?;
            if let Some(fp) = dep {
                self.record_direct_file_dep(file.as_std_path().to_path_buf(), fp);
            } else {
                self.obs_cacheable = false;
            }
            Ok(exts)
        }
        #[cfg(not(unix))]
        {
            let text = std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?;
            Ok(Arc::from(parse_tsconfig_extends(file, &text)?))
        }
    }

    fn read_config_relative_literals(&mut self, file: &Utf8Path) -> Option<Arc<[String]>> {
        #[cfg(unix)]
        {
            let (lits, dep) = dir_stat_cache::read_relative_literals_with_dep_mode(
                file.as_std_path(),
                self.dir_cache.now_sec(),
                self.dir_cache.snapshot_mode(),
            )?;
            if let Some(fp) = dep {
                self.record_direct_file_dep(file.as_std_path().to_path_buf(), fp);
            } else {
                self.obs_cacheable = false;
            }
            Some(lits)
        }
        #[cfg(not(unix))]
        {
            std::fs::read_to_string(file)
                .ok()
                .map(|t| Arc::from(relative_literals(&t)))
        }
    }

    fn tsconfig(&mut self, file: &Utf8Path, depth: usize) -> Result<()> {
        if depth > 16 || !self.visited.insert(file.to_owned()) {
            return Ok(());
        }
        let exts = self.read_tsconfig_extends(file)?;
        let dir = file.parent().context("tsconfig without parent")?;
        for e in exts.iter() {
            if !(e.starts_with("./") || e.starts_with("../") || e.starts_with('/')) {
                #[cfg(unix)]
                {
                    // Package `extends` probes `node_modules/` symlinks outside
                    // the cached dir set; fail closed for observation caching.
                    self.obs_cacheable = false;
                }
                // A package. Installed packages are covered by the lockfile, but
                // a workspace package (a node_modules symlink back into the
                // repository) is repository content: follow it.
                if let Some(p) = self.workspace_extends(dir, e)
                    && self.observe(&p)?
                {
                    self.tsconfig(&p, depth + 1)?;
                }
                continue;
            }
            // TypeScript resolves `extends` lexically (`../base.json`).
            let mut p = normalize(&dir.join(e));
            let known = if !e.ends_with(".json") {
                if self.path_exists_if_parent_cached(&p) {
                    Some(true)
                } else {
                    p = Utf8PathBuf::from(format!("{p}.json"));
                    None
                }
            } else {
                None
            };
            let exists = match known {
                Some(v) => self.observe_with_exists(&p, Some(v))?,
                None => self.observe_if_parent_cached(&p)?,
            };
            if exists {
                self.tsconfig(&p, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Resolve a package `extends` the way TypeScript does (node_modules lookup
    /// from `dir` upward; a file, the file plus `.json`, or the package's
    /// `tsconfig` field / `tsconfig.json`). Returns the canonical path only when
    /// it lies in the repository outside any node_modules directory.
    fn workspace_extends(&self, dir: &Utf8Path, spec: &str) -> Option<Utf8PathBuf> {
        let mut d = Some(dir);
        while let Some(cur) = d {
            let base = cur.join("node_modules").join(spec);
            let mut tries = vec![base.clone(), Utf8PathBuf::from(format!("{base}.json"))];
            if base.is_dir() {
                let pkg = base.join("package.json");
                let field = crate::externals::file_cache::read_utf8_if_file(pkg.as_std_path())
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .and_then(|v| v.get("tsconfig").and_then(Value::as_str).map(str::to_owned));
                if let Some(f) = field {
                    tries.push(base.join(f));
                }
                tries.push(base.join("tsconfig.json"));
            }
            if let Some(found) = tries.into_iter().find(|p| p.is_file()) {
                let real =
                    crate::ctx::canonicalize_under_known_root(self.repo_root, &found).ok()?;
                let inside = real.starts_with(self.repo_root)
                    && !real
                        .strip_prefix(self.repo_root)
                        .ok()?
                        .components()
                        .any(|c| c.as_str() == "node_modules");
                return inside.then_some(real);
            }
            d = cur.parent();
        }
        None
    }

    fn find_config_ref_target(
        &mut self,
        dir: &Utf8Path,
        spec: &str,
        base: &Utf8Path,
    ) -> ConfigRefTarget {
        if self.is_file_cached(base, true) {
            return ConfigRefTarget::File(base.to_owned());
        }
        for e in CODE_EXTS {
            let cand = Utf8PathBuf::from(format!("{base}{e}"));
            if self.is_file_cached(&cand, true) {
                return ConfigRefTarget::File(cand);
            }
        }
        if let Some(stem) = spec.strip_suffix(".js") {
            let cand = dir.join(format!("{stem}.ts"));
            if self.is_file_cached(&cand, false) {
                return ConfigRefTarget::File(cand);
            }
        }
        if self.is_dir_cached(base) {
            for e in CODE_EXTS {
                let cand = base.join(format!("index{e}"));
                if self.is_file_cached(&cand, true) {
                    return ConfigRefTarget::File(cand);
                }
            }
            return ConfigRefTarget::Directory;
        }
        ConfigRefTarget::Missing
    }

    /// Follow relative string literals in a config file (over-approximation of
    /// its imports, setup files and other referenced files).
    fn config_refs(&mut self, file: &Utf8Path, depth: usize) -> Result<()> {
        if depth > 8 || !self.visited.insert(file.to_owned()) {
            return Ok(());
        }
        let Some(specs) = self.read_config_relative_literals(file) else {
            return Ok(());
        };
        let dir = file.parent().context("config without parent")?;
        for spec in specs.iter() {
            let base = normalize(&dir.join(spec));
            match self.find_config_ref_target(dir, spec, &base) {
                ConfigRefTarget::File(found) => {
                    self.observe_with_exists(&found, Some(true))?;
                    if CODE_EXTS.iter().any(|e| found.as_str().ends_with(e)) {
                        self.config_refs(&found, depth + 1)?;
                    }
                }
                // A directory (an alias root such as `./src`) is not an input:
                // recording its listing would make every new file under it
                // invalidate every attestation. What the tests take from it is
                // recorded per file.
                ConfigRefTarget::Directory => {}
                ConfigRefTarget::Missing => {
                    self.observe_if_parent_cached(&base)?;
                }
            }
        }
        Ok(())
    }
}

fn parse_tsconfig_extends(file: &Utf8Path, text: &str) -> Result<Vec<String>> {
    let v: Value = serde_json::from_str(&strip_jsonc(text))
        .with_context(|| format!("parsing {file} (JSONC)"))?;
    match v.get("extends") {
        None => Ok(vec![]),
        Some(Value::String(s)) => Ok(vec![s.clone()]),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map(str::to_owned).context("non-string extends"))
            .collect(),
        Some(other) => bail!("{file}: unsupported extends {other}"),
    }
}

/// Lexical normalisation (`a/b/../c` -> `a/c`), as TypeScript and Node's
/// `path.resolve` do.
fn normalize(p: &Utf8Path) -> Utf8PathBuf {
    let mut out = Utf8PathBuf::new();
    for c in p.components() {
        match c {
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_str()),
        }
    }
    out
}

/// String literal contents starting with `./` or `../` (no globs or templates).
fn relative_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if q == b'"' || q == b'\'' || q == b'`' {
            let start = i + 1;
            let mut j = start;
            while j < b.len() && b[j] != q && b[j] != b'\n' {
                if b[j] == b'\\' {
                    j += 1;
                }
                j += 1;
            }
            if j < b.len() && b[j] == q {
                let s = &src[start..j];
                if (s.starts_with("./") || s.starts_with("../"))
                    && !s.contains('*')
                    && !s.contains("${")
                    && !s.contains('\\')
                {
                    out.push(s.to_owned());
                }
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// The nearest `package.json` and `tsconfig.json` (with its `extends` chain)
/// of every module under `repo_root` (outside node_modules). Missing files
/// between a module and the nearest one are probes, so adding one is noticed.
/// The tsconfig.json chains are recorded only when `tsconfig` (Vitest; node-test with a
/// TypeScript loader: Node's type stripping reads no tsconfig).
pub fn module_context_with<'a>(
    repo_root: &Utf8Path,
    modules: impl IntoIterator<Item = &'a Utf8Path>,
    tsconfig: bool,
) -> Result<Vec<(RepoPath, Observation)>> {
    #[cfg(unix)]
    {
        module_context_with_at_mode(
            repo_root,
            modules,
            tsconfig,
            dir_stat_cache::now_unix_secs(),
            dir_stat_cache::readonly_plan_snapshot_mode(),
        )
    }
    #[cfg(not(unix))]
    {
        let mut c = Collector::new(repo_root);
        module_context_with_collector(&mut c, repo_root, modules, tsconfig)?;
        Ok(c.out.into_iter().collect())
    }
}

#[cfg(unix)]
fn module_context_with_at_mode<'a>(
    repo_root: &Utf8Path,
    modules: impl IntoIterator<Item = &'a Utf8Path>,
    tsconfig: bool,
    now_sec: i64,
    snapshot_mode: bool,
) -> Result<Vec<(RepoPath, Observation)>> {
    let mut c = Collector::new_at_mode(repo_root, now_sec, false, snapshot_mode);
    module_context_with_collector(&mut c, repo_root, modules, tsconfig)?;
    Ok(c.out.into_iter().collect())
}

fn module_context_with_collector<'a>(
    c: &mut Collector<'_>,
    repo_root: &Utf8Path,
    modules: impl IntoIterator<Item = &'a Utf8Path>,
    tsconfig: bool,
) -> Result<()> {
    // A directory already searched from means the search continued from it
    // upward to the nearest file (or the repo root): nothing more to record.
    let mut pj_done: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut ts_done: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    #[cfg(unix)]
    let use_dir_cache = tsconfig || c.dir_cache.snapshot_mode();
    #[cfg(not(unix))]
    let use_dir_cache = tsconfig;
    for m in modules {
        let Ok(rel) = m.strip_prefix(repo_root) else {
            continue;
        };
        if rel.components().any(|x| x.as_str() == "node_modules") {
            continue;
        }
        for (name, done) in [
            ("package.json", &mut pj_done),
            ("tsconfig.json", &mut ts_done),
        ] {
            if name == "tsconfig.json" && !tsconfig {
                continue;
            }
            let mut dir = m.parent();
            while let Some(d) = dir {
                if !d.starts_with(repo_root) || !done.insert(d.to_owned()) {
                    break;
                }
                let f = d.join(name);
                let exists = if use_dir_cache {
                    c.observe_in_dir(d, name, None)?
                } else {
                    c.observe_if_parent_cached(&f)?
                };
                if exists {
                    if name == "tsconfig.json" {
                        c.tsconfig(&f, 0)?;
                    }
                    break;
                }
                if d == repo_root {
                    break;
                }
                dir = d.parent();
            }
        }
    }
    Ok(())
}

/// Python project files looked up from the project dir up to the repo root
/// (a uv workspace keeps `uv.lock` at its root).
const PYTHON_PROJECT_FILES: &[&str] = &["pyproject.toml", "uv.lock", ".python-version", "uv.toml"];

/// Global observations for a pytest test file: `pyproject.toml`,
/// `uv.lock`, `.python-version` and `uv.toml` from the project dir up to
/// the repo root; and, in every directory from the test file's directory up
/// to the project dir, every pytest config file name and `conftest.py`.
/// Present files are reads, missing ones probes (so creating a
/// `tests/pytest.ini` that would move pytest's rootdir, or a new
/// `conftest.py`, changes the global input root).
fn pytest_observations(
    c: &mut Collector,
    repo_root: &Utf8Path,
    project_dir: &Utf8Path,
    test_abs: &Utf8Path,
) -> Result<()> {
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        c.observe_ancestor_set(
            d,
            AncestorProbeSet::PythonProject,
            PYTHON_PROJECT_FILES,
            None,
        )?;
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }
    if !test_abs.starts_with(project_dir) {
        bail!("test file {test_abs} is outside the project dir {project_dir}");
    }
    let mut dir = test_abs.parent();
    while let Some(d) = dir {
        for n in vci_adapter::PYTEST_CONFIG_NAMES {
            c.observe_in_dir(d, n, None)?;
        }
        c.observe_in_dir(d, "conftest.py", None)?;
        if d == project_dir {
            break;
        }
        dir = d.parent();
    }
    Ok(())
}

/// Module and workspace files looked up from the project dir up to the repo
/// root: the module that is built, its checksums, and a workspace that would
/// change which modules are used.
const GO_PROJECT_FILES: &[&str] = &["go.mod", "go.sum", "go.work", "go.work.sum"];

/// Global observations for a Go package: `go.mod`, `go.sum`,
/// `go.work`, `go.work.sum` from the project dir up to the repo root; and
/// `vendor/modules.txt` in the project dir (its presence switches the build
/// to the vendor directory). Present files are reads, missing ones probes.
fn go_observations(c: &mut Collector, repo_root: &Utf8Path, project_dir: &Utf8Path) -> Result<()> {
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        c.observe_ancestor_set(d, AncestorProbeSet::GoProject, GO_PROJECT_FILES, None)?;
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }
    // Avoid `read_dir` on a potentially large `vendor/` tree when present;
    // when absent, `project_dir`'s snapshot proves `vendor/modules.txt` missing.
    c.observe_in_dir(project_dir, "vendor/modules.txt", Some(|_| false))?;
    Ok(())
}

/// Files looked up from a Cargo project dir up to the repo root: the lock
/// file (it must exist at the workspace root; a missing one elsewhere is
/// recorded as absent), the toolchain rustup picks, and cargo config.
const CARGO_PROJECT_FILES: &[&str] = &[
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    ".cargo/config",
];

/// Global observations for a Cargo unit (`<package dir>#<target>`):
/// `Cargo.toml` in every directory from the package dir up to
/// the repo root (cargo walks up to find the workspace); `Cargo.lock`,
/// `rust-toolchain(.toml)` and `.cargo/config(.toml)` from the project dir
/// up to the repo root. Present files are reads, missing ones probes.
fn cargo_observations(
    c: &mut Collector,
    repo_root: &Utf8Path,
    project_dir: &Utf8Path,
    unit_abs: &Utf8Path,
) -> Result<()> {
    let pkg = vci_adapter::unit_package_dir(unit_abs);
    if !pkg.starts_with(project_dir) {
        bail!("package dir {pkg} is outside the project dir {project_dir}");
    }
    let allow_cargo_subdir: fn(&str) -> bool = |seg| seg == ".cargo";
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        c.observe_ancestor_set(
            d,
            AncestorProbeSet::CargoProject,
            CARGO_PROJECT_FILES,
            Some(allow_cargo_subdir),
        )?;
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }
    let mut dir = Some(pkg.as_path());
    while let Some(d) = dir {
        if d == project_dir || !d.starts_with(project_dir) {
            c.observe_in_dir(d, "Cargo.toml", None)?;
        } else {
            c.observe(&d.join("Cargo.toml"))?;
        }
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }
    Ok(())
}

/// Files that pick the Ruby version (rbenv, chruby, asdf and mise search
/// from the working directory upward), recorded from the project dir up to
/// the repo root.
const RUBY_VERSION_FILES: &[&str] = &[
    ".ruby-version",
    ".tool-versions",
    "mise.toml",
    ".mise.toml",
    "mise.local.toml",
    ".mise.local.toml",
    ".mise/config.toml",
    ".config/mise.toml",
    ".config/mise/config.toml",
];

#[cfg(unix)]
pub(crate) use dir_stat_cache::{DirSnapshot, EntryKind};

/// True when running as the single-shot, read-only `vci plan` or `vci explain`
/// CLI command (and `VCI_PLAN_RECHECK` is not `"1"`). Always `false` in tests,
/// `vci run`, and `vci ci`.
#[cfg(unix)]
pub(crate) fn readonly_plan_snapshot_mode() -> bool {
    dir_stat_cache::readonly_plan_snapshot_mode()
}

/// True when running as the single-shot, read-only `vci plan` or `vci explain`
/// CLI command with `VCI_PLAN_RECHECK=1`. Always `false` in tests, `vci run`,
/// and `vci ci`.
#[cfg(unix)]
pub(crate) fn is_readonly_plan_recheck_cli() -> bool {
    dir_stat_cache::is_readonly_plan_recheck_cli()
}

#[cfg(not(unix))]
pub(crate) fn is_readonly_plan_recheck_cli() -> bool {
    false
}

/// Return a live stat-validated directory snapshot for `dir` when `dir` is a
/// non-symlink directory, sharing the `dir_stat_cache` and `VitestAdapter`
/// bridge across `global` and `early`.
#[cfg(unix)]
pub(crate) fn cached_dir_snapshot(dir: &std::path::Path) -> Option<dir_stat_cache::DirSnapshot> {
    dir_stat_cache::listing_meta_at_opts_mode(
        dir,
        dir_stat_cache::now_unix_secs(),
        false,
        false,
        dir_stat_cache::readonly_plan_snapshot_mode(),
    )
    .map(|(_, _, snap)| snap)
}

/// Look up `name` in `dir`'s already-loaded, stat-validated `dir_stat_cache`
/// snapshot without triggering a new `read_dir` on a cache miss. Returns
/// `None` if `dir` is not cached or cannot be validated; otherwise returns
/// `Some(Some(kind))` when present or `Some(None)` when absent.
#[cfg(unix)]
pub(crate) fn cached_dir_entry_if_loaded(
    dir: &std::path::Path,
    name: &str,
) -> Option<Option<EntryKind>> {
    dir_stat_cache::lookup_loaded_dir_entry_mode(
        dir,
        name,
        dir_stat_cache::now_unix_secs(),
        dir_stat_cache::readonly_plan_snapshot_mode(),
    )
}

#[cfg(unix)]
pub(crate) fn cached_dir_entry_if_loaded_mode(
    dir: &std::path::Path,
    name: &str,
    now_sec: i64,
    snapshot_mode: bool,
) -> Option<Option<EntryKind>> {
    dir_stat_cache::lookup_loaded_dir_entry_mode(dir, name, now_sec, snapshot_mode)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn lstat_under_cached_dir_fd(
    path: &std::path::Path,
) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
    dir_stat_cache::lstat_under_cached_dir_fd(path)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn lookup_lstat_snapshot(
    path: &std::path::Path,
) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
    dir_stat_cache::lookup_lstat_snapshot(path)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn store_lstat_snapshot(
    path: &std::path::Path,
    res: &std::io::Result<crate::externals::file_cache::LinuxLstat>,
) {
    dir_stat_cache::store_lstat_snapshot(path, res)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn open_file_nofollow_under_cached_dir_fd(
    path: &std::path::Path,
) -> Option<std::io::Result<std::fs::File>> {
    dir_stat_cache::open_file_nofollow_under_cached_dir_fd(path)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn open_dir_nofollow_under_cached_dir_fd(
    path: &std::path::Path,
) -> Option<std::io::Result<std::fs::File>> {
    dir_stat_cache::open_dir_under_cached_dir_fd(path)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) use dir_stat_cache::{
    ScopedDirFdGuard, ScopedSnapshotSingleShotGuard, cached_dir_snapshot_with_fp,
    is_verified_single_shot_snapshot_dir, register_scoped_dir_fd_with_preload_snap,
    verify_single_shot_snapshot_root,
};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[allow(unused_imports)]
pub(crate) use dir_stat_cache::{register_scoped_dir_fd, register_scoped_dir_fd_with_preload};

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[derive(Debug, Default)]
pub(crate) struct ScopedDirFdGuard;

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
impl ScopedDirFdGuard {
    pub(crate) fn empty() -> Self {
        Self
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[derive(Debug, Default)]
pub(crate) struct ScopedSnapshotSingleShotGuard;

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
impl ScopedSnapshotSingleShotGuard {
    pub(crate) fn empty() -> Self {
        Self
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[allow(dead_code)]
pub(crate) fn register_scoped_dir_fd(_dir: &std::path::Path) -> ScopedDirFdGuard {
    ScopedDirFdGuard
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[allow(dead_code)]
pub(crate) fn register_scoped_dir_fd_with_preload(
    _dir: &std::path::Path,
    _preload_listing: bool,
) -> ScopedDirFdGuard {
    ScopedDirFdGuard
}

#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
pub(crate) fn register_scoped_dir_fd_with_preload_snap(
    _dir: &std::path::Path,
    _preload_listing: bool,
) -> (
    ScopedDirFdGuard,
    Option<(
        crate::externals::file_cache::DirFingerprint,
        dir_stat_cache::DirSnapshot,
    )>,
) {
    (ScopedDirFdGuard, None)
}

#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
pub(crate) fn cached_dir_snapshot_with_fp(
    _dir: &std::path::Path,
) -> Option<(
    Option<crate::externals::file_cache::DirFingerprint>,
    dir_stat_cache::DirSnapshot,
)> {
    None
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub(crate) fn verify_single_shot_snapshot_root(
    _root: &std::path::Path,
) -> ScopedSnapshotSingleShotGuard {
    ScopedSnapshotSingleShotGuard
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[allow(dead_code)]
pub(crate) fn is_verified_single_shot_snapshot_dir(_dir: &std::path::Path) -> bool {
    false
}

#[cfg(unix)]
mod dir_stat_cache {
    use std::collections::BTreeMap;
    use std::ffi::{OsStr, OsString};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, Mutex, RwLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    use anyhow::{Context, Result};
    use camino::{Utf8Path, Utf8PathBuf};
    use vci_core::{Observation, RepoPath};

    use super::AncestorProbeSet;
    pub(super) use crate::externals::file_cache::{DirFingerprint, FileFingerprint};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum EntryKind {
        RegularFile,
        Directory,
        Other,
    }

    /// Compact, sorted directory listing backed by a single contiguous slice.
    ///
    /// Replaces `HashMap<OsString, EntryKind>` so per-thread `read_dir` calls
    /// never invoke `getrandom(2)` for `RandomState` seeding or pay SipHash /
    /// bucket-allocation overhead on small directories, while preserving
    /// `O(log n)` binary-search lookups.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct DirEntries(Box<[(OsString, EntryKind)]>);

    impl DirEntries {
        pub(super) fn from_vec(mut entries: Vec<(OsString, EntryKind)>) -> Self {
            if entries.len() > 1 {
                entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                entries.dedup_by(|a, b| a.0 == b.0);
            }
            Self(entries.into_boxed_slice())
        }

        pub(crate) fn get(&self, name: &OsStr) -> Option<&EntryKind> {
            self.0
                .binary_search_by(|(k, _)| k.as_os_str().cmp(name))
                .ok()
                .map(|idx| &self.0[idx].1)
        }

        pub(crate) fn keys(&self) -> impl Iterator<Item = &OsStr> {
            self.0.iter().map(|(k, _)| k.as_os_str())
        }

        pub(crate) fn iter(&self) -> impl Iterator<Item = (&OsStr, &EntryKind)> {
            self.0.iter().map(|(k, v)| (k.as_os_str(), v))
        }

        #[cfg(test)]
        pub(crate) fn len(&self) -> usize {
            self.0.len()
        }
    }

    struct SfState<V> {
        result: Option<Option<V>>,
        waiters: usize,
    }

    type SfSlot<V> = Arc<(Mutex<SfState<V>>, Condvar)>;

    /// Panic-safe singleflight backed by a tiny `Vec` so `dir_stat_cache`
    /// never initializes a `HashMap` (`getrandom` syscall) or requires `Ord`
    /// on fingerprint keys. Tracks active waiters so uncontended calls skip
    /// `Condvar::notify_all()` (`futex(FUTEX_WAKE_PRIVATE)`).
    pub(super) struct LocalSingleflight<K, V> {
        inflight: Mutex<Vec<(K, SfSlot<V>)>>,
    }

    impl<K: Eq + Clone, V: Clone> LocalSingleflight<K, V> {
        pub(super) const fn new() -> Self {
            Self {
                inflight: Mutex::new(Vec::new()),
            }
        }

        pub(super) fn run_or_wait<F, L>(&self, key: K, lookup_cache: L, compute: F) -> Option<V>
        where
            L: Fn() -> Option<V>,
            F: FnOnce() -> Option<V>,
        {
            let slot = {
                let mut g = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(hit) = lookup_cache() {
                    return Some(hit);
                }
                if let Some((_, existing)) = g.iter().find(|(k, _)| *k == key) {
                    let wait_slot = Arc::clone(existing);
                    drop(g);
                    let mut st = wait_slot.0.lock().unwrap_or_else(|p| p.into_inner());
                    if st.result.is_none() {
                        st.waiters += 1;
                        while st.result.is_none() {
                            st = wait_slot.1.wait(st).unwrap_or_else(|p| p.into_inner());
                        }
                        st.waiters -= 1;
                    }
                    return st.result.clone().flatten();
                }
                let s: SfSlot<V> = Arc::new((
                    Mutex::new(SfState {
                        result: None,
                        waiters: 0,
                    }),
                    Condvar::new(),
                ));
                g.push((key.clone(), Arc::clone(&s)));
                s
            };

            struct Guard<'a, K: Eq, V> {
                sf: &'a LocalSingleflight<K, V>,
                key: Option<K>,
                slot: SfSlot<V>,
                done: bool,
            }

            impl<K: Eq, V> Drop for Guard<'_, K, V> {
                fn drop(&mut self) {
                    if !self.done {
                        if let Some(k) = self.key.take() {
                            let mut g = self.sf.inflight.lock().unwrap_or_else(|p| p.into_inner());
                            if let Some(pos) = g.iter().position(|(existing, _)| *existing == k) {
                                g.swap_remove(pos);
                            }
                        }
                        if Arc::strong_count(&self.slot) > 1 {
                            let had_waiters = {
                                let mut st = self.slot.0.lock().unwrap_or_else(|p| p.into_inner());
                                st.result = Some(None);
                                st.waiters > 0
                            };
                            if had_waiters {
                                self.slot.1.notify_all();
                            }
                        }
                    }
                }
            }

            let mut guard = Guard {
                sf: self,
                key: Some(key),
                slot,
                done: false,
            };
            let result = compute();
            if let Some(k) = guard.key.take() {
                let mut g = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(pos) = g.iter().position(|(existing, _)| *existing == k) {
                    g.swap_remove(pos);
                }
            }
            // Once removed from `inflight`, no new waiter can clone `guard.slot`.
            // When `Arc::get_mut` succeeds (refcount == 1 with Acquire sync),
            // zero waiters exist so we skip locking, cloning, and `futex(WAKE)`.
            if Arc::get_mut(&mut guard.slot).is_none() {
                let had_waiters = {
                    let mut st = guard.slot.0.lock().unwrap_or_else(|p| p.into_inner());
                    st.result = Some(result.clone());
                    st.waiters > 0
                };
                if had_waiters {
                    guard.slot.1.notify_all();
                }
            }
            guard.done = true;
            result
        }
    }

    pub(crate) type DirSnapshot = Arc<DirEntries>;
    type CacheMap = BTreeMap<PathBuf, (Option<DirFingerprint>, DirSnapshot)>;
    type FileListCacheMap = BTreeMap<PathBuf, (Option<FileFingerprint>, Arc<[String]>)>;
    type DirSingleflight = LocalSingleflight<(PathBuf, DirFingerprint), DirSnapshot>;
    type PlanDirSingleflight = LocalSingleflight<PathBuf, (Option<DirFingerprint>, DirSnapshot)>;
    type ColdLiveDirSingleflight = LocalSingleflight<PathBuf, (DirFingerprint, DirSnapshot)>;
    type FileListSingleflight = LocalSingleflight<(PathBuf, FileFingerprint), Arc<[String]>>;

    const MAX_CACHE_ENTRIES: usize = 256;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const MAX_CACHED_DIR_FDS: usize = 24;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    const MAX_LSTAT_SNAPSHOT_ENTRIES: usize = 512;

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Clone, Copy)]
    enum SnapshotLstatEntry {
        Found(crate::externals::file_cache::LinuxLstat),
        NotFound,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn lstat_snapshot_cache() -> &'static RwLock<BTreeMap<PathBuf, SnapshotLstatEntry>> {
        static CACHE: RwLock<BTreeMap<PathBuf, SnapshotLstatEntry>> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn lookup_lstat_snapshot(
        path: &Path,
    ) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
        let norm = crate::externals::file_cache::normalized_path_cow(path);
        let entry = lstat_snapshot_cache()
            .read()
            .ok()
            .and_then(|g| g.get(norm.as_ref()).copied())?;
        Some(match entry {
            SnapshotLstatEntry::Found(st) => Ok(st),
            SnapshotLstatEntry::NotFound => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        })
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn store_lstat_snapshot(
        path: &Path,
        res: &std::io::Result<crate::externals::file_cache::LinuxLstat>,
    ) {
        let entry = match res {
            Ok(st) => SnapshotLstatEntry::Found(*st),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SnapshotLstatEntry::NotFound,
            Err(_) => return,
        };
        let norm = crate::externals::file_cache::normalized_path_cow(path);
        if let Ok(mut g) = lstat_snapshot_cache().write() {
            if g.len() >= MAX_LSTAT_SNAPSHOT_ENTRIES && !g.contains_key(norm.as_ref()) {
                g.clear();
            }
            g.insert(norm.into_owned(), entry);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn snapshot_dir_fds() -> &'static RwLock<Vec<(PathBuf, Arc<std::fs::File>)>> {
        static FDS: RwLock<Vec<(PathBuf, Arc<std::fs::File>)>> = RwLock::new(Vec::new());
        &FDS
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn record_snapshot_dir_fd(dir: &Path, fd: &Arc<std::fs::File>) {
        if let Ok(g) = snapshot_dir_fds().read()
            && (g.len() >= MAX_CACHED_DIR_FDS || g.iter().any(|(p, _)| p.as_path() == dir))
        {
            return;
        }
        if let Ok(mut g) = snapshot_dir_fds().write()
            && g.len() < MAX_CACHED_DIR_FDS
            && !g.iter().any(|(p, _)| p.as_path() == dir)
        {
            g.push((dir.to_path_buf(), Arc::clone(fd)));
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SnapshotRootVerifyState {
        Pending,
        Verified,
        Rejected,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn verified_snapshot_roots() -> &'static RwLock<Vec<(u64, PathBuf, SnapshotRootVerifyState)>> {
        static ROOTS: RwLock<Vec<(u64, PathBuf, SnapshotRootVerifyState)>> =
            RwLock::new(Vec::new());
        &ROOTS
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Debug, Default)]
    pub(crate) struct ScopedSnapshotSingleShotGuard {
        token: Option<u64>,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl ScopedSnapshotSingleShotGuard {
        pub(crate) fn empty() -> Self {
            Self { token: None }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl Drop for ScopedSnapshotSingleShotGuard {
        fn drop(&mut self) {
            if let Some(tok) = self.token.take()
                && let Ok(mut g) = verified_snapshot_roots().write()
            {
                g.retain(|(t, _, _)| *t != tok);
            }
        }
    }

    /// Register canonical `root` for lazy single-shot `getdents64` verification
    /// in read-only snapshot mode (0 syscalls up front). On the first
    /// `read_dir_snapshot_direct(root)` (reusing its already-open dir-fd with
    /// zero extra `openat`), verifies `fstatfs` (`EXT4 | TMPFS | XFS`) and
    /// `/proc/self/mountinfo` (no strict descendant mounts).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn verify_single_shot_snapshot_root(root: &Path) -> ScopedSnapshotSingleShotGuard {
        verify_single_shot_snapshot_root_mode(root, readonly_plan_snapshot_mode())
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn verify_single_shot_snapshot_root_mode(
        root: &Path,
        snapshot_mode: bool,
    ) -> ScopedSnapshotSingleShotGuard {
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

        if !snapshot_mode || !root.is_absolute() {
            return ScopedSnapshotSingleShotGuard::empty();
        }
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = verified_snapshot_roots().write()
            && g.len() < MAX_CACHED_DIR_FDS
        {
            g.push((token, root.to_path_buf(), SnapshotRootVerifyState::Pending));
            return ScopedSnapshotSingleShotGuard { token: Some(token) };
        }
        ScopedSnapshotSingleShotGuard::empty()
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn resolve_pending_snapshot_root_with_fd(dir: &Path, fd: std::os::fd::RawFd) {
        let is_pending = verified_snapshot_roots().read().ok().is_some_and(|g| {
            g.iter()
                .any(|(_, r, st)| r.as_path() == dir && *st == SnapshotRootVerifyState::Pending)
        });
        if !is_pending {
            return;
        }
        let ok = crate::externals::file_cache::verify_single_shot_local_root(fd, dir);
        let next = if ok {
            SnapshotRootVerifyState::Verified
        } else {
            SnapshotRootVerifyState::Rejected
        };
        if let Ok(mut g) = verified_snapshot_roots().write() {
            for (_, r, st) in g.iter_mut() {
                if r.as_path() == dir && *st == SnapshotRootVerifyState::Pending {
                    *st = next;
                }
            }
        }
    }

    /// Return `true` iff read-only snapshot mode is active and `dir` is proved
    /// to reside on a verified local root (`EXT4 | TMPFS | XFS`, no strict
    /// descendant mount) with every strict intermediate ancestor between the
    /// verified root and `dir` already proven `EntryKind::Directory` in
    /// `dir_stat_cache` (and `dir` itself is opened with `O_NOFOLLOW`).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn is_verified_single_shot_snapshot_dir(dir: &Path) -> bool {
        is_verified_single_shot_snapshot_dir_mode(dir, readonly_plan_snapshot_mode())
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn is_verified_single_shot_snapshot_dir_mode(
        dir: &Path,
        snapshot_mode: bool,
    ) -> bool {
        if !snapshot_mode || !dir.is_absolute() {
            return false;
        }
        let matched_root: Option<PathBuf> = verified_snapshot_roots().read().ok().and_then(|g| {
            g.iter()
                .filter(|(_, root, st)| {
                    *st == SnapshotRootVerifyState::Verified
                        && (dir == root.as_path() || clean_rel_under(root, dir).is_some())
                })
                .max_by_key(|(_, root, _)| root.as_os_str().len())
                .map(|(_, root, _)| root.clone())
        });
        let Some(root) = matched_root else {
            return false;
        };
        if dir == root.as_path() {
            return true;
        }
        let Some(rel) = clean_rel_under(&root, dir) else {
            return false;
        };
        let mut comps = rel.components().peekable();
        let mut cur = root;
        let Ok(guard) = cache().read() else {
            return false;
        };
        while let Some(comp) = comps.next() {
            if comps.peek().is_none() {
                // Final component `dir` itself is opened with `O_DIRECTORY | O_NOFOLLOW`.
                return true;
            }
            let std::path::Component::Normal(seg) = comp else {
                return false;
            };
            let Some((_, snap)) = guard.get(&cur) else {
                return false;
            };
            if snap.get(seg) != Some(&EntryKind::Directory) {
                return false;
            }
            cur.push(seg);
        }
        true
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn cached_dir_snapshot_with_fp(
        dir: &Path,
    ) -> Option<(Option<DirFingerprint>, DirSnapshot)> {
        cache()
            .read()
            .ok()?
            .get(dir)
            .map(|(fp, snap)| (*fp, Arc::clone(snap)))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn lookup_snapshot_dir_fd(dir: &Path) -> Option<Arc<std::fs::File>> {
        snapshot_dir_fds()
            .read()
            .ok()?
            .iter()
            .find(|(p, _)| p.as_path() == dir)
            .map(|(_, f)| Arc::clone(f))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn evict_snapshot_dir_fd(dir: &Path) {
        if snapshot_dir_fds()
            .read()
            .ok()
            .is_none_or(|g| !g.iter().any(|(p, _)| p.as_path() == dir))
        {
            return;
        }
        if let Ok(mut g) = snapshot_dir_fds().write()
            && let Some(pos) = g.iter().position(|(p, _)| p.as_path() == dir)
        {
            g.swap_remove(pos);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn clean_rel_under<'a>(base: &Path, abs: &'a Path) -> Option<&'a Path> {
        use std::os::unix::ffi::OsStrExt as _;
        let rel = abs.strip_prefix(base).ok()?;
        let bytes = rel.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.contains(&0) {
            return None;
        }
        if bytes
            .split(|&b| b == b'/')
            .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
        {
            return None;
        }
        Some(rel)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn scoped_root_dir_fds() -> &'static RwLock<Vec<(u64, PathBuf, Arc<std::fs::File>)>> {
        static FDS: RwLock<Vec<(u64, PathBuf, Arc<std::fs::File>)>> = RwLock::new(Vec::new());
        &FDS
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[derive(Debug)]
    pub(crate) struct ScopedDirFdGuard {
        token: Option<u64>,
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl ScopedDirFdGuard {
        pub(crate) fn empty() -> Self {
            Self { token: None }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    impl Drop for ScopedDirFdGuard {
        fn drop(&mut self) {
            if let Some(tok) = self.token.take()
                && let Ok(mut g) = scoped_root_dir_fds().write()
                && let Some(pos) = g.iter().position(|(t, _, _)| *t == tok)
            {
                g.swap_remove(pos);
            }
        }
    }

    /// Open (or reuse an already-open) non-blocking, no-follow directory
    /// descriptor for `dir` and keep it registered for `newfstatat`/`openat`
    /// probes until the returned guard is dropped.
    ///
    /// Safe in live/`run` mode: the descriptor anchors path lookup at `dir`
    /// without caching any child metadata or fingerprints, so every probe
    /// queries the kernel live via `fstat`/`newfstatat`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[allow(dead_code)]
    pub(crate) fn register_scoped_dir_fd(dir: &Path) -> ScopedDirFdGuard {
        register_scoped_dir_fd_with_preload(dir, false)
    }

    /// Open `dir` once (`O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`),
    /// optionally preloading its non-racy `DirSnapshot` and `DirFingerprint`
    /// from the same fresh descriptor before sharing it (eliminating a second
    /// `openat(dir)` + `fstat(fd)` + `close(fd)` in `vci plan` recheck and
    /// `vci run`), and register it in `scoped_root_dir_fds` for the lifetime of
    /// the returned guard.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn register_scoped_dir_fd_with_preload(
        dir: &Path,
        preload_listing: bool,
    ) -> ScopedDirFdGuard {
        register_scoped_dir_fd_with_preload_snap(dir, preload_listing).0
    }

    /// Same as [`register_scoped_dir_fd_with_preload`], also returning any
    /// freshly preloaded (or already cached) non-racy `(DirFingerprint, DirSnapshot)`
    /// so callers can seed local snapshot maps without an extra `fstat(fd)`.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn register_scoped_dir_fd_with_preload_snap(
        dir: &Path,
        preload_listing: bool,
    ) -> (ScopedDirFdGuard, Option<(DirFingerprint, DirSnapshot)>) {
        use std::os::fd::AsRawFd as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

        let mut preloaded: Option<(DirFingerprint, DirSnapshot)> = None;
        let existing = scoped_root_dir_fds()
            .read()
            .ok()
            .and_then(|g| {
                g.iter()
                    .find(|(_, p, _)| p.as_path() == dir)
                    .map(|(_, _, f)| Arc::clone(f))
            })
            .or_else(|| {
                readonly_plan_snapshot_mode()
                    .then(|| lookup_snapshot_dir_fd(dir))
                    .flatten()
            });
        let fd = match existing {
            Some(f) => {
                if preload_listing {
                    preloaded = cache().read().ok().and_then(|g| {
                        g.get(dir)
                            .and_then(|(fp, snap)| Some(((*fp)?, Arc::clone(snap))))
                    });
                }
                f
            }
            None => match open_dir_nofollow(dir) {
                Some(f) => {
                    if preload_listing {
                        let cached_entry = cache().read().ok().and_then(|g| {
                            g.get(dir)
                                .and_then(|(fp, snap)| Some(((*fp)?, Arc::clone(snap))))
                        });
                        if let Some(hit) = cached_entry {
                            preloaded = Some(hit);
                        } else if let Some(fp) =
                            crate::externals::file_cache::fstat_dir_fp(f.as_raw_fd())
                        {
                            let now_sec = now_unix_secs();
                            if !fp.is_racy(now_sec)
                                && let Some(snap) = read_dir_entries_from_fd_opts(
                                    dir,
                                    f.as_raw_fd(),
                                    Some(fp.dev),
                                    false,
                                )
                            {
                                store_dir_cache(dir, Some(fp), &snap);
                                if crate::externals::file_cache::stamp_wave_active() {
                                    crate::externals::file_cache::store_stamp_wave_dir_fp(
                                        dir, fp, now_sec,
                                    );
                                }
                                preloaded = Some((fp, snap));
                            }
                        }
                    }
                    Arc::new(f)
                }
                None => return (ScopedDirFdGuard::empty(), None),
            },
        };
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = scoped_root_dir_fds().write()
            && g.len() < MAX_CACHED_DIR_FDS
        {
            g.push((token, dir.to_path_buf(), fd));
            return (ScopedDirFdGuard { token: Some(token) }, preloaded);
        }
        (ScopedDirFdGuard::empty(), preloaded)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn lookup_best_cached_dir_fd<'a>(
        abs: &'a Path,
        stop_at: Option<&Path>,
    ) -> Option<(Arc<std::fs::File>, &'a Path)> {
        let mut best: Option<(usize, Arc<std::fs::File>, &'a Path)> = None;
        if let Ok(g) = scoped_root_dir_fds().read() {
            for (_, dir, fd) in g.iter() {
                if let Some(stop) = stop_at
                    && !dir.starts_with(stop)
                {
                    continue;
                }
                let Some(rel) = clean_rel_under(dir, abs) else {
                    continue;
                };
                let dlen = dir.as_os_str().len();
                if best.as_ref().is_none_or(|(blen, _, _)| dlen > *blen) {
                    best = Some((dlen, Arc::clone(fd), rel));
                }
            }
        }
        if readonly_plan_snapshot_mode()
            && let Ok(g) = snapshot_dir_fds().read()
        {
            for (dir, fd) in g.iter() {
                if let Some(stop) = stop_at
                    && !dir.starts_with(stop)
                {
                    continue;
                }
                let Some(rel) = clean_rel_under(dir, abs) else {
                    continue;
                };
                let dlen = dir.as_os_str().len();
                if best.as_ref().is_none_or(|(blen, _, _)| dlen > *blen) {
                    best = Some((dlen, Arc::clone(fd), rel));
                }
            }
        } else if crate::externals::file_cache::stamp_wave_active()
            && let Some((dlen, fd, rel)) =
                crate::externals::file_cache::lookup_best_stamp_wave_dir_fd(abs, stop_at)
            && best.as_ref().is_none_or(|(blen, _, _)| dlen > *blen)
        {
            best = Some((dlen, fd, rel));
        }
        best.map(|(_, fd, rel)| (fd, rel))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn lstat_under_cached_dir_fd_under_mode(
        abs: &Path,
        stop_at: Option<&Path>,
        snapshot_mode: bool,
    ) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
        use std::os::fd::AsRawFd as _;

        if !snapshot_mode
            && crate::externals::file_cache::stamp_wave_active()
            && let Some(hit) =
                crate::externals::file_cache::lookup_stamp_wave_result(abs, now_unix_secs())
        {
            return Some(hit);
        }
        let (fd, rel) = lookup_best_cached_dir_fd(abs, stop_at)?;
        if snapshot_mode && let Some(hit) = lookup_lstat_snapshot(abs) {
            return Some(hit);
        }
        let res = crate::externals::file_cache::fstatat_nofollow_rel(fd.as_raw_fd(), rel);
        if snapshot_mode {
            store_lstat_snapshot(abs, &res);
        } else if crate::externals::file_cache::stamp_wave_active() {
            crate::externals::file_cache::store_stamp_wave_result(abs, &res, now_unix_secs());
        }
        Some(res)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn lstat_under_cached_dir_fd_under(
        abs: &Path,
        stop_at: Option<&Path>,
    ) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
        lstat_under_cached_dir_fd_under_mode(abs, stop_at, readonly_plan_snapshot_mode())
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn lstat_under_cached_dir_fd(
        abs: &Path,
    ) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
        lstat_under_cached_dir_fd_under(abs, None)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn open_file_nofollow_under_cached_dir_fd(
        abs: &Path,
    ) -> Option<std::io::Result<std::fs::File>> {
        use std::os::fd::AsRawFd as _;

        let (fd, rel) = lookup_best_cached_dir_fd(abs, None)?;
        Some(crate::externals::file_cache::openat_file_nofollow_rel(
            fd.as_raw_fd(),
            rel,
        ))
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(super) fn open_dir_under_cached_dir_fd(
        abs: &Path,
    ) -> Option<std::io::Result<std::fs::File>> {
        use std::os::fd::AsRawFd as _;

        let (fd, rel) = lookup_best_cached_dir_fd(abs, None)?;
        Some(crate::externals::file_cache::openat_dir_nofollow_rel(
            fd.as_raw_fd(),
            rel,
        ))
    }

    fn lstat_dir_fp_live(dir: &Path) -> Option<DirFingerprint> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            use std::os::fd::AsRawFd as _;

            if crate::externals::file_cache::stamp_wave_active()
                && let Some(st) =
                    crate::externals::file_cache::lookup_stamp_wave(dir, now_unix_secs())
            {
                return st.dir_fp;
            }
            let exact_fd = scoped_root_dir_fds().read().ok().and_then(|g| {
                g.iter()
                    .find(|(_, p, _)| p.as_path() == dir)
                    .map(|(_, _, f)| Arc::clone(f))
            });
            if let Some(fd) = exact_fd {
                let fp = crate::externals::file_cache::fstat_dir_fp(fd.as_raw_fd())?;
                if crate::externals::file_cache::stamp_wave_active() {
                    crate::externals::file_cache::store_stamp_wave_dir_fp(dir, fp, now_unix_secs());
                }
                return Some(fp);
            }
            crate::externals::file_cache::lstat_nofollow_path(dir)
                .ok()
                .and_then(|st| st.dir_fp)
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let lmeta = std::fs::symlink_metadata(dir).ok()?;
            lmeta
                .file_type()
                .is_dir()
                .then(|| DirFingerprint::from_meta(&lmeta))
        }
    }

    fn lstat_file_fp_live(file: &Path) -> Option<FileFingerprint> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            crate::externals::file_cache::lstat_nofollow_path(file)
                .ok()
                .and_then(|st| st.file_fp)
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let lmeta = std::fs::symlink_metadata(file).ok()?;
            lmeta
                .file_type()
                .is_file()
                .then(|| FileFingerprint::from_meta(&lmeta))
        }
    }

    /// True when running as the single-shot, read-only `vci plan` or `vci explain`
    /// CLI command (and `VCI_PLAN_RECHECK` is not `"1"`). Those commands inspect
    /// the checkout once without executing tests or mutating working-tree files,
    /// matching `plan.rs`'s `CheckoutCache` / `Verifier::globals` snapshot
    /// semantics. Always `false` in `#[cfg(test)]`, `vci run`, and `vci ci` so
    /// every test and mutating command keeps live stat re-validation.
    pub(super) fn readonly_plan_snapshot_mode() -> bool {
        #[cfg(test)]
        {
            false
        }
        #[cfg(not(test))]
        {
            static MODE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            *MODE.get_or_init(|| {
                if std::env::var_os("VCI_PLAN_RECHECK").as_deref() == Some(OsStr::new("1")) {
                    return false;
                }
                matches!(
                    std::env::args_os().nth(1).as_deref(),
                    Some(cmd) if cmd == OsStr::new("plan") || cmd == OsStr::new("explain")
                )
            })
        }
    }

    /// True when running as the single-shot, read-only `vci plan` or `vci explain`
    /// CLI command with `VCI_PLAN_RECHECK=1`. Always `false` in `#[cfg(test)]`,
    /// `vci run`, and `vci ci`.
    pub(super) fn is_readonly_plan_recheck_cli() -> bool {
        #[cfg(test)]
        {
            false
        }
        #[cfg(not(test))]
        {
            static MODE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            *MODE.get_or_init(|| {
                std::env::var_os("VCI_PLAN_RECHECK").as_deref() == Some(OsStr::new("1"))
                    && matches!(
                        std::env::args_os().nth(1).as_deref(),
                        Some(cmd) if cmd == OsStr::new("plan") || cmd == OsStr::new("explain")
                    )
            })
        }
    }

    pub(super) fn now_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| {
                // Guard against Linux coarse filesystem timestamps (`CLOCK_REALTIME_COARSE`,
                // ~4 ms jiffy granularity) lagging behind `CLOCK_REALTIME` right after a
                // second boundary, which would otherwise make a same-jiffy write look non-racy.
                let secs = if d.subsec_nanos() < 50_000_000 {
                    d.as_secs().saturating_sub(1)
                } else {
                    d.as_secs()
                };
                i64::try_from(secs).ok()
            })
            .unwrap_or(0)
    }

    fn cache() -> &'static RwLock<CacheMap> {
        static CACHE: RwLock<CacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn snapshot_missing_dirs() -> &'static RwLock<std::collections::BTreeSet<PathBuf>> {
        static CACHE: RwLock<std::collections::BTreeSet<PathBuf>> =
            RwLock::new(std::collections::BTreeSet::new());
        &CACHE
    }

    fn is_snapshot_missing_dir(dir: &Path) -> bool {
        snapshot_missing_dirs()
            .read()
            .is_ok_and(|g| g.contains(dir))
    }

    fn record_snapshot_missing_dir(dir: &Path) {
        if let Ok(mut g) = snapshot_missing_dirs().write() {
            if g.len() >= MAX_CACHE_ENTRIES && !g.contains(dir) {
                g.clear();
            }
            g.insert(dir.to_path_buf());
        }
    }

    fn ancestor_absent_in_cache(guard: &CacheMap, dir: &Path) -> bool {
        let mut cur = dir;
        while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
            if name.is_empty() || name == OsStr::new(".") || name == OsStr::new("..") {
                return false;
            }
            if let Some((_, parent_snap)) = guard.get(parent) {
                return matches!(parent_snap.get(name), None | Some(EntryKind::RegularFile));
            }
            cur = parent;
        }
        false
    }

    fn direct_exists_cache() -> &'static RwLock<BTreeMap<PathBuf, bool>> {
        static CACHE: RwLock<BTreeMap<PathBuf, bool>> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    pub(super) fn lookup_direct_exists_snapshot(path: &Path) -> Option<bool> {
        direct_exists_cache()
            .read()
            .ok()
            .and_then(|g| g.get(path).copied())
    }

    pub(super) fn store_direct_exists_snapshot(path: &Path, exists: bool) {
        if let Ok(mut g) = direct_exists_cache().write() {
            if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(path) {
                g.clear();
            }
            g.insert(path.to_path_buf(), exists);
        }
    }

    type DirectExistsSingleflight = LocalSingleflight<PathBuf, bool>;

    pub(super) fn direct_exists_sf() -> &'static DirectExistsSingleflight {
        static SF: DirectExistsSingleflight = LocalSingleflight::new();
        &SF
    }

    fn dir_sf() -> &'static DirSingleflight {
        static SF: DirSingleflight = LocalSingleflight::new();
        &SF
    }

    fn plan_dir_sf() -> &'static PlanDirSingleflight {
        static SF: PlanDirSingleflight = LocalSingleflight::new();
        &SF
    }

    fn cold_live_dir_sf() -> &'static ColdLiveDirSingleflight {
        static SF: ColdLiveDirSingleflight = LocalSingleflight::new();
        &SF
    }

    fn config_refs_cache() -> &'static RwLock<FileListCacheMap> {
        static CACHE: RwLock<FileListCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn config_refs_sf() -> &'static FileListSingleflight {
        static SF: FileListSingleflight = LocalSingleflight::new();
        &SF
    }

    fn cold_config_refs_sf()
    -> &'static LocalSingleflight<PathBuf, (Arc<[String]>, Option<FileFingerprint>)> {
        static SF: LocalSingleflight<PathBuf, (Arc<[String]>, Option<FileFingerprint>)> =
            LocalSingleflight::new();
        &SF
    }

    fn tsconfig_cache() -> &'static RwLock<FileListCacheMap> {
        static CACHE: RwLock<FileListCacheMap> = RwLock::new(BTreeMap::new());
        &CACHE
    }

    fn tsconfig_sf() -> &'static FileListSingleflight {
        static SF: FileListSingleflight = LocalSingleflight::new();
        &SF
    }

    fn cold_tsconfig_sf()
    -> &'static LocalSingleflight<PathBuf, (Arc<[String]>, Option<FileFingerprint>)> {
        static SF: LocalSingleflight<PathBuf, (Arc<[String]>, Option<FileFingerprint>)> =
            LocalSingleflight::new();
        &SF
    }

    #[cfg(test)]
    pub(super) fn read_file_to_string_with_meta(
        file: &Path,
    ) -> std::io::Result<(std::fs::Metadata, String)> {
        crate::externals::file_cache::read_file_to_string_sized(file)
    }

    #[cfg(test)]
    pub(super) fn read_relative_literals(file: &Path, now_sec: i64) -> Option<Arc<[String]>> {
        read_relative_literals_with_dep(file, now_sec).map(|(lits, _)| lits)
    }

    #[cfg(test)]
    pub(super) fn read_relative_literals_with_dep(
        file: &Path,
        now_sec: i64,
    ) -> Option<(Arc<[String]>, Option<FileFingerprint>)> {
        read_relative_literals_with_dep_mode(file, now_sec, false)
    }

    /// Return the parsed `relative_literals` of `file` and (when `file` is a
    /// non-symlink, non-racy regular file) its `FileFingerprint` for
    /// observation-cache dependency tracking. Checks the shared `vci-cli`
    /// stat-validated UTF-8 cache and `VitestAdapter` bridge before opening
    /// `file` so shared configs (e.g. `vitest.config.ts`) are never re-opened
    /// within a run.
    pub(super) fn read_relative_literals_with_dep_mode(
        file: &Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<(Arc<[String]>, Option<FileFingerprint>)> {
        if snapshot_mode {
            if let Some((fp, hit)) = config_refs_cache()
                .read()
                .ok()
                .and_then(|g| g.get(file).map(|(fp, v)| (*fp, Arc::clone(v))))
            {
                return Some((hit, fp));
            }
            if let Some((live_fp, text)) =
                crate::externals::file_cache::lookup_shared_utf8_snapshot(file)
            {
                let lits: Arc<[String]> = Arc::from(super::relative_literals(&text));
                if let Ok(mut g) = config_refs_cache().write() {
                    if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(file) {
                        g.clear();
                    }
                    g.insert(file.to_path_buf(), (live_fp, Arc::clone(&lits)));
                }
                return Some((lits, live_fp));
            }
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let pre_fp = lookup_lstat_snapshot(file).and_then(|res| {
                res.ok()
                    .filter(|st| st.is_file && !st.is_symlink)
                    .and_then(|st| st.file_fp)
            });
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            let pre_fp: Option<FileFingerprint> = None;
            if let Some(open_fp) = pre_fp {
                // Snapshot mode already proved regular file `open_fp` via
                // `lstat_snapshot_cache`; forward `pre_stat` and avoid `fstat`
                // for `< 32 KiB` config files.
                match crate::externals::file_cache::read_regular_file_direct_no_stat(file) {
                    Ok(text) => {
                        let lits: Arc<[String]> = Arc::from(super::relative_literals(&text));
                        let dep = (!open_fp.is_racy(now_sec)).then_some(open_fp);
                        if let Ok(mut g) = config_refs_cache().write() {
                            if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(file) {
                                g.clear();
                            }
                            g.insert(file.to_path_buf(), (dep, Arc::clone(&lits)));
                        }
                        crate::externals::file_cache::store_shared_utf8_mode(
                            file,
                            open_fp,
                            Arc::from(text),
                            now_sec,
                            true,
                        );
                        return Some((lits, dep));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                    Err(_) => {}
                }
            }
            match crate::externals::file_cache::read_regular_file_direct_fp(file) {
                Ok((open_fp, text)) => {
                    let lits: Arc<[String]> = Arc::from(super::relative_literals(&text));
                    let dep = (!open_fp.is_racy(now_sec)).then_some(open_fp);
                    if let Ok(mut g) = config_refs_cache().write() {
                        if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(file) {
                            g.clear();
                        }
                        g.insert(file.to_path_buf(), (dep, Arc::clone(&lits)));
                    }
                    crate::externals::file_cache::store_shared_utf8_mode(
                        file,
                        open_fp,
                        Arc::from(text),
                        now_sec,
                        true,
                    );
                    return Some((lits, dep));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                Err(_) => {}
            }
        }
        let has_mem_entry = config_refs_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(file))
            || crate::externals::file_cache::has_shared_utf8_entry(file);
        if !has_mem_entry {
            let mut ran_leader = false;
            let mut local_racy: Option<(Arc<[String]>, Option<FileFingerprint>)> = None;
            let mut terminal_none = false;
            let sf_res = cold_config_refs_sf().run_or_wait(
                file.to_path_buf(),
                || {
                    let (cached_fp, lits) = config_refs_cache().read().ok().and_then(|g| {
                        let (fp, v) = g.get(file)?;
                        Some(((*fp)?, Arc::clone(v)))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    let live_fp = crate::externals::file_cache::lstat_nofollow_path(file)
                        .ok()
                        .filter(|st| st.is_file && !st.is_symlink)
                        .and_then(|st| st.file_fp)?;
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )))]
                    let live_fp = std::fs::symlink_metadata(file)
                        .ok()
                        .filter(|m| m.file_type().is_file())
                        .map(|m| FileFingerprint::from_meta(&m))?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec))
                        .then_some((lits, Some(live_fp)))
                },
                || {
                    ran_leader = true;
                    match crate::externals::file_cache::read_regular_file_direct_fp(file) {
                        Ok((open_fp, text)) => {
                            let racy = open_fp.is_racy(now_sec);
                            let lits: Arc<[String]> = Arc::from(super::relative_literals(&text));
                            if !racy {
                                if let Ok(mut g) = config_refs_cache().write() {
                                    if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(file) {
                                        g.clear();
                                    }
                                    g.insert(
                                        file.to_path_buf(),
                                        (Some(open_fp), Arc::clone(&lits)),
                                    );
                                }
                                crate::externals::file_cache::store_shared_utf8(
                                    file,
                                    open_fp,
                                    Arc::from(text),
                                    now_sec,
                                );
                                return Some((lits, Some(open_fp)));
                            }
                            if let Ok(mut g) = config_refs_cache().write() {
                                g.remove(file);
                            }
                            crate::externals::file_cache::evict_shared_utf8(file);
                            local_racy = Some((lits, None));
                            None
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound
                                || e.raw_os_error() == Some(20) =>
                        {
                            #[cfg(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            if crate::externals::file_cache::stamp_wave_active() {
                                crate::externals::file_cache::store_stamp_wave_not_found(file);
                            }
                            terminal_none = true;
                            None
                        }
                        Err(_) => None,
                    }
                },
            );
            if let Some(hit) = sf_res {
                return Some(hit);
            }
            if ran_leader {
                if let Some(hit) = local_racy {
                    return Some(hit);
                }
                if terminal_none {
                    return None;
                }
            }
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let (is_symlink, fp) = {
            let st = crate::externals::file_cache::lstat_nofollow_path(file).ok()?;
            let is_symlink = st.is_symlink;
            let target = if is_symlink {
                crate::externals::file_cache::stat_follow_path(file).ok()?
            } else {
                st
            };
            if !target.is_file {
                if let Ok(mut g) = config_refs_cache().write() {
                    g.remove(file);
                }
                crate::externals::file_cache::evict_shared_utf8(file);
                let lits = std::fs::read_to_string(file)
                    .ok()
                    .map(|t| Arc::from(super::relative_literals(&t)))?;
                return Some((lits, None));
            }
            (is_symlink, target.file_fp?)
        };
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let (is_symlink, fp) = {
            let lmeta = std::fs::symlink_metadata(file).ok()?;
            let is_symlink = lmeta.file_type().is_symlink();
            let meta = if is_symlink {
                std::fs::metadata(file).ok()?
            } else {
                lmeta
            };
            if !meta.file_type().is_file() {
                if let Ok(mut g) = config_refs_cache().write() {
                    g.remove(file);
                }
                crate::externals::file_cache::evict_shared_utf8(file);
                let lits = std::fs::read_to_string(file)
                    .ok()
                    .map(|t| Arc::from(super::relative_literals(&t)))?;
                return Some((lits, None));
            }
            (is_symlink, FileFingerprint::from_meta(&meta))
        };
        let racy = fp.is_racy(now_sec);
        let dep = (!is_symlink && !racy).then_some(fp);
        let lookup = || {
            config_refs_cache().read().ok().and_then(|g| {
                g.get(file)
                    .filter(|(cfp, _)| *cfp == Some(fp))
                    .map(|(_, v)| Arc::clone(v))
            })
        };
        if !racy && let Some(hit) = lookup() {
            return Some((hit, dep));
        }

        let load_and_store = || {
            let (open_fp, cache_ok, lits, fresh_text) = if !racy
                && !is_symlink
                && let Some(text) =
                    crate::externals::file_cache::lookup_shared_utf8_with_fp(file, fp)
            {
                (fp, true, Arc::from(super::relative_literals(&text)), None)
            } else {
                let (is_file, open_fp, text) =
                    crate::externals::file_cache::read_file_to_string_fp(file).ok()?;
                let cache_ok = !racy && is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                let lits: Arc<[String]> = Arc::from(super::relative_literals(&text));
                (open_fp, cache_ok, lits, Some(text))
            };
            if let Ok(mut g) = config_refs_cache().write() {
                if cache_ok {
                    if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(file) {
                        g.clear();
                    }
                    g.insert(file.to_path_buf(), (Some(open_fp), Arc::clone(&lits)));
                } else {
                    g.remove(file);
                }
            }
            if let Some(text) = fresh_text {
                if cache_ok && !is_symlink {
                    crate::externals::file_cache::store_shared_utf8(
                        file,
                        open_fp,
                        Arc::from(text),
                        now_sec,
                    );
                } else if !cache_ok {
                    crate::externals::file_cache::evict_shared_utf8(file);
                }
            }
            Some(lits)
        };

        let lits = if !racy {
            config_refs_sf().run_or_wait((file.to_path_buf(), fp), lookup, load_and_store)
        } else {
            crate::externals::file_cache::evict_shared_utf8(file);
            load_and_store()
        }?;
        Some((lits, dep))
    }

    #[cfg(test)]
    pub(super) fn read_tsconfig_extends(file: &Utf8Path, now_sec: i64) -> Result<Arc<[String]>> {
        read_tsconfig_extends_with_dep(file, now_sec).map(|(exts, _)| exts)
    }

    #[cfg(test)]
    pub(super) fn read_tsconfig_extends_with_dep(
        file: &Utf8Path,
        now_sec: i64,
    ) -> Result<(Arc<[String]>, Option<FileFingerprint>)> {
        read_tsconfig_extends_with_dep_mode(file, now_sec, false)
    }

    /// Return the parsed `extends` list of a `tsconfig.json` and (when `file`
    /// is a non-symlink, non-racy regular file) its `FileFingerprint` for
    /// observation-cache dependency tracking. Parse or I/O errors are never
    /// cached.
    pub(super) fn read_tsconfig_extends_with_dep_mode(
        file: &Utf8Path,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Result<(Arc<[String]>, Option<FileFingerprint>)> {
        let std_path = file.as_std_path();
        if snapshot_mode {
            if let Some((fp, hit)) = tsconfig_cache()
                .read()
                .ok()
                .and_then(|g| g.get(std_path).map(|(fp, v)| (*fp, Arc::clone(v))))
            {
                return Ok((hit, fp));
            }
            if let Some((live_fp, text)) =
                crate::externals::file_cache::lookup_shared_utf8_snapshot(std_path)
            {
                let exts: Arc<[String]> = Arc::from(super::parse_tsconfig_extends(file, &text)?);
                if let Ok(mut g) = tsconfig_cache().write() {
                    if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(std_path) {
                        g.clear();
                    }
                    g.insert(std_path.to_path_buf(), (live_fp, Arc::clone(&exts)));
                }
                return Ok((exts, live_fp));
            }
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let pre_fp = lookup_lstat_snapshot(std_path).and_then(|res| {
                res.ok()
                    .filter(|st| st.is_file && !st.is_symlink)
                    .and_then(|st| st.file_fp)
            });
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            let pre_fp: Option<FileFingerprint> = None;
            if let Some(open_fp) = pre_fp
                && let Ok(text) =
                    crate::externals::file_cache::read_regular_file_direct_no_stat(std_path)
            {
                let exts: Arc<[String]> = Arc::from(super::parse_tsconfig_extends(file, &text)?);
                let dep = (!open_fp.is_racy(now_sec)).then_some(open_fp);
                if let Ok(mut g) = tsconfig_cache().write() {
                    if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(std_path) {
                        g.clear();
                    }
                    g.insert(std_path.to_path_buf(), (dep, Arc::clone(&exts)));
                }
                crate::externals::file_cache::store_shared_utf8_mode(
                    std_path,
                    open_fp,
                    Arc::from(text),
                    now_sec,
                    true,
                );
                return Ok((exts, dep));
            }
            if let Ok((open_fp, text)) =
                crate::externals::file_cache::read_regular_file_direct_fp(std_path)
            {
                let exts: Arc<[String]> = Arc::from(super::parse_tsconfig_extends(file, &text)?);
                let dep = (!open_fp.is_racy(now_sec)).then_some(open_fp);
                if let Ok(mut g) = tsconfig_cache().write() {
                    if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(std_path) {
                        g.clear();
                    }
                    g.insert(std_path.to_path_buf(), (dep, Arc::clone(&exts)));
                }
                crate::externals::file_cache::store_shared_utf8_mode(
                    std_path,
                    open_fp,
                    Arc::from(text),
                    now_sec,
                    true,
                );
                return Ok((exts, dep));
            }
        }
        let has_mem_entry = tsconfig_cache()
            .read()
            .ok()
            .is_some_and(|g| g.contains_key(std_path))
            || crate::externals::file_cache::has_shared_utf8_entry(std_path);
        if !has_mem_entry {
            let mut ran_leader = false;
            let mut local_racy: Option<(Arc<[String]>, Option<FileFingerprint>)> = None;
            let mut parse_err: Option<anyhow::Error> = None;
            let sf_res = cold_tsconfig_sf().run_or_wait(
                std_path.to_path_buf(),
                || {
                    let (cached_fp, exts) = tsconfig_cache().read().ok().and_then(|g| {
                        let (fp, v) = g.get(std_path)?;
                        Some(((*fp)?, Arc::clone(v)))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    let live_fp = crate::externals::file_cache::lstat_nofollow_path(std_path)
                        .ok()
                        .filter(|st| st.is_file && !st.is_symlink)
                        .and_then(|st| st.file_fp)?;
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )))]
                    let live_fp = std::fs::symlink_metadata(std_path)
                        .ok()
                        .filter(|m| m.file_type().is_file())
                        .map(|m| FileFingerprint::from_meta(&m))?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec))
                        .then_some((exts, Some(live_fp)))
                },
                || {
                    ran_leader = true;
                    let Ok((open_fp, text)) =
                        crate::externals::file_cache::read_regular_file_direct_fp(std_path)
                    else {
                        return None;
                    };
                    let exts: Arc<[String]> = match super::parse_tsconfig_extends(file, &text) {
                        Ok(v) => Arc::from(v),
                        Err(e) => {
                            parse_err = Some(e);
                            return None;
                        }
                    };
                    let racy = open_fp.is_racy(now_sec);
                    if !racy {
                        if let Ok(mut g) = tsconfig_cache().write() {
                            if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(std_path) {
                                g.clear();
                            }
                            g.insert(std_path.to_path_buf(), (Some(open_fp), Arc::clone(&exts)));
                        }
                        crate::externals::file_cache::store_shared_utf8(
                            std_path,
                            open_fp,
                            Arc::from(text),
                            now_sec,
                        );
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        if crate::externals::file_cache::stamp_wave_active() {
                            crate::externals::file_cache::store_stamp_wave_file_fp(
                                std_path, open_fp, now_sec,
                            );
                        }
                        return Some((exts, Some(open_fp)));
                    }
                    if let Ok(mut g) = tsconfig_cache().write() {
                        g.remove(std_path);
                    }
                    crate::externals::file_cache::evict_shared_utf8(std_path);
                    local_racy = Some((exts, None));
                    None
                },
            );
            if let Some(hit) = sf_res {
                return Ok(hit);
            }
            if ran_leader {
                if let Some(e) = parse_err {
                    return Err(e);
                }
                if let Some(hit) = local_racy {
                    return Ok(hit);
                }
            }
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let stat_res: Option<(bool, FileFingerprint)> =
            crate::externals::file_cache::lstat_nofollow_path(std_path)
                .ok()
                .and_then(|st| {
                    if st.is_symlink {
                        crate::externals::file_cache::stat_follow_path(std_path)
                            .ok()
                            .and_then(|t| t.is_file.then_some(t.file_fp?).map(|fp| (true, fp)))
                    } else {
                        st.is_file.then_some(st.file_fp?).map(|fp| (false, fp))
                    }
                });
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        let stat_res: Option<(bool, FileFingerprint)> =
            std::fs::symlink_metadata(std_path).ok().and_then(|lmeta| {
                let is_symlink = lmeta.file_type().is_symlink();
                let meta = if is_symlink {
                    std::fs::metadata(std_path).ok()?
                } else {
                    lmeta
                };
                meta.file_type()
                    .is_file()
                    .then(|| (is_symlink, FileFingerprint::from_meta(&meta)))
            });
        if let Some((is_symlink, fp)) = stat_res {
            let racy = fp.is_racy(now_sec);
            let dep = (!is_symlink && !racy).then_some(fp);
            let lookup = || {
                tsconfig_cache().read().ok().and_then(|g| {
                    g.get(std_path)
                        .filter(|(cfp, _)| *cfp == Some(fp))
                        .map(|(_, v)| Arc::clone(v))
                })
            };
            if !racy {
                if let Some(hit) = lookup() {
                    return Ok((hit, dep));
                }
                let mut load_err: Option<anyhow::Error> = None;
                let res = tsconfig_sf().run_or_wait((std_path.to_path_buf(), fp), lookup, || {
                    let loaded = (|| -> Result<Arc<[String]>> {
                        let (open_fp, cache_ok, exts, fresh_text) = if !is_symlink
                            && let Some(text) =
                                crate::externals::file_cache::lookup_shared_utf8_with_fp(
                                    std_path, fp,
                                ) {
                            let exts: Arc<[String]> =
                                Arc::from(super::parse_tsconfig_extends(file, &text)?);
                            (fp, true, exts, None)
                        } else {
                            let (is_file, open_fp, text) =
                                crate::externals::file_cache::read_file_to_string_fp(std_path)
                                    .with_context(|| format!("reading {file}"))?;
                            let cache_ok = is_file && open_fp == fp && !open_fp.is_racy(now_sec);
                            let exts: Arc<[String]> =
                                Arc::from(super::parse_tsconfig_extends(file, &text)?);
                            (open_fp, cache_ok, exts, Some(text))
                        };
                        if let Ok(mut g) = tsconfig_cache().write() {
                            if cache_ok {
                                if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(std_path) {
                                    g.clear();
                                }
                                g.insert(
                                    std_path.to_path_buf(),
                                    (Some(open_fp), Arc::clone(&exts)),
                                );
                            } else {
                                g.remove(std_path);
                            }
                        }
                        if let Some(text) = fresh_text {
                            if cache_ok && !is_symlink {
                                crate::externals::file_cache::store_shared_utf8(
                                    std_path,
                                    open_fp,
                                    Arc::from(text),
                                    now_sec,
                                );
                            } else if !cache_ok {
                                crate::externals::file_cache::evict_shared_utf8(std_path);
                            }
                        }
                        Ok(exts)
                    })();
                    match loaded {
                        Ok(exts) => Some(exts),
                        Err(e) => {
                            load_err = Some(e);
                            None
                        }
                    }
                });
                if let Some(exts) = res {
                    return Ok((exts, dep));
                }
                if let Some(e) = load_err {
                    return Err(e);
                }
                // Waiter observed a leader error; re-read directly to return exact error.
            } else {
                crate::externals::file_cache::evict_shared_utf8(std_path);
                if let Ok(mut g) = tsconfig_cache().write() {
                    g.remove(std_path);
                }
            }
        } else {
            crate::externals::file_cache::evict_shared_utf8(std_path);
            if let Ok(mut g) = tsconfig_cache().write() {
                g.remove(std_path);
            }
        }
        let (_, _, text) = crate::externals::file_cache::read_file_to_string_fp(std_path)
            .with_context(|| format!("reading {file}"))?;
        Ok((Arc::from(super::parse_tsconfig_extends(file, &text)?), None))
    }

    /// Open `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`
    /// (`OpenOptions` adds `O_CLOEXEC`), failing closed on symlinks (`ELOOP`),
    /// non-directories (`ENOTDIR`), and missing paths (`ENOENT`).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn open_dir_nofollow(dir: &Path) -> Option<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt as _;

        if let Some(res) = open_dir_under_cached_dir_fd(dir) {
            return res.ok();
        }

        // Linux `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`.
        #[cfg(target_arch = "x86_64")]
        const DIR_FLAGS: i32 = 0x0001_0000 | 0x0002_0000 | 0x0000_0800;
        #[cfg(target_arch = "aarch64")]
        const DIR_FLAGS: i32 = 0x0000_4000 | 0x0001_0000 | 0x0000_0800;

        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(DIR_FLAGS)
            .open(dir)
            .ok()
    }

    /// Stream entries from an already-open directory fd via `SYS_getdents64`
    /// into a 64 KiB aligned uninitialized TLS scratch buffer (zero glibc
    /// `fdopendir` heap allocation, zero per-call 32 KiB stack touch, and
    /// halved refill syscalls on large directories).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn read_dir_entries_from_fd_opts(
        dir: &Path,
        fd: std::os::fd::RawFd,
        st_dev: Option<u64>,
        verified_local_fs: bool,
    ) -> Option<DirSnapshot> {
        use std::ffi::c_long;
        use std::mem::MaybeUninit;
        use std::os::unix::ffi::OsStrExt as _;

        #[cfg(target_arch = "x86_64")]
        const SYS_GETDENTS64: c_long = 217;
        #[cfg(target_arch = "aarch64")]
        const SYS_GETDENTS64: c_long = 61;

        const DT_UNKNOWN: u8 = 0;
        const DT_DIR: u8 = 4;
        const DT_REG: u8 = 8;
        const DT_LNK: u8 = 10;

        const GETDENTS64_TLS_BYTES: usize = 64 * 1024;
        const GETDENTS64_TLS_U64S: usize = GETDENTS64_TLS_BYTES / std::mem::size_of::<u64>();

        thread_local! {
            static GETDENTS64_SCRATCH: std::cell::RefCell<Vec<MaybeUninit<u64>>> =
                const { std::cell::RefCell::new(Vec::new()) };
        }

        unsafe extern "C" {
            fn syscall(number: c_long, ...) -> c_long;
        }

        let single_shot = verified_local_fs
            || st_dev.is_some_and(|dev| {
                crate::externals::file_cache::fstatfs_is_single_shot_local_fs(fd, Some(dev))
            });

        fn drain_with_buf(
            dir: &Path,
            fd: std::os::fd::RawFd,
            buf_ptr: *mut u8,
            buf_len: usize,
            single_shot: bool,
        ) -> Option<DirSnapshot> {
            let mut entries = Vec::with_capacity(32);
            loop {
                // SAFETY: `fd` is an open directory fd and
                // `[buf_ptr, buf_ptr + buf_len)` is valid writable memory.
                let nread = unsafe { syscall(SYS_GETDENTS64, fd, buf_ptr, buf_len) };
                if nread < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return None;
                }
                if nread == 0 {
                    break;
                }
                let total = usize::try_from(nread).ok()?;
                if total > buf_len {
                    return None;
                }
                // SAFETY: the kernel wrote `total` initialized bytes into `buf_ptr`.
                let bytes = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), total) };
                let mut pos = 0usize;
                while pos < total {
                    if pos + 19 > total {
                        return None;
                    }
                    let reclen =
                        usize::from(u16::from_ne_bytes([bytes[pos + 16], bytes[pos + 17]]));
                    if reclen < 19 || pos + reclen > total {
                        return None;
                    }
                    let d_type = bytes[pos + 18];
                    let raw_name = &bytes[pos + 19..pos + reclen];
                    let name_end = raw_name
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(raw_name.len());
                    let name = &raw_name[..name_end];
                    pos += reclen;

                    if name.is_empty() || name == b"." || name == b".." {
                        continue;
                    }
                    let os_name = OsStr::from_bytes(name);
                    let kind = match d_type {
                        DT_REG => EntryKind::RegularFile,
                        DT_DIR => EntryKind::Directory,
                        DT_LNK => EntryKind::Other,
                        DT_UNKNOWN => match crate::externals::file_cache::fstatat_nofollow_rel(
                            fd,
                            Path::new(os_name),
                        ) {
                            Ok(st) if st.is_symlink => EntryKind::Other,
                            Ok(st) if st.is_dir => EntryKind::Directory,
                            Ok(st) if st.is_file => EntryKind::RegularFile,
                            Ok(_) => EntryKind::Other,
                            Err(_) => match std::fs::symlink_metadata(dir.join(os_name)) {
                                Ok(m) if m.file_type().is_symlink() => EntryKind::Other,
                                Ok(m) if m.file_type().is_dir() => EntryKind::Directory,
                                Ok(m) if m.file_type().is_file() => EntryKind::RegularFile,
                                _ => EntryKind::Other,
                            },
                        },
                        _ => EntryKind::Other,
                    };
                    entries.push((os_name.to_os_string(), kind));
                }
                if single_shot
                    && buf_len.saturating_sub(total)
                        >= crate::externals::file_cache::GETDENTS64_SINGLE_SHOT_MIN_HEADROOM
                {
                    break;
                }
            }
            Some(Arc::new(DirEntries::from_vec(entries)))
        }

        GETDENTS64_SCRATCH.with(|cell| {
            if let Ok(mut scratch) = cell.try_borrow_mut() {
                if scratch.capacity() < GETDENTS64_TLS_U64S {
                    let need = GETDENTS64_TLS_U64S.saturating_sub(scratch.len());
                    scratch.reserve_exact(need);
                }
                let buf_len = scratch.capacity() * std::mem::size_of::<MaybeUninit<u64>>();
                return drain_with_buf(
                    dir,
                    fd,
                    scratch.as_mut_ptr().cast::<u8>(),
                    buf_len,
                    single_shot,
                );
            }
            let mut fallback = Vec::<MaybeUninit<u64>>::with_capacity(GETDENTS64_TLS_U64S);
            let buf_len = fallback.capacity() * std::mem::size_of::<MaybeUninit<u64>>();
            drain_with_buf(
                dir,
                fd,
                fallback.as_mut_ptr().cast::<u8>(),
                buf_len,
                single_shot,
            )
        })
    }

    /// Snapshot-mode directory listing: open with `O_DIRECTORY | O_NOFOLLOW`
    /// and stream entries via `SYS_getdents64` without a separate `statx` /
    /// `fstat` call, retaining the verified open dir-fd in `snapshot_dir_fds`
    /// for relative `SYS_newfstatat` probing across the wave.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    pub(super) fn read_dir_snapshot_direct(dir: &Path) -> Option<DirSnapshot> {
        use std::os::fd::AsRawFd as _;

        let file = open_dir_nofollow(dir)?;
        let fd = file.as_raw_fd();
        resolve_pending_snapshot_root_with_fd(dir, fd);
        let verified_local = is_verified_single_shot_snapshot_dir(dir);
        let snap_dev = if verified_local {
            None
        } else {
            lookup_lstat_snapshot(dir)
                .and_then(|res| res.ok())
                .and_then(|st| st.dir_fp.map(|fp| fp.dev))
        };
        let snap = read_dir_entries_from_fd_opts(dir, fd, snap_dev, verified_local)?;
        let arc_fd = Arc::new(file);
        record_snapshot_dir_fd(dir, &arc_fd);
        Some(snap)
    }

    /// Open `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`,
    /// `fstat` its open descriptor for `DirFingerprint`, optionally bail
    /// before `SYS_getdents64` when racy and `skip_racy_read_dir` is set, and
    /// stream entries from the same descriptor (zero path `statx`, zero TOCTOU,
    /// fail-closed on symlinks), returning the open descriptor for local
    /// `newfstatat` reuse.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    fn read_dir_with_fp_direct_checked_with_fd(
        dir: &Path,
        now_sec: i64,
        skip_racy_read_dir: bool,
    ) -> Option<(
        DirFingerprint,
        bool,
        DirSnapshot,
        Option<Arc<std::fs::File>>,
    )> {
        use std::os::fd::AsRawFd as _;

        let file = open_dir_nofollow(dir)?;
        let fd = file.as_raw_fd();
        let fp = crate::externals::file_cache::fstat_dir_fp(fd)?;
        let racy = fp.is_racy(now_sec);
        if racy && skip_racy_read_dir {
            return None;
        }
        let snap = read_dir_entries_from_fd_opts(dir, fd, Some(fp.dev), false)?;
        let arc_fd = Arc::new(file);
        if !racy && crate::externals::file_cache::stamp_wave_active() {
            crate::externals::file_cache::store_stamp_wave_dir_fp(dir, fp, now_sec);
            crate::externals::file_cache::record_stamp_wave_dir_fd(dir, &arc_fd);
        }
        Some((fp, racy, snap, Some(arc_fd)))
    }

    /// Open `dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`
    /// (`OpenOptions` adds `O_CLOEXEC`), `fstat` its descriptor for
    /// `DirFingerprint`, and stream entries via `SYS_getdents64` into a 64 KiB
    /// aligned uninitialized TLS buffer (zero pre-`statx`, zero TOCTOU, zero
    /// glibc `fdopendir` heap allocation, fail-closed on symlinks).
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[inline(never)]
    fn read_dir_with_fp_direct_with_fd(
        dir: &Path,
    ) -> Option<(DirFingerprint, DirSnapshot, Option<Arc<std::fs::File>>)> {
        use std::os::fd::AsRawFd as _;

        let file = open_dir_nofollow(dir)?;
        let fd = file.as_raw_fd();
        let fp = crate::externals::file_cache::fstat_dir_fp(fd)?;
        let snap = read_dir_entries_from_fd_opts(dir, fd, Some(fp.dev), false)?;
        let arc_fd = Arc::new(file);
        if crate::externals::file_cache::stamp_wave_active() {
            let now_sec = now_unix_secs();
            if !fp.is_racy(now_sec) {
                crate::externals::file_cache::store_stamp_wave_dir_fp(dir, fp, now_sec);
                crate::externals::file_cache::record_stamp_wave_dir_fd(dir, &arc_fd);
            }
        }
        Some((fp, snap, Some(arc_fd)))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(super) fn read_dir_snapshot_direct(dir: &Path) -> Option<DirSnapshot> {
        read_dir_with_fp_direct_with_fd(dir).map(|(_, snap, _)| snap)
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn read_dir_with_fp_direct_checked_with_fd(
        dir: &Path,
        now_sec: i64,
        skip_racy_read_dir: bool,
    ) -> Option<(
        DirFingerprint,
        bool,
        DirSnapshot,
        Option<Arc<std::fs::File>>,
    )> {
        let lmeta = std::fs::symlink_metadata(dir).ok()?;
        if !lmeta.file_type().is_dir() {
            return None;
        }
        let fp = DirFingerprint::from_meta(&lmeta);
        let racy = fp.is_racy(now_sec);
        if racy && skip_racy_read_dir {
            return None;
        }
        let rd = std::fs::read_dir(dir).ok()?;
        let mut entries = Vec::new();
        for ent in rd {
            let ent = ent.ok()?;
            let kind = match ent.file_type() {
                Ok(ft) if ft.is_symlink() => EntryKind::Other,
                Ok(ft) if ft.is_dir() => EntryKind::Directory,
                Ok(ft) if ft.is_file() => EntryKind::RegularFile,
                _ => EntryKind::Other,
            };
            entries.push((ent.file_name(), kind));
        }
        Some((fp, racy, Arc::new(DirEntries::from_vec(entries)), None))
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    fn read_dir_with_fp_direct_with_fd(
        dir: &Path,
    ) -> Option<(DirFingerprint, DirSnapshot, Option<Arc<std::fs::File>>)> {
        let lmeta = std::fs::symlink_metadata(dir).ok()?;
        if !lmeta.file_type().is_dir() {
            return None;
        }
        let fp = DirFingerprint::from_meta(&lmeta);
        let rd = std::fs::read_dir(dir).ok()?;
        let mut entries = Vec::new();
        for ent in rd {
            let ent = ent.ok()?;
            let kind = match ent.file_type() {
                Ok(ft) if ft.is_symlink() => EntryKind::Other,
                Ok(ft) if ft.is_dir() => EntryKind::Directory,
                Ok(ft) if ft.is_file() => EntryKind::RegularFile,
                _ => EntryKind::Other,
            };
            entries.push((ent.file_name(), kind));
        }
        Some((fp, Arc::new(DirEntries::from_vec(entries)), None))
    }

    #[cfg(test)]
    pub(super) fn read_dir_with_fp_direct_checked(
        dir: &Path,
        now_sec: i64,
        skip_racy_read_dir: bool,
    ) -> Option<(DirFingerprint, bool, DirSnapshot)> {
        read_dir_with_fp_direct_checked_with_fd(dir, now_sec, skip_racy_read_dir)
            .map(|(fp, racy, snap, _)| (fp, racy, snap))
    }

    #[cfg(test)]
    pub(super) fn read_dir_with_fp_direct(dir: &Path) -> Option<(DirFingerprint, DirSnapshot)> {
        read_dir_with_fp_direct_with_fd(dir).map(|(fp, snap, _)| (fp, snap))
    }

    /// Return a live-stat-validated directory listing of `dir` when `dir` is a
    /// non-symlink directory, skipping cross-call caching during the racy
    /// mtime/ctime window. When `skip_racy_read_dir` is true and the directory
    /// is racy, returns `None` so small nested dirs fall back to direct stat.
    #[cfg(test)]
    pub(super) fn listing_at(dir: &Path, now_sec: i64) -> Option<DirSnapshot> {
        listing_meta_at_opts_mode(dir, now_sec, false, true, false).map(|(_, _, s)| s)
    }

    pub(super) fn lookup_loaded_dir_entry_mode(
        dir: &Path,
        name: &str,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<Option<EntryKind>> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return None;
        }
        if snapshot_mode {
            let guard = cache().read().ok()?;
            let (_, snap) = guard.get(dir)?;
            return Some(snap.get(OsStr::new(name)).copied());
        }
        let (cached_fp, snap) = cache().read().ok()?.get(dir).cloned()?;
        let cached_fp = cached_fp?;
        if cached_fp.is_racy(now_sec) {
            return None;
        }
        let fp = lstat_dir_fp_live(dir)?;
        if fp != cached_fp || fp.is_racy(now_sec) {
            return None;
        }
        Some(snap.get(OsStr::new(name)).copied())
    }

    fn store_dir_cache(dir: &Path, fp: Option<DirFingerprint>, snap: &DirSnapshot) {
        if is_snapshot_missing_dir(dir)
            && let Ok(mut mg) = snapshot_missing_dirs().write()
        {
            mg.remove(dir);
        }
        if let Ok(mut g) = cache().write() {
            if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(dir) {
                g.clear();
            }
            g.insert(dir.to_path_buf(), (fp, Arc::clone(snap)));
        }
    }

    fn lookup_vitest_dir_bridge(dir: &Path, fp: DirFingerprint) -> Option<DirSnapshot> {
        let entries = vci_adapter::VitestAdapter::lookup_cached_dir_if_stat_matches(
            dir,
            fp.dev,
            fp.ino,
            fp.mtime_sec,
            fp.mtime_nsec,
            fp.ctime_sec,
            fp.ctime_nsec,
        )?;
        let mut out = Vec::with_capacity(entries.len());
        for (name, tag) in entries.iter() {
            let kind = match tag {
                0 => EntryKind::RegularFile,
                1 => EntryKind::Directory,
                _ => EntryKind::Other,
            };
            out.push((OsString::from(name), kind));
        }
        Some(Arc::new(DirEntries::from_vec(out)))
    }

    pub(super) fn listing_meta_at_opts_mode(
        dir: &Path,
        now_sec: i64,
        skip_racy_read_dir: bool,
        check_vitest_bridge: bool,
        snapshot_mode: bool,
    ) -> Option<(Option<DirFingerprint>, bool, DirSnapshot)> {
        listing_meta_at_opts_mode_with_fd(
            dir,
            now_sec,
            skip_racy_read_dir,
            check_vitest_bridge,
            snapshot_mode,
        )
        .map(|(fp, racy, snap, _)| (fp, racy, snap))
    }

    fn listing_meta_at_opts_mode_with_fd(
        dir: &Path,
        now_sec: i64,
        skip_racy_read_dir: bool,
        check_vitest_bridge: bool,
        snapshot_mode: bool,
    ) -> Option<LocalDirEntry> {
        if snapshot_mode {
            let lookup_plan = || {
                cache()
                    .read()
                    .ok()
                    .and_then(|g| g.get(dir).map(|(fp, snap)| (*fp, Arc::clone(snap))))
            };
            if let Some((fp, snap)) = lookup_plan() {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                let dir_fd = lookup_snapshot_dir_fd(dir);
                #[cfg(not(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )))]
                let dir_fd = None;
                return Some((fp, fp.is_none_or(|f| f.is_racy(now_sec)), snap, dir_fd));
            }
            if is_snapshot_missing_dir(dir) {
                return None;
            }
            // If any ancestor of `dir` is already loaded in snapshot mode and
            // proves an intermediate component is absent or a regular file,
            // short-circuit without `openat`.
            if let Ok(guard) = cache().read()
                && ancestor_absent_in_cache(&guard, dir)
            {
                return None;
            }
            let (fp, snap) = plan_dir_sf().run_or_wait(dir.to_path_buf(), lookup_plan, || {
                let mut bridge_fp: Option<DirFingerprint> = None;
                if check_vitest_bridge {
                    #[cfg(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    ))]
                    let Some(fp) = crate::externals::file_cache::lstat_nofollow_path(dir)
                        .ok()
                        .and_then(|st| st.dir_fp)
                    else {
                        record_snapshot_missing_dir(dir);
                        return None;
                    };
                    #[cfg(not(all(
                        target_os = "linux",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )))]
                    let fp = {
                        let Some(lmeta) = std::fs::symlink_metadata(dir).ok() else {
                            record_snapshot_missing_dir(dir);
                            return None;
                        };
                        if !lmeta.file_type().is_dir() {
                            record_snapshot_missing_dir(dir);
                            return None;
                        }
                        DirFingerprint::from_meta(&lmeta)
                    };
                    if let Some(snap) = lookup_vitest_dir_bridge(dir, fp) {
                        store_dir_cache(dir, Some(fp), &snap);
                        return Some((Some(fp), snap));
                    }
                    bridge_fp = Some(fp);
                }
                let Some(snap) = read_dir_snapshot_direct(dir) else {
                    record_snapshot_missing_dir(dir);
                    return None;
                };
                store_dir_cache(dir, bridge_fp, &snap);
                Some((bridge_fp, snap))
            })?;
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let dir_fd = lookup_snapshot_dir_fd(dir);
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            let dir_fd = None;
            return Some((fp, fp.is_none_or(|f| f.is_racy(now_sec)), snap, dir_fd));
        }

        let has_cached = cache()
            .read()
            .is_ok_and(|g| g.get(dir).is_some_and(|(fp, _)| fp.is_some()));
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if !has_cached
            && crate::externals::file_cache::stamp_wave_active()
            && let Some(hit) = crate::externals::file_cache::lookup_stamp_wave_result(dir, now_sec)
        {
            match hit {
                Ok(st) if !st.is_dir && !st.is_symlink => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                _ => {}
            }
        }
        if !has_cached && !check_vitest_bridge {
            let mut ran_leader = false;
            let mut local_racy: Option<(DirFingerprint, DirSnapshot, Option<Arc<std::fs::File>>)> =
                None;
            let mut leader_fd: Option<Arc<std::fs::File>> = None;
            let sf_res = cold_live_dir_sf().run_or_wait(
                dir.to_path_buf(),
                || {
                    let (cached_fp, snap) = cache().read().ok().and_then(|g| {
                        g.get(dir)
                            .and_then(|(fp, snap)| (*fp).map(|f| (f, Arc::clone(snap))))
                    })?;
                    if cached_fp.is_racy(now_sec) {
                        return None;
                    }
                    let live_fp = lstat_dir_fp_live(dir)?;
                    (live_fp == cached_fp && !live_fp.is_racy(now_sec)).then_some((live_fp, snap))
                },
                || {
                    ran_leader = true;
                    let (open_fp, racy, snap, dir_fd) =
                        read_dir_with_fp_direct_checked_with_fd(dir, now_sec, skip_racy_read_dir)?;
                    if !racy {
                        store_dir_cache(dir, Some(open_fp), &snap);
                        leader_fd = dir_fd;
                        Some((open_fp, snap))
                    } else {
                        local_racy = Some((open_fp, snap, dir_fd));
                        None
                    }
                },
            );
            if let Some((fp, snap)) = sf_res {
                return Some((Some(fp), false, snap, leader_fd));
            }
            if ran_leader {
                return local_racy.map(|(fp, snap, dir_fd)| (Some(fp), true, snap, dir_fd));
            }
            let (open_fp, racy, snap, dir_fd) =
                read_dir_with_fp_direct_checked_with_fd(dir, now_sec, skip_racy_read_dir)?;
            if !racy {
                store_dir_cache(dir, Some(open_fp), &snap);
            }
            return Some((Some(open_fp), racy, snap, dir_fd));
        }

        let Some(fp) = lstat_dir_fp_live(dir) else {
            if let Ok(mut g) = cache().write() {
                g.remove(dir);
            }
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            evict_snapshot_dir_fd(dir);
            return None;
        };
        let racy = fp.is_racy(now_sec);
        let lookup = || {
            cache().read().ok().and_then(|g| {
                g.get(dir)
                    .filter(|(cfp, _)| *cfp == Some(fp))
                    .map(|(_, entries)| Arc::clone(entries))
            })
        };
        if !racy {
            if let Some(hit) = lookup() {
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                let dir_fd = crate::externals::file_cache::lookup_stamp_wave_dir_fd(dir);
                #[cfg(not(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )))]
                let dir_fd = None;
                return Some((Some(fp), false, hit, dir_fd));
            }
            if check_vitest_bridge && let Some(snap) = lookup_vitest_dir_bridge(dir, fp) {
                store_dir_cache(dir, Some(fp), &snap);
                return Some((Some(fp), false, snap, None));
            }
        }
        if racy && skip_racy_read_dir {
            if let Ok(mut g) = cache().write() {
                g.remove(dir);
            }
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            evict_snapshot_dir_fd(dir);
            return None;
        }

        let mut loaded_fd: Option<Arc<std::fs::File>> = None;
        let mut load_and_store = || {
            let (open_fp, snap, dir_fd) = read_dir_with_fp_direct_with_fd(dir)?;
            let cache_ok = !racy && open_fp == fp && !open_fp.is_racy(now_sec);
            if cache_ok {
                store_dir_cache(dir, Some(open_fp), &snap);
            } else if let Ok(mut g) = cache().write() {
                g.remove(dir);
            }
            loaded_fd = dir_fd;
            Some(snap)
        };

        let snap = if !racy {
            dir_sf().run_or_wait((dir.to_path_buf(), fp), lookup, load_and_store)
        } else {
            load_and_store()
        }?;
        Some((Some(fp), racy, snap, loaded_fd))
    }

    type AncestorCacheKey = (Utf8PathBuf, Utf8PathBuf, AncestorProbeSet);
    type AncestorCacheVal = (Option<DirFingerprint>, Arc<[(RepoPath, Observation)]>);

    fn ancestor_cache() -> &'static RwLock<BTreeMap<AncestorCacheKey, AncestorCacheVal>> {
        static CACHE: RwLock<BTreeMap<AncestorCacheKey, AncestorCacheVal>> =
            RwLock::new(BTreeMap::new());
        &CACHE
    }

    pub(super) fn lookup_ancestor_set(
        repo_root: &Utf8Path,
        dir: &Utf8Path,
        set: AncestorProbeSet,
        fp: Option<DirFingerprint>,
        snapshot_mode: bool,
    ) -> Option<Arc<[(RepoPath, Observation)]>> {
        let key = (repo_root.to_owned(), dir.to_owned(), set);
        ancestor_cache().read().ok().and_then(|g| {
            g.get(&key)
                .filter(|(cfp, _)| snapshot_mode || (fp.is_some() && *cfp == fp))
                .map(|(_, entries)| Arc::clone(entries))
        })
    }

    pub(super) fn store_ancestor_set(
        repo_root: &Utf8Path,
        dir: &Utf8Path,
        set: AncestorProbeSet,
        fp: Option<DirFingerprint>,
        entries: Arc<[(RepoPath, Observation)]>,
    ) {
        let key = (repo_root.to_owned(), dir.to_owned(), set);
        if let Ok(mut g) = ancestor_cache().write() {
            if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(&key) {
                g.clear();
            }
            g.insert(key, (fp, entries));
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub(super) enum ObsCacheKey {
        Rails {
            repo_root: Utf8PathBuf,
            project_dir: Utf8PathBuf,
            candidates: Vec<Utf8PathBuf>,
        },
        Go {
            repo_root: Utf8PathBuf,
            project_dir: Utf8PathBuf,
        },
        Pytest {
            repo_root: Utf8PathBuf,
            project_dir: Utf8PathBuf,
            test_dir: Utf8PathBuf,
        },
        Cargo {
            repo_root: Utf8PathBuf,
            project_dir: Utf8PathBuf,
            pkg_dir: Utf8PathBuf,
        },
        VitestBase {
            repo_root: Utf8PathBuf,
            project_dir: Utf8PathBuf,
            test_dir: Utf8PathBuf,
            config_candidates: Vec<Utf8PathBuf>,
        },
    }

    pub(super) struct CachedObservations {
        dirs: Vec<(PathBuf, DirFingerprint)>,
        files: Vec<(PathBuf, FileFingerprint)>,
        /// True when every dependency in `dirs` and `files` was non-symlink,
        /// non-racy, and complete so live stat-validated callers (`!snapshot_mode`)
        /// may safely reuse this entry after validating all fingerprints.
        live_cacheable: bool,
        pub(super) obs: Arc<[(RepoPath, Observation)]>,
        /// For `ObsCacheKey::VitestBase`: true when `test_dir` already had a
        /// `__snapshots__` entry (or could not be proved absent) so per-test
        /// snapshot candidates must be checked live rather than synthesized as
        /// `Observation::Probe`.
        pub(super) test_dir_has_snapshots_entry: bool,
    }

    fn observations_cache() -> &'static RwLock<BTreeMap<ObsCacheKey, Arc<CachedObservations>>> {
        static CACHE: RwLock<BTreeMap<ObsCacheKey, Arc<CachedObservations>>> =
            RwLock::new(BTreeMap::new());
        &CACHE
    }

    type ObsSingleflight = LocalSingleflight<(ObsCacheKey, i64), Arc<CachedObservations>>;

    pub(super) fn obs_sf() -> &'static ObsSingleflight {
        static SF: ObsSingleflight = LocalSingleflight::new();
        &SF
    }

    pub(super) fn lookup_observations_entry_mode(
        key: &ObsCacheKey,
        now_sec: i64,
        snapshot_mode: bool,
    ) -> Option<Arc<CachedObservations>> {
        let entry = observations_cache()
            .read()
            .ok()
            .and_then(|g| g.get(key).map(Arc::clone))?;
        if snapshot_mode {
            return Some(entry);
        }
        if !entry.live_cacheable {
            if let Ok(mut g) = observations_cache().write() {
                g.remove(key);
            }
            return None;
        }
        for (dir, expected_fp) in &entry.dirs {
            let Some(fp) = lstat_dir_fp_live(dir) else {
                if let Ok(mut g) = observations_cache().write() {
                    g.remove(key);
                }
                return None;
            };
            if fp != *expected_fp || fp.is_racy(now_sec) {
                if let Ok(mut g) = observations_cache().write() {
                    g.remove(key);
                }
                return None;
            }
        }
        for (file, expected_fp) in &entry.files {
            let Some(fp) = lstat_file_fp_live(file) else {
                if let Ok(mut g) = observations_cache().write() {
                    g.remove(key);
                }
                return None;
            };
            if fp != *expected_fp || fp.is_racy(now_sec) {
                if let Ok(mut g) = observations_cache().write() {
                    g.remove(key);
                }
                return None;
            }
        }
        Some(entry)
    }

    pub(super) fn store_observations_entry(
        key: ObsCacheKey,
        dirs: Vec<(PathBuf, DirFingerprint)>,
        files: Vec<(PathBuf, FileFingerprint)>,
        live_cacheable: bool,
        obs: &[(RepoPath, Observation)],
        test_dir_has_snapshots_entry: bool,
    ) -> Arc<CachedObservations> {
        let entry = Arc::new(CachedObservations {
            dirs,
            files,
            live_cacheable,
            obs: Arc::from(obs),
            test_dir_has_snapshots_entry,
        });
        if let Ok(mut g) = observations_cache().write() {
            if g.len() >= MAX_CACHE_ENTRIES && !g.contains_key(&key) {
                g.clear();
            }
            g.insert(key, Arc::clone(&entry));
        }
        entry
    }

    type LocalDirEntry = (
        Option<DirFingerprint>,
        bool,
        DirSnapshot,
        Option<Arc<std::fs::File>>,
    );

    pub(super) struct LocalDirCache {
        now_sec: i64,
        check_vitest_bridge: bool,
        vitest_bridge_root: Option<PathBuf>,
        snapshot_mode: bool,
        entries: Vec<(PathBuf, Option<LocalDirEntry>)>,
    }

    impl LocalDirCache {
        pub(super) fn new_at_mode(
            now_sec: i64,
            check_vitest_bridge: bool,
            snapshot_mode: bool,
        ) -> Self {
            Self {
                now_sec,
                check_vitest_bridge,
                vitest_bridge_root: None,
                snapshot_mode,
                entries: Vec::with_capacity(6),
            }
        }

        pub(super) fn set_vitest_bridge_root(&mut self, root: &Path) {
            self.vitest_bridge_root = Some(root.to_path_buf());
        }

        fn should_check_vitest_bridge(&self, dir: &Path) -> bool {
            self.check_vitest_bridge
                && self
                    .vitest_bridge_root
                    .as_deref()
                    .is_none_or(|root| dir.starts_with(root))
        }

        pub(super) fn now_sec(&self) -> i64 {
            self.now_sec
        }

        pub(super) fn snapshot_mode(&self) -> bool {
            self.snapshot_mode
        }

        pub(super) fn has_dir(&self, dir: &Path) -> bool {
            self.entries.iter().any(|(p, _)| p.as_path() == dir)
        }

        /// Probe `abs` via `SYS_newfstatat(..., AT_SYMLINK_NOFOLLOW)` against
        /// the deepest already-open non-symlink directory fd under `stop_at`
        /// (checking this `LocalDirCache` first, then `snapshot_dir_fds` in
        /// read-only `snapshot_mode`). Returns `None` if no open dir-fd covers
        /// `abs` with a clean relative path, so the caller falls back to
        /// `std::fs::symlink_metadata(abs)`.
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        pub(super) fn lstat_under_open_dir_fd(
            &self,
            abs: &Path,
            stop_at: &Path,
        ) -> Option<std::io::Result<crate::externals::file_cache::LinuxLstat>> {
            use std::os::fd::AsRawFd as _;

            let mut best: Option<(usize, std::os::fd::RawFd, &Path)> = None;
            for (dir, entry) in &self.entries {
                let Some((_, _, _, Some(fd))) = entry.as_ref() else {
                    continue;
                };
                if !dir.starts_with(stop_at) {
                    continue;
                }
                let Some(rel) = clean_rel_under(dir, abs) else {
                    continue;
                };
                let dlen = dir.as_os_str().len();
                if best.as_ref().is_none_or(|(blen, _, _)| dlen > *blen) {
                    best = Some((dlen, fd.as_raw_fd(), rel));
                }
            }
            if let Some((_, raw_fd, rel)) = best {
                if self.snapshot_mode
                    && let Some(hit) = lookup_lstat_snapshot(abs)
                {
                    return Some(hit);
                }
                if !self.snapshot_mode
                    && crate::externals::file_cache::stamp_wave_active()
                    && let Some(hit) =
                        crate::externals::file_cache::lookup_stamp_wave_result(abs, self.now_sec)
                {
                    return Some(hit);
                }
                let res = crate::externals::file_cache::fstatat_nofollow_rel(raw_fd, rel);
                if self.snapshot_mode {
                    store_lstat_snapshot(abs, &res);
                } else if crate::externals::file_cache::stamp_wave_active() {
                    crate::externals::file_cache::store_stamp_wave_result(abs, &res, self.now_sec);
                }
                return Some(res);
            }
            lstat_under_cached_dir_fd_under_mode(abs, Some(stop_at), self.snapshot_mode)
        }

        fn get_or_load_entry(
            &mut self,
            dir: &Path,
            skip_racy_read_dir: bool,
        ) -> Option<&LocalDirEntry> {
            if let Some(idx) = self.entries.iter().position(|(p, _)| p.as_path() == dir) {
                return self.entries[idx].1.as_ref();
            }
            let loaded = listing_meta_at_opts_mode_with_fd(
                dir,
                self.now_sec,
                skip_racy_read_dir,
                self.should_check_vitest_bridge(dir),
                self.snapshot_mode,
            );
            self.entries.push((dir.to_path_buf(), loaded));
            self.entries.last().and_then(|(_, s)| s.as_ref())
        }

        pub(super) fn dir_meta(&mut self, dir: &Path) -> Option<(Option<DirFingerprint>, bool)> {
            self.get_or_load_entry(dir, false)
                .map(|(fp, racy, _, _)| (*fp, *racy))
        }

        pub(super) fn all_non_racy_dir_fps(&self) -> Option<Vec<(PathBuf, DirFingerprint)>> {
            let mut out = Vec::with_capacity(self.entries.len());
            for (path, entry) in &self.entries {
                let (fp, racy, _, _) = entry.as_ref()?;
                let fp = (*fp)?;
                if *racy {
                    return None;
                }
                out.push((path.clone(), fp));
            }
            Some(out)
        }

        fn get_or_load(&mut self, dir: &Path, skip_racy_read_dir: bool) -> Option<&DirSnapshot> {
            self.get_or_load_entry(dir, skip_racy_read_dir)
                .map(|(_, _, s, _)| s)
        }

        pub(super) fn entry_kind(&mut self, dir: &Path, name: &str) -> Option<Option<EntryKind>> {
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return None;
            }
            let snap = self.get_or_load(dir, false)?;
            Some(snap.get(OsStr::new(name)).copied())
        }

        /// Look up `path`'s entry kind from an already-loaded parent directory
        /// snapshot (in this `LocalDirCache`, imported directly from the
        /// process-wide `dir_stat_cache` in read-only `snapshot_mode`, or
        /// live-stat-validated against a non-racy `DirFingerprint` in live mode).
        /// Returns `None` if the parent is not loaded, stale, racy, or `path`
        /// has no valid basename.
        pub(super) fn lookup_loaded_parent_kind(
            &mut self,
            path: &Path,
        ) -> Option<Option<EntryKind>> {
            let parent = path.parent()?;
            let name = path.file_name()?;
            if name.is_empty() || name == OsStr::new(".") || name == OsStr::new("..") {
                return None;
            }
            if let Some(idx) = self.entries.iter().position(|(p, _)| p.as_path() == parent) {
                let (_, _, snap, _) = self.entries[idx].1.as_ref()?;
                return Some(snap.get(name).copied());
            }
            if self.snapshot_mode {
                let cached = cache().read().ok().and_then(|g| {
                    g.get(parent).map(|(fp, snap)| {
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        let dir_fd = lookup_snapshot_dir_fd(parent);
                        #[cfg(not(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )))]
                        let dir_fd = None;
                        (
                            *fp,
                            fp.is_none_or(|f| f.is_racy(self.now_sec)),
                            Arc::clone(snap),
                            dir_fd,
                        )
                    })
                })?;
                let kind = cached.2.get(name).copied();
                self.entries.push((parent.to_path_buf(), Some(cached)));
                return Some(kind);
            }
            // Live mode (`VCI_PLAN_RECHECK=1`, `vci run`, tests): seed from an
            // already-captured non-racy parent snapshot only after validating
            // `parent`'s live `DirFingerprint` via `symlink_metadata`.
            let (cached_fp, snap) = cache().read().ok().and_then(|g| {
                g.get(parent)
                    .and_then(|(fp, snap)| (*fp).map(|f| (f, Arc::clone(snap))))
            })?;
            if cached_fp.is_racy(self.now_sec) {
                return None;
            }
            let Some(live_fp) = lstat_dir_fp_live(parent) else {
                if let Ok(mut g) = cache().write()
                    && g.get(parent).is_some_and(|(fp, _)| *fp == Some(cached_fp))
                {
                    g.remove(parent);
                }
                return None;
            };
            if live_fp != cached_fp || live_fp.is_racy(self.now_sec) {
                if let Ok(mut g) = cache().write()
                    && g.get(parent).is_some_and(|(fp, _)| *fp == Some(cached_fp))
                {
                    g.remove(parent);
                }
                return None;
            }
            let kind = snap.get(name).copied();
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            let dir_fd = crate::externals::file_cache::lookup_stamp_wave_dir_fd(parent);
            #[cfg(not(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            let dir_fd = None;
            self.entries.push((
                parent.to_path_buf(),
                Some((Some(live_fp), false, snap, dir_fd)),
            ));
            Some(kind)
        }

        /// Return `true` when any already-loaded ancestor directory strictly
        /// beneath (or equal to) `stop_at` proves an intermediate component of
        /// `path` is absent or a regular file, so `path` cannot exist (0 syscalls,
        /// fail-closed on symlinks / `.` / `..` / unloaded ancestors).
        pub(super) fn lookup_loaded_ancestor_absent(
            &mut self,
            path: &Path,
            stop_at: &Path,
        ) -> bool {
            let Some(leaf) = path.file_name() else {
                return false;
            };
            if leaf.is_empty() || leaf == OsStr::new(".") || leaf == OsStr::new("..") {
                return false;
            }
            let Some(mut cur) = path.parent() else {
                return false;
            };
            while cur != stop_at && cur.starts_with(stop_at) {
                let (Some(anc_parent), Some(seg)) = (cur.parent(), cur.file_name()) else {
                    break;
                };
                if seg.is_empty() || seg == OsStr::new(".") || seg == OsStr::new("..") {
                    return false;
                }
                if let Some(idx) = self
                    .entries
                    .iter()
                    .position(|(p, _)| p.as_path() == anc_parent)
                {
                    let Some((_, _, snap, _)) = self.entries[idx].1.as_ref() else {
                        return false;
                    };
                    return matches!(snap.get(seg), None | Some(EntryKind::RegularFile));
                }
                if self.snapshot_mode
                    && let Some(cached) = cache().read().ok().and_then(|g| {
                        g.get(anc_parent).map(|(fp, snap)| {
                            #[cfg(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            ))]
                            let dir_fd = lookup_snapshot_dir_fd(anc_parent);
                            #[cfg(not(all(
                                target_os = "linux",
                                any(target_arch = "x86_64", target_arch = "aarch64")
                            )))]
                            let dir_fd = None;
                            (
                                *fp,
                                fp.is_none_or(|f| f.is_racy(self.now_sec)),
                                Arc::clone(snap),
                                dir_fd,
                            )
                        })
                    })
                {
                    let absent = matches!(cached.2.get(seg), None | Some(EntryKind::RegularFile));
                    self.entries.push((anc_parent.to_path_buf(), Some(cached)));
                    return absent;
                }
                if !self.snapshot_mode
                    && let Some((cached_fp, snap)) = cache().read().ok().and_then(|g| {
                        g.get(anc_parent)
                            .and_then(|(fp, snap)| (*fp).map(|f| (f, Arc::clone(snap))))
                    })
                    && !cached_fp.is_racy(self.now_sec)
                    && let Some(live_fp) = lstat_dir_fp_live(anc_parent)
                {
                    if live_fp == cached_fp && !live_fp.is_racy(self.now_sec) {
                        let absent = matches!(snap.get(seg), None | Some(EntryKind::RegularFile));
                        #[cfg(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        ))]
                        let dir_fd =
                            crate::externals::file_cache::lookup_stamp_wave_dir_fd(anc_parent);
                        #[cfg(not(all(
                            target_os = "linux",
                            any(target_arch = "x86_64", target_arch = "aarch64")
                        )))]
                        let dir_fd = None;
                        self.entries.push((
                            anc_parent.to_path_buf(),
                            Some((Some(live_fp), false, snap, dir_fd)),
                        ));
                        return absent;
                    }
                    if let Ok(mut g) = cache().write()
                        && g.get(anc_parent)
                            .is_some_and(|(fp, _)| *fp == Some(cached_fp))
                    {
                        g.remove(anc_parent);
                    }
                }
                cur = anc_parent;
            }
            false
        }

        /// Look up `path`'s entry kind from an already-loaded direct parent, or
        /// fold to `Some(None)` (absent) when an already-loaded ancestor under
        /// `stop_at` proves an intermediate component is absent or a regular file.
        pub(super) fn lookup_loaded_parent_kind_or_ancestor_absent(
            &mut self,
            path: &Path,
            stop_at: &Path,
        ) -> Option<Option<EntryKind>> {
            if let Some(kind) = self.lookup_loaded_parent_kind(path) {
                return Some(kind);
            }
            if self.lookup_loaded_ancestor_absent(path, stop_at) {
                return Some(None);
            }
            None
        }

        /// Resolve whether `path` exists from an already-loaded parent directory
        /// snapshot (or an already-loaded ancestor under `stop_at` proving an
        /// intermediate component is absent or a regular file) without issuing
        /// any filesystem syscalls. Fails closed (`None`) on symlinks / special
        /// files (`EntryKind::Other`) or unloaded directories so callers fall
        /// back to live `symlink_metadata` / `exists()`.
        pub(super) fn lookup_loaded_parent_exists_under(
            &mut self,
            path: &Path,
            stop_at: &Path,
        ) -> Option<bool> {
            match self.lookup_loaded_parent_kind_or_ancestor_absent(path, stop_at)? {
                None => Some(false),
                Some(EntryKind::RegularFile | EntryKind::Directory) => Some(true),
                Some(EntryKind::Other) => None,
            }
        }

        pub(super) fn exists_entry(&mut self, dir: &Path, name: &str) -> Option<bool> {
            match self.entry_kind(dir, name)? {
                None => Some(false),
                Some(EntryKind::RegularFile | EntryKind::Directory) => Some(true),
                Some(EntryKind::Other) => None,
            }
        }

        /// Resolve whether `base.join(rel)` exists and also report whether the
        /// answer was determined purely from `base`'s own snapshot (no symlink
        /// and no descent into an existing nested subdirectory).
        pub(super) fn exists_under_pure(
            &mut self,
            base: &Path,
            rel: &str,
            nested_filter: Option<fn(&str) -> bool>,
        ) -> (Option<bool>, bool) {
            if !rel.contains('/') {
                let known = self.exists_entry(base, rel);
                return (known, known.is_some());
            }
            let mut cur_dir = base.to_path_buf();
            let mut parts = rel.split('/').peekable();
            let mut depth = 0usize;
            while let Some(part) = parts.next() {
                if part.is_empty() || part == "." || part == ".." {
                    return (None, false);
                }
                let is_last = parts.peek().is_none();
                let Some(snap) = self.get_or_load(&cur_dir, depth > 0) else {
                    return (None, false);
                };
                match snap.get(OsStr::new(part)) {
                    None => return (Some(false), depth == 0),
                    Some(EntryKind::RegularFile) => return (Some(is_last), depth == 0),
                    Some(EntryKind::Directory) => {
                        if is_last {
                            return (Some(true), depth == 0);
                        }
                        if depth == 0
                            && let Some(allow) = nested_filter
                            && !allow(part)
                        {
                            return (None, false);
                        }
                        if depth > 0 && nested_filter.is_some() {
                            return (None, false);
                        }
                        cur_dir.push(part);
                        depth += 1;
                    }
                    Some(EntryKind::Other) => return (None, false),
                }
            }
            (None, false)
        }

        /// Resolve whether `base.join(rel)` exists using call-local + live-stat-
        /// validated directory snapshots. When `nested_filter` is `Some(pred)`,
        /// nested subdirectories are only read if `pred(first_segment)` is true.
        /// Returns `None` on symlinks (`EntryKind::Other`), skipped subdirs, or
        /// I/O errors so the caller falls back fail-closed to `abs.exists()`.
        pub(super) fn exists_under(
            &mut self,
            base: &Path,
            rel: &str,
            nested_filter: Option<fn(&str) -> bool>,
        ) -> Option<bool> {
            self.exists_under_pure(base, rel, nested_filter).0
        }
    }

    #[cfg(test)]
    pub(super) fn is_cached(dir: &Path) -> bool {
        cache().read().is_ok_and(|g| g.contains_key(dir))
    }

    #[cfg(test)]
    pub(super) fn is_ancestor_cached(
        repo_root: &Utf8Path,
        dir: &Utf8Path,
        set: AncestorProbeSet,
    ) -> bool {
        ancestor_cache()
            .read()
            .is_ok_and(|g| g.contains_key(&(repo_root.to_owned(), dir.to_owned(), set)))
    }

    #[cfg(test)]
    pub(super) fn is_observations_cached(key: &ObsCacheKey) -> bool {
        observations_cache()
            .read()
            .is_ok_and(|g| g.contains_key(key))
    }

    #[cfg(test)]
    pub(super) fn is_config_refs_cached(file: &Path) -> bool {
        config_refs_cache()
            .read()
            .is_ok_and(|g| g.get(file).is_some_and(|(fp, _)| fp.is_some()))
    }

    #[cfg(test)]
    pub(super) fn is_tsconfig_cached(file: &Path) -> bool {
        tsconfig_cache()
            .read()
            .is_ok_and(|g| g.get(file).is_some_and(|(fp, _)| fp.is_some()))
    }
}

/// Global observations for a Rails test file: in the project dir
/// the files every test boots through (`Gemfile`, `Gemfile.lock`, `gems.rb`,
/// `gems.locked`, `config/application.rb`, `config/boot.rb`,
/// `config/environment.rb`, `config/environments/test.rb`, `config.ru`,
/// `bin/rails`, `test/test_helper.rb`, `Rakefile`; for an RSpec file `.rspec`
/// instead of `test/test_helper.rb`); and the Ruby version files from the
/// project dir up to the repo root. Present files are reads, missing ones
/// probes.
fn rails_observations(
    c: &mut Collector,
    repo_root: &Utf8Path,
    project_dir: &Utf8Path,
    candidates: &[Utf8PathBuf],
) -> Result<()> {
    // In verified single-shot snapshot mode (`openat` + single `getdents64`,
    // 0 `fstat`, 0 `close`), listing `config/` takes 2 syscalls and resolves
    // `config/{application,boot,environment}.rb` (and absent `config/environments`)
    // in 0 syscalls, beating 3–4 direct `newfstatat` probes while staying
    // fail-closed on symlinks (`ELOOP` / `EntryKind::Other`). Outside verified
    // single-shot snapshot mode, `config/` has only 3 direct candidates so
    // direct probes beat an unverified 2-`getdents64` `read_dir`. In live mode,
    // keep listing `config/` so absent optional `config/*.rb` candidates remain
    // live-cacheable.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let snapshot_single_shot_config = c.is_snapshot_mode()
        && dir_stat_cache::is_verified_single_shot_snapshot_dir(project_dir.as_std_path());
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    let snapshot_single_shot_config = false;
    let allow_config_subdir: fn(&str) -> bool =
        if !c.is_snapshot_mode() || snapshot_single_shot_config {
            |seg| seg == "config"
        } else {
            |_| false
        };

    for p in candidates {
        c.observe_under(project_dir, p, Some(allow_config_subdir))?;
    }

    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        c.observe_ancestor_set(d, AncestorProbeSet::RubyVersion, RUBY_VERSION_FILES, None)?;
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }
    Ok(())
}

/// Global observations for a node:test file: `package.json`,
/// lockfiles, `pnpm-workspace.yaml`, `.npmrc` and the `patches/` tree
/// (patch-package, pnpm patches) from the project dir up to the repo root;
/// the files the test command preloads (`--import`,
/// `--require`) with the files they name by relative path, and its
/// `--env-file`s; with a TypeScript loader the `tsconfig.json` chain from the
/// test's directory up; and the test's default snapshot file
/// (`<file>.snapshot`). Present files are reads, missing ones probes.
fn node_test_observations(
    c: &mut Collector,
    repo_root: &Utf8Path,
    adapter: &dyn Adapter,
    test_abs: &Utf8Path,
) -> Result<()> {
    let project_dir = adapter.project_dir();
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        c.observe_ancestor_set(d, AncestorProbeSet::PackageFiles, PACKAGE_FILES, None)?;
        // What patch-package (an accepted install script) applies to
        // node_modules, whose packages are identified only by version.
        c.observe_tree_in_dir(d, "patches")?;
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }
    for p in adapter.config_candidates() {
        if c.observe_under_or_if_parent_cached(project_dir, &p, Some(|_| false))? {
            c.config_refs(&p, 0)?;
        }
    }
    let test_dir = test_abs.parent();
    if adapter.tsconfig_is_input() {
        let mut dir = test_dir;
        while let Some(d) = dir {
            let ts = d.join("tsconfig.json");
            let exists = if Some(d) == test_dir || c.has_local_dir(d) {
                c.observe_in_dir(d, "tsconfig.json", None)?
            } else {
                c.observe(&ts)?
            };
            if exists {
                c.tsconfig(&ts, 0)?;
            }
            if d == repo_root || !d.starts_with(repo_root) {
                break;
            }
            dir = d.parent();
        }
    }
    for s in adapter.snapshot_candidates(test_abs) {
        c.observe_if_parent_cached(&s)?;
    }
    Ok(())
}

/// Global observations for a Vitest test file excluding per-test snapshots:
/// `package.json`, lockfiles, `pnpm-workspace.yaml` and `.npmrc` from the
/// project dir up to the repo root; runner config candidates and their relative
/// references; and the `tsconfig.json` chain from `test_dir` up to the repo
/// root. Returns `true` when `test_dir` has (or might have) a `__snapshots__`
/// entry so snapshot candidates must be checked live.
fn vitest_base_observations(
    c: &mut Collector,
    repo_root: &Utf8Path,
    project_dir: &Utf8Path,
    config_candidates: &[Utf8PathBuf],
    test_dir: Option<&Utf8Path>,
) -> Result<bool> {
    // Package metadata and lockfiles from the project dir up to the repo root.
    let mut dir = Some(project_dir);
    while let Some(d) = dir {
        c.observe_ancestor_set(d, AncestorProbeSet::PackageFiles, PACKAGE_FILES, None)?;
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }

    // Runner config candidates and what they reference.
    for p in config_candidates {
        if c.observe_under_or_if_parent_cached(project_dir, p, Some(|_| false))? {
            c.config_refs(p, 0)?;
        }
    }

    // tsconfig.json from the test's directory up to the repo root, with
    // relative `extends` chains.
    let mut dir = test_dir;
    while let Some(d) = dir {
        let ts = d.join("tsconfig.json");
        let exists = if Some(d) == test_dir || c.has_local_dir(d) {
            c.observe_in_dir(d, "tsconfig.json", None)?
        } else {
            c.observe(&ts)?
        };
        if exists {
            c.tsconfig(&ts, 0)?;
        }
        if d == repo_root || !d.starts_with(repo_root) {
            break;
        }
        dir = d.parent();
    }

    #[cfg(unix)]
    if let Some(td) = test_dir {
        return match c.dir_cache.entry_kind(td.as_std_path(), "__snapshots__") {
            Some(None) => Ok(false),
            Some(Some(_)) => Ok(true),
            None => {
                c.obs_cacheable = false;
                Ok(true)
            }
        };
    }
    Ok(true)
}

#[cfg(not(unix))]
fn vitest_observations(
    c: &mut Collector,
    repo_root: &Utf8Path,
    adapter: &dyn Adapter,
    test_abs: &Utf8Path,
) -> Result<()> {
    let config_candidates = adapter.config_candidates();
    let test_dir = test_abs.parent();
    vitest_base_observations(
        c,
        repo_root,
        adapter.project_dir(),
        &config_candidates,
        test_dir,
    )?;

    let allow_snapshots_subdir: fn(&str) -> bool = |seg| seg == "__snapshots__";
    for s in adapter.snapshot_candidates(test_abs) {
        if let Some(td) = test_dir {
            c.observe_under_or_if_parent_cached(td, &s, Some(allow_snapshots_subdir))?;
        } else {
            c.observe(&s)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn insert_sorted_obs(out: &mut Vec<(RepoPath, Observation)>, rp: RepoPath, obs: Observation) {
    match out.binary_search_by(|(existing, _)| existing.cmp(&rp)) {
        Ok(idx) => out[idx].1 = obs,
        Err(idx) => out.insert(idx, (rp, obs)),
    }
}

#[cfg(unix)]
fn finalize_vitest_snapshots(
    repo_root: &Utf8Path,
    adapter: &dyn Adapter,
    test_abs: &Utf8Path,
    mut out: Vec<(RepoPath, Observation)>,
    test_dir_has_snapshots_entry: bool,
    now_sec: i64,
    snapshot_mode: bool,
) -> Result<Vec<(RepoPath, Observation)>> {
    let test_dir = test_abs.parent();
    let candidates = adapter.snapshot_candidates(test_abs);
    if candidates.is_empty() {
        return Ok(out);
    }
    if !test_dir_has_snapshots_entry && let Some(td) = test_dir {
        let mut fallback: Option<Collector<'_>> = None;
        for s in candidates {
            let under_snapshots = s
                .strip_prefix(td)
                .ok()
                .and_then(|rel| rel.as_str().split('/').next())
                == Some("__snapshots__");
            if under_snapshots {
                let rp = RepoPath::from_abs(repo_root, &s)
                    .with_context(|| format!("global input {s} is outside the repository"))?;
                insert_sorted_obs(&mut out, rp, Observation::Probe);
            } else {
                let c = fallback.get_or_insert_with(|| {
                    Collector::new_at_mode(repo_root, now_sec, false, snapshot_mode)
                });
                c.observe(&s)?;
            }
        }
        if let Some(c) = fallback {
            for (rp, obs) in c.out {
                insert_sorted_obs(&mut out, rp, obs);
            }
        }
        return Ok(out);
    }

    let mut snap_dir_buf: Option<Utf8PathBuf> = None;
    let mut snap_listing: Option<Option<dir_stat_cache::DirSnapshot>> = None;
    let mut fallback: Option<Collector<'_>> = None;
    for s in candidates {
        if let Some(td) = test_dir
            && let Ok(rel) = s.strip_prefix(td)
            && let Some(file) = rel.as_str().strip_prefix("__snapshots__/")
            && !file.is_empty()
            && file != "."
            && file != ".."
            && !file.contains('/')
        {
            let snap_dir = snap_dir_buf.get_or_insert_with(|| td.join("__snapshots__"));
            let fast_entry = if snapshot_mode && snap_listing.is_none() {
                dir_stat_cache::lookup_loaded_dir_entry_mode(
                    snap_dir.as_std_path(),
                    file,
                    now_sec,
                    true,
                )
            } else {
                None
            };
            let entry_kind = match fast_entry {
                Some(k) => Some(k),
                None => {
                    let listing = snap_listing.get_or_insert_with(|| {
                        dir_stat_cache::listing_meta_at_opts_mode(
                            snap_dir.as_std_path(),
                            now_sec,
                            true,
                            true,
                            snapshot_mode,
                        )
                        .map(|(_, _, snap)| snap)
                    });
                    listing
                        .as_ref()
                        .map(|snap| snap.get(std::ffi::OsStr::new(file)).copied())
                }
            };
            match entry_kind {
                Some(None) => {
                    let rp = RepoPath::from_abs(repo_root, &s)
                        .with_context(|| format!("global input {s} is outside the repository"))?;
                    insert_sorted_obs(&mut out, rp, Observation::Probe);
                    continue;
                }
                Some(Some(
                    dir_stat_cache::EntryKind::RegularFile | dir_stat_cache::EntryKind::Directory,
                )) => {
                    let rp = RepoPath::from_abs(repo_root, &s)
                        .with_context(|| format!("global input {s} is outside the repository"))?;
                    insert_sorted_obs(&mut out, rp, Observation::Read);
                    continue;
                }
                Some(Some(dir_stat_cache::EntryKind::Other)) | None => {}
            }
        }
        let c = fallback
            .get_or_insert_with(|| Collector::new_at_mode(repo_root, now_sec, true, snapshot_mode));
        if let Some(td) = test_dir {
            let allow_snapshots_subdir: fn(&str) -> bool = |seg| seg == "__snapshots__";
            c.observe_under_or_if_parent_cached(td, &s, Some(allow_snapshots_subdir))?;
        } else {
            c.observe(&s)?;
        }
    }
    if let Some(c) = fallback {
        for (rp, obs) in c.out {
            insert_sorted_obs(&mut out, rp, obs);
        }
    }
    Ok(out)
}

/// Global observations for the test file at `test_abs`.
pub fn observations(
    repo_root: &Utf8Path,
    adapter: &dyn Adapter,
    test_abs: &Utf8Path,
) -> Result<Vec<(RepoPath, Observation)>> {
    #[cfg(unix)]
    {
        observations_at_mode(
            repo_root,
            adapter,
            test_abs,
            dir_stat_cache::now_unix_secs(),
            dir_stat_cache::readonly_plan_snapshot_mode(),
        )
    }
    #[cfg(not(unix))]
    {
        let project_dir = adapter.project_dir();
        let mut c = Collector::new(repo_root);
        // vci.toml is not a file input since 2.7.0: what of it a test runs
        // under is recorded as the `vci:config` external (ctx::CONFIG_EXTERNAL).
        match adapter.name() {
            "vitest" => {
                vitest_observations(&mut c, repo_root, adapter, test_abs)?;
            }
            "node-test" => {
                node_test_observations(&mut c, repo_root, adapter, test_abs)?;
            }
            "pytest" => {
                pytest_observations(&mut c, repo_root, project_dir, test_abs)?;
            }
            "go" => {
                go_observations(&mut c, repo_root, project_dir)?;
            }
            "cargo" => {
                cargo_observations(&mut c, repo_root, project_dir, test_abs)?;
            }
            "rails" => {
                let candidates = adapter.config_candidates_for(test_abs);
                rails_observations(&mut c, repo_root, project_dir, &candidates)?;
            }
            other => bail!("no global input rules for adapter {other:?}"),
        }
        Ok(c.out.into_iter().collect())
    }
}

#[cfg(all(unix, test))]
fn observations_at(
    repo_root: &Utf8Path,
    adapter: &dyn Adapter,
    test_abs: &Utf8Path,
    now_sec: i64,
) -> Result<Vec<(RepoPath, Observation)>> {
    observations_at_mode(repo_root, adapter, test_abs, now_sec, false)
}

#[cfg(unix)]
fn observations_at_mode(
    repo_root: &Utf8Path,
    adapter: &dyn Adapter,
    test_abs: &Utf8Path,
    now_sec: i64,
    snapshot_mode: bool,
) -> Result<Vec<(RepoPath, Observation)>> {
    let project_dir = adapter.project_dir();
    let test_dir = test_abs.parent();
    let is_vitest = adapter.name() == "vitest";
    let mut unkeyed_vitest_candidates: Option<Vec<Utf8PathBuf>> = None;
    let cache_key = match adapter.name() {
        "vitest" => {
            let cands = adapter.config_candidates();
            if let Some(td) = test_dir {
                Some(dir_stat_cache::ObsCacheKey::VitestBase {
                    repo_root: repo_root.to_owned(),
                    project_dir: project_dir.to_owned(),
                    test_dir: td.to_owned(),
                    config_candidates: cands,
                })
            } else {
                unkeyed_vitest_candidates = Some(cands);
                None
            }
        }
        "rails" => Some(dir_stat_cache::ObsCacheKey::Rails {
            repo_root: repo_root.to_owned(),
            project_dir: project_dir.to_owned(),
            candidates: adapter.config_candidates_for(test_abs),
        }),
        "go" => Some(dir_stat_cache::ObsCacheKey::Go {
            repo_root: repo_root.to_owned(),
            project_dir: project_dir.to_owned(),
        }),
        "pytest" => test_abs
            .starts_with(project_dir)
            .then_some(test_dir)
            .flatten()
            .map(|td| dir_stat_cache::ObsCacheKey::Pytest {
                repo_root: repo_root.to_owned(),
                project_dir: project_dir.to_owned(),
                test_dir: td.to_owned(),
            }),
        "cargo" => {
            let pkg = vci_adapter::unit_package_dir(test_abs);
            pkg.starts_with(project_dir)
                .then(|| dir_stat_cache::ObsCacheKey::Cargo {
                    repo_root: repo_root.to_owned(),
                    project_dir: project_dir.to_owned(),
                    pkg_dir: pkg,
                })
        }
        _ => None,
    };

    let finalize = |out: Vec<(RepoPath, Observation)>, has_snapshots: bool| {
        if is_vitest {
            finalize_vitest_snapshots(
                repo_root,
                adapter,
                test_abs,
                out,
                has_snapshots,
                now_sec,
                snapshot_mode,
            )
        } else {
            Ok(out)
        }
    };

    if let Some(ref key) = cache_key
        && let Some(hit) =
            dir_stat_cache::lookup_observations_entry_mode(key, now_sec, snapshot_mode)
    {
        return finalize(hit.obs.to_vec(), hit.test_dir_has_snapshots_entry);
    }

    let compute_uncached =
        |key_ref: Option<&dir_stat_cache::ObsCacheKey>| -> Result<(Collector<'_>, bool)> {
            let mut c = Collector::new_at_mode(repo_root, now_sec, is_vitest, snapshot_mode);
            if is_vitest {
                c = c.with_vitest_bridge_root(project_dir);
            }
            let mut test_dir_has_snapshots_entry = true;
            // vci.toml is not a file input since 2.7.0: what of it a test runs
            // under is recorded as the `vci:config` external (ctx::CONFIG_EXTERNAL).
            match adapter.name() {
                "vitest" => {
                    let cands = match key_ref {
                        Some(dir_stat_cache::ObsCacheKey::VitestBase {
                            config_candidates, ..
                        }) => config_candidates.as_slice(),
                        _ => unkeyed_vitest_candidates.as_deref().unwrap_or(&[]),
                    };
                    test_dir_has_snapshots_entry =
                        vitest_base_observations(&mut c, repo_root, project_dir, cands, test_dir)?;
                }
                "node-test" => {
                    node_test_observations(&mut c, repo_root, adapter, test_abs)?;
                }
                "pytest" => {
                    pytest_observations(&mut c, repo_root, project_dir, test_abs)?;
                }
                "go" => {
                    go_observations(&mut c, repo_root, project_dir)?;
                }
                "cargo" => {
                    cargo_observations(&mut c, repo_root, project_dir, test_abs)?;
                }
                "rails" => {
                    let cands = match key_ref {
                        Some(dir_stat_cache::ObsCacheKey::Rails { candidates, .. }) => {
                            candidates.as_slice()
                        }
                        _ => &[],
                    };
                    rails_observations(&mut c, repo_root, project_dir, cands)?;
                }
                other => bail!("no global input rules for adapter {other:?}"),
            }
            Ok((c, test_dir_has_snapshots_entry))
        };

    if let Some(key) = cache_key {
        let mut leader_uncached: Option<(Vec<(RepoPath, Observation)>, bool)> = None;
        let mut leader_err: Option<anyhow::Error> = None;
        let lookup =
            || dir_stat_cache::lookup_observations_entry_mode(&key, now_sec, snapshot_mode);
        let sf_epoch = if snapshot_mode { 0 } else { now_sec };
        let sf_res = dir_stat_cache::obs_sf().run_or_wait((key.clone(), sf_epoch), lookup, || {
            match compute_uncached(Some(&key)) {
                Ok((c, has_snapshots)) => {
                    let out: Vec<(RepoPath, Observation)> = c.out.into_iter().collect();
                    let live_dirs = c
                        .obs_cacheable
                        .then(|| c.dir_cache.all_non_racy_dir_fps())
                        .flatten();
                    if let Some(dirs) = live_dirs {
                        Some(dir_stat_cache::store_observations_entry(
                            key.clone(),
                            dirs,
                            c.direct_file_deps,
                            true,
                            &out,
                            has_snapshots,
                        ))
                    } else if snapshot_mode {
                        Some(dir_stat_cache::store_observations_entry(
                            key.clone(),
                            Vec::new(),
                            Vec::new(),
                            false,
                            &out,
                            has_snapshots,
                        ))
                    } else {
                        leader_uncached = Some((out, has_snapshots));
                        None
                    }
                }
                Err(e) => {
                    leader_err = Some(e);
                    None
                }
            }
        });
        if let Some(hit) = sf_res {
            return finalize(hit.obs.to_vec(), hit.test_dir_has_snapshots_entry);
        }
        if let Some((out, has_snapshots)) = leader_uncached {
            return finalize(out, has_snapshots);
        }
        if let Some(e) = leader_err {
            return Err(e);
        }
        // Waiter observed a non-cacheable (racy/symlink) or errored leader;
        // compute fail-closed for this caller.
        let (c, has_snapshots) = compute_uncached(Some(&key))?;
        let out: Vec<(RepoPath, Observation)> = c.out.into_iter().collect();
        return finalize(out, has_snapshots);
    }

    let (c, has_snapshots) = compute_uncached(None)?;
    let out: Vec<(RepoPath, Observation)> = c.out.into_iter().collect();
    finalize(out, has_snapshots)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_repo() -> (tempfile::TempDir, Utf8PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        (t, root)
    }

    fn write(root: &Utf8Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn find<'a>(obs: &'a [(RepoPath, Observation)], p: &str) -> Option<&'a Observation> {
        obs.iter().find(|(rp, _)| rp.as_str() == p).map(|(_, o)| o)
    }

    /// Regression: a config literal that names a directory (the common
    /// `new URL('./src', import.meta.url)` alias) made every new file under it
    /// invalidate every attestation. Directories are not global inputs.
    #[test]
    fn config_directory_literal_is_not_a_listing() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "vitest.config.ts",
            "export default { resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } }, test: { setupFiles: ['./setup'] } };\n",
        );
        write(&root, "setup.ts", "export {};\n");
        write(&root, "src/a.ts", "export {};\n");
        write(&root, "src/a.test.ts", "export {};\n");
        let adapter = vci_adapter::VitestAdapter::new(&root);
        let obs = observations(&root, &adapter, &root.join("src/a.test.ts")).unwrap();
        assert_eq!(find(&obs, "setup.ts"), Some(&Observation::Read));
        assert_eq!(find(&obs, "src"), None, "{obs:?}");
    }

    /// Regression: `extends` naming a package that is a workspace symlink
    /// into the repository was assumed to be covered by the lockfile.
    #[cfg(unix)]
    #[test]
    fn tsconfig_extends_into_a_workspace_package_is_followed() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "tsconfig.json",
            r#"{ "extends": ["@me/tsconfig/base.json", "@me/tsconfig", "@ext/tsconfig/x.json"] }"#,
        );
        write(
            &root,
            "packages/tsconfig/base.json",
            r#"{ "extends": "./inner.json" }"#,
        );
        write(&root, "packages/tsconfig/inner.json", "{}");
        write(&root, "packages/tsconfig/tsconfig.json", "{}");
        write(
            &root,
            "packages/tsconfig/package.json",
            r#"{"name":"@me/tsconfig"}"#,
        );
        // A real (non-workspace) package: covered by the lockfile, not recorded.
        write(&root, "node_modules/@ext/tsconfig/x.json", "{}");
        std::fs::create_dir_all(root.join("node_modules/@me")).unwrap();
        std::os::unix::fs::symlink(
            "../../packages/tsconfig",
            root.join("node_modules/@me/tsconfig"),
        )
        .unwrap();
        write(&root, "src/a.test.ts", "export {};\n");
        let adapter = vci_adapter::VitestAdapter::new(&root);
        let obs = observations(&root, &adapter, &root.join("src/a.test.ts")).unwrap();
        for p in [
            "packages/tsconfig/base.json",
            "packages/tsconfig/inner.json",
            "packages/tsconfig/tsconfig.json",
        ] {
            assert_eq!(find(&obs, p), Some(&Observation::Read), "{p}: {obs:?}");
        }
        assert!(
            !obs.iter()
                .any(|(p, _)| p.as_str().starts_with("node_modules/")),
            "{obs:?}"
        );
    }

    #[test]
    fn pytest_global_inputs() {
        let (_t, root) = tmp_repo();
        write(&root, "py/pyproject.toml", "[tool.pytest.ini_options]\n");
        write(&root, "py/uv.lock", "version = 1\n");
        write(&root, "py/tests/conftest.py", "\n");
        write(&root, "py/tests/unit/test_x.py", "\n");
        write(&root, "py/conftest.py", "\n");
        let adapter = vci_adapter::PytestAdapter::new(&root.join("py"));
        let obs = observations(&root, &adapter, &root.join("py/tests/unit/test_x.py")).unwrap();
        for (p, want) in [
            ("py/pyproject.toml", Observation::Read),
            ("py/uv.lock", Observation::Read),
            ("py/.python-version", Observation::Probe),
            ("pyproject.toml", Observation::Probe),
            ("uv.lock", Observation::Probe),
            ("py/tests/conftest.py", Observation::Read),
            ("py/conftest.py", Observation::Read),
            ("py/tests/unit/conftest.py", Observation::Probe),
            ("py/tests/unit/pytest.ini", Observation::Probe),
            ("py/tests/setup.cfg", Observation::Probe),
            ("py/tox.ini", Observation::Probe),
        ] {
            assert_eq!(find(&obs, p), Some(&want), "{p}: {obs:?}");
        }
        // Nothing of the Vitest rules (package.json, tsconfig) and nothing
        // above the project dir for pytest config / conftest.
        assert_eq!(find(&obs, "py/package.json"), None);
        assert_eq!(find(&obs, "py/tests/unit/tsconfig.json"), None);
        assert_eq!(find(&obs, "conftest.py"), None);
    }

    #[test]
    fn go_global_inputs() {
        let (_t, root) = tmp_repo();
        write(&root, "go.work", "go 1.25.0\nuse ./svc\n");
        write(&root, "svc/go.mod", "module example.com/svc\n");
        write(&root, "svc/go.sum", "");
        write(&root, "svc/b/b_test.go", "package b\n");
        let adapter = vci_adapter::GoAdapter::new(&root.join("svc"));
        let obs = observations(&root, &adapter, &root.join("svc/b")).unwrap();
        for (p, want) in [
            ("svc/go.mod", Observation::Read),
            ("svc/go.sum", Observation::Read),
            ("svc/go.work", Observation::Probe),
            ("svc/go.work.sum", Observation::Probe),
            ("go.work", Observation::Read),
            ("go.mod", Observation::Probe),
            ("svc/vendor/modules.txt", Observation::Probe),
        ] {
            assert_eq!(find(&obs, p), Some(&want), "{p}: {obs:?}");
        }
        assert_eq!(find(&obs, "svc/package.json"), None);
    }

    #[test]
    fn cargo_global_inputs() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "rs/Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\"]\n",
        );
        write(&root, "rs/Cargo.lock", "version = 4\n");
        write(&root, "rs/crates/a/Cargo.toml", "[package]\nname = \"a\"\n");
        write(&root, "rs/.cargo/config.toml", "[build]\n");
        write(
            &root,
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.96.0\"\n",
        );
        let adapter = vci_adapter::CargoAdapter::new(&root.join("rs"));
        let obs = observations(&root, &adapter, &root.join("rs/crates/a#lib")).unwrap();
        for (p, want) in [
            ("rs/crates/a/Cargo.toml", Observation::Read),
            ("rs/crates/Cargo.toml", Observation::Probe),
            ("rs/Cargo.toml", Observation::Read),
            ("Cargo.toml", Observation::Probe),
            ("rs/Cargo.lock", Observation::Read),
            ("Cargo.lock", Observation::Probe),
            ("rs/.cargo/config.toml", Observation::Read),
            ("rs/.cargo/config", Observation::Probe),
            ("rust-toolchain.toml", Observation::Read),
            ("rs/rust-toolchain", Observation::Probe),
        ] {
            assert_eq!(find(&obs, p), Some(&want), "{p}: {obs:?}");
        }
        assert_eq!(find(&obs, "rs/crates/a/Cargo.lock"), None);
    }

    #[test]
    fn rails_global_inputs() {
        let (_t, root) = tmp_repo();
        write(&root, ".tool-versions", "ruby 3.4.9\n");
        write(&root, "app/Gemfile", "source \"https://rubygems.org\"\n");
        write(&root, "app/Gemfile.lock", "GEM\n");
        write(&root, "app/.ruby-version", "3.4.9\n");
        write(&root, "app/bin/rails", "");
        write(&root, "app/config/application.rb", "");
        write(&root, "app/test/test_helper.rb", "");
        write(&root, "app/test/models/b_test.rb", "");
        let adapter = vci_adapter::RailsAdapter::new(&root.join("app"));
        let obs = observations(&root, &adapter, &root.join("app/test/models/b_test.rb")).unwrap();
        for (p, want) in [
            ("app/Gemfile", Observation::Read),
            ("app/Gemfile.lock", Observation::Read),
            ("app/gems.rb", Observation::Probe),
            ("app/.ruby-version", Observation::Read),
            ("app/bin/rails", Observation::Read),
            ("app/config/application.rb", Observation::Read),
            ("app/config/environments/test.rb", Observation::Probe),
            ("app/test/test_helper.rb", Observation::Read),
            (".tool-versions", Observation::Read),
            (".ruby-version", Observation::Probe),
            ("app/mise.toml", Observation::Probe),
        ] {
            assert_eq!(find(&obs, p), Some(&want), "{p}: {obs:?}");
        }
        assert_eq!(
            find(&obs, "Gemfile.lock"),
            None,
            "only the project's bundle"
        );
    }

    /// Regression: a postinstall (patch-package) that changes an installed
    /// package's code from `patches/` is identified by version only, so the
    /// patches are a global input of every node:test file.
    #[test]
    fn node_test_patches_are_global_inputs() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "package.json",
            r#"{"scripts":{"postinstall":"patch-package"}}"#,
        );
        write(&root, "patches/ms+2.1.3.patch", "--- a\n+++ b\n");
        write(
            &root,
            "web/package.json",
            r#"{"scripts":{"test":"node --test"}}"#,
        );
        let adapter = vci_adapter::NodeTestAdapter::new(&root.join("web"));
        let obs = observations(&root, &adapter, &root.join("web/a.test.mjs")).unwrap();
        assert_eq!(
            find(&obs, "patches"),
            Some(&Observation::ReadDir),
            "{obs:?}"
        );
        assert_eq!(
            find(&obs, "patches/ms+2.1.3.patch"),
            Some(&Observation::Read)
        );
        assert_eq!(find(&obs, "web/patches"), Some(&Observation::Probe));
    }

    #[test]
    fn finds_relative_literals() {
        let src = r#"import a from "./a"; import b from '../b.js'; const g = "./src/**"; const t = `./x-${n}`; x("react")"#;
        assert_eq!(relative_literals(src), ["./a", "../b.js"]);
    }

    #[test]
    fn rails_version_marker_cache_invalidates_on_create_edit_delete_and_symlinks() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "demo/app/Gemfile",
            "source \"https://rubygems.org\"\n",
        );
        write(&root, "demo/app/Gemfile.lock", "GEM\n");
        write(&root, "demo/app/bin/rails", "");
        write(&root, "demo/app/config/application.rb", "");
        write(&root, "demo/app/test/test_helper.rb", "");
        write(&root, "demo/app/test/models/a_test.rb", "");
        write(&root, "demo/app/test/models/b_test.rb", "");

        let app = root.join("demo/app");
        let demo = root.join("demo");
        let test_a = app.join("test/models/a_test.rb");
        let test_b = app.join("test/models/b_test.rb");
        let adapter = vci_adapter::RailsAdapter::new(&app);

        // Fresh temp dirs are within the 1s racy window and must not be cached across calls.
        let obs0 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs0, "demo/.ruby-version"), Some(&Observation::Probe));
        assert_eq!(find(&obs0, "demo/.mise.toml"), Some(&Observation::Probe));
        assert_eq!(find(&obs0, ".mise/config.toml"), Some(&Observation::Probe));
        #[cfg(unix)]
        assert!(!dir_stat_cache::is_cached(demo.as_std_path()));

        // Same-second creation, editing, and deletion of `.ruby-version`,
        // `.mise.toml`, and nested `.mise/config.toml` must be observed immediately.
        write(&root, "demo/.ruby-version", "3.4.9\n");
        write(&root, "demo/.mise.toml", "[tools]\nruby = \"3.4.9\"\n");
        write(&root, ".mise/config.toml", "[tools]\nruby = \"3.4.9\"\n");
        let obs1 = observations(&root, &adapter, &test_b).unwrap();
        assert_eq!(find(&obs1, "demo/.ruby-version"), Some(&Observation::Read));
        assert_eq!(find(&obs1, "demo/.mise.toml"), Some(&Observation::Read));
        assert_eq!(find(&obs1, ".mise/config.toml"), Some(&Observation::Read));

        // Editing content preserves `Read`; deleting immediately flips to `Probe`.
        write(&root, "demo/.ruby-version", "3.4.8\n");
        std::fs::remove_file(demo.join(".mise.toml")).unwrap();
        std::fs::remove_file(root.join(".mise/config.toml")).unwrap();
        let obs2 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs2, "demo/.ruby-version"), Some(&Observation::Read));
        assert_eq!(find(&obs2, "demo/.mise.toml"), Some(&Observation::Probe));
        assert_eq!(find(&obs2, ".mise/config.toml"), Some(&Observation::Probe));

        std::fs::remove_file(demo.join(".ruby-version")).unwrap();
        let obs3 = observations(&root, &adapter, &test_b).unwrap();
        assert_eq!(find(&obs3, "demo/.ruby-version"), Some(&Observation::Probe));

        // Also test the populated non-racy cache path: seed the cache with a
        // future `now_sec` so `demo/` is cached, verify cache presence, then
        // create and delete `.ruby-version` and `.mise.toml` and confirm live
        // `observations()` immediately invalidates on changed parent-dir stat.
        #[cfg(unix)]
        {
            let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);
            assert!(dir_stat_cache::listing_at(demo.as_std_path(), future_now).is_some());
            assert!(dir_stat_cache::is_cached(demo.as_std_path()));

            write(&root, "demo/.ruby-version", "3.4.9\n");
            write(&root, "demo/.mise.toml", "[tools]\n");
            let obs4 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(find(&obs4, "demo/.ruby-version"), Some(&Observation::Read));
            assert_eq!(find(&obs4, "demo/.mise.toml"), Some(&Observation::Read));

            std::fs::remove_file(demo.join(".ruby-version")).unwrap();
            std::fs::remove_file(demo.join(".mise.toml")).unwrap();
            let obs5 = observations(&root, &adapter, &test_b).unwrap();
            assert_eq!(find(&obs5, "demo/.ruby-version"), Some(&Observation::Probe));
            assert_eq!(find(&obs5, "demo/.mise.toml"), Some(&Observation::Probe));

            // Dangling symlink must fail closed to live `abs.exists()` (`Probe`),
            // and creating its external target must immediately flip it to `Read`
            // even while `demo/`'s listing is cached!
            let external_target = root.join("external_ruby_ver");
            std::os::unix::fs::symlink(&external_target, demo.join(".ruby-version")).unwrap();
            assert!(dir_stat_cache::listing_at(demo.as_std_path(), future_now).is_some());
            assert!(dir_stat_cache::is_cached(demo.as_std_path()));
            let obs6 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(find(&obs6, "demo/.ruby-version"), Some(&Observation::Probe));

            std::fs::write(&external_target, "3.4.9\n").unwrap();
            let obs7 = observations(&root, &adapter, &test_b).unwrap();
            assert_eq!(find(&obs7, "demo/.ruby-version"), Some(&Observation::Read));

            std::fs::remove_file(&external_target).unwrap();
            let obs8 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(find(&obs8, "demo/.ruby-version"), Some(&Observation::Probe));
        }
    }

    #[test]
    fn cargo_dir_stat_cache_hits_invalidation_racy_and_symlinks() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "demo/rs/Cargo.toml",
            "[workspace]\nmembers = [\"a\", \"b\"]\n",
        );
        write(&root, "demo/rs/Cargo.lock", "version = 4\n");
        write(&root, "demo/rs/a/Cargo.toml", "[package]\nname = \"a\"\n");
        write(&root, "demo/rs/b/Cargo.toml", "[package]\nname = \"b\"\n");

        let rs = root.join("demo/rs");
        let demo = root.join("demo");
        let unit_a = rs.join("a#lib");
        let unit_b = rs.join("b#lib");
        let adapter = vci_adapter::CargoAdapter::new(&rs);

        // Fresh temp dirs are racy and must not be cached across calls.
        let obs0 = observations(&root, &adapter, &unit_a).unwrap();
        assert_eq!(find(&obs0, "demo/rs/Cargo.toml"), Some(&Observation::Read));
        assert_eq!(find(&obs0, "demo/rs/Cargo.lock"), Some(&Observation::Read));
        assert_eq!(
            find(&obs0, "demo/rs/.cargo/config.toml"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&obs0, "demo/rust-toolchain.toml"),
            Some(&Observation::Probe)
        );
        #[cfg(unix)]
        {
            assert!(!dir_stat_cache::is_cached(rs.as_std_path()));
            assert!(!dir_stat_cache::is_cached(demo.as_std_path()));
        }

        // Same-second creation and deletion of `.cargo/config.toml` and
        // `rust-toolchain.toml` must be observed immediately.
        write(&root, "demo/rs/.cargo/config.toml", "[build]\n");
        write(&root, "demo/rust-toolchain.toml", "[toolchain]\n");
        let obs1 = observations(&root, &adapter, &unit_b).unwrap();
        assert_eq!(
            find(&obs1, "demo/rs/.cargo/config.toml"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&obs1, "demo/rs/.cargo/config"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&obs1, "demo/rust-toolchain.toml"),
            Some(&Observation::Read)
        );

        std::fs::remove_file(rs.join(".cargo/config.toml")).unwrap();
        std::fs::remove_file(demo.join("rust-toolchain.toml")).unwrap();
        let obs2 = observations(&root, &adapter, &unit_a).unwrap();
        assert_eq!(
            find(&obs2, "demo/rs/.cargo/config.toml"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&obs2, "demo/rust-toolchain.toml"),
            Some(&Observation::Probe)
        );

        #[cfg(unix)]
        {
            let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);
            let s1 = dir_stat_cache::listing_at(rs.as_std_path(), future_now).unwrap();
            let s2 = dir_stat_cache::listing_at(rs.as_std_path(), future_now).unwrap();
            assert!(Arc::ptr_eq(&s1, &s2), "non-racy dir must hit cache");
            assert!(dir_stat_cache::is_cached(rs.as_std_path()));

            // Symlinked `.cargo/config.toml` and symlinked `.cargo` dir fail
            // closed to live `abs.exists()` even while `rs/` is cached.
            let ext_cfg = root.join("external_cargo_cfg");
            std::os::unix::fs::symlink(&ext_cfg, rs.join(".cargo/config.toml")).unwrap();
            assert!(dir_stat_cache::listing_at(rs.as_std_path(), future_now).is_some());
            assert!(
                dir_stat_cache::listing_at(rs.join(".cargo").as_std_path(), future_now).is_some()
            );
            let obs3 = observations(&root, &adapter, &unit_a).unwrap();
            assert_eq!(
                find(&obs3, "demo/rs/.cargo/config.toml"),
                Some(&Observation::Probe)
            );

            std::fs::write(&ext_cfg, "[build]\n").unwrap();
            let obs4 = observations(&root, &adapter, &unit_b).unwrap();
            assert_eq!(
                find(&obs4, "demo/rs/.cargo/config.toml"),
                Some(&Observation::Read)
            );

            std::fs::remove_file(&ext_cfg).unwrap();
            let obs5 = observations(&root, &adapter, &unit_a).unwrap();
            assert_eq!(
                find(&obs5, "demo/rs/.cargo/config.toml"),
                Some(&Observation::Probe)
            );

            // Regular file where `.cargo` dir would be must report Probe for `.cargo/config.toml`.
            std::fs::remove_dir_all(rs.join(".cargo")).unwrap();
            write(&root, "demo/rs/.cargo", "not a dir\n");
            let obs6 = observations(&root, &adapter, &unit_a).unwrap();
            assert_eq!(
                find(&obs6, "demo/rs/.cargo/config.toml"),
                Some(&Observation::Probe)
            );
        }
    }

    #[test]
    fn pytest_dir_stat_cache_hits_invalidation_racy_and_symlinks() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "demo/py/pyproject.toml",
            "[project]\nname = \"py\"\n",
        );
        write(&root, "demo/py/uv.lock", "version = 1\n");
        write(&root, "demo/py/tests/test_a.py", "def test_a(): pass\n");
        write(&root, "demo/py/tests/test_b.py", "def test_b(): pass\n");

        let py = root.join("demo/py");
        let tests_dir = py.join("tests");
        let test_a = tests_dir.join("test_a.py");
        let test_b = tests_dir.join("test_b.py");
        let adapter = vci_adapter::PytestAdapter::new(&py);

        let obs0 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs0, "demo/py/uv.toml"), Some(&Observation::Probe));
        assert_eq!(
            find(&obs0, "demo/py/tests/conftest.py"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&obs0, "demo/py/tests/pytest.toml"),
            Some(&Observation::Probe)
        );
        #[cfg(unix)]
        {
            assert!(!dir_stat_cache::is_cached(py.as_std_path()));
            assert!(!dir_stat_cache::is_cached(tests_dir.as_std_path()));
        }

        // Same-second create & delete must be observed immediately.
        write(&root, "demo/py/uv.toml", "");
        write(&root, "demo/py/tests/conftest.py", "");
        write(&root, "demo/py/tests/pytest.toml", "");
        let obs1 = observations(&root, &adapter, &test_b).unwrap();
        assert_eq!(find(&obs1, "demo/py/uv.toml"), Some(&Observation::Read));
        assert_eq!(
            find(&obs1, "demo/py/tests/conftest.py"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&obs1, "demo/py/tests/pytest.toml"),
            Some(&Observation::Read)
        );

        std::fs::remove_file(py.join("uv.toml")).unwrap();
        std::fs::remove_file(tests_dir.join("conftest.py")).unwrap();
        std::fs::remove_file(tests_dir.join("pytest.toml")).unwrap();
        let obs2 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs2, "demo/py/uv.toml"), Some(&Observation::Probe));
        assert_eq!(
            find(&obs2, "demo/py/tests/conftest.py"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&obs2, "demo/py/tests/pytest.toml"),
            Some(&Observation::Probe)
        );

        #[cfg(unix)]
        {
            let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);
            let s1 = dir_stat_cache::listing_at(tests_dir.as_std_path(), future_now).unwrap();
            let s2 = dir_stat_cache::listing_at(tests_dir.as_std_path(), future_now).unwrap();
            assert!(Arc::ptr_eq(&s1, &s2));

            let ext_conftest = root.join("external_conftest.py");
            std::os::unix::fs::symlink(&ext_conftest, tests_dir.join("conftest.py")).unwrap();
            assert!(dir_stat_cache::listing_at(tests_dir.as_std_path(), future_now).is_some());
            let obs3 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(
                find(&obs3, "demo/py/tests/conftest.py"),
                Some(&Observation::Probe)
            );

            std::fs::write(&ext_conftest, "# conftest\n").unwrap();
            let obs4 = observations(&root, &adapter, &test_b).unwrap();
            assert_eq!(
                find(&obs4, "demo/py/tests/conftest.py"),
                Some(&Observation::Read)
            );

            std::fs::remove_file(&ext_conftest).unwrap();
            let obs5 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(
                find(&obs5, "demo/py/tests/conftest.py"),
                Some(&Observation::Probe)
            );
        }
    }

    #[test]
    fn go_dir_stat_cache_hits_invalidation_racy_and_vendor_filter() {
        let (_t, root) = tmp_repo();
        write(&root, "demo/go/go.mod", "module example.com/go\n");
        write(&root, "demo/go/go.sum", "");
        write(&root, "demo/go/a/a_test.go", "package a\n");

        let go = root.join("demo/go");
        let pkg_a = go.join("a");
        let adapter = vci_adapter::GoAdapter::new(&go);

        let obs0 = observations(&root, &adapter, &pkg_a).unwrap();
        assert_eq!(find(&obs0, "demo/go/go.mod"), Some(&Observation::Read));
        assert_eq!(find(&obs0, "demo/go.work"), Some(&Observation::Probe));
        assert_eq!(
            find(&obs0, "demo/go/vendor/modules.txt"),
            Some(&Observation::Probe)
        );
        #[cfg(unix)]
        assert!(!dir_stat_cache::is_cached(go.as_std_path()));

        // Create `vendor/modules.txt` and `demo/go.work`, verify immediate Read,
        // and verify `vendor/` is never read_dir-cached by `dir_stat_cache`.
        write(&root, "demo/go/vendor/modules.txt", "# modules\n");
        write(&root, "demo/go.work", "go 1.26.0\n");
        let obs1 = observations(&root, &adapter, &pkg_a).unwrap();
        assert_eq!(
            find(&obs1, "demo/go/vendor/modules.txt"),
            Some(&Observation::Read)
        );
        assert_eq!(find(&obs1, "demo/go.work"), Some(&Observation::Read));
        #[cfg(unix)]
        assert!(
            !dir_stat_cache::is_cached(go.join("vendor").as_std_path()),
            "vendor/ must not be read_dir-cached"
        );

        std::fs::remove_file(go.join("vendor/modules.txt")).unwrap();
        std::fs::remove_file(root.join("demo/go.work")).unwrap();
        let obs2 = observations(&root, &adapter, &pkg_a).unwrap();
        assert_eq!(
            find(&obs2, "demo/go/vendor/modules.txt"),
            Some(&Observation::Probe)
        );
        assert_eq!(find(&obs2, "demo/go.work"), Some(&Observation::Probe));

        #[cfg(unix)]
        {
            let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);
            let s1 = dir_stat_cache::listing_at(go.as_std_path(), future_now).unwrap();
            let s2 = dir_stat_cache::listing_at(go.as_std_path(), future_now).unwrap();
            assert!(Arc::ptr_eq(&s1, &s2));

            let ext_work = root.join("external_go_work");
            std::os::unix::fs::symlink(&ext_work, go.join("go.work")).unwrap();
            assert!(dir_stat_cache::listing_at(go.as_std_path(), future_now).is_some());
            let obs3 = observations(&root, &adapter, &pkg_a).unwrap();
            assert_eq!(find(&obs3, "demo/go/go.work"), Some(&Observation::Probe));

            std::fs::write(&ext_work, "go 1.26.0\n").unwrap();
            let obs4 = observations(&root, &adapter, &pkg_a).unwrap();
            assert_eq!(find(&obs4, "demo/go/go.work"), Some(&Observation::Read));
        }
    }

    #[test]
    fn vitest_dir_stat_cache_and_config_read_cache_invalidation() {
        let (_t, root) = tmp_repo();
        write(&root, "package.json", r#"{"name":"web"}"#);
        write(
            &root,
            "vitest.config.ts",
            "export default { test: { setupFiles: ['./setup'] } };\n",
        );
        write(&root, "setup.ts", "export {};\n");
        write(&root, "tsconfig.json", r#"{ "extends": "./base.json" }"#);
        write(&root, "base.json", "{}");
        write(&root, "src/a.test.ts", "export {};\n");
        write(&root, "src/b.test.ts", "export {};\n");

        let adapter = vci_adapter::VitestAdapter::new(&root);
        let test_a = root.join("src/a.test.ts");
        let test_b = root.join("src/b.test.ts");
        let cfg = root.join("vitest.config.ts");
        let ts = root.join("tsconfig.json");

        // Fresh temp files/dirs are racy: not cached across calls.
        let obs0 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs0, "setup.ts"), Some(&Observation::Read));
        assert_eq!(find(&obs0, "base.json"), Some(&Observation::Read));
        assert_eq!(find(&obs0, "pnpm-lock.yaml"), Some(&Observation::Probe));
        assert_eq!(
            find(&obs0, "src/__snapshots__/a.test.ts.snap"),
            Some(&Observation::Probe)
        );
        #[cfg(unix)]
        {
            assert!(!dir_stat_cache::is_cached(root.as_std_path()));
            assert!(!dir_stat_cache::is_config_refs_cached(cfg.as_std_path()));
            assert!(!dir_stat_cache::is_tsconfig_cached(ts.as_std_path()));
        }

        // Same-second edits to vitest.config.ts, tsconfig.json, lockfile, and snapshot
        // must be reflected immediately.
        write(&root, "other.ts", "export {};\n");
        write(&root, "base2.json", "{}");
        write(
            &root,
            "vitest.config.ts",
            "export default { test: { setupFiles: ['./other'] } };\n",
        );
        write(&root, "tsconfig.json", r#"{ "extends": "./base2.json" }"#);
        write(&root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
        write(&root, "src/__snapshots__/a.test.ts.snap", "// snap\n");
        let obs1 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs1, "other.ts"), Some(&Observation::Read));
        assert_eq!(find(&obs1, "setup.ts"), None);
        assert_eq!(find(&obs1, "base2.json"), Some(&Observation::Read));
        assert_eq!(find(&obs1, "base.json"), None);
        assert_eq!(find(&obs1, "pnpm-lock.yaml"), Some(&Observation::Read));
        assert_eq!(
            find(&obs1, "src/__snapshots__/a.test.ts.snap"),
            Some(&Observation::Read)
        );

        #[cfg(unix)]
        {
            // Non-racy cache hit verification for both config_refs and tsconfig caches,
            // plus invalidation when file fingerprint (`len`/`mtime`/`ctime`) changes.
            let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);
            let l1 = dir_stat_cache::read_relative_literals(cfg.as_std_path(), future_now).unwrap();
            let l2 = dir_stat_cache::read_relative_literals(cfg.as_std_path(), future_now).unwrap();
            assert!(Arc::ptr_eq(&l1, &l2), "non-racy config_refs must hit cache");
            assert!(dir_stat_cache::is_config_refs_cached(cfg.as_std_path()));

            let t1 = dir_stat_cache::read_tsconfig_extends(&ts, future_now).unwrap();
            let t2 = dir_stat_cache::read_tsconfig_extends(&ts, future_now).unwrap();
            assert!(Arc::ptr_eq(&t1, &t2), "non-racy tsconfig must hit cache");
            assert!(dir_stat_cache::is_tsconfig_cached(ts.as_std_path()));

            // Mutate contents (different length guarantees immediate FileFingerprint mismatch).
            write(
                &root,
                "vitest.config.ts",
                "export default { test: { setupFiles: ['./setup', './other'] } };\n",
            );
            write(
                &root,
                "tsconfig.json",
                r#"{ "extends": ["./base.json", "./base2.json"] }"#,
            );
            let l3 = dir_stat_cache::read_relative_literals(cfg.as_std_path(), future_now).unwrap();
            assert!(!Arc::ptr_eq(&l2, &l3));
            assert_eq!(l3.as_ref(), ["./setup", "./other"]);

            let t3 = dir_stat_cache::read_tsconfig_extends(&ts, future_now).unwrap();
            assert!(!Arc::ptr_eq(&t2, &t3));
            assert_eq!(t3.as_ref(), ["./base.json", "./base2.json"]);

            let obs2 = observations(&root, &adapter, &test_b).unwrap();
            assert_eq!(find(&obs2, "setup.ts"), Some(&Observation::Read));
            assert_eq!(find(&obs2, "other.ts"), Some(&Observation::Read));
            assert_eq!(find(&obs2, "base.json"), Some(&Observation::Read));
            assert_eq!(find(&obs2, "base2.json"), Some(&Observation::Read));
            assert_eq!(
                find(&obs2, "src/__snapshots__/b.test.ts.snap"),
                Some(&Observation::Probe)
            );
        }
    }

    #[test]
    fn node_test_dir_stat_cache_patches_and_symlinks() {
        let (_t, root) = tmp_repo();
        write(&root, "package.json", r#"{"name":"root"}"#);
        write(
            &root,
            "web/package.json",
            r#"{"scripts":{"test":"node --test"}}"#,
        );
        write(&root, "web/a.test.mjs", "");

        let web = root.join("web");
        let test_a = web.join("a.test.mjs");
        let adapter = vci_adapter::NodeTestAdapter::new(&web);

        let obs0 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs0, "patches"), Some(&Observation::Probe));
        assert_eq!(find(&obs0, "web/patches"), Some(&Observation::Probe));
        assert_eq!(
            find(&obs0, "web/a.test.mjs.snapshot"),
            Some(&Observation::Probe)
        );

        // Creating a patches directory must switch from Probe to ReadDir + Read.
        write(&root, "web/patches/pkg+1.0.0.patch", "--- a\n+++ b\n");
        let obs1 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs1, "web/patches"), Some(&Observation::ReadDir));
        assert_eq!(
            find(&obs1, "web/patches/pkg+1.0.0.patch"),
            Some(&Observation::Read)
        );

        // Replacing patches directory with a regular file flips it to Read (not ReadDir).
        std::fs::remove_dir_all(web.join("patches")).unwrap();
        write(&root, "web/patches", "file\n");
        let obs2 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs2, "web/patches"), Some(&Observation::Read));

        // Deleting flips back to Probe.
        std::fs::remove_file(web.join("patches")).unwrap();
        let obs3 = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(find(&obs3, "web/patches"), Some(&Observation::Probe));

        #[cfg(unix)]
        {
            // Symlink at `patches` is NOT traversed as ReadDir (matching symlink_metadata):
            // dangling -> Probe, live -> Read, even when parent dir is cached.
            let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);
            let ext_patches = root.join("external_patches");
            std::os::unix::fs::symlink(&ext_patches, web.join("patches")).unwrap();
            assert!(dir_stat_cache::listing_at(web.as_std_path(), future_now).is_some());
            let obs4 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(find(&obs4, "web/patches"), Some(&Observation::Probe));

            std::fs::create_dir_all(&ext_patches).unwrap();
            let obs5 = observations(&root, &adapter, &test_a).unwrap();
            assert_eq!(find(&obs5, "web/patches"), Some(&Observation::Read));
        }
    }

    #[cfg(unix)]
    #[test]
    fn dir_and_config_singleflight_coalesce_parallel_misses() {
        let (_t, root) = tmp_repo();
        write(&root, "package.json", r#"{"name":"web"}"#);
        write(
            &root,
            "vitest.config.ts",
            "export default { test: { setupFiles: ['./setup'] } };\n",
        );
        write(&root, "setup.ts", "export {};\n");
        let cfg = root.join("vitest.config.ts");
        let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let b = Arc::clone(&barrier);
            let dir_p = root.as_std_path().to_path_buf();
            let cfg_p = cfg.as_std_path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                b.wait();
                let snap = dir_stat_cache::listing_at(&dir_p, future_now).unwrap();
                let lits = dir_stat_cache::read_relative_literals(&cfg_p, future_now).unwrap();
                (snap, lits)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let (first_snap, first_lits) = &results[0];
        for (snap, lits) in &results[1..] {
            assert!(
                Arc::ptr_eq(first_snap, snap),
                "all parallel threads must share coalesced dir snapshot"
            );
            assert!(
                Arc::ptr_eq(first_lits, lits),
                "all parallel threads must share coalesced config_refs"
            );
        }
        assert_eq!(first_lits.as_ref(), ["./setup"]);
    }

    #[cfg(unix)]
    #[test]
    fn shared_ancestor_and_observations_cache_hits_and_invalidation() {
        let (_t, root) = tmp_repo();
        write(
            &root,
            "demo/rails-app/Gemfile",
            "source \"https://rubygems.org\"\n",
        );
        write(&root, "demo/rails-app/Gemfile.lock", "GEM\n");
        write(
            &root,
            "demo/rspec-app/Gemfile",
            "source \"https://rubygems.org\"\ngem \"rspec-rails\"\n",
        );
        write(
            &root,
            "demo/rspec-app/Gemfile.lock",
            "GEM\n  specs:\n    rspec-core (3.13.0)\n    rspec-rails (7.1.0)\n",
        );
        for app in ["demo/rails-app", "demo/rspec-app"] {
            write(&root, &format!("{app}/bin/rails"), "#!/usr/bin/env ruby\n");
            write(&root, &format!("{app}/config/application.rb"), "");
            write(&root, &format!("{app}/config/environments/test.rb"), "");
        }
        write(&root, "demo/rails-app/test/test_helper.rb", "");
        write(&root, "demo/rails-app/test/models/a_test.rb", "");
        write(&root, "demo/rails-app/test/models/b_test.rb", "");
        write(&root, "demo/rspec-app/.rspec", "--require spec_helper\n");
        write(&root, "demo/rspec-app/spec/spec_helper.rb", "");
        write(&root, "demo/rspec-app/spec/models/a_spec.rb", "");
        write(&root, "demo/rspec-app/spec/models/b_spec.rb", "");

        let demo = root.join("demo");
        let rails_dir = root.join("demo/rails-app");
        let rspec_dir = root.join("demo/rspec-app");
        let rails = vci_adapter::RailsAdapter::new(&rails_dir);
        let rspec = vci_adapter::RailsAdapter::new(&rspec_dir);
        let rails_a = rails_dir.join("test/models/a_test.rb");
        let rails_b = rails_dir.join("test/models/b_test.rb");
        let rspec_a = rspec_dir.join("spec/models/a_spec.rb");
        let rspec_b = rspec_dir.join("spec/models/b_spec.rb");

        let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);

        // Fresh temp dirs at real wall clock must not populate either cache.
        let r0 = observations(&root, &rails, &rails_a).unwrap();
        assert!(!dir_stat_cache::is_ancestor_cached(
            &root,
            &demo,
            AncestorProbeSet::RubyVersion
        ));

        // Non-racy call populates shared ancestor cache (`demo/` + `root/`) and
        // full observations cache for `rails-app`.
        let r1 = observations_at(&root, &rails, &rails_a, future_now).unwrap();
        assert_eq!(r1, r0);
        assert!(dir_stat_cache::is_ancestor_cached(
            &root,
            &demo,
            AncestorProbeSet::RubyVersion
        ));
        assert!(dir_stat_cache::is_ancestor_cached(
            &root,
            &root,
            AncestorProbeSet::RubyVersion
        ));
        let rails_key = dir_stat_cache::ObsCacheKey::Rails {
            repo_root: root.clone(),
            project_dir: rails_dir.clone(),
            candidates: rails.config_candidates_for(&rails_a),
        };
        assert!(dir_stat_cache::is_observations_cached(&rails_key));

        // Second Rails unit hits observations cache with identical output.
        let r2 = observations_at(&root, &rails, &rails_b, future_now).unwrap();
        assert_eq!(r2, r1);

        // Sibling RSpec app reuses shared ancestor cache (`demo/`, `root/`) and
        // populates its own observations cache entry.
        let s1 = observations_at(&root, &rspec, &rspec_a, future_now).unwrap();
        let s2 = observations_at(&root, &rspec, &rspec_b, future_now).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(find(&s1, "demo/rspec-app/.rspec"), Some(&Observation::Read));
        assert_eq!(find(&s1, "demo/.mise.toml"), Some(&Observation::Probe));

        // Creating `.mise.toml` in `demo/` immediately invalidates both
        // `observations_cache` and `ancestor_cache` on live `observations()`.
        write(&root, "demo/.mise.toml", "[tools]\nruby = \"3.4.9\"\n");
        let r3 = observations(&root, &rails, &rails_a).unwrap();
        let s3 = observations(&root, &rspec, &rspec_a).unwrap();
        assert_eq!(find(&r3, "demo/.mise.toml"), Some(&Observation::Read));
        assert_eq!(find(&s3, "demo/.mise.toml"), Some(&Observation::Read));
        std::fs::remove_file(demo.join(".mise.toml")).unwrap();

        // Re-populate non-racy cache, then delete a direct-checked file
        // (`bin/rails`) and confirm immediate invalidation.
        let r4 = observations_at(&root, &rails, &rails_a, future_now).unwrap();
        assert_eq!(
            find(&r4, "demo/rails-app/bin/rails"),
            Some(&Observation::Read)
        );
        assert!(dir_stat_cache::is_observations_cached(&rails_key));

        std::fs::remove_file(rails_dir.join("bin/rails")).unwrap();
        let r5 = observations(&root, &rails, &rails_a).unwrap();
        assert_eq!(
            find(&r5, "demo/rails-app/bin/rails"),
            Some(&Observation::Probe)
        );
        assert!(!dir_stat_cache::is_observations_cached(&rails_key));

        // Replacing `bin/rails` with a dangling symlink must never cache and
        // must immediately flip Probe -> Read when external target is created.
        let ext = root.join("ext_rails_bin");
        std::os::unix::fs::symlink(&ext, rails_dir.join("bin/rails")).unwrap();
        let r6 = observations_at(&root, &rails, &rails_a, future_now).unwrap();
        assert_eq!(
            find(&r6, "demo/rails-app/bin/rails"),
            Some(&Observation::Probe)
        );
        assert!(!dir_stat_cache::is_observations_cached(&rails_key));

        std::fs::write(&ext, "#!/usr/bin/env ruby\n").unwrap();
        let r7 = observations_at(&root, &rails, &rails_a, future_now).unwrap();
        assert_eq!(
            find(&r7, "demo/rails-app/bin/rails"),
            Some(&Observation::Read)
        );
        assert!(!dir_stat_cache::is_observations_cached(&rails_key));
    }

    #[cfg(unix)]
    #[test]
    fn vitest_observations_cache_singleflight_and_fail_closed() {
        let (_t, root) = tmp_repo();
        let app = root.join("vitest-app");
        write(&root, "vitest-app/package.json", r#"{"name":"demo"}"#);
        write(
            &root,
            "vitest-app/vitest.config.ts",
            "import { defineConfig } from 'vitest/config';\nexport default defineConfig({});\n",
        );
        write(&root, "vitest-app/src/a.test.ts", "export {};\n");
        write(&root, "vitest-app/src/b.test.ts", "export {};\n");
        write(&root, "vitest-app/src/c.test.ts", "export {};\n");
        write(&root, "vitest-app/src/d.test.ts", "export {};\n");

        // Verify sized single-buffer `read_file_to_string_with_meta` across empty,
        // small, and > 64 KiB inputs.
        for (name, content) in [
            ("empty.txt", String::new()),
            ("small.txt", "hello vitest\n".to_owned()),
            ("large.txt", "0123456789abcdef\n".repeat(6000)),
        ] {
            let p = root.join(name);
            std::fs::write(&p, &content).unwrap();
            let (meta, got) =
                dir_stat_cache::read_file_to_string_with_meta(p.as_std_path()).unwrap();
            assert_eq!(meta.len() as usize, content.len());
            assert_eq!(got, content);
        }

        let adapter = vci_adapter::VitestAdapter::new(&app);
        let test_a = app.join("src/a.test.ts");
        let test_b = app.join("src/b.test.ts");
        let test_c = app.join("src/c.test.ts");
        let test_d = app.join("src/d.test.ts");
        let future_now = dir_stat_cache::now_unix_secs().saturating_add(3600);

        let key = dir_stat_cache::ObsCacheKey::VitestBase {
            repo_root: root.clone(),
            project_dir: adapter.project_dir().to_owned(),
            test_dir: app.join("src"),
            config_candidates: adapter.config_candidates(),
        };

        // Parallel cold calls across 4 units in the same directory stay
        // race-free, populate `ObsCacheKey::VitestBase`, and produce exact
        // per-unit snapshot probes.
        let results: Vec<Vec<(RepoPath, Observation)>> = std::thread::scope(|s| {
            let handles: Vec<_> = [&test_a, &test_b, &test_c, &test_d]
                .into_iter()
                .map(|t| s.spawn(|| observations_at(&root, &adapter, t, future_now).unwrap()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(dir_stat_cache::is_observations_cached(&key));
        for (idx, snap) in [
            "vitest-app/src/__snapshots__/a.test.ts.snap",
            "vitest-app/src/__snapshots__/b.test.ts.snap",
            "vitest-app/src/__snapshots__/c.test.ts.snap",
            "vitest-app/src/__snapshots__/d.test.ts.snap",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(find(&results[idx], snap), Some(&Observation::Probe));
            assert_eq!(
                find(&results[idx], "vitest-app/vitest.config.ts"),
                Some(&Observation::Read)
            );
            // Output must stay strictly sorted by `RepoPath` (matching `BTreeMap` order).
            assert!(results[idx].windows(2).all(|w| w[0].0 < w[1].0));
        }

        // Creating a snapshot file immediately invalidates `VitestBase` (both
        // under live `observations()` and under `future_now` via `nlink`) and
        // flips only that test's snapshot from `Probe` to `Read`.
        write(
            &root,
            "vitest-app/src/__snapshots__/b.test.ts.snap",
            "// s\n",
        );
        let b_after = observations_at(&root, &adapter, &test_b, future_now).unwrap();
        let a_after = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(
            find(&b_after, "vitest-app/src/__snapshots__/b.test.ts.snap"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&a_after, "vitest-app/src/__snapshots__/a.test.ts.snap"),
            Some(&Observation::Probe)
        );

        // Same-tick config mutation (live `observations()`) must fail closed and
        // immediately observe newly referenced `./setup`.
        write(&root, "vitest-app/setup.ts", "export {};\n");
        write(
            &root,
            "vitest-app/vitest.config.ts",
            "export default { test: { setupFiles: ['./setup'] } };\n",
        );
        let a_mut = observations(&root, &adapter, &test_a).unwrap();
        assert_eq!(
            find(&a_mut, "vitest-app/setup.ts"),
            Some(&Observation::Read)
        );
        assert!(!dir_stat_cache::is_observations_cached(&key));

        // Replacing `vitest.config.ts` with a symlink must fail closed (never cache).
        let target_cfg = root.join("external_vitest_cfg.ts");
        std::fs::write(
            &target_cfg,
            "export default { test: { setupFiles: ['./setup'] } };\n",
        )
        .unwrap();
        std::fs::remove_file(app.join("vitest.config.ts")).unwrap();
        std::os::unix::fs::symlink(&target_cfg, app.join("vitest.config.ts")).unwrap();
        let a_sym = observations_at(&root, &adapter, &test_a, future_now).unwrap();
        assert_eq!(
            find(&a_sym, "vitest-app/setup.ts"),
            Some(&Observation::Read)
        );
        assert!(
            !dir_stat_cache::is_observations_cached(&key),
            "symlinked vitest.config.ts must not cache VitestBase observations"
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_utf8_cache_bridges_global_and_externals_with_invalidation() {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let future_now = dir_stat_cache::now_unix_secs() + 60;
        let racy_now = dir_stat_cache::now_unix_secs() - 1;

        // 1. `read_relative_literals_with_dep` populates `externals::file_cache`'s
        //    shared UTF-8 cache on a non-racy read, and serves from it when
        //    `externals::file_cache` primed the buffer first.
        let cfg = root.join("vitest.config.ts");
        write(
            &root,
            "vitest.config.ts",
            "export default { test: { setupFiles: ['./setup.ts'] } };\n",
        );
        let (lits, dep) =
            dir_stat_cache::read_relative_literals_with_dep(cfg.as_std_path(), future_now).unwrap();
        assert_eq!(lits.as_ref(), &["./setup.ts"]);
        assert!(dep.is_some());
        assert!(crate::externals::file_cache::is_shared_utf8_cached(
            cfg.as_std_path()
        ));

        // 2. Pre-populating `shared_utf8_cache` for a `tsconfig.json` lets
        //    `read_tsconfig_extends_with_dep` parse without reopening disk.
        let ts = root.join("tsconfig.json");
        write(&root, "tsconfig.json", r#"{"extends":"./base.json"}"#);
        let _ = crate::externals::file_cache::read_utf8_cached_at(ts.as_std_path(), future_now)
            .unwrap();
        assert!(crate::externals::file_cache::is_shared_utf8_cached(
            ts.as_std_path()
        ));
        let (exts, ts_dep) =
            dir_stat_cache::read_tsconfig_extends_with_dep(&ts, future_now).unwrap();
        assert_eq!(exts.as_ref(), &["./base.json"]);
        assert!(ts_dep.is_some());

        // 3. In-place edit + racy-mtime fail-closed invalidates both caches.
        write(&root, "tsconfig.json", r#"{"extends":"./next-base.json"}"#);
        let (exts_racy, dep_racy) =
            dir_stat_cache::read_tsconfig_extends_with_dep(&ts, racy_now).unwrap();
        assert_eq!(exts_racy.as_ref(), &["./next-base.json"]);
        assert!(dep_racy.is_none());
        assert!(!crate::externals::file_cache::is_shared_utf8_cached(
            ts.as_std_path()
        ));

        // 4. `Collector::record_direct_file_dep` deduplicates identical deps and
        //    fails closed (`obs_cacheable = false`) if the fingerprint changes.
        let meta = std::fs::symlink_metadata(cfg.as_std_path()).unwrap();
        let fp1 = dir_stat_cache::FileFingerprint::from_meta(&meta);
        let mut fp2 = fp1;
        fp2.len += 1;
        let mut c = Collector::new(&root);
        c.record_direct_file_dep(cfg.as_std_path().to_path_buf(), fp1);
        c.record_direct_file_dep(cfg.as_std_path().to_path_buf(), fp1);
        assert_eq!(c.direct_file_deps.len(), 1);
        assert!(c.obs_cacheable);
        c.record_direct_file_dep(cfg.as_std_path().to_path_buf(), fp2);
        assert_eq!(c.direct_file_deps.len(), 1);
        assert!(!c.obs_cacheable);
    }

    #[cfg(unix)]
    #[test]
    fn observations_at_singleflight_coalesces_and_invalidates_on_mutation() {
        let (_t, root) = tmp_repo();
        let proj = root.join("demo/rails-app");
        write(&proj, "Gemfile", "source 'https://rubygems.org'\n");
        write(&proj, "Gemfile.lock", "GEM\n  specs:\n");
        write(&proj, "bin/rails", "#!/usr/bin/env ruby\n");
        write(&proj, "config/application.rb", "module App; end\n");
        write(&proj, "config/boot.rb", "\n");
        write(&proj, "config/environment.rb", "\n");
        write(&proj, "config/environments/test.rb", "\n");
        write(&proj, "test/test_helper.rb", "\n");
        write(&proj, "test/a_test.rb", "\n");

        let future = dir_stat_cache::now_unix_secs() + 60;
        let test_abs = proj.join("test/a_test.rb");

        // Concurrent cold misses coalesce cleanly via `obs_sf()` and return
        // byte-for-byte identical observation lists.
        let n_threads = 6;
        let barrier = Arc::new(std::sync::Barrier::new(n_threads));
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let b = Arc::clone(&barrier);
            let r = root.clone();
            let p = proj.clone();
            let t_abs = test_abs.clone();
            handles.push(std::thread::spawn(move || {
                let adapter = vci_adapter::RailsAdapter::new(&p);
                b.wait();
                observations_at(&r, &adapter, &t_abs, future).unwrap()
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for res in &results[1..] {
            assert_eq!(res, &results[0]);
        }
        assert_eq!(
            find(&results[0], "demo/rails-app/bin/rails"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&results[0], "demo/rails-app/config/environments/test.rb"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&results[0], "demo/rails-app/config.ru"),
            Some(&Observation::Probe)
        );

        // Removing a direct file dep (`bin/rails`) invalidates immediately.
        let adapter = vci_adapter::RailsAdapter::new(&proj);
        std::fs::remove_file(proj.join("bin/rails")).unwrap();
        let after_rm = observations_at(&root, &adapter, &test_abs, future).unwrap();
        assert_eq!(
            find(&after_rm, "demo/rails-app/bin/rails"),
            Some(&Observation::Probe)
        );

        // Creating a missing file (`config.ru`) in a cached directory invalidates
        // under live `observations()` even within the same clock tick.
        write(&proj, "config.ru", "run Rails.application\n");
        let after_create = observations(&root, &adapter, &test_abs).unwrap();
        assert_eq!(
            find(&after_create, "demo/rails-app/config.ru"),
            Some(&Observation::Read)
        );

        // Renaming a parent subdir (`config/environments`) invalidates
        // `config/environments/test.rb` immediately.
        std::fs::rename(
            proj.join("config/environments"),
            proj.join("config/environments-moved"),
        )
        .unwrap();
        let after_dir_mv = observations(&root, &adapter, &test_abs).unwrap();
        assert_eq!(
            find(&after_dir_mv, "demo/rails-app/config/environments/test.rb"),
            Some(&Observation::Probe)
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_dir_with_fp_direct_matches_std_and_fails_closed_on_symlinks() {
        let (_t, root) = tmp_repo();
        let dir = root.join("many");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        // >200 entries forces multiple `SYS_getdents64` 4 KiB buffer refills.
        for i in 0..220 {
            write(&dir, &format!("file_{i:03}_long_entry_name.txt"), "x");
        }
        std::os::unix::fs::symlink(
            dir.join("file_000_long_entry_name.txt"),
            dir.join("sym_file"),
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("sym_dir")).unwrap();
        std::os::unix::fs::symlink(dir.join("does_not_exist"), dir.join("sym_dangling")).unwrap();

        let (fp, snap) = dir_stat_cache::read_dir_with_fp_direct(dir.as_std_path()).unwrap();
        let expected_fp = dir_stat_cache::DirFingerprint::from_meta(
            &std::fs::symlink_metadata(dir.as_std_path()).unwrap(),
        );
        assert_eq!(fp, expected_fp);
        assert_eq!(snap.len(), 224);
        assert_eq!(
            snap.get(std::ffi::OsStr::new("sub")),
            Some(&EntryKind::Directory)
        );
        assert_eq!(
            snap.get(std::ffi::OsStr::new("file_219_long_entry_name.txt")),
            Some(&EntryKind::RegularFile)
        );
        for sym in ["sym_file", "sym_dir", "sym_dangling"] {
            assert_eq!(
                snap.get(std::ffi::OsStr::new(sym)),
                Some(&EntryKind::Other),
                "symlink {sym} must map to EntryKind::Other without following"
            );
        }

        // Fail closed on symlinked directory (`ELOOP`), regular file (`ENOTDIR`),
        // and missing path (`ENOENT`).
        let dir_link = root.join("many_link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert!(dir_stat_cache::read_dir_with_fp_direct(dir_link.as_std_path()).is_none());
        assert!(
            dir_stat_cache::read_dir_with_fp_direct(
                dir.join("file_000_long_entry_name.txt").as_std_path()
            )
            .is_none()
        );
        assert!(
            dir_stat_cache::read_dir_with_fp_direct(root.join("missing").as_std_path()).is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_mode_coalesces_rails_and_cargo_and_live_mode_invalidates_on_inode_mtime_symlink() {
        let (_t, root) = tmp_repo();
        let rails_dir = root.join("demo/rails-app");
        write(&rails_dir, "Gemfile", "source 'https://rubygems.org'\n");
        write(&rails_dir, "Gemfile.lock", "GEM\n");
        write(&rails_dir, "bin/rails", "#!/usr/bin/env ruby\n");
        write(&rails_dir, "config/application.rb", "module App; end\n");
        write(&rails_dir, "test/test_helper.rb", "# helper\n");
        write(&rails_dir, "test/a_test.rb", "");
        write(&rails_dir, "test/b_test.rb", "");
        // Intentionally omit `config/environments/test.rb` to verify snapshot_mode
        // still memoizes when a direct candidate is absent (`NotFound`) while
        // live mode stays fail-closed (`!live_cacheable`).

        let adapter = vci_adapter::RailsAdapter::new(&rails_dir);
        let test_a = rails_dir.join("test/a_test.rb");
        let test_b = rails_dir.join("test/b_test.rb");
        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);

        // Concurrent cold calls in snapshot_mode coalesce even on fresh racy dirs
        // and missing direct candidates.
        let barrier = Arc::new(std::sync::Barrier::new(6));
        let root_ref = &root;
        let adapter_ref = &adapter;
        let results: Vec<Vec<(RepoPath, Observation)>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..6)
                .map(|i| {
                    let b = Arc::clone(&barrier);
                    let t = if i % 2 == 0 { &test_a } else { &test_b };
                    s.spawn(move || {
                        b.wait();
                        observations_at_mode(root_ref, adapter_ref, t, now, true).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for res in &results[1..] {
            assert_eq!(res, &results[0]);
        }
        assert_eq!(
            find(&results[0], "demo/rails-app/config/environments/test.rb"),
            Some(&Observation::Probe)
        );
        let rails_key = dir_stat_cache::ObsCacheKey::Rails {
            repo_root: root.clone(),
            project_dir: rails_dir.clone(),
            candidates: adapter.config_candidates_for(&test_a),
        };
        let snap_hit1 =
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, now, true).unwrap();
        let snap_hit2 =
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, now, true).unwrap();
        assert!(
            Arc::ptr_eq(&snap_hit1, &snap_hit2),
            "snapshot_mode must return identical Arc without re-validation"
        );
        assert_eq!(
            dir_stat_cache::lookup_loaded_dir_entry_mode(
                rails_dir.as_std_path(),
                "Gemfile",
                now,
                true
            ),
            Some(Some(EntryKind::RegularFile))
        );

        // Creating `config/environments/test.rb` MUST be seen immediately by live
        // mode (`snapshot_mode = false`), rejecting the `!live_cacheable` entry.
        write(&rails_dir, "config/environments/test.rb", "# env\n");
        let live_after_create =
            observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert_eq!(
            find(
                &live_after_create,
                "demo/rails-app/config/environments/test.rb"
            ),
            Some(&Observation::Read)
        );
        // Now all direct files exist and `future` is non-racy -> live_cacheable == true.
        assert!(
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, future, false).is_some()
        );

        // Atomic same-size inode replacement of `bin/rails` must invalidate live mode
        // immediately via inode change in `FileFingerprint`.
        let bin_rails = rails_dir.join("bin/rails");
        let tmp_bin = rails_dir.join("bin/rails.new");
        std::fs::write(&tmp_bin, "#!/usr/bin/env ruby\n").unwrap();
        std::fs::rename(&tmp_bin, &bin_rails).unwrap();
        assert!(
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, future, false).is_none(),
            "inode replacement must invalidate cached observations in live mode"
        );

        // Re-populate live cache, then mutate file size of `test/test_helper.rb`.
        let _ = observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert!(
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, future, false).is_some()
        );
        write(&rails_dir, "test/test_helper.rb", "# helper changed size\n");
        assert!(
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, future, false).is_none(),
            "size/mtime mutation must invalidate cached observations in live mode"
        );

        // Re-populate live cache, then replace `test/test_helper.rb` with a symlink.
        let _ = observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert!(
            dir_stat_cache::lookup_observations_entry_mode(&rails_key, future, false).is_some()
        );
        let ext_helper = root.join("ext_helper.rb");
        std::fs::remove_file(rails_dir.join("test/test_helper.rb")).unwrap();
        std::os::unix::fs::symlink(&ext_helper, rails_dir.join("test/test_helper.rb")).unwrap();
        let after_sym = observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert_eq!(
            find(&after_sym, "demo/rails-app/test/test_helper.rb"),
            Some(&Observation::Probe)
        );
        assert!(
            !dir_stat_cache::is_observations_cached(&rails_key),
            "symlink direct dep must remain uncached in live mode"
        );

        // Snapshot mode must stay disabled by default in test builds.
        assert!(!dir_stat_cache::readonly_plan_snapshot_mode());
    }

    #[cfg(unix)]
    #[test]
    fn finalize_vitest_snapshots_reuses_dir_stat_cache_and_invalidates_mutations_and_symlinks() {
        let (_t, root) = tmp_repo();
        let proj = root.join("vitest-app");
        write(&proj, "package.json", r#"{"name":"vitest-app"}"#);
        write(&proj, "package-lock.json", "{}");
        write(&proj, "vitest.config.ts", "export default {};\n");
        write(&proj, "src/a.test.ts", "");
        write(&proj, "src/b.test.ts", "");
        write(&proj, "src/c.test.ts", "");
        write(&proj, "src/d.test.ts", "");
        write(&proj, "src/__snapshots__/a.test.ts.snap", "// snap a\n");

        let adapter = vci_adapter::VitestAdapter::new(&proj);
        let test_a = proj.join("src/a.test.ts");
        let test_b = proj.join("src/b.test.ts");
        let test_c = proj.join("src/c.test.ts");
        let test_d = proj.join("src/d.test.ts");
        let snap_dir = proj.join("src/__snapshots__");
        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);

        // 1. Concurrent snapshot-mode calls coalesce `src/__snapshots__` in `dir_stat_cache`.
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let root_ref = &root;
        let adapter_ref = &adapter;
        let tests = [&test_a, &test_b, &test_c, &test_d];
        let results: Vec<Vec<(RepoPath, Observation)>> = std::thread::scope(|s| {
            let handles: Vec<_> = tests
                .iter()
                .map(|t| {
                    let b = Arc::clone(&barrier);
                    s.spawn(move || {
                        b.wait();
                        observations_at_mode(root_ref, adapter_ref, t, now, true).unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            dir_stat_cache::is_cached(snap_dir.as_std_path()),
            "src/__snapshots__ must be cached in dir_stat_cache after snapshot-mode finalize"
        );
        assert_eq!(
            find(&results[0], "vitest-app/src/__snapshots__/a.test.ts.snap"),
            Some(&Observation::Read)
        );
        for (idx, name) in [(1, "b"), (2, "c"), (3, "d")] {
            assert_eq!(
                find(
                    &results[idx],
                    &format!("vitest-app/src/__snapshots__/{name}.test.ts.snap")
                ),
                Some(&Observation::Probe)
            );
        }

        // 2. Adding a `.snap` file is NOT seen by snapshot_mode (proves zero-FS-probe hit)
        //    but IS seen immediately by live mode (`snapshot_mode = false`, real `now`).
        write(&proj, "src/__snapshots__/b.test.ts.snap", "// snap b\n");
        let snap_b_cached = observations_at_mode(&root, &adapter, &test_b, now, true).unwrap();
        assert_eq!(
            find(
                &snap_b_cached,
                "vitest-app/src/__snapshots__/b.test.ts.snap"
            ),
            Some(&Observation::Probe),
            "snapshot_mode must reuse cached src/__snapshots__ without re-stating disk"
        );
        let live_b_after_add = observations_at_mode(&root, &adapter, &test_b, now, false).unwrap();
        assert_eq!(
            find(
                &live_b_after_add,
                "vitest-app/src/__snapshots__/b.test.ts.snap"
            ),
            Some(&Observation::Read)
        );

        // 3. Populate non-racy live cache (backdate directory mtime), then deleting
        //    `a.test.ts.snap` advances `snap_dir` mtime and invalidates immediately.
        let past = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_secs(now.saturating_sub(60) as u64);
        std::fs::File::open(&snap_dir)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let live_a_before_rm =
            observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert_eq!(
            find(
                &live_a_before_rm,
                "vitest-app/src/__snapshots__/a.test.ts.snap"
            ),
            Some(&Observation::Read)
        );
        assert!(dir_stat_cache::is_cached(snap_dir.as_std_path()));

        std::fs::remove_file(snap_dir.join("a.test.ts.snap")).unwrap();
        let live_a_after_rm =
            observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert_eq!(
            find(
                &live_a_after_rm,
                "vitest-app/src/__snapshots__/a.test.ts.snap"
            ),
            Some(&Observation::Probe)
        );

        // 4. Symlinked `.snap` file: valid target -> Read, dangling target -> Probe.
        let ext_snap = root.join("ext.snap");
        std::fs::write(&ext_snap, "// ext\n").unwrap();
        std::os::unix::fs::symlink(&ext_snap, snap_dir.join("c.test.ts.snap")).unwrap();
        let live_c_sym = observations_at_mode(&root, &adapter, &test_c, now, false).unwrap();
        assert_eq!(
            find(&live_c_sym, "vitest-app/src/__snapshots__/c.test.ts.snap"),
            Some(&Observation::Read)
        );
        std::fs::remove_file(&ext_snap).unwrap();
        let live_c_dangling = observations_at_mode(&root, &adapter, &test_c, now, false).unwrap();
        assert_eq!(
            find(
                &live_c_dangling,
                "vitest-app/src/__snapshots__/c.test.ts.snap"
            ),
            Some(&Observation::Probe)
        );

        // 5. Symlinked `__snapshots__` directory fails closed to live `exists()`.
        let real_snaps = root.join("real-snaps");
        std::fs::create_dir_all(&real_snaps).unwrap();
        std::fs::write(real_snaps.join("d.test.ts.snap"), "// real d\n").unwrap();
        std::fs::remove_dir_all(&snap_dir).unwrap();
        std::os::unix::fs::symlink(&real_snaps, &snap_dir).unwrap();
        let live_d_symdir = observations_at_mode(&root, &adapter, &test_d, now, false).unwrap();
        assert_eq!(
            find(
                &live_d_symdir,
                "vitest-app/src/__snapshots__/d.test.ts.snap"
            ),
            Some(&Observation::Read)
        );
        let live_a_symdir = observations_at_mode(&root, &adapter, &test_a, now, false).unwrap();
        assert_eq!(
            find(
                &live_a_symdir,
                "vitest-app/src/__snapshots__/a.test.ts.snap"
            ),
            Some(&Observation::Probe)
        );
    }

    #[cfg(unix)]
    #[test]
    fn module_context_with_snapshot_mode_reuses_dir_stat_cache_and_live_mode_invalidates() {
        let (_t, root) = tmp_repo();
        write(&root, "package.json", r#"{"name":"root"}"#);
        write(&root, "tsconfig.json", r#"{"extends":"./base.json"}"#);
        write(&root, "base.json", "{}");
        write(&root, "src/sub/a.ts", "export const a = 1;\n");
        write(&root, "src/sub/b.ts", "export const b = 2;\n");
        write(&root, "node_modules/pkg/index.js", "");

        let mod_a = root.join("src/sub/a.ts");
        let mod_b = root.join("src/sub/b.ts");
        let nm_mod = root.join("node_modules/pkg/index.js");
        let now = dir_stat_cache::now_unix_secs();

        // Snapshot mode with `tsconfig = false` populates and reuses `dir_stat_cache`,
        // skipping `node_modules` paths.
        let snap_no_ts = module_context_with_at_mode(
            &root,
            [mod_a.as_path(), nm_mod.as_path()],
            false,
            now,
            true,
        )
        .unwrap();
        assert!(dir_stat_cache::is_cached(
            root.join("src/sub").as_std_path()
        ));
        assert!(dir_stat_cache::is_cached(root.join("src").as_std_path()));
        assert_eq!(find(&snap_no_ts, "package.json"), Some(&Observation::Read));
        assert_eq!(
            find(&snap_no_ts, "src/package.json"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&snap_no_ts, "src/sub/package.json"),
            Some(&Observation::Probe)
        );
        assert_eq!(find(&snap_no_ts, "tsconfig.json"), None);
        assert!(
            !snap_no_ts
                .iter()
                .any(|(p, _)| p.as_str().contains("node_modules"))
        );

        // Create `src/package.json`: snapshot_mode still sees cached Probe (0 FS probes),
        // while live mode (`snapshot_mode = false`) immediately sees Read and stops walking up.
        write(&root, "src/package.json", r#"{"type":"module"}"#);
        let snap_still_cached =
            module_context_with_at_mode(&root, [mod_b.as_path()], false, now, true).unwrap();
        assert_eq!(
            find(&snap_still_cached, "src/package.json"),
            Some(&Observation::Probe)
        );

        let live_after =
            module_context_with_at_mode(&root, [mod_b.as_path()], true, now, false).unwrap();
        assert_eq!(
            find(&live_after, "src/package.json"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&live_after, "package.json"),
            None,
            "nearest package.json in src/ must stop upward walk"
        );
        assert_eq!(find(&live_after, "tsconfig.json"), Some(&Observation::Read));
        assert_eq!(find(&live_after, "base.json"), Some(&Observation::Read));
    }

    #[cfg(unix)]
    #[test]
    fn read_dir_snapshot_and_checked_fp_preserve_symlink_fail_closed_and_recheck_parity() {
        let (_t, root) = tmp_repo();
        let dir = root.join("dirfd_check");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        write(&dir, "a.txt", "alpha");
        std::os::unix::fs::symlink(dir.join("a.txt"), dir.join("sym_file")).unwrap();
        std::os::unix::fs::symlink(dir.join("sub"), dir.join("sym_dir")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing_target"), dir.join("sym_dangling")).unwrap();

        let dir_link = root.join("dirfd_link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();

        // 1. `read_dir_snapshot_direct` matches `read_dir_with_fp_direct` entries
        // and fails closed on symlinks (`ELOOP`), files (`ENOTDIR`), and missing paths.
        let snap = dir_stat_cache::read_dir_snapshot_direct(dir.as_std_path()).unwrap();
        let (fp, fp_snap) = dir_stat_cache::read_dir_with_fp_direct(dir.as_std_path()).unwrap();
        assert_eq!(*snap, *fp_snap);
        let expected_fp = dir_stat_cache::DirFingerprint::from_meta(
            &std::fs::symlink_metadata(dir.as_std_path()).unwrap(),
        );
        assert_eq!(fp, expected_fp);
        assert!(dir_stat_cache::read_dir_snapshot_direct(dir_link.as_std_path()).is_none());
        assert!(
            dir_stat_cache::read_dir_snapshot_direct(dir.join("a.txt").as_std_path()).is_none()
        );
        assert!(
            dir_stat_cache::read_dir_snapshot_direct(root.join("no_such_dir").as_std_path())
                .is_none()
        );

        // 2. `read_dir_with_fp_direct_checked` respects `skip_racy_read_dir` and
        // produces identical `(dev, ino, nlink, mtime, ctime)` fingerprints.
        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);
        assert!(
            dir_stat_cache::read_dir_with_fp_direct_checked(dir.as_std_path(), now, true).is_none(),
            "racy dir with skip_racy_read_dir=true must bail out"
        );
        let (checked_fp, racy, checked_snap) =
            dir_stat_cache::read_dir_with_fp_direct_checked(dir.as_std_path(), future, true)
                .unwrap();
        assert!(!racy);
        assert_eq!(checked_fp, expected_fp);
        assert_eq!(*checked_snap, *fp_snap);
        assert!(
            dir_stat_cache::read_dir_with_fp_direct_checked(dir_link.as_std_path(), future, false)
                .is_none()
        );

        // 3. Snapshot-mode entries (`fp == None`) MUST NEVER be trusted by live
        // mode (`snapshot_mode == false`, i.e. `VCI_PLAN_RECHECK=1` semantics).
        let (snap_fp, _, snap_listing) = dir_stat_cache::listing_meta_at_opts_mode(
            dir.as_std_path(),
            future,
            false,
            false,
            true,
        )
        .unwrap();
        assert!(snap_fp.is_none());
        assert_eq!(snap_listing.get(std::ffi::OsStr::new("b.txt")), None);
        assert_eq!(
            dir_stat_cache::lookup_loaded_dir_entry_mode(dir.as_std_path(), "a.txt", future, false),
            None,
            "live mode must reject snapshot-only cache entry without DirFingerprint"
        );

        // Mutate the directory, then query in live mode (`VCI_PLAN_RECHECK=1`):
        // must re-read via openat+fstat and observe `b.txt` immediately.
        write(&dir, "b.txt", "beta");
        let (live_fp, live_racy, live_listing) = dir_stat_cache::listing_meta_at_opts_mode(
            dir.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .unwrap();
        assert!(!live_racy);
        let expected_after_fp = dir_stat_cache::DirFingerprint::from_meta(
            &std::fs::symlink_metadata(dir.as_std_path()).unwrap(),
        );
        assert_eq!(live_fp, Some(expected_after_fp));
        assert_eq!(
            live_listing.get(std::ffi::OsStr::new("b.txt")),
            Some(&EntryKind::RegularFile)
        );
        assert_eq!(
            dir_stat_cache::lookup_loaded_dir_entry_mode(dir.as_std_path(), "b.txt", future, false),
            Some(Some(EntryKind::RegularFile))
        );

        // Replacing the directory with a symlink must fail closed in live mode.
        let moved = root.join("dirfd_moved");
        std::fs::rename(&dir, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &dir).unwrap();
        assert!(
            dir_stat_cache::listing_meta_at_opts_mode(
                dir.as_std_path(),
                future,
                false,
                false,
                false,
            )
            .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn sorted_dir_entries_lookup_miss_dedup_symlinks_and_racy_fail_closed() {
        use std::ffi::{OsStr, OsString};

        let empty = dir_stat_cache::DirEntries::from_vec(Vec::new());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.get(OsStr::new("anything")), None);
        assert_eq!(empty.keys().count(), 0);
        assert_eq!(empty.iter().count(), 0);

        // Unsorted + duplicate entries sort deterministically and support
        // binary-search hits/misses across boundary positions.
        let entries = dir_stat_cache::DirEntries::from_vec(vec![
            (OsString::from("zeta.txt"), EntryKind::RegularFile),
            (OsString::from("alpha"), EntryKind::Directory),
            (OsString::from("mid_link"), EntryKind::Other),
            (OsString::from("alpha"), EntryKind::Directory),
            (OsString::from("beta.rs"), EntryKind::RegularFile),
        ]);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries.keys().collect::<Vec<_>>(),
            vec![
                OsStr::new("alpha"),
                OsStr::new("beta.rs"),
                OsStr::new("mid_link"),
                OsStr::new("zeta.txt"),
            ]
        );
        assert_eq!(
            entries.get(OsStr::new("alpha")),
            Some(&EntryKind::Directory)
        );
        assert_eq!(
            entries.get(OsStr::new("beta.rs")),
            Some(&EntryKind::RegularFile)
        );
        assert_eq!(entries.get(OsStr::new("mid_link")), Some(&EntryKind::Other));
        assert_eq!(
            entries.get(OsStr::new("zeta.txt")),
            Some(&EntryKind::RegularFile)
        );
        for miss in ["000", "alpha0", "gamma", "zzz"] {
            assert_eq!(entries.get(OsStr::new(miss)), None, "miss {miss}");
        }

        // Verify on-disk racy-mtime fail-closed and symlink classification.
        let (_t, root) = tmp_repo();
        let dir = root.join("sorted_disk");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        write(&dir, "a.txt", "a");
        write(&dir, "z.txt", "z");
        std::os::unix::fs::symlink(dir.join("a.txt"), dir.join("sym_ok")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), dir.join("sym_bad")).unwrap();

        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);
        assert!(
            dir_stat_cache::read_dir_with_fp_direct_checked(dir.as_std_path(), now, true).is_none(),
            "racy directory must fail closed when skip_racy_read_dir=true"
        );
        let (fp, racy_now, _) =
            dir_stat_cache::read_dir_with_fp_direct_checked(dir.as_std_path(), now, false).unwrap();
        assert!(racy_now);
        assert!(fp.is_racy(now));
        assert!(!fp.is_racy(future));

        let (fp_f, racy_f, snap) =
            dir_stat_cache::read_dir_with_fp_direct_checked(dir.as_std_path(), future, true)
                .unwrap();
        assert!(!racy_f);
        assert_eq!(fp_f, fp);
        assert_eq!(snap.get(OsStr::new("a.txt")), Some(&EntryKind::RegularFile));
        assert_eq!(snap.get(OsStr::new("sub")), Some(&EntryKind::Directory));
        assert_eq!(snap.get(OsStr::new("sym_ok")), Some(&EntryKind::Other));
        assert_eq!(snap.get(OsStr::new("sym_bad")), Some(&EntryKind::Other));
        assert_eq!(snap.get(OsStr::new("nope")), None);
    }

    #[cfg(unix)]
    #[test]
    fn observe_with_exists_reuses_parent_snapshot_and_fails_closed_on_symlinks_and_racy() {
        let (_t, root) = tmp_repo();
        let dir = root.join("parent_reuse");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        write(&dir, "present.txt", "hello");
        std::os::unix::fs::symlink(dir.join("present.txt"), dir.join("sym_valid")).unwrap();
        std::os::unix::fs::symlink(dir.join("no_such_target"), dir.join("sym_dangling")).unwrap();

        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);

        // 1. In snapshot_mode, once `dir` is loaded into `dir_stat_cache`,
        //    a fresh `Collector`'s `observe_with_exists(path, None)` reuses the
        //    cached parent snapshot with 0 FS syscalls, while symlinks still
        //    fail closed to live `exists()`.
        let _ = dir_stat_cache::listing_meta_at_opts_mode(
            dir.as_std_path(),
            future,
            false,
            false,
            true,
        )
        .unwrap();
        // Mutate disk behind the snapshot cache to prove 0-syscall reuse for
        // regular files/absences AND live fallback for symlinks.
        std::fs::remove_file(dir.join("present.txt")).unwrap();
        write(&dir, "created_later.txt", "new");
        let live_target = root.join("live_sym_target.txt");
        std::fs::write(&live_target, "ok").unwrap();
        std::fs::remove_file(dir.join("sym_valid")).unwrap();
        std::os::unix::fs::symlink(&live_target, dir.join("sym_valid")).unwrap();

        let mut c_snap = Collector::new_at_mode(&root, future, false, true);
        assert!(c_snap.observe(&dir.join("present.txt")).unwrap());
        assert!(!c_snap.observe(&dir.join("created_later.txt")).unwrap());
        assert!(c_snap.observe(&dir.join("sub")).unwrap());
        assert!(c_snap.obs_cacheable);
        // Symlinks MUST fail closed to live `exists()` and flip `obs_cacheable = false`.
        assert!(c_snap.observe(&dir.join("sym_valid")).unwrap());
        assert!(!c_snap.obs_cacheable);
        assert!(!c_snap.observe(&dir.join("sym_dangling")).unwrap());

        // 2. In live mode (`snapshot_mode = false`), an unloaded parent does NOT
        //    blindly trust the snapshot-only global entry; it sees live disk state.
        let mut c_live = Collector::new_at_mode(&root, future, false, false);
        assert!(!c_live.observe(&dir.join("present.txt")).unwrap());
        assert!(c_live.observe(&dir.join("created_later.txt")).unwrap());
        assert_eq!(c_live.direct_file_deps.len(), 1);

        // 3. In live mode with a racy parent loaded locally, `all_non_racy_dir_fps`
        //    must stay `None` (fail closed against cross-call caching).
        let mut c_racy = Collector::new_at_mode(&root, now, false, false);
        assert!(
            c_racy
                .observe_in_dir(&dir, "created_later.txt", None)
                .unwrap()
        );
        assert!(c_racy.observe(&dir.join("sub")).unwrap());
        assert!(c_racy.dir_cache.all_non_racy_dir_fps().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn dir_stat_cache_concurrent_parallel_safety() {
        let (_t, root) = tmp_repo();
        let dirs: Vec<Utf8PathBuf> = (0..4)
            .map(|i| {
                let d = root.join(format!("par_{i}"));
                std::fs::create_dir_all(d.join("sub")).unwrap();
                for j in 0..24 {
                    write(&d, &format!("f_{j:02}.txt"), "v");
                }
                std::os::unix::fs::symlink(d.join("f_00.txt"), d.join("sym.txt")).unwrap();
                d
            })
            .collect();
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);
        let barrier = Arc::new(std::sync::Barrier::new(8));

        let snaps: Vec<Vec<dir_stat_cache::DirSnapshot>> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|tid| {
                    let b = Arc::clone(&barrier);
                    let dirs_ref = &dirs;
                    s.spawn(move || {
                        b.wait();
                        let snap_mode = tid % 2 == 0;
                        dirs_ref
                            .iter()
                            .map(|d| {
                                let (_, _, snap) = dir_stat_cache::listing_meta_at_opts_mode(
                                    d.as_std_path(),
                                    future,
                                    false,
                                    false,
                                    snap_mode,
                                )
                                .unwrap();
                                assert_eq!(
                                    snap.get(std::ffi::OsStr::new("f_23.txt")),
                                    Some(&EntryKind::RegularFile)
                                );
                                assert_eq!(
                                    snap.get(std::ffi::OsStr::new("sub")),
                                    Some(&EntryKind::Directory)
                                );
                                assert_eq!(
                                    snap.get(std::ffi::OsStr::new("sym.txt")),
                                    Some(&EntryKind::Other)
                                );
                                assert_eq!(snap.get(std::ffi::OsStr::new("absent")), None);
                                snap
                            })
                            .collect()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for worker in &snaps[1..] {
            for (a, b) in worker.iter().zip(snaps[0].iter()) {
                assert_eq!(**a, **b);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn dir_stat_cache_16k_refill_and_live_parent_seeding_respects_racy_and_recheck() {
        let (_t, root) = tmp_repo();

        // 1. > 1050 entries forces multiple `SYS_getdents64` 32 KiB buffer refills.
        let large_dir = root.join("large_32k");
        std::fs::create_dir_all(&large_dir).unwrap();
        for i in 0..1080 {
            write(
                &large_dir,
                &format!("entry_{i:04}_padded_for_32k_getdents64_refill.txt"),
                "x",
            );
        }
        let (large_fp, large_snap) =
            dir_stat_cache::read_dir_with_fp_direct(large_dir.as_std_path()).unwrap();
        assert_eq!(large_snap.len(), 1080);
        assert_eq!(
            large_snap.get(std::ffi::OsStr::new(
                "entry_1079_padded_for_32k_getdents64_refill.txt"
            )),
            Some(&EntryKind::RegularFile)
        );
        assert_eq!(
            large_fp,
            dir_stat_cache::DirFingerprint::from_meta(
                &std::fs::symlink_metadata(large_dir.as_std_path()).unwrap()
            )
        );

        // 2. Live mode (`snapshot_mode = false`, i.e. `VCI_PLAN_RECHECK=1`)
        //    seeds `Collector::observe_with_exists` from an already-captured
        //    non-racy parent snapshot, keeping `obs_cacheable = true` even for
        //    absent files and invalidating immediately on mutation or racy mtime.
        let seeded_dir = root.join("seeded_parent");
        std::fs::create_dir_all(&seeded_dir).unwrap();
        write(&seeded_dir, "present.txt", "v1");
        std::os::unix::fs::symlink(seeded_dir.join("present.txt"), seeded_dir.join("sym_link"))
            .unwrap();

        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);

        // Populate global `dir_stat_cache` with a non-racy `DirFingerprint`.
        let (fp_opt, racy, _) = dir_stat_cache::listing_meta_at_opts_mode(
            seeded_dir.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .unwrap();
        assert!(fp_opt.is_some());
        assert!(!racy);

        // Fresh live-mode `Collector` validates parent once, imports its
        // snapshot into `dir_cache`, and resolves both present and absent
        // entries without `direct_file_deps` or losing `obs_cacheable`.
        let mut c_live = Collector::new_at_mode(&root, future, false, false);
        assert!(c_live.observe(&seeded_dir.join("present.txt")).unwrap());
        assert!(!c_live.observe(&seeded_dir.join("missing.txt")).unwrap());
        assert!(c_live.has_local_dir(&seeded_dir));
        assert!(c_live.direct_file_deps.is_empty());
        assert!(c_live.obs_cacheable);
        assert!(c_live.dir_cache.all_non_racy_dir_fps().is_some());

        // Symlink inside seeded parent STILL fails closed and flips `obs_cacheable`.
        assert!(c_live.observe(&seeded_dir.join("sym_link")).unwrap());
        assert!(!c_live.obs_cacheable);

        // Racy-mtime boundary (`now` == mtime): fresh live Collector MUST NOT
        // trust the cached non-racy entry when `cached_fp.is_racy(now)` is true.
        let mut c_racy = Collector::new_at_mode(&root, now, false, false);
        assert!(c_racy.observe(&seeded_dir.join("present.txt")).unwrap());
        assert!(!c_racy.has_local_dir(&seeded_dir));
        assert!(!c_racy.obs_cacheable);

        // Mutating disk (`missing.txt` created) invalidates the cached parent
        // immediately in live mode (`VCI_PLAN_RECHECK=1`) and evicts stale cache.
        // Sleep past one coarse-clock kernel jiffy so the synthetic `future`
        // test observes a real `mtime`/`ctime` change (in production, same-second
        // mutations are guarded by `is_racy(now)`).
        std::thread::sleep(std::time::Duration::from_millis(20));
        write(&seeded_dir, "missing.txt", "created");
        let mut c_after_mut = Collector::new_at_mode(&root, future, false, false);
        assert!(
            c_after_mut
                .observe(&seeded_dir.join("missing.txt"))
                .unwrap()
        );
        assert!(!dir_stat_cache::is_cached(seeded_dir.as_std_path()));

        // 3. Snapshot-mode `direct_exists_cache` never leaks into live mode (`VCI_PLAN_RECHECK=1`).
        let direct_dir = root.join("direct_only");
        std::fs::create_dir_all(&direct_dir).unwrap();
        let target = direct_dir.join("Cargo.toml");
        let mut c_snap = Collector::new_at_mode(&root, future, false, true);
        assert!(!c_snap.observe(&target).unwrap());
        write(&direct_dir, "Cargo.toml", "[package]\nname = \"x\"\n");
        // Snapshot mode hits `direct_exists_cache` (0 FS probes), live mode sees creation immediately.
        let mut c_snap2 = Collector::new_at_mode(&root, future, false, true);
        assert!(!c_snap2.observe(&target).unwrap());
        let mut c_recheck = Collector::new_at_mode(&root, future, false, false);
        assert!(c_recheck.observe(&target).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn local_singleflight_coalesces_waiters_and_recovers_after_leader_panic() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Uncontended path executes once and returns result cleanly.
        let sf = dir_stat_cache::LocalSingleflight::<u32, u32>::new();
        assert_eq!(sf.run_or_wait(1, || None, || Some(42)), Some(42));

        // 2. Concurrent waiters coalesce behind one leader and all receive the result.
        let started = Arc::new(std::sync::Barrier::new(2));
        let calls = Arc::new(AtomicUsize::new(0));
        let sf_ref = &sf;
        let out: Vec<Option<u32>> = std::thread::scope(|s| {
            let b_leader = Arc::clone(&started);
            let c_leader = Arc::clone(&calls);
            let h1 = s.spawn(move || {
                sf_ref.run_or_wait(
                    2,
                    || None,
                    || {
                        c_leader.fetch_add(1, Ordering::SeqCst);
                        b_leader.wait();
                        std::thread::sleep(std::time::Duration::from_millis(15));
                        Some(99)
                    },
                )
            });
            started.wait();
            let waiters: Vec<_> = (0..4)
                .map(|_| {
                    let c_w = Arc::clone(&calls);
                    s.spawn(move || {
                        sf_ref.run_or_wait(
                            2,
                            || None,
                            || {
                                c_w.fetch_add(1, Ordering::SeqCst);
                                Some(777)
                            },
                        )
                    })
                })
                .collect();
            let mut results = vec![h1.join().unwrap()];
            for w in waiters {
                results.push(w.join().unwrap());
            }
            results
        });
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(out.iter().all(|v| *v == Some(99)), "results={out:?}");

        // 3. Leader panic wakes all waiters with `None` and cleans `inflight`.
        let panic_started = Arc::new(std::sync::Barrier::new(2));
        let (leader_panicked, waiter_res) = std::thread::scope(|s| {
            let b = Arc::clone(&panic_started);
            let h1 = s.spawn(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sf_ref.run_or_wait(
                        3,
                        || None,
                        || -> Option<u32> {
                            b.wait();
                            std::thread::sleep(std::time::Duration::from_millis(15));
                            panic!("synthetic leader panic");
                        },
                    )
                }))
                .is_err()
            });
            panic_started.wait();
            let h2 = s.spawn(move || sf_ref.run_or_wait(3, || None, || Some(123)));
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert!(leader_panicked);
        assert_eq!(waiter_res, None);
        // Key 3 was cleaned from inflight so a fresh call succeeds.
        assert_eq!(sf.run_or_wait(3, || None, || Some(321)), Some(321));
    }

    #[cfg(unix)]
    #[test]
    fn rails_snapshot_mode_skips_config_dir_listing_with_exact_parity() {
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        let app = root.join("demo/rails-app");
        write(&app, "Gemfile", "source 'https://rubygems.org'\n");
        write(&app, "config/application.rb", "module App; end\n");
        write(&app, "config/boot_real.rb", "# boot\n");
        symlink(app.join("config/boot_real.rb"), app.join("config/boot.rb")).unwrap();
        write(&app, "config/environments/test.rb", "# env\n");
        write(&app, "test/a_test.rb", "");

        let adapter = vci_adapter::RailsAdapter::new(&app);
        let test_a = app.join("test/a_test.rb");
        let now = dir_stat_cache::now_unix_secs();
        let future = now.saturating_add(3600);

        let snap_obs = observations_at_mode(&root, &adapter, &test_a, future, true).unwrap();
        assert!(
            !dir_stat_cache::is_cached(app.join("config").as_std_path()),
            "snapshot mode must not read_dir config/ for only 3 direct probes"
        );
        let live_obs = observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert_eq!(snap_obs, live_obs);
        assert_eq!(
            find(&snap_obs, "demo/rails-app/config/application.rb"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&snap_obs, "demo/rails-app/config/boot.rb"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&snap_obs, "demo/rails-app/config/environment.rb"),
            Some(&Observation::Probe)
        );
        assert_eq!(
            find(&snap_obs, "demo/rails-app/config/environments/test.rb"),
            Some(&Observation::Read)
        );
    }

    #[cfg(unix)]
    #[test]
    fn vitest_bridge_root_skips_ancestor_dirs_above_project_dir_with_parity() {
        let (_t, root) = tmp_repo();
        let app = root.join("demo/vitest-app");
        write(&app, "package.json", r#"{"name":"app"}"#);
        write(&app, "tsconfig.json", r#"{}"#);
        write(&app, "src/a.test.ts", "test('a', () => {});\n");

        let adapter = vci_adapter::VitestAdapter::new(&app);
        let test_a = app.join("src/a.test.ts");
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        let snap_obs = observations_at_mode(&root, &adapter, &test_a, future, true).unwrap();
        let live_obs = observations_at_mode(&root, &adapter, &test_a, future, false).unwrap();
        assert_eq!(snap_obs, live_obs);
        assert_eq!(
            find(&snap_obs, "demo/vitest-app/package.json"),
            Some(&Observation::Read)
        );
        assert_eq!(
            find(&snap_obs, "demo/package.json"),
            Some(&Observation::Probe)
        );
        assert_eq!(find(&snap_obs, "package.json"), Some(&Observation::Probe));
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_presence_folding_handles_missing_regular_symlink_dotdot_and_preserves_cacheability()
    {
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        write(&root, "regular_blocker", "not a dir\n");
        write(&root, "real_target/sub/file.txt", "ok\n");
        write(&root, "real_dir/child.txt", "ok\n");
        symlink(root.join("real_target"), root.join("sym_dir")).unwrap();
        symlink(root.join("real_dir/child.txt"), root.join("sym_leaf.txt")).unwrap();

        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        // Load `root` into local `Collector` cache in live mode (`snapshot_mode=false`).
        let mut c = Collector::new_at_mode(&root, future, false, false);
        assert!(c.dir_cache.dir_meta(root.as_std_path()).is_some());

        // Absent intermediate dir folds to Probe while preserving `obs_cacheable`.
        assert!(!c.observe(&root.join("no_such/deep/file.txt")).unwrap());
        assert_eq!(
            c.out.get(&RepoPath::new("no_such/deep/file.txt").unwrap()),
            Some(&Observation::Probe)
        );
        assert!(
            c.obs_cacheable,
            "absent ancestor fold must preserve obs_cacheable"
        );

        // Regular-file intermediate folds to Probe while preserving `obs_cacheable`.
        assert!(
            !c.observe(&root.join("regular_blocker/sub/file.txt"))
                .unwrap()
        );
        assert_eq!(
            c.out
                .get(&RepoPath::new("regular_blocker/sub/file.txt").unwrap()),
            Some(&Observation::Probe)
        );
        assert!(
            c.obs_cacheable,
            "regular-file ancestor fold must preserve obs_cacheable"
        );

        // `..` segment must fail closed (never falsely fold to absent).
        assert!(!c.dir_cache.lookup_loaded_ancestor_absent(
            root.join("no_such/../real_dir/child.txt").as_std_path(),
            root.as_std_path(),
        ));

        // Symlinked intermediate dir must fail closed (never fold to absent) and
        // observe the real target file via live `symlink_metadata`.
        assert!(c.observe(&root.join("sym_dir/sub/file.txt")).unwrap());
        assert_eq!(
            c.out.get(&RepoPath::new("sym_dir/sub/file.txt").unwrap()),
            Some(&Observation::Read)
        );
        assert!(
            c.direct_file_deps
                .iter()
                .any(|(p, _)| p == root.join("sym_dir/sub/file.txt").as_std_path()),
            "symlinked intermediate dir must fall through to live direct-file tracking"
        );

        // Symlinked leaf fails closed and marks `obs_cacheable = false`.
        let mut c_sym = Collector::new_at_mode(&root, future, false, false);
        assert!(c_sym.dir_cache.dir_meta(root.as_std_path()).is_some());
        assert!(c_sym.observe(&root.join("sym_leaf.txt")).unwrap());
        assert!(!c_sym.obs_cacheable);

        // Creating the previously absent directory invalidates live mode cleanly
        // (sleep past Linux's ~4ms coarse timestamp granularity so `root` mtime advances).
        std::thread::sleep(std::time::Duration::from_millis(15));
        write(&root, "no_such/deep/file.txt", "created\n");
        let mut c2 = Collector::new_at_mode(&root, future.saturating_add(10), false, false);
        assert!(c2.dir_cache.dir_meta(root.as_std_path()).is_some());
        assert!(c2.observe(&root.join("no_such/deep/file.txt")).unwrap());
        assert_eq!(
            c2.out.get(&RepoPath::new("no_such/deep/file.txt").unwrap()),
            Some(&Observation::Read)
        );
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_missing_dir_and_live_singleflight_coalescing_preserve_invalidation() {
        use std::sync::{Arc, Barrier};

        let (_t, root) = tmp_repo();
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);
        let missing = root.join("created_later_dir");

        // Snapshot mode records missing dir, and `store_dir_cache` via live mode
        // clears that negative entry once the directory exists.
        assert!(
            dir_stat_cache::listing_meta_at_opts_mode(
                missing.as_std_path(),
                future,
                false,
                false,
                true,
            )
            .is_none()
        );
        write(&missing, "hello.txt", "hi\n");
        let live_res = dir_stat_cache::listing_meta_at_opts_mode(
            missing.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .expect("live mode must observe newly created directory");
        assert!(live_res.2.get(std::ffi::OsStr::new("hello.txt")).is_some());
        let snap_after = dir_stat_cache::listing_meta_at_opts_mode(
            missing.as_std_path(),
            future,
            false,
            false,
            true,
        )
        .expect("snapshot mode must see directory after store_dir_cache clears negative entry");
        assert!(
            snap_after
                .2
                .get(std::ffi::OsStr::new("hello.txt"))
                .is_some()
        );

        // Concurrent cold live-mode directory loads coalesce cleanly.
        let conc_dir = root.join("concurrent_live_dir");
        write(&conc_dir, "a.txt", "a\n");
        write(&conc_dir, "b.txt", "b\n");
        let barrier = Arc::new(Barrier::new(4));
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let b = Arc::clone(&barrier);
                    let d = conc_dir.clone();
                    s.spawn(move || {
                        b.wait();
                        dir_stat_cache::listing_meta_at_opts_mode(
                            d.as_std_path(),
                            future,
                            false,
                            false,
                            false,
                        )
                        .unwrap()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &results {
            assert!(r.2.get(std::ffi::OsStr::new("a.txt")).is_some());
            assert!(r.2.get(std::ffi::OsStr::new("b.txt")).is_some());
        }
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_mode_config_refs_and_tsconfig_direct_read_and_symlink_parity() {
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        let cfg = root.join("vitest.config.ts");
        write(&root, "vitest.config.ts", "import './setup.ts';\n");
        let (lits_snap, dep_snap) =
            dir_stat_cache::read_relative_literals_with_dep_mode(cfg.as_std_path(), future, true)
                .unwrap();
        let (lits_live, dep_live) =
            dir_stat_cache::read_relative_literals_with_dep_mode(cfg.as_std_path(), future, false)
                .unwrap();
        assert_eq!(lits_snap.as_ref(), lits_live.as_ref());
        assert_eq!(dep_snap, dep_live);
        assert!(dep_snap.is_some());
        assert!(lits_snap.iter().any(|s| s == "./setup.ts"));

        // Symlinked config fails closed and preserves exact parity.
        let cfg_sym = root.join("vitest.sym.ts");
        symlink(&cfg, &cfg_sym).unwrap();
        let (sym_snap, sym_dep) = dir_stat_cache::read_relative_literals_with_dep_mode(
            cfg_sym.as_std_path(),
            future,
            true,
        )
        .unwrap();
        assert_eq!(sym_snap.as_ref(), lits_live.as_ref());
        assert!(sym_dep.is_none());

        // Missing config returns None in snapshot mode.
        assert!(
            dir_stat_cache::read_relative_literals_with_dep_mode(
                root.join("missing.config.ts").as_std_path(),
                future,
                true,
            )
            .is_none()
        );

        // `tsconfig.json` direct read + symlink parity in snapshot mode.
        let ts = root.join("tsconfig.json");
        write(
            &root,
            "tsconfig.json",
            r#"{"extends": "./tsconfig.base.json"}"#,
        );
        let (exts_snap, ts_dep_snap) =
            dir_stat_cache::read_tsconfig_extends_with_dep_mode(&ts, future, true).unwrap();
        let (exts_live, ts_dep_live) =
            dir_stat_cache::read_tsconfig_extends_with_dep_mode(&ts, future, false).unwrap();
        assert_eq!(exts_snap.as_ref(), exts_live.as_ref());
        assert_eq!(ts_dep_snap, ts_dep_live);
        assert_eq!(exts_snap.as_ref(), &["./tsconfig.base.json".to_owned()]);

        let ts_sym = root.join("tsconfig.sym.json");
        symlink(&ts, &ts_sym).unwrap();
        let (ts_sym_exts, ts_sym_dep) =
            dir_stat_cache::read_tsconfig_extends_with_dep_mode(&ts_sym, future, true).unwrap();
        assert_eq!(ts_sym_exts.as_ref(), exts_live.as_ref());
        assert!(ts_sym_dep.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn dir_stat_cache_64k_tls_large_dir_and_open_dir_fd_observe_parity() {
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        // 1. Exercise 64 KiB uninit TLS getdents64 buffer across >64 KiB of dirents.
        let big = root.join("many_entries");
        std::fs::create_dir_all(&big).unwrap();
        for i in 0..1900 {
            let name = format!("entry_{i:04}_padding_for_64k_getdents.txt");
            std::fs::write(big.join(&name), b"x").unwrap();
        }
        let snap_direct = dir_stat_cache::read_dir_snapshot_direct(big.as_std_path()).unwrap();
        let (_fp, snap_fp) = dir_stat_cache::read_dir_with_fp_direct(big.as_std_path()).unwrap();
        assert_eq!(snap_direct.len(), 1900);
        assert_eq!(snap_fp.len(), 1900);
        assert_eq!(
            snap_direct.get(std::ffi::OsStr::new(
                "entry_0000_padding_for_64k_getdents.txt"
            )),
            Some(&dir_stat_cache::EntryKind::RegularFile)
        );
        assert_eq!(
            snap_direct.get(std::ffi::OsStr::new(
                "entry_1899_padding_for_64k_getdents.txt"
            )),
            Some(&dir_stat_cache::EntryKind::RegularFile)
        );

        // 2. Verify Collector::observe_with_exists via open dir-fd `newfstatat`
        //    on present, nested, absent, directory, symlink leaf, and symlink dir.
        write(&root, "root.txt", "hello-root");
        write(&root, "sub/nested.txt", "hello-nested");
        symlink(root.join("root.txt"), root.join("leaf.link")).unwrap();
        symlink(root.join("sub"), root.join("dir_link")).unwrap();

        // Seed repo root snapshot (and retain open dir-fd on Linux).
        assert!(cached_dir_snapshot(root.as_std_path()).is_some());

        let run_collector = |snapshot_mode: bool| {
            let mut c = Collector::new_at_mode(&root, future, false, snapshot_mode);
            // Load root dir into LocalDirCache so open dir-fd probing is active.
            let _ = c.dir_cache.dir_meta(root.as_std_path());
            let present_root = c.observe_with_exists(&root.join("root.txt"), None).unwrap();
            let present_nested = c
                .observe_with_exists(&root.join("sub/nested.txt"), None)
                .unwrap();
            let absent_root = c
                .observe_with_exists(&root.join("missing.txt"), None)
                .unwrap();
            let absent_nested = c
                .observe_with_exists(&root.join("sub/missing.txt"), None)
                .unwrap();
            let dir_entry = c.observe_with_exists(&root.join("sub"), None).unwrap();
            let sym_leaf = c
                .observe_with_exists(&root.join("leaf.link"), None)
                .unwrap();
            let sym_nested = c
                .observe_with_exists(&root.join("dir_link/nested.txt"), None)
                .unwrap();
            (
                present_root,
                present_nested,
                absent_root,
                absent_nested,
                dir_entry,
                sym_leaf,
                sym_nested,
                c.out,
            )
        };

        let (pr_s, pn_s, ar_s, an_s, de_s, sl_s, sn_s, map_s) = run_collector(true);
        let (pr_l, pn_l, ar_l, an_l, de_l, sl_l, sn_l, map_l) = run_collector(false);
        assert!(pr_s && pr_l);
        assert!(pn_s && pn_l);
        assert!(!ar_s && !ar_l);
        assert!(!an_s && !an_l);
        assert!(de_s && de_l);
        assert!(sl_s && sl_l);
        assert!(sn_s && sn_l);
        assert_eq!(map_s, map_l);

        // 3. Verify live mutation invalidation (create, delete, replace with symlink).
        let mut_dir = root.join("mut_dir");
        std::fs::create_dir_all(&mut_dir).unwrap();
        write(&root, "mut_dir/a.txt", "v1");
        let (_, _, snap1) = dir_stat_cache::listing_meta_at_opts_mode(
            mut_dir.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            snap1.get(std::ffi::OsStr::new("a.txt")),
            Some(&dir_stat_cache::EntryKind::RegularFile)
        );
        assert_eq!(snap1.get(std::ffi::OsStr::new("b.txt")), None);

        // Mutate directory: add b.txt, replace a.txt with symlink.
        write(&root, "mut_dir/b.txt", "v2");
        std::fs::remove_file(mut_dir.join("a.txt")).unwrap();
        symlink(mut_dir.join("b.txt"), mut_dir.join("a.txt")).unwrap();
        // Use a live Collector at current time (or future+10s) to verify fresh view.
        let live_now = dir_stat_cache::now_unix_secs();
        let (_, _, snap2) = dir_stat_cache::listing_meta_at_opts_mode(
            mut_dir.as_std_path(),
            live_now,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            snap2.get(std::ffi::OsStr::new("b.txt")),
            Some(&dir_stat_cache::EntryKind::RegularFile)
        );
        assert_eq!(
            snap2.get(std::ffi::OsStr::new("a.txt")),
            Some(&dir_stat_cache::EntryKind::Other)
        );
    }

    #[cfg(unix)]
    #[test]
    fn scoped_dir_fd_and_dir_stat_cache_64k_buffer_share_snapshots_and_invalidate_live() {
        use std::os::unix::fs::symlink;

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let sub = root.join("sub");
        let large = root.join("large_64k_dir");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&large).unwrap();
        write(&root, "sub/alpha.txt", "a");

        // Create enough entries (> 2,500) to exceed a single 64 KiB `getdents64` chunk
        // so the multi-iteration drain loop is exercised deterministically.
        const LARGE_COUNT: usize = 2_600;
        for i in 0..LARGE_COUNT {
            let p = large.join(format!("entry_{i:04}_padding_name_for_dirent64.txt"));
            std::fs::File::create(&p).unwrap();
        }

        let future = dir_stat_cache::now_unix_secs() + 10;
        let scope = register_scoped_dir_fd(root.as_std_path());

        // 1. Large directory listing drains every entry accurately via 64 KiB buffer.
        let (_, _, large_snap) = dir_stat_cache::listing_meta_at_opts_mode(
            large.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(large_snap.len(), LARGE_COUNT);
        assert_eq!(
            large_snap.get(std::ffi::OsStr::new(
                "entry_0000_padding_name_for_dirent64.txt"
            )),
            Some(&dir_stat_cache::EntryKind::RegularFile)
        );
        assert_eq!(
            large_snap.get(std::ffi::OsStr::new(
                "entry_2599_padding_name_for_dirent64.txt"
            )),
            Some(&dir_stat_cache::EntryKind::RegularFile)
        );

        // 2. Loaded snapshot in `dir_stat_cache` is shared with `externals`
        //    (`cached_dir_entry_if_loaded_mode`) in both snapshot and live modes.
        let (_, _, _) = dir_stat_cache::listing_meta_at_opts_mode(
            sub.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            cached_dir_entry_if_loaded_mode(sub.as_std_path(), "alpha.txt", future, false),
            Some(Some(EntryKind::RegularFile))
        );
        assert_eq!(
            cached_dir_entry_if_loaded_mode(sub.as_std_path(), "uv.lock", future, false),
            Some(None)
        );

        // 3. Live mutation under active `ScopedDirFdGuard` immediately invalidates
        //    `cached_dir_entry_if_loaded_mode` (fail-closed) and shows up on live lstat.
        write(&root, "sub/uv.lock", "version = 1\n");
        let live_now = dir_stat_cache::now_unix_secs();
        assert_eq!(
            cached_dir_entry_if_loaded_mode(sub.as_std_path(), "uv.lock", live_now, false),
            None
        );
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let st = lstat_under_cached_dir_fd(sub.join("uv.lock").as_std_path())
                .expect("scoped root dir-fd must be active")
                .expect("new file must be visible via fstatat");
            assert!(st.is_file && !st.is_symlink);

            // Replace `sub` with a symlink: live lstat must observe `is_symlink == true`.
            let alt = root.join("alt_dir");
            std::fs::create_dir_all(&alt).unwrap();
            std::fs::remove_dir_all(&sub).unwrap();
            symlink(&alt, &sub).unwrap();
            let sym_st = lstat_under_cached_dir_fd(sub.as_std_path())
                .expect("scoped root dir-fd must be active")
                .expect("replaced subdir must be visible via fstatat");
            assert!(sym_st.is_symlink && !sym_st.is_dir);
        }

        // Dropping the guard unregisters the scoped dir-fd cleanly.
        drop(scope);
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        assert!(
            lstat_under_cached_dir_fd(root.join("alt_dir").as_std_path()).is_none(),
            "dropping ScopedDirFdGuard must evict its token"
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn snapshot_lstat_cache_shares_proofs_and_live_recheck_bypasses() {
        let (_t, root) = tmp_repo();
        let target = root.join("sub/probe.txt");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let _scope = register_scoped_dir_fd(root.as_std_path());

        // 1. Snapshot mode caches negative lstat proof.
        let r1 =
            dir_stat_cache::lstat_under_cached_dir_fd_under_mode(target.as_std_path(), None, true)
                .expect("scoped dir-fd active");
        assert_eq!(r1.unwrap_err().kind(), std::io::ErrorKind::NotFound);

        // 2. Create the file on disk: snapshot mode still sees the snapshot proof,
        //    while live / VCI_PLAN_RECHECK=1 mode (`snapshot_mode = false`) MUST
        //    bypass the snapshot cache and observe the created regular file.
        write(&root, "sub/probe.txt", "fresh");
        let r_snap =
            dir_stat_cache::lstat_under_cached_dir_fd_under_mode(target.as_std_path(), None, true)
                .expect("scoped dir-fd active");
        assert_eq!(r_snap.unwrap_err().kind(), std::io::ErrorKind::NotFound);

        let r_live =
            dir_stat_cache::lstat_under_cached_dir_fd_under_mode(target.as_std_path(), None, false)
                .expect("scoped dir-fd active")
                .expect("live mode must observe created file");
        assert!(r_live.is_file && !r_live.is_symlink);
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn register_scoped_dir_fd_with_preload_shares_dir_walk_and_invalidates_on_change() {
        let (_t, root) = tmp_repo();
        write(&root, "demo/a/file.txt", "a");
        write(&root, "demo/b/file.txt", "b");

        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        // Preload via `register_scoped_dir_fd_with_preload` shares the open dir-fd
        // and populates `dir_stat_cache` in a single open (no second `openat`).
        let scope = register_scoped_dir_fd_with_preload(root.as_std_path(), true);
        let snap1 = dir_stat_cache::listing_meta_at_opts_mode(
            root.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .expect("live dir listing")
        .2;
        assert_eq!(
            snap1.get(std::ffi::OsStr::new("demo")),
            Some(&EntryKind::Directory)
        );
        assert_eq!(snap1.get(std::ffi::OsStr::new("added")), None);

        // Creating a new entry bumps `root`'s dir mtime/ctime -> live mode MUST
        // observe the change fail-closed without needing a manual cache flush.
        std::thread::sleep(std::time::Duration::from_millis(15));
        write(&root, "added/x.txt", "x");
        let future2 = dir_stat_cache::now_unix_secs().saturating_add(7200);
        let snap2 = dir_stat_cache::listing_meta_at_opts_mode(
            root.as_std_path(),
            future2,
            false,
            false,
            false,
        )
        .expect("reloaded live dir listing")
        .2;
        assert_eq!(
            snap2.get(std::ffi::OsStr::new("added")),
            Some(&EntryKind::Directory)
        );
        drop(scope);
    }

    #[cfg(unix)]
    #[test]
    fn live_lookup_loaded_ancestor_absent_folds_missing_and_invalidates_on_create() {
        let (_t, root) = tmp_repo();
        write(&root, "demo/app/a.txt", "ok");
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        // Populate `demo/app` in global `dir_stat_cache` in live mode.
        let app = root.join("demo/app");
        let _ = dir_stat_cache::listing_meta_at_opts_mode(
            app.as_std_path(),
            future,
            false,
            false,
            false,
        )
        .expect("seed app listing");

        // Fresh Collector in live mode (`snapshot_mode = false`) has an empty
        // local `entries` vec yet still folds `demo/app/missing_dir/deep.txt`
        // via live-stat-validated global `dir_stat_cache`.
        let mut c1 = Collector::new_at_mode(&root, future, false, false);
        assert!(c1.dir_cache.lookup_loaded_ancestor_absent(
            app.join("missing_dir/deep.txt").as_std_path(),
            root.as_std_path(),
        ));

        // Once `missing_dir/deep.txt` is created, `demo/app`'s dir stamp changes
        // so live mode MUST fail closed (return `false`, no longer absent).
        std::thread::sleep(std::time::Duration::from_millis(15));
        write(&app, "missing_dir/deep.txt", "now present");
        let future2 = dir_stat_cache::now_unix_secs().saturating_add(7200);
        let mut c2 = Collector::new_at_mode(&root, future2, false, false);
        assert!(!c2.dir_cache.lookup_loaded_ancestor_absent(
            app.join("missing_dir/deep.txt").as_std_path(),
            root.as_std_path(),
        ));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn single_shot_getdents64_and_verified_snapshot_root_parity_large_and_symlink() {
        use std::collections::BTreeMap;
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        let large = root.join("large");
        std::fs::create_dir_all(&large).unwrap();
        // 1,600 entries with 50-byte names exceed the 64 KiB single-shot buffer,
        // exercising multi-batch `getdents64` continuation under single-shot mode.
        let mut expected = BTreeMap::new();
        for i in 0..1600usize {
            let name = format!("entry_{i:04}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt");
            std::fs::File::create(large.join(&name)).unwrap();
            expected.insert(
                std::ffi::OsString::from(name),
                dir_stat_cache::EntryKind::RegularFile,
            );
        }
        std::fs::create_dir(large.join("nested_dir")).unwrap();
        expected.insert(
            std::ffi::OsString::from("nested_dir"),
            dir_stat_cache::EntryKind::Directory,
        );
        symlink(large.join("nested_dir"), large.join("sym_dir")).unwrap();
        expected.insert(
            std::ffi::OsString::from("sym_dir"),
            dir_stat_cache::EntryKind::Other,
        );

        let (_fp, snap) =
            dir_stat_cache::read_dir_with_fp_direct(large.as_std_path()).expect("read large dir");
        assert_eq!(snap.len(), expected.len());
        for (name, kind) in &expected {
            assert_eq!(
                snap.get(name.as_os_str()),
                Some(kind),
                "mismatch for {name:?}"
            );
        }

        // Verified snapshot root: root & immediate child pass; grandchild requires
        // intermediate ancestor proven `EntryKind::Directory` in `dir_stat_cache`;
        // symlink intermediate fails closed; guard drop clears verification.
        let sub = root.join("real_sub");
        let leaf = sub.join("leaf");
        std::fs::create_dir_all(&leaf).unwrap();
        let sym_sub = root.join("sym_sub");
        symlink(&sub, &sym_sub).unwrap();
        let sym_leaf = sym_sub.join("leaf");

        {
            let _guard =
                dir_stat_cache::verify_single_shot_snapshot_root_mode(root.as_std_path(), true);
            // Lazy verification: stays unverified (0 syscalls) until `root` is opened.
            assert!(!dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                root.as_std_path(),
                true
            ));
            // Opening `root` in snapshot mode verifies `root` on its already-open fd
            // and populates `root` into `dir_stat_cache`.
            let future = dir_stat_cache::now_unix_secs().saturating_add(3600);
            let _ = dir_stat_cache::listing_meta_at_opts_mode(
                root.as_std_path(),
                future,
                false,
                false,
                true,
            )
            .expect("seed root snapshot");
            assert!(dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                root.as_std_path(),
                true
            ));
            assert!(dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                sub.as_std_path(),
                true
            ));
            assert!(dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                leaf.as_std_path(),
                true
            ));
            // Unloaded intermediate `real_sub/leaf/deep` fails closed until `real_sub` is loaded.
            assert!(!dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                leaf.join("deep").as_std_path(),
                true
            ));
            // Symlink intermediate (`sym_sub` is EntryKind::Other) MUST fail closed.
            assert!(!dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                sym_leaf.as_std_path(),
                true
            ));
            // Non-snapshot mode MUST always return false.
            assert!(!dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
                root.as_std_path(),
                false
            ));
        }
        assert!(!dir_stat_cache::is_verified_single_shot_snapshot_dir_mode(
            root.as_std_path(),
            true
        ));
    }

    #[cfg(unix)]
    #[test]
    fn cold_direct_open_config_refs_and_tsconfig_parity_and_racy_eviction() {
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        let cfg = root.join("vitest.config.ts");
        write(&root, "vitest.config.ts", "import './setup.ts';\n");
        let cfg_link = root.join("vitest.link.ts");
        symlink(&cfg, &cfg_link).unwrap();

        let (lits1, dep1) =
            dir_stat_cache::read_relative_literals_with_dep_mode(cfg.as_std_path(), future, false)
                .unwrap();
        assert_eq!(&*lits1, &["./setup.ts".to_owned()]);
        assert!(dep1.is_some());

        // Symlink falls through cleanly and never returns a non-symlink dep.
        let (lits_sym, dep_sym) = dir_stat_cache::read_relative_literals_with_dep_mode(
            cfg_link.as_std_path(),
            future,
            false,
        )
        .unwrap();
        assert_eq!(&*lits_sym, &["./setup.ts".to_owned()]);
        assert!(dep_sym.is_none());

        // Missing file returns None.
        assert!(
            dir_stat_cache::read_relative_literals_with_dep_mode(
                root.join("absent.config.ts").as_std_path(),
                future,
                false,
            )
            .is_none()
        );

        // Racy timestamp (`now_sec = 0`) returns content with `dep = None`.
        let racy_cfg = root.join("racy.config.ts");
        write(&root, "racy.config.ts", "import './racy.ts';\n");
        let (racy_lits, racy_dep) =
            dir_stat_cache::read_relative_literals_with_dep_mode(racy_cfg.as_std_path(), 0, false)
                .unwrap();
        assert_eq!(&*racy_lits, &["./racy.ts".to_owned()]);
        assert!(racy_dep.is_none());

        // Cold `tsconfig.json` direct-open: valid, symlink, invalid JSONC error, missing error.
        let ts = root.join("tsconfig.json");
        write(&root, "tsconfig.json", r#"{ "extends": "./base.json" }"#);
        let (exts, ts_dep) =
            dir_stat_cache::read_tsconfig_extends_with_dep_mode(&ts, future, false).unwrap();
        assert_eq!(&*exts, &["./base.json".to_owned()]);
        assert!(ts_dep.is_some());

        let bad_ts = root.join("bad-tsconfig.json");
        write(&root, "bad-tsconfig.json", "{ not json");
        assert!(
            dir_stat_cache::read_tsconfig_extends_with_dep_mode(&bad_ts, future, false).is_err()
        );
        assert!(
            dir_stat_cache::read_tsconfig_extends_with_dep_mode(
                &root.join("no-tsconfig.json"),
                future,
                false,
            )
            .is_err()
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn ancestor_dir_snapshot_reuse_and_rails_single_shot_config_fail_closed() {
        use std::os::unix::fs::symlink;

        let (_t, root) = tmp_repo();
        let future = dir_stat_cache::now_unix_secs().saturating_add(3600);

        // Multi-project sibling layout sharing `apps/` and `root`.
        let p1 = root.join("apps/p1");
        let p2 = root.join("apps/p2");
        write(
            &root,
            "apps/p1/pyproject.toml",
            "[project]\nname = \"p1\"\n",
        );
        write(&root, "apps/p1/tests/test_a.py", "def test_a(): pass\n");
        write(
            &root,
            "apps/p2/pyproject.toml",
            "[project]\nname = \"p2\"\n",
        );
        write(&root, "apps/p2/tests/test_b.py", "def test_b(): pass\n");

        // In scoped `StampWave` recheck mode, sibling projects reuse `apps/`
        // and `root` snapshots AND negative `lstat_under_open_dir_fd` probes.
        let missing_probe = root.join("apps/does_not_exist.toml");
        {
            let _wave =
                crate::externals::file_cache::enter_stamp_wave_scoped_for_test(root.as_std_path());
            let mut local1 = dir_stat_cache::LocalDirCache::new_at_mode(future, false, false);
            assert!(local1.entry_kind(root.as_std_path(), "apps").is_some());
            assert!(
                local1
                    .entry_kind(root.join("apps").as_std_path(), "p1")
                    .is_some()
            );
            assert!(matches!(
                local1.lstat_under_open_dir_fd(missing_probe.as_std_path(), root.as_std_path()),
                Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound
            ));
            assert!(matches!(
                crate::externals::file_cache::lookup_stamp_wave_result(
                    missing_probe.as_std_path(),
                    future
                ),
                Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound
            ));

            // Second sibling project shares the cached ancestor dir snapshots and
            // `StampWave` entries with zero invalidation drift.
            let mut c1 = Collector::new_at_mode(&root, future, false, false);
            pytest_observations(&mut c1, &root, &p1, &p1.join("tests/test_a.py")).unwrap();
            let mut c2 = Collector::new_at_mode(&root, future, false, false);
            pytest_observations(&mut c2, &root, &p2, &p2.join("tests/test_b.py")).unwrap();
            assert_eq!(
                c1.out.get(&RepoPath::new("apps/pyproject.toml").unwrap()),
                Some(&Observation::Probe)
            );
            assert_eq!(
                c2.out.get(&RepoPath::new("apps/pyproject.toml").unwrap()),
                Some(&Observation::Probe)
            );
        }
        // Wave drop clears negative probe.
        assert!(
            crate::externals::file_cache::lookup_stamp_wave_result(
                missing_probe.as_std_path(),
                future
            )
            .is_none()
        );

        // Rails `config/` single-shot snapshot parity + fail-closed symlink check.
        let rails = root.join("demo/rails-app");
        write(
            &root,
            "demo/rails-app/Gemfile",
            "source 'https://rubygems.org'\n",
        );
        write(&root, "demo/rails-app/config/application.rb", "# app\n");
        write(&root, "demo/rails-app/config/boot.rb", "# boot\n");
        write(&root, "demo/rails-app/config/environment.rb", "# env\n");
        let external_rb = root.join("demo/rails-app/real_test_env.rb");
        write(&root, "demo/rails-app/real_test_env.rb", "# test env\n");
        std::fs::create_dir_all(rails.join("config/environments")).unwrap();
        symlink(&external_rb, rails.join("config/environments/test.rb")).unwrap();

        let candidates = vec![
            rails.join("Gemfile"),
            rails.join("config/application.rb"),
            rails.join("config/boot.rb"),
            rails.join("config/environment.rb"),
            rails.join("config/environments/test.rb"),
        ];
        let mut live_c = Collector::new_at_mode(&root, future, false, false);
        rails_observations(&mut live_c, &root, &rails, &candidates).unwrap();

        let _single = dir_stat_cache::verify_single_shot_snapshot_root(root.as_std_path());
        let _ = dir_stat_cache::read_dir_snapshot_direct(root.as_std_path());
        let _ = dir_stat_cache::read_dir_snapshot_direct(root.join("demo").as_std_path());
        let mut snap_c = Collector::new_at_mode(&root, future, false, true);
        rails_observations(&mut snap_c, &root, &rails, &candidates).unwrap();
        assert_eq!(snap_c.out, live_c.out);
    }
}
