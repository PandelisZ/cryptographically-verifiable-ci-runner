//! Fail-closed direct `Cargo.toml` workspace/package/target discovery.
//!
//! Standard Cargo workspaces and standalone packages can be resolved directly
//! from their `Cargo.toml` manifests and package directories in ~0.15 ms with
//! zero subprocesses, eliminating `cargo metadata --no-deps` on cold `vci plan`
//! and XDG workspace-cache reads on warm runs.
//!
//! Any unsupported, ambiguous, symlinked, unstable, or malformed construct
//! returns `None`, causing [`CargoAdapter::load_workspace`] to fall back cleanly
//! to the existing XDG workspace cache + `cargo metadata --no-deps` path.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;

use camino::{Utf8Path, Utf8PathBuf};

use super::{
    CargoAdapter, Dependency, Metadata, Package, SharedEnvCtx, Target, Workspace, canonical,
    child_vars, config, is_clean_portable_ws_root,
};
use crate::ChildEnv;
use crate::golang::normalise;
use crate::pytest::env_var_pub;

/// Opt-out environment variable: set `VCI_CARGO_DIRECT_WORKSPACE=0` to bypass
/// direct `Cargo.toml` discovery and use the XDG workspace cache / `cargo metadata`.
pub(crate) const CARGO_DIRECT_WORKSPACE_ENV: &str = "VCI_CARGO_DIRECT_WORKSPACE";

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

const ALLOWED_WORKSPACE_KEYS: &[&str] = &[
    "members",
    "exclude",
    "default-members",
    "resolver",
    "package",
    "dependencies",
    "lints",
    "metadata",
];

pub(crate) fn direct_workspace_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var_pub(env, CARGO_DIRECT_WORKSPACE_ENV))
        || is_zero(std::env::var_os(CARGO_DIRECT_WORKSPACE_ENV))
}

/// Resolve Cargo's effective `target_directory` from env and Cargo configs
/// without spawning `cargo metadata`. Returns `None` when config files are
/// unreadable, use `include` or `build.build-dir`, specify target-dir
/// templates (`{...}`), or point through a symlinked target directory.
pub(super) fn resolve_target_dir_with_exists(
    project_dir: &Utf8Path,
    env: &ChildEnv,
    cfg_files: &[config::ConfigFile],
) -> Option<(Utf8PathBuf, bool)> {
    if CargoAdapter::child_var(env, "CARGO_BUILD_BUILD_DIR").is_some() {
        return None;
    }
    for c in cfg_files {
        let Ok(t) = &c.table else {
            return None;
        };
        if t.contains_key("include") {
            return None;
        }
        if t.get("build")
            .and_then(toml::Value::as_table)
            .is_some_and(|b| b.contains_key("build-dir"))
        {
            return None;
        }
    }

    let raw = if let Some(v) = CargoAdapter::child_var(env, "CARGO_TARGET_DIR") {
        resolve_path_rel(project_dir, &v)?
    } else if let Some(v) = CargoAdapter::child_var(env, "CARGO_BUILD_TARGET_DIR") {
        resolve_path_rel(project_dir, &v)?
    } else if let Some((cfg_path, val)) = first_config_target_dir(cfg_files)? {
        let base = config_base_dir(cfg_path)?;
        resolve_path_rel(base, &val)?
    } else {
        project_dir.join("target")
    };

    match std::fs::symlink_metadata(raw.as_std_path()) {
        Ok(m) if m.file_type().is_symlink() => return None,
        Ok(_) if raw.parent() == Some(project_dir) => return Some((raw, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && raw.parent() == Some(project_dir) => {
            return Some((raw, false));
        }
        Ok(_) => return Some((canonical(&raw), true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some((canonical(&raw), false));
        }
        Err(_) => {}
    }
    Some((canonical(&raw), true))
}

fn first_config_target_dir(
    cfg_files: &[config::ConfigFile],
) -> Option<Option<(&Utf8Path, String)>> {
    for c in cfg_files {
        let Ok(t) = &c.table else {
            return None;
        };
        let Some(val) = t
            .get("build")
            .and_then(toml::Value::as_table)
            .and_then(|b| b.get("target-dir"))
        else {
            continue;
        };
        let s = val.as_str()?;
        if s.is_empty() || s.contains('{') || s.contains('}') {
            return None;
        }
        return Some(Some((c.path.as_path(), s.to_owned())));
    }
    Some(None)
}

fn config_base_dir(cfg_path: &Utf8Path) -> Option<&Utf8Path> {
    let parent = cfg_path.parent()?;
    if parent.file_name() == Some(".cargo") {
        parent.parent()
    } else {
        Some(parent)
    }
}

fn resolve_path_rel(base: &Utf8Path, val: &str) -> Option<Utf8PathBuf> {
    if val.is_empty() || val.contains('{') || val.contains('}') {
        return None;
    }
    let p = Utf8Path::new(val);
    let abs = if p.is_absolute() {
        p.to_owned()
    } else {
        base.join(p)
    };
    Some(normalise(&abs))
}

/// Attempt to discover `Workspace` directly from `Cargo.toml` manifests.
/// Returns `None` on any unsupported, ambiguous, or complex feature so the
/// caller falls back cleanly to `cargo metadata --no-deps`.
pub(crate) fn try_load_direct_workspace(
    adapter: &CargoAdapter,
    env: &ChildEnv,
    ctx: &SharedEnvCtx,
) -> Option<Workspace> {
    #[cfg(not(unix))]
    {
        let _ = (adapter, env, ctx);
        None
    }
    #[cfg(unix)]
    {
        let _s = vci_core::span!(info, "vci.cargo.direct_workspace");
        if direct_workspace_disabled(env) || adapter.cargo != "cargo" {
            return None;
        }
        let root = &adapter.project_dir;
        if !is_clean_portable_ws_root(root) {
            return None;
        }
        // Fail closed on unstable Cargo flags or cross-target overrides.
        for (k, v) in child_vars(env) {
            if v.is_empty() {
                continue;
            }
            if k.starts_with("CARGO_UNSTABLE_")
                || k == "RUSTC_BOOTSTRAP"
                || k == "CARGO_BUILD_BUILD_DIR"
                || k == "CARGO_BUILD_TARGET"
            {
                return None;
            }
        }
        if !adapter.has_lock_file() {
            return None;
        }

        let target_dir = ctx.target_dir(env)?.to_owned();

        let root_manifest_path = root.join("Cargo.toml");
        let root_text = read_regular_file_no_symlink_to_string(root_manifest_path.as_std_path())?;
        let root_table: toml::Table = toml::from_str(&root_text).ok()?;

        if root_table.contains_key("cargo-features")
            || root_table.contains_key("patch")
            || root_table.contains_key("replace")
        {
            return None;
        }

        let (member_dirs, ws_pkg, ws_deps) = if let Some(ws_val) = root_table.get("workspace") {
            let ws_tbl = ws_val.as_table()?;
            for k in ws_tbl.keys() {
                if !ALLOWED_WORKSPACE_KEYS.contains(&k.as_str()) {
                    return None;
                }
            }
            let dirs = resolve_workspace_members(root, &root_table, ws_tbl)?;
            let ws_pkg = ws_tbl.get("package").and_then(toml::Value::as_table);
            let ws_deps = ws_tbl.get("dependencies").and_then(toml::Value::as_table);
            (dirs, ws_pkg, ws_deps)
        } else {
            if !root_table.get("package").is_some_and(toml::Value::is_table) {
                return None;
            }
            // If an enclosing directory has a `Cargo.toml`, Cargo may treat
            // `root` as a member of an outer workspace (which `load_workspace`
            // rejects with an exact diagnostic). Fall back to `cargo metadata`.
            if let Some(parent) = root.parent() {
                for anc in parent.ancestors() {
                    if anc.join("Cargo.toml").exists() {
                        return None;
                    }
                }
            }
            (vec![root.clone()], None, None)
        };

        let member_dir_set: BTreeSet<Utf8PathBuf> = member_dirs.iter().cloned().collect();
        let is_standalone = !root_table.contains_key("workspace");

        let mut packages: Vec<Package> = Vec::with_capacity(member_dirs.len());
        let mut workspace_members: Vec<String> = Vec::with_capacity(member_dirs.len());
        let mut member_manifest_bytes: std::collections::BTreeMap<
            Utf8PathBuf,
            std::sync::Arc<Vec<u8>>,
        > = std::collections::BTreeMap::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();

        for dir in &member_dirs {
            if !is_clean_portable_ws_root(dir) {
                return None;
            }
            let (pkg, raw_bytes) = parse_member_package(
                root,
                dir,
                if dir == root { Some(&root_table) } else { None },
                ws_pkg,
                ws_deps,
                &member_dir_set,
                is_standalone,
            )?;
            if !seen_ids.insert(pkg.id.clone()) {
                return None;
            }
            if let Some(bytes) = raw_bytes {
                member_manifest_bytes.insert(dir.join("Cargo.toml"), std::sync::Arc::new(bytes));
            }
            workspace_members.push(pkg.id.clone());
            packages.push(pkg);
        }

        let meta = Metadata {
            packages,
            workspace_members,
            workspace_root: root.to_string(),
            target_directory: target_dir.to_string(),
        };
        Some(Workspace {
            meta,
            root: root.clone(),
            target_dir,
            root_manifest_bytes: Some(std::sync::Arc::new(root_text.into_bytes())),
            member_manifest_bytes,
            members_canonical: true,
        })
    }
}

#[cfg(unix)]
fn read_regular_file_no_symlink_to_string(p: &Path) -> Option<String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut stack_buf = [0u8; 8192];
    let n = loop {
        match file.read(&mut stack_buf) {
            Ok(n) => break n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };
    let bytes = if n < stack_buf.len() {
        stack_buf[..n].to_vec()
    } else {
        let cap = usize::try_from(meta.len()).unwrap_or(16384).max(16384);
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&stack_buf[..n]);
        file.read_to_end(&mut out).ok()?;
        out
    };
    String::from_utf8(bytes).ok()
}

#[cfg(not(unix))]
fn read_regular_file_no_symlink_to_string(p: &Path) -> Option<String> {
    if !is_regular_file_no_symlink(p) {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Regular,
    Dir,
    OtherOrSymlink,
    Unknown,
}

#[derive(Debug, Default, Clone, Copy)]
struct PkgDirEntries {
    readme_md: Option<EntryKind>,
    readme_txt: Option<EntryKind>,
    readme: Option<EntryKind>,
    src: Option<EntryKind>,
    examples: Option<EntryKind>,
    tests: Option<EntryKind>,
    benches: Option<EntryKind>,
    build_rs: Option<EntryKind>,
}

/// Open `pkg_dir` once with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (verifying
/// that `pkg_dir` itself is a non-symlink directory) and scan its top-level
/// entries via `SYS_getdents64` (zero `fcntl`s, zero heap allocations for
/// irrelevant names) to eliminate per-crate `statx` ENOENT probes for
/// `README*`, `examples`, `tests`, `benches`, `build.rs`, and `src`.
#[cfg(target_os = "linux")]
fn scan_pkg_dir_no_symlink(pkg_dir: &Path) -> Option<PkgDirEntries> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::io::AsRawFd as _;

    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(pkg_dir)
        .ok()?;
    let fd = dir_file.as_raw_fd();
    let mut entries = PkgDirEntries::default();
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: `fd` is a valid open directory fd owned by `dir_file` and
        // `buf` is a valid writable stack buffer of length `buf.len()`.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            break;
        }
        let nread = usize::try_from(n).ok()?;
        let mut pos = 0usize;
        while pos + 19 <= nread {
            let reclen = usize::from(u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]));
            if reclen < 19 || pos + reclen > nread {
                return None;
            }
            let d_type = buf[pos + 18];
            let raw_name = &buf[pos + 19..pos + reclen];
            let nul = raw_name.iter().position(|&b| b == 0)?;
            let name = &raw_name[..nul];
            let kind = match d_type {
                libc::DT_REG => EntryKind::Regular,
                libc::DT_DIR => EntryKind::Dir,
                libc::DT_UNKNOWN => EntryKind::Unknown,
                _ => EntryKind::OtherOrSymlink,
            };
            match name {
                b"README.md" => entries.readme_md = Some(kind),
                b"README.txt" => entries.readme_txt = Some(kind),
                b"README" => entries.readme = Some(kind),
                b"src" => entries.src = Some(kind),
                b"examples" => entries.examples = Some(kind),
                b"tests" => entries.tests = Some(kind),
                b"benches" => entries.benches = Some(kind),
                b"build.rs" => entries.build_rs = Some(kind),
                _ => {}
            }
            pos += reclen;
        }
    }
    Some(entries)
}

#[cfg(not(target_os = "linux"))]
fn scan_pkg_dir_no_symlink(pkg_dir: &Path) -> Option<PkgDirEntries> {
    if !is_dir_no_symlink(pkg_dir) {
        return None;
    }
    Some(PkgDirEntries {
        readme_md: Some(EntryKind::Unknown),
        readme_txt: Some(EntryKind::Unknown),
        readme: Some(EntryKind::Unknown),
        src: Some(EntryKind::Unknown),
        examples: Some(EntryKind::Unknown),
        tests: Some(EntryKind::Unknown),
        benches: Some(EntryKind::Unknown),
        build_rs: Some(EntryKind::Unknown),
    })
}

fn is_regular_file_no_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file())
}

fn is_dir_no_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// Verify no path component strictly between `root` and `descendant` (inclusive
/// of `descendant`) is a symlink.
fn no_symlinks_under(root: &Utf8Path, descendant: &Utf8Path) -> bool {
    let Ok(rel) = descendant.strip_prefix(root) else {
        return false;
    };
    let mut cur = root.to_owned();
    for comp in rel.components() {
        cur.push(comp.as_str());
        if !is_dir_no_symlink(cur.as_std_path()) {
            return false;
        }
    }
    true
}

/// Verify no intermediate path component strictly between `root` and
/// `descendant` (excluding `descendant` itself) is a symlink.
fn no_intermediate_symlinks_under(root: &Utf8Path, descendant: &Utf8Path) -> bool {
    match descendant.parent() {
        Some(parent) if parent != root => no_symlinks_under(root, parent),
        Some(_) => true,
        None => false,
    }
}

fn is_safe_rel_pattern(pat: &str) -> bool {
    !pat.is_empty()
        && !pat.starts_with('/')
        && !pat.contains('\\')
        && !pat.split('/').any(|c| c == "..")
}

fn resolve_workspace_members(
    root: &Utf8Path,
    root_table: &toml::Table,
    ws_tbl: &toml::Table,
) -> Option<Vec<Utf8PathBuf>> {
    let mut members: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let has_root_pkg = root_table.get("package").is_some_and(toml::Value::is_table);
    let has_exclude = ws_tbl.contains_key("exclude");
    if has_root_pkg {
        members.insert(root.to_owned());
    }

    if let Some(m_val) = ws_tbl.get("members") {
        let arr = m_val.as_array()?;
        for item in arr {
            let pat = item.as_str()?;
            if !is_safe_rel_pattern(pat) {
                return None;
            }
            if pat.contains('?') || pat.contains('[') || pat.contains("**") {
                return None;
            }
            if pat.contains('*') {
                // Support only trailing single-level `prefix/*` or `*`.
                let base_rel = if pat == "*" {
                    ""
                } else {
                    let prefix = pat.strip_suffix("/*")?;
                    if prefix.contains('*') {
                        return None;
                    }
                    prefix
                };
                let base_dir = if base_rel.is_empty() {
                    root.to_owned()
                } else {
                    normalise(&root.join(base_rel))
                };
                if !base_dir.starts_with(root) || !no_symlinks_under(root, &base_dir) {
                    return None;
                }
                let mut matched = 0usize;
                for ent in base_dir.read_dir_utf8().ok()? {
                    let ent = ent.ok()?;
                    let ft = ent.file_type().ok()?;
                    let name = ent.file_name();
                    if ft.is_symlink() {
                        return None;
                    }
                    if !ft.is_dir() {
                        continue;
                    }
                    let dir = ent.path().to_owned();
                    let manifest = dir.join("Cargo.toml");
                    if manifest.exists() {
                        if name.starts_with('.') {
                            return None;
                        }
                        if !is_regular_file_no_symlink(manifest.as_std_path()) {
                            return None;
                        }
                        members.insert(dir);
                        matched += 1;
                    }
                }
                if matched == 0 {
                    return None;
                }
            } else {
                let dir = normalise(&root.join(pat));
                if !dir.starts_with(root) {
                    return None;
                }
                if has_exclude {
                    if dir != root && !no_symlinks_under(root, &dir) {
                        return None;
                    }
                    if !is_regular_file_no_symlink(dir.join("Cargo.toml").as_std_path()) {
                        return None;
                    }
                } else if dir != root && !no_intermediate_symlinks_under(root, &dir) {
                    return None;
                }
                members.insert(dir);
            }
        }
    }

    if let Some(ex_val) = ws_tbl.get("exclude") {
        let arr = ex_val.as_array()?;
        let mut excludes: Vec<Utf8PathBuf> = Vec::with_capacity(arr.len());
        for item in arr {
            let pat = item.as_str()?;
            if !is_safe_rel_pattern(pat)
                || pat.contains('*')
                || pat.contains('?')
                || pat.contains('[')
            {
                return None;
            }
            let ex_dir = normalise(&root.join(pat));
            if !ex_dir.starts_with(root) {
                return None;
            }
            if has_root_pkg && ex_dir == root {
                return None;
            }
            excludes.push(ex_dir);
        }
        members.retain(|m| !excludes.iter().any(|ex| m == ex || m.starts_with(ex)));
    }

    if members.is_empty() {
        return None;
    }
    Some(members.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
fn parse_member_package(
    ws_root: &Utf8Path,
    pkg_dir: &Utf8Path,
    parsed_root: Option<&toml::Table>,
    ws_pkg: Option<&toml::Table>,
    ws_deps: Option<&toml::Table>,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<(Package, Option<Vec<u8>>)> {
    // Open `pkg_dir` once with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (proving
    // `pkg_dir` is a non-symlink directory) and scan top-level entries for
    // `README*`, `src`, `examples`, `tests`, `benches`, and `build.rs`.
    let dir_entries = scan_pkg_dir_no_symlink(pkg_dir.as_std_path())?;
    let manifest_path = pkg_dir.join("Cargo.toml");
    let owned_table: toml::Table;
    let raw_bytes: Option<Vec<u8>>;
    let tbl = match parsed_root {
        Some(t) => {
            raw_bytes = None;
            t
        }
        None => {
            let text = read_regular_file_no_symlink_to_string(manifest_path.as_std_path())?;
            owned_table = toml::from_str(&text).ok()?;
            raw_bytes = Some(text.into_bytes());
            &owned_table
        }
    };

    if (parsed_root.is_none() && tbl.contains_key("workspace"))
        || tbl.contains_key("cargo-features")
        || tbl.contains_key("patch")
        || tbl.contains_key("replace")
        || tbl.contains_key("dev_dependencies")
        || tbl.contains_key("build_dependencies")
    {
        return None;
    }

    let pkg = tbl.get("package")?.as_table()?;
    if pkg.contains_key("workspace") {
        return None;
    }
    let name = pkg.get("name")?.as_str()?.to_owned();
    if name.is_empty() {
        return None;
    }
    let version = resolve_pkg_string(pkg.get("version"), ws_pkg, "version")?;
    let edition = resolve_pkg_string(pkg.get("edition"), ws_pkg, "edition")?;
    if !matches!(edition.as_str(), "2018" | "2021" | "2024") {
        return None;
    }

    let authors = resolve_pkg_string_vec(pkg.get("authors"), ws_pkg, "authors")?;
    let description = resolve_opt_pkg_string(pkg.get("description"), ws_pkg, "description")?;
    let homepage = resolve_opt_pkg_string(pkg.get("homepage"), ws_pkg, "homepage")?;
    let repository = resolve_opt_pkg_string(pkg.get("repository"), ws_pkg, "repository")?;
    let license = resolve_opt_pkg_string(pkg.get("license"), ws_pkg, "license")?;
    let rust_version = resolve_opt_pkg_string(pkg.get("rust-version"), ws_pkg, "rust-version")?;
    let license_file = match pkg.get("license-file") {
        None => None,
        Some(toml::Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    let readme = resolve_readme(pkg_dir, pkg.get("readme"), &dir_entries)?;

    let id = package_id(pkg_dir, &name, &version)?;

    let dependencies =
        parse_all_dependencies(ws_root, pkg_dir, tbl, ws_deps, member_dirs, is_standalone)?;
    let features = parse_features(tbl, &dependencies)?;
    let targets = discover_targets(pkg_dir, &name, pkg, tbl, &dir_entries)?;
    if targets.is_empty() {
        return None;
    }

    Some((
        Package {
            id,
            name,
            version,
            manifest_path: manifest_path.to_string(),
            targets,
            features,
            dependencies,
            authors,
            description,
            homepage,
            repository,
            license,
            license_file,
            rust_version,
            readme,
        },
        raw_bytes,
    ))
}

fn package_id(pkg_dir: &Utf8Path, name: &str, version: &str) -> Option<String> {
    let dir_name = pkg_dir.file_name()?;
    if dir_name == name {
        Some(format!("path+file://{pkg_dir}#{version}"))
    } else {
        Some(format!("path+file://{pkg_dir}#{name}@{version}"))
    }
}

fn is_workspace_inherit(v: &toml::Value) -> Option<bool> {
    let t = v.as_table()?;
    if t.len() == 1 && t.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        Some(true)
    } else {
        None
    }
}

fn resolve_pkg_string(
    val: Option<&toml::Value>,
    ws_pkg: Option<&toml::Table>,
    field: &str,
) -> Option<String> {
    let v = val?;
    if let Some(s) = v.as_str() {
        return Some(s.to_owned());
    }
    if is_workspace_inherit(v) == Some(true) {
        return ws_pkg?.get(field)?.as_str().map(str::to_owned);
    }
    None
}

fn resolve_opt_pkg_string(
    val: Option<&toml::Value>,
    ws_pkg: Option<&toml::Table>,
    field: &str,
) -> Option<Option<String>> {
    let Some(v) = val else {
        return Some(None);
    };
    if let Some(s) = v.as_str() {
        return Some(Some(s.to_owned()));
    }
    if is_workspace_inherit(v) == Some(true) {
        return Some(Some(ws_pkg?.get(field)?.as_str()?.to_owned()));
    }
    None
}

fn resolve_pkg_string_vec(
    val: Option<&toml::Value>,
    ws_pkg: Option<&toml::Table>,
    field: &str,
) -> Option<Vec<String>> {
    let Some(v) = val else {
        return Some(Vec::new());
    };
    let arr = if let Some(a) = v.as_array() {
        a
    } else if is_workspace_inherit(v) == Some(true) {
        ws_pkg?.get(field)?.as_array()?
    } else {
        return None;
    };
    arr.iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
}

fn resolve_readme(
    pkg_dir: &Utf8Path,
    val: Option<&toml::Value>,
    dir_entries: &PkgDirEntries,
) -> Option<Option<String>> {
    match val {
        Some(toml::Value::Boolean(false)) => Some(None),
        Some(toml::Value::String(s)) => Some(Some(s.clone())),
        Some(_) => None,
        None => {
            for (candidate, hint) in [
                ("README.md", dir_entries.readme_md),
                ("README.txt", dir_entries.readme_txt),
                ("README", dir_entries.readme),
            ] {
                match hint {
                    None => continue,
                    Some(EntryKind::Regular) => return Some(Some(candidate.to_owned())),
                    Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
                    Some(EntryKind::Unknown) => {
                        let p = pkg_dir.join(candidate);
                        match std::fs::symlink_metadata(p.as_std_path()) {
                            Ok(m) if m.file_type().is_file() => {
                                return Some(Some(candidate.to_owned()));
                            }
                            Ok(_) => return None,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => return None,
                        }
                    }
                }
            }
            Some(None)
        }
    }
}

fn parse_all_dependencies(
    ws_root: &Utf8Path,
    pkg_dir: &Utf8Path,
    tbl: &toml::Table,
    ws_deps: Option<&toml::Table>,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<Vec<Dependency>> {
    let mut deps = Vec::new();
    for (section, kind) in [
        ("dependencies", None),
        ("dev-dependencies", Some("dev")),
        ("build-dependencies", Some("build")),
    ] {
        if let Some(sec) = tbl.get(section) {
            let sec_tbl = sec.as_table()?;
            for (k, v) in sec_tbl {
                deps.push(parse_one_dep(
                    ws_root,
                    pkg_dir,
                    k,
                    v,
                    kind,
                    None,
                    ws_deps,
                    member_dirs,
                    is_standalone,
                )?);
            }
        }
    }

    if let Some(targets_val) = tbl.get("target") {
        let targets_tbl = targets_val.as_table()?;
        for (target_spec, target_val) in targets_tbl {
            let t = target_val.as_table()?;
            if t.contains_key("dev_dependencies") || t.contains_key("build_dependencies") {
                return None;
            }
            for (section, kind) in [
                ("dependencies", None),
                ("dev-dependencies", Some("dev")),
                ("build-dependencies", Some("build")),
            ] {
                if let Some(sec) = t.get(section) {
                    let sec_tbl = sec.as_table()?;
                    for (k, v) in sec_tbl {
                        deps.push(parse_one_dep(
                            ws_root,
                            pkg_dir,
                            k,
                            v,
                            kind,
                            Some(target_spec),
                            ws_deps,
                            member_dirs,
                            is_standalone,
                        )?);
                    }
                }
            }
        }
    }

    Some(deps)
}

#[allow(clippy::too_many_arguments)]
fn parse_one_dep(
    ws_root: &Utf8Path,
    pkg_dir: &Utf8Path,
    dep_key: &str,
    val: &toml::Value,
    kind: Option<&str>,
    target: Option<&str>,
    ws_deps: Option<&toml::Table>,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<Dependency> {
    if let Some(ver) = val.as_str() {
        if ver.is_empty() {
            return None;
        }
        return Some(Dependency {
            name: dep_key.to_owned(),
            kind: kind.map(str::to_owned),
            rename: None,
            optional: false,
            uses_default_features: true,
            features: Vec::new(),
            target: target.map(str::to_owned),
            path: None,
            source: Some(CRATES_IO_SOURCE.to_owned()),
        });
    }

    let t = val.as_table()?;
    if t.contains_key("git")
        || t.contains_key("branch")
        || t.contains_key("tag")
        || t.contains_key("rev")
        || t.contains_key("registry")
        || t.contains_key("registry-index")
        || t.contains_key("artifact")
        || t.contains_key("default_features")
    {
        return None;
    }

    if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
        if t.contains_key("package") || t.contains_key("path") || t.contains_key("version") {
            return None;
        }
        let ws_val = ws_deps?.get(dep_key)?;
        let (ws_name, ws_rename, ws_def, ws_feats, ws_path) = match ws_val {
            toml::Value::String(ver) => {
                if ver.is_empty() {
                    return None;
                }
                (dep_key.to_owned(), None, true, Vec::new(), None)
            }
            toml::Value::Table(wt) => {
                if wt.contains_key("git")
                    || wt.contains_key("branch")
                    || wt.contains_key("tag")
                    || wt.contains_key("rev")
                    || wt.contains_key("registry")
                    || wt.contains_key("registry-index")
                    || wt.contains_key("artifact")
                    || wt.contains_key("default_features")
                    || wt.contains_key("optional")
                {
                    return None;
                }
                let (name, rename) = dep_name_and_rename(dep_key, wt.get("package"))?;
                let def = match wt.get("default-features") {
                    None => true,
                    Some(v) => v.as_bool()?,
                };
                let feats = parse_string_array_opt(wt.get("features"))?;
                let path = match wt.get("path") {
                    None => None,
                    Some(pv) => Some(resolve_dep_path(
                        ws_root,
                        ws_root,
                        pv.as_str()?,
                        member_dirs,
                        is_standalone,
                    )?),
                };
                (name, rename, def, feats, path)
            }
            _ => return None,
        };

        let mem_def = match t.get("default-features") {
            None => None,
            Some(v) => Some(v.as_bool()?),
        };
        // Fail closed when member disables workspace default-features (Cargo
        // version-dependent behavior / warning).
        if ws_def && mem_def == Some(false) {
            return None;
        }
        let uses_default_features = mem_def.unwrap_or(ws_def);
        let optional = match t.get("optional") {
            None => false,
            Some(v) => v.as_bool()?,
        };
        let mut features = ws_feats;
        for f in parse_string_array_opt(t.get("features"))? {
            if !features.contains(&f) {
                features.push(f);
            }
        }
        let source = if ws_path.is_some() {
            None
        } else {
            Some(CRATES_IO_SOURCE.to_owned())
        };
        return Some(Dependency {
            name: ws_name,
            kind: kind.map(str::to_owned),
            rename: ws_rename,
            optional,
            uses_default_features,
            features,
            target: target.map(str::to_owned),
            path: ws_path,
            source,
        });
    }

    if t.contains_key("workspace") {
        return None;
    }

    let (name, rename) = dep_name_and_rename(dep_key, t.get("package"))?;
    let optional = match t.get("optional") {
        None => false,
        Some(v) => v.as_bool()?,
    };
    let uses_default_features = match t.get("default-features") {
        None => true,
        Some(v) => v.as_bool()?,
    };
    let features = parse_string_array_opt(t.get("features"))?;
    let path = match t.get("path") {
        None => None,
        Some(pv) => Some(resolve_dep_path(
            ws_root,
            pkg_dir,
            pv.as_str()?,
            member_dirs,
            is_standalone,
        )?),
    };
    if path.is_none() && !t.contains_key("version") {
        return None;
    }
    let source = if path.is_some() {
        None
    } else {
        Some(CRATES_IO_SOURCE.to_owned())
    };
    Some(Dependency {
        name,
        kind: kind.map(str::to_owned),
        rename,
        optional,
        uses_default_features,
        features,
        target: target.map(str::to_owned),
        path,
        source,
    })
}

fn dep_name_and_rename(
    dep_key: &str,
    pkg_val: Option<&toml::Value>,
) -> Option<(String, Option<String>)> {
    match pkg_val {
        None => Some((dep_key.to_owned(), None)),
        Some(v) => {
            let actual = v.as_str()?;
            if actual.is_empty() || actual == dep_key {
                return None;
            }
            Some((actual.to_owned(), Some(dep_key.to_owned())))
        }
    }
}

fn parse_string_array_opt(val: Option<&toml::Value>) -> Option<Vec<String>> {
    let Some(v) = val else {
        return Some(Vec::new());
    };
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

fn resolve_dep_path(
    ws_root: &Utf8Path,
    base_dir: &Utf8Path,
    rel: &str,
    member_dirs: &BTreeSet<Utf8PathBuf>,
    is_standalone: bool,
) -> Option<String> {
    if is_standalone || rel.is_empty() || rel.contains('\\') {
        return None;
    }
    let p = Utf8Path::new(rel);
    if p.is_absolute() {
        return None;
    }
    // Every directory from `ws_root` down to `base_dir` inclusive is already
    // verified symlink-free during `try_load_direct_workspace` +
    // `scan_pkg_dir_no_symlink`. Collapse leading `..`/`.` segments directly
    // against `base_dir` (failing closed if they escape `ws_root`) so
    // `normalise` does not re-stat `base_dir` for standard `../sibling` deps.
    let mut cur = base_dir.to_owned();
    let mut seen_normal = false;
    let mut has_bounce = false;
    for comp in p.components() {
        match comp {
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::ParentDir if !seen_normal => {
                if cur == ws_root || !cur.starts_with(ws_root) {
                    return None;
                }
                cur = cur.parent()?.to_owned();
            }
            camino::Utf8Component::ParentDir => {
                has_bounce = true;
                cur.push("..");
            }
            camino::Utf8Component::Normal(seg) => {
                seen_normal = true;
                cur.push(seg);
            }
            camino::Utf8Component::RootDir | camino::Utf8Component::Prefix(_) => return None,
        }
    }
    let abs = if has_bounce { normalise(&cur) } else { cur };
    // Fail closed if the path dep is outside the workspace or not an explicit
    // workspace member (Cargo would auto-add in-workspace path deps as implicit
    // workspace members).
    if !abs.starts_with(ws_root) || !member_dirs.contains(&abs) {
        return None;
    }
    if has_bounce && !is_dir_no_symlink(abs.as_std_path()) {
        return None;
    }
    Some(abs.to_string())
}

fn parse_features(
    tbl: &toml::Table,
    dependencies: &[Dependency],
) -> Option<BTreeMap<String, Vec<String>>> {
    let mut features: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut explicit_dep_syntax: BTreeSet<String> = BTreeSet::new();

    if let Some(f_val) = tbl.get("features") {
        let f_tbl = f_val.as_table()?;
        for (k, v) in f_tbl {
            let items = parse_string_array_opt(Some(v))?;
            for item in &items {
                if let Some(dep_name) = item.strip_prefix("dep:") {
                    explicit_dep_syntax.insert(dep_name.to_owned());
                }
            }
            features.insert(k.clone(), items);
        }
    }

    // Cargo creates an implicit feature `<dep_key> = ["dep:<dep_key>"]` for
    // every optional dependency not explicitly referenced via `dep:<dep_key>`.
    let mut opt_keys: BTreeSet<&str> = BTreeSet::new();
    for d in dependencies {
        if d.optional {
            opt_keys.insert(d.rename.as_deref().unwrap_or(d.name.as_str()));
        }
    }
    for key in opt_keys {
        if explicit_dep_syntax.contains(key) {
            continue;
        }
        if features.contains_key(key) {
            // Explicit feature colliding with optional dep name without
            // `dep:` syntax: let `cargo metadata` produce exact expansion.
            return None;
        }
        features.insert(key.to_owned(), vec![format!("dep:{key}")]);
    }

    Some(features)
}

fn opt_bool(tbl: &toml::Table, key: &str, default: bool) -> Option<bool> {
    match tbl.get(key) {
        None => Some(default),
        Some(v) => v.as_bool(),
    }
}

fn discover_targets(
    pkg_dir: &Utf8Path,
    pkg_name: &str,
    pkg: &toml::Table,
    tbl: &toml::Table,
    dir_entries: &PkgDirEntries,
) -> Option<Vec<Target>> {
    let mut targets = Vec::new();
    let autolib = opt_bool(pkg, "autolib", true)?;
    let autobins = opt_bool(pkg, "autobins", true)?;
    let autoexamples = opt_bool(pkg, "autoexamples", true)?;
    let autotests = opt_bool(pkg, "autotests", true)?;
    let autobenches = opt_bool(pkg, "autobenches", true)?;

    // 1) Library target.
    if let Some(lib_val) = tbl.get("lib") {
        let lt = lib_val.as_table()?;
        if lt.contains_key("crate_type") || lt.contains_key("proc_macro") {
            return None;
        }
        let rel_path = match lt.get("path") {
            Some(v) => v.as_str()?,
            None => "src/lib.rs",
        };
        let src = resolve_target_src_with_entries(pkg_dir, rel_path, Some(dir_entries))?;
        if !is_regular_file_no_symlink(src.as_std_path()) {
            return None;
        }
        let name = match lt.get("name") {
            Some(v) => v.as_str()?.to_owned(),
            None => pkg_name.replace('-', "_"),
        };
        let proc_macro = opt_bool(lt, "proc-macro", false)?;
        let kind = if let Some(ct) = lt.get("crate-type") {
            let arr = parse_string_array_opt(Some(ct))?;
            if arr.is_empty() || proc_macro {
                return None;
            }
            arr
        } else if proc_macro {
            vec!["proc-macro".to_owned()]
        } else {
            vec!["lib".to_owned()]
        };
        let test = opt_bool(lt, "test", true)?;
        let default_doctest = kind
            .iter()
            .any(|k| matches!(k.as_str(), "lib" | "rlib" | "proc-macro"));
        let doctest = opt_bool(lt, "doctest", default_doctest)?;
        let required_features = parse_string_array_opt(lt.get("required-features"))?;
        targets.push(Target {
            name,
            kind,
            test,
            doctest,
            required_features,
        });
    } else if autolib {
        match dir_entries.src {
            None => {}
            Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
            Some(EntryKind::Dir | EntryKind::Unknown) => {
                let default_lib = pkg_dir.join("src/lib.rs");
                match std::fs::symlink_metadata(default_lib.as_std_path()) {
                    Ok(m) if m.file_type().is_file() => {
                        targets.push(Target {
                            name: pkg_name.replace('-', "_"),
                            kind: vec!["lib".to_owned()],
                            test: true,
                            doctest: true,
                            required_features: Vec::new(),
                        });
                    }
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        }
    }

    // 2) Binary targets (`[[bin]]`, `src/main.rs`, `src/bin/*`).
    discover_bin_targets(
        pkg_dir,
        pkg_name,
        tbl.get("bin"),
        autobins,
        dir_entries,
        &mut targets,
    )?;

    // 3) Example targets (`[[example]]`, `examples/*`).
    discover_dir_targets(
        pkg_dir,
        tbl.get("example"),
        autoexamples,
        "examples",
        "example",
        false,
        dir_entries.examples,
        &mut targets,
    )?;

    // 4) Integration test targets (`[[test]]`, `tests/*`).
    discover_dir_targets(
        pkg_dir,
        tbl.get("test"),
        autotests,
        "tests",
        "test",
        true,
        dir_entries.tests,
        &mut targets,
    )?;

    // 5) Benchmark targets (`[[bench]]`, `benches/*`).
    discover_dir_targets(
        pkg_dir,
        tbl.get("bench"),
        autobenches,
        "benches",
        "bench",
        false,
        dir_entries.benches,
        &mut targets,
    )?;

    // 6) Build script (`custom-build`).
    match pkg.get("build") {
        Some(toml::Value::Boolean(false)) => {}
        Some(toml::Value::String(rel)) => {
            let src = resolve_target_src_with_entries(pkg_dir, rel, Some(dir_entries))?;
            if !is_regular_file_no_symlink(src.as_std_path()) {
                return None;
            }
            let stem = src.file_stem()?;
            targets.push(Target {
                name: format!("build-script-{stem}"),
                kind: vec!["custom-build".to_owned()],
                test: false,
                doctest: false,
                required_features: Vec::new(),
            });
        }
        None | Some(toml::Value::Boolean(true)) => match dir_entries.build_rs {
            None => {}
            Some(EntryKind::Regular) => {
                targets.push(Target {
                    name: "build-script-build".to_owned(),
                    kind: vec!["custom-build".to_owned()],
                    test: false,
                    doctest: false,
                    required_features: Vec::new(),
                });
            }
            Some(EntryKind::Dir | EntryKind::OtherOrSymlink) => return None,
            Some(EntryKind::Unknown) => {
                let default_build = pkg_dir.join("build.rs");
                match std::fs::symlink_metadata(default_build.as_std_path()) {
                    Ok(m) if m.file_type().is_file() => {
                        targets.push(Target {
                            name: "build-script-build".to_owned(),
                            kind: vec!["custom-build".to_owned()],
                            test: false,
                            doctest: false,
                            required_features: Vec::new(),
                        });
                    }
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return None,
                }
            }
        },
        Some(_) => return None,
    }

    Some(targets)
}

fn resolve_target_src(pkg_dir: &Utf8Path, rel: &str) -> Option<Utf8PathBuf> {
    resolve_target_src_with_entries(pkg_dir, rel, None)
}

fn resolve_target_src_with_entries(
    pkg_dir: &Utf8Path,
    rel: &str,
    dir_entries: Option<&PkgDirEntries>,
) -> Option<Utf8PathBuf> {
    if !is_safe_rel_pattern(rel) {
        return None;
    }
    let abs = normalise(&pkg_dir.join(rel));
    if !abs.starts_with(pkg_dir) {
        return None;
    }
    if let Some(parent) = abs.parent()
        && parent != pkg_dir
    {
        let verified_top_dir = dir_entries.is_some_and(|e| {
            parent.parent() == Some(pkg_dir)
                && match parent.file_name() {
                    Some("src") => e.src == Some(EntryKind::Dir),
                    Some("examples") => e.examples == Some(EntryKind::Dir),
                    Some("tests") => e.tests == Some(EntryKind::Dir),
                    Some("benches") => e.benches == Some(EntryKind::Dir),
                    _ => false,
                }
        });
        if !verified_top_dir && !no_symlinks_under(pkg_dir, parent) {
            return None;
        }
    }
    Some(abs)
}

fn discover_bin_targets(
    pkg_dir: &Utf8Path,
    pkg_name: &str,
    explicit: Option<&toml::Value>,
    autobins: bool,
    dir_entries: &PkgDirEntries,
    out: &mut Vec<Target>,
) -> Option<()> {
    let mut claimed_paths: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut claimed_names: BTreeSet<String> = BTreeSet::new();

    if let Some(val) = explicit {
        let arr = val.as_array()?;
        for item in arr {
            let t = item.as_table()?;
            let name = t.get("name")?.as_str()?.to_owned();
            if name.is_empty() {
                return None;
            }
            let src = if let Some(pv) = t.get("path") {
                let p = resolve_target_src_with_entries(pkg_dir, pv.as_str()?, Some(dir_entries))?;
                if !is_regular_file_no_symlink(p.as_std_path()) {
                    return None;
                }
                p
            } else {
                infer_bin_path(pkg_dir, pkg_name, &name)?
            };
            let test = opt_bool(t, "test", true)?;
            let doctest = opt_bool(t, "doctest", false)?;
            let required_features = parse_string_array_opt(t.get("required-features"))?;
            claimed_paths.insert(src);
            claimed_names.insert(name.clone());
            out.push(Target {
                name,
                kind: vec!["bin".to_owned()],
                test,
                doctest,
                required_features,
            });
        }
    }

    if !autobins {
        return Some(());
    }

    match dir_entries.src {
        None => return Some(()),
        Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
        Some(EntryKind::Dir | EntryKind::Unknown) => {}
    }

    let main_rs = pkg_dir.join("src/main.rs");
    match std::fs::symlink_metadata(main_rs.as_std_path()) {
        Ok(m) if m.file_type().is_file() => {
            if !claimed_paths.contains(&main_rs) && !claimed_names.contains(pkg_name) {
                claimed_paths.insert(main_rs);
                claimed_names.insert(pkg_name.to_owned());
                out.push(Target {
                    name: pkg_name.to_owned(),
                    kind: vec!["bin".to_owned()],
                    test: true,
                    doctest: false,
                    required_features: Vec::new(),
                });
            }
        }
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }

    let auto = scan_auto_target_dir(pkg_dir, "src/bin", &claimed_paths, &claimed_names, false)?;
    for name in auto {
        out.push(Target {
            name,
            kind: vec!["bin".to_owned()],
            test: true,
            doctest: false,
            required_features: Vec::new(),
        });
    }
    Some(())
}

fn infer_bin_path(pkg_dir: &Utf8Path, pkg_name: &str, bin_name: &str) -> Option<Utf8PathBuf> {
    let mut candidates = vec![
        pkg_dir.join(format!("src/bin/{bin_name}.rs")),
        pkg_dir.join(format!("src/bin/{bin_name}/main.rs")),
    ];
    if bin_name == pkg_name {
        candidates.push(pkg_dir.join("src/main.rs"));
    }
    let mut found = Vec::new();
    for c in candidates {
        match std::fs::symlink_metadata(c.as_std_path()) {
            Ok(m) if m.file_type().is_file() => found.push(c),
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_dir_targets(
    pkg_dir: &Utf8Path,
    explicit: Option<&toml::Value>,
    auto_enabled: bool,
    dir_rel: &str,
    kind_name: &str,
    default_test: bool,
    dir_hint: Option<EntryKind>,
    out: &mut Vec<Target>,
) -> Option<()> {
    let mut claimed_paths: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut claimed_names: BTreeSet<String> = BTreeSet::new();

    if let Some(val) = explicit {
        let arr = val.as_array()?;
        for item in arr {
            let t = item.as_table()?;
            if t.contains_key("crate-type") || t.contains_key("crate_type") {
                return None;
            }
            let name = t.get("name")?.as_str()?.to_owned();
            if name.is_empty() {
                return None;
            }
            let src = if let Some(pv) = t.get("path") {
                let p = resolve_target_src(pkg_dir, pv.as_str()?)?;
                if !is_regular_file_no_symlink(p.as_std_path()) {
                    return None;
                }
                p
            } else {
                infer_dir_target_path(pkg_dir, dir_rel, &name)?
            };
            let test = opt_bool(t, "test", default_test)?;
            let doctest = opt_bool(t, "doctest", false)?;
            let required_features = parse_string_array_opt(t.get("required-features"))?;
            claimed_paths.insert(src);
            claimed_names.insert(name.clone());
            out.push(Target {
                name,
                kind: vec![kind_name.to_owned()],
                test,
                doctest,
                required_features,
            });
        }
    }

    if !auto_enabled {
        return Some(());
    }

    let dir_verified = match dir_hint {
        None => return Some(()),
        Some(EntryKind::Dir) => true,
        Some(EntryKind::Regular | EntryKind::OtherOrSymlink) => return None,
        Some(EntryKind::Unknown) => false,
    };

    let auto = scan_auto_target_dir(
        pkg_dir,
        dir_rel,
        &claimed_paths,
        &claimed_names,
        dir_verified,
    )?;
    for name in auto {
        out.push(Target {
            name,
            kind: vec![kind_name.to_owned()],
            test: default_test,
            doctest: false,
            required_features: Vec::new(),
        });
    }
    Some(())
}

fn infer_dir_target_path(pkg_dir: &Utf8Path, dir_rel: &str, name: &str) -> Option<Utf8PathBuf> {
    let candidates = [
        pkg_dir.join(format!("{dir_rel}/{name}.rs")),
        pkg_dir.join(format!("{dir_rel}/{name}/main.rs")),
    ];
    let mut found = Vec::new();
    for c in candidates {
        match std::fs::symlink_metadata(c.as_std_path()) {
            Ok(m) if m.file_type().is_file() => found.push(c),
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

fn scan_auto_target_dir(
    pkg_dir: &Utf8Path,
    dir_rel: &str,
    claimed_paths: &BTreeSet<Utf8PathBuf>,
    claimed_names: &BTreeSet<String>,
    dir_verified: bool,
) -> Option<Vec<String>> {
    let dir = pkg_dir.join(dir_rel);
    if !dir_verified {
        match std::fs::symlink_metadata(dir.as_std_path()) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
            Err(_) => return None,
        }
        if dir_rel.contains('/') && !no_symlinks_under(pkg_dir, &dir) {
            return None;
        }
    }

    let mut names: BTreeSet<String> = BTreeSet::new();
    for ent in dir.read_dir_utf8().ok()? {
        let ent = ent.ok()?;
        let ft = ent.file_type().ok()?;
        if ft.is_symlink() {
            return None;
        }
        let fname = ent.file_name();
        if fname.starts_with('.') {
            continue;
        }
        let p = ent.path().to_owned();
        if ft.is_file() {
            if let Some(stem) = fname.strip_suffix(".rs")
                && !stem.is_empty()
                && !claimed_paths.contains(&p)
                && !claimed_names.contains(stem)
                && !names.insert(stem.to_owned())
            {
                // Duplicate target name (e.g. `foo.rs` and `foo/main.rs`):
                // let Cargo report the error.
                return None;
            }
        } else if ft.is_dir() {
            let main = p.join("main.rs");
            match std::fs::symlink_metadata(main.as_std_path()) {
                Ok(m) if m.file_type().is_file() => {
                    if !claimed_paths.contains(&main)
                        && !claimed_names.contains(fname)
                        && !names.insert(fname.to_owned())
                    {
                        return None;
                    }
                }
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
    }
    Some(names.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn base_test_env(extra: &[(&str, &str)]) -> ChildEnv {
        let mut vars: Vec<(OsString, OsString)> = Vec::new();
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
        vars.push(("CARGO_NET_OFFLINE".into(), "true".into()));
        for (k, v) in extra {
            vars.retain(|(ek, _)| ek != OsStr::new(k));
            vars.push((OsString::from(k), OsString::from(v)));
        }
        Some(vars)
    }

    fn normalize_meta(mut meta: Metadata) -> Metadata {
        meta.workspace_members.sort();
        meta.packages.sort_by(|a, b| a.id.cmp(&b.id));
        for p in &mut meta.packages {
            p.targets
                .sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
            p.dependencies.sort_by(|a, b| {
                (
                    &a.kind,
                    &a.target,
                    &a.name,
                    &a.rename,
                    &a.path,
                    &a.source,
                    a.optional,
                    a.uses_default_features,
                    &a.features,
                )
                    .cmp(&(
                        &b.kind,
                        &b.target,
                        &b.name,
                        &b.rename,
                        &b.path,
                        &b.source,
                        b.optional,
                        b.uses_default_features,
                        &b.features,
                    ))
            });
        }
        meta
    }

    fn assert_direct_matches_cargo_metadata(ws_dir: &Utf8Path, extra_env: &[(&str, &str)]) {
        let env = base_test_env(extra_env);
        let a = CargoAdapter::new(ws_dir);
        let ctx = a.shared_ctx(&env);
        let direct_ws = try_load_direct_workspace(&a, &env, &ctx)
            .expect("expected direct workspace discovery to succeed");

        let mut fallback_extra = extra_env.to_vec();
        fallback_extra.push((CARGO_DIRECT_WORKSPACE_ENV, "0"));
        let fallback_env = base_test_env(&fallback_extra);
        let a_meta = CargoAdapter::new(ws_dir);
        let cargo_ws = a_meta
            .load_workspace(&fallback_env)
            .expect("cargo metadata failed");

        assert_eq!(direct_ws.root, cargo_ws.root);
        assert_eq!(direct_ws.target_dir, cargo_ws.target_dir);

        let d = normalize_meta(direct_ws.meta);
        let c = normalize_meta(cargo_ws.meta);
        assert_eq!(d.workspace_root, c.workspace_root);
        assert_eq!(d.target_directory, c.target_directory);
        assert_eq!(d.workspace_members, c.workspace_members);
        assert_eq!(d.packages.len(), c.packages.len());
        for (dp, cp) in d.packages.iter().zip(c.packages.iter()) {
            assert_eq!(
                serde_json::to_value(dp).unwrap(),
                serde_json::to_value(cp).unwrap(),
                "package {} diverged from cargo metadata",
                cp.name
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_matches_cargo_metadata_on_demo_and_repo_root() {
        let repo_root = std::env::current_dir()
            .unwrap()
            .ancestors()
            .find(|p| p.join("demo/cargo-app/Cargo.toml").is_file())
            .expect("repo root")
            .to_path_buf();
        let demo = Utf8PathBuf::from_path_buf(repo_root.join("demo/cargo-app")).unwrap();
        assert_direct_matches_cargo_metadata(&demo, &[]);

        let root_ws = Utf8PathBuf::from_path_buf(repo_root).unwrap();
        assert_direct_matches_cargo_metadata(&root_ws, &[]);
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_matches_cargo_metadata_on_synthetic_targets_and_inheritance() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");

        // Workspace with glob members, exclude, workspace.package, workspace.dependencies,
        // renamed deps, optional deps, explicit & auto lib/bin/test/example/bench/build.rs,
        // README.md, and tests/common/mod.rs.
        std::fs::create_dir_all(ws.join("crates/core-lib/src")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/src/bin")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/tests/common")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/tests/dir_test")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/examples")).unwrap();
        std::fs::create_dir_all(ws.join("crates/app/benches")).unwrap();
        std::fs::create_dir_all(ws.join("crates/ignored/src")).unwrap();

        std::fs::write(
            ws.join("Cargo.toml"),
            r#"[workspace]
resolver = "2"
members = ["crates/*"]
exclude = ["crates/ignored"]

[workspace.package]
version = "0.2.3"
edition = "2021"
license = "MIT"
authors = ["Alice <a@example.com>"]

[workspace.dependencies]
core-lib = { path = "crates/core-lib", version = "0.2.3" }
"#,
        )
        .unwrap();

        std::fs::write(
            ws.join("crates/core-lib/Cargo.toml"),
            r#"[package]
name = "core-lib"
version.workspace = true
edition.workspace = true
license.workspace = true
authors.workspace = true
description = "core"

[features]
extra = []
"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("crates/core-lib/src/lib.rs"),
            "pub fn v() -> u32 { 1 }\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/core-lib/README.md"), "# core\n").unwrap();

        std::fs::write(
            ws.join("crates/app/Cargo.toml"),
            r#"[package]
name = "app"
version.workspace = true
edition.workspace = true

[dependencies]
core-lib = { workspace = true, optional = true, features = ["extra"] }

[target.'cfg(unix)'.dev-dependencies]
my_core = { package = "core-lib", path = "../core-lib" }

[features]
default = ["feat_a"]
feat_a = []
with_core = ["dep:core-lib"]

[[bin]]
name = "custom-bin"
path = "src/main.rs"

[[test]]
name = "gated"
path = "tests/gated.rs"
required-features = ["with_core"]
"#,
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/src/lib.rs"), "#[test] fn lib_ok() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/src/bin/helper.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/common/mod.rs"), "pub fn h() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/plain.rs"), "#[test] fn p() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/tests/gated.rs"), "#[test] fn g() {}\n").unwrap();
        std::fs::write(
            ws.join("crates/app/tests/dir_test/main.rs"),
            "#[test] fn d() {}\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/app/examples/ex1.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/benches/b1.rs"), "fn main() {}\n").unwrap();
        std::fs::write(ws.join("crates/app/build.rs"), "fn main() {}\n").unwrap();

        std::fs::write(
            ws.join("crates/ignored/Cargo.toml"),
            "[package]\nname = \"ignored\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("crates/ignored/src/lib.rs"), "").unwrap();

        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        assert_direct_matches_cargo_metadata(&ws, &[]);

        // Custom CARGO_TARGET_DIR must also match identically.
        let custom_td = root.join("custom-target");
        assert_direct_matches_cargo_metadata(&ws, &[("CARGO_TARGET_DIR", custom_td.as_str())]);

        // Standalone single-package crate with no enclosing Cargo.toml.
        let single = root.join("single");
        std::fs::create_dir_all(single.join("src")).unwrap();
        std::fs::write(
            single.join("Cargo.toml"),
            "[package]\nname = \"single-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(single.join("src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&single)
                .status()
                .unwrap()
                .success()
        );
        assert_direct_matches_cargo_metadata(&single, &[]);
    }

    #[cfg(unix)]
    #[test]
    fn direct_workspace_fails_closed_on_ambiguous_or_unsupported_constructs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("a/src/lib.rs"), "").unwrap();
        assert!(
            Command::new("cargo")
                .args(["generate-lockfile", "--offline"])
                .current_dir(&ws)
                .status()
                .unwrap()
                .success()
        );

        let a = CargoAdapter::new(&ws);
        let env = base_test_env(&[]);
        assert!(try_load_direct_workspace(&a, &env, &a.shared_ctx(&env)).is_some());

        // 1) Opt-out env var.
        let off = base_test_env(&[(CARGO_DIRECT_WORKSPACE_ENV, "0")]);
        assert!(try_load_direct_workspace(&a, &off, &a.shared_ctx(&off)).is_none());

        // 2) Unstable flags / build-dir env vars.
        for (k, v) in [
            ("CARGO_UNSTABLE_BUILD_STD", "core"),
            ("RUSTC_BOOTSTRAP", "1"),
            ("CARGO_BUILD_BUILD_DIR", "out"),
        ] {
            let e = base_test_env(&[(k, v)]);
            assert!(
                try_load_direct_workspace(&a, &e, &a.shared_ctx(&e)).is_none(),
                "{k} should fail closed"
            );
        }

        // 3) Enclosing workspace Cargo.toml on standalone subpackage.
        let sub = CargoAdapter::new(&ws.join("a"));
        assert!(try_load_direct_workspace(&sub, &env, &sub.shared_ctx(&env)).is_none());

        // 4) Template target-dir in .cargo/config.toml.
        std::fs::create_dir_all(ws.join(".cargo")).unwrap();
        std::fs::write(
            ws.join(".cargo/config.toml"),
            "[build]\ntarget-dir = \"{workspace-root}/t\"\n",
        )
        .unwrap();
        let a_tpl = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_tpl, &env, &a_tpl.shared_ctx(&env)).is_none());
        std::fs::remove_dir_all(ws.join(".cargo")).unwrap();

        // 5) Implicit workspace member via path dep not listed in `members`.
        std::fs::create_dir_all(ws.join("implicit/src")).unwrap();
        std::fs::write(
            ws.join("implicit/Cargo.toml"),
            "[package]\nname = \"implicit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("implicit/src/lib.rs"), "").unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nimplicit = { path = \"../implicit\" }\n",
        )
        .unwrap();
        let a_imp = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_imp, &env, &a_imp.shared_ctx(&env)).is_none());

        // 6) Edition 2015 fails closed.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
        )
        .unwrap();
        let a_15 = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_15, &env, &a_15.shared_ctx(&env)).is_none());

        // 7) `[patch]` in root Cargo.toml fails closed.
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n\n[patch.crates-io]\n",
        )
        .unwrap();
        let a_patch = CargoAdapter::new(&ws);
        assert!(try_load_direct_workspace(&a_patch, &env, &a_patch.shared_ctx(&env)).is_none());

        // 8) Symlinked `Cargo.toml`, `src`, or `build.rs` inside a member fails closed.
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"a\"]\n",
        )
        .unwrap();
        let ext_build = root.join("ext-build.rs");
        std::fs::write(&ext_build, "fn main() {}\n").unwrap();
        std::os::unix::fs::symlink(&ext_build, ws.join("a/build.rs")).unwrap();
        let a_sym_build = CargoAdapter::new(&ws);
        assert!(
            try_load_direct_workspace(&a_sym_build, &env, &a_sym_build.shared_ctx(&env)).is_none(),
            "symlinked build.rs must fail closed"
        );
        std::fs::remove_file(ws.join("a/build.rs")).unwrap();

        let ext_toml = root.join("ext-Cargo.toml");
        std::fs::write(
            &ext_toml,
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::remove_file(ws.join("a/Cargo.toml")).unwrap();
        std::os::unix::fs::symlink(&ext_toml, ws.join("a/Cargo.toml")).unwrap();
        let a_sym_toml = CargoAdapter::new(&ws);
        assert!(
            try_load_direct_workspace(&a_sym_toml, &env, &a_sym_toml.shared_ctx(&env)).is_none(),
            "symlinked member Cargo.toml must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_dep_path_handles_sibling_dotdot_and_rejects_escape_or_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let ws = root.join("ws");
        let pkg_a = ws.join("a");
        let pkg_b = ws.join("b");
        let outside = root.join("outside");
        std::fs::create_dir_all(&pkg_a).unwrap();
        std::fs::create_dir_all(&pkg_b).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let members: BTreeSet<Utf8PathBuf> = [pkg_a.clone(), pkg_b.clone()].into_iter().collect();

        // Valid sibling dep via `../b` (already verified member dir)
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, "../b", &members, false),
            Some(pkg_b.to_string())
        );
        // Self dep via `.`
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, ".", &members, false),
            Some(pkg_a.to_string())
        );
        // Escaping ws_root via `../../outside` must fail closed
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, "../../outside", &members, false),
            None
        );
        // Symlinked target inside ws_root must fail closed
        let sym = ws.join("sym-b");
        std::os::unix::fs::symlink(&outside, &sym).unwrap();
        assert_eq!(
            resolve_dep_path(&ws, &pkg_a, "../sym-b", &members, false),
            None
        );
    }
}
