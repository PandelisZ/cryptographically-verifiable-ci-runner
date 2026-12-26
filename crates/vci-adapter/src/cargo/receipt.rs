//! Content-addressed build receipts for `target/vci`.
//!
//! `vci run` normally cleans every in-repo crate in `target/vci` before
//! compiling so Cargo's mtime-based incremental reuse can never attest a stale
//! build (a file restored with an older mtime, a build script reading an
//! undeclared file in its package directory or an env var without
//! `rerun-if-env-changed`, or a proc macro reading an env var).
//!
//! After a clean, taint-free, passing build inside `target/vci`, vci records a
//! cryptographic [`BuildReceipt`] under `<target_dir>/.vci-receipts/v1/`. On a
//! later `vci run`, a package whose receipt verifies 100% live against disk
//! (full SHA-256 of every file and directory listing in its package dir and
//! transitive in-repo dependencies, full SHA-256 of every external-to-package
//! dep-info / `rerun-if-changed` / `build.rs` `path_ref` input, full sorted
//! `ChildEnv`, toolchain & Cargo config digests, exact feature-unification
//! graph, and output artifact + `.d` + `OUT_DIR` identities) is proven
//! bit-for-bit fresh without spawning `cargo clean -p` or `cargo test --no-run`.
//!
//! Test executables are ALWAYS executed fresh and `analyse()` ALWAYS runs
//! fresh (including `$CARGO_HOME` external-source verification). Any edit —
//! even with an older mtime — invalidates the affected package and every
//! reverse-dependent whose receipt hashes it, falling back to `cargo clean -p`
//! and recompilation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _, SeekFrom};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::lane::{
    MemberGraph, PkgFeatureGraph, analyze_member_graph, clean_packages_for_units, is_custom_build,
    is_lib_like, member_lock_index, resolve_pkgid_in_lock,
};
use super::{
    Artifact, BuildRun, CargoAdapter, Package, RunCtx, UNWALKED, UnitKind, Walked, canonical,
    child_vars, depinfo, hash_str, is_rustup_proxy, parse_pkgid, parse_unit, rustc_info_with_bytes,
    scan, sha256_file_hex, sysroot_bin, through_links,
};
use crate::ChildEnv;
use crate::golang::normalise;
use crate::pytest::{
    NativeBinaryIdentity, StatFingerprint, env_var_pub, hash_required_file,
    native_binary_identity_at, read_checked_cache, resolve_native_executable, stat_fingerprint,
    write_checked_cache,
};

/// Opt-out environment variable: set `VCI_CARGO_BUILD_CACHE=0` to disable
/// verified build receipts and always run `cargo clean -p` + rebuild.
pub(crate) const CARGO_BUILD_CACHE_ENV: &str = "VCI_CARGO_BUILD_CACHE";

pub(crate) const RECEIPT_DIR_REL: &str = ".vci-receipts/v1";
pub(crate) const RECEIPT_TC_DIR_REL: &str = ".vci-receipts/v1/tc";
pub(crate) const RECEIPT_CRATES_DIR_REL: &str = ".vci-receipts/v1/crates";

/// XDG cache/config variables that pure `rustc` compilation (and static-env
/// in-repo `build.rs` scripts proven free of dynamic or XDG env reads,
/// `[build-dependencies]`, and proc-macros) cannot observe. Receipts proven
/// XDG-agnostic are keyed without these variables so a warm `target/vci` stays
/// valid across distinct `XDG_CACHE_HOME` directories.
const XDG_CACHE_VARS: &[&str] = &["XDG_CACHE_HOME", "XDG_CONFIG_HOME"];

const MAX_DIR_FILES: usize = 8192;
const MAX_DIR_BYTES: u64 = 128 * 1024 * 1024;
const MAX_CACHED_FILE_BYTES: usize = 256 * 1024;
const FULL_HASH_ARTIFACT_LIMIT: u64 = 512 * 1024;
const EDGE_HASH_BYTES: usize = 64 * 1024;

fn hash_required_bytes(h: &mut Sha256, label: &str, bytes: &[u8]) {
    h.update(label.as_bytes());
    h.update(b"\0F");
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(bytes);
    h.update(b"\0");
}

fn stat_fingerprint_from_meta(meta: &std::fs::Metadata) -> StatFingerprint {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        StatFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            mtime_sec: meta.mtime(),
            mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
            ctime_sec: meta.ctime(),
            ctime_nsec: u32::try_from(meta.ctime_nsec()).unwrap_or(0),
            mode: meta.mode(),
        }
    }
    #[cfg(not(unix))]
    {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        StatFingerprint {
            dev: 0,
            ino: 0,
            size: meta.len(),
            mtime_sec: i64::try_from(mtime.as_secs()).unwrap_or(0),
            mtime_nsec: mtime.subsec_nanos(),
            ctime_sec: 0,
            ctime_nsec: 0,
            mode: 0,
        }
    }
}

/// Single-syscall `lstat` that rejects symlinks and non-regular files.
fn file_stat_no_symlink(path: &std::path::Path) -> Option<StatFingerprint> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some(stat_fingerprint_from_meta(&meta))
}

pub(crate) fn build_cache_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var_pub(env, CARGO_BUILD_CACHE_ENV))
        || is_zero(std::env::var_os(CARGO_BUILD_CACHE_ENV))
}

pub(crate) fn receipt_dirs(target_dir: &Utf8Path) -> Vec<Utf8PathBuf> {
    vec![target_dir.join(RECEIPT_DIR_REL)]
}

pub(crate) fn remove_receipt(target_dir: &Utf8Path, key: &str) {
    let p = target_dir.join(RECEIPT_DIR_REL).join(format!("{key}.json"));
    let _ = std::fs::remove_file(p);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ReceiptKind {
    /// Package compiled as a `cargo test --no-run` root (includes test
    /// harnesses, own lib/bins/custom-build, and transitive dep artifacts).
    RootTest,
    /// Package compiled as a non-test library/build-script dependency (no test
    /// harnesses; valid for downstream dependents and `--doc` builds).
    DepLib,
    /// Package compiled for `cargo test --doc` (includes own non-test lib,
    /// build script, transitive normal+dev deps, and exact `rustdoc --test`
    /// invocation so verified doctests can run directly without acquiring
    /// Cargo's target-dir lock).
    DocTest,
}

/// Verified direct `rustdoc --test` invocation captured from a clean
/// `cargo test --doc -v` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DocSpec {
    pub(crate) rustdoc: Utf8PathBuf,
    pub(crate) rustdoc_id: NativeBinaryIdentity,
    pub(crate) args: Vec<String>,
    pub(crate) crate_name: String,
}

/// Content-hash + stat-fingerprint digests of one directory tree.
/// `content` is strictly content-addressed (never trusts mtime) and governs
/// cryptographic receipt validity; `stat` detects mtime-only touches so vci
/// knows whether Cargo's own mtime fingerprint might recompile a shared dep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirDigest {
    pub(crate) content: String,
    pub(crate) stat: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum ExtraInput {
    File {
        path: Utf8PathBuf,
        sha256: String,
        symlink_target: Option<String>,
    },
    Dir {
        path: Utf8PathBuf,
        digest: String,
    },
    Absent {
        path: Utf8PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ArtifactIdentity {
    path: Utf8PathBuf,
    stat: StatFingerprint,
    /// Full SHA-256 for small files (and on non-Unix); edge SHA-256 (first +
    /// last 64 KiB) for large binaries on Unix where `stat.ctime` is
    /// kernel-enforced.
    full_hash: bool,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct BuildReceipt {
    kind: ReceiptKind,
    pkg_id: String,
    pkg_name: String,
    pkg_version: String,
    feature_graph_digest: String,
    /// Every in-repo `(name, version)` package covered by this receipt.
    pub(crate) in_repo_pkgs: BTreeSet<(String, String)>,
    /// Canonical in-repo package directory -> full cryptographic tree digest.
    in_repo_dirs: BTreeMap<Utf8PathBuf, String>,
    /// External-to-package inputs (dep-info files, symlinks, build-script
    /// `rerun-if-changed`, build.rs/proc-macro `path_refs`).
    extra_inputs: Vec<ExtraInput>,
    /// Compiled output artifacts, `.d` dep-info files, and build-script
    /// `output` files in `target/vci`.
    outputs: Vec<ArtifactIdentity>,
    /// Build-script `OUT_DIR` directories -> full cryptographic tree digest.
    out_dirs: BTreeMap<Utf8PathBuf, String>,
    pub(crate) arts: Vec<Artifact>,
    pub(crate) runs: Vec<BuildRun>,
    pub(crate) rustc_used: Option<String>,
    pub(crate) used_sysroot: Option<Utf8PathBuf>,
    #[serde(default)]
    pub(crate) doc_spec: Option<DocSpec>,
    /// Stat digest of `in_repo_dirs` and `extra_inputs` at build time; never
    /// used to invalidate a receipt, only to prove Cargo's mtime fingerprint
    /// will treat shared dependencies as fresh during concurrent `warm_up`.
    #[serde(default)]
    input_stat_digest: Option<String>,
    /// True only when this build has zero build scripts, zero proc-macros, no
    /// `.d` dep-info `env-dep` referencing `XDG_CACHE_HOME`/`XDG_CONFIG_HOME`,
    /// and no `DocSpec` embedding their values. Only such receipts may be keyed
    /// under `env_keys.xdg_free`.
    #[serde(default)]
    xdg_agnostic: bool,
}

/// Result of walking an in-repo directory for receipt verification: its
/// content+stat digests, the exact [`Walked`] listing, and small file contents
/// cached for `analyse()`.
pub(crate) struct WalkedDirDigest {
    pub(crate) digest: DirDigest,
    pub(crate) walked: Walked,
    pub(crate) files: Vec<(Utf8PathBuf, Vec<u8>)>,
}

/// Cryptographic content digest (and optional stat digest) of a directory tree
/// (sorted entry names, file types, symlink targets, and full SHA-256 of every
/// file's contents; `content` never trusts mtime), together with the exact
/// [`Walked`] listing and small file bytes read during the walk so `analyse()`
/// can reuse them without re-walking or re-reading the same directory.
fn dir_tree_digest_inner(
    root: &Utf8Path,
    repo_root: &Utf8Path,
    excluded: &[Utf8PathBuf],
    collect_stat: bool,
    collect_walk: bool,
) -> Option<WalkedDirDigest> {
    let mut hasher = Sha256::new();
    hasher.update(b"vci-cargo-tree-v1\0");
    let mut stat_hasher = collect_stat.then(|| {
        let mut h = Sha256::new();
        h.update(b"vci-cargo-stat-v1\0");
        h
    });
    let mut visited: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut stack: Vec<(Utf8PathBuf, bool)> = vec![(root.to_owned(), false)];
    let mut file_count = 0usize;
    let mut byte_count = 0u64;
    let mut walked = Walked::default();
    let mut cached_files: Vec<(Utf8PathBuf, Vec<u8>)> = Vec::new();

    while let Some((dir, is_canon)) = stack.pop() {
        let (canon, d_is_canon) = if is_canon {
            (dir.clone(), true)
        } else {
            let c = canonical(&dir);
            let eq = c == dir;
            (c, eq)
        };
        if !visited.insert(canon) {
            continue;
        }
        if collect_walk {
            walked.o.readdirs.insert(dir.clone());
            for x in excluded {
                if x.parent() == Some(dir.as_path()) {
                    walked.o.excluded.insert(x.clone());
                }
            }
        }
        hash_str(&mut hasher, "dir", dir.as_str());
        if let Some(sh) = stat_hasher.as_mut() {
            hash_str(sh, "dir", dir.as_str());
        }
        let mut entries: Vec<(String, Utf8PathBuf, std::fs::FileType)> = Vec::new();
        for ent in dir.read_dir_utf8().ok()? {
            let ent = ent.ok()?;
            let p = ent.path().to_owned();
            if excluded.contains(&p) {
                if collect_walk {
                    walked.o.excluded.insert(p);
                }
                continue;
            }
            let ft = ent.file_type().ok()?;
            let name = ent.file_name().to_owned();
            if name == ".git" && p == repo_root.join(".git") {
                continue;
            }
            if ft.is_dir() && (name == ".git" || UNWALKED.contains(&name.as_str())) {
                return None;
            }
            entries.push((name, p, ft));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        hasher.update((entries.len() as u64).to_le_bytes());

        // Push subdirectories in reverse order so the stack pops them in
        // sorted order.
        let mut subdirs: Vec<(Utf8PathBuf, bool)> = Vec::new();
        for (name, p, ft) in entries {
            hash_str(&mut hasher, "ent", &name);
            if ft.is_dir() {
                hasher.update(b"d\0");
                subdirs.push((p, d_is_canon));
            } else if ft.is_symlink() {
                if collect_walk {
                    walked.has_symlinks = true;
                    walked.o.modules.insert(p.clone());
                }
                let target = std::fs::read_link(p.as_std_path()).ok()?;
                let target_s = target.to_str()?;
                hasher.update(b"l");
                hash_str(&mut hasher, "to", target_s);
                let target_meta = std::fs::metadata(p.as_std_path()).ok();
                if let (Some(sh), Some(m)) = (stat_hasher.as_mut(), target_meta.as_ref()) {
                    let fp = stat_fingerprint_from_meta(m);
                    hash_str(sh, "sl", &name);
                    fp.hash_into(sh);
                }
                if target_meta.as_ref().is_some_and(std::fs::Metadata::is_dir) {
                    let resolved = canonical(&p);
                    if !resolved.starts_with(repo_root)
                        || excluded.iter().any(|x| resolved.starts_with(x))
                    {
                        return None;
                    }
                    subdirs.push((resolved, true));
                } else if target_meta.as_ref().is_some_and(std::fs::Metadata::is_file) {
                    let resolved = canonical(&p);
                    if !resolved.starts_with(repo_root) {
                        return None;
                    }
                    let bytes = std::fs::read(p.as_std_path()).ok()?;
                    file_count += 1;
                    byte_count = byte_count.saturating_add(bytes.len() as u64);
                    if file_count > MAX_DIR_FILES || byte_count > MAX_DIR_BYTES {
                        return None;
                    }
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(Sha256::digest(&bytes));
                }
            } else if ft.is_file() {
                if collect_walk {
                    walked.o.modules.insert(p.clone());
                }
                if let Some(sh) = stat_hasher.as_mut()
                    && let Some(fp) = file_stat_no_symlink(p.as_std_path())
                {
                    hash_str(sh, "sf", &name);
                    fp.hash_into(sh);
                }
                let bytes = std::fs::read(p.as_std_path()).ok()?;
                file_count += 1;
                byte_count = byte_count.saturating_add(bytes.len() as u64);
                if file_count > MAX_DIR_FILES || byte_count > MAX_DIR_BYTES {
                    return None;
                }
                hasher.update(b"f");
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(Sha256::digest(&bytes));
                if bytes.len() <= MAX_CACHED_FILE_BYTES {
                    cached_files.push((p, bytes));
                }
            } else {
                return None;
            }
        }
        for sd in subdirs.into_iter().rev() {
            stack.push(sd);
        }
    }
    Some(WalkedDirDigest {
        digest: DirDigest {
            content: hex::encode(hasher.finalize()),
            stat: stat_hasher.map_or_else(String::new, |h| hex::encode(h.finalize())),
        },
        walked,
        files: cached_files,
    })
}

/// Cryptographic content digest and stat digest of a directory tree (sorted
/// entry names, file types, symlink targets, and full SHA-256 of every file's
/// contents; `content` never trusts mtime), together with the exact [`Walked`]
/// listing and small file bytes read during the walk so `analyse()` can reuse
/// them without re-walking or re-reading the same package directory. Returns
/// `None` on unreadable entries, symlinks escaping `repo_root` or into
/// `excluded`, nested `.git`/unwalked dirs, or oversized trees.
pub(crate) fn dir_tree_digest_with_walk(
    root: &Utf8Path,
    repo_root: &Utf8Path,
    excluded: &[Utf8PathBuf],
) -> Option<WalkedDirDigest> {
    dir_tree_digest_inner(root, repo_root, excluded, true, true)
}

pub(crate) fn dir_tree_digest(
    root: &Utf8Path,
    repo_root: &Utf8Path,
    excluded: &[Utf8PathBuf],
) -> Option<String> {
    dir_tree_digest_inner(root, repo_root, excluded, false, false).map(|w| w.digest.content)
}

struct DirDigestFiles {
    content: String,
    files: Vec<(Utf8PathBuf, Vec<u8>)>,
}

fn dir_tree_digest_with_files(
    root: &Utf8Path,
    repo_root: &Utf8Path,
    excluded: &[Utf8PathBuf],
) -> Option<DirDigestFiles> {
    dir_tree_digest_inner(root, repo_root, excluded, false, false).map(|w| DirDigestFiles {
        content: w.digest.content,
        files: w.files,
    })
}

fn artifact_identity_with_stat(
    path: &Utf8Path,
    stat: StatFingerprint,
    keep_bytes: bool,
) -> Option<(ArtifactIdentity, Option<Vec<u8>>)> {
    let std_p = path.as_std_path();
    let len = stat.size;
    let full_hash = !cfg!(unix) || len <= FULL_HASH_ARTIFACT_LIMIT;
    let mut kept = None;
    let sha256 = if full_hash {
        let bytes = std::fs::read(std_p).ok()?;
        let digest = hex::encode(Sha256::digest(&bytes));
        if keep_bytes {
            kept = Some(bytes);
        }
        digest
    } else {
        let mut f = std::fs::File::open(std_p).ok()?;
        let edge = EDGE_HASH_BYTES.min(len as usize);
        let mut head = vec![0u8; edge];
        f.read_exact(&mut head).ok()?;
        let mut h = Sha256::new();
        h.update(len.to_le_bytes());
        h.update(&head);
        if len > edge as u64 {
            let mut tail = vec![0u8; edge];
            f.seek(SeekFrom::End(-(edge as i64))).ok()?;
            f.read_exact(&mut tail).ok()?;
            h.update(&tail);
        }
        hex::encode(h.finalize())
    };
    Some((
        ArtifactIdentity {
            path: path.to_owned(),
            stat,
            full_hash,
            sha256,
        },
        kept,
    ))
}

fn artifact_identity(path: &Utf8Path) -> Option<ArtifactIdentity> {
    let stat = file_stat_no_symlink(path.as_std_path())?;
    artifact_identity_with_stat(path, stat, false).map(|(id, _)| id)
}

/// Per-`plan_receipts` memoization of read-only target-dir checks so shared
/// artifacts, `.rustc_info.json`, `OUT_DIR`s, and `rustdoc` binary identities
/// are verified once across all receipts in a run.
struct VerifyCache {
    rustc_info_bytes: Option<Vec<u8>>,
    rustc_used: Option<String>,
    used_sysroot: Option<Utf8PathBuf>,
    artifacts: HashMap<Utf8PathBuf, Option<ArtifactIdentity>>,
    dep_info_bytes: HashMap<Utf8PathBuf, Vec<u8>>,
    parsed_dep_info: HashMap<Utf8PathBuf, std::sync::Arc<Result<depinfo::DepInfo, String>>>,
    build_output_bytes: HashMap<Utf8PathBuf, Vec<u8>>,
    extra_input_bytes: HashMap<Utf8PathBuf, Vec<u8>>,
    out_dirs: HashMap<Utf8PathBuf, Option<String>>,
    out_dir_files: HashMap<Utf8PathBuf, Vec<(Utf8PathBuf, Vec<u8>)>>,
    rustdoc_ids: HashMap<Utf8PathBuf, Option<NativeBinaryIdentity>>,
}

impl VerifyCache {
    fn new(target_dir: &Utf8Path, known_sysroot: Option<&Utf8Path>) -> Self {
        let (rustc_info_bytes, rustc_used, used_sysroot) =
            rustc_info_with_bytes(target_dir, known_sysroot);
        Self {
            rustc_info_bytes,
            rustc_used,
            used_sysroot,
            artifacts: HashMap::new(),
            dep_info_bytes: HashMap::new(),
            parsed_dep_info: HashMap::new(),
            build_output_bytes: HashMap::new(),
            extra_input_bytes: HashMap::new(),
            out_dirs: HashMap::new(),
            out_dir_files: HashMap::new(),
            rustdoc_ids: HashMap::new(),
        }
    }

    fn verify_artifact(&mut self, expected: &ArtifactIdentity) -> bool {
        if let Some(cached) = self.artifacts.get(&expected.path) {
            return cached.as_ref() == Some(expected);
        }
        let Some(stat) = file_stat_no_symlink(expected.path.as_std_path()) else {
            self.artifacts.insert(expected.path.clone(), None);
            return false;
        };
        if stat != expected.stat {
            return false;
        }
        let is_dep_info = expected.path.extension() == Some("d");
        let is_build_output = matches!(expected.path.file_name(), Some("output" | "stdout"));
        let keep_bytes = is_dep_info || is_build_output;
        let computed = artifact_identity_with_stat(&expected.path, stat, keep_bytes);
        let (id, bytes) = match computed {
            Some((id, b)) => (Some(id), b),
            None => (None, None),
        };
        let ok = id.as_ref() == Some(expected);
        if ok && let Some(b) = bytes {
            if is_dep_info {
                self.dep_info_bytes.insert(expected.path.clone(), b);
            } else if is_build_output {
                self.build_output_bytes.insert(expected.path.clone(), b);
            }
        }
        self.artifacts.insert(expected.path.clone(), id);
        ok
    }

    fn parsed_dep_info(
        &mut self,
        d: &Utf8Path,
        ws_root: &Utf8Path,
    ) -> Option<std::sync::Arc<Result<depinfo::DepInfo, String>>> {
        if let Some(cached) = self.parsed_dep_info.get(d) {
            return Some(std::sync::Arc::clone(cached));
        }
        let bytes = self.dep_info_bytes.get(d)?;
        let text = std::str::from_utf8(bytes).ok()?;
        let arc = std::sync::Arc::new(Ok(depinfo::parse(text, ws_root)));
        self.parsed_dep_info
            .insert(d.to_owned(), std::sync::Arc::clone(&arc));
        Some(arc)
    }

    fn build_output_str(&self, output: &Utf8Path) -> Option<&str> {
        let bytes = self.build_output_bytes.get(output)?;
        std::str::from_utf8(bytes).ok()
    }

    fn out_dir_digest(&mut self, out_dir: &Utf8Path, target_dir: &Utf8Path) -> Option<&str> {
        if !self.out_dirs.contains_key(out_dir) {
            let computed = dir_tree_digest_with_files(out_dir, target_dir, &[]);
            match computed {
                Some(df) => {
                    self.out_dirs.insert(out_dir.to_owned(), Some(df.content));
                    if !df.files.is_empty() {
                        self.out_dir_files.insert(out_dir.to_owned(), df.files);
                    }
                }
                None => {
                    self.out_dirs.insert(out_dir.to_owned(), None);
                }
            }
        }
        self.out_dirs.get(out_dir).and_then(|o| o.as_deref())
    }

    fn verify_rustdoc(&mut self, rustdoc: &Utf8Path, expected: &NativeBinaryIdentity) -> bool {
        let entry = self
            .rustdoc_ids
            .entry(rustdoc.to_owned())
            .or_insert_with(|| native_binary_identity_at(rustdoc.as_std_path()));
        entry.as_ref() == Some(expected)
    }
}

/// Parse Unix shell-escaped words produced by Cargo's `Running \`...\`` line
/// (`shell_escape::unix::escape`: unquoted safe tokens, `'...'` single-quoted
/// tokens, and `\'` escapes). Returns `None` on any unsupported quoting or
/// control character so callers fail closed to `cargo test --doc`.
#[cfg(unix)]
fn parse_unix_shell_words(s: &str) -> Option<Vec<String>> {
    if s.contains(['`', '\n', '\r', '\0']) {
        return None;
    }
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_single = true;
                in_word = true;
            }
            '\\' => {
                let next = chars.next()?;
                cur.push(next);
                in_word = true;
            }
            '"' => return None,
            _ => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if in_single {
        return None;
    }
    if in_word {
        words.push(cur);
    }
    Some(words)
}

#[cfg(unix)]
fn strip_ansi_csi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extract the exact `rustdoc --test` invocation printed by `cargo test --doc -v`.
/// Returns `None` on non-Unix platforms, ambiguous stderr, wrapper scripts, or
/// any non-standard command line (caller then falls back to `cargo test --doc`).
pub(crate) fn parse_rustdoc_invocation(stderr: &str, env: &ChildEnv) -> Option<DocSpec> {
    #[cfg(not(unix))]
    {
        let _ = (stderr, env);
        None
    }
    #[cfg(unix)]
    {
        let mut saw_doc_tests = false;
        let mut running_lines: Vec<&str> = Vec::new();
        for line in stderr.lines() {
            if !saw_doc_tests {
                if strip_ansi_csi(line).trim_start().starts_with("Doc-tests ") {
                    saw_doc_tests = true;
                }
                continue;
            }
            if let Some((prefix, rest)) = line.split_once('`')
                && strip_ansi_csi(prefix).trim() == "Running"
                && let Some(inner) = rest.trim_end().strip_suffix('`')
            {
                running_lines.push(inner);
            }
        }
        if running_lines.len() != 1 {
            return None;
        }
        let mut words = parse_unix_shell_words(running_lines[0])?;
        if words.is_empty() {
            return None;
        }
        let exe_s = words.remove(0);
        let rustdoc = Utf8PathBuf::from(exe_s);
        let rustdoc_id = native_binary_identity_at(rustdoc.as_std_path())?;
        let expected_stem = rustdoc
            .file_stem()
            .is_some_and(|s| s.eq_ignore_ascii_case("rustdoc"));
        let matches_env_rustdoc = env_var_pub(env, "RUSTDOC")
            .and_then(|v| resolve_native_executable(&v, env))
            .is_some_and(|id| id == rustdoc_id);
        if !expected_stem && !matches_env_rustdoc {
            return None;
        }
        if !words.iter().any(|a| a == "--test") {
            return None;
        }
        let mut crate_name: Option<String> = None;
        let mut it = words.iter();
        while let Some(arg) = it.next() {
            if arg == "--crate-name" {
                crate_name = it.next().cloned();
                break;
            } else if let Some(val) = arg.strip_prefix("--crate-name=") {
                crate_name = Some(val.to_owned());
                break;
            }
        }
        let crate_name = crate_name.filter(|s| !s.is_empty())?;
        Some(DocSpec {
            rustdoc,
            rustdoc_id,
            args: words,
            crate_name,
        })
    }
}

/// Extract `<path>` values from `--extern <name>=<path>` arguments in `args`.
fn extract_extern_paths(args: &[String]) -> Vec<Utf8PathBuf> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let val = if arg == "--extern" {
            it.next().map(String::as_str)
        } else {
            arg.strip_prefix("--extern=")
        };
        if let Some(v) = val
            && let Some((_, path)) = v.split_once('=')
            && !path.is_empty()
        {
            out.push(Utf8PathBuf::from(path));
        }
    }
    out
}

fn compute_input_stat_digest(
    in_repo_dirs: &BTreeMap<Utf8PathBuf, String>,
    extra_inputs: &[ExtraInput],
    ctx: &RunCtx,
) -> Option<String> {
    let mut h = Sha256::new();
    h.update(b"vci-cargo-input-stats-v1\0");
    for dir in in_repo_dirs.keys() {
        let d = ctx.dir_digest_full(dir)?;
        hash_str(&mut h, "dir", dir.as_str());
        hash_str(&mut h, "stat", &d.stat);
    }
    for extra in extra_inputs {
        match extra {
            ExtraInput::Absent { path } => {
                hash_str(&mut h, "abs", path.as_str());
            }
            ExtraInput::Dir { path, .. } => {
                let d = ctx.dir_digest_full(path)?;
                hash_str(&mut h, "edir", path.as_str());
                hash_str(&mut h, "estat", &d.stat);
            }
            ExtraInput::File { path, .. } => {
                let fp = stat_fingerprint(path.as_std_path())?;
                hash_str(&mut h, "efile", path.as_str());
                h.update(serde_json::to_vec(&fp).ok()?);
                h.update(b"\0");
            }
        }
    }
    Some(hex::encode(h.finalize()))
}

fn capture_extra_input(path: &Utf8Path, ctx: &RunCtx) -> Option<ExtraInput> {
    match std::fs::symlink_metadata(path.as_std_path()) {
        Ok(m) => {
            let ft = m.file_type();
            if ft.is_dir() {
                let digest = ctx.dir_digest(path)?;
                Some(ExtraInput::Dir {
                    path: path.to_owned(),
                    digest,
                })
            } else if ft.is_symlink() {
                let target = std::fs::read_link(path.as_std_path())
                    .ok()?
                    .to_str()?
                    .to_owned();
                if std::fs::metadata(path.as_std_path()).is_ok_and(|tm| tm.is_dir()) {
                    let digest = ctx.dir_digest(path)?;
                    Some(ExtraInput::Dir {
                        path: path.to_owned(),
                        digest,
                    })
                } else {
                    let sha256 = sha256_file_hex(path.as_std_path())?;
                    Some(ExtraInput::File {
                        path: path.to_owned(),
                        sha256,
                        symlink_target: Some(target),
                    })
                }
            } else if ft.is_file() {
                let sha256 = sha256_file_hex(path.as_std_path())?;
                Some(ExtraInput::File {
                    path: path.to_owned(),
                    sha256,
                    symlink_target: None,
                })
            } else {
                None
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(ExtraInput::Absent {
            path: path.to_owned(),
        }),
        Err(_) => None,
    }
}

fn verify_extra_input(expected: &ExtraInput, ctx: &RunCtx, cache: &mut VerifyCache) -> bool {
    match expected {
        ExtraInput::Absent { path } => matches!(
            std::fs::symlink_metadata(path.as_std_path()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ),
        ExtraInput::Dir { path, digest } => {
            ctx.dir_digest(path).as_deref() == Some(digest.as_str())
        }
        ExtraInput::File {
            path,
            sha256,
            symlink_target,
        } => {
            let Ok(m) = std::fs::symlink_metadata(path.as_std_path()) else {
                return false;
            };
            match symlink_target {
                Some(want_target) => {
                    if !m.file_type().is_symlink() {
                        return false;
                    }
                    let got_target = std::fs::read_link(path.as_std_path())
                        .ok()
                        .and_then(|p| p.to_str().map(str::to_owned));
                    if got_target.as_deref() != Some(want_target.as_str()) {
                        return false;
                    }
                }
                None => {
                    if !m.file_type().is_file() {
                        return false;
                    }
                }
            }
            if symlink_target.is_none() && m.len() <= MAX_CACHED_FILE_BYTES as u64 {
                if let Some(bytes) = cache.extra_input_bytes.get(path) {
                    return hex::encode(Sha256::digest(bytes)) == *sha256;
                }
                let Ok(bytes) = std::fs::read(path.as_std_path()) else {
                    return false;
                };
                if hex::encode(Sha256::digest(&bytes)) != *sha256 {
                    return false;
                }
                cache.extra_input_bytes.insert(path.clone(), bytes);
                return true;
            }
            sha256_file_hex(path.as_std_path()).as_deref() == Some(sha256.as_str())
        }
    }
}

struct EnvKeys {
    /// Complete child environment hash (required for any receipt involving a
    /// build script, proc-macro, or XDG env dependency).
    strict: String,
    /// Same hash excluding only `XDG_CACHE_HOME` and `XDG_CONFIG_HOME` (valid
    /// only for receipts proven `xdg_agnostic`).
    xdg_free: String,
}

/// Global cryptographic fingerprint of the Cargo/rustc toolchain, complete
/// child environment, root manifests, Cargo config files, and
/// `.rustc_info.json`. Returns `None` if receipts cannot be safely keyed (for
/// example, a shell-script `VCI_CARGO` wrapper or missing `.rustc_info.json`).
fn build_env_keys_with_sysroot(
    adapter: &CargoAdapter,
    env: &ChildEnv,
    ctx: &RunCtx,
    used_sysroot: Option<&Utf8Path>,
    rustc_info_bytes: Option<&[u8]>,
) -> Option<EnvKeys> {
    if ctx.has_build_dir || build_cache_disabled(env) {
        return None;
    }
    let cargo_id = ctx.shared_ctx.cargo_id()?;
    let rustc_id = ctx.shared_ctx.rustc_id()?;
    let rustc_info_owned;
    let rustc_info_raw = match rustc_info_bytes {
        Some(b) => b,
        None => {
            let rustc_info = ctx.target_dir.join(".rustc_info.json");
            rustc_info_owned = std::fs::read(rustc_info.as_std_path()).ok()?;
            &rustc_info_owned
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(b"vci-cargo-build-receipt-v1\0");
    hash_str(&mut hasher, "os", std::env::consts::OS);
    hash_str(&mut hasher, "arch", std::env::consts::ARCH);
    hash_str(&mut hasher, "project", adapter.project_dir.as_str());
    hash_str(&mut hasher, "repo", ctx.repo_root.as_str());
    hash_str(&mut hasher, "target_dir", ctx.target_dir.as_str());

    cargo_id.hash_into(&mut hasher);
    hasher.update(b"\0");
    rustc_id.hash_into(&mut hasher);
    hasher.update(b"\0");

    let has_rustup_proxy = is_rustup_proxy(cargo_id) || is_rustup_proxy(rustc_id);
    if has_rustup_proxy {
        let rctx = ctx.shared_ctx.rustup_ctx(env)?;
        hasher.update(&rctx.hash_bytes);
    }

    hash_str(&mut hasher, "runner", &ctx.probe.versions.runner);
    hash_str(&mut hasher, "cargo_ver", &ctx.probe.versions.cargo);
    hash_str(&mut hasher, "host", &ctx.probe.versions.rust_host);
    hasher.update(serde_json::to_vec(&ctx.probe.versions.rust_cfg).ok()?);
    hasher.update(b"\0");
    hasher.update(serde_json::to_vec(&ctx.probe.rustflags).ok()?);
    hasher.update(b"\0");

    let sysroot_stat = ctx.shared_ctx.sysroot_stat(&ctx.probe.sysroot)?;
    let direct_rustc = ctx
        .shared_ctx
        .direct_toolchain(env)
        .filter(|d| d.sysroot == ctx.probe.sysroot)
        .and_then(|d| d.rustc_id());
    let sysroot_rustc_owned;
    let sysroot_rustc = match direct_rustc {
        Some(id) => id,
        None => {
            sysroot_rustc_owned =
                native_binary_identity_at(&sysroot_bin(ctx.probe.sysroot.as_str(), "rustc"))?;
            &sysroot_rustc_owned
        }
    };
    sysroot_stat.hash_into(&mut hasher);
    hasher.update(b"\0");
    sysroot_rustc.hash_into(&mut hasher);
    hasher.update(b"\0");

    if let Some(used_sys) = used_sysroot {
        hash_str(&mut hasher, "used_sysroot", used_sys.as_str());
        if used_sys == ctx.probe.sysroot.as_path() {
            sysroot_stat.hash_into(&mut hasher);
            hasher.update(b"\0");
            sysroot_rustc.hash_into(&mut hasher);
            hasher.update(b"\0");
        } else {
            let used_stat = stat_fingerprint(used_sys.as_std_path())?;
            let used_rustc = native_binary_identity_at(&sysroot_bin(used_sys.as_str(), "rustc"))?;
            used_stat.hash_into(&mut hasher);
            hasher.update(b"\0");
            used_rustc.hash_into(&mut hasher);
            hasher.update(b"\0");
        }
    } else {
        hasher.update(b"used_sysroot=none\0");
    }

    hash_required_bytes(&mut hasher, "rustc-info", rustc_info_raw);
    if let Some(root_toml) = ctx.ws.root_manifest_bytes.as_deref() {
        hash_required_bytes(&mut hasher, "root-cargo-toml", root_toml);
    } else {
        hash_required_file(
            &mut hasher,
            "root-cargo-toml",
            adapter.project_dir.join("Cargo.toml").as_std_path(),
        )
        .ok()?;
    }
    hash_required_bytes(&mut hasher, "root-cargo-lock", &ctx.lock_bytes);
    let (cfg_bytes, _) = ctx
        .shared_ctx
        .cargo_configs(env)
        .hash_material(ctx.shared_ctx.cargo_canon_if_resolved())?;
    hasher.update(cfg_bytes);
    // When cargo or rustc is a rustup proxy, `rustup_ctx` above has
    // already hashed every ancestor `rust-toolchain.toml` and `rust-toolchain`.
    if !has_rustup_proxy {
        for (depth, d) in adapter.project_dir.ancestors().enumerate() {
            let tc = ctx.shared_ctx.toolchain_files_at(depth, d)?;
            hash_optional_bytes(&mut hasher, "rust-toolchain.toml", tc.toml_bytes.as_deref());
            hash_optional_bytes(&mut hasher, "rust-toolchain", tc.plain_bytes.as_deref());
        }
    }

    let mut vars = child_vars(env);
    vars.sort();
    let repo_raw = ctx.shared_ctx.repo_root();

    let mut xdg_free_hasher = hasher.clone();

    // Complete child environment: every variable cargo, rustc, build scripts,
    // and proc macros could observe.
    hasher.update(b"env:");
    hasher.update((vars.len() as u64).to_le_bytes());
    for (k, v) in &vars {
        hash_str(&mut hasher, "k", k);
        hash_str(&mut hasher, "v", v);
    }
    hasher.update(b"\0");
    hash_str(&mut hasher, "repo_raw", repo_raw.as_str());

    // XDG-free child environment: identical except excluding XDG_CACHE_HOME
    // and XDG_CONFIG_HOME (domain-separated; used only when proven agnostic).
    xdg_free_hasher.update(b"vci-cargo-build-receipt-xdgfree-v1\0env:");
    let filtered_count = vars
        .iter()
        .filter(|(k, _)| !XDG_CACHE_VARS.contains(&k.as_str()))
        .count();
    xdg_free_hasher.update((filtered_count as u64).to_le_bytes());
    for (k, v) in &vars {
        if !XDG_CACHE_VARS.contains(&k.as_str()) {
            hash_str(&mut xdg_free_hasher, "k", k);
            hash_str(&mut xdg_free_hasher, "v", v);
        }
    }
    xdg_free_hasher.update(b"\0");
    hash_str(&mut xdg_free_hasher, "repo_raw", repo_raw.as_str());

    Some(EnvKeys {
        strict: hex::encode(hasher.finalize()),
        xdg_free: hex::encode(xdg_free_hasher.finalize()),
    })
}

fn hash_optional_bytes(h: &mut Sha256, label: &str, bytes: Option<&[u8]>) {
    h.update(label.as_bytes());
    h.update(b"\0");
    match bytes {
        Some(b) => {
            h.update(b"F");
            h.update((b.len() as u64).to_le_bytes());
            h.update(b);
            h.update(b"\0");
        }
        None => h.update(b"A\0"),
    }
}

pub(crate) fn feature_graph_digest(graph: &PkgFeatureGraph) -> Option<String> {
    let bytes = serde_json::to_vec(graph).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

pub(crate) fn receipt_key(
    env_key: &str,
    kind: ReceiptKind,
    pkg: &Package,
    graph_digest: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-cargo-receipt-key-v1\0");
    hash_str(&mut h, "env", env_key);
    hash_str(
        &mut h,
        "kind",
        match kind {
            ReceiptKind::RootTest => "root-test",
            ReceiptKind::DepLib => "dep-lib",
            ReceiptKind::DocTest => "doc-test",
        },
    );
    hash_str(&mut h, "pkg_id", &pkg.id);
    hash_str(&mut h, "pkg_name", &pkg.name);
    hash_str(&mut h, "pkg_ver", &pkg.version);
    hash_str(&mut h, "manifest", &pkg.manifest_path);
    hash_str(&mut h, "graph", graph_digest);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiptVerdict {
    Invalid,
    Valid,
}

fn receipt_cargo_mtime_unchanged(receipt: &BuildReceipt, ctx: &RunCtx) -> bool {
    receipt.input_stat_digest.as_deref().is_some_and(|want| {
        compute_input_stat_digest(&receipt.in_repo_dirs, &receipt.extra_inputs, ctx).as_deref()
            == Some(want)
    })
}

fn receipt_has_proc_macro(arts: &[Artifact]) -> bool {
    arts.iter()
        .any(|a| a.kind.iter().any(|k| k == "proc-macro"))
}

fn receipt_has_build_script(arts: &[Artifact], runs: &[BuildRun]) -> bool {
    !runs.is_empty()
        || arts
            .iter()
            .any(|a| a.kind.iter().any(|k| k == "custom-build"))
}

/// Fail-closed proof that every build script compiled or executed in this
/// receipt cannot observe `XDG_CACHE_HOME` or `XDG_CONFIG_HOME`:
/// - no proc-macros;
/// - every `custom-build` crate is an in-repo workspace member with zero
///   `[build-dependencies]`;
/// - every `BuildRun` corresponds to one of those verified `custom-build`
///   crates, emits no `XDG_*` `rustc-env`, and declares no `XDG_*`
///   `rerun-if-env-changed`;
/// - every non-sysroot source file in each `custom-build` `.d` file is
///   in-repo UTF-8 Rust source whose build-script scan has zero taints,
///   `!build_script_dynamic_env`, and zero `XDG_*` env names, and whose `.d`
///   `info.env` has zero `XDG_*` variables.
fn build_scripts_are_xdg_agnostic(
    arts: &[Artifact],
    runs: &[BuildRun],
    ctx: &RunCtx,
    mut cache: Option<&mut VerifyCache>,
) -> bool {
    if receipt_has_proc_macro(arts) {
        return false;
    }
    if !receipt_has_build_script(arts, runs) {
        return true;
    }
    let roles = scan::Roles {
        runtime: false,
        build_script: true,
        proc_macro: false,
    };
    let mut verified_build_pkgs: BTreeSet<&str> = BTreeSet::new();
    for a in arts {
        if !a.kind.iter().any(|k| k == "custom-build") {
            continue;
        }
        let Some(parent) = a.manifest_path.parent() else {
            return false;
        };
        let pkg_dir = ctx.canon(parent);
        if !ctx.in_repo(&pkg_dir) {
            return false;
        }
        let Some(&pkg_idx) = ctx.members.get(&pkg_dir) else {
            return false;
        };
        let pkg = &ctx.ws.meta.packages[pkg_idx];
        // Any `[build-dependencies]` crate runs arbitrary code at build time
        // that vci does not statically prove free of XDG env reads.
        if pkg
            .dependencies
            .iter()
            .any(|dep| dep.kind.as_deref() == Some("build"))
        {
            return false;
        }
        let Some(d) = ctx.dep_info_for(&a.filenames) else {
            return false;
        };
        let parsed_arc = if let Some(c) = cache.as_deref_mut()
            && let Some(parsed) = c.parsed_dep_info(&d, &ctx.ws.root)
        {
            parsed
        } else {
            ctx.dep_info(&d)
        };
        let Ok(info) = &*parsed_arc else {
            return false;
        };
        if info
            .env
            .iter()
            .any(|k| XDG_CACHE_VARS.contains(&k.as_str()))
        {
            return false;
        }
        for f in &info.files {
            let f = normalise(f);
            if f.starts_with(&ctx.probe.sysroot) {
                continue;
            }
            if !ctx.in_repo(&f) {
                return false;
            }
            let scanned = ctx.source_scan(&f, roles, &pkg_dir, true);
            let Ok(Some(found)) = &*scanned else {
                return false;
            };
            if !found.taints.is_empty()
                || found.build_script_dynamic_env
                || found
                    .env_names
                    .iter()
                    .any(|k| XDG_CACHE_VARS.contains(&k.as_str()))
            {
                return false;
            }
        }
        verified_build_pkgs.insert(a.package_id.as_str());
    }
    for r in runs {
        if !verified_build_pkgs.contains(r.package_id.as_str()) {
            return false;
        }
        if r.env
            .iter()
            .any(|(k, _)| XDG_CACHE_VARS.contains(&k.as_str()))
        {
            return false;
        }
        let Some(output) = ctx.build_script_output(&r.out_dir) else {
            return false;
        };
        if !output.starts_with(&ctx.target_dir) {
            return false;
        }
        let owned_text;
        let text: &str = if let Some(c) = cache.as_deref()
            && let Some(cached) = c.build_output_str(&output)
        {
            cached
        } else {
            let Ok(t) = std::fs::read_to_string(&output) else {
                return false;
            };
            owned_text = t;
            &owned_text
        };
        let decl = depinfo::parse_build_output(text);
        if decl
            .rerun_if_env_changed
            .iter()
            .any(|k| XDG_CACHE_VARS.contains(&k.as_str()))
        {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn verify_receipt(
    receipt: &BuildReceipt,
    kind: ReceiptKind,
    pkg: &Package,
    graph_digest: &str,
    require_xdg_agnostic: bool,
    env: &ChildEnv,
    ctx: &RunCtx,
    cache: &mut VerifyCache,
) -> ReceiptVerdict {
    if receipt.kind != kind
        || receipt.pkg_id != pkg.id
        || receipt.pkg_name != pkg.name
        || receipt.pkg_version != pkg.version
        || receipt.feature_graph_digest != graph_digest
    {
        return ReceiptVerdict::Invalid;
    }
    if require_xdg_agnostic && (!receipt.xdg_agnostic || receipt_has_proc_macro(&receipt.arts)) {
        return ReceiptVerdict::Invalid;
    }
    if receipt.arts.is_empty() {
        return ReceiptVerdict::Invalid;
    }
    if receipt.rustc_used != cache.rustc_used {
        return ReceiptVerdict::Invalid;
    }
    if receipt.used_sysroot != cache.used_sysroot {
        return ReceiptVerdict::Invalid;
    }
    if kind == ReceiptKind::DocTest {
        let Some(ds) = &receipt.doc_spec else {
            return ReceiptVerdict::Invalid;
        };
        if ds.crate_name.is_empty()
            || !ds.args.iter().any(|a| a == "--test")
            || !cache.verify_rustdoc(&ds.rustdoc, &ds.rustdoc_id)
        {
            return ReceiptVerdict::Invalid;
        }
    }
    for (dir, expected_digest) in &receipt.in_repo_dirs {
        if ctx.dir_digest(dir).as_deref() != Some(expected_digest.as_str()) {
            return ReceiptVerdict::Invalid;
        }
    }
    for extra in &receipt.extra_inputs {
        if !verify_extra_input(extra, ctx, cache) {
            return ReceiptVerdict::Invalid;
        }
    }
    for out in &receipt.outputs {
        if !cache.verify_artifact(out) {
            return ReceiptVerdict::Invalid;
        }
    }
    for (out_dir, expected_digest) in &receipt.out_dirs {
        if cache.out_dir_digest(out_dir, &ctx.target_dir) != Some(expected_digest.as_str()) {
            return ReceiptVerdict::Invalid;
        }
    }
    if require_xdg_agnostic {
        if !build_scripts_are_xdg_agnostic(&receipt.arts, &receipt.runs, ctx, Some(cache)) {
            return ReceiptVerdict::Invalid;
        }
        for a in &receipt.arts {
            let Some(d) = ctx.dep_info_for(&a.filenames) else {
                return ReceiptVerdict::Invalid;
            };
            // Fast path: if verified `.d` bytes are already in RAM and do not
            // contain any `XDG_*` variable name at all, `info.env` cannot
            // reference `XDG_CACHE_VARS`, skipping serial `depinfo::parse`.
            if let Some(bytes) = cache.dep_info_bytes.get(&d)
                && let Ok(text) = std::str::from_utf8(bytes)
                && !XDG_CACHE_VARS.iter().any(|k| text.contains(k))
            {
                continue;
            }
            let parsed = cache
                .parsed_dep_info(&d, &ctx.ws.root)
                .unwrap_or_else(|| ctx.dep_info(&d));
            let has_xdg = match &*parsed {
                Ok(info) => info
                    .env
                    .iter()
                    .any(|k| XDG_CACHE_VARS.contains(&k.as_str())),
                Err(_) => true,
            };
            if has_xdg {
                return ReceiptVerdict::Invalid;
            }
        }
        if let Some(ds) = &receipt.doc_spec {
            for k in XDG_CACHE_VARS {
                if let Some(v) = CargoAdapter::child_var(env, k)
                    && (ds.rustdoc.as_str().contains(&v) || ds.args.iter().any(|a| a.contains(&v)))
                {
                    return ReceiptVerdict::Invalid;
                }
            }
        }
    }
    ReceiptVerdict::Valid
}

/// Slice a batch's `(arts, runs)` to one package's complete package slice for
/// receipt storage (`RootTest` includes all targets of `pkg` plus transitive
/// non-test deps; `DepLib` includes only non-test lib/custom-build artifacts
/// in `graph.reach`; `DocTest` requires every emitted artifact to be a
/// non-test lib/custom-build artifact in `graph.reach`).
pub(crate) fn slice_package_batch(
    kind: ReceiptKind,
    pkg: &Package,
    graph: &PkgFeatureGraph,
    arts: &[Artifact],
    runs: &[BuildRun],
    ctx: &RunCtx,
) -> Option<(Vec<Artifact>, Vec<BuildRun>)> {
    let mut pkg_arts = Vec::new();
    for a in arts {
        if kind == ReceiptKind::RootTest && a.package_id == pkg.id {
            pkg_arts.push(a.clone());
            continue;
        }
        let pid = parse_pkgid(&a.package_id)?;
        let idx = resolve_pkgid_in_lock(&ctx.lock, &pid)?;
        if graph.reach.contains(&idx) && !a.test_profile && (is_lib_like(a) || is_custom_build(a)) {
            pkg_arts.push(a.clone());
        } else if kind == ReceiptKind::DocTest {
            return None;
        }
    }
    if pkg_arts.is_empty() {
        return None;
    }
    if matches!(kind, ReceiptKind::DepLib | ReceiptKind::DocTest) {
        let has_own_lib = pkg.targets.iter().any(|t| {
            t.kind
                .iter()
                .any(|k| super::LIB_KINDS.contains(&k.as_str()))
        });
        if has_own_lib
            && !pkg_arts
                .iter()
                .any(|a| a.package_id == pkg.id && !a.test_profile && is_lib_like(a))
        {
            return None;
        }
    }
    let mut pkg_runs = Vec::new();
    for r in runs {
        if kind == ReceiptKind::RootTest && r.package_id == pkg.id {
            pkg_runs.push(r.clone());
            continue;
        }
        let pid = parse_pkgid(&r.package_id)?;
        let idx = resolve_pkgid_in_lock(&ctx.lock, &pid)?;
        if graph.reach.contains(&idx) {
            pkg_runs.push(r.clone());
        } else if kind == ReceiptKind::DocTest {
            return None;
        }
    }
    Some((pkg_arts, pkg_runs))
}

/// Per-`write_fresh_receipts` memoization shared across all receipts written
/// after a build so shared `.rlib`/`.rmeta`/`.d`/binary artifacts, extra
/// inputs, and `OUT_DIR` trees are hashed at most once.
#[derive(Default)]
struct ReceiptWriteCache {
    artifacts: super::Memo<Utf8PathBuf, Option<ArtifactIdentity>>,
    extra_inputs: super::Memo<Utf8PathBuf, Option<ExtraInput>>,
    out_dirs: super::Memo<Utf8PathBuf, Option<String>>,
    build_outputs: super::Memo<Utf8PathBuf, Option<String>>,
}

/// Construct a [`BuildReceipt`] for one freshly built, taint-free package
/// slice. Returns `None` if any input/output cannot be captured cleanly.
#[allow(clippy::too_many_arguments)]
fn build_receipt_cached(
    kind: ReceiptKind,
    pkg: &Package,
    _graph: &PkgFeatureGraph,
    graph_digest: &str,
    arts: Vec<Artifact>,
    runs: Vec<BuildRun>,
    rustc_used_val: Option<String>,
    used_sysroot: Option<Utf8PathBuf>,
    doc_spec: Option<DocSpec>,
    env: &ChildEnv,
    ctx: &RunCtx,
    wcache: &ReceiptWriteCache,
) -> Option<BuildReceipt> {
    let target_dir = ctx.ws.target_dir.as_path();
    let mut in_repo_pkgs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut in_repo_by_id: BTreeMap<String, Utf8PathBuf> = BTreeMap::new();
    let mut in_repo_dirs: BTreeMap<Utf8PathBuf, String> = BTreeMap::new();
    let mut external_dirs: Vec<Utf8PathBuf> = Vec::new();
    let mut xdg_agnostic =
        !receipt_has_proc_macro(&arts) && build_scripts_are_xdg_agnostic(&arts, &runs, ctx, None);

    for a in &arts {
        let pid = parse_pkgid(&a.package_id)?;
        if a.manifest_path.as_str().is_empty() {
            return None;
        }
        let dir = ctx.canon(a.manifest_path.parent()?);
        if ctx.in_repo(&dir) {
            in_repo_pkgs.insert((pid.name, pid.version));
            in_repo_by_id.insert(a.package_id.clone(), dir.clone());
            if let std::collections::btree_map::Entry::Vacant(e) = in_repo_dirs.entry(dir) {
                let digest = ctx.dir_digest(e.key())?;
                e.insert(digest);
            }
        } else {
            // Path dependency outside the repository: never cache.
            pid.source.as_ref()?;
            external_dirs.push(dir);
        }
    }

    let walked_in_repo: Vec<(&Utf8PathBuf, std::sync::Arc<Walked>)> = in_repo_dirs
        .keys()
        .map(|dir| (dir, ctx.walk(dir)))
        .collect();

    let mut extra_paths: BTreeSet<Utf8PathBuf> = BTreeSet::new();
    let mut output_paths: BTreeSet<Utf8PathBuf> = BTreeSet::new();

    for a in &arts {
        if let Some(exe) = &a.executable
            && exe.starts_with(&ctx.target_dir)
        {
            output_paths.insert(exe.clone());
        }
        for f in &a.filenames {
            if f.starts_with(&ctx.target_dir) {
                output_paths.insert(f.clone());
            }
        }
        let Some(pkg_dir) = in_repo_by_id.get(a.package_id.as_str()) else {
            if xdg_agnostic {
                match ctx.dep_info_for(&a.filenames) {
                    Some(d) => match &*ctx.dep_info(&d) {
                        Ok(info) => {
                            if info
                                .env
                                .iter()
                                .any(|k| XDG_CACHE_VARS.contains(&k.as_str()))
                            {
                                xdg_agnostic = false;
                            }
                        }
                        Err(_) => xdg_agnostic = false,
                    },
                    None => xdg_agnostic = false,
                }
            }
            continue;
        };
        let d = ctx.dep_info_for(&a.filenames)?;
        output_paths.insert(d.clone());
        let info = ctx.dep_info(&d);
        let Ok(info) = &*info else {
            return None;
        };
        if info
            .env
            .iter()
            .any(|k| XDG_CACHE_VARS.contains(&k.as_str()))
        {
            xdg_agnostic = false;
        }
        let is_build_or_pm = a
            .kind
            .iter()
            .any(|k| k == "custom-build" || k == "proc-macro");
        let roles = scan::Roles {
            runtime: false,
            build_script: a.kind.iter().any(|k| k == "custom-build"),
            proc_macro: a.kind.iter().any(|k| k == "proc-macro"),
        };
        for f in &info.files {
            let f = normalise(f);
            if f.starts_with(&ctx.probe.sysroot) {
                continue;
            }
            let in_clean_walked_pkg = !f.starts_with(target_dir)
                && walked_in_repo.iter().any(|(w_dir, w)| {
                    !w.has_symlinks && f.starts_with(w_dir.as_path()) && w.o.modules.contains(&f)
                });
            if !in_clean_walked_pkg {
                let generated = f.starts_with(target_dir) || ctx.canon(&f).starts_with(target_dir);
                if generated {
                    continue;
                }
                if !ctx.in_repo(&f) {
                    let real = ctx.canon(&f);
                    if real.starts_with(&ctx.probe.sysroot)
                        || external_dirs.iter().any(|e| real.starts_with(e))
                    {
                        continue;
                    }
                    return None;
                }
                let (links, real) = through_links(&f, &ctx.repo_root);
                for l in links {
                    extra_paths.insert(l);
                }
                // Any file already inside one of the hashed `in_repo_dirs` is
                // already covered by `in_repo_dirs`.
                if !in_repo_dirs.keys().any(|d| real.starts_with(d)) {
                    extra_paths.insert(real.clone());
                }
            }
            // For build scripts and proc macros, also capture any path literals
            // leaving the package directory (e.g. a build.rs reading a sibling
            // file declared in vci.toml without `rerun-if-changed`).
            if is_build_or_pm {
                let scanned = ctx.source_scan(&f, roles, pkg_dir, true);
                let Ok(found_opt) = &*scanned else {
                    return None;
                };
                if let Some(found) = found_opt {
                    for pref in found.path_refs.keys() {
                        let p = normalise(pref);
                        if !ctx.in_repo(&p) {
                            return None;
                        }
                        if !in_repo_dirs.keys().any(|d| p.starts_with(d)) {
                            extra_paths.insert(p);
                        }
                    }
                }
            }
        }
    }

    let mut out_dirs: BTreeMap<Utf8PathBuf, String> = BTreeMap::new();
    for r in &runs {
        let output = ctx.build_script_output(&r.out_dir)?;
        if !output.starts_with(&ctx.target_dir) {
            return None;
        }
        output_paths.insert(output.clone());
        if r.out_dir.starts_with(&ctx.target_dir) && r.out_dir.is_dir() {
            let d = wcache.out_dirs.get(&r.out_dir, || {
                dir_tree_digest(&r.out_dir, &ctx.target_dir, &[])
            })?;
            out_dirs.insert(r.out_dir.clone(), d);
        }
        let text = wcache
            .build_outputs
            .get(&output, || std::fs::read_to_string(&output).ok())?;
        let decl = depinfo::parse_build_output(&text);
        if let Some(pkg_dir) = in_repo_by_id.get(r.package_id.as_str()) {
            for p in decl.rerun_if_changed {
                let abs = normalise(&pkg_dir.join(&p));
                if abs.starts_with(target_dir) {
                    continue;
                }
                if !ctx.in_repo(&abs) {
                    return None;
                }
                if !in_repo_dirs.keys().any(|d| abs.starts_with(d)) {
                    extra_paths.insert(abs);
                }
            }
        }
    }

    if let Some(ds) = &doc_spec {
        for p in extract_extern_paths(&ds.args) {
            if p.starts_with(&ctx.target_dir) {
                output_paths.insert(p);
            }
        }
        if xdg_agnostic {
            for k in XDG_CACHE_VARS {
                if let Some(v) = CargoAdapter::child_var(env, k)
                    && (ds.rustdoc.as_str().contains(&v) || ds.args.iter().any(|a| a.contains(&v)))
                {
                    xdg_agnostic = false;
                    break;
                }
            }
        }
    }

    let mut extra_inputs = Vec::with_capacity(extra_paths.len());
    for p in extra_paths {
        extra_inputs.push(
            wcache
                .extra_inputs
                .get(&p, || capture_extra_input(&p, ctx))?,
        );
    }

    let mut outputs = Vec::with_capacity(output_paths.len());
    for p in output_paths {
        outputs.push(wcache.artifacts.get(&p, || artifact_identity(&p))?);
    }

    let input_stat_digest = compute_input_stat_digest(&in_repo_dirs, &extra_inputs, ctx);

    Some(BuildReceipt {
        kind,
        pkg_id: pkg.id.clone(),
        pkg_name: pkg.name.clone(),
        pkg_version: pkg.version.clone(),
        feature_graph_digest: graph_digest.to_owned(),
        in_repo_pkgs,
        in_repo_dirs,
        extra_inputs,
        outputs,
        out_dirs,
        arts,
        runs,
        rustc_used: rustc_used_val,
        used_sysroot,
        doc_spec,
        input_stat_digest,
        xdg_agnostic,
    })
}

/// Decision produced before `clean()` / `run_units()` in `run_collect`.
pub(crate) struct ReceiptPlan {
    pub(crate) verified_warmed: super::lane::Warmed,
    pub(crate) verified_pkgs: BTreeSet<(String, String)>,
    pub(crate) dirty_pkgs: BTreeSet<(String, String)>,
    pub(crate) stale_keys: Vec<String>,
}

struct VerifiedRoot {
    canon_dir: Utf8PathBuf,
    pkg_name_ver: (String, String),
    graph: PkgFeatureGraph,
    receipt: BuildReceipt,
    key: String,
}

struct VerifiedDoc {
    canon_dir: Utf8PathBuf,
    pkg_name_ver: (String, String),
    graph: PkgFeatureGraph,
    receipt: BuildReceipt,
    doc_spec: DocSpec,
    key: String,
}

fn receipt_conflicts_with_dirty(
    receipt: &BuildReceipt,
    dirty_pkgs: &BTreeSet<(String, String)>,
    dirty_names: &BTreeSet<&str>,
) -> bool {
    if !receipt.in_repo_pkgs.is_disjoint(dirty_pkgs) {
        return true;
    }
    receipt.arts.iter().any(|a| {
        parse_pkgid(&a.package_id).is_some_and(|pid| dirty_names.contains(pid.name.as_str()))
    })
}

/// Look up and verify a receipt under the XDG-agnostic key first (requiring
/// `receipt.xdg_agnostic == true`, zero proc-macros, and fail-closed proof
/// that any in-repo `build.rs` cannot observe `XDG_*`), then fall back to the
/// strict full-environment key.
#[allow(clippy::too_many_arguments)]
fn load_verified_receipt(
    dirs: &[Utf8PathBuf],
    env_keys: &EnvKeys,
    kind: ReceiptKind,
    pkg: &Package,
    graph_digest: &str,
    env: &ChildEnv,
    ctx: &RunCtx,
    cache: &mut VerifyCache,
    stale_keys: &mut Vec<String>,
) -> Option<(String, BuildReceipt)> {
    for (env_key, require_xdg_agnostic) in [(&env_keys.xdg_free, true), (&env_keys.strict, false)] {
        let key = receipt_key(env_key, kind, pkg, graph_digest);
        if let Some(receipt) = read_checked_cache::<BuildReceipt>(dirs, &key) {
            match verify_receipt(
                &receipt,
                kind,
                pkg,
                graph_digest,
                require_xdg_agnostic,
                env,
                ctx,
                cache,
            ) {
                ReceiptVerdict::Valid => return Some((key, receipt)),
                ReceiptVerdict::Invalid => stale_keys.push(key),
            }
        }
    }
    None
}

/// Inspect existing receipts in `<target_dir>/.vci-receipts/v1/` and partition
/// `all_clean_pkgs` into cryptographically verified packages (which skip both
/// `cargo clean -p` and `cargo test --no-run` / `cargo test --doc`) and dirty
/// packages (which must be cleaned and rebuilt).
pub(crate) fn plan_receipts(
    adapter: &CargoAdapter,
    files: &[String],
    env: &ChildEnv,
    ctx: &RunCtx,
    all_clean_pkgs: &BTreeSet<(String, String)>,
) -> Option<ReceiptPlan> {
    let _s = vci_core::span!(info, "vci.cargo.receipt_check");
    let dirs = receipt_dirs(&ctx.target_dir);
    if !dirs[0].is_dir() {
        return None;
    }
    let mut cache = VerifyCache::new(&ctx.target_dir, Some(&ctx.probe.sysroot));
    let env_keys = build_env_keys_with_sysroot(
        adapter,
        env,
        ctx,
        cache.used_sysroot.as_deref(),
        cache.rustc_info_bytes.as_deref(),
    )?;

    let mut member_pkg_by_lock: BTreeMap<usize, usize> = BTreeMap::new();
    let mut member_lock_by_dir: BTreeMap<Utf8PathBuf, usize> = BTreeMap::new();
    for (dir, &pkg_idx) in &ctx.members {
        if let Some(lock_idx) = member_lock_index(&ctx.ws.meta.packages[pkg_idx], &ctx.lock) {
            member_pkg_by_lock.insert(lock_idx, pkg_idx);
            member_lock_by_dir.insert(dir.clone(), lock_idx);
        }
    }
    let canon = |p: &Utf8Path| ctx.canon(p);
    let gctx = super::lane::GraphCtx {
        packages: &ctx.ws.meta.packages,
        member_pkg_by_lock: &member_pkg_by_lock,
        member_lock_by_dir: &member_lock_by_dir,
        lock: &ctx.lock,
        host: &ctx.probe.versions.rust_host,
        rust_cfg: &ctx.probe.versions.rust_cfg,
        canon: &canon,
    };

    // Unique non-doc and doc root packages requested by `files`.
    let mut non_doc_roots: BTreeMap<Utf8PathBuf, usize> = BTreeMap::new();
    let mut doc_roots: BTreeMap<Utf8PathBuf, usize> = BTreeMap::new();
    for f in files {
        let Some((pkg_rel, kind)) = parse_unit(f) else {
            continue;
        };
        let canon_dir = ctx.canon(&adapter.project_dir.join(&pkg_rel));
        if let Some(&pkg_idx) = ctx.members.get(&canon_dir) {
            if kind == UnitKind::Doc {
                doc_roots.insert(canon_dir, pkg_idx);
            } else {
                non_doc_roots.insert(canon_dir, pkg_idx);
            }
        }
    }

    let mut root_graphs: BTreeMap<usize, MemberGraph> = BTreeMap::new();
    let mut get_root_graph = |pkg_idx: usize| -> MemberGraph {
        root_graphs
            .entry(pkg_idx)
            .or_insert_with(|| analyze_member_graph(pkg_idx, &gctx))
            .clone()
    };

    let mut verified_roots: BTreeMap<Utf8PathBuf, VerifiedRoot> = BTreeMap::new();
    let mut dirty_non_doc_roots: BTreeSet<(String, String)> = BTreeSet::new();
    let mut stale_keys: Vec<String> = Vec::new();

    for (canon_dir, &pkg_idx) in &non_doc_roots {
        let pkg = &ctx.ws.meta.packages[pkg_idx];
        let nv = (pkg.name.clone(), pkg.version.clone());
        let MemberGraph::Resolved(graph) = get_root_graph(pkg_idx) else {
            dirty_non_doc_roots.insert(nv);
            continue;
        };
        let Some(gd) = feature_graph_digest(&graph) else {
            dirty_non_doc_roots.insert(nv);
            continue;
        };
        if let Some((key, receipt)) = load_verified_receipt(
            &dirs,
            &env_keys,
            ReceiptKind::RootTest,
            pkg,
            &gd,
            env,
            ctx,
            &mut cache,
            &mut stale_keys,
        ) {
            verified_roots.insert(
                canon_dir.clone(),
                VerifiedRoot {
                    canon_dir: canon_dir.clone(),
                    pkg_name_ver: nv,
                    graph,
                    receipt,
                    key,
                },
            );
        } else {
            dirty_non_doc_roots.insert(nv);
        }
    }

    let mut verified_docs: BTreeMap<Utf8PathBuf, VerifiedDoc> = BTreeMap::new();
    for (canon_dir, &pkg_idx) in &doc_roots {
        let pkg = &ctx.ws.meta.packages[pkg_idx];
        let nv = (pkg.name.clone(), pkg.version.clone());
        let MemberGraph::Resolved(graph) = get_root_graph(pkg_idx) else {
            continue;
        };
        let Some(gd) = feature_graph_digest(&graph) else {
            continue;
        };
        if let Some((key, receipt)) = load_verified_receipt(
            &dirs,
            &env_keys,
            ReceiptKind::DocTest,
            pkg,
            &gd,
            env,
            ctx,
            &mut cache,
            &mut stale_keys,
        ) && let Some(doc_spec) = receipt.doc_spec.clone()
        {
            verified_docs.insert(
                canon_dir.clone(),
                VerifiedDoc {
                    canon_dir: canon_dir.clone(),
                    pkg_name_ver: nv,
                    graph,
                    receipt,
                    doc_spec,
                    key,
                },
            );
        }
    }

    // Collect every unit not yet satisfied by `verified_roots` or `verified_docs`.
    let mut dirty_units: Vec<String> = Vec::new();
    for f in files {
        let Some((pkg_rel, kind)) = parse_unit(f) else {
            dirty_units.push(f.clone());
            continue;
        };
        let canon_dir = ctx.canon(&adapter.project_dir.join(&pkg_rel));
        let satisfied = if kind == UnitKind::Doc {
            verified_docs.contains_key(&canon_dir)
        } else {
            verified_roots.contains_key(&canon_dir)
        };
        if !satisfied {
            dirty_units.push(f.clone());
        }
    }

    // Determine which packages needed by `dirty_units` can skip cleaning via
    // verified `DepLib` receipts.
    let mut dirty_pkgs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut verified_dep_pkgs: BTreeSet<(String, String)> = BTreeSet::new();

    if !dirty_units.is_empty() {
        let needed = clean_packages_for_units(&dirty_units, &adapter.project_dir, ctx);

        // Compute the feature graphs of all dirty unit roots so we know the
        // exact features requested on every dependency package.
        let mut dirty_root_graphs: Vec<PkgFeatureGraph> = Vec::new();
        let mut all_dirty_graphs_resolved = true;
        let mut seen_dirty_dirs: BTreeSet<Utf8PathBuf> = BTreeSet::new();
        for f in &dirty_units {
            let Some((pkg_rel, _)) = parse_unit(f) else {
                all_dirty_graphs_resolved = false;
                continue;
            };
            let canon_dir = ctx.canon(&adapter.project_dir.join(&pkg_rel));
            if !seen_dirty_dirs.insert(canon_dir.clone()) {
                continue;
            }
            let Some(&pkg_idx) = ctx.members.get(&canon_dir) else {
                all_dirty_graphs_resolved = false;
                continue;
            };
            match get_root_graph(pkg_idx) {
                MemberGraph::Resolved(g) => dirty_root_graphs.push(g),
                MemberGraph::Opaque => all_dirty_graphs_resolved = false,
            }
        }

        // Map workspace member `(name, version)` -> `(pkg_idx, lock_idx)` when unique.
        let mut member_by_nv: BTreeMap<(String, String), Option<(usize, usize)>> = BTreeMap::new();
        for &pkg_idx in ctx.members.values() {
            let p = &ctx.ws.meta.packages[pkg_idx];
            let nv = (p.name.clone(), p.version.clone());
            match member_by_nv.entry(nv) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(member_lock_index(p, &ctx.lock).map(|li| (pkg_idx, li)));
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    o.insert(None);
                }
            }
        }

        for nv in needed {
            if dirty_non_doc_roots.contains(&nv) || !all_dirty_graphs_resolved {
                dirty_pkgs.insert(nv);
                continue;
            }
            let Some(Some((pkg_idx, lock_idx))) = member_by_nv.get(&nv).copied() else {
                dirty_pkgs.insert(nv);
                continue;
            };
            // Check every dirty root that reaches `lock_idx` agrees on its
            // exact enabled feature set (and doesn't request conflicting
            // host/target features).
            let mut req_feats: Option<BTreeSet<String>> = None;
            let mut ok = true;
            for dg in &dirty_root_graphs {
                if !dg.reach.contains(&lock_idx) {
                    continue;
                }
                let tm = dg.target_member_feats.get(&lock_idx);
                let hm = dg.host_member_feats.get(&lock_idx);
                let feats = match (tm, hm) {
                    (Some(t), None) => t.clone(),
                    (None, Some(h)) => h.clone(),
                    (Some(t), Some(h)) if t == h => t.clone(),
                    _ => {
                        ok = false;
                        break;
                    }
                };
                match &req_feats {
                    None => req_feats = Some(feats),
                    Some(prev) if *prev == feats => {}
                    Some(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            let Some(feats) = req_feats.filter(|_| ok) else {
                dirty_pkgs.insert(nv);
                continue;
            };

            let pkg = &ctx.ws.meta.packages[pkg_idx];
            let MemberGraph::Resolved(dep_graph) =
                super::lane::analyze_member_dep_graph(pkg_idx, &feats, &gctx)
            else {
                dirty_pkgs.insert(nv);
                continue;
            };
            let Some(dep_gd) = feature_graph_digest(&dep_graph) else {
                dirty_pkgs.insert(nv);
                continue;
            };
            if let Some((_, receipt)) = load_verified_receipt(
                &dirs,
                &env_keys,
                ReceiptKind::DepLib,
                pkg,
                &dep_gd,
                env,
                ctx,
                &mut cache,
                &mut stale_keys,
            ) {
                verified_dep_pkgs.extend(receipt.in_repo_pkgs);
                continue;
            }
            dirty_pkgs.insert(nv);
        }
    }

    // Eviction fixed point: if any verified root or verified `#doc` depends on
    // a package in `dirty_pkgs` (or any package name that `cargo clean -p`
    // will remove), evict it so it is cleaned and rebuilt cleanly too.
    loop {
        let dirty_names: BTreeSet<&str> = dirty_pkgs.iter().map(|(n, _)| n.as_str()).collect();
        let mut evicted_roots: Vec<Utf8PathBuf> = Vec::new();
        for (dir, vr) in &verified_roots {
            if receipt_conflicts_with_dirty(&vr.receipt, &dirty_pkgs, &dirty_names) {
                evicted_roots.push(dir.clone());
            }
        }
        let mut evicted_docs: Vec<Utf8PathBuf> = Vec::new();
        for (dir, vd) in &verified_docs {
            if receipt_conflicts_with_dirty(&vd.receipt, &dirty_pkgs, &dirty_names) {
                evicted_docs.push(dir.clone());
            }
        }
        if evicted_roots.is_empty() && evicted_docs.is_empty() {
            break;
        }
        for dir in evicted_roots {
            if let Some(vr) = verified_roots.remove(&dir) {
                stale_keys.push(vr.key);
                dirty_pkgs.insert(vr.pkg_name_ver);
                for dep_nv in vr.receipt.in_repo_pkgs {
                    if !verified_dep_pkgs.contains(&dep_nv) {
                        dirty_pkgs.insert(dep_nv);
                    }
                }
            }
        }
        for dir in evicted_docs {
            if let Some(vd) = verified_docs.remove(&dir) {
                stale_keys.push(vd.key);
                dirty_pkgs.insert(vd.pkg_name_ver);
                for dep_nv in vd.receipt.in_repo_pkgs {
                    if !verified_dep_pkgs.contains(&dep_nv) {
                        dirty_pkgs.insert(dep_nv);
                    }
                }
            }
        }
    }

    // Keep `dirty_pkgs` bounded by `all_clean_pkgs` (invariant: we never clean
    // more than `clean_packages_for_units` for the whole run).
    dirty_pkgs.retain(|nv| all_clean_pkgs.contains(nv));

    let has_dirty = !dirty_units.is_empty() || !dirty_pkgs.is_empty();
    let mut verified_pkgs: BTreeSet<(String, String)> = verified_dep_pkgs;
    let mut verified_warmed = super::lane::Warmed::default();
    let seed_verified_inputs =
        |arts: &[Artifact], runs: &[BuildRun], extras: &[ExtraInput], cache: &mut VerifyCache| {
            for a in arts {
                if let Some(d) = ctx.dep_info_for(&a.filenames) {
                    if let Some(parsed) = cache.parsed_dep_info.remove(&d) {
                        ctx.seed_parsed_dep_info(&d, parsed);
                    } else if let Some(bytes) = cache.dep_info_bytes.remove(&d) {
                        ctx.seed_verified_file_bytes(d, bytes);
                    }
                }
            }
            for extra in extras {
                if let ExtraInput::File { path, .. } = extra
                    && let Some(bytes) = cache.extra_input_bytes.remove(path)
                {
                    ctx.seed_verified_file_bytes(path.clone(), bytes);
                }
            }
            for r in runs {
                if let Some(output) = ctx.build_script_output(&r.out_dir)
                    && let Some(bytes) = cache.build_output_bytes.remove(&output)
                {
                    ctx.seed_verified_file_bytes(output, bytes);
                }
                // Only seed OUT_DIR generated files when no Cargo build will
                // run in this invocation (`!has_dirty`), guaranteeing OUT_DIR
                // cannot be rewritten before `analyse()`.
                if !has_dirty && let Some(files) = cache.out_dir_files.remove(&r.out_dir) {
                    for (p, bytes) in files {
                        ctx.seed_verified_file_bytes(p, bytes);
                    }
                }
            }
        };
    for vr in verified_roots.into_values() {
        seed_verified_inputs(
            &vr.receipt.arts,
            &vr.receipt.runs,
            &vr.receipt.extra_inputs,
            &mut cache,
        );
        let cargo_mtime_unchanged = if has_dirty {
            receipt_cargo_mtime_unchanged(&vr.receipt, ctx)
        } else {
            true
        };
        verified_pkgs.extend(vr.receipt.in_repo_pkgs);
        verified_warmed.insert_verified_pkg(
            vr.canon_dir,
            vr.graph,
            vr.receipt.arts,
            vr.receipt.runs,
            vr.receipt.rustc_used,
            vr.receipt.used_sysroot,
            cargo_mtime_unchanged,
        );
    }
    for vd in verified_docs.into_values() {
        seed_verified_inputs(
            &vd.receipt.arts,
            &vd.receipt.runs,
            &vd.receipt.extra_inputs,
            &mut cache,
        );
        let cargo_mtime_unchanged = if has_dirty {
            receipt_cargo_mtime_unchanged(&vd.receipt, ctx)
        } else {
            true
        };
        verified_pkgs.extend(vd.receipt.in_repo_pkgs);
        verified_warmed.insert_verified_doc(
            vd.canon_dir,
            vd.graph,
            vd.receipt.arts,
            vd.receipt.runs,
            vd.receipt.rustc_used,
            vd.receipt.used_sysroot,
            vd.doc_spec,
            cargo_mtime_unchanged,
        );
    }
    // Never treat a package we are about to clean as verified.
    for d in &dirty_pkgs {
        verified_pkgs.remove(d);
    }

    Some(ReceiptPlan {
        verified_warmed,
        verified_pkgs,
        dirty_pkgs,
        stale_keys,
    })
}

/// Write fresh `RootTest`, `DocTest`, and `DepLib` receipts after a
/// successful, taint-free `vci run`.
pub(crate) fn write_fresh_receipts(
    adapter: &CargoAdapter,
    env: &ChildEnv,
    ctx: &RunCtx,
    fresh_batches: &[super::lane::FreshBuildRecord],
    clean_pkg_dirs: &BTreeSet<Utf8PathBuf>,
    failed_pkg_dirs: &BTreeSet<Utf8PathBuf>,
    already_verified: &BTreeSet<(String, String)>,
) {
    let _s = vci_core::span!(info, "vci.cargo.receipt_write");
    if fresh_batches.is_empty() || clean_pkg_dirs.is_empty() {
        return;
    }
    let (rustc_info_bytes, _, used_sysroot) =
        rustc_info_with_bytes(&ctx.target_dir, Some(&ctx.probe.sysroot));
    let Some(env_keys) = build_env_keys_with_sysroot(
        adapter,
        env,
        ctx,
        used_sysroot.as_deref(),
        rustc_info_bytes.as_deref(),
    ) else {
        return;
    };
    let dirs = receipt_dirs(&ctx.target_dir);

    let mut member_pkg_by_lock: BTreeMap<usize, usize> = BTreeMap::new();
    let mut member_lock_by_dir: BTreeMap<Utf8PathBuf, usize> = BTreeMap::new();
    for (dir, &pkg_idx) in &ctx.members {
        if let Some(lock_idx) = member_lock_index(&ctx.ws.meta.packages[pkg_idx], &ctx.lock) {
            member_pkg_by_lock.insert(lock_idx, pkg_idx);
            member_lock_by_dir.insert(dir.clone(), lock_idx);
        }
    }
    let canon = |p: &Utf8Path| ctx.canon(p);
    let gctx = super::lane::GraphCtx {
        packages: &ctx.ws.meta.packages,
        member_pkg_by_lock: &member_pkg_by_lock,
        member_lock_by_dir: &member_lock_by_dir,
        lock: &ctx.lock,
        host: &ctx.probe.versions.rust_host,
        rust_cfg: &ctx.probe.versions.rust_cfg,
        canon: &canon,
    };

    struct PendingReceipt<'a> {
        kind: ReceiptKind,
        pkg: &'a Package,
        graph: PkgFeatureGraph,
        graph_digest: String,
        arts: Vec<Artifact>,
        runs: Vec<BuildRun>,
        rustc_used: Option<String>,
        doc_spec: Option<DocSpec>,
        key_xdg: String,
        key_strict: String,
    }

    let mut written_targets: BTreeSet<(u8, String, String)> = BTreeSet::new();
    let mut pending: Vec<PendingReceipt<'_>> = Vec::new();

    for rec in fresh_batches {
        if !clean_pkg_dirs.contains(&rec.canon_dir) {
            continue;
        }
        let Some(&pkg_idx) = ctx.members.get(&rec.canon_dir) else {
            continue;
        };
        let pkg = &ctx.ws.meta.packages[pkg_idx];

        // 1) RootTest receipt (for warm-up root builds).
        if rec.is_root_test
            && let Some(gd) = feature_graph_digest(&rec.graph)
            && written_targets.insert((0, pkg.id.clone(), gd.clone()))
            && let Some((pkg_arts, pkg_runs)) = slice_package_batch(
                ReceiptKind::RootTest,
                pkg,
                &rec.graph,
                &rec.arts,
                &rec.runs,
                ctx,
            )
        {
            pending.push(PendingReceipt {
                kind: ReceiptKind::RootTest,
                pkg,
                graph: rec.graph.clone(),
                key_xdg: receipt_key(&env_keys.xdg_free, ReceiptKind::RootTest, pkg, &gd),
                key_strict: receipt_key(&env_keys.strict, ReceiptKind::RootTest, pkg, &gd),
                graph_digest: gd,
                arts: pkg_arts,
                runs: pkg_runs,
                rustc_used: rec.rustc_used.clone(),
                doc_spec: None,
            });
        }

        // 2) DocTest receipt (for clean `cargo test --doc -v` runs).
        if let Some(doc_spec) = &rec.doc_spec
            && let Some(gd) = feature_graph_digest(&rec.graph)
            && written_targets.insert((1, pkg.id.clone(), gd.clone()))
            && let Some((doc_arts, doc_runs)) = slice_package_batch(
                ReceiptKind::DocTest,
                pkg,
                &rec.graph,
                &rec.arts,
                &rec.runs,
                ctx,
            )
        {
            pending.push(PendingReceipt {
                kind: ReceiptKind::DocTest,
                pkg,
                graph: rec.graph.clone(),
                key_xdg: receipt_key(&env_keys.xdg_free, ReceiptKind::DocTest, pkg, &gd),
                key_strict: receipt_key(&env_keys.strict, ReceiptKind::DocTest, pkg, &gd),
                graph_digest: gd,
                arts: doc_arts,
                runs: doc_runs,
                rustc_used: rec.rustc_used.clone(),
                doc_spec: Some(doc_spec.clone()),
            });
        }

        // 3) DepLib receipts for every workspace member compiled as a non-test
        //    library in this batch (including `pkg` itself if its non-test lib
        //    was compiled, e.g. `a` for `d` or `a#doc`).
        for &li in &rec.graph.reach {
            let Some(&dep_pkg_idx) = member_pkg_by_lock.get(&li) else {
                continue;
            };
            let tm = rec.graph.target_member_feats.get(&li);
            let hm = rec.graph.host_member_feats.get(&li);
            let feats = match (tm, hm) {
                (Some(t), None) => t,
                (None, Some(h)) => h,
                (Some(t), Some(h)) if t == h => t,
                _ => continue,
            };
            let dep_pkg = &ctx.ws.meta.packages[dep_pkg_idx];
            let MemberGraph::Resolved(dep_graph) =
                super::lane::analyze_member_dep_graph(dep_pkg_idx, feats, &gctx)
            else {
                continue;
            };
            let Some(dep_gd) = feature_graph_digest(&dep_graph) else {
                continue;
            };
            if !written_targets.insert((2, dep_pkg.id.clone(), dep_gd.clone())) {
                continue;
            }
            let dep_key_xdg =
                receipt_key(&env_keys.xdg_free, ReceiptKind::DepLib, dep_pkg, &dep_gd);
            let dep_key_strict =
                receipt_key(&env_keys.strict, ReceiptKind::DepLib, dep_pkg, &dep_gd);
            if already_verified.contains(&(dep_pkg.name.clone(), dep_pkg.version.clone()))
                && (dirs[0].join(format!("{dep_key_xdg}.json")).is_file()
                    || dirs[0].join(format!("{dep_key_strict}.json")).is_file())
            {
                continue;
            }
            if let Some((dep_arts, dep_runs)) = slice_package_batch(
                ReceiptKind::DepLib,
                dep_pkg,
                &dep_graph,
                &rec.arts,
                &rec.runs,
                ctx,
            ) {
                pending.push(PendingReceipt {
                    kind: ReceiptKind::DepLib,
                    pkg: dep_pkg,
                    graph: dep_graph,
                    graph_digest: dep_gd,
                    arts: dep_arts,
                    runs: dep_runs,
                    rustc_used: rec.rustc_used.clone(),
                    doc_spec: None,
                    key_xdg: dep_key_xdg,
                    key_strict: dep_key_strict,
                });
            }
        }
    }

    if pending.is_empty() {
        return;
    }

    let wcache = ReceiptWriteCache::default();
    let emit_one = |spec: PendingReceipt<'_>| {
        if let Some(receipt) = build_receipt_cached(
            spec.kind,
            spec.pkg,
            &spec.graph,
            &spec.graph_digest,
            spec.arts,
            spec.runs,
            spec.rustc_used,
            used_sysroot.clone(),
            spec.doc_spec,
            env,
            ctx,
            &wcache,
        ) && receipt
            .in_repo_dirs
            .keys()
            .all(|d| !failed_pkg_dirs.contains(d))
        {
            let key = if receipt.xdg_agnostic {
                &spec.key_xdg
            } else {
                &spec.key_strict
            };
            write_checked_cache(&dirs, key, &receipt);
        }
    };

    let workers = pending.len().min(super::exec::pool_size());
    if workers <= 1 {
        for spec in pending {
            emit_one(spec);
        }
    } else {
        let queue = std::sync::Mutex::new(pending);
        std::thread::scope(|sc| {
            for _ in 0..workers {
                sc.spawn(|| {
                    loop {
                        let next = super::lock(&queue).pop();
                        let Some(spec) = next else {
                            break;
                        };
                        emit_one(spec);
                    }
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Adapter as _;
    use std::process::Command;

    fn test_env(extra: &[(&str, &str)]) -> ChildEnv {
        let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                k != "CARGO_TARGET_DIR"
                    && k != "CARGO_BUILD_BUILD_DIR"
                    && k != "VCI_CARGO"
                    && k != "VCI_CARGO_BUILD_CACHE"
            })
            .collect();
        for (k, v) in extra {
            vars.retain(|(ek, _)| ek != OsStr::new(k));
            vars.push((OsString::from(k), OsString::from(v)));
        }
        Some(vars)
    }

    fn make_workspace() -> (tempfile::TempDir, Utf8PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let ws = canonical(Utf8Path::from_path(t.path()).unwrap());
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("shared")).unwrap();
        std::fs::write(ws.join("shared/c-build.txt"), "build-v1\n").unwrap();
        std::fs::write(ws.join("shared/c.txt"), "inc-v1\n").unwrap();

        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"c\", \"d\"]\nresolver = \"2\"\n",
        )
        .unwrap();

        // Package a: lib + doc.
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/src/lib.rs"),
            "/// ```\n/// assert_eq!(a::val(), 10);\n/// ```\npub fn val() -> i32 { 10 }\n\n#[test]\nfn checks_val() { assert_eq!(val(), 10); }\n",
        )
        .unwrap();

        // Package d: depends on a.
        std::fs::create_dir_all(ws.join("d/src")).unwrap();
        std::fs::write(
            ws.join("d/Cargo.toml"),
            "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\ndoctest = false\n\n[dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("d/src/lib.rs"),
            "pub fn doubled() -> i32 { a::val() * 2 }\n\n#[test]\nfn checks_doubled() { assert_eq!(doubled(), 20); }\n",
        )
        .unwrap();

        // Package c: build.rs reading undeclared in-pkg file + outside rerun-if-changed + env,
        // plus include_str! on outside file.
        std::fs::create_dir_all(ws.join("c/src")).unwrap();
        std::fs::write(
            ws.join("c/Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\ndoctest = false\n",
        )
        .unwrap();
        std::fs::write(ws.join("c/undeclared.txt"), "u1\n").unwrap();
        std::fs::write(
            ws.join("c/build.rs"),
            r#"fn main() {
    println!("cargo::rerun-if-changed=../shared/c-build.txt");
    let b = std::fs::read_to_string("../shared/c-build.txt").unwrap();
    let u = std::fs::read_to_string("undeclared.txt").unwrap();
    let m = std::env::var("APP_MODE").unwrap_or_else(|_| "default".into());
    println!("cargo::rustc-env=C_BUILD={}", b.trim());
    println!("cargo::rustc-env=C_UNDEC={}", u.trim());
    println!("cargo::rustc-env=C_MODE={m}");
}
"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("c/src/lib.rs"),
            r#"const INC: &str = include_str!("../../shared/c.txt");

#[test]
fn checks_c() {
    assert_eq!(env!("C_BUILD"), "build-v1");
    assert_eq!(env!("C_UNDEC"), "u1");
    assert_eq!(INC.trim(), "inc-v1");
}
"#,
        )
        .unwrap();

        let st = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .env_remove("CARGO_TARGET_DIR")
            .status()
            .unwrap();
        assert!(st.success(), "cargo generate-lockfile failed");
        (t, ws)
    }

    type ObservedSummary = (
        BTreeSet<Utf8PathBuf>,
        BTreeSet<(String, String)>,
        String,
        Vec<String>,
    );

    fn unit_map(out: &crate::RunOutput) -> BTreeMap<String, ObservedSummary> {
        out.files
            .iter()
            .map(|o| {
                (
                    o.test_id.clone(),
                    (
                        o.modules.clone(),
                        o.externals.clone(),
                        o.runner_version.clone(),
                        o.taints.clone(),
                    ),
                )
            })
            .collect()
    }

    #[test]
    fn receipt_reuses_verified_build_and_matches_uncached_observed() {
        let (_t, ws) = make_workspace();
        let env = test_env(&[]);
        let units: Vec<String> = ["a#lib", "a#doc", "c#lib", "d#lib"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // Run 1: cold target/vci populates receipts.
        let a1 = CargoAdapter::new(&ws);
        let r1 = a1.run_collect(&units, &env).unwrap();
        assert_eq!(r1.exit_code, Some(0));
        for o in &r1.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }

        // Run 2: warm receipts must classify every package as verified (zero dirty).
        let a2 = CargoAdapter::new(&ws);
        let ctx2 = a2.run_ctx(&env).unwrap();
        let pkgs2 = super::super::lane::clean_packages_for_units(&units, &a2.project_dir, &ctx2);
        let plan2 = plan_receipts(&a2, &units, &env, &ctx2, &pkgs2).expect("receipt plan");
        assert!(plan2.dirty_pkgs.is_empty(), "dirty: {:?}", plan2.dirty_pkgs);
        assert!(plan2.verified_pkgs.contains(&("a".into(), "0.1.0".into())));
        assert!(plan2.verified_pkgs.contains(&("c".into(), "0.1.0".into())));
        assert!(plan2.verified_pkgs.contains(&("d".into(), "0.1.0".into())));

        let r2 = a2.run_collect(&units, &env).unwrap();
        assert_eq!(r2.exit_code, Some(0));
        assert_eq!(unit_map(&r1), unit_map(&r2));

        // 1-unit run (`a#lib`) also hits receipt with zero dirty packages.
        let one = vec!["a#lib".to_owned()];
        let a3 = CargoAdapter::new(&ws);
        let ctx3 = a3.run_ctx(&env).unwrap();
        let pkgs3 = super::super::lane::clean_packages_for_units(&one, &a3.project_dir, &ctx3);
        let plan3 = plan_receipts(&a3, &one, &env, &ctx3, &pkgs3).expect("1-unit plan");
        assert!(plan3.dirty_pkgs.is_empty(), "dirty: {:?}", plan3.dirty_pkgs);
        let r3 = a3.run_collect(&one, &env).unwrap();
        assert_eq!(r3.exit_code, Some(0));
        assert_eq!(unit_map(&r1)["a#lib"], unit_map(&r3)["a#lib"]);

        // Opt-out via VCI_CARGO_BUILD_CACHE=0 disables receipts and produces identical Observed.
        let off_env = test_env(&[("VCI_CARGO_BUILD_CACHE", "0")]);
        let a4 = CargoAdapter::new(&ws);
        let ctx4 = a4.run_ctx(&off_env).unwrap();
        let pkgs4 = super::super::lane::clean_packages_for_units(&units, &a4.project_dir, &ctx4);
        assert!(plan_receipts(&a4, &units, &off_env, &ctx4, &pkgs4).is_none());
        let r4 = a4.run_collect(&units, &off_env).unwrap();
        assert_eq!(r4.exit_code, Some(0));
        assert_eq!(unit_map(&r1), unit_map(&r4));
    }

    #[test]
    fn receipt_invalidates_on_older_mtime_transitive_edit_and_reuses_dep_lib() {
        let (_t, ws) = make_workspace();
        let env = test_env(&[]);
        let units: Vec<String> = ["a#lib", "c#lib", "d#lib"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let a1 = CargoAdapter::new(&ws);
        let r1 = a1.run_collect(&units, &env).unwrap();
        assert_eq!(r1.exit_code, Some(0));

        // 1) Partial edit in `d` only: `a` (DepLib + RootTest) and `c` stay verified; only `d` is dirty.
        std::fs::write(
            ws.join("d/src/lib.rs"),
            "pub fn doubled() -> i32 { a::val() * 3 }\n\n#[test]\nfn checks_doubled() { assert_eq!(doubled(), 30); }\n",
        )
        .unwrap();
        let a2 = CargoAdapter::new(&ws);
        let ctx2 = a2.run_ctx(&env).unwrap();
        let pkgs2 = super::super::lane::clean_packages_for_units(&units, &a2.project_dir, &ctx2);
        let plan2 = plan_receipts(&a2, &units, &env, &ctx2, &pkgs2).unwrap();
        assert_eq!(
            plan2.dirty_pkgs,
            BTreeSet::from([("d".into(), "0.1.0".into())]),
            "only d should be dirty"
        );
        assert!(plan2.verified_pkgs.contains(&("a".into(), "0.1.0".into())));
        assert!(plan2.verified_pkgs.contains(&("c".into(), "0.1.0".into())));
        let r2 = a2.run_collect(&units, &env).unwrap();
        assert_eq!(r2.exit_code, Some(0));
        for o in &r2.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }

        // 2) Edit upstream `a/src/lib.rs` with an OLDER mtime (defeating mtime checks):
        //    both `a` and `d` must be dirty while `c` stays verified.
        let a_src = ws.join("a/src/lib.rs");
        std::fs::write(
            &a_src,
            "pub fn val() -> i32 { 11 }\n\n#[test]\nfn checks_val() { assert_eq!(val(), 11); }\n",
        )
        .unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
        std::fs::File::options()
            .write(true)
            .open(&a_src)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let a3 = CargoAdapter::new(&ws);
        let ctx3 = a3.run_ctx(&env).unwrap();
        let pkgs3 = super::super::lane::clean_packages_for_units(&units, &a3.project_dir, &ctx3);
        let plan3 = plan_receipts(&a3, &units, &env, &ctx3, &pkgs3).unwrap();
        assert_eq!(
            plan3.dirty_pkgs,
            BTreeSet::from([("a".into(), "0.1.0".into()), ("d".into(), "0.1.0".into())]),
        );
        assert!(plan3.verified_pkgs.contains(&("c".into(), "0.1.0".into())));
        // `d`'s test still asserts `30` while `a::val() * 3 == 33`, proving `d` genuinely rebuilt.
        let r3 = a3.run_collect(&units, &env).unwrap();
        assert_ne!(r3.exit_code, Some(0));
    }

    #[test]
    fn receipt_invalidates_on_build_script_outside_files_env_and_artifact_tamper() {
        let (_t, ws) = make_workspace();
        let env = test_env(&[]);
        let units = vec!["c#lib".to_owned()];

        let a1 = CargoAdapter::new(&ws);
        assert_eq!(a1.run_collect(&units, &env).unwrap().exit_code, Some(0));

        let is_c_dirty = |e: &ChildEnv| {
            let ad = CargoAdapter::new(&ws);
            let ctx = ad.run_ctx(e).unwrap();
            let pkgs = super::super::lane::clean_packages_for_units(&units, &ad.project_dir, &ctx);
            plan_receipts(&ad, &units, e, &ctx, &pkgs)
                .unwrap()
                .dirty_pkgs
                .contains(&("c".into(), "0.1.0".into()))
        };
        assert!(!is_c_dirty(&env));

        // 1) Undeclared file in c/ read by c/build.rs.
        std::fs::write(ws.join("c/undeclared.txt"), "u2\n").unwrap();
        assert!(is_c_dirty(&env));
        std::fs::write(ws.join("c/undeclared.txt"), "u1\n").unwrap();
        assert!(!is_c_dirty(&env));

        // 2) Outside rerun-if-changed file read by c/build.rs.
        std::fs::write(ws.join("shared/c-build.txt"), "build-v2\n").unwrap();
        assert!(is_c_dirty(&env));
        std::fs::write(ws.join("shared/c-build.txt"), "build-v1\n").unwrap();
        assert!(!is_c_dirty(&env));

        // 3) Outside include_str! file from .d dep-info.
        std::fs::write(ws.join("shared/c.txt"), "inc-v2\n").unwrap();
        assert!(is_c_dirty(&env));
        std::fs::write(ws.join("shared/c.txt"), "inc-v1\n").unwrap();
        assert!(!is_c_dirty(&env));

        // 4) Environment variable change observed by build.rs.
        let env2 = test_env(&[("APP_MODE", "other")]);
        assert!(is_c_dirty(&env2));

        // 5) Tampering with a compiled artifact in target/vci
        // (supports both classic `debug/deps/` and Cargo 1.100+ `debug/build/<pkg>/<hash>/out/`).
        fn find_c_bin(dir: &std::path::Path) -> Option<std::path::PathBuf> {
            for ent in std::fs::read_dir(dir).ok()?.filter_map(Result::ok) {
                let p = ent.path();
                if p.is_dir() {
                    if let Some(found) = find_c_bin(&p) {
                        return Some(found);
                    }
                } else if p
                    .parent()
                    .and_then(|d| d.file_name())
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "deps" || n == "out")
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("c-") && !n.contains('.'))
                {
                    return Some(p);
                }
            }
            None
        }
        let bin = find_c_bin(ws.join("target/vci/debug").as_std_path()).expect("c test binary");
        std::fs::write(&bin, b"corrupted").unwrap();
        assert!(is_c_dirty(&env));
        // Clean rebuild restores passing run.
        let a2 = CargoAdapter::new(&ws);
        let r2 = a2.run_collect(&units, &env).unwrap();
        assert_eq!(r2.exit_code, Some(0));
        assert!(r2.files[0].taints.is_empty());
    }

    #[test]
    fn receipt_preserves_feature_unification_isolation() {
        let t = tempfile::tempdir().unwrap();
        let ws = canonical(Utf8Path::from_path(t.path()).unwrap());
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"fa\", \"fb\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(ws.join("fa/src")).unwrap();
        std::fs::write(
            ws.join("fa/Cargo.toml"),
            "[package]\nname = \"fa\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\ndoctest = false\n\n[features]\nx = []\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fa/src/lib.rs"),
            "pub fn x() -> bool { cfg!(feature = \"x\") }\n#[test] fn plain() { assert!(!x()); }\n",
        )
        .unwrap();
        std::fs::create_dir_all(ws.join("fb/src")).unwrap();
        std::fs::write(
            ws.join("fb/Cargo.toml"),
            "[package]\nname = \"fb\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[lib]\ndoctest = false\n\n[dependencies]\nfa = { path = \"../fa\", features = [\"x\"] }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("fb/src/lib.rs"),
            "#[test] fn unified() { assert!(fa::x()); }\n",
        )
        .unwrap();
        let st = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .env_remove("CARGO_TARGET_DIR")
            .status()
            .unwrap();
        assert!(st.success());

        let env = test_env(&[]);
        let units = vec!["fa#lib".to_owned(), "fb#lib".to_owned()];

        let a1 = CargoAdapter::new(&ws);
        let r1 = a1.run_collect(&units, &env).unwrap();
        assert_eq!(r1.exit_code, Some(0));
        for o in &r1.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }

        // Second run: both hit their separate receipts and both pass with distinct `fa` features.
        let a2 = CargoAdapter::new(&ws);
        let ctx2 = a2.run_ctx(&env).unwrap();
        let pkgs2 = super::super::lane::clean_packages_for_units(&units, &a2.project_dir, &ctx2);
        let plan2 = plan_receipts(&a2, &units, &env, &ctx2, &pkgs2).unwrap();
        assert!(plan2.dirty_pkgs.is_empty(), "dirty: {:?}", plan2.dirty_pkgs);
        let r2 = a2.run_collect(&units, &env).unwrap();
        assert_eq!(r2.exit_code, Some(0));
        for o in &r2.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }
        assert_eq!(unit_map(&r1), unit_map(&r2));
    }

    #[cfg(unix)]
    #[test]
    fn parse_unix_shell_words_handles_cargo_verbose_escaping() {
        let line = "/usr/bin/rustdoc --edition=2024 --crate-name a --test 'my dir/lib.rs' --cfg 'feature=\"default\"' --check-cfg 'cfg(feature, values(\"a\", \"b\"))' --test-run-directory '/tmp/it'\\''s/a'";
        let words = parse_unix_shell_words(line).expect("valid shell words");
        assert_eq!(
            words,
            vec![
                "/usr/bin/rustdoc",
                "--edition=2024",
                "--crate-name",
                "a",
                "--test",
                "my dir/lib.rs",
                "--cfg",
                "feature=\"default\"",
                "--check-cfg",
                "cfg(feature, values(\"a\", \"b\"))",
                "--test-run-directory",
                "/tmp/it's/a",
            ]
        );
        assert!(parse_unix_shell_words("/usr/bin/rustdoc 'unclosed").is_none());
        assert!(parse_unix_shell_words("/usr/bin/rustdoc \"double\"").is_none());
        assert!(parse_unix_shell_words("/usr/bin/rustdoc `backtick`").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn parse_rustdoc_invocation_handles_ansi_colored_cargo_output() {
        let env = test_env(&[]);
        let rustdoc_out = std::process::Command::new("rustup")
            .args(["which", "rustdoc"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
        let Some(rustdoc_path) = rustdoc_out.filter(|s| !s.is_empty()) else {
            return;
        };
        let colored = format!(
            "\x1b[1m\x1b[92m   Doc-tests\x1b[0m a\n\
             \x1b[1m\x1b[92m     Running\x1b[0m `{rustdoc_path} --edition=2021 --crate-type lib --color always --crate-name a --test a/src/lib.rs --check-cfg 'cfg(docsrs,test)' --error-format json`\n"
        );
        let spec = parse_rustdoc_invocation(&colored, &env).expect("parsed ANSI-colored output");
        assert_eq!(spec.rustdoc.as_str(), rustdoc_path);
        assert_eq!(spec.crate_name, "a");
        assert!(spec.args.iter().any(|a| a == "--test"));
        assert!(spec.args.iter().any(|a| a == "cfg(docsrs,test)"));
    }

    #[cfg(unix)]
    #[test]
    fn doc_receipt_overlaps_clean_crates_and_invalidates_downstream_doc_on_upstream_edit() {
        let t = tempfile::tempdir().unwrap();
        let ws = canonical(Utf8Path::from_path(t.path()).unwrap());
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("shared")).unwrap();
        std::fs::write(
            ws.join("shared/doc.md"),
            "```\nassert_eq!(a::val(), 10);\n```\n",
        )
        .unwrap();

        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"a\", \"c\", \"d\"]\nresolver = \"2\"\n",
        )
        .unwrap();

        // Package `a`: upstream library with `#lib` and `#doc` (including external doc via include_str!).
        std::fs::create_dir_all(ws.join("a/src")).unwrap();
        std::fs::write(
            ws.join("a/Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("a/src/lib.rs"),
            "#[doc = include_str!(\"../../shared/doc.md\")]\npub fn val() -> i32 { 10 }\n\n#[test]\nfn checks_val() { assert_eq!(val(), 10); }\n",
        )
        .unwrap();

        // Package `c`: independent clean crate with build.rs + `#lib` + `#doc`.
        std::fs::create_dir_all(ws.join("c/src")).unwrap();
        std::fs::write(
            ws.join("c/Cargo.toml"),
            "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("c/build.rs"),
            "fn main() { println!(\"cargo::rustc-env=C_TAG=ok\"); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("c/src/lib.rs"),
            "/// ```\n/// assert_eq!(c::tag(), \"ok\");\n/// assert_eq!(env!(\"C_TAG\"), \"ok\");\n/// assert_eq!(env!(\"CARGO_CRATE_NAME\"), \"c\");\n/// ```\npub fn tag() -> &'static str { env!(\"C_TAG\") }\n\n#[test]\nfn checks_c() { assert_eq!(tag(), \"ok\"); }\n",
        )
        .unwrap();

        // Package `d`: downstream leaf crate depending on `a`, with BOTH `#lib` AND `#doc`.
        std::fs::create_dir_all(ws.join("d/src")).unwrap();
        std::fs::write(
            ws.join("d/Cargo.toml"),
            "[package]\nname = \"d\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n\n[dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("d/src/lib.rs"),
            "/// ```\n/// assert_eq!(d::doubled(), 20);\n/// ```\npub fn doubled() -> i32 { a::val() * 2 }\n\n#[test]\nfn checks_doubled() { assert_eq!(doubled(), 20); }\n",
        )
        .unwrap();

        let st = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .env_remove("CARGO_TARGET_DIR")
            .status()
            .unwrap();
        assert!(st.success());

        let env = test_env(&[]);
        let units: Vec<String> = ["a#lib", "a#doc", "c#lib", "c#doc", "d#lib", "d#doc"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        // Run 1: cold run populates RootTest, DepLib, and DocTest receipts for a, c, d.
        let a1 = CargoAdapter::new(&ws);
        let r1 = a1.run_collect(&units, &env).unwrap();
        assert_eq!(r1.exit_code, Some(0));
        for o in &r1.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }

        // Run 2: warm run hits DocTest receipts for a, c, d with zero dirty pkgs and exact Observed parity.
        let a2 = CargoAdapter::new(&ws);
        let ctx2 = a2.run_ctx(&env).unwrap();
        let pkgs2 = super::super::lane::clean_packages_for_units(&units, &a2.project_dir, &ctx2);
        let plan2 = plan_receipts(&a2, &units, &env, &ctx2, &pkgs2).unwrap();
        assert!(plan2.dirty_pkgs.is_empty(), "dirty: {:?}", plan2.dirty_pkgs);
        assert!(plan2.verified_warmed.has_verified_doc(&ws.join("a")));
        assert!(plan2.verified_warmed.has_verified_doc(&ws.join("c")));
        assert!(plan2.verified_warmed.has_verified_doc(&ws.join("d")));
        let r2 = a2.run_collect(&units, &env).unwrap();
        assert_eq!(r2.exit_code, Some(0));
        assert_eq!(unit_map(&r1), unit_map(&r2));

        // 1) Partial edit of leaf crate `d`: `a#doc`, `c#doc`, `a#lib`, `c#lib` stay verified
        //    and overlap with `clean(d)` + `warm_up(d)`, while `d#lib` and `d#doc` rebuild.
        std::fs::write(
            ws.join("d/src/lib.rs"),
            "/// ```\n/// assert_eq!(d::doubled(), 30);\n/// ```\npub fn doubled() -> i32 { a::val() * 3 }\n\n#[test]\nfn checks_doubled() { assert_eq!(doubled(), 30); }\n",
        )
        .unwrap();
        let a3 = CargoAdapter::new(&ws);
        let ctx3 = a3.run_ctx(&env).unwrap();
        let pkgs3 = super::super::lane::clean_packages_for_units(&units, &a3.project_dir, &ctx3);
        let plan3 = plan_receipts(&a3, &units, &env, &ctx3, &pkgs3).unwrap();
        assert_eq!(
            plan3.dirty_pkgs,
            BTreeSet::from([("d".into(), "0.1.0".into())])
        );
        assert!(plan3.verified_warmed.has_verified_doc(&ws.join("a")));
        assert!(plan3.verified_warmed.has_verified_doc(&ws.join("c")));
        assert!(!plan3.verified_warmed.has_verified_doc(&ws.join("d")));
        assert_eq!(
            plan3.verified_warmed.doc_mtime_unchanged(&ws.join("a")),
            Some(true)
        );
        let r3 = a3.run_collect(&units, &env).unwrap();
        assert_eq!(r3.exit_code, Some(0));
        for o in &r3.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }
        // Parity against uncached VCI_CARGO_BUILD_CACHE=0 (then re-prime receipts for subsequent steps).
        let off_env = test_env(&[("VCI_CARGO_BUILD_CACHE", "0")]);
        let r3_uncached = CargoAdapter::new(&ws)
            .run_collect(&units, &off_env)
            .unwrap();
        assert_eq!(unit_map(&r3), unit_map(&r3_uncached));
        assert_eq!(
            CargoAdapter::new(&ws)
                .run_collect(&units, &env)
                .unwrap()
                .exit_code,
            Some(0)
        );

        // 2) Touch `a/src/lib.rs` (same bytes, newer mtime) while editing `d`:
        //    `a#doc` remains cryptographically verified, but `cargo_mtime_unchanged`
        //    flips to `false` so `a#doc` waits for `warm_up(d)` instead of racing.
        let a_src = ws.join("a/src/lib.rs");
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&a_src)
            .unwrap()
            .set_modified(future)
            .unwrap();
        std::fs::write(
            ws.join("d/src/lib.rs"),
            "/// ```\n/// assert_eq!(d::doubled(), 40);\n/// ```\npub fn doubled() -> i32 { a::val() * 4 }\n\n#[test]\nfn checks_doubled() { assert_eq!(doubled(), 40); }\n",
        )
        .unwrap();
        let a4 = CargoAdapter::new(&ws);
        let ctx4 = a4.run_ctx(&env).unwrap();
        let pkgs4 = super::super::lane::clean_packages_for_units(&units, &a4.project_dir, &ctx4);
        let plan4 = plan_receipts(&a4, &units, &env, &ctx4, &pkgs4).unwrap();
        assert_eq!(
            plan4.dirty_pkgs,
            BTreeSet::from([("d".into(), "0.1.0".into())])
        );
        assert!(plan4.verified_warmed.has_verified_doc(&ws.join("a")));
        assert_eq!(
            plan4.verified_warmed.doc_mtime_unchanged(&ws.join("a")),
            Some(false)
        );
        let r4 = a4.run_collect(&units, &env).unwrap();
        assert_eq!(r4.exit_code, Some(0));
        for o in &r4.files {
            assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        }

        // 3) Edit external `#[doc = include_str!("../../shared/doc.md")]` file:
        //    invalidates `a#doc` (and downstream `d#doc`/`d#lib` which link `a`), while `c` stays verified.
        std::fs::write(
            ws.join("shared/doc.md"),
            "```\nassert_eq!(a::val(), 10);\n// edited\n```\n",
        )
        .unwrap();
        let a5 = CargoAdapter::new(&ws);
        let ctx5 = a5.run_ctx(&env).unwrap();
        let pkgs5 = super::super::lane::clean_packages_for_units(&units, &a5.project_dir, &ctx5);
        let plan5 = plan_receipts(&a5, &units, &env, &ctx5, &pkgs5).unwrap();
        assert!(!plan5.verified_warmed.has_verified_doc(&ws.join("a")));
        assert!(plan5.verified_warmed.has_verified_doc(&ws.join("c")));
        assert!(plan5.dirty_pkgs.contains(&("a".into(), "0.1.0".into())));
        let r5 = a5.run_collect(&units, &env).unwrap();
        assert_eq!(r5.exit_code, Some(0));

        // 4) Edit upstream `a/src/lib.rs` with an OLDER mtime (`year 2000`):
        //    BOTH `a#doc`/`a#lib` AND downstream `d#doc`/`d#lib` MUST be invalidated
        //    and wait for `warm_up(a, d)`, while independent `c#doc`/`c#lib` stay verified!
        std::fs::write(
            &a_src,
            "#[doc = include_str!(\"../../shared/doc.md\")]\npub fn val() -> i32 { 11 }\n\n#[test]\nfn checks_val() { assert_eq!(val(), 11); }\n",
        )
        .unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
        std::fs::File::options()
            .write(true)
            .open(&a_src)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let a6 = CargoAdapter::new(&ws);
        let ctx6 = a6.run_ctx(&env).unwrap();
        let pkgs6 = super::super::lane::clean_packages_for_units(&units, &a6.project_dir, &ctx6);
        let plan6 = plan_receipts(&a6, &units, &env, &ctx6, &pkgs6).unwrap();
        assert_eq!(
            plan6.dirty_pkgs,
            BTreeSet::from([("a".into(), "0.1.0".into()), ("d".into(), "0.1.0".into())])
        );
        assert!(plan6.verified_pkgs.contains(&("c".into(), "0.1.0".into())));
        assert!(!plan6.verified_warmed.has_verified_doc(&ws.join("a")));
        assert!(!plan6.verified_warmed.has_verified_doc(&ws.join("d")));
        assert!(plan6.verified_warmed.has_verified_doc(&ws.join("c")));
        // Running `d#doc` alone with the edited upstream `a` must fail (`11 * 4 = 44 != 40`),
        // proving `d#doc` waited for rebuild instead of running stale `libd.rlib`.
        let r6 = a6.run_collect(&units, &env).unwrap();
        assert_ne!(r6.exit_code, Some(0));
        let d_doc = r6.files.iter().find(|o| o.test_id == "d#doc").unwrap();
        assert_eq!(d_doc.result.as_ref().unwrap().state, "failed");
        let c_doc = r6.files.iter().find(|o| o.test_id == "c#doc").unwrap();
        assert_eq!(c_doc.result.as_ref().unwrap().state, "passed");
        assert!(c_doc.taints.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn xdg_agnostic_receipts_reuse_static_build_rs_while_dynamic_xdg_build_deps_and_option_env_stay_strict()
     {
        let tmp = tempfile::tempdir().unwrap();
        let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
        let ws = root.join("ws");
        let xdg1 = root.join("xdg-1");
        let xdg2 = root.join("xdg-2");
        std::fs::create_dir_all(&xdg1).unwrap();
        std::fs::create_dir_all(&xdg2).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        for dir in [
            "shared",
            "pure/src",
            "static_build/src",
            "xdg_build/src",
            "dyn_build/src",
            "rerun_xdg_build/src",
            "bhelper/src",
            "with_bdep/src",
            "reads_xdg/src",
        ] {
            std::fs::create_dir_all(ws.join(dir)).unwrap();
        }

        std::fs::write(ws.join("shared/mode.txt"), "alpha\n").unwrap();
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\n  \"pure\",\n  \"static_build\",\n  \"xdg_build\",\n  \"dyn_build\",\n  \"rerun_xdg_build\",\n  \"bhelper\",\n  \"with_bdep\",\n  \"reads_xdg\",\n]\n",
        )
        .unwrap();

        std::fs::write(
            ws.join("pure/Cargo.toml"),
            "[package]\nname = \"pure\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("pure/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();

        // Static-env build.rs like demo/cargo-app/c/build.rs: reads a sibling file
        // + static OUT_DIR/APP_MODE, never XDG_CACHE_HOME or dynamic env vars.
        std::fs::write(
            ws.join("static_build/Cargo.toml"),
            "[package]\nname = \"static_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("static_build/build.rs"),
            r#"fn main() {
    println!("cargo::rerun-if-changed=../shared/mode.txt");
    println!("cargo::rerun-if-env-changed=APP_MODE");
    let v = std::fs::read_to_string("../shared/mode.txt").unwrap();
    let mode = std::env::var("APP_MODE").unwrap_or_else(|_| "default".into());
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(
        format!("{out}/gen.rs"),
        format!("pub const VAL: &str = {:?};\n", format!("{}:{mode}", v.trim())),
    )
    .unwrap();
}
"#,
        )
        .unwrap();
        std::fs::write(
            ws.join("static_build/src/lib.rs"),
            "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n#[test] fn ok() { assert!(!VAL.is_empty()); }\n",
        )
        .unwrap();

        // Build script reading XDG_CACHE_HOME directly -> must stay strict.
        std::fs::write(
            ws.join("xdg_build/Cargo.toml"),
            "[package]\nname = \"xdg_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("xdg_build/build.rs"),
            "fn main() { let _ = std::env::var(\"XDG_CACHE_HOME\"); }\n",
        )
        .unwrap();
        std::fs::write(ws.join("xdg_build/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();

        // Build script with dynamic env::var(k) -> must fail closed and stay strict.
        std::fs::write(
            ws.join("dyn_build/Cargo.toml"),
            "[package]\nname = \"dyn_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("dyn_build/build.rs"),
            "fn main() { let k = \"OUT_DIR\"; let _ = std::env::var(k); }\n",
        )
        .unwrap();
        std::fs::write(ws.join("dyn_build/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();

        // Build script declaring rerun-if-env-changed=XDG_CACHE_HOME -> must stay strict.
        std::fs::write(
            ws.join("rerun_xdg_build/Cargo.toml"),
            "[package]\nname = \"rerun_xdg_build\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("rerun_xdg_build/build.rs"),
            "fn main() { println!(\"cargo::rerun-if-env-changed=XDG_CACHE_HOME\"); }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("rerun_xdg_build/src/lib.rs"),
            "#[test] fn ok() {}\n",
        )
        .unwrap();

        // Build script with a [build-dependencies] crate -> must fail closed and stay strict.
        std::fs::write(
            ws.join("bhelper/Cargo.toml"),
            "[package]\nname = \"bhelper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(ws.join("bhelper/src/lib.rs"), "pub fn touch() {}\n").unwrap();
        std::fs::write(
            ws.join("with_bdep/Cargo.toml"),
            "[package]\nname = \"with_bdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[build-dependencies]\nbhelper = { path = \"../bhelper\" }\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("with_bdep/build.rs"),
            "fn main() { bhelper::touch(); }\n",
        )
        .unwrap();
        std::fs::write(ws.join("with_bdep/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();

        // Crate with option_env!("XDG_CACHE_HOME") in lib.rs -> must stay strict.
        std::fs::write(
            ws.join("reads_xdg/Cargo.toml"),
            "[package]\nname = \"reads_xdg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("reads_xdg/src/lib.rs"),
            "#[test] fn ok() { let _ = option_env!(\"XDG_CACHE_HOME\"); }\n",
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

        let env1 = test_env(&[("XDG_CACHE_HOME", xdg1.as_str()), ("APP_MODE", "v1")]);
        let env2 = test_env(&[("XDG_CACHE_HOME", xdg2.as_str()), ("APP_MODE", "v1")]);
        let units = vec![
            "pure#lib".to_owned(),
            "static_build#lib".to_owned(),
            "xdg_build#lib".to_owned(),
            "dyn_build#lib".to_owned(),
            "rerun_xdg_build#lib".to_owned(),
            "with_bdep#lib".to_owned(),
            "reads_xdg#lib".to_owned(),
        ];

        // 1) Initial clean run under xdg1 builds all crates and writes receipts + in-target tc/.
        let a1 = CargoAdapter::new(&ws);
        let r1 = a1.run_collect(&units, &env1).unwrap();
        assert_eq!(r1.exit_code, Some(0));
        assert!(
            r1.files
                .iter()
                .filter(|o| matches!(
                    o.test_id.as_str(),
                    "pure#lib" | "static_build#lib" | "reads_xdg#lib"
                ))
                .all(|o| o.taints.is_empty())
        );

        // 2) Switch to brand-new empty xdg2 (same APP_MODE):
        //    - in-target direct-tc cache should hit when direct toolchain is active;
        //    - `pure#lib` and `static_build#lib` MUST reuse their XDG-agnostic receipts;
        //    - `xdg_build#lib`, `dyn_build#lib`, `rerun_xdg_build#lib`, `with_bdep#lib`,
        //      and `reads_xdg#lib` MUST stay strict and be marked dirty.
        let a2 = CargoAdapter::new(&ws);
        let shared2 = a2.shared_ctx(&env2);
        if let Some(d) = shared2.direct_toolchain(&env2) {
            assert!(
                a2.read_direct_tc_cache(&env2, d, &shared2).is_some(),
                "empty xdg2 should hit in-target verified direct-tc cache"
            );
        }
        let ctx2 = a2.run_ctx(&env2).unwrap();
        let pkgs2 = super::super::lane::clean_packages_for_units(&units, &a2.project_dir, &ctx2);
        let plan2 = plan_receipts(&a2, &units, &env2, &ctx2, &pkgs2).unwrap();
        for reused in ["pure", "static_build"] {
            assert!(
                plan2
                    .verified_pkgs
                    .contains(&(reused.into(), "0.1.0".into())),
                "{reused} should reuse XDG-agnostic receipt across XDG_CACHE_HOME: verified={:?} dirty={:?}",
                plan2.verified_pkgs,
                plan2.dirty_pkgs
            );
            assert!(
                !plan2.dirty_pkgs.contains(&(reused.into(), "0.1.0".into())),
                "{reused} should not be dirty: {:?}",
                plan2.dirty_pkgs
            );
        }
        for strict in [
            "xdg_build",
            "dyn_build",
            "rerun_xdg_build",
            "with_bdep",
            "reads_xdg",
        ] {
            assert!(
                plan2.dirty_pkgs.contains(&(strict.into(), "0.1.0".into())),
                "{strict} must fail closed and stay strict when XDG_CACHE_HOME changes: {:?}",
                plan2.dirty_pkgs
            );
        }

        // 3) Even for `static_build`, changing a non-XDG env var (APP_MODE) or editing
        //    the sibling file (`shared/mode.txt`) MUST immediately invalidate its receipt.
        let env_changed_mode = test_env(&[("XDG_CACHE_HOME", xdg2.as_str()), ("APP_MODE", "v2")]);
        let a3 = CargoAdapter::new(&ws);
        let ctx3 = a3.run_ctx(&env_changed_mode).unwrap();
        let static_units = vec!["static_build#lib".to_owned()];
        let pkgs3 =
            super::super::lane::clean_packages_for_units(&static_units, &a3.project_dir, &ctx3);
        let plan3 = plan_receipts(&a3, &static_units, &env_changed_mode, &ctx3, &pkgs3).unwrap();
        assert!(
            plan3
                .dirty_pkgs
                .contains(&("static_build".into(), "0.1.0".into())),
            "changing APP_MODE must invalidate static_build's XDG-agnostic receipt"
        );

        std::fs::write(ws.join("shared/mode.txt"), "beta\n").unwrap();
        let a4 = CargoAdapter::new(&ws);
        let ctx4 = a4.run_ctx(&env2).unwrap();
        let pkgs4 =
            super::super::lane::clean_packages_for_units(&static_units, &a4.project_dir, &ctx4);
        let plan4 = plan_receipts(&a4, &static_units, &env2, &ctx4, &pkgs4).unwrap();
        assert!(
            plan4
                .dirty_pkgs
                .contains(&("static_build".into(), "0.1.0".into())),
            "editing shared/mode.txt must invalidate static_build's XDG-agnostic receipt"
        );

        // 4) Forged/tampered receipt on disk with `xdg_agnostic: true` written under the
        //    XDG-free key for `xdg_build` or `reads_xdg` MUST still be rejected by
        //    `verify_receipt` (live fail-closed re-verification).
        let mut vcache = VerifyCache::new(&ctx2.target_dir, Some(&ctx2.probe.sysroot));
        let env_keys = build_env_keys_with_sysroot(
            &a2,
            &env1,
            &ctx2,
            vcache.used_sysroot.as_deref(),
            vcache.rustc_info_bytes.as_deref(),
        )
        .unwrap();
        let dirs = receipt_dirs(&ctx2.target_dir);
        let mut member_pkg_by_lock: BTreeMap<usize, usize> = BTreeMap::new();
        let mut member_lock_by_dir: BTreeMap<Utf8PathBuf, usize> = BTreeMap::new();
        for (dir, &pkg_idx) in &ctx2.members {
            if let Some(li) = member_lock_index(&ctx2.ws.meta.packages[pkg_idx], &ctx2.lock) {
                member_pkg_by_lock.insert(li, pkg_idx);
                member_lock_by_dir.insert(dir.clone(), li);
            }
        }
        let canon = |p: &Utf8Path| ctx2.canon(p);
        let gctx = super::super::lane::GraphCtx {
            packages: &ctx2.ws.meta.packages,
            member_pkg_by_lock: &member_pkg_by_lock,
            member_lock_by_dir: &member_lock_by_dir,
            lock: &ctx2.lock,
            host: &ctx2.probe.versions.rust_host,
            rust_cfg: &ctx2.probe.versions.rust_cfg,
            canon: &canon,
        };
        for strict_name in ["xdg_build", "reads_xdg"] {
            let pkg_dir = ctx2.canon(&ws.join(strict_name));
            let pkg_idx = ctx2.members[&pkg_dir];
            let pkg = &ctx2.ws.meta.packages[pkg_idx];
            let MemberGraph::Resolved(g) = analyze_member_graph(pkg_idx, &gctx) else {
                panic!("graph for {strict_name}");
            };
            let gd = feature_graph_digest(&g).unwrap();
            let strict_key = receipt_key(&env_keys.strict, ReceiptKind::RootTest, pkg, &gd);
            if let Some(mut rec) = read_checked_cache::<BuildReceipt>(&dirs, &strict_key) {
                assert!(!rec.xdg_agnostic, "{strict_name} must be written strict");
                rec.xdg_agnostic = true;
                assert_eq!(
                    verify_receipt(
                        &rec,
                        ReceiptKind::RootTest,
                        pkg,
                        &gd,
                        true,
                        &env2,
                        &ctx2,
                        &mut vcache,
                    ),
                    ReceiptVerdict::Invalid,
                    "forged xdg_agnostic=true receipt for {strict_name} must be rejected live"
                );
            }
        }
    }
}
