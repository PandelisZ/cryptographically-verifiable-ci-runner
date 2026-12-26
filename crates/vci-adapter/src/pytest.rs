//! pytest adapter: drives `uv run --locked pytest` with the `vci_pytest`
//! collector plugin (`py/pytest-plugin`), one process per test file.
//!
//! Every command runs with cwd = project dir through
//! `uv run --locked --exact --no-env-file`, so the interpreter and packages
//! are exactly the ones `uv.lock` pins (packages installed by other means are
//! removed) and no `.env` file adds variables behind vci's back. Collection:
//!
//! ```text
//! PYTHONPATH=<abs>/py/pytest-plugin VCI_OUT=<fresh dir> PYTHONPYCACHEPREFIX=<cache dir> \
//!   uv run --locked --exact --no-env-file pytest -p vci_pytest <tests/test_x.py>
//! ```
//!
//! `PYTHONPATH` holds only the plugin directory (the collector taints any
//! other entry); `-p vci_pytest` is the first `-p` on the command line so
//! the plugin is imported before entry-point plugins, conftest files and
//! test modules (a `-p` in `addopts` comes earlier and taints).
//! `PYTHONPYCACHEPREFIX` points at a persistent cache directory outside the
//! repository working tree (under `$XDG_CACHE_HOME/vci/pycache/<key>` or
//! `$HOME/.cache/vci/pycache/<key>`, falling back to
//! `<git-common-dir>/vci/pycache/<key>` and then a fresh temp dir),
//! keyed by the interpreter and environment. Before spawning pytest workers,
//! the repository subtree inside that cache is purged (keeping stdlib and
//! virtualenv `site-packages` bytecode warm across runs), so every repository
//! module is compiled from the source that is hashed while never writing
//! `.pyc` files into the working tree: bytecode in `__pycache__` can be
//! stale when a source was edited with its size and mtime preserved. (The
//! environment probe, which imports only the standard library, reads the
//! bytecode the interpreter ships instead: see `PytestAdapter::probe_cmd`.)
//!
//! One pytest process per test file, for attestation (`run_collect`) and in
//! CI (`run_plain` with files), so both see the same per-file isolation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use camino::{Utf8Path, Utf8PathBuf};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::cache_util::{
    ExternalCacheRoots, GitRepo, apply_env, describe, env_var, find_git_repo, is_inside_any,
    looks_like_shim_path, os_bytes, probe_cache_dirs_with_git, push_unique,
    read_checked_cache_with_path, resolve_executable_path, resolve_for_containment,
    stat_fingerprint_from_meta, write_checked_cache_returning_path,
};
pub(crate) use crate::cache_util::{
    NativeBinaryIdentity, StatFingerprint, env_var_pub, hash_env_matching, hash_optional_file,
    hash_required_file, native_binary_identity_at, probe_cache_dirs, probe_cache_disabled,
    read_checked_cache, resolve_native_executable, stat_fingerprint, write_checked_cache,
};
use crate::{
    Adapter, AdapterError, ChildEnv, InstalledExternals, ListedFile, Observed, RunOutput,
    ToolVersions, parse_jsonl_dir,
};

/// Env var naming the `py/pytest-plugin` directory (the one containing the
/// `vci_pytest` package).
pub const PY_PLUGIN_ENV: &str = "VCI_PY_PLUGIN";

/// Env var naming the `uv` binary (default: `uv` on PATH).
pub const UV_ENV: &str = "VCI_UV";

/// Env var bounding the number of concurrent pytest processes in `vci run`.
pub const JOBS_ENV: &str = "VCI_JOBS";

const PLUGIN_MODULE: &str = "vci_pytest";

/// Config file names pytest 9 considers when it determines `rootdir` and the
/// ini file, in its lookup order.
pub const PYTEST_CONFIG_NAMES: &[&str] = &[
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
];

/// Built-in ignore for pytest (docs/ENV.md): what `uv` needs to find its
/// cache, config, interpreters and index, and `PYTHONPATH`, which vci sets
/// itself (the user's value never reaches the tests; `vci run` refuses a test
/// that reads it). The interpreter and packages they lead to are checked
/// directly (exact Python version, the installed distributions, `uv.lock`).
pub const PYTEST_IGNORE: &[&str] = &[
    "UV",
    "UV_*",
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_BIN_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Hashed whenever present in loose mode (deprecated), where every variable
/// reaches the tests: vci 1.5's list of what the runtime reads where nothing
/// observes it, kept so that loose mode hashes what it did. Strict mode removes
/// these unless they are built-in or vci.toml lists them.
pub const PYTEST_LOOSE_HASH: &[&str] = &["PYTHON*", "PYTEST_*", "!PYTHONPATH"];

/// Built-in hash for pytest (docs/ENV.md): what the interpreter and pytest
/// read in C or before any hook runs, and that changes results. Every other
/// `PYTHON*`/`PYTEST_*` variable is removed unless vci.toml lists it.
pub const PYTEST_HASH: &[&str] = &[
    "PYTHONHASHSEED",
    "PYTHONOPTIMIZE",
    "PYTHONDEVMODE",
    "PYTHONUTF8",
    "PYTHONSAFEPATH",
    "PYTHONNOUSERSITE",
    "PYTHONUSERBASE",
    "PYTHONHOME",
    "PYTHONIOENCODING",
    "PYTHONWARNINGS",
    "PYTHONINTMAXSTRDIGITS",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
];

/// Arguments of every `uv run`: `--locked` (uv.lock is the truth), `--exact`
/// (packages not in uv.lock are removed, so the attesting machine and CI see
/// the same set; a package a CI step installed would otherwise change what an
/// optional import finds), `--no-env-file` (`UV_ENV_FILE` would add variables
/// after vci computed the environment it hashes).
pub const UV_RUN_ARGS: &[&str] = &["run", "--locked", "--exact", "--no-env-file"];

/// Written to a temp dir and run with the project's interpreter: versions
/// and installed distributions, the same way the collector sees them
/// (the Python version, `sys.implementation.name`, PEP 503 names).
/// pytest's version is its distribution's (`METADATA` / `PKG-INFO`), which is
/// what `pytest.__version__` reports (setuptools-scm writes both from one
/// version) without importing pytest: importing it compiled pytest and its
/// dependencies from source in every probe, about 0.3 CPU-s. `vci run`
/// still compares it with the `pytest.__version__` the collector reports
/// and attests nothing when they differ.
///
/// The probe reads those metadata files from `sys.path` itself. Importing
/// `importlib.metadata` loaded `zipfile`, `typing` and the metadata parser
/// on every plan (about 0.2 s here) to list the same distributions.
/// uv's CPython builds ship almost no standard-library bytecode, and the
/// probe writes none, so each extra import is compiled from source on a
/// fresh interpreter. Name and Version are read from the metadata headers
/// directly, the Python version from `sys.version`, the SQLite and OpenSSL
/// versions from the `_sqlite3` and `_ssl` C modules (falling back to
/// `sqlite3` / `ssl`), and the output JSON is encoded inline, so the probe
/// does not compile `email`, `platform`, `re`, `json`, or `ssl`'s pure-Python
/// wrapper on a cold interpreter.
const PROBE_SCRIPT: &str = r#"import sys

try:
    import posix as _px
    _POSIX = True
except ImportError:
    import os as _os
    _POSIX = False

if _POSIX:
    _S_IFMT = 0o170000
    _S_IFDIR = 0o040000
    _S_IFREG = 0o100000
    _S_IFLNK = 0o120000
    _listdir = _px.listdir
    _getcwd = _px.getcwd

    def _join(a, *p):
        path = a
        for b in p:
            if b.startswith("/"):
                path = b
            elif not path or path.endswith("/"):
                path += b
            else:
                path += "/" + b
        return path

    def _isdir(p):
        try:
            return (_px.stat(p).st_mode & _S_IFMT) == _S_IFDIR
        except OSError:
            return False

    def _isfile(p):
        try:
            return (_px.stat(p).st_mode & _S_IFMT) == _S_IFREG
        except OSError:
            return False

    def _normpath(path):
        if not path:
            return "."
        initial_slashes = 1 if path.startswith("/") else 0
        if initial_slashes and path.startswith("//") and not path.startswith("///"):
            initial_slashes = 2
        comps = path.split("/")
        new_comps = []
        for comp in comps:
            if not comp or comp == ".":
                continue
            if comp != ".." or (not initial_slashes and not new_comps) or (new_comps and new_comps[-1] == ".."):
                new_comps.append(comp)
            elif new_comps:
                new_comps.pop()
        out = ("/" * initial_slashes) + "/".join(new_comps)
        return out or "."

    def _abspath(path):
        if not path.startswith("/"):
            path = _join(_getcwd(), path)
        return _normpath(path)

    def _dirname(path):
        i = path.rfind("/") + 1
        head = path[:i]
        if head and head != "/" * len(head):
            head = head.rstrip("/")
        return head

    def _joinrealpath(path, rest, seen):
        if rest.startswith("/"):
            rest = rest[1:]
            path = "/"
        while rest:
            name, sep, rest = rest.partition("/")
            if not name or name == ".":
                continue
            if name == "..":
                if path:
                    path, _, name = path.rpartition("/")
                    if not name:
                        path = "/"
                    elif name == "..":
                        path = _join(path, name, "..")
                else:
                    path = ".."
                continue
            newpath = _join(path, name)
            try:
                st = _px.lstat(newpath)
            except OSError:
                path = newpath
                continue
            if (st.st_mode & _S_IFMT) != _S_IFLNK:
                path = newpath
                continue
            if newpath in seen:
                path = seen[newpath]
                if path is not None:
                    continue
                return _join(newpath, rest), False
            seen[newpath] = None
            try:
                target = _px.readlink(newpath)
            except OSError:
                path = newpath
                continue
            path, ok = _joinrealpath(path, target, seen)
            if not ok:
                return _join(path, rest), False
            seen[newpath] = path
        return path, True

    def _realpath(filename):
        path, _ = _joinrealpath(filename[:0], filename, {})
        return _abspath(path)
else:
    _listdir = _os.listdir
    _getcwd = _os.getcwd
    _join = _os.path.join
    _isdir = _os.path.isdir
    _isfile = _os.path.isfile
    _abspath = _os.path.abspath
    _dirname = _os.path.dirname
    _realpath = _os.path.realpath

def _norm(name):
    out = []
    dash = False
    for ch in str(name).lower():
        if ch in "-_.":
            if not dash:
                out.append("-")
                dash = True
        else:
            out.append(ch)
            dash = False
    return "".join(out)

def _add(dists, name, ver):
    if not name or not ver:
        return
    vs = dists.setdefault(_norm(str(name)), [])
    ver = str(ver)
    if ver not in vs:
        vs.append(ver)

def _read_meta(fp):
    name = ver = None
    for raw in fp:
        if raw in (b"\n", b"\r\n", b""):
            break
        if raw[:1] in (b" ", b"\t"):
            continue
        line = raw.decode("utf-8", "replace")
        key, _, val = line.partition(":")
        low = key.strip().lower()
        if low == "name" and name is None:
            name = val.strip()
        elif low == "version" and ver is None:
            ver = val.strip()
        if name and ver:
            break
    return name, ver

def _from_dir(dists, path, name):
    low = name.lower()
    full = _join(path, name)
    meta = None
    if low.endswith((".dist-info", ".egg-info")):
        if _isdir(full):
            for leaf in ("METADATA", "PKG-INFO"):
                cand = _join(full, leaf)
                if _isfile(cand):
                    meta = cand
                    break
        elif _isfile(full) and low.endswith(".egg-info"):
            meta = full
    elif low.endswith(".egg") and _isdir(full):
        cand = _join(full, "EGG-INFO", "PKG-INFO")
        if _isfile(cand):
            meta = cand
        else:
            cand = _join(full, "EGG-INFO")
            if _isfile(cand):
                meta = cand
    if not meta:
        return
    try:
        with open(meta, "rb") as f:
            n, v = _read_meta(f)
    except Exception:
        return
    _add(dists, n, v)

def _from_zip(dists, path):
    import zipfile
    try:
        zf = zipfile.ZipFile(path)
    except Exception:
        return
    with zf:
        names = zf.namelist()
        tops = dict.fromkeys(n.split("/", 1)[0] for n in names)
        for name in tops:
            low = name.lower()
            member = None
            if low.endswith(".dist-info"):
                for leaf in ("METADATA", "PKG-INFO"):
                    cand = name + "/" + leaf
                    if cand in names:
                        member = cand
                        break
            elif low.endswith(".egg-info"):
                cand = name + "/PKG-INFO"
                if cand in names:
                    member = cand
                elif name in names:
                    member = name
            elif low.endswith(".egg"):
                cand = name + "/EGG-INFO/PKG-INFO"
                if cand in names:
                    member = cand
            if not member:
                continue
            try:
                with zf.open(member) as f:
                    n, v = _read_meta(f)
            except Exception:
                continue
            _add(dists, n, v)

def _jstr(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        elif o >= 0x80:
            if o < 0x10000:
                out.append("\\u%04x" % o)
            else:
                o -= 0x10000
                out.append("\\u%04x\\u%04x" % (0xd800 + (o >> 10), 0xdc00 + (o & 0x3ff)))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)

def _jdumps(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, str):
        return _jstr(v)
    if isinstance(v, list):
        return "[" + ", ".join(_jdumps(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(_jstr(k) + ": " + _jdumps(x) for k, x in v.items()) + "}"
    raise TypeError(type(v))

_script_dir = _dirname(_abspath(__file__)) if "__file__" in globals() else ""
_script_real = _realpath(_script_dir) if _script_dir else ""
if len(sys.argv) > 1 and sys.argv[1] and sys.argv[1] not in sys.path:
    sys.path.append(sys.argv[1])
dists = {}
seen = set()
sys_path_deps = []
has_zip_path = False
for p in sys.path:
    if p in seen:
        continue
    seen.add(p)
    path = p if p else _getcwd()
    ap = _abspath(path)
    is_script_dir = bool(_script_dir) and (ap == _script_dir or _realpath(path) == _script_real)
    try:
        children = _listdir(path)
    except OSError:
        children = None
    if children is not None:
        if not is_script_dir:
            sys_path_deps.append({"path": ap, "kind": "dir"})
        for name in children:
            _from_dir(dists, path, name)
    elif _isfile(path):
        if not is_script_dir:
            has_zip_path = True
            sys_path_deps.append({"path": ap, "kind": "file"})
        _from_zip(dists, path)
    elif not is_script_dir:
        sys_path_deps.append({"path": ap, "kind": "absent"})

libs = []
ext_files = []
try:
    _ft_stub = None
    if "functools" not in sys.modules:
        class _FT:
            @staticmethod
            def lru_cache(*a, **kw):
                if len(a) == 1 and callable(a[0]) and not kw:
                    return a[0]
                return lambda fn: fn
        _ft_stub = _FT
        sys.modules["functools"] = _ft_stub
    try:
        import _sqlite3 as _sql_mod
        libs.append("sqlite=" + _sql_mod.sqlite_version)
    except Exception:
        if _ft_stub is not None and sys.modules.get("functools") is _ft_stub:
            del sys.modules["functools"]
            _ft_stub = None
        import sqlite3 as _sql_mod
        libs.append("sqlite=" + _sql_mod.sqlite_version)
    finally:
        if _ft_stub is not None and sys.modules.get("functools") is _ft_stub:
            del sys.modules["functools"]
    _f = getattr(_sql_mod, "__file__", None)
    if _f and _isfile(_f):
        ext_files.append(_abspath(_f))
except Exception:
    libs.append("sqlite=none")
try:
    try:
        import _ssl as _ssl_mod
        libs.append("openssl=" + _ssl_mod.OPENSSL_VERSION)
    except Exception:
        import ssl as _ssl_mod
        libs.append("openssl=" + _ssl_mod.OPENSSL_VERSION)
    _f = getattr(_ssl_mod, "__file__", None)
    if _f and _isfile(_f):
        ext_files.append(_abspath(_f))
except Exception:
    libs.append("openssl=none")
try:
    _seen_maps = set()
    with open("/proc/self/maps", "r") as _mf:
        for _line in _mf:
            _parts = _line.split()
            if len(_parts) >= 6:
                _mp = _parts[5]
                if _mp not in _seen_maps and _mp.startswith("/") and (".so" in _mp or _mp.endswith((".bundle", ".dylib"))):
                    _seen_maps.add(_mp)
                    if _isfile(_mp):
                        ext_files.append(_mp)
except Exception:
    pass
pytest_vers = dists.get("pytest")
if not pytest_vers:
    raise SystemExit("pytest is not installed")
_pyvenv_cfg = _join(sys.prefix, "pyvenv.cfg") if sys.prefix else ""
if _pyvenv_cfg and not _isfile(_pyvenv_cfg):
    _pyvenv_cfg = ""
_real_exe = _realpath(sys.executable) if sys.executable else ""
print("VCI-PROBE-DEPS " + _jdumps({
    "sysPath": sys_path_deps,
    "hasZipPath": has_zip_path,
    "pyvenvCfg": _pyvenv_cfg,
    "sysExecutable": sys.executable or "",
    "executable": _real_exe,
    "extFiles": sorted(set(ext_files)),
}))
print("VCI-PROBE " + _jdumps({
    "python": sys.version.split()[0],
    "implementation": sys.implementation.name,
    "pytest": pytest_vers[0],
    "dists": dists,
    "libs": ";".join(libs),
    "basePrefix": sys.base_prefix,
    "prefix": sys.prefix,
    "execPrefix": sys.exec_prefix,
    "executable": _real_exe,
    "cacheTag": sys.implementation.cache_tag or "",
}))
sys.stdout.flush()
sys.stderr.flush()
if not sys.flags.interactive:
    if _POSIX:
        _px._exit(0)
    elif hasattr(_os, "_exit"):
        _os._exit(0)
"#;

/// Outcome of one collecting pytest process: exit code, parsed collector
/// output, and the process's combined output (for stderr).
pub(crate) type OneRun = (Option<i32>, Vec<Observed>, Vec<u8>);

#[derive(Debug, Clone)]
struct EnvProbe {
    versions: ToolVersions,
    dists: InstalledExternals,
    /// `sys.base_prefix` of the interpreter.
    base_prefix: String,
    /// `sys.prefix` (active virtualenv root, or `base_prefix` when none).
    prefix: String,
    /// `sys.exec_prefix`.
    exec_prefix: String,
    /// Canonicalized `sys.executable`.
    executable: String,
    /// `sys.implementation.cache_tag` (e.g. `cpython-314`).
    cache_tag: String,
}

/// Per-adapter canonical-path memoization cache (lives only for one
/// `PytestAdapter` instance so symlink changes across runs are never stale).
/// Recording any resolved canonical path also seeds all of its ancestors,
/// collapsing repeated `readlink` / `statx` walks on shared repo, venv,
/// interpreter, and cache prefixes.
enum SeededCanon {
    Ok {
        path: PathBuf,
        leaf_stat: Option<StatFingerprint>,
    },
    NotFound {
        deepest_existing: PathBuf,
    },
    Fallback,
}

#[derive(Debug, Default)]
struct CanonCache {
    entries: Mutex<HashMap<PathBuf, PathBuf>>,
    /// Real non-symlink directories already verified during canonicalization
    /// (e.g. `.venv/bin` while resolving `.venv/bin/python`), avoiding
    /// redundant `is_real_non_symlink_dir` stats in the same probe.
    known_real_dirs: Mutex<HashSet<PathBuf>>,
}

impl CanonCache {
    fn seed_canonical(&self, canon: &Path) {
        if let Ok(mut map) = self.entries.lock() {
            Self::insert_canonical_ancestors(&mut map, canon);
        }
    }

    fn is_known_real_dir(&self, dir: &Path) -> bool {
        self.known_real_dirs
            .lock()
            .ok()
            .is_some_and(|dirs| dirs.contains(dir))
    }

    fn insert_canonical_ancestors(map: &mut HashMap<PathBuf, PathBuf>, canon: &Path) {
        for anc in canon.ancestors() {
            if map.contains_key(anc) {
                break;
            }
            let owned = anc.to_path_buf();
            map.insert(owned.clone(), owned);
        }
    }

    fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        self.canonicalize_with_leaf_stat(path).map(|(p, _)| p)
    }

    /// Canonicalize `path` and, when the leaf component was freshly statted as
    /// Resolve `path` via `CanonCache`, returning `(canonical_path, leaf_stat)`.
    /// When the fast seeded walk observes `NotFound` for a trailing component,
    /// verified ancestor prefixes are still persisted into `self.entries` and
    /// `Err(NotFound)` is returned without falling back to `std::fs::canonicalize`.
    fn canonicalize_with_leaf_stat(
        &self,
        path: &Path,
    ) -> std::io::Result<(PathBuf, Option<StatFingerprint>)> {
        if let Ok(map) = self.entries.lock() {
            if let Some(hit) = map.get(path) {
                return Ok((hit.clone(), None));
            }
            // Fast path: when `path` is an absolute normalized path under an
            // already-seeded canonical ancestor with 1..=10 trailing components,
            // resolve only those trailing components via `symlink_metadata` +
            // `read_link` when targets already land in seeded canonical paths
            // (avoiding glibc `realpath()`'s full-prefix `readlink` walk).
            let mut real_dirs = Vec::new();
            match Self::try_canonicalize_from_seeded(&map, path, &mut real_dirs) {
                SeededCanon::Ok {
                    path: fast,
                    leaf_stat,
                } => {
                    drop(map);
                    if let Ok(mut map) = self.entries.lock() {
                        Self::insert_canonical_ancestors(&mut map, &fast);
                        map.insert(path.to_path_buf(), fast.clone());
                    }
                    if !real_dirs.is_empty()
                        && let Ok(mut dirs) = self.known_real_dirs.lock()
                    {
                        dirs.extend(real_dirs);
                    }
                    return Ok((fast, leaf_stat));
                }
                SeededCanon::NotFound { deepest_existing } => {
                    drop(map);
                    if let Ok(mut map) = self.entries.lock() {
                        Self::insert_canonical_ancestors(&mut map, &deepest_existing);
                    }
                    if !real_dirs.is_empty()
                        && let Ok(mut dirs) = self.known_real_dirs.lock()
                    {
                        dirs.extend(real_dirs);
                    }
                    return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
                }
                SeededCanon::Fallback => {}
            }
        }
        let canon = std::fs::canonicalize(path)?;
        if let Ok(mut map) = self.entries.lock() {
            Self::insert_canonical_ancestors(&mut map, &canon);
            map.insert(path.to_path_buf(), canon.clone());
        }
        Ok((canon, None))
    }

    /// Resolve `path` for working-tree containment checks even when trailing
    /// components do not exist yet. Returns `(resolved_path, target_exists)`.
    fn resolve_for_containment(&self, path: &Utf8Path) -> Option<(Utf8PathBuf, bool)> {
        if !path.is_absolute() {
            return None;
        }
        match self.canonicalize_with_leaf_stat(path.as_std_path()) {
            Ok((canon, _)) => Utf8PathBuf::from_path_buf(canon).ok().map(|p| (p, true)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // `canonicalize_with_leaf_stat` already inserted the deepest
                // existing ancestor into `self.entries` on `SeededCanon::NotFound`,
                // so walking up ancestors hits in-memory with zero extra statx calls.
                let mut tail: Vec<&str> = Vec::with_capacity(4);
                let mut anc = path;
                while let Some(parent) = anc.parent() {
                    let name = anc.file_name()?;
                    tail.push(name);
                    if let Ok(mut out) = self.canonicalize_utf8(parent) {
                        for seg in tail.into_iter().rev() {
                            match seg {
                                "" | "." => {}
                                ".." => {
                                    out.pop();
                                }
                                _ => out.push(seg),
                            }
                        }
                        return Some((out, false));
                    }
                    anc = parent;
                }
                None
            }
            Err(_) => None,
        }
    }

    fn try_canonicalize_from_seeded(
        map: &HashMap<PathBuf, PathBuf>,
        path: &Path,
        real_dirs: &mut Vec<PathBuf>,
    ) -> SeededCanon {
        Self::try_canonicalize_from_seeded_inner(map, path, 0, real_dirs)
    }

    fn try_canonicalize_from_seeded_inner(
        map: &HashMap<PathBuf, PathBuf>,
        path: &Path,
        depth: usize,
        real_dirs: &mut Vec<PathBuf>,
    ) -> SeededCanon {
        if depth > 3 || !path.is_absolute() {
            return SeededCanon::Fallback;
        }
        if let Some(hit) = map.get(path) {
            return SeededCanon::Ok {
                path: hit.clone(),
                leaf_stat: None,
            };
        }
        let mut tail: Vec<&OsStr> = Vec::with_capacity(8);
        let mut anc = path;
        let mut base_canon: Option<PathBuf> = None;
        while let Some(parent) = anc.parent() {
            let Some(name) = anc.file_name() else {
                return SeededCanon::Fallback;
            };
            if name == OsStr::new(".") || name == OsStr::new("..") {
                return SeededCanon::Fallback;
            }
            tail.push(name);
            if tail.len() > 10 {
                return SeededCanon::Fallback;
            }
            if let Some(hit) = map.get(parent) {
                base_canon = Some(hit.clone());
                break;
            }
            anc = parent;
        }
        let Some(mut cur) = base_canon else {
            return SeededCanon::Fallback;
        };
        let mut leaf_stat = None;
        let total = tail.len();
        for (idx, name) in tail.into_iter().rev().enumerate() {
            let is_last = idx + 1 == total;
            let parent_existing = cur.clone();
            cur.push(name);
            if let Some(hit) = map.get(&cur) {
                cur = hit.clone();
                leaf_stat = None;
                continue;
            }
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return SeededCanon::NotFound {
                        deepest_existing: parent_existing,
                    };
                }
                Err(_) => return SeededCanon::Fallback,
            };
            if meta.file_type().is_symlink() {
                let Ok(target) = std::fs::read_link(&cur) else {
                    return SeededCanon::Fallback;
                };
                let resolved = if target.is_absolute() {
                    target
                } else {
                    if target
                        .components()
                        .any(|c| !matches!(c, std::path::Component::Normal(_)))
                    {
                        return SeededCanon::Fallback;
                    }
                    let Some(p) = cur.parent() else {
                        return SeededCanon::Fallback;
                    };
                    p.join(target)
                };
                if let Some(hit) = map.get(&resolved) {
                    cur = hit.clone();
                    leaf_stat = None;
                    continue;
                }
                match Self::try_canonicalize_from_seeded_inner(map, &resolved, depth + 1, real_dirs)
                {
                    SeededCanon::Ok {
                        path: sub,
                        leaf_stat: sub_stat,
                    } => {
                        cur = sub;
                        leaf_stat = sub_stat;
                        continue;
                    }
                    SeededCanon::NotFound { deepest_existing } => {
                        // A dangling symlink resolves to NotFound; do not persist
                        // the target's parent under the symlink path, just return
                        // NotFound with our verified parent so callers avoid
                        // redundant `realpath()`.
                        let _ = deepest_existing;
                        return SeededCanon::NotFound {
                            deepest_existing: parent_existing,
                        };
                    }
                    SeededCanon::Fallback => {}
                }
                let Ok(canon) = std::fs::canonicalize(&resolved) else {
                    return SeededCanon::Fallback;
                };
                cur = canon;
                leaf_stat = None;
            } else {
                if meta.file_type().is_dir() {
                    real_dirs.push(cur.clone());
                }
                if is_last {
                    leaf_stat = Some(stat_fingerprint_from_meta(&meta));
                }
            }
        }
        SeededCanon::Ok {
            path: cur,
            leaf_stat,
        }
    }

    fn canonicalize_utf8(&self, path: &Utf8Path) -> std::io::Result<Utf8PathBuf> {
        let canon = self.canonicalize(path.as_std_path())?;
        Utf8PathBuf::from_path_buf(canon).map_err(|p| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("non-UTF-8 canonical path: {}", p.display()),
            )
        })
    }
}

fn canonicalize_cached(cache: Option<&CanonCache>, path: &Path) -> std::io::Result<PathBuf> {
    match cache {
        Some(c) => c.canonicalize(path),
        None => std::fs::canonicalize(path),
    }
}

fn canonicalize_with_leaf_stat_cached(
    cache: Option<&CanonCache>,
    path: &Path,
) -> std::io::Result<(PathBuf, Option<StatFingerprint>)> {
    match cache {
        Some(c) => c.canonicalize_with_leaf_stat(path),
        None => Ok((std::fs::canonicalize(path)?, None)),
    }
}

fn canonicalize_utf8_cached(
    cache: Option<&CanonCache>,
    path: &Utf8Path,
) -> std::io::Result<Utf8PathBuf> {
    match cache {
        Some(c) => c.canonicalize_utf8(path),
        None => path.canonicalize_utf8(),
    }
}

/// Stat-validated in-memory cache of `<project_dir>/pyproject.toml` bytes and
/// parsed TOML table, shared between `list_test_files` and
/// `probe_cache_keys_with_git` on the same `PytestAdapter`.
#[derive(Debug, Clone)]
struct CachedPyproject {
    stat: StatFingerprint,
    bytes: Vec<u8>,
    table: Arc<toml::Table>,
}

struct LoadedPyproject {
    bytes: Vec<u8>,
    stat: Option<StatFingerprint>,
    table: Arc<toml::Table>,
}

#[derive(Debug, Clone)]
struct CachedUvLock {
    stat: StatFingerprint,
    bytes: Arc<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct LoadedUvLock {
    bytes: Arc<Vec<u8>>,
    stat: Option<StatFingerprint>,
}

#[derive(Debug, Clone)]
enum CachedPythonVersion {
    Present {
        stat: StatFingerprint,
        bytes: Arc<Vec<u8>>,
    },
    Absent,
}

#[derive(Debug, Clone)]
enum LoadedPythonVersion {
    Present {
        bytes: Arc<Vec<u8>>,
        stat: Option<StatFingerprint>,
    },
    Absent,
}

#[derive(Debug)]
struct SingleFlightMemo<T> {
    cached: Option<T>,
    in_flight: bool,
    flight_gen: u64,
    last_flight: Option<(u64, T)>,
}

impl<T> Default for SingleFlightMemo<T> {
    fn default() -> Self {
        Self {
            cached: None,
            in_flight: false,
            flight_gen: 0,
            last_flight: None,
        }
    }
}

struct InFlightGuard<'a, T> {
    memo: &'a Mutex<SingleFlightMemo<T>>,
    ready: &'a Condvar,
    flight_gen: u64,
    armed: bool,
}

impl<'a, T> InFlightGuard<'a, T> {
    fn new(memo: &'a Mutex<SingleFlightMemo<T>>, ready: &'a Condvar, flight_gen: u64) -> Self {
        Self {
            memo,
            ready,
            flight_gen,
            armed: true,
        }
    }

    fn finish(mut self, update_cached: Option<Option<T>>, flight_result: Option<T>) {
        if let Ok(mut guard) = self.memo.lock() {
            if let Some(new_val) = update_cached {
                guard.cached = new_val;
            }
            guard.last_flight = flight_result.map(|v| (self.flight_gen, v));
            guard.in_flight = false;
        }
        self.armed = false;
        self.ready.notify_all();
    }
}

impl<T> Drop for InFlightGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut guard) = self.memo.lock() {
                guard.last_flight = None;
                guard.in_flight = false;
            }
            self.ready.notify_all();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigEntryPresence {
    RegularFile,
    Dir,
    SymlinkOrOther,
}

/// Compact, zero-allocation presence bitmap for the 16 config/version/hook/git
/// filenames probed across `pytest_list::locate_config`,
/// `PytestAdapter::git_root_with_presences`, `probe_cache_keys_with_git`,
/// `collect_probe_input_stats_with_git`, `direct_venv_config_clean_with_git`,
/// and `dir_has_no_site_customize`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConfigDirPresence([Option<ConfigEntryPresence>; 16]);

impl ConfigDirPresence {
    fn slot(name: &str) -> Option<usize> {
        match name {
            "pytest.toml" => Some(0),
            ".pytest.toml" => Some(1),
            "pytest.ini" => Some(2),
            ".pytest.ini" => Some(3),
            "pyproject.toml" => Some(4),
            "tox.ini" => Some(5),
            "setup.cfg" => Some(6),
            "uv.toml" => Some(7),
            "uv.lock" => Some(8),
            ".python-version" => Some(9),
            ".python-versions" => Some(10),
            "sitecustomize.py" => Some(11),
            "sitecustomize" => Some(12),
            "usercustomize.py" => Some(13),
            "usercustomize" => Some(14),
            ".git" => Some(15),
            _ => None,
        }
    }

    pub(crate) fn get(&self, name: &str) -> Option<ConfigEntryPresence> {
        Self::slot(name).and_then(|idx| self.0[idx])
    }

    fn has_no_site_customize(&self) -> bool {
        self.0[11].is_none() && self.0[12].is_none() && self.0[13].is_none() && self.0[14].is_none()
    }

    fn set(&mut self, name: &str, state: ConfigEntryPresence) {
        if let Some(idx) = Self::slot(name) {
            self.0[idx] = Some(state);
        }
    }
}

/// Pre-read 4 KiB head and tail edges of a native binary captured while
/// computing `NativeBinaryIdentity::edge_sha256`, reused by the ELF64
/// static-builtin inspector so ELF header, `.dynamic`, `.shstrtab`, and
/// section-header reads require zero additional `pread64` syscalls.
#[derive(Debug, Clone)]
struct ElfFileEdges {
    head: Vec<u8>,
    tail_offset: u64,
    tail: Vec<u8>,
}

impl ElfFileEdges {
    fn slice(&self, off: u64, len: u64) -> Option<&[u8]> {
        let end = off.checked_add(len)?;
        if end <= self.head.len() as u64 {
            let s = usize::try_from(off).ok()?;
            let e = usize::try_from(end).ok()?;
            return self.head.get(s..e);
        }
        if !self.tail.is_empty()
            && off >= self.tail_offset
            && end <= self.tail_offset.saturating_add(self.tail.len() as u64)
        {
            let s = usize::try_from(off - self.tail_offset).ok()?;
            let e = usize::try_from(end - self.tail_offset).ok()?;
            return self.tail.get(s..e);
        }
        None
    }
}

fn is_native_binary_magic_bytes(head: &[u8]) -> bool {
    if head.len() >= 4 {
        let m = &head[..4];
        if m == b"\x7fELF"
            || m == [0xfe, 0xed, 0xfa, 0xce]
            || m == [0xfe, 0xed, 0xfa, 0xcf]
            || m == [0xce, 0xfa, 0xed, 0xfe]
            || m == [0xcf, 0xfa, 0xed, 0xfe]
            || m == [0xca, 0xfe, 0xba, 0xbe]
            || m == [0xbe, 0xba, 0xfe, 0xca]
        {
            return true;
        }
    }
    head.len() >= 2 && &head[..2] == b"MZ"
}

const FADVISE_RANDOM_MIN_BYTES: u64 = 64 * 1024;

#[cfg(target_os = "linux")]
#[inline]
fn advise_file_random(file: &std::fs::File, file_len: u64) {
    if file_len > FADVISE_RANDOM_MIN_BYTES {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `file` owns an open file descriptor; advising random access
        // suppresses Linux's default sequential readahead on scattered reads.
        unsafe {
            let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
        }
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn advise_file_willneed(file: &std::fs::File, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let (Ok(off), Ok(sz)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len)) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `file` owns an open file descriptor; `POSIX_FADV_WILLNEED`
        // prefetches only the exact byte range `[offset, offset + len)` that is
        // about to be read so evicted pages fault in parallel with 0 extra pages.
        unsafe {
            let _ = libc::posix_fadvise(file.as_raw_fd(), off, sz, libc::POSIX_FADV_WILLNEED);
        }
    }
}

fn native_binary_identity_file_and_edges_resolved(
    original: &Path,
    canonical: PathBuf,
) -> Option<(NativeBinaryIdentity, std::fs::File, ElfFileEdges)> {
    if looks_like_shim_path(original, &canonical) {
        return None;
    }
    let f = std::fs::File::open(&canonical).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let stat = stat_fingerprint_from_meta(&meta);
    let file_len = meta.len();
    const EDGE: usize = 4096;
    #[cfg(target_os = "linux")]
    {
        advise_file_random(&f, file_len);
        if file_len >= 1024 * 1024 {
            advise_file_willneed(&f, file_len - EDGE as u64, EDGE as u64);
        }
    }
    let mut head = vec![0u8; EDGE.min(file_len as usize)];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        f.read_exact_at(&mut head, 0).ok()?;
    }
    #[cfg(not(unix))]
    let mut f = {
        let mut f = f;
        f.read_exact(&mut head).ok()?;
        f
    };
    if !is_native_binary_magic_bytes(&head) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(&head);
    let (tail_offset, tail) = if file_len > EDGE as u64 {
        let mut tail = vec![0u8; EDGE];
        let off = file_len - EDGE as u64;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt as _;
            f.read_exact_at(&mut tail, off).ok()?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek as _, SeekFrom};
            f.seek(SeekFrom::End(-(EDGE as i64))).ok()?;
            f.read_exact(&mut tail).ok()?;
        }
        h.update(&tail);
        (off, tail)
    } else {
        (0, Vec::new())
    };
    Some((
        NativeBinaryIdentity {
            canonical_path: canonical.to_string_lossy().into_owned(),
            stat,
            edge_sha256: hex::encode(h.finalize()),
        },
        f,
        ElfFileEdges {
            head,
            tail_offset,
            tail,
        },
    ))
}

fn native_binary_identity_file_and_edges(
    original: &Path,
    canon_cache: Option<&CanonCache>,
) -> Option<(NativeBinaryIdentity, std::fs::File, ElfFileEdges)> {
    let canonical = canonicalize_cached(canon_cache, original).ok()?;
    native_binary_identity_file_and_edges_resolved(original, canonical)
}

/// Locate the enclosing git repository starting from a known-canonical
/// directory without re-canonicalizing `dir` on the common non-worktree path,
/// sharing `cache_util`'s process-wide directory and `.git/commondir` caches.
fn find_git_repo_from_canonical(canonical_start: &Utf8Path) -> Option<GitRepo> {
    crate::cache_util::find_git_repo_from_canonical(canonical_start)
}

fn filter_existing_dirs(dirs: &[Utf8PathBuf]) -> Vec<Utf8PathBuf> {
    dirs.iter()
        .filter(|d| d.as_std_path().is_dir())
        .cloned()
        .collect()
}

pub(crate) type ConfigDirLookup<'a> = &'a dyn Fn(&Utf8Path) -> Option<ConfigDirPresence>;

#[derive(Debug, Clone)]
struct CachedConfigDir {
    dir_stat: StatFingerprint,
    presence: ConfigDirPresence,
}

/// Maximum entries scanned in a single `read_dir` for `ConfigDirPresence`.
/// Larger directories (e.g., `/`, `/tmp`, massive mono-repo roots) fall back
/// fail-closed to direct per-filename `stat`/`open` probes.
const MAX_CONFIG_DIR_ENTRIES: usize = 128;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FastDirEntryType {
    File,
    Dir,
    Symlink,
    Other,
    Unknown,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FastReadDirError {
    NotFound,
    NotDirOrSymlink,
    TooManyEntries,
    Io,
}

/// Open `dir` atomically with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// `fstat` its descriptor for `StatFingerprint`, and stream directory entries via
/// direct `SYS_getdents64` — eliminating the separate pre-`statx` call and
/// avoiding glibc `fdopendir`'s extra `fcntl` + 32 KiB heap allocation.
#[cfg(target_os = "linux")]
fn for_each_dir_entry_no_symlink<F>(
    dir: &Path,
    max_entries: Option<usize>,
    on_entry: F,
) -> Result<StatFingerprint, FastReadDirError>
where
    F: FnMut(&[u8], FastDirEntryType) -> Result<(), FastReadDirError>,
{
    for_each_dir_entry_no_symlink_inner(dir, max_entries, true, on_entry)?
        .ok_or(FastReadDirError::Io)
}

#[cfg(target_os = "linux")]
fn for_each_dir_entry_no_symlink_no_stat<F>(
    dir: &Path,
    max_entries: Option<usize>,
    on_entry: F,
) -> Result<(), FastReadDirError>
where
    F: FnMut(&[u8], FastDirEntryType) -> Result<(), FastReadDirError>,
{
    let _ = for_each_dir_entry_no_symlink_inner(dir, max_entries, false, on_entry)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn for_each_dir_entry_no_symlink_inner<F>(
    dir: &Path,
    max_entries: Option<usize>,
    need_stat: bool,
    mut on_entry: F,
) -> Result<Option<StatFingerprint>, FastReadDirError>
where
    F: FnMut(&[u8], FastDirEntryType) -> Result<(), FastReadDirError>,
{
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;

    let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| FastReadDirError::Io)?;
    // SAFETY: `c_path` is a valid NUL-terminated path string; flags open a
    // directory descriptor atomically without following symlinks.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(match err.raw_os_error() {
            Some(libc::ENOENT) => FastReadDirError::NotFound,
            Some(libc::ELOOP | libc::ENOTDIR) => FastReadDirError::NotDirOrSymlink,
            _ => FastReadDirError::Io,
        });
    }
    // SAFETY: `fd` is a freshly opened owned file descriptor; `File` guarantees
    // `close(fd)` on every return or unwind path.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let dir_stat = if need_stat {
        let meta = file.metadata().map_err(|_| FastReadDirError::Io)?;
        if !meta.file_type().is_dir() {
            return Err(FastReadDirError::NotDirOrSymlink);
        }
        Some(stat_fingerprint_from_meta(&meta))
    } else {
        None
    };

    // 16 KiB 8-byte-aligned stack buffer fits typical project, cache, and stdlib
    // directories in 1-2 `getdents64` calls with zero heap allocation.
    let mut aligned_buf = [0u64; 2048];
    let buf_ptr = aligned_buf.as_mut_ptr().cast::<u8>();
    let buf_len = aligned_buf.len() * std::mem::size_of::<u64>();
    let mut count = 0usize;

    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open directory fd and
        // `[buf_ptr, buf_ptr + buf_len)` is valid writable memory.
        let nread =
            unsafe { libc::syscall(libc::SYS_getdents64, file.as_raw_fd(), buf_ptr, buf_len) };
        if nread < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(FastReadDirError::Io);
        }
        if nread == 0 {
            break;
        }
        let total = usize::try_from(nread).map_err(|_| FastReadDirError::Io)?;
        if total > buf_len {
            return Err(FastReadDirError::Io);
        }
        // SAFETY: kernel wrote `total` initialized bytes into `aligned_buf`.
        let bytes = unsafe { std::slice::from_raw_parts(buf_ptr.cast_const(), total) };
        let mut pos = 0usize;
        while pos < total {
            if pos + 19 > total {
                return Err(FastReadDirError::Io);
            }
            let reclen = usize::from(u16::from_ne_bytes([bytes[pos + 16], bytes[pos + 17]]));
            if reclen < 19 || pos + reclen > total {
                return Err(FastReadDirError::Io);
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
            count += 1;
            if max_entries.is_some_and(|limit| count > limit) {
                return Err(FastReadDirError::TooManyEntries);
            }
            let entry_type = match d_type {
                libc::DT_REG => FastDirEntryType::File,
                libc::DT_DIR => FastDirEntryType::Dir,
                libc::DT_LNK => FastDirEntryType::Symlink,
                libc::DT_UNKNOWN => FastDirEntryType::Unknown,
                _ => FastDirEntryType::Other,
            };
            on_entry(name, entry_type)?;
        }
    }

    Ok(dir_stat)
}

#[cfg(target_os = "linux")]
fn resolve_unknown_entry_type(dir: &Path, name: &OsStr) -> FastDirEntryType {
    match std::fs::symlink_metadata(dir.join(name)) {
        Ok(m) if m.file_type().is_symlink() => FastDirEntryType::Symlink,
        Ok(m) if m.file_type().is_file() => FastDirEntryType::File,
        Ok(m) if m.file_type().is_dir() => FastDirEntryType::Dir,
        _ => FastDirEntryType::Other,
    }
}

/// Process-wide stat-validated singleflight cache for `uv.lock` reads across
/// `PytestAdapter::load_project_uv_lock`, `collect_probe_input_stats_with_git`,
/// `compute_probe_cache_keys_with_git`, and `verify_pyproject_lock_and_expected_dists`.
/// Preserves fail-closed non-symlink `stat` + racy-mtime/ctime validation so
/// same-second mutations are always re-read while stable runs open `uv.lock` once.
const MAX_UV_LOCK_CACHE_ENTRIES: usize = 64;

struct UvLockSlot {
    memo: Mutex<SingleFlightMemo<CachedUvLock>>,
    ready: Condvar,
}

impl UvLockSlot {
    fn new() -> Self {
        Self {
            memo: Mutex::new(SingleFlightMemo::default()),
            ready: Condvar::new(),
        }
    }
}

fn uv_lock_cache_slot(path: &Path) -> Option<Arc<UvLockSlot>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<UvLockSlot>>>> = OnceLock::new();
    let map_mutex = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_mutex.lock().ok()?;
    if let Some(slot) = map.get(path) {
        return Some(Arc::clone(slot));
    }
    if map.len() >= MAX_UV_LOCK_CACHE_ENTRIES {
        map.clear();
    }
    let slot = Arc::new(UvLockSlot::new());
    map.insert(path.to_path_buf(), Arc::clone(&slot));
    Some(slot)
}

fn load_uv_lock_cached(
    lock_path: &Path,
    #[cfg(test)] disk_reads: Option<&AtomicUsize>,
) -> std::io::Result<LoadedUvLock> {
    let Some(slot) = uv_lock_cache_slot(lock_path) else {
        #[cfg(test)]
        if let Some(c) = disk_reads {
            c.fetch_add(1, Ordering::Relaxed);
        }
        let (bytes, stat) = read_file_and_non_symlink_stat(lock_path)?;
        return Ok(LoadedUvLock {
            bytes: Arc::new(bytes),
            stat,
        });
    };
    let mut guard = slot
        .memo
        .lock()
        .map_err(|_| std::io::Error::other("uv_lock_cache poisoned"))?;
    loop {
        if guard.in_flight {
            let wait_gen = guard.flight_gen;
            while guard.in_flight {
                guard = slot
                    .ready
                    .wait(guard)
                    .map_err(|_| std::io::Error::other("uv_lock_cache poisoned"))?;
            }
            if let Some((done_gen, ref res)) = guard.last_flight
                && done_gen == wait_gen
            {
                return Ok(LoadedUvLock {
                    bytes: Arc::clone(&res.bytes),
                    stat: Some(res.stat.clone()),
                });
            }
            continue;
        }
        if let Some(ref cached) = guard.cached {
            let cached_stat = cached.stat.clone();
            let cached_bytes = Arc::clone(&cached.bytes);
            drop(guard);
            let live_stat = stat_non_symlink(lock_path);
            if live_stat.as_ref() == Some(&cached_stat)
                && current_unix_time()
                    .is_some_and(|now| stat_is_stable_for_cache(&cached_stat, now))
            {
                return Ok(LoadedUvLock {
                    bytes: cached_bytes,
                    stat: Some(cached_stat),
                });
            }
            guard = slot
                .memo
                .lock()
                .map_err(|_| std::io::Error::other("uv_lock_cache poisoned"))?;
            if guard.in_flight {
                continue;
            }
            if let Some(ref refreshed) = guard.cached {
                if live_stat.as_ref() == Some(&refreshed.stat)
                    && current_unix_time()
                        .is_some_and(|now| stat_is_stable_for_cache(&refreshed.stat, now))
                {
                    return Ok(LoadedUvLock {
                        bytes: Arc::clone(&refreshed.bytes),
                        stat: Some(refreshed.stat.clone()),
                    });
                }
                if refreshed.stat != cached_stat {
                    continue;
                }
            }
        }
        guard.flight_gen = guard.flight_gen.wrapping_add(1);
        let my_gen = guard.flight_gen;
        guard.in_flight = true;
        drop(guard);
        let inflight = InFlightGuard::new(&slot.memo, &slot.ready, my_gen);
        #[cfg(test)]
        if let Some(c) = disk_reads {
            c.fetch_add(1, Ordering::Relaxed);
        }
        let (bytes, stat_opt) = match read_file_and_non_symlink_stat(lock_path) {
            Ok(pair) => pair,
            Err(e) => {
                inflight.finish(Some(None), None);
                return Err(e);
            }
        };
        let bytes = Arc::new(bytes);
        let next_cached = stat_opt.as_ref().map(|st| CachedUvLock {
            stat: st.clone(),
            bytes: Arc::clone(&bytes),
        });
        inflight.finish(Some(next_cached.clone()), next_cached);
        return Ok(LoadedUvLock {
            bytes,
            stat: stat_opt,
        });
    }
}

fn load_uv_lock_cached_default(lock_path: &Path) -> std::io::Result<LoadedUvLock> {
    #[cfg(test)]
    {
        load_uv_lock_cached(lock_path, None)
    }
    #[cfg(not(test))]
    {
        load_uv_lock_cached(lock_path)
    }
}

fn snapshot_uv_lock_cached(lock_path: &Path) -> Option<LoadedUvLock> {
    let slot = uv_lock_cache_slot(lock_path)?;
    let guard = slot.memo.lock().ok()?;
    let cached = guard.cached.as_ref()?;
    Some(LoadedUvLock {
        bytes: Arc::clone(&cached.bytes),
        stat: Some(cached.stat.clone()),
    })
}

fn lookup_config_dir_cached(
    cache: &Mutex<HashMap<Utf8PathBuf, CachedConfigDir>>,
    dir: &Utf8Path,
) -> Option<ConfigDirPresence> {
    // Fast path when `dir` is already in `cache`: 1 `stat_non_symlink` validates
    // freshness and skips `openat`/`getdents64` completely on hits.
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(dir).cloned()
    {
        drop(guard);
        let cur_stat = stat_non_symlink(dir.as_std_path())?;
        if cached.dir_stat == cur_stat {
            return Some(cached.presence);
        }
    }
    #[cfg(target_os = "linux")]
    let (cur_stat, presence) = {
        let mut presence = ConfigDirPresence::default();
        let cur_stat = for_each_dir_entry_no_symlink(
            dir.as_std_path(),
            Some(MAX_CONFIG_DIR_ENTRIES),
            |raw_name, mut etype| {
                let Ok(name) = std::str::from_utf8(raw_name) else {
                    return Ok(());
                };
                if ConfigDirPresence::slot(name).is_none() {
                    return Ok(());
                }
                if etype == FastDirEntryType::Unknown {
                    etype = resolve_unknown_entry_type(dir.as_std_path(), OsStr::new(name));
                }
                let state = match etype {
                    FastDirEntryType::File => ConfigEntryPresence::RegularFile,
                    FastDirEntryType::Dir => ConfigEntryPresence::Dir,
                    FastDirEntryType::Symlink
                    | FastDirEntryType::Other
                    | FastDirEntryType::Unknown => ConfigEntryPresence::SymlinkOrOther,
                };
                presence.set(name, state);
                Ok(())
            },
        )
        .ok()?;
        (cur_stat, presence)
    };
    #[cfg(not(target_os = "linux"))]
    let (cur_stat, presence) = {
        let cur_stat = stat_non_symlink(dir.as_std_path())?;
        let rd = std::fs::read_dir(dir.as_std_path()).ok()?;
        let mut presence = ConfigDirPresence::default();
        let mut count = 0usize;
        for entry in rd {
            count += 1;
            if count > MAX_CONFIG_DIR_ENTRIES {
                return None;
            }
            let ent = entry.ok()?;
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if ConfigDirPresence::slot(name).is_none() {
                continue;
            }
            let state = match ent.file_type() {
                Ok(ft) if ft.is_symlink() => ConfigEntryPresence::SymlinkOrOther,
                Ok(ft) if ft.is_file() => ConfigEntryPresence::RegularFile,
                Ok(ft) if ft.is_dir() => ConfigEntryPresence::Dir,
                _ => ConfigEntryPresence::SymlinkOrOther,
            };
            presence.set(name, state);
        }
        (cur_stat, presence)
    };
    let is_non_racy =
        current_unix_time().is_some_and(|now| stat_is_stable_for_cache(&cur_stat, now));
    if is_non_racy && let Ok(mut guard) = cache.lock() {
        guard.insert(
            dir.to_owned(),
            CachedConfigDir {
                dir_stat: cur_stat,
                presence,
            },
        );
    }
    Some(presence)
}

/// The pytest adapter.
#[derive(Debug)]
pub struct PytestAdapter {
    project_dir: Utf8PathBuf,
    raw_project_dir: Utf8PathBuf,
    uv: OsString,
    plugin: Option<Utf8PathBuf>,
    plugin_dir_memo: OnceLock<Utf8PathBuf>,
    canon_cache: Arc<CanonCache>,
    pyproject_memo: Mutex<Option<CachedPyproject>>,
    /// Stat-validated singleflight memo for `<project_dir>/.python-version`
    /// shared across `verify_direct_venv`, `probe_cache_keys_with_git`, and
    /// deferred background probe-cache key computation.
    python_version_memo: Mutex<SingleFlightMemo<CachedPythonVersion>>,
    python_version_ready: Condvar,
    #[cfg(test)]
    uv_lock_disk_reads: AtomicUsize,
    #[cfg(test)]
    python_version_disk_reads: AtomicUsize,
    /// Stat-validated, racy-dir-safe per-directory presence cache for config
    /// filenames shared between `pytest_list::locate_config`, `PytestAdapter`
    /// ancestor probes, and background probe/venv cache writes.
    config_dir_cache: Arc<Mutex<HashMap<Utf8PathBuf, CachedConfigDir>>>,
    probe: OnceLock<Result<EnvProbe, String>>,
    /// Lazily discovered canonical git working-tree root (without forcing
    /// `.git/commondir` resolution), reusing `config_dir_cache` on ancestors.
    git_root: OnceLock<Option<Utf8PathBuf>>,
    /// True when `git_root_with_presences` already verified `<git_root>/.git`
    /// is a non-symlink directory via `O_DIRECTORY|O_NOFOLLOW` `getdents64`,
    /// letting `git_repo()` avoid re-statting `<git_root>` and `<git_root>/.git`.
    git_dir_is_real_dir: AtomicBool,
    git_repo: OnceLock<Option<GitRepo>>,
    raw_git_repo: OnceLock<Option<GitRepo>>,
    /// Memoized verification and identity of native (non-shim) `self.uv` keyed
    /// by `env_var(env, "PATH")`, avoiding duplicate `$PATH` scans and 8 KiB
    /// ELF/Mach-O reads across `probe_cache_keys_with_git`,
    /// `verify_direct_venv_inner`, `fast_path_uv_python_dir`, and
    /// `uv_python_dir_*`.
    native_uv_memo: Mutex<Option<(Option<OsString>, Option<NativeBinaryIdentity>)>>,
    /// Memoized `(resolved_path, canonical_path)` for non-shim `self.uv` keyed
    /// by `env_var(env, "PATH")` so warm stat-cache checks avoid repeating
    /// `$PATH` scans while still verifying `stat_fingerprint(uv_canon)` on
    /// every cache lookup.
    uv_path_memo: Mutex<Option<(Option<OsString>, PathBuf, PathBuf)>>,
    /// Memoized `uv_python_dir` computed in parallel during `run_probe` so
    /// `interpreter_warnings` never waits serially on a `uv python dir` spawn.
    uv_python_dir_memo: Mutex<Option<(String, Option<String>)>>,
    /// `.venv` verified by `try_direct_venv_probe` during `run_probe`, reused
    /// by `verified_direct_venv_for_run` in the same process once the pytest
    /// console script check passes.
    probe_verified_venv: Mutex<Option<(String, VerifiedDirectVenv)>>,
    /// Memoized proof from `run_probe` (keyed by `(env_uv_config_key, stop_root)`)
    /// that `XDG_CONFIG_HOME/uv/uv.toml`, `HOME/.config/uv/uv.toml`, and every
    /// `uv.toml`/`pyproject.toml` from `project_dir` through `stop_root` contain
    /// no `uv` config or `python-install-dir` override.
    uv_config_clean_to_stop: Mutex<Option<(String, Utf8PathBuf)>>,
    /// Best-effort background cache-write threads joined on `Drop` so cold
    /// probes return immediately without leaking temporary files or dropping
    /// cache updates before process exit.
    pending_cache_writes: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl Drop for PytestAdapter {
    fn drop(&mut self) {
        self.join_pending_cache_writes();
    }
}

fn utf8_tmp(t: &tempfile::TempDir) -> Result<Utf8PathBuf, AdapterError> {
    Utf8Path::from_path(t.path())
        .map(Utf8Path::to_owned)
        .ok_or_else(|| AdapterError::NotFound("non-UTF-8 temp dir".into()))
}

fn plugin_ok(dir: &Utf8Path) -> bool {
    dir.join(PLUGIN_MODULE).join("__init__.py").is_file()
}

/// Locate the directory that contains the `vci_pytest` package:
/// `$VCI_PY_PLUGIN`, else `py/pytest-plugin` (or `share/vci/pytest-plugin`)
/// next to or above the `vci` executable, else `py/pytest-plugin` of the
/// source checkout `vci` was built from (`cargo install --path` / `--git`),
/// else `py/pytest-plugin` above the project dir. Returns the canonical
/// directory.
pub fn find_py_plugin(project_dir: &Utf8Path) -> Result<Utf8PathBuf, AdapterError> {
    if let Ok(v) = std::env::var(PY_PLUGIN_ENV)
        && !v.is_empty()
    {
        let p = Utf8PathBuf::from(&v);
        let p = if p.is_absolute() {
            p
        } else {
            Utf8PathBuf::from_path_buf(std::env::current_dir()?)
                .map_err(|p| AdapterError::NotFound(format!("non-UTF-8 cwd {p:?}")))?
                .join(p)
        };
        if !plugin_ok(&p) {
            return Err(AdapterError::NotFound(format!(
                "{PY_PLUGIN_ENV}={v} does not contain {PLUGIN_MODULE}/__init__.py; it must name the py/pytest-plugin directory of vci"
            )));
        }
        return Ok(p.canonicalize_utf8()?);
    }
    let mut candidates: Vec<Utf8PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Ok(exe) = exe.canonicalize()
        && let Ok(exe) = Utf8PathBuf::from_path_buf(exe)
    {
        for d in exe.ancestors().skip(1) {
            candidates.push(d.join("py/pytest-plugin"));
            candidates.push(d.join("share/vci/pytest-plugin"));
        }
    }
    // crates/vci-adapter -> <checkout>/py/pytest-plugin
    if let Some(src) = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Utf8Path::parent)
    {
        candidates.push(src.join("py/pytest-plugin"));
    }
    for d in project_dir.ancestors() {
        candidates.push(d.join("py/pytest-plugin"));
    }
    for c in candidates {
        if plugin_ok(&c) {
            return Ok(c.canonicalize_utf8()?);
        }
    }
    Err(AdapterError::NotFound(format!(
        "the vci pytest collector ({PLUGIN_MODULE}) was not found: set {PY_PLUGIN_ENV} to the py/pytest-plugin directory of vci (searched py/pytest-plugin and share/vci/pytest-plugin above the vci executable, the source checkout vci was built from, and py/pytest-plugin above {project_dir})"
    )))
}

/// Default parallelism of `vci run` for pytest: `$VCI_JOBS`, else the number
/// of CPUs capped at 8.
pub fn pytest_jobs() -> usize {
    if let Ok(v) = std::env::var(JOBS_ENV)
        && let Ok(n) = v.trim().parse::<usize>()
        && n > 0
    {
        return n;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .min(8)
}

impl PytestAdapter {
    /// `project_dir` must be absolute (it is canonicalised if possible).
    pub fn new(project_dir: &Utf8Path) -> Self {
        let raw_project_dir = if project_dir.is_absolute() {
            project_dir.to_owned()
        } else {
            std::env::current_dir()
                .ok()
                .and_then(|d| Utf8PathBuf::from_path_buf(d).ok())
                .map_or_else(|| project_dir.to_owned(), |d| d.join(project_dir))
        };
        let canon_cache = Arc::new(CanonCache::default());
        let project_dir = match canon_cache.canonicalize_utf8(&raw_project_dir) {
            Ok(c) => c,
            Err(_) => raw_project_dir.clone(),
        };
        let uv = std::env::var_os(UV_ENV)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "uv".into());
        Self {
            project_dir,
            raw_project_dir,
            uv,
            plugin: None,
            plugin_dir_memo: OnceLock::new(),
            canon_cache,
            pyproject_memo: Mutex::new(None),
            python_version_memo: Mutex::new(SingleFlightMemo::default()),
            python_version_ready: Condvar::new(),
            #[cfg(test)]
            uv_lock_disk_reads: AtomicUsize::new(0),
            #[cfg(test)]
            python_version_disk_reads: AtomicUsize::new(0),
            config_dir_cache: Arc::new(Mutex::new(HashMap::new())),
            probe: OnceLock::new(),
            git_root: OnceLock::new(),
            git_dir_is_real_dir: AtomicBool::new(false),
            git_repo: OnceLock::new(),
            raw_git_repo: OnceLock::new(),
            native_uv_memo: Mutex::new(None),
            uv_path_memo: Mutex::new(None),
            uv_python_dir_memo: Mutex::new(None),
            probe_verified_venv: Mutex::new(None),
            uv_config_clean_to_stop: Mutex::new(None),
            pending_cache_writes: Mutex::new(Vec::new()),
        }
    }

    fn spawn_cache_write(&self, work: impl FnOnce() + Send + 'static) {
        match std::thread::Builder::new()
            .name("vci-pytest-cache".into())
            .spawn(work)
        {
            Ok(handle) => {
                if let Ok(mut pending) = self.pending_cache_writes.lock() {
                    pending.push(handle);
                } else {
                    let _ = handle.join();
                }
            }
            Err(_) => {
                // Thread spawn failed (e.g. OS thread limit): best-effort cache
                // persistence is skipped rather than failing the probe.
            }
        }
    }

    fn join_pending_cache_writes(&self) {
        let handles = {
            let mut guard = self
                .pending_cache_writes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }

    #[cfg(test)]
    pub(crate) fn flush_pending_cache_writes(&self) {
        self.join_pending_cache_writes();
    }

    fn uv_config_env_key(env: &ChildEnv) -> String {
        let mut h = Sha256::new();
        for var in ["UV_CONFIG_FILE", "XDG_CONFIG_HOME", "HOME"] {
            h.update(var.as_bytes());
            h.update(b"=");
            if let Some(v) = env_var(env, var) {
                h.update(os_bytes(&v));
            }
            h.update(b"\0");
        }
        hex::encode(h.finalize())
    }

    fn record_uv_config_clean(&self, env: &ChildEnv, stop_root: Utf8PathBuf) {
        if let Ok(mut guard) = self.uv_config_clean_to_stop.lock() {
            *guard = Some((Self::uv_config_env_key(env), stop_root));
        }
    }

    fn lookup_uv_config_clean_stop_root(&self, env: &ChildEnv) -> Option<Utf8PathBuf> {
        let want = Self::uv_config_env_key(env);
        let guard = self.uv_config_clean_to_stop.lock().ok()?;
        let (ref key, ref stop_root) = *guard.as_ref()?;
        (key == &want).then(|| stop_root.clone())
    }

    /// Discover the canonical enclosing git working-tree root (without forcing
    /// `.git/commondir` resolution when `.git` is a regular directory) while
    /// capturing fresh `ConfigDirPresence` snapshots for every scanned ancestor
    /// between `project_dir` and the working-tree root.
    fn git_root_with_presences(
        &self,
    ) -> (Option<Utf8PathBuf>, HashMap<Utf8PathBuf, ConfigDirPresence>) {
        let mut presences = HashMap::with_capacity(4);
        if let Some(known_root) = self.git_root.get() {
            let stop = known_root.as_deref().unwrap_or(self.project_dir.as_path());
            for dir in self.project_dir.ancestors() {
                if let Some(pres) = self.lookup_config_dir(dir) {
                    presences.insert(dir.to_owned(), pres);
                }
                if dir == stop {
                    break;
                }
            }
            return (known_root.clone(), presences);
        }

        let mut discovered: Option<Utf8PathBuf> = None;
        for dir in self.project_dir.ancestors() {
            if dir != self.project_dir.as_path() && dir.components().count() < 4 {
                let repo = find_git_repo_from_canonical(dir);
                if let Some(ref g) = repo {
                    self.canon_cache.seed_canonical(g.root.as_std_path());
                }
                discovered = repo.as_ref().map(|g| g.root.clone());
                let _ = self.git_repo.set(repo);
                break;
            }
            let Some(pres) = self.lookup_config_dir(dir) else {
                let repo = find_git_repo_from_canonical(dir);
                if let Some(ref g) = repo {
                    self.canon_cache.seed_canonical(g.root.as_std_path());
                }
                discovered = repo.as_ref().map(|g| g.root.clone());
                let _ = self.git_repo.set(repo);
                break;
            };
            presences.insert(dir.to_owned(), pres);
            match pres.get(".git") {
                None => continue,
                Some(ConfigEntryPresence::Dir) => {
                    self.canon_cache.seed_canonical(dir.as_std_path());
                    self.git_dir_is_real_dir.store(true, Ordering::Release);
                    discovered = Some(dir.to_owned());
                    break;
                }
                Some(ConfigEntryPresence::RegularFile | ConfigEntryPresence::SymlinkOrOther) => {
                    let repo = find_git_repo_from_canonical(dir);
                    if let Some(ref g) = repo {
                        self.canon_cache.seed_canonical(g.root.as_std_path());
                    }
                    discovered = repo.as_ref().map(|g| g.root.clone());
                    let _ = self.git_repo.set(repo);
                    break;
                }
            }
        }
        let _ = self.git_root.set(discovered);
        (self.git_root.get().cloned().flatten(), presences)
    }

    fn git_root(&self) -> Option<&Utf8Path> {
        if let Some(repo) = self.git_repo.get() {
            return repo.as_ref().map(|g| g.root.as_path());
        }
        if self.git_root.get().is_none() {
            let _ = self.git_root_with_presences();
        }
        self.git_root.get().and_then(|r| r.as_deref())
    }

    fn git_repo(&self) -> Option<&GitRepo> {
        self.git_repo
            .get_or_init(|| {
                let start = match self.git_root.get() {
                    Some(Some(root)) => {
                        if self.git_dir_is_real_dir.load(Ordering::Acquire) {
                            let git_dir = root.join(".git");
                            match std::fs::read_to_string(git_dir.join("commondir")) {
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                    self.canon_cache.seed_canonical(root.as_std_path());
                                    return Some(GitRepo {
                                        root: root.clone(),
                                        raw_root: root.clone(),
                                        common_dir: git_dir,
                                    });
                                }
                                _ => {}
                            }
                        }
                        root.as_path()
                    }
                    Some(None) => return None,
                    None => self.project_dir.as_path(),
                };
                let repo = find_git_repo_from_canonical(start);
                if let Some(ref g) = repo {
                    self.canon_cache.seed_canonical(g.root.as_std_path());
                    let _ = self.git_root.set(Some(g.root.clone()));
                } else {
                    let _ = self.git_root.set(None);
                }
                repo
            })
            .as_ref()
    }

    fn raw_git_repo(&self) -> Option<&GitRepo> {
        self.raw_git_repo
            .get_or_init(|| {
                if self.raw_project_dir != self.project_dir {
                    let repo = find_git_repo(&self.raw_project_dir);
                    if let Some(ref g) = repo {
                        self.canon_cache.seed_canonical(g.root.as_std_path());
                    }
                    repo
                } else {
                    None
                }
            })
            .as_ref()
    }

    /// Bounded single-`read_dir` probe for config filenames in `dir`, cached
    /// across `pytest_list::locate_config` and `PytestAdapter` ancestor walks
    /// only when `dir`'s stat fingerprint is non-racy (`mtime` & `ctime` at
    /// least 2 seconds older than now) so same-tick mutations in tests or live
    /// edits can never observe stale presence. Returns `None` for symlinked,
    /// unreadable, or large (`> MAX_CONFIG_DIR_ENTRIES`) directories so callers
    /// fall back fail-closed to direct per-filename checks.
    fn lookup_config_dir(&self, dir: &Utf8Path) -> Option<ConfigDirPresence> {
        lookup_config_dir_cached(&self.config_dir_cache, dir)
    }

    /// Read `<project_dir>/uv.lock` through the process-wide stat-validated
    /// singleflight `uv_lock_cache` via `O_NOFOLLOW|O_NONBLOCK` while its
    /// non-symlink stat fingerprint stays stable and unchanged, sharing the raw
    /// bytes and `StatFingerprint` across direct-venv verification,
    /// `collect_probe_input_stats_with_git`, and probe-cache key computation.
    fn load_project_uv_lock(&self) -> Option<LoadedUvLock> {
        let lock_path = self.project_dir.join("uv.lock");
        #[cfg(test)]
        {
            load_uv_lock_cached(lock_path.as_std_path(), Some(&self.uv_lock_disk_reads)).ok()
        }
        #[cfg(not(test))]
        {
            load_uv_lock_cached(lock_path.as_std_path()).ok()
        }
    }

    /// Read `<project_dir>/.python-version` once per adapter via
    /// `O_NOFOLLOW|O_NONBLOCK` while its non-symlink stat fingerprint is stable
    /// and unchanged (or confirmed absent), with in-flight singleflight
    /// deduplication across concurrent cold threads.
    fn load_project_python_version(&self) -> std::io::Result<LoadedPythonVersion> {
        let pin_path = self.project_dir.join(".python-version");
        let mut guard = self
            .python_version_memo
            .lock()
            .map_err(|_| std::io::Error::other("python_version_memo poisoned"))?;
        loop {
            if guard.in_flight {
                let wait_gen = guard.flight_gen;
                while guard.in_flight {
                    guard = self
                        .python_version_ready
                        .wait(guard)
                        .map_err(|_| std::io::Error::other("python_version_memo poisoned"))?;
                }
                if let Some((done_gen, ref res)) = guard.last_flight
                    && done_gen == wait_gen
                {
                    return Ok(match res {
                        CachedPythonVersion::Present { stat, bytes } => {
                            LoadedPythonVersion::Present {
                                bytes: Arc::clone(bytes),
                                stat: Some(stat.clone()),
                            }
                        }
                        CachedPythonVersion::Absent => LoadedPythonVersion::Absent,
                    });
                }
                continue;
            }
            if let Some(ref cached) = guard.cached {
                match cached {
                    CachedPythonVersion::Present { stat, bytes } => {
                        let cached_stat = stat.clone();
                        let cached_bytes = Arc::clone(bytes);
                        drop(guard);
                        let live_stat = stat_non_symlink(pin_path.as_std_path());
                        if live_stat.as_ref() == Some(&cached_stat)
                            && current_unix_time()
                                .is_some_and(|now| stat_is_stable_for_cache(&cached_stat, now))
                        {
                            return Ok(LoadedPythonVersion::Present {
                                bytes: cached_bytes,
                                stat: Some(cached_stat),
                            });
                        }
                        guard = self
                            .python_version_memo
                            .lock()
                            .map_err(|_| std::io::Error::other("python_version_memo poisoned"))?;
                        if guard.in_flight {
                            continue;
                        }
                        if let Some(CachedPythonVersion::Present {
                            stat: ref refreshed_stat,
                            bytes: ref refreshed_bytes,
                        }) = guard.cached
                        {
                            if live_stat.as_ref() == Some(refreshed_stat)
                                && current_unix_time().is_some_and(|now| {
                                    stat_is_stable_for_cache(refreshed_stat, now)
                                })
                            {
                                return Ok(LoadedPythonVersion::Present {
                                    bytes: Arc::clone(refreshed_bytes),
                                    stat: Some(refreshed_stat.clone()),
                                });
                            }
                            if *refreshed_stat != cached_stat {
                                continue;
                            }
                        } else if matches!(guard.cached, Some(CachedPythonVersion::Absent)) {
                            continue;
                        }
                    }
                    CachedPythonVersion::Absent => {
                        drop(guard);
                        match std::fs::symlink_metadata(pin_path.as_std_path()) {
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                return Ok(LoadedPythonVersion::Absent);
                            }
                            _ => {}
                        }
                        guard = self
                            .python_version_memo
                            .lock()
                            .map_err(|_| std::io::Error::other("python_version_memo poisoned"))?;
                        if guard.in_flight {
                            continue;
                        }
                        if matches!(guard.cached, Some(CachedPythonVersion::Present { .. })) {
                            continue;
                        }
                    }
                }
            }
            guard.flight_gen = guard.flight_gen.wrapping_add(1);
            let my_gen = guard.flight_gen;
            guard.in_flight = true;
            drop(guard);
            let inflight = InFlightGuard::new(
                &self.python_version_memo,
                &self.python_version_ready,
                my_gen,
            );
            #[cfg(test)]
            self.python_version_disk_reads
                .fetch_add(1, Ordering::Relaxed);
            match read_file_and_non_symlink_stat(pin_path.as_std_path()) {
                Ok((bytes, stat_opt)) => {
                    let bytes = Arc::new(bytes);
                    let next_cached = stat_opt.as_ref().map(|st| CachedPythonVersion::Present {
                        stat: st.clone(),
                        bytes: Arc::clone(&bytes),
                    });
                    inflight.finish(Some(next_cached.clone()), next_cached);
                    return Ok(LoadedPythonVersion::Present {
                        bytes,
                        stat: stat_opt,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    inflight.finish(
                        Some(Some(CachedPythonVersion::Absent)),
                        Some(CachedPythonVersion::Absent),
                    );
                    return Ok(LoadedPythonVersion::Absent);
                }
                Err(e) => {
                    inflight.finish(Some(None), None);
                    return Err(e);
                }
            }
        }
    }

    /// Read and parse `<project_dir>/pyproject.toml` once per adapter while the
    /// file's non-symlink stat fingerprint stays unchanged, sharing the parsed
    /// `toml::Table` and raw bytes between `list_test_files` and
    /// `probe_cache_keys_with_git`.
    fn load_project_pyproject(&self) -> Result<LoadedPyproject, String> {
        let pyproject = self.project_dir.join("pyproject.toml");
        if let Ok(guard) = self.pyproject_memo.lock()
            && let Some(ref cached) = *guard
            && stat_non_symlink(pyproject.as_std_path()).as_ref() == Some(&cached.stat)
        {
            return Ok(LoadedPyproject {
                bytes: cached.bytes.clone(),
                stat: Some(cached.stat.clone()),
                table: Arc::clone(&cached.table),
            });
        }
        let (bytes, stat_opt) = read_file_and_non_symlink_stat(pyproject.as_std_path())
            .map_err(|e| format!("{pyproject}: {e}"))?;
        let text = std::str::from_utf8(&bytes).map_err(|e| format!("{pyproject}: {e}"))?;
        let table: toml::Table = toml::from_str(text).map_err(|e| format!("{pyproject}: {e}"))?;
        let table = Arc::new(table);
        if let Some(ref st) = stat_opt
            && let Ok(mut guard) = self.pyproject_memo.lock()
        {
            *guard = Some(CachedPyproject {
                stat: st.clone(),
                bytes: bytes.clone(),
                table: Arc::clone(&table),
            });
        }
        Ok(LoadedPyproject {
            bytes,
            stat: stat_opt,
            table,
        })
    }

    fn snapshot_project_uv_lock(&self) -> Option<LoadedUvLock> {
        snapshot_uv_lock_cached(self.project_dir.join("uv.lock").as_std_path())
    }

    fn snapshot_project_python_version(&self) -> Option<LoadedPythonVersion> {
        let guard = self.python_version_memo.lock().ok()?;
        match guard.cached.as_ref()? {
            CachedPythonVersion::Present { stat, bytes } => Some(LoadedPythonVersion::Present {
                bytes: Arc::clone(bytes),
                stat: Some(stat.clone()),
            }),
            CachedPythonVersion::Absent => Some(LoadedPythonVersion::Absent),
        }
    }

    fn snapshot_project_pyproject(&self) -> Option<LoadedPyproject> {
        let guard = self.pyproject_memo.lock().ok()?;
        let cached = guard.as_ref()?;
        Some(LoadedPyproject {
            bytes: cached.bytes.clone(),
            stat: Some(cached.stat.clone()),
            table: Arc::clone(&cached.table),
        })
    }

    fn record_verified_native_uv(&self, env: &ChildEnv) {
        let path_val = env_var(env, "PATH");
        if let Ok(mut guard) = self.native_uv_memo.lock() {
            if let Some((ref cur_path, Some(_))) = *guard
                && *cur_path == path_val
            {
                return;
            }
            *guard = Some((path_val, None));
        }
    }

    fn has_verified_native_uv(&self, env: &ChildEnv) -> bool {
        let path_val = env_var(env, "PATH");
        self.native_uv_memo
            .lock()
            .ok()
            .is_some_and(|g| g.as_ref().is_some_and(|(p, _)| *p == path_val))
    }

    fn resolve_native_uv(&self, env: &ChildEnv) -> Option<NativeBinaryIdentity> {
        let path_val = env_var(env, "PATH");
        if let Ok(guard) = self.native_uv_memo.lock()
            && let Some((ref cached_path, Some(ref cached_id))) = *guard
            && *cached_path == path_val
            && stat_fingerprint(Path::new(&cached_id.canonical_path)).as_ref()
                == Some(&cached_id.stat)
        {
            return Some(cached_id.clone());
        }
        // Reuse an already-resolved `(resolved, canon)` path from `uv_path_memo`
        // for the same `PATH` so we never re-scan `$PATH` when upgrading from
        // a stat-cache lookup to a full `NativeBinaryIdentity`.
        let id = if let Some((resolved, canon)) = self.lookup_uv_paths_memo(&path_val)
            && !looks_like_shim_path(&resolved, &canon)
            && let Some((id, _, _)) =
                native_binary_identity_file_and_edges(&resolved, Some(&self.canon_cache))
        {
            id
        } else {
            let resolved = resolve_executable_path(&self.uv, env)?;
            let (id, _, _) =
                native_binary_identity_file_and_edges(&resolved, Some(&self.canon_cache))?;
            id
        };
        let canon = PathBuf::from(&id.canonical_path);
        self.canon_cache.seed_canonical(&canon);
        if let Ok(mut guard) = self.native_uv_memo.lock() {
            *guard = Some((path_val.clone(), Some(id.clone())));
        }
        if let Ok(mut pguard) = self.uv_path_memo.lock() {
            let needs_seed = pguard.as_ref().is_none_or(|(p, _, _)| *p != path_val);
            if needs_seed {
                *pguard = Some((path_val, canon.clone(), canon));
            }
        }
        Some(id)
    }

    fn lookup_uv_paths_memo(&self, path_val: &Option<OsString>) -> Option<(PathBuf, PathBuf)> {
        self.uv_path_memo.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .filter(|(p, _, _)| p == path_val)
                .map(|(_, r, c)| (r.clone(), c.clone()))
        })
    }

    fn resolve_uv_paths(&self, env: &ChildEnv) -> Option<(PathBuf, PathBuf)> {
        self.resolve_uv_paths_with_stat(env).map(|(r, c, _)| (r, c))
    }

    fn resolve_uv_paths_with_stat(
        &self,
        env: &ChildEnv,
    ) -> Option<(PathBuf, PathBuf, Option<StatFingerprint>)> {
        let path_val = env_var(env, "PATH");
        if let Some((r, c)) = self.lookup_uv_paths_memo(&path_val) {
            return Some((r, c, None));
        }
        let resolved = resolve_executable_path(&self.uv, env)?;
        let (canon, leaf_stat) = self
            .canon_cache
            .canonicalize_with_leaf_stat(&resolved)
            .ok()?;
        if looks_like_shim_path(&resolved, &canon) {
            return None;
        }
        if let Ok(mut guard) = self.uv_path_memo.lock() {
            *guard = Some((path_val, resolved.clone(), canon.clone()));
        }
        Some((resolved, canon, leaf_stat))
    }

    /// Use this plugin directory instead of looking it up.
    pub fn with_py_plugin(mut self, dir: impl Into<Utf8PathBuf>) -> Self {
        self.plugin = Some(dir.into());
        self.plugin_dir_memo = OnceLock::new();
        self
    }

    fn plugin_dir(&self) -> Result<Utf8PathBuf, AdapterError> {
        if let Some(cached) = self.plugin_dir_memo.get() {
            return Ok(cached.clone());
        }
        let dir = match &self.plugin {
            Some(p) if plugin_ok(p) => self.canon_cache.canonicalize_utf8(p)?,
            Some(p) => {
                return Err(AdapterError::NotFound(format!(
                    "{p} does not contain {PLUGIN_MODULE}/__init__.py"
                )));
            }
            None => find_py_plugin(&self.project_dir)?,
        };
        self.canon_cache.seed_canonical(dir.as_std_path());
        let _ = self.plugin_dir_memo.set(dir.clone());
        Ok(dir)
    }

    /// `uv run --locked --exact --no-env-file <args>` in the project dir with
    /// `env` applied, `PYTHONPATH` removed (callers set it when they need it)
    /// and bytecode written to (and read from) `pycache` only.
    fn uv_run(&self, env: &ChildEnv, pycache: &Utf8Path) -> Command {
        let mut c = Command::new(&self.uv);
        c.current_dir(&self.project_dir)
            .args(UV_RUN_ARGS)
            .stdin(Stdio::null());
        apply_env(&mut c, env);
        c.env_remove("PYTHONPATH")
            .env_remove("UV_ENV_FILE")
            .env("UV_NO_ENV_FILE", "1")
            .env("PYTHONPYCACHEPREFIX", pycache.as_str());
        c
    }

    fn not_installed(&self, e: std::io::Error) -> AdapterError {
        if e.kind() == std::io::ErrorKind::NotFound {
            AdapterError::NotFound(format!(
                "`{}` was not found: the pytest adapter needs uv (https://docs.astral.sh/uv/) on PATH, or {UV_ENV} naming it",
                self.uv.to_string_lossy()
            ))
        } else {
            AdapterError::Io(e)
        }
    }

    fn probe(&self, env: &ChildEnv) -> Result<EnvProbe, AdapterError> {
        let r = self
            .probe
            .get_or_init(|| self.run_probe(env).map_err(|e| e.to_string()));
        r.clone().map_err(|e| AdapterError::Parse {
            what: "python environment probe".into(),
            detail: e,
        })
    }

    /// The probe's command: `uv run python <script>` like every other
    /// command, except for bytecode. The probe imports only the standard
    /// library (no project source, no pytest), so it reads the bytecode the
    /// interpreter ships instead of compiling the standard library into a
    /// fresh `PYTHONPYCACHEPREFIX` (most of its time when it did): no
    /// prefix and nothing written (`PYTHONDONTWRITEBYTECODE`). Its output is
    /// the same either way; the bytecode it reads belongs to the interpreter
    /// and the environment uv manages, which the probe trusts like the
    /// interpreter itself.
    fn probe_cmd(&self, env: &ChildEnv, script: &Utf8Path) -> Command {
        let mut cmd = self.uv_run(env, Utf8Path::new(""));
        cmd.env_remove("PYTHONPYCACHEPREFIX")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("python")
            .arg(script.as_str());
        cmd
    }

    fn run_probe(&self, env: &ChildEnv) -> Result<EnvProbe, AdapterError> {
        let (git_root, probe_dir_presences) = self.git_root_with_presences();
        let raw_git_repo = self.raw_git_repo();
        let cache_enabled = !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE");
        let external_roots = PytestCacheRoots::resolve_lazy(
            &self.project_dir,
            &self.raw_project_dir,
            git_root.as_deref(),
            raw_git_repo,
            self.git_repo.get().and_then(|r| r.as_ref()),
            Some(Arc::clone(&self.canon_cache)),
            env,
        );
        let cur_stop = git_root.as_deref().unwrap_or(self.project_dir.as_path());
        let mut stat_key: Option<String> = None;

        // Warm fast path: when `$XDG_CACHE_HOME/vci/pytest-probe-stat-v1` exists,
        // probe it directly before touching `<git-common-dir>/vci`, `.git/commondir`,
        // or `$HOME/.cache/vci`.
        let mut checked_xdg_stat_dir: Option<Utf8PathBuf> = None;
        if cfg!(unix)
            && cache_enabled
            && let Some(xdg_stat_dir) =
                external_roots.explicit_xdg_existing_dir(PYTEST_PROBE_STAT_CACHE_BUCKET)
        {
            stat_key = self.probe_stat_lookup_key(env);
            if let Some(skey) = stat_key.as_deref()
                && let Some((probe, uv_config_clean)) = read_pytest_probe_stat_cache_with_stop_root(
                    std::slice::from_ref(&xdg_stat_dir),
                    skey,
                    cur_stop,
                    &self.uv,
                    env,
                    Some(&self.canon_cache),
                    Some(&|| self.resolve_uv_paths_with_stat(env)),
                    Some(&probe_dir_presences),
                )
            {
                self.record_verified_native_uv(env);
                if uv_config_clean {
                    self.record_uv_config_clean(env, cur_stop.to_owned());
                }
                return Ok(probe);
            }
            checked_xdg_stat_dir = Some(xdg_stat_dir);
        }

        // Cold or non-XDG path: resolve `git_repo` starting directly at `git_root`
        // (zero upward `.git` re-walk) and check remaining cache roots.
        let git_repo = self.git_repo();
        external_roots.attach_git_repo(git_repo);
        let (stat_dirs, existing_stat_dirs) = if cfg!(unix) && cache_enabled {
            external_roots.probe_dirs_split(PYTEST_PROBE_STAT_CACHE_BUCKET)
        } else {
            (Vec::new(), Vec::new())
        };
        let remaining_stat_dirs: Vec<Utf8PathBuf> = match checked_xdg_stat_dir.as_ref() {
            Some(done) => existing_stat_dirs
                .iter()
                .filter(|d| *d != done)
                .cloned()
                .collect(),
            None => existing_stat_dirs,
        };
        if !remaining_stat_dirs.is_empty() && stat_key.is_none() {
            stat_key = self.probe_stat_lookup_key(env);
        }
        if !remaining_stat_dirs.is_empty()
            && let Some(skey) = stat_key.as_deref()
            && let Some((probe, uv_config_clean)) = read_pytest_probe_stat_cache_with_stop_root(
                &remaining_stat_dirs,
                skey,
                cur_stop,
                &self.uv,
                env,
                Some(&self.canon_cache),
                Some(&|| self.resolve_uv_paths_with_stat(env)),
                Some(&probe_dir_presences),
            )
        {
            self.record_verified_native_uv(env);
            if uv_config_clean {
                let stop = git_repo
                    .map(|g| g.root.clone())
                    .unwrap_or_else(|| self.project_dir.clone());
                self.record_uv_config_clean(env, stop);
            }
            return Ok(probe);
        }

        let (portable_dirs, existing_portable_dirs, local_dirs, existing_local_dirs) =
            if cache_enabled {
                let (p_all, p_exist) =
                    external_roots.xdg_first_dirs_split(PYTEST_PROBE_CACHE_BUCKET);
                let (l_all, l_exist) = external_roots.probe_dirs_split(PYTEST_PROBE_CACHE_BUCKET);
                (p_all, p_exist, l_all, l_exist)
            } else {
                (Vec::new(), Vec::new(), Vec::new(), Vec::new())
            };
        let has_existing_probe_cache =
            !existing_portable_dirs.is_empty() || !existing_local_dirs.is_empty();

        let cache_keys = if has_existing_probe_cache {
            let keys = self.probe_cache_keys_with_git_and_presences(
                env,
                git_repo,
                raw_git_repo,
                Some(&probe_dir_presences),
            );
            if let Some(ref k) = keys {
                self.record_verified_native_uv(env);
                if k.uv_config_clean {
                    self.record_uv_config_clean(env, k.stop_root.clone());
                }
            }
            keys
        } else {
            None
        };
        if let Some(ref keys) = cache_keys {
            let hit = (!existing_portable_dirs.is_empty())
                .then(|| {
                    read_pytest_probe_cache_with_entry_and_canon(
                        &existing_portable_dirs,
                        &keys.portable_key,
                        &keys.venv_root,
                        true,
                        Some(&self.canon_cache),
                    )
                })
                .flatten()
                .or_else(|| {
                    (!existing_local_dirs.is_empty())
                        .then(|| {
                            read_pytest_probe_cache_with_entry_and_canon(
                                &existing_local_dirs,
                                &keys.local_key,
                                &keys.venv_root,
                                false,
                                Some(&self.canon_cache),
                            )
                        })
                        .flatten()
                });
            if let Some((probe, resolved, cache_path)) = hit {
                if let Some(skey) = stat_key.as_deref().or_else(|| {
                    (!stat_dirs.is_empty())
                        .then(|| self.probe_stat_lookup_key(env))
                        .flatten()
                        .as_deref()
                        .map(|_| "")
                }) {
                    let resolved_skey = if skey.is_empty() {
                        self.probe_stat_lookup_key(env)
                    } else {
                        Some(skey.to_owned())
                    };
                    if let Some(skey_str) = resolved_skey.as_deref()
                        && !stat_dirs.is_empty()
                    {
                        self.write_pytest_probe_stat_cache_from_entry(
                            &stat_dirs,
                            skey_str,
                            env,
                            &cache_path,
                            &resolved,
                            Some(&keys.uv_bin),
                            git_repo,
                            keys.input_stats.as_ref(),
                            keys.uv_config_clean,
                        );
                    }
                }
                return Ok(probe);
            }
        }

        // Overlap `uv_python_dir` resolution (fast-path or `uv python dir`
        // fallback) with the cold probe (pure-Rust direct `.venv` probe first,
        // falling back cleanly to `python -S vci_probe.py` or `uv run` only
        // when the pure-Rust path cannot prove parity).
        let deferred_probe_keys = cache_keys.is_none()
            && cache_enabled
            && (!portable_dirs.is_empty() || !local_dirs.is_empty());
        let cold_uv_bin = if cache_keys.is_none() {
            self.resolve_native_uv(env)
        } else {
            None
        };
        let known_uv_bin = cache_keys
            .as_ref()
            .map(|k| &k.uv_bin)
            .or(cold_uv_bin.as_ref());
        let preloaded_inputs = cache_keys
            .as_ref()
            .and_then(|k| k.preloaded_inputs.as_ref());
        type ColdProbeOutcome = (
            EnvProbe,
            String,
            Option<PytestProbeDeps>,
            Option<NativeBinaryIdentity>,
            Option<PrecomputedProbeWriteData>,
        );
        let run_cold_probe = |preloaded_pyproject: Option<LoadedPyproject>| -> Result<ColdProbeOutcome, AdapterError> {
            if let Some((probe, line, deps, py_bin, precomputed)) = self.try_direct_venv_probe_full(
                env,
                known_uv_bin,
                preloaded_inputs,
                &external_roots,
                Some(&probe_dir_presences),
                preloaded_pyproject,
            ) {
                return Ok((probe, line, Some(deps), py_bin, Some(precomputed)));
            }
            let tmp = tempfile::Builder::new().prefix("vci-probe-").tempdir()?;
            let script = utf8_tmp(&tmp)?.join("vci_probe.py");
            std::fs::write(&script, PROBE_SCRIPT)?;
            let mut cmd = self.probe_cmd(env, &script);
            let _s = vci_core::span!(info, "vci.adapter.tool", tool = "uv run python (probe)");
            match cmd.output().map_err(|e| self.not_installed(e)) {
                Err(e) => Err(e),
                Ok(out) if !out.status.success() => Err(AdapterError::Command {
                    cmd: describe(&cmd),
                    status: out.status.to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim_end().to_owned(),
                }),
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let line_opt = stdout
                        .lines()
                        .rev()
                        .find_map(|l| l.strip_prefix("VCI-PROBE "))
                        .map(str::to_owned);
                    match line_opt {
                        None => Err(AdapterError::Parse {
                            what: "python environment probe".into(),
                            detail: format!("no VCI-PROBE line in {stdout:?}"),
                        }),
                        Some(line) => {
                            let deps = stdout
                                .lines()
                                .rev()
                                .find_map(|l| l.strip_prefix("VCI-PROBE-DEPS "))
                                .and_then(|d| serde_json::from_str::<PytestProbeDeps>(d).ok());
                            parse_probe(&line).map(|p| (p, line, deps, None, None))
                        }
                    }
                }
            }
        };
        // Avoid spawning a worker thread when the pure-Rust `uv python dir`
        // fast path resolves inline (~0.02 ms); only overlap on a scoped
        // thread when we would otherwise shell out to `uv python dir`.
        let mut fast_uv_config_clean = false;
        let (probe_res, managed_dir) = if let Some((fast_managed, fast_pyproject)) = self
            .fast_path_uv_python_dir_with_presences(
                env,
                known_uv_bin,
                git_root.as_deref(),
                Some(&probe_dir_presences),
            ) {
            let stop = git_repo
                .map(|g| g.root.clone())
                .unwrap_or_else(|| self.project_dir.clone());
            self.record_uv_config_clean(env, stop);
            fast_uv_config_clean = true;
            (run_cold_probe(fast_pyproject), Some(fast_managed))
        } else {
            std::thread::scope(|s| {
                let uv_dir_handle = s.spawn(|| self.uv_python_dir_with_uv_bin(env, known_uv_bin));
                let res = run_cold_probe(None);
                let managed = uv_dir_handle.join().ok().flatten();
                (res, managed)
            })
        };
        self.store_uv_python_dir_memo(env, managed_dir);

        let (probe, line, deps_opt, py_bin, mut precomputed) = probe_res?;
        let deferred_direct = precomputed
            .as_mut()
            .and_then(|p| p.deferred_direct_venv.take());
        let has_probe_cache_write = (cache_keys.is_some() || deferred_probe_keys)
            && (!portable_dirs.is_empty() || !local_dirs.is_empty())
            && deps_opt.is_some();
        if deferred_direct.is_some() || has_probe_cache_write {
            let project_dir = self.project_dir.clone();
            let raw_project_dir = self.raw_project_dir.clone();
            let git_repo_owned = git_repo.cloned();
            let raw_git_repo_owned = raw_git_repo.cloned();
            let env_owned = env.clone();
            let uv_owned = self.uv.clone();
            let canon_cache = Arc::clone(&self.canon_cache);
            let config_dir_cache = Arc::clone(&self.config_dir_cache);
            let bg_dir_presences = probe_dir_presences;
            let probe_for_bg = (deferred_direct.is_some()
                || (has_probe_cache_write && line.is_empty()))
            .then(|| probe.clone());
            let bg_pyproject = deferred_probe_keys
                .then(|| self.snapshot_project_pyproject())
                .flatten();
            let bg_uv_lock = deferred_probe_keys
                .then(|| self.snapshot_project_uv_lock())
                .flatten();
            let bg_python_version = deferred_probe_keys
                .then(|| self.snapshot_project_python_version())
                .flatten();
            self.spawn_cache_write(move || {
                let config_lookup = |dir: &Utf8Path| {
                    bg_dir_presences
                        .get(dir)
                        .copied()
                        .or_else(|| lookup_config_dir_cached(&config_dir_cache, dir))
                };
                let resolved_keys = if has_probe_cache_write
                    && (!portable_dirs.is_empty() || !local_dirs.is_empty())
                    && deps_opt.is_some()
                {
                    cache_keys.or_else(|| {
                        let uv_bin = cold_uv_bin?;
                        let loaded_pyproject = bg_pyproject.or_else(|| {
                            let pyproject = project_dir.join("pyproject.toml");
                            let (bytes, stat) =
                                read_file_and_non_symlink_stat(pyproject.as_std_path()).ok()?;
                            let text = std::str::from_utf8(&bytes).ok()?;
                            let table: toml::Table = toml::from_str(text).ok()?;
                            Some(LoadedPyproject {
                                bytes,
                                stat,
                                table: Arc::new(table),
                            })
                        })?;
                        compute_probe_cache_keys_with_git(
                            &project_dir,
                            &raw_project_dir,
                            &env_owned,
                            git_repo_owned.as_ref(),
                            raw_git_repo_owned.as_ref(),
                            uv_bin,
                            loaded_pyproject,
                            bg_uv_lock,
                            bg_python_version,
                            Some(&config_lookup),
                            fast_uv_config_clean,
                        )
                    })
                } else {
                    None
                };
                let mut deferred_direct_venv_for_fallback = None;
                let mut direct_venv_meta_for_stat: Option<PytestStatDirectVenvMeta> = None;
                if let Some(def) = deferred_direct {
                    let mut wrote_embedded_base = false;
                    if let Some(mut elf_write) = def.python_elf_write {
                        if let Some(ref base_write) = def.base_interp_write
                            && let Some(ref probe_bg) = probe_for_bg
                            && let Some(base_entry) = build_base_interp_cache_entry(
                                probe_bg,
                                &base_write.deps,
                                &base_write.py_bin,
                                &def.venv.canon_venv,
                                Some(&base_write.dir_fps),
                            )
                        {
                            elf_write.entry.base_interp = Some(EmbeddedBaseInterpCacheEntry {
                                probe_script_sha256: hex::encode(probe_script_sha256()),
                                base_lib_dir: base_write.base_lib_dir.as_str().to_owned(),
                                entry: base_entry,
                            });
                            wrote_embedded_base = write_python_elf_cache(&elf_write);
                        } else {
                            let _ = write_python_elf_cache(&elf_write);
                        }
                    }
                    if !wrote_embedded_base
                        && let Some(base_write) = def.base_interp_write
                        && let Some(ref probe_bg) = probe_for_bg
                    {
                        write_base_interp_cache(
                            &base_write.base_dirs,
                            &base_write.bkey,
                            probe_bg,
                            &base_write.deps,
                            &base_write.py_bin,
                            &def.venv.canon_venv,
                            Some(&base_write.dir_fps),
                        );
                    }
                    if let Some(task) = def.direct_venv_task {
                        if cfg!(unix)
                            && let Some(ref lib_stat) = task.lib_dir_stat
                        {
                            direct_venv_meta_for_stat = Some(PytestStatDirectVenvMeta {
                                venv_raw_path: project_dir.join(".venv").into_string(),
                                canon_venv: def.venv.canon_venv.as_str().to_owned(),
                                bin_dir: def.venv.bin_dir.as_str().to_owned(),
                                py_exe: def.venv.py_exe.as_str().to_owned(),
                                pytest_script: def.venv.pytest_script.as_str().to_owned(),
                                pyvenv_home: def.venv.pyvenv_home.clone(),
                                base_lib_dir: def
                                    .venv
                                    .base_lib_dir
                                    .as_ref()
                                    .map(|p| p.as_str().to_owned()),
                                lib_dir_path: def.venv.canon_venv.join("lib").into_string(),
                                lib_dir_stat: lib_stat.clone(),
                                site_packages_path: def.venv.site_packages.as_str().to_owned(),
                            });
                        }
                        deferred_direct_venv_for_fallback = Some((task, def.venv));
                    }
                }
                let mut embedded_direct_venv_written = false;
                if has_probe_cache_write
                    && (!portable_dirs.is_empty() || !local_dirs.is_empty())
                    && let Some(deps) = deps_opt
                {
                    let resolved_line = if !line.is_empty() {
                        Some(line)
                    } else {
                        probe_for_bg.as_ref().and_then(format_pure_rust_probe_line)
                    };
                    if let Some(ref keys) = resolved_keys
                        && let Some(line_str) = resolved_line.as_deref()
                        && let Some((cache_path, resolved)) =
                            write_pytest_probe_cache_with_fallback_and_py_bin(
                                &portable_dirs,
                                &local_dirs,
                                keys,
                                line_str,
                                &deps,
                                py_bin.as_ref(),
                                precomputed.as_ref(),
                                Some(&canon_cache),
                            )
                        && !stat_dirs.is_empty()
                    {
                        let resolved_skey = stat_key.or_else(|| {
                            compute_probe_stat_lookup_key(&project_dir, &uv_owned, &env_owned)
                        });
                        if let Some(skey) = resolved_skey.as_deref() {
                            embedded_direct_venv_written =
                                write_pytest_probe_stat_cache_entry_for_project(
                                    &project_dir,
                                    &uv_owned,
                                    &stat_dirs,
                                    skey,
                                    &env_owned,
                                    &cache_path,
                                    &resolved,
                                    Some(&keys.uv_bin),
                                    git_repo_owned.as_ref(),
                                    keys.input_stats.as_ref(),
                                    keys.uv_config_clean,
                                    direct_venv_meta_for_stat.take(),
                                );
                        }
                    }
                }
                if !embedded_direct_venv_written
                    && let Some((mut task, venv)) = deferred_direct_venv_for_fallback
                {
                    if let Some(pre) = resolved_keys
                        .as_ref()
                        .and_then(|k| k.preloaded_inputs.as_ref())
                    {
                        if task.uv_lock_stat.is_none() {
                            task.uv_lock_stat = pre.uv_lock_stat.clone();
                        }
                        if task.optional_paths.is_none() {
                            task.optional_paths = pre.direct_venv_optional_paths.clone();
                        }
                    }
                    task.execute(
                        &project_dir,
                        git_repo_owned.as_ref(),
                        &env_owned,
                        &venv,
                        Some(&config_lookup),
                        fast_uv_config_clean,
                    );
                }
            });
        }
        Ok(probe)
    }

    fn direct_venv_pytest_cmd(
        &self,
        venv: &VerifiedDirectVenv,
        env: &ChildEnv,
        pycache: &Utf8Path,
        batch_script: Option<&Utf8Path>,
    ) -> Option<Command> {
        let new_path =
            prepend_path_dir(venv.bin_dir.as_std_path(), env_var(env, "PATH").as_deref())?;
        let mut cmd = if let Some(bs) = batch_script
            && !non_empty_env(env, "PYTEST_DEBUG")
        {
            let mut c = Command::new(venv.py_exe.as_str());
            c.arg(bs.as_str())
                .arg("--single")
                .arg(venv.bin_dir.as_str());
            c
        } else if cfg!(windows) {
            Command::new(venv.pytest_script.as_str())
        } else {
            let mut c = Command::new(venv.py_exe.as_str());
            c.arg(venv.pytest_script.as_str());
            c
        };
        cmd.current_dir(&self.project_dir).stdin(Stdio::null());
        apply_env(&mut cmd, env);
        cmd.env("PATH", new_path)
            .env("VIRTUAL_ENV", venv.canon_venv.as_str())
            .env_remove("PYTHONPATH")
            .env_remove("UV_ENV_FILE")
            .env("UV_NO_ENV_FILE", "1")
            .env("PYTHONPYCACHEPREFIX", pycache.as_str());
        Some(cmd)
    }

    fn run_one(
        &self,
        plugin: &Utf8Path,
        file: &str,
        env: &ChildEnv,
        pycache: &Utf8Path,
        direct: Option<&VerifiedDirectVenv>,
        skip_batch_precompile: bool,
    ) -> Result<OneRun, AdapterError> {
        let out_dir = tempfile::Builder::new().prefix("vci-out-").tempdir()?;
        let out_p = utf8_tmp(&out_dir)?;
        let batch_script = batch_script_for_plugin(plugin);
        let mut cmd = if let Some(venv) = direct
            && let Some(mut c) =
                self.direct_venv_pytest_cmd(venv, env, pycache, batch_script.as_deref())
        {
            if skip_batch_precompile {
                c.env("VCI_PYTEST_PRECOMPILE", "0");
            }
            c.args(["-p", PLUGIN_MODULE]).arg(file_arg(file));
            c
        } else if let Some(ref bs) = batch_script
            && !non_empty_env(env, "PYTEST_DEBUG")
        {
            let mut c = self.uv_run(env, pycache);
            c.arg("python")
                .arg(bs.as_str())
                .args(["--single", "", "-p", PLUGIN_MODULE])
                .arg(file_arg(file));
            c
        } else {
            let mut c = self.uv_run(env, pycache);
            c.args(["pytest", "-p", PLUGIN_MODULE]).arg(file_arg(file));
            c
        };
        cmd.env("PYTHONPATH", plugin.as_str())
            .env("VCI_OUT", out_p.as_str());
        let out = cmd.output().map_err(|e| self.not_installed(e))?;
        let mut log = format!(
            "vci: {} (exit {})\n",
            describe(&cmd),
            out.status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )
        .into_bytes();
        log.extend_from_slice(&out.stdout);
        log.extend_from_slice(&out.stderr);
        let files = parse_jsonl_dir(&out_p)?;
        Ok((out.status.code(), files, log))
    }

    /// `pytest <file>` without collection; output captured.
    fn run_one_plain(
        &self,
        file: &str,
        env: &ChildEnv,
        pycache: &Utf8Path,
        direct: Option<&VerifiedDirectVenv>,
        batch_script: Option<&Utf8Path>,
        skip_batch_precompile: bool,
    ) -> Result<OneRun, AdapterError> {
        let mut cmd = if let Some(venv) = direct
            && let Some(mut c) = self.direct_venv_pytest_cmd(venv, env, pycache, batch_script)
        {
            if skip_batch_precompile {
                c.env("VCI_PYTEST_PRECOMPILE", "0");
            }
            c.arg(file_arg(file));
            c
        } else if let Some(bs) = batch_script
            && !non_empty_env(env, "PYTEST_DEBUG")
        {
            let mut c = self.uv_run(env, pycache);
            c.arg("python")
                .arg(bs.as_str())
                .args(["--single", ""])
                .arg(file_arg(file));
            c
        } else {
            let mut c = self.uv_run(env, pycache);
            c.arg("pytest").arg(file_arg(file));
            c
        };
        let out = cmd.output().map_err(|e| self.not_installed(e))?;
        let mut log = format!(
            "vci: {} (exit {})\n",
            describe(&cmd),
            out.status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )
        .into_bytes();
        log.extend_from_slice(&out.stdout);
        log.extend_from_slice(&out.stderr);
        Ok((out.status.code(), vec![], log))
    }

    /// Boot the verified `.venv` interpreter and pytest built-ins once, then
    /// fork one isolated child process per file (up to `jobs` in parallel).
    /// Returns `None` on any setup/coordinator error so callers fall back
    /// cleanly to [`per_file_pytest`].
    #[cfg(unix)]
    fn run_batch_direct(
        &self,
        ctx: &DirectBatchCtx<'_>,
        files: &[String],
        jobs: usize,
        collect: bool,
    ) -> Option<Result<RunOutput, AdapterError>> {
        let venv = ctx.venv;
        let plugin = ctx.plugin;
        let env = ctx.env;
        let pycache = ctx.pycache;
        if files.len() < 2
            || non_empty_env(env, "PYTEST_DEBUG")
            || files.iter().any(|f| f.contains('\n') || f.contains('\r'))
        {
            return None;
        }
        let batch_script = plugin.join(PLUGIN_MODULE).join("_batch.py");
        if !batch_script.is_file() {
            return None;
        }
        let new_path =
            prepend_path_dir(venv.bin_dir.as_std_path(), env_var(env, "PATH").as_deref())?;
        let tmp = tempfile::Builder::new()
            .prefix("vci-py-batch-")
            .tempdir()
            .ok()?;
        let base = utf8_tmp(&tmp).ok()?;
        let out_root = base.join("out");
        let log_root = base.join("logs");
        if collect {
            std::fs::create_dir_all(&out_root).ok()?;
        }
        std::fs::create_dir_all(&log_root).ok()?;

        let cfg_path = base.join("batch.cfg");
        let mut cfg = String::new();
        cfg.push_str(venv.bin_dir.as_str());
        cfg.push('\n');
        if collect {
            cfg.push_str(out_root.as_str());
        }
        cfg.push('\n');
        cfg.push_str(log_root.as_str());
        cfg.push('\n');
        cfg.push_str(&jobs.min(files.len()).max(1).to_string());
        cfg.push('\n');
        for f in files {
            cfg.push_str(&file_arg(f));
            cfg.push('\n');
        }
        std::fs::write(&cfg_path, cfg).ok()?;

        let mut cmd = Command::new(venv.py_exe.as_str());
        cmd.current_dir(&self.project_dir)
            .arg(batch_script.as_str())
            .arg(cfg_path.as_str())
            .stdin(Stdio::null());
        apply_env(&mut cmd, env);
        cmd.env("PATH", new_path)
            .env("VIRTUAL_ENV", venv.canon_venv.as_str())
            .env_remove("PYTHONPATH")
            .env_remove("UV_ENV_FILE")
            .env("UV_NO_ENV_FILE", "1")
            .env("PYTHONPYCACHEPREFIX", pycache.as_str());
        if ctx.skip_batch_precompile {
            cmd.env("VCI_PYTEST_PRECOMPILE", "0");
        }
        if collect {
            cmd.env("PYTHONPATH", plugin.as_str());
        }

        let out = {
            let _s = vci_core::span!(
                info,
                "vci.adapter.tool",
                tool = "python (direct venv fork-batch)"
            );
            cmd.output().ok()?
        };
        if !out.status.success() {
            return None;
        }

        let res_text = std::fs::read_to_string(log_root.join("results.tsv")).ok()?;
        let mut codes: Vec<Option<Option<i32>>> = vec![None; files.len()];
        for line in res_text.lines() {
            let (idx_s, code_s) = line.split_once('\t')?;
            let idx: usize = idx_s.parse().ok()?;
            if idx >= files.len() {
                return None;
            }
            let code = if code_s == "signal" {
                None
            } else {
                Some(code_s.parse::<i32>().ok()?)
            };
            codes[idx] = Some(code);
        }
        if codes.iter().any(Option::is_none) {
            return None;
        }

        let mut exit = Some(0);
        let mut observed = Vec::new();
        for (i, file) in files.iter().enumerate() {
            let raw_code = codes[i].unwrap();
            let norm_code = if raw_code == Some(NO_TESTS_COLLECTED) {
                Some(0)
            } else {
                raw_code
            };
            let code_label = raw_code.map_or_else(|| "signal".to_owned(), |c| c.to_string());
            let mut log = format!(
                "vci: {} {} (exit {code_label})\n",
                venv.pytest_script,
                file_arg(file)
            )
            .into_bytes();
            if let Ok(bytes) = std::fs::read(log_root.join(format!("{i}.log"))) {
                log.extend_from_slice(&bytes);
            }
            let _ = std::io::stderr().write_all(&log);

            match norm_code {
                Some(0) => {}
                None => exit = None,
                Some(c) => {
                    if exit == Some(0) {
                        exit = Some(c);
                    }
                }
            }
            if collect {
                match parse_jsonl_dir(&out_root.join(format!("u{i}"))) {
                    Ok(obs) => observed.extend(obs),
                    Err(e) => return Some(Err(e)),
                }
            }
        }
        Some(Ok(RunOutput {
            exit_code: exit,
            files: observed,
        }))
    }

    fn uv_python_dir_memo_key(&self, env: &ChildEnv) -> String {
        let mut h = Sha256::new();
        h.update(b"vci-uv-dir-memo-v1\0");
        let uv_bytes = os_bytes(&self.uv);
        h.update((uv_bytes.len() as u64).to_le_bytes());
        h.update(&uv_bytes);
        h.update(b"\0");
        hash_pytest_probe_env(&mut h, env);
        hash_env_matching(&mut h, env, |k| {
            matches!(
                k,
                "APPDATA" | "LOCALAPPDATA" | "USERPROFILE" | "XDG_CONFIG_DIRS"
            )
        });
        hex::encode(h.finalize())
    }

    fn store_uv_python_dir_memo(&self, env: &ChildEnv, dir: Option<String>) {
        let key = self.uv_python_dir_memo_key(env);
        if let Ok(mut guard) = self.uv_python_dir_memo.lock() {
            *guard = Some((key, dir));
        }
    }

    fn lookup_uv_python_dir_memo(&self, env: &ChildEnv) -> Option<Option<String>> {
        let key = self.uv_python_dir_memo_key(env);
        let guard = self.uv_python_dir_memo.lock().ok()?;
        guard
            .as_ref()
            .and_then(|(k, v)| (k == &key).then(|| v.clone()))
    }

    /// Fail-closed no-spawn fast-path for `uv python dir` on Unix when standard
    /// `$UV_PYTHON_INSTALL_DIR`, `$XDG_DATA_HOME/uv/python`, or
    /// `$HOME/.local/share/uv/python` applies and no `uv.toml` or
    /// `pyproject.toml` `python-install-dir` override can take effect. Returns
    /// `None` on any config file, override, custom `VCI_UV`, non-native `uv`,
    /// or missing candidate directory so callers fall back to `uv python dir`.
    fn fast_path_uv_python_dir(
        &self,
        env: &ChildEnv,
        known_uv_bin: Option<&NativeBinaryIdentity>,
    ) -> Option<String> {
        self.fast_path_uv_python_dir_with_presences(env, known_uv_bin, None, None)
            .map(|(dir, _)| dir)
    }

    fn fast_path_uv_python_dir_with_presences(
        &self,
        env: &ChildEnv,
        known_uv_bin: Option<&NativeBinaryIdentity>,
        known_git_root: Option<&Utf8Path>,
        dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
    ) -> Option<(String, Option<LoadedPyproject>)> {
        if !cfg!(unix) || self.uv != OsStr::new("uv") || self.raw_project_dir != self.project_dir {
            return None;
        }
        if known_uv_bin.is_none() && !self.has_verified_native_uv(env) {
            let _uv_bin = self.resolve_native_uv(env)?;
        }

        // In uv, `UV_PYTHON_INSTALL_DIR` takes precedence over config files.
        if let Some(install_dir) = env_var(env, "UV_PYTHON_INSTALL_DIR").filter(|v| !v.is_empty()) {
            let s = install_dir.to_str()?;
            let p = Path::new(s);
            if p.is_absolute()
                && !s.starts_with('~')
                && !p
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                && p.is_dir()
            {
                return Some((s.to_owned(), None));
            }
            return None;
        }

        if non_empty_env(env, "UV_CONFIG_FILE") {
            return None;
        }

        let is_absent = |p: &Path| -> bool {
            matches!(
                std::fs::symlink_metadata(p),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
        };

        if !is_absent(Path::new("/etc/uv/uv.toml")) {
            return None;
        }
        #[cfg(target_os = "macos")]
        {
            if !is_absent(Path::new("/Library/Application Support/uv/uv.toml")) {
                return None;
            }
            if let Some(home) = env_var(env, "HOME").filter(|v| !v.is_empty())
                && !is_absent(
                    &PathBuf::from(home)
                        .join("Library")
                        .join("Application Support")
                        .join("uv")
                        .join("uv.toml"),
                )
            {
                return None;
            }
        }
        match env_var(env, "XDG_CONFIG_DIRS").filter(|v| !v.is_empty()) {
            Some(dirs) => {
                for dir in std::env::split_paths(&dirs) {
                    if !dir.as_os_str().is_empty() && !is_absent(&dir.join("uv").join("uv.toml")) {
                        return None;
                    }
                }
            }
            None => {
                if !is_absent(Path::new("/etc/xdg/uv/uv.toml")) {
                    return None;
                }
            }
        }
        let clean_stop = self.lookup_uv_config_clean_stop_root(env);
        if clean_stop.is_none() {
            if let Some(xdg_cfg) = env_var(env, "XDG_CONFIG_HOME").filter(|v| !v.is_empty())
                && !is_absent(&PathBuf::from(xdg_cfg).join("uv").join("uv.toml"))
            {
                return None;
            }
            if let Some(home) = env_var(env, "HOME").filter(|v| !v.is_empty())
                && !is_absent(
                    &PathBuf::from(home)
                        .join(".config")
                        .join("uv")
                        .join("uv.toml"),
                )
            {
                return None;
            }
        }

        let repo_root = known_git_root
            .or_else(|| self.git_root())
            .unwrap_or(self.project_dir.as_path());
        let mut loaded_project_pyproject: Option<LoadedPyproject> = None;
        for dir in self.project_dir.ancestors() {
            if clean_stop
                .as_deref()
                .is_some_and(|stop| dir.starts_with(stop))
            {
                continue;
            }
            // Only scan config dirs inside the repository tree (which are small
            // and shared with `list_test_files` / `collect_direct_venv_optional_paths`).
            // Ancestors strictly above `repo_root` (e.g. `/tmp`, `/home`, `/`)
            // are checked with 2 direct `symlink_metadata` calls instead of `read_dir`.
            let dir_pres = if let Some(hit) = dir_presences.and_then(|m| m.get(dir).copied()) {
                Some(hit)
            } else if dir.starts_with(repo_root) {
                self.lookup_config_dir(dir)
            } else {
                None
            };
            if let Some(pres) = dir_pres {
                if pres.get("uv.toml").is_some() {
                    return None;
                }
                match pres.get("pyproject.toml") {
                    None => continue,
                    Some(ConfigEntryPresence::Dir | ConfigEntryPresence::SymlinkOrOther) => {
                        return None;
                    }
                    Some(ConfigEntryPresence::RegularFile) => {
                        if dir == self.project_dir.as_path() {
                            let loaded = self.load_project_pyproject().ok()?;
                            if loaded
                                .bytes
                                .windows("python-install-dir".len())
                                .any(|w| w == b"python-install-dir")
                            {
                                return None;
                            }
                            loaded_project_pyproject = Some(loaded);
                            continue;
                        }
                    }
                }
            } else if !is_absent(dir.join("uv.toml").as_std_path()) {
                return None;
            }
            let pyproj = dir.join("pyproject.toml");
            match std::fs::symlink_metadata(pyproj.as_std_path()) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
                    let bytes = std::fs::read(pyproj.as_std_path()).ok()?;
                    if bytes
                        .windows("python-install-dir".len())
                        .any(|w| w == b"python-install-dir")
                    {
                        return None;
                    }
                }
                _ => return None,
            }
        }

        let candidate =
            if let Some(xdg_data) = env_var(env, "XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                let p = PathBuf::from(xdg_data);
                if !p.is_absolute() {
                    return None;
                }
                p.join("uv").join("python")
            } else {
                let home = env_var(env, "HOME").filter(|v| !v.is_empty())?;
                let p = PathBuf::from(home);
                if !p.is_absolute() {
                    return None;
                }
                p.join(".local").join("share").join("uv").join("python")
            };

        let is_dir = match self.canon_cache.canonicalize_with_leaf_stat(&candidate) {
            Ok((canon_cand, leaf_stat)) => {
                if self.canon_cache.is_known_real_dir(&canon_cand) {
                    true
                } else {
                    #[cfg(unix)]
                    #[allow(clippy::unnecessary_cast)]
                    let stat_is_dir = leaf_stat.as_ref().is_some_and(|st| {
                        (st.mode & (libc::S_IFMT as u32)) == (libc::S_IFDIR as u32)
                    });
                    #[cfg(not(unix))]
                    let stat_is_dir = false;
                    stat_is_dir || canon_cand.is_dir()
                }
            }
            Err(_) => false,
        };
        if !is_dir {
            return None;
        }
        candidate
            .to_str()
            .map(|s| (s.to_owned(), loaded_project_pyproject))
    }

    /// Resolve `uv python dir` with a fail-closed standard-path fast-path and
    /// stat-validated / portable XDG-first caches stored outside the repo so
    /// cold, warm, and fresh-clone `vci plan` and `vci run` avoid spawning a
    /// `uv` subprocess just to check whether the interpreter is uv-managed.
    fn uv_python_dir(&self, env: &ChildEnv) -> Option<String> {
        self.uv_python_dir_with_uv_bin(env, None)
    }

    fn uv_python_dir_with_uv_bin(
        &self,
        env: &ChildEnv,
        known_uv_bin: Option<&NativeBinaryIdentity>,
    ) -> Option<String> {
        if let Some(dir) = self.fast_path_uv_python_dir(env, known_uv_bin) {
            return Some(dir);
        }

        let git_repo = self.git_repo();
        let raw_git_repo = self.raw_git_repo();
        let cache_key = self.uv_python_dir_cache_key(env);
        let cache_dirs = if cache_key.is_some() {
            probe_cache_dirs_with_git(
                &self.project_dir,
                &self.raw_project_dir,
                git_repo,
                raw_git_repo,
                env,
                PYTEST_PROBE_STAT_CACHE_BUCKET,
            )
        } else {
            Vec::new()
        };
        if let Some(key) = cache_key.as_deref()
            && !cache_dirs.is_empty()
            && let Some(dir) = read_uv_python_dir_cache_with_git(
                &cache_dirs,
                key,
                &self.project_dir,
                git_repo,
                &self.uv,
                env,
                Some(&self.canon_cache),
                Some(&|| self.resolve_uv_paths(env)),
            )
        {
            return Some(dir);
        }

        let portable_key_and_roots = self.uv_python_dir_portable_key_with_uv(env, known_uv_bin);
        let portable_dirs = if portable_key_and_roots.is_some() {
            pytest_xdg_cache_dirs_with_git(
                &self.project_dir,
                &self.raw_project_dir,
                git_repo,
                raw_git_repo,
                env,
                PYTEST_UV_DIR_CACHE_BUCKET,
            )
        } else {
            Vec::new()
        };
        if let Some((ref pkey, _, ref pre_stats)) = portable_key_and_roots
            && !portable_dirs.is_empty()
            && let Some(dir) = read_checked_cache::<String>(&portable_dirs, pkey)
            && !dir.is_empty()
        {
            if let Some(key) = cache_key.as_deref()
                && !cache_dirs.is_empty()
            {
                self.write_uv_python_dir_cache_with_uv(
                    &cache_dirs,
                    key,
                    env,
                    &dir,
                    known_uv_bin,
                    pre_stats.as_ref(),
                );
            }
            return Some(dir);
        }

        let mut cmd = Command::new(&self.uv);
        cmd.current_dir(&self.project_dir)
            .args(["python", "dir"])
            .stdin(Stdio::null());
        apply_env(&mut cmd, env);
        let managed_dir = cmd
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())?;

        if let Some((ref pkey, ref repo_roots, _)) = portable_key_and_roots
            && !portable_dirs.is_empty()
            && !path_inside_any_roots(Path::new(&managed_dir), repo_roots)
        {
            write_checked_cache(&portable_dirs, pkey, &managed_dir);
        }
        if let Some(key) = cache_key.as_deref()
            && !cache_dirs.is_empty()
        {
            self.write_uv_python_dir_cache_with_uv(
                &cache_dirs,
                key,
                env,
                &managed_dir,
                known_uv_bin,
                portable_key_and_roots
                    .as_ref()
                    .and_then(|(_, _, stats)| stats.as_ref()),
            );
        }
        Some(managed_dir)
    }

    #[allow(clippy::type_complexity)]
    fn uv_python_dir_portable_key_with_uv(
        &self,
        env: &ChildEnv,
        known_uv_bin: Option<&NativeBinaryIdentity>,
    ) -> Option<(
        String,
        Vec<Utf8PathBuf>,
        Option<(String, OptionalPathStats)>,
    )> {
        if probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE") {
            return None;
        }
        let owned_uv_bin;
        let uv_bin = match known_uv_bin {
            Some(b) => b,
            None => {
                owned_uv_bin = self.resolve_native_uv(env)?;
                &owned_uv_bin
            }
        };
        let (stop_root, repo_roots) =
            self.repo_stop_and_roots_with_git(self.git_repo(), self.raw_git_repo());
        if path_inside_any_roots(Path::new(&uv_bin.canonical_path), &repo_roots) {
            return None;
        }

        let mut h = Sha256::new();
        h.update(b"vci-uv-python-dir-portable-v1\0");
        h.update(std::env::consts::OS.as_bytes());
        h.update(b"\0");
        h.update(std::env::consts::ARCH.as_bytes());
        h.update(b"\0");
        uv_bin.hash_into(&mut h);

        let mut stats_ok = cfg!(unix);
        let mut config_stats: OptionalPathStats = Vec::with_capacity(12);

        for (depth, dir) in self.project_dir.ancestors().enumerate() {
            let dir_presence = self.lookup_config_dir(dir);
            for name in ["pyproject.toml", "uv.toml"] {
                let p = dir.join(name);
                let absent = dir_presence
                    .as_ref()
                    .is_some_and(|pr| pr.get(name).is_none());
                if absent {
                    if stats_ok {
                        config_stats.push((p.to_string(), None));
                    }
                    let tag = format!("ancestor:{depth}:{name}");
                    h.update(tag.as_bytes());
                    h.update(b"\0A\0");
                    continue;
                }
                match read_file_and_non_symlink_stat(p.as_std_path()) {
                    Ok((bytes, st_opt)) => {
                        // A project/ancestor config setting `python-install-dir`
                        // could use a clone-relative path; fail closed.
                        if bytes
                            .windows("python-install-dir".len())
                            .any(|w| w == b"python-install-dir")
                        {
                            return None;
                        }
                        if stats_ok {
                            if let Some(st) = st_opt {
                                config_stats.push((p.to_string(), Some(st)));
                            } else {
                                stats_ok = false;
                            }
                        }
                        let tag = format!("ancestor:{depth}:{name}");
                        h.update(tag.as_bytes());
                        h.update(b"\0F");
                        h.update((bytes.len() as u64).to_le_bytes());
                        h.update(&bytes);
                        h.update(b"\0");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if stats_ok {
                            config_stats.push((p.to_string(), None));
                        }
                        let tag = format!("ancestor:{depth}:{name}");
                        h.update(tag.as_bytes());
                        h.update(b"\0A\0");
                    }
                    Err(_) => return None,
                }
            }
            if dir == stop_root.as_path() {
                break;
            }
        }
        let mut hash_and_stat_opt = |label: &str, path: &Path| -> Option<()> {
            h.update(label.as_bytes());
            h.update(b"\0");
            match read_file_and_non_symlink_stat(path) {
                Ok((bytes, st_opt)) => {
                    h.update(b"F");
                    h.update((bytes.len() as u64).to_le_bytes());
                    h.update(&bytes);
                    h.update(b"\0");
                    if stats_ok {
                        if let Some(st) = st_opt {
                            config_stats.push((path.to_string_lossy().into_owned(), Some(st)));
                        } else {
                            stats_ok = false;
                        }
                    }
                    Some(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    h.update(b"A\0");
                    if stats_ok {
                        config_stats.push((path.to_string_lossy().into_owned(), None));
                    }
                    Some(())
                }
                Err(_) => None,
            }
        };
        if let Some(cfg) = env_var(env, "UV_CONFIG_FILE")
            && !cfg.is_empty()
        {
            hash_and_stat_opt("UV_CONFIG_FILE", Path::new(&cfg))?;
        }
        if let Some(xdg_cfg) = env_var(env, "XDG_CONFIG_HOME")
            && !xdg_cfg.is_empty()
        {
            let p = PathBuf::from(xdg_cfg).join("uv").join("uv.toml");
            hash_and_stat_opt("xdg/uv.toml", &p)?;
        }
        if let Some(home) = env_var(env, "HOME")
            && !home.is_empty()
        {
            let p = PathBuf::from(home)
                .join(".config")
                .join("uv")
                .join("uv.toml");
            hash_and_stat_opt("home/uv.toml", &p)?;
        }
        hash_pytest_probe_env(&mut h, env);
        hash_env_matching(&mut h, env, |k| {
            matches!(k, "APPDATA" | "LOCALAPPDATA" | "USERPROFILE")
        });
        let recorded_stats = stats_ok.then(|| (stop_root.to_string(), config_stats));
        Some((hex::encode(h.finalize()), repo_roots, recorded_stats))
    }

    fn uv_python_dir_cache_key(&self, env: &ChildEnv) -> Option<String> {
        if !cfg!(unix) || probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE") {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"vci-uv-python-dir-v1\0");
        h.update(std::env::consts::OS.as_bytes());
        h.update(b"\0");
        h.update(std::env::consts::ARCH.as_bytes());
        h.update(b"\0");
        h.update(self.project_dir.as_str().as_bytes());
        h.update(b"\0");
        let uv_bytes = os_bytes(&self.uv);
        h.update((uv_bytes.len() as u64).to_le_bytes());
        h.update(&uv_bytes);
        h.update(b"\0");
        hash_pytest_probe_env(&mut h, env);
        hash_env_matching(&mut h, env, |k| {
            matches!(k, "APPDATA" | "LOCALAPPDATA" | "USERPROFILE")
        });
        Some(hex::encode(h.finalize()))
    }

    fn collect_uv_config_stats(&self, env: &ChildEnv) -> Option<(String, OptionalPathStats)> {
        let mut out: OptionalPathStats = Vec::new();
        let push_optional = |out: &mut OptionalPathStats, path: &Path| -> Option<()> {
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_symlink() => None,
                Ok(m) => {
                    let st = stat_fingerprint_from_meta(&m);
                    out.push((path.to_string_lossy().into_owned(), Some(st)));
                    Some(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    out.push((path.to_string_lossy().into_owned(), None));
                    Some(())
                }
                Err(_) => None,
            }
        };
        let git_repo = self.git_repo();
        let stop_root = git_repo
            .map(|g| g.root.as_path())
            .unwrap_or(self.project_dir.as_path());
        for dir in self.project_dir.ancestors() {
            let dir_presence = self.lookup_config_dir(dir);
            for name in ["pyproject.toml", "uv.toml"] {
                let p = dir.join(name);
                if dir_presence
                    .as_ref()
                    .is_some_and(|pr| pr.get(name).is_none())
                {
                    out.push((p.to_string(), None));
                } else {
                    push_optional(&mut out, p.as_std_path())?;
                }
            }
            if dir == stop_root {
                break;
            }
        }
        if let Some(cfg) = env_var(env, "UV_CONFIG_FILE")
            && !cfg.is_empty()
        {
            push_optional(&mut out, Path::new(&cfg))?;
        }
        if let Some(xdg_cfg) = env_var(env, "XDG_CONFIG_HOME")
            && !xdg_cfg.is_empty()
        {
            let p = PathBuf::from(xdg_cfg).join("uv").join("uv.toml");
            push_optional(&mut out, &p)?;
        }
        if let Some(home) = env_var(env, "HOME")
            && !home.is_empty()
        {
            let p = PathBuf::from(home)
                .join(".config")
                .join("uv")
                .join("uv.toml");
            push_optional(&mut out, &p)?;
        }
        Some((stop_root.to_string(), out))
    }

    #[cfg(test)]
    fn write_uv_python_dir_cache(
        &self,
        dirs: &[Utf8PathBuf],
        key: &str,
        env: &ChildEnv,
        managed_dir: &str,
    ) {
        self.write_uv_python_dir_cache_with_uv(dirs, key, env, managed_dir, None, None);
    }

    fn write_uv_python_dir_cache_with_uv(
        &self,
        dirs: &[Utf8PathBuf],
        key: &str,
        env: &ChildEnv,
        managed_dir: &str,
        known_uv_bin: Option<&NativeBinaryIdentity>,
        known_config_stats: Option<&(String, OptionalPathStats)>,
    ) {
        if !cfg!(unix) {
            return;
        }
        let owned_uv_bin;
        let uv_bin = match known_uv_bin {
            Some(b) => b,
            None => {
                let Some(b) = self.resolve_native_uv(env) else {
                    return;
                };
                owned_uv_bin = b;
                &owned_uv_bin
            }
        };
        let owned_stats;
        let (stop_root, config_stats) = match known_config_stats {
            Some((sr, cs)) => (sr.as_str(), cs.as_slice()),
            None => {
                let Some(pair) = self.collect_uv_config_stats(env) else {
                    return;
                };
                owned_stats = pair;
                (owned_stats.0.as_str(), owned_stats.1.as_slice())
            }
        };
        let Some(now) = current_unix_time() else {
            return;
        };
        if !stat_is_stable_for_cache(&uv_bin.stat, now)
            || config_stats
                .iter()
                .filter_map(|(_, st)| st.as_ref())
                .any(|st| !stat_is_stable_for_cache(st, now))
        {
            return;
        }
        let entry = UvPythonDirCacheEntry {
            stop_root: stop_root.to_owned(),
            uv_canonical_path: uv_bin.canonical_path.clone(),
            uv_stat: uv_bin.stat.clone(),
            config_stats: config_stats.to_vec(),
            managed_dir: managed_dir.to_owned(),
        };
        write_checked_cache(dirs, key, &entry);
    }

    /// Warnings about the interpreter (printed by `vci run`).
    fn interpreter_warnings(&self, env: &ChildEnv) -> Vec<String> {
        let Ok(p) = self.probe(env) else {
            return vec![];
        };
        let managed_dir = match self.lookup_uv_python_dir_memo(env) {
            Some(d) => d,
            None => self.uv_python_dir(env),
        };
        let canon = |s: &str| {
            self.canon_cache
                .canonicalize_utf8(Utf8Path::new(s))
                .unwrap_or_else(|_| Utf8PathBuf::from(s))
        };
        let managed = managed_dir
            .as_deref()
            .is_some_and(|d| canon(&p.base_prefix).starts_with(canon(d)));
        if managed {
            return vec![];
        }
        vec![format!(
            "the interpreter ({}, Python {}) is not a uv-managed Python. CI runners (e.g. GitHub's ubuntu-latest with setup-uv) use uv's python-build-standalone builds, and attestations only match the same Python patch version and bundled libraries ({}). Attest with a managed interpreter whose exact version uv also provides for the CI platform: `uv python install <version>`, pin it in .python-version, and set UV_PYTHON_PREFERENCE=only-managed.",
            p.base_prefix, p.versions.python, p.versions.python_libs
        )]
    }
}

/// Run `one` for every file, at most [`pytest_jobs`] at a time, writing
/// each process's output to stderr as one block when it ends. The exit
/// code is 0 only if every process exited 0.
pub(crate) fn per_file<F>(files: &[String], one: F) -> Result<RunOutput, AdapterError>
where
    F: Fn(&str) -> Result<OneRun, AdapterError> + Sync,
{
    per_file_jobs(files, pytest_jobs(), one)
}

/// pytest's exit code when it collected no test.
const NO_TESTS_COLLECTED: i32 = 5;

/// [`per_file`] for pytest processes: a process that collected no test (5:
/// a listed file without a test, or whose tests `-k`/`-m` in addopts all
/// deselect) counts as passing, as such a file does in a whole-suite
/// `pytest` run that collects tests from other files. Always, even when no
/// process collected a test: such a file is never attested (no test ran), so
/// once every other file is attested it is all `vci ci` runs, and a run
/// whose other files are attested is not one that collected nothing.
fn per_file_pytest<F>(files: &[String], one: F) -> Result<RunOutput, AdapterError>
where
    F: Fn(&str) -> Result<OneRun, AdapterError> + Sync,
{
    per_file(files, |f| {
        let (code, obs, log) = one(f)?;
        if code == Some(NO_TESTS_COLLECTED) {
            return Ok((Some(0), obs, log));
        }
        Ok((code, obs, log))
    })
}

/// [`per_file`] with at most `jobs` processes at a time.
pub(crate) fn per_file_jobs<F>(
    files: &[String],
    jobs: usize,
    one: F,
) -> Result<RunOutput, AdapterError>
where
    F: Fn(&str) -> Result<OneRun, AdapterError> + Sync,
{
    let jobs = jobs.min(files.len()).max(1);
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Result<OneRun, AdapterError>)>> = Mutex::new(Vec::new());
    let stderr_lock = Mutex::new(());
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(file) = files.get(i) else { break };
                    let r = one(file);
                    if let Ok((_, _, log)) = &r {
                        let _g = stderr_lock.lock().unwrap_or_else(|p| p.into_inner());
                        let _ = std::io::stderr().write_all(log);
                    }
                    results
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .push((i, r));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(|p| p.into_inner());
    results.sort_by_key(|(i, _)| *i);
    let mut exit = Some(0);
    let mut observed = Vec::new();
    for (_, r) in results {
        let (code, obs, _) = r?;
        match code {
            Some(0) => {}
            None => exit = None,
            Some(c) => {
                if exit == Some(0) {
                    exit = Some(c);
                }
            }
        }
        observed.extend(obs);
    }
    Ok(RunOutput {
        exit_code: exit,
        files: observed,
    })
}

/// A test file argument that pytest cannot mistake for an option.
fn file_arg(file: &str) -> String {
    if file.starts_with('-') {
        format!("./{file}")
    } else {
        file.to_owned()
    }
}

fn parse_probe(line: &str) -> Result<EnvProbe, AdapterError> {
    let bad = |d: String| AdapterError::Parse {
        what: "python environment probe".into(),
        detail: d,
    };
    let v: Value = serde_json::from_str(line).map_err(|e| bad(e.to_string()))?;
    let s = |k: &str| -> Result<String, AdapterError> {
        v.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| bad(format!("missing {k}")))
    };
    let mut dists = BTreeMap::new();
    for (name, vers) in v
        .get("dists")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("missing dists".into()))?
    {
        let vers: Vec<String> = vers
            .as_array()
            .ok_or_else(|| bad(format!("dists.{name}")))?
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect();
        dists.insert(name.clone(), vers);
    }
    let mut python_dists: Vec<String> = dists
        .iter()
        .flat_map(|(n, vs)| vs.iter().map(move |v| format!("{n}=={v}")))
        .collect();
    python_dists.sort();
    let opt = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Ok(EnvProbe {
        versions: ToolVersions {
            runner: s("pytest")?,
            python: s("python")?,
            implementation: s("implementation")?,
            python_libs: s("libs")?,
            python_dists,
            ..Default::default()
        },
        dists,
        base_prefix: opt("basePrefix"),
        prefix: opt("prefix"),
        exec_prefix: opt("execPrefix"),
        executable: opt("executable"),
        cache_tag: opt("cacheTag"),
    })
}

/// Directory passed to Python as `PYTHONPYCACHEPREFIX` for one run.
#[derive(Debug)]
enum PycacheDir {
    /// Persistent cache strictly outside the repo working tree (with the
    /// repo subtree purged before workers start).
    Persistent(Utf8PathBuf),
    /// Ephemeral fallback when no persistent cache directory is usable.
    Temp {
        _guard: tempfile::TempDir,
        path: Utf8PathBuf,
    },
}

impl PycacheDir {
    fn path(&self) -> &Utf8Path {
        match self {
            Self::Persistent(p) => p,
            Self::Temp { path, .. } => path,
        }
    }

    fn fresh_temp() -> Result<Self, AdapterError> {
        let guard = tempfile::Builder::new().prefix("vci-pyc-").tempdir()?;
        let path = utf8_tmp(&guard)?;
        Ok(Self::Temp {
            _guard: guard,
            path,
        })
    }
}

/// User-level cache base directory (`$XDG_CACHE_HOME`, else `$HOME/.cache` on
/// Unix or `$LOCALAPPDATA` on Windows). Relative paths are ignored per the XDG
/// Base Directory Specification.
fn xdg_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    if let Some(v) = env_var(env, "XDG_CACHE_HOME")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p);
    }
    #[cfg(windows)]
    if let Some(v) = env_var(env, "LOCALAPPDATA")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p);
    }
    if let Some(v) = env_var(env, "HOME")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p.join(".cache"));
    }
    None
}

fn sanitize_key_part(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Normalize an interpreter/virtualenv path for [`pycache_key_for_roots`]:
/// paths inside `repo_roots` are keyed relative to the outermost repo root
/// (`repo-rel:<rel>`) so fresh clones of the same repository share compiled
/// stdlib and third-party bytecode while sibling virtualenvs in a monorepo
/// (`projA/.venv` vs `projB/.venv`) remain disjoint.
fn normalize_pycache_path(raw: &str, repo_roots: &[Utf8PathBuf]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return format!("rel:{raw}");
    }
    let pruned = prune_descendants(repo_roots.to_vec());
    let mut best: Option<String> = None;
    for root in &pruned {
        if let Ok(rel) = p.strip_prefix(root.as_std_path()) {
            let norm = rel
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if best.as_ref().is_none_or(|prev| norm.len() < prev.len()) {
                best = Some(norm);
            }
        }
    }
    if let Some(rel) = best {
        format!("repo-rel:{rel}")
    } else {
        format!("abs:{raw}")
    }
}

/// Collision-free cache directory key for one interpreter + virtualenv.
///
/// Keying by implementation, Python version, cache tag, executable, base
/// prefix, and virtualenv prefix guarantees that distinct interpreters never
/// collide and distinct project virtualenvs in a monorepo never purge each
/// other's bytecode, while normalizing repo-internal prefixes relative to the
/// outermost repo root lets fresh clones share stdlib/plugin bytecode.
fn pycache_key_for_roots(probe: &EnvProbe, repo_roots: &[Utf8PathBuf]) -> String {
    let exe = normalize_pycache_path(&probe.executable, repo_roots);
    let base_prefix = normalize_pycache_path(&probe.base_prefix, repo_roots);
    let prefix = normalize_pycache_path(&probe.prefix, repo_roots);
    let exec_prefix = normalize_pycache_path(&probe.exec_prefix, repo_roots);
    let mut h = Sha256::new();
    for field in [
        probe.versions.implementation.as_str(),
        probe.versions.python.as_str(),
        probe.cache_tag.as_str(),
        exe.as_str(),
        base_prefix.as_str(),
        prefix.as_str(),
        exec_prefix.as_str(),
    ] {
        h.update(field.as_bytes());
        h.update(b"\0");
    }
    let digest = hex::encode(h.finalize());
    let tag = if !probe.cache_tag.is_empty() {
        sanitize_key_part(&probe.cache_tag)
    } else {
        sanitize_key_part(&format!(
            "{}-{}",
            probe.versions.implementation, probe.versions.python
        ))
    };
    if tag.is_empty() {
        digest[..16].to_owned()
    } else {
        format!("{tag}-{}", &digest[..16])
    }
}

#[cfg(test)]
fn pycache_key(probe: &EnvProbe) -> String {
    pycache_key_for_roots(probe, &[])
}

/// Mirror CPython's `importlib._bootstrap_external.cache_from_source` directory
/// mapping under `PYTHONPYCACHEPREFIX`: strip any Windows verbatim prefix and
/// drive letter, strip leading path separators, and join onto `pycache`.
///
/// Returns `None` if `abs_dir` maps to the empty relative path (e.g. `/` or
/// `C:\`), so callers can never accidentally purge the whole cache root.
fn pycache_subpath(pycache: &Utf8Path, abs_dir: &Utf8Path) -> Option<Utf8PathBuf> {
    let mut s = abs_dir.as_str();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0] != b'/' && bytes[0] != b'\\' {
        s = &s[2..];
    }
    let rel = s.trim_start_matches(['/', '\\']);
    if rel.is_empty() {
        return None;
    }
    let mut out = pycache.to_owned();
    for seg in rel.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => return None,
            _ => out.push(seg),
        }
    }
    (out != pycache).then_some(out)
}

fn remove_file_ignoring_not_found(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_dir_all_ignoring_not_found(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Remove `path` and everything underneath it except any directory listed in
/// `preserve` (and its ancestors along the path to it). Never follows symlinks.
fn purge_except(path: &Path, preserve: &[std::path::PathBuf]) -> std::io::Result<()> {
    if preserve.iter().any(|p| p == path) {
        return Ok(());
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return remove_file_ignoring_not_found(path);
    }
    let has_preserved_descendant = preserve.iter().any(|p| p != path && p.starts_with(path));
    if !has_preserved_descendant {
        return remove_dir_all_ignoring_not_found(path);
    }
    for entry in std::fs::read_dir(path)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        purge_except(&entry.path(), preserve)?;
    }
    Ok(())
}

/// Drop any path that is already a descendant of another path in `roots`.
fn prune_descendants(roots: Vec<Utf8PathBuf>) -> Vec<Utf8PathBuf> {
    roots
        .iter()
        .filter(|cand| {
            !roots
                .iter()
                .any(|other| other != *cand && cand.starts_with(other))
        })
        .cloned()
        .collect()
}

/// Hash the sorted `.py` source files directly under `<plugin_dir>/vci_pytest`.
/// Returns `None` on any I/O error, symlink, or unexpected `.py` subdirectory
/// (fail-closed: caller purges the plugin's bytecode).
fn hash_plugin_py_sources(plugin_pkg: &Utf8Path) -> Option<String> {
    let mut py_files: Vec<String> = Vec::new();
    for ent in std::fs::read_dir(plugin_pkg).ok()? {
        let ent = ent.ok()?;
        let name = ent.file_name().to_str()?.to_owned();
        if name == "__pycache__" {
            continue;
        }
        let meta = std::fs::symlink_metadata(ent.path()).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if meta.is_dir() {
            return None;
        }
        if name.ends_with(".py") {
            py_files.push(name);
        }
    }
    if py_files.is_empty() {
        return None;
    }
    py_files.sort();
    let mut h = Sha256::new();
    h.update(b"vci-pytest-plugin-pyc-v1\0");
    for name in &py_files {
        let bytes = std::fs::read(plugin_pkg.join(name)).ok()?;
        h.update(name.as_bytes());
        h.update(b"\0");
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
        h.update(b"\0");
    }
    Some(hex::encode(h.finalize()))
}

struct PluginPycGuard {
    stamp_name: String,
    digest: String,
    roots: Vec<Utf8PathBuf>,
}

/// Ensure `candidate` exists, is writable, and has every repository subtree in
/// `purge_roots` purged (keeping `preserve_roots`, i.e. the active virtualenv
/// and any content-verified `vci_pytest` plugin package, warm). Any I/O error
/// fails the candidate so the caller falls back cleanly rather than risking
/// stale repo bytecode.
///
/// On Unix, in-repo virtualenv roots (`preserve_roots` nested under
/// `purge_roots`) are symlinked to a clone-independent slot inside `candidate`
/// (`__vci_venv_<hash>__`) so fresh `uv sync` clones reuse compiled
/// `site-packages` bytecode without recompiling `pytest`/`pluggy`/`pygments`
/// while CPython's per-file `(mtime, size)` `.pyc` validation stays intact.
#[cfg(test)]
fn prepare_persistent_pycache(
    candidate: &Utf8Path,
    purge_roots: &[Utf8PathBuf],
    preserve_roots: &[Utf8PathBuf],
    plugin_guard: Option<&PluginPycGuard>,
) -> std::io::Result<Utf8PathBuf> {
    prepare_persistent_pycache_with_canon(
        candidate,
        purge_roots,
        preserve_roots,
        plugin_guard,
        None,
    )
}

fn prepare_persistent_pycache_with_canon(
    candidate: &Utf8Path,
    purge_roots: &[Utf8PathBuf],
    preserve_roots: &[Utf8PathBuf],
    plugin_guard: Option<&PluginPycGuard>,
    canon_cache: Option<&CanonCache>,
) -> std::io::Result<Utf8PathBuf> {
    std::fs::create_dir_all(candidate)?;
    let _write_probe = tempfile::NamedTempFile::new_in(candidate)?;
    let pycache =
        canonicalize_utf8_cached(canon_cache, candidate).unwrap_or_else(|_| candidate.to_owned());
    let mut effective_preserve: Vec<Utf8PathBuf> = preserve_roots.to_vec();
    let mut write_plugin_stamp = false;
    if let Some(guard) = plugin_guard {
        let stamp_path = pycache.join(&guard.stamp_name);
        let matches = std::fs::read_to_string(&stamp_path)
            .ok()
            .is_some_and(|s| s.trim() == guard.digest);
        if matches {
            for r in &guard.roots {
                push_unique(&mut effective_preserve, r.clone());
            }
        } else {
            write_plugin_stamp = true;
        }
    }
    let preserve_subpaths: Vec<std::path::PathBuf> = effective_preserve
        .iter()
        .filter_map(|v| pycache_subpath(&pycache, v))
        .map(Utf8PathBuf::into_std_path_buf)
        .collect();
    for root in purge_roots {
        let sub = pycache_subpath(&pycache, root).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("cannot map repo root {root} into pycache {pycache}"),
            )
        })?;
        purge_except(sub.as_std_path(), &preserve_subpaths)?;
    }
    #[cfg(unix)]
    for venv_root in preserve_roots {
        if !purge_roots.iter().any(|r| venv_root.starts_with(r)) {
            continue;
        }
        let Some(venv_sub) = pycache_subpath(&pycache, venv_root) else {
            continue;
        };
        let canon =
            canonicalize_utf8_cached(canon_cache, venv_root).unwrap_or_else(|_| venv_root.clone());
        let norm = normalize_pycache_path(canon.as_str(), purge_roots);
        let slot_hex = hex::encode(Sha256::digest(norm.as_bytes()));
        let shared_slot = pycache.join(format!("__vci_venv_{}__", &slot_hex[..12]));
        std::fs::create_dir_all(&shared_slot)?;
        if std::fs::symlink_metadata(venv_sub.as_std_path()).is_err() {
            if let Some(parent) = venv_sub.parent() {
                std::fs::create_dir_all(parent)?;
            }
            match std::os::unix::fs::symlink(shared_slot.as_std_path(), venv_sub.as_std_path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }
    if write_plugin_stamp && let Some(guard) = plugin_guard {
        let stamp_path = pycache.join(&guard.stamp_name);
        let tmp_name = format!(".{}.tmp.{}", guard.stamp_name, std::process::id());
        let tmp_path = pycache.join(tmp_name);
        if std::fs::write(&tmp_path, format!("{}\n", guard.digest)).is_ok() {
            let _ = std::fs::rename(&tmp_path, &stamp_path);
        } else {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
    Ok(pycache)
}

#[cfg(unix)]
struct BgPycachePrecompile {
    child: Option<std::process::Child>,
    _manifest: Option<tempfile::NamedTempFile>,
    stop_on_drop: bool,
}

#[cfg(unix)]
impl BgPycachePrecompile {
    /// Request non-blocking termination on drop once pytest has finished so
    /// foreground `vci run` never stalls waiting on unused Wave 2 tail files.
    fn stop_on_drop(mut self) -> Self {
        self.stop_on_drop = true;
        self
    }

    fn stop_and_reap(child: &mut std::process::Child) {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        let pgid = child.id() as libc::pid_t;
        if pgid > 0 {
            // SAFETY: `child` was spawned with `process_group(0)`, so `-pgid`
            // targets only its own process group.
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGTERM);
            }
        }
        for i in 0..60 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            let sleep_dur = if i < 10 {
                std::time::Duration::from_micros(200)
            } else {
                std::time::Duration::from_millis(1)
            };
            std::thread::sleep(sleep_dur);
        }
        if pgid > 0 {
            // SAFETY: same process group owned by `child`.
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.wait();
    }
}

#[cfg(unix)]
impl Drop for BgPycachePrecompile {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if self.stop_on_drop {
                Self::stop_and_reap(&mut child);
            } else {
                let _ = child.wait();
            }
        }
    }
}

/// Validates a 16-byte PEP 552 timestamp `.pyc` header against `(src_mtime, src_size)`.
#[cfg(unix)]
fn is_valid_timestamp_pyc_header(hdr: &[u8], src_mtime: u32, src_size: u32) -> bool {
    hdr.len() >= 16
        && hdr[0..4] != [0, 0, 0, 0]
        && u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) == 0
        && u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) == src_mtime
        && u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) == src_size
}

/// Returns `true` when `<parent>/__pycache__/<stem>.<cache_tag>.pyc` exists
/// (regular non-symlink file) and has a valid 16-byte PEP 552 timestamp header
/// matching `src`'s mtime and size.
#[cfg(unix)]
fn has_valid_shipped_pyc_with_meta(
    src: &Path,
    src_meta: &std::fs::Metadata,
    cache_tag: &str,
) -> bool {
    use std::os::unix::fs::OpenOptionsExt as _;

    if !src_meta.file_type().is_file() {
        return false;
    }
    let Some(src_mtime) = src_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
    else {
        return false;
    };
    let src_size = src_meta.len() as u32;
    let (Some(parent), Some(fname)) = (src.parent(), src.file_name().and_then(OsStr::to_str))
    else {
        return false;
    };
    let Some(stem) = fname.strip_suffix(".py") else {
        return false;
    };
    let shipped = parent
        .join("__pycache__")
        .join(format!("{stem}.{cache_tag}.pyc"));
    let Ok(mut sf) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&shipped)
    else {
        return false;
    };
    let Ok(smeta) = sf.metadata() else {
        return false;
    };
    if !smeta.file_type().is_file() || smeta.len() <= 16 {
        return false;
    }
    let mut hdr = [0u8; 16];
    sf.read_exact(&mut hdr).is_ok() && is_valid_timestamp_pyc_header(&hdr, src_mtime, src_size)
}

#[cfg(unix)]
fn has_valid_shipped_pyc(src: &Utf8Path, cache_tag: &str) -> bool {
    let Ok(src_meta) = std::fs::symlink_metadata(src.as_std_path()) else {
        return false;
    };
    has_valid_shipped_pyc_with_meta(src.as_std_path(), &src_meta, cache_tag)
}

/// Copies a valid shipped `<parent>/__pycache__/<stem>.<cache_tag>.pyc` into
/// `PYTHONPYCACHEPREFIX` in pure Rust (O_NOFOLLOW read, PEP 552 header check,
/// atomic `O_CREAT|O_EXCL` 0o600 temp file + rename). Returns `true` if a valid
/// cached `.pyc` is now present in `pycache` (either already valid or copied).
#[cfg(unix)]
fn try_copy_shipped_pyc_to_cache(
    src: &Utf8Path,
    pycache: &Utf8Path,
    cache_tag: &str,
    cached_dir_exists: &mut HashMap<Utf8PathBuf, bool>,
    seq: &mut u32,
) -> bool {
    use std::os::unix::fs::OpenOptionsExt as _;

    let Ok(src_meta) = std::fs::symlink_metadata(src.as_std_path()) else {
        return false;
    };
    if !src_meta.file_type().is_file() {
        return false;
    }
    let Some(src_mtime) = src_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
    else {
        return false;
    };
    let src_size = src_meta.len() as u32;
    let (Some(parent), Some(fname)) = (src.parent(), src.file_name()) else {
        return false;
    };
    let Some(stem) = fname.strip_suffix(".py") else {
        return false;
    };
    let Some(cached_dir) = pycache_subpath(pycache, parent) else {
        return false;
    };
    let dir_present = *cached_dir_exists
        .entry(cached_dir.clone())
        .or_insert_with(|| cached_dir.as_std_path().is_dir());
    if dir_present && has_cached_pyc_with_meta(src.as_std_path(), &src_meta, pycache, cache_tag) {
        return true;
    }

    let pyc_name = format!("{stem}.{cache_tag}.pyc");
    let shipped = parent.join("__pycache__").join(&pyc_name);
    let Ok(mut sf) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(shipped.as_std_path())
    else {
        return false;
    };
    let Ok(smeta) = sf.metadata() else {
        return false;
    };
    let slen = smeta.len();
    if !smeta.file_type().is_file() || slen <= 16 || slen > 16 * 1024 * 1024 {
        return false;
    }
    let mut data = Vec::with_capacity(slen as usize);
    if sf.read_to_end(&mut data).is_err()
        || data.len() as u64 != slen
        || !is_valid_timestamp_pyc_header(&data, src_mtime, src_size)
    {
        return false;
    }

    if !dir_present {
        if std::fs::create_dir_all(cached_dir.as_std_path()).is_err() {
            return false;
        }
        cached_dir_exists.insert(cached_dir.clone(), true);
    }

    let dst = cached_dir.join(&pyc_name);
    *seq = seq.wrapping_add(1);
    let tmp = cached_dir.join(format!("{pyc_name}.vci.r.{}.{seq}", std::process::id()));
    let Ok(mut tf) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp.as_std_path())
    else {
        return false;
    };
    if tf.write_all(&data).is_err() {
        drop(tf);
        let _ = std::fs::remove_file(tmp.as_std_path());
        return false;
    }
    drop(tf);
    if std::fs::rename(tmp.as_std_path(), dst.as_std_path()).is_err() {
        let _ = std::fs::remove_file(tmp.as_std_path());
        return false;
    }
    true
}

/// Stdlib modules imported by CPython itself during interpreter startup (before
/// `_batch_impl` installs its shipped-pyc finder and during `python -S` startup).
/// Copying these shipped `.pyc` files synchronously in pure Rust (~0.35 ms)
/// into the canonical `base_lib_dir` subtree prevents both `bg_precompile` and
/// `_batch.py` from compiling them from source with zero extra thread contention.
#[cfg(unix)]
const COLD_PYCACHE_STDLIB_BOOTSTRAP_REL: &[&str] = &[
    "encodings/__init__.py",
    "encodings/aliases.py",
    "encodings/punycode.py",
    "encodings/utf_8.py",
    "encodings/utf_8_sig.py",
    "linecache.py",
    "importlib/__init__.py",
    "types.py",
    "enum.py",
    "signal.py",
];

#[cfg(unix)]
fn has_cached_pyc_with_meta(
    src: &Path,
    src_meta: &std::fs::Metadata,
    pycache: &Utf8Path,
    cache_tag: &str,
) -> bool {
    use std::os::unix::fs::OpenOptionsExt as _;

    if !src_meta.file_type().is_file() {
        return false;
    }
    let Some(src_mtime) = src_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
    else {
        return false;
    };
    let src_size = src_meta.len() as u32;
    let Some(src_u) = Utf8Path::from_path(src) else {
        return false;
    };
    let (Some(parent), Some(fname)) = (src_u.parent(), src_u.file_name()) else {
        return false;
    };
    let Some(stem) = fname.strip_suffix(".py") else {
        return false;
    };
    let Some(cached_dir) = pycache_subpath(pycache, parent) else {
        return false;
    };
    let cached_pyc = cached_dir.join(format!("{stem}.{cache_tag}.pyc"));
    let Ok(mut f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(cached_pyc.as_std_path())
    else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() <= 16 {
        return false;
    }
    let mut hdr = [0u8; 16];
    if f.read_exact(&mut hdr).is_err() {
        return false;
    }
    is_valid_timestamp_pyc_header(&hdr, src_mtime, src_size)
}

#[cfg(unix)]
fn has_cached_pyc_only(src: &Path, pycache: &Utf8Path, cache_tag: &str) -> bool {
    std::fs::symlink_metadata(src)
        .ok()
        .is_some_and(|m| has_cached_pyc_with_meta(src, &m, pycache, cache_tag))
}

#[cfg(unix)]
const COLD_PYCACHE_STDLIB_BOOT_PREFIX_REL: &[&str] = &[
    "importlib/__init__.py",
    "__future__.py",
    "argparse.py",
    "re/__init__.py",
    "types.py",
];

#[cfg(unix)]
const COLD_PYCACHE_STDLIB_WAVE0_REL: &[&str] = &[
    "enum.py",
    "re/_compiler.py",
    "re/_parser.py",
    "re/_casefix.py",
    "re/_constants.py",
    "functools.py",
    "keyword.py",
    "operator.py",
    "collections/__init__.py",
    "copyreg.py",
    "reprlib.py",
    "gettext.py",
    "contextlib.py",
    "copy.py",
    "_weakrefset.py",
    "weakref.py",
    "dataclasses.py",
    "inspect.py",
    "annotationlib.py",
    "ast.py",
    "opcode.py",
    "dis.py",
    "linecache.py",
    "_opcode_metadata.py",
    "token.py",
    "tokenize.py",
    "fnmatch.py",
    "glob.py",
    "importlib/metadata/__init__.py",
    "importlib/metadata/_collections.py",
    "importlib/metadata/_functools.py",
    "importlib/metadata/_itertools.py",
    "importlib/metadata/_meta.py",
    "json/scanner.py",
    "json/decoder.py",
    "json/__init__.py",
    "json/encoder.py",
    "email/__init__.py",
    "pathlib/__init__.py",
    "pathlib/_os.py",
    "zipfile/__init__.py",
    "zipfile/_path/__init__.py",
    "zipfile/_path/glob.py",
    "compression/__init__.py",
    "compression/_common/__init__.py",
    "compression/_common/_streams.py",
    "compression/zstd/__init__.py",
    "compression/zstd/_zstdfile.py",
    "bz2.py",
    "lzma.py",
    "shutil.py",
    "threading.py",
    "typing.py",
    "traceback.py",
    "html/__init__.py",
    "html/entities.py",
    "_py_warnings.py",
    "warnings.py",
    "textwrap.py",
    "uuid.py",
    "shlex.py",
    "_colorize.py",
];

#[cfg(unix)]
const COLD_PYCACHE_STDLIB_EARLY_REL: &[&str] = &[
    "bdb.py",
    "bisect.py",
    "codeop.py",
    "datetime.py",
    "decimal.py",
    "difflib.py",
    "heapq.py",
    "importlib/_abc.py",
    "importlib/abc.py",
    "locale.py",
    "logging/__init__.py",
    "numbers.py",
    "platform.py",
    "pprint.py",
    "importlib/resources/__init__.py",
    "importlib/resources/_common.py",
    "importlib/resources/_functional.py",
    "importlib/resources/_itertools.py",
    "importlib/resources/abc.py",
    "importlib/resources/readers.py",
    "random.py",
    "selectors.py",
    "signal.py",
    "sqlite3/__init__.py",
    "sqlite3/dbapi2.py",
    "string/__init__.py",
    "struct.py",
    "subprocess.py",
    "tempfile.py",
    "tomllib/__init__.py",
    "tomllib/_parser.py",
    "tomllib/_re.py",
    "unittest/__init__.py",
    "unittest/case.py",
    "unittest/loader.py",
    "unittest/main.py",
    "unittest/result.py",
    "unittest/runner.py",
    "unittest/signals.py",
    "unittest/suite.py",
    "unittest/util.py",
    "xml/__init__.py",
    "xml/etree/ElementPath.py",
    "xml/etree/ElementTree.py",
    "xml/etree/__init__.py",
];

#[cfg(unix)]
const COLD_PYCACHE_STDLIB_TAIL_REL: &[&str] = &[
    "_pyrepl/__init__.py",
    "_pyrepl/_colorize.py",
    "_pyrepl/trace.py",
    "_pyrepl/types.py",
    "_pyrepl/utils.py",
    "asyncio/__init__.py",
    "asyncio/base_events.py",
    "asyncio/base_futures.py",
    "asyncio/base_subprocess.py",
    "asyncio/base_tasks.py",
    "asyncio/constants.py",
    "asyncio/coroutines.py",
    "asyncio/events.py",
    "asyncio/exceptions.py",
    "asyncio/format_helpers.py",
    "asyncio/futures.py",
    "asyncio/graph.py",
    "asyncio/locks.py",
    "asyncio/log.py",
    "asyncio/mixins.py",
    "asyncio/protocols.py",
    "asyncio/queues.py",
    "asyncio/runners.py",
    "asyncio/selector_events.py",
    "asyncio/sslproto.py",
    "asyncio/staggered.py",
    "asyncio/streams.py",
    "asyncio/subprocess.py",
    "asyncio/taskgroups.py",
    "asyncio/tasks.py",
    "asyncio/threads.py",
    "asyncio/timeouts.py",
    "asyncio/transports.py",
    "asyncio/trsock.py",
    "asyncio/unix_events.py",
    "base64.py",
    "cmd.py",
    "code.py",
    "concurrent/__init__.py",
    "concurrent/futures/__init__.py",
    "concurrent/futures/_base.py",
    "contextvars.py",
    "pdb.py",
    "socket.py",
    "ssl.py",
];

#[cfg(unix)]
const COLD_PYCACHE_STDLIB_DEFERRED_REL: &[&str] =
    &["encodings/punycode.py", "encodings/utf_8_sig.py"];

#[cfg(unix)]
const COLD_PYCACHE_PYGMENTS_REL: &[&str] = &[
    "pygments/__init__.py",
    "pygments/console.py",
    "pygments/filter.py",
    "pygments/formatter.py",
    "pygments/lexer.py",
    "pygments/modeline.py",
    "pygments/plugin.py",
    "pygments/regexopt.py",
    "pygments/token.py",
    "pygments/unistring.py",
    "pygments/util.py",
    "pygments/filters/__init__.py",
    "pygments/formatters/__init__.py",
    "pygments/formatters/_mapping.py",
    "pygments/formatters/terminal.py",
    "pygments/lexers/__init__.py",
    "pygments/lexers/_mapping.py",
    "pygments/lexers/diff.py",
    "pygments/lexers/python.py",
    "pygments/styles/__init__.py",
    "pygments/styles/_mapping.py",
];

#[cfg(unix)]
const COLD_PYCACHE_VENV_PACKAGES: &[&str] = &[
    "_virtualenv.py",
    "_pytest",
    "pytest",
    "pluggy",
    "iniconfig",
    "py.py",
    "idna/__init__.py",
    "idna/core.py",
    "idna/idnadata.py",
    "idna/intranges.py",
    "idna/package_data.py",
];

/// Assigns a compilation priority wave (`0` = earliest, `3` = tail) matching
/// `_batch.py`'s chronological `import _pytest.config` / `import pytest` order:
/// - Wave 0 (immediate boot critical path before `_batch.py` finishes loading
///   `_batch_impl.py`): `_virtualenv.py`, `_pytest/__init__.py`,
///   `_pytest/_version.py`, `_pytest/config/` (61 KiB `__init__.py`),
///   `_pytest/warning_types.py`, `py.py`.
/// - Wave 1 (early framework & highlighter): `pytest/__init__.py`, `pluggy/`,
///   `iniconfig/`, `_pytest/_code/`, `_pytest/_io/`, `pygments/`.
/// - Wave 2 (mid-boot core): `_pytest/_py/`, `_pytest/pathlib.py`,
///   `_pytest/assertion/`, `_pytest/hookspec.py`, `_pytest/fixtures.py`,
///   `_pytest/nodes.py`, `_pytest/mark/`, `_pytest/raises.py`,
///   `_pytest/main.py`, `_pytest/reports.py`, `_pytest/runner.py`,
///   `_pytest/compat.py`, `_pytest/outcomes.py`, `_pytest/deprecated.py`,
///   `_pytest/stash.py`, `_pytest/scope.py`.
/// - Wave 3 (tail plugins, run at `nice 10`): remaining `_pytest` plugins
///   (`python.py`, `terminal.py`, `pytester.py`, `capture.py`, `logging.py`,
///   etc.).
#[cfg(unix)]
fn cold_pycache_venv_wave(rel: &str) -> u8 {
    const WAVE0: &[&str] = &[
        "_virtualenv.py",
        "_pytest/__init__.py",
        "_pytest/_version.py",
        "_pytest/config/",
        "_pytest/warning_types.py",
        "py.py",
    ];
    if WAVE0.iter().any(|p| rel.starts_with(p)) {
        return 0;
    }
    const WAVE1: &[&str] = &[
        "pytest/__init__.py",
        "_pytest/_code/",
        "_pytest/_py/",
        "_pytest/outcomes.py",
        "_pytest/compat.py",
        "_pytest/pathlib.py",
        "pluggy/",
        "_pytest/_io/",
        "iniconfig/",
        "pygments/",
    ];
    if WAVE1.iter().any(|p| rel.starts_with(p)) {
        return 1;
    }
    const WAVE3: &[&str] = &[
        "_pytest/pastebin.py",
        "_pytest/faulthandler.py",
        "_pytest/pytester_assertions.py",
        "_pytest/freeze_support.py",
    ];
    if WAVE3.iter().any(|p| rel.starts_with(p)) {
        3
    } else {
        2
    }
}

#[cfg(unix)]
fn cold_pycache_worker_count(ncpu: usize, wave012_count: usize) -> usize {
    if wave012_count <= 4 || ncpu < 2 {
        1
    } else {
        (ncpu - 1).clamp(1, 4)
    }
}

/// Size threshold above which a `.py` file is prioritized in the heavyweight
/// chronological pass before tiny `< 8 KiB` modules. Prioritizing heavyweights
/// (`enum`, `inspect`, `typing`, `zipfile`, `pygments/_mapping`, `_collector`,
/// `pdb`, `asyncio/base_events`, etc.) keeps background workers ahead of
/// foreground `_batch.py` on every multi-millisecond compile while avoiding
/// redundant races on startup modules.
#[cfg(unix)]
const COLD_PYCACHE_HEAVYWEIGHT_MIN_BYTES: i64 = 8 * 1024;

/// Computes how many bytes of immediate boot-prefix `.py` files (`argparse`,
/// `_pytest/config/__init__`, etc.) should be rotated behind the main queue so
/// background workers skip files `_batch.py` already compiles while the
/// precompiler boots (`t = 0..40 ms`).
#[cfg(unix)]
fn cold_pycache_boot_defer_bytes(total_hot_bytes: u64, workers: usize) -> u64 {
    if workers <= 1 || total_hot_bytes < 1_500_000 {
        return 0;
    }
    256 * 1024
}

#[cfg(unix)]
const COLD_PYCACHE_VIRGIN_STDLIB_BOOT_THRESHOLD: usize = 20;

#[cfg(unix)]
const COLD_PYCACHE_SINGLE_UNIT_MIN_STDLIB_ITEMS: usize = 40;

#[cfg(unix)]
fn cold_pycache_venv_prio_band(rel: &str, wave: u8) -> u8 {
    if matches!(
        rel,
        "_pytest/__init__.py" | "_pytest/_version.py" | "_pytest/config/__init__.py"
    ) {
        0
    } else {
        match wave {
            0 | 1 => 2,
            2 => 3,
            _ => 7,
        }
    }
}

/// Decides whether spawning the out-of-process `python -S -B` pipe-worker
/// precompiler can pay back its interpreter startup cost given the run's
/// workload shape.
///
/// - Uncached `vci_pytest` plugin work (`_collector.py` ~160 KiB) always pays
///   back spawning a single `nice(0)` worker because it overlaps compiling
///   `_collector.py` with `_batch.py` startup from `t = 0`.
/// - When fewer than 4 items remain and no plugin work is uncached, pure-Rust
///   sync-copy warms sentinels with zero Python process spawn.
/// - On a single-unit run (`unit_count == 1`) with an already-shipped `.venv`
///   (`missing_venv == 0`), warm plugin, and fewer than
///   `COLD_PYCACHE_SINGLE_UNIT_MIN_STDLIB_ITEMS` unshipped stdlib modules,
///   spawning an extra Python interpreter adds more startup overhead than it
///   saves.
#[cfg(unix)]
fn cold_pycache_should_spawn_worker(
    total_items: usize,
    missing_stdlib: usize,
    missing_venv: usize,
    has_unshipped_plugin_work: bool,
    unit_count: usize,
) -> bool {
    if has_unshipped_plugin_work {
        return true;
    }
    if total_items < 4 {
        return false;
    }
    if unit_count == 1
        && missing_venv == 0
        && missing_stdlib < COLD_PYCACHE_SINGLE_UNIT_MIN_STDLIB_ITEMS
    {
        return false;
    }
    true
}

/// Selects the CFS `nice` level for the background precompiler.
///
/// Multi-unit virgin/min-partial stdlib runs (`missing_stdlib_boot_wave0 >= 20`)
/// use `nice(19)` so `_batch.py` and its forked per-file pytest workers win CFS
/// scheduling across 4 vCPUs. Single-unit runs (only 1 foreground Python
/// process, no 4-way fork) and partial-shipped stdlib runs where precompilation
/// finishes well before the 4-way fork use `nice(0)` to avoid CFS starvation.
#[cfg(unix)]
fn cold_pycache_nice_level(unit_count: usize, missing_stdlib_boot_wave0: usize) -> u8 {
    if unit_count == 1 || missing_stdlib_boot_wave0 < COLD_PYCACHE_VIRGIN_STDLIB_BOOT_THRESHOLD {
        0
    } else {
        19
    }
}

#[cfg(unix)]
const COLD_PYCACHE_PRECOMPILE_SCRIPT: &str = r#"import _frozen_importlib_external as ie, _signal, posix, sys
stop = False
in_write = False
is_worker = False
pids = []
def _reap_all():
    for pid in pids:
        while True:
            try:
                posix.waitpid(pid, 0)
                break
            except InterruptedError:
                continue
            except OSError:
                break
def _on_term(_s, _f):
    global stop
    stop = True
    if not in_write:
        if not is_worker:
            _reap_all()
        posix._exit(0)
_signal.signal(_signal.SIGTERM, _on_term)
nice_v = int(sys.argv[3]) if len(sys.argv) > 3 else 19
if nice_v >= 19:
    try:
        posix.nice(19)
    except Exception:
        try:
            posix.nice(15)
        except Exception:
            pass
elif nice_v > 0:
    try:
        posix.nice(nice_v)
    except Exception:
        pass
n = max(1, int(sys.argv[1]))
with open(sys.argv[2], "r", encoding="utf-8") as f:
    items = []
    for l in f.read().splitlines():
        if not l:
            continue
        row = l.split("\t")
        w = int(row[4]) if len(row) > 4 else 0
        items.append((int(row[0]), row[1], int(row[2]), row[3] == "1", w))
if not items:
    sys.exit(0)
n = min(n, len(items))
use_pipe = n > 1 and len(items) <= 4096
rfd = -1
if use_pipe:
    rfd, wfd = posix.pipe()
    buf = b"".join(i.to_bytes(2, "big") for i in range(len(items)))
    mv = memoryview(buf)
    off = 0
    tot = len(buf)
    while off < tot:
        off += posix.write(wfd, mv[off:])
    posix.close(wfd)
opt = sys.flags.optimize
to_pyc = ie._code_to_timestamp_pyc
cfs = ie.cache_from_source
magic = ie.MAGIC_NUMBER
tag = sys.implementation.cache_tag
opt_sfx = f".opt-{opt}" if opt else ""
pyc_sfx = f".{tag}{opt_sfx}.pyc" if tag else ""
raw_pfx = sys.pycache_prefix
if not raw_pfx or not raw_pfx.startswith("/") or "/../" in raw_pfx or raw_pfx.endswith("/.."):
    if rfd >= 0:
        posix.close(rfd)
    sys.exit(0)
pfx = raw_pfx.rstrip("/") + "/"
o_r = posix.O_RDONLY | getattr(posix, "O_NOFOLLOW", 0) | getattr(posix, "O_NONBLOCK", 0)
o_w = posix.O_WRONLY | posix.O_CREAT | posix.O_EXCL
def s_isreg(m): return (m & 0o170000) == 0o100000
def s_isdir(m): return (m & 0o170000) == 0o040000
def valid_hdr(h, mt32, sz32):
    return (
        len(h) == 16
        and h[:4] == magic
        and int.from_bytes(h[4:8], "little") == 0
        and int.from_bytes(h[8:12], "little") == mt32
        and int.from_bytes(h[12:16], "little") == sz32
    )
def makedirs(d, dirs):
    if d in dirs or not d:
        return
    stack = []
    cur = d
    while cur and cur not in dirs:
        try:
            if s_isdir(posix.lstat(cur).st_mode):
                dirs.add(cur)
                break
        except OSError:
            pass
        stack.append(cur)
        parent, _, _ = cur.rpartition("/")
        if parent == cur:
            break
        cur = parent
    while stack:
        p = stack.pop()
        try:
            posix.mkdir(p, 0o777)
        except FileExistsError:
            pass
        dirs.add(p)
def process_item(it, pid, dirs, pc_ok):
    global in_write
    sz, src, mt, allow_sh, _w = it
    tmp = ""
    try:
        if sz < 0:
            st = posix.lstat(src)
            if not s_isreg(st.st_mode):
                return
            sz = st.st_size
            mt = int(st.st_mtime)
        dst = cfs(src)
        if not dst.startswith(pfx) or "/../" in dst or dst.endswith("/.."):
            return
        mt32 = mt & 0xFFFFFFFF
        sz32 = sz & 0xFFFFFFFF
        try:
            dfd = posix.open(dst, o_r)
            try:
                dst_st = posix.fstat(dfd)
                if s_isreg(dst_st.st_mode) and dst_st.st_size > 16:
                    if valid_hdr(posix.read(dfd, 16), mt32, sz32):
                        return
            finally:
                posix.close(dfd)
        except OSError:
            pass
        data = None
        if allow_sh and pyc_sfx and src.endswith(".py"):
            head, _, tail = src.rpartition("/")
            if head:
                ok = pc_ok.get(head)
                if ok is None:
                    pc_dir = f"{head}/__pycache__"
                    try:
                        ok = s_isdir(posix.lstat(pc_dir).st_mode)
                    except OSError:
                        ok = False
                    pc_ok[head] = ok
                if ok:
                    shipped = f"{head}/__pycache__/{tail[:-3]}{pyc_sfx}"
                    try:
                        sfd = posix.open(shipped, o_r)
                        try:
                            sst = posix.fstat(sfd)
                            if s_isreg(sst.st_mode) and sst.st_size > 16:
                                sraw = posix.read(sfd, sst.st_size + 1)
                                if len(sraw) == sst.st_size and valid_hdr(sraw[:16], mt32, sz32):
                                    data = sraw
                        finally:
                            posix.close(sfd)
                    except OSError:
                        pass
        if data is None:
            fd = posix.open(src, o_r)
            try:
                raw = posix.read(fd, sz + 1) if sz > 0 else b""
                if sz > 0 and len(raw) != sz:
                    cs = [raw]
                    while True:
                        m = posix.read(fd, 65536)
                        if not m:
                            break
                        cs.append(m)
                    raw = b"".join(cs)
            finally:
                posix.close(fd)
            code = compile(raw, src, "exec", dont_inherit=True, optimize=opt)
            if stop:
                return
            data = to_pyc(code, mt, len(raw))
        d, _, _ = dst.rpartition("/")
        if d not in dirs:
            makedirs(d, dirs)
        in_write = True
        try:
            tmp = f"{dst}.vci.{pid}"
            tfd = posix.open(tmp, o_w, 0o600)
            try:
                v = memoryview(data)
                o = 0
                t = len(data)
                while o < t:
                    o += posix.write(tfd, v[o:])
            finally:
                posix.close(tfd)
            posix.replace(tmp, dst)
            tmp = ""
        finally:
            if tmp:
                try:
                    posix.unlink(tmp)
                except OSError:
                    pass
            in_write = False
    except Exception:
        if tmp:
            try:
                posix.unlink(tmp)
            except OSError:
                pass
def work(bi):
    pid = posix.getpid()
    dirs = set()
    pc_ok = {}
    if use_pipe:
        while not stop:
            try:
                b = posix.read(rfd, 2)
            except InterruptedError:
                continue
            except OSError:
                break
            if len(b) < 2:
                break
            process_item(items[(b[0] << 8) | b[1]], pid, dirs, pc_ok)
    else:
        for it in items[bi::n]:
            if stop:
                break
            process_item(it, pid, dirs, pc_ok)
for bi in range(1, n):
    pid = posix.fork()
    if pid == 0:
        is_worker = True
        try:
            work(bi)
        finally:
            if rfd >= 0:
                try:
                    posix.close(rfd)
                except OSError:
                    pass
            posix._exit(0)
    pids.append(pid)
work(0)
if rfd >= 0:
    try:
        posix.close(rfd)
    except OSError:
        pass
_reap_all()
"#;

impl PytestAdapter {
    /// Prepare `PYTHONPYCACHEPREFIX` once before spawning pytest workers:
    ///
    /// 1. Prefer `$XDG_CACHE_HOME/vci/pycache/<key>` (or `$HOME/.cache` on
    ///    Unix / `$LOCALAPPDATA` on Windows), only if strictly outside the
    ///    repository working tree, so fresh clones and CI runners reuse warm
    ///    stdlib and shared-virtualenv bytecode instead of recompiling from
    ///    scratch.
    /// 2. Fall back to `<git-common-dir>/vci/pycache/<key>` when inside a git
    ///    repo and the user cache directory is unset, inside the working tree,
    ///    or unwritable.
    /// 3. Purge the current repository working tree's subtree inside the cache
    ///    (preserving stdlib, the active virtualenv's `site-packages`, and
    ///    disjoint repository subtrees from other clones) so repo `.py` files
    ///    can never execute stale `.pyc` bytecode across runs.
    /// 4. If probing fails or no persistent directory is writable/purgeable,
    ///    fall back to a fresh ephemeral temp dir.
    fn prepare_pycache(&self, env: &ChildEnv) -> Result<PycacheDir, AdapterError> {
        let Ok(probe) = self.probe(env) else {
            return PycacheDir::fresh_temp();
        };

        let git_repo = self.git_repo();
        let raw_git_repo = self.raw_git_repo();

        let mut working_tree_roots = Vec::new();
        if let Some(g) = git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        if let Some(g) = raw_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        push_unique(&mut working_tree_roots, self.project_dir.clone());
        push_unique(&mut working_tree_roots, self.raw_project_dir.clone());
        let key = pycache_key_for_roots(&probe, &working_tree_roots);
        let purge_roots = prune_descendants(working_tree_roots.clone());

        let mut preserve_roots = Vec::new();
        for cand in [&probe.prefix, &probe.exec_prefix] {
            if cand.is_empty() || cand == &probe.base_prefix {
                continue;
            }
            let raw = Utf8PathBuf::from(cand);
            if !raw.is_absolute() {
                continue;
            }
            let canon = self
                .canon_cache
                .canonicalize_utf8(&raw)
                .unwrap_or_else(|_| raw.clone());
            for v in [raw, canon] {
                let is_root = working_tree_roots.iter().any(|r| r == &v);
                if !is_root {
                    push_unique(&mut preserve_roots, v);
                }
            }
        }

        let plugin_guard = self.plugin_dir().ok().and_then(|pdir| {
            let pkg = pdir.join(PLUGIN_MODULE);
            if !is_inside_any(&pkg, &working_tree_roots) {
                return None;
            }
            let digest = hash_plugin_py_sources(&pkg)?;
            let mut roots = Vec::new();
            let canon = self
                .canon_cache
                .canonicalize_utf8(&pkg)
                .unwrap_or_else(|_| pkg.clone());
            for v in [pkg, canon] {
                if !working_tree_roots.iter().any(|r| r == &v) {
                    push_unique(&mut roots, v);
                }
            }
            if roots.is_empty() {
                return None;
            }
            let mut kh = Sha256::new();
            kh.update(b"vci-plugin-stamp-v1\0");
            kh.update(roots[0].as_str().as_bytes());
            let stamp_name = format!(".vci-plugin-{}.sha256", &hex::encode(kh.finalize())[..16]);
            Some(PluginPycGuard {
                stamp_name,
                digest,
                roots,
            })
        });

        let mut candidates = Vec::new();
        if let Some(xdg) = xdg_cache_root(env) {
            let dir = xdg.join("vci").join("pycache").join(&key);
            if !is_inside_any(&dir, &working_tree_roots) {
                candidates.push(dir);
            }
        }
        if let Some(g) = git_repo {
            candidates.push(g.common_dir.join("vci").join("pycache").join(&key));
        }

        for cand in candidates {
            if let Ok(dir) = prepare_persistent_pycache_with_canon(
                &cand,
                &purge_roots,
                &preserve_roots,
                plugin_guard.as_ref(),
                Some(&self.canon_cache),
            ) {
                return Ok(PycacheDir::Persistent(dir));
            }
        }
        PycacheDir::fresh_temp()
    }

    #[cfg(all(unix, test))]
    fn maybe_spawn_bg_pycache_precompile(
        &self,
        venv: &VerifiedDirectVenv,
        env: &ChildEnv,
        pyc: &PycacheDir,
        plugin_dir: Option<&Utf8Path>,
    ) -> Option<BgPycachePrecompile> {
        self.maybe_spawn_bg_pycache_precompile_for_units(venv, env, pyc, plugin_dir, 0)
    }

    #[cfg(unix)]
    fn maybe_spawn_bg_pycache_precompile_for_units(
        &self,
        venv: &VerifiedDirectVenv,
        env: &ChildEnv,
        pyc: &PycacheDir,
        plugin_dir: Option<&Utf8Path>,
        unit_count: usize,
    ) -> Option<BgPycachePrecompile> {
        // Respect opt-out and bytecode/optimization env vars fail-closed.
        if env_var(env, "VCI_PYTEST_PRECOMPILE").as_deref() == Some(OsStr::new("0"))
            || non_empty_env(env, "PYTHONDONTWRITEBYTECODE")
            || non_empty_env(env, "PYTHONOPTIMIZE")
        {
            return None;
        }
        let ncpu = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        if ncpu < 2 {
            return None;
        }
        let PycacheDir::Persistent(pycache) = pyc else {
            return None;
        };
        let probe = self.probe(env).ok()?;
        let cache_tag = probe.cache_tag.as_str();
        if cache_tag.is_empty()
            || !cache_tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        // Canonicalize `base_lib_dir` so `PYTHONPYCACHEPREFIX` subpaths match
        // CPython's `realpath(sys.base_prefix)` (e.g. `cpython-3.14.4-...`
        // rather than a `uv` version-alias symlink `cpython-3.14-...`).
        let raw_base_lib_dir = venv.base_lib_dir.as_deref()?;
        let canon_base_lib_dir = self
            .canon_cache
            .canonicalize_utf8(raw_base_lib_dir)
            .unwrap_or_else(|_| raw_base_lib_dir.to_owned());
        let base_lib_dir = canon_base_lib_dir.as_path();

        // Warm-run fast path: check 4–5 sentinel `.pyc` files strictly inside
        // `PYTHONPYCACHEPREFIX` with exact mtime/size validation (~0.02 ms).
        // CPython ignores `<dir>/__pycache__` whenever `PYTHONPYCACHEPREFIX`
        // is set, so shipped `__pycache__` must never suppress precompilation
        // when the XDG cache prefix itself is cold or stale.
        let need_stdlib = !has_cached_pyc_only(
            base_lib_dir.join("inspect.py").as_std_path(),
            pycache,
            cache_tag,
        ) || !has_cached_pyc_only(
            base_lib_dir.join("typing.py").as_std_path(),
            pycache,
            cache_tag,
        );
        let need_venv = !has_cached_pyc_only(
            venv.site_packages
                .join("_pytest/config/__init__.py")
                .as_std_path(),
            pycache,
            cache_tag,
        );
        let pygments_sentinel = venv.site_packages.join("pygments/lexers/_mapping.py");
        let need_pygments = std::fs::symlink_metadata(pygments_sentinel.as_std_path())
            .is_ok_and(|m| m.file_type().is_file())
            && !has_cached_pyc_only(pygments_sentinel.as_std_path(), pycache, cache_tag);
        let plugin_vci_dir = plugin_dir.map(|p| p.join(PLUGIN_MODULE));
        let need_plugin = plugin_vci_dir.as_deref().is_some_and(|dir| {
            let coll = dir.join("_collector.py");
            std::fs::symlink_metadata(coll.as_std_path()).is_ok_and(|m| m.file_type().is_file())
                && !has_cached_pyc_only(coll.as_std_path(), pycache, cache_tag)
        });

        if !need_stdlib && !need_venv && !need_pygments && !need_plugin {
            return None;
        }

        // `(size, path, mtime, allow_shipped, wave, prio_band, seq)`
        // `prio_band` orders the dynamic work queue chronologically:
        //   0 = immediate boot prefix (may be rotated to band 5 when total work
        //       is large so background workers stay strictly ahead of `_batch.py`
        //       with zero duplicate compilation),
        //   1 = mid-boot stdlib (`annotationlib`..`typing.py`, FIFO order),
        //   2 = early venv framework (`pluggy`/`iniconfig`/`pygments`/`_pytest` wave 1),
        //   3 = mid-boot `_pytest` wave 2 + plugin (`_collector.py`),
        //   4 = late/post-fork stdlib (`EARLY` + `TAIL`, size-desc),
        //   5 = deferred boot prefix fallback,
        //   6 = Wave 3 tail modules.
        let mut items: Vec<(i64, String, u64, bool, u8, u8, u32)> = Vec::with_capacity(288);
        let mut next_seq: u32 = 0;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut boot_dirs: HashMap<Utf8PathBuf, bool> = HashMap::with_capacity(8);
        let mut boot_seq: u32 = 0;
        let mut sync_copied_any = false;
        // Memoize whether `<pycache>/<parent>` and `<parent>/__pycache__` exist
        // so cold XDG runs skip failing `openat` calls and avoid enqueueing
        // files that already carry valid shipped `.pyc` (which `_batch_impl.py`'s
        // `_install_readonly_shipped_pyc()` loads directly without compiling).
        let mut cached_dir_exists: HashMap<PathBuf, bool> = HashMap::with_capacity(32);
        let mut shipped_dir_exists: HashMap<PathBuf, bool> = HashMap::with_capacity(32);

        let mut enqueue_with_meta =
            |path: &Path,
             meta_opt: Option<std::fs::Metadata>,
             allow_shipped: bool,
             wave: u8,
             prio_band: u8,
             copy_shipped: Option<(&mut HashMap<Utf8PathBuf, bool>, &mut u32, &mut bool)>|
             -> bool {
                let meta = match meta_opt {
                    Some(m) => m,
                    None => match std::fs::symlink_metadata(path) {
                        Ok(m) => m,
                        Err(_) => return false,
                    },
                };
                if !meta.file_type().is_file() {
                    return false;
                }
                let dir_cached = path.parent().is_some_and(|parent| {
                    *cached_dir_exists
                        .entry(parent.to_path_buf())
                        .or_insert_with(|| {
                            Utf8Path::from_path(parent)
                                .and_then(|u| pycache_subpath(pycache, u))
                                .is_some_and(|d| d.as_std_path().is_dir())
                        })
                });
                if dir_cached && has_cached_pyc_with_meta(path, &meta, pycache, cache_tag) {
                    return false;
                }
                if allow_shipped
                    && path.parent().is_some_and(|parent| {
                        *shipped_dir_exists
                            .entry(parent.to_path_buf())
                            .or_insert_with(|| {
                                std::fs::symlink_metadata(parent.join("__pycache__"))
                                    .is_ok_and(|m| m.file_type().is_dir())
                            })
                    })
                    && has_valid_shipped_pyc_with_meta(path, &meta, cache_tag)
                {
                    match copy_shipped {
                        None => return false,
                        Some((dirs, seq, copied)) => {
                            if let Some(u) = Utf8Path::from_path(path)
                                && try_copy_shipped_pyc_to_cache(u, pycache, cache_tag, dirs, seq)
                            {
                                *copied = true;
                                return false;
                            }
                        }
                    }
                }
                let Some(s) = path.to_str() else {
                    return false;
                };
                if !seen.insert(s.to_owned()) {
                    return false;
                }
                let Ok(mtime) = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .ok_or(())
                else {
                    return false;
                };
                let seq = next_seq;
                next_seq = next_seq.wrapping_add(1);
                items.push((
                    i64::try_from(meta.len()).unwrap_or(i64::MAX),
                    s.to_owned(),
                    mtime,
                    allow_shipped,
                    wave,
                    prio_band,
                    seq,
                ));
                true
            };

        let mut missing_stdlib_boot_wave0: usize = 0;
        let mut missing_stdlib_total: usize = 0;
        let mut missing_plugin_total: usize = 0;

        if need_stdlib {
            // Synchronously copy the bootstrap stdlib `.pyc` files (~0.25 ms)
            // so neither `bg_precompile` nor `_batch.py` compiles `encodings/*`,
            // `linecache`, `importlib`, or `signal` from source. Any file
            // without a valid shipped `.pyc` falls through to the queues below.
            let mut boot_copied: BTreeSet<&str> = BTreeSet::new();
            for rel in COLD_PYCACHE_STDLIB_BOOTSTRAP_REL {
                if try_copy_shipped_pyc_to_cache(
                    &base_lib_dir.join(rel),
                    pycache,
                    cache_tag,
                    &mut boot_dirs,
                    &mut boot_seq,
                ) {
                    boot_copied.insert(*rel);
                    sync_copied_any = true;
                }
            }
            let shipped_or_absent = |rel: &str| {
                let p = base_lib_dir.join(rel);
                !p.as_std_path().is_file() || has_valid_shipped_pyc(&p, cache_tag)
            };
            let stdlib_shipped = has_valid_shipped_pyc(&base_lib_dir.join("inspect.py"), cache_tag)
                && has_valid_shipped_pyc(&base_lib_dir.join("typing.py"), cache_tag)
                && shipped_or_absent("asyncio/base_events.py")
                && shipped_or_absent("unittest/case.py");
            if stdlib_shipped {
                for rel in [
                    "inspect.py",
                    "typing.py",
                    "sqlite3/__init__.py",
                    "sqlite3/dbapi2.py",
                ] {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    let full = base_lib_dir.join(rel);
                    if try_copy_shipped_pyc_to_cache(
                        &full,
                        pycache,
                        cache_tag,
                        &mut boot_dirs,
                        &mut boot_seq,
                    ) {
                        sync_copied_any = true;
                        continue;
                    }
                    if enqueue_with_meta(full.as_std_path(), None, true, 1, 1, None) {
                        missing_stdlib_total += 1;
                    }
                }
            } else {
                for rel in [
                    "inspect.py",
                    "typing.py",
                    "sqlite3/__init__.py",
                    "sqlite3/dbapi2.py",
                ] {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    let full = base_lib_dir.join(rel);
                    if try_copy_shipped_pyc_to_cache(
                        &full,
                        pycache,
                        cache_tag,
                        &mut boot_dirs,
                        &mut boot_seq,
                    ) {
                        boot_copied.insert(rel);
                        sync_copied_any = true;
                    }
                }
                for rel in COLD_PYCACHE_STDLIB_BOOT_PREFIX_REL {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    if enqueue_with_meta(
                        base_lib_dir.join(rel).as_std_path(),
                        None,
                        true,
                        0,
                        0,
                        None,
                    ) {
                        missing_stdlib_boot_wave0 += 1;
                        missing_stdlib_total += 1;
                    }
                }
                for rel in COLD_PYCACHE_STDLIB_WAVE0_REL {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    if enqueue_with_meta(
                        base_lib_dir.join(rel).as_std_path(),
                        None,
                        true,
                        0,
                        1,
                        None,
                    ) {
                        missing_stdlib_boot_wave0 += 1;
                        missing_stdlib_total += 1;
                    }
                }
                for rel in COLD_PYCACHE_STDLIB_EARLY_REL {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    if enqueue_with_meta(
                        base_lib_dir.join(rel).as_std_path(),
                        None,
                        true,
                        2,
                        4,
                        None,
                    ) {
                        missing_stdlib_total += 1;
                    }
                }
                for rel in COLD_PYCACHE_STDLIB_TAIL_REL {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    if enqueue_with_meta(
                        base_lib_dir.join(rel).as_std_path(),
                        None,
                        true,
                        2,
                        5,
                        None,
                    ) {
                        missing_stdlib_total += 1;
                    }
                }
                for rel in COLD_PYCACHE_STDLIB_DEFERRED_REL {
                    if boot_copied.contains(rel) {
                        continue;
                    }
                    if enqueue_with_meta(
                        base_lib_dir.join(rel).as_std_path(),
                        None,
                        true,
                        3,
                        7,
                        None,
                    ) {
                        missing_stdlib_total += 1;
                    }
                }
            }
        }

        if need_plugin && let Some(dir) = plugin_vci_dir.as_deref() {
            // Put `_collector.py` (~160 KiB, largest file in the run) in band 2
            // so it starts immediately after Wave 0 stdlib (at t ~ 0 on
            // partial-shipped stdlib trees like `uvpartial`/`sentinel`).
            for name in ["_collector.py", "__init__.py"] {
                if enqueue_with_meta(dir.join(name).as_std_path(), None, false, 1, 2, None) {
                    missing_plugin_total += 1;
                }
            }
        }
        if need_pygments {
            if has_valid_shipped_pyc(&pygments_sentinel, cache_tag)
                && try_copy_shipped_pyc_to_cache(
                    &pygments_sentinel,
                    pycache,
                    cache_tag,
                    &mut boot_dirs,
                    &mut boot_seq,
                )
            {
                sync_copied_any = true;
            } else {
                for rel in COLD_PYCACHE_PYGMENTS_REL {
                    let wave = cold_pycache_venv_wave(rel);
                    let band = cold_pycache_venv_prio_band(rel, wave);
                    enqueue_with_meta(
                        venv.site_packages.join(rel).as_std_path(),
                        None,
                        true,
                        wave,
                        band,
                        Some((&mut boot_dirs, &mut boot_seq, &mut sync_copied_any)),
                    );
                }
            }
        }
        if need_venv {
            let venv_cfg_sentinel = venv.site_packages.join("_pytest/config/__init__.py");
            let venv_main_sentinel = venv.site_packages.join("_pytest/main.py");
            let venv_cfg_copied = try_copy_shipped_pyc_to_cache(
                &venv_cfg_sentinel,
                pycache,
                cache_tag,
                &mut boot_dirs,
                &mut boot_seq,
            );
            if venv_cfg_copied {
                sync_copied_any = true;
            }
            let venv_shipped =
                venv_cfg_copied && has_valid_shipped_pyc(&venv_main_sentinel, cache_tag);
            if venv_shipped {
                let _ = try_copy_shipped_pyc_to_cache(
                    &venv.site_packages.join("_virtualenv.py"),
                    pycache,
                    cache_tag,
                    &mut boot_dirs,
                    &mut boot_seq,
                );
            } else {
                let site_std = venv.site_packages.as_std_path();
                for pkg in COLD_PYCACHE_VENV_PACKAGES {
                    let root = venv.site_packages.join(pkg).into_std_path_buf();
                    let Ok(rmeta) = std::fs::symlink_metadata(&root) else {
                        continue;
                    };
                    if rmeta.file_type().is_file() && pkg.ends_with(".py") {
                        let wave = cold_pycache_venv_wave(pkg);
                        let band = cold_pycache_venv_prio_band(pkg, wave);
                        enqueue_with_meta(
                            &root,
                            Some(rmeta),
                            true,
                            wave,
                            band,
                            Some((&mut boot_dirs, &mut boot_seq, &mut sync_copied_any)),
                        );
                        continue;
                    }
                    if !rmeta.file_type().is_dir() {
                        continue;
                    }
                    let mut stack = vec![root];
                    while let Some(dir) = stack.pop() {
                        let Ok(rd) = std::fs::read_dir(&dir) else {
                            continue;
                        };
                        for ent in rd.flatten() {
                            let fname = ent.file_name();
                            if fname == OsStr::new("__pycache__") {
                                continue;
                            }
                            let full = ent.path();
                            let ft = ent.file_type().ok();
                            if ft.is_some_and(|t| t.is_symlink()) {
                                continue;
                            }
                            if ft.is_some_and(|t| t.is_dir()) {
                                stack.push(full);
                                continue;
                            }
                            if ft.is_some_and(|t| t.is_file()) {
                                if !fname.to_str().is_some_and(|n| n.ends_with(".py")) {
                                    continue;
                                }
                                let Ok(emeta) = std::fs::symlink_metadata(&full) else {
                                    continue;
                                };
                                let rel = full
                                    .strip_prefix(site_std)
                                    .ok()
                                    .and_then(Path::to_str)
                                    .unwrap_or_default();
                                let wave = cold_pycache_venv_wave(rel);
                                let band = cold_pycache_venv_prio_band(rel, wave);
                                enqueue_with_meta(
                                    &full,
                                    Some(emeta),
                                    true,
                                    wave,
                                    band,
                                    Some((&mut boot_dirs, &mut boot_seq, &mut sync_copied_any)),
                                );
                                continue;
                            }
                            let Ok(emeta) = std::fs::symlink_metadata(&full) else {
                                continue;
                            };
                            if emeta.file_type().is_dir() {
                                stack.push(full);
                            } else if emeta.file_type().is_file()
                                && fname.to_str().is_some_and(|n| n.ends_with(".py"))
                            {
                                let rel = full
                                    .strip_prefix(site_std)
                                    .ok()
                                    .and_then(Path::to_str)
                                    .unwrap_or_default();
                                let wave = cold_pycache_venv_wave(rel);
                                let band = cold_pycache_venv_prio_band(rel, wave);
                                enqueue_with_meta(
                                    &full,
                                    Some(emeta),
                                    true,
                                    wave,
                                    band,
                                    Some((&mut boot_dirs, &mut boot_seq, &mut sync_copied_any)),
                                );
                            }
                        }
                    }
                }
            }
        }

        let missing_venv_total = items
            .len()
            .saturating_sub(missing_stdlib_total + missing_plugin_total);
        let has_unshipped_plugin_work = need_plugin && missing_plugin_total > 0;
        if !cold_pycache_should_spawn_worker(
            items.len(),
            missing_stdlib_total,
            missing_venv_total,
            has_unshipped_plugin_work,
            unit_count,
        ) {
            for (_, src, _, allow_shipped, _, _, _) in &items {
                if *allow_shipped
                    && try_copy_shipped_pyc_to_cache(
                        Utf8Path::new(src),
                        pycache,
                        cache_tag,
                        &mut boot_dirs,
                        &mut boot_seq,
                    )
                {
                    sync_copied_any = true;
                }
            }
            // When uncompiled stdlib tail remains on a gated single-unit run,
            // return `None` so `_batch.py`'s in-process fallback can handle it
            // without spawning an extra Python interpreter. When `< 4` items
            // remain and sentinels were sync-copied in pure Rust, signal
            // `skip_batch_precompile` without spawning.
            if items.len() >= 4 {
                return None;
            }
            return sync_copied_any.then_some(BgPycachePrecompile {
                child: None,
                _manifest: None,
                stop_on_drop: false,
            });
        }

        let wave012_count = items.iter().filter(|it| it.4 <= 2).count();
        let workers = cold_pycache_worker_count(ncpu, wave012_count);
        let total_hot_bytes: u64 = items
            .iter()
            .filter(|it| it.4 <= 2)
            .map(|it| u64::try_from(it.0).unwrap_or(0))
            .sum();
        let defer_bytes = if workers > 1
            && missing_stdlib_boot_wave0 < COLD_PYCACHE_VIRGIN_STDLIB_BOOT_THRESHOLD
            && missing_venv_total >= 16
        {
            cold_pycache_boot_defer_bytes(total_hot_bytes, workers).max(64 * 1024)
        } else {
            cold_pycache_boot_defer_bytes(total_hot_bytes, workers)
        };
        if defer_bytes > 0 {
            let mut deferred_acc: u64 = 0;
            for it in &mut items {
                if it.5 == 0 {
                    let sz = u64::try_from(it.0).unwrap_or(0);
                    if deferred_acc < defer_bytes {
                        it.5 = 6;
                        deferred_acc = deferred_acc.saturating_add(sz);
                    }
                }
            }
        }
        // Chronological multi-tier scheduling:
        //   tier 0: boot stdlib, `.venv` framework, `_collector.py`, and early
        //           pre-fork stdlib heavyweights (`>= 8 KiB`, bands 0..=4),
        //   tier 1: boot + `.venv` framework small modules (`< 8 KiB`, bands
        //           0..=3) so `pluggy`/`iniconfig`/`pygments`/`_pytest` small
        //           files finish before post-fork `asyncio`/`unittest` tail,
        //   tier 2: post-fork stdlib tail heavyweights (`>= 8 KiB`, band 5),
        //   tier 3: remaining early/tail stdlib small modules (bands 4..=5),
        //   tier 4: deferred boot-prefix fallback (band 6),
        //   tier 5: Wave 3 tail modules (band 7).
        let tier_of = |it: &(i64, String, u64, bool, u8, u8, u32)| -> u8 {
            let is_small = it.0 < COLD_PYCACHE_HEAVYWEIGHT_MIN_BYTES;
            match it.5 {
                0..=3 => u8::from(is_small),
                4 => {
                    if is_small {
                        3
                    } else {
                        0
                    }
                }
                5 => {
                    if is_small {
                        3
                    } else {
                        2
                    }
                }
                6 => 4,
                _ => 5,
            }
        };
        items.sort_unstable_by(|a, b| {
            tier_of(a)
                .cmp(&tier_of(b))
                .then_with(|| a.5.cmp(&b.5))
                .then_with(|| {
                    if a.5 <= 1 {
                        a.6.cmp(&b.6)
                    } else {
                        b.0.cmp(&a.0).then_with(|| a.6.cmp(&b.6))
                    }
                })
        });

        let mut manifest = tempfile::Builder::new()
            .prefix("vci-pyc-pre-")
            .tempfile()
            .ok()?;
        let mut buf = String::with_capacity(items.len() * 100);
        for (sz, src, mt, allow_shipped, wave, _, _) in &items {
            use std::fmt::Write as _;
            let sh = if *allow_shipped { '1' } else { '0' };
            let _ = writeln!(buf, "{sz}\t{src}\t{mt}\t{sh}\t{wave}");
        }
        manifest.write_all(buf.as_bytes()).ok()?;
        manifest.flush().ok()?;
        let manifest_path = manifest.path().to_str()?.to_owned();

        let nice_level = cold_pycache_nice_level(unit_count, missing_stdlib_boot_wave0);
        let mut cmd = Command::new(venv.py_exe.as_str());
        cmd.arg("-S")
            .arg("-B")
            .arg("-c")
            .arg(COLD_PYCACHE_PRECOMPILE_SCRIPT)
            .arg(workers.to_string())
            .arg(&manifest_path)
            .arg(nice_level.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .env("PYTHONPYCACHEPREFIX", pycache.as_str());
        for key in ["HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR"] {
            if let Some(val) = env_var(env, key) {
                cmd.env(key, val);
            }
        }
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        let child = cmd.spawn().ok()?;
        Some(BgPycachePrecompile {
            child: Some(child),
            _manifest: Some(manifest),
            stop_on_drop: false,
        })
    }

    fn probe_stat_lookup_key(&self, env: &ChildEnv) -> Option<String> {
        compute_probe_stat_lookup_key(&self.project_dir, &self.uv, env)
    }

    /// Collect canonical paths and stat fingerprints for every input file that
    /// `probe_cache_key` reads or checks for absence. Used only after
    /// `probe_cache_key` has already validated `pyproject.toml` (no
    /// `[tool.uv.workspace]` or `[tool.uv.sources]`) and `uv.lock`.
    fn collect_probe_input_stats_with_git(
        &self,
        env: &ChildEnv,
        git_repo: Option<&GitRepo>,
    ) -> Option<(String, OptionalPathStats)> {
        let mut out: OptionalPathStats = Vec::new();
        let push_required = |out: &mut OptionalPathStats, path: &Path| -> Option<()> {
            let st = stat_non_symlink(path)?;
            out.push((path.to_string_lossy().into_owned(), Some(st)));
            Some(())
        };
        let push_optional = |out: &mut OptionalPathStats, path: &Path| -> Option<()> {
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_symlink() => None,
                Ok(m) => {
                    let st = stat_fingerprint_from_meta(&m);
                    out.push((path.to_string_lossy().into_owned(), Some(st)));
                    Some(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    out.push((path.to_string_lossy().into_owned(), None));
                    Some(())
                }
                Err(_) => None,
            }
        };

        push_required(
            &mut out,
            self.project_dir.join("pyproject.toml").as_std_path(),
        )?;

        let stop_root = git_repo
            .map(|g| g.root.as_path())
            .unwrap_or(self.project_dir.as_path());

        let mut ancestor_dirs: Vec<(&Utf8Path, Option<ConfigDirPresence>)> = Vec::with_capacity(4);
        for dir in self.project_dir.ancestors() {
            ancestor_dirs.push((dir, self.lookup_config_dir(dir)));
            if dir == stop_root {
                break;
            }
        }

        let mut uv_lock_dir: Option<Utf8PathBuf> = None;
        for &(dir, dir_presence) in &ancestor_dirs {
            let lock_p = dir.join("uv.lock");
            if let Some(p) = dir_presence
                && p.get("uv.lock").is_none()
            {
                out.push((lock_p.to_string(), None));
                continue;
            }
            match std::fs::symlink_metadata(lock_p.as_std_path()) {
                Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() => {
                    out.push((lock_p.to_string(), Some(stat_fingerprint_from_meta(&m))));
                    uv_lock_dir = Some(dir.to_owned());
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    out.push((lock_p.to_string(), None));
                }
                _ => return None,
            }
        }
        let _uv_lock_dir = uv_lock_dir?;

        for (depth, &(dir, dir_presence)) in ancestor_dirs.iter().enumerate() {
            for name in [
                ".python-version",
                ".python-versions",
                "uv.toml",
                "pytest.ini",
            ] {
                let p = dir.join(name);
                if let Some(pres) = dir_presence
                    && pres.get(name).is_none()
                {
                    out.push((p.to_string(), None));
                    continue;
                }
                push_optional(&mut out, p.as_std_path())?;
            }
            if depth > 0 {
                let p = dir.join("pyproject.toml");
                if let Some(pres) = dir_presence
                    && pres.get("pyproject.toml").is_none()
                {
                    out.push((p.to_string(), None));
                } else {
                    push_optional(&mut out, p.as_std_path())?;
                }
            }
        }

        if let Some(cfg) = env_var(env, "UV_CONFIG_FILE")
            && !cfg.is_empty()
        {
            push_required(&mut out, Path::new(&cfg))?;
        }
        if let Some(xdg_cfg) = env_var(env, "XDG_CONFIG_HOME")
            && !xdg_cfg.is_empty()
        {
            let p = PathBuf::from(xdg_cfg).join("uv").join("uv.toml");
            push_optional(&mut out, &p)?;
        }
        if let Some(home) = env_var(env, "HOME")
            && !home.is_empty()
        {
            let p = PathBuf::from(home)
                .join(".config")
                .join("uv")
                .join("uv.toml");
            push_optional(&mut out, &p)?;
        }

        Some((stop_root.to_string(), out))
    }

    fn repo_stop_and_roots_with_git(
        &self,
        git_repo: Option<&GitRepo>,
        raw_git_repo: Option<&GitRepo>,
    ) -> (Utf8PathBuf, Vec<Utf8PathBuf>) {
        let stop_root = git_repo
            .map(|g| g.root.clone())
            .unwrap_or_else(|| self.project_dir.clone());
        let mut repo_roots = Vec::new();
        if let Some(g) = git_repo {
            push_unique(&mut repo_roots, g.root.clone());
            push_unique(&mut repo_roots, g.raw_root.clone());
        }
        if let Some(g) = raw_git_repo {
            push_unique(&mut repo_roots, g.root.clone());
            push_unique(&mut repo_roots, g.raw_root.clone());
        }
        push_unique(&mut repo_roots, self.project_dir.clone());
        push_unique(&mut repo_roots, self.raw_project_dir.clone());
        (stop_root, repo_roots)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_pytest_probe_stat_cache_from_entry(
        &self,
        stat_dirs: &[Utf8PathBuf],
        stat_key: &str,
        env: &ChildEnv,
        content_cache_path: &Utf8Path,
        entry: &ResolvedPytestCacheEntry,
        uv_bin: Option<&NativeBinaryIdentity>,
        git_repo: Option<&GitRepo>,
        known_input_stats: Option<&(String, OptionalPathStats)>,
        uv_config_clean: bool,
    ) {
        let owned_input_stats;
        let resolved_input_stats = match known_input_stats {
            Some(pair) => Some(pair),
            None => {
                owned_input_stats = self.collect_probe_input_stats_with_git(env, git_repo);
                owned_input_stats.as_ref()
            }
        };
        write_pytest_probe_stat_cache_entry_for_project(
            &self.project_dir,
            &self.uv,
            stat_dirs,
            stat_key,
            env,
            content_cache_path,
            entry,
            uv_bin,
            git_repo,
            resolved_input_stats,
            uv_config_clean,
            None,
        );
    }

    #[cfg(test)]
    fn probe_cache_keys_with_git(
        &self,
        env: &ChildEnv,
        git_repo: Option<&GitRepo>,
        raw_git_repo: Option<&GitRepo>,
    ) -> Option<PytestProbeCacheKeys> {
        self.probe_cache_keys_with_git_and_presences(env, git_repo, raw_git_repo, None)
    }

    fn probe_cache_keys_with_git_and_presences(
        &self,
        env: &ChildEnv,
        git_repo: Option<&GitRepo>,
        raw_git_repo: Option<&GitRepo>,
        dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
    ) -> Option<PytestProbeCacheKeys> {
        if probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE") {
            return None;
        }
        let uv_bin = self.resolve_native_uv(env)?;
        let loaded_pyproject = self.load_project_pyproject().ok()?;
        let loaded_uv_lock = self.load_project_uv_lock();
        let loaded_python_version = self.load_project_python_version().ok();
        let lookup = |dir: &Utf8Path| {
            dir_presences
                .and_then(|m| m.get(dir).copied())
                .or_else(|| self.lookup_config_dir(dir))
        };
        compute_probe_cache_keys_with_git(
            &self.project_dir,
            &self.raw_project_dir,
            env,
            git_repo,
            raw_git_repo,
            uv_bin,
            loaded_pyproject,
            loaded_uv_lock,
            loaded_python_version,
            Some(&lookup),
            false,
        )
    }

    #[cfg(test)]
    fn probe_cache_keys(&self, env: &ChildEnv) -> Option<PytestProbeCacheKeys> {
        let git_repo = find_git_repo(&self.project_dir);
        let raw_git_repo = if self.raw_project_dir != self.project_dir {
            find_git_repo(&self.raw_project_dir)
        } else {
            None
        };
        self.probe_cache_keys_with_git(env, git_repo.as_ref(), raw_git_repo.as_ref())
    }

    #[cfg(test)]
    fn probe_cache_key(&self, env: &ChildEnv) -> Option<String> {
        self.probe_cache_keys(env).map(|k| k.portable_key)
    }

    /// Verify that `.venv` in `self.project_dir` matches `pyproject.toml` and
    /// `uv.lock` with `--locked` and `--exact` parity and no overriding `uv`
    /// config/env is active. When `require_pytest_script` is true, also
    /// verifies `.venv/bin/pytest` (or `Scripts/pytest.exe`) is present and
    /// valid for direct execution without spawning `uv run`.
    fn verify_direct_venv(
        &self,
        env: &ChildEnv,
        require_pytest_script: bool,
    ) -> Option<VerifiedDirectVenv> {
        let (verified, _extras, write_task) =
            self.verify_direct_venv_inner(env, require_pytest_script, None, None, None)?;
        if let Some(task) = write_task {
            let lookup = |dir: &Utf8Path| self.lookup_config_dir(dir);
            task.execute(
                &self.project_dir,
                self.git_repo(),
                env,
                &verified,
                Some(&lookup),
                false,
            );
        }
        Some(verified)
    }

    fn verify_direct_venv_inner(
        &self,
        env: &ChildEnv,
        require_pytest_script: bool,
        known_uv_bin: Option<&NativeBinaryIdentity>,
        preloaded: Option<&PreloadedProjectInputs>,
        external_roots: Option<&PytestCacheRoots>,
    ) -> Option<(
        VerifiedDirectVenv,
        Option<VerifiedDirectVenvExtras>,
        Option<DirectVenvCacheWriteTask>,
    )> {
        self.verify_direct_venv_inner_with_hints(
            env,
            require_pytest_script,
            known_uv_bin,
            preloaded,
            external_roots,
            None,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_direct_venv_inner_with_hints(
        &self,
        env: &ChildEnv,
        require_pytest_script: bool,
        known_uv_bin: Option<&NativeBinaryIdentity>,
        preloaded: Option<&PreloadedProjectInputs>,
        external_roots: Option<&PytestCacheRoots>,
        dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
        preloaded_pyproject: Option<LoadedPyproject>,
        defer_base_lib_dir_check: bool,
    ) -> Option<(
        VerifiedDirectVenv,
        Option<VerifiedDirectVenvExtras>,
        Option<DirectVenvCacheWriteTask>,
    )> {
        // Never bypass a custom VCI_UV wrapper; require native `uv` on PATH so
        // missing-uv errors still surface through `not_installed`.
        if self.uv != OsStr::new("uv") {
            return None;
        }
        if !direct_venv_env_vars_clean(env) {
            return None;
        }

        let cache_key =
            direct_venv_cache_key(&self.project_dir, &self.uv, env, require_pytest_script);
        let (cache_dirs, existing_cache_dirs) = if cache_key.is_some() {
            if let Some(roots) = external_roots {
                roots.probe_dirs_split(PYTEST_DIRECT_VENV_CACHE_BUCKET)
            } else {
                let git_repo = self.git_repo();
                let raw_git_repo = self.raw_git_repo();
                let dirs = probe_cache_dirs_with_git(
                    &self.project_dir,
                    &self.raw_project_dir,
                    git_repo,
                    raw_git_repo,
                    env,
                    PYTEST_DIRECT_VENV_CACHE_BUCKET,
                );
                let existing = filter_existing_dirs(&dirs);
                (dirs, existing)
            }
        } else {
            (Vec::new(), Vec::new())
        };
        let resolve_uv = || self.resolve_uv_paths(env);
        if let Some(key) = cache_key.as_deref()
            && !existing_cache_dirs.is_empty()
            && let Some(hit) = read_direct_venv_cache_with_git(
                &existing_cache_dirs,
                key,
                &self.project_dir,
                self.git_repo(),
                &self.uv,
                env,
                require_pytest_script,
                Some(&self.canon_cache),
                Some(&resolve_uv),
            )
        {
            return Some((hit, None, None));
        }
        // A prior `vci plan` or `vci run` probe wrote the `require_pytest_script=false`
        // entry (either standalone in `pytest-direct-venv-v1` or coalesced into
        // `pytest-probe-stat-v1`); reuse it after validating `.venv/bin/pytest`
        // directly so a follow-up `vci run` never re-parses `uv.lock` or re-scans
        // `site-packages`.
        if require_pytest_script
            && !existing_cache_dirs.is_empty()
            && let Some(probe_key) = direct_venv_cache_key(&self.project_dir, &self.uv, env, false)
            && let Some(hit) = read_direct_venv_cache_with_git(
                &existing_cache_dirs,
                &probe_key,
                &self.project_dir,
                self.git_repo(),
                &self.uv,
                env,
                false,
                Some(&self.canon_cache),
                Some(&resolve_uv),
            )
            && pytest_console_script_valid(hit.pytest_script.as_std_path())
        {
            return Some((hit, None, None));
        }
        if !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE")
            && let Some(stat_key) = compute_probe_stat_lookup_key(&self.project_dir, &self.uv, env)
        {
            let existing_stat_dirs = if let Some(roots) = external_roots {
                roots.probe_dirs_split(PYTEST_PROBE_STAT_CACHE_BUCKET).1
            } else {
                filter_existing_dirs(&probe_cache_dirs_with_git(
                    &self.project_dir,
                    &self.raw_project_dir,
                    self.git_repo(),
                    self.raw_git_repo(),
                    env,
                    PYTEST_PROBE_STAT_CACHE_BUCKET,
                ))
            };
            if !existing_stat_dirs.is_empty()
                && let Some(hit) = read_direct_venv_from_probe_stat_cache(
                    &existing_stat_dirs,
                    &stat_key,
                    &self.project_dir,
                    self.git_repo(),
                    &self.uv,
                    env,
                    require_pytest_script,
                    Some(&self.canon_cache),
                    Some(&resolve_uv),
                )
            {
                return Some((hit, None, None));
            }
        }

        let owned_uv_bin;
        let uv_bin = match known_uv_bin {
            Some(b) => b,
            None => {
                owned_uv_bin = self.resolve_native_uv(env)?;
                &owned_uv_bin
            }
        };

        let config_clean = match preloaded {
            Some(p) => p.direct_venv_config_clean,
            None => {
                let stop_root = self.git_root().unwrap_or(self.project_dir.as_path());
                let config_lookup = |d: &Utf8Path| {
                    dir_presences
                        .and_then(|m| m.get(d).copied())
                        .or_else(|| self.lookup_config_dir(d))
                };
                direct_venv_config_clean_with_stop_root(
                    &self.project_dir,
                    stop_root,
                    env,
                    self.lookup_uv_config_clean_stop_root(env).as_deref(),
                    Some(&config_lookup),
                )
            }
        };
        if !config_clean {
            return None;
        }

        let venv_raw = self.project_dir.join(".venv");
        let venv_lmeta = std::fs::symlink_metadata(venv_raw.as_std_path()).ok()?;
        let (canon_venv, venv_is_real_dir) = if venv_lmeta.file_type().is_dir() {
            self.canon_cache.seed_canonical(venv_raw.as_std_path());
            (venv_raw, true)
        } else if venv_lmeta.file_type().is_symlink() {
            if !venv_raw.is_dir() {
                return None;
            }
            (self.canon_cache.canonicalize_utf8(&venv_raw).ok()?, false)
        } else {
            return None;
        };
        let pyvenv_cfg_path = canon_venv.join("pyvenv.cfg");
        let (pyvenv_cfg_bytes, pyvenv_cfg_stat) =
            read_file_and_non_symlink_stat(pyvenv_cfg_path.as_std_path()).ok()?;
        let (pyvenv_strict, pyvenv_fallback);
        let pyvenv: &BTreeMap<String, String> =
            if let Some(strict) = parse_pyvenv_cfg_strict_bytes(&pyvenv_cfg_bytes) {
                pyvenv_strict = Some(strict);
                pyvenv_strict.as_ref().expect("just set to Some")
            } else {
                pyvenv_strict = None;
                pyvenv_fallback = parse_pyvenv_cfg_bytes(&pyvenv_cfg_bytes)?;
                &pyvenv_fallback
            };
        if pyvenv.get("uv").is_none_or(|v| v.is_empty()) {
            return None;
        }
        if pyvenv.get("implementation").is_some_and(|v| v != "CPython") {
            return None;
        }
        if pyvenv
            .get("include-system-site-packages")
            .is_some_and(|v| !v.eq_ignore_ascii_case("false"))
        {
            return None;
        }
        let py_ver_str = pyvenv.get("version_info")?;
        let py_ver = parse_py_version_3(py_ver_str)?;
        let home = pyvenv.get("home").filter(|v| !v.is_empty())?;
        if !python_preference_matches_home(env, home, Some(&self.canon_cache)) {
            return None;
        }
        let pin_ok = if let Some(p) = preloaded {
            python_version_pin_matches_bytes(p.python_version_bytes.as_deref(), py_ver_str)
        } else {
            match self.load_project_python_version() {
                Ok(LoadedPythonVersion::Present { bytes, .. }) => {
                    python_version_pin_matches_bytes(Some(&bytes), py_ver_str)
                }
                Ok(LoadedPythonVersion::Absent) => true,
                Err(_) => python_version_pin_matches(&self.project_dir, py_ver_str, None),
            }
        };
        if !pin_ok {
            return None;
        }

        let (bin_dir, py_exe, pytest_script) = if cfg!(windows) {
            let b = canon_venv.join("Scripts");
            let e = b.join("python.exe");
            let p = b.join("pytest.exe");
            (b, e, p)
        } else {
            let b = canon_venv.join("bin");
            let e = b.join("python");
            let p = b.join("pytest");
            (b, e, p)
        };
        let existing_python_elf_dirs = external_roots
            .map(|r| r.xdg_first_dirs_split(PYTEST_PYTHON_ELF_CACHE_BUCKET).1)
            .unwrap_or_default();
        let resolved_py = resolve_python_binary_with_elf_cache(
            py_exe.as_std_path(),
            env,
            Some(&self.canon_cache),
            &existing_python_elf_dirs,
        )?;
        let (py_bin, py_file, py_edges, cached_python_elf) = (
            resolved_py.identity,
            resolved_py.file,
            resolved_py.edges,
            resolved_py.cached_elf,
        );
        self.canon_cache
            .seed_canonical(Path::new(&py_bin.canonical_path));

        if require_pytest_script && !pytest_console_script_valid(pytest_script.as_std_path()) {
            return None;
        }

        let loaded_pyproject = if preloaded.is_none() {
            preloaded_pyproject.or_else(|| self.load_project_pyproject().ok())
        } else {
            None
        };
        let loaded_uv_lock = if preloaded.and_then(|p| p.uv_lock_bytes.as_deref()).is_none() {
            Some(self.load_project_uv_lock()?)
        } else {
            None
        };
        let uv_lock_seed_ctx =
            (self.raw_project_dir == self.project_dir).then_some((env, external_roots));
        let expected_dists = verify_pyproject_lock_and_expected_dists_with_seed(
            &self.project_dir,
            py_ver,
            preloaded,
            loaded_pyproject.as_ref().map(|p| p.table.as_ref()),
            loaded_uv_lock.as_ref(),
            uv_lock_seed_ctx,
        )?;
        let inline_metadata_for_digest =
            !require_pytest_script && !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE");
        let site_scan = read_exact_venv_site_packages_detailed_with_options(
            &canon_venv,
            py_ver,
            inline_metadata_for_digest,
        )?;
        if site_scan.installed != expected_dists {
            return None;
        }

        let base_lib_dir = if defer_base_lib_dir_check {
            base_lib_dir_candidate(home, py_ver)
        } else {
            base_lib_dir_from_pyvenv_home(home, py_ver)
        };

        let verified = VerifiedDirectVenv {
            canon_venv,
            bin_dir,
            py_exe,
            pytest_script,
            pyvenv_home: home.to_owned(),
            site_packages: site_scan.site_packages.clone(),
            base_lib_dir,
            expected_dists,
        };
        let write_task = if let Some(ref key) = cache_key
            && !cache_dirs.is_empty()
        {
            Some(DirectVenvCacheWriteTask {
                dirs: cache_dirs,
                key: key.clone(),
                require_pytest_script,
                py_ver,
                uv_bin: uv_bin.clone(),
                py_bin: py_bin.clone(),
                pyvenv_cfg_stat: pyvenv_cfg_stat.clone(),
                pyproject_stat: preloaded
                    .and_then(|p| p.pyproject_stat.clone())
                    .or_else(|| loaded_pyproject.as_ref().and_then(|p| p.stat.clone())),
                uv_lock_stat: preloaded
                    .and_then(|p| p.uv_lock_stat.clone())
                    .or_else(|| loaded_uv_lock.as_ref().and_then(|l| l.stat.clone())),
                optional_paths: preloaded.and_then(|p| p.direct_venv_optional_paths.clone()),
                lib_dir_stat: site_scan.lib_dir_stat.clone(),
                site_packages_stat: site_scan.site_packages_stat.clone(),
                site_child_stats: Some(site_scan.site_child_stats.clone()),
            })
        } else {
            None
        };
        let extras = VerifiedDirectVenvExtras {
            py_bin,
            py_file,
            py_edges,
            cached_python_elf,
            pyvenv_cfg_bytes,
            pyvenv_cfg_stat,
            pyvenv_strict,
            venv_is_real_dir,
            cache_key,
            site_scan,
        };
        Some((verified, Some(extras), write_task))
    }

    fn cached_probe_verified_venv(&self, env: &ChildEnv) -> Option<VerifiedDirectVenv> {
        if direct_venv_run_disabled(env) {
            return None;
        }
        if let Some(key) = direct_venv_cache_key(&self.project_dir, &self.uv, env, false)
            && let Ok(guard) = self.probe_verified_venv.lock()
            && let Some((ref cached_key, ref venv)) = *guard
            && cached_key == &key
            && pytest_console_script_valid(venv.pytest_script.as_std_path())
        {
            return Some(venv.clone());
        }
        None
    }

    fn verified_direct_venv_for_run(&self, env: &ChildEnv) -> Option<VerifiedDirectVenv> {
        if direct_venv_run_disabled(env) {
            return None;
        }
        // If `try_direct_venv_probe` already verified `.venv` in this process
        // for the same env/project, only the pytest console script remains to
        // check before direct execution.
        if let Some(venv) = self.cached_probe_verified_venv(env) {
            return Some(venv);
        }
        self.verify_direct_venv(env, true)
    }

    /// Cold-start fast-path when the warm probe cache misses (e.g. a fresh CI
    /// runner where `uv sync --locked` already populated `.venv`): if `.venv`
    /// is verified to match `pyproject.toml` and `uv.lock` with `--locked` and
    /// `--exact` parity (and no overriding `uv` config/env is active), assemble
    /// `EnvProbe` directly in Rust when the layout and base interpreter identity
    /// are proven standard, or fall back to `.venv/bin/python <script>`.
    /// Returns `None` on any deviation or mismatch so the caller falls back to
    /// `uv run --locked --exact --no-env-file`.
    #[cfg(test)]
    fn try_direct_venv_probe(
        &self,
        env: &ChildEnv,
        script: &Utf8Path,
    ) -> Option<(EnvProbe, String, PytestProbeDeps)> {
        let external_roots = PytestCacheRoots::resolve(
            &self.project_dir,
            &self.raw_project_dir,
            self.git_repo(),
            self.raw_git_repo(),
            env,
        );
        self.try_direct_venv_probe_with_uv_and_script(
            env,
            Some(script),
            None,
            None,
            &external_roots,
            None,
            None,
        )
        .and_then(|(p, l, d, _, _)| {
            let line = if l.is_empty() {
                format_pure_rust_probe_line(&p)?
            } else {
                l
            };
            Some((p, line, d))
        })
    }

    #[cfg(test)]
    fn try_pure_rust_venv_probe(
        &self,
        env: &ChildEnv,
    ) -> Option<(EnvProbe, String, PytestProbeDeps)> {
        if direct_venv_probe_disabled(env) || pure_rust_venv_probe_disabled(env) {
            return None;
        }
        let external_roots = PytestCacheRoots::resolve(
            &self.project_dir,
            &self.raw_project_dir,
            self.git_repo(),
            self.raw_git_repo(),
            env,
        );
        let (venv, extras, write_task) =
            self.verify_direct_venv_inner(env, false, None, None, Some(&external_roots))?;
        let mut write_task = write_task;
        self.try_pure_rust_direct_venv_probe_from_verified(
            env,
            &venv,
            extras.as_ref(),
            &mut write_task,
            &external_roots,
            None,
        )
        .and_then(|(p, l, d, _, _)| {
            let line = if l.is_empty() {
                format_pure_rust_probe_line(&p)?
            } else {
                l
            };
            Some((p, line, d))
        })
    }

    fn try_direct_venv_probe_full(
        &self,
        env: &ChildEnv,
        known_uv_bin: Option<&NativeBinaryIdentity>,
        preloaded: Option<&PreloadedProjectInputs>,
        external_roots: &PytestCacheRoots,
        dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
        preloaded_pyproject: Option<LoadedPyproject>,
    ) -> Option<(
        EnvProbe,
        String,
        PytestProbeDeps,
        Option<NativeBinaryIdentity>,
        PrecomputedProbeWriteData,
    )> {
        self.try_direct_venv_probe_with_uv_and_script(
            env,
            None,
            known_uv_bin,
            preloaded,
            external_roots,
            dir_presences,
            preloaded_pyproject,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_direct_venv_probe_with_uv_and_script(
        &self,
        env: &ChildEnv,
        existing_script: Option<&Utf8Path>,
        known_uv_bin: Option<&NativeBinaryIdentity>,
        preloaded: Option<&PreloadedProjectInputs>,
        external_roots: &PytestCacheRoots,
        dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
        preloaded_pyproject: Option<LoadedPyproject>,
    ) -> Option<(
        EnvProbe,
        String,
        PytestProbeDeps,
        Option<NativeBinaryIdentity>,
        PrecomputedProbeWriteData,
    )> {
        if direct_venv_probe_disabled(env) {
            return None;
        }
        let defer_base_lib_check = !pure_rust_venv_probe_disabled(env);
        let (mut venv, extras, write_task) = self.verify_direct_venv_inner_with_hints(
            env,
            false,
            known_uv_bin,
            preloaded,
            Some(external_roots),
            dir_presences,
            preloaded_pyproject,
            defer_base_lib_check,
        )?;

        // Pure-Rust `.venv` direct probe (0 Python processes spawned).
        // Fail-closed: any non-standard layout, env var, symlink, `.pth`/editable
        // install, or unprovable base interpreter falls through to `vci_probe.py`
        // reusing the already-verified `.venv` without re-verifying it.
        let mut pending_write_task = write_task;
        if !pure_rust_venv_probe_disabled(env) {
            let pure_res = self.try_pure_rust_direct_venv_probe_from_verified(
                env,
                &venv,
                extras.as_ref(),
                &mut pending_write_task,
                external_roots,
                dir_presences,
            );
            if let Some(res) = pure_res {
                return Some(res);
            }
        }
        if defer_base_lib_check
            && venv
                .base_lib_dir
                .as_ref()
                .is_some_and(|p| !p.as_std_path().is_dir())
        {
            venv.base_lib_dir = None;
        }
        let py_bin = extras.as_ref().map(|e| e.py_bin.clone());
        let mut fallback_precomputed = PrecomputedProbeWriteData::default();
        if let Some(ref e) = extras {
            fallback_precomputed.pyvenv_cfg = Some((
                venv.canon_venv.join("pyvenv.cfg").as_str().to_owned(),
                e.pyvenv_cfg_bytes.clone(),
                e.pyvenv_cfg_stat.clone(),
            ));
            fallback_precomputed.dir_fps.insert(
                e.site_scan.site_packages.as_str().to_owned(),
                e.site_scan.dir_fp.clone(),
            );
        }

        // Fallback: run `vci_probe.py` directly under `.venv/bin/python`.
        let owned_tmp;
        let script_buf;
        let script: &Utf8Path = match existing_script {
            Some(s) => s,
            None => {
                owned_tmp = tempfile::Builder::new()
                    .prefix("vci-probe-")
                    .tempdir()
                    .ok()?;
                script_buf = utf8_tmp(&owned_tmp).ok()?.join("vci_probe.py");
                std::fs::write(&script_buf, PROBE_SCRIPT).ok()?;
                &script_buf
            }
        };

        let mut cmd = Command::new(venv.py_exe.as_str());
        cmd.current_dir(&self.project_dir).stdin(Stdio::null());
        if can_skip_site_in_direct_probe(&self.project_dir, &venv, env) {
            cmd.arg("-S")
                .arg(script.as_str())
                .arg(venv.site_packages.as_str());
        } else {
            cmd.arg(script.as_str());
        }
        apply_env(&mut cmd, env);
        let new_path =
            prepend_path_dir(venv.bin_dir.as_std_path(), env_var(env, "PATH").as_deref())?;
        cmd.env("PATH", new_path)
            .env("VIRTUAL_ENV", venv.canon_venv.as_str())
            .env_remove("PYTHONPATH")
            .env_remove("PYTHONPYCACHEPREFIX")
            .env_remove("UV_ENV_FILE")
            .env("UV_NO_ENV_FILE", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1");

        // Overlap writing the direct-venv stat cache with the `python -S` probe
        // subprocess so the probe starts immediately after verification.
        let git_repo = self.git_repo();
        let config_lookup = |dir: &Utf8Path| self.lookup_config_dir(dir);
        let out = std::thread::scope(|s| {
            let cache_handle = pending_write_task.map(|task| {
                s.spawn(|| {
                    task.execute(
                        &self.project_dir,
                        git_repo,
                        env,
                        &venv,
                        Some(&config_lookup),
                        false,
                    )
                })
            });
            let _s = vci_core::span!(
                info,
                "vci.adapter.tool",
                tool = "python (direct venv probe)"
            );
            let res = cmd.output().ok();
            if let Some(h) = cache_handle {
                let _ = h.join();
            }
            res
        })?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let line = stdout
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE "))?
            .to_owned();
        let deps_line = stdout
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE-DEPS "))?;
        let deps = serde_json::from_str::<PytestProbeDeps>(deps_line).ok()?;
        let probe = parse_probe(&line).ok()?;

        // Post-check: the interpreter really ran inside this `.venv` and
        // `importlib.metadata` reported the exact distribution set `uv.lock`
        // predicted. Otherwise fall back to `uv run`.
        let reported_prefix = self
            .canon_cache
            .canonicalize_utf8(Utf8Path::new(&probe.prefix))
            .ok()?;
        if reported_prefix != venv.canon_venv || probe.dists != venv.expected_dists {
            return None;
        }

        // Populate the base-interpreter identity cache so future fresh clones
        // or cold plans sharing this base interpreter skip spawning Python even
        // on non-Linux or dynamically-linked Python builds.
        if let Some(ref base_lib) = venv.base_lib_dir
            && let Some(ref pb) = py_bin
                .clone()
                .or_else(|| native_binary_identity_at(venv.py_exe.as_std_path()))
        {
            let base_dirs = external_roots.xdg_first_dirs(PYTEST_BASE_INTERP_CACHE_BUCKET);
            if !base_dirs.is_empty() {
                let canon_base_lib = self
                    .canon_cache
                    .canonicalize_utf8(base_lib)
                    .unwrap_or_else(|_| base_lib.clone());
                let bkey = base_interp_cache_key(&pb.canonical_path, &canon_base_lib);
                write_base_interp_cache(
                    &base_dirs,
                    &bkey,
                    &probe,
                    &deps,
                    pb,
                    &venv.canon_venv,
                    None,
                );
            }
        }

        if let Some(key) = direct_venv_cache_key(&self.project_dir, &self.uv, env, false)
            && let Ok(mut guard) = self.probe_verified_venv.lock()
        {
            *guard = Some((key, venv));
        }
        Some((probe, line, deps, py_bin, fallback_precomputed))
    }

    fn try_pure_rust_direct_venv_probe_from_verified(
        &self,
        env: &ChildEnv,
        venv: &VerifiedDirectVenv,
        extras: Option<&VerifiedDirectVenvExtras>,
        write_task: &mut Option<DirectVenvCacheWriteTask>,
        external_roots: &PytestCacheRoots,
        dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
    ) -> Option<(
        EnvProbe,
        String,
        PytestProbeDeps,
        Option<NativeBinaryIdentity>,
        PrecomputedProbeWriteData,
    )> {
        let _s = vci_core::span!(
            info,
            "vci.adapter.tool",
            tool = "rust (direct venv probe)",
            outcome = vci_core::trace::Empty
        );
        macro_rules! fallback {
            ($reason:expr) => {{
                vci_core::record!(_s, "outcome", $reason);
                return None;
            }};
        }
        if !pure_rust_probe_env_vars_clean(env) {
            fallback!("env_dirty");
        }

        // `.venv` and its directory hierarchy must be real directories (no
        // symlinks that could diverge `sys.prefix` or escape `.venv`).
        // When `extras.is_some()`, `verify_direct_venv_inner` + `site_scan`
        // already verified `.venv`, `.venv/lib`, `.venv/lib/pythonX.Y`, and
        // `.venv/lib/pythonX.Y/site-packages` via `symlink_metadata`, and
        // `canon_cache` records `.venv/bin` while resolving `.venv/bin/python`.
        let venv_raw = self.project_dir.join(".venv");
        if let Some(e) = extras {
            if !e.venv_is_real_dir || venv_raw != venv.canon_venv {
                fallback!("venv_symlink");
            }
            if !self
                .canon_cache
                .is_known_real_dir(venv.bin_dir.as_std_path())
                && !is_real_non_symlink_dir(venv.bin_dir.as_std_path())
            {
                fallback!("venv_bin_or_sp_symlink");
            }
        } else {
            if venv_raw != venv.canon_venv || !is_real_non_symlink_dir(venv_raw.as_std_path()) {
                fallback!("venv_symlink");
            }
            if !is_real_non_symlink_dir(venv.bin_dir.as_std_path())
                || !is_real_non_symlink_dir(venv.site_packages.as_std_path())
            {
                fallback!("venv_bin_or_sp_symlink");
            }
            if !cfg!(windows) {
                let venv_lib = venv.canon_venv.join("lib");
                let Some(venv_py_dir) = venv.site_packages.parent() else {
                    fallback!("venv_py_dir_missing");
                };
                if !is_real_non_symlink_dir(venv_lib.as_std_path())
                    || !is_real_non_symlink_dir(venv_py_dir.as_std_path())
                {
                    fallback!("venv_lib_symlink");
                }
            }
        }

        // Strictly validate `.venv/pyvenv.cfg` (non-symlink regular file,
        // unique known keys, CPython, `include-system-site-packages` absent or
        // `false`, canonicalized `home` matching `base_prefix` and `py_bin`).
        let pyvenv_cfg_path = venv.canon_venv.join("pyvenv.cfg");
        let (pyvenv_cfg_bytes_owned, pyvenv_cfg_stat, pyvenv_owned);
        let (pyvenv_cfg_bytes, pyvenv): (&[u8], &BTreeMap<String, String>) = match extras {
            Some(e) => {
                if e.pyvenv_cfg_stat.is_none() {
                    fallback!("pyvenv_cfg_symlink");
                }
                let Some(strict) = e.pyvenv_strict.as_ref() else {
                    fallback!("pyvenv_cfg_strict");
                };
                pyvenv_cfg_stat = e.pyvenv_cfg_stat.clone();
                (&e.pyvenv_cfg_bytes, strict)
            }
            None => {
                let Ok(Some((b, st))) =
                    read_non_symlink_file_and_stat(pyvenv_cfg_path.as_std_path())
                else {
                    fallback!("pyvenv_cfg_symlink");
                };
                let Some(strict) = parse_pyvenv_cfg_strict_bytes(&b) else {
                    fallback!("pyvenv_cfg_strict");
                };
                pyvenv_cfg_stat = Some(st);
                pyvenv_cfg_bytes_owned = b;
                pyvenv_owned = strict;
                (&pyvenv_cfg_bytes_owned, &pyvenv_owned)
            }
        };
        if pyvenv.get("uv").is_none_or(|v| v.is_empty()) {
            fallback!("pyvenv_no_uv");
        }
        if pyvenv.get("implementation").map(String::as_str) != Some("CPython") {
            fallback!("pyvenv_not_cpython");
        }
        // Per PEP 405, omitting `include-system-site-packages` defaults to `false`.
        if pyvenv
            .get("include-system-site-packages")
            .is_some_and(|v| !v.eq_ignore_ascii_case("false"))
        {
            fallback!("pyvenv_system_site_packages");
        }
        if pyvenv
            .get("relocatable")
            .is_some_and(|v| !v.eq_ignore_ascii_case("false"))
        {
            fallback!("pyvenv_relocatable");
        }
        let Some(py_ver_str) = pyvenv.get("version_info").map(String::as_str) else {
            fallback!("pyvenv_no_version_info");
        };
        let Some(py_ver) = parse_py_version_3(py_ver_str) else {
            fallback!("pyvenv_bad_version_info");
        };
        if let Some(pv) = pyvenv.get("python-version") {
            let expected_short = format!("{}.{}", py_ver.0, py_ver.1);
            if pv != &expected_short && pv != py_ver_str {
                fallback!("pyvenv_python_version_mismatch");
            }
        }
        let Some(home) = pyvenv.get("home").filter(|v| !v.is_empty()) else {
            fallback!("pyvenv_no_home");
        };
        let home_path = Utf8Path::new(home);
        if !home_path.is_absolute() {
            fallback!("pyvenv_home_relative");
        }
        let (python_elf_dirs, existing_python_elf_dirs) =
            external_roots.xdg_first_dirs_split(PYTEST_PYTHON_ELF_CACHE_BUCKET);
        let (py_bin, owned_py_file, owned_py_edges, owned_cached_python_elf): (
            NativeBinaryIdentity,
            Option<std::fs::File>,
            Option<ElfFileEdges>,
            Option<PythonElfCacheEntry>,
        ) = match extras {
            Some(e) => (e.py_bin.clone(), None, None, None),
            None => match resolve_python_binary_with_elf_cache(
                venv.py_exe.as_std_path(),
                env,
                Some(&self.canon_cache),
                &existing_python_elf_dirs,
            ) {
                Some(r) => (r.identity, r.file, r.edges, r.cached_elf),
                None => fallback!("py_bin_identity"),
            },
        };
        let py_file_ref = extras
            .and_then(|e| e.py_file.as_ref())
            .or(owned_py_file.as_ref());
        let py_edges_ref = extras
            .and_then(|e| e.py_edges.as_ref())
            .or(owned_py_edges.as_ref());
        let cached_python_elf_ref = extras
            .and_then(|e| e.cached_python_elf.as_ref())
            .or(owned_cached_python_elf.as_ref());
        // CPython resolves `pyvenv.cfg` `home` via realpath for `sys.base_prefix`
        // and `sys.path` (which matters when `uv` creates version-alias symlinks
        // such as `cpython-3.14-linux-x86_64-gnu` -> `cpython-3.14.4-...`).
        // Fast path: when `home` already equals the parent of `py_bin.canonical_path`
        // (which is canonical), `home` is already canonical and matches `py_bin`.
        let canon_home =
            if Path::new(&py_bin.canonical_path).parent() == Some(home_path.as_std_path()) {
                home_path.to_owned()
            } else {
                let Ok(c) = self.canon_cache.canonicalize_utf8(home_path) else {
                    fallback!("pyvenv_home_canon");
                };
                if Path::new(&py_bin.canonical_path).parent() != Some(c.as_std_path()) {
                    fallback!("py_bin_outside_home");
                }
                c
            };
        let base_prefix = if cfg!(windows) {
            canon_home.clone()
        } else {
            if canon_home.file_name() != Some("bin") {
                fallback!("pyvenv_home_not_bin");
            }
            let Some(p) = canon_home.parent() else {
                fallback!("pyvenv_home_no_parent");
            };
            p.to_owned()
        };
        if let Some(bp) = pyvenv.get("base-prefix")
            && bp != base_prefix.as_str()
            && self
                .canon_cache
                .canonicalize_utf8(Utf8Path::new(bp))
                .ok()
                .as_deref()
                != Some(base_prefix.as_path())
        {
            fallback!("pyvenv_base_prefix_mismatch");
        }
        if let Some(bep) = pyvenv.get("base-exec-prefix")
            && bep != base_prefix.as_str()
            && self
                .canon_cache
                .canonicalize_utf8(Utf8Path::new(bep))
                .ok()
                .as_deref()
                != Some(base_prefix.as_path())
        {
            fallback!("pyvenv_base_exec_prefix_mismatch");
        }
        if let Some(be) = pyvenv.get("base-executable")
            && be != &py_bin.canonical_path
        {
            let Ok(canon_be) = self.canon_cache.canonicalize_utf8(Utf8Path::new(be)) else {
                fallback!("pyvenv_base_exec_canon");
            };
            if canon_be.as_str() != py_bin.canonical_path {
                fallback!("pyvenv_base_exec_mismatch");
            }
        }

        // Verify base stdlib & project dir contain no sitecustomize/usercustomize
        // hooks, no stray dists/pth/eggs, and no pythonXY.zip.
        let base_lib_dir = if cfg!(windows) {
            base_prefix.join("Lib")
        } else {
            base_prefix
                .join("lib")
                .join(format!("python{}.{}", py_ver.0, py_ver.1))
        };
        let project_no_site_customize = dir_presences
            .and_then(|m| m.get(&self.project_dir).copied())
            .or_else(|| self.lookup_config_dir(&self.project_dir))
            .map_or_else(
                || dir_has_no_site_customize(&self.project_dir),
                |pres| pres.has_no_site_customize(),
            );
        if !project_no_site_customize {
            fallback!("base_lib_or_sitecustomize");
        }
        // Validate site-packages strictly when `verify_direct_venv_inner` hit
        // its stat cache (`extras.is_none()`). On a fresh verification
        // (`extras.is_some()`), `verify_direct_venv_inner` already ran
        // `read_exact_venv_site_packages_detailed` with all strict fail-closed checks.
        let site_dir_fp = match extras {
            Some(e) => e.site_scan.dir_fp.clone(),
            None => {
                let inline_metadata_for_digest =
                    !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE");
                let Some(scanned) = read_exact_venv_site_packages_detailed_with_options(
                    &venv.canon_venv,
                    py_ver,
                    inline_metadata_for_digest,
                ) else {
                    fallback!("site_packages_recheck");
                };
                if scanned.site_packages != venv.site_packages
                    || scanned.installed != venv.expected_dists
                {
                    fallback!("site_packages_mismatch");
                }
                scanned.dir_fp
            }
        };
        let checked_dists = &venv.expected_dists;

        // Require unambiguous pytest version (matching `pytest_vers[0]` in PROBE_SCRIPT).
        let Some(pytest_vers) = checked_dists.get("pytest") else {
            fallback!("pytest_missing");
        };
        if pytest_vers.len() != 1 || pytest_vers[0].is_empty() {
            fallback!("pytest_ambiguous");
        }
        let pytest_ver = pytest_vers[0].as_str();

        // Resolve base-interpreter identity:
        // Layer 1a: embedded `base_interp` inside already-loaded `python-elf-v1` (0 extra opens).
        // Layer 1b: standalone `pytest-base-interp-v1` (all OSes & Python builds).
        // Layer 2: fail-closed Linux ELF64 static-builtin inspector (0 spawns
        //          even on a completely empty XDG cache / fresh CI runner).
        let (base_dirs, existing_base_dirs) =
            external_roots.xdg_first_dirs_split(PYTEST_BASE_INTERP_CACHE_BUCKET);
        let bkey = base_interp_cache_key(&py_bin.canonical_path, &base_lib_dir);
        let mut precomputed_fps: BTreeMap<String, PrecomputedDirFingerprint> = BTreeMap::new();
        precomputed_fps.insert(venv.site_packages.as_str().to_owned(), site_dir_fp);
        let embedded_base_hit = cached_python_elf_ref
            .and_then(|e| e.base_interp.as_ref())
            .filter(|emb| {
                emb.base_lib_dir == base_lib_dir.as_str()
                    && emb.probe_script_sha256 == hex::encode(probe_script_sha256())
            })
            .and_then(|emb| {
                validate_base_interp_cache_entry(
                    &emb.entry,
                    &py_bin,
                    py_ver_str,
                    base_prefix.as_str(),
                )
            });
        let (base_interp, from_cache, elf_live_info) = if let Some(hit) = embedded_base_hit {
            if !is_real_non_symlink_dir(base_lib_dir.as_std_path())
                || !dir_has_no_site_customize(&base_lib_dir)
            {
                fallback!("base_lib_or_sitecustomize");
            }
            vci_core::record!(_s, "outcome", "hit_elf_embedded_base");
            (hit, true, None)
        } else if !existing_base_dirs.is_empty()
            && let Some(hit) = read_base_interp_cache(
                &existing_base_dirs,
                &bkey,
                &py_bin,
                py_ver_str,
                base_prefix.as_str(),
            )
        {
            if !is_real_non_symlink_dir(base_lib_dir.as_std_path())
                || !dir_has_no_site_customize(&base_lib_dir)
            {
                fallback!("base_lib_or_sitecustomize");
            }
            vci_core::record!(_s, "outcome", "hit_cache");
            (hit, true, None)
        } else {
            // `inspect_linux_elf_base_interp` runs `scan_clean_stdlib_dir` on
            // `base_lib_dir`, which verifies non-symlink dir + absence of
            // `sitecustomize`/`usercustomize` in a single `read_dir`.
            let Some((elf_hit, elf_fps, live_info)) = inspect_linux_elf_base_interp(
                env,
                &py_bin,
                py_file_ref,
                py_edges_ref,
                cached_python_elf_ref,
                py_ver,
                py_ver_str,
                &base_prefix,
                &base_lib_dir,
            ) else {
                fallback!("elf_probe_miss");
            };
            precomputed_fps.extend(elf_fps);
            vci_core::record!(_s, "outcome", "hit_elf");
            (elf_hit, false, live_info)
        };

        // Construct `EnvProbe` directly on the critical path (deferring
        // compact JSON serialization to `spawn_cache_write` when writing the
        // probe cache file) to avoid a serialize + deserialize round-trip.
        if base_interp.python.is_empty()
            || base_interp.implementation.is_empty()
            || base_interp.libs.is_empty()
        {
            fallback!("probe_empty_field");
        }
        let mut python_dists: Vec<String> = checked_dists
            .iter()
            .flat_map(|(n, vs)| vs.iter().map(move |v| format!("{n}=={v}")))
            .collect();
        python_dists.sort();
        let probe = EnvProbe {
            versions: ToolVersions {
                runner: pytest_ver.to_owned(),
                python: base_interp.python,
                implementation: base_interp.implementation,
                python_libs: base_interp.libs,
                python_dists,
                ..Default::default()
            },
            dists: checked_dists.clone(),
            base_prefix: base_interp.base_prefix,
            prefix: venv.canon_venv.as_str().to_owned(),
            exec_prefix: venv.canon_venv.as_str().to_owned(),
            executable: base_interp.executable.clone(),
            cache_tag: base_interp.cache_tag,
        };
        let line = String::new();

        let mut sys_path = base_interp.base_sys_path;
        sys_path.push(PytestSysPathDep {
            path: venv.site_packages.as_str().to_owned(),
            kind: "dir".to_owned(),
        });
        let deps = PytestProbeDeps {
            sys_path,
            has_zip_path: false,
            pyvenv_cfg: pyvenv_cfg_path.as_str().to_owned(),
            sys_executable: venv.py_exe.as_str().to_owned(),
            executable: base_interp.executable,
            ext_files: base_interp.ext_files,
        };

        let taken_task = write_task.take();
        let base_interp_write = (!from_cache
            && !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE")
            && !base_dirs.is_empty())
        .then(|| DeferredBaseInterpCacheWrite {
            base_dirs,
            bkey,
            base_lib_dir: base_lib_dir.clone(),
            deps: deps.clone(),
            py_bin: py_bin.clone(),
            dir_fps: precomputed_fps.clone(),
        });
        let python_elf_write = if cfg!(unix)
            && !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE")
            && !python_elf_dirs.is_empty()
            && let Some(now_ts) = current_unix_time()
            && stat_is_stable_for_cache(&py_bin.stat, now_ts)
        {
            if let Some(live) = elf_live_info {
                let sc_stable = stat_is_stable_for_cache(&live.sysconfigdata_stat, now_ts);
                let pl_stable = stat_is_stable_for_cache(&live.patchlevel_stat, now_ts);
                Some(DeferredPythonElfCacheWrite {
                    elf_dirs: python_elf_dirs,
                    entry: PythonElfCacheEntry {
                        canonical_path: py_bin.canonical_path.clone(),
                        stat: py_bin.stat.clone(),
                        head_sha256: live.head_sha256,
                        edge_sha256: py_bin.edge_sha256.clone(),
                        stable_at_write: true,
                        py_ver: (sc_stable && pl_stable).then_some(live.py_ver),
                        elf_libs: (sc_stable && pl_stable).then_some(live.elf_libs),
                        sysconfigdata_path: (sc_stable && pl_stable)
                            .then_some(live.sysconfigdata_path),
                        sysconfigdata_stat: (sc_stable && pl_stable)
                            .then_some(live.sysconfigdata_stat),
                        patchlevel_path: (sc_stable && pl_stable).then_some(live.patchlevel_path),
                        patchlevel_stat: (sc_stable && pl_stable).then_some(live.patchlevel_stat),
                        base_interp: None,
                    },
                })
            } else if cached_python_elf_ref.is_none()
                && let Some(edges) = py_edges_ref
            {
                Some(DeferredPythonElfCacheWrite {
                    elf_dirs: python_elf_dirs,
                    entry: PythonElfCacheEntry {
                        canonical_path: py_bin.canonical_path.clone(),
                        stat: py_bin.stat.clone(),
                        head_sha256: sha256_bytes_hex(&edges.head),
                        edge_sha256: py_bin.edge_sha256.clone(),
                        stable_at_write: true,
                        py_ver: None,
                        elf_libs: None,
                        sysconfigdata_path: None,
                        sysconfigdata_stat: None,
                        patchlevel_path: None,
                        patchlevel_stat: None,
                        base_interp: None,
                    },
                })
            } else {
                None
            }
        } else {
            None
        };
        let deferred_direct_venv =
            (base_interp_write.is_some() || python_elf_write.is_some() || taken_task.is_some())
                .then(|| DeferredDirectVenvCacheWrites {
                    venv: venv.clone(),
                    base_interp_write,
                    python_elf_write,
                    direct_venv_task: taken_task,
                });
        let cache_key_for_memo = extras
            .and_then(|e| e.cache_key.clone())
            .or_else(|| direct_venv_cache_key(&self.project_dir, &self.uv, env, false));
        if let Some(key) = cache_key_for_memo
            && let Ok(mut guard) = self.probe_verified_venv.lock()
        {
            *guard = Some((key, venv.clone()));
        }
        let mut known_canonical_paths: BTreeSet<String> = BTreeSet::new();
        known_canonical_paths.insert(venv.canon_venv.as_str().to_owned());
        known_canonical_paths.insert(pyvenv_cfg_path.as_str().to_owned());
        known_canonical_paths.insert(base_prefix.as_str().to_owned());
        known_canonical_paths.insert(base_lib_dir.as_str().to_owned());
        if let Some(base_lib_parent) = base_lib_dir.parent() {
            known_canonical_paths.insert(base_lib_parent.as_str().to_owned());
        }
        for k in precomputed_fps.keys() {
            known_canonical_paths.insert(k.clone());
        }
        let precomputed = PrecomputedProbeWriteData {
            pyvenv_cfg: Some((
                pyvenv_cfg_path.as_str().to_owned(),
                pyvenv_cfg_bytes.to_vec(),
                pyvenv_cfg_stat,
            )),
            dir_fps: precomputed_fps,
            known_canonical_paths,
            venv_is_real_dir: true,
            deferred_direct_venv,
        };
        Some((probe, line, deps, Some(py_bin), precomputed))
    }
}

fn compute_probe_stat_lookup_key(
    project_dir: &Utf8Path,
    uv: &OsStr,
    env: &ChildEnv,
) -> Option<String> {
    if !cfg!(unix) || probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE") {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"vci-pytest-probe-stat-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(probe_script_sha256());
    h.update(b"\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0");
    let uv_bytes = os_bytes(uv);
    h.update((uv_bytes.len() as u64).to_le_bytes());
    h.update(&uv_bytes);
    h.update(b"\0");
    hash_pytest_probe_env(&mut h, env);
    Some(hex::encode(h.finalize()))
}

fn repo_stop_and_roots_for_project(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    raw_git_repo: Option<&GitRepo>,
) -> (Utf8PathBuf, Vec<Utf8PathBuf>) {
    let stop_root = git_repo
        .map(|g| g.root.clone())
        .unwrap_or_else(|| project_dir.to_owned());
    let mut repo_roots = Vec::new();
    if let Some(g) = git_repo {
        push_unique(&mut repo_roots, g.root.clone());
        push_unique(&mut repo_roots, g.raw_root.clone());
    }
    if let Some(g) = raw_git_repo {
        push_unique(&mut repo_roots, g.root.clone());
        push_unique(&mut repo_roots, g.raw_root.clone());
    }
    push_unique(&mut repo_roots, project_dir.to_owned());
    push_unique(&mut repo_roots, raw_project_dir.to_owned());
    (stop_root, repo_roots)
}

fn format_pure_rust_probe_line(probe: &EnvProbe) -> Option<String> {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "basePrefix".into(),
        serde_json::Value::String(probe.base_prefix.clone()),
    );
    obj.insert(
        "cacheTag".into(),
        serde_json::Value::String(probe.cache_tag.clone()),
    );
    obj.insert("dists".into(), serde_json::to_value(&probe.dists).ok()?);
    obj.insert(
        "execPrefix".into(),
        serde_json::Value::String(probe.exec_prefix.clone()),
    );
    obj.insert(
        "executable".into(),
        serde_json::Value::String(probe.executable.clone()),
    );
    obj.insert(
        "implementation".into(),
        serde_json::Value::String(probe.versions.implementation.clone()),
    );
    obj.insert(
        "libs".into(),
        serde_json::Value::String(probe.versions.python_libs.clone()),
    );
    obj.insert(
        "prefix".into(),
        serde_json::Value::String(probe.prefix.clone()),
    );
    obj.insert(
        "pytest".into(),
        serde_json::Value::String(probe.versions.runner.clone()),
    );
    obj.insert(
        "python".into(),
        serde_json::Value::String(probe.versions.python.clone()),
    );
    serde_json::to_string(&serde_json::Value::Object(obj)).ok()
}

#[allow(clippy::too_many_arguments)]
fn compute_probe_cache_keys_with_git(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    git_repo: Option<&GitRepo>,
    raw_git_repo: Option<&GitRepo>,
    uv_bin: NativeBinaryIdentity,
    loaded_pyproject: LoadedPyproject,
    preloaded_uv_lock: Option<LoadedUvLock>,
    mut preloaded_python_version: Option<LoadedPythonVersion>,
    config_lookup: Option<ConfigDirLookup<'_>>,
    known_user_uv_config_absent: bool,
) -> Option<PytestProbeCacheKeys> {
    let mut stats_ok = cfg!(unix);
    let mut input_stats: OptionalPathStats = Vec::with_capacity(20);
    let mut uv_config_clean = true;
    let mut direct_venv_config_clean = true;
    let mut direct_venv_opt_ok = cfg!(unix);
    let mut direct_venv_opt_paths: OptionalPathStats = Vec::with_capacity(12);

    let pyproject = project_dir.join("pyproject.toml");
    let pyproject_bytes = loaded_pyproject.bytes;
    let pyproject_stat = loaded_pyproject.stat;
    let pyproject_table = loaded_pyproject.table;
    if stats_ok {
        if let Some(ref st) = pyproject_stat {
            input_stats.push((pyproject.to_string(), Some(st.clone())));
        } else {
            stats_ok = false;
        }
    }
    if pyproject_bytes
        .windows("python-install-dir".len())
        .any(|w| w == b"python-install-dir")
    {
        uv_config_clean = false;
    }
    if pyproject_table_has_uv_workspace_or_sources(&pyproject_table) {
        return None;
    }
    let pyproject_table = Some(pyproject_table);

    let (stop_root, repo_roots) =
        repo_stop_and_roots_for_project(project_dir, raw_project_dir, git_repo, raw_git_repo);

    let mut ancestor_dirs: Vec<(&Utf8Path, Option<ConfigDirPresence>)> = Vec::with_capacity(4);
    for dir in project_dir.ancestors() {
        let pres = config_lookup.and_then(|f| f(dir));
        ancestor_dirs.push((dir, pres));
        if dir == stop_root.as_path() {
            break;
        }
    }

    type FoundUvLock = (usize, Utf8PathBuf, Arc<Vec<u8>>, Option<StatFingerprint>);
    let mut uv_lock: Option<FoundUvLock> = None;
    let mut preloaded_uv_lock = preloaded_uv_lock;
    for (depth, &(dir, dir_presence)) in ancestor_dirs.iter().enumerate() {
        let lock_p = dir.join("uv.lock");
        if depth == 0
            && let Some(loaded) = preloaded_uv_lock.take()
        {
            if stats_ok {
                if let Some(ref st) = loaded.stat {
                    input_stats.push((lock_p.to_string(), Some(st.clone())));
                } else {
                    stats_ok = false;
                }
            }
            uv_lock = Some((depth, dir.to_owned(), loaded.bytes, loaded.stat));
            break;
        }
        if let Some(pres) = dir_presence
            && pres.get("uv.lock").is_none()
        {
            if stats_ok {
                input_stats.push((lock_p.to_string(), None));
            }
            continue;
        }
        match load_uv_lock_cached_default(lock_p.as_std_path()) {
            Ok(loaded) => {
                if stats_ok {
                    if let Some(ref st) = loaded.stat {
                        input_stats.push((lock_p.to_string(), Some(st.clone())));
                    } else {
                        stats_ok = false;
                    }
                }
                uv_lock = Some((depth, dir.to_owned(), loaded.bytes, loaded.stat));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if stats_ok {
                    input_stats.push((lock_p.to_string(), None));
                }
            }
            Err(_) => {
                if stats_ok {
                    stats_ok = false;
                }
            }
        }
    }
    let (uv_lock_depth, uv_lock_dir, uv_lock_bytes, uv_lock_stat) = uv_lock?;

    let mut h = Sha256::new();
    h.update(b"vci-pytest-probe-v3\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(probe_script_sha256());
    h.update(b"\0");
    uv_bin.hash_into(&mut h);

    h.update(b"pyproject.toml\0F");
    h.update((pyproject_bytes.len() as u64).to_le_bytes());
    h.update(&pyproject_bytes);
    h.update(b"\0");

    h.update(b"uv_lock_depth\0");
    h.update((uv_lock_depth as u64).to_le_bytes());
    h.update(b"\0");
    h.update(b"uv.lock\0F");
    h.update((uv_lock_bytes.len() as u64).to_le_bytes());
    h.update(uv_lock_bytes.as_slice());
    h.update(b"\0");

    let hash_opt_and_record = |h: &mut Sha256,
                               label: &str,
                               path: &Path,
                               stats_ok: &mut bool,
                               input_stats: &mut OptionalPathStats,
                               record_direct_opt: bool,
                               direct_venv_opt_ok: &mut bool,
                               direct_venv_opt_paths: &mut OptionalPathStats|
     -> Option<Option<Vec<u8>>> {
        h.update(label.as_bytes());
        h.update(b"\0");
        match read_file_and_non_symlink_stat(path) {
            Ok((bytes, st_opt)) => {
                h.update(b"F");
                h.update((bytes.len() as u64).to_le_bytes());
                h.update(&bytes);
                h.update(b"\0");
                let path_str = (*stats_ok || (record_direct_opt && *direct_venv_opt_ok))
                    .then(|| path.to_string_lossy().into_owned());
                if *stats_ok {
                    if let Some(ref st) = st_opt {
                        input_stats.push((path_str.clone().unwrap_or_default(), Some(st.clone())));
                    } else {
                        *stats_ok = false;
                    }
                }
                if record_direct_opt && *direct_venv_opt_ok {
                    if let Some(st) = st_opt {
                        direct_venv_opt_paths.push((path_str.unwrap_or_default(), Some(st)));
                    } else {
                        *direct_venv_opt_ok = false;
                    }
                }
                Some(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                h.update(b"A\0");
                let path_str = (*stats_ok || (record_direct_opt && *direct_venv_opt_ok))
                    .then(|| path.to_string_lossy().into_owned());
                if *stats_ok {
                    input_stats.push((path_str.clone().unwrap_or_default(), None));
                }
                if record_direct_opt && *direct_venv_opt_ok {
                    direct_venv_opt_paths.push((path_str.unwrap_or_default(), None));
                }
                Some(None)
            }
            Err(_) => None,
        }
    };

    let mut root_python_version_bytes: Option<Vec<u8>> = None;
    for (depth, &(dir, dir_presence)) in ancestor_dirs.iter().enumerate() {
        for name in [
            ".python-version",
            ".python-versions",
            "uv.toml",
            "pytest.ini",
        ] {
            let p = dir.join(name);
            let tag = format!("ancestor:{depth}:{name}");
            let is_direct_opt = name != "pytest.ini";
            let read_opt = if depth == 0
                && name == ".python-version"
                && let Some(loaded) = preloaded_python_version.take()
            {
                h.update(tag.as_bytes());
                h.update(b"\0");
                match loaded {
                    LoadedPythonVersion::Present { bytes, stat } => {
                        h.update(b"F");
                        h.update((bytes.len() as u64).to_le_bytes());
                        h.update(&*bytes);
                        h.update(b"\0");
                        let path_str = (stats_ok || (is_direct_opt && direct_venv_opt_ok))
                            .then(|| p.to_string());
                        if stats_ok {
                            if let Some(ref st) = stat {
                                input_stats
                                    .push((path_str.clone().unwrap_or_default(), Some(st.clone())));
                            } else {
                                stats_ok = false;
                            }
                        }
                        if is_direct_opt && direct_venv_opt_ok {
                            if let Some(st) = stat {
                                direct_venv_opt_paths
                                    .push((path_str.unwrap_or_default(), Some(st)));
                            } else {
                                direct_venv_opt_ok = false;
                            }
                        }
                        let raw = Arc::try_unwrap(bytes).unwrap_or_else(|arc| (*arc).clone());
                        Some(raw)
                    }
                    LoadedPythonVersion::Absent => {
                        h.update(b"A\0");
                        if stats_ok || (is_direct_opt && direct_venv_opt_ok) {
                            let path_str = p.to_string();
                            if stats_ok {
                                input_stats.push((path_str.clone(), None));
                            }
                            if is_direct_opt && direct_venv_opt_ok {
                                direct_venv_opt_paths.push((path_str, None));
                            }
                        }
                        None
                    }
                }
            } else if let Some(pres) = dir_presence
                && pres.get(name).is_none()
            {
                h.update(tag.as_bytes());
                h.update(b"\0A\0");
                if stats_ok || (is_direct_opt && direct_venv_opt_ok) {
                    let path_str = p.to_string();
                    if stats_ok {
                        input_stats.push((path_str.clone(), None));
                    }
                    if is_direct_opt && direct_venv_opt_ok {
                        direct_venv_opt_paths.push((path_str, None));
                    }
                }
                None
            } else {
                hash_opt_and_record(
                    &mut h,
                    &tag,
                    p.as_std_path(),
                    &mut stats_ok,
                    &mut input_stats,
                    is_direct_opt,
                    &mut direct_venv_opt_ok,
                    &mut direct_venv_opt_paths,
                )?
            };
            if read_opt.is_some() {
                if name == "uv.toml" {
                    uv_config_clean = false;
                    direct_venv_config_clean = false;
                } else if name == ".python-versions" || (name == ".python-version" && depth > 0) {
                    direct_venv_config_clean = false;
                }
            }
            if depth == 0 && name == ".python-version" {
                root_python_version_bytes = read_opt;
            }
        }
        if depth > 0 {
            let p = dir.join("pyproject.toml");
            let tag = format!("ancestor:{depth}:pyproject.toml");
            if let Some(pres) = dir_presence
                && pres.get("pyproject.toml").is_none()
            {
                h.update(tag.as_bytes());
                h.update(b"\0A\0");
                if stats_ok {
                    input_stats.push((p.to_string(), None));
                }
            } else {
                match read_file_and_non_symlink_stat(p.as_std_path()) {
                    Ok((bytes, st_opt)) => {
                        if bytes
                            .windows("python-install-dir".len())
                            .any(|w| w == b"python-install-dir")
                        {
                            uv_config_clean = false;
                        }
                        if let Ok(s) = std::str::from_utf8(&bytes)
                            && let Ok(anc_doc) = toml::from_str::<toml::Value>(s)
                            && pyproject_has_uv_workspace_or_sources(&anc_doc)
                        {
                            return None;
                        }
                        h.update(tag.as_bytes());
                        h.update(b"\0F");
                        h.update((bytes.len() as u64).to_le_bytes());
                        h.update(&bytes);
                        h.update(b"\0");
                        if stats_ok {
                            if let Some(st) = st_opt {
                                input_stats.push((p.to_string(), Some(st)));
                            } else {
                                stats_ok = false;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        h.update(tag.as_bytes());
                        h.update(b"\0A\0");
                        if stats_ok {
                            input_stats.push((p.to_string(), None));
                        }
                    }
                    Err(_) => return None,
                }
            }
        }
    }

    if let Some(cfg) = env_var(env, "UV_CONFIG_FILE")
        && !cfg.is_empty()
    {
        uv_config_clean = false;
        direct_venv_config_clean = false;
        let p = Path::new(&cfg);
        let (bytes, st_opt) = read_file_and_non_symlink_stat(p).ok()?;
        h.update(b"UV_CONFIG_FILE\0F");
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
        h.update(b"\0");
        if stats_ok {
            if let Some(st) = st_opt {
                input_stats.push((cfg.to_string_lossy().into_owned(), Some(st)));
            } else {
                stats_ok = false;
            }
        }
    }
    if let Some(xdg_cfg) = env_var(env, "XDG_CONFIG_HOME")
        && !xdg_cfg.is_empty()
    {
        let p = PathBuf::from(xdg_cfg).join("uv").join("uv.toml");
        if known_user_uv_config_absent {
            h.update(b"xdg/uv.toml\0A\0");
            if stats_ok || direct_venv_opt_ok {
                let ps = p.to_string_lossy().into_owned();
                if stats_ok {
                    input_stats.push((ps.clone(), None));
                }
                if direct_venv_opt_ok {
                    direct_venv_opt_paths.push((ps, None));
                }
            }
        } else {
            let read_opt = hash_opt_and_record(
                &mut h,
                "xdg/uv.toml",
                &p,
                &mut stats_ok,
                &mut input_stats,
                true,
                &mut direct_venv_opt_ok,
                &mut direct_venv_opt_paths,
            )?;
            if read_opt.is_some() {
                uv_config_clean = false;
                direct_venv_config_clean = false;
            }
        }
    }
    if let Some(home) = env_var(env, "HOME")
        && !home.is_empty()
    {
        let p = PathBuf::from(home)
            .join(".config")
            .join("uv")
            .join("uv.toml");
        if known_user_uv_config_absent {
            h.update(b"home/uv.toml\0A\0");
            if stats_ok || direct_venv_opt_ok {
                let ps = p.to_string_lossy().into_owned();
                if stats_ok {
                    input_stats.push((ps.clone(), None));
                }
                if direct_venv_opt_ok {
                    direct_venv_opt_paths.push((ps, None));
                }
            }
        } else {
            let read_opt = hash_opt_and_record(
                &mut h,
                "home/uv.toml",
                &p,
                &mut stats_ok,
                &mut input_stats,
                true,
                &mut direct_venv_opt_ok,
                &mut direct_venv_opt_paths,
            )?;
            if read_opt.is_some() {
                uv_config_clean = false;
                direct_venv_config_clean = false;
            }
        }
    }

    hash_pytest_probe_env(&mut h, env);

    let mut local_h = h.clone();
    local_h.update(b"\0local\0");
    local_h.update(project_dir.as_str().as_bytes());
    local_h.update(b"\0");
    local_h.update(stop_root.as_str().as_bytes());
    local_h.update(b"\0");

    let uv_outside_repo = !canon_path_inside_roots(Path::new(&uv_bin.canonical_path), &repo_roots);

    let recorded_input_stats = stats_ok.then(|| (stop_root.to_string(), input_stats));
    let recorded_direct_opt_paths =
        direct_venv_opt_ok.then(|| (stop_root.to_string(), direct_venv_opt_paths));
    let preloaded_inputs = pyproject_table.map(|pyproject| PreloadedProjectInputs {
        pyproject,
        uv_lock_bytes: (uv_lock_depth == 0).then_some(uv_lock_bytes),
        python_version_bytes: root_python_version_bytes,
        direct_venv_config_clean,
        pyproject_stat,
        uv_lock_stat: (uv_lock_depth == 0).then_some(uv_lock_stat).flatten(),
        direct_venv_optional_paths: recorded_direct_opt_paths,
    });

    Some(PytestProbeCacheKeys {
        portable_key: hex::encode(h.finalize()),
        local_key: hex::encode(local_h.finalize()),
        venv_root: uv_lock_dir.join(".venv"),
        stop_root,
        repo_roots,
        allow_portable: uv_outside_repo,
        uv_bin,
        input_stats: recorded_input_stats,
        uv_config_clean,
        preloaded_inputs,
    })
}

struct DirectVenvCacheWriteTask {
    dirs: Vec<Utf8PathBuf>,
    key: String,
    require_pytest_script: bool,
    py_ver: (u32, u32, u32),
    uv_bin: NativeBinaryIdentity,
    py_bin: NativeBinaryIdentity,
    pyvenv_cfg_stat: Option<StatFingerprint>,
    pyproject_stat: Option<StatFingerprint>,
    uv_lock_stat: Option<StatFingerprint>,
    optional_paths: Option<(String, OptionalPathStats)>,
    lib_dir_stat: Option<StatFingerprint>,
    site_packages_stat: Option<StatFingerprint>,
    site_child_stats: Option<Vec<(String, StatFingerprint)>>,
}

impl DirectVenvCacheWriteTask {
    fn execute(
        self,
        project_dir: &Utf8Path,
        git_repo: Option<&GitRepo>,
        env: &ChildEnv,
        verified: &VerifiedDirectVenv,
        config_dir_lookup: Option<ConfigDirLookup<'_>>,
        known_user_uv_config_absent: bool,
    ) {
        write_direct_venv_cache_with_git(
            &self.dirs,
            &self.key,
            project_dir,
            git_repo,
            env,
            self.require_pytest_script,
            self.py_ver,
            &self.uv_bin,
            &self.py_bin,
            verified,
            self.pyvenv_cfg_stat,
            self.pyproject_stat,
            self.uv_lock_stat,
            self.optional_paths,
            self.lib_dir_stat,
            self.site_packages_stat,
            self.site_child_stats,
            config_dir_lookup,
            known_user_uv_config_absent,
        );
    }
}

#[derive(Debug, Clone)]
struct VerifiedDirectVenv {
    canon_venv: Utf8PathBuf,
    bin_dir: Utf8PathBuf,
    py_exe: Utf8PathBuf,
    pytest_script: Utf8PathBuf,
    pyvenv_home: String,
    site_packages: Utf8PathBuf,
    base_lib_dir: Option<Utf8PathBuf>,
    expected_dists: BTreeMap<String, Vec<String>>,
}

fn batch_script_for_plugin(plugin: &Utf8Path) -> Option<Utf8PathBuf> {
    let script = plugin.join(PLUGIN_MODULE).join("_batch.py");
    script.is_file().then_some(script)
}

fn base_lib_dir_candidate(home: &str, py_ver: (u32, u32, u32)) -> Option<Utf8PathBuf> {
    let home_path = Path::new(home);
    let cand = if cfg!(windows) {
        home_path.join("Lib")
    } else {
        home_path
            .parent()?
            .join("lib")
            .join(format!("python{}.{}", py_ver.0, py_ver.1))
    };
    Utf8PathBuf::from_path_buf(cand).ok()
}

fn base_lib_dir_from_pyvenv_home(home: &str, py_ver: (u32, u32, u32)) -> Option<Utf8PathBuf> {
    let cand = base_lib_dir_candidate(home, py_ver)?;
    if !cand.as_std_path().is_dir() {
        return None;
    }
    Some(cand)
}

fn dir_has_no_site_customize(dir: &Utf8Path) -> bool {
    for name in [
        "sitecustomize.py",
        "sitecustomize",
        "usercustomize.py",
        "usercustomize",
    ] {
        match std::fs::symlink_metadata(dir.join(name)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return false,
        }
    }
    true
}

fn can_skip_site_in_direct_probe(
    project_dir: &Utf8Path,
    venv: &VerifiedDirectVenv,
    env: &ChildEnv,
) -> bool {
    if non_empty_env(env, "PYTHONHOME")
        || non_empty_env(env, "PYTHONSTARTUP")
        || non_empty_env(env, "PYTHONUSERBASE")
    {
        return false;
    }
    let Some(ref base_lib) = venv.base_lib_dir else {
        return false;
    };
    base_lib.is_dir()
        && venv.site_packages.is_dir()
        && dir_has_no_site_customize(base_lib)
        && dir_has_no_site_customize(project_dir)
}

#[cfg(unix)]
struct DirectBatchCtx<'a> {
    venv: &'a VerifiedDirectVenv,
    plugin: &'a Utf8Path,
    env: &'a ChildEnv,
    pycache: &'a Utf8Path,
    skip_batch_precompile: bool,
}

type OptionalPathStats = Vec<(String, Option<StatFingerprint>)>;

const PYTEST_DIRECT_PROBE_ENV: &str = "VCI_PYTEST_DIRECT_PROBE";
const PYTEST_PURE_RUST_PROBE_ENV: &str = "VCI_PYTEST_PURE_RUST_PROBE";
const PYTEST_PURE_RUST_ELF_ENV: &str = "VCI_PYTEST_PURE_RUST_ELF";
const PYTEST_DIRECT_RUN_ENV: &str = "VCI_PYTEST_DIRECT_RUN";
const PYTEST_BATCH_ENV: &str = "VCI_PYTEST_BATCH";

fn probe_script_sha256() -> &'static [u8; 32] {
    static DIGEST: OnceLock<[u8; 32]> = OnceLock::new();
    DIGEST.get_or_init(|| Sha256::digest(PROBE_SCRIPT.as_bytes()).into())
}

fn hash_pytest_probe_env(h: &mut Sha256, env: &ChildEnv) {
    hash_env_matching(h, env, |k| {
        matches!(
            k,
            "UV" | "VIRTUAL_ENV"
                | "CONDA_PREFIX"
                | "CONDA_DEFAULT_ENV"
                | "PATH"
                | "HOME"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "LD_LIBRARY_PATH"
                | "LD_PRELOAD"
                | "DYLD_LIBRARY_PATH"
                | "DYLD_FALLBACK_LIBRARY_PATH"
                | "DYLD_INSERT_LIBRARIES"
        ) || (k.starts_with("UV_") && !matches!(k, "UV_ENV_FILE" | "UV_NO_ENV_FILE"))
            || (k.starts_with("PYTHON")
                && !matches!(
                    k,
                    "PYTHONPATH" | "PYTHONPYCACHEPREFIX" | "PYTHONDONTWRITEBYTECODE"
                ))
    });
}

fn direct_venv_probe_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var(env, PYTEST_DIRECT_PROBE_ENV))
        || is_zero(std::env::var_os(PYTEST_DIRECT_PROBE_ENV))
}

fn pure_rust_venv_probe_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var(env, PYTEST_PURE_RUST_PROBE_ENV))
        || is_zero(std::env::var_os(PYTEST_PURE_RUST_PROBE_ENV))
}

fn pure_rust_elf_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var(env, PYTEST_PURE_RUST_ELF_ENV))
        || is_zero(std::env::var_os(PYTEST_PURE_RUST_ELF_ENV))
}

fn pure_rust_probe_env_vars_clean(env: &ChildEnv) -> bool {
    for k in [
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "PYTHONOPTIMIZE",
        "PYTHONDEVMODE",
        "PYTHONSAFEPATH",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
    ] {
        if non_empty_env(env, k) {
            return false;
        }
    }
    true
}

fn is_real_non_symlink_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn direct_venv_run_disabled(env: &ChildEnv) -> bool {
    let is_zero = |v: Option<OsString>| v.as_deref() == Some(OsStr::new("0"));
    is_zero(env_var(env, PYTEST_DIRECT_RUN_ENV)) || is_zero(std::env::var_os(PYTEST_DIRECT_RUN_ENV))
}

fn should_use_pytest_batch(file_count: usize, _jobs: usize, env: &ChildEnv) -> bool {
    if !cfg!(unix) || file_count < 2 {
        return false;
    }
    let val = env_var(env, PYTEST_BATCH_ENV).or_else(|| std::env::var_os(PYTEST_BATCH_ENV));
    match val.as_deref().and_then(OsStr::to_str) {
        Some("0") => false,
        Some("1") => true,
        _ => true,
    }
}

fn pytest_console_script_valid(path: &Path) -> bool {
    if cfg!(windows) {
        return path.is_file();
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > 4096 {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.starts_with("#!")
        && (text.contains("from _pytest.config import _console_main")
            || text.contains("from pytest import console_main"))
}

fn non_empty_env(env: &ChildEnv, key: &str) -> bool {
    env_var(env, key).is_some_and(|v| !v.is_empty())
}

fn direct_venv_env_vars_clean(env: &ChildEnv) -> bool {
    for k in [
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "CONDA_DEFAULT_ENV",
        "UV_PROJECT_ENVIRONMENT",
        "UV_PYTHON",
        "UV_NO_SYNC",
        "UV_FROZEN",
        "UV_CONFIG_FILE",
        "UV_DEFAULT_GROUPS",
        "UV_GROUP",
        "UV_EXTRA",
        "UV_ALL_EXTRAS",
        "UV_NO_DEV",
        "UV_ACTIVE",
        "UV_NO_DEFAULT_GROUPS",
        "UV_MANAGED_PYTHON",
        "UV_NO_MANAGED_PYTHON",
        "UV_SYSTEM_PYTHON",
    ] {
        if non_empty_env(env, k) {
            return false;
        }
    }
    true
}

fn direct_venv_config_clean_with_stop_root(
    project_dir: &Utf8Path,
    stop_root: &Utf8Path,
    env: &ChildEnv,
    uv_clean_stop: Option<&Utf8Path>,
    config_dir_lookup: Option<ConfigDirLookup<'_>>,
) -> bool {
    let uv_already_clean = uv_clean_stop.is_some_and(|s| s == stop_root);
    for dir in project_dir.ancestors() {
        let dir_presence = config_dir_lookup.and_then(|lookup| lookup(dir));
        let entry_exists = |name: &str| -> bool {
            match dir_presence {
                Some(pres) => match pres.get(name) {
                    None => false,
                    Some(ConfigEntryPresence::RegularFile | ConfigEntryPresence::Dir) => true,
                    Some(ConfigEntryPresence::SymlinkOrOther) => dir.join(name).exists(),
                },
                None => dir.join(name).exists(),
            }
        };
        if (!uv_already_clean && entry_exists("uv.toml")) || entry_exists(".python-versions") {
            return false;
        }
        if dir != project_dir && entry_exists(".python-version") {
            return false;
        }
        if dir == stop_root {
            break;
        }
    }
    if !uv_already_clean {
        if let Some(xdg) = env_var(env, "XDG_CONFIG_HOME").filter(|v| !v.is_empty())
            && PathBuf::from(xdg).join("uv").join("uv.toml").exists()
        {
            return false;
        }
        if let Some(home) = env_var(env, "HOME").filter(|v| !v.is_empty())
            && PathBuf::from(home)
                .join(".config")
                .join("uv")
                .join("uv.toml")
                .exists()
        {
            return false;
        }
    }
    true
}

fn parse_pyvenv_cfg_bytes(bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        out.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }
    Some(out)
}

#[cfg(test)]
fn parse_pyvenv_cfg_strict(path: &Path) -> Option<BTreeMap<String, String>> {
    let bytes = std::fs::read(path).ok()?;
    parse_pyvenv_cfg_strict_bytes(&bytes)
}

fn parse_pyvenv_cfg_strict_bytes(bytes: &[u8]) -> Option<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let key = k.trim().to_ascii_lowercase();
        if !matches!(
            key.as_str(),
            "home"
                | "implementation"
                | "uv"
                | "version_info"
                | "python-version"
                | "include-system-site-packages"
                | "prompt"
                | "base-prefix"
                | "base-exec-prefix"
                | "base-executable"
                | "virtualenv"
                | "relocatable"
        ) {
            return None;
        }
        if out.insert(key, v.trim().to_owned()).is_some() {
            return None;
        }
    }
    Some(out)
}

fn parse_py_version_3(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.trim().split('.');
    let maj: u32 = it.next()?.parse().ok()?;
    let min: u32 = it.next()?.parse().ok()?;
    let pat: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((maj, min, pat))
}

fn python_preference_matches_home(
    env: &ChildEnv,
    home: &str,
    canon_cache: Option<&CanonCache>,
) -> bool {
    let Some(pref) = env_var(env, "UV_PYTHON_PREFERENCE").filter(|v| !v.is_empty()) else {
        return true;
    };
    let pref = pref.to_string_lossy();
    if pref == "managed" {
        return true;
    }
    if pref != "only-managed" {
        return false;
    }
    let canon_home =
        canonicalize_cached(canon_cache, Path::new(home)).unwrap_or_else(|_| PathBuf::from(home));
    if let Some(install_dir) = env_var(env, "UV_PYTHON_INSTALL_DIR").filter(|v| !v.is_empty()) {
        let install_p = PathBuf::from(install_dir);
        let canon_dir = canonicalize_cached(canon_cache, &install_p).unwrap_or(install_p);
        return canon_home.starts_with(&canon_dir);
    }
    if let Some(xdg_data) = env_var(env, "XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        let d = PathBuf::from(xdg_data).join("uv").join("python");
        let cd = canonicalize_cached(canon_cache, &d).unwrap_or(d);
        if canon_home.starts_with(&cd) {
            return true;
        }
    }
    if let Some(home_dir) = env_var(env, "HOME").filter(|v| !v.is_empty()) {
        let d = PathBuf::from(home_dir)
            .join(".local")
            .join("share")
            .join("uv")
            .join("python");
        let cd = canonicalize_cached(canon_cache, &d).unwrap_or(d);
        if canon_home.starts_with(&cd) {
            return true;
        }
    }
    false
}

fn python_version_pin_matches_bytes(bytes: Option<&[u8]>, py_ver_str: &str) -> bool {
    let Some(bytes) = bytes else {
        return true;
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.len() != 1 {
        return false;
    }
    parse_py_version_3(lines[0]).is_some() && lines[0] == py_ver_str
}

fn python_version_pin_matches(
    project_dir: &Utf8Path,
    py_ver_str: &str,
    preloaded: Option<&PreloadedProjectInputs>,
) -> bool {
    if let Some(p) = preloaded {
        return python_version_pin_matches_bytes(p.python_version_bytes.as_deref(), py_ver_str);
    }
    let pin_path = project_dir.join(".python-version");
    match std::fs::read(&pin_path) {
        Ok(bytes) => python_version_pin_matches_bytes(Some(&bytes), py_ver_str),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn prepend_path_dir(dir: &Path, existing: Option<&OsStr>) -> Option<OsString> {
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(p) = existing {
        dirs.extend(std::env::split_paths(p));
    }
    std::env::join_paths(dirs).ok()
}

fn pep503_norm(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !last_dash {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out
}

fn parse_simple_req(s: &str) -> Option<(String, String)> {
    let s = s.trim();
    // Bail on markers, extras, direct URLs, or quotes.
    if s.is_empty()
        || s.contains(';')
        || s.contains('[')
        || s.contains(']')
        || s.contains('@')
        || s.contains('(')
        || s.contains(')')
    {
        return None;
    }
    let split = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
        .unwrap_or(s.len());
    let name = &s[..split];
    if name.is_empty() {
        return None;
    }
    let spec: String = s[split..]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    Some((pep503_norm(name), spec))
}

fn parse_lock_metadata_reqs(val: Option<&toml::Value>) -> Option<Vec<(String, String)>> {
    let Some(val) = val else {
        return Some(Vec::new());
    };
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let tbl = item.as_table()?;
        for forbidden in ["marker", "extras", "editable", "path", "url", "git"] {
            if tbl.contains_key(forbidden) {
                return None;
            }
        }
        let name = pep503_norm(tbl.get("name")?.as_str()?);
        let spec: String = tbl
            .get("specifier")
            .and_then(toml::Value::as_str)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        out.push((name, spec));
    }
    out.sort();
    Some(out)
}

fn check_requires_python(spec: &str, py_ver: (u32, u32, u32)) -> Option<bool> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Some(true);
    }
    for raw_clause in spec.split(',') {
        let clause: String = raw_clause
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if clause.is_empty() {
            return None;
        }
        let (op, ver_str) = if let Some(v) = clause.strip_prefix(">=") {
            (">=", v)
        } else if let Some(v) = clause.strip_prefix("<=") {
            ("<=", v)
        } else if let Some(v) = clause.strip_prefix("==") {
            ("==", v)
        } else if let Some(v) = clause.strip_prefix("!=") {
            ("!=", v)
        } else if let Some(v) = clause.strip_prefix('>') {
            (">", v)
        } else {
            let v = clause.strip_prefix('<')?;
            ("<", v)
        };
        if ver_str.contains('*') {
            return None;
        }
        let rhs = parse_version_tuple(ver_str)?;
        let lhs = vec![py_ver.0, py_ver.1, py_ver.2];
        if !cmp_version_tuples(&lhs, &rhs, op)? {
            return Some(false);
        }
    }
    Some(true)
}

fn parse_version_tuple(s: &str) -> Option<Vec<u32>> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums.push(p.parse::<u32>().ok()?);
    }
    Some(nums)
}

fn cmp_version_tuples(lhs: &[u32], rhs: &[u32], op: &str) -> Option<bool> {
    let len = lhs.len().max(rhs.len());
    let mut ord = std::cmp::Ordering::Equal;
    for i in 0..len {
        let a = *lhs.get(i).unwrap_or(&0);
        let b = *rhs.get(i).unwrap_or(&0);
        if a != b {
            ord = a.cmp(&b);
            break;
        }
    }
    Some(match op {
        "==" => ord == std::cmp::Ordering::Equal,
        "!=" => ord != std::cmp::Ordering::Equal,
        "<" => ord == std::cmp::Ordering::Less,
        "<=" => ord != std::cmp::Ordering::Greater,
        ">" => ord == std::cmp::Ordering::Greater,
        ">=" => ord != std::cmp::Ordering::Less,
        _ => return None,
    })
}

fn current_sys_platform() -> Option<&'static str> {
    match std::env::consts::OS {
        "linux" => Some("linux"),
        "macos" => Some("darwin"),
        "windows" => Some("win32"),
        _ => None,
    }
}

fn current_os_name() -> Option<&'static str> {
    match std::env::consts::OS {
        "linux" | "macos" => Some("posix"),
        "windows" => Some("nt"),
        _ => None,
    }
}

fn current_platform_system() -> Option<&'static str> {
    match std::env::consts::OS {
        "linux" => Some("Linux"),
        "macos" => Some("Darwin"),
        "windows" => Some("Windows"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MarkerTok {
    LParen,
    RParen,
    And,
    Or,
    Op(String),
    Ident(String),
    Str(String),
}

fn lex_pep508_marker(input: &str) -> Option<Vec<MarkerTok>> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(MarkerTok::LParen);
                i += 1;
            }
            b')' => {
                out.push(MarkerTok::RParen);
                i += 1;
            }
            b'\'' | b'"' => {
                let quote = b;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' {
                        return None;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                out.push(MarkerTok::Str(input[start..i].to_owned()));
                i += 1;
            }
            b'=' | b'!' | b'<' | b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(MarkerTok::Op(input[i..i + 2].to_owned()));
                    i += 2;
                } else if b == b'<' || b == b'>' {
                    out.push(MarkerTok::Op(input[i..i + 1].to_owned()));
                    i += 1;
                } else {
                    return None;
                }
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &input[start..i];
                match word {
                    "and" => out.push(MarkerTok::And),
                    "or" => out.push(MarkerTok::Or),
                    "in" | "not" => return None,
                    _ => out.push(MarkerTok::Ident(word.to_owned())),
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

#[derive(Debug, Clone)]
enum MarkerVal {
    Str(String),
    Ver(Vec<u32>),
}

fn eval_marker_atom(tok: &MarkerTok, py_ver: (u32, u32, u32)) -> Option<MarkerVal> {
    match tok {
        MarkerTok::Str(s) => Some(MarkerVal::Str(s.clone())),
        MarkerTok::Ident(id) => match id.as_str() {
            "sys_platform" => Some(MarkerVal::Str(current_sys_platform()?.to_owned())),
            "os_name" => Some(MarkerVal::Str(current_os_name()?.to_owned())),
            "platform_system" => Some(MarkerVal::Str(current_platform_system()?.to_owned())),
            "implementation_name" => Some(MarkerVal::Str("cpython".to_owned())),
            "python_full_version" => Some(MarkerVal::Ver(vec![py_ver.0, py_ver.1, py_ver.2])),
            "python_version" => Some(MarkerVal::Ver(vec![py_ver.0, py_ver.1])),
            _ => None,
        },
        _ => None,
    }
}

fn eval_marker_or(toks: &[MarkerTok], pos: &mut usize, py_ver: (u32, u32, u32)) -> Option<bool> {
    let mut lhs = eval_marker_and(toks, pos, py_ver)?;
    while matches!(toks.get(*pos), Some(MarkerTok::Or)) {
        *pos += 1;
        let rhs = eval_marker_and(toks, pos, py_ver)?;
        lhs = lhs || rhs;
    }
    Some(lhs)
}

fn eval_marker_and(toks: &[MarkerTok], pos: &mut usize, py_ver: (u32, u32, u32)) -> Option<bool> {
    let mut lhs = eval_marker_primary(toks, pos, py_ver)?;
    while matches!(toks.get(*pos), Some(MarkerTok::And)) {
        *pos += 1;
        let rhs = eval_marker_primary(toks, pos, py_ver)?;
        lhs = lhs && rhs;
    }
    Some(lhs)
}

fn eval_marker_primary(
    toks: &[MarkerTok],
    pos: &mut usize,
    py_ver: (u32, u32, u32),
) -> Option<bool> {
    if matches!(toks.get(*pos), Some(MarkerTok::LParen)) {
        *pos += 1;
        let v = eval_marker_or(toks, pos, py_ver)?;
        if !matches!(toks.get(*pos), Some(MarkerTok::RParen)) {
            return None;
        }
        *pos += 1;
        return Some(v);
    }
    let lhs = eval_marker_atom(toks.get(*pos)?, py_ver)?;
    *pos += 1;
    let MarkerTok::Op(op) = toks.get(*pos)? else {
        return None;
    };
    *pos += 1;
    let rhs = eval_marker_atom(toks.get(*pos)?, py_ver)?;
    *pos += 1;
    match (lhs, rhs) {
        (MarkerVal::Ver(a), MarkerVal::Str(b)) => {
            cmp_version_tuples(&a, &parse_version_tuple(&b)?, op)
        }
        (MarkerVal::Str(a), MarkerVal::Ver(b)) => {
            cmp_version_tuples(&parse_version_tuple(&a)?, &b, op)
        }
        (MarkerVal::Ver(a), MarkerVal::Ver(b)) => cmp_version_tuples(&a, &b, op),
        (MarkerVal::Str(a), MarkerVal::Str(b)) => match op.as_str() {
            "==" => Some(a == b),
            "!=" => Some(a != b),
            _ => None,
        },
    }
}

fn eval_pep508_marker(marker: &str, py_ver: (u32, u32, u32)) -> Option<bool> {
    let toks = lex_pep508_marker(marker)?;
    if toks.is_empty() {
        return None;
    }
    let mut pos = 0;
    let val = eval_marker_or(&toks, &mut pos, py_ver)?;
    (pos == toks.len()).then_some(val)
}

#[derive(Debug, PartialEq, Deserialize)]
struct UvLockFile {
    version: u32,
    #[serde(default, rename = "requires-python")]
    requires_python: Option<String>,
    #[serde(default)]
    package: Vec<UvLockPackage>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct UvLockPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
    source: toml::Table,
    #[serde(default)]
    dependencies: Vec<UvLockDep>,
    #[serde(default, rename = "dev-dependencies")]
    dev_dependencies: BTreeMap<String, Vec<UvLockDep>>,
    #[serde(default)]
    metadata: Option<toml::Table>,
}

#[derive(Debug, PartialEq, Deserialize)]
struct UvLockDep {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    marker: Option<String>,
    #[serde(default)]
    extra: Option<String>,
}

/// Fail-closed fast-path parser for canonical `uv.lock` files. Skips the
/// ~85–90% `sdist`/`wheels` payload without building `toml::Value` trees;
/// returns `None` on any non-canonical syntax, escape sequence, comment, or
/// unknown key/section so callers fall back cleanly to `toml::from_str`.
fn parse_uv_lock_fast(lock_text: &str) -> Option<UvLockFile> {
    fn is_bare_key(s: &str) -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    fn parse_simple_str(raw: &str) -> Option<&str> {
        let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
        if inner.contains('"') || inner.contains('\\') {
            return None;
        }
        Some(inner)
    }

    fn is_flat_inline_table_line(s: &str) -> bool {
        let bytes = s.as_bytes();
        if bytes.len() < 2 || bytes[0] != b'{' || bytes[bytes.len() - 1] != b'}' {
            return false;
        }
        let mut in_str = false;
        for &b in &bytes[1..bytes.len() - 1] {
            if in_str {
                if b == b'\\' {
                    return false;
                }
                if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' | b'}' | b'[' | b']' | b'#' | b'\'' => return false,
                    _ => {}
                }
            }
        }
        !in_str
    }

    fn parse_inline_str_table(raw: &str) -> Option<Vec<(&str, &str)>> {
        let inner = raw.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
        let mut pairs = Vec::new();
        if inner.is_empty() {
            return Some(pairs);
        }
        let bytes = inner.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            let key_start = pos;
            while pos < bytes.len()
                && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
            {
                pos += 1;
            }
            let key = &inner[key_start..pos];
            if key.is_empty() {
                return None;
            }
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if bytes.get(pos) != Some(&b'=') {
                return None;
            }
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if bytes.get(pos) != Some(&b'"') {
                return None;
            }
            pos += 1;
            let val_start = pos;
            while pos < bytes.len() && bytes[pos] != b'"' {
                if bytes[pos] == b'\\' {
                    return None;
                }
                pos += 1;
            }
            if bytes.get(pos) != Some(&b'"') {
                return None;
            }
            let val = &inner[val_start..pos];
            pos += 1;
            if pairs.iter().any(|&(k, _)| k == key) {
                return None;
            }
            pairs.push((key, val));
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() {
                if bytes[pos] != b',' {
                    return None;
                }
                pos += 1;
            }
        }
        Some(pairs)
    }

    fn parse_dep_item(raw: &str) -> Option<UvLockDep> {
        let pairs = parse_inline_str_table(raw)?;
        let mut name: Option<String> = None;
        let mut version: Option<String> = None;
        let mut marker: Option<String> = None;
        let mut extra: Option<String> = None;
        for (k, v) in pairs {
            match k {
                "name" => name = Some(v.to_owned()),
                "version" => version = Some(v.to_owned()),
                "marker" => marker = Some(v.to_owned()),
                "extra" => extra = Some(v.to_owned()),
                _ => return None,
            }
        }
        Some(UvLockDep {
            name: name?,
            version,
            marker,
            extra,
        })
    }

    fn parse_toml_table_item(raw: &str) -> Option<toml::Value> {
        let pairs = parse_inline_str_table(raw)?;
        let mut tbl = toml::Table::new();
        for (k, v) in pairs {
            tbl.insert(k.to_owned(), toml::Value::String(v.to_owned()));
        }
        Some(toml::Value::Table(tbl))
    }

    fn split_inline_array_items(raw: &str) -> Option<Vec<&str>> {
        let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
        let mut items = Vec::new();
        if inner.is_empty() {
            return Some(items);
        }
        let bytes = inner.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            if bytes[pos] != b'{' {
                return None;
            }
            let start = pos;
            pos += 1;
            let mut in_str = false;
            let mut closed = false;
            while pos < bytes.len() {
                let b = bytes[pos];
                if in_str {
                    if b == b'\\' {
                        return None;
                    }
                    if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' | b']' | b'#' => return None,
                        b'}' => {
                            pos += 1;
                            closed = true;
                            break;
                        }
                        _ => {}
                    }
                }
                pos += 1;
            }
            if !closed {
                return None;
            }
            items.push(&inner[start..pos]);
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() {
                if bytes[pos] != b',' {
                    return None;
                }
                pos += 1;
            }
        }
        Some(items)
    }

    enum Section {
        Top,
        Package,
        PackageDevDeps,
        PackageMetadata,
        PackageMetadataRequiresDev,
    }

    enum ArrayMode {
        None,
        Wheels,
        PkgDeps,
        DevDeps(String),
        MetaRequiresDist,
        MetaRequiresDev(String),
    }

    let mut version: Option<u32> = None;
    let mut requires_python: Option<String> = None;
    let mut packages: Vec<UvLockPackage> = Vec::new();
    type FastLockPkgTuple = (
        Option<String>,
        Option<String>,
        Option<toml::Table>,
        Vec<UvLockDep>,
        BTreeMap<String, Vec<UvLockDep>>,
        Option<toml::Table>,
    );
    let mut cur_pkg: Option<FastLockPkgTuple> = None;

    let flush_pkg =
        |cur: &mut Option<FastLockPkgTuple>, packages: &mut Vec<UvLockPackage>| -> Option<()> {
            if let Some((name, ver, source, deps, dev_deps, metadata)) = cur.take() {
                packages.push(UvLockPackage {
                    name: name?,
                    version: ver,
                    source: source?,
                    dependencies: deps,
                    dev_dependencies: dev_deps,
                    metadata,
                });
            }
            Some(())
        };

    let mut section = Section::Top;
    let mut array_mode = ArrayMode::None;

    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        match &array_mode {
            ArrayMode::None => {}
            ArrayMode::Wheels => {
                if line == "]" {
                    array_mode = ArrayMode::None;
                    continue;
                }
                let item = line.strip_suffix(',').unwrap_or(line).trim_end();
                if !is_flat_inline_table_line(item) {
                    return None;
                }
                continue;
            }
            ArrayMode::PkgDeps => {
                if line == "]" {
                    array_mode = ArrayMode::None;
                    continue;
                }
                let item = line.strip_suffix(',').unwrap_or(line).trim_end();
                let dep = parse_dep_item(item)?;
                cur_pkg.as_mut()?.3.push(dep);
                continue;
            }
            ArrayMode::DevDeps(group) => {
                if line == "]" {
                    array_mode = ArrayMode::None;
                    continue;
                }
                let item = line.strip_suffix(',').unwrap_or(line).trim_end();
                let dep = parse_dep_item(item)?;
                cur_pkg
                    .as_mut()?
                    .4
                    .entry(group.clone())
                    .or_default()
                    .push(dep);
                continue;
            }
            ArrayMode::MetaRequiresDist => {
                if line == "]" {
                    array_mode = ArrayMode::None;
                    continue;
                }
                let item = line.strip_suffix(',').unwrap_or(line).trim_end();
                let val = parse_toml_table_item(item)?;
                let meta = cur_pkg.as_mut()?.5.get_or_insert_with(toml::Table::new);
                let arr = meta
                    .entry("requires-dist".to_owned())
                    .or_insert_with(|| toml::Value::Array(Vec::new()))
                    .as_array_mut()?;
                arr.push(val);
                continue;
            }
            ArrayMode::MetaRequiresDev(group) => {
                if line == "]" {
                    array_mode = ArrayMode::None;
                    continue;
                }
                let item = line.strip_suffix(',').unwrap_or(line).trim_end();
                let val = parse_toml_table_item(item)?;
                let meta = cur_pkg.as_mut()?.5.get_or_insert_with(toml::Table::new);
                let req_dev = meta
                    .entry("requires-dev".to_owned())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()?;
                let arr = req_dev
                    .entry(group.clone())
                    .or_insert_with(|| toml::Value::Array(Vec::new()))
                    .as_array_mut()?;
                arr.push(val);
                continue;
            }
        }

        if line.starts_with('#') {
            return None;
        }
        if line == "[[package]]" {
            flush_pkg(&mut cur_pkg, &mut packages)?;
            cur_pkg = Some((None, None, None, Vec::new(), BTreeMap::new(), None));
            section = Section::Package;
            continue;
        }
        if line == "[package.dev-dependencies]" {
            cur_pkg.as_ref()?;
            section = Section::PackageDevDeps;
            continue;
        }
        if line == "[package.metadata]" {
            cur_pkg.as_ref()?;
            section = Section::PackageMetadata;
            continue;
        }
        if line == "[package.metadata.requires-dev]" {
            cur_pkg.as_ref()?;
            section = Section::PackageMetadataRequiresDev;
            continue;
        }
        if line.starts_with('[') {
            return None;
        }

        let (raw_k, raw_v) = line.split_once('=')?;
        let key = raw_k.trim();
        let val = raw_v.trim();
        match section {
            Section::Top => match key {
                "version" => {
                    if version.is_some() {
                        return None;
                    }
                    version = Some(val.parse::<u32>().ok()?);
                }
                "revision" => {
                    let _ = val.parse::<u32>().ok()?;
                }
                "requires-python" => {
                    if requires_python.is_some() {
                        return None;
                    }
                    requires_python = Some(parse_simple_str(val)?.to_owned());
                }
                _ => return None,
            },
            Section::Package => {
                let pkg = cur_pkg.as_mut()?;
                match key {
                    "name" => {
                        if pkg.0.is_some() {
                            return None;
                        }
                        pkg.0 = Some(parse_simple_str(val)?.to_owned());
                    }
                    "version" => {
                        if pkg.1.is_some() {
                            return None;
                        }
                        pkg.1 = Some(parse_simple_str(val)?.to_owned());
                    }
                    "source" => {
                        if pkg.2.is_some() {
                            return None;
                        }
                        let pairs = parse_inline_str_table(val)?;
                        let mut tbl = toml::Table::new();
                        for (k, v) in pairs {
                            tbl.insert(k.to_owned(), toml::Value::String(v.to_owned()));
                        }
                        pkg.2 = Some(tbl);
                    }
                    "dependencies" => {
                        if val == "[" {
                            array_mode = ArrayMode::PkgDeps;
                        } else {
                            for item in split_inline_array_items(val)? {
                                pkg.3.push(parse_dep_item(item)?);
                            }
                        }
                    }
                    "sdist" => {
                        if !is_flat_inline_table_line(val) {
                            return None;
                        }
                    }
                    "wheels" => {
                        if val == "[" {
                            array_mode = ArrayMode::Wheels;
                        } else if val != "[]" {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
            Section::PackageDevDeps => {
                if !is_bare_key(key) {
                    return None;
                }
                let pkg = cur_pkg.as_mut()?;
                if val == "[" {
                    pkg.4.entry(key.to_owned()).or_default();
                    array_mode = ArrayMode::DevDeps(key.to_owned());
                } else {
                    let entry = pkg.4.entry(key.to_owned()).or_default();
                    for item in split_inline_array_items(val)? {
                        entry.push(parse_dep_item(item)?);
                    }
                }
            }
            Section::PackageMetadata => {
                if key != "requires-dist" {
                    return None;
                }
                let pkg = cur_pkg.as_mut()?;
                let meta = pkg.5.get_or_insert_with(toml::Table::new);
                if val == "[" {
                    meta.entry("requires-dist".to_owned())
                        .or_insert_with(|| toml::Value::Array(Vec::new()));
                    array_mode = ArrayMode::MetaRequiresDist;
                } else {
                    let mut arr = Vec::new();
                    for item in split_inline_array_items(val)? {
                        arr.push(parse_toml_table_item(item)?);
                    }
                    meta.insert("requires-dist".to_owned(), toml::Value::Array(arr));
                }
            }
            Section::PackageMetadataRequiresDev => {
                if !is_bare_key(key) {
                    return None;
                }
                let pkg = cur_pkg.as_mut()?;
                let meta = pkg.5.get_or_insert_with(toml::Table::new);
                let req_dev = meta
                    .entry("requires-dev".to_owned())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                    .as_table_mut()?;
                if val == "[" {
                    req_dev
                        .entry(key.to_owned())
                        .or_insert_with(|| toml::Value::Array(Vec::new()));
                    array_mode = ArrayMode::MetaRequiresDev(key.to_owned());
                } else {
                    let mut arr = Vec::new();
                    for item in split_inline_array_items(val)? {
                        arr.push(parse_toml_table_item(item)?);
                    }
                    req_dev.insert(key.to_owned(), toml::Value::Array(arr));
                }
            }
        }
    }

    if !matches!(array_mode, ArrayMode::None) {
        return None;
    }
    flush_pkg(&mut cur_pkg, &mut packages)?;
    Some(UvLockFile {
        version: version?,
        requires_python,
        package: packages,
    })
}

/// Exact PEP 503 normalisation matching `vci-cli/src/externals.rs::normalise_dist`
/// for shared `VCIUVLK1` disk-cache parity.
#[cfg(unix)]
fn externals_normalise_dist(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut sep = false;
    for c in name.chars() {
        if c == '-' || c == '_' || c == '.' {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}

#[cfg(unix)]
const UV_LOCK_DISK_MAGIC: &[u8; 8] = b"VCIUVLK1";
#[cfg(unix)]
const UV_LOCK_DISK_MAX_BYTES: usize = 4 * 1024 * 1024;

#[cfg(unix)]
fn uv_lock_disk_cache_disabled(env: &ChildEnv) -> bool {
    fn is_disabled(env: &ChildEnv, name: &str) -> bool {
        env_var(env, name).is_some_and(|v| {
            let s = v.to_string_lossy();
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
        })
    }
    is_disabled(env, "VCI_PROBE_CACHE") || is_disabled(env, "VCI_PYTEST_PROBE_CACHE")
}

#[cfg(unix)]
fn uv_lock_disk_cache_dir_for_env(lock_path: &Path, env: &ChildEnv) -> Option<PathBuf> {
    if uv_lock_disk_cache_disabled(env) {
        return None;
    }
    let base = if let Some(xdg) = env_var(env, "XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg);
        if p.is_absolute() { Some(p) } else { None }
    } else if let Some(home) = env_var(env, "HOME").filter(|v| !v.is_empty()) {
        let h = PathBuf::from(home);
        if !h.is_absolute() {
            None
        } else if cfg!(target_os = "macos") {
            Some(h.join("Library").join("Caches"))
        } else {
            Some(h.join(".cache"))
        }
    } else {
        None
    }?;
    if let Some(lock_parent) = lock_path.parent()
        && !lock_parent.as_os_str().is_empty()
        && base.starts_with(lock_parent)
    {
        return None;
    }
    Some(base.join("vci"))
}

#[cfg(unix)]
fn uv_lock_disk_cache_file_path(cache_dir: &Path, norm_lock_path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    let mut h = Sha256::new();
    h.update(UV_LOCK_DISK_MAGIC);
    h.update(norm_lock_path.as_os_str().as_bytes());
    let digest = h.finalize();
    let mut name = String::with_capacity(8 + 64 + 3);
    name.push_str("uv-lock-");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(name, "{b:02x}");
    }
    name.push_str(".v1");
    cache_dir.join(name)
}

#[cfg(unix)]
fn encode_vci_uv_lock_disk_cache(
    norm_lock_path: &Path,
    st: &StatFingerprint,
    lock: &UvLockFile,
) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt as _;

    let mut versions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut local: BTreeSet<String> = BTreeSet::new();
    for pkg in &lock.package {
        let norm_name = externals_normalise_dist(&pkg.name);
        if let Some(ver) = pkg.version.as_deref() {
            versions
                .entry(norm_name.clone())
                .or_default()
                .insert(ver.to_owned());
        }
        if pkg.source.contains_key("directory") || pkg.source.contains_key("path") {
            local.insert(norm_name);
        }
    }

    let path_bytes = norm_lock_path.as_os_str().as_bytes();
    let path_len = u32::try_from(path_bytes.len()).ok()?;
    let versions_count = u32::try_from(versions.len()).ok()?;
    let local_count = u32::try_from(local.len()).ok()?;

    let mut out = Vec::with_capacity(8 + 56 + 4 + path_bytes.len() + 8 + versions.len() * 24 + 32);
    out.extend_from_slice(UV_LOCK_DISK_MAGIC);
    out.extend_from_slice(&st.dev.to_le_bytes());
    out.extend_from_slice(&st.ino.to_le_bytes());
    out.extend_from_slice(&st.size.to_le_bytes());
    out.extend_from_slice(&st.mtime_sec.to_le_bytes());
    out.extend_from_slice(&i64::from(st.mtime_nsec).to_le_bytes());
    out.extend_from_slice(&st.ctime_sec.to_le_bytes());
    out.extend_from_slice(&i64::from(st.ctime_nsec).to_le_bytes());
    out.extend_from_slice(&path_len.to_le_bytes());
    out.extend_from_slice(path_bytes);
    out.extend_from_slice(&versions_count.to_le_bytes());
    for (name, vers) in &versions {
        let nlen = u32::try_from(name.len()).ok()?;
        let vcnt = u32::try_from(vers.len()).ok()?;
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&vcnt.to_le_bytes());
        for v in vers {
            let vlen = u32::try_from(v.len()).ok()?;
            out.extend_from_slice(&vlen.to_le_bytes());
            out.extend_from_slice(v.as_bytes());
        }
    }
    out.extend_from_slice(&local_count.to_le_bytes());
    for name in &local {
        let nlen = u32::try_from(name.len()).ok()?;
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    if out.len() + 32 > UV_LOCK_DISK_MAX_BYTES {
        return None;
    }
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    Some(out)
}

/// Seed `vci-cli`'s `VCIUVLK1` stat-validated `uv.lock` disk cache from the
/// lockfile `pytest.rs` already read and parsed on cold probes so the immediate
/// follow-up `externals::uv_lock_packages` call hits cache instead of opening,
/// reading (~22 KiB), and re-parsing `uv.lock` a second time.
#[cfg(unix)]
fn seed_vci_uv_lock_disk_cache(
    norm_lock_path: &Path,
    st: &StatFingerprint,
    lock: &UvLockFile,
    env: &ChildEnv,
    external_roots: Option<&PytestCacheRoots>,
) {
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    let Some(now_sec) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
    else {
        return;
    };
    let is_racy = st.mtime_sec >= now_sec
        || st.ctime_sec >= now_sec
        || (st.mtime_nsec == 0 && st.mtime_sec.saturating_add(1) >= now_sec)
        || (st.ctime_nsec == 0 && st.ctime_sec.saturating_add(1) >= now_sec);
    if is_racy {
        return;
    }
    let Some(cache_dir) = uv_lock_disk_cache_dir_for_env(norm_lock_path, env) else {
        return;
    };
    let Some(encoded) = encode_vci_uv_lock_disk_cache(norm_lock_path, st, lock) else {
        return;
    };
    let target = uv_lock_disk_cache_file_path(&cache_dir, norm_lock_path);
    let known_dir = external_roots.is_some_and(|r| r.vci_dir_known_existing(&cache_dir));
    if !known_dir && std::fs::create_dir_all(&cache_dir).is_err() {
        return;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = cache_dir.join(format!(".uv-lock-py.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let Ok(mut f) = opts.open(&tmp) else {
        return;
    };
    if f.write_all(&encoded).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    drop(f);
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Verify `pyproject.toml` matches `uv.lock` (`--locked` parity) and walk the
/// lockfile dependency graph for `py_ver` to compute the exact distribution map
/// (`name -> versions`) expected in `.venv`. Returns `None` on any unsupported
/// feature or mismatch.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn verify_pyproject_lock_and_expected_dists(
    project_dir: &Utf8Path,
    py_ver: (u32, u32, u32),
    preloaded: Option<&PreloadedProjectInputs>,
    cached_pyproject: Option<&toml::Table>,
    loaded_uv_lock: Option<&LoadedUvLock>,
) -> Option<BTreeMap<String, Vec<String>>> {
    verify_pyproject_lock_and_expected_dists_with_seed(
        project_dir,
        py_ver,
        preloaded,
        cached_pyproject,
        loaded_uv_lock,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_pyproject_lock_and_expected_dists_with_seed(
    project_dir: &Utf8Path,
    py_ver: (u32, u32, u32),
    preloaded: Option<&PreloadedProjectInputs>,
    cached_pyproject: Option<&toml::Table>,
    loaded_uv_lock: Option<&LoadedUvLock>,
    uv_lock_seed_ctx: Option<(&ChildEnv, Option<&PytestCacheRoots>)>,
) -> Option<BTreeMap<String, Vec<String>>> {
    let owned_pyproject: toml::Table;
    let pyproject = match preloaded {
        Some(p) => p.pyproject.as_ref(),
        None => match cached_pyproject {
            Some(t) => t,
            None => {
                let pyproject_text =
                    std::fs::read_to_string(project_dir.join("pyproject.toml")).ok()?;
                owned_pyproject = toml::from_str(&pyproject_text).ok()?;
                &owned_pyproject
            }
        },
    };
    if pyproject.contains_key("build-system") {
        return None;
    }
    let uv_tbl = pyproject.get("tool")?.as_table()?.get("uv")?.as_table()?;
    if uv_tbl.get("package").and_then(toml::Value::as_bool) != Some(false) {
        return None;
    }
    for forbidden in [
        "workspace",
        "sources",
        "dev-dependencies",
        "default-groups",
        "override-dependencies",
        "constraint-dependencies",
        "conflicts",
    ] {
        if uv_tbl.contains_key(forbidden) {
            return None;
        }
    }

    let proj_tbl = pyproject.get("project")?.as_table()?;
    if let Some(opt) = proj_tbl
        .get("optional-dependencies")
        .and_then(toml::Value::as_table)
        && !opt.is_empty()
    {
        return None;
    }
    let proj_name = pep503_norm(proj_tbl.get("name")?.as_str()?);
    let proj_req_py = proj_tbl
        .get("requires-python")
        .and_then(toml::Value::as_str);

    let mut proj_deps = Vec::new();
    if let Some(arr) = proj_tbl.get("dependencies").and_then(toml::Value::as_array) {
        for item in arr {
            proj_deps.push(parse_simple_req(item.as_str()?)?);
        }
    }
    proj_deps.sort();

    let mut proj_dev = Vec::new();
    if let Some(groups) = pyproject
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
        && let Some(arr) = groups.get("dev").and_then(toml::Value::as_array)
    {
        for item in arr {
            proj_dev.push(parse_simple_req(item.as_str()?)?);
        }
    }
    proj_dev.sort();

    let owned_lock: LoadedUvLock;
    let (lock_text, lock_stat): (&str, Option<&StatFingerprint>) = match preloaded
        .and_then(|p| p.uv_lock_bytes.as_deref().map(Vec::as_slice))
    {
        Some(bytes) => (
            std::str::from_utf8(bytes).ok()?,
            preloaded.and_then(|p| p.uv_lock_stat.as_ref()),
        ),
        None => match loaded_uv_lock {
            Some(l) => (
                std::str::from_utf8(l.bytes.as_slice()).ok()?,
                l.stat.as_ref(),
            ),
            None => {
                owned_lock =
                    load_uv_lock_cached_default(project_dir.join("uv.lock").as_std_path()).ok()?;
                (
                    std::str::from_utf8(&owned_lock.bytes).ok()?,
                    owned_lock.stat.as_ref(),
                )
            }
        },
    };
    let lock: UvLockFile =
        parse_uv_lock_fast(lock_text).or_else(|| toml::from_str(lock_text).ok())?;
    #[cfg(unix)]
    if let (Some((seed_env, external_roots)), Some(st)) = (uv_lock_seed_ctx, lock_stat) {
        let lock_path = project_dir.join("uv.lock");
        seed_vci_uv_lock_disk_cache(lock_path.as_std_path(), st, &lock, seed_env, external_roots);
    }
    #[cfg(not(unix))]
    let _ = (uv_lock_seed_ctx, lock_stat);
    if lock.version != 1 {
        return None;
    }
    if proj_req_py != lock.requires_python.as_deref() {
        return None;
    }
    if let Some(req_py) = lock.requires_python.as_deref()
        && !check_requires_python(req_py, py_ver)?
    {
        return None;
    }

    // Locate the unique virtual root package.
    let mut root_idx: Option<usize> = None;
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, pkg) in lock.package.iter().enumerate() {
        let is_virtual_dot = pkg.source.get("virtual").and_then(toml::Value::as_str) == Some(".");
        if is_virtual_dot {
            if root_idx.is_some() || pep503_norm(&pkg.name) != proj_name {
                return None;
            }
            root_idx = Some(i);
        } else {
            by_name.entry(pep503_norm(&pkg.name)).or_default().push(i);
        }
    }
    let root = &lock.package[root_idx?];

    // Check `--locked` parity between pyproject.toml and uv.lock metadata.
    let meta = root.metadata.as_ref();
    let lock_req_dist = parse_lock_metadata_reqs(meta.and_then(|m| m.get("requires-dist")))?;
    let lock_req_dev = parse_lock_metadata_reqs(
        meta.and_then(|m| m.get("requires-dev"))
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("dev")),
    )?;
    if proj_deps != lock_req_dist || proj_dev != lock_req_dev {
        return None;
    }

    // Walk active dependency closure from root's dependencies + dev group.
    let mut expected: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut queue: Vec<&UvLockDep> = Vec::new();
    queue.extend(root.dependencies.iter());
    if let Some(dev_deps) = root.dev_dependencies.get("dev") {
        queue.extend(dev_deps.iter());
    }
    while let Some(dep) = queue.pop() {
        if dep.extra.is_some() {
            return None;
        }
        if let Some(marker) = dep.marker.as_deref()
            && !eval_pep508_marker(marker, py_ver)?
        {
            continue;
        }
        let norm = pep503_norm(&dep.name);
        let cands = by_name.get(&norm)?;
        let mut matched: Option<usize> = None;
        for &idx in cands {
            let p = &lock.package[idx];
            if dep
                .version
                .as_deref()
                .is_some_and(|v| p.version.as_deref() != Some(v))
            {
                continue;
            }
            if matched.is_some() {
                return None;
            }
            matched = Some(idx);
        }
        let idx = matched?;
        if !visited.insert(idx) {
            continue;
        }
        let pkg = &lock.package[idx];
        // Require a simple registry package (no editable/path/git/url).
        let pkg_ver = pkg.version.as_deref().filter(|s| !s.is_empty())?;
        if pkg.source.len() != 1 || pkg.source.get("registry").is_none() {
            return None;
        }
        let vs = expected.entry(pep503_norm(&pkg.name)).or_default();
        if !vs.iter().any(|existing| existing == pkg_ver) {
            vs.push(pkg_ver.to_owned());
            vs.sort();
        }
        queue.extend(pkg.dependencies.iter());
    }
    Some(expected)
}

#[cfg(test)]
fn read_dist_info_metadata(path: &Path) -> Option<(String, String)> {
    let raw = std::fs::read(path).ok()?;
    parse_dist_info_metadata_bytes(&raw)
}

const DIST_INFO_METADATA_PREFIX_BYTES: usize = 512;
const DIST_INFO_METADATA_INLINE_MAX_BYTES: u64 = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum MetaPrefixParse {
    Done(Option<(String, String)>),
    NeedMore,
}

fn parse_dist_info_metadata_prefix(raw: &[u8], at_eof: bool) -> MetaPrefixParse {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut pos = 0usize;
    while pos < raw.len() {
        let rest = &raw[pos..];
        let nl_opt = find_byte(rest, b'\n');
        if nl_opt.is_none() && !at_eof {
            // Line straddles the bounded prefix boundary; fall back to reading
            // the remainder of the open file so no header is ever truncated.
            return MetaPrefixParse::NeedMore;
        }
        let nl = nl_opt.unwrap_or(rest.len());
        let mut line = &rest[..nl];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        pos += nl + usize::from(nl < rest.len());
        if line.is_empty() {
            return MetaPrefixParse::Done(name.zip(version));
        }
        if line[0] == b' ' || line[0] == b'\t' {
            continue;
        }
        let Some(colon) = find_byte(line, b':') else {
            continue;
        };
        let key = line[..colon].trim_ascii();
        if key.eq_ignore_ascii_case(b"name") && name.is_none() {
            let val_bytes = line[colon + 1..].trim_ascii();
            if !val_bytes.is_empty() {
                let val = String::from_utf8_lossy(val_bytes);
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    name = Some(pep503_norm(trimmed));
                }
            }
        } else if key.eq_ignore_ascii_case(b"version") && version.is_none() {
            let val_bytes = line[colon + 1..].trim_ascii();
            if !val_bytes.is_empty() {
                let val = String::from_utf8_lossy(val_bytes);
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    version = Some(trimmed.to_owned());
                }
            }
        }
        if name.is_some() && version.is_some() {
            return MetaPrefixParse::Done(name.zip(version));
        }
    }
    if at_eof {
        MetaPrefixParse::Done(name.zip(version))
    } else {
        MetaPrefixParse::NeedMore
    }
}

fn parse_dist_info_metadata_bytes(raw: &[u8]) -> Option<(String, String)> {
    match parse_dist_info_metadata_prefix(raw, true) {
        MetaPrefixParse::Done(res) => res,
        MetaPrefixParse::NeedMore => None,
    }
}

#[derive(Clone)]
enum MetaDigestSource {
    Bytes(Vec<u8>),
    File {
        path: PathBuf,
        stat: StatFingerprint,
    },
}

#[derive(Clone)]
struct SiteDirDigestEntry {
    name: OsString,
    hook_bytes: Option<Vec<u8>>,
    meta_source: Option<MetaDigestSource>,
    direct_url_bytes: Option<Option<Vec<u8>>>,
}

#[derive(Clone)]
enum DeferredDirDigest {
    PlainNames(Vec<OsString>),
    SiteEntries(Vec<SiteDirDigestEntry>),
}

#[derive(Clone)]
struct PrecomputedDirFingerprint {
    digest_source: DeferredDirDigest,
    digest_cache: Arc<OnceLock<Option<String>>>,
    stat_check: Option<PytestSysPathStatCheck>,
    direct_url_bytes: Vec<Vec<u8>>,
    portable_layout_clean: bool,
}

impl PrecomputedDirFingerprint {
    fn from_plain_names(
        names: Vec<OsString>,
        stat_check: Option<PytestSysPathStatCheck>,
        portable_layout_clean: bool,
    ) -> Self {
        Self {
            digest_source: DeferredDirDigest::PlainNames(names),
            digest_cache: Arc::new(OnceLock::new()),
            stat_check,
            direct_url_bytes: Vec::new(),
            portable_layout_clean,
        }
    }

    fn from_site_entries(
        entries: Vec<SiteDirDigestEntry>,
        stat_check: Option<PytestSysPathStatCheck>,
        direct_url_bytes: Vec<Vec<u8>>,
        portable_layout_clean: bool,
    ) -> Self {
        Self {
            digest_source: DeferredDirDigest::SiteEntries(entries),
            digest_cache: Arc::new(OnceLock::new()),
            stat_check,
            direct_url_bytes,
            portable_layout_clean,
        }
    }

    fn try_digest(&self) -> Option<&str> {
        self.digest_cache
            .get_or_init(|| match &self.digest_source {
                DeferredDirDigest::PlainNames(names) => {
                    let mut sorted: Vec<&OsString> = names.iter().collect();
                    sorted.sort();
                    let mut h = Sha256::new();
                    h.update(b"dir-v3\0");
                    h.update((sorted.len() as u64).to_le_bytes());
                    for os_name in sorted {
                        let nb = os_bytes(os_name);
                        h.update((nb.len() as u64).to_le_bytes());
                        h.update(&nb);
                        h.update(b"\0");
                    }
                    Some(hex::encode(h.finalize()))
                }
                DeferredDirDigest::SiteEntries(entries) => {
                    let mut sorted: Vec<&SiteDirDigestEntry> = entries.iter().collect();
                    sorted.sort_by(|a, b| a.name.cmp(&b.name));
                    let mut h = Sha256::new();
                    h.update(b"dir-v3\0");
                    h.update((sorted.len() as u64).to_le_bytes());
                    for e in sorted {
                        let nb = os_bytes(&e.name);
                        h.update((nb.len() as u64).to_le_bytes());
                        h.update(&nb);
                        h.update(b"\0");
                        if let Some(ref hook) = e.hook_bytes {
                            h.update(b"hook\0F");
                            h.update((hook.len() as u64).to_le_bytes());
                            h.update(hook);
                            h.update(b"\0");
                        }
                        if let Some(ref meta) = e.meta_source {
                            match meta {
                                MetaDigestSource::Bytes(bytes) => {
                                    h.update(b"meta\0F");
                                    h.update((bytes.len() as u64).to_le_bytes());
                                    h.update(bytes);
                                    h.update(b"\0");
                                }
                                MetaDigestSource::File { path, stat } => {
                                    let (bytes, cur_stat) =
                                        read_non_symlink_file_and_stat(path).ok()??;
                                    if cur_stat != *stat {
                                        return None;
                                    }
                                    h.update(b"meta\0F");
                                    h.update((bytes.len() as u64).to_le_bytes());
                                    h.update(&bytes);
                                    h.update(b"\0");
                                }
                            }
                        }
                        if let Some(ref du) = e.direct_url_bytes {
                            match du {
                                None => h.update(b"direct_url\0A\0"),
                                Some(bytes) => {
                                    h.update(b"direct_url\0F");
                                    h.update((bytes.len() as u64).to_le_bytes());
                                    h.update(bytes);
                                    h.update(b"\0");
                                }
                            }
                        }
                    }
                    Some(hex::encode(h.finalize()))
                }
            })
            .as_deref()
    }

    #[cfg(test)]
    fn digest(&self) -> &str {
        self.try_digest()
            .expect("test PrecomputedDirFingerprint digest must succeed")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EmbeddedBaseInterpCacheEntry {
    probe_script_sha256: String,
    base_lib_dir: String,
    entry: BaseInterpCacheEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PythonElfCacheEntry {
    canonical_path: String,
    stat: StatFingerprint,
    head_sha256: String,
    edge_sha256: String,
    stable_at_write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    py_ver: Option<(u32, u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    elf_libs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sysconfigdata_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sysconfigdata_stat: Option<StatFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patchlevel_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    patchlevel_stat: Option<StatFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    base_interp: Option<EmbeddedBaseInterpCacheEntry>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct PythonElfLiveInfo {
    py_ver: (u32, u32, u32),
    elf_libs: String,
    head_sha256: String,
    sysconfigdata_path: String,
    sysconfigdata_stat: StatFingerprint,
    patchlevel_path: String,
    patchlevel_stat: StatFingerprint,
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug, Clone)]
struct PythonElfLiveInfo {
    py_ver: (u32, u32, u32),
    elf_libs: String,
    head_sha256: String,
    sysconfigdata_path: String,
    sysconfigdata_stat: StatFingerprint,
    patchlevel_path: String,
    patchlevel_stat: StatFingerprint,
}

struct DeferredPythonElfCacheWrite {
    elf_dirs: Vec<Utf8PathBuf>,
    entry: PythonElfCacheEntry,
}

struct DeferredBaseInterpCacheWrite {
    base_dirs: Vec<Utf8PathBuf>,
    bkey: String,
    base_lib_dir: Utf8PathBuf,
    deps: PytestProbeDeps,
    py_bin: NativeBinaryIdentity,
    dir_fps: BTreeMap<String, PrecomputedDirFingerprint>,
}

struct DeferredDirectVenvCacheWrites {
    venv: VerifiedDirectVenv,
    base_interp_write: Option<DeferredBaseInterpCacheWrite>,
    python_elf_write: Option<DeferredPythonElfCacheWrite>,
    direct_venv_task: Option<DirectVenvCacheWriteTask>,
}

#[derive(Default)]
struct PrecomputedProbeWriteData {
    pyvenv_cfg: Option<(String, Vec<u8>, Option<StatFingerprint>)>,
    dir_fps: BTreeMap<String, PrecomputedDirFingerprint>,
    known_canonical_paths: BTreeSet<String>,
    venv_is_real_dir: bool,
    deferred_direct_venv: Option<DeferredDirectVenvCacheWrites>,
}

struct ScannedSitePackages {
    site_packages: Utf8PathBuf,
    installed: BTreeMap<String, Vec<String>>,
    lib_dir_stat: Option<StatFingerprint>,
    site_packages_stat: Option<StatFingerprint>,
    site_child_stats: Vec<(String, StatFingerprint)>,
    dir_fp: PrecomputedDirFingerprint,
}

struct VerifiedDirectVenvExtras {
    py_bin: NativeBinaryIdentity,
    py_file: Option<std::fs::File>,
    py_edges: Option<ElfFileEdges>,
    cached_python_elf: Option<PythonElfCacheEntry>,
    pyvenv_cfg_bytes: Vec<u8>,
    pyvenv_cfg_stat: Option<StatFingerprint>,
    pyvenv_strict: Option<BTreeMap<String, String>>,
    venv_is_real_dir: bool,
    cache_key: Option<String>,
    site_scan: ScannedSitePackages,
}

fn find_dist_info_metadata_file(dist_dir: &Path) -> Option<(PathBuf, StatFingerprint)> {
    for leaf in ["METADATA", "PKG-INFO"] {
        let p = dist_dir.join(leaf);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_file() => return Some((p, stat_fingerprint_from_meta(&m))),
            Ok(_) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        }
    }
    None
}

#[cfg(test)]
fn read_non_symlink_prefix_and_parse_metadata(
    path: &Path,
) -> Result<Option<(String, String, MetaDigestSource, StatFingerprint)>, ()> {
    read_non_symlink_prefix_and_parse_metadata_with_inline_limit(
        path,
        DIST_INFO_METADATA_INLINE_MAX_BYTES,
    )
}

fn read_non_symlink_prefix_and_parse_metadata_with_inline_limit(
    path: &Path,
    inline_max_bytes: u64,
) -> Result<Option<(String, String, MetaDigestSource, StatFingerprint)>, ()> {
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;

            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(()),
            }
        }
        #[cfg(not(unix))]
        {
            match std::fs::symlink_metadata(path) {
                Ok(m) if m.file_type().is_file() => std::fs::File::open(path).map_err(|_| ())?,
                Ok(_) => return Err(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(()),
            }
        }
    };
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.file_type().is_file() {
        return Err(());
    }
    let st = stat_fingerprint_from_meta(&meta);
    let file_len = meta.len();

    if inline_max_bytes > 0 && file_len <= inline_max_bytes {
        let full = {
            #[cfg(unix)]
            {
                read_all_from_file(&mut file, file_len).map_err(|_| ())?
            }
            #[cfg(not(unix))]
            {
                let mut buf = Vec::with_capacity((file_len as usize).saturating_add(1));
                file.read_to_end(&mut buf).map_err(|_| ())?;
                buf
            }
        };
        let MetaPrefixParse::Done(Some((pkg_name, pkg_ver))) =
            parse_dist_info_metadata_prefix(&full, true)
        else {
            return Err(());
        };
        return Ok(Some((pkg_name, pkg_ver, MetaDigestSource::Bytes(full), st)));
    }

    let mut prefix = [0u8; DIST_INFO_METADATA_PREFIX_BYTES];
    let mut filled = 0usize;
    let mut eof = false;
    while filled < prefix.len() {
        match file.read(&mut prefix[filled..]) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => {
                filled += n;
                if u64::try_from(filled).is_ok_and(|f| f >= file_len) {
                    // File length already satisfied; check if we filled the
                    // whole file (bounded by `prefix.len()`).
                    if file_len < prefix.len() as u64 {
                        eof = true;
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    let at_eof =
        eof || (u64::try_from(filled).is_ok_and(|f| f >= file_len) && filled < prefix.len());
    match parse_dist_info_metadata_prefix(&prefix[..filled], at_eof) {
        MetaPrefixParse::Done(Some((pkg_name, pkg_ver))) => {
            let source = if at_eof && inline_max_bytes > 0 {
                MetaDigestSource::Bytes(prefix[..filled].to_vec())
            } else {
                MetaDigestSource::File {
                    path: path.to_path_buf(),
                    stat: st.clone(),
                }
            };
            Ok(Some((pkg_name, pkg_ver, source, st)))
        }
        MetaPrefixParse::Done(None) => Err(()),
        MetaPrefixParse::NeedMore => {
            let remaining_hint = file_len.saturating_sub(filled as u64);
            let mut full = Vec::with_capacity(
                usize::try_from(file_len)
                    .unwrap_or(filled)
                    .min(16 * 1024 * 1024)
                    .saturating_add(1),
            );
            full.extend_from_slice(&prefix[..filled]);
            let rest = {
                #[cfg(unix)]
                {
                    read_all_from_file(&mut file, remaining_hint).map_err(|_| ())?
                }
                #[cfg(not(unix))]
                {
                    let _ = remaining_hint;
                    let mut tail = Vec::new();
                    file.read_to_end(&mut tail).map_err(|_| ())?;
                    tail
                }
            };
            full.extend_from_slice(&rest);
            let (pkg_name, pkg_ver) = parse_dist_info_metadata_bytes(&full).ok_or(())?;
            let source = if inline_max_bytes > 0 {
                MetaDigestSource::Bytes(full)
            } else {
                MetaDigestSource::File {
                    path: path.to_path_buf(),
                    stat: st.clone(),
                }
            };
            Ok(Some((pkg_name, pkg_ver, source, st)))
        }
    }
}

fn read_dist_info_metadata_prefix_and_stat_with_limit(
    dist_dir: &Path,
    inline_max_bytes: u64,
) -> Option<(PathBuf, String, String, MetaDigestSource, StatFingerprint)> {
    for leaf in ["METADATA", "PKG-INFO"] {
        let p = dist_dir.join(leaf);
        match read_non_symlink_prefix_and_parse_metadata_with_inline_limit(&p, inline_max_bytes) {
            Ok(Some((pkg_name, pkg_ver, source, st))) => {
                return Some((p, pkg_name, pkg_ver, source, st));
            }
            Ok(None) => continue,
            Err(()) => return None,
        }
    }
    None
}

fn is_site_or_user_customize_name(name: &str) -> bool {
    name == "sitecustomize"
        || name.starts_with("sitecustomize.")
        || name == "usercustomize"
        || name.starts_with("usercustomize.")
}

#[cfg(test)]
fn read_exact_venv_site_packages_detailed(
    canon_venv: &Utf8Path,
    py_ver: (u32, u32, u32),
) -> Option<ScannedSitePackages> {
    read_exact_venv_site_packages_detailed_with_options(canon_venv, py_ver, true)
}

fn read_exact_venv_site_packages_detailed_with_options(
    canon_venv: &Utf8Path,
    py_ver: (u32, u32, u32),
    inline_metadata_for_digest: bool,
) -> Option<ScannedSitePackages> {
    let metadata_inline_limit = if inline_metadata_for_digest {
        DIST_INFO_METADATA_INLINE_MAX_BYTES
    } else {
        0
    };
    let (lib_dir_stat, site_packages) = if cfg!(windows) {
        (None, canon_venv.join("Lib").join("site-packages"))
    } else {
        let lib_dir = canon_venv.join("lib");
        let expected_py = format!("python{}.{}", py_ver.0, py_ver.1);
        #[cfg(target_os = "linux")]
        let (lib_stat, py_dir_confirmed) = {
            let mut saw_expected_dir = false;
            let mut saw_expected_unknown = false;
            let lib_stat =
                for_each_dir_entry_no_symlink(lib_dir.as_std_path(), None, |raw_name, etype| {
                    let Ok(n) = std::str::from_utf8(raw_name) else {
                        return Err(FastReadDirError::Io);
                    };
                    if n.starts_with("python") && n != expected_py {
                        return Err(FastReadDirError::Io);
                    }
                    if n == expected_py {
                        match etype {
                            FastDirEntryType::Dir => saw_expected_dir = true,
                            FastDirEntryType::Unknown => saw_expected_unknown = true,
                            _ => return Err(FastReadDirError::NotDirOrSymlink),
                        }
                    }
                    Ok(())
                })
                .ok()?;
            (lib_stat, saw_expected_dir && !saw_expected_unknown)
        };
        #[cfg(not(target_os = "linux"))]
        let (lib_stat, py_dir_confirmed) = {
            let lib_meta = std::fs::symlink_metadata(lib_dir.as_std_path()).ok()?;
            if !lib_meta.file_type().is_dir() {
                return None;
            }
            for ent in std::fs::read_dir(&lib_dir).ok()? {
                let ent = ent.ok()?;
                let n = ent.file_name().to_str()?.to_owned();
                if n.starts_with("python") && n != expected_py {
                    return None;
                }
            }
            (stat_fingerprint_from_meta(&lib_meta), false)
        };
        let py_dir = lib_dir.join(expected_py);
        if !py_dir_confirmed && !is_real_non_symlink_dir(py_dir.as_std_path()) {
            return None;
        }
        (Some(lib_stat), py_dir.join("site-packages"))
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SpEntryKind {
        File,
        Dir,
        Symlink,
        Other,
    }

    #[cfg(target_os = "linux")]
    let (site_packages_stat, raw_entries) = {
        use std::os::unix::ffi::OsStrExt as _;
        let mut raw_entries: Vec<(OsString, SpEntryKind, PathBuf)> = Vec::new();
        let sp_stat = for_each_dir_entry_no_symlink(
            site_packages.as_std_path(),
            None,
            |raw_name, mut etype| {
                let name = OsStr::from_bytes(raw_name).to_os_string();
                if etype == FastDirEntryType::Unknown {
                    etype = resolve_unknown_entry_type(site_packages.as_std_path(), &name);
                }
                let kind = match etype {
                    FastDirEntryType::File => SpEntryKind::File,
                    FastDirEntryType::Dir => SpEntryKind::Dir,
                    FastDirEntryType::Symlink => SpEntryKind::Symlink,
                    FastDirEntryType::Other | FastDirEntryType::Unknown => SpEntryKind::Other,
                };
                if name == OsStr::new("__pycache__") && kind == SpEntryKind::Dir {
                    return Ok(());
                }
                let full = site_packages.as_std_path().join(&name);
                raw_entries.push((name, kind, full));
                Ok(())
            },
        )
        .ok()?;
        (sp_stat, raw_entries)
    };
    #[cfg(not(target_os = "linux"))]
    let (site_packages_stat, raw_entries) = {
        let sp_meta = std::fs::symlink_metadata(site_packages.as_std_path()).ok()?;
        if !sp_meta.file_type().is_dir() {
            return None;
        }
        let sp_stat = stat_fingerprint_from_meta(&sp_meta);
        let mut raw_entries: Vec<(OsString, SpEntryKind, PathBuf)> = Vec::new();
        for ent in std::fs::read_dir(&site_packages).ok()? {
            let ent = ent.ok()?;
            let name = ent.file_name();
            let ft = ent.file_type().ok()?;
            let kind = if ft.is_symlink() {
                SpEntryKind::Symlink
            } else if ft.is_dir() {
                SpEntryKind::Dir
            } else if ft.is_file() {
                SpEntryKind::File
            } else {
                SpEntryKind::Other
            };
            if name == OsStr::new("__pycache__") && kind == SpEntryKind::Dir {
                continue;
            }
            raw_entries.push((name, kind, ent.path()));
        }
        (sp_stat, raw_entries)
    };

    let mut installed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut site_child_stats: Vec<(String, StatFingerprint)> = Vec::new();
    let mut fp_child_stats: Vec<(String, StatFingerprint)> = Vec::new();
    let mut direct_url_bytes: Vec<Vec<u8>> = Vec::new();
    let mut digest_entries: Vec<SiteDirDigestEntry> = Vec::with_capacity(raw_entries.len());

    for (os_name, kind, full) in raw_entries {
        let name = os_name.to_str()?;
        let is_dist_info = ends_with_ignore_ascii_case(name, ".dist-info");
        let is_forbidden_hook = ends_with_ignore_ascii_case(name, ".pth")
            || ends_with_ignore_ascii_case(name, ".egg")
            || ends_with_ignore_ascii_case(name, ".egg-info")
            || ends_with_ignore_ascii_case(name, ".egg-link")
            || is_site_or_user_customize_name(name);

        if kind == SpEntryKind::Symlink {
            // Any symlink inside site-packages whose target escapes `.venv`
            // (or is a symlinked metadata/hook file) fails closed.
            if is_dist_info || is_forbidden_hook {
                return None;
            }
            let target = std::fs::canonicalize(&full).ok()?;
            if !target.starts_with(canon_venv.as_std_path()) {
                return None;
            }
        }
        if name == "_virtualenv.pth" {
            if kind != SpEntryKind::File {
                return None;
            }
            let (bytes, st) = read_non_symlink_file_and_stat(&full).ok()??;
            let text = std::str::from_utf8(&bytes).ok()?;
            if text.trim() != "import _virtualenv" {
                return None;
            }
            let p_str = full.to_string_lossy().into_owned();
            site_child_stats.push((p_str.clone(), st.clone()));
            fp_child_stats.push((p_str, st));
            digest_entries.push(SiteDirDigestEntry {
                name: os_name,
                hook_bytes: Some(bytes),
                meta_source: None,
                direct_url_bytes: None,
            });
            continue;
        }
        if is_forbidden_hook {
            return None;
        }
        if is_dist_info {
            if kind != SpEntryKind::Dir {
                return None;
            }
            let d_meta = std::fs::symlink_metadata(&full).ok()?;
            if !d_meta.file_type().is_dir() {
                return None;
            }
            let dst = stat_fingerprint_from_meta(&d_meta);
            let d_str = full.to_string_lossy().into_owned();
            site_child_stats.push((d_str.clone(), dst.clone()));
            fp_child_stats.push((d_str, dst));

            let (meta_path, pkg_name, pkg_ver, meta_source, mst) =
                read_dist_info_metadata_prefix_and_stat_with_limit(&full, metadata_inline_limit)?;
            let m_str = meta_path.to_string_lossy().into_owned();
            site_child_stats.push((m_str.clone(), mst.clone()));
            fp_child_stats.push((m_str, mst));

            // Editable / local `file:` installs carry a non-portable `direct_url.json`.
            let direct_url_path = full.join("direct_url.json");
            let du_opt = match read_non_symlink_file_and_stat(&direct_url_path) {
                Ok(None) => None,
                Ok(Some((bytes, dm_stat))) => {
                    if !direct_url_bytes_are_portable(&bytes, &[]) {
                        return None;
                    }
                    fp_child_stats.push((direct_url_path.to_string_lossy().into_owned(), dm_stat));
                    direct_url_bytes.push(bytes.clone());
                    Some(bytes)
                }
                Err(()) => return None,
            };

            let vs = installed.entry(pkg_name).or_default();
            if !vs.contains(&pkg_ver) {
                vs.push(pkg_ver);
                vs.sort();
            }
            digest_entries.push(SiteDirDigestEntry {
                name: os_name,
                hook_bytes: None,
                meta_source: Some(meta_source),
                direct_url_bytes: Some(du_opt),
            });
            continue;
        }
        digest_entries.push(SiteDirDigestEntry {
            name: os_name,
            hook_bytes: None,
            meta_source: None,
            direct_url_bytes: None,
        });
    }

    site_child_stats.sort_by(|a, b| a.0.cmp(&b.0));
    fp_child_stats.sort_by(|a, b| a.0.cmp(&b.0));

    let dir_fp = PrecomputedDirFingerprint::from_site_entries(
        digest_entries,
        Some(PytestSysPathStatCheck {
            path: site_packages.as_str().to_owned(),
            dir_stat: Some(site_packages_stat.clone()),
            child_stats: fp_child_stats,
        }),
        direct_url_bytes,
        true,
    );

    Some(ScannedSitePackages {
        site_packages,
        installed,
        lib_dir_stat,
        site_packages_stat: Some(site_packages_stat),
        site_child_stats,
        dir_fp,
    })
}

const PYTEST_PROBE_CACHE_BUCKET: &str = "pytest-probe-v2";
const PYTEST_PROBE_STAT_CACHE_BUCKET: &str = "pytest-probe-stat-v1";
const PYTEST_UV_DIR_CACHE_BUCKET: &str = "pytest-uv-dir-v1";
const PYTEST_DIRECT_VENV_CACHE_BUCKET: &str = "pytest-direct-venv-v1";
const PYTEST_BASE_INTERP_CACHE_BUCKET: &str = "pytest-base-interp-v1";
const PYTEST_PYTHON_ELF_CACHE_BUCKET: &str = "python-elf-v1";

const PYTEST_CACHE_BUCKET_NAMES: [&str; 6] = [
    PYTEST_PROBE_CACHE_BUCKET,
    PYTEST_PROBE_STAT_CACHE_BUCKET,
    PYTEST_UV_DIR_CACHE_BUCKET,
    PYTEST_DIRECT_VENV_CACHE_BUCKET,
    PYTEST_BASE_INTERP_CACHE_BUCKET,
    PYTEST_PYTHON_ELF_CACHE_BUCKET,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheBucketEntryState {
    Absent,
    RealDir,
    SymlinkOrOther,
}

#[derive(Debug, Clone)]
enum VciRootScanState {
    /// The parent `.../vci` directory itself does not exist (`NotFound`), so
    /// none of its buckets exist yet and none can be a symlink escaping into
    /// the working tree.
    Absent,
    /// The parent `.../vci` directory is a real directory with `<= 128` entries
    /// whose known pytest bucket states were captured in a single `read_dir`.
    Scanned([CacheBucketEntryState; 6]),
    /// Symlinked `vci` root, unreadable, or `> 128` entries: fall back to
    /// direct per-bucket `symlink_metadata` + containment checks.
    Fallback,
}

struct PytestVciRoot {
    vci_dir: Utf8PathBuf,
    check_symlink_containment: bool,
    state: OnceLock<VciRootScanState>,
}

impl PytestVciRoot {
    fn new(vci_dir: Utf8PathBuf, check_symlink_containment: bool) -> Self {
        Self {
            vci_dir,
            check_symlink_containment,
            state: OnceLock::new(),
        }
    }

    fn new_absent(vci_dir: Utf8PathBuf, check_symlink_containment: bool) -> Self {
        let state = OnceLock::new();
        let _ = state.set(VciRootScanState::Absent);
        Self {
            vci_dir,
            check_symlink_containment,
            state,
        }
    }

    fn known_scanned_dir(&self) -> bool {
        matches!(self.state.get(), Some(VciRootScanState::Scanned(_)))
    }

    fn bucket_slot(bucket: &str) -> Option<usize> {
        PYTEST_CACHE_BUCKET_NAMES
            .iter()
            .position(|&name| name == bucket)
    }

    fn scan_state(&self) -> &VciRootScanState {
        self.state.get_or_init(|| {
            #[cfg(target_os = "linux")]
            {
                let mut slots = [CacheBucketEntryState::Absent; 6];
                match for_each_dir_entry_no_symlink_no_stat(
                    self.vci_dir.as_std_path(),
                    Some(128),
                    |raw_name, mut etype| {
                        let Ok(name) = std::str::from_utf8(raw_name) else {
                            return Ok(());
                        };
                        let Some(slot) = Self::bucket_slot(name) else {
                            return Ok(());
                        };
                        if etype == FastDirEntryType::Unknown {
                            etype = resolve_unknown_entry_type(
                                self.vci_dir.as_std_path(),
                                OsStr::new(name),
                            );
                        }
                        slots[slot] = match etype {
                            FastDirEntryType::Dir => CacheBucketEntryState::RealDir,
                            _ => CacheBucketEntryState::SymlinkOrOther,
                        };
                        Ok(())
                    },
                ) {
                    Ok(()) => VciRootScanState::Scanned(slots),
                    Err(FastReadDirError::NotFound) => VciRootScanState::Absent,
                    Err(_) => VciRootScanState::Fallback,
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let meta = match std::fs::symlink_metadata(self.vci_dir.as_std_path()) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return VciRootScanState::Absent;
                    }
                    Err(_) => return VciRootScanState::Fallback,
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return VciRootScanState::Fallback;
                }
                let Ok(rd) = std::fs::read_dir(self.vci_dir.as_std_path()) else {
                    return VciRootScanState::Fallback;
                };
                let mut slots = [CacheBucketEntryState::Absent; 6];
                let mut count = 0usize;
                for entry in rd {
                    count += 1;
                    if count > 128 {
                        return VciRootScanState::Fallback;
                    }
                    let Ok(ent) = entry else {
                        return VciRootScanState::Fallback;
                    };
                    let fname = ent.file_name();
                    let Some(name) = fname.to_str() else {
                        continue;
                    };
                    let Some(slot) = Self::bucket_slot(name) else {
                        continue;
                    };
                    slots[slot] = match ent.file_type() {
                        Ok(ft) if ft.is_dir() && !ft.is_symlink() => CacheBucketEntryState::RealDir,
                        _ => CacheBucketEntryState::SymlinkOrOther,
                    };
                }
                VciRootScanState::Scanned(slots)
            }
        })
    }

    /// Returns `(write_allowed_dir, exists_as_dir)` for `bucket` under this
    /// parent `vci/` root, matching `ExternalCacheRoots` containment semantics
    /// without repeated `statx` calls on cold or multi-bucket lookups.
    fn classify_bucket(
        &self,
        bucket: &str,
        working_tree_roots: &[Utf8PathBuf],
    ) -> (Option<Utf8PathBuf>, bool) {
        let dir = self.vci_dir.join(bucket);
        match (self.scan_state(), Self::bucket_slot(bucket)) {
            (VciRootScanState::Absent, _) => (Some(dir), false),
            (VciRootScanState::Scanned(slots), Some(slot)) => match slots[slot] {
                CacheBucketEntryState::Absent => (Some(dir), false),
                CacheBucketEntryState::RealDir => (Some(dir), true),
                CacheBucketEntryState::SymlinkOrOther => {
                    self.classify_bucket_fallback(dir, working_tree_roots)
                }
            },
            _ => self.classify_bucket_fallback(dir, working_tree_roots),
        }
    }

    fn classify_bucket_fallback(
        &self,
        dir: Utf8PathBuf,
        working_tree_roots: &[Utf8PathBuf],
    ) -> (Option<Utf8PathBuf>, bool) {
        if self.check_symlink_containment {
            if is_inside_any(&self.vci_dir, working_tree_roots) {
                return (None, false);
            }
            if std::fs::symlink_metadata(dir.as_std_path())
                .is_ok_and(|m| m.file_type().is_symlink())
                && is_inside_any(&dir, working_tree_roots)
            {
                return (None, false);
            }
        }
        let exists = dir.as_std_path().is_dir();
        (Some(dir), exists)
    }
}

fn pytest_explicit_xdg_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    let v = env_var(env, "XDG_CACHE_HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then_some(p)
}

fn pytest_default_user_cache_root(env: &ChildEnv) -> Option<Utf8PathBuf> {
    #[cfg(windows)]
    if let Some(v) = env_var(env, "LOCALAPPDATA")
        && let Ok(p) = Utf8PathBuf::from_path_buf(v.into())
        && p.is_absolute()
    {
        return Some(p);
    }
    let v = env_var(env, "HOME")?;
    let p = Utf8PathBuf::from_path_buf(v.into()).ok()?;
    p.is_absolute().then(|| p.join(".cache"))
}

fn is_inside_any_with_canon(
    canon_cache: Option<&CanonCache>,
    path: &Utf8Path,
    roots: &[Utf8PathBuf],
) -> (bool, Option<bool>) {
    if roots.iter().any(|root| path.starts_with(root)) {
        return (true, None);
    }
    if let Some(cache) = canon_cache
        && let Some((resolved, exists)) = cache.resolve_for_containment(path)
    {
        return (
            roots.iter().any(|root| resolved.starts_with(root)),
            Some(exists),
        );
    }
    (is_inside_any(path, roots), None)
}

/// Pytest-local wrapper around the external cache roots (`$XDG_CACHE_HOME/vci`,
/// `<git-common-dir>/vci`, `$HOME/.cache/vci`) that scans each parent `vci/`
/// directory at most once across all 6 pytest cache buckets in `run_probe`,
/// lazily deferring `$HOME/.cache/vci` containment checks and `<git-common-dir>/vci`
/// scans when `$XDG_CACHE_HOME` already hits on warm probes.
struct PytestCacheRoots {
    working_tree_roots: Vec<Utf8PathBuf>,
    canon_cache: Option<Arc<CanonCache>>,
    explicit_xdg: Option<PytestVciRoot>,
    git_common: OnceLock<Option<PytestVciRoot>>,
    /// Working-tree root (or project dir) used to lazily resolve `git_common`
    /// only when `.git/vci` is actually needed.
    lazy_git_start: Option<Utf8PathBuf>,
    default_user_candidate: Option<Utf8PathBuf>,
    default_user: OnceLock<Option<PytestVciRoot>>,
}

impl PytestCacheRoots {
    #[cfg(test)]
    fn resolve(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        git_repo: Option<&GitRepo>,
        raw_git_repo: Option<&GitRepo>,
        env: &ChildEnv,
    ) -> Self {
        let mut working_tree_roots = Vec::new();
        if let Some(g) = git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        if let Some(g) = raw_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        push_unique(&mut working_tree_roots, project_dir.to_owned());
        push_unique(&mut working_tree_roots, raw_project_dir.to_owned());

        let explicit_xdg = pytest_explicit_xdg_cache_root(env).and_then(|root| {
            let vci_dir = root.join("vci");
            (!is_inside_any(&vci_dir, &working_tree_roots))
                .then(|| PytestVciRoot::new(vci_dir, true))
        });
        let git_common = OnceLock::new();
        let _ =
            git_common.set(git_repo.map(|g| PytestVciRoot::new(g.common_dir.join("vci"), false)));
        let default_user_candidate = pytest_default_user_cache_root(env).map(|r| r.join("vci"));
        Self {
            working_tree_roots,
            canon_cache: None,
            explicit_xdg,
            git_common,
            lazy_git_start: None,
            default_user_candidate,
            default_user: OnceLock::new(),
        }
    }

    /// Resolve external cache roots from a known working-tree root without
    /// eagerly resolving `.git/commondir` or checking `$HOME/.cache/vci`
    /// containment — both are deferred until actually needed on a cache miss.
    fn resolve_lazy(
        project_dir: &Utf8Path,
        raw_project_dir: &Utf8Path,
        git_root: Option<&Utf8Path>,
        raw_git_repo: Option<&GitRepo>,
        known_git_repo: Option<&GitRepo>,
        canon_cache: Option<Arc<CanonCache>>,
        env: &ChildEnv,
    ) -> Self {
        let mut working_tree_roots = Vec::new();
        if let Some(root) = git_root {
            push_unique(&mut working_tree_roots, root.to_owned());
        }
        if let Some(g) = known_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        if let Some(g) = raw_git_repo {
            push_unique(&mut working_tree_roots, g.root.clone());
            push_unique(&mut working_tree_roots, g.raw_root.clone());
        }
        push_unique(&mut working_tree_roots, project_dir.to_owned());
        push_unique(&mut working_tree_roots, raw_project_dir.to_owned());

        let explicit_xdg = pytest_explicit_xdg_cache_root(env).and_then(|root| {
            let vci_dir = root.join("vci");
            // Check parent `$XDG_CACHE_HOME` containment first; `scan_state()`
            // opens `vci_dir` with `O_DIRECTORY|O_NOFOLLOW` so a non-symlink
            // `vci/` dir never needs an extra pre-`statx` on `vci_dir`, while a
            // symlinked `vci/` falls back to `is_inside_any(&self.vci_dir, ...)`.
            if working_tree_roots
                .iter()
                .any(|r| root.starts_with(r) || vci_dir.starts_with(r))
            {
                return None;
            }
            if let Some(cache) = canon_cache.as_deref()
                && let Some((resolved_root, root_exists)) = cache.resolve_for_containment(&root)
            {
                let resolved_vci = resolved_root.join("vci");
                if working_tree_roots
                    .iter()
                    .any(|r| resolved_root.starts_with(r) || resolved_vci.starts_with(r))
                {
                    return None;
                }
                return Some(if root_exists {
                    PytestVciRoot::new(vci_dir, true)
                } else {
                    PytestVciRoot::new_absent(vci_dir, true)
                });
            }
            (!is_inside_any(&vci_dir, &working_tree_roots))
                .then(|| PytestVciRoot::new(vci_dir, true))
        });
        let git_common = OnceLock::new();
        let lazy_git_start = if let Some(g) = known_git_repo {
            let _ = git_common.set(Some(PytestVciRoot::new(g.common_dir.join("vci"), false)));
            None
        } else if let Some(root) = git_root {
            Some(root.to_owned())
        } else {
            let _ = git_common.set(None);
            None
        };
        let default_user_candidate = pytest_default_user_cache_root(env).map(|r| r.join("vci"));
        Self {
            working_tree_roots,
            canon_cache,
            explicit_xdg,
            git_common,
            lazy_git_start,
            default_user_candidate,
            default_user: OnceLock::new(),
        }
    }

    fn attach_git_repo(&self, repo: Option<&GitRepo>) {
        let _ = self
            .git_common
            .set(repo.map(|g| PytestVciRoot::new(g.common_dir.join("vci"), false)));
    }

    fn git_common_root(&self) -> Option<&PytestVciRoot> {
        self.git_common
            .get_or_init(|| {
                let start = self.lazy_git_start.as_deref()?;
                let repo = find_git_repo_from_canonical(start)?;
                Some(PytestVciRoot::new(repo.common_dir.join("vci"), false))
            })
            .as_ref()
    }

    fn default_user_root(&self) -> Option<&PytestVciRoot> {
        self.default_user
            .get_or_init(|| {
                let vci_dir = self.default_user_candidate.as_ref()?;
                let (inside, exists) = is_inside_any_with_canon(
                    self.canon_cache.as_deref(),
                    vci_dir,
                    &self.working_tree_roots,
                );
                if inside {
                    return None;
                }
                if exists == Some(false) {
                    Some(PytestVciRoot::new_absent(vci_dir.clone(), true))
                } else {
                    Some(PytestVciRoot::new(vci_dir.clone(), true))
                }
            })
            .as_ref()
    }

    fn vci_dir_known_existing(&self, vci_dir: &Path) -> bool {
        let Some(utf8) = Utf8Path::from_path(vci_dir) else {
            return false;
        };
        if let Some(ref r) = self.explicit_xdg
            && r.vci_dir == utf8
            && r.known_scanned_dir()
        {
            return true;
        }
        if let Some(Some(r)) = self.default_user.get()
            && r.vci_dir == utf8
            && r.known_scanned_dir()
        {
            return true;
        }
        false
    }

    /// Fast warm-probe helper: if `$XDG_CACHE_HOME` is explicitly set (outside
    /// the working tree) and `bucket` already exists under `$XDG_CACHE_HOME/vci`,
    /// return it without touching `<git-common-dir>/vci` or `$HOME/.cache/vci`.
    fn explicit_xdg_existing_dir(&self, bucket: &str) -> Option<Utf8PathBuf> {
        let r = self.explicit_xdg.as_ref()?;
        let (dir_opt, exists) = r.classify_bucket(bucket, &self.working_tree_roots);
        exists.then_some(dir_opt).flatten()
    }

    fn push_root_bucket(
        &self,
        root: &PytestVciRoot,
        bucket: &str,
        all: &mut Vec<Utf8PathBuf>,
        existing: &mut Vec<Utf8PathBuf>,
    ) {
        let (dir_opt, exists) = root.classify_bucket(bucket, &self.working_tree_roots);
        if let Some(dir) = dir_opt {
            if exists {
                push_unique(existing, dir.clone());
            }
            push_unique(all, dir);
        }
    }

    fn probe_dirs_split(&self, bucket: &str) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
        let mut all = Vec::with_capacity(3);
        let mut existing = Vec::with_capacity(3);
        if let Some(ref r) = self.explicit_xdg {
            self.push_root_bucket(r, bucket, &mut all, &mut existing);
        }
        if let Some(r) = self.git_common_root() {
            self.push_root_bucket(r, bucket, &mut all, &mut existing);
        }
        if let Some(r) = self.default_user_root() {
            self.push_root_bucket(r, bucket, &mut all, &mut existing);
        }
        (all, existing)
    }

    fn xdg_first_dirs_split(&self, bucket: &str) -> (Vec<Utf8PathBuf>, Vec<Utf8PathBuf>) {
        let mut all = Vec::with_capacity(2);
        let mut existing = Vec::with_capacity(2);
        if let Some(ref r) = self.explicit_xdg {
            self.push_root_bucket(r, bucket, &mut all, &mut existing);
        }
        if all.is_empty()
            && let Some(r) = self.default_user_root()
        {
            self.push_root_bucket(r, bucket, &mut all, &mut existing);
        }
        if let Some(r) = self.git_common_root() {
            self.push_root_bucket(r, bucket, &mut all, &mut existing);
        }
        (all, existing)
    }

    fn xdg_first_dirs(&self, bucket: &str) -> Vec<Utf8PathBuf> {
        self.xdg_first_dirs_split(bucket).0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BaseInterpCacheEntry {
    python: String,
    implementation: String,
    libs: String,
    base_prefix: String,
    cache_tag: String,
    executable: NativeBinaryIdentity,
    base_sys_path_checks: Vec<PytestSysPathCheck>,
    ext_files: Vec<PytestExtFileCheck>,
}

#[derive(Debug, Clone)]
struct ResolvedBaseInterp {
    python: String,
    implementation: String,
    libs: String,
    base_prefix: String,
    cache_tag: String,
    executable: String,
    base_sys_path: Vec<PytestSysPathDep>,
    ext_files: Vec<String>,
}

fn python_elf_cache_key(canonical_path: &Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-python-elf-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(os_bytes(canonical_path.as_os_str()));
    hex::encode(h.finalize())
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn read_python_elf_cache_by_stat(
    dirs: &[Utf8PathBuf],
    canonical: &Path,
    stat: &StatFingerprint,
    now: (i64, u32),
) -> Option<PythonElfCacheEntry> {
    if dirs.is_empty() || !stat_is_stable_for_cache(stat, now) {
        return None;
    }
    let key = python_elf_cache_key(canonical);
    let entry: PythonElfCacheEntry = read_checked_cache(dirs, &key)?;
    let canon_str = canonical.to_string_lossy();
    if entry.stable_at_write
        && entry.canonical_path == canon_str.as_ref()
        && entry.stat == *stat
        && !entry.head_sha256.is_empty()
        && !entry.edge_sha256.is_empty()
    {
        Some(entry)
    } else {
        None
    }
}

struct ResolvedPythonBinary {
    identity: NativeBinaryIdentity,
    file: Option<std::fs::File>,
    edges: Option<ElfFileEdges>,
    cached_elf: Option<PythonElfCacheEntry>,
}

fn resolve_python_binary_with_elf_cache(
    original: &Path,
    env: &ChildEnv,
    canon_cache: Option<&CanonCache>,
    existing_elf_dirs: &[Utf8PathBuf],
) -> Option<ResolvedPythonBinary> {
    let canonical = canonicalize_cached(canon_cache, original).ok()?;
    if looks_like_shim_path(original, &canonical) {
        return None;
    }
    if cfg!(unix)
        && !probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE")
        && !existing_elf_dirs.is_empty()
        && let Some(now) = current_unix_time()
        && let Ok(meta) = std::fs::metadata(&canonical)
        && meta.is_file()
    {
        let st = stat_fingerprint_from_meta(&meta);
        if let Some(entry) = read_python_elf_cache_by_stat(existing_elf_dirs, &canonical, &st, now)
        {
            let identity = NativeBinaryIdentity {
                canonical_path: entry.canonical_path.clone(),
                stat: st,
                edge_sha256: entry.edge_sha256.clone(),
            };
            return Some(ResolvedPythonBinary {
                identity,
                file: None,
                edges: None,
                cached_elf: Some(entry),
            });
        }
    }
    let (identity, f, edges) = native_binary_identity_file_and_edges_resolved(original, canonical)?;
    Some(ResolvedPythonBinary {
        identity,
        file: Some(f),
        edges: Some(edges),
        cached_elf: None,
    })
}

fn write_python_elf_cache(task: &DeferredPythonElfCacheWrite) -> bool {
    if !cfg!(unix) || task.elf_dirs.is_empty() || !task.entry.stable_at_write {
        return false;
    }
    let key = python_elf_cache_key(Path::new(&task.entry.canonical_path));
    write_checked_cache_returning_path(&task.elf_dirs, &key, &task.entry).is_some()
}

#[cfg(target_os = "linux")]
fn python_elf_entry_matches_live<'a>(
    entry: &'a PythonElfCacheEntry,
    py_bin: &NativeBinaryIdentity,
    py_edges: Option<&ElfFileEdges>,
    py_ver: (u32, u32, u32),
    patchlevel_path: &Path,
    sysconfigdata_path: &Path,
    now: (i64, u32),
) -> Option<&'a str> {
    if !entry.stable_at_write
        || entry.canonical_path != py_bin.canonical_path
        || entry.stat != py_bin.stat
        || entry.edge_sha256 != py_bin.edge_sha256
        || entry.py_ver != Some(py_ver)
    {
        return None;
    }
    if let Some(edges) = py_edges
        && sha256_bytes_hex(&edges.head) != entry.head_sha256
    {
        return None;
    }
    let libs = entry.elf_libs.as_deref().filter(|s| !s.is_empty())?;
    if entry.patchlevel_path.as_deref() != Some(patchlevel_path.to_str()?)
        || entry.sysconfigdata_path.as_deref() != Some(sysconfigdata_path.to_str()?)
    {
        return None;
    }
    let want_pl = entry.patchlevel_stat.as_ref()?;
    let cur_pl = stat_non_symlink(patchlevel_path)?;
    if cur_pl != *want_pl || !stat_is_stable_for_cache(&cur_pl, now) {
        return None;
    }
    let want_sc = entry.sysconfigdata_stat.as_ref()?;
    let cur_sc = stat_non_symlink(sysconfigdata_path)?;
    if cur_sc != *want_sc || !stat_is_stable_for_cache(&cur_sc, now) {
        return None;
    }
    Some(libs)
}

fn base_interp_cache_key(canon_exe: &str, base_lib_dir: &Utf8Path) -> String {
    let mut h = Sha256::new();
    h.update(b"vci-pytest-base-interp-v1\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(probe_script_sha256());
    h.update(b"\0");
    h.update(canon_exe.as_bytes());
    h.update(b"\0");
    h.update(base_lib_dir.as_str().as_bytes());
    hex::encode(h.finalize())
}

fn validate_base_interp_cache_entry(
    entry: &BaseInterpCacheEntry,
    py_bin: &NativeBinaryIdentity,
    expected_py_ver: &str,
    expected_base_prefix: &str,
) -> Option<ResolvedBaseInterp> {
    if entry.executable != *py_bin
        || entry.python != expected_py_ver
        || entry.implementation != "cpython"
        || entry.base_prefix != expected_base_prefix
        || entry.base_sys_path_checks.is_empty()
    {
        return None;
    }
    let mut ext_files = Vec::with_capacity(entry.ext_files.len());
    for ef in &entry.ext_files {
        let PortablePath::Abs(ref p_str) = ef.path else {
            return None;
        };
        let p = Path::new(p_str);
        if stat_non_symlink(p).as_ref() != Some(&ef.stat) {
            return None;
        }
        if let Some(ref want) = ef.sha256
            && sha256_file_hex(p).as_deref() != Some(want.as_str())
        {
            return None;
        }
        ext_files.push(p_str.clone());
    }
    let mut base_sys_path = Vec::with_capacity(entry.base_sys_path_checks.len());
    for check in &entry.base_sys_path_checks {
        let PortablePath::Abs(ref p_str) = check.path else {
            return None;
        };
        let p = Path::new(p_str);
        match check.dir_digest.as_deref() {
            None => match std::fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    base_sys_path.push(PytestSysPathDep {
                        path: p_str.clone(),
                        kind: "absent".to_owned(),
                    });
                }
                _ => return None,
            },
            Some(want) => {
                let stat_ok = check
                    .stat_check
                    .as_ref()
                    .is_some_and(|sc| verify_sys_path_stat_check(p, sc));
                if !stat_ok
                    && dir_dist_fingerprint_and_stats(p).map(|(d, _)| d).as_deref() != Some(want)
                {
                    return None;
                }
                base_sys_path.push(PytestSysPathDep {
                    path: p_str.clone(),
                    kind: "dir".to_owned(),
                });
            }
        }
    }
    Some(ResolvedBaseInterp {
        python: entry.python.clone(),
        implementation: entry.implementation.clone(),
        libs: entry.libs.clone(),
        base_prefix: entry.base_prefix.clone(),
        cache_tag: entry.cache_tag.clone(),
        executable: entry.executable.canonical_path.clone(),
        base_sys_path,
        ext_files,
    })
}

fn read_base_interp_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    py_bin: &NativeBinaryIdentity,
    expected_py_ver: &str,
    expected_base_prefix: &str,
) -> Option<ResolvedBaseInterp> {
    if dirs.is_empty() {
        return None;
    }
    let (entry, _): (BaseInterpCacheEntry, _) = read_checked_cache_with_path(dirs, key)?;
    validate_base_interp_cache_entry(&entry, py_bin, expected_py_ver, expected_base_prefix)
}

fn build_base_interp_cache_entry(
    probe: &EnvProbe,
    deps: &PytestProbeDeps,
    py_bin: &NativeBinaryIdentity,
    venv_root: &Utf8Path,
    precomputed_fps: Option<&BTreeMap<String, PrecomputedDirFingerprint>>,
) -> Option<BaseInterpCacheEntry> {
    if probe.versions.implementation != "cpython"
        || deps.has_zip_path
        || deps.executable != py_bin.canonical_path
    {
        return None;
    }
    let now = current_unix_time();
    let mut base_sys_path_checks = Vec::new();
    for item in &deps.sys_path {
        let p = Utf8Path::new(&item.path);
        if p == venv_root || p.starts_with(venv_root) {
            continue;
        }
        match item.kind.as_str() {
            "absent" => {
                base_sys_path_checks.push(PytestSysPathCheck {
                    path: PortablePath::Abs(item.path.clone()),
                    dir_digest: None,
                    stat_check: None,
                });
            }
            "dir" => {
                let (digest, maybe_sc) =
                    if let Some(fp) = precomputed_fps.and_then(|m| m.get(&item.path)) {
                        let d = fp.try_digest()?;
                        (d.to_owned(), fp.stat_check.clone())
                    } else {
                        dir_dist_fingerprint_and_stats_checked(p.as_std_path(), None)?
                    };
                let cached_sc = maybe_sc.as_ref().and_then(|sc| {
                    now.filter(|&n| sys_path_stat_check_is_stable(sc, n))
                        .map(|_| sc.clone())
                });
                base_sys_path_checks.push(PytestSysPathCheck {
                    path: PortablePath::Abs(item.path.clone()),
                    dir_digest: Some(digest),
                    stat_check: cached_sc,
                });
            }
            _ => return None,
        }
    }
    if base_sys_path_checks.is_empty() {
        return None;
    }
    let mut ext_files = Vec::with_capacity(deps.ext_files.len());
    for ef_str in &deps.ext_files {
        let p = Utf8Path::new(ef_str);
        if p == venv_root || p.starts_with(venv_root) {
            return None;
        }
        let st = stat_non_symlink(p.as_std_path())?;
        let is_stable = now.is_some_and(|n| stat_is_stable_for_cache(&st, n));
        let sha256 = if is_stable {
            None
        } else {
            Some(sha256_file_hex(p.as_std_path())?)
        };
        ext_files.push(PytestExtFileCheck {
            path: PortablePath::Abs(ef_str.clone()),
            stat: st,
            sha256,
        });
    }
    Some(BaseInterpCacheEntry {
        python: probe.versions.python.clone(),
        implementation: probe.versions.implementation.clone(),
        libs: probe.versions.python_libs.clone(),
        base_prefix: probe.base_prefix.clone(),
        cache_tag: probe.cache_tag.clone(),
        executable: py_bin.clone(),
        base_sys_path_checks,
        ext_files,
    })
}

fn write_base_interp_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    probe: &EnvProbe,
    deps: &PytestProbeDeps,
    py_bin: &NativeBinaryIdentity,
    venv_root: &Utf8Path,
    precomputed_fps: Option<&BTreeMap<String, PrecomputedDirFingerprint>>,
) {
    if dirs.is_empty() {
        return;
    }
    if let Some(entry) =
        build_base_interp_cache_entry(probe, deps, py_bin, venv_root, precomputed_fps)
    {
        write_checked_cache(dirs, key, &entry);
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

#[cfg(target_os = "linux")]
fn scan_clean_stdlib_dir(
    dir: &Utf8Path,
    forbid_sqlite_ssl_so: bool,
    find_sysconfigdata: bool,
) -> Option<(PrecomputedDirFingerprint, Option<PathBuf>)> {
    let mut names: Vec<OsString> = Vec::new();
    let mut sysconfigdata: Option<PathBuf> = None;
    let dir_stat = for_each_dir_entry_no_symlink(dir.as_std_path(), None, |raw_name, mut etype| {
        let Ok(name) = std::str::from_utf8(raw_name) else {
            return Err(FastReadDirError::Io);
        };
        if ends_with_ignore_ascii_case(name, ".dist-info")
            || ends_with_ignore_ascii_case(name, ".egg-info")
            || ends_with_ignore_ascii_case(name, ".egg")
            || ends_with_ignore_ascii_case(name, ".egg-link")
            || ends_with_ignore_ascii_case(name, ".pth")
            || is_site_or_user_customize_name(name)
        {
            return Err(FastReadDirError::Io);
        }
        if forbid_sqlite_ssl_so && (name.starts_with("_sqlite3") || name.starts_with("_ssl")) {
            return Err(FastReadDirError::Io);
        }
        if find_sysconfigdata && name.starts_with("_sysconfigdata__linux_") && name.ends_with(".py")
        {
            if sysconfigdata.is_some() {
                return Err(FastReadDirError::Io);
            }
            sysconfigdata = Some(dir.as_std_path().join(name));
        }
        if name == "__pycache__" {
            if etype == FastDirEntryType::Unknown {
                etype = resolve_unknown_entry_type(dir.as_std_path(), OsStr::new(name));
            }
            if etype == FastDirEntryType::Dir {
                return Ok(());
            }
        }
        names.push(OsString::from(name));
        Ok(())
    })
    .ok()?;
    let fp = PrecomputedDirFingerprint::from_plain_names(
        names,
        Some(PytestSysPathStatCheck {
            path: dir.as_str().to_owned(),
            dir_stat: Some(dir_stat),
            child_stats: Vec::new(),
        }),
        true,
    );
    Some((fp, sysconfigdata))
}

#[cfg(target_os = "linux")]
fn verify_patchlevel_header_stat(
    base_prefix: &Utf8Path,
    py_ver: (u32, u32, u32),
    py_ver_str: &str,
) -> Option<(PathBuf, StatFingerprint)> {
    let hdr = base_prefix
        .join("include")
        .join(format!("python{}.{}", py_ver.0, py_ver.1))
        .join("patchlevel.h");
    let (bytes, stat) = read_non_symlink_file_and_stat(hdr.as_std_path()).ok()??;
    let text = std::str::from_utf8(&bytes).ok()?;
    let want_ver = format!("\"{py_ver_str}\"");
    let mut saw_ver = false;
    let mut saw_final = false;
    let mut saw_serial_zero = false;
    for line in text.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("#define") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
            match key {
                "PY_VERSION" if val == want_ver => saw_ver = true,
                "PY_RELEASE_LEVEL" if val == "PY_RELEASE_LEVEL_FINAL" || val == "0xF" => {
                    saw_final = true;
                }
                "PY_RELEASE_SERIAL" if val == "0" => saw_serial_zero = true,
                _ => {}
            }
        }
    }
    (saw_ver && saw_final && saw_serial_zero).then(|| (hdr.into_std_path_buf(), stat))
}

#[cfg(target_os = "linux")]
fn verify_linux_sysconfigdata_file_stat(
    path: &Path,
    py_ver: (u32, u32, u32),
) -> Option<StatFingerprint> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};

    fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || haystack.len() < needle.len() {
            return false;
        }
        let first = needle[0];
        let mut i = 0usize;
        let last = haystack.len() - needle.len();
        while i <= last {
            let Some(rel) = find_byte(&haystack[i..=last], first) else {
                return false;
            };
            let pos = i + rel;
            if &haystack[pos..pos + needle.len()] == needle {
                return true;
            }
            i = pos + 1;
        }
        false
    }

    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let len = meta.len();
    if len > 4 * 1024 * 1024 {
        return None;
    }
    let stat = stat_fingerprint_from_meta(&meta);

    let soabi_sq = format!("'SOABI': 'cpython-{}{}-", py_ver.0, py_ver.1);
    let soabi_dq = format!("\"SOABI\": \"cpython-{}{}-", py_ver.0, py_ver.1);
    let check_tokens = |buf: &[u8]| -> (bool, bool, bool, bool) {
        (
            bytes_contains(buf, b"'ABIFLAGS': ''") || bytes_contains(buf, b"\"ABIFLAGS\": \"\""),
            bytes_contains(buf, b"'Py_DEBUG': 0") || bytes_contains(buf, b"\"Py_DEBUG\": 0"),
            bytes_contains(buf, b"'Py_GIL_DISABLED': 0")
                || bytes_contains(buf, b"\"Py_GIL_DISABLED\": 0"),
            bytes_contains(buf, soabi_sq.as_bytes()) || bytes_contains(buf, soabi_dq.as_bytes()),
        )
    };

    // CPython's generated `_sysconfigdata` (~50 KiB) places `ABIFLAGS` in the
    // first 4 KiB and `Py_DEBUG`, `Py_GIL_DISABLED`, and `SOABI` in the last
    // 8 KiB. Advise random access so the offset-0 4 KiB pread does not fault
    // 16 KiB of sequential readahead, then read only head+tail first (12 KiB
    // vs 50 KiB), failing closed to a full-file read whenever any of the 4
    // required tokens is absent from those windows.
    const HEAD_WINDOW: usize = 4 * 1024;
    const TAIL_WINDOW: usize = 8 * 1024;
    if (len as usize) > HEAD_WINDOW + TAIL_WINDOW {
        // SAFETY: `f` owns an open file descriptor; disabling sequential
        // readahead keeps the offset-0 4 KiB read strictly to page 0, while
        // prefetching the tail window overlaps pages `[len-8K..len)` with page 0.
        unsafe {
            let _ = libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_RANDOM);
        }
        advise_file_willneed(&f, len - TAIL_WINDOW as u64, TAIL_WINDOW as u64);
        let mut head = [0u8; HEAD_WINDOW];
        let mut tail = [0u8; TAIL_WINDOW];
        if f.read_exact_at(&mut head, 0).is_ok()
            && f.read_exact_at(&mut tail, len - TAIL_WINDOW as u64).is_ok()
        {
            let h = check_tokens(&head);
            let t = check_tokens(&tail);
            if (h.0 || t.0) && (h.1 || t.1) && (h.2 || t.2) && (h.3 || t.3) {
                return Some(stat);
            }
        }
    }

    let mut full = Vec::with_capacity(len as usize);
    f.read_to_end(&mut full).ok()?;
    let text = std::str::from_utf8(&full).ok()?;
    let (a, b, c, d) = check_tokens(text.as_bytes());
    (a && b && c && d).then_some(stat)
}

#[cfg(all(target_os = "linux", test))]
fn verify_linux_sysconfigdata_file(path: &Path, py_ver: (u32, u32, u32)) -> bool {
    verify_linux_sysconfigdata_file_stat(path, py_ver).is_some()
}

#[cfg(target_os = "linux")]
fn is_valid_sqlite_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (3..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(target_os = "linux")]
fn is_valid_openssl_version_text(s: &str) -> bool {
    if s.len() > 64 || !s.is_ascii() || s.contains('%') || s.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let Some(rest) = s.strip_prefix("OpenSSL ") else {
        return false;
    };
    let mut parts = rest.split(' ');
    let Some(ver) = parts.next() else {
        return false;
    };
    // `<d>.<d>.<d>[a-z]?`
    let ver_core = ver
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .unwrap_or(ver);
    let vparts: Vec<&str> = ver_core.split('.').collect();
    if vparts.len() != 3
        || !vparts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let Some(day) = parts.next() else {
        return false;
    };
    let Ok(day_num) = day.parse::<u32>() else {
        return false;
    };
    if !(1..=31).contains(&day_num) {
        return false;
    }
    let Some(mon) = parts.next() else {
        return false;
    };
    if !matches!(
        mon,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    ) {
        return false;
    }
    let Some(year) = parts.next() else {
        return false;
    };
    let Ok(year_num) = year.parse::<u32>() else {
        return false;
    };
    (1990..=2099).contains(&year_num)
}

#[cfg(target_os = "linux")]
#[inline]
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    if haystack.is_empty() {
        return None;
    }
    // SAFETY: `haystack.as_ptr()` is valid for `haystack.len()` bytes; `memchr`
    // returns either null or a pointer within `[base, base + len)`.
    let ptr = unsafe {
        libc::memchr(
            haystack.as_ptr().cast::<libc::c_void>(),
            i32::from(needle),
            haystack.len(),
        )
    };
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `ptr` points within `haystack`.
        Some(unsafe { ptr.cast::<u8>().offset_from(haystack.as_ptr()) as usize })
    }
}

#[cfg(target_os = "linux")]
fn read_cstr_at(buf: &[u8], off: usize) -> Option<&str> {
    let tail = buf.get(off..)?;
    let nul = find_byte(tail, 0)?;
    std::str::from_utf8(&tail[..nul]).ok()
}

#[cfg(target_os = "linux")]
fn read_section_bytes_at(
    file: &std::fs::File,
    off: u64,
    size: u64,
    max_size: u64,
) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt as _;
    if size == 0 || size > max_size {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(size).ok()?];
    file.read_exact_at(&mut buf, off).ok()?;
    Some(buf)
}

#[allow(clippy::too_many_arguments)]
fn write_pytest_probe_stat_cache_entry_for_project(
    _project_dir: &Utf8Path,
    uv: &OsStr,
    stat_dirs: &[Utf8PathBuf],
    stat_key: &str,
    env: &ChildEnv,
    content_cache_path: &Utf8Path,
    entry: &ResolvedPytestCacheEntry,
    uv_bin: Option<&NativeBinaryIdentity>,
    _git_repo: Option<&GitRepo>,
    known_input_stats: Option<&(String, OptionalPathStats)>,
    uv_config_clean: bool,
    direct_venv_meta: Option<PytestStatDirectVenvMeta>,
) -> bool {
    if !cfg!(unix) {
        return false;
    }
    let owned_uv_bin;
    let uv_bin = match uv_bin {
        Some(b) => b,
        None => {
            let Some(b) = resolve_native_executable(uv, env) else {
                return false;
            };
            owned_uv_bin = b;
            &owned_uv_bin
        }
    };
    let Some((stop_root, input_stats)) = known_input_stats.cloned() else {
        return false;
    };
    let Some(content_cache_stat) = stat_fingerprint(content_cache_path.as_std_path()) else {
        return false;
    };
    let pyvenv_cfg_stat = if entry.pyvenv_cfg_path.is_empty() {
        None
    } else if let Some(ref st) = entry.pyvenv_cfg_stat {
        Some(st.clone())
    } else {
        let Some(st) = stat_non_symlink(Path::new(&entry.pyvenv_cfg_path)) else {
            return false;
        };
        Some(st)
    };
    let sys_path_stats = if let Some(ref stats) = entry.sys_path_stats {
        stats.clone()
    } else {
        let mut stats = Vec::with_capacity(entry.sys_path_checks.len());
        for (path, is_dir) in &entry.sys_path_checks {
            if !is_dir {
                stats.push(PytestSysPathStatCheck {
                    path: path.clone(),
                    dir_stat: None,
                    child_stats: Vec::new(),
                });
            } else {
                let Some(sc) = dir_dist_stat_check(Path::new(path)) else {
                    return false;
                };
                stats.push(sc);
            }
        }
        stats
    };

    let Some(now) = current_unix_time() else {
        return false;
    };
    if !stat_is_stable_for_cache(&uv_bin.stat, now)
        || !stat_is_stable_for_cache(&entry.executable.stat, now)
        || pyvenv_cfg_stat
            .as_ref()
            .is_some_and(|st| !stat_is_stable_for_cache(st, now))
        || input_stats
            .iter()
            .filter_map(|(_, st)| st.as_ref())
            .any(|st| !stat_is_stable_for_cache(st, now))
        || entry
            .ext_files
            .iter()
            .any(|(_, st)| !stat_is_stable_for_cache(st, now))
        || sys_path_stats.iter().any(|sc| {
            sc.dir_stat
                .as_ref()
                .is_some_and(|st| !stat_is_stable_for_cache(st, now))
                || sc
                    .child_stats
                    .iter()
                    .any(|(_, st)| !stat_is_stable_for_cache(st, now))
        })
    {
        return false;
    }

    let direct_venv = direct_venv_meta.filter(|m| stat_is_stable_for_cache(&m.lib_dir_stat, now));
    let has_direct_venv = direct_venv.is_some();

    let stat_entry = PytestStatCacheEntry {
        stop_root,
        content_cache_path: content_cache_path.to_string(),
        content_cache_stat,
        uv_canonical_path: uv_bin.canonical_path.clone(),
        uv_stat: uv_bin.stat.clone(),
        input_stats,
        pyvenv_cfg_path: entry.pyvenv_cfg_path.clone(),
        pyvenv_cfg_stat,
        sys_executable: entry.sys_executable.clone(),
        executable_canonical_path: entry.executable.canonical_path.clone(),
        executable_stat: entry.executable.stat.clone(),
        ext_files: entry.ext_files.clone(),
        sys_path_stats,
        probe_line: entry.probe_line.clone(),
        uv_config_clean,
        direct_venv,
    };
    write_checked_cache_returning_path(stat_dirs, stat_key, &stat_entry).is_some()
        && has_direct_venv
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default, Clone, Copy)]
struct ElfSymScanStats {
    pread_calls: u64,
    pread_bytes: u64,
    dynstr_bytes_read: u64,
    gnuhash_bytes_read: u64,
    strtab_bytes_read: u64,
    symtab_bytes_read: u64,
}

/// Read multiple `(file_offset, len)` spans while serving any span already
/// contained in `edges` with zero syscalls and coalescing nearby disk spans
/// within `(max_gap, max_group_len)` into a single bounded `pread64`.
#[cfg(target_os = "linux")]
fn read_coalesced_file_spans(
    file: &std::fs::File,
    edges: Option<&ElfFileEdges>,
    reqs: &[(u64, usize)],
    max_gap: u64,
    max_group_len: usize,
    stats: &mut ElfSymScanStats,
) -> Option<Vec<Vec<u8>>> {
    use std::os::unix::fs::FileExt as _;

    let mut out: Vec<Vec<u8>> = vec![Vec::new(); reqs.len()];
    let mut pending: Vec<(u64, usize, usize)> = Vec::new();
    for (idx, &(off, len)) in reqs.iter().enumerate() {
        if len == 0 || off.checked_add(len as u64).is_none() {
            return None;
        }
        if let Some(slice) = edges.and_then(|e| e.slice(off, len as u64)) {
            out[idx] = slice.to_vec();
        } else {
            pending.push((off, len, idx));
        }
    }
    pending.sort_unstable_by_key(|&(off, _, _)| off);

    let mut groups: Vec<(u64, usize, usize, usize)> = Vec::with_capacity(pending.len());
    let mut i = 0usize;
    while i < pending.len() {
        let group_start = pending[i].0;
        let mut group_end = group_start.checked_add(pending[i].1 as u64)?;
        let mut j = i + 1;
        while j < pending.len() {
            let (next_off, next_len, _) = pending[j];
            let next_end = next_off.checked_add(next_len as u64)?;
            let merged_end = group_end.max(next_end);
            let page_adjacent = (next_off / 4096) <= (group_end.saturating_sub(1) / 4096) + 1;
            if (next_off <= group_end.saturating_add(max_gap) || page_adjacent)
                && merged_end.saturating_sub(group_start) <= max_group_len as u64
            {
                group_end = merged_end;
                j += 1;
            } else {
                break;
            }
        }
        let span_len = usize::try_from(group_end.checked_sub(group_start)?).ok()?;
        groups.push((group_start, span_len, i, j));
        i = j;
    }

    if groups.len() >= 2 {
        // `groups[0]` is read synchronously immediately below; prefetch only the
        // remaining groups so their page faults overlap with `groups[0]`.
        for &(group_start, span_len, _, _) in &groups[1..] {
            advise_file_willneed(file, group_start, span_len as u64);
        }
    }

    let mut stack_buf = [0u8; 4096];
    for &(group_start, span_len, start_idx, end_idx) in &groups {
        if span_len <= stack_buf.len() {
            file.read_exact_at(&mut stack_buf[..span_len], group_start)
                .ok()?;
            stats.pread_calls += 1;
            stats.pread_bytes += span_len as u64;
            for &(off, len, orig_idx) in &pending[start_idx..end_idx] {
                let local = usize::try_from(off - group_start).ok()?;
                out[orig_idx] = stack_buf[local..local + len].to_vec();
            }
        } else {
            let mut heap_buf = vec![0u8; span_len];
            file.read_exact_at(&mut heap_buf, group_start).ok()?;
            stats.pread_calls += 1;
            stats.pread_bytes += span_len as u64;
            for &(off, len, orig_idx) in &pending[start_idx..end_idx] {
                let local = usize::try_from(off - group_start).ok()?;
                out[orig_idx] = heap_buf[local..local + len].to_vec();
            }
        }
    }
    Some(out)
}

/// Choose a `[start, start + band_len]` interval inside `[0, sec_size]` around
/// `center` (aligned to `entry_align`) that stays strictly inside `center`'s
/// 4 KiB file page whenever possible so localized probes fault at most 1 page
/// instead of straddling a page boundary.
#[cfg(target_os = "linux")]
fn align_band_inside_page(
    sec_offset: u64,
    sec_size: u64,
    center: u64,
    band_len: u64,
    entry_align: u64,
) -> (u64, u64) {
    if sec_size <= band_len || entry_align == 0 {
        return (0, sec_size);
    }
    let align_down = |v: u64| (v / entry_align) * entry_align;
    let align_up = |v: u64| v.div_ceil(entry_align) * entry_align;
    let max_start = align_down(sec_size - band_len);
    let mut start = align_down(center.saturating_sub(band_len / 2)).min(max_start);

    if band_len <= 4096
        && let Some(file_center) = sec_offset.checked_add(center)
        && let Some(file_start) = sec_offset.checked_add(start)
    {
        let page_start = file_center & !4095u64;
        let page_end = page_start.saturating_add(4096);
        let file_end = file_start.saturating_add(band_len);
        if file_start < page_start && page_start >= sec_offset {
            let cand = align_up(page_start - sec_offset);
            if cand <= center && cand <= max_start && center < cand + band_len {
                start = cand;
            }
        } else if file_end > page_end && page_end >= sec_offset.saturating_add(band_len) {
            let cand = align_down(page_end - band_len - sec_offset);
            if cand <= center && cand <= max_start && center < cand + band_len {
                start = cand;
            }
        }
    }
    (start, start + band_len)
}

#[cfg(target_os = "linux")]
const ELF_SMALL_SEC_READ: u64 = 4 * 1024;
#[cfg(target_os = "linux")]
const ELF_SMALL_GNUHASH_READ: u64 = 16 * 1024;
#[cfg(target_os = "linux")]
const ELF_DYNSYM_TAIL_MAX_BYTES: u64 = 8 * 1024;
#[cfg(target_os = "linux")]
const ELF_STR_INIT_STEP: u64 = 1536;
#[cfg(target_os = "linux")]
const ELF_SYM_INIT_STEP: u64 = (1536 / 24) * 24;

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct Shdr64 {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_entsize: u64,
}

#[cfg(target_os = "linux")]
struct Elf64Preparsed {
    e_machine: u16,
    sections: Vec<Shdr64>,
    sh_dynstr: Shdr64,
    sh_dynsym: Shdr64,
    sec_gnuhash: Option<Shdr64>,
    sh_symtab: Shdr64,
    sh_strtab: Shdr64,
    rodata_secs: Vec<Shdr64>,
    needed_offs: Vec<u64>,
    needed_min_off: u64,
    deferred_needed_req: Option<(u64, usize)>,
    gnuhash_coalesced_span: Option<(u64, u64, u64)>,
    str_band: (u64, u64),
    sym_a: (u64, u64),
    sym_b: (u64, u64),
}

#[cfg(target_os = "linux")]
fn compute_elf64_preparsed(
    e_machine: u16,
    sections: Vec<Shdr64>,
    shstrtab: &[u8],
    dyn_bytes: &[u8],
) -> Option<Elf64Preparsed> {
    let mut sec_dynstr: Option<Shdr64> = None;
    let mut sec_dynsym: Option<Shdr64> = None;
    let mut sec_gnuhash: Option<Shdr64> = None;
    let mut sec_symtab: Option<Shdr64> = None;
    let mut sec_strtab: Option<Shdr64> = None;
    let mut rodata_secs: Vec<Shdr64> = Vec::new();
    for sh in &sections {
        let Some(name) = read_cstr_at(shstrtab, sh.sh_name as usize) else {
            continue;
        };
        match name {
            ".dynstr" => sec_dynstr = Some(*sh),
            ".dynsym" => sec_dynsym = Some(*sh),
            ".gnu.hash" => sec_gnuhash = Some(*sh),
            ".symtab" => sec_symtab = Some(*sh),
            ".strtab" => sec_strtab = Some(*sh),
            ".rodata" | ".bolt.org.rodata" => rodata_secs.push(*sh),
            _ => {}
        }
    }
    let (sh_dynstr, sh_dynsym, sh_symtab, sh_strtab) =
        (sec_dynstr?, sec_dynsym?, sec_symtab?, sec_strtab?);
    if rodata_secs.is_empty()
        || sh_dynsym.sh_entsize != 24
        || sh_symtab.sh_entsize != 24
        || sh_dynstr.sh_size > 4 * 1024 * 1024
        || sh_strtab.sh_size > 32 * 1024 * 1024
        || sh_symtab.sh_size > 32 * 1024 * 1024
        || !sh_symtab.sh_size.is_multiple_of(24)
        || rodata_secs.iter().any(|r| r.sh_size > 32 * 1024 * 1024)
    {
        return None;
    }

    let mut needed_offs: Vec<u64> = Vec::with_capacity(12);
    for chunk in dyn_bytes.as_chunks::<16>().0 {
        let d_tag = i64::from_le_bytes(chunk[0..8].try_into().ok()?);
        let d_val = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
        if d_tag == 0 {
            break;
        }
        if d_tag == 1 {
            if d_val >= sh_dynstr.sh_size {
                return None;
            }
            needed_offs.push(d_val);
        }
    }
    if needed_offs.is_empty() {
        return None;
    }

    let needed_min_off = *needed_offs.iter().min()?;
    let needed_max_off = *needed_offs.iter().max()?;
    let needed_span_end = needed_max_off.saturating_add(64).min(sh_dynstr.sh_size);
    let deferred_needed_req: Option<(u64, usize)> = if sh_dynstr.sh_size > ELF_SMALL_SEC_READ
        && needed_span_end.saturating_sub(needed_min_off) <= ELF_SMALL_SEC_READ
    {
        usize::try_from(needed_span_end - needed_min_off)
            .ok()
            .filter(|&len| len > 0)
            .map(|len| (needed_min_off, len))
    } else {
        None
    };

    let gnuhash_coalesced_span = sec_gnuhash.and_then(|sh_gnuhash| {
        if sh_gnuhash.sh_size < 16 || sh_gnuhash.sh_size > ELF_SMALL_GNUHASH_READ {
            return None;
        }
        let (read_off, dynsym_tail_rel, dynsym_tail_len) =
            if sh_dynsym.sh_offset.checked_add(sh_dynsym.sh_size) == Some(sh_gnuhash.sh_offset) {
                let page_floor = (sh_gnuhash.sh_offset & !4095)
                    .saturating_sub(4096)
                    .max(sh_dynsym.sh_offset)
                    .max(
                        sh_gnuhash
                            .sh_offset
                            .saturating_sub(ELF_DYNSYM_TAIL_MAX_BYTES),
                    );
                let tail_len = sh_gnuhash.sh_offset - page_floor;
                (page_floor, page_floor - sh_dynsym.sh_offset, tail_len)
            } else {
                (sh_gnuhash.sh_offset, 0, 0)
            };
        dynsym_tail_len.checked_add(sh_gnuhash.sh_size)?;
        Some((read_off, dynsym_tail_rel, dynsym_tail_len))
    });

    let str_size = sh_strtab.sh_size;
    let sym_size = sh_symtab.sh_size;
    let str_band = if str_size <= ELF_STR_INIT_STEP {
        (0u64, str_size)
    } else {
        let center = str_size.saturating_mul(3166) / 10_000;
        align_band_inside_page(sh_strtab.sh_offset, str_size, center, ELF_STR_INIT_STEP, 1)
    };
    let (sym_a, sym_b) = if sym_size <= 2 * ELF_SYM_INIT_STEP {
        ((0u64, sym_size), (0u64, 0u64))
    } else {
        let a_center = sym_size.saturating_mul(8466) / 10_000;
        let (a_start, a_end) = align_band_inside_page(
            sh_symtab.sh_offset,
            sym_size,
            a_center,
            ELF_SYM_INIT_STEP,
            24,
        );
        let b_center = sym_size.saturating_mul(7777) / 10_000;
        let (b_cand_start, b_cand_end) = align_band_inside_page(
            sh_symtab.sh_offset,
            a_start,
            b_center,
            ELF_SYM_INIT_STEP,
            24,
        );
        let b_band = if b_cand_end <= a_start {
            (b_cand_start, b_cand_end)
        } else {
            let bs = ((b_center.saturating_sub(ELF_SYM_INIT_STEP / 2)) / 24 * 24)
                .min(a_start.saturating_sub(ELF_SYM_INIT_STEP));
            (bs, (bs + ELF_SYM_INIT_STEP).min(a_start))
        };
        ((a_start, a_end), b_band)
    };

    Some(Elf64Preparsed {
        e_machine,
        sections,
        sh_dynstr,
        sh_dynsym,
        sec_gnuhash,
        sh_symtab,
        sh_strtab,
        rodata_secs,
        needed_offs,
        needed_min_off,
        deferred_needed_req,
        gnuhash_coalesced_span,
        str_band,
        sym_a,
        sym_b,
    })
}

/// Pure in-memory ELF64 header/section/`.dynamic` pre-parse strictly from
/// `edges` (0 syscalls), used to issue `POSIX_FADV_WILLNEED` for all Wave-1
/// spans before stdlib directory walks and header checks run.
#[cfg(target_os = "linux")]
fn preparse_elf64_from_edges(edges: &ElfFileEdges) -> Option<Elf64Preparsed> {
    let ehdr = edges.slice(0, 64)?;
    if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
        return None;
    }
    let e_machine = u16::from_le_bytes(ehdr[18..20].try_into().ok()?);
    let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().ok()?);
    let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into().ok()?);
    let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into().ok()?);
    let e_shstrndx = u16::from_le_bytes(ehdr[62..64].try_into().ok()?);
    if e_shoff == 0 || e_shentsize != 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }
    let sh_table_bytes = edges.slice(e_shoff, u64::from(e_shnum) * 64)?;
    let mut sections = Vec::with_capacity(usize::from(e_shnum));
    for chunk in sh_table_bytes.as_chunks::<64>().0 {
        sections.push(Shdr64 {
            sh_name: u32::from_le_bytes(chunk[0..4].try_into().ok()?),
            sh_type: u32::from_le_bytes(chunk[4..8].try_into().ok()?),
            sh_flags: u64::from_le_bytes(chunk[8..16].try_into().ok()?),
            sh_addr: u64::from_le_bytes(chunk[16..24].try_into().ok()?),
            sh_offset: u64::from_le_bytes(chunk[24..32].try_into().ok()?),
            sh_size: u64::from_le_bytes(chunk[32..40].try_into().ok()?),
            sh_entsize: u64::from_le_bytes(chunk[56..64].try_into().ok()?),
        });
    }
    let shstr_hdr = sections[usize::from(e_shstrndx)];
    let shstrtab = edges.slice(shstr_hdr.sh_offset, shstr_hdr.sh_size)?;
    let sh_dyn = sections
        .iter()
        .copied()
        .find(|sh| read_cstr_at(shstrtab, sh.sh_name as usize) == Some(".dynamic"))?;
    let dyn_bytes = edges.slice(sh_dyn.sh_offset, sh_dyn.sh_size)?;
    compute_elf64_preparsed(e_machine, sections, shstrtab, dyn_bytes)
}

/// Issue page-tight `POSIX_FADV_WILLNEED` hints for the exact Wave-1 byte spans
/// (`.dynsym` tail + `.gnu.hash`, `.dynstr` `DT_NEEDED`, `.strtab` band, and
/// `.symtab` bands A/B) that `extract_elf64_static_builtin_libs` reads, never
/// prefetching any page outside those exact spans.
#[cfg(target_os = "linux")]
fn prefetch_elf64_wave1(file: &std::fs::File, edges: Option<&ElfFileEdges>, pre: &Elf64Preparsed) {
    let hint = |off: u64, len: u64| {
        if len > 0 && edges.and_then(|e| e.slice(off, len)).is_none() {
            advise_file_willneed(file, off, len);
        }
    };
    if let Some(sh_gnuhash) = pre.sec_gnuhash {
        if let Some((read_off, _, tail_len)) = pre.gnuhash_coalesced_span {
            if let Some(total) = tail_len.checked_add(sh_gnuhash.sh_size) {
                hint(read_off, total);
            }
        } else if sh_gnuhash.sh_size >= 16 && sh_gnuhash.sh_size <= 512 * 1024 {
            hint(sh_gnuhash.sh_offset, 16);
        }
    }
    if pre.sh_dynstr.sh_size <= ELF_SMALL_SEC_READ {
        hint(pre.sh_dynstr.sh_offset, pre.sh_dynstr.sh_size);
    } else if let Some((rel, len)) = pre.deferred_needed_req
        && let Some(off) = pre.sh_dynstr.sh_offset.checked_add(rel)
    {
        hint(off, len as u64);
    }
    if let Some(off) = pre.sh_strtab.sh_offset.checked_add(pre.str_band.0) {
        hint(off, pre.str_band.1.saturating_sub(pre.str_band.0));
    }
    if let Some(off) = pre.sh_symtab.sh_offset.checked_add(pre.sym_a.0) {
        hint(off, pre.sym_a.1.saturating_sub(pre.sym_a.0));
    }
    if pre.sym_b.1 > pre.sym_b.0
        && let Some(off) = pre.sh_symtab.sh_offset.checked_add(pre.sym_b.0)
    {
        hint(off, pre.sym_b.1.saturating_sub(pre.sym_b.0));
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
fn extract_elf64_static_builtin_libs_from_file(
    file: &std::fs::File,
    py_ver: (u32, u32, u32),
) -> Option<String> {
    extract_elf64_static_builtin_libs_from_file_with_edges_and_stats_inner(file, None, py_ver, None)
        .map(|(s, _)| s)
}

#[cfg(target_os = "linux")]
fn extract_elf64_static_builtin_libs_from_file_with_edges_and_preparsed(
    file: &std::fs::File,
    edges: Option<&ElfFileEdges>,
    py_ver: (u32, u32, u32),
    preparsed: Option<Elf64Preparsed>,
) -> Option<String> {
    extract_elf64_static_builtin_libs_from_file_with_edges_and_stats_inner(
        file, edges, py_ver, preparsed,
    )
    .map(|(s, _)| s)
}

#[cfg(target_os = "linux")]
#[cfg(test)]
fn extract_elf64_static_builtin_libs_from_file_with_stats(
    file: &std::fs::File,
    py_ver: (u32, u32, u32),
) -> Option<(String, ElfSymScanStats)> {
    extract_elf64_static_builtin_libs_from_file_with_edges_and_stats_inner(file, None, py_ver, None)
}

#[cfg(target_os = "linux")]
#[cfg(test)]
fn extract_elf64_static_builtin_libs_from_file_with_edges_and_stats(
    file: &std::fs::File,
    edges: Option<&ElfFileEdges>,
    py_ver: (u32, u32, u32),
) -> Option<(String, ElfSymScanStats)> {
    extract_elf64_static_builtin_libs_from_file_with_edges_and_stats_inner(
        file, edges, py_ver, None,
    )
}

#[cfg(target_os = "linux")]
fn extract_elf64_static_builtin_libs_from_file_with_edges_and_stats_inner(
    file: &std::fs::File,
    edges: Option<&ElfFileEdges>,
    py_ver: (u32, u32, u32),
    preparsed: Option<Elf64Preparsed>,
) -> Option<(String, ElfSymScanStats)> {
    use std::os::unix::fs::FileExt as _;

    // When `edges` is absent (direct file caller), advise `POSIX_FADV_RANDOM`
    // once for binaries > 64 KiB; callers via `native_binary_identity_file_and_edges`
    // already advised the same descriptor on open.
    if edges.is_none()
        && let Ok(meta) = file.metadata()
    {
        advise_file_random(file, meta.len());
    }

    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;
    const SHT_NOBITS: u32 = 8;
    const SHF_WRITE: u64 = 0x1;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;
    const MAX_GNU_HASH_CHAIN: usize = 1024;

    fn gnu_hash(name: &[u8]) -> u32 {
        let mut h: u32 = 5381;
        for &b in name {
            h = h.wrapping_mul(33).wrapping_add(u32::from(b));
        }
        h
    }

    fn read_exact_at_counted(
        file: &std::fs::File,
        buf: &mut [u8],
        off: u64,
        scan_stats: &mut ElfSymScanStats,
    ) -> Option<()> {
        file.read_exact_at(buf, off).ok()?;
        scan_stats.pread_calls += 1;
        scan_stats.pread_bytes += buf.len() as u64;
        Some(())
    }

    fn dynstr_matches_cstr(
        file: &std::fs::File,
        sh_dynstr: Shdr64,
        cached_dynstr: Option<&[u8]>,
        st_name: u64,
        expected: &[u8],
        scan_stats: &mut ElfSymScanStats,
    ) -> bool {
        if let Some(bytes) = cached_dynstr {
            return usize::try_from(st_name)
                .ok()
                .and_then(|off| read_cstr_at(bytes, off))
                .is_some_and(|cand| cand.as_bytes() == expected);
        }
        let need = expected.len() + 1;
        if need > 64 || st_name >= sh_dynstr.sh_size {
            return false;
        }
        let avail = sh_dynstr.sh_size - st_name;
        if avail < need as u64 {
            return false;
        }
        let Some(off) = sh_dynstr.sh_offset.checked_add(st_name) else {
            return false;
        };
        let mut buf = [0u8; 64];
        if read_exact_at_counted(file, &mut buf[..need], off, scan_stats).is_none() {
            return false;
        }
        scan_stats.dynstr_bytes_read += need as u64;
        buf[..expected.len()] == *expected && buf[expected.len()] == 0
    }

    struct GnuHashHeader {
        nbuckets: usize,
        symoffset: u32,
        buckets_rel: u64,
        chains_rel: u64,
    }

    fn parse_gnu_hash_header(hdr: &[u8; 16], sh_size: u64) -> Option<GnuHashHeader> {
        let nbuckets = usize::try_from(u32::from_le_bytes(hdr[0..4].try_into().ok()?)).ok()?;
        let symoffset = u32::from_le_bytes(hdr[4..8].try_into().ok()?);
        let bloom_size = u64::from(u32::from_le_bytes(hdr[8..12].try_into().ok()?));
        if nbuckets == 0 || bloom_size == 0 {
            return None;
        }
        let buckets_rel = 16u64.checked_add(bloom_size.checked_mul(8)?)?;
        let chains_rel = buckets_rel.checked_add((nbuckets as u64).checked_mul(4)?)?;
        if chains_rel > sh_size {
            return None;
        }
        Some(GnuHashHeader {
            nbuckets,
            symoffset,
            buckets_rel,
            chains_rel,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_coalesced_spans<const N: usize>(
        file: &std::fs::File,
        edges: Option<&ElfFileEdges>,
        sec_offset: u64,
        sec_size: u64,
        reqs: [Option<(u64, usize)>; N],
        max_gap: u64,
        max_group_len: usize,
        out: &mut [[u8; 32]; N],
        scan_stats: &mut ElfSymScanStats,
        kind_bytes: Option<fn(&mut ElfSymScanStats) -> &mut u64>,
    ) -> [bool; N] {
        let mut ok = [false; N];
        let mut order: [(u64, usize, usize); N] = [(0, 0, 0); N];
        let mut n_active = 0usize;
        for (idx, req) in reqs.iter().enumerate() {
            if let Some((rel, len)) = *req
                && len > 0
                && len <= 32
                && rel
                    .checked_add(len as u64)
                    .is_some_and(|end| end <= sec_size)
            {
                if let Some(file_off) = sec_offset.checked_add(rel)
                    && let Some(slice) = edges.and_then(|e| e.slice(file_off, len as u64))
                {
                    out[idx][..len].copy_from_slice(slice);
                    ok[idx] = true;
                } else {
                    order[n_active] = (rel, len, idx);
                    n_active += 1;
                }
            }
        }
        order[..n_active].sort_unstable_by_key(|&(rel, _, _)| rel);

        let mut total_read = 0u64;
        let mut buf = [0u8; 8192];
        let max_buf = max_group_len.min(buf.len());
        let mut i = 0usize;
        while i < n_active {
            let group_start = order[i].0;
            let mut group_end = group_start + order[i].1 as u64;
            let mut j = i + 1;
            while j < n_active {
                let (next_rel, next_len, _) = order[j];
                let next_end = next_rel + next_len as u64;
                let page_adjacent = sec_offset
                    .checked_add(next_rel)
                    .zip(sec_offset.checked_add(group_end.saturating_sub(1)))
                    .is_some_and(|(na, ge)| (na / 4096) <= (ge / 4096) + 1);
                if (next_rel <= group_end.saturating_add(max_gap) || page_adjacent)
                    && next_end.max(group_end) - group_start <= max_buf as u64
                {
                    group_end = group_end.max(next_end);
                    j += 1;
                } else {
                    break;
                }
            }
            let span_len = (group_end - group_start) as usize;
            if let Some(file_off) = sec_offset.checked_add(group_start)
                && read_exact_at_counted(file, &mut buf[..span_len], file_off, scan_stats).is_some()
            {
                total_read += span_len as u64;
                for &(rel, len, orig_idx) in &order[i..j] {
                    let local = (rel - group_start) as usize;
                    out[orig_idx][..len].copy_from_slice(&buf[local..local + len]);
                    ok[orig_idx] = true;
                }
            }
            i = j;
        }
        if let Some(acc) = kind_bytes {
            *acc(scan_stats) += total_read;
        }
        ok
    }

    type DynSymEntry = (u8, u16, u64, u64);

    #[allow(clippy::too_many_arguments)]
    fn lookup_dynsym_gnu_hash_batch<const N: usize>(
        file: &std::fs::File,
        edges: Option<&ElfFileEdges>,
        sh_gnuhash: Shdr64,
        hdr: &GnuHashHeader,
        cached_gnuhash: Option<&[u8]>,
        cached_dynsym_tail: Option<(u64, &[u8])>,
        sh_dynsym: Shdr64,
        sh_dynstr: Shdr64,
        cached_dynstr: Option<&[u8]>,
        extra_dynstr_req: Option<(u64, usize)>,
        sections_len: usize,
        names: [&[u8]; N],
        scan_stats: &mut ElfSymScanStats,
    ) -> ([Option<DynSymEntry>; N], Option<Vec<u8>>) {
        let mut results: [Option<DynSymEntry>; N] = [None; N];
        let mut extra_dynstr_out: Option<Vec<u8>> = None;
        let mut pending_extra = extra_dynstr_req;
        if sh_dynsym.sh_entsize != 24 {
            return (results, None);
        }
        let max_syms = sh_dynsym.sh_size / 24;
        let mut hashes = [0u32; N];
        let mut bucket_reqs: [Option<(u64, usize)>; N] = [None; N];
        for i in 0..N {
            let h = gnu_hash(names[i]);
            hashes[i] = h;
            let bucket_idx = (h as usize) % hdr.nbuckets;
            bucket_reqs[i] = hdr
                .buckets_rel
                .checked_add((bucket_idx as u64) * 4)
                .map(|r| (r, 4));
        }

        let mut sym_idx = [0u32; N];
        let mut active = [false; N];
        if let Some(gnuhash_bytes) = cached_gnuhash {
            for i in 0..N {
                if let Some((b_rel, _)) = bucket_reqs[i]
                    && let Ok(b_off) = usize::try_from(b_rel)
                    && let Some(slice) = gnuhash_bytes.get(b_off..b_off + 4)
                    && let Ok(arr) = <[u8; 4]>::try_from(slice)
                {
                    let idx = u32::from_le_bytes(arr);
                    if idx >= hdr.symoffset {
                        sym_idx[i] = idx;
                        active[i] = true;
                    }
                }
            }
        } else {
            let mut bbufs = [[0u8; 32]; N];
            let ok = read_coalesced_spans(
                file,
                edges,
                sh_gnuhash.sh_offset,
                sh_gnuhash.sh_size,
                bucket_reqs,
                64,
                256,
                &mut bbufs,
                scan_stats,
                Some(|s| &mut s.gnuhash_bytes_read),
            );
            for i in 0..N {
                if ok[i] {
                    let idx =
                        u32::from_le_bytes([bbufs[i][0], bbufs[i][1], bbufs[i][2], bbufs[i][3]]);
                    if idx >= hdr.symoffset {
                        sym_idx[i] = idx;
                        active[i] = true;
                    }
                }
            }
        }

        let mut chain_buf = [[0u8; 32]; N];
        let mut chain_buf_start = [0u64; N];
        let mut chain_buf_len = [0usize; N];
        let mut steps = [0usize; N];

        if cached_gnuhash.is_none() {
            let mut chain_reqs: [Option<(u64, usize)>; N] = [None; N];
            for i in 0..N {
                if !active[i] {
                    continue;
                }
                if let Some(chain_idx) = sym_idx[i].checked_sub(hdr.symoffset).map(u64::from)
                    && let Some(c_rel) = hdr.chains_rel.checked_add(chain_idx.saturating_mul(4))
                    && c_rel + 4 <= sh_gnuhash.sh_size
                {
                    let avail = (sh_gnuhash.sh_size - c_rel).min(32);
                    let take = ((avail / 4) * 4) as usize;
                    if take >= 4 {
                        chain_reqs[i] = Some((c_rel, take));
                    } else {
                        active[i] = false;
                    }
                } else {
                    active[i] = false;
                }
            }
            let ok = read_coalesced_spans(
                file,
                edges,
                sh_gnuhash.sh_offset,
                sh_gnuhash.sh_size,
                chain_reqs,
                128,
                512,
                &mut chain_buf,
                scan_stats,
                Some(|s| &mut s.gnuhash_bytes_read),
            );
            for i in 0..N {
                if let Some((c_rel, take)) = chain_reqs[i]
                    && ok[i]
                {
                    chain_buf_start[i] = c_rel;
                    chain_buf_len[i] = take;
                } else {
                    active[i] = false;
                }
            }
        }

        while active.iter().any(|&a| a) {
            let mut dynsym_reqs: [Option<(u64, usize)>; N] = [None; N];
            let mut cand_is_end = [false; N];

            for i in 0..N {
                while active[i] {
                    if steps[i] >= MAX_GNU_HASH_CHAIN {
                        active[i] = false;
                        break;
                    }
                    steps[i] += 1;
                    let Some(chain_idx) = sym_idx[i].checked_sub(hdr.symoffset).map(u64::from)
                    else {
                        active[i] = false;
                        break;
                    };
                    let Some(c_rel) = chain_idx
                        .checked_mul(4)
                        .and_then(|d| hdr.chains_rel.checked_add(d))
                    else {
                        active[i] = false;
                        break;
                    };
                    let ch = if let Some(gnuhash_bytes) = cached_gnuhash {
                        let Some(c_off) = usize::try_from(c_rel).ok() else {
                            active[i] = false;
                            break;
                        };
                        let Some(arr) = gnuhash_bytes
                            .get(c_off..c_off + 4)
                            .and_then(|s| <[u8; 4]>::try_from(s).ok())
                        else {
                            active[i] = false;
                            break;
                        };
                        u32::from_le_bytes(arr)
                    } else {
                        if c_rel + 4 > sh_gnuhash.sh_size {
                            active[i] = false;
                            break;
                        }
                        if chain_buf_len[i] == 0
                            || c_rel < chain_buf_start[i]
                            || c_rel + 4 > chain_buf_start[i] + chain_buf_len[i] as u64
                        {
                            let avail = (sh_gnuhash.sh_size - c_rel).min(32);
                            let take = ((avail / 4) * 4) as usize;
                            let Some(file_off) = sh_gnuhash.sh_offset.checked_add(c_rel) else {
                                active[i] = false;
                                break;
                            };
                            if take < 4
                                || read_exact_at_counted(
                                    file,
                                    &mut chain_buf[i][..take],
                                    file_off,
                                    scan_stats,
                                )
                                .is_none()
                            {
                                active[i] = false;
                                break;
                            }
                            scan_stats.gnuhash_bytes_read += take as u64;
                            chain_buf_start[i] = c_rel;
                            chain_buf_len[i] = take;
                        }
                        let local = (c_rel - chain_buf_start[i]) as usize;
                        u32::from_le_bytes([
                            chain_buf[i][local],
                            chain_buf[i][local + 1],
                            chain_buf[i][local + 2],
                            chain_buf[i][local + 3],
                        ])
                    };

                    let is_end = (ch & 1) != 0;
                    if (ch | 1) == (hashes[i] | 1) && u64::from(sym_idx[i]) < max_syms {
                        dynsym_reqs[i] = u64::from(sym_idx[i]).checked_mul(24).map(|r| (r, 24));
                        cand_is_end[i] = is_end;
                        break;
                    }
                    if is_end {
                        active[i] = false;
                        break;
                    }
                    let Some(next_idx) = sym_idx[i].checked_add(1) else {
                        active[i] = false;
                        break;
                    };
                    sym_idx[i] = next_idx;
                }
            }

            if dynsym_reqs.iter().all(Option::is_none) {
                break;
            }
            let mut sym_bufs = [[0u8; 32]; N];
            let mut sym_ok = [false; N];
            let mut pending_dynsym_reqs: [Option<(u64, usize)>; N] = [None; N];
            let mut has_pending_dynsym = false;
            for i in 0..N {
                if let Some((rel, len)) = dynsym_reqs[i] {
                    if let Some((tail_rel, tail_bytes)) = cached_dynsym_tail
                        && let Some(local) = rel
                            .checked_sub(tail_rel)
                            .and_then(|d| usize::try_from(d).ok())
                        && let Some(slice) = tail_bytes.get(local..local + len)
                    {
                        sym_bufs[i][..len].copy_from_slice(slice);
                        sym_ok[i] = true;
                    } else {
                        pending_dynsym_reqs[i] = Some((rel, len));
                        has_pending_dynsym = true;
                    }
                }
            }
            if has_pending_dynsym {
                let fetched_ok = read_coalesced_spans(
                    file,
                    edges,
                    sh_dynsym.sh_offset,
                    sh_dynsym.sh_size,
                    pending_dynsym_reqs,
                    4096,
                    8192,
                    &mut sym_bufs,
                    scan_stats,
                    None,
                );
                for i in 0..N {
                    if pending_dynsym_reqs[i].is_some() {
                        sym_ok[i] = fetched_ok[i];
                    }
                }
            }
            let mut dynstr_file_reqs: Vec<(u64, usize)> = Vec::with_capacity(N + 1);
            let mut dynstr_slot_for_sym: [Option<usize>; N] = [None; N];
            let mut extra_slot: Option<usize> = None;
            if cached_dynstr.is_none() {
                if let Some((extra_rel, extra_len)) = pending_extra.take()
                    && extra_len > 0
                    && extra_rel
                        .checked_add(extra_len as u64)
                        .is_some_and(|end| end <= sh_dynstr.sh_size)
                    && let Some(file_off) = sh_dynstr.sh_offset.checked_add(extra_rel)
                {
                    extra_slot = Some(dynstr_file_reqs.len());
                    dynstr_file_reqs.push((file_off, extra_len));
                }
                for i in 0..N {
                    if dynsym_reqs[i].is_some() && sym_ok[i] {
                        let sym = &sym_bufs[i][..24];
                        let st_name =
                            u64::from(u32::from_le_bytes([sym[0], sym[1], sym[2], sym[3]]));
                        let need = names[i].len() + 1;
                        if need <= 32
                            && st_name
                                .checked_add(need as u64)
                                .is_some_and(|end| end <= sh_dynstr.sh_size)
                            && let Some(file_off) = sh_dynstr.sh_offset.checked_add(st_name)
                        {
                            dynstr_slot_for_sym[i] = Some(dynstr_file_reqs.len());
                            dynstr_file_reqs.push((file_off, need));
                        }
                    }
                }
            }
            let dynstr_spans = if !dynstr_file_reqs.is_empty() {
                let before_bytes = scan_stats.pread_bytes;
                let res = read_coalesced_file_spans(
                    file,
                    edges,
                    &dynstr_file_reqs,
                    4096,
                    8192,
                    scan_stats,
                );
                scan_stats.dynstr_bytes_read += scan_stats.pread_bytes - before_bytes;
                res
            } else {
                None
            };
            if let (Some(slot), Some(spans)) = (extra_slot, dynstr_spans.as_ref()) {
                extra_dynstr_out = Some(spans[slot].clone());
            }
            for i in 0..N {
                if dynsym_reqs[i].is_none() {
                    continue;
                }
                if !sym_ok[i] {
                    active[i] = false;
                    continue;
                }
                let sym = &sym_bufs[i][..24];
                let st_name = u64::from(u32::from_le_bytes([sym[0], sym[1], sym[2], sym[3]]));
                let matched = if cached_dynstr.is_some() || dynstr_slot_for_sym[i].is_none() {
                    dynstr_matches_cstr(
                        file,
                        sh_dynstr,
                        cached_dynstr,
                        st_name,
                        names[i],
                        scan_stats,
                    )
                } else if let (Some(slot), Some(spans)) =
                    (dynstr_slot_for_sym[i], dynstr_spans.as_ref())
                {
                    let slice = &spans[slot];
                    slice.len() == names[i].len() + 1
                        && slice[..names[i].len()] == *names[i]
                        && slice[names[i].len()] == 0
                } else {
                    false
                };
                if matched {
                    let st_info = sym[4];
                    let st_shndx = u16::from_le_bytes([sym[6], sym[7]]);
                    let st_value = u64::from_le_bytes(sym[8..16].try_into().unwrap());
                    let st_size = u64::from_le_bytes(sym[16..24].try_into().unwrap());
                    if st_shndx != 0 && usize::from(st_shndx) < sections_len {
                        results[i] = Some((st_info & 0x0f, st_shndx, st_value, st_size));
                    }
                    active[i] = false;
                } else if cand_is_end[i] {
                    active[i] = false;
                } else if let Some(next_idx) = sym_idx[i].checked_add(1) {
                    sym_idx[i] = next_idx;
                } else {
                    active[i] = false;
                }
            }
        }

        (results, extra_dynstr_out)
    }

    fn vaddr_to_off_with_flags(
        sections: &[Shdr64],
        vaddr: u64,
        min_len: u64,
        require_flags: u64,
        forbid_flags: u64,
    ) -> Option<u64> {
        let end = vaddr.checked_add(min_len)?;
        for sh in sections {
            if sh.sh_type == SHT_NOBITS
                || sh.sh_addr == 0
                || (sh.sh_flags & require_flags) != require_flags
                || (sh.sh_flags & forbid_flags) != 0
            {
                continue;
            }
            let Some(sec_end) = sh.sh_addr.checked_add(sh.sh_size) else {
                continue;
            };
            if vaddr >= sh.sh_addr && end <= sec_end {
                return sh.sh_offset.checked_add(vaddr - sh.sh_addr);
            }
        }
        None
    }

    // Fail-closed direct decode of `OpenSSL_version(OPENSSL_VERSION = 0)` on
    // Linux x86_64/aarch64 ELF64 builds. Avoids scanning 4+ MiB of `.rodata`/
    // `.bolt.org.rodata` when the compiler emits a standard jump-table or
    // direct `t == 0` branch; returns `None` on any unrecognized sequence so
    // the caller falls back cleanly to the chunked `.rodata` scan.
    #[allow(clippy::too_many_arguments)]
    fn decode_openssl_version_from_func(
        file: &std::fs::File,
        sections: &[Shdr64],
        e_machine: u16,
        fn_shndx: u16,
        fn_vaddr: u64,
        fn_size: u64,
        prefetched_code: Option<&[u8]>,
        scan_stats: &mut ElfSymScanStats,
    ) -> Option<String> {
        let sec = sections[usize::from(fn_shndx)];
        if sec.sh_type == SHT_NOBITS
            || (sec.sh_flags & SHF_EXECINSTR) == 0
            || fn_vaddr < sec.sh_addr
        {
            return None;
        }
        let delta = fn_vaddr.checked_sub(sec.sh_addr)?;
        let avail = sec.sh_size.checked_sub(delta)?;
        let take = fn_size.min(128).min(avail);
        if take < 8 {
            return None;
        }
        let owned_code: Vec<u8>;
        let code: &[u8] = match prefetched_code {
            Some(c) if c.len() as u64 == take => c,
            _ => {
                owned_code =
                    read_section_bytes_at(file, sec.sh_offset.checked_add(delta)?, take, 128)?;
                scan_stats.pread_calls += 1;
                scan_stats.pread_bytes += owned_code.len() as u64;
                &owned_code
            }
        };

        let decode_x86_64_case0_ret = |case_vaddr: u64,
                                       stats: &mut ElfSymScanStats|
         -> Option<u64> {
            let mut insns = [0u8; 16];
            let slice: &[u8] = if case_vaddr >= fn_vaddr
                && let Ok(rel) = usize::try_from(case_vaddr - fn_vaddr)
                && rel + 8 <= code.len()
            {
                &code[rel..code.len().min(rel + 16)]
            } else {
                let off =
                    vaddr_to_off_with_flags(sections, case_vaddr, 8, SHF_ALLOC | SHF_EXECINSTR, 0)?;
                let n = 16usize
                    .min(usize::try_from(sec.sh_size).unwrap_or(16))
                    .max(8);
                read_exact_at_counted(file, &mut insns[..n], off, stats)?;
                &insns[..n]
            };
            // Skip optional `endbr64` (f3 0f 1e fa).
            let mut p = 0usize;
            if slice.len() >= 4 && slice[0..4] == [0xf3, 0x0f, 0x1e, 0xfa] {
                p = 4;
            }
            // `lea disp32(%rip), %rax; ret` (48 8d 05 <disp32> c3)
            if p + 8 <= slice.len()
                && slice[p] == 0x48
                && slice[p + 1] == 0x8d
                && slice[p + 2] == 0x05
                && slice[p + 7] == 0xc3
            {
                let disp = i32::from_le_bytes(slice[p + 3..p + 7].try_into().ok()?);
                return case_vaddr
                    .checked_add((p + 7) as u64)?
                    .checked_add_signed(i64::from(disp));
            }
            // `mov $imm32, %eax; ret` (b8 <imm32> c3)
            if p + 6 <= slice.len() && slice[p] == 0xb8 && slice[p + 5] == 0xc3 {
                return Some(u64::from(u32::from_le_bytes(
                    slice[p + 1..p + 5].try_into().ok()?,
                )));
            }
            None
        };

        let decode_aarch64_case0_ret = |case_vaddr: u64,
                                        stats: &mut ElfSymScanStats|
         -> Option<u64> {
            let off =
                vaddr_to_off_with_flags(sections, case_vaddr, 12, SHF_ALLOC | SHF_EXECINSTR, 0)?;
            let mut raw = [0u8; 16];
            read_exact_at_counted(file, &mut raw, off, stats)?;
            let insns: [u32; 4] = [
                u32::from_le_bytes(raw[0..4].try_into().ok()?),
                u32::from_le_bytes(raw[4..8].try_into().ok()?),
                u32::from_le_bytes(raw[8..12].try_into().ok()?),
                u32::from_le_bytes(raw[12..16].try_into().ok()?),
            ];
            let mut idx = 0usize;
            // Skip optional `bti c` / `bti jc` (d503245f / d50324df).
            if insns[0] == 0xd503_245f || insns[0] == 0xd503_24df {
                idx = 1;
            }
            if idx + 2 >= 4 {
                return None;
            }
            let i0 = insns[idx];
            let i1 = insns[idx + 1];
            let i2 = insns[idx + 2];
            // `adrp x0, page; add x0, x0, #imm12; ret`
            if (i0 & 0x9f00_001f) == 0x9000_0000
                && (i1 & 0xff80_03ff) == 0x9100_0000
                && i2 == 0xd65f_03c0
            {
                let pc = case_vaddr.checked_add((idx * 4) as u64)?;
                let immlo = u64::from((i0 >> 29) & 0x3);
                let immhi = u64::from((i0 >> 5) & 0x7ffff);
                let imm21 = ((immhi << 2) | immlo) as i64;
                let signed_pages = (imm21 << 43) >> 43;
                let page = (pc & !0xfff).wrapping_add_signed(signed_pages << 12);
                let imm12 = u64::from((i1 >> 10) & 0xfff);
                let shift = if ((i1 >> 22) & 1) != 0 { 12 } else { 0 };
                return Some(page.wrapping_add(imm12 << shift));
            }
            None
        };

        let str_vaddr = match e_machine {
            EM_X86_64 => {
                let mut i = 0usize;
                if code.len() >= 4 && code[0..4] == [0xf3, 0x0f, 0x1e, 0xfa] {
                    i = 4;
                }
                // Pattern 1: `cmp $imm8, %edi; ja ...; [mov %edi, %eXX]; lea tbl(%rip), %reg; movslq (%reg,%idx,4), %dst; add %reg, %dst; jmp *%dst`
                if i + 5 <= code.len() && code[i] == 0x83 && code[i + 1] == 0xff {
                    i += 3;
                    if i + 6 <= code.len() && code[i] == 0x0f && code[i + 1] == 0x87 {
                        i += 6;
                    } else if i + 2 <= code.len() && code[i] == 0x77 {
                        i += 2;
                    } else {
                        return None;
                    }
                    // Optional zero-extension / register move of `%edi` (`mov %edi, %eax` = 89 f8, etc.)
                    if i + 2 <= code.len() && code[i] == 0x89 && (code[i + 1] & 0xf8) == 0xf8 {
                        i += 2;
                    }
                    // `lea disp32(%rip), %reg` (48/4c 8d <mod=00 rm=101> <disp32>)
                    if i + 7 > code.len()
                        || (code[i] != 0x48 && code[i] != 0x4c)
                        || code[i + 1] != 0x8d
                        || (code[i + 2] & 0xc7) != 0x05
                    {
                        return None;
                    }
                    let disp = i32::from_le_bytes(code[i + 3..i + 7].try_into().ok()?);
                    let table_vaddr = fn_vaddr
                        .checked_add((i + 7) as u64)?
                        .checked_add_signed(i64::from(disp))?;
                    i += 7;
                    // Verify `movslq (%base, %idx, 4), %dst` (`48/49/4c/4d 63 <mod=00 rm=100> <sib scale=2>`)
                    // followed by `add` (`48/49/4c/4d 01|03`) and `jmp *%dst` (`[41] ff e0..e7`).
                    if i + 4 > code.len()
                        || !matches!(code[i], 0x48 | 0x49 | 0x4c | 0x4d)
                        || code[i + 1] != 0x63
                        || (code[i + 2] & 0xc7) != 0x04
                        || (code[i + 3] & 0xc0) != 0x80
                    {
                        return None;
                    }
                    i += 4;
                    if i + 3 > code.len()
                        || !matches!(code[i], 0x48 | 0x49 | 0x4c | 0x4d)
                        || !matches!(code[i + 1], 0x01 | 0x03)
                    {
                        return None;
                    }
                    i += 3;
                    let has_jmp = (i + 2 <= code.len()
                        && code[i] == 0xff
                        && (0xe0..=0xe7).contains(&code[i + 1]))
                        || (i + 3 <= code.len()
                            && code[i] == 0x41
                            && code[i + 1] == 0xff
                            && (0xe0..=0xe7).contains(&code[i + 2]));
                    if !has_jmp {
                        return None;
                    }
                    let tbl_off =
                        vaddr_to_off_with_flags(sections, table_vaddr, 4, SHF_ALLOC, SHF_WRITE)?;
                    let mut entry0 = [0u8; 4];
                    read_exact_at_counted(file, &mut entry0, tbl_off, scan_stats)?;
                    let rel0 = i32::from_le_bytes(entry0);
                    let case0_vaddr = table_vaddr.checked_add_signed(i64::from(rel0))?;
                    decode_x86_64_case0_ret(case0_vaddr, scan_stats)?
                } else if i + 4 <= code.len() && code[i] == 0x85 && code[i + 1] == 0xff {
                    // Pattern 2: `test %edi, %edi; jne ...; lea/mov ...; ret`
                    i += 2;
                    if i + 6 <= code.len() && code[i] == 0x0f && code[i + 1] == 0x85 {
                        i += 6;
                    } else if i + 2 <= code.len() && code[i] == 0x75 {
                        i += 2;
                    } else {
                        return None;
                    }
                    decode_x86_64_case0_ret(fn_vaddr.checked_add(i as u64)?, scan_stats)?
                } else {
                    return None;
                }
            }
            EM_AARCH64 => {
                let words: Vec<u32> = code
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c))
                    .collect();
                let mut i = 0usize;
                if !words.is_empty() && (words[0] == 0xd503_245f || words[0] == 0xd503_24df) {
                    i = 1;
                }
                if i + 1 < words.len() && (words[i] & 0xff00_001f) == 0x3500_0000 {
                    // `cbnz w0, ...` -> fallthrough is case 0
                    decode_aarch64_case0_ret(
                        fn_vaddr.checked_add(((i + 1) * 4) as u64)?,
                        scan_stats,
                    )?
                } else {
                    return None;
                }
            }
            _ => return None,
        };

        let ro_off =
            vaddr_to_off_with_flags(sections, str_vaddr, 8, SHF_ALLOC, SHF_WRITE | SHF_EXECINSTR)?;
        let mut sbuf = [0u8; 80];
        let mut got = 0usize;
        while got < sbuf.len() {
            match file.read_at(&mut sbuf[got..], ro_off + got as u64) {
                Ok(0) => break,
                Ok(n) => {
                    scan_stats.pread_calls += 1;
                    scan_stats.pread_bytes += n as u64;
                    got += n;
                }
                Err(_) => return None,
            }
        }
        let nul = find_byte(&sbuf[..got], 0)?;
        let cand = std::str::from_utf8(&sbuf[..nul]).ok()?;
        is_valid_openssl_version_text(cand).then(|| cand.to_owned())
    }

    let mut scan_stats = ElfSymScanStats::default();
    let read_or_edge = |off: u64,
                        len: u64,
                        max_len: u64,
                        stats: &mut ElfSymScanStats|
     -> Option<std::borrow::Cow<'_, [u8]>> {
        if len > max_len {
            return None;
        }
        if let Some(s) = edges.and_then(|e| e.slice(off, len)) {
            return Some(std::borrow::Cow::Borrowed(s));
        }
        let bytes = read_section_bytes_at(file, off, len, max_len)?;
        stats.pread_calls += 1;
        stats.pread_bytes += bytes.len() as u64;
        Some(std::borrow::Cow::Owned(bytes))
    };

    let parsed = match preparsed {
        Some(p) => p,
        None => {
            let ehdr_cow = read_or_edge(0, 64, 64, &mut scan_stats)?;
            let ehdr = ehdr_cow.as_ref();
            if &ehdr[0..4] != b"\x7fELF" || ehdr[4] != 2 || ehdr[5] != 1 {
                return None;
            }
            let e_machine = u16::from_le_bytes(ehdr[18..20].try_into().ok()?);
            let e_shoff = u64::from_le_bytes(ehdr[40..48].try_into().ok()?);
            let e_shentsize = u16::from_le_bytes(ehdr[58..60].try_into().ok()?);
            let e_shnum = u16::from_le_bytes(ehdr[60..62].try_into().ok()?);
            let e_shstrndx = u16::from_le_bytes(ehdr[62..64].try_into().ok()?);
            if e_shoff == 0 || e_shentsize != 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
                return None;
            }

            let sh_table_bytes = read_or_edge(
                e_shoff,
                u64::from(e_shnum) * 64,
                4 * 1024 * 1024,
                &mut scan_stats,
            )?;
            let mut sections = Vec::with_capacity(usize::from(e_shnum));
            for chunk in sh_table_bytes.as_chunks::<64>().0 {
                sections.push(Shdr64 {
                    sh_name: u32::from_le_bytes(chunk[0..4].try_into().ok()?),
                    sh_type: u32::from_le_bytes(chunk[4..8].try_into().ok()?),
                    sh_flags: u64::from_le_bytes(chunk[8..16].try_into().ok()?),
                    sh_addr: u64::from_le_bytes(chunk[16..24].try_into().ok()?),
                    sh_offset: u64::from_le_bytes(chunk[24..32].try_into().ok()?),
                    sh_size: u64::from_le_bytes(chunk[32..40].try_into().ok()?),
                    sh_entsize: u64::from_le_bytes(chunk[56..64].try_into().ok()?),
                });
            }
            let shstr_hdr = sections[usize::from(e_shstrndx)];
            let shstrtab = read_or_edge(
                shstr_hdr.sh_offset,
                shstr_hdr.sh_size,
                4 * 1024 * 1024,
                &mut scan_stats,
            )?;
            let sh_dyn = sections
                .iter()
                .copied()
                .find(|sh| read_cstr_at(&shstrtab, sh.sh_name as usize) == Some(".dynamic"))?;
            let dyn_bytes = read_or_edge(
                sh_dyn.sh_offset,
                sh_dyn.sh_size,
                2 * 1024 * 1024,
                &mut scan_stats,
            )?;
            let p = compute_elf64_preparsed(e_machine, sections, &shstrtab, &dyn_bytes)?;
            prefetch_elf64_wave1(file, edges, &p);
            p
        }
    };
    let Elf64Preparsed {
        e_machine,
        sections,
        sh_dynstr,
        sh_dynsym,
        sec_gnuhash,
        sh_symtab,
        sh_strtab,
        rodata_secs,
        needed_offs,
        needed_min_off,
        deferred_needed_req,
        gnuhash_coalesced_span,
        str_band: (str_band_start, str_band_end),
        sym_a: (sym_a_start, sym_a_end),
        sym_b: (sym_b_start, sym_b_end),
    } = parsed;

    // 1. Validate `.dynamic` + `.dynsym` with page-tight coalesced `.dynstr`
    //    and `.gnu.hash` reads. `.dynamic` is served directly from `edges.head`
    //    when present (0 syscalls); `DT_NEEDED` `.dynstr` reads are merged with
    //    `.dynsym` symbol-name verification via `read_coalesced_file_spans`.
    let cached_dynstr: Option<Vec<u8>> = if sh_dynstr.sh_size <= ELF_SMALL_SEC_READ {
        let bytes = read_or_edge(
            sh_dynstr.sh_offset,
            sh_dynstr.sh_size,
            ELF_SMALL_SEC_READ,
            &mut scan_stats,
        )?
        .into_owned();
        scan_stats.dynstr_bytes_read += bytes.len() as u64;
        Some(bytes)
    } else {
        None
    };

    let is_allowed_needed = |lib: &str| -> bool {
        matches!(
            lib,
            "libc.so.6"
                | "libm.so.6"
                | "libpthread.so.0"
                | "libdl.so.2"
                | "libutil.so.1"
                | "librt.so.1"
                | "libgcc_s.so.1"
                | "ld-linux-x86-64.so.2"
                | "ld-linux-aarch64.so.1"
        )
    };

    let mut has_init_sqlite3 = false;
    let mut has_init_ssl = false;
    let mut py_version_loc: Option<(u16, u64)> = None;
    let coalesced_needed_bytes: Option<Vec<u8>>;
    let gnuhash_ready = sec_gnuhash.and_then(|sh_gnuhash| {
        if sh_gnuhash.sh_size < 16 || sh_gnuhash.sh_size > 512 * 1024 {
            return None;
        }
        if let Some((read_off, dynsym_tail_rel, dynsym_tail_len)) = gnuhash_coalesced_span {
            let total_len = dynsym_tail_len.checked_add(sh_gnuhash.sh_size)?;
            let combined = read_or_edge(
                read_off,
                total_len,
                ELF_SMALL_GNUHASH_READ + ELF_DYNSYM_TAIL_MAX_BYTES,
                &mut scan_stats,
            )?
            .into_owned();
            let tail_len_usize = usize::try_from(dynsym_tail_len).ok()?;
            let gh_slice = combined.get(tail_len_usize..)?;
            scan_stats.gnuhash_bytes_read += gh_slice.len() as u64;
            let hdr_arr: [u8; 16] = gh_slice.get(0..16)?.try_into().ok()?;
            let hdr = parse_gnu_hash_header(&hdr_arr, sh_gnuhash.sh_size)?;
            Some((
                sh_gnuhash,
                hdr,
                Some((combined, dynsym_tail_rel, tail_len_usize)),
            ))
        } else {
            let mut hdr_arr = [0u8; 16];
            read_exact_at_counted(file, &mut hdr_arr, sh_gnuhash.sh_offset, &mut scan_stats)?;
            scan_stats.gnuhash_bytes_read += 16;
            let hdr = parse_gnu_hash_header(&hdr_arr, sh_gnuhash.sh_size)?;
            Some((sh_gnuhash, hdr, None))
        }
    });
    if let Some((sh_gnuhash, hdr, cached_gnuhash_and_tail)) = gnuhash_ready {
        let dynstr_ref = cached_dynstr.as_deref();
        let (gnuhash_ref, dynsym_tail_ref) = match cached_gnuhash_and_tail.as_ref() {
            Some((buf, tail_rel, tail_len)) => {
                let tail = (*tail_len > 0).then_some((*tail_rel, &buf[..*tail_len]));
                (Some(&buf[*tail_len..]), tail)
            }
            None => (None, None),
        };
        let ([sqlite_sym, ssl_sym, py_ver_sym], needed_out) = lookup_dynsym_gnu_hash_batch(
            file,
            edges,
            sh_gnuhash,
            &hdr,
            gnuhash_ref,
            dynsym_tail_ref,
            sh_dynsym,
            sh_dynstr,
            dynstr_ref,
            deferred_needed_req,
            sections.len(),
            [b"PyInit__sqlite3", b"PyInit__ssl", b"Py_Version"],
            &mut scan_stats,
        );
        coalesced_needed_bytes = needed_out;
        if let Some((st_type, _, _, _)) = sqlite_sym
            && st_type == 2
        {
            has_init_sqlite3 = true;
        }
        if let Some((st_type, _, _, _)) = ssl_sym
            && st_type == 2
        {
            has_init_ssl = true;
        }
        if let Some((st_type, st_shndx, st_value, st_size)) = py_ver_sym
            && st_type == 1
            && st_size >= 4
        {
            py_version_loc = Some((st_shndx, st_value));
        }
    } else {
        let owned_dynstr;
        let dynstr_bytes: &[u8] = match cached_dynstr.as_deref() {
            Some(b) => b,
            None => {
                owned_dynstr = read_or_edge(
                    sh_dynstr.sh_offset,
                    sh_dynstr.sh_size,
                    4 * 1024 * 1024,
                    &mut scan_stats,
                )?
                .into_owned();
                scan_stats.dynstr_bytes_read += owned_dynstr.len() as u64;
                &owned_dynstr
            }
        };
        let mut saw_libc = false;
        for &d_val in &needed_offs {
            let lib = read_cstr_at(dynstr_bytes, usize::try_from(d_val).ok()?)?;
            if lib == "libc.so.6" {
                saw_libc = true;
            }
            if !is_allowed_needed(lib) {
                return None;
            }
        }
        if !saw_libc {
            return None;
        }
        let dynsym_bytes = read_or_edge(
            sh_dynsym.sh_offset,
            sh_dynsym.sh_size,
            16 * 1024 * 1024,
            &mut scan_stats,
        )?;
        for chunk in dynsym_bytes.as_chunks::<24>().0 {
            let st_info = chunk[4];
            let st_shndx = u16::from_le_bytes(chunk[6..8].try_into().ok()?);
            if st_shndx == 0 || usize::from(st_shndx) >= sections.len() {
                continue;
            }
            let st_type = st_info & 0x0f;
            if st_type != 1 && st_type != 2 {
                continue;
            }
            let st_name = u32::from_le_bytes(chunk[0..4].try_into().ok()?) as usize;
            let Some(name) = read_cstr_at(dynstr_bytes, st_name) else {
                continue;
            };
            match name {
                "PyInit__sqlite3" if st_type == 2 => has_init_sqlite3 = true,
                "PyInit__ssl" if st_type == 2 => has_init_ssl = true,
                "Py_Version" if st_type == 1 => {
                    let st_value = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
                    let st_size = u64::from_le_bytes(chunk[16..24].try_into().ok()?);
                    if st_size >= 4 {
                        py_version_loc = Some((st_shndx, st_value));
                    }
                }
                _ => {}
            }
        }
        coalesced_needed_bytes = Some(Vec::new()); // already validated above
    }

    // Validate `DT_NEEDED` fail-closed (using the coalesced `.dynstr` bytes
    // fetched alongside `.dynsym` names when available).
    if coalesced_needed_bytes.as_deref() != Some(&[][..]) {
        let mut saw_libc = false;
        if let Some(ref dynstr_bytes) = cached_dynstr {
            for &d_val in &needed_offs {
                let lib = read_cstr_at(dynstr_bytes, usize::try_from(d_val).ok()?)?;
                if lib == "libc.so.6" {
                    saw_libc = true;
                }
                if !is_allowed_needed(lib) {
                    return None;
                }
            }
        } else {
            let needed_slice = if let Some(bytes) = coalesced_needed_bytes {
                Some(bytes)
            } else if let Some((rel, len)) = deferred_needed_req {
                let file_off = sh_dynstr.sh_offset.checked_add(rel)?;
                let mut slice = vec![0u8; len];
                read_exact_at_counted(file, &mut slice, file_off, &mut scan_stats)?;
                scan_stats.dynstr_bytes_read += len as u64;
                Some(slice)
            } else {
                None
            };
            let mut sbuf = [0u8; 64];
            for &d_val in &needed_offs {
                let lib = if let Some(ref slice) = needed_slice
                    && let Some(rel) = usize::try_from(d_val - needed_min_off).ok()
                    && let Some(s) = read_cstr_at(slice, rel)
                {
                    s
                } else {
                    let take = usize::try_from((sh_dynstr.sh_size - d_val).min(64)).ok()?;
                    read_exact_at_counted(
                        file,
                        &mut sbuf[..take],
                        sh_dynstr.sh_offset.checked_add(d_val)?,
                        &mut scan_stats,
                    )?;
                    scan_stats.dynstr_bytes_read += take as u64;
                    let nul = find_byte(&sbuf[..take], 0)?;
                    std::str::from_utf8(&sbuf[..nul]).ok()?
                };
                if lib == "libc.so.6" {
                    saw_libc = true;
                }
                if !is_allowed_needed(lib) {
                    return None;
                }
            }
        }
        if !saw_libc {
            return None;
        }
    }

    if !has_init_sqlite3 || !has_init_ssl {
        return None;
    }
    let (pv_shndx, pv_addr) = py_version_loc?;
    let pv_sec = sections[usize::from(pv_shndx)];
    if pv_sec.sh_type == SHT_NOBITS || pv_addr < pv_sec.sh_addr {
        return None;
    }
    let pv_off = pv_sec
        .sh_offset
        .checked_add(pv_addr.checked_sub(pv_sec.sh_addr)?)?;
    let expected_py_ver =
        ((py_ver.0 & 0xff) << 24) | ((py_ver.1 & 0xff) << 16) | ((py_ver.2 & 0xff) << 8) | 0xf0;

    // 1b. Localized 1.5 KiB bands (`str_band_start..str_band_end`,
    //     `sym_a_start..sym_a_end`, `sym_b_start..sym_b_end`) were already
    //     computed and prefetched via `POSIX_FADV_WILLNEED` in `compute_elf64_preparsed`.
    const STR_INIT_STEP: u64 = ELF_STR_INIT_STEP;
    const STR_EXPAND_STEP: u64 = 32 * 1024;
    const SYM_INIT_STEP: u64 = ELF_SYM_INIT_STEP;
    const SYM_EXPAND_HALF: u64 = (32 * 1024 / 24) * 24;
    const CHUNK: usize = 256 * 1024;
    const SYM_CHUNK: usize = (CHUNK / 24) * 24;

    let str_size = sh_strtab.sh_size;
    let sym_size = sh_symtab.sh_size;

    // 2. Stepped 4 KiB -> 32 KiB -> full localized `.strtab` and `.symtab`
    //    probes backed by a single reusable buffer (starts at 4 KiB; grows
    //    only on expansion or fail-closed full-section fallback).
    let mut buf = vec![0u8; STR_INIT_STEP as usize + 128];

    // 2a. Probe `.strtab` starting at the localized 32 KiB band, stepping
    //     outward in 64 KiB increments with 32-byte overlap so NUL-delimited
    //     names straddling window edges are never missed. Stop only when BOTH
    //     names are uniquely located (`len() == 1`); on any miss or duplicate
    //     (`len() > 1`), fail closed to scanning every remaining uncovered
    //     byte of `.strtab` in 256 KiB chunks.
    const SQLITE_SYM: &[u8] = b"sqlite3_version";
    const OPENSSL_SYM: &[u8] = b"OpenSSL_version";
    let mut sqlite_name_offs: Vec<u32> = Vec::new();
    let mut openssl_name_offs: Vec<u32> = Vec::new();
    {
        const OVERLAP: usize = 32;
        let scan_strtab_slice = |slice: &[u8],
                                 base_strtab_off: u64,
                                 sq_offs: &mut Vec<u32>,
                                 ssl_offs: &mut Vec<u32>| {
            let mut i = 1usize;
            while i + (SQLITE_SYM.len() - 1) < slice.len() {
                let Some(rel) = find_byte(&slice[i..], b'q') else {
                    break;
                };
                let q_pos = i + rel;
                let pos = q_pos - 1;
                i = q_pos + 1;
                if pos + SQLITE_SYM.len() >= slice.len() {
                    break;
                }
                let at_start = pos == 0 && base_strtab_off == 0;
                let prev_nul = pos > 0 && slice[pos - 1] == 0;
                if (at_start || prev_nul)
                    && slice[pos..pos + SQLITE_SYM.len()] == *SQLITE_SYM
                    && slice[pos + SQLITE_SYM.len()] == 0
                {
                    let abs_off = base_strtab_off + pos as u64;
                    if let Ok(u) = u32::try_from(abs_off)
                        && !sq_offs.contains(&u)
                    {
                        sq_offs.push(u);
                    }
                }
            }
            let mut j = 0usize;
            while j + OPENSSL_SYM.len() < slice.len() {
                let Some(rel) = find_byte(&slice[j..], b'O') else {
                    break;
                };
                let pos = j + rel;
                j = pos + 1;
                if pos + OPENSSL_SYM.len() >= slice.len() {
                    break;
                }
                let at_start = pos == 0 && base_strtab_off == 0;
                let prev_nul = pos > 0 && slice[pos - 1] == 0;
                if (at_start || prev_nul)
                    && slice[pos..pos + OPENSSL_SYM.len()] == *OPENSSL_SYM
                    && slice[pos + OPENSSL_SYM.len()] == 0
                {
                    let abs_off = base_strtab_off + pos as u64;
                    if let Ok(u) = u32::try_from(abs_off)
                        && !ssl_offs.contains(&u)
                    {
                        ssl_offs.push(u);
                    }
                }
            }
        };

        let mut scan_strtab_range = |range_start: u64,
                                     range_end: u64,
                                     chunk_size: usize,
                                     allow_early_stop: bool,
                                     buf: &mut Vec<u8>,
                                     sq_offs: &mut Vec<u32>,
                                     ssl_offs: &mut Vec<u32>|
         -> Option<()> {
            if range_end <= range_start {
                return Some(());
            }
            if buf.len() < chunk_size + OVERLAP {
                buf.resize(chunk_size + OVERLAP, 0);
            }
            let mut off = range_start;
            let mut carry = 0usize;
            while off < range_end {
                let take = ((range_end - off) as usize).min(chunk_size);
                read_exact_at_counted(
                    file,
                    &mut buf[carry..carry + take],
                    sh_strtab.sh_offset + off,
                    &mut scan_stats,
                )?;
                scan_stats.strtab_bytes_read += take as u64;
                let total = carry + take;
                let base_strtab_off = off - carry as u64;
                scan_strtab_slice(&buf[..total], base_strtab_off, sq_offs, ssl_offs);
                off += take as u64;
                if allow_early_stop && sq_offs.len() == 1 && ssl_offs.len() == 1 {
                    break;
                }
                if off < range_end {
                    let keep = total.min(OVERLAP);
                    buf.copy_within(total - keep..total, 0);
                    carry = keep;
                }
            }
            Some(())
        };

        // Step 1: localized 32 KiB band.
        scan_strtab_range(
            str_band_start,
            str_band_end,
            STR_INIT_STEP as usize,
            false,
            &mut buf,
            &mut sqlite_name_offs,
            &mut openssl_name_offs,
        )?;
        let mut scanned_lo = str_band_start;
        let mut scanned_hi = str_band_end;

        // Step 2: progressive outward 64 KiB steps (up to 2 per side) only
        // when neither symbol is already ambiguous (`len() > 1`).
        for _ in 0..2 {
            if (sqlite_name_offs.len() == 1 && openssl_name_offs.len() == 1)
                || sqlite_name_offs.len() > 1
                || openssl_name_offs.len() > 1
            {
                break;
            }
            if scanned_hi < str_size {
                let r_start = scanned_hi.saturating_sub(OVERLAP as u64);
                let r_end = (scanned_hi + STR_EXPAND_STEP).min(str_size);
                scan_strtab_range(
                    r_start,
                    r_end,
                    STR_EXPAND_STEP as usize,
                    false,
                    &mut buf,
                    &mut sqlite_name_offs,
                    &mut openssl_name_offs,
                )?;
                scanned_hi = r_end;
            }
            if (sqlite_name_offs.len() == 1 && openssl_name_offs.len() == 1)
                || sqlite_name_offs.len() > 1
                || openssl_name_offs.len() > 1
            {
                break;
            }
            if scanned_lo > 0 {
                let l_start = scanned_lo.saturating_sub(STR_EXPAND_STEP);
                let l_end = (scanned_lo + OVERLAP as u64).min(str_size);
                scan_strtab_range(
                    l_start,
                    l_end,
                    STR_EXPAND_STEP as usize,
                    false,
                    &mut buf,
                    &mut sqlite_name_offs,
                    &mut openssl_name_offs,
                )?;
                scanned_lo = l_start;
            }
        }

        // Step 3: fail-closed full-section fallback over every uncovered byte
        // of `.strtab`. When already ambiguous (`len() > 1`), scan the entire
        // section without early stop so `.symtab` verifies every candidate.
        if !(sqlite_name_offs.len() == 1 && openssl_name_offs.len() == 1) {
            let ambiguous = sqlite_name_offs.len() > 1 || openssl_name_offs.len() > 1;
            if scanned_lo > 0 {
                let l_end = (scanned_lo + OVERLAP as u64).min(str_size);
                scan_strtab_range(
                    0,
                    l_end,
                    CHUNK,
                    !ambiguous,
                    &mut buf,
                    &mut sqlite_name_offs,
                    &mut openssl_name_offs,
                )?;
            }
            let still_need_hi = sqlite_name_offs.len() > 1
                || openssl_name_offs.len() > 1
                || !(sqlite_name_offs.len() == 1 && openssl_name_offs.len() == 1);
            if still_need_hi && scanned_hi < str_size {
                let r_start = scanned_hi.saturating_sub(OVERLAP as u64);
                scan_strtab_range(
                    r_start,
                    str_size,
                    CHUNK,
                    !(sqlite_name_offs.len() > 1 || openssl_name_offs.len() > 1),
                    &mut buf,
                    &mut sqlite_name_offs,
                    &mut openssl_name_offs,
                )?;
            }
        }
    }
    if sqlite_name_offs.is_empty() {
        return None;
    }

    // 2b. Stepped 64 KiB localized `.symtab` probes (Band A at ~85% for
    //     `sqlite3_version`, Band B at ~78% for `OpenSSL_version`) with
    //     fail-closed reverse-order full-section fallback over every remaining
    //     disjoint uncovered interval. Never scans any byte twice, always
    //     completes each read chunk to detect in-chunk duplicates, and never
    //     stops early whenever `.strtab` had >1 candidate for either symbol.
    let mut sqlite_loc: Option<(u16, u64, u64)> = None;
    let mut openssl_fn_loc: Option<(u16, u64, u64)> = None;
    let mut openssl_fn_ambiguous = false;
    {
        let single_sq = match sqlite_name_offs.as_slice() {
            [x] => Some(*x),
            _ => None,
        };
        let single_ssl = match openssl_name_offs.as_slice() {
            [x] => Some(*x),
            _ => None,
        };
        let has_ssl_targets = !openssl_name_offs.is_empty();
        let allow_early_stop = single_sq.is_some() && openssl_name_offs.len() <= 1;

        let symtab_done = |sq: &Option<(u16, u64, u64)>,
                           ssl: &Option<(u16, u64, u64)>,
                           ssl_ambig: bool|
         -> bool {
            allow_early_stop && sq.is_some() && (ssl.is_some() || ssl_ambig || !has_ssl_targets)
        };

        let mut scan_symtab_interval_rev = |range_start: u64,
                                            range_end: u64,
                                            chunk_size: usize,
                                            buf: &mut Vec<u8>,
                                            sqlite_loc: &mut Option<(u16, u64, u64)>,
                                            openssl_fn_loc: &mut Option<(u16, u64, u64)>,
                                            openssl_fn_ambiguous: &mut bool|
         -> Option<()> {
            if range_end <= range_start {
                return Some(());
            }
            if buf.len() < chunk_size {
                buf.resize(chunk_size, 0);
            }
            let mut rem = range_end;
            while rem > range_start {
                let take = usize::try_from((rem - range_start).min(chunk_size as u64)).ok()?;
                let chunk_off = rem - take as u64;
                read_exact_at_counted(
                    file,
                    &mut buf[..take],
                    sh_symtab.sh_offset + chunk_off,
                    &mut scan_stats,
                )?;
                scan_stats.symtab_bytes_read += take as u64;
                for chunk in buf[..take].as_chunks::<24>().0.iter().rev() {
                    let st_name = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let sq_match = match single_sq {
                        Some(t) => st_name == t,
                        None => sqlite_name_offs.contains(&st_name),
                    };
                    if sq_match {
                        let st_info = chunk[4];
                        if (st_info & 0x0f) == 1 {
                            let st_size = u64::from_le_bytes(chunk[16..24].try_into().ok()?);
                            let st_shndx = u16::from_le_bytes([chunk[6], chunk[7]]);
                            if (4..=32).contains(&st_size)
                                && st_shndx != 0
                                && usize::from(st_shndx) < sections.len()
                            {
                                let st_value = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
                                if sqlite_loc.is_some() {
                                    return None;
                                }
                                *sqlite_loc = Some((st_shndx, st_value, st_size));
                            }
                        }
                        continue;
                    }
                    if !has_ssl_targets {
                        continue;
                    }
                    let ssl_match = match single_ssl {
                        Some(t) => st_name == t,
                        None => openssl_name_offs.contains(&st_name),
                    };
                    if ssl_match {
                        let st_info = chunk[4];
                        if (st_info & 0x0f) == 2 {
                            let st_size = u64::from_le_bytes(chunk[16..24].try_into().ok()?);
                            let st_shndx = u16::from_le_bytes([chunk[6], chunk[7]]);
                            if st_size >= 8
                                && st_shndx != 0
                                && usize::from(st_shndx) < sections.len()
                            {
                                let st_value = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
                                if openssl_fn_loc.is_some() {
                                    *openssl_fn_ambiguous = true;
                                } else {
                                    *openssl_fn_loc = Some((st_shndx, st_value, st_size));
                                }
                            }
                        }
                    }
                }
                rem = chunk_off;
                if symtab_done(sqlite_loc, openssl_fn_loc, *openssl_fn_ambiguous) {
                    break;
                }
            }
            Some(())
        };

        // Step 1: initial Band A (~85%, `sqlite3_version`; or entire small `.symtab`).
        // Coalesce Band B (~78%, `OpenSSL_version`) into the same single `pread64`
        // whenever the two bands sit within 4 KiB (compact binaries) without
        // widening large BOLT binaries' page footprint.
        let mut a_lo = sym_a_start;
        let mut a_hi = sym_a_end;
        let mut b_lo = sym_b_start;
        let mut b_hi = sym_b_end;
        if b_hi > b_lo && a_lo.saturating_sub(b_hi) <= 4096 && a_hi.saturating_sub(b_lo) <= 8192 {
            a_lo = b_lo;
            b_lo = 0;
            b_hi = 0;
            scan_symtab_interval_rev(
                a_lo,
                a_hi,
                (a_hi - a_lo) as usize,
                &mut buf,
                &mut sqlite_loc,
                &mut openssl_fn_loc,
                &mut openssl_fn_ambiguous,
            )?;
        } else {
            scan_symtab_interval_rev(
                a_lo,
                a_hi,
                SYM_INIT_STEP as usize,
                &mut buf,
                &mut sqlite_loc,
                &mut openssl_fn_loc,
                &mut openssl_fn_ambiguous,
            )?;

            // Step 2: initial Band B (~78%, `OpenSSL_version`) if disjoint and still needed.
            if !symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous) && b_hi > b_lo {
                scan_symtab_interval_rev(
                    b_lo,
                    b_hi,
                    SYM_INIT_STEP as usize,
                    &mut buf,
                    &mut sqlite_loc,
                    &mut openssl_fn_loc,
                    &mut openssl_fn_ambiguous,
                )?;
            }
        }

        // Step 2b: progressive expansion of Band A / Band B to a ~64 KiB
        // neighborhood (strictly disjoint, never re-reading any byte) before
        // paying for full-section fallback.
        if allow_early_stop && !symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous) {
            if sqlite_loc.is_none() {
                let next_a_hi = (a_hi + SYM_EXPAND_HALF).min(sym_size);
                if next_a_hi > a_hi {
                    scan_symtab_interval_rev(
                        a_hi,
                        next_a_hi,
                        SYM_EXPAND_HALF as usize,
                        &mut buf,
                        &mut sqlite_loc,
                        &mut openssl_fn_loc,
                        &mut openssl_fn_ambiguous,
                    )?;
                    a_hi = next_a_hi;
                }
                if !symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous)
                    && sqlite_loc.is_none()
                {
                    let min_lo = if b_hi > b_lo { b_hi } else { 0 };
                    let next_a_lo = a_lo.saturating_sub(SYM_EXPAND_HALF).max(min_lo);
                    if next_a_lo < a_lo {
                        scan_symtab_interval_rev(
                            next_a_lo,
                            a_lo,
                            SYM_EXPAND_HALF as usize,
                            &mut buf,
                            &mut sqlite_loc,
                            &mut openssl_fn_loc,
                            &mut openssl_fn_ambiguous,
                        )?;
                        a_lo = next_a_lo;
                    }
                }
            }
            if !symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous)
                && has_ssl_targets
                && openssl_fn_loc.is_none()
                && !openssl_fn_ambiguous
                && b_hi > b_lo
            {
                let next_b_hi = (b_hi + SYM_EXPAND_HALF).min(a_lo);
                if next_b_hi > b_hi {
                    scan_symtab_interval_rev(
                        b_hi,
                        next_b_hi,
                        SYM_EXPAND_HALF as usize,
                        &mut buf,
                        &mut sqlite_loc,
                        &mut openssl_fn_loc,
                        &mut openssl_fn_ambiguous,
                    )?;
                    b_hi = next_b_hi;
                }
                if !symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous)
                    && openssl_fn_loc.is_none()
                    && !openssl_fn_ambiguous
                {
                    let next_b_lo = b_lo.saturating_sub(SYM_EXPAND_HALF);
                    if next_b_lo < b_lo {
                        scan_symtab_interval_rev(
                            next_b_lo,
                            b_lo,
                            SYM_EXPAND_HALF as usize,
                            &mut buf,
                            &mut sqlite_loc,
                            &mut openssl_fn_loc,
                            &mut openssl_fn_ambiguous,
                        )?;
                        b_lo = next_b_lo;
                    }
                }
            }
        }

        // Step 3: fail-closed fallback over remaining disjoint uncovered
        // intervals in reverse order (`[a_hi..size]`, `[b_hi..a_lo]`,
        // `[0..b_lo]`).
        if !symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous) {
            let fallback_ranges: [(u64, u64); 3] = if b_hi > b_lo {
                [(a_hi, sym_size), (b_hi, a_lo), (0, b_lo)]
            } else {
                [(a_hi, sym_size), (0, a_lo), (0, 0)]
            };
            for (lo, hi) in fallback_ranges {
                if hi <= lo || symtab_done(&sqlite_loc, &openssl_fn_loc, openssl_fn_ambiguous) {
                    continue;
                }
                scan_symtab_interval_rev(
                    lo,
                    hi,
                    SYM_CHUNK,
                    &mut buf,
                    &mut sqlite_loc,
                    &mut openssl_fn_loc,
                    &mut openssl_fn_ambiguous,
                )?;
            }
        }
    }
    let (sq_shndx, sq_addr, sq_size) = sqlite_loc?;
    let sq_sec = sections[usize::from(sq_shndx)];
    if sq_sec.sh_type == SHT_NOBITS || sq_addr < sq_sec.sh_addr || sq_size == 0 || sq_size > 32 {
        return None;
    }
    let sq_off = sq_sec
        .sh_offset
        .checked_add(sq_addr.checked_sub(sq_sec.sh_addr)?)?;
    let sq_len = usize::try_from(sq_size).ok()?;

    // Coalesce `Py_Version` (4 B), `sqlite3_version` (<= 32 B), and the
    // `OpenSSL_version` function body (<= 128 B) in one page-tight batch so
    // compact/non-BOLT binaries merge co-located `.rodata` spans while large
    // BOLT binaries fault zero extra pages.
    let mut target_reqs: Vec<(u64, usize)> = vec![(pv_off, 4), (sq_off, sq_len)];
    let mut fn_req_slot: Option<usize> = None;
    if !openssl_fn_ambiguous && let Some((fn_shndx, fn_vaddr, fn_size)) = openssl_fn_loc {
        let fn_sec = sections[usize::from(fn_shndx)];
        if fn_sec.sh_type != SHT_NOBITS
            && (fn_sec.sh_flags & SHF_EXECINSTR) != 0
            && fn_vaddr >= fn_sec.sh_addr
            && let Some(delta) = fn_vaddr.checked_sub(fn_sec.sh_addr)
            && let Some(avail) = fn_sec.sh_size.checked_sub(delta)
            && let take = fn_size.min(128).min(avail)
            && take >= 8
            && let Some(fn_off) = fn_sec.sh_offset.checked_add(delta)
            && let Ok(take_usize) = usize::try_from(take)
        {
            fn_req_slot = Some(target_reqs.len());
            target_reqs.push((fn_off, take_usize));
        }
    }
    let target_spans =
        read_coalesced_file_spans(file, edges, &target_reqs, 4096, 8192, &mut scan_stats)?;
    let pv_bytes: [u8; 4] = target_spans[0].as_slice().try_into().ok()?;
    let got_py_ver = u32::from_le_bytes(pv_bytes);
    if got_py_ver != expected_py_ver {
        return None;
    }
    let sq_raw = &target_spans[1];
    let sq_nul = find_byte(sq_raw, 0)?;
    let sqlite_ver = std::str::from_utf8(&sq_raw[..sq_nul]).ok()?.to_owned();
    if !is_valid_sqlite_version(&sqlite_ver) {
        return None;
    }

    // 2c. Fast path: directly decode `OpenSSL_version(0)` (~128 B + 80 B reads)
    //     to avoid reading 4+ MiB of `.bolt.org.rodata` / `.rodata`.
    if !openssl_fn_ambiguous
        && let Some((fn_shndx, fn_vaddr, fn_size)) = openssl_fn_loc
        && let Some(openssl_ver) = decode_openssl_version_from_func(
            file,
            &sections,
            e_machine,
            fn_shndx,
            fn_vaddr,
            fn_size,
            fn_req_slot.map(|slot| target_spans[slot].as_slice()),
            &mut scan_stats,
        )
    {
        return Some((
            format!("sqlite={sqlite_ver};openssl={openssl_ver}"),
            scan_stats,
        ));
    }

    // 2d. Fallback: stream `.rodata` / `.bolt.org.rodata` in 256 KiB chunks
    //     with 96-byte overlap using `memchr('O')` + single-word `u64` prefix
    //     match to find the unique `OPENSSL_VERSION_TEXT`.
    if buf.len() < CHUNK + 128 {
        buf.resize(CHUNK + 128, 0);
    }
    let mut openssl_ver: Option<String> = None;
    const NEEDLE_U64: u64 = u64::from_ne_bytes(*b"OpenSSL ");
    const RO_OVERLAP: usize = 96;
    for rsh in &rodata_secs {
        let mut off = 0u64;
        let mut carry = 0usize;
        while off < rsh.sh_size {
            let take = ((rsh.sh_size - off) as usize).min(CHUNK);
            read_exact_at_counted(
                file,
                &mut buf[carry..carry + take],
                rsh.sh_offset + off,
                &mut scan_stats,
            )?;
            let total = carry + take;
            let base_ro_off = off - carry as u64;
            let rbytes = &buf[..total];
            let mut i = 0usize;
            while i + 8 <= rbytes.len() {
                let Some(rel) = find_byte(&rbytes[i..], b'O') else {
                    break;
                };
                let pos = i + rel;
                i = pos + 1;
                if pos + 8 > rbytes.len() {
                    break;
                }
                let word = u64::from_ne_bytes([
                    rbytes[pos],
                    rbytes[pos + 1],
                    rbytes[pos + 2],
                    rbytes[pos + 3],
                    rbytes[pos + 4],
                    rbytes[pos + 5],
                    rbytes[pos + 6],
                    rbytes[pos + 7],
                ]);
                if word != NEEDLE_U64 {
                    continue;
                }
                if (pos > 0 && rbytes[pos - 1] != 0) || (pos == 0 && base_ro_off > 0) {
                    continue;
                }
                let max_end = (pos + 65).min(rbytes.len());
                let Some(nul_rel) = find_byte(&rbytes[pos..max_end], 0) else {
                    continue;
                };
                let Ok(cand) = std::str::from_utf8(&rbytes[pos..pos + nul_rel]) else {
                    continue;
                };
                if is_valid_openssl_version_text(cand) {
                    match openssl_ver.as_deref() {
                        None => openssl_ver = Some(cand.to_owned()),
                        Some(prev) if prev == cand => {}
                        Some(_) => return None,
                    }
                }
            }
            off += take as u64;
            if off < rsh.sh_size {
                let keep = total.min(RO_OVERLAP);
                buf.copy_within(total - keep..total, 0);
                carry = keep;
            }
        }
    }
    let openssl_ver = openssl_ver?;
    Some((
        format!("sqlite={sqlite_ver};openssl={openssl_ver}"),
        scan_stats,
    ))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn inspect_linux_elf_base_interp(
    env: &ChildEnv,
    py_bin: &NativeBinaryIdentity,
    py_file: Option<&std::fs::File>,
    py_edges: Option<&ElfFileEdges>,
    cached_python_elf: Option<&PythonElfCacheEntry>,
    py_ver: (u32, u32, u32),
    py_ver_str: &str,
    base_prefix: &Utf8Path,
    base_lib_dir: &Utf8Path,
) -> Option<(
    ResolvedBaseInterp,
    BTreeMap<String, PrecomputedDirFingerprint>,
    Option<PythonElfLiveInfo>,
)> {
    if pure_rust_elf_disabled(env) {
        return None;
    }
    let zip_path = base_prefix
        .join("lib")
        .join(format!("python{}{}.zip", py_ver.0, py_ver.1));
    match std::fs::symlink_metadata(zip_path.as_std_path()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return None,
    }
    // On a cold ELF miss (`cached_python_elf.is_none()`), pre-parse ELF64
    // headers + `.dynamic` purely from `py_edges` (0 syscalls) and issue
    // page-tight `POSIX_FADV_WILLNEED` for all Wave-1 spans BEFORE walking
    // `lib/pythonX.Y` (199 entries), `lib-dynload`, `patchlevel.h`, and
    // `_sysconfigdata`, overlapping disk reads with directory scans.
    let preparsed_elf = if cached_python_elf.is_none()
        && let (Some(f), Some(edges)) = (py_file, py_edges)
        && let Some(pre) = preparse_elf64_from_edges(edges)
    {
        prefetch_elf64_wave1(f, Some(edges), &pre);
        Some(pre)
    } else {
        None
    };
    let lib_dynload = base_lib_dir.join("lib-dynload");
    let (base_lib_fp, sysconfigdata) = scan_clean_stdlib_dir(base_lib_dir, false, true)?;
    let sysconfigdata_path = sysconfigdata?;
    let (lib_dynload_fp, _) = scan_clean_stdlib_dir(&lib_dynload, true, false)?;

    let patchlevel_path = base_prefix
        .join("include")
        .join(format!("python{}.{}", py_ver.0, py_ver.1))
        .join("patchlevel.h");

    // Fast path: stat-validated XDG `python-elf-v1` hit skips reading
    // `patchlevel.h`, `_sysconfigdata`, and `python3.14` completely (0 ELF pages).
    let (libs, live_info) = if let Some(entry) = cached_python_elf
        && let Some(now) = current_unix_time()
        && let Some(cached_libs) = python_elf_entry_matches_live(
            entry,
            py_bin,
            py_edges,
            py_ver,
            patchlevel_path.as_std_path(),
            &sysconfigdata_path,
            now,
        ) {
        (cached_libs.to_owned(), None)
    } else {
        let (pl_path, pl_stat) = verify_patchlevel_header_stat(base_prefix, py_ver, py_ver_str)?;
        let sc_stat = verify_linux_sysconfigdata_file_stat(&sysconfigdata_path, py_ver)?;
        let owned_file_and_edges: Option<(std::fs::File, ElfFileEdges)>;
        let (file_ref, edges_ref) = match (py_file, py_edges) {
            (Some(f), e) => (f, e),
            (None, _) => {
                let (live_id, f, e) = native_binary_identity_file_and_edges_resolved(
                    Path::new(&py_bin.canonical_path),
                    PathBuf::from(&py_bin.canonical_path),
                )?;
                if live_id.edge_sha256 != py_bin.edge_sha256 || live_id.stat != py_bin.stat {
                    return None;
                }
                owned_file_and_edges = Some((f, e));
                let (f_ref, e_ref) = owned_file_and_edges.as_ref()?;
                (f_ref, Some(e_ref))
            }
        };
        let libs = extract_elf64_static_builtin_libs_from_file_with_edges_and_preparsed(
            file_ref,
            edges_ref,
            py_ver,
            preparsed_elf,
        )?;
        let head_sha256 = if let Some(edges) = edges_ref {
            Some(sha256_bytes_hex(&edges.head))
        } else {
            use std::os::unix::fs::FileExt as _;
            let flen = file_ref.metadata().ok().map(|m| m.len()).unwrap_or(0);
            let take = 4096usize.min(usize::try_from(flen).unwrap_or(0));
            let mut head = vec![0u8; take];
            file_ref
                .read_exact_at(&mut head, 0)
                .ok()
                .map(|()| sha256_bytes_hex(&head))
        };
        let live = head_sha256
            .zip(sysconfigdata_path.to_str())
            .zip(pl_path.to_str())
            .map(|((head_sha256, sc_str), pl_str)| PythonElfLiveInfo {
                py_ver,
                elf_libs: libs.clone(),
                head_sha256,
                sysconfigdata_path: sc_str.to_owned(),
                sysconfigdata_stat: sc_stat,
                patchlevel_path: pl_str.to_owned(),
                patchlevel_stat: pl_stat,
            });
        (libs, live)
    };

    let mut precomputed_fps = BTreeMap::new();
    precomputed_fps.insert(base_lib_dir.as_str().to_owned(), base_lib_fp);
    precomputed_fps.insert(lib_dynload.as_str().to_owned(), lib_dynload_fp);
    Some((
        ResolvedBaseInterp {
            python: py_ver_str.to_owned(),
            implementation: "cpython".to_owned(),
            libs,
            base_prefix: base_prefix.as_str().to_owned(),
            cache_tag: format!("cpython-{}{}", py_ver.0, py_ver.1),
            executable: py_bin.canonical_path.clone(),
            base_sys_path: vec![
                PytestSysPathDep {
                    path: zip_path.as_str().to_owned(),
                    kind: "absent".to_owned(),
                },
                PytestSysPathDep {
                    path: base_lib_dir.as_str().to_owned(),
                    kind: "dir".to_owned(),
                },
                PytestSysPathDep {
                    path: lib_dynload.as_str().to_owned(),
                    kind: "dir".to_owned(),
                },
            ],
            ext_files: Vec::new(),
        },
        precomputed_fps,
        live_info,
    ))
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn inspect_linux_elf_base_interp(
    _env: &ChildEnv,
    _py_bin: &NativeBinaryIdentity,
    _py_file: Option<&std::fs::File>,
    _py_edges: Option<&ElfFileEdges>,
    _cached_python_elf: Option<&PythonElfCacheEntry>,
    _py_ver: (u32, u32, u32),
    _py_ver_str: &str,
    _base_prefix: &Utf8Path,
    _base_lib_dir: &Utf8Path,
) -> Option<(
    ResolvedBaseInterp,
    BTreeMap<String, PrecomputedDirFingerprint>,
    Option<PythonElfLiveInfo>,
)> {
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DirectVenvCacheEntry {
    stop_root: String,
    uv_canonical_path: String,
    uv_stat: StatFingerprint,
    venv_raw_path: String,
    canon_venv: String,
    bin_dir: String,
    py_exe: String,
    py_exe_canonical_path: String,
    py_exe_stat: StatFingerprint,
    pytest_script: String,
    pytest_script_stat: Option<StatFingerprint>,
    pyvenv_cfg_stat: StatFingerprint,
    #[serde(default)]
    pyvenv_home: String,
    #[serde(default)]
    base_lib_dir: Option<String>,
    pyproject_stat: StatFingerprint,
    uv_lock_stat: StatFingerprint,
    optional_paths: OptionalPathStats,
    lib_dir_path: String,
    lib_dir_stat: StatFingerprint,
    site_packages_path: String,
    site_packages_stat: StatFingerprint,
    site_child_stats: Vec<(String, StatFingerprint)>,
    expected_dists: BTreeMap<String, Vec<String>>,
}

fn direct_venv_cache_key(
    project_dir: &Utf8Path,
    uv: &OsStr,
    env: &ChildEnv,
    require_pytest_script: bool,
) -> Option<String> {
    if !cfg!(unix) || probe_cache_disabled(env, "VCI_PYTEST_PROBE_CACHE") {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"vci-pytest-direct-venv-v2\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(project_dir.as_str().as_bytes());
    h.update(b"\0");
    h.update([u8::from(require_pytest_script)]);
    h.update(b"\0");
    let uv_bytes = os_bytes(uv);
    h.update((uv_bytes.len() as u64).to_le_bytes());
    h.update(&uv_bytes);
    h.update(b"\0");
    hash_env_matching(&mut h, env, |k| {
        matches!(
            k,
            "PATH"
                | "HOME"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "VIRTUAL_ENV"
                | "CONDA_PREFIX"
                | "CONDA_DEFAULT_ENV"
        ) || (k.starts_with("UV_") && !matches!(k, "UV_ENV_FILE" | "UV_NO_ENV_FILE"))
    });
    Some(hex::encode(h.finalize()))
}

fn collect_direct_venv_optional_paths_with_git(
    project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    env: &ChildEnv,
    config_dir_lookup: Option<ConfigDirLookup<'_>>,
    known_user_uv_config_absent: bool,
) -> Option<(String, OptionalPathStats)> {
    let mut out: OptionalPathStats = Vec::new();
    let push_optional = |out: &mut OptionalPathStats, path: &Path| -> Option<()> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => None,
            Ok(m) => {
                let st = stat_fingerprint_from_meta(&m);
                out.push((path.to_string_lossy().into_owned(), Some(st)));
                Some(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                out.push((path.to_string_lossy().into_owned(), None));
                Some(())
            }
            Err(_) => None,
        }
    };

    let stop_root = git_repo.map(|g| g.root.as_path()).unwrap_or(project_dir);
    for dir in project_dir.ancestors() {
        let dir_pres = config_dir_lookup.and_then(|f| f(dir));
        for name in ["uv.toml", ".python-versions", ".python-version"] {
            let p = dir.join(name);
            if dir_pres.is_some_and(|pres| pres.get(name).is_none()) {
                out.push((p.to_string(), None));
            } else {
                push_optional(&mut out, p.as_std_path())?;
            }
        }
        if dir == stop_root {
            break;
        }
    }
    if let Some(xdg) = env_var(env, "XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(xdg).join("uv").join("uv.toml");
        if known_user_uv_config_absent {
            out.push((p.to_string_lossy().into_owned(), None));
        } else {
            push_optional(&mut out, &p)?;
        }
    }
    if let Some(home) = env_var(env, "HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(home)
            .join(".config")
            .join("uv")
            .join("uv.toml");
        if known_user_uv_config_absent {
            out.push((p.to_string_lossy().into_owned(), None));
        } else {
            push_optional(&mut out, &p)?;
        }
    }
    Some((stop_root.as_str().to_owned(), out))
}

#[cfg(test)]
fn read_direct_venv_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    uv: &OsStr,
    env: &ChildEnv,
    require_pytest_script: bool,
) -> Option<VerifiedDirectVenv> {
    let git_repo = find_git_repo(project_dir);
    read_direct_venv_cache_with_git(
        dirs,
        key,
        project_dir,
        git_repo.as_ref(),
        uv,
        env,
        require_pytest_script,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_direct_venv_cache_with_git(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    uv: &OsStr,
    env: &ChildEnv,
    require_pytest_script: bool,
    canon_cache: Option<&CanonCache>,
    uv_paths_resolver: Option<&dyn Fn() -> Option<(PathBuf, PathBuf)>>,
) -> Option<VerifiedDirectVenv> {
    if !cfg!(unix) {
        return None;
    }
    let entry: DirectVenvCacheEntry = read_checked_cache(dirs, key)?;
    let cur_stop = git_repo.map(|g| g.root.as_path()).unwrap_or(project_dir);
    if cur_stop.as_str() != entry.stop_root {
        return None;
    }

    let (uv_resolved, uv_canon) = match uv_paths_resolver {
        Some(f) => f()?,
        None => {
            let r = resolve_executable_path(uv, env)?;
            let c = canonicalize_cached(canon_cache, &r).ok()?;
            (r, c)
        }
    };
    if looks_like_shim_path(&uv_resolved, &uv_canon)
        || uv_canon.to_string_lossy() != entry.uv_canonical_path
        || stat_fingerprint(&uv_canon).as_ref() != Some(&entry.uv_stat)
    {
        return None;
    }

    let venv_canon = canonicalize_cached(canon_cache, Path::new(&entry.venv_raw_path)).ok()?;
    if venv_canon.to_string_lossy() != entry.canon_venv {
        return None;
    }

    let py_exe_path = Path::new(&entry.py_exe);
    let py_canon = canonicalize_cached(canon_cache, py_exe_path).ok()?;
    if looks_like_shim_path(py_exe_path, &py_canon)
        || py_canon.to_string_lossy() != entry.py_exe_canonical_path
        || stat_fingerprint(&py_canon).as_ref() != Some(&entry.py_exe_stat)
    {
        return None;
    }

    if require_pytest_script {
        let exp = entry.pytest_script_stat.as_ref()?;
        if stat_non_symlink(Path::new(&entry.pytest_script)).as_ref() != Some(exp) {
            return None;
        }
    }

    if stat_non_symlink(
        Utf8Path::new(&entry.canon_venv)
            .join("pyvenv.cfg")
            .as_std_path(),
    )
    .as_ref()
        != Some(&entry.pyvenv_cfg_stat)
    {
        return None;
    }
    if stat_non_symlink(project_dir.join("pyproject.toml").as_std_path()).as_ref()
        != Some(&entry.pyproject_stat)
    {
        return None;
    }
    if stat_non_symlink(project_dir.join("uv.lock").as_std_path()).as_ref()
        != Some(&entry.uv_lock_stat)
    {
        return None;
    }

    for (path, expected) in &entry.optional_paths {
        let p = Path::new(path);
        match expected {
            None => match std::fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return None,
            },
            Some(exp) => {
                if stat_non_symlink(p).as_ref() != Some(exp) {
                    return None;
                }
            }
        }
    }

    if non_empty_env(env, "UV_PYTHON_PREFERENCE")
        && (entry.pyvenv_home.is_empty()
            || !python_preference_matches_home(env, &entry.pyvenv_home, canon_cache))
    {
        return None;
    }

    if stat_non_symlink(Path::new(&entry.lib_dir_path)).as_ref() != Some(&entry.lib_dir_stat) {
        return None;
    }
    if stat_non_symlink(Path::new(&entry.site_packages_path)).as_ref()
        != Some(&entry.site_packages_stat)
    {
        return None;
    }
    for (p, exp) in &entry.site_child_stats {
        if stat_non_symlink(Path::new(p)).as_ref() != Some(exp) {
            return None;
        }
    }

    Some(VerifiedDirectVenv {
        canon_venv: Utf8PathBuf::from(entry.canon_venv),
        bin_dir: Utf8PathBuf::from(entry.bin_dir),
        py_exe: Utf8PathBuf::from(entry.py_exe),
        pytest_script: Utf8PathBuf::from(entry.pytest_script),
        pyvenv_home: entry.pyvenv_home,
        site_packages: Utf8PathBuf::from(entry.site_packages_path),
        base_lib_dir: entry.base_lib_dir.map(Utf8PathBuf::from),
        expected_dists: entry.expected_dists,
    })
}

/// Validate a coalesced `direct_venv` payload embedded inside
/// `pytest-probe-stat-v1` with the exact same fail-closed invariants as
/// `read_direct_venv_cache_with_git`, eliminating the separate cold
/// `pytest-direct-venv-v1` XDG file write during `run_probe`.
#[allow(clippy::too_many_arguments)]
fn read_direct_venv_from_probe_stat_cache(
    stat_dirs: &[Utf8PathBuf],
    stat_key: &str,
    project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    uv: &OsStr,
    env: &ChildEnv,
    require_pytest_script: bool,
    canon_cache: Option<&CanonCache>,
    uv_paths_resolver: Option<&dyn Fn() -> Option<(PathBuf, PathBuf)>>,
) -> Option<VerifiedDirectVenv> {
    if !cfg!(unix) || stat_dirs.is_empty() {
        return None;
    }
    let entry: PytestStatCacheEntry = read_checked_cache(stat_dirs, stat_key)?;
    let meta = entry.direct_venv?;
    let cur_stop = git_repo.map(|g| g.root.as_path()).unwrap_or(project_dir);
    if cur_stop.as_str() != entry.stop_root {
        return None;
    }
    if stat_fingerprint(Path::new(&entry.content_cache_path)).as_ref()
        != Some(&entry.content_cache_stat)
    {
        return None;
    }

    let (uv_resolved, uv_canon) = match uv_paths_resolver {
        Some(f) => f()?,
        None => {
            let r = resolve_executable_path(uv, env)?;
            let c = canonicalize_cached(canon_cache, &r).ok()?;
            (r, c)
        }
    };
    if looks_like_shim_path(&uv_resolved, &uv_canon)
        || uv_canon.to_string_lossy() != entry.uv_canonical_path
        || stat_fingerprint(&uv_canon).as_ref() != Some(&entry.uv_stat)
    {
        return None;
    }

    let venv_canon = canonicalize_cached(canon_cache, Path::new(&meta.venv_raw_path)).ok()?;
    if venv_canon.to_string_lossy() != meta.canon_venv {
        return None;
    }

    let py_exe_path = Path::new(&meta.py_exe);
    let py_canon = canonicalize_cached(canon_cache, py_exe_path).ok()?;
    if looks_like_shim_path(py_exe_path, &py_canon)
        || py_canon.to_string_lossy() != entry.executable_canonical_path
        || stat_fingerprint(&py_canon).as_ref() != Some(&entry.executable_stat)
    {
        return None;
    }

    if require_pytest_script && !pytest_console_script_valid(Path::new(&meta.pytest_script)) {
        return None;
    }

    let expected_pyvenv_cfg = Utf8Path::new(&meta.canon_venv).join("pyvenv.cfg");
    let exp_pyvenv_stat = entry.pyvenv_cfg_stat.as_ref()?;
    if entry.pyvenv_cfg_path != expected_pyvenv_cfg.as_str()
        || stat_non_symlink(expected_pyvenv_cfg.as_std_path()).as_ref() != Some(exp_pyvenv_stat)
    {
        return None;
    }

    let pyproject_path = project_dir.join("pyproject.toml");
    let uv_lock_path = project_dir.join("uv.lock");
    let mut saw_pyproject = false;
    let mut saw_uv_lock = false;
    for (path, expected) in &entry.input_stats {
        let p = Path::new(path);
        match expected {
            None => match std::fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return None,
            },
            Some(exp) => {
                if stat_non_symlink(p).as_ref() != Some(exp) {
                    return None;
                }
                if path == pyproject_path.as_str() {
                    saw_pyproject = true;
                } else if path == uv_lock_path.as_str() {
                    saw_uv_lock = true;
                }
            }
        }
    }
    if !saw_pyproject || !saw_uv_lock {
        return None;
    }

    if non_empty_env(env, "UV_PYTHON_PREFERENCE")
        && (meta.pyvenv_home.is_empty()
            || !python_preference_matches_home(env, &meta.pyvenv_home, canon_cache))
    {
        return None;
    }

    if stat_non_symlink(Path::new(&meta.lib_dir_path)).as_ref() != Some(&meta.lib_dir_stat) {
        return None;
    }
    let sp_check = entry
        .sys_path_stats
        .iter()
        .find(|sc| sc.path == meta.site_packages_path)?;
    let exp_sp_stat = sp_check.dir_stat.as_ref()?;
    if stat_non_symlink(Path::new(&meta.site_packages_path)).as_ref() != Some(exp_sp_stat) {
        return None;
    }
    for (child_path, exp_child) in &sp_check.child_stats {
        if stat_non_symlink(Path::new(child_path)).as_ref() != Some(exp_child) {
            return None;
        }
    }

    let probe = parse_probe(&entry.probe_line).ok()?;
    Some(VerifiedDirectVenv {
        canon_venv: Utf8PathBuf::from(meta.canon_venv),
        bin_dir: Utf8PathBuf::from(meta.bin_dir),
        py_exe: Utf8PathBuf::from(meta.py_exe),
        pytest_script: Utf8PathBuf::from(meta.pytest_script),
        pyvenv_home: meta.pyvenv_home,
        site_packages: Utf8PathBuf::from(meta.site_packages_path),
        base_lib_dir: meta.base_lib_dir.map(Utf8PathBuf::from),
        expected_dists: probe.dists,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_direct_venv_cache_with_git(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    env: &ChildEnv,
    require_pytest_script: bool,
    py_ver: (u32, u32, u32),
    uv_bin: &NativeBinaryIdentity,
    py_bin: &NativeBinaryIdentity,
    verified: &VerifiedDirectVenv,
    precomputed_pyvenv_cfg_stat: Option<StatFingerprint>,
    precomputed_pyproject_stat: Option<StatFingerprint>,
    precomputed_uv_lock_stat: Option<StatFingerprint>,
    precomputed_optional_paths: Option<(String, OptionalPathStats)>,
    precomputed_lib_dir_stat: Option<StatFingerprint>,
    precomputed_site_packages_stat: Option<StatFingerprint>,
    precomputed_site_child_stats: Option<Vec<(String, StatFingerprint)>>,
    config_dir_lookup: Option<ConfigDirLookup<'_>>,
    known_user_uv_config_absent: bool,
) {
    if !cfg!(unix) {
        return;
    }
    let Some(now) = current_unix_time() else {
        return;
    };
    if !stat_is_stable_for_cache(&uv_bin.stat, now) || !stat_is_stable_for_cache(&py_bin.stat, now)
    {
        return;
    }
    let pytest_script_stat = if require_pytest_script {
        let Some(st) = stat_non_symlink(verified.pytest_script.as_std_path()) else {
            return;
        };
        if !stat_is_stable_for_cache(&st, now) {
            return;
        }
        Some(st)
    } else {
        None
    };
    let Some(pyvenv_cfg_stat) = precomputed_pyvenv_cfg_stat
        .or_else(|| stat_non_symlink(verified.canon_venv.join("pyvenv.cfg").as_std_path()))
    else {
        return;
    };
    let Some(pyproject_stat) = precomputed_pyproject_stat
        .or_else(|| stat_non_symlink(project_dir.join("pyproject.toml").as_std_path()))
    else {
        return;
    };
    let Some(uv_lock_stat) = precomputed_uv_lock_stat
        .or_else(|| stat_non_symlink(project_dir.join("uv.lock").as_std_path()))
    else {
        return;
    };
    if !stat_is_stable_for_cache(&pyvenv_cfg_stat, now)
        || !stat_is_stable_for_cache(&pyproject_stat, now)
        || !stat_is_stable_for_cache(&uv_lock_stat, now)
    {
        return;
    }
    let Some((stop_root, optional_paths)) = precomputed_optional_paths.or_else(|| {
        collect_direct_venv_optional_paths_with_git(
            project_dir,
            git_repo,
            env,
            config_dir_lookup,
            known_user_uv_config_absent,
        )
    }) else {
        return;
    };
    for (_, st) in &optional_paths {
        if let Some(st) = st
            && !stat_is_stable_for_cache(st, now)
        {
            return;
        }
    }

    let lib_dir = verified.canon_venv.join("lib");
    let expected_py = format!("python{}.{}", py_ver.0, py_ver.1);
    let site_packages = lib_dir.join(&expected_py).join("site-packages");
    let Some(lib_dir_stat) =
        precomputed_lib_dir_stat.or_else(|| stat_non_symlink(lib_dir.as_std_path()))
    else {
        return;
    };
    let Some(site_packages_stat) =
        precomputed_site_packages_stat.or_else(|| stat_non_symlink(site_packages.as_std_path()))
    else {
        return;
    };
    if !stat_is_stable_for_cache(&lib_dir_stat, now)
        || !stat_is_stable_for_cache(&site_packages_stat, now)
    {
        return;
    }

    let site_child_stats: Vec<(String, StatFingerprint)> = if let Some(pre) =
        precomputed_site_child_stats
    {
        if !pre.iter().all(|(_, st)| stat_is_stable_for_cache(st, now)) {
            return;
        }
        pre
    } else {
        let mut stats: Vec<(String, StatFingerprint)> = Vec::new();
        let Ok(rd) = std::fs::read_dir(&site_packages) else {
            return;
        };
        for ent in rd {
            let Ok(ent) = ent else {
                return;
            };
            let Some(name) = ent.file_name().to_str().map(str::to_owned) else {
                return;
            };
            if name == "_virtualenv.pth" {
                let p = ent.path();
                let Some(st) = stat_non_symlink(&p) else {
                    return;
                };
                if !stat_is_stable_for_cache(&st, now) {
                    return;
                }
                stats.push((p.to_string_lossy().into_owned(), st));
            } else if name.to_ascii_lowercase().ends_with(".dist-info") {
                let d = ent.path();
                let Some(dst) = stat_non_symlink(&d) else {
                    return;
                };
                let Some((meta, mst)) = find_dist_info_metadata_file(&d) else {
                    return;
                };
                if !stat_is_stable_for_cache(&dst, now) || !stat_is_stable_for_cache(&mst, now) {
                    return;
                }
                stats.push((d.to_string_lossy().into_owned(), dst));
                stats.push((meta.to_string_lossy().into_owned(), mst));
            }
        }
        stats.sort_by(|a, b| a.0.cmp(&b.0));
        stats
    };

    let entry = DirectVenvCacheEntry {
        stop_root,
        uv_canonical_path: uv_bin.canonical_path.clone(),
        uv_stat: uv_bin.stat.clone(),
        venv_raw_path: project_dir.join(".venv").as_str().to_owned(),
        canon_venv: verified.canon_venv.as_str().to_owned(),
        bin_dir: verified.bin_dir.as_str().to_owned(),
        py_exe: verified.py_exe.as_str().to_owned(),
        py_exe_canonical_path: py_bin.canonical_path.clone(),
        py_exe_stat: py_bin.stat.clone(),
        pytest_script: verified.pytest_script.as_str().to_owned(),
        pytest_script_stat,
        pyvenv_cfg_stat,
        pyvenv_home: verified.pyvenv_home.clone(),
        base_lib_dir: verified
            .base_lib_dir
            .as_ref()
            .map(|p| p.as_str().to_owned()),
        pyproject_stat,
        uv_lock_stat,
        optional_paths,
        lib_dir_path: lib_dir.as_str().to_owned(),
        lib_dir_stat,
        site_packages_path: site_packages.as_str().to_owned(),
        site_packages_stat,
        site_child_stats,
        expected_dists: verified.expected_dists.clone(),
    };
    write_checked_cache(dirs, key, &entry);
}

/// XDG-first external cache directory candidates for cross-clone portable
/// pytest probe caches, strictly outside the repository working tree:
/// 1. Explicit `$XDG_CACHE_HOME/vci/<bucket>` (when set and outside the tree),
///    OR `$HOME/.cache/vci/<bucket>` (`$LOCALAPPDATA/vci/<bucket>` on Windows)
///    when `XDG_CACHE_HOME` is unset or inside the working tree.
/// 2. `<git-common-dir>/vci/<bucket>` fallback (outside the tree, shared across
///    worktrees).
///
/// Unlike [`probe_cache_dirs`], user XDG cache always precedes `<git-common-dir>`
/// so fresh clones sharing `XDG_CACHE_HOME` (or default `$HOME/.cache`) hit
/// immediately without spawning Python.
fn pytest_xdg_cache_dirs_with_git(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    raw_git_repo: Option<&GitRepo>,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    ExternalCacheRoots::resolve(project_dir, raw_project_dir, git_repo, raw_git_repo, env)
        .xdg_first_dirs(bucket)
}

#[cfg(test)]
fn pytest_xdg_cache_dirs(
    project_dir: &Utf8Path,
    raw_project_dir: &Utf8Path,
    env: &ChildEnv,
    bucket: &str,
) -> Vec<Utf8PathBuf> {
    let git_repo = find_git_repo(project_dir);
    let raw_git_repo = if raw_project_dir != project_dir {
        find_git_repo(raw_project_dir)
    } else {
        None
    };
    pytest_xdg_cache_dirs_with_git(
        project_dir,
        raw_project_dir,
        git_repo.as_ref(),
        raw_git_repo.as_ref(),
        env,
        bucket,
    )
}

fn pyproject_has_uv_workspace_or_sources(doc: &toml::Value) -> bool {
    doc.get("tool")
        .and_then(|t| t.get("uv"))
        .is_some_and(|uv_tbl| uv_tbl.get("workspace").is_some() || uv_tbl.get("sources").is_some())
}

fn pyproject_table_has_uv_workspace_or_sources(doc: &toml::Table) -> bool {
    doc.get("tool")
        .and_then(|t| t.get("uv"))
        .is_some_and(|uv_tbl| uv_tbl.get("workspace").is_some() || uv_tbl.get("sources").is_some())
}

struct PreloadedProjectInputs {
    pyproject: Arc<toml::Table>,
    uv_lock_bytes: Option<Arc<Vec<u8>>>,
    python_version_bytes: Option<Vec<u8>>,
    direct_venv_config_clean: bool,
    pyproject_stat: Option<StatFingerprint>,
    uv_lock_stat: Option<StatFingerprint>,
    direct_venv_optional_paths: Option<(String, OptionalPathStats)>,
}

struct PytestProbeCacheKeys {
    portable_key: String,
    local_key: String,
    venv_root: Utf8PathBuf,
    stop_root: Utf8PathBuf,
    repo_roots: Vec<Utf8PathBuf>,
    allow_portable: bool,
    uv_bin: NativeBinaryIdentity,
    input_stats: Option<(String, OptionalPathStats)>,
    uv_config_clean: bool,
    preloaded_inputs: Option<PreloadedProjectInputs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum PortablePath {
    /// Path relative to the project's `.venv` root (`""` means `.venv` itself),
    /// using `/` separators.
    VenvRel(String),
    /// Absolute path strictly outside all repository/clone roots (or used for
    /// clone-scoped fallback entries).
    Abs(String),
}

fn is_safe_venv_rel(rel: &str) -> bool {
    if rel.is_empty() {
        return true;
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return false;
    }
    let p = Path::new(rel);
    let mut saw_normal = false;
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(seg) if !seg.is_empty() => saw_normal = true,
            _ => return false,
        }
    }
    saw_normal
}

impl PortablePath {
    fn resolve_checked(&self, venv_root: &Utf8Path, venv_is_real_dir: bool) -> Option<PathBuf> {
        match self {
            Self::VenvRel(rel) => {
                if !venv_is_real_dir || !is_safe_venv_rel(rel) {
                    return None;
                }
                let mut out = venv_root.as_std_path().to_path_buf();
                if !rel.is_empty() {
                    for seg in rel.split('/') {
                        out.push(seg);
                    }
                }
                Some(out)
            }
            Self::Abs(p) => {
                let path = Path::new(p);
                if !path.is_absolute() {
                    return None;
                }
                Some(path.to_path_buf())
            }
        }
    }
}

fn path_to_forward_rel(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => parts.push(seg.to_str()?),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn canon_path_inside_roots(canon_path: &Path, roots: &[Utf8PathBuf]) -> bool {
    roots
        .iter()
        .any(|r| canon_path.starts_with(r.as_std_path()))
}

fn path_inside_any_roots(path: &Path, roots: &[Utf8PathBuf]) -> bool {
    if let Some(u) = Utf8Path::from_path(path)
        && is_inside_any(u, roots)
    {
        return true;
    }
    if roots.iter().any(|r| path.starts_with(r.as_std_path())) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(path) {
        for r in roots {
            if canon.starts_with(r.as_std_path()) {
                return true;
            }
            if let Ok(cr) = std::fs::canonicalize(r.as_std_path())
                && canon.starts_with(&cr)
            {
                return true;
            }
        }
    }
    false
}

fn str_embeds_root(s: &str, root: &str) -> bool {
    let root = root.trim_end_matches(['/', '\\']);
    if root.is_empty() {
        return false;
    }
    let mut rest = s;
    while let Some(idx) = rest.find(root) {
        let before_ok = idx == 0
            || (!rest.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && !matches!(rest.as_bytes()[idx - 1], b'_' | b'-' | b'.'));
        let after_idx = idx + root.len();
        let after_ok = after_idx == rest.len()
            || matches!(
                rest.as_bytes()[after_idx],
                b'/' | b'\\'
                    | b'"'
                    | b'\''
                    | b':'
                    | b';'
                    | b','
                    | b')'
                    | b']'
                    | b'}'
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
            );
        if before_ok && after_ok {
            return true;
        }
        rest = &rest[idx + 1..];
    }
    false
}

fn str_embeds_any_root(s: &str, roots: &[Utf8PathBuf]) -> bool {
    roots.iter().any(|r| str_embeds_root(s, r.as_str()))
}

fn json_embeds_any_root(v: &Value, roots: &[Utf8PathBuf]) -> bool {
    match v {
        Value::String(s) => str_embeds_any_root(s, roots),
        Value::Array(arr) => arr.iter().any(|x| json_embeds_any_root(x, roots)),
        Value::Object(map) => map
            .iter()
            .any(|(k, x)| str_embeds_any_root(k, roots) || json_embeds_any_root(x, roots)),
        _ => false,
    }
}

fn path_inside_prepared_roots(
    path: &Path,
    canon: Option<&Path>,
    repo_roots: &[Utf8PathBuf],
    canon_roots: &[PathBuf],
) -> bool {
    if repo_roots.iter().any(|r| path.starts_with(r.as_std_path())) {
        return true;
    }
    if let Some(c) = canon {
        if repo_roots.iter().any(|r| c.starts_with(r.as_std_path()))
            || canon_roots.iter().any(|cr| c.starts_with(cr))
        {
            return true;
        }
        return false;
    }
    if let Some(u) = Utf8Path::from_path(path)
        && let Some(resolved) = resolve_for_containment(u)
    {
        let rp = resolved.as_std_path();
        if repo_roots.iter().any(|r| rp.starts_with(r.as_std_path()))
            || canon_roots.iter().any(|cr| rp.starts_with(cr))
        {
            return true;
        }
    }
    false
}

/// Classify `raw_path` for cross-clone portable caching:
/// - Inside `venv_root` (when `venv_root` is a real non-symlink directory) ->
///   `Some(PortablePath::VenvRel(rel))`.
/// - Strictly outside all `repo_roots` -> `Some(PortablePath::Abs(raw_path))`.
/// - Inside any `repo_roots` outside `venv_root` (or a symlink escaping
///   `venv_root` when `!preserve_final_symlink`) -> `None` (fail closed).
#[allow(clippy::too_many_arguments)]
fn classify_portable_path_prepared(
    raw_path: &str,
    venv_root: &Utf8Path,
    venv_is_real_dir: bool,
    repo_roots: &[Utf8PathBuf],
    canon_roots: &[PathBuf],
    preserve_final_symlink: bool,
    known_canonical: bool,
    known_absent: bool,
    canon_cache: Option<&CanonCache>,
) -> Option<PortablePath> {
    let p = Path::new(raw_path);
    if !p.is_absolute() {
        return None;
    }

    let venv_std = venv_root.as_std_path();
    let mut cached_resolved: Option<Option<PathBuf>> = if known_canonical {
        Some(Some(p.to_path_buf()))
    } else {
        None
    };

    if venv_is_real_dir {
        if preserve_final_symlink {
            let logical_rel = if let Ok(rel) = p.strip_prefix(venv_std) {
                Some(rel.to_path_buf())
            } else if let (Some(parent), Some(fname)) = (p.parent(), p.file_name()) {
                canonicalize_cached(canon_cache, parent)
                    .ok()
                    .and_then(|cp| cp.strip_prefix(venv_std).ok().map(|r| r.join(fname)))
            } else {
                None
            };
            if let Some(rel) = logical_rel {
                let s = path_to_forward_rel(&rel)?;
                if is_safe_venv_rel(&s) {
                    return Some(PortablePath::VenvRel(s));
                }
                return None;
            }
        } else {
            let resolved: Option<PathBuf> = if known_canonical {
                Some(p.to_path_buf())
            } else if known_absent {
                Utf8Path::from_path(p)
                    .and_then(resolve_for_containment)
                    .map(Utf8PathBuf::into_std_path_buf)
            } else {
                canonicalize_cached(canon_cache, p).ok().or_else(|| {
                    Utf8Path::from_path(p)
                        .and_then(resolve_for_containment)
                        .map(Utf8PathBuf::into_std_path_buf)
                })
            };
            let candidate_in_venv = if let Some(ref c) = resolved {
                c.strip_prefix(venv_std).ok().map(Path::to_path_buf)
            } else {
                p.strip_prefix(venv_std).ok().map(Path::to_path_buf)
            };
            cached_resolved = Some(resolved);
            if let Some(rel) = candidate_in_venv {
                let s = path_to_forward_rel(&rel)?;
                if is_safe_venv_rel(&s) {
                    return Some(PortablePath::VenvRel(s));
                }
                return None;
            }
            // Reject paths lexically inside `.venv` whose canonical target
            // escaped `.venv` (e.g. symlinked package/dir pointing outside).
            if p.starts_with(venv_std) {
                return None;
            }
        }
    }

    let resolved = match cached_resolved {
        Some(c) => c,
        None if known_absent => Utf8Path::from_path(p)
            .and_then(resolve_for_containment)
            .map(Utf8PathBuf::into_std_path_buf),
        None => canonicalize_cached(canon_cache, p).ok(),
    };
    if path_inside_prepared_roots(p, resolved.as_deref(), repo_roots, canon_roots) {
        return None;
    }
    if preserve_final_symlink
        && let Some(parent) = p.parent()
        && path_inside_prepared_roots(
            parent,
            canonicalize_cached(canon_cache, parent).ok().as_deref(),
            repo_roots,
            canon_roots,
        )
    {
        return None;
    }
    Some(PortablePath::Abs(raw_path.to_owned()))
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

fn stat_is_racy_at(st: &StatFingerprint, written_at_sec: i64) -> bool {
    st.mtime_sec >= written_at_sec
        || st.ctime_sec >= written_at_sec
        || (st.mtime_nsec == 0 && st.mtime_sec.saturating_add(1) >= written_at_sec)
        || (st.ctime_nsec == 0 && st.ctime_sec.saturating_add(1) >= written_at_sec)
}

fn pth_bytes_are_portable(
    dir: &Path,
    low: &str,
    bytes: &[u8],
    venv_root: &Utf8Path,
    repo_roots: &[Utf8PathBuf],
) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if low == "_virtualenv.pth" && text.trim() == "import _virtualenv" {
        return true;
    }
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("import ") || line.starts_with("import\t") {
            return false;
        }
        if str_embeds_any_root(line, repo_roots) {
            return false;
        }
        let p = Path::new(line);
        if p.is_absolute() {
            if path_inside_any_roots(p, repo_roots) {
                return false;
            }
        } else {
            let joined = dir.join(p);
            let Some(u) = Utf8Path::from_path(&joined) else {
                return false;
            };
            let Some(resolved) = resolve_for_containment(u) else {
                return false;
            };
            if !resolved.starts_with(venv_root) {
                return false;
            }
        }
    }
    true
}

fn direct_url_bytes_are_portable(bytes: &[u8], repo_roots: &[Utf8PathBuf]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let low_txt = text.to_ascii_lowercase();
    !low_txt.contains("file:")
        && !low_txt.contains("editable")
        && !str_embeds_any_root(text, repo_roots)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PytestProbeDeps {
    sys_path: Vec<PytestSysPathDep>,
    has_zip_path: bool,
    pyvenv_cfg: String,
    sys_executable: String,
    executable: String,
    ext_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct PytestSysPathDep {
    path: String,
    kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PytestExtFileCheck {
    path: PortablePath,
    stat: StatFingerprint,
    /// Populated only for `.venv`-relative shared libraries (cross-clone copy
    /// verification) or racy same-second `Abs` files so non-racy system `.so`
    /// files incur zero SHA-256 hashing on cold probes.
    sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PytestCacheEntry {
    portable: bool,
    written_at_sec: i64,
    probe_line: String,
    prefix_path: Option<PortablePath>,
    exec_prefix_path: Option<PortablePath>,
    pyvenv_cfg_path: Option<PortablePath>,
    pyvenv_cfg_sha256: Option<String>,
    #[serde(default)]
    pyvenv_cfg_stat: Option<StatFingerprint>,
    sys_executable: PortablePath,
    executable: NativeBinaryIdentity,
    sys_path_checks: Vec<PytestSysPathCheck>,
    ext_files: Vec<PytestExtFileCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PytestSysPathCheck {
    path: PortablePath,
    /// `None` means the path must be absent; `Some(hex)` is the SHA-256 digest
    /// from [`dir_dist_fingerprint`].
    dir_digest: Option<String>,
    /// Optional non-racy stat snapshot for fast validation when the exact same
    /// directory inode is reused across runs or clones (e.g. shared stdlib dirs
    /// or same-XDG `.venv`); falls back to [`dir_dist_fingerprint_and_stats`]
    /// on any stat mismatch.
    #[serde(default)]
    stat_check: Option<PytestSysPathStatCheck>,
}

/// Concrete absolute paths materialized from a validated [`PytestCacheEntry`]
/// for the current clone (used to populate the clone-local stat cache).
struct ResolvedPytestCacheEntry {
    probe_line: String,
    pyvenv_cfg_path: String,
    pyvenv_cfg_stat: Option<StatFingerprint>,
    sys_executable: String,
    executable: NativeBinaryIdentity,
    sys_path_checks: Vec<(String, bool)>,
    sys_path_stats: Option<Vec<PytestSysPathStatCheck>>,
    ext_files: Vec<(String, StatFingerprint)>,
}

fn is_real_pycache_dir(dir: &Path, name: &OsStr) -> bool {
    if name != OsStr::new("__pycache__") {
        return false;
    }
    std::fs::symlink_metadata(dir.join(name))
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn dir_dist_fingerprint_and_stats(dir: &Path) -> Option<(String, Option<PytestSysPathStatCheck>)> {
    dir_dist_fingerprint_and_stats_checked(dir, None)
}

/// Hash a `sys.path` directory's distributions/hooks and capture its stat
/// snapshot in a single `read_dir` pass. When `portable_ctx` is `Some((venv_root,
/// repo_roots))`, also verifies in the same pass that the directory contains no
/// editable/local hooks, symlinks, or clone-specific paths that would make a
/// portable cache entry unsafe across clones (returning `None` fail-closed).
fn dir_dist_fingerprint_and_stats_checked(
    dir: &Path,
    portable_ctx: Option<(&Utf8Path, &[Utf8PathBuf])>,
) -> Option<(String, Option<PytestSysPathStatCheck>)> {
    let dir_stat = stat_fingerprint(dir);
    let entries = std::fs::read_dir(dir).ok()?;
    let mut names: Vec<OsString> = Vec::new();
    for ent in entries {
        let ent = ent.ok()?;
        let name = ent.file_name();
        // Python bytecode caches created lazily by running python/pytest in
        // another clone (e.g., `site-packages/__pycache__` for `py.py`) never
        // change installed distributions, hooks, or interpreter probe outputs.
        // Only skip a real non-symlink `__pycache__` directory; symlinks or
        // regular files named `__pycache__` remain hashed fail-closed.
        if is_real_pycache_dir(dir, &name) {
            continue;
        }
        names.push(name);
    }
    names.sort();

    let mut h = Sha256::new();
    h.update(b"dir-v3\0");
    h.update((names.len() as u64).to_le_bytes());

    let mut stats_ok = dir_stat.is_some();
    let mut child_stats: Vec<(String, StatFingerprint)> = Vec::new();
    let push_meta_stat = |stats_ok: &mut bool,
                          child_stats: &mut Vec<(String, StatFingerprint)>,
                          p: &Path,
                          lmeta: &std::fs::Metadata| {
        if !*stats_ok {
            return;
        }
        if lmeta.file_type().is_symlink() {
            *stats_ok = false;
        } else {
            child_stats.push((
                p.to_string_lossy().into_owned(),
                stat_fingerprint_from_meta(lmeta),
            ));
        }
    };
    let push_stat =
        |stats_ok: &mut bool, child_stats: &mut Vec<(String, StatFingerprint)>, p: &Path| {
            if !*stats_ok {
                return;
            }
            if let Some(st) = stat_non_symlink(p) {
                child_stats.push((p.to_string_lossy().into_owned(), st));
            } else {
                *stats_ok = false;
            }
        };

    for name in names {
        let nb = os_bytes(&name);
        h.update((nb.len() as u64).to_le_bytes());
        h.update(&nb);
        h.update(b"\0");

        let low = name.to_string_lossy().to_ascii_lowercase();
        if low.ends_with(".pth")
            || low == "sitecustomize.py"
            || low == "usercustomize.py"
            || low.ends_with(".egg-link")
        {
            if portable_ctx.is_some()
                && (low == "sitecustomize.py"
                    || low == "usercustomize.py"
                    || low.ends_with(".egg-link"))
            {
                return None;
            }
            let full = dir.join(&name);
            if let Ok(lm) = std::fs::symlink_metadata(&full) {
                if lm.file_type().is_file() {
                    let bytes = std::fs::read(&full).ok()?;
                    if let Some((venv_root, repo_roots)) = portable_ctx
                        && low.ends_with(".pth")
                        && !pth_bytes_are_portable(dir, &low, &bytes, venv_root, repo_roots)
                    {
                        return None;
                    }
                    h.update(b"hook\0F");
                    h.update((bytes.len() as u64).to_le_bytes());
                    h.update(&bytes);
                    h.update(b"\0");
                    push_meta_stat(&mut stats_ok, &mut child_stats, &full, &lm);
                } else if lm.file_type().is_symlink() && full.is_file() {
                    let bytes = std::fs::read(&full).ok()?;
                    if let Some((venv_root, repo_roots)) = portable_ctx
                        && low.ends_with(".pth")
                        && !pth_bytes_are_portable(dir, &low, &bytes, venv_root, repo_roots)
                    {
                        return None;
                    }
                    h.update(b"hook\0F");
                    h.update((bytes.len() as u64).to_le_bytes());
                    h.update(&bytes);
                    h.update(b"\0");
                    stats_ok = false;
                } else if portable_ctx.is_some() && low.ends_with(".pth") {
                    return None;
                }
            } else if portable_ctx.is_some() && low.ends_with(".pth") {
                return None;
            }
        } else if low.ends_with(".dist-info") || low.ends_with(".egg-info") {
            let full = dir.join(&name);
            let Ok(lm) = std::fs::symlink_metadata(&full) else {
                if portable_ctx.is_some() {
                    return None;
                }
                continue;
            };
            if portable_ctx.is_some() && lm.file_type().is_symlink() {
                return None;
            }
            let is_dir = lm.file_type().is_dir() || (lm.file_type().is_symlink() && full.is_dir());
            if is_dir {
                push_meta_stat(&mut stats_ok, &mut child_stats, &full, &lm);
                let mut found: Option<(PathBuf, Option<std::fs::Metadata>)> = None;
                for leaf in ["METADATA", "PKG-INFO"] {
                    let cand = full.join(leaf);
                    if let Ok(cm) = std::fs::symlink_metadata(&cand) {
                        if cm.file_type().is_file() {
                            found = Some((cand, Some(cm)));
                            break;
                        } else if cm.file_type().is_symlink() && cand.is_file() {
                            found = Some((cand, None));
                            break;
                        }
                    }
                }
                if let Some((meta, maybe_cm)) = found {
                    hash_required_file(&mut h, "meta", &meta).ok()?;
                    match maybe_cm {
                        Some(cm) => {
                            push_meta_stat(&mut stats_ok, &mut child_stats, &meta, &cm);
                        }
                        None => stats_ok = false,
                    }
                } else {
                    h.update(b"nometa\0");
                }
                let direct_url = full.join("direct_url.json");
                match std::fs::read(&direct_url) {
                    Ok(bytes) => {
                        if let Some((_, repo_roots)) = portable_ctx
                            && !direct_url_bytes_are_portable(&bytes, repo_roots)
                        {
                            return None;
                        }
                        h.update(b"direct_url\0F");
                        h.update((bytes.len() as u64).to_le_bytes());
                        h.update(&bytes);
                        h.update(b"\0");
                        push_stat(&mut stats_ok, &mut child_stats, &direct_url);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        h.update(b"direct_url\0A\0");
                    }
                    Err(_) => return None,
                }
            } else if low.ends_with(".egg-info")
                && (lm.file_type().is_file() || (lm.file_type().is_symlink() && full.is_file()))
            {
                hash_required_file(&mut h, "eggfile", &full).ok()?;
                push_meta_stat(&mut stats_ok, &mut child_stats, &full, &lm);
            }
        } else if low.ends_with(".egg") {
            let full = dir.join(&name);
            if portable_ctx.is_some() {
                let Ok(lm) = std::fs::symlink_metadata(&full) else {
                    return None;
                };
                if lm.file_type().is_symlink() {
                    return None;
                }
            }
            if full.is_dir() {
                push_stat(&mut stats_ok, &mut child_stats, &full);
                let egg_info = full.join("EGG-INFO");
                let c1 = egg_info.join("PKG-INFO");
                if c1.is_file() {
                    hash_required_file(&mut h, "eggpkg", &c1).ok()?;
                    push_stat(&mut stats_ok, &mut child_stats, &egg_info);
                    push_stat(&mut stats_ok, &mut child_stats, &c1);
                } else if egg_info.is_file() {
                    hash_required_file(&mut h, "egginfo", &egg_info).ok()?;
                    push_stat(&mut stats_ok, &mut child_stats, &egg_info);
                } else {
                    if egg_info.is_dir() {
                        push_stat(&mut stats_ok, &mut child_stats, &egg_info);
                    }
                    h.update(b"noegg\0");
                }
            }
        }
    }

    let stat_check = if stats_ok {
        child_stats.sort_by(|a, b| a.0.cmp(&b.0));
        Some(PytestSysPathStatCheck {
            path: dir.to_string_lossy().into_owned(),
            dir_stat,
            child_stats,
        })
    } else {
        None
    };
    Some((hex::encode(h.finalize()), stat_check))
}

#[cfg(test)]
fn dir_dist_fingerprint(dir: &Path) -> Option<String> {
    dir_dist_fingerprint_and_stats(dir).map(|(digest, _)| digest)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PytestSysPathStatCheck {
    path: String,
    /// `None` means the path must be absent; `Some(stat)` checks the directory
    /// inode itself (invalidating on any entry added/removed/renamed inside).
    dir_stat: Option<StatFingerprint>,
    /// Stats of every hook/metadata file and `.dist-info`/`.egg-info`/`.egg`
    /// entry inside `path` that [`dir_dist_fingerprint_and_stats`] hashes.
    child_stats: Vec<(String, StatFingerprint)>,
}

fn sys_path_stat_check_is_stable(sc: &PytestSysPathStatCheck, now: (i64, u32)) -> bool {
    sc.dir_stat
        .as_ref()
        .is_none_or(|st| stat_is_stable_for_cache(st, now))
        && sc
            .child_stats
            .iter()
            .all(|(_, st)| stat_is_stable_for_cache(st, now))
}

fn verify_sys_path_stat_check(dir: &Path, sc: &PytestSysPathStatCheck) -> bool {
    let Some(exp_dir_stat) = sc.dir_stat.as_ref() else {
        return false;
    };
    if dir.to_string_lossy() != sc.path {
        return false;
    }
    if stat_fingerprint(dir).as_ref() != Some(exp_dir_stat) {
        return false;
    }
    for (child_path, exp_child_stat) in &sc.child_stats {
        if stat_non_symlink(Path::new(child_path)).as_ref() != Some(exp_child_stat) {
            return false;
        }
    }
    true
}

#[derive(Debug, Serialize, Deserialize)]
struct UvPythonDirCacheEntry {
    stop_root: String,
    uv_canonical_path: String,
    uv_stat: StatFingerprint,
    config_stats: Vec<(String, Option<StatFingerprint>)>,
    managed_dir: String,
}

#[cfg(test)]
fn read_uv_python_dir_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    uv: &OsStr,
    env: &ChildEnv,
) -> Option<String> {
    let git_repo = find_git_repo(project_dir);
    read_uv_python_dir_cache_with_git(
        dirs,
        key,
        project_dir,
        git_repo.as_ref(),
        uv,
        env,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_uv_python_dir_cache_with_git(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    uv: &OsStr,
    env: &ChildEnv,
    canon_cache: Option<&CanonCache>,
    uv_paths_resolver: Option<&dyn Fn() -> Option<(PathBuf, PathBuf)>>,
) -> Option<String> {
    if !cfg!(unix) {
        return None;
    }
    let entry: UvPythonDirCacheEntry = read_checked_cache(dirs, key)?;
    let cur_stop = git_repo.map(|g| g.root.as_path()).unwrap_or(project_dir);
    if cur_stop.as_str() != entry.stop_root {
        return None;
    }
    let (uv_resolved, uv_canon) = match uv_paths_resolver {
        Some(f) => f()?,
        None => {
            let r = resolve_executable_path(uv, env)?;
            let c = canonicalize_cached(canon_cache, &r).ok()?;
            (r, c)
        }
    };
    if looks_like_shim_path(&uv_resolved, &uv_canon) {
        return None;
    }
    if uv_canon.to_string_lossy() != entry.uv_canonical_path {
        return None;
    }
    if stat_fingerprint(&uv_canon).as_ref() != Some(&entry.uv_stat) {
        return None;
    }
    for (path, expected) in &entry.config_stats {
        let p = Path::new(path);
        match expected {
            None => match std::fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return None,
            },
            Some(exp) => {
                if stat_non_symlink(p).as_ref() != Some(exp) {
                    return None;
                }
            }
        }
    }
    Some(entry.managed_dir)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PytestStatDirectVenvMeta {
    venv_raw_path: String,
    canon_venv: String,
    bin_dir: String,
    py_exe: String,
    pytest_script: String,
    pyvenv_home: String,
    base_lib_dir: Option<String>,
    lib_dir_path: String,
    lib_dir_stat: StatFingerprint,
    site_packages_path: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PytestStatCacheEntry {
    stop_root: String,
    content_cache_path: String,
    content_cache_stat: StatFingerprint,
    uv_canonical_path: String,
    uv_stat: StatFingerprint,
    input_stats: Vec<(String, Option<StatFingerprint>)>,
    pyvenv_cfg_path: String,
    pyvenv_cfg_stat: Option<StatFingerprint>,
    sys_executable: String,
    executable_canonical_path: String,
    executable_stat: StatFingerprint,
    ext_files: Vec<(String, StatFingerprint)>,
    sys_path_stats: Vec<PytestSysPathStatCheck>,
    probe_line: String,
    #[serde(default)]
    uv_config_clean: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    direct_venv: Option<PytestStatDirectVenvMeta>,
}

fn current_unix_time() -> Option<(i64, u32)> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((i64::try_from(dur.as_secs()).ok()?, dur.subsec_nanos()))
}

/// Racy-timestamp guard for stat-keyed caching (modeled after racy-git):
/// refuse to trust a stat fingerprint when the file's latest mtime/ctime is
/// in the future or within the coarse kernel clock tick window of `now`
/// (20 ms on sub-second filesystems, 2 s on coarse 1-second filesystems).
fn stat_is_stable_for_cache(st: &StatFingerprint, now: (i64, u32)) -> bool {
    if !cfg!(unix) {
        return false;
    }
    let m = (st.mtime_sec, st.mtime_nsec);
    let c = (st.ctime_sec, st.ctime_nsec);
    let latest = if m >= c { m } else { c };
    if latest > now {
        return false;
    }
    if st.mtime_nsec == 0 && st.ctime_nsec == 0 {
        return now.0.saturating_sub(latest.0) >= 2;
    }
    let diff_sec = now.0.saturating_sub(latest.0);
    if diff_sec >= 1 {
        return true;
    }
    let diff_ns = now.1.saturating_sub(latest.1);
    diff_ns >= 20_000_000
}

fn stat_non_symlink(path: &Path) -> Option<StatFingerprint> {
    let lmeta = std::fs::symlink_metadata(path).ok()?;
    if lmeta.file_type().is_symlink() {
        return None;
    }
    Some(stat_fingerprint_from_meta(&lmeta))
}

/// Read all bytes from an already-opened regular file whose `meta.len()` was
/// just inspected, avoiding `std::fs::File::read_to_end`'s redundant internal
/// `fstat`/`statx` syscall.
#[cfg(unix)]
fn read_all_from_file(f: &mut std::fs::File, len_hint: u64) -> std::io::Result<Vec<u8>> {
    let expected = usize::try_from(len_hint)
        .ok()
        .filter(|&n| n > 0 && n <= 16 * 1024 * 1024);
    let init = expected.unwrap_or(0).saturating_add(1);
    let mut buf = vec![0u8; init];
    let mut filled = 0usize;
    loop {
        if filled == buf.len() {
            buf.resize(buf.len().saturating_add(8192), 0);
        }
        match f.read(&mut buf[filled..]) {
            Ok(0) => {
                buf.truncate(filled);
                return Ok(buf);
            }
            Ok(n) => {
                // On a regular file, requesting `expected + 1` bytes and
                // receiving exact `expected` bytes on the first read already
                // proves EOF without an extra `read(..., 1) = 0` syscall.
                if filled == 0 && expected == Some(n) {
                    buf.truncate(n);
                    return Ok(buf);
                }
                filled += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Read `path` and capture its non-symlink stat fingerprint in a single
/// `open` and `fstat` pair on Unix. If `path` is a symlink (`ELOOP`), falls
/// back to `std::fs::read` with `stat = None` so callers that still hash
/// symlinked inputs keep exact parity while failing closed on stat caching.
fn read_file_and_non_symlink_stat(
    path: &Path,
) -> std::io::Result<(Vec<u8>, Option<StatFingerprint>)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(mut f) => {
                let meta = f.metadata()?;
                if !meta.file_type().is_file() {
                    return Err(std::io::Error::other("not a regular file"));
                }
                let buf = read_all_from_file(&mut f, meta.len())?;
                Ok((buf, Some(stat_fingerprint_from_meta(&meta))))
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                let bytes = std::fs::read(path)?;
                Ok((bytes, None))
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let bytes = std::fs::read(path)?;
        let st = stat_non_symlink(path);
        Ok((bytes, st))
    }
}

/// Read a strictly non-symlink regular file and its stat fingerprint in a
/// single `open(O_NOFOLLOW)` + `fstat` pair on Unix. Returns `Ok(None)` when
/// absent (`NotFound`), `Err(())` on symlinks, non-regular files, or I/O errors.
fn read_non_symlink_file_and_stat(path: &Path) -> Result<Option<(Vec<u8>, StatFingerprint)>, ()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(mut f) => {
                let meta = f.metadata().map_err(|_| ())?;
                if !meta.file_type().is_file() {
                    return Err(());
                }
                let buf = read_all_from_file(&mut f, meta.len()).map_err(|_| ())?;
                Ok(Some((buf, stat_fingerprint_from_meta(&meta))))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_file() => {
                let bytes = std::fs::read(path).map_err(|_| ())?;
                Ok(Some((bytes, stat_fingerprint_from_meta(&m))))
            }
            Ok(_) => Err(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(()),
        }
    }
}

/// Capture stat checks for a `sys.path` directory equivalent in invalidation
/// coverage to [`dir_dist_fingerprint`]: the directory's own stat (catches any
/// child add/remove/rename) plus stats of every `.pth`, `sitecustomize.py`,
/// `usercustomize.py`, `.dist-info`/`.egg-info`/`.egg` entry and its metadata
/// file. Bails out (`None`) on any symlinked metadata/hook entry so callers
/// fall back cleanly to content hashing.
fn dir_dist_stat_check(dir: &Path) -> Option<PytestSysPathStatCheck> {
    let dir_stat = stat_fingerprint(dir)?;
    let entries = std::fs::read_dir(dir).ok()?;
    let mut child_stats: Vec<(String, StatFingerprint)> = Vec::new();
    let mut push_lmeta = |p: &Path, lmeta: &std::fs::Metadata| -> Option<()> {
        if lmeta.file_type().is_symlink() {
            return None;
        }
        child_stats.push((
            p.to_string_lossy().into_owned(),
            stat_fingerprint_from_meta(lmeta),
        ));
        Some(())
    };
    for ent in entries {
        let ent = ent.ok()?;
        let name = ent.file_name();
        let low = name.to_string_lossy().to_ascii_lowercase();
        let full = dir.join(&name);
        if low.ends_with(".pth")
            || low == "sitecustomize.py"
            || low == "usercustomize.py"
            || low.ends_with(".egg-link")
        {
            if let Ok(lm) = std::fs::symlink_metadata(&full) {
                if lm.file_type().is_symlink() {
                    if full.is_file() {
                        return None;
                    }
                } else if lm.file_type().is_file() {
                    push_lmeta(&full, &lm)?;
                }
            }
        } else if low.ends_with(".dist-info") || low.ends_with(".egg-info") {
            if let Ok(lm) = std::fs::symlink_metadata(&full) {
                if lm.file_type().is_symlink() {
                    if full.is_dir() || (low.ends_with(".egg-info") && full.is_file()) {
                        return None;
                    }
                } else if lm.file_type().is_dir() {
                    push_lmeta(&full, &lm)?;
                    for leaf in ["METADATA", "PKG-INFO"] {
                        let cand = full.join(leaf);
                        if let Ok(cm) = std::fs::symlink_metadata(&cand) {
                            if cm.file_type().is_symlink() {
                                if cand.is_file() {
                                    return None;
                                }
                            } else if cm.file_type().is_file() {
                                push_lmeta(&cand, &cm)?;
                                break;
                            }
                        }
                    }
                    let direct_url = full.join("direct_url.json");
                    if let Ok(dm) = std::fs::symlink_metadata(&direct_url) {
                        if dm.file_type().is_symlink() {
                            if direct_url.is_file() {
                                return None;
                            }
                        } else if dm.file_type().is_file() {
                            push_lmeta(&direct_url, &dm)?;
                        }
                    }
                } else if lm.file_type().is_file() && low.ends_with(".egg-info") {
                    push_lmeta(&full, &lm)?;
                }
            }
        } else if low.ends_with(".egg")
            && let Ok(lm) = std::fs::symlink_metadata(&full)
        {
            if lm.file_type().is_symlink() {
                if full.is_dir() {
                    return None;
                }
            } else if lm.file_type().is_dir() {
                push_lmeta(&full, &lm)?;
                let egg_info = full.join("EGG-INFO");
                if let Ok(em) = std::fs::symlink_metadata(&egg_info) {
                    if em.file_type().is_symlink() {
                        if egg_info.is_dir() || egg_info.is_file() {
                            return None;
                        }
                    } else if em.file_type().is_dir() {
                        push_lmeta(&egg_info, &em)?;
                        let pkg = egg_info.join("PKG-INFO");
                        if let Ok(pm) = std::fs::symlink_metadata(&pkg) {
                            if pm.file_type().is_symlink() {
                                if pkg.is_file() {
                                    return None;
                                }
                            } else if pm.file_type().is_file() {
                                push_lmeta(&pkg, &pm)?;
                            }
                        }
                    } else if em.file_type().is_file() {
                        push_lmeta(&egg_info, &em)?;
                    }
                }
            }
        }
    }
    child_stats.sort_by(|a, b| a.0.cmp(&b.0));
    Some(PytestSysPathStatCheck {
        path: dir.to_string_lossy().into_owned(),
        dir_stat: Some(dir_stat),
        child_stats,
    })
}

#[cfg(test)]
fn read_pytest_probe_stat_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    uv: &OsStr,
    env: &ChildEnv,
) -> Option<EnvProbe> {
    let git_repo = find_git_repo(project_dir);
    read_pytest_probe_stat_cache_with_git(
        dirs,
        key,
        project_dir,
        git_repo.as_ref(),
        uv,
        env,
        None,
        None,
    )
    .map(|(probe, _)| probe)
}

type UvPathsWithStatResolver<'a> =
    &'a dyn Fn() -> Option<(PathBuf, PathBuf, Option<StatFingerprint>)>;

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn read_pytest_probe_stat_cache_with_git(
    dirs: &[Utf8PathBuf],
    key: &str,
    project_dir: &Utf8Path,
    git_repo: Option<&GitRepo>,
    uv: &OsStr,
    env: &ChildEnv,
    canon_cache: Option<&CanonCache>,
    uv_paths_resolver: Option<&dyn Fn() -> Option<(PathBuf, PathBuf)>>,
) -> Option<(EnvProbe, bool)> {
    let stop_root = git_repo.map(|g| g.root.as_path()).unwrap_or(project_dir);
    let wrapped = uv_paths_resolver.map(|f| move || f().map(|(r, c)| (r, c, None)));
    read_pytest_probe_stat_cache_with_stop_root(
        dirs,
        key,
        stop_root,
        uv,
        env,
        canon_cache,
        wrapped.as_ref().map(|f| f as UvPathsWithStatResolver<'_>),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_pytest_probe_stat_cache_with_stop_root(
    dirs: &[Utf8PathBuf],
    key: &str,
    cur_stop: &Utf8Path,
    uv: &OsStr,
    env: &ChildEnv,
    canon_cache: Option<&CanonCache>,
    uv_paths_resolver: Option<UvPathsWithStatResolver<'_>>,
    dir_presences: Option<&HashMap<Utf8PathBuf, ConfigDirPresence>>,
) -> Option<(EnvProbe, bool)> {
    if !cfg!(unix) {
        return None;
    }
    let entry: PytestStatCacheEntry = read_checked_cache(dirs, key)?;
    if cur_stop.as_str() != entry.stop_root {
        return None;
    }

    // Ensure the underlying content-keyed cache file is still intact and unmodified.
    if stat_fingerprint(Path::new(&entry.content_cache_path)).as_ref()
        != Some(&entry.content_cache_stat)
    {
        return None;
    }

    // Verify `uv` resolves to the exact same canonical binary and stat without
    // reading 8 KiB of the binary on every warm plan.
    let (uv_resolved, uv_canon, uv_leaf_stat) = match uv_paths_resolver {
        Some(f) => f()?,
        None => {
            let r = resolve_executable_path(uv, env)?;
            let (c, st) = canonicalize_with_leaf_stat_cached(canon_cache, &r).ok()?;
            (r, c, st)
        }
    };
    if looks_like_shim_path(&uv_resolved, &uv_canon) {
        return None;
    }
    if uv_canon.to_string_lossy() != entry.uv_canonical_path {
        return None;
    }
    let live_uv_stat = uv_leaf_stat.or_else(|| stat_fingerprint(&uv_canon));
    if live_uv_stat.as_ref() != Some(&entry.uv_stat) {
        return None;
    }

    // Verify every probe input file (`pyproject.toml`, `uv.lock`, `.python-version`,
    // `uv.toml`, etc.) matches its recorded presence/stat fingerprint.
    // When `dir_presences` already freshly scanned the entry's parent directory
    // during this `run_probe`, tracked filenames proven absent there skip the
    // redundant ENOENT `statx`.
    for (path, expected) in &entry.input_stats {
        let p = Path::new(path);
        match expected {
            None => {
                if let Some(pres_map) = dir_presences
                    && let Some(utf8_p) = Utf8Path::from_path(p)
                    && let (Some(parent), Some(fname)) = (utf8_p.parent(), utf8_p.file_name())
                    && ConfigDirPresence::slot(fname).is_some()
                    && let Some(pres) = pres_map.get(parent)
                    && pres.get(fname).is_none()
                {
                    continue;
                }
                match std::fs::symlink_metadata(p) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return None,
                }
            }
            Some(exp) => {
                if stat_non_symlink(p).as_ref() != Some(exp) {
                    return None;
                }
            }
        }
    }

    // Verify `.venv/pyvenv.cfg` stat.
    if !entry.pyvenv_cfg_path.is_empty() {
        let exp = entry.pyvenv_cfg_stat.as_ref()?;
        if stat_non_symlink(Path::new(&entry.pyvenv_cfg_path)).as_ref() != Some(exp) {
            return None;
        }
    } else if entry.pyvenv_cfg_stat.is_some() {
        return None;
    }

    // Verify interpreter symlink/canonical path and binary stat.
    if entry.sys_executable.is_empty() {
        return None;
    }
    let py_orig = Path::new(&entry.sys_executable);
    let (py_canon, py_leaf_stat) = canonicalize_with_leaf_stat_cached(canon_cache, py_orig).ok()?;
    if looks_like_shim_path(py_orig, &py_canon) {
        return None;
    }
    if py_canon.to_string_lossy() != entry.executable_canonical_path {
        return None;
    }
    let live_py_stat = py_leaf_stat.or_else(|| stat_fingerprint(&py_canon));
    if live_py_stat.as_ref() != Some(&entry.executable_stat) {
        return None;
    }

    for (path, expected_stat) in &entry.ext_files {
        if stat_fingerprint(Path::new(path)).as_ref() != Some(expected_stat) {
            return None;
        }
    }

    for check in &entry.sys_path_stats {
        let p = Path::new(&check.path);
        match &check.dir_stat {
            None => match std::fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return None,
            },
            Some(exp_dir_stat) => {
                if stat_fingerprint(p).as_ref() != Some(exp_dir_stat) {
                    return None;
                }
                for (child_path, exp_child_stat) in &check.child_stats {
                    if stat_non_symlink(Path::new(child_path)).as_ref() != Some(exp_child_stat) {
                        return None;
                    }
                }
            }
        }
    }

    parse_probe(&entry.probe_line)
        .ok()
        .map(|probe| (probe, entry.uv_config_clean))
}

/// Canonical content digest for a virtualenv's `pyvenv.cfg`.
///
/// Parses `key = value` lines (PEP 405 format), ignores only the cosmetic
/// shell `prompt` key, and fails closed on non-UTF-8 bytes, malformed
/// non-empty lines, duplicate keys, or (when `portable` is true) any
/// non-`prompt` entry that embeds a clone-specific repository root path.
/// Any change to `home`, `version_info`, `python-version`,
/// `include-system-site-packages`, `uv`, `implementation`, `base-prefix`, etc.
/// changes the digest.
fn pyvenv_cfg_content_digest(
    path: &Path,
    portable: bool,
    repo_roots: &[Utf8PathBuf],
) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    pyvenv_cfg_content_digest_bytes(&bytes, portable, repo_roots)
}

fn pyvenv_cfg_content_digest_bytes(
    bytes: &[u8],
    portable: bool,
    repo_roots: &[Utf8PathBuf],
) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let val = v.trim().to_owned();
        if key == "prompt" {
            continue;
        }
        if portable
            && (str_embeds_any_root(&key, repo_roots) || str_embeds_any_root(&val, repo_roots))
        {
            return None;
        }
        entries.push((key, val));
    }
    entries.sort();
    if entries.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    let mut h = Sha256::new();
    h.update(b"pyvenv-cfg-v1\0");
    h.update((entries.len() as u64).to_le_bytes());
    for (k, v) in entries {
        h.update((k.len() as u64).to_le_bytes());
        h.update(k.as_bytes());
        h.update(b"=");
        h.update((v.len() as u64).to_le_bytes());
        h.update(v.as_bytes());
        h.update(b"\0");
    }
    Some(hex::encode(h.finalize()))
}

#[cfg(test)]
fn read_pytest_probe_cache_with_entry(
    dirs: &[Utf8PathBuf],
    key: &str,
    venv_root: &Utf8Path,
    require_portable: bool,
) -> Option<(EnvProbe, ResolvedPytestCacheEntry, Utf8PathBuf)> {
    read_pytest_probe_cache_with_entry_and_canon(dirs, key, venv_root, require_portable, None)
}

fn read_pytest_probe_cache_with_entry_and_canon(
    dirs: &[Utf8PathBuf],
    key: &str,
    venv_root: &Utf8Path,
    require_portable: bool,
    canon_cache: Option<&CanonCache>,
) -> Option<(EnvProbe, ResolvedPytestCacheEntry, Utf8PathBuf)> {
    let (entry, path): (PytestCacheEntry, Utf8PathBuf) = read_checked_cache_with_path(dirs, key)?;
    if require_portable && !entry.portable {
        return None;
    }
    let venv_is_real_dir =
        std::fs::symlink_metadata(venv_root.as_std_path()).is_ok_and(|m| m.file_type().is_dir());

    let (resolved_pyvenv_cfg, resolved_pyvenv_cfg_stat) = match &entry.pyvenv_cfg_path {
        Some(pp) => {
            let p = pp.resolve_checked(venv_root, venv_is_real_dir)?;
            let cur_stat = stat_non_symlink(&p);
            let fast_match = cur_stat.is_some()
                && entry.pyvenv_cfg_stat.is_some()
                && cur_stat == entry.pyvenv_cfg_stat
                && !stat_is_racy_at(cur_stat.as_ref().unwrap(), entry.written_at_sec);
            if !fast_match {
                let got = pyvenv_cfg_content_digest(&p, false, &[])?;
                if entry.pyvenv_cfg_sha256.as_deref() != Some(got.as_str()) {
                    return None;
                }
            }
            (p.to_string_lossy().into_owned(), cur_stat)
        }
        None => {
            if entry.pyvenv_cfg_sha256.is_some() {
                return None;
            }
            (String::new(), None)
        }
    };

    let exe_path = entry
        .sys_executable
        .resolve_checked(venv_root, venv_is_real_dir)?;
    let exe_fast_match = canonicalize_cached(canon_cache, &exe_path)
        .ok()
        .is_some_and(|canon| {
            !looks_like_shim_path(&exe_path, &canon)
                && canon.to_string_lossy() == entry.executable.canonical_path
                && stat_fingerprint(&canon).as_ref() == Some(&entry.executable.stat)
                && !stat_is_racy_at(&entry.executable.stat, entry.written_at_sec)
        });
    if !exe_fast_match && native_binary_identity_at(&exe_path).as_ref() != Some(&entry.executable) {
        return None;
    }
    let resolved_sys_exe = exe_path.to_string_lossy().into_owned();

    let mut resolved_ext_files = Vec::with_capacity(entry.ext_files.len());
    for ext in &entry.ext_files {
        let p = ext.path.resolve_checked(venv_root, venv_is_real_dir)?;
        let st = stat_fingerprint(&p)?;
        let racy = stat_is_racy_at(&st, entry.written_at_sec);
        match &ext.path {
            PortablePath::Abs(_) => {
                if st != ext.stat {
                    return None;
                }
                if racy {
                    let expected = ext.sha256.as_deref()?;
                    if sha256_file_hex(&p).as_deref() != Some(expected) {
                        return None;
                    }
                }
            }
            PortablePath::VenvRel(_) => {
                if st != ext.stat || racy {
                    let expected = ext.sha256.as_deref()?;
                    if sha256_file_hex(&p).as_deref() != Some(expected) {
                        return None;
                    }
                }
            }
        }
        resolved_ext_files.push((p.to_string_lossy().into_owned(), st));
    }

    let mut resolved_sys_path = Vec::with_capacity(entry.sys_path_checks.len());
    let mut resolved_sys_path_stats: Option<Vec<PytestSysPathStatCheck>> =
        Some(Vec::with_capacity(entry.sys_path_checks.len()));
    for check in &entry.sys_path_checks {
        let p = check.path.resolve_checked(venv_root, venv_is_real_dir)?;
        let p_str = p.to_string_lossy().into_owned();
        match check.dir_digest.as_deref() {
            None => {
                match std::fs::symlink_metadata(&p) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return None,
                }
                if let Some(ref mut stats) = resolved_sys_path_stats {
                    stats.push(PytestSysPathStatCheck {
                        path: p_str.clone(),
                        dir_stat: None,
                        child_stats: Vec::new(),
                    });
                }
            }
            Some(expected) => {
                if let Some(ref sc) = check.stat_check
                    && verify_sys_path_stat_check(&p, sc)
                {
                    if let Some(ref mut stats) = resolved_sys_path_stats {
                        stats.push(sc.clone());
                    }
                } else {
                    let (got_digest, maybe_sc) = dir_dist_fingerprint_and_stats(&p)?;
                    if got_digest != expected {
                        return None;
                    }
                    match (resolved_sys_path_stats.as_mut(), maybe_sc) {
                        (Some(stats), Some(sc)) => stats.push(sc),
                        _ => resolved_sys_path_stats = None,
                    }
                }
            }
        }
        resolved_sys_path.push((p_str, check.dir_digest.is_some()));
    }

    let materialized_probe_line = if entry.portable {
        let mut v: Value = serde_json::from_str(&entry.probe_line).ok()?;
        let obj = v.as_object_mut()?;
        let prefix = match &entry.prefix_path {
            Some(pp) => pp
                .resolve_checked(venv_root, venv_is_real_dir)?
                .to_string_lossy()
                .into_owned(),
            None => String::new(),
        };
        let exec_prefix = match &entry.exec_prefix_path {
            Some(pp) => pp
                .resolve_checked(venv_root, venv_is_real_dir)?
                .to_string_lossy()
                .into_owned(),
            None => String::new(),
        };
        obj.insert("prefix".into(), Value::String(prefix));
        obj.insert("execPrefix".into(), Value::String(exec_prefix));
        serde_json::to_string(&v).ok()?
    } else {
        entry.probe_line.clone()
    };

    let probe = parse_probe(&materialized_probe_line).ok()?;
    let resolved = ResolvedPytestCacheEntry {
        probe_line: materialized_probe_line,
        pyvenv_cfg_path: resolved_pyvenv_cfg,
        pyvenv_cfg_stat: resolved_pyvenv_cfg_stat,
        sys_executable: resolved_sys_exe,
        executable: entry.executable,
        sys_path_checks: resolved_sys_path,
        sys_path_stats: resolved_sys_path_stats,
        ext_files: resolved_ext_files,
    };
    Some((probe, resolved, path))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn write_pytest_probe_cache(
    dirs: &[Utf8PathBuf],
    key: &str,
    venv_root: &Utf8Path,
    repo_roots: &[Utf8PathBuf],
    probe_line: &str,
    deps: &PytestProbeDeps,
    portable: bool,
) -> Option<(Utf8PathBuf, ResolvedPytestCacheEntry)> {
    write_pytest_probe_cache_with_py_bin(
        dirs, key, venv_root, repo_roots, probe_line, deps, portable, None, None, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_pytest_probe_cache_with_py_bin(
    dirs: &[Utf8PathBuf],
    key: &str,
    venv_root: &Utf8Path,
    repo_roots: &[Utf8PathBuf],
    probe_line: &str,
    deps: &PytestProbeDeps,
    portable: bool,
    known_py_bin: Option<&NativeBinaryIdentity>,
    precomputed: Option<&PrecomputedProbeWriteData>,
    canon_cache: Option<&CanonCache>,
) -> Option<(Utf8PathBuf, ResolvedPytestCacheEntry)> {
    if deps.has_zip_path || deps.sys_executable.is_empty() || deps.executable.is_empty() {
        return None;
    }
    let executable = match known_py_bin {
        Some(b) if b.canonical_path == deps.executable => b.clone(),
        _ => native_binary_identity_at(Path::new(&deps.sys_executable))?,
    };
    if executable.canonical_path != deps.executable {
        return None;
    }

    let is_known_canonical =
        |p: &str| precomputed.is_some_and(|pre| pre.known_canonical_paths.contains(p));
    let venv_is_real_dir = portable
        && (precomputed.is_some_and(|pre| {
            pre.venv_is_real_dir && pre.known_canonical_paths.contains(venv_root.as_str())
        }) || std::fs::symlink_metadata(venv_root.as_std_path())
            .is_ok_and(|m| m.file_type().is_dir()));
    let canon_roots: Vec<PathBuf> = if portable {
        let mut out = Vec::with_capacity(repo_roots.len());
        for r in repo_roots {
            if let Ok(c) = canonicalize_cached(canon_cache, r.as_std_path())
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
        out
    } else {
        Vec::new()
    };

    if portable
        && path_inside_prepared_roots(
            Path::new(&executable.canonical_path),
            Some(Path::new(&executable.canonical_path)),
            repo_roots,
            &canon_roots,
        )
    {
        return None;
    }

    let now = current_unix_time();
    let written_at_sec = now.map_or(0, |(s, _)| s);

    let (stored_probe_line, prefix_path, exec_prefix_path) = if portable {
        let mut v: Value = serde_json::from_str(probe_line).ok()?;
        let obj = v.as_object_mut()?;
        let raw_prefix = obj
            .get("prefix")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let raw_exec_prefix = obj
            .get("execPrefix")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let prefix_path = if raw_prefix.is_empty() {
            None
        } else {
            Some(classify_portable_path_prepared(
                &raw_prefix,
                venv_root,
                venv_is_real_dir,
                repo_roots,
                &canon_roots,
                false,
                is_known_canonical(&raw_prefix),
                false,
                canon_cache,
            )?)
        };
        let exec_prefix_path = if raw_exec_prefix.is_empty() {
            None
        } else if raw_exec_prefix == raw_prefix {
            prefix_path.clone()
        } else {
            Some(classify_portable_path_prepared(
                &raw_exec_prefix,
                venv_root,
                venv_is_real_dir,
                repo_roots,
                &canon_roots,
                false,
                is_known_canonical(&raw_exec_prefix),
                false,
                canon_cache,
            )?)
        };
        for field in ["basePrefix", "executable"] {
            if let Some(s) = obj.get(field).and_then(Value::as_str)
                && !s.is_empty()
                && !(field == "executable" && s == executable.canonical_path)
            {
                let canon_opt = if is_known_canonical(s) {
                    Some(PathBuf::from(s))
                } else {
                    canonicalize_cached(canon_cache, Path::new(s)).ok()
                };
                if path_inside_prepared_roots(
                    Path::new(s),
                    canon_opt.as_deref(),
                    repo_roots,
                    &canon_roots,
                ) {
                    return None;
                }
            }
        }
        obj.insert("prefix".into(), Value::String(String::new()));
        obj.insert("execPrefix".into(), Value::String(String::new()));
        if json_embeds_any_root(&v, repo_roots) {
            return None;
        }
        (
            serde_json::to_string(&v).ok()?,
            prefix_path,
            exec_prefix_path,
        )
    } else {
        (probe_line.to_owned(), None, None)
    };

    let (pyvenv_cfg_path, pyvenv_cfg_sha256, pyvenv_cfg_stat, resolved_pyvenv_cfg_stat) =
        if deps.pyvenv_cfg.is_empty() {
            (None, None, None, None)
        } else {
            let pp = if portable {
                classify_portable_path_prepared(
                    &deps.pyvenv_cfg,
                    venv_root,
                    venv_is_real_dir,
                    repo_roots,
                    &canon_roots,
                    false,
                    is_known_canonical(&deps.pyvenv_cfg),
                    false,
                    canon_cache,
                )?
            } else {
                PortablePath::Abs(deps.pyvenv_cfg.clone())
            };
            let cfg_p = Path::new(&deps.pyvenv_cfg);
            let (digest, raw_stat) = match precomputed.and_then(|p| p.pyvenv_cfg.as_ref()) {
                Some((pre_path, pre_bytes, pre_stat)) if pre_path == &deps.pyvenv_cfg => (
                    pyvenv_cfg_content_digest_bytes(pre_bytes, portable, repo_roots)?,
                    pre_stat.clone(),
                ),
                _ => (
                    pyvenv_cfg_content_digest(cfg_p, portable, repo_roots)?,
                    stat_non_symlink(cfg_p),
                ),
            };
            let cached_stat = raw_stat.as_ref().and_then(|st| {
                now.filter(|&n| stat_is_stable_for_cache(st, n))
                    .map(|_| st.clone())
            });
            (Some(pp), Some(digest), cached_stat, raw_stat)
        };

    let sys_executable = if portable {
        classify_portable_path_prepared(
            &deps.sys_executable,
            venv_root,
            venv_is_real_dir,
            repo_roots,
            &canon_roots,
            true,
            false,
            false,
            canon_cache,
        )?
    } else {
        PortablePath::Abs(deps.sys_executable.clone())
    };

    let mut ext_files = Vec::with_capacity(deps.ext_files.len());
    let mut resolved_ext_files = Vec::with_capacity(deps.ext_files.len());
    for f in &deps.ext_files {
        let pp = if portable {
            classify_portable_path_prepared(
                f,
                venv_root,
                venv_is_real_dir,
                repo_roots,
                &canon_roots,
                false,
                is_known_canonical(f),
                false,
                canon_cache,
            )?
        } else {
            PortablePath::Abs(f.clone())
        };
        let p = Path::new(f);
        let st = stat_fingerprint(p)?;
        let need_hash =
            matches!(pp, PortablePath::VenvRel(_)) || stat_is_racy_at(&st, written_at_sec);
        let sha256 = if need_hash {
            Some(sha256_file_hex(p)?)
        } else {
            None
        };
        ext_files.push(PytestExtFileCheck {
            path: pp,
            stat: st.clone(),
            sha256,
        });
        resolved_ext_files.push((f.clone(), st));
    }

    let mut sys_path_checks = Vec::with_capacity(deps.sys_path.len());
    let mut resolved_sys_path = Vec::with_capacity(deps.sys_path.len());
    let mut resolved_sys_path_stats: Option<Vec<PytestSysPathStatCheck>> =
        Some(Vec::with_capacity(deps.sys_path.len()));
    for item in &deps.sys_path {
        let item_known_canonical = is_known_canonical(&item.path)
            || (item.kind == "absent"
                && Path::new(&item.path)
                    .parent()
                    .and_then(Path::to_str)
                    .is_some_and(is_known_canonical));
        let pp = if portable {
            classify_portable_path_prepared(
                &item.path,
                venv_root,
                venv_is_real_dir,
                repo_roots,
                &canon_roots,
                false,
                item_known_canonical,
                item.kind == "absent",
                canon_cache,
            )?
        } else {
            PortablePath::Abs(item.path.clone())
        };
        match item.kind.as_str() {
            "absent" => {
                sys_path_checks.push(PytestSysPathCheck {
                    path: pp,
                    dir_digest: None,
                    stat_check: None,
                });
                resolved_sys_path.push((item.path.clone(), false));
                if let Some(ref mut stats) = resolved_sys_path_stats {
                    stats.push(PytestSysPathStatCheck {
                        path: item.path.clone(),
                        dir_stat: None,
                        child_stats: Vec::new(),
                    });
                }
            }
            "dir" => {
                let p = Path::new(&item.path);
                let portable_ctx = (portable && matches!(pp, PortablePath::VenvRel(_)))
                    .then_some((venv_root, repo_roots));
                let (digest, maybe_sc) =
                    if let Some(fp) = precomputed.and_then(|pre| pre.dir_fps.get(&item.path)) {
                        if let Some((_, roots)) = portable_ctx
                            && (!fp.portable_layout_clean
                                || !fp
                                    .direct_url_bytes
                                    .iter()
                                    .all(|b| direct_url_bytes_are_portable(b, roots)))
                        {
                            return None;
                        }
                        (fp.try_digest()?.to_owned(), fp.stat_check.clone())
                    } else {
                        dir_dist_fingerprint_and_stats_checked(p, portable_ctx)?
                    };
                let cached_sc = maybe_sc.as_ref().and_then(|sc| {
                    now.filter(|&n| sys_path_stat_check_is_stable(sc, n))
                        .map(|_| sc.clone())
                });
                sys_path_checks.push(PytestSysPathCheck {
                    path: pp,
                    dir_digest: Some(digest),
                    stat_check: cached_sc,
                });
                resolved_sys_path.push((item.path.clone(), true));
                match (resolved_sys_path_stats.as_mut(), maybe_sc) {
                    (Some(stats), Some(sc)) => stats.push(sc),
                    _ => resolved_sys_path_stats = None,
                }
            }
            _ => return None,
        }
    }

    let entry = PytestCacheEntry {
        portable,
        written_at_sec,
        probe_line: stored_probe_line,
        prefix_path,
        exec_prefix_path,
        pyvenv_cfg_path,
        pyvenv_cfg_sha256,
        pyvenv_cfg_stat,
        sys_executable,
        executable: executable.clone(),
        sys_path_checks,
        ext_files,
    };
    let path = write_checked_cache_returning_path(dirs, key, &entry)?;
    let resolved = ResolvedPytestCacheEntry {
        probe_line: probe_line.to_owned(),
        pyvenv_cfg_path: deps.pyvenv_cfg.clone(),
        pyvenv_cfg_stat: resolved_pyvenv_cfg_stat,
        sys_executable: deps.sys_executable.clone(),
        executable,
        sys_path_checks: resolved_sys_path,
        sys_path_stats: resolved_sys_path_stats,
        ext_files: resolved_ext_files,
    };
    Some((path, resolved))
}

#[cfg(test)]
fn write_pytest_probe_cache_with_fallback(
    portable_dirs: &[Utf8PathBuf],
    local_dirs: &[Utf8PathBuf],
    keys: &PytestProbeCacheKeys,
    probe_line: &str,
    deps: &PytestProbeDeps,
) -> Option<(Utf8PathBuf, ResolvedPytestCacheEntry)> {
    write_pytest_probe_cache_with_fallback_and_py_bin(
        portable_dirs,
        local_dirs,
        keys,
        probe_line,
        deps,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_pytest_probe_cache_with_fallback_and_py_bin(
    portable_dirs: &[Utf8PathBuf],
    local_dirs: &[Utf8PathBuf],
    keys: &PytestProbeCacheKeys,
    probe_line: &str,
    deps: &PytestProbeDeps,
    known_py_bin: Option<&NativeBinaryIdentity>,
    precomputed: Option<&PrecomputedProbeWriteData>,
    canon_cache: Option<&CanonCache>,
) -> Option<(Utf8PathBuf, ResolvedPytestCacheEntry)> {
    if keys.allow_portable
        && !portable_dirs.is_empty()
        && let Some(res) = write_pytest_probe_cache_with_py_bin(
            portable_dirs,
            &keys.portable_key,
            &keys.venv_root,
            &keys.repo_roots,
            probe_line,
            deps,
            true,
            known_py_bin,
            precomputed,
            canon_cache,
        )
    {
        return Some(res);
    }
    if !local_dirs.is_empty() {
        return write_pytest_probe_cache_with_py_bin(
            local_dirs,
            &keys.local_key,
            &keys.venv_root,
            &keys.repo_roots,
            probe_line,
            deps,
            false,
            known_py_bin,
            precomputed,
            canon_cache,
        );
    }
    None
}

impl Adapter for PytestAdapter {
    fn name(&self) -> &'static str {
        "pytest"
    }

    fn project_dir(&self) -> &Utf8Path {
        &self.project_dir
    }

    /// The files `pytest` (no file arguments, in the project dir) collects,
    /// listed in Rust from pytest's collection rules without starting
    /// Python (see `pytest_list`): the configuration file, `addopts` and
    /// `PYTEST_ADDOPTS` (as the child sees it), `testpaths`, `python_files`,
    /// `norecursedirs`, `--ignore`/`--ignore-glob`, virtualenvs and doctest
    /// files. Sorted by path. What conftest.py files and plugins decide is
    /// not seen: such files are listed (and run on their own) or not. A
    /// configuration it cannot read (or does not follow, such as
    /// `--pyargs`) is an error, which makes `vci plan` run everything.
    fn list_test_files(&self, env: &ChildEnv) -> Result<Vec<ListedFile>, AdapterError> {
        let addopts: Option<String> = match env {
            Some(vars) => vars
                .iter()
                .find(|(k, _)| k == "PYTEST_ADDOPTS")
                .map(|(_, v)| v.to_string_lossy().into_owned()),
            None => std::env::var_os("PYTEST_ADDOPTS").map(|v| v.to_string_lossy().into_owned()),
        };
        let project_pyproject = self.project_dir.join("pyproject.toml");
        let loader = |p: &Utf8Path| -> Result<Option<Arc<toml::Table>>, String> {
            if p != project_pyproject.as_path() {
                return Ok(None);
            }
            self.load_project_pyproject()
                .map(|loaded| Some(loaded.table))
        };
        let config_lookup = |d: &Utf8Path| self.lookup_config_dir(d);
        let files = crate::pytest_list::list_with_loaders(
            &self.project_dir,
            addopts.as_deref(),
            Some(&loader),
            Some(&config_lookup),
        )
        .map_err(|detail| AdapterError::Parse {
            what: "pytest's test files".into(),
            detail,
        })?;
        Ok(files
            .into_iter()
            .map(|abs| ListedFile {
                abs,
                project: String::new(),
            })
            .collect())
    }

    fn tool_versions(&self) -> Result<ToolVersions, AdapterError> {
        self.tool_versions_with_env(&None)
    }

    fn tool_versions_with_env(&self, env: &ChildEnv) -> Result<ToolVersions, AdapterError> {
        Ok(self.probe(env)?.versions)
    }

    fn builtin_ignore(&self) -> &'static [&'static str] {
        PYTEST_IGNORE
    }

    fn builtin_hash(&self) -> &'static [&'static str] {
        PYTEST_HASH
    }

    fn loose_hash(&self) -> &'static [&'static str] {
        PYTEST_LOOSE_HASH
    }

    fn warnings(&self, env: &ChildEnv) -> Vec<String> {
        self.interpreter_warnings(env)
    }

    fn installed_externals(
        &self,
        env: &ChildEnv,
    ) -> Result<Option<InstalledExternals>, AdapterError> {
        Ok(Some(self.probe(env)?.dists))
    }

    fn canonical_argv(&self, project_dir_rel_to_repo: &str, project_rel: &str) -> Vec<String> {
        vec![
            "pytest".into(),
            "--rootdir".into(),
            project_dir_rel_to_repo.into(),
            project_rel.into(),
        ]
    }

    fn config_candidates(&self) -> Vec<Utf8PathBuf> {
        PYTEST_CONFIG_NAMES
            .iter()
            .map(|n| self.project_dir.join(n))
            .collect()
    }

    fn snapshot_candidates(&self, _test_abs: &Utf8Path) -> Vec<Utf8PathBuf> {
        vec![]
    }

    fn collector_dirs(&self) -> Vec<Utf8PathBuf> {
        self.plugin_dir().ok().into_iter().collect()
    }

    /// One `pytest` process per file, at most [`pytest_jobs`] at a time,
    /// sharing one persistent external bytecode directory whose repository
    /// subtree was purged before workers start. When `.venv` is verified to
    /// match `pyproject.toml` and `uv.lock` (`--locked` + `--exact` parity),
    /// runs `.venv/bin/python .venv/bin/pytest` directly without spawning `uv`,
    /// and uses a fork-per-file batch worker on Unix whenever `files.len() >= 2`
    /// (unless disabled with `VCI_PYTEST_BATCH=0`). Each process's output is
    /// written to stderr as one block when it ends. The exit code is
    /// [`per_file_pytest`]'s.
    fn run_collect(&self, files: &[String], env: &ChildEnv) -> Result<RunOutput, AdapterError> {
        let plugin = self.plugin_dir()?;
        let (pyc_res, direct) = if let Some(cached) = self.cached_probe_verified_venv(env) {
            (self.prepare_pycache(env), Some(cached))
        } else {
            std::thread::scope(|s| {
                let direct_h = s.spawn(|| self.verified_direct_venv_for_run(env));
                let pyc = self.prepare_pycache(env);
                (pyc, direct_h.join().ok().flatten())
            })
        };
        let pyc = pyc_res?;
        #[cfg(unix)]
        let _bg_precompile = direct.as_ref().and_then(|venv| {
            self.maybe_spawn_bg_pycache_precompile_for_units(
                venv,
                env,
                &pyc,
                Some(&plugin),
                files.len(),
            )
            .map(BgPycachePrecompile::stop_on_drop)
        });
        #[cfg(unix)]
        let skip_batch_precompile = _bg_precompile.is_some();
        #[cfg(not(unix))]
        let skip_batch_precompile = false;
        #[cfg(unix)]
        if let Some(venv) = direct.as_ref() {
            let jobs = pytest_jobs();
            let ctx = DirectBatchCtx {
                venv,
                plugin: &plugin,
                env,
                pycache: pyc.path(),
                skip_batch_precompile,
            };
            if should_use_pytest_batch(files.len(), jobs, env)
                && let Some(res) = self.run_batch_direct(&ctx, files, jobs, true)
            {
                return res;
            }
        }
        per_file_pytest(files, |f| {
            self.run_one(
                &plugin,
                f,
                env,
                pyc.path(),
                direct.as_ref(),
                skip_batch_precompile,
            )
        })
    }

    /// With files: one isolated `pytest <file>` process per file (in parallel,
    /// like `run_collect`), so CI runs each file with the same isolation the
    /// attestations were made with (one file's module-level side effects never
    /// reach another). Without files: the whole suite in one process.
    fn run_plain(&self, files: &[String], env: &ChildEnv) -> Result<Option<i32>, AdapterError> {
        let pyc = self.prepare_pycache(env)?;
        let direct = self.verified_direct_venv_for_run(env);
        let plugin = self.plugin_dir().ok();
        let batch_script = plugin.as_deref().and_then(batch_script_for_plugin);
        #[cfg(unix)]
        let _bg_precompile = direct.as_ref().and_then(|venv| {
            self.maybe_spawn_bg_pycache_precompile_for_units(venv, env, &pyc, None, files.len())
                .map(BgPycachePrecompile::stop_on_drop)
        });
        #[cfg(unix)]
        let skip_batch_precompile = _bg_precompile.is_some();
        #[cfg(not(unix))]
        let skip_batch_precompile = false;
        if files.is_empty() {
            let mut cmd = if let Some(venv) = direct.as_ref()
                && let Some(mut c) =
                    self.direct_venv_pytest_cmd(venv, env, pyc.path(), batch_script.as_deref())
            {
                if skip_batch_precompile {
                    c.env("VCI_PYTEST_PRECOMPILE", "0");
                }
                c
            } else if let Some(ref bs) = batch_script
                && !non_empty_env(env, "PYTEST_DEBUG")
            {
                let mut c = self.uv_run(env, pyc.path());
                c.arg("python").arg(bs.as_str()).args(["--single", ""]);
                c
            } else {
                let mut c = self.uv_run(env, pyc.path());
                c.arg("pytest");
                c
            };
            cmd.stdout(std::io::stderr());
            return Ok(cmd.status().map_err(|e| self.not_installed(e))?.code());
        }
        #[cfg(unix)]
        if let Some(venv) = direct.as_ref() {
            let jobs = pytest_jobs();
            if should_use_pytest_batch(files.len(), jobs, env)
                && let Some(ref plugin) = plugin
                && let Some(res) = self.run_batch_direct(
                    &DirectBatchCtx {
                        venv,
                        plugin,
                        env,
                        pycache: pyc.path(),
                        skip_batch_precompile,
                    },
                    files,
                    jobs,
                    false,
                )
            {
                return Ok(res?.exit_code);
            }
        }
        Ok(per_file_pytest(files, |f| {
            self.run_one_plain(
                f,
                env,
                pyc.path(),
                direct.as_ref(),
                batch_script.as_deref(),
                skip_batch_precompile,
            )
        })?
        .exit_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_and_candidates() {
        let a = PytestAdapter::new(Utf8Path::new("/nonexistent/proj"));
        assert_eq!(
            a.canonical_argv("py", "tests/test_b.py"),
            ["pytest", "--rootdir", "py", "tests/test_b.py"]
        );
        assert!(
            a.config_candidates()
                .iter()
                .any(|p| p.ends_with("pyproject.toml"))
        );
        assert_eq!(a.config_candidates().len(), PYTEST_CONFIG_NAMES.len());
        assert!(a.snapshot_candidates(Utf8Path::new("/p/t.py")).is_empty());
        assert!(a.builtin_ignore().contains(&"UV_*"));
        assert!(!a.builtin_ignore().iter().any(|p| p.starts_with("PYTEST")));
        assert_eq!(file_arg("-x.py"), "./-x.py");
        assert!(a.builtin_hash().contains(&"PYTHONHASHSEED"));
        assert!(!a.builtin_hash().iter().any(|p| p.contains('*')));
    }

    /// Regressions: `uv run` loaded a `.env` file (`UV_ENV_FILE`) behind vci's
    /// back, kept packages that are not in uv.lock, and let Python use
    /// `__pycache__` bytecode that can be stale.
    #[test]
    fn every_uv_run_is_exact_without_env_files_and_with_fresh_bytecode() {
        let a = PytestAdapter::new(Utf8Path::new("/nonexistent/proj"));
        let env = Some(vec![("UV_ENV_FILE".into(), ".env".into())]);
        let c = a.uv_run(&env, Utf8Path::new("/tmp/pyc"));
        let args: Vec<String> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for want in ["--locked", "--exact", "--no-env-file"] {
            assert!(args.contains(&want.to_owned()), "{args:?}");
        }
        let envs: std::collections::BTreeMap<String, Option<String>> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(
            !matches!(envs.get("UV_ENV_FILE"), Some(Some(_))),
            "UV_ENV_FILE must be removed: {envs:?}"
        );
        assert_eq!(envs["UV_NO_ENV_FILE"].as_deref(), Some("1"));
        assert_eq!(envs["PYTHONPYCACHEPREFIX"].as_deref(), Some("/tmp/pyc"));
    }

    /// The environment probe imported pytest (only for its version) and
    /// compiled the standard library and pytest into a fresh bytecode prefix:
    /// about 0.5 s per plan. It now imports neither pytest nor any project
    /// source and reads the interpreter's own bytecode, writing none.
    /// It also does not import `importlib.metadata`: that loaded `zipfile`
    /// and `typing` on every plan to list the installed distributions.
    #[test]
    fn probe_reads_shipped_bytecode_and_does_not_import_pytest() {
        assert!(
            !PROBE_SCRIPT
                .lines()
                .any(|l| l.trim_start().starts_with("import pytest")
                    || l.contains("import") && l.contains(" pytest")),
            "{PROBE_SCRIPT}"
        );
        assert!(
            !PROBE_SCRIPT.contains("importlib.metadata"),
            "{PROBE_SCRIPT}"
        );
        assert!(!PROBE_SCRIPT.contains("email.parser"), "{PROBE_SCRIPT}");
        assert!(!PROBE_SCRIPT.contains("import platform"), "{PROBE_SCRIPT}");
        assert!(!PROBE_SCRIPT.contains("import re"), "{PROBE_SCRIPT}");
        assert!(PROBE_SCRIPT.contains(r#""pytest": pytest_vers[0]"#));
        let a = PytestAdapter::new(Utf8Path::new("/nonexistent/proj"));
        let env = Some(vec![("PYTHONPYCACHEPREFIX".into(), "/user/pyc".into())]);
        let c = a.probe_cmd(&env, Utf8Path::new("/tmp/p/vci_probe.py"));
        let args: Vec<String> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "run",
                "--locked",
                "--exact",
                "--no-env-file",
                "python",
                "/tmp/p/vci_probe.py"
            ]
        );
        let envs: std::collections::BTreeMap<String, Option<String>> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(
            !matches!(envs.get("PYTHONPYCACHEPREFIX"), Some(Some(_))),
            "no bytecode prefix, not even the user's: {envs:?}"
        );
        assert_eq!(envs["PYTHONDONTWRITEBYTECODE"].as_deref(), Some("1"));
        assert_eq!(envs["UV_NO_ENV_FILE"].as_deref(), Some("1"));
    }

    #[test]
    fn probe_output_parses_and_rejects_garbage() {
        let p = parse_probe(
            r#"{"python":"3.14.7","implementation":"cpython","pytest":"9.1.1","dists":{"idna":["3.20"],"x":["1","2"]},"libs":"sqlite=3.50.4;openssl=OpenSSL 3.5.1","basePrefix":"/uv/python/cpython-3.14.4"}"#,
        )
        .unwrap();
        assert_eq!(p.versions.python, "3.14.7");
        assert_eq!(p.versions.runner, "9.1.1");
        assert!(p.versions.node.is_empty());
        assert_eq!(p.dists["idna"], ["3.20"]);
        assert_eq!(p.dists["x"].len(), 2);
        assert_eq!(
            p.versions.python_libs,
            "sqlite=3.50.4;openssl=OpenSSL 3.5.1"
        );
        assert_eq!(p.versions.python_dists, ["idna==3.20", "x==1", "x==2"]);
        assert_eq!(p.base_prefix, "/uv/python/cpython-3.14.4");
        assert!(parse_probe(r#"{"python":"3.14.7"}"#).is_err());
        assert!(parse_probe("nope").is_err());
    }

    /// Regression: when every process collected no test, the per-file run
    /// exited 5. A listed file without a test is never attested, so once the
    /// other files were attested `vci ci` ran only it and exited 5.
    #[test]
    fn a_process_that_collects_nothing_always_counts_as_passing() {
        let code = |codes: &[(&str, Option<i32>)]| {
            let files: Vec<String> = codes.iter().map(|(f, _)| (*f).to_owned()).collect();
            per_file_pytest(&files, |f| {
                let c = codes.iter().find(|(n, _)| *n == f).unwrap().1;
                Ok((c, vec![], vec![]))
            })
            .unwrap()
            .exit_code
        };
        assert_eq!(code(&[("e.py", Some(5))]), Some(0));
        assert_eq!(code(&[("e.py", Some(5)), ("f.py", Some(5))]), Some(0));
        assert_eq!(code(&[("e.py", Some(5)), ("ok.py", Some(0))]), Some(0));
        assert_eq!(code(&[("e.py", Some(5)), ("bad.py", Some(1))]), Some(1));
        assert_eq!(code(&[("e.py", Some(5)), ("x.py", None)]), None);
        assert_eq!(code(&[("err.py", Some(2))]), Some(2));
    }

    #[test]
    fn explicit_plugin_dir_must_contain_the_package() {
        let t = tempfile::tempdir().unwrap();
        let d = Utf8PathBuf::from_path_buf(t.path().to_path_buf()).unwrap();
        let a = PytestAdapter::new(&d).with_py_plugin(d.clone());
        let e = a.plugin_dir().unwrap_err().to_string();
        assert!(e.contains("vci_pytest/__init__.py"), "{e}");
        std::fs::create_dir(d.join("vci_pytest")).unwrap();
        std::fs::write(d.join("vci_pytest/__init__.py"), "").unwrap();
        assert!(a.plugin_dir().is_ok());
    }

    #[test]
    fn pycache_subpath_mirrors_cpython_and_rejects_roots() {
        let base = Utf8Path::new("/cache/pyc");
        assert_eq!(
            pycache_subpath(base, Utf8Path::new("/repo/demo/pytest-app")),
            Some(Utf8PathBuf::from("/cache/pyc/repo/demo/pytest-app"))
        );
        assert_eq!(
            pycache_subpath(base, Utf8Path::new(r"C:\Users\dev\repo")),
            Some(Utf8PathBuf::from("/cache/pyc/Users/dev/repo"))
        );
        assert_eq!(
            pycache_subpath(base, Utf8Path::new(r"\\?\D:\work\repo")),
            Some(Utf8PathBuf::from("/cache/pyc/work/repo"))
        );
        assert_eq!(pycache_subpath(base, Utf8Path::new("/")), None);
        assert_eq!(pycache_subpath(base, Utf8Path::new(r"C:\")), None);
        assert_eq!(
            pycache_subpath(base, Utf8Path::new("/repo/../escape")),
            None
        );
    }

    #[test]
    fn pycache_key_separates_interpreters_and_venvs() {
        let make = |python: &str, impl_name: &str, tag: &str, exe: &str, venv: &str| EnvProbe {
            versions: ToolVersions {
                runner: "9.1.1".into(),
                python: python.into(),
                implementation: impl_name.into(),
                ..Default::default()
            },
            dists: BTreeMap::new(),
            base_prefix: "/uv/py".into(),
            prefix: venv.into(),
            exec_prefix: venv.into(),
            executable: exe.into(),
            cache_tag: tag.into(),
        };
        let k1 = pycache_key(&make(
            "3.14.4",
            "cpython",
            "cpython-314",
            "/uv/py/bin/python3.14",
            "/repo/.venv",
        ));
        let k2 = pycache_key(&make(
            "3.14.5",
            "cpython",
            "cpython-314",
            "/uv/py/bin/python3.14",
            "/repo/.venv",
        ));
        let k3 = pycache_key(&make(
            "3.14.4",
            "pypy",
            "pypy314",
            "/uv/py/bin/python3.14",
            "/repo/.venv",
        ));
        let k4 = pycache_key(&make(
            "3.14.4",
            "cpython",
            "cpython-314",
            "/other/bin/python3.14",
            "/repo/.venv",
        ));
        let k5 = pycache_key(&make(
            "3.14.4",
            "cpython",
            "cpython-314",
            "/uv/py/bin/python3.14",
            "/repo/sub/.venv",
        ));
        assert!(k1.starts_with("cpython-314-"), "{k1}");
        for other in [&k2, &k3, &k4, &k5] {
            assert_ne!(&k1, other);
        }
    }

    #[test]
    fn find_git_repo_handles_normal_nested_and_worktree_layouts() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("main-repo");
        let sub = repo.join("demo/pytest-app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&sub).unwrap();

        let found = find_git_repo(&sub).unwrap();
        assert_eq!(found.root, repo);
        assert_eq!(found.common_dir, repo.join(".git"));

        // Linked worktree: `.git` is a file pointing to `main-repo/.git/worktrees/wt1`
        // whose `commondir` points back to `../..`.
        let wt_git = repo.join(".git/worktrees/wt1");
        std::fs::create_dir_all(&wt_git).unwrap();
        std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        let wt = base.join("wt1");
        std::fs::create_dir_all(wt.join("pkg")).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {wt_git}\n")).unwrap();

        let wt_found = find_git_repo(&wt.join("pkg")).unwrap();
        assert_eq!(wt_found.root, wt);
        assert_eq!(wt_found.common_dir, repo.join(".git"));
    }

    #[test]
    fn purge_except_removes_repo_bytecode_while_preserving_venv_and_stdlib() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let pyc = base.join("pycache");
        let repo = Utf8PathBuf::from("/workspace/repo");
        let venv = repo.join("demo/.venv");

        let write_pyc = |rel: &str| {
            let p = pyc.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"pyc").unwrap();
            p
        };

        let stdlib_pyc = write_pyc("uv/python/lib/os.cpython-314.pyc");
        let venv_pyc = write_pyc("workspace/repo/demo/.venv/lib/pytest.cpython-314.pyc");
        let sibling_venv_pyc = write_pyc("workspace/repo/demo/.venv-other/evil.cpython-314.pyc");
        let root_pyc = write_pyc("workspace/repo/conftest.cpython-314.pyc");
        let src_pyc = write_pyc("workspace/repo/demo/src/a.cpython-314.pyc");
        let test_pyc = write_pyc("workspace/repo/demo/tests/test_a.cpython-314-pytest-9.1.1.pyc");

        let got = prepare_persistent_pycache(&pyc, &[repo], &[venv], None).unwrap();
        assert_eq!(got, pyc);
        assert!(stdlib_pyc.exists(), "stdlib bytecode must stay warm");
        assert!(venv_pyc.exists(), "active venv bytecode must stay warm");
        assert!(
            !sibling_venv_pyc.exists(),
            "similarly-named sibling must be purged"
        );
        assert!(
            !root_pyc.exists(),
            "root-level repo bytecode must be purged"
        );
        assert!(!src_pyc.exists(), "src repo bytecode must be purged");
        assert!(!test_pyc.exists(), "test repo bytecode must be purged");
    }

    #[test]
    fn prepare_pycache_prefers_xdg_rejects_in_tree_and_falls_back() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("src")).unwrap();

        let adapter = PytestAdapter::new(&repo);
        let probe = EnvProbe {
            versions: ToolVersions {
                runner: "9.1.1".into(),
                python: "3.14.4".into(),
                implementation: "cpython".into(),
                ..Default::default()
            },
            dists: BTreeMap::new(),
            base_prefix: "/uv/py".into(),
            prefix: repo.join(".venv").to_string(),
            exec_prefix: repo.join(".venv").to_string(),
            executable: "/uv/py/bin/python3.14".into(),
            cache_tag: "cpython-314".into(),
        };
        let _ = adapter.probe.set(Ok(probe));

        // 1. External XDG_CACHE_HOME is preferred ahead of `<repo>/.git/vci/pycache`.
        let ext_xdg = base.join("xdg");
        let ext_env = Some(vec![(
            "XDG_CACHE_HOME".into(),
            ext_xdg.clone().into_os_string(),
        )]);
        let p1 = adapter.prepare_pycache(&ext_env).unwrap();
        assert!(
            matches!(&p1, PycacheDir::Persistent(p) if p.starts_with(ext_xdg.join("vci/pycache"))),
            "expected XDG cache ahead of .git/vci/pycache: {p1:?}"
        );
        assert!(
            !repo.join(".git/vci/pycache").exists(),
            "must not create .git/vci/pycache when XDG succeeds"
        );

        // 2. When XDG_CACHE_HOME is unset, default user cache (`$HOME/.cache`) is
        // preferred ahead of `<repo>/.git/vci/pycache`.
        let ext_home = base.join("home");
        let home_env = Some(vec![("HOME".into(), ext_home.clone().into_os_string())]);
        let p2 = adapter.prepare_pycache(&home_env).unwrap();
        assert!(
            matches!(&p2, PycacheDir::Persistent(p) if p.starts_with(ext_home.join(".cache/vci/pycache"))),
            "expected $HOME/.cache ahead of .git/vci/pycache: {p2:?}"
        );

        // 3. When XDG_CACHE_HOME points inside the working tree, reject it and fall
        // back to `<repo>/.git/vci/pycache/<key>` without touching the tree.
        let in_tree_env = Some(vec![
            (
                "XDG_CACHE_HOME".into(),
                repo.join(".cache").into_os_string(),
            ),
            ("HOME".into(), ext_home.clone().into_os_string()),
        ]);
        let p3 = adapter.prepare_pycache(&in_tree_env).unwrap();
        assert!(
            matches!(&p3, PycacheDir::Persistent(p) if p.starts_with(repo.join(".git/vci/pycache"))),
            "expected fallback to .git/vci/pycache for in-tree XDG: {p3:?}"
        );
        assert!(!repo.join(".cache").exists());

        // 4. When external XDG_CACHE_HOME is unwritable (blocked by regular file),
        // fall back to `<repo>/.git/vci/pycache/<key>`.
        let blocked_xdg = base.join("blocked-xdg");
        std::fs::write(&blocked_xdg, b"not-a-dir").unwrap();
        let blocked_env = Some(vec![(
            "XDG_CACHE_HOME".into(),
            blocked_xdg.clone().into_os_string(),
        )]);
        let p4 = adapter.prepare_pycache(&blocked_env).unwrap();
        assert!(
            matches!(&p4, PycacheDir::Persistent(p) if p.starts_with(repo.join(".git/vci/pycache"))),
            "expected fallback to .git/vci/pycache for unwritable XDG: {p4:?}"
        );

        // 5. When no XDG/HOME env vars are set, fall back to `<repo>/.git/vci/pycache/<key>`.
        let p5 = adapter.prepare_pycache(&Some(vec![])).unwrap();
        assert!(
            matches!(&p5, PycacheDir::Persistent(p) if p.starts_with(repo.join(".git/vci/pycache"))),
            "{p5:?}"
        );

        // 6. Block `.git/vci` with a regular file so git-dir cache is also unwritable:
        // both in-tree XDG and unwritable XDG must fall back cleanly to Temp.
        std::fs::remove_dir_all(repo.join(".git/vci")).unwrap();
        std::fs::write(repo.join(".git/vci"), b"not-a-dir").unwrap();

        let p6 = adapter.prepare_pycache(&in_tree_env).unwrap();
        assert!(
            matches!(&p6, PycacheDir::Temp { .. }),
            "must reject in-tree XDG_CACHE_HOME and fall back to temp: {p6:?}"
        );
        assert!(!repo.join(".cache").exists());

        let p7 = adapter.prepare_pycache(&blocked_env).unwrap();
        assert!(
            matches!(&p7, PycacheDir::Temp { .. }),
            "must fall back to temp when all persistent candidates fail: {p7:?}"
        );
    }

    #[test]
    fn shared_xdg_pycache_purges_only_current_clone_subtree() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let xdg = base.join("xdg");
        let shared_venv = base.join("shared-venv");
        let clone_a = base.join("clone-a");
        let clone_b = base.join("clone-b");
        std::fs::create_dir_all(clone_a.join(".git")).unwrap();
        std::fs::create_dir_all(clone_a.join("src")).unwrap();
        std::fs::create_dir_all(clone_b.join(".git")).unwrap();
        std::fs::create_dir_all(clone_b.join("src")).unwrap();
        std::fs::create_dir_all(&shared_venv).unwrap();

        let make_probe = || EnvProbe {
            versions: ToolVersions {
                runner: "9.1.1".into(),
                python: "3.14.4".into(),
                implementation: "cpython".into(),
                ..Default::default()
            },
            dists: BTreeMap::new(),
            base_prefix: "/uv/py".into(),
            prefix: shared_venv.to_string(),
            exec_prefix: shared_venv.to_string(),
            executable: "/uv/py/bin/python3.14".into(),
            cache_tag: "cpython-314".into(),
        };

        let adapter_a = PytestAdapter::new(&clone_a);
        let adapter_b = PytestAdapter::new(&clone_b);
        let _ = adapter_a.probe.set(Ok(make_probe()));
        let _ = adapter_b.probe.set(Ok(make_probe()));

        let env = Some(vec![(
            "XDG_CACHE_HOME".into(),
            xdg.clone().into_os_string(),
        )]);
        let dir_a = match adapter_a.prepare_pycache(&env).unwrap() {
            PycacheDir::Persistent(p) => p,
            other => panic!("expected persistent XDG pycache, got {other:?}"),
        };
        let dir_b = match adapter_b.prepare_pycache(&env).unwrap() {
            PycacheDir::Persistent(p) => p,
            other => panic!("expected persistent XDG pycache, got {other:?}"),
        };
        assert_eq!(
            dir_a, dir_b,
            "clones sharing interpreter + venv must share the same XDG pycache directory"
        );

        let write_pyc = |abs_source_dir: &Utf8Path, file: &str| {
            let p = pycache_subpath(&dir_a, abs_source_dir).unwrap().join(file);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"pyc").unwrap();
            p
        };

        let stdlib_pyc = write_pyc(Utf8Path::new("/uv/py/lib/python3.14"), "os.cpython-314.pyc");
        let venv_pyc = write_pyc(
            &shared_venv.join("lib/python3.14/site-packages"),
            "pytest.cpython-314.pyc",
        );
        let clone_a_pyc = write_pyc(&clone_a.join("src"), "a.cpython-314.pyc");
        let clone_b_pyc = write_pyc(&clone_b.join("src"), "b.cpython-314.pyc");

        // Preparing clone A purges ONLY clone A's working-tree subtree.
        let _ = adapter_a.prepare_pycache(&env).unwrap();
        assert!(stdlib_pyc.exists(), "stdlib bytecode must stay warm");
        assert!(venv_pyc.exists(), "shared venv bytecode must stay warm");
        assert!(!clone_a_pyc.exists(), "clone A bytecode must be purged");
        assert!(
            clone_b_pyc.exists(),
            "disjoint clone B bytecode must not be purged by clone A"
        );

        // Symlinked clone root: purges both symlinked and canonical subtrees while
        // leaving clone B, shared venv, and stdlib intact.
        #[cfg(unix)]
        {
            let link_a = base.join("link-a");
            std::os::unix::fs::symlink(&clone_a, &link_a).unwrap();
            let adapter_link = PytestAdapter::new(&link_a);
            let _ = adapter_link.probe.set(Ok(make_probe()));

            let canon_a_pyc = write_pyc(&clone_a.join("src"), "a.cpython-314.pyc");
            let link_a_pyc = write_pyc(&link_a.join("src"), "a.cpython-314.pyc");

            let _ = adapter_link.prepare_pycache(&env).unwrap();
            assert!(
                !canon_a_pyc.exists(),
                "canonical clone A subtree must be purged"
            );
            assert!(
                !link_a_pyc.exists(),
                "symlinked clone A subtree must be purged"
            );
            assert!(stdlib_pyc.exists());
            assert!(venv_pyc.exists());
            assert!(clone_b_pyc.exists());
        }
    }

    #[test]
    fn probe_cache_dirs_rejects_in_tree_and_prefers_explicit_xdg() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();

        let ext_xdg = base.join("xdg");
        let ext_home = base.join("home");
        let env = Some(vec![
            ("XDG_CACHE_HOME".into(), ext_xdg.clone().into_os_string()),
            ("HOME".into(), ext_home.clone().into_os_string()),
        ]);
        let dirs = probe_cache_dirs(&repo, &repo, &env, "test-bucket");
        assert_eq!(
            dirs,
            vec![
                ext_xdg.join("vci/test-bucket"),
                repo.join(".git/vci/test-bucket"),
                ext_home.join(".cache/vci/test-bucket"),
            ]
        );

        let in_tree_env = Some(vec![
            (
                "XDG_CACHE_HOME".into(),
                repo.join("in-tree-cache").into_os_string(),
            ),
            ("HOME".into(), repo.clone().into_os_string()),
        ]);
        let dirs = probe_cache_dirs(&repo, &repo, &in_tree_env, "test-bucket");
        assert_eq!(dirs, vec![repo.join(".git/vci/test-bucket")]);
    }

    #[test]
    fn resolve_native_executable_rejects_scripts_and_shims() {
        let t = tempfile::tempdir().unwrap();
        let base = t.path().canonicalize().unwrap();

        let script = base.join("fake-uv");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(
            resolve_native_executable(script.as_os_str(), &None).is_none(),
            "shell script wrappers must bypass cache"
        );

        let exe = std::env::current_exe().unwrap();
        let id = resolve_native_executable(exe.as_os_str(), &None)
            .expect("current test binary is a native executable");
        assert_eq!(
            Path::new(&id.canonical_path),
            std::fs::canonicalize(&exe).unwrap()
        );

        // A native binary under a `shims/` directory must still bypass cache.
        let shims = base.join("shims");
        std::fs::create_dir(&shims).unwrap();
        let shimmed = shims.join("ruby");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&exe, &shimmed).unwrap();
        #[cfg(unix)]
        assert!(
            resolve_native_executable(shimmed.as_os_str(), &None).is_none(),
            "binaries under shims/ must bypass cache"
        );
    }

    #[test]
    fn checked_cache_detects_tampering_truncation_and_unwritable_dir() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let dir = base.join("cache");
        let dirs = vec![dir.clone()];

        write_checked_cache(&dirs, "k1", &"hello".to_owned());
        assert_eq!(
            read_checked_cache::<String>(&dirs, "k1").as_deref(),
            Some("hello")
        );

        // Tampered payload fails self-checksum.
        let file = dir.join("k1.json");
        let raw = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, raw.replace("hello", "evil!")).unwrap();
        assert!(read_checked_cache::<String>(&dirs, "k1").is_none());

        // Truncated file returns None cleanly.
        std::fs::write(&file, &raw[..10]).unwrap();
        assert!(read_checked_cache::<String>(&dirs, "k1").is_none());

        // Unwritable directory (blocked by regular file) does not panic or fail.
        let blocked = base.join("blocked");
        std::fs::write(&blocked, b"file").unwrap();
        write_checked_cache(std::slice::from_ref(&blocked), "k2", &"ok".to_owned());
        assert!(read_checked_cache::<String>(&[blocked], "k2").is_none());
    }

    #[test]
    fn pytest_probe_cache_key_invalidates_on_lockfile_config_env_and_bypasses_workspace() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let proj = base.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"a\"\n").unwrap();
        std::fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
        std::fs::write(proj.join(".python-version"), "3.14.4\n").unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut a = PytestAdapter::new(&proj);
        a.uv = exe.into_os_string();

        let base_env: ChildEnv = Some(vec![("UV_PYTHON_PREFERENCE".into(), "only-managed".into())]);
        let k0 = a.probe_cache_key(&base_env).expect("cacheable");

        // Opt-out disables cache.
        let off_env: ChildEnv = Some(vec![
            ("UV_PYTHON_PREFERENCE".into(), "only-managed".into()),
            ("VCI_PYTEST_PROBE_CACHE".into(), "0".into()),
        ]);
        assert!(a.probe_cache_key(&off_env).is_none());

        // Env change invalidates key.
        let env2: ChildEnv = Some(vec![
            ("UV_PYTHON_PREFERENCE".into(), "only-managed".into()),
            ("PYTHONUTF8".into(), "1".into()),
        ]);
        assert_ne!(a.probe_cache_key(&env2).unwrap(), k0);

        // Lockfile change invalidates key.
        std::fs::write(proj.join("uv.lock"), "version = 1\n# changed\n").unwrap();
        let k_lock = a.probe_cache_key(&base_env).unwrap();
        assert_ne!(k_lock, k0);

        // .python-version change invalidates key.
        std::fs::write(proj.join(".python-version"), "3.14.5\n").unwrap();
        assert_ne!(a.probe_cache_key(&base_env).unwrap(), k_lock);

        // Workspace / uv sources in pyproject.toml bypasses cache.
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"a\"\n[tool.uv.sources]\nfoo = { path = \"../foo\" }\n",
        )
        .unwrap();
        assert!(a.probe_cache_key(&base_env).is_none());
    }

    #[test]
    fn dir_dist_fingerprint_detects_extra_dist_metadata_edit_and_pth_file() {
        let t = tempfile::tempdir().unwrap();
        let site = t.path().join("site-packages");
        let dist = site.join("pytest-9.1.1.dist-info");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.1\n").unwrap();

        let d0 = dir_dist_fingerprint(&site).unwrap();

        // Editing METADATA changes digest.
        std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.2\n").unwrap();
        let d1 = dir_dist_fingerprint(&site).unwrap();
        assert_ne!(d1, d0);

        // Dropping an extra .pth file changes digest.
        std::fs::write(site.join("extra.pth"), "/some/path\n").unwrap();
        let d2 = dir_dist_fingerprint(&site).unwrap();
        assert_ne!(d2, d1);

        // Dropping an extra dist-info changes digest.
        let extra = site.join("evil-1.0.dist-info");
        std::fs::create_dir_all(&extra).unwrap();
        std::fs::write(extra.join("METADATA"), "Name: evil\nVersion: 1.0\n").unwrap();
        let d3 = dir_dist_fingerprint(&site).unwrap();
        assert_ne!(d3, d2);
    }

    #[test]
    fn pep508_marker_and_requires_python_evaluator() {
        assert_eq!(
            eval_pep508_marker("python_full_version < '3.11'", (3, 14, 4)),
            Some(false)
        );
        assert_eq!(
            eval_pep508_marker("python_full_version >= '3.11'", (3, 14, 4)),
            Some(true)
        );
        assert_eq!(
            eval_pep508_marker("python_version == '3.14'", (3, 14, 4)),
            Some(true)
        );
        assert_eq!(
            eval_pep508_marker(
                "sys_platform == 'win32' or python_full_version < '3.10'",
                (3, 14, 4)
            ),
            Some(cfg!(windows))
        );
        assert_eq!(
            eval_pep508_marker(
                "(os_name == 'posix' and python_version >= '3.12')",
                (3, 14, 4)
            ),
            Some(!cfg!(windows))
        );
        // Unknown variables or unsupported operators bail out safely (`None`).
        assert_eq!(
            eval_pep508_marker("platform_machine == 'x86_64'", (3, 14, 4)),
            None
        );
        assert_eq!(
            eval_pep508_marker("'linux' in sys_platform", (3, 14, 4)),
            None
        );

        assert_eq!(check_requires_python(">=3.10", (3, 14, 4)), Some(true));
        assert_eq!(check_requires_python(">=3.15", (3, 14, 4)), Some(false));
        assert_eq!(
            check_requires_python(">=3.10,<3.15", (3, 14, 4)),
            Some(true)
        );
        assert_eq!(check_requires_python("~=3.14", (3, 14, 4)), None);
        assert_eq!(pep503_norm("Typing_Extensions"), "typing-extensions");
    }

    #[test]
    fn direct_venv_probe_matches_uv_run_and_falls_back_on_mismatch() {
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/pytest-app");
        if !demo.join(".venv/pyvenv.cfg").is_file()
            || Command::new("uv").arg("--version").output().is_err()
        {
            return;
        }
        let adapter = PytestAdapter::new(&demo);
        let tmp = tempfile::tempdir().unwrap();
        let script = utf8_tmp(&tmp).unwrap().join("vci_probe.py");
        std::fs::write(&script, PROBE_SCRIPT).unwrap();

        let (direct_probe, _, _) = adapter
            .try_direct_venv_probe(&None, &script)
            .expect("synced demo/pytest-app .venv should satisfy direct venv probe");

        // Compare byte-for-byte against live `uv run --locked --exact`.
        let mut fallback_vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        fallback_vars.push(("VCI_PYTEST_PROBE_CACHE".into(), "0".into()));
        fallback_vars.push(("VCI_PYTEST_DIRECT_PROBE".into(), "0".into()));
        let uv_probe = adapter.run_probe(&Some(fallback_vars)).unwrap();
        assert_eq!(direct_probe.versions, uv_probe.versions);
        assert_eq!(direct_probe.dists, uv_probe.dists);
        assert_eq!(direct_probe.prefix, uv_probe.prefix);
        assert_eq!(direct_probe.base_prefix, uv_probe.base_prefix);

        // Opt-out and overriding env vars force fallback (`None`).
        let mut opt_out: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        opt_out.push(("VCI_PYTEST_DIRECT_PROBE".into(), "0".into()));
        assert!(
            adapter
                .try_direct_venv_probe(&Some(opt_out), &script)
                .is_none()
        );

        let mut with_venv: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        with_venv.push(("VIRTUAL_ENV".into(), "/tmp/other".into()));
        assert!(
            adapter
                .try_direct_venv_probe(&Some(with_venv), &script)
                .is_none()
        );

        // Copy pyproject.toml + uv.lock into a temp dir and mutate pyproject.toml -> must reject (`--locked` parity).
        let copy = tempfile::tempdir().unwrap();
        let cdir = Utf8PathBuf::from_path_buf(copy.path().to_owned()).unwrap();
        let pyproject = std::fs::read_to_string(demo.join("pyproject.toml")).unwrap();
        std::fs::write(
            cdir.join("pyproject.toml"),
            pyproject.replace("idna==3.20", "idna==3.19"),
        )
        .unwrap();
        std::fs::copy(demo.join("uv.lock"), cdir.join("uv.lock")).unwrap();
        assert!(
            verify_pyproject_lock_and_expected_dists(&cdir, (3, 14, 4), None, None, None).is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn stat_is_stable_for_cache_rejects_future_and_racy_timestamps() {
        let mk = |ms: i64, mns: u32, cs: i64, cns: u32| StatFingerprint {
            dev: 1,
            ino: 2,
            size: 100,
            mtime_sec: ms,
            mtime_nsec: mns,
            ctime_sec: cs,
            ctime_nsec: cns,
            mode: 0o100644,
        };
        let now = (1_700_000_010, 500_000_000);
        // Future mtime or ctime is rejected.
        assert!(!stat_is_stable_for_cache(
            &mk(1_700_000_011, 0, 1_700_000_000, 1),
            now
        ));
        assert!(!stat_is_stable_for_cache(
            &mk(1_700_000_000, 1, 1_700_000_010, 600_000_000),
            now
        ));
        // Sub-second filesystem: < 20 ms old rejected, >= 20 ms accepted.
        assert!(!stat_is_stable_for_cache(
            &mk(1_700_000_010, 480_000_001, 1_700_000_000, 1),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(1_700_000_010, 480_000_000, 1_700_000_000, 1),
            now
        ));
        // Coarse 1-second filesystem (both nsec == 0): < 2 s rejected, >= 2 s accepted.
        assert!(!stat_is_stable_for_cache(
            &mk(1_700_000_009, 0, 1_700_000_009, 0),
            now
        ));
        assert!(stat_is_stable_for_cache(
            &mk(1_700_000_008, 0, 1_700_000_008, 0),
            now
        ));
    }

    #[cfg(unix)]
    #[test]
    fn pytest_stat_probe_cache_hits_and_invalidates_on_every_input_change() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("app");
        let site = proj.join(".venv/lib/python3.14/site-packages");
        let dist = site.join("pytest-9.1.1.dist-info");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
        std::fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
        std::fs::write(proj.join(".python-version"), "3.14.4\n").unwrap();
        std::fs::write(proj.join(".venv/pyvenv.cfg"), "version_info = 3.14.4\n").unwrap();
        std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.1\n").unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut a = PytestAdapter::new(&proj);
        a.uv = exe.clone().into_os_string();

        let xdg = base.join("xdg");
        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
            ("UV_PYTHON_PREFERENCE".into(), "only-managed".into()),
        ]);

        let probe_line = serde_json::json!({
            "python": "3.14.4",
            "implementation": "cpython",
            "pytest": "9.1.1",
            "dists": { "pytest": ["9.1.1"] },
            "libs": "sqlite=3.49.1",
            "basePrefix": "/uv/py",
            "prefix": proj.join(".venv").as_str(),
            "execPrefix": proj.join(".venv").as_str(),
            "executable": exe.to_string_lossy(),
            "cacheTag": "cpython-314",
        })
        .to_string();
        let deps = PytestProbeDeps {
            sys_path: vec![PytestSysPathDep {
                path: site.to_string(),
                kind: "dir".into(),
            }],
            has_zip_path: false,
            pyvenv_cfg: proj.join(".venv/pyvenv.cfg").to_string(),
            sys_executable: exe.to_string_lossy().into_owned(),
            executable: exe.to_string_lossy().into_owned(),
            ext_files: vec![],
        };

        // Wait past the 20 ms racy-timestamp guard so stat cache writes cleanly.
        std::thread::sleep(std::time::Duration::from_millis(35));

        let cdirs = pytest_xdg_cache_dirs(&proj, &proj, &env, PYTEST_PROBE_CACHE_BUCKET);
        let sdirs = probe_cache_dirs(&proj, &proj, &env, PYTEST_PROBE_STAT_CACHE_BUCKET);
        let keys = a.probe_cache_keys(&env).expect("content keys");
        let skey = a.probe_stat_lookup_key(&env).expect("stat key");

        let write_both = || {
            let (cpath, resolved) = write_pytest_probe_cache(
                &cdirs,
                &keys.portable_key,
                &keys.venv_root,
                &keys.repo_roots,
                &probe_line,
                &deps,
                true,
            )
            .expect("write content");
            a.write_pytest_probe_stat_cache_from_entry(
                &sdirs,
                &skey,
                &env,
                &cpath,
                &resolved,
                None,
                find_git_repo(&proj).as_ref(),
                None,
                false,
            );
            cpath
        };

        let _ = write_both();
        let hit = read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env)
            .expect("warm stat cache hit");
        assert_eq!(hit.versions.runner, "9.1.1");
        assert_eq!(hit.versions.python, "3.14.4");

        // Updating `.git/` directory mtime must NOT invalidate the stat cache.
        std::fs::write(repo.join(".git/vci-marker"), b"1").unwrap();
        std::fs::remove_file(repo.join(".git/vci-marker")).unwrap();
        assert!(
            read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some(),
            ".git directory mtime churn must not bust stat cache"
        );

        // Changing env changes lookup key.
        let env2: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
            ("UV_PYTHON_PREFERENCE".into(), "only-managed".into()),
            ("PYTHONUTF8".into(), "1".into()),
        ]);
        assert_ne!(a.probe_stat_lookup_key(&env2).unwrap(), skey);

        // 1. Editing pyproject.toml invalidates stat cache.
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"app\"\n# edit\n",
        )
        .unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::thread::sleep(std::time::Duration::from_millis(35));
        let _ = write_both();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 2. Editing uv.lock invalidates stat cache.
        std::fs::write(proj.join("uv.lock"), "version = 1\n# lock-edit\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::thread::sleep(std::time::Duration::from_millis(35));
        let _ = write_both();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 3. Editing .python-version invalidates stat cache.
        std::fs::write(proj.join(".python-version"), "3.14.5\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::thread::sleep(std::time::Duration::from_millis(35));
        let _ = write_both();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 4. Adding uv.toml invalidates stat cache.
        std::fs::write(proj.join("uv.toml"), "offline = true\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::fs::remove_file(proj.join("uv.toml")).unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 5. Editing .venv/pyvenv.cfg invalidates stat cache.
        std::fs::write(proj.join(".venv/pyvenv.cfg"), "version_info = 3.14.5\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::thread::sleep(std::time::Duration::from_millis(35));
        let _ = write_both();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 6. Editing site-packages METADATA invalidates stat cache.
        std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.2\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::thread::sleep(std::time::Duration::from_millis(35));
        let _ = write_both();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 7. Adding an extra .pth file in site-packages invalidates stat cache.
        std::fs::write(site.join("extra.pth"), "/tmp\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
        std::fs::remove_file(site.join("extra.pth")).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(35));
        let cpath = write_both();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_some());

        // 8. Corrupting or deleting pytest-probe-v2/<content_key>.json invalidates stat cache.
        std::fs::write(&cpath, "not json\n").unwrap();
        assert!(read_pytest_probe_stat_cache(&sdirs, &skey, &proj, &a.uv, &env).is_none());
    }

    #[test]
    fn pytest_xdg_cache_dirs_prefers_xdg_and_home_over_git_common_dir() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let home = base.join("home");
        let xdg = base.join("custom-xdg");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        // Without XDG_CACHE_HOME: $HOME/.cache/vci/<bucket> precedes .git/vci/<bucket>.
        let env_home: ChildEnv = Some(vec![("HOME".into(), home.as_str().into())]);
        let dirs_home = pytest_xdg_cache_dirs(&repo, &repo, &env_home, PYTEST_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_home,
            vec![
                home.join(".cache/vci").join(PYTEST_PROBE_CACHE_BUCKET),
                repo.join(".git/vci").join(PYTEST_PROBE_CACHE_BUCKET),
            ]
        );

        // With explicit XDG_CACHE_HOME: XDG precedes .git/vci and omits $HOME/.cache.
        let env_xdg: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
        ]);
        let dirs_xdg = pytest_xdg_cache_dirs(&repo, &repo, &env_xdg, PYTEST_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_xdg,
            vec![
                xdg.join("vci").join(PYTEST_PROBE_CACHE_BUCKET),
                repo.join(".git/vci").join(PYTEST_PROBE_CACHE_BUCKET),
            ]
        );

        // In-tree XDG_CACHE_HOME is rejected and falls back to $HOME/.cache then .git/vci.
        let env_inside: ChildEnv = Some(vec![
            ("HOME".into(), home.as_str().into()),
            (
                "XDG_CACHE_HOME".into(),
                repo.join("inside-xdg").as_str().into(),
            ),
        ]);
        let dirs_inside =
            pytest_xdg_cache_dirs(&repo, &repo, &env_inside, PYTEST_PROBE_CACHE_BUCKET);
        assert_eq!(
            dirs_inside,
            vec![
                home.join(".cache/vci").join(PYTEST_PROBE_CACHE_BUCKET),
                repo.join(".git/vci").join(PYTEST_PROBE_CACHE_BUCKET),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn pytest_portable_probe_cache_hits_across_clones_and_invalidates_fail_closed() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let xdg = base.join("xdg");
        let sys_lib = base.join("sys/libsqlite.so");
        std::fs::create_dir_all(sys_lib.parent().unwrap()).unwrap();
        std::fs::write(&sys_lib, b"sqlite-so-v1").unwrap();
        let exe = std::env::current_exe().unwrap();

        let make_clone = |name: &str| {
            let repo = base.join(name);
            let proj = repo.join("app");
            let venv = proj.join(".venv");
            let bin_dir = venv.join("bin");
            let site = venv.join("lib/python3.14/site-packages");
            let dist = site.join("pytest-9.1.1.dist-info");
            std::fs::create_dir_all(repo.join(".git")).unwrap();
            std::fs::create_dir_all(&bin_dir).unwrap();
            std::fs::create_dir_all(&dist).unwrap();
            std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
            std::fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
            std::fs::write(proj.join(".python-version"), "3.14.4\n").unwrap();
            std::fs::write(
                venv.join("pyvenv.cfg"),
                "home = /opt/uv/python/bin\nversion_info = 3.14.4\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&exe, bin_dir.join("python")).unwrap();
            std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.1\n").unwrap();
            (repo, proj, venv, site, dist)
        };

        let (repo_a, proj_a, venv_a, site_a, _dist_a) = make_clone("clone-a");
        let (repo_b, proj_b, venv_b, site_b, dist_b) = make_clone("clone-b");

        let mut a = PytestAdapter::new(&proj_a);
        a.uv = exe.clone().into_os_string();
        let mut b = PytestAdapter::new(&proj_b);
        b.uv = exe.clone().into_os_string();

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
            ("UV_PYTHON_PREFERENCE".into(), "only-managed".into()),
        ]);

        let keys_a = a.probe_cache_keys(&env).expect("keys a");
        let keys_b = b.probe_cache_keys(&env).expect("keys b");
        assert_eq!(
            keys_a.portable_key, keys_b.portable_key,
            "identical clones must share the same portable probe cache key"
        );
        assert_ne!(
            keys_a.local_key, keys_b.local_key,
            "clone-scoped fallback keys must differ across clones"
        );

        let absent_zip = base.join("sys/python314.zip");
        let probe_line_a = serde_json::json!({
            "python": "3.14.4",
            "implementation": "cpython",
            "pytest": "9.1.1",
            "dists": { "pytest": ["9.1.1"] },
            "libs": "sqlite=3.50.4",
            "basePrefix": "/opt/uv/python",
            "prefix": venv_a.as_str(),
            "execPrefix": venv_a.as_str(),
            "executable": exe.to_string_lossy(),
            "cacheTag": "cpython-314",
        })
        .to_string();
        let deps_a = PytestProbeDeps {
            sys_path: vec![
                PytestSysPathDep {
                    path: absent_zip.to_string(),
                    kind: "absent".into(),
                },
                PytestSysPathDep {
                    path: site_a.to_string(),
                    kind: "dir".into(),
                },
            ],
            has_zip_path: false,
            pyvenv_cfg: venv_a.join("pyvenv.cfg").to_string(),
            sys_executable: venv_a.join("bin/python").to_string(),
            executable: exe.to_string_lossy().into_owned(),
            ext_files: vec![sys_lib.to_string()],
        };

        let pdirs_a = pytest_xdg_cache_dirs(&proj_a, &proj_a, &env, PYTEST_PROBE_CACHE_BUCKET);
        let ldirs_a = probe_cache_dirs(&proj_a, &proj_a, &env, PYTEST_PROBE_CACHE_BUCKET);
        let (written_path, _) = write_pytest_probe_cache_with_fallback(
            &pdirs_a,
            &ldirs_a,
            &keys_a,
            &probe_line_a,
            &deps_a,
        )
        .expect("portable write");
        assert!(
            written_path.starts_with(xdg.join("vci").join(PYTEST_PROBE_CACHE_BUCKET)),
            "portable entry must be written under XDG cache: {written_path}"
        );
        assert!(
            !repo_a.join(".git/vci").exists(),
            "XDG-first portable write must not touch .git/vci"
        );

        // Fresh clone B hits the XDG entry and remaps prefix/exec_prefix to clone B's .venv!
        let pdirs_b = pytest_xdg_cache_dirs(&proj_b, &proj_b, &env, PYTEST_PROBE_CACHE_BUCKET);
        let (hit_b, resolved_b, _) = read_pytest_probe_cache_with_entry(
            &pdirs_b,
            &keys_b.portable_key,
            &keys_b.venv_root,
            true,
        )
        .expect("clone B must hit portable XDG cache");
        assert_eq!(hit_b.versions.python, "3.14.4");
        assert_eq!(hit_b.versions.runner, "9.1.1");
        assert_eq!(hit_b.prefix, venv_b.as_str());
        assert_eq!(hit_b.exec_prefix, venv_b.as_str());
        assert!(
            !resolved_b.probe_line.contains(repo_a.as_str()),
            "clone A path must not leak into clone B probe_line: {}",
            resolved_b.probe_line
        );

        // 1. Mutating a .venv package METADATA in clone B invalidates fail-closed.
        std::fs::write(dist_b.join("METADATA"), "Name: pytest\nVersion: 9.1.2\n").unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_none()
        );
        std::fs::write(dist_b.join("METADATA"), "Name: pytest\nVersion: 9.1.1\n").unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_some()
        );

        // 2. Editing pyvenv.cfg in clone B invalidates fail-closed.
        std::fs::write(
            venv_b.join("pyvenv.cfg"),
            "home = /opt/uv/python/bin\nversion_info = 3.14.5\n",
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_none()
        );
        std::fs::write(
            venv_b.join("pyvenv.cfg"),
            "home = /opt/uv/python/bin\nversion_info = 3.14.4\n",
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_some()
        );

        // 3. Adding a .pth editable path in clone B invalidates fail-closed.
        std::fs::write(site_b.join("editable.pth"), format!("{}/src\n", proj_b)).unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_none()
        );
        std::fs::remove_file(site_b.join("editable.pth")).unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_some()
        );

        // 4. Adding/editing direct_url.json in clone B invalidates fail-closed.
        std::fs::write(
            dist_b.join("direct_url.json"),
            r#"{"url":"file:///tmp/x","dir_info":{"editable":true}}"#,
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_none()
        );
        std::fs::remove_file(dist_b.join("direct_url.json")).unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_some()
        );

        // 5. Same-second / racy edit to sys_lib invalidates fail-closed via lazy SHA-256.
        std::fs::write(&sys_lib, b"sqlite-so-v2").unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_none()
        );
        std::fs::write(&sys_lib, b"sqlite-so-v1").unwrap();
        let _ = write_pytest_probe_cache_with_fallback(
            &pdirs_a,
            &ldirs_a,
            &keys_a,
            &probe_line_a,
            &deps_a,
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(
                &pdirs_b,
                &keys_b.portable_key,
                &keys_b.venv_root,
                true,
            )
            .is_some()
        );

        // 6. Ancestor pyproject.toml and pytest.ini changes invalidate the portable key!
        std::fs::write(
            repo_b.join("pyproject.toml"),
            "[tool.ruff]\nline-length = 100\n",
        )
        .unwrap();
        assert_ne!(
            b.probe_cache_keys(&env).unwrap().portable_key,
            keys_a.portable_key,
            "ancestor pyproject.toml must invalidate portable key"
        );
        std::fs::remove_file(repo_b.join("pyproject.toml")).unwrap();
        assert_eq!(
            b.probe_cache_keys(&env).unwrap().portable_key,
            keys_a.portable_key
        );

        std::fs::write(repo_b.join("pytest.ini"), "[pytest]\naddopts = -q\n").unwrap();
        assert_ne!(
            b.probe_cache_keys(&env).unwrap().portable_key,
            keys_a.portable_key,
            "ancestor pytest.ini must invalidate portable key"
        );
        std::fs::remove_file(repo_b.join("pytest.ini")).unwrap();
        assert_eq!(
            b.probe_cache_keys(&env).unwrap().portable_key,
            keys_a.portable_key
        );
    }

    #[cfg(unix)]
    #[test]
    fn pytest_portable_probe_cache_refuses_to_poison_on_editable_or_repo_paths() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let exe = std::env::current_exe().unwrap();

        let make_clone = |name: &str| {
            let repo = base.join(name);
            let proj = repo.join("app");
            let venv = proj.join(".venv");
            let bin_dir = venv.join("bin");
            let site = venv.join("lib/python3.14/site-packages");
            let dist = site.join("pytest-9.1.1.dist-info");
            std::fs::create_dir_all(repo.join(".git")).unwrap();
            std::fs::create_dir_all(proj.join("src")).unwrap();
            std::fs::create_dir_all(&bin_dir).unwrap();
            std::fs::create_dir_all(&dist).unwrap();
            std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
            std::fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
            std::fs::write(
                venv.join("pyvenv.cfg"),
                "home = /opt/uv/python/bin\nversion_info = 3.14.4\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&exe, bin_dir.join("python")).unwrap();
            std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.1\n").unwrap();
            (repo, proj, venv, site, dist)
        };

        let (_repo_a, proj_a, venv_a, site_a, dist_a) = make_clone("clone-a");
        let (_repo_b, proj_b, _venv_b, _site_b, _dist_b) = make_clone("clone-b");

        let mut a = PytestAdapter::new(&proj_a);
        a.uv = exe.clone().into_os_string();
        let mut b = PytestAdapter::new(&proj_b);
        b.uv = exe.clone().into_os_string();

        let base_probe_line = |base_prefix: &str| {
            serde_json::json!({
                "python": "3.14.4",
                "implementation": "cpython",
                "pytest": "9.1.1",
                "dists": { "pytest": ["9.1.1"] },
                "libs": "sqlite=3.50.4",
                "basePrefix": base_prefix,
                "prefix": venv_a.as_str(),
                "execPrefix": venv_a.as_str(),
                "executable": exe.to_string_lossy(),
                "cacheTag": "cpython-314",
            })
            .to_string()
        };

        let base_deps = || PytestProbeDeps {
            sys_path: vec![PytestSysPathDep {
                path: site_a.to_string(),
                kind: "dir".into(),
            }],
            has_zip_path: false,
            pyvenv_cfg: venv_a.join("pyvenv.cfg").to_string(),
            sys_executable: venv_a.join("bin/python").to_string(),
            executable: exe.to_string_lossy().into_owned(),
            ext_files: vec![],
        };

        let assert_refuses_portable_and_falls_back_local =
            |case: &str, probe_line: &str, deps: &PytestProbeDeps| {
                let xdg = base.join(format!("xdg-{case}"));
                let env: ChildEnv = Some(vec![
                    ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
                    ("UV_PYTHON_PREFERENCE".into(), "only-managed".into()),
                ]);
                let keys_a = a.probe_cache_keys(&env).unwrap();
                let keys_b = b.probe_cache_keys(&env).unwrap();
                let pdirs_a =
                    pytest_xdg_cache_dirs(&proj_a, &proj_a, &env, PYTEST_PROBE_CACHE_BUCKET);
                let ldirs_a = probe_cache_dirs(&proj_a, &proj_a, &env, PYTEST_PROBE_CACHE_BUCKET);
                let pdirs_b =
                    pytest_xdg_cache_dirs(&proj_b, &proj_b, &env, PYTEST_PROBE_CACHE_BUCKET);
                let ldirs_b = probe_cache_dirs(&proj_b, &proj_b, &env, PYTEST_PROBE_CACHE_BUCKET);

                let (written_path, _) = write_pytest_probe_cache_with_fallback(
                    &pdirs_a, &ldirs_a, &keys_a, probe_line, deps,
                )
                .unwrap_or_else(|| panic!("{case}: expected clone-scoped fallback write"));

                // Portable key MUST NOT exist (no poisoning!).
                assert!(
                    !xdg.join("vci")
                        .join(PYTEST_PROBE_CACHE_BUCKET)
                        .join(format!("{}.json", keys_a.portable_key))
                        .exists(),
                    "{case}: portable cache must not be poisoned"
                );
                assert_eq!(
                    written_path.file_name(),
                    Some(format!("{}.json", keys_a.local_key).as_str()),
                    "{case}: expected fallback under local_key"
                );

                // Clone A hits its clone-scoped local_key; Clone B misses BOTH portable and local!
                assert!(
                    read_pytest_probe_cache_with_entry(
                        &ldirs_a,
                        &keys_a.local_key,
                        &keys_a.venv_root,
                        false,
                    )
                    .is_some(),
                    "{case}: clone A should still hit clone-scoped local_key"
                );
                assert!(
                    read_pytest_probe_cache_with_entry(
                        &pdirs_b,
                        &keys_b.portable_key,
                        &keys_b.venv_root,
                        true,
                    )
                    .is_none(),
                    "{case}: clone B must miss portable key"
                );
                assert!(
                    read_pytest_probe_cache_with_entry(
                        &ldirs_b,
                        &keys_b.local_key,
                        &keys_b.venv_root,
                        false,
                    )
                    .is_none(),
                    "{case}: clone B must miss local key"
                );
            };

        // Case 1: sys_path_check references an absolute repo path outside .venv (editable src).
        let mut deps_src = base_deps();
        deps_src.sys_path.push(PytestSysPathDep {
            path: proj_a.join("src").to_string(),
            kind: "dir".into(),
        });
        assert_refuses_portable_and_falls_back_local(
            "sys-path-in-repo",
            &base_probe_line("/opt/uv/python"),
            &deps_src,
        );

        // Case 2: .pth file inside .venv embeds an absolute repo path.
        std::fs::write(site_a.join("editable.pth"), format!("{}/src\n", proj_a)).unwrap();
        assert_refuses_portable_and_falls_back_local(
            "pth-abs-repo",
            &base_probe_line("/opt/uv/python"),
            &base_deps(),
        );
        std::fs::remove_file(site_a.join("editable.pth")).unwrap();

        // Case 3: PEP 660 dynamic editable .pth (`import ...`).
        std::fs::write(
            site_a.join("__editable__.app.pth"),
            "import __editable___app_finder; __editable___app_finder.install()\n",
        )
        .unwrap();
        assert_refuses_portable_and_falls_back_local(
            "pth-pep660-import",
            &base_probe_line("/opt/uv/python"),
            &base_deps(),
        );
        std::fs::remove_file(site_a.join("__editable__.app.pth")).unwrap();

        // Case 4: Relative .pth escaping .venv into repo.
        std::fs::write(site_a.join("rel.pth"), "../../../../src\n").unwrap();
        assert_refuses_portable_and_falls_back_local(
            "pth-rel-escape",
            &base_probe_line("/opt/uv/python"),
            &base_deps(),
        );
        std::fs::remove_file(site_a.join("rel.pth")).unwrap();

        // Case 5: direct_url.json marking editable/file install.
        std::fs::write(
            dist_a.join("direct_url.json"),
            format!(r#"{{"url":"file://{proj_a}","dir_info":{{"editable":true}}}}"#),
        )
        .unwrap();
        assert_refuses_portable_and_falls_back_local(
            "direct-url-editable",
            &base_probe_line("/opt/uv/python"),
            &base_deps(),
        );
        std::fs::remove_file(dist_a.join("direct_url.json")).unwrap();

        // Case 6: probe_line embeds an absolute repo path (e.g. basePrefix inside repo).
        assert_refuses_portable_and_falls_back_local(
            "probe-line-repo-path",
            &base_probe_line(proj_a.join("py").as_str()),
            &base_deps(),
        );

        // Case 7: ext_file inside repo outside .venv.
        let repo_so = proj_a.join("src/local.so");
        std::fs::write(&repo_so, b"so").unwrap();
        let mut deps_so = base_deps();
        deps_so.ext_files.push(repo_so.to_string());
        assert_refuses_portable_and_falls_back_local(
            "ext-file-in-repo",
            &base_probe_line("/opt/uv/python"),
            &deps_so,
        );
        std::fs::remove_file(&repo_so).unwrap();

        // Case 8: pyvenv.cfg embeds an absolute repo path.
        std::fs::write(
            venv_a.join("pyvenv.cfg"),
            format!("home = {proj_a}/custom-py/bin\nversion_info = 3.14.4\n"),
        )
        .unwrap();
        assert_refuses_portable_and_falls_back_local(
            "pyvenv-cfg-repo-path",
            &base_probe_line("/opt/uv/python"),
            &base_deps(),
        );
    }

    #[cfg(unix)]
    #[test]
    fn uv_python_dir_cache_hits_and_invalidates_on_config_or_env() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut a = PytestAdapter::new(&proj);
        a.uv = exe.into_os_string();

        let xdg = base.join("xdg");
        let env: ChildEnv = Some(vec![("XDG_CACHE_HOME".into(), xdg.into_os_string())]);
        std::thread::sleep(std::time::Duration::from_millis(35));

        let dirs = probe_cache_dirs(&proj, &proj, &env, PYTEST_PROBE_STAT_CACHE_BUCKET);
        let key = a.uv_python_dir_cache_key(&env).expect("key");
        a.write_uv_python_dir_cache(&dirs, &key, &env, "/opt/uv/python");
        assert_eq!(
            read_uv_python_dir_cache(&dirs, &key, &proj, &a.uv, &env).as_deref(),
            Some("/opt/uv/python")
        );

        // .git directory mtime update does not bust cache.
        std::fs::write(repo.join(".git/tmp"), b"x").unwrap();
        std::fs::remove_file(repo.join(".git/tmp")).unwrap();
        assert_eq!(
            read_uv_python_dir_cache(&dirs, &key, &proj, &a.uv, &env).as_deref(),
            Some("/opt/uv/python")
        );

        // Adding uv.toml invalidates cache.
        std::fs::write(proj.join("uv.toml"), "python-install-dir = \"/other\"\n").unwrap();
        assert!(read_uv_python_dir_cache(&dirs, &key, &proj, &a.uv, &env).is_none());

        // Changing UV_PYTHON_INSTALL_DIR changes key.
        let env2: ChildEnv = Some(vec![("UV_PYTHON_INSTALL_DIR".into(), "/custom".into())]);
        assert_ne!(a.uv_python_dir_cache_key(&env2).unwrap(), key);
    }

    #[test]
    fn direct_venv_run_checks_console_script_batch_heuristic_and_fallbacks() {
        // Console script validation.
        let t = tempfile::tempdir().unwrap();
        let good = t.path().join("pytest-good");
        std::fs::write(
            &good,
            "#!/venv/bin/python\nfrom pytest import console_main\nconsole_main()\n",
        )
        .unwrap();
        assert!(pytest_console_script_valid(&good));

        let bad = t.path().join("pytest-bad");
        std::fs::write(&bad, "#!/bin/sh\necho tampered\n").unwrap();
        if !cfg!(windows) {
            assert!(!pytest_console_script_valid(&bad));
        }
        assert!(!pytest_console_script_valid(&t.path().join("missing")));

        // Batch threshold & env override heuristic.
        let clean: ChildEnv = Some(vec![]);
        let force_on: ChildEnv = Some(vec![(PYTEST_BATCH_ENV.into(), "1".into())]);
        let force_off: ChildEnv = Some(vec![(PYTEST_BATCH_ENV.into(), "0".into())]);
        assert!(!should_use_pytest_batch(1, 4, &force_on));
        assert_eq!(should_use_pytest_batch(2, 4, &clean), cfg!(unix));
        assert_eq!(should_use_pytest_batch(4, 4, &clean), cfg!(unix));
        assert_eq!(should_use_pytest_batch(5, 4, &clean), cfg!(unix));
        assert_eq!(should_use_pytest_batch(2, 4, &force_on), cfg!(unix));
        assert!(!should_use_pytest_batch(8, 4, &force_off));

        // Direct venv run fallback when .venv is missing.
        let missing_venv = Utf8PathBuf::from_path_buf(t.path().join("no-venv")).unwrap();
        std::fs::create_dir_all(&missing_venv).unwrap();
        std::fs::write(
            missing_venv.join("pyproject.toml"),
            "[project]\nname = \"x\"\n",
        )
        .unwrap();
        std::fs::write(missing_venv.join("uv.lock"), "version = 1\n").unwrap();
        let a_missing = PytestAdapter::new(&missing_venv);
        assert!(a_missing.verified_direct_venv_for_run(&None).is_none());

        // On synced demo/pytest-app, direct run verifies cleanly and respects opt-out & overrides.
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/pytest-app");
        if !demo.join(".venv/pyvenv.cfg").is_file()
            || Command::new("uv").arg("--version").output().is_err()
        {
            return;
        }
        let adapter = PytestAdapter::new(&demo);
        assert!(adapter.verified_direct_venv_for_run(&None).is_some());

        let mut opt_out: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        opt_out.push((PYTEST_DIRECT_RUN_ENV.into(), "0".into()));
        assert!(
            adapter
                .verified_direct_venv_for_run(&Some(opt_out))
                .is_none()
        );

        let mut with_venv: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        with_venv.push(("VIRTUAL_ENV".into(), "/tmp/other".into()));
        assert!(
            adapter
                .verified_direct_venv_for_run(&Some(with_venv))
                .is_none()
        );

        let mut custom_uv = PytestAdapter::new(&demo);
        custom_uv.uv = "/usr/bin/env".into();
        assert!(custom_uv.verified_direct_venv_for_run(&None).is_none());
    }

    #[test]
    fn direct_venv_and_fork_batch_match_uv_run_attestation_parity() {
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/pytest-app");
        if !demo.join(".venv/pyvenv.cfg").is_file()
            || Command::new("uv").arg("--version").output().is_err()
        {
            return;
        }
        let files: Vec<String> = vec![
            "tests/test_a.py".into(),
            "tests/test_b.py".into(),
            "tests/test_c.py".into(),
            "tests/test_d.py".into(),
        ];

        let run_with = |extra: &[(&str, &str)]| {
            let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
                .filter(|(k, _)| {
                    !matches!(
                        k.to_str(),
                        Some(PYTEST_DIRECT_RUN_ENV | PYTEST_BATCH_ENV | "VIRTUAL_ENV")
                    )
                })
                .collect();
            for (k, v) in extra {
                vars.push((OsString::from(k), OsString::from(v)));
            }
            let adapter = PytestAdapter::new(&demo);
            let mut out = adapter.run_collect(&files, &Some(vars)).unwrap();
            assert_eq!(out.exit_code, Some(0));
            assert_eq!(out.files.len(), 4);
            for obs in &mut out.files {
                if let Some(res) = obs.result.as_mut() {
                    res.duration_ms = 0;
                }
            }
            out.files
        };

        let uv_obs = run_with(&[(PYTEST_DIRECT_RUN_ENV, "0")]);
        let direct_obs = run_with(&[(PYTEST_BATCH_ENV, "0")]);
        assert_eq!(
            direct_obs, uv_obs,
            "direct .venv run must produce 100% identical Observed records to uv run"
        );

        #[cfg(unix)]
        {
            let batch_obs = run_with(&[(PYTEST_BATCH_ENV, "1")]);
            assert_eq!(
                batch_obs, uv_obs,
                "fork-per-file batch run must produce 100% identical Observed records to uv run"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn probe_and_direct_venv_keys_ignore_xdg_cache_home_and_hit_across_xdg_paths() {
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/pytest-app");
        if !demo.join("uv.lock").is_file() || Command::new("uv").arg("--version").output().is_err()
        {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(tmp.path().join("proj")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::copy(demo.join("pyproject.toml"), proj.join("pyproject.toml")).unwrap();
        std::fs::copy(demo.join("uv.lock"), proj.join("uv.lock")).unwrap();
        if demo.join(".python-version").is_file() {
            std::fs::copy(demo.join(".python-version"), proj.join(".python-version")).unwrap();
        }
        let sync = Command::new("uv")
            .args([
                "sync",
                "--locked",
                "--link-mode=copy",
                "--project",
                proj.as_str(),
            ])
            .output()
            .unwrap();
        assert!(
            sync.status.success(),
            "uv sync failed: {}",
            String::from_utf8_lossy(&sync.stderr)
        );
        std::thread::sleep(std::time::Duration::from_millis(30));

        let xdg_a = tmp.path().join("xdg-a");
        let xdg_b = tmp.path().join("xdg-b");
        std::fs::create_dir_all(&xdg_a).unwrap();
        std::fs::create_dir_all(&xdg_b).unwrap();

        let make_env = |xdg: Option<&Path>| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
                .filter(|(k, _)| {
                    !matches!(
                        k.to_str(),
                        Some(
                            "XDG_CACHE_HOME"
                                | "VCI_PYTEST_PROBE_CACHE"
                                | "VCI_PROBE_CACHE"
                                | "VIRTUAL_ENV"
                                | "UV_PYTHON_PREFERENCE"
                        )
                    )
                })
                .collect();
            if let Some(x) = xdg {
                vars.push(("XDG_CACHE_HOME".into(), x.as_os_str().to_owned()));
            }
            Some(vars)
        };

        let env_a = make_env(Some(&xdg_a));
        let env_b = make_env(Some(&xdg_b));
        let env_unset = make_env(None);

        let adapter = PytestAdapter::new(&proj);
        let keys_a = adapter.probe_cache_keys(&env_a).unwrap();
        let keys_b = adapter.probe_cache_keys(&env_b).unwrap();
        let keys_u = adapter.probe_cache_keys(&env_unset).unwrap();
        assert_eq!(
            keys_a.portable_key, keys_b.portable_key,
            "portable probe cache key must be invariant to XDG_CACHE_HOME"
        );
        assert_eq!(
            keys_a.portable_key, keys_u.portable_key,
            "portable probe cache key must match whether XDG_CACHE_HOME is set or unset"
        );
        assert_eq!(keys_a.local_key, keys_b.local_key);
        assert_eq!(
            adapter.probe_stat_lookup_key(&env_a),
            adapter.probe_stat_lookup_key(&env_b)
        );
        assert_eq!(
            adapter.uv_python_dir_cache_key(&env_a),
            adapter.uv_python_dir_cache_key(&env_b)
        );
        assert_eq!(
            direct_venv_cache_key(&adapter.project_dir, &adapter.uv, &env_a, true),
            direct_venv_cache_key(&adapter.project_dir, &adapter.uv, &env_b, true)
        );

        // Warm probe cache in xdg_a, copy bucket into xdg_b, and confirm xdg_b hits
        // directly from the portable cache without needing a fresh probe spawn.
        let probe_adapter = PytestAdapter::new(&proj);
        let p_a = probe_adapter.probe(&env_a).unwrap().clone();
        drop(probe_adapter);
        let src_bucket = xdg_a.join("vci").join(PYTEST_PROBE_CACHE_BUCKET);
        let dst_bucket = xdg_b.join("vci").join(PYTEST_PROBE_CACHE_BUCKET);
        std::fs::create_dir_all(&dst_bucket).unwrap();
        let mut copied = 0usize;
        for ent in std::fs::read_dir(&src_bucket).unwrap() {
            let ent = ent.unwrap();
            std::fs::copy(ent.path(), dst_bucket.join(ent.file_name())).unwrap();
            copied += 1;
        }
        assert!(copied > 0, "expected portable probe cache entry in xdg_a");

        let hit = read_pytest_probe_cache_with_entry(
            &[Utf8PathBuf::from_path_buf(dst_bucket).unwrap()],
            &keys_b.portable_key,
            &keys_b.venv_root,
            true,
        );
        assert!(
            hit.is_some(),
            "portable probe cache must hit across distinct XDG_CACHE_HOME paths"
        );
        let hit = hit.unwrap().0;
        assert_eq!(hit.versions, p_a.versions);
        assert_eq!(hit.dists, p_a.dists);
        assert_eq!(hit.prefix, p_a.prefix);
        assert_eq!(hit.executable, p_a.executable);
    }

    #[cfg(unix)]
    #[test]
    fn prepare_pycache_preserves_in_repo_plugin_bytecode_and_invalidates_on_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = Utf8PathBuf::from_path_buf(tmp.path().join("repo")).unwrap();
        let proj = repo.join("demo/pytest-app");
        let plugin = repo.join("py/pytest-plugin");
        let pkg = plugin.join(PLUGIN_MODULE);
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("__init__.py"), "# v1\n").unwrap();
        std::fs::write(pkg.join("_collector.py"), "X = 1\n").unwrap();

        let pyc_root = Utf8PathBuf::from_path_buf(tmp.path().join("pyc")).unwrap();
        let repo_canon = repo.canonicalize_utf8().unwrap();
        let pkg_canon = pkg.canonicalize_utf8().unwrap();

        let make_guard = || {
            let digest = hash_plugin_py_sources(&pkg_canon).unwrap();
            PluginPycGuard {
                stamp_name: ".vci-plugin-test.sha256".into(),
                digest,
                roots: vec![pkg_canon.clone()],
            }
        };

        // Run 1: stamp absent -> purges and writes stamp.
        let g1 = make_guard();
        let pyc = prepare_persistent_pycache(
            &pyc_root,
            std::slice::from_ref(&repo_canon),
            &[],
            Some(&g1),
        )
        .unwrap();
        let plugin_pyc_dir = pycache_subpath(&pyc, &pkg_canon).unwrap();
        let app_pyc_dir = pycache_subpath(&pyc, &repo_canon.join("demo")).unwrap();
        std::fs::create_dir_all(&plugin_pyc_dir).unwrap();
        std::fs::create_dir_all(&app_pyc_dir).unwrap();
        let plugin_pyc = plugin_pyc_dir.join("_collector.cpython-314.pyc");
        let app_pyc = app_pyc_dir.join("app.cpython-314.pyc");
        std::fs::write(&plugin_pyc, b"warm-plugin-pyc").unwrap();
        std::fs::write(&app_pyc, b"stale-app-pyc").unwrap();

        // Run 2 (unchanged plugin): plugin .pyc preserved, repo app .pyc purged!
        let g2 = make_guard();
        let _ = prepare_persistent_pycache(
            &pyc_root,
            std::slice::from_ref(&repo_canon),
            &[],
            Some(&g2),
        )
        .unwrap();
        assert!(
            plugin_pyc.exists(),
            "unchanged in-repo plugin bytecode must be preserved"
        );
        assert!(
            !app_pyc.exists(),
            "non-plugin repo bytecode must still be purged"
        );

        // Run 3 (plugin edited): stale plugin .pyc MUST be purged fail-closed!
        std::fs::write(pkg.join("_collector.py"), "X = 2\n").unwrap();
        let g3 = make_guard();
        assert_ne!(g2.digest, g3.digest);
        let _ = prepare_persistent_pycache(
            &pyc_root,
            std::slice::from_ref(&repo_canon),
            &[],
            Some(&g3),
        )
        .unwrap();
        assert!(
            !plugin_pyc.exists(),
            "edited in-repo plugin bytecode must be purged fail-closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_venv_stat_cache_hits_and_invalidates_on_metadata_or_lock_change() {
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/pytest-app");
        if !demo.join("uv.lock").is_file() || Command::new("uv").arg("--version").output().is_err()
        {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(tmp.path().join("proj")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::copy(demo.join("pyproject.toml"), proj.join("pyproject.toml")).unwrap();
        std::fs::copy(demo.join("uv.lock"), proj.join("uv.lock")).unwrap();
        if demo.join(".python-version").is_file() {
            std::fs::copy(demo.join(".python-version"), proj.join(".python-version")).unwrap();
        }
        // Use `--link-mode=copy` so mutating `.dist-info/METADATA` below never
        // writes through a hardlink into the shared uv archive cache or races
        // with parallel tests updating `ctime` on shared hardlinked inodes.
        let sync = Command::new("uv")
            .args([
                "sync",
                "--locked",
                "--link-mode=copy",
                "--project",
                proj.as_str(),
            ])
            .output()
            .unwrap();
        assert!(
            sync.status.success(),
            "uv sync failed: {}",
            String::from_utf8_lossy(&sync.stderr)
        );
        // Let mtimes age past the 20 ms racy-timestamp guard so the cache write is eligible.
        std::thread::sleep(std::time::Duration::from_millis(30));

        let xdg = tmp.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                !matches!(
                    k.to_str(),
                    Some(
                        "XDG_CACHE_HOME"
                            | "VCI_PYTEST_PROBE_CACHE"
                            | "VCI_PROBE_CACHE"
                            | "VIRTUAL_ENV"
                            | "UV_PYTHON_PREFERENCE"
                    )
                )
            })
            .collect();
        vars.push(("XDG_CACHE_HOME".into(), xdg.as_os_str().to_owned()));
        let env = Some(vars);

        let adapter = PytestAdapter::new(&proj);
        let v1 = adapter.verify_direct_venv(&env, true).unwrap();
        let key = direct_venv_cache_key(&adapter.project_dir, &adapter.uv, &env, true).unwrap();
        let dirs = probe_cache_dirs(
            &adapter.project_dir,
            &adapter.raw_project_dir,
            &env,
            PYTEST_DIRECT_VENV_CACHE_BUCKET,
        );
        let single_dir = [dirs[0].clone()];
        let hit = read_direct_venv_cache(
            &single_dir,
            &key,
            &adapter.project_dir,
            &adapter.uv,
            &env,
            true,
        );
        assert!(hit.is_some(), "expected direct-venv-v1 cache hit");
        assert_eq!(hit.unwrap().expected_dists, v1.expected_dists);

        // Real on-disk edit to a site-packages .dist-info/METADATA must invalidate fail-closed.
        let entry: DirectVenvCacheEntry = read_checked_cache(&single_dir, &key).unwrap();
        let meta_path = entry
            .site_child_stats
            .iter()
            .find(|(p, _)| p.ends_with("/METADATA"))
            .map(|(p, _)| Utf8PathBuf::from(p))
            .expect("expected a .dist-info/METADATA entry in site_child_stats");
        let orig_meta = std::fs::read(&meta_path).unwrap();
        let mut edited_meta = orig_meta.clone();
        edited_meta.extend_from_slice(b"\n");
        std::fs::write(&meta_path, &edited_meta).unwrap();
        assert!(
            read_direct_venv_cache(
                &single_dir,
                &key,
                &adapter.project_dir,
                &adapter.uv,
                &env,
                true,
            )
            .is_none(),
            "edited .dist-info/METADATA must invalidate direct-venv-v1 cache fail-closed"
        );
        std::fs::write(&meta_path, &orig_meta).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));

        // Re-warm and verify a real on-disk edit to uv.lock invalidates fail-closed.
        let _ = adapter.verify_direct_venv(&env, true).unwrap();
        assert!(
            read_direct_venv_cache(
                &single_dir,
                &key,
                &adapter.project_dir,
                &adapter.uv,
                &env,
                true,
            )
            .is_some(),
            "re-warmed direct-venv-v1 cache must hit"
        );
        let mut lock_bytes = std::fs::read(proj.join("uv.lock")).unwrap();
        lock_bytes.extend_from_slice(b"\n# edited\n");
        std::fs::write(proj.join("uv.lock"), &lock_bytes).unwrap();
        assert!(
            read_direct_venv_cache(
                &single_dir,
                &key,
                &adapter.project_dir,
                &adapter.uv,
                &env,
                true,
            )
            .is_none(),
            "edited uv.lock must invalidate direct-venv-v1 cache fail-closed"
        );
    }

    #[test]
    fn pycache_key_for_roots_relocates_across_clones_and_shares_venv_bytecode() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let xdg = base.join("xdg");
        let clone_a = base.join("clone-a");
        let clone_b = base.join("clone-b");
        let proj_a = clone_a.join("demo/pytest-app");
        let proj_b = clone_b.join("demo/pytest-app");
        let other_proj = clone_a.join("demo/other-app");
        for p in [&proj_a, &proj_b, &other_proj] {
            std::fs::create_dir_all(p.join(".venv/lib/python3.14/site-packages")).unwrap();
            std::fs::create_dir_all(p.join("src")).unwrap();
        }
        std::fs::create_dir_all(clone_a.join(".git")).unwrap();
        std::fs::create_dir_all(clone_b.join(".git")).unwrap();

        let make_probe = |venv: &Utf8Path| EnvProbe {
            versions: ToolVersions {
                runner: "9.1.1".into(),
                python: "3.14.4".into(),
                implementation: "cpython".into(),
                ..Default::default()
            },
            dists: BTreeMap::new(),
            base_prefix: "/uv/py".into(),
            prefix: venv.to_string(),
            exec_prefix: venv.to_string(),
            executable: "/uv/py/bin/python3.14".into(),
            cache_tag: "cpython-314".into(),
        };

        let ka = pycache_key_for_roots(
            &make_probe(&proj_a.join(".venv")),
            &[clone_a.clone(), proj_a.clone()],
        );
        let kb = pycache_key_for_roots(
            &make_probe(&proj_b.join(".venv")),
            &[clone_b.clone(), proj_b.clone()],
        );
        let k_other = pycache_key_for_roots(
            &make_probe(&other_proj.join(".venv")),
            &[clone_a.clone(), other_proj.clone()],
        );
        assert_eq!(
            ka, kb,
            "fresh clones of the same repo must share one XDG pycache key"
        );
        assert_ne!(
            ka, k_other,
            "distinct sibling projects in a monorepo must keep disjoint pycache keys"
        );

        let adapter_a = PytestAdapter::new(&proj_a);
        let adapter_b = PytestAdapter::new(&proj_b);
        let _ = adapter_a.probe.set(Ok(make_probe(&proj_a.join(".venv"))));
        let _ = adapter_b.probe.set(Ok(make_probe(&proj_b.join(".venv"))));

        let env: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            xdg.clone().into_os_string(),
        )]);
        let dir_a = match adapter_a.prepare_pycache(&env).unwrap() {
            PycacheDir::Persistent(p) => p,
            other => panic!("expected persistent XDG pycache, got {other:?}"),
        };
        let dir_b = match adapter_b.prepare_pycache(&env).unwrap() {
            PycacheDir::Persistent(p) => p,
            other => panic!("expected persistent XDG pycache, got {other:?}"),
        };
        assert_eq!(dir_a, dir_b);

        #[cfg(unix)]
        {
            // Clone A writes a .venv site-packages .pyc through its symlinked venv slot.
            let venv_a_pyc =
                pycache_subpath(&dir_a, &proj_a.join(".venv/lib/python3.14/site-packages"))
                    .unwrap()
                    .join("pytest.cpython-314.pyc");
            std::fs::create_dir_all(venv_a_pyc.parent().unwrap()).unwrap();
            std::fs::write(&venv_a_pyc, b"shared-pyc").unwrap();

            // Clone B immediately sees the exact same .pyc through its own symlinked venv slot.
            let venv_b_pyc =
                pycache_subpath(&dir_b, &proj_b.join(".venv/lib/python3.14/site-packages"))
                    .unwrap()
                    .join("pytest.cpython-314.pyc");
            assert_eq!(
                std::fs::read(&venv_b_pyc).unwrap(),
                b"shared-pyc",
                "clone B must inherit clone A's compiled .venv bytecode via shared slot"
            );

            // Repo source bytecode in clone A is purged on re-prepare without touching shared .venv or clone B.
            let repo_a_pyc = pycache_subpath(&dir_a, &proj_a.join("src"))
                .unwrap()
                .join("a.cpython-314.pyc");
            let repo_b_pyc = pycache_subpath(&dir_b, &proj_b.join("src"))
                .unwrap()
                .join("b.cpython-314.pyc");
            std::fs::create_dir_all(repo_a_pyc.parent().unwrap()).unwrap();
            std::fs::create_dir_all(repo_b_pyc.parent().unwrap()).unwrap();
            std::fs::write(&repo_a_pyc, b"stale-a").unwrap();
            std::fs::write(&repo_b_pyc, b"keep-b").unwrap();

            let _ = adapter_a.prepare_pycache(&env).unwrap();
            assert!(!repo_a_pyc.exists(), "clone A repo bytecode must be purged");
            assert!(repo_b_pyc.exists(), "clone B repo bytecode must survive");
            assert!(
                venv_a_pyc.exists() && venv_b_pyc.exists(),
                "shared .venv bytecode slot must survive repo purge"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn pytest_portable_probe_cache_ignores_pycache_and_prompt_and_fails_closed() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = base.join("xdg/vci/pytest-probe-v2");
        let exe = std::env::current_exe().unwrap();
        let stdlib_dir = base.join("uv-python/lib/python3.14");
        std::fs::create_dir_all(&stdlib_dir).unwrap();

        let mk_clone = |name: &str, prompt: &str, with_pycache: bool| {
            let repo = base.join(name);
            let proj = repo.join("demo/pytest-app");
            let venv = proj.join(".venv");
            let site = venv.join("lib/python3.14/site-packages");
            std::fs::create_dir_all(repo.join(".git")).unwrap();
            std::fs::create_dir_all(venv.join("bin")).unwrap();
            std::fs::create_dir_all(site.join("pytest-9.1.1.dist-info")).unwrap();
            std::os::unix::fs::symlink(&exe, venv.join("bin/python")).unwrap();
            std::fs::write(
                venv.join("pyvenv.cfg"),
                format!(
                    "home = {}\nimplementation = CPython\nversion_info = 3.14.4\ninclude-system-site-packages = false\nprompt = {prompt}\n",
                    exe.parent().unwrap().display()
                ),
            )
            .unwrap();
            std::fs::write(
                site.join("pytest-9.1.1.dist-info/METADATA"),
                "Name: pytest\nVersion: 9.1.1\n",
            )
            .unwrap();
            if with_pycache {
                std::fs::create_dir_all(site.join("__pycache__")).unwrap();
                std::fs::write(site.join("__pycache__/py.cpython-314.pyc"), b"pyc").unwrap();
            }
            (repo, proj, venv, site)
        };

        // Clone A ran plain pytest (has site-packages/__pycache__ and prompt = clone-a).
        let (repo_a, proj_a, venv_a, site_a) = mk_clone("clone-a", "clone-a", true);
        // Clone B is a fresh `uv sync` (no site-packages/__pycache__ and prompt = clone-b).
        let (_repo_b, _proj_b, venv_b, site_b) = mk_clone("clone-b", "clone-b", false);

        assert_eq!(
            dir_dist_fingerprint(site_a.as_std_path()),
            dir_dist_fingerprint(site_b.as_std_path()),
            "real __pycache__ directory in site-packages must not change dir_dist_fingerprint"
        );

        let probe_line = serde_json::json!({
            "python": "3.14.4",
            "implementation": "cpython",
            "pytest": "9.1.1",
            "dists": { "pytest": ["9.1.1"] },
            "libs": "sqlite=3.50.4",
            "basePrefix": stdlib_dir.parent().unwrap().parent().unwrap().as_str(),
            "prefix": venv_a.as_str(),
            "execPrefix": venv_a.as_str(),
            "executable": exe.to_string_lossy(),
            "cacheTag": "cpython-314",
        })
        .to_string();
        let deps = PytestProbeDeps {
            pyvenv_cfg: venv_a.join("pyvenv.cfg").to_string(),
            sys_executable: venv_a.join("bin/python").to_string(),
            executable: exe.to_string_lossy().into_owned(),
            sys_path: vec![
                PytestSysPathDep {
                    path: stdlib_dir.to_string(),
                    kind: "dir".into(),
                },
                PytestSysPathDep {
                    path: site_a.to_string(),
                    kind: "dir".into(),
                },
            ],
            has_zip_path: false,
            ext_files: Vec::new(),
        };
        let dirs = vec![cache_dir];
        let key = "portable-pycache-prompt-key";
        let written = write_pytest_probe_cache(
            &dirs,
            key,
            &venv_a,
            &[repo_a, proj_a],
            &probe_line,
            &deps,
            true,
        );
        assert!(written.is_some(), "clone A must write portable cache entry");

        // Clone B hits Clone A's portable entry despite no __pycache__ and different prompt!
        let (probe_b, _, _) = read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true)
            .expect("fresh uv sync clone B must hit portable cache entry");
        assert_eq!(probe_b.prefix, venv_b.as_str());
        assert_eq!(probe_b.versions.runner, "9.1.1");

        // Fail-closed 1: a regular file or symlink named `__pycache__` in site-packages MUST invalidate!
        std::fs::write(site_b.join("__pycache__"), b"not-a-dir").unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true).is_none(),
            "regular file named __pycache__ must invalidate fail-closed"
        );
        std::fs::remove_file(site_b.join("__pycache__")).unwrap();
        std::os::unix::fs::symlink(&stdlib_dir, site_b.join("__pycache__")).unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true).is_none(),
            "symlink named __pycache__ must invalidate fail-closed"
        );
        std::fs::remove_file(site_b.join("__pycache__")).unwrap();
        assert!(read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true).is_some());

        // Fail-closed 2: changing ANY non-prompt key in pyvenv.cfg MUST invalidate!
        let cfg_b = venv_b.join("pyvenv.cfg");
        let orig_cfg_b = std::fs::read_to_string(&cfg_b).unwrap();
        std::fs::write(
            &cfg_b,
            orig_cfg_b.replace(
                "include-system-site-packages = false",
                "include-system-site-packages = true",
            ),
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true).is_none(),
            "changing include-system-site-packages in pyvenv.cfg must invalidate fail-closed"
        );

        // Fail-closed 3: duplicate key or malformed line in pyvenv.cfg MUST fail closed!
        std::fs::write(&cfg_b, format!("{orig_cfg_b}version_info = 3.14.4\n")).unwrap();
        assert!(
            pyvenv_cfg_content_digest(cfg_b.as_std_path(), false, &[]).is_none(),
            "duplicate key in pyvenv.cfg must fail closed"
        );
        std::fs::write(
            &cfg_b,
            format!("{orig_cfg_b}malformed-line-without-equals\n"),
        )
        .unwrap();
        assert!(
            pyvenv_cfg_content_digest(cfg_b.as_std_path(), false, &[]).is_none(),
            "malformed line in pyvenv.cfg must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn direct_venv_cache_hits_with_uv_python_preference_and_skip_site_probe_parity() {
        if Command::new("uv").arg("--version").output().is_err() {
            return;
        }
        let demo = Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../demo/pytest-app")
            .canonicalize_utf8()
            .unwrap();
        if !demo.join("uv.lock").is_file() {
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(tmp.path().join("proj")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::copy(demo.join("pyproject.toml"), proj.join("pyproject.toml")).unwrap();
        std::fs::copy(demo.join("uv.lock"), proj.join("uv.lock")).unwrap();
        if demo.join(".python-version").is_file() {
            std::fs::copy(demo.join(".python-version"), proj.join(".python-version")).unwrap();
        }
        let sync = Command::new("uv")
            .args([
                "sync",
                "--locked",
                "--link-mode=copy",
                "--project",
                proj.as_str(),
            ])
            .env("UV_PYTHON_PREFERENCE", "only-managed")
            .output()
            .unwrap();
        if !sync.status.success() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));

        let xdg = tmp.path().join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let base_vars = |extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
                .filter(|(k, _)| {
                    !matches!(
                        k.to_str(),
                        Some(
                            "XDG_CACHE_HOME"
                                | "VCI_PYTEST_PROBE_CACHE"
                                | "VCI_PROBE_CACHE"
                                | "VIRTUAL_ENV"
                                | "UV_PYTHON_PREFERENCE"
                                | "UV_PYTHON_INSTALL_DIR"
                                | "PYTHONSTARTUP"
                                | "PYTHONHOME"
                                | "PYTHONUSERBASE"
                        )
                    )
                })
                .collect();
            vars.push(("XDG_CACHE_HOME".into(), xdg.as_os_str().to_owned()));
            for (k, v) in extra {
                vars.push((OsString::from(k), OsString::from(v)));
            }
            Some(vars)
        };

        let env_pref = base_vars(&[("UV_PYTHON_PREFERENCE", "only-managed")]);
        let adapter = PytestAdapter::new(&proj);
        let key = direct_venv_cache_key(&adapter.project_dir, &adapter.uv, &env_pref, true)
            .expect("UV_PYTHON_PREFERENCE=only-managed must still produce a direct-venv cache key");
        let v1 = adapter
            .verify_direct_venv(&env_pref, true)
            .expect("expected verified direct venv with UV_PYTHON_PREFERENCE=only-managed");
        assert!(can_skip_site_in_direct_probe(
            &adapter.project_dir,
            &v1,
            &env_pref
        ));

        let dirs = probe_cache_dirs(
            &adapter.project_dir,
            &adapter.raw_project_dir,
            &env_pref,
            PYTEST_DIRECT_VENV_CACHE_BUCKET,
        );
        let single_dir = [dirs[0].clone()];
        let hit = read_direct_venv_cache(
            &single_dir,
            &key,
            &adapter.project_dir,
            &adapter.uv,
            &env_pref,
            true,
        )
        .expect("direct-venv cache must hit with UV_PYTHON_PREFERENCE=only-managed");
        assert_eq!(hit.expected_dists, v1.expected_dists);
        assert_eq!(hit.site_packages, v1.site_packages);
        assert_eq!(hit.base_lib_dir, v1.base_lib_dir);

        // Changing UV_PYTHON_INSTALL_DIR to an unrelated directory must fail closed on read.
        let other_dir = tmp.path().join("other-pythons");
        std::fs::create_dir_all(&other_dir).unwrap();
        let env_other = base_vars(&[
            ("UV_PYTHON_PREFERENCE", "only-managed"),
            ("UV_PYTHON_INSTALL_DIR", other_dir.to_str().unwrap()),
        ]);
        assert!(
            read_direct_venv_cache(
                &single_dir,
                &key,
                &adapter.project_dir,
                &adapter.uv,
                &env_other,
                true,
            )
            .is_none(),
            "mismatched UV_PYTHON_INSTALL_DIR must fail closed even if reusing cache key"
        );

        // `-S` direct venv probe must produce 100% identical EnvProbe to `uv run`
        // and refuse `-S` when `sitecustomize.py` or `PYTHONSTARTUP` is present.
        let script = tmp.path().join("probe.py");
        std::fs::write(&script, PROBE_SCRIPT).unwrap();
        let script_u = Utf8PathBuf::from_path_buf(script).unwrap();
        let (direct_probe, _, _) = adapter
            .try_direct_venv_probe(&env_pref, &script_u)
            .expect("direct -S probe must succeed");
        let uv_out = adapter.probe_cmd(&env_pref, &script_u).output().unwrap();
        assert!(uv_out.status.success());
        let uv_line = String::from_utf8_lossy(&uv_out.stdout)
            .lines()
            .rev()
            .find_map(|l| l.strip_prefix("VCI-PROBE "))
            .unwrap()
            .to_owned();
        let uv_probe = parse_probe(&uv_line).unwrap();
        assert_eq!(direct_probe.versions, uv_probe.versions);
        assert_eq!(direct_probe.dists, uv_probe.dists);
        assert_eq!(direct_probe.prefix, uv_probe.prefix);
        assert_eq!(direct_probe.base_prefix, uv_probe.base_prefix);
        assert_eq!(direct_probe.cache_tag, uv_probe.cache_tag);

        let env_startup = base_vars(&[("PYTHONSTARTUP", "/tmp/startup.py")]);
        assert!(!can_skip_site_in_direct_probe(
            &adapter.project_dir,
            &v1,
            &env_startup
        ));
        std::fs::write(proj.join("sitecustomize.py"), "x = 1\n").unwrap();
        assert!(!can_skip_site_in_direct_probe(
            &adapter.project_dir,
            &v1,
            &env_pref
        ));
        std::fs::remove_file(proj.join("sitecustomize.py")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn portable_probe_cache_stat_check_fast_path_hits_same_xdg_and_invalidates_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let cache_dir = root.join("cache");
        let stdlib_dir = root.join("uv-python/lib/python3.14");
        std::fs::create_dir_all(&stdlib_dir).unwrap();
        std::fs::write(stdlib_dir.join("os.py"), "# stdlib\n").unwrap();
        let exe = root.join("uv-python/bin/python3.14");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"\x7fELF-fake-python").unwrap();

        let mk_clone = |name: &str| {
            let repo = root.join(name);
            let proj = repo.join("demo/pytest-app");
            let venv = proj.join(".venv");
            let site = venv.join("lib/python3.14/site-packages");
            std::fs::create_dir_all(venv.join("bin")).unwrap();
            std::fs::create_dir_all(site.join("pytest-9.1.1.dist-info")).unwrap();
            std::os::unix::fs::symlink(&exe, venv.join("bin/python")).unwrap();
            std::fs::write(
                venv.join("pyvenv.cfg"),
                format!(
                    "home = {}\nimplementation = CPython\nversion_info = 3.14.4\ninclude-system-site-packages = false\nprompt = {name}\n",
                    exe.parent().unwrap()
                ),
            )
            .unwrap();
            std::fs::write(
                site.join("pytest-9.1.1.dist-info/METADATA"),
                "Name: pytest\nVersion: 9.1.1\n",
            )
            .unwrap();
            (repo, proj, venv, site)
        };

        let (repo_a, proj_a, venv_a, site_a) = mk_clone("clone-a");
        let (_repo_b, _proj_b, venv_b, site_b) = mk_clone("clone-b");
        // Wait past the 20 ms racy-timestamp guard so stat_check and pyvenv_cfg_stat are populated.
        std::thread::sleep(std::time::Duration::from_millis(30));

        let probe_line = serde_json::json!({
            "python": "3.14.4",
            "implementation": "cpython",
            "pytest": "9.1.1",
            "dists": { "pytest": ["9.1.1"] },
            "libs": "sqlite=3.50.4",
            "basePrefix": stdlib_dir.parent().unwrap().parent().unwrap().as_str(),
            "prefix": venv_a.as_str(),
            "execPrefix": venv_a.as_str(),
            "executable": exe.as_str(),
            "cacheTag": "cpython-314",
        })
        .to_string();
        let deps = PytestProbeDeps {
            pyvenv_cfg: venv_a.join("pyvenv.cfg").to_string(),
            sys_executable: venv_a.join("bin/python").to_string(),
            executable: exe.to_string(),
            sys_path: vec![
                PytestSysPathDep {
                    path: stdlib_dir.to_string(),
                    kind: "dir".into(),
                },
                PytestSysPathDep {
                    path: site_a.to_string(),
                    kind: "dir".into(),
                },
            ],
            has_zip_path: false,
            ext_files: Vec::new(),
        };
        let dirs = vec![cache_dir];
        let key = "stat-fast-path-key";
        let (_, written_resolved) = write_pytest_probe_cache(
            &dirs,
            key,
            &venv_a,
            &[repo_a, proj_a],
            &probe_line,
            &deps,
            true,
        )
        .expect("must write portable cache with stat_check");
        assert!(written_resolved.sys_path_stats.is_some());
        assert!(written_resolved.pyvenv_cfg_stat.is_some());

        let stored: PytestCacheEntry = read_checked_cache(&dirs, key).unwrap();
        assert!(stored.pyvenv_cfg_stat.is_some());
        assert!(
            stored
                .sys_path_checks
                .iter()
                .all(|c| c.stat_check.is_some())
        );

        // Same-XDG hit (same inode) AND cross-clone fresh-uv-sync hit (different .venv inode,
        // shared stdlib inode) must both hit and carry sys_path_stats directly!
        let (_, res_a, _) = read_pytest_probe_cache_with_entry(&dirs, key, &venv_a, true)
            .expect("same-XDG read must hit via stat_check fast-path");
        assert!(res_a.sys_path_stats.is_some());
        let (probe_b, res_b, _) = read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true)
            .expect("fresh-clone read must hit via fallback to dir_dist_fingerprint_and_stats");
        assert_eq!(probe_b.prefix, venv_b.as_str());
        assert!(res_b.sys_path_stats.is_some());

        // In-place METADATA mutation on clone A must invalidate stat_check AND fail closed!
        std::fs::write(
            site_a.join("pytest-9.1.1.dist-info/METADATA"),
            "Name: pytest\nVersion: 9.1.2\n",
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(&dirs, key, &venv_a, true).is_none(),
            "in-place METADATA edit must invalidate stat_check and fail closed"
        );
        // Same for clone B!
        std::fs::write(
            site_b.join("pytest-9.1.1.dist-info/METADATA"),
            "Name: pytest\nVersion: 9.1.2\n",
        )
        .unwrap();
        assert!(
            read_pytest_probe_cache_with_entry(&dirs, key, &venv_b, true).is_none(),
            "in-place METADATA edit on fresh clone must invalidate fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fast_path_uv_python_dir_respects_precedence_and_fails_closed_on_overrides() {
        let t = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = base.join("repo");
        let proj = repo.join("app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();

        let home = base.join("home");
        let home_uv_py = home.join(".local/share/uv/python");
        let xdg_data = base.join("xdg-data");
        let xdg_uv_py = xdg_data.join("uv/python");
        let xdg_cfg = base.join("xdg-cfg");
        let custom_install = base.join("custom-install");
        for d in [&home_uv_py, &xdg_uv_py, &xdg_cfg, &custom_install] {
            std::fs::create_dir_all(d).unwrap();
        }

        // Reuse the test binary as a known native `uv` identity so the test
        // does not require `uv` on PATH.
        let fake_uv_bin = native_binary_identity_at(&std::env::current_exe().unwrap()).unwrap();
        let mut a = PytestAdapter::new(&proj);
        a.uv = OsString::from("uv");

        // 1. Default $HOME/.local/share/uv/python
        let env_home: ChildEnv = Some(vec![
            ("HOME".into(), home.as_os_str().to_owned()),
            ("XDG_CONFIG_HOME".into(), xdg_cfg.as_os_str().to_owned()),
            ("XDG_CONFIG_DIRS".into(), xdg_cfg.as_os_str().to_owned()),
        ]);
        assert_eq!(
            a.fast_path_uv_python_dir(&env_home, Some(&fake_uv_bin))
                .as_deref(),
            Some(home_uv_py.as_str())
        );

        // 2. $XDG_DATA_HOME/uv/python takes precedence over $HOME
        let env_xdg: ChildEnv = Some(vec![
            ("HOME".into(), home.as_os_str().to_owned()),
            ("XDG_DATA_HOME".into(), xdg_data.as_os_str().to_owned()),
            ("XDG_CONFIG_HOME".into(), xdg_cfg.as_os_str().to_owned()),
            ("XDG_CONFIG_DIRS".into(), xdg_cfg.as_os_str().to_owned()),
        ]);
        assert_eq!(
            a.fast_path_uv_python_dir(&env_xdg, Some(&fake_uv_bin))
                .as_deref(),
            Some(xdg_uv_py.as_str())
        );

        // 3. $UV_PYTHON_INSTALL_DIR takes precedence over $XDG_DATA_HOME and config files
        let env_install: ChildEnv = Some(vec![
            ("HOME".into(), home.as_os_str().to_owned()),
            ("XDG_DATA_HOME".into(), xdg_data.as_os_str().to_owned()),
            (
                "UV_PYTHON_INSTALL_DIR".into(),
                custom_install.as_os_str().to_owned(),
            ),
        ]);
        assert_eq!(
            a.fast_path_uv_python_dir(&env_install, Some(&fake_uv_bin))
                .as_deref(),
            Some(custom_install.as_str())
        );

        // 4. Nonexistent candidate fails closed to None (spawns `uv python dir`)
        let missing = base.join("does-not-exist");
        let env_missing: ChildEnv = Some(vec![(
            "UV_PYTHON_INSTALL_DIR".into(),
            missing.as_os_str().to_owned(),
        )]);
        assert!(
            a.fast_path_uv_python_dir(&env_missing, Some(&fake_uv_bin))
                .is_none()
        );

        // 5. UV_CONFIG_FILE fails closed
        let env_cfg_file: ChildEnv = Some(vec![
            ("HOME".into(), home.as_os_str().to_owned()),
            (
                "UV_CONFIG_FILE".into(),
                base.join("any.toml").into_os_string(),
            ),
        ]);
        assert!(
            a.fast_path_uv_python_dir(&env_cfg_file, Some(&fake_uv_bin))
                .is_none()
        );

        // 6. Project `uv.toml` fails closed
        std::fs::write(proj.join("uv.toml"), "python-install-dir = \"/opt/py\"\n").unwrap();
        assert!(
            a.fast_path_uv_python_dir(&env_home, Some(&fake_uv_bin))
                .is_none()
        );
        std::fs::remove_file(proj.join("uv.toml")).unwrap();

        // 7. Ancestor `uv.toml` fails closed
        std::fs::write(repo.join("uv.toml"), "").unwrap();
        assert!(
            a.fast_path_uv_python_dir(&env_home, Some(&fake_uv_bin))
                .is_none()
        );
        std::fs::remove_file(repo.join("uv.toml")).unwrap();

        // 8. `pyproject.toml` mentioning `python-install-dir` fails closed
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"app\"\n[tool.uv]\npython-install-dir = \"/opt/py\"\n",
        )
        .unwrap();
        assert!(
            a.fast_path_uv_python_dir(&env_home, Some(&fake_uv_bin))
                .is_none()
        );
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();

        // 9. $XDG_CONFIG_HOME/uv/uv.toml fails closed
        std::fs::create_dir_all(xdg_cfg.join("uv")).unwrap();
        std::fs::write(xdg_cfg.join("uv/uv.toml"), "").unwrap();
        assert!(
            a.fast_path_uv_python_dir(&env_home, Some(&fake_uv_bin))
                .is_none()
        );
        std::fs::remove_file(xdg_cfg.join("uv/uv.toml")).unwrap();

        // 10. Custom VCI_UV wrapper never uses the fast-path
        a.uv = OsString::from("/custom/uv-wrapper");
        assert!(
            a.fast_path_uv_python_dir(&env_home, Some(&fake_uv_bin))
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn stat_non_symlink_matches_stat_fingerprint_and_rejects_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("regular.txt");
        let link = t.path().join("link.txt");
        std::fs::write(&file, b"hello").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(stat_non_symlink(&file), stat_fingerprint(&file));
        assert!(stat_non_symlink(&link).is_none());
    }

    #[test]
    fn probe_script_uses_pure_posix_and_stubs_functools_around_sqlite3() {
        assert!(
            !PROBE_SCRIPT.contains("import os, sys"),
            "PROBE_SCRIPT must not eagerly import stdlib os on POSIX"
        );
        assert!(
            PROBE_SCRIPT.contains("import posix as _px"),
            "PROBE_SCRIPT must use built-in posix directly on POSIX"
        );
        assert!(
            PROBE_SCRIPT.contains("sys.modules[\"functools\"] = _ft_stub"),
            "PROBE_SCRIPT must stub functools around _sqlite3 to avoid compiling functools/collections"
        );
        assert!(
            PROBE_SCRIPT.contains("_px._exit(0)"),
            "PROBE_SCRIPT must fast-exit after flushing stdio on POSIX"
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_cache_keys_captures_input_stats_and_uv_config_clean_fail_closed() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let proj = repo.join("app");
        let home = root.join("home");
        let xdg_cfg = root.join("xdg-cfg");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&xdg_cfg).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let fake_uv = bin_dir.join("uv");
        std::fs::copy(std::env::current_exe().unwrap(), fake_uv.as_std_path()).unwrap();
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();
        std::fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();

        let mut a = PytestAdapter::new(&proj);
        a.uv = OsString::from(fake_uv.as_str());
        let env: ChildEnv = Some(vec![
            ("PATH".into(), OsString::from(bin_dir.as_str())),
            ("HOME".into(), OsString::from(home.as_str())),
            ("XDG_CONFIG_HOME".into(), OsString::from(xdg_cfg.as_str())),
        ]);

        // 1. Clean project: captured input_stats match collect_probe_input_stats_with_git
        //    and uv_config_clean is true.
        let keys = a.probe_cache_keys(&env).expect("clean keys");
        assert!(
            keys.uv_config_clean,
            "clean project must mark uv_config_clean"
        );
        let expected_stats = a
            .collect_probe_input_stats_with_git(&env, a.git_repo())
            .expect("expected stats");
        assert_eq!(
            keys.input_stats.as_ref(),
            Some(&expected_stats),
            "single-pass input_stats must match collect_probe_input_stats_with_git exactly"
        );

        // 2. `pyproject.toml` containing `python-install-dir` flips uv_config_clean=false.
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"app\"\n[tool.uv]\npython-install-dir = \"/opt/py\"\n",
        )
        .unwrap();
        let keys_pydir = a
            .probe_cache_keys(&env)
            .expect("keys with python-install-dir");
        assert!(!keys_pydir.uv_config_clean);
        std::fs::write(proj.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();

        // 3. Ancestor `uv.toml` flips uv_config_clean=false.
        std::fs::write(repo.join("uv.toml"), "").unwrap();
        let keys_uvtoml = a
            .probe_cache_keys(&env)
            .expect("keys with ancestor uv.toml");
        assert!(!keys_uvtoml.uv_config_clean);
        std::fs::remove_file(repo.join("uv.toml")).unwrap();

        // 4. $XDG_CONFIG_HOME/uv/uv.toml flips uv_config_clean=false.
        std::fs::create_dir_all(xdg_cfg.join("uv")).unwrap();
        std::fs::write(xdg_cfg.join("uv/uv.toml"), "").unwrap();
        let keys_xdg = a.probe_cache_keys(&env).expect("keys with xdg uv.toml");
        assert!(!keys_xdg.uv_config_clean);
        std::fs::remove_file(xdg_cfg.join("uv/uv.toml")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dir_dist_fingerprint_and_stats_checked_rejects_non_portable_single_pass() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let venv = repo.join(".venv");
        let site = venv.join("lib/python3.14/site-packages");
        let dist = site.join("pytest-9.1.1.dist-info");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("METADATA"), "Name: pytest\nVersion: 9.1.1\n").unwrap();
        let repo_roots = vec![repo.clone()];

        // Clean site-packages succeeds and matches unchecked digest identically.
        let unchecked = dir_dist_fingerprint_and_stats(site.as_std_path()).expect("unchecked");
        let checked =
            dir_dist_fingerprint_and_stats_checked(site.as_std_path(), Some((&venv, &repo_roots)))
                .expect("clean portable");
        assert_eq!(unchecked.0, checked.0);

        // Editable direct_url.json fails closed in the same single pass.
        std::fs::write(
            dist.join("direct_url.json"),
            r#"{"url":"file:///repo","dir_info":{"editable":true}}"#,
        )
        .unwrap();
        assert!(
            dir_dist_fingerprint_and_stats_checked(site.as_std_path(), Some((&venv, &repo_roots)))
                .is_none(),
            "editable direct_url.json must fail closed"
        );
        std::fs::remove_file(dist.join("direct_url.json")).unwrap();

        // sitecustomize.py fails closed.
        std::fs::write(site.join("sitecustomize.py"), "x = 1\n").unwrap();
        assert!(
            dir_dist_fingerprint_and_stats_checked(site.as_std_path(), Some((&venv, &repo_roots)))
                .is_none(),
            "sitecustomize.py must fail closed"
        );
        std::fs::remove_file(site.join("sitecustomize.py")).unwrap();

        // .pth embedding repo root fails closed.
        std::fs::write(site.join("local.pth"), format!("{repo}\n")).unwrap();
        assert!(
            dir_dist_fingerprint_and_stats_checked(site.as_std_path(), Some((&venv, &repo_roots)))
                .is_none(),
            "repo-referencing .pth must fail closed"
        );
        std::fs::remove_file(site.join("local.pth")).unwrap();

        // Symlinked .dist-info fails closed.
        let ext_dist = root.join("ext.dist-info");
        std::fs::create_dir_all(&ext_dist).unwrap();
        std::fs::write(ext_dist.join("METADATA"), "Name: ext\nVersion: 1.0\n").unwrap();
        std::os::unix::fs::symlink(&ext_dist, site.join("ext-1.0.dist-info")).unwrap();
        assert!(
            dir_dist_fingerprint_and_stats_checked(site.as_std_path(), Some((&venv, &repo_roots)))
                .is_none(),
            "symlinked .dist-info must fail closed"
        );
    }

    #[test]
    fn pure_rust_probe_metadata_and_pyvenv_parsers_fail_closed() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().to_owned()).unwrap();

        // 1. Metadata parsing: case-insensitive keys, continuation lines, first-wins, PKG-INFO fallback.
        let dist = root.join("pkg-1.0.dist-info");
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(
            dist.join("PKG-INFO"),
            "Metadata-Version: 2.1\nname: My_Pkg.One\nSummary: folded\n Name: Ignored\nVERSION: 1.2.3\nVersion: 9.9.9\n\nBody\nName: BodyName\n",
        )
        .unwrap();
        let (meta_p, _) = find_dist_info_metadata_file(dist.as_std_path()).expect("PKG-INFO");
        assert!(meta_p.ends_with("PKG-INFO"));
        assert_eq!(
            read_dist_info_metadata(&meta_p),
            Some(("my-pkg-one".to_owned(), "1.2.3".to_owned()))
        );

        // 2. Strict pyvenv.cfg parser: accepts standard uv cfg, rejects unknown & duplicate keys.
        let cfg = root.join("pyvenv.cfg");
        std::fs::write(
            &cfg,
            "home = /opt/py/bin\nimplementation = CPython\nuv = 0.14.0\nversion_info = 3.14.4\ninclude-system-site-packages = false\nprompt = app\n",
        )
        .unwrap();
        let parsed = parse_pyvenv_cfg_strict(cfg.as_std_path()).expect("standard pyvenv.cfg");
        assert_eq!(
            parsed.get("implementation").map(String::as_str),
            Some("CPython")
        );

        std::fs::write(&cfg, "home = /opt/py/bin\ncustom-hook = yes\n").unwrap();
        assert!(
            parse_pyvenv_cfg_strict(cfg.as_std_path()).is_none(),
            "unknown pyvenv.cfg key must fail closed"
        );

        std::fs::write(&cfg, "home = /opt/py/bin\nhome = /opt/other/bin\n").unwrap();
        assert!(
            parse_pyvenv_cfg_strict(cfg.as_std_path()).is_none(),
            "duplicate pyvenv.cfg key must fail closed"
        );

        #[cfg(target_os = "linux")]
        {
            assert!(is_valid_sqlite_version("3.50.4"));
            assert!(is_valid_sqlite_version("3.45.1.0"));
            assert!(!is_valid_sqlite_version("3.50"));
            assert!(!is_valid_sqlite_version("3.50.4-dev"));

            assert!(is_valid_openssl_version_text("OpenSSL 3.5.6 7 Apr 2026"));
            assert!(is_valid_openssl_version_text("OpenSSL 1.1.1w 11 Sep 2023"));
            assert!(!is_valid_openssl_version_text("OpenSSL %s"));
            assert!(!is_valid_openssl_version_text("OpenSSL 3.5 7 Apr 2026"));
            assert!(!is_valid_openssl_version_text("OpenSSL 3.5.6 99 Apr 2026"));
            assert!(!is_valid_openssl_version_text("OpenSSL 3.5.6 7 Foo 2026"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn base_interp_cache_validates_and_invalidates_fail_closed() {
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let cache_dir = root.join("cache");
        let base = root.join("base");
        let bin = base.join("bin");
        let lib = base.join("lib/python3.14");
        let dynload = lib.join("lib-dynload");
        let venv = root.join("proj/.venv");
        let site = venv.join("lib/python3.14/site-packages");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&dynload).unwrap();
        std::fs::create_dir_all(&site).unwrap();

        let py_exe = bin.join("python3.14");
        std::fs::copy(std::env::current_exe().unwrap(), &py_exe).unwrap();
        let ext_so = root.join("libsqlite3.so.0");
        std::fs::write(&ext_so, b"fake-so-v1").unwrap();

        let py_bin = native_binary_identity_at(py_exe.as_std_path()).expect("py_bin");
        let probe = EnvProbe {
            versions: ToolVersions {
                runner: "pytest 9.1.1".into(),
                python: "3.14.4".into(),
                implementation: "cpython".into(),
                python_libs: "sqlite=3.50.4;openssl=OpenSSL 3.5.6 7 Apr 2026".into(),
                python_dists: vec!["pytest=9.1.1".into()],
                ..Default::default()
            },
            dists: BTreeMap::from([("pytest".into(), vec!["9.1.1".into()])]),
            base_prefix: base.as_str().to_owned(),
            prefix: venv.as_str().to_owned(),
            exec_prefix: venv.as_str().to_owned(),
            executable: py_bin.canonical_path.clone(),
            cache_tag: "cpython-314".into(),
        };
        let zip_path = base.join("lib/python314.zip");
        let deps = PytestProbeDeps {
            sys_path: vec![
                PytestSysPathDep {
                    path: zip_path.as_str().to_owned(),
                    kind: "absent".into(),
                },
                PytestSysPathDep {
                    path: lib.as_str().to_owned(),
                    kind: "dir".into(),
                },
                PytestSysPathDep {
                    path: dynload.as_str().to_owned(),
                    kind: "dir".into(),
                },
                PytestSysPathDep {
                    path: site.as_str().to_owned(),
                    kind: "dir".into(),
                },
            ],
            has_zip_path: false,
            pyvenv_cfg: venv.join("pyvenv.cfg").as_str().to_owned(),
            sys_executable: venv.join("bin/python").as_str().to_owned(),
            executable: py_bin.canonical_path.clone(),
            ext_files: vec![ext_so.as_str().to_owned()],
        };

        let dirs = vec![cache_dir];
        let key = base_interp_cache_key(&py_bin.canonical_path, &lib);
        write_base_interp_cache(&dirs, &key, &probe, &deps, &py_bin, &venv, None);

        // 1. Clean hit returns identical base identity with `.venv` filtered out of base_sys_path.
        let hit = read_base_interp_cache(&dirs, &key, &py_bin, "3.14.4", base.as_str())
            .expect("clean base-interp cache hit");
        assert_eq!(hit.libs, probe.versions.python_libs);
        assert_eq!(hit.cache_tag, "cpython-314");
        assert_eq!(hit.base_sys_path.len(), 3);
        assert_eq!(hit.ext_files, vec![ext_so.as_str().to_owned()]);

        // 2. Version mismatch fails closed.
        assert!(read_base_interp_cache(&dirs, &key, &py_bin, "3.14.5", base.as_str()).is_none());

        // 3. Appearance of previously absent python314.zip fails closed.
        std::fs::write(&zip_path, b"zip").unwrap();
        assert!(read_base_interp_cache(&dirs, &key, &py_bin, "3.14.4", base.as_str()).is_none());
        std::fs::remove_file(&zip_path).unwrap();
        assert!(read_base_interp_cache(&dirs, &key, &py_bin, "3.14.4", base.as_str()).is_some());

        // 4. Adding a `.pth` file to base stdlib invalidates dir fingerprint fail-closed.
        std::fs::write(lib.join("hook.pth"), "/tmp\n").unwrap();
        assert!(read_base_interp_cache(&dirs, &key, &py_bin, "3.14.4", base.as_str()).is_none());
        std::fs::remove_file(lib.join("hook.pth")).unwrap();
        assert!(read_base_interp_cache(&dirs, &key, &py_bin, "3.14.4", base.as_str()).is_some());

        // 5. Modifying an external `.so` invalidates ext_files check fail-closed.
        std::fs::write(&ext_so, b"fake-so-v2-changed").unwrap();
        assert!(read_base_interp_cache(&dirs, &key, &py_bin, "3.14.4", base.as_str()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn pure_rust_direct_venv_probe_byte_parity_and_fail_closed_fallbacks() {
        let demo = Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("demo/pytest-app");
        if Command::new("uv").arg("--version").output().is_err() {
            return;
        }
        // Build an isolated copy of demo/pytest-app with a real `.venv` synced
        // offline (or from uv cache) so we can freely mutate `.venv` and verify
        // every fail-closed fallback trigger without touching the repo.
        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::copy(demo.join("pyproject.toml"), proj.join("pyproject.toml")).unwrap();
        std::fs::copy(demo.join("uv.lock"), proj.join("uv.lock")).unwrap();
        if demo.join(".python-version").is_file() {
            std::fs::copy(demo.join(".python-version"), proj.join(".python-version")).unwrap();
        }
        let sync = Command::new("uv")
            .current_dir(&proj)
            .args(["sync", "--locked", "--offline", "--no-install-project"])
            .output();
        let Ok(sync_out) = sync else {
            return;
        };
        if !sync_out.status.success() {
            // Skip gracefully in offline environments without cached wheels.
            return;
        }

        let xdg_cold = root.join("xdg-cold");
        std::fs::create_dir_all(&xdg_cold).unwrap();
        let base_env = |xdg: &Utf8Path, extra: &[(&str, &str)]| -> ChildEnv {
            let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
                .filter(|(k, _)| {
                    let s = k.to_string_lossy();
                    !matches!(
                        s.as_ref(),
                        "XDG_CACHE_HOME"
                            | "PYTHONPATH"
                            | "PYTHONHOME"
                            | "PYTHONSTARTUP"
                            | "PYTHONUSERBASE"
                            | "PYTHONOPTIMIZE"
                            | "PYTHONDEVMODE"
                            | "PYTHONSAFEPATH"
                            | "LD_LIBRARY_PATH"
                            | "LD_PRELOAD"
                            | "DYLD_LIBRARY_PATH"
                            | "DYLD_FALLBACK_LIBRARY_PATH"
                            | "DYLD_INSERT_LIBRARIES"
                            | "VIRTUAL_ENV"
                            | "VCI_PYTEST_DIRECT_PROBE"
                            | "VCI_PYTEST_PURE_RUST_PROBE"
                            | "VCI_PYTEST_PURE_RUST_ELF"
                    )
                })
                .collect();
            vars.push(("XDG_CACHE_HOME".into(), OsString::from(xdg.as_str())));
            for (k, v) in extra {
                vars.push((OsString::from(k), OsString::from(v)));
            }
            Some(vars)
        };

        let adapter = PytestAdapter::new(&proj);
        let script_tmp = tempfile::tempdir().unwrap();
        let script = utf8_tmp(&script_tmp).unwrap().join("vci_probe.py");
        std::fs::write(&script, PROBE_SCRIPT).unwrap();

        // Ground truth: Python `vci_probe.py` probe with pure-Rust disabled.
        let py_xdg = root.join("xdg-py");
        std::fs::create_dir_all(&py_xdg).unwrap();
        let (py_probe, py_line, py_deps) = adapter
            .try_direct_venv_probe(
                &base_env(&py_xdg, &[("VCI_PYTEST_PURE_RUST_PROBE", "0")]),
                &script,
            )
            .expect("Python direct venv probe should succeed");

        // Layer 1 (cached base-interpreter identity, ELF disabled):
        // 1a. Missing base-interpreter cache with ELF disabled must fail closed (`None`).
        let xdg_no_cache = root.join("xdg-no-cache");
        std::fs::create_dir_all(&xdg_no_cache).unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(
                    &xdg_no_cache,
                    &[("VCI_PYTEST_PURE_RUST_ELF", "0")],
                ))
                .is_none(),
            "missing base-interpreter cache with ELF disabled must fail closed"
        );

        // 1b. Python probe populated `pytest-base-interp-v1` in `py_xdg`; now pure-Rust
        //     with ELF disabled hits Layer 1 with 100% byte-for-byte parity!
        let (l1_probe, l1_line, l1_deps) = adapter
            .try_pure_rust_venv_probe(&base_env(&py_xdg, &[("VCI_PYTEST_PURE_RUST_ELF", "0")]))
            .expect("Layer 1 cached base-interpreter pure-Rust probe should succeed");
        let py_json: Value = serde_json::from_str(&py_line).unwrap();
        let l1_json: Value = serde_json::from_str(&l1_line).unwrap();
        assert_eq!(l1_json, py_json, "Layer 1 VCI-PROBE JSON must be identical");
        assert_eq!(l1_probe.versions, py_probe.versions);
        assert_eq!(l1_probe.dists, py_probe.dists);
        assert_eq!(l1_probe.prefix, py_probe.prefix);
        assert_eq!(l1_probe.exec_prefix, py_probe.exec_prefix);
        assert_eq!(l1_probe.base_prefix, py_probe.base_prefix);
        assert_eq!(l1_probe.executable, py_probe.executable);
        assert_eq!(l1_probe.cache_tag, py_probe.cache_tag);
        assert_eq!(
            l1_deps, py_deps,
            "Layer 1 PytestProbeDeps must be identical"
        );

        // Layer 2 (empty XDG, Linux ELF64 static-builtin inspector):
        // Succeeds on uv's python-build-standalone with 0 Python spawns and identical output.
        #[cfg(target_os = "linux")]
        if let Some((l2_probe, l2_line, l2_deps)) =
            adapter.try_pure_rust_venv_probe(&base_env(&xdg_cold, &[]))
        {
            let l2_json: Value = serde_json::from_str(&l2_line).unwrap();
            assert_eq!(
                l2_json, py_json,
                "Layer 2 ELF VCI-PROBE JSON must be identical"
            );
            assert_eq!(l2_probe.versions, py_probe.versions);
            assert_eq!(l2_probe.dists, py_probe.dists);
            assert_eq!(l2_deps.sys_path, py_deps.sys_path);
            assert_eq!(l2_deps.has_zip_path, py_deps.has_zip_path);
            assert_eq!(l2_deps.pyvenv_cfg, py_deps.pyvenv_cfg);
            assert_eq!(l2_deps.sys_executable, py_deps.sys_executable);
            assert_eq!(l2_deps.executable, py_deps.executable);
            assert!(
                l2_deps.ext_files.is_empty(),
                "static-builtin ELF probe has no external sqlite/openssl .so deps"
            );
        }

        // --- Fail-closed environment triggers ---
        for (k, v) in [
            ("PYTHONPATH", "/tmp/extra"),
            ("PYTHONHOME", "/tmp/pyhome"),
            ("PYTHONSTARTUP", "/tmp/startup.py"),
            ("PYTHONUSERBASE", "/tmp/userbase"),
            ("LD_LIBRARY_PATH", "/tmp/lib"),
            ("LD_PRELOAD", "/tmp/fake.so"),
            ("DYLD_INSERT_LIBRARIES", "/tmp/fake.dylib"),
            ("VCI_PYTEST_PURE_RUST_PROBE", "0"),
            ("VCI_PYTEST_DIRECT_PROBE", "0"),
        ] {
            assert!(
                adapter
                    .try_pure_rust_venv_probe(&base_env(&py_xdg, &[(k, v)]))
                    .is_none(),
                "env var {k}={v} must fail closed"
            );
        }

        // Locate site-packages and pyvenv.cfg for mutation tests.
        let venv = proj.join(".venv");
        let pyvenv_cfg = venv.join("pyvenv.cfg");
        let orig_pyvenv = std::fs::read_to_string(&pyvenv_cfg).unwrap();
        let site = Utf8Path::new(py_deps.sys_path.last().unwrap().path.as_str()).to_owned();

        // --- PKG-INFO fallback parity ---
        let mut renamed_dist: Option<Utf8PathBuf> = None;
        for ent in std::fs::read_dir(&site).unwrap() {
            let p = Utf8PathBuf::from_path_buf(ent.unwrap().path()).unwrap();
            if p.as_str().ends_with(".dist-info") && p.join("METADATA").is_file() {
                std::fs::rename(p.join("METADATA"), p.join("PKG-INFO")).unwrap();
                renamed_dist = Some(p);
                break;
            }
        }
        let renamed_dist = renamed_dist.expect("at least one .dist-info");
        let (_, pkg_info_line, _) = adapter
            .try_pure_rust_venv_probe(&base_env(&py_xdg, &[("VCI_PYTEST_PURE_RUST_ELF", "0")]))
            .expect("PKG-INFO fallback must succeed");
        let pkg_info_json: Value = serde_json::from_str(&pkg_info_line).unwrap();
        assert_eq!(pkg_info_json, py_json);
        std::fs::rename(renamed_dist.join("PKG-INFO"), renamed_dist.join("METADATA")).unwrap();

        // --- PEP 405 omitted `include-system-site-packages` & symlinked `home` parity ---
        let omitted_cfg: String = orig_pyvenv
            .lines()
            .filter(|l| {
                !l.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("include-system-site-packages")
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        std::fs::write(&pyvenv_cfg, &omitted_cfg).unwrap();
        let (_, omitted_line, omitted_deps) = adapter
            .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
            .expect("omitted include-system-site-packages defaults to false per PEP 405");
        assert_eq!(
            serde_json::from_str::<Value>(&omitted_line).unwrap(),
            py_json
        );
        assert_eq!(omitted_deps.sys_path, py_deps.sys_path);

        #[cfg(unix)]
        {
            if let Some(orig_home) = orig_pyvenv
                .lines()
                .find_map(|l| {
                    l.trim()
                        .strip_prefix("home")
                        .and_then(|r| r.trim().strip_prefix('='))
                })
                .map(str::trim)
            {
                let orig_home_p = Utf8Path::new(orig_home);
                if let Some(orig_base) = orig_home_p.parent() {
                    let sym_base = root.join("sym-py-home");
                    std::os::unix::fs::symlink(orig_base, &sym_base).unwrap();
                    let sym_cfg = orig_pyvenv.replace(orig_home, sym_base.join("bin").as_str());
                    std::fs::write(&pyvenv_cfg, &sym_cfg).unwrap();
                    let (_, sym_line, sym_deps) = adapter
                        .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                        .expect("symlinked pyvenv.cfg home must resolve to canonical base_prefix");
                    assert_eq!(serde_json::from_str::<Value>(&sym_line).unwrap(), py_json);
                    assert_eq!(sym_deps.sys_path, py_deps.sys_path);
                    std::fs::remove_file(&sym_base).unwrap();
                }
            }
        }
        std::fs::write(&pyvenv_cfg, &orig_pyvenv).unwrap();

        // --- Fail-closed site-packages layout triggers ---
        // 1. Custom `.pth` hook.
        let custom_pth = site.join("custom_hook.pth");
        std::fs::write(&custom_pth, "/tmp/custom\n").unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "custom .pth hook must fail closed"
        );
        std::fs::remove_file(&custom_pth).unwrap();

        // 2. Editable `direct_url.json`.
        let direct_url = renamed_dist.join("direct_url.json");
        std::fs::write(
            &direct_url,
            r#"{"url":"file:///tmp/editable_pkg","dir_info":{"editable":true}}"#,
        )
        .unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "editable direct_url.json must fail closed"
        );
        std::fs::remove_file(&direct_url).unwrap();

        // 3. Symlink inside site-packages pointing outside `.venv`.
        let outside_dir = root.join("outside_pkg");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_link = site.join("outside_pkg");
        std::os::unix::fs::symlink(&outside_dir, &outside_link).unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "symlink escaping .venv must fail closed"
        );
        std::fs::remove_file(&outside_link).unwrap();

        // 4. sitecustomize.py in site-packages and in project_dir.
        let sc_site = site.join("sitecustomize.py");
        std::fs::write(&sc_site, "x = 1\n").unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "sitecustomize.py in site-packages must fail closed"
        );
        std::fs::remove_file(&sc_site).unwrap();

        let sc_proj = proj.join("sitecustomize.py");
        std::fs::write(&sc_proj, "x = 1\n").unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "sitecustomize.py in project_dir must fail closed"
        );
        std::fs::remove_file(&sc_proj).unwrap();

        // --- Fail-closed pyvenv.cfg triggers ---
        // 5. include-system-site-packages = true
        std::fs::write(
            &pyvenv_cfg,
            orig_pyvenv.replace(
                "include-system-site-packages = false",
                "include-system-site-packages = true",
            ),
        )
        .unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "include-system-site-packages = true must fail closed"
        );

        // 6. Unknown non-standard pyvenv.cfg key
        std::fs::write(&pyvenv_cfg, format!("{orig_pyvenv}custom-key = 1\n")).unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "unknown pyvenv.cfg key must fail closed"
        );

        // 7. Non-CPython implementation
        std::fs::write(
            &pyvenv_cfg,
            orig_pyvenv.replace("implementation = CPython", "implementation = PyPy"),
        )
        .unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "non-CPython implementation must fail closed"
        );

        // 8. relocatable = true
        std::fs::write(&pyvenv_cfg, format!("{orig_pyvenv}relocatable = true\n")).unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "relocatable = true must fail closed"
        );
        std::fs::write(&pyvenv_cfg, &orig_pyvenv).unwrap();

        // 9. Symlinked `.venv` directory fails closed.
        let moved_venv = root.join("real-venv");
        std::fs::rename(&venv, &moved_venv).unwrap();
        std::os::unix::fs::symlink(&moved_venv, &venv).unwrap();
        assert!(
            adapter
                .try_pure_rust_venv_probe(&base_env(&py_xdg, &[]))
                .is_none(),
            "symlinked .venv must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn single_pass_dir_scanners_match_dir_dist_fingerprint_byte_for_byte() {
        // Verify `find_byte` edge cases.
        assert_eq!(find_byte(b"", b'a'), None);
        assert_eq!(find_byte(b"abc", b'a'), Some(0));
        assert_eq!(find_byte(b"abc", b'c'), Some(2));
        assert_eq!(find_byte(b"abc", b'z'), None);
        assert_eq!(find_byte(b"foo\0bar", 0), Some(3));

        let tmp = tempfile::tempdir().unwrap();
        let root = utf8_tmp(&tmp).unwrap();

        // 1. Clean stdlib dir parity (`scan_clean_stdlib_dir` vs `dir_dist_fingerprint_and_stats_checked`).
        let stdlib = root.join("lib").join("python3.14");
        std::fs::create_dir_all(stdlib.join("__pycache__")).unwrap();
        std::fs::write(stdlib.join("os.py"), "x = 1\n").unwrap();
        std::fs::write(
            stdlib.join("_sysconfigdata__linux_x86_64-linux-gnu.py"),
            "build_time_vars = {}\n",
        )
        .unwrap();
        let (std_fp, sysconfig) =
            scan_clean_stdlib_dir(&stdlib, false, true).expect("clean stdlib scan");
        assert_eq!(
            sysconfig.as_deref(),
            Some(
                stdlib
                    .join("_sysconfigdata__linux_x86_64-linux-gnu.py")
                    .as_std_path()
            )
        );
        let (ref_digest, ref_sc) =
            dir_dist_fingerprint_and_stats_checked(stdlib.as_std_path(), None)
                .expect("ref stdlib fp");
        assert_eq!(std_fp.digest(), ref_digest);
        let sc_got = std_fp.stat_check.expect("stdlib stat check");
        let sc_ref = ref_sc.expect("ref stdlib stat check");
        assert_eq!(sc_got.path, sc_ref.path);
        assert_eq!(sc_got.dir_stat, sc_ref.dir_stat);
        assert_eq!(sc_got.child_stats, sc_ref.child_stats);

        // Reject duplicate `_sysconfigdata__linux_*.py` or `_sqlite3*` in lib-dynload.
        std::fs::write(stdlib.join("_sysconfigdata__linux_extra.py"), "").unwrap();
        assert!(scan_clean_stdlib_dir(&stdlib, false, true).is_none());
        std::fs::remove_file(stdlib.join("_sysconfigdata__linux_extra.py")).unwrap();
        std::fs::write(stdlib.join("_sqlite3.cpython-314-x86_64-linux-gnu.so"), "").unwrap();
        assert!(scan_clean_stdlib_dir(&stdlib, true, false).is_none());

        // 2. `.venv` site-packages parity (`read_exact_venv_site_packages_detailed`
        //    vs `dir_dist_fingerprint_and_stats_checked`).
        let venv = root.join(".venv");
        let sp = venv.join("lib").join("python3.14").join("site-packages");
        std::fs::create_dir_all(sp.join("__pycache__")).unwrap();
        std::fs::write(sp.join("_virtualenv.pth"), "import _virtualenv\n").unwrap();
        let dist1 = sp.join("pytest-9.1.1.dist-info");
        std::fs::create_dir_all(&dist1).unwrap();
        std::fs::write(
            dist1.join("METADATA"),
            "Metadata-Version: 2.1\nName: pytest\nVersion: 9.1.1\n",
        )
        .unwrap();
        let dist2 = sp.join("pluggy-1.6.0.dist-info");
        std::fs::create_dir_all(&dist2).unwrap();
        std::fs::write(
            dist2.join("PKG-INFO"),
            "Metadata-Version: 2.1\nName: Pluggy\nVersion: 1.6.0\n",
        )
        .unwrap();
        std::fs::write(
            dist2.join("direct_url.json"),
            r#"{"url":"https://files.pythonhosted.org/packages/pluggy-1.6.0.whl","archive_info":{"hash":"sha256=deadbeef"}}"#,
        )
        .unwrap();

        let scanned = read_exact_venv_site_packages_detailed(&venv, (3, 14, 4))
            .expect("detailed site-packages scan");
        let (sp_ref_digest, sp_ref_sc) = dir_dist_fingerprint_and_stats_checked(
            sp.as_std_path(),
            Some((venv.as_path(), std::slice::from_ref(&root))),
        )
        .expect("ref site-packages fp");
        assert_eq!(scanned.dir_fp.digest(), sp_ref_digest);
        let sp_got = scanned.dir_fp.stat_check.expect("sp stat check");
        let sp_ref = sp_ref_sc.expect("ref sp stat check");
        assert_eq!(sp_got.path, sp_ref.path);
        assert_eq!(sp_got.dir_stat, sp_ref.dir_stat);
        assert_eq!(sp_got.child_stats, sp_ref.child_stats);
        assert_eq!(scanned.dir_fp.direct_url_bytes.len(), 1);
    }

    #[test]
    fn pending_cache_writes_flush_and_drop_join_deterministically() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let t = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let done = Arc::new(AtomicUsize::new(0));

        // 1. Explicit `flush_pending_cache_writes` joins background tasks deterministically.
        let adapter = PytestAdapter::new(&proj);
        let d1 = Arc::clone(&done);
        adapter.spawn_cache_write(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            d1.fetch_add(1, Ordering::SeqCst);
        });
        adapter.flush_pending_cache_writes();
        assert_eq!(done.load(Ordering::SeqCst), 1);

        // 2. Dropping `PytestAdapter` joins any remaining background tasks before returning.
        let d2 = Arc::clone(&done);
        adapter.spawn_cache_write(move || {
            std::thread::sleep(std::time::Duration::from_millis(15));
            d2.fetch_add(1, Ordering::SeqCst);
        });
        drop(adapter);
        assert_eq!(done.load(Ordering::SeqCst), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf64_openssl_version_direct_decode_and_rodata_fallback() {
        #[derive(Clone, Copy)]
        enum OpenSslMode {
            X86JumpTable,
            X86DirectBranch,
            Aarch64DirectBranch,
            UnrecognizedFallback,
        }

        fn build_synthetic_py_elf(mode: OpenSslMode) -> Vec<u8> {
            fn gnu_hash(name: &[u8]) -> u32 {
                let mut h: u32 = 5381;
                for &b in name {
                    h = h.wrapping_mul(33).wrapping_add(u32::from(b));
                }
                h
            }
            const TEXT_VA: u64 = 0x1000;
            const RODATA_VA: u64 = 0x2000;
            let e_machine: u16 = match mode {
                OpenSslMode::Aarch64DirectBranch => 183,
                _ => 62,
            };

            let py_ver_u32: u32 = (3 << 24) | (14 << 16) | (4 << 8) | 0xf0;
            let mut rodata = Vec::new();
            let pv_off = rodata.len() as u64;
            rodata.extend_from_slice(&py_ver_u32.to_le_bytes());
            let sq_off = rodata.len() as u64;
            rodata.extend_from_slice(b"3.49.1\0");
            let ssl_off = rodata.len() as u64;
            rodata.extend_from_slice(b"OpenSSL 3.5.6 7 Apr 2026\0");
            let ssl_va = RODATA_VA + ssl_off;
            let tbl_off = rodata.len() as u64;
            // Placeholder for jump-table entry 0 (patched once text layout is known).
            rodata.extend_from_slice(&0i32.to_le_bytes());
            let tbl_va = RODATA_VA + tbl_off;

            let mut text = Vec::new();
            let openssl_fn_off = text.len() as u64;
            match mode {
                OpenSslMode::X86JumpTable => {
                    // `cmp $0xa, %edi; ja +0x20; mov %edi, %eax; lea tbl(%rip), %rcx; movslq (%rcx,%rax,4), %rax; add %rcx, %rax; jmp *%rax`
                    text.extend_from_slice(&[0x83, 0xff, 0x0a, 0x77, 0x20, 0x89, 0xf8]);
                    let lea_next_va = TEXT_VA + text.len() as u64 + 7;
                    let tbl_disp = (tbl_va as i64 - lea_next_va as i64) as i32;
                    text.extend_from_slice(&[0x48, 0x8d, 0x0d]);
                    text.extend_from_slice(&tbl_disp.to_le_bytes());
                    text.extend_from_slice(&[0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xc8, 0xff, 0xe0]);
                    let case0_va = TEXT_VA + text.len() as u64;
                    let rel0 = (case0_va as i64 - tbl_va as i64) as i32;
                    rodata[tbl_off as usize..tbl_off as usize + 4]
                        .copy_from_slice(&rel0.to_le_bytes());
                    let s_disp = (ssl_va as i64 - (case0_va + 7) as i64) as i32;
                    text.extend_from_slice(&[0x48, 0x8d, 0x05]);
                    text.extend_from_slice(&s_disp.to_le_bytes());
                    text.push(0xc3);
                }
                OpenSslMode::X86DirectBranch => {
                    // `test %edi, %edi; jne +0x10; lea ssl(%rip), %rax; ret`
                    text.extend_from_slice(&[0x85, 0xff, 0x75, 0x10]);
                    let lea_next_va = TEXT_VA + text.len() as u64 + 7;
                    let s_disp = (ssl_va as i64 - lea_next_va as i64) as i32;
                    text.extend_from_slice(&[0x48, 0x8d, 0x05]);
                    text.extend_from_slice(&s_disp.to_le_bytes());
                    text.push(0xc3);
                }
                OpenSslMode::Aarch64DirectBranch => {
                    // `cbnz w0, +0x10; adrp x0, page; add x0, x0, #lo12; ret`
                    text.extend_from_slice(&0x3500_0080u32.to_le_bytes());
                    let adrp_pc = TEXT_VA + text.len() as u64;
                    let delta_pages = ((ssl_va & !0xfff) as i64 - (adrp_pc & !0xfff) as i64) >> 12;
                    let imm = (delta_pages as u64) & 0x1fffff;
                    let adrp = 0x9000_0000u32
                        | (((imm & 0x3) as u32) << 29)
                        | ((((imm >> 2) & 0x7ffff) as u32) << 5);
                    let add = 0x9100_0000u32 | (((ssl_va & 0xfff) as u32) << 10);
                    text.extend_from_slice(&adrp.to_le_bytes());
                    text.extend_from_slice(&add.to_le_bytes());
                    text.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
                }
                OpenSslMode::UnrecognizedFallback => {
                    text.extend_from_slice(&[0x90; 16]);
                }
            }
            let openssl_fn_sz = text.len() as u64 - openssl_fn_off;

            // .dynstr + .dynamic (`DT_NEEDED = libc.so.6`) + .dynsym + .gnu.hash
            let mut dynstr = vec![0u8];
            let mut add_dstr = |s: &[u8]| -> u32 {
                let off = dynstr.len() as u32;
                dynstr.extend_from_slice(s);
                dynstr.push(0);
                off
            };
            let libc_off = add_dstr(b"libc.so.6");
            let dyn_syms: &[(&[u8], u8, u16, u64, u64)] = &[
                (b"PyInit__sqlite3", (1 << 4) | 2, 1, TEXT_VA, 4),
                (b"PyInit__ssl", (1 << 4) | 2, 1, TEXT_VA, 4),
                (b"Py_Version", (1 << 4) | 1, 2, RODATA_VA + pv_off, 4),
            ];
            let mut dynsym = vec![0u8; 24];
            let mut chains = Vec::new();
            for (idx, (name, info, shndx, va, sz)) in dyn_syms.iter().enumerate() {
                let noff = add_dstr(name);
                dynsym.extend_from_slice(&noff.to_le_bytes());
                dynsym.push(*info);
                dynsym.push(0);
                dynsym.extend_from_slice(&shndx.to_le_bytes());
                dynsym.extend_from_slice(&va.to_le_bytes());
                dynsym.extend_from_slice(&sz.to_le_bytes());
                let mut h = gnu_hash(name) & !1;
                if idx + 1 == dyn_syms.len() {
                    h |= 1;
                }
                chains.push(h);
            }
            let mut gnuhash = Vec::new();
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&(!0u64).to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            for h in chains {
                gnuhash.extend_from_slice(&h.to_le_bytes());
            }

            let mut dynamic = Vec::new();
            dynamic.extend_from_slice(&1i64.to_le_bytes()); // DT_NEEDED
            dynamic.extend_from_slice(&u64::from(libc_off).to_le_bytes());
            dynamic.extend_from_slice(&0i64.to_le_bytes()); // DT_NULL
            dynamic.extend_from_slice(&0u64.to_le_bytes());

            // .strtab + .symtab (`sqlite3_version` + `OpenSSL_version`)
            let mut strtab = vec![0u8];
            let sq_name_off = strtab.len() as u32;
            strtab.extend_from_slice(b"sqlite3_version\0");
            let ssl_name_off = strtab.len() as u32;
            strtab.extend_from_slice(b"OpenSSL_version\0");

            let mut symtab = vec![0u8; 24];
            symtab.extend_from_slice(&sq_name_off.to_le_bytes());
            symtab.push(1); // STT_OBJECT
            symtab.push(0);
            symtab.extend_from_slice(&2u16.to_le_bytes()); // .rodata
            symtab.extend_from_slice(&(RODATA_VA + sq_off).to_le_bytes());
            symtab.extend_from_slice(&7u64.to_le_bytes());

            symtab.extend_from_slice(&ssl_name_off.to_le_bytes());
            symtab.push(2); // STT_FUNC
            symtab.push(0);
            symtab.extend_from_slice(&1u16.to_le_bytes()); // .text
            symtab.extend_from_slice(&(TEXT_VA + openssl_fn_off).to_le_bytes());
            symtab.extend_from_slice(&openssl_fn_sz.to_le_bytes());

            let mut shstrtab = vec![0u8];
            let mut add_sh = |s: &[u8]| -> u32 {
                let off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(s);
                shstrtab.push(0);
                off
            };
            let n_text = add_sh(b".text");
            let n_rodata = add_sh(b".rodata");
            let n_dyn = add_sh(b".dynamic");
            let n_dynstr = add_sh(b".dynstr");
            let n_dynsym = add_sh(b".dynsym");
            let n_gnuhash = add_sh(b".gnu.hash");
            let n_symtab = add_sh(b".symtab");
            let n_strtab = add_sh(b".strtab");
            let n_shstr = add_sh(b".shstrtab");

            let mut img = vec![0u8; 64];
            let mut append = |data: &[u8]| -> (u64, u64) {
                while img.len() % 8 != 0 {
                    img.push(0);
                }
                let off = img.len() as u64;
                img.extend_from_slice(data);
                (off, data.len() as u64)
            };
            let (t_off, t_sz) = append(&text);
            let (r_off, r_sz) = append(&rodata);
            let (dn_off, dn_sz) = append(&dynamic);
            let (ds_off, ds_sz) = append(&dynstr);
            let (dy_off, dy_sz) = append(&dynsym);
            let (gh_off, gh_sz) = append(&gnuhash);
            let (sy_off, sy_sz) = append(&symtab);
            let (st_off, st_sz) = append(&strtab);
            let (sh_off, sh_sz) = append(&shstrtab);
            while img.len() % 8 != 0 {
                img.push(0);
            }
            let e_shoff = img.len() as u64;
            let push_shdr = |buf: &mut Vec<u8>,
                             name: u32,
                             stype: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             entsize: u64| {
                buf.extend_from_slice(&name.to_le_bytes());
                buf.extend_from_slice(&stype.to_le_bytes());
                buf.extend_from_slice(&flags.to_le_bytes());
                buf.extend_from_slice(&addr.to_le_bytes());
                buf.extend_from_slice(&off.to_le_bytes());
                buf.extend_from_slice(&size.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&8u64.to_le_bytes());
                buf.extend_from_slice(&entsize.to_le_bytes());
            };
            push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0);
            push_shdr(&mut img, n_text, 1, 0x6, TEXT_VA, t_off, t_sz, 0);
            push_shdr(&mut img, n_rodata, 1, 0x2, RODATA_VA, r_off, r_sz, 0);
            push_shdr(&mut img, n_dyn, 6, 0x3, 0, dn_off, dn_sz, 16);
            push_shdr(&mut img, n_dynstr, 3, 0x2, 0, ds_off, ds_sz, 0);
            push_shdr(&mut img, n_dynsym, 11, 0x2, 0, dy_off, dy_sz, 24);
            push_shdr(&mut img, n_gnuhash, 0x6fff_fff6, 0x2, 0, gh_off, gh_sz, 0);
            push_shdr(&mut img, n_symtab, 2, 0, 0, sy_off, sy_sz, 24);
            push_shdr(&mut img, n_strtab, 3, 0, 0, st_off, st_sz, 0);
            push_shdr(&mut img, n_shstr, 3, 0, 0, sh_off, sh_sz, 0);

            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes());
            img[18..20].copy_from_slice(&e_machine.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            img[52..54].copy_from_slice(&64u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&10u16.to_le_bytes());
            img[62..64].copy_from_slice(&9u16.to_le_bytes());
            img
        }

        let t = tempfile::tempdir().unwrap();
        for mode in [
            OpenSslMode::X86JumpTable,
            OpenSslMode::X86DirectBranch,
            OpenSslMode::Aarch64DirectBranch,
            OpenSslMode::UnrecognizedFallback,
        ] {
            let p = t.path().join("fake-py");
            std::fs::write(&p, build_synthetic_py_elf(mode)).unwrap();
            let f = std::fs::File::open(&p).unwrap();
            let libs = extract_elf64_static_builtin_libs_from_file(&f, (3, 14, 4))
                .expect("synthetic python ELF64 must extract sqlite and openssl");
            assert_eq!(libs, "sqlite=3.49.1;openssl=OpenSSL 3.5.6 7 Apr 2026");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf64_bounded_strtab_chunk_edges_and_reverse_symtab_fail_closed() {
        const TEXT_VA: u64 = 0x10_0000;
        const RODATA_VA: u64 = 0x20_0000;
        const STR_CHUNK: usize = 256 * 1024;
        const SYM_CHUNK_ENTRIES: usize = (256 * 1024) / 24;

        enum Case {
            /// Both symbol names straddle the 256 KiB `.strtab` chunk edge and
            /// both `.symtab` entries sit in the upper 256 KiB chunk.
            ChunkEdgeUpperSymtab,
            /// Both `.symtab` entries sit at the very bottom (lower chunk) of a
            /// more than 512 KiB `.symtab`, forcing the reverse scan to walk
            /// all the way to offset 0.
            LowerHalfSymtab,
            /// Duplicate `sqlite3_version` `STT_OBJECT` entries in the same
            /// `.symtab` chunk must fail closed (`None`).
            DuplicateSqliteFailClosed,
            /// Duplicate `OpenSSL_version` `STT_FUNC` entries must mark
            /// `openssl_fn_ambiguous` and fall back cleanly to `.rodata` scan.
            DuplicateOpenSslFallsBack,
            /// Missing `OpenSSL_version` in `.strtab` must fall back cleanly to
            /// `.rodata` scan.
            MissingOpenSslSymFallsBack,
        }

        fn gnu_hash(name: &[u8]) -> u32 {
            let mut h: u32 = 5381;
            for &b in name {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            h
        }

        fn build_elf(case: Case) -> Vec<u8> {
            let py_ver: u32 = (3 << 24) | (14 << 16) | (4 << 8) | 0xf0;
            let mut rodata = Vec::new();
            let pv_off = rodata.len() as u64;
            rodata.extend_from_slice(&py_ver.to_le_bytes());
            rodata.push(0);
            let sq_off = rodata.len() as u64;
            rodata.extend_from_slice(b"3.49.1\0");
            let ssl_off = rodata.len() as u64;
            rodata.extend_from_slice(b"OpenSSL 3.5.6 7 Apr 2026\0");
            let ssl_va = RODATA_VA + ssl_off;

            // x86_64 direct branch `test %edi,%edi; jne +8; lea ssl(%rip),%rax; ret`
            let mut text = vec![0x90u8; 16];
            let openssl_fn_off = text.len() as u64;
            let fn_va = TEXT_VA + openssl_fn_off;
            text.extend_from_slice(&[0x85, 0xff, 0x75, 0x08]);
            let lea_next_va = fn_va + 4 + 7;
            let disp = (ssl_va as i64 - lea_next_va as i64) as i32;
            text.extend_from_slice(&[0x48, 0x8d, 0x05]);
            text.extend_from_slice(&disp.to_le_bytes());
            text.push(0xc3);
            let openssl_fn_sz = text.len() as u64 - openssl_fn_off;

            let mut dynstr = vec![0u8];
            let mut add_dstr = |s: &[u8]| -> u32 {
                let off = dynstr.len() as u32;
                dynstr.extend_from_slice(s);
                dynstr.push(0);
                off
            };
            let libc_off = add_dstr(b"libc.so.6");
            let dyn_syms: &[(&[u8], u8, u16, u64, u64)] = &[
                (b"PyInit__sqlite3", (1 << 4) | 2, 1, TEXT_VA, 4),
                (b"PyInit__ssl", (1 << 4) | 2, 1, TEXT_VA, 4),
                (b"Py_Version", (1 << 4) | 1, 2, RODATA_VA + pv_off, 4),
            ];
            let mut dynsym = vec![0u8; 24];
            let mut chains = Vec::new();
            for (idx, (name, info, shndx, va, sz)) in dyn_syms.iter().enumerate() {
                let noff = add_dstr(name);
                dynsym.extend_from_slice(&noff.to_le_bytes());
                dynsym.push(*info);
                dynsym.push(0);
                dynsym.extend_from_slice(&shndx.to_le_bytes());
                dynsym.extend_from_slice(&va.to_le_bytes());
                dynsym.extend_from_slice(&sz.to_le_bytes());
                let mut h = gnu_hash(name) & !1;
                if idx + 1 == dyn_syms.len() {
                    h |= 1;
                }
                chains.push(h);
            }
            let mut gnuhash = Vec::new();
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&(!0u64).to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            for h in chains {
                gnuhash.extend_from_slice(&h.to_le_bytes());
            }

            let mut dynamic = Vec::new();
            dynamic.extend_from_slice(&1i64.to_le_bytes());
            dynamic.extend_from_slice(&u64::from(libc_off).to_le_bytes());
            dynamic.extend_from_slice(&0i64.to_le_bytes());
            dynamic.extend_from_slice(&0u64.to_le_bytes());

            // Build >512 KiB `.strtab` so chunking & early-stop are exercised.
            let mut strtab = vec![b'x'; STR_CHUNK - 6];
            strtab[0] = 0;
            strtab[STR_CHUNK - 7] = 0;
            // `sqlite3_version` straddles the exact 256 KiB boundary!
            let sq_name_off = strtab.len() as u32;
            strtab.extend_from_slice(b"sqlite3_version\0");
            // Pad up to the 512 KiB boundary for `OpenSSL_version`.
            let pad2 = (2 * STR_CHUNK).saturating_sub(strtab.len() + 5);
            strtab.resize(strtab.len() + pad2, b'y');
            *strtab.last_mut().unwrap() = 0;
            let ssl_name_off = if matches!(case, Case::MissingOpenSslSymFallsBack) {
                0u32
            } else {
                let off = strtab.len() as u32;
                strtab.extend_from_slice(b"OpenSSL_version\0");
                off
            };
            // Append an extra trailing chunk that early-stop does not need to read.
            strtab.resize(strtab.len() + STR_CHUNK, b'z');
            *strtab.last_mut().unwrap() = 0;

            // Build >512 KiB `.symtab` (2.5 chunks = ~27,300 entries).
            let total_entries = SYM_CHUNK_ENTRIES * 2 + 500;
            let mut symtab = vec![0u8; total_entries * 24];
            let write_sym = |tab: &mut [u8],
                             idx: usize,
                             name_off: u32,
                             st_type: u8,
                             shndx: u16,
                             va: u64,
                             sz: u64| {
                let base = idx * 24;
                tab[base..base + 4].copy_from_slice(&name_off.to_le_bytes());
                tab[base + 4] = st_type;
                tab[base + 6..base + 8].copy_from_slice(&shndx.to_le_bytes());
                tab[base + 8..base + 16].copy_from_slice(&va.to_le_bytes());
                tab[base + 16..base + 24].copy_from_slice(&sz.to_le_bytes());
            };
            match case {
                Case::ChunkEdgeUpperSymtab => {
                    write_sym(
                        &mut symtab,
                        total_entries - 10,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        total_entries - 25,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::LowerHalfSymtab => {
                    write_sym(&mut symtab, 3, sq_name_off, 1, 2, RODATA_VA + sq_off, 7);
                    write_sym(&mut symtab, 7, ssl_name_off, 2, 1, fn_va, openssl_fn_sz);
                }
                Case::DuplicateSqliteFailClosed => {
                    write_sym(
                        &mut symtab,
                        total_entries - 10,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        total_entries - 20,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        total_entries - 30,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::DuplicateOpenSslFallsBack => {
                    write_sym(
                        &mut symtab,
                        total_entries - 10,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        total_entries - 20,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                    write_sym(
                        &mut symtab,
                        total_entries - 30,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::MissingOpenSslSymFallsBack => {
                    write_sym(
                        &mut symtab,
                        total_entries - 10,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                }
            }

            let mut shstrtab = vec![0u8];
            let mut add_sh = |s: &[u8]| -> u32 {
                let off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(s);
                shstrtab.push(0);
                off
            };
            let n_text = add_sh(b".text");
            let n_rodata = add_sh(b".rodata");
            let n_dyn = add_sh(b".dynamic");
            let n_dynstr = add_sh(b".dynstr");
            let n_dynsym = add_sh(b".dynsym");
            let n_gnuhash = add_sh(b".gnu.hash");
            let n_symtab = add_sh(b".symtab");
            let n_strtab = add_sh(b".strtab");
            let n_shstr = add_sh(b".shstrtab");

            let mut img = vec![0u8; 64];
            let mut append = |data: &[u8]| -> (u64, u64) {
                while img.len() % 8 != 0 {
                    img.push(0);
                }
                let off = img.len() as u64;
                img.extend_from_slice(data);
                (off, data.len() as u64)
            };
            let (t_off, t_sz) = append(&text);
            let (r_off, r_sz) = append(&rodata);
            let (dn_off, dn_sz) = append(&dynamic);
            let (ds_off, ds_sz) = append(&dynstr);
            let (dy_off, dy_sz) = append(&dynsym);
            let (gh_off, gh_sz) = append(&gnuhash);
            let (sy_off, sy_sz) = append(&symtab);
            let (st_off, st_sz) = append(&strtab);
            let (sh_off, sh_sz) = append(&shstrtab);
            while img.len() % 8 != 0 {
                img.push(0);
            }
            let e_shoff = img.len() as u64;
            let push_shdr = |buf: &mut Vec<u8>,
                             name: u32,
                             stype: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             entsize: u64| {
                buf.extend_from_slice(&name.to_le_bytes());
                buf.extend_from_slice(&stype.to_le_bytes());
                buf.extend_from_slice(&flags.to_le_bytes());
                buf.extend_from_slice(&addr.to_le_bytes());
                buf.extend_from_slice(&off.to_le_bytes());
                buf.extend_from_slice(&size.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&8u64.to_le_bytes());
                buf.extend_from_slice(&entsize.to_le_bytes());
            };
            push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0);
            push_shdr(&mut img, n_text, 1, 0x6, TEXT_VA, t_off, t_sz, 0);
            push_shdr(&mut img, n_rodata, 1, 0x2, RODATA_VA, r_off, r_sz, 0);
            push_shdr(&mut img, n_dyn, 6, 0x3, 0, dn_off, dn_sz, 16);
            push_shdr(&mut img, n_dynstr, 3, 0x2, 0, ds_off, ds_sz, 0);
            push_shdr(&mut img, n_dynsym, 11, 0x2, 0, dy_off, dy_sz, 24);
            push_shdr(&mut img, n_gnuhash, 0x6fff_fff6, 0x2, 0, gh_off, gh_sz, 0);
            push_shdr(&mut img, n_symtab, 2, 0, 0, sy_off, sy_sz, 24);
            push_shdr(&mut img, n_strtab, 3, 0, 0, st_off, st_sz, 0);
            push_shdr(&mut img, n_shstr, 3, 0, 0, sh_off, sh_sz, 0);

            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes());
            img[18..20].copy_from_slice(&62u16.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            img[52..54].copy_from_slice(&64u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&10u16.to_le_bytes());
            img[62..64].copy_from_slice(&9u16.to_le_bytes());
            img
        }

        let t = tempfile::tempdir().unwrap();
        let run_case = |case: Case| -> Option<String> {
            let p = t.path().join("fake-py-chunked");
            std::fs::write(&p, build_elf(case)).unwrap();
            let f = std::fs::File::open(&p).unwrap();
            extract_elf64_static_builtin_libs_from_file(&f, (3, 14, 4))
        };

        assert_eq!(
            run_case(Case::ChunkEdgeUpperSymtab).as_deref(),
            Some("sqlite=3.49.1;openssl=OpenSSL 3.5.6 7 Apr 2026")
        );
        assert_eq!(
            run_case(Case::LowerHalfSymtab).as_deref(),
            Some("sqlite=3.49.1;openssl=OpenSSL 3.5.6 7 Apr 2026")
        );
        assert_eq!(run_case(Case::DuplicateSqliteFailClosed), None);
        assert_eq!(
            run_case(Case::DuplicateOpenSslFallsBack).as_deref(),
            Some("sqlite=3.49.1;openssl=OpenSSL 3.5.6 7 Apr 2026")
        );
        assert_eq!(
            run_case(Case::MissingOpenSslSymFallsBack).as_deref(),
            Some("sqlite=3.49.1;openssl=OpenSSL 3.5.6 7 Apr 2026")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf64_stepped_localized_hit_miss_fallback_and_duplicate_ambiguity_fail_closed() {
        const TEXT_VA: u64 = 0x401000;
        const RODATA_VA: u64 = 0x402000;
        const STRTAB_LEN: usize = 1_337_478;
        const SYMTAB_ENTRIES: usize = 68_241;
        const STR_INIT_STEP: u64 = 1536;
        const SYM_INIT_STEP: u64 = (1536 / 24) * 24;
        const SYM_EXPAND_HALF: u64 = (32 * 1024 / 24) * 24;

        enum Case {
            /// Both symbols sit inside the initial localized 32 KiB bands
            /// (~32% `.strtab`, ~85% / ~78% `.symtab`) with realistic 48 KiB
            /// `.dynstr` and 16 KiB `.gnu.hash`; verifies exact version AND
            /// bounded reads (`32 KiB` `.strtab`, `2 * 32,760 B` `.symtab`,
            /// `< 1 KiB` `.dynstr`, `< 256 B` `.gnu.hash`).
            LocalizedBandHit,
            /// Symbols sit just outside the initial 32 KiB bands (~22 KiB from
            /// center, inside the 64 KiB expanded neighborhood); verifies
            /// progressive `32 KiB -> 64 KiB` expansion hits without scanning
            /// the full sections.
            ProgressiveExpand64KiBHit,
            /// Symbols sit far outside the localized bands (including one
            /// straddling the exact right edge of the initial 32 KiB `.strtab`
            /// window); verifies progressive expansion + fail-closed
            /// full-section fallback.
            OutOfBandAndWindowEdgeFallback,
            /// Duplicate `sqlite3_version` inside Band A must fail closed (`None`).
            DuplicateSqliteInBandFailClosed,
            /// Duplicate `sqlite3_version` split across `.strtab` (32% band and
            /// tail) and `.symtab` (Band A and lower section) must fail closed
            /// (`None`) without stopping early.
            DuplicateSqliteCrossBandFailClosed,
            /// Duplicate `OpenSSL_version` `STT_FUNC` with two distinct valid
            /// `OpenSSL ...` strings in `.rodata` must mark `openssl_fn_ambiguous`
            /// and fail closed (`None`).
            DuplicateOpenSslConflictingRodataFailClosed,
        }

        fn gnu_hash(name: &[u8]) -> u32 {
            let mut h: u32 = 5381;
            for &b in name {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            h
        }

        fn build_large_elf(case: Case) -> Vec<u8> {
            let py_ver: u32 = (3 << 24) | (14 << 16) | (4 << 8) | 0xf0;
            let mut rodata = Vec::new();
            let pv_off = rodata.len() as u64;
            rodata.extend_from_slice(&py_ver.to_le_bytes());
            rodata.push(0);
            let sq_off = rodata.len() as u64;
            rodata.extend_from_slice(b"3.51.2\0");
            let ssl_off = rodata.len() as u64;
            rodata.extend_from_slice(b"OpenSSL 3.5.6 7 Apr 2026\0");
            if matches!(case, Case::DuplicateOpenSslConflictingRodataFailClosed) {
                rodata.extend_from_slice(b"OpenSSL 3.4.0 1 Jan 2025\0");
            }
            let ssl_va = RODATA_VA + ssl_off;

            // x86_64 direct branch `test %edi,%edi; jne +8; lea ssl(%rip),%rax; ret`
            let mut text = vec![0x90u8; 16];
            let openssl_fn_off = text.len() as u64;
            let fn_va = TEXT_VA + openssl_fn_off;
            text.extend_from_slice(&[0x85, 0xff, 0x75, 0x08]);
            let lea_next_va = fn_va + 4 + 7;
            let disp = (ssl_va as i64 - lea_next_va as i64) as i32;
            text.extend_from_slice(&[0x48, 0x8d, 0x05]);
            text.extend_from_slice(&disp.to_le_bytes());
            text.push(0xc3);
            let openssl_fn_sz = text.len() as u64 - openssl_fn_off;

            let mut dynstr = vec![0u8];
            let libc_off = dynstr.len() as u32;
            dynstr.extend_from_slice(b"libc.so.6\0");
            // Pad `.dynstr` past 48 KiB (matching real `python3.14`'s ~44 KiB
            // `.dynstr`) so the bounded `.dynstr` reader is exercised directly.
            dynstr.resize(48 * 1024, b'd');
            dynstr.push(0);
            let mut add_dstr = |s: &[u8]| -> u32 {
                let off = dynstr.len() as u32;
                dynstr.extend_from_slice(s);
                dynstr.push(0);
                off
            };
            let dyn_syms: &[(&[u8], u8, u16, u64, u64)] = &[
                (b"PyInit__sqlite3", (1 << 4) | 2, 1, TEXT_VA, 4),
                (b"PyInit__ssl", (1 << 4) | 2, 1, TEXT_VA, 4),
                (b"Py_Version", (1 << 4) | 1, 2, RODATA_VA + pv_off, 4),
            ];
            let mut dynsym = vec![0u8; 24];
            let mut chains = Vec::new();
            for (idx, (name, info, shndx, va, sz)) in dyn_syms.iter().enumerate() {
                let noff = add_dstr(name);
                dynsym.extend_from_slice(&noff.to_le_bytes());
                dynsym.push(*info);
                dynsym.push(0);
                dynsym.extend_from_slice(&shndx.to_le_bytes());
                dynsym.extend_from_slice(&va.to_le_bytes());
                dynsym.extend_from_slice(&sz.to_le_bytes());
                let mut h = gnu_hash(name) & !1;
                if idx + 1 == dyn_syms.len() {
                    h |= 1;
                }
                chains.push(h);
            }
            // Realistic >16 KiB `.gnu.hash` (1024 bloom words + 2048 buckets +
            // chains) so bounded direct `.gnu.hash` probing is exercised.
            let nbuckets: u32 = 2048;
            let bloom_size: u32 = 1024;
            let mut gnuhash = Vec::new();
            gnuhash.extend_from_slice(&nbuckets.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            gnuhash.extend_from_slice(&bloom_size.to_le_bytes());
            gnuhash.extend_from_slice(&1u32.to_le_bytes());
            for _ in 0..bloom_size {
                gnuhash.extend_from_slice(&(!0u64).to_le_bytes());
            }
            let mut buckets = vec![0u32; nbuckets as usize];
            for (name, _, _, _, _) in dyn_syms {
                let b = (gnu_hash(name) as usize) % (nbuckets as usize);
                buckets[b] = 1;
            }
            for b in buckets {
                gnuhash.extend_from_slice(&b.to_le_bytes());
            }
            for h in chains {
                gnuhash.extend_from_slice(&h.to_le_bytes());
            }

            let mut dynamic = Vec::new();
            dynamic.extend_from_slice(&1i64.to_le_bytes());
            dynamic.extend_from_slice(&u64::from(libc_off).to_le_bytes());
            dynamic.extend_from_slice(&0i64.to_le_bytes());
            dynamic.extend_from_slice(&0u64.to_le_bytes());

            // Realistic 1.3 MiB `.strtab`.
            let mut strtab = vec![b'x'; STRTAB_LEN];
            strtab[0] = 0;
            strtab[STRTAB_LEN - 1] = 0;
            let place_str = |buf: &mut [u8], pos: usize, s: &[u8]| -> u32 {
                buf[pos - 1] = 0;
                buf[pos..pos + s.len()].copy_from_slice(s);
                buf[pos + s.len()] = 0;
                pos as u32
            };

            let band_center = (STRTAB_LEN as u64 * 3166 / 10_000) as usize;
            let band_start = band_center.saturating_sub((STR_INIT_STEP / 2) as usize);
            let band_end = band_start + STR_INIT_STEP as usize;

            let (sq_name_off, sq_name_off2, ssl_name_off) = match case {
                Case::LocalizedBandHit
                | Case::DuplicateSqliteInBandFailClosed
                | Case::DuplicateOpenSslConflictingRodataFailClosed => {
                    let sq = place_str(&mut strtab, 423_475, b"sqlite3_version");
                    let ssl = place_str(&mut strtab, 423_459, b"OpenSSL_version");
                    (sq, None, ssl)
                }
                Case::ProgressiveExpand64KiBHit => {
                    let sq = place_str(&mut strtab, band_end + 8_000, b"sqlite3_version");
                    let ssl = place_str(&mut strtab, band_end + 8_032, b"OpenSSL_version");
                    (sq, None, ssl)
                }
                Case::OutOfBandAndWindowEdgeFallback => {
                    // `sqlite3_version` near offset 64; `OpenSSL_version` straddles `band_end`.
                    let sq = place_str(&mut strtab, 64, b"sqlite3_version");
                    let ssl = place_str(&mut strtab, band_end - 5, b"OpenSSL_version");
                    (sq, None, ssl)
                }
                Case::DuplicateSqliteCrossBandFailClosed => {
                    let sq1 = place_str(&mut strtab, 423_475, b"sqlite3_version");
                    let sq2 = place_str(&mut strtab, 423_520, b"sqlite3_version");
                    let ssl = place_str(&mut strtab, 423_459, b"OpenSSL_version");
                    (sq1, Some(sq2), ssl)
                }
            };

            // Realistic 1.6 MiB `.symtab` (68,241 entries).
            let mut symtab = vec![0u8; SYMTAB_ENTRIES * 24];
            let write_sym = |tab: &mut [u8],
                             idx: usize,
                             name_off: u32,
                             st_type: u8,
                             shndx: u16,
                             va: u64,
                             sz: u64| {
                let base = idx * 24;
                tab[base..base + 4].copy_from_slice(&name_off.to_le_bytes());
                tab[base + 4] = st_type;
                tab[base + 6..base + 8].copy_from_slice(&shndx.to_le_bytes());
                tab[base + 8..base + 16].copy_from_slice(&va.to_le_bytes());
                tab[base + 16..base + 24].copy_from_slice(&sz.to_le_bytes());
            };

            match case {
                Case::LocalizedBandHit => {
                    write_sym(
                        &mut symtab,
                        57_771,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        53_071,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::ProgressiveExpand64KiBHit => {
                    // ~22 KiB above the 85% and 78% centers: misses initial 32 KiB
                    // bands, hits inside Step 2b's 32 KiB expansion without full fallback.
                    write_sym(
                        &mut symtab,
                        58_920,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        54_150,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::OutOfBandAndWindowEdgeFallback => {
                    write_sym(&mut symtab, 10, sq_name_off, 1, 2, RODATA_VA + sq_off, 7);
                    write_sym(
                        &mut symtab,
                        SYMTAB_ENTRIES - 5,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::DuplicateSqliteInBandFailClosed => {
                    write_sym(
                        &mut symtab,
                        57_771,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        57_790,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        53_071,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::DuplicateSqliteCrossBandFailClosed => {
                    write_sym(
                        &mut symtab,
                        57_771,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        500,
                        sq_name_off2.unwrap(),
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        53_071,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
                Case::DuplicateOpenSslConflictingRodataFailClosed => {
                    write_sym(
                        &mut symtab,
                        57_771,
                        sq_name_off,
                        1,
                        2,
                        RODATA_VA + sq_off,
                        7,
                    );
                    write_sym(
                        &mut symtab,
                        53_071,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                    write_sym(
                        &mut symtab,
                        53_090,
                        ssl_name_off,
                        2,
                        1,
                        fn_va,
                        openssl_fn_sz,
                    );
                }
            }

            let mut shstrtab = vec![0u8];
            let mut add_sh = |s: &[u8]| -> u32 {
                let off = shstrtab.len() as u32;
                shstrtab.extend_from_slice(s);
                shstrtab.push(0);
                off
            };
            let n_text = add_sh(b".text");
            let n_rodata = add_sh(b".rodata");
            let n_dyn = add_sh(b".dynamic");
            let n_dynstr = add_sh(b".dynstr");
            let n_dynsym = add_sh(b".dynsym");
            let n_gnuhash = add_sh(b".gnu.hash");
            let n_symtab = add_sh(b".symtab");
            let n_strtab = add_sh(b".strtab");
            let n_shstr = add_sh(b".shstrtab");

            let mut img = vec![0u8; 64];
            let mut append = |data: &[u8]| -> (u64, u64) {
                while img.len() % 8 != 0 {
                    img.push(0);
                }
                let off = img.len() as u64;
                img.extend_from_slice(data);
                (off, data.len() as u64)
            };
            let (t_off, t_sz) = append(&text);
            let (r_off, r_sz) = append(&rodata);
            let (dn_off, dn_sz) = append(&dynamic);
            let (ds_off, ds_sz) = append(&dynstr);
            let (dy_off, dy_sz) = append(&dynsym);
            let (gh_off, gh_sz) = append(&gnuhash);
            let (sy_off, sy_sz) = append(&symtab);
            let (st_off, st_sz) = append(&strtab);
            let (sh_off, sh_sz) = append(&shstrtab);
            while img.len() % 8 != 0 {
                img.push(0);
            }
            let e_shoff = img.len() as u64;
            let push_shdr = |buf: &mut Vec<u8>,
                             name: u32,
                             stype: u32,
                             flags: u64,
                             addr: u64,
                             off: u64,
                             size: u64,
                             entsize: u64| {
                buf.extend_from_slice(&name.to_le_bytes());
                buf.extend_from_slice(&stype.to_le_bytes());
                buf.extend_from_slice(&flags.to_le_bytes());
                buf.extend_from_slice(&addr.to_le_bytes());
                buf.extend_from_slice(&off.to_le_bytes());
                buf.extend_from_slice(&size.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&8u64.to_le_bytes());
                buf.extend_from_slice(&entsize.to_le_bytes());
            };
            push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0);
            push_shdr(&mut img, n_text, 1, 0x6, TEXT_VA, t_off, t_sz, 0);
            push_shdr(&mut img, n_rodata, 1, 0x2, RODATA_VA, r_off, r_sz, 0);
            push_shdr(&mut img, n_dyn, 6, 0x3, 0, dn_off, dn_sz, 16);
            push_shdr(&mut img, n_dynstr, 3, 0x2, 0, ds_off, ds_sz, 0);
            push_shdr(&mut img, n_dynsym, 11, 0x2, 0, dy_off, dy_sz, 24);
            push_shdr(&mut img, n_gnuhash, 0x6fff_fff6, 0x2, 0, gh_off, gh_sz, 0);
            push_shdr(&mut img, n_symtab, 2, 0, 0, sy_off, sy_sz, 24);
            push_shdr(&mut img, n_strtab, 3, 0, 0, st_off, st_sz, 0);
            push_shdr(&mut img, n_shstr, 3, 0, 0, sh_off, sh_sz, 0);

            img[0..4].copy_from_slice(b"\x7fELF");
            img[4] = 2;
            img[5] = 1;
            img[6] = 1;
            img[16..18].copy_from_slice(&3u16.to_le_bytes());
            img[18..20].copy_from_slice(&62u16.to_le_bytes());
            img[20..24].copy_from_slice(&1u32.to_le_bytes());
            img[40..48].copy_from_slice(&e_shoff.to_le_bytes());
            img[52..54].copy_from_slice(&64u16.to_le_bytes());
            img[58..60].copy_from_slice(&64u16.to_le_bytes());
            img[60..62].copy_from_slice(&10u16.to_le_bytes());
            img[62..64].copy_from_slice(&9u16.to_le_bytes());
            img
        }

        let dir = tempfile::tempdir().unwrap();
        let run_case = |case: Case| -> Option<(String, ElfSymScanStats)> {
            let p = dir.path().join("py_large.elf");
            std::fs::write(&p, build_large_elf(case)).unwrap();
            let f = std::fs::File::open(&p).unwrap();
            extract_elf64_static_builtin_libs_from_file_with_stats(&f, (3, 14, 4))
        };

        let (hit_ver, hit_stats) = run_case(Case::LocalizedBandHit).expect("localized hit");
        assert_eq!(hit_ver, "sqlite=3.51.2;openssl=OpenSSL 3.5.6 7 Apr 2026");
        assert_eq!(
            hit_stats.strtab_bytes_read, STR_INIT_STEP,
            "localized hit must read only a single 4 KiB .strtab window"
        );
        assert_eq!(
            hit_stats.symtab_bytes_read,
            2 * SYM_INIT_STEP,
            "localized hit must read only the two 4 KiB .symtab bands"
        );
        assert!(
            hit_stats.dynstr_bytes_read <= 1024,
            "bounded .dynstr reads must stay <= 1 KiB (got {} B)",
            hit_stats.dynstr_bytes_read
        );
        assert!(
            hit_stats.gnuhash_bytes_read <= 256,
            "bounded .gnu.hash reads must stay <= 256 B (got {} B)",
            hit_stats.gnuhash_bytes_read
        );

        let (expand_ver, expand_stats) =
            run_case(Case::ProgressiveExpand64KiBHit).expect("32 KiB progressive expand hit");
        assert_eq!(expand_ver, "sqlite=3.51.2;openssl=OpenSSL 3.5.6 7 Apr 2026");
        assert!(
            expand_stats.strtab_bytes_read > STR_INIT_STEP
                && expand_stats.strtab_bytes_read <= 64 * 1024,
            "progressive .strtab expansion must hit before full scan (got {} B)",
            expand_stats.strtab_bytes_read
        );
        assert!(
            expand_stats.symtab_bytes_read > 2 * SYM_INIT_STEP
                && expand_stats.symtab_bytes_read <= 2 * SYM_INIT_STEP + 2 * SYM_EXPAND_HALF,
            "progressive .symtab expansion must hit before full scan (got {} B)",
            expand_stats.symtab_bytes_read
        );

        let (miss_ver, miss_stats) =
            run_case(Case::OutOfBandAndWindowEdgeFallback).expect("out-of-band fallback");
        assert_eq!(miss_ver, "sqlite=3.51.2;openssl=OpenSSL 3.5.6 7 Apr 2026");
        assert!(
            miss_stats.strtab_bytes_read > STR_INIT_STEP
                && miss_stats.symtab_bytes_read > 2 * SYM_INIT_STEP,
            "out-of-band fallback must expand past localized bands"
        );

        assert!(
            run_case(Case::DuplicateSqliteInBandFailClosed).is_none(),
            "in-band duplicate sqlite3_version must fail closed"
        );
        assert!(
            run_case(Case::DuplicateSqliteCrossBandFailClosed).is_none(),
            "cross-band duplicate sqlite3_version must fail closed"
        );
        assert!(
            run_case(Case::DuplicateOpenSslConflictingRodataFailClosed).is_none(),
            "duplicate OpenSSL_version with conflicting .rodata strings must fail closed"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_linux_sysconfigdata_head_tail_and_middle_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let pad = "a".repeat(20_000);

        let head_tail = dir.path().join("sysconfig_head_tail.py");
        std::fs::write(
            &head_tail,
            format!(
                "build_time_vars = {{\n'ABIFLAGS': '',\n'PAD1': '{pad}',\n'PAD2': '{pad}',\n'Py_DEBUG': 0,\n'Py_GIL_DISABLED': 0,\n'SOABI': 'cpython-314-x86_64-linux-gnu',\n}}\n"
            ),
        )
        .unwrap();
        assert!(verify_linux_sysconfigdata_file(&head_tail, (3, 14, 4)));
        assert!(!verify_linux_sysconfigdata_file(&head_tail, (3, 13, 0)));

        // Tokens placed strictly in the middle (>4 KiB from start, >8 KiB from end)
        // must trigger fail-closed full-file fallback and still succeed.
        let middle = dir.path().join("sysconfig_middle.py");
        std::fs::write(
            &middle,
            format!(
                "build_time_vars = {{\n'PAD1': '{pad}',\n'ABIFLAGS': '',\n'Py_DEBUG': 0,\n'Py_GIL_DISABLED': 0,\n'SOABI': 'cpython-314-x86_64-linux-gnu',\n'PAD2': '{pad}',\n}}\n"
            ),
        )
        .unwrap();
        assert!(verify_linux_sysconfigdata_file(&middle, (3, 14, 4)));

        // Missing Py_GIL_DISABLED must fail closed.
        let missing = dir.path().join("sysconfig_missing.py");
        std::fs::write(
            &missing,
            format!(
                "build_time_vars = {{\n'ABIFLAGS': '',\n'PAD1': '{pad}',\n'Py_DEBUG': 0,\n'SOABI': 'cpython-314-x86_64-linux-gnu',\n}}\n"
            ),
        )
        .unwrap();
        assert!(!verify_linux_sysconfigdata_file(&missing, (3, 14, 4)));

        // Symlinked _sysconfigdata must fail closed (`O_NOFOLLOW`).
        let link = dir.path().join("sysconfig_link.py");
        std::os::unix::fs::symlink(&head_tail, &link).unwrap();
        assert!(!verify_linux_sysconfigdata_file(&link, (3, 14, 4)));
    }

    #[cfg(unix)]
    #[test]
    fn pycache_sentinel_validates_pep552_header_and_ignores_shipped_pycache() {
        fn make_pyc(magic: [u8; 4], bitfield: u32, mtime: u32, size: u32, body: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(16 + body.len());
            out.extend_from_slice(&magic);
            out.extend_from_slice(&bitfield.to_le_bytes());
            out.extend_from_slice(&mtime.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(body);
            out
        }

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let pycache = root.join("pycache");
        let src_dir = root.join("stdlib");
        std::fs::create_dir_all(&pycache).unwrap();
        std::fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("inspect.py");
        std::fs::write(&src, b"x = 1\n").unwrap();
        let src_meta = std::fs::symlink_metadata(&src).unwrap();
        let src_mtime = src_meta
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let src_size = src_meta.len() as u32;
        let valid_pyc = make_pyc([0xcb, 0x0d, 0x0d, 0x0a], 0, src_mtime, src_size, b"code");

        assert!(!has_cached_pyc_only(
            src.as_std_path(),
            &pycache,
            "cpython-314"
        ));

        // Even a valid shipped `<src_dir>/__pycache__/*.pyc` must NOT satisfy
        // `has_cached_pyc_only`: CPython ignores shipped `__pycache__` whenever
        // `PYTHONPYCACHEPREFIX` is set.
        let shipped_dir = src_dir.join("__pycache__");
        std::fs::create_dir_all(&shipped_dir).unwrap();
        std::fs::write(shipped_dir.join("inspect.cpython-314.pyc"), &valid_pyc).unwrap();
        assert!(!has_cached_pyc_only(
            src.as_std_path(),
            &pycache,
            "cpython-314"
        ));

        let cached_dir = pycache_subpath(&pycache, &src_dir).unwrap();
        std::fs::create_dir_all(&cached_dir).unwrap();
        let cached_pyc = cached_dir.join("inspect.cpython-314.pyc");

        // Truncated / empty-body `.pyc` fails closed.
        std::fs::write(&cached_pyc, b"pyc").unwrap();
        assert!(!has_cached_pyc_only(
            src.as_std_path(),
            &pycache,
            "cpython-314"
        ));
        std::fs::write(
            &cached_pyc,
            make_pyc([0xcb, 0x0d, 0x0d, 0x0a], 0, src_mtime, src_size, b""),
        )
        .unwrap();
        assert!(!has_cached_pyc_only(
            src.as_std_path(),
            &pycache,
            "cpython-314"
        ));

        // Zero magic, hash-based bitfield, stale mtime, or stale size fail closed.
        for bad in [
            make_pyc([0, 0, 0, 0], 0, src_mtime, src_size, b"code"),
            make_pyc([0xcb, 0x0d, 0x0d, 0x0a], 1, src_mtime, src_size, b"code"),
            make_pyc([0xcb, 0x0d, 0x0d, 0x0a], 3, src_mtime, src_size, b"code"),
            make_pyc(
                [0xcb, 0x0d, 0x0d, 0x0a],
                0,
                src_mtime.wrapping_sub(1),
                src_size,
                b"code",
            ),
            make_pyc(
                [0xcb, 0x0d, 0x0d, 0x0a],
                0,
                src_mtime,
                src_size.wrapping_add(1),
                b"code",
            ),
        ] {
            std::fs::write(&cached_pyc, &bad).unwrap();
            assert!(!has_cached_pyc_only(
                src.as_std_path(),
                &pycache,
                "cpython-314"
            ));
        }

        // Symlinked `.pyc` inside `PYTHONPYCACHEPREFIX` is rejected fail-closed.
        std::fs::remove_file(&cached_pyc).unwrap();
        let target = root.join("other.pyc");
        std::fs::write(&target, &valid_pyc).unwrap();
        std::os::unix::fs::symlink(target.as_std_path(), cached_pyc.as_std_path()).unwrap();
        assert!(!has_cached_pyc_only(
            src.as_std_path(),
            &pycache,
            "cpython-314"
        ));
        std::fs::remove_file(&cached_pyc).unwrap();

        // Exact matching PEP 552 timestamp `.pyc` inside `PYTHONPYCACHEPREFIX` passes.
        std::fs::write(&cached_pyc, &valid_pyc).unwrap();
        assert!(has_cached_pyc_only(
            src.as_std_path(),
            &pycache,
            "cpython-314"
        ));

        // Symlinked `.py` source is rejected fail-closed even when cache matches.
        let sym_src = src_dir.join("sym_inspect.py");
        std::os::unix::fs::symlink(src.as_std_path(), sym_src.as_std_path()).unwrap();
        std::fs::write(cached_dir.join("sym_inspect.cpython-314.pyc"), &valid_pyc).unwrap();
        assert!(!has_cached_pyc_only(
            sym_src.as_std_path(),
            &pycache,
            "cpython-314"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn bg_pycache_precompile_fires_despite_shipped_pycache_skips_when_warm_and_replaces_stale() {
        if std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            < 2
        {
            return;
        }
        let Ok(py_out) = Command::new("python3")
            .args([
                "-S",
                "-c",
                "import sys; print(sys.executable); print(sys.implementation.cache_tag)",
            ])
            .output()
        else {
            return;
        };
        if !py_out.status.success() {
            return;
        }
        let py_stdout = String::from_utf8_lossy(&py_out.stdout);
        let mut lines = py_stdout.lines();
        let Some(py_exe_str) = lines.next().filter(|s| !s.is_empty()) else {
            return;
        };
        let Some(cache_tag) = lines.next().filter(|s| !s.is_empty()) else {
            return;
        };

        let t = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap()).unwrap();
        let repo = root.join("repo");
        let base_lib = root.join("stdlib");
        let site_pkgs = repo.join(".venv/lib/python3/site-packages");
        let pycache = root.join("pycache");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&base_lib).unwrap();
        std::fs::create_dir_all(site_pkgs.join("_pytest/config")).unwrap();
        std::fs::create_dir_all(site_pkgs.join("pluggy")).unwrap();
        std::fs::create_dir_all(&pycache).unwrap();

        // Populate >=4 `.py` files including the sentinels (`inspect.py`,
        // `typing.py`, `_pytest/config/__init__.py`, plus `pluggy/__init__.py`).
        let files = [
            base_lib.join("inspect.py"),
            base_lib.join("typing.py"),
            base_lib.join("os_helper_dummy.py"),
            site_pkgs.join("_pytest/config/__init__.py"),
            site_pkgs.join("pluggy/__init__.py"),
        ];
        for (i, p) in files.iter().enumerate() {
            std::fs::write(p, format!("VAL = {i}\n")).unwrap();
        }

        // Pre-populate shipped `__pycache__/*.pyc` next to every `.py` source
        // to reproduce the exact distro/bare-pytest condition where the old
        // `has_shipped_or_cached_pyc` check silently bypassed precompilation.
        let compile_shipped = Command::new(py_exe_str)
            .args([
                "-S",
                "-c",
                r#"import _frozen_importlib_external as ie, os, sys
for src in sys.argv[1:]:
    st = os.stat(src)
    with open(src, 'rb') as f:
        raw = f.read()
    dst = ie.cache_from_source(src)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, 'wb') as f:
        f.write(ie._code_to_timestamp_pyc(compile(raw, src, 'exec'), int(st.st_mtime), len(raw)))
"#,
            ])
            .args(files.iter().map(|p| p.as_str()))
            .env_remove("PYTHONPYCACHEPREFIX")
            .status()
            .unwrap();
        assert!(compile_shipped.success());
        assert!(
            base_lib
                .join("__pycache__")
                .join(format!("inspect.{cache_tag}.pyc"))
                .is_file(),
            "shipped stdlib __pycache__ must exist"
        );
        assert!(
            site_pkgs
                .join("_pytest/config/__pycache__")
                .join(format!("__init__.{cache_tag}.pyc"))
                .is_file(),
            "shipped venv __pycache__ must exist"
        );

        let adapter = PytestAdapter::new(&repo);
        let probe = EnvProbe {
            versions: ToolVersions {
                runner: "9.1.1".into(),
                python: "3.14.4".into(),
                implementation: "cpython".into(),
                ..Default::default()
            },
            dists: BTreeMap::new(),
            base_prefix: root.to_string(),
            prefix: repo.join(".venv").to_string(),
            exec_prefix: repo.join(".venv").to_string(),
            executable: py_exe_str.to_owned(),
            cache_tag: cache_tag.to_owned(),
        };
        let _ = adapter.probe.set(Ok(probe));
        let venv = VerifiedDirectVenv {
            canon_venv: repo.join(".venv"),
            bin_dir: repo.join(".venv/bin"),
            py_exe: Utf8PathBuf::from(py_exe_str),
            pytest_script: repo.join(".venv/bin/pytest"),
            pyvenv_home: root.join("bin").to_string(),
            site_packages: site_pkgs.clone(),
            base_lib_dir: Some(base_lib.clone()),
            expected_dists: BTreeMap::new(),
        };
        let pyc = PycacheDir::Persistent(pycache.clone());
        let env: ChildEnv = Some(Vec::new());

        // 1. Cold PYTHONPYCACHEPREFIX with shipped `__pycache__` present: MUST fire.
        let bg = adapter.maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc, None);
        assert!(
            bg.is_some(),
            "bg precompiler must fire when PYTHONPYCACHEPREFIX is empty even if shipped __pycache__ exists"
        );
        drop(bg); // waits for child

        let inspect_py = base_lib.join("inspect.py");
        let typing_py = base_lib.join("typing.py");
        let pytest_cfg = site_pkgs.join("_pytest/config/__init__.py");
        for p in [&inspect_py, &typing_py, &pytest_cfg] {
            assert!(
                has_cached_pyc_only(p.as_std_path(), &pycache, cache_tag),
                "expected valid cached .pyc in PYTHONPYCACHEPREFIX for {p}"
            );
        }

        // 2. Warm PYTHONPYCACHEPREFIX: MUST skip (zero-cost fast path).
        let bg_warm = adapter.maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc, None);
        assert!(
            bg_warm.is_none(),
            "bg precompiler must skip when PYTHONPYCACHEPREFIX is warm"
        );

        // 3. Stale `.pyc` header inside PYTHONPYCACHEPREFIX (wrong mtime/size):
        //    must be detected fail-closed and replaced by the precompiler.
        let cached_inspect = pycache_subpath(&pycache, &base_lib)
            .unwrap()
            .join(format!("inspect.{cache_tag}.pyc"));
        let mut stale = std::fs::read(&cached_inspect).unwrap();
        stale[8] ^= 0xff; // corrupt mtime
        std::fs::write(&cached_inspect, &stale).unwrap();
        assert!(
            !has_cached_pyc_only(inspect_py.as_std_path(), &pycache, cache_tag),
            "stale mtime in PYTHONPYCACHEPREFIX must fail closed"
        );
        // Also corrupt 3 more files so `items.len() >= 4` triggers respawn.
        for extra in [
            (&base_lib, "typing"),
            (&site_pkgs.join("_pytest/config"), "__init__"),
            (&site_pkgs.join("pluggy"), "__init__"),
        ] {
            let p = pycache_subpath(&pycache, extra.0)
                .unwrap()
                .join(format!("{}.{cache_tag}.pyc", extra.1));
            let mut b = std::fs::read(&p).unwrap();
            b[12] ^= 0xff; // corrupt size
            std::fs::write(&p, &b).unwrap();
        }
        let bg_stale = adapter.maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc, None);
        assert!(
            bg_stale.is_some(),
            "bg precompiler must fire when cached .pyc headers are stale"
        );
        drop(bg_stale);
        assert!(
            has_cached_pyc_only(inspect_py.as_std_path(), &pycache, cache_tag),
            "precompiler must atomically replace stale cached .pyc"
        );
        assert!(
            adapter
                .maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc, None)
                .is_none(),
            "bg precompiler must skip again once stale .pyc files are repaired"
        );
    }

    #[cfg(unix)]
    #[test]
    fn canon_cache_memoizes_seeds_ancestors_and_isolates_across_adapters() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let dir_a = root.join("dir_a");
        let dir_b = root.join("dir_b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let link = root.join("cur");
        std::os::unix::fs::symlink(&dir_a, &link).unwrap();

        // First adapter resolves `link -> dir_a`, seeds ancestors, and does not
        // cache missing paths.
        let cache1 = CanonCache::default();
        assert_eq!(cache1.canonicalize(&link).unwrap(), dir_a);
        assert!(cache1.canonicalize(&root.join("missing")).is_err());
        assert_eq!(cache1.canonicalize(&dir_a).unwrap(), dir_a);
        assert_eq!(cache1.canonicalize(&root).unwrap(), root);

        // Repointing the symlink outside the first adapter is observed cleanly
        // by a fresh per-adapter `CanonCache` (zero stale cross-run state).
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&dir_b, &link).unwrap();
        let cache2 = CanonCache::default();
        assert_eq!(cache2.canonicalize(&link).unwrap(), dir_b);
        assert!(
            cache2
                .canonicalize_utf8(Utf8Path::from_path(&link).unwrap())
                .unwrap()
                .as_std_path()
                == dir_b
        );
    }

    #[test]
    fn pyproject_memo_shares_parsed_table_and_invalidates_on_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        std::fs::create_dir_all(proj.join("tests")).unwrap();
        std::fs::write(proj.join("tests/test_a.py"), "def test_ok(): pass\n").unwrap();
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();

        let adapter = PytestAdapter::new(&proj);
        let canon_proj = proj.canonicalize_utf8().unwrap();
        // `list_test_files` populates `pyproject_memo`, and `load_project_pyproject`
        // returns the exact same `Arc<toml::Table>` without re-parsing.
        let files: Vec<String> = adapter
            .list_test_files(&None)
            .unwrap()
            .into_iter()
            .map(|f| f.abs.strip_prefix(&canon_proj).unwrap().to_string())
            .collect();
        assert_eq!(files, ["tests/test_a.py"]);
        let first = adapter.load_project_pyproject().unwrap();
        let second = adapter.load_project_pyproject().unwrap();
        assert!(Arc::ptr_eq(&first.table, &second.table));
        assert_eq!(first.table["project"]["name"].as_str(), Some("demo"));

        // Editing `pyproject.toml` invalidates the stat-checked memo fail-closed.
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"demo-v2\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        let third = adapter.load_project_pyproject().unwrap();
        assert!(!Arc::ptr_eq(&first.table, &third.table));
        assert_eq!(third.table["project"]["name"].as_str(), Some("demo-v2"));
    }

    #[cfg(unix)]
    #[test]
    fn cold_pycache_bootstrap_copy_and_wave_schedule_fail_closed() {
        // Wave 0 matches `_batch.py`'s immediate boot path (`_virtualenv.py`,
        // `_pytest/__init__.py`, `_pytest/_version.py`, `_pytest/config/`,
        // `_pytest/warning_types.py`, `py.py`), Wave 1 compiles early framework
        // & highlighter (`_pytest/_code/`, `pluggy/`, `_pytest/_io/`,
        // `iniconfig/`, `pygments/`), Wave 2 compiles mid-boot core
        // (`assertion`, `pathlib`, `fixtures`, `main`), and Wave 3 defers tail
        // plugins (`terminal.py`, `pytester.py`) at `nice 10`.
        assert_eq!(cold_pycache_venv_wave("_virtualenv.py"), 0);
        assert_eq!(cold_pycache_venv_wave("_pytest/__init__.py"), 0);
        assert_eq!(cold_pycache_venv_wave("_pytest/config/__init__.py"), 0);
        assert_eq!(cold_pycache_venv_wave("py.py"), 0);
        assert_eq!(cold_pycache_venv_wave("_pytest/_code/code.py"), 1);
        assert_eq!(cold_pycache_venv_wave("pluggy/_hooks.py"), 1);
        assert_eq!(cold_pycache_venv_wave("iniconfig/__init__.py"), 1);
        assert_eq!(cold_pycache_venv_wave("pygments/lexers/_mapping.py"), 1);
        assert_eq!(cold_pycache_venv_wave("pygments/formatters/terminal.py"), 1);
        assert_eq!(cold_pycache_venv_wave("_pytest/pathlib.py"), 1);
        assert_eq!(cold_pycache_venv_wave("_pytest/compat.py"), 1);
        assert_eq!(cold_pycache_venv_wave("_pytest/assertion/rewrite.py"), 2);
        assert_eq!(cold_pycache_venv_wave("_pytest/fixtures.py"), 2);
        assert_eq!(cold_pycache_venv_wave("_pytest/terminal.py"), 2);
        assert_eq!(cold_pycache_venv_wave("_pytest/pytester.py"), 2);
        assert_eq!(cold_pycache_venv_wave("_pytest/pastebin.py"), 3);
        assert_eq!(cold_pycache_venv_wave("_pytest/faulthandler.py"), 3);

        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let lib = root.join("lib");
        let shipped_dir = lib.join("__pycache__");
        let pycache = root.join("xdg-pycache");
        std::fs::create_dir_all(&shipped_dir).unwrap();
        std::fs::create_dir_all(&pycache).unwrap();

        let src = lib.join("linecache.py");
        std::fs::write(&src, b"x = 1\n").unwrap();
        let meta = std::fs::symlink_metadata(&src).unwrap();
        let mtime = meta
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let size = meta.len() as u32;

        let tag = "cpython-314";
        let shipped = shipped_dir.join(format!("linecache.{tag}.pyc"));
        let mut valid_pyc = Vec::new();
        valid_pyc.extend_from_slice(&[0x61, 0x0d, 0x0d, 0x0a]); // non-zero magic
        valid_pyc.extend_from_slice(&0u32.to_le_bytes()); // timestamp mode
        valid_pyc.extend_from_slice(&mtime.to_le_bytes());
        valid_pyc.extend_from_slice(&size.to_le_bytes());
        valid_pyc.extend_from_slice(b"dummy-code-object");

        // 1. Corrupt mtime in shipped `.pyc` fails closed (returns false, writes nothing).
        let mut bad_pyc = valid_pyc.clone();
        bad_pyc[8] ^= 0xff;
        std::fs::write(&shipped, &bad_pyc).unwrap();
        assert!(!has_valid_shipped_pyc(&src, tag));
        let mut dirs = HashMap::new();
        let mut seq = 0u32;
        assert!(!try_copy_shipped_pyc_to_cache(
            &src, &pycache, tag, &mut dirs, &mut seq
        ));
        assert!(!has_cached_pyc_only(src.as_std_path(), &pycache, tag));

        // 2. Valid shipped `.pyc` copies atomically and passes sentinel check.
        std::fs::write(&shipped, &valid_pyc).unwrap();
        assert!(has_valid_shipped_pyc(&src, tag));
        assert!(try_copy_shipped_pyc_to_cache(
            &src, &pycache, tag, &mut dirs, &mut seq
        ));
        assert!(has_cached_pyc_only(src.as_std_path(), &pycache, tag));

        // 3. Symlinked shipped `.pyc` fails closed via `O_NOFOLLOW`.
        let real_outside = root.join("outside.pyc");
        std::fs::write(&real_outside, &valid_pyc).unwrap();
        std::fs::remove_file(&shipped).unwrap();
        std::os::unix::fs::symlink(&real_outside, &shipped).unwrap();
        assert!(!has_valid_shipped_pyc(&src, tag));
        let pycache2 = root.join("xdg-pycache-2");
        std::fs::create_dir_all(&pycache2).unwrap();
        let mut dirs2 = HashMap::new();
        assert!(!try_copy_shipped_pyc_to_cache(
            &src, &pycache2, tag, &mut dirs2, &mut seq
        ));
    }

    #[cfg(unix)]
    #[test]
    fn canon_cache_seeded_prefix_resolves_version_alias_symlinks_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let real_bin = root.join("cpython-3.14.4-linux-x86_64-gnu/bin");
        let real_py = real_bin.join("python3.14");
        std::fs::create_dir_all(&real_bin).unwrap();
        std::fs::write(&real_py, b"").unwrap();
        // Relative version-alias symlink mirroring `uv` managed Python layout.
        let alias = root.join("cpython-3.14-linux-x86_64-gnu");
        std::os::unix::fs::symlink("cpython-3.14.4-linux-x86_64-gnu", &alias).unwrap();

        let cache = CanonCache::default();
        cache.seed_canonical(&real_py);
        // Resolves through the seeded-prefix fast path (`1 statx + 1 readlink`).
        assert_eq!(cache.canonicalize(&alias.join("bin")).unwrap(), real_bin);
        // Relative `..` components must bypass the fast path and match `fs::canonicalize`.
        let with_dotdot = alias.join("bin/../bin");
        assert_eq!(
            cache.canonicalize(&with_dotdot).unwrap(),
            std::fs::canonicalize(&with_dotdot).unwrap()
        );
        // Unseeded symlink target falls back cleanly to `fs::canonicalize`.
        let other = root.join("other_dir");
        std::fs::create_dir_all(&other).unwrap();
        let other_link = root.join("other_link");
        std::os::unix::fs::symlink(&other, &other_link).unwrap();
        assert_eq!(cache.canonicalize(&other_link).unwrap(), other);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_native_uv_memoizes_and_invalidates_on_path_or_stat_change() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let bin_a = root.join("bin_a");
        let bin_b = root.join("bin_b");
        std::fs::create_dir_all(&bin_a).unwrap();
        std::fs::create_dir_all(&bin_b).unwrap();
        let cur_exe = std::env::current_exe().unwrap();
        let uv_a = bin_a.join("uv");
        let uv_b = bin_b.join("uv");
        std::fs::copy(&cur_exe, &uv_a).unwrap();
        std::fs::copy(&cur_exe, &uv_b).unwrap();

        let adapter = PytestAdapter::new(&root);
        let env_a: ChildEnv = Some(vec![(
            OsString::from("PATH"),
            OsString::from(bin_a.as_str()),
        )]);
        let env_b: ChildEnv = Some(vec![(
            OsString::from("PATH"),
            OsString::from(bin_b.as_str()),
        )]);

        let id1 = adapter.resolve_native_uv(&env_a).expect("uv in bin_a");
        assert_eq!(id1.canonical_path, uv_a.as_str());
        assert!(adapter.has_verified_native_uv(&env_a));
        assert!(!adapter.has_verified_native_uv(&env_b));

        // Repeat lookup with same PATH hits the memo cleanly.
        let id2 = adapter.resolve_native_uv(&env_a).expect("memo hit");
        assert_eq!(id1, id2);
        let (r, c) = adapter.resolve_uv_paths(&env_a).expect("uv path memo hit");
        assert_eq!(r, uv_a.as_std_path());
        assert_eq!(c, uv_a.as_std_path());

        // Switching PATH invalidates both memos fail-closed.
        let id_b = adapter.resolve_native_uv(&env_b).expect("uv in bin_b");
        assert_eq!(id_b.canonical_path, uv_b.as_str());
        let (_, c_b) = adapter.resolve_uv_paths(&env_b).expect("uv path b");
        assert_eq!(c_b, uv_b.as_std_path());

        // Replacing the binary in place invalidates `resolve_native_uv` via stat check.
        let mut raw = std::fs::read(&uv_b).unwrap();
        raw.push(0);
        std::fs::write(&uv_b, &raw).unwrap();
        let id_b2 = adapter
            .resolve_native_uv(&env_b)
            .expect("re-resolved after edit");
        assert_ne!(id_b2.stat, id_b.stat);
    }

    #[cfg(unix)]
    #[test]
    fn cold_pycache_shipped_venv_fast_path_avoids_spawn_and_stop_on_drop_reaps_cleanly() {
        if std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            < 2
        {
            return;
        }
        let Ok(py_out) = Command::new("python3")
            .args([
                "-S",
                "-c",
                "import sys; print(sys.executable); print(sys.implementation.cache_tag)",
            ])
            .output()
        else {
            return;
        };
        if !py_out.status.success() {
            return;
        }
        let py_stdout = String::from_utf8_lossy(&py_out.stdout);
        let mut lines = py_stdout.lines();
        let Some(py_exe_str) = lines.next().filter(|s| !s.is_empty()) else {
            return;
        };
        let Some(cache_tag_str) = lines.next().filter(|s| !s.is_empty()) else {
            return;
        };
        let py_exe = Utf8PathBuf::from(py_exe_str);
        let cache_tag = cache_tag_str.to_owned();
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let repo = root.join("repo");
        let base_lib = root.join("stdlib");
        let site_pkgs = repo.join(".venv/lib/python/site-packages");
        let pycache = root.join("xdg-pycache");
        std::fs::create_dir_all(&base_lib).unwrap();
        std::fs::create_dir_all(site_pkgs.join("_pytest/config")).unwrap();
        std::fs::create_dir_all(site_pkgs.join("pygments/lexers")).unwrap();
        std::fs::create_dir_all(site_pkgs.join("pluggy")).unwrap();
        std::fs::create_dir_all(&pycache).unwrap();

        let files = [
            base_lib.join("inspect.py"),
            base_lib.join("typing.py"),
            site_pkgs.join("_pytest/config/__init__.py"),
            site_pkgs.join("_pytest/main.py"),
            site_pkgs.join("pygments/lexers/_mapping.py"),
            site_pkgs.join("pluggy/__init__.py"),
        ];
        for (i, p) in files.iter().enumerate() {
            std::fs::write(p, format!("VAL = {i}\n")).unwrap();
        }
        let compile_shipped = Command::new(py_exe.as_str())
            .args([
                "-S",
                "-c",
                r#"import _frozen_importlib_external as ie, os, sys
for src in sys.argv[1:]:
    st = os.stat(src)
    with open(src, 'rb') as f:
        raw = f.read()
    dst = ie.cache_from_source(src)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, 'wb') as f:
        f.write(ie._code_to_timestamp_pyc(compile(raw, src, 'exec'), int(st.st_mtime), len(raw)))
"#,
            ])
            .args(files.iter().map(|p| p.as_str()))
            .env_remove("PYTHONPYCACHEPREFIX")
            .status()
            .unwrap();
        assert!(compile_shipped.success());

        let adapter = PytestAdapter::new(&repo);
        let probe = EnvProbe {
            versions: ToolVersions {
                runner: "9.1.1".into(),
                python: "3.14.4".into(),
                implementation: "cpython".into(),
                ..Default::default()
            },
            dists: BTreeMap::new(),
            base_prefix: root.to_string(),
            prefix: repo.join(".venv").to_string(),
            exec_prefix: repo.join(".venv").to_string(),
            executable: py_exe.to_string(),
            cache_tag: cache_tag.clone(),
        };
        let _ = adapter.probe.set(Ok(probe));
        let venv = VerifiedDirectVenv {
            canon_venv: repo.join(".venv"),
            bin_dir: repo.join(".venv/bin"),
            py_exe: py_exe.clone(),
            pytest_script: repo.join(".venv/bin/pytest"),
            pyvenv_home: root.join("bin").to_string(),
            site_packages: site_pkgs.clone(),
            base_lib_dir: Some(base_lib.clone()),
            expected_dists: BTreeMap::new(),
        };
        let pyc = PycacheDir::Persistent(pycache.clone());
        let env: ChildEnv = Some(Vec::new());

        // 1. Shipped stdlib + shipped `.venv` + shipped `pygments`: pure-Rust
        //    sync copy warms every sentinel without spawning Python.
        let bg = adapter
            .maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc, None)
            .expect("must warm sentinels and signal skip_batch_precompile");
        assert!(
            bg.child.is_none(),
            "shipped stdlib+venv+pygments fast path must not spawn a Python precompiler"
        );
        drop(bg);
        for sentinel in [
            base_lib.join("inspect.py"),
            base_lib.join("typing.py"),
            site_pkgs.join("_pytest/config/__init__.py"),
            site_pkgs.join("pygments/lexers/_mapping.py"),
        ] {
            assert!(
                has_cached_pyc_only(sentinel.as_std_path(), &pycache, &cache_tag),
                "expected synchronously warmed sentinel for {sentinel}"
            );
        }
        assert!(
            adapter
                .maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc, None)
                .is_none(),
            "warm check must skip immediately after sync sentinel copy"
        );

        // 2. Virgin `.venv` (no shipped `__pycache__`) must spawn Python and
        //    `stop_on_drop` must terminate cleanly without hanging or leaking temp files.
        std::fs::remove_dir_all(site_pkgs.join("_pytest/__pycache__")).unwrap();
        std::fs::remove_dir_all(site_pkgs.join("_pytest/config/__pycache__")).unwrap();
        std::fs::remove_dir_all(site_pkgs.join("pluggy/__pycache__")).unwrap();
        std::fs::remove_dir_all(site_pkgs.join("pygments/lexers/__pycache__")).unwrap();
        for i in 0..8 {
            std::fs::write(
                site_pkgs.join(format!("pluggy/extra_{i}.py")),
                format!("X = {i}\n"),
            )
            .unwrap();
        }
        let pycache_virgin = root.join("xdg-pycache-virgin");
        std::fs::create_dir_all(&pycache_virgin).unwrap();
        let pyc_virgin = PycacheDir::Persistent(pycache_virgin);
        let bg_virgin = adapter
            .maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc_virgin, None)
            .expect("virgin venv must spawn bg precompiler")
            .stop_on_drop();
        assert!(
            bg_virgin.child.is_some(),
            "virgin venv without shipped .pyc must spawn Python precompiler"
        );
        drop(bg_virgin);

        // 3. Partial shipped stdlib (`inspect.py` & `typing.py` shipped, but
        //    `asyncio/base_events.py` unshipped) must fail closed and enqueue
        //    unshipped stdlib modules instead of silently skipping them.
        std::fs::create_dir_all(base_lib.join("asyncio")).unwrap();
        std::fs::create_dir_all(base_lib.join("unittest")).unwrap();
        for rel in [
            "asyncio/__init__.py",
            "asyncio/base_events.py",
            "asyncio/tasks.py",
            "unittest/__init__.py",
            "unittest/case.py",
        ] {
            std::fs::write(base_lib.join(rel), "X = 1\n").unwrap();
        }
        let pycache_partial = root.join("xdg-pycache-partial");
        std::fs::create_dir_all(&pycache_partial).unwrap();
        let pyc_partial = PycacheDir::Persistent(pycache_partial.clone());
        let bg_partial = adapter
            .maybe_spawn_bg_pycache_precompile(&venv, &env, &pyc_partial, None)
            .expect("partial shipped stdlib must precompile missing stdlib packages");
        assert!(
            bg_partial.child.is_some(),
            "unshipped asyncio/unittest must trigger background Python precompiler"
        );
        drop(bg_partial);
        assert!(
            has_cached_pyc_only(
                base_lib.join("asyncio/base_events.py").as_std_path(),
                &pycache_partial,
                &cache_tag,
            ),
            "background precompiler must compile unshipped asyncio/base_events.py"
        );
    }

    #[test]
    fn shared_config_dir_cache_handles_racy_dirs_symlinks_and_large_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_path_buf()).unwrap();
        let tests_dir = root.join("tests");
        std::fs::create_dir_all(&tests_dir).unwrap();
        std::fs::write(tests_dir.join("test_ok.py"), "def test_ok(): pass\n").unwrap();
        std::fs::write(
            root.join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();

        let adapter = PytestAdapter::new(&root);

        // 1. Freshly created (racy) dir must NOT serve a stale cached snapshot
        //    if a config file is added within the same coarse filesystem tick.
        let p1 = adapter
            .lookup_config_dir(&root)
            .expect("small dir should return presence");
        assert_eq!(
            p1.get("pyproject.toml"),
            Some(ConfigEntryPresence::RegularFile)
        );
        assert_eq!(p1.get("pytest.ini"), None);
        assert_eq!(p1.get("uv.toml"), None);

        std::fs::write(root.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
        let p2 = adapter
            .lookup_config_dir(&root)
            .expect("small dir should re-scan when racy");
        assert_eq!(
            p2.get("pytest.ini"),
            Some(ConfigEntryPresence::RegularFile),
            "newly created pytest.ini in a racy directory must be observed immediately"
        );

        // `pytest_list::list_with_loaders` must consume the shared lookup and
        // list the exact test file without missing the newly created config.
        let canon_root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(&root).unwrap()).unwrap();
        let files: Vec<String> = adapter
            .list_test_files(&None)
            .expect("list_test_files")
            .into_iter()
            .map(|f| f.abs.strip_prefix(&canon_root).unwrap().to_string())
            .collect();
        assert_eq!(files, vec!["tests/test_ok.py".to_owned()]);

        // Removing `pytest.ini` in the same tick must also be observed immediately.
        std::fs::remove_file(root.join("pytest.ini")).unwrap();
        let p3 = adapter
            .lookup_config_dir(&root)
            .expect("small dir should observe deletion");
        assert_eq!(p3.get("pytest.ini"), None);

        // 2. Symlink config entries must be reported as `SymlinkOrOther` so
        //    callers fall back to regular stat/symlink_metadata handling.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("pyproject.toml"), root.join("uv.toml")).unwrap();
            let ps = adapter
                .lookup_config_dir(&root)
                .expect("dir with symlink should still report entries");
            assert_eq!(ps.get("uv.toml"), Some(ConfigEntryPresence::SymlinkOrOther));
            std::fs::remove_file(root.join("uv.toml")).unwrap();
        }

        // 3. Directories exceeding the 128-entry cap must fail closed (`None`)
        //    so callers fall back to direct per-file probes.
        let big = root.join("big");
        std::fs::create_dir_all(&big).unwrap();
        for i in 0..130 {
            std::fs::write(big.join(format!("f_{i:03}.txt")), b"").unwrap();
        }
        assert!(
            adapter.lookup_config_dir(&big).is_none(),
            "directory with >128 entries must fail closed to direct probing"
        );
    }

    #[test]
    fn parse_uv_lock_fast_matches_toml_and_fails_closed() {
        let canonical = r#"version = 1
revision = 3
requires-python = ">=3.11"

[[package]]
name = "demo-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "idna" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]

[package.metadata]
requires-dist = [
    { name = "idna", specifier = ">=3.0" },
]

[package.metadata.requires-dev]
dev = [
    { name = "pytest", specifier = ">=9.0" },
]

[[package]]
name = "idna"
version = "3.20"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://example.invalid/idna-3.20.tar.gz", hash = "sha256:abcd", size = 123 }
wheels = [
    { url = "https://example.invalid/idna-3.20-py3-none-any.whl", hash = "sha256:ef01", size = 456 },
]

[[package]]
name = "pytest"
version = "9.1.1"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "pluggy", marker = "sys_platform == 'linux'" },
]
"#;
        let fast = parse_uv_lock_fast(canonical).expect("canonical uv.lock must hit fast parser");
        let slow: UvLockFile = toml::from_str(canonical).expect("toml parser must succeed");
        assert_eq!(fast.version, slow.version);
        assert_eq!(fast.requires_python, slow.requires_python);
        assert_eq!(fast.package.len(), slow.package.len());
        for (a, b) in fast.package.iter().zip(slow.package.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.version, b.version);
            assert_eq!(a.source, b.source);
            assert_eq!(a.dependencies, b.dependencies);
            assert_eq!(a.dev_dependencies, b.dev_dependencies);
            assert_eq!(a.metadata, b.metadata);
        }

        // Also check real demo/pytest-app/uv.lock when present in workspace.
        let real_lock = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo/pytest-app/uv.lock");
        if let Ok(text) = std::fs::read_to_string(&real_lock) {
            let rf = parse_uv_lock_fast(&text).expect("real demo uv.lock must hit fast parser");
            let rs: UvLockFile = toml::from_str(&text).unwrap();
            assert_eq!(rf.version, rs.version);
            assert_eq!(rf.requires_python, rs.requires_python);
            assert_eq!(rf.package.len(), rs.package.len());
            for (a, b) in rf.package.iter().zip(rs.package.iter()) {
                assert_eq!(a.name, b.name);
                assert_eq!(a.version, b.version);
                assert_eq!(a.source, b.source);
                assert_eq!(a.dependencies, b.dependencies);
                assert_eq!(a.dev_dependencies, b.dev_dependencies);
                assert_eq!(a.metadata, b.metadata);
            }
        }

        // Non-canonical syntax must fail closed (`None`) so callers fall back to `toml::from_str`.
        for non_canonical in [
            "version = 1\n# comment\n",
            "version = 1\n[[package]]\nname = \"a\\\"b\"\n",
            "version = 1\n[[package]]\nname = 'single'\n",
            "version = 1\n[unknown-section]\nfoo = \"bar\"\n",
            "version = 1\n[[package]]\nname = \"x\"\nunknown-key = \"y\"\n",
        ] {
            assert!(
                parse_uv_lock_fast(non_canonical).is_none(),
                "must fail closed on non-canonical lockfile: {non_canonical:?}"
            );
        }
    }

    #[test]
    fn parse_dist_info_metadata_bytes_stops_at_header_separator() {
        // Fake Name/Version in the README body after the blank header separator
        // must never override or fill in missing RFC 822 headers.
        let raw = b"Metadata-Version: 2.4\r\nName: My_Pkg\r\nVersion: 1.2.3\r\n\r\nName: Evil\r\nVersion: 9.9.9\r\n\xff\xfe";
        let (name, ver) = parse_dist_info_metadata_bytes(raw).expect("valid headers");
        assert_eq!(name, "my-pkg");
        assert_eq!(ver, "1.2.3");

        let body_only = b"Metadata-Version: 2.4\n\nName: InBody\nVersion: 0.1.0\n";
        assert!(parse_dist_info_metadata_bytes(body_only).is_none());

        let ci_keys = b"name: lower\nVERSION: 2.0\n";
        assert_eq!(
            parse_dist_info_metadata_bytes(ci_keys),
            Some(("lower".to_owned(), "2.0".to_owned()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn elf64_edges_slice_matches_file_head_and_tail_and_rejects_gaps() {
        let edges = ElfFileEdges {
            head: vec![1, 2, 3, 4],
            tail_offset: 100,
            tail: vec![9, 8, 7, 6],
        };
        assert_eq!(edges.slice(0, 4), Some(&[1, 2, 3, 4][..]));
        assert_eq!(edges.slice(1, 2), Some(&[2, 3][..]));
        assert_eq!(edges.slice(100, 4), Some(&[9, 8, 7, 6][..]));
        assert_eq!(edges.slice(101, 2), Some(&[8, 7][..]));
        assert_eq!(edges.slice(4, 1), None);
        assert_eq!(edges.slice(50, 10), None);
        assert_eq!(edges.slice(103, 2), None);
        assert_eq!(edges.slice(u64::MAX, 1), None);
    }

    #[cfg(unix)]
    #[test]
    fn cold_pycache_wave0_stdlib_and_wave3_budget_invariants() {
        // Immediate startup stdlib modules (`argparse`, `re/__init__`, etc.)
        // live in the boot prefix so cold-XDG compiles rotate them behind the
        // main queue and avoid colliding with foreground `_batch.py`.
        assert!(COLD_PYCACHE_STDLIB_BOOT_PREFIX_REL.contains(&"argparse.py"));
        assert!(COLD_PYCACHE_STDLIB_BOOT_PREFIX_REL.contains(&"re/__init__.py"));
        assert!(!COLD_PYCACHE_STDLIB_BOOT_PREFIX_REL.contains(&"encodings/aliases.py"));
        // Wave 0 begins right after `argparse`/`types` at `enum.py` through
        // `inspect`, `typing`, `zipfile`, and `traceback` in chronological order.
        assert_eq!(COLD_PYCACHE_STDLIB_WAVE0_REL[0], "enum.py");
        assert!(COLD_PYCACHE_STDLIB_WAVE0_REL.contains(&"inspect.py"));
        assert!(COLD_PYCACHE_STDLIB_WAVE0_REL.contains(&"typing.py"));
        assert!(COLD_PYCACHE_STDLIB_WAVE0_REL.contains(&"zipfile/__init__.py"));
        assert!(COLD_PYCACHE_STDLIB_WAVE0_REL.contains(&"importlib/metadata/__init__.py"));
        assert!(COLD_PYCACHE_STDLIB_WAVE0_REL.contains(&"re/_parser.py"));
        assert!(COLD_PYCACHE_STDLIB_BOOTSTRAP_REL.contains(&"encodings/punycode.py"));
        // Pre-fork (`uuid`/`bdb`/`pprint`/`random`) and 4x post-fork
        // (`pdb`/`ssl`/`socket`) modules are promoted out of Wave 3.
        assert!(COLD_PYCACHE_STDLIB_WAVE0_REL.contains(&"uuid.py"));
        assert!(COLD_PYCACHE_STDLIB_EARLY_REL.contains(&"bdb.py"));
        assert!(COLD_PYCACHE_STDLIB_TAIL_REL.contains(&"pdb.py"));
        assert!(COLD_PYCACHE_STDLIB_TAIL_REL.contains(&"ssl.py"));
        assert!(COLD_PYCACHE_STDLIB_TAIL_REL.contains(&"socket.py"));
        assert!(!COLD_PYCACHE_STDLIB_DEFERRED_REL.contains(&"pdb.py"));
        assert!(!COLD_PYCACHE_STDLIB_DEFERRED_REL.contains(&"ssl.py"));
        assert_eq!(cold_pycache_venv_wave("idna/core.py"), 2);
        assert_eq!(cold_pycache_venv_wave("_pytest/terminal.py"), 2);
        assert_eq!(cold_pycache_venv_wave("_pytest/pastebin.py"), 3);
        assert_eq!(cold_pycache_venv_wave("_pytest/faulthandler.py"), 3);
        assert_eq!(
            cold_pycache_venv_prio_band("_pytest/config/__init__.py", 0),
            0
        );
        assert_eq!(
            cold_pycache_venv_prio_band("_pytest/config/argparsing.py", 0),
            2
        );
        assert_eq!(cold_pycache_worker_count(1, 50), 1);
        assert_eq!(cold_pycache_worker_count(4, 3), 1);
        assert_eq!(cold_pycache_worker_count(4, 50), 3);
        // Adaptive boot-prefix deferral: zero on small manifests, 256 KiB on
        // cold-XDG manifests >= 1.5 MiB across multiple workers.
        assert_eq!(cold_pycache_boot_defer_bytes(256 * 1024, 3), 0);
        assert_eq!(cold_pycache_boot_defer_bytes(5_400_000, 1), 0);
        assert_eq!(cold_pycache_boot_defer_bytes(5_400_000, 3), 256 * 1024);
        assert_eq!(COLD_PYCACHE_HEAVYWEIGHT_MIN_BYTES, 8 * 1024);
        // Immediate nice(19) before Wave 0, built-in `posix` (no `import os`),
        // atomic pipe work queue, and immediate clean exit on SIGTERM.
        assert!(COLD_PYCACHE_PRECOMPILE_SCRIPT.contains("posix.nice(19)"));
        assert!(COLD_PYCACHE_PRECOMPILE_SCRIPT.contains("posix.pipe()"));
        assert!(COLD_PYCACHE_PRECOMPILE_SCRIPT.contains("posix._exit(0)"));
        assert!(
            !COLD_PYCACHE_PRECOMPILE_SCRIPT
                .contains("import _frozen_importlib_external as ie, _signal, os, sys")
        );
    }

    #[test]
    fn uv_lock_memo_reuses_buffer_and_invalidates_on_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let lock_path = proj.join("uv.lock");
        std::fs::write(&lock_path, b"version = 1\n# v1\n").unwrap();

        let adapter = PytestAdapter::new(&proj);
        // Within the 20 ms racy-stat window, same-tick same-length overwrites
        // must fail closed and re-read from disk rather than serving stale bytes.
        let racy_a = adapter.load_project_uv_lock().expect("racy load a");
        assert_eq!(racy_a.bytes.as_slice(), b"version = 1\n# v1\n");
        std::fs::write(&lock_path, b"version = 1\n# v2\n").unwrap();
        let racy_b = adapter.load_project_uv_lock().expect("racy load b");
        assert_eq!(
            racy_b.bytes.as_slice(),
            b"version = 1\n# v2\n",
            "same-tick same-length uv.lock overwrite must invalidate fail-closed"
        );
        assert!(!Arc::ptr_eq(&racy_a.bytes, &racy_b.bytes));

        // Once mtime/ctime ages past the 20 ms racy window, sequential calls
        // share the same Arc<Vec<u8>> without re-reading disk.
        std::thread::sleep(std::time::Duration::from_millis(30));
        let first = adapter.load_project_uv_lock().expect("first stable load");
        let reads_after_first = adapter.uv_lock_disk_reads.load(Ordering::Relaxed);
        let second = adapter.load_project_uv_lock().expect("second stable load");
        assert!(
            Arc::ptr_eq(&first.bytes, &second.bytes),
            "unchanged stable uv.lock must share Arc<Vec<u8>> without re-reading"
        );
        assert_eq!(
            adapter.uv_lock_disk_reads.load(Ordering::Relaxed),
            reads_after_first
        );
        assert_eq!(first.stat, second.stat);

        // Edit with different length so stat fingerprint changes immediately.
        std::fs::write(&lock_path, b"version = 1\n# v3-longer-content\n").unwrap();
        let third = adapter.load_project_uv_lock().expect("third load");
        assert!(
            !Arc::ptr_eq(&first.bytes, &third.bytes),
            "edited uv.lock must invalidate uv_lock_memo fail-closed"
        );
        assert_eq!(
            third.bytes.as_slice(),
            b"version = 1\n# v3-longer-content\n"
        );
    }

    #[test]
    fn shared_config_dir_cache_matches_direct_optional_paths_and_detects_new_configs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let proj = root.join("sub").join("app");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();

        let env: ChildEnv = Some(vec![
            ("HOME".into(), root.join("fake-home").into_os_string()),
            (
                "XDG_CONFIG_HOME".into(),
                root.join("fake-xdg").into_os_string(),
            ),
        ]);
        let git_repo = find_git_repo(&proj);
        let adapter = PytestAdapter::new(&proj);
        let lookup = |d: &Utf8Path| adapter.lookup_config_dir(d);

        let direct = collect_direct_venv_optional_paths_with_git(
            &proj,
            git_repo.as_ref(),
            &env,
            None,
            false,
        )
        .unwrap();
        let cached = collect_direct_venv_optional_paths_with_git(
            &proj,
            git_repo.as_ref(),
            &env,
            Some(&lookup),
            true,
        )
        .unwrap();
        assert_eq!(direct, cached);

        // Creating an ancestor `.python-version` must be observed immediately
        // (fresh directories are never served stale from `config_dir_cache`).
        std::fs::write(root.join(".python-version"), "3.14\n").unwrap();
        let after = collect_direct_venv_optional_paths_with_git(
            &proj,
            git_repo.as_ref(),
            &env,
            Some(&lookup),
            false,
        )
        .unwrap();
        let pv_path = root.join(".python-version").to_string();
        assert!(
            after.1.iter().any(|(p, st)| p == &pv_path && st.is_some()),
            "newly created ancestor .python-version must invalidate negative cache"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf64_coalesced_file_spans_and_page_band_alignment() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("blob.bin");
        let mut data = vec![0u8; 32 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) & 0xff) as u8;
        }
        std::fs::write(&p, &data).unwrap();
        let f = std::fs::File::open(&p).unwrap();

        let edges = ElfFileEdges {
            head: data[..4096].to_vec(),
            tail_offset: (data.len() - 4096) as u64,
            tail: data[data.len() - 4096..].to_vec(),
        };
        let mut stats = ElfSymScanStats::default();
        // Span 0: in edges.head (0 syscalls)
        // Span 1 & 2: 3 KiB apart (coalesced into 1 pread64 under 4 KiB max_gap)
        // Span 3: 10 KiB further (separate pread64)
        // Span 4: in edges.tail (0 syscalls)
        let reqs = [
            (128u64, 16usize),
            (5000u64, 24usize),
            (8000u64, 32usize),
            (19_000u64, 20usize),
            (30_000u64, 12usize),
        ];
        let got = read_coalesced_file_spans(&f, Some(&edges), &reqs, 4096, 8192, &mut stats)
            .expect("coalesced read");
        assert_eq!(stats.pread_calls, 2, "expected 2 coalesced pread64 calls");
        for (idx, &(off, len)) in reqs.iter().enumerate() {
            let o = off as usize;
            assert_eq!(got[idx].as_slice(), &data[o..o + len]);
        }

        // Page-staying band alignment must avoid straddling a 4 KiB boundary
        // while still covering `center` and preserving entry alignment.
        // Mirrors CPython 3.14 `.strtab` (`sh_offset=31_021_808`, `center=423_445`).
        let sec_off = 31_021_808u64;
        let sec_size = 1_337_478u64;
        let center = sec_size * 3166 / 10_000;
        let (b_start, b_end) = align_band_inside_page(sec_off, sec_size, center, 1536, 1);
        assert!(b_start <= center && center < b_end);
        assert_eq!(b_end - b_start, 1536);
        assert_eq!(
            (sec_off + b_start) / 4096,
            (sec_off + b_end - 1) / 4096,
            "1536 B band must stay inside a single 4 KiB page"
        );

        // 24-byte entry alignment for `.symtab`.
        let (s_start, s_end) = align_band_inside_page(4000, 240_000, 240, 1536, 24);
        assert_eq!(s_start % 24, 0);
        assert_eq!(s_end - s_start, 1536);
        assert!(s_start <= 240 && 240 < s_end);
        assert_eq!((4000 + s_start) / 4096, (4000 + s_end - 1) / 4096);
    }

    #[test]
    fn bounded_dist_info_metadata_prefix_parity_and_fail_closed_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let venv = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let sp = venv.join("lib/python3.14/site-packages");
        std::fs::create_dir_all(&sp).unwrap();

        // 1. Short METADATA (< 512 B)
        let d_short = sp.join("short_pkg-1.0.0.dist-info");
        std::fs::create_dir_all(&d_short).unwrap();
        let short_meta = "Metadata-Version: 2.1\nName: Short_Pkg\nVersion: 1.0.0\n";
        std::fs::write(d_short.join("METADATA"), short_meta).unwrap();

        // 1b. Medium METADATA (512 B < len <= 16 KiB): coalesced inline single read
        let d_inline = sp.join("inline_pkg-1.2.3.dist-info");
        std::fs::create_dir_all(&d_inline).unwrap();
        let mut inline_meta = String::from(
            "Metadata-Version: 2.4\nName: Inline-Pkg\nVersion: 1.2.3\nSummary: ok\n\n",
        );
        inline_meta.push_str(&"inline readme body line\n".repeat(250));
        assert!(inline_meta.len() > DIST_INFO_METADATA_PREFIX_BYTES);
        assert!((inline_meta.len() as u64) <= DIST_INFO_METADATA_INLINE_MAX_BYTES);
        std::fs::write(d_inline.join("METADATA"), &inline_meta).unwrap();

        // 2. Large METADATA (> 16 KiB) with Name/Version in first 80 bytes (deferred digest)
        let d_large = sp.join("large_pkg-2.3.4.dist-info");
        std::fs::create_dir_all(&d_large).unwrap();
        let mut large_meta =
            String::from("Metadata-Version: 2.4\nName: Large-Pkg\nVersion: 2.3.4\nSummary: ok\n\n");
        large_meta.push_str(&"long readme body line\n".repeat(900));
        assert!((large_meta.len() as u64) > DIST_INFO_METADATA_INLINE_MAX_BYTES);
        std::fs::write(d_large.join("METADATA"), &large_meta).unwrap();

        // 3. Straddling byte 512 on a > 16 KiB file: Version header crosses the 512-byte boundary
        let d_straddle = sp.join("straddle_pkg-9.8.7.dist-info");
        std::fs::create_dir_all(&d_straddle).unwrap();
        let pad_len = DIST_INFO_METADATA_PREFIX_BYTES - 48;
        let straddle_meta = format!(
            "Metadata-Version: 2.4\nSummary: {}\nName: Straddle.Pkg\nVersion: 9.8.7\n\n{}\n",
            "x".repeat(pad_len),
            "straddle body line\n".repeat(900)
        );
        assert!((straddle_meta.len() as u64) > DIST_INFO_METADATA_INLINE_MAX_BYTES);
        std::fs::write(d_straddle.join("METADATA"), &straddle_meta).unwrap();

        // 4. Headers far beyond 512 B on a > 16 KiB file (forces full-file fallback on open handle)
        let d_deep = sp.join("deep_pkg-4.5.6.dist-info");
        std::fs::create_dir_all(&d_deep).unwrap();
        let deep_meta = format!(
            "Metadata-Version: 2.4\nClassifier: {}\nName: Deep_Pkg\nVersion: 4.5.6\n\n{}\n",
            "y".repeat(DIST_INFO_METADATA_PREFIX_BYTES + 200),
            "deep body line\n".repeat(1200)
        );
        assert!((deep_meta.len() as u64) > DIST_INFO_METADATA_INLINE_MAX_BYTES);
        std::fs::write(d_deep.join("METADATA"), &deep_meta).unwrap();

        // 5. Body-only Name/Version after header separator must fail closed (`None`)
        let body_only = b"Metadata-Version: 2.4\nSummary: missing\n\nName: fake\nVersion: 0.1\n";
        assert_eq!(parse_dist_info_metadata_bytes(body_only), None);
        assert_eq!(
            parse_dist_info_metadata_prefix(body_only, false),
            MetaPrefixParse::Done(None)
        );

        let scanned = read_exact_venv_site_packages_detailed(&venv, (3, 14, 4))
            .expect("detailed site-packages scan must succeed");
        assert_eq!(
            scanned.installed.get("short-pkg").map(Vec::as_slice),
            Some(&["1.0.0".to_owned()][..])
        );
        assert_eq!(
            scanned.installed.get("inline-pkg").map(Vec::as_slice),
            Some(&["1.2.3".to_owned()][..])
        );
        let (_, _, inline_src, _) =
            read_non_symlink_prefix_and_parse_metadata(d_inline.join("METADATA").as_std_path())
                .unwrap()
                .unwrap();
        assert!(
            matches!(inline_src, MetaDigestSource::Bytes(ref b) if b.len() == inline_meta.len()),
            "<= 16 KiB METADATA must be coalesced inline into MetaDigestSource::Bytes"
        );
        let (_, _, large_src, _) =
            read_non_symlink_prefix_and_parse_metadata(d_large.join("METADATA").as_std_path())
                .unwrap()
                .unwrap();
        assert!(
            matches!(large_src, MetaDigestSource::File { .. }),
            "> 16 KiB METADATA with early headers must stay deferred in MetaDigestSource::File"
        );
        assert_eq!(
            scanned.installed.get("large-pkg").map(Vec::as_slice),
            Some(&["2.3.4".to_owned()][..])
        );
        assert_eq!(
            scanned.installed.get("straddle-pkg").map(Vec::as_slice),
            Some(&["9.8.7".to_owned()][..])
        );
        assert_eq!(
            scanned.installed.get("deep-pkg").map(Vec::as_slice),
            Some(&["4.5.6".to_owned()][..])
        );

        // Exact `dir-v3` SHA-256 parity with reference full-file scanner.
        let (ref_digest, _) =
            dir_dist_fingerprint_and_stats_checked(sp.as_std_path(), None).unwrap();
        assert_eq!(scanned.dir_fp.try_digest(), Some(ref_digest.as_str()));

        // Mutating a deferred large METADATA file after scan must fail closed
        // (`try_digest() == None`) instead of hashing mismatched bytes.
        let scanned_stale = read_exact_venv_site_packages_detailed(&venv, (3, 14, 4)).unwrap();
        std::fs::write(
            d_large.join("METADATA"),
            format!("{large_meta}\n# mutated\n"),
        )
        .unwrap();
        assert_eq!(
            scanned_stale.dir_fp.try_digest(),
            None,
            "mutated METADATA must fail closed during deferred dir-v3 digest"
        );
    }

    #[test]
    fn pytest_cache_roots_matches_external_cache_roots_and_rejects_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let repo = base.join("repo");
        let dot_git = repo.join(".git");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let git_repo = GitRepo {
            root: repo.clone(),
            raw_root: repo.clone(),
            common_dir: dot_git.clone(),
        };
        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
            ("HOME".into(), home.clone().into_os_string()),
        ]);

        // 1. Cold roots (no `vci/` dir yet): `existing` empty, `all` matches `ExternalCacheRoots`.
        let ext = ExternalCacheRoots::resolve(&repo, &repo, Some(&git_repo), Some(&git_repo), &env);
        let fast = PytestCacheRoots::resolve(&repo, &repo, Some(&git_repo), Some(&git_repo), &env);
        for bucket in PYTEST_CACHE_BUCKET_NAMES {
            let (p_all, p_exist) = fast.probe_dirs_split(bucket);
            assert_eq!(p_all, ext.probe_dirs(bucket));
            assert!(p_exist.is_empty());
            let (x_all, x_exist) = fast.xdg_first_dirs_split(bucket);
            assert_eq!(x_all, ext.xdg_first_dirs(bucket));
            assert!(x_exist.is_empty());
        }

        // 2. Warm `xdg/vci` with one real bucket and one symlink escaping into working tree.
        std::fs::create_dir_all(xdg.join("vci").join(PYTEST_PROBE_CACHE_BUCKET)).unwrap();
        #[cfg(unix)]
        {
            let inside = repo.join("escape-dir");
            std::fs::create_dir_all(&inside).unwrap();
            std::os::unix::fs::symlink(
                &inside,
                xdg.join("vci").join(PYTEST_PROBE_STAT_CACHE_BUCKET),
            )
            .unwrap();
        }
        let ext2 =
            ExternalCacheRoots::resolve(&repo, &repo, Some(&git_repo), Some(&git_repo), &env);
        let fast2 = PytestCacheRoots::resolve(&repo, &repo, Some(&git_repo), Some(&git_repo), &env);
        for bucket in PYTEST_CACHE_BUCKET_NAMES {
            let (p_all, p_exist) = fast2.probe_dirs_split(bucket);
            let ext_all = ext2.probe_dirs(bucket);
            assert_eq!(p_all, ext_all);
            assert_eq!(p_exist, filter_existing_dirs(&ext_all));
            let (x_all, x_exist) = fast2.xdg_first_dirs_split(bucket);
            let ext_x = ext2.xdg_first_dirs(bucket);
            assert_eq!(x_all, ext_x);
            assert_eq!(x_exist, filter_existing_dirs(&ext_x));
        }
    }

    #[cfg(unix)]
    #[test]
    fn cold_pycache_gate_and_nice_policy_invariants() {
        // Plugin work (`_collector.py` ~160 KiB) always overlaps via 1 worker.
        assert!(cold_pycache_should_spawn_worker(2, 0, 0, true, 1));
        // `< 4` non-plugin items never spawn Python.
        assert!(!cold_pycache_should_spawn_worker(3, 3, 0, false, 4));
        // Single-unit run with shipped `.venv`, warm plugin, and `< 40` missing
        // stdlib files skips spawning a separate Python helper.
        assert!(!cold_pycache_should_spawn_worker(25, 25, 0, false, 1));
        assert!(cold_pycache_should_spawn_worker(40, 40, 0, false, 1));
        // Multi-unit virgin `.venv` (`uvpartial_4u`) always spawns.
        assert!(cold_pycache_should_spawn_worker(180, 70, 110, true, 4));
        // Nice policy: single-unit or partial-shipped stdlib (`< 20` boot/wave0
        // missing) uses `nice(0)`; multi-unit virgin/minpartial uses `nice(19)`.
        assert_eq!(cold_pycache_nice_level(1, 65), 0);
        assert_eq!(cold_pycache_nice_level(4, 4), 0);
        assert_eq!(cold_pycache_nice_level(4, 65), 19);
        // `importlib/resources/readers.py` promoted to early pre-fork stdlib.
        assert!(COLD_PYCACHE_STDLIB_EARLY_REL.contains(&"importlib/resources/readers.py"));
        assert!(!COLD_PYCACHE_STDLIB_TAIL_REL.contains(&"importlib/resources/readers.py"));
    }

    #[cfg(unix)]
    #[test]
    fn canon_cache_handles_deep_seeded_tail_and_external_symlink_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let deep = root.join("a/b/c/d/e/f/g");
        std::fs::create_dir_all(&deep).unwrap();
        let target_file = deep.join("python3.14");
        std::fs::write(&target_file, b"").unwrap();

        let venv_bin = root.join("proj/.venv/bin");
        std::fs::create_dir_all(&venv_bin).unwrap();
        let link = venv_bin.join("python");
        std::os::unix::fs::symlink(&target_file, &link).unwrap();

        let cache = CanonCache::default();
        cache.seed_canonical(&root.join("proj/.venv"));
        assert_eq!(cache.canonicalize(&link).unwrap(), target_file);
        // Deep 7-component tail under seeded root resolves via fast path.
        cache.seed_canonical(&root);
        assert_eq!(cache.canonicalize(&target_file).unwrap(), target_file);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn python_elf_cache_hit_invalidation_and_corrupt_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let py_path = root.join("python3.14");
        let pl_path = root.join("patchlevel.h");
        let sc_path = root.join("_sysconfigdata__linux_x86_64-linux-gnu.py");
        let elf_dir = root.join("xdg/vci").join(PYTEST_PYTHON_ELF_CACHE_BUCKET);

        let mut py_bytes = vec![0x7fu8; 70 * 1024];
        py_bytes[0..4].copy_from_slice(b"\x7fELF");
        std::fs::write(&py_path, &py_bytes).unwrap();
        std::fs::write(&pl_path, "#define PY_VERSION \"3.14.4\"\n").unwrap();
        std::fs::write(&sc_path, "build_time_vars = {'VERSION': '3.14'}\n").unwrap();

        let (py_id, _f, edges) =
            native_binary_identity_file_and_edges(py_path.as_std_path(), None).unwrap();
        let pl_stat = stat_non_symlink(pl_path.as_std_path()).unwrap();
        let sc_stat = stat_non_symlink(sc_path.as_std_path()).unwrap();

        let entry = PythonElfCacheEntry {
            canonical_path: py_id.canonical_path.clone(),
            stat: py_id.stat.clone(),
            head_sha256: sha256_bytes_hex(&edges.head),
            edge_sha256: py_id.edge_sha256.clone(),
            stable_at_write: true,
            py_ver: Some((3, 14, 4)),
            elf_libs: Some("sqlite=3.51.2;openssl=OpenSSL 3.5.6 7 Apr 2026".to_owned()),
            sysconfigdata_path: Some(sc_path.as_str().to_owned()),
            sysconfigdata_stat: Some(sc_stat),
            patchlevel_path: Some(pl_path.as_str().to_owned()),
            patchlevel_stat: Some(pl_stat),
            base_interp: None,
        };
        write_python_elf_cache(&DeferredPythonElfCacheWrite {
            elf_dirs: vec![elf_dir.clone()],
            entry: entry.clone(),
        });

        let future_now = (py_id.stat.mtime_sec.saturating_add(10), 0);
        let hit = read_python_elf_cache_by_stat(
            std::slice::from_ref(&elf_dir),
            py_path.as_std_path(),
            &py_id.stat,
            future_now,
        )
        .expect("stable stat must hit python-elf-v1");
        assert_eq!(
            python_elf_entry_matches_live(
                &hit,
                &py_id,
                Some(&edges),
                (3, 14, 4),
                pl_path.as_std_path(),
                sc_path.as_std_path(),
                future_now,
            ),
            Some("sqlite=3.51.2;openssl=OpenSSL 3.5.6 7 Apr 2026")
        );

        // Head-hash mismatch must invalidate fail-closed even if stat matches.
        let mut altered_edges = edges.clone();
        altered_edges.head[0] ^= 0xff;
        assert_eq!(
            python_elf_entry_matches_live(
                &hit,
                &py_id,
                Some(&altered_edges),
                (3, 14, 4),
                pl_path.as_std_path(),
                sc_path.as_std_path(),
                future_now,
            ),
            None
        );

        // `_sysconfigdata` mutation must invalidate fail-closed.
        std::fs::write(
            &sc_path,
            "build_time_vars = {'VERSION': '3.14', 'X': '1'}\n",
        )
        .unwrap();
        assert_eq!(
            python_elf_entry_matches_live(
                &hit,
                &py_id,
                None,
                (3, 14, 4),
                pl_path.as_std_path(),
                sc_path.as_std_path(),
                future_now,
            ),
            None
        );

        // `patchlevel.h` mutation must invalidate fail-closed.
        let sc_stat2 = stat_non_symlink(sc_path.as_std_path()).unwrap();
        let mut entry2 = hit;
        entry2.sysconfigdata_stat = Some(sc_stat2);
        std::fs::write(&pl_path, "#define PY_VERSION \"3.14.50\"\n").unwrap();
        assert_eq!(
            python_elf_entry_matches_live(
                &entry2,
                &py_id,
                None,
                (3, 14, 4),
                pl_path.as_std_path(),
                sc_path.as_std_path(),
                future_now,
            ),
            None
        );

        // `VCI_PYTEST_PROBE_CACHE=0` must bypass `python-elf-v1` and open live binary.
        let disabled_env: ChildEnv = Some(vec![("VCI_PYTEST_PROBE_CACHE".into(), "0".into())]);
        let bypassed = resolve_python_binary_with_elf_cache(
            py_path.as_std_path(),
            &disabled_env,
            None,
            std::slice::from_ref(&elf_dir),
        )
        .unwrap();
        assert!(bypassed.cached_elf.is_none());
        assert!(bypassed.file.is_some());
        assert!(bypassed.edges.is_some());

        // Overwriting the python binary changes its stat and must miss fail-closed.
        py_bytes.push(0x42);
        std::fs::write(&py_path, &py_bytes).unwrap();
        let new_stat = stat_non_symlink(py_path.as_std_path()).unwrap();
        assert!(
            read_python_elf_cache_by_stat(
                std::slice::from_ref(&elf_dir),
                py_path.as_std_path(),
                &new_stat,
                future_now,
            )
            .is_none()
        );

        // Corrupt JSON envelope must miss cleanly without error.
        let cache_file = elf_dir.join(format!(
            "{}.json",
            python_elf_cache_key(py_path.as_std_path())
        ));
        std::fs::write(&cache_file, b"{corrupt json").unwrap();
        assert!(
            read_python_elf_cache_by_stat(
                std::slice::from_ref(&elf_dir),
                py_path.as_std_path(),
                &py_id.stat,
                future_now,
            )
            .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verify_linux_sysconfigdata_large_file_fadvise_parity() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("_sysconfigdata_big.py");
        let filler = "# pad\n".repeat(12_000); // > 64 KiB to exercise POSIX_FADV_RANDOM
        let arch = std::env::consts::ARCH;
        let expected_soabi = format!("cpython-314-{arch}-linux-gnu");
        let content = format!(
            "build_time_vars = {{\n 'ABIFLAGS': '',\n{filler} 'Py_DEBUG': 0,\n 'Py_GIL_DISABLED': 0,\n 'SOABI': '{expected_soabi}',\n}}\n"
        );
        assert!(content.len() > 64 * 1024);
        std::fs::write(&big, &content).unwrap();

        let got_stat = verify_linux_sysconfigdata_file_stat(&big, (3, 14, 4))
            .expect("large valid _sysconfigdata must pass");
        assert_eq!(got_stat, stat_non_symlink(&big).unwrap());
        assert!(verify_linux_sysconfigdata_file(&big, (3, 14, 4)));

        // Wrong version must fail closed even on large files.
        assert!(verify_linux_sysconfigdata_file_stat(&big, (3, 13, 0)).is_none());
    }

    #[test]
    fn uv_lock_singleflight_reads_once_under_concurrent_threads_and_invalidates_on_edit() {
        let dir = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let lock_path = proj.join("uv.lock");
        let v1 = b"version = 1\n# concurrent singleflight v1\n";
        std::fs::write(&lock_path, v1).unwrap();
        // Age past the 20 ms racy-stat window so sequential followers after
        // the singleflight leader finishes reuse the stat-validated memo.
        std::thread::sleep(std::time::Duration::from_millis(30));

        let adapter = Arc::new(PytestAdapter::new(&proj));
        const N: usize = 8;
        let barrier = Arc::new(std::sync::Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|_| {
                let a = Arc::clone(&adapter);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    a.load_project_uv_lock().expect("uv.lock must load")
                })
            })
            .collect();
        let results: Vec<LoadedUvLock> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            adapter.uv_lock_disk_reads.load(Ordering::Relaxed),
            1,
            "concurrent cold load_project_uv_lock calls must coalesce into 1 disk read"
        );
        for res in &results {
            assert_eq!(res.bytes.as_slice(), v1);
            assert!(
                Arc::ptr_eq(&results[0].bytes, &res.bytes),
                "all concurrent callers must share the singleflight Arc buffer"
            );
        }

        // Editing uv.lock (size change guarantees stat change even within same tick)
        // must invalidate fail-closed and trigger exactly one fresh read.
        let v2 = b"version = 1\n# concurrent singleflight v2 with extra bytes\n";
        std::fs::write(&lock_path, v2).unwrap();
        let reloaded = adapter.load_project_uv_lock().expect("reloaded uv.lock");
        assert_eq!(reloaded.bytes.as_slice(), v2);
        assert_eq!(adapter.uv_lock_disk_reads.load(Ordering::Relaxed), 2);
        assert!(!Arc::ptr_eq(&results[0].bytes, &reloaded.bytes));

        // Deleting uv.lock must invalidate fail-closed and return None.
        std::fs::remove_file(&lock_path).unwrap();
        assert!(adapter.load_project_uv_lock().is_none());
    }

    #[test]
    fn python_version_memo_singleflight_and_invalidation_parity() {
        let dir = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).unwrap();
        let pin_path = proj.join(".python-version");
        let adapter = Arc::new(PytestAdapter::new(&proj));

        // 1. Absent file is memoized and reused on repeated calls without re-reading.
        assert!(matches!(
            adapter.load_project_python_version().unwrap(),
            LoadedPythonVersion::Absent
        ));
        assert_eq!(adapter.python_version_disk_reads.load(Ordering::Relaxed), 1);
        assert!(matches!(
            adapter.load_project_python_version().unwrap(),
            LoadedPythonVersion::Absent
        ));
        assert_eq!(adapter.python_version_disk_reads.load(Ordering::Relaxed), 1);

        // 2. Creating `.python-version` invalidates the Absent memo; once its
        //    mtime is past the 20 ms racy-stat window, N concurrent threads
        //    coalesce into strictly 1 disk read and share one Arc buffer.
        std::fs::write(&pin_path, "3.14.4\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        const N: usize = 8;
        let barrier = Arc::new(std::sync::Barrier::new(N));
        let handles: Vec<_> = (0..N)
            .map(|_| {
                let a = Arc::clone(&adapter);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    a.load_project_python_version().unwrap()
                })
            })
            .collect();
        let loaded: Vec<LoadedPythonVersion> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            adapter.python_version_disk_reads.load(Ordering::Relaxed),
            2,
            "creating .python-version under N concurrent threads must read disk once"
        );
        let first_arc = match &loaded[0] {
            LoadedPythonVersion::Present { bytes, .. } => {
                assert_eq!(bytes.as_slice(), b"3.14.4\n");
                Arc::clone(bytes)
            }
            LoadedPythonVersion::Absent => panic!("expected Present"),
        };
        for item in &loaded {
            match item {
                LoadedPythonVersion::Present { bytes, .. } => {
                    assert!(Arc::ptr_eq(&first_arc, bytes));
                }
                LoadedPythonVersion::Absent => panic!("expected Present"),
            }
        }

        // 3. Same-tick, same-length edit (`3.14.4\n` -> `3.14.5\n`) must
        //    invalidate fail-closed (racy mtime never serves stale memo).
        std::fs::write(&pin_path, "3.14.5\n").unwrap();
        match adapter.load_project_python_version().unwrap() {
            LoadedPythonVersion::Present { bytes, .. } => {
                assert_eq!(bytes.as_slice(), b"3.14.5\n");
            }
            LoadedPythonVersion::Absent => panic!("expected Present after edit"),
        }
        assert_eq!(adapter.python_version_disk_reads.load(Ordering::Relaxed), 3);

        // 4. Deleting `.python-version` invalidates back to Absent.
        std::fs::remove_file(&pin_path).unwrap();
        assert!(matches!(
            adapter.load_project_python_version().unwrap(),
            LoadedPythonVersion::Absent
        ));
        assert_eq!(adapter.python_version_disk_reads.load(Ordering::Relaxed), 4);

        // 5. Replacing with a symlink reads bytes for parity but refuses to
        //    populate stat-backed memo (`stat: None`, snapshot == None).
        #[cfg(unix)]
        {
            let target = proj.join("pin-target");
            std::fs::write(&target, "3.14.4\n").unwrap();
            std::os::unix::fs::symlink(&target, &pin_path).unwrap();
            match adapter.load_project_python_version().unwrap() {
                LoadedPythonVersion::Present { bytes, stat } => {
                    assert_eq!(bytes.as_slice(), b"3.14.4\n");
                    assert!(
                        stat.is_none(),
                        "symlinked .python-version must fail closed with stat == None"
                    );
                }
                LoadedPythonVersion::Absent => panic!("expected symlinked Present with stat=None"),
            }
            assert!(adapter.snapshot_project_python_version().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_all_from_file_single_read_parity() {
        let dir = tempfile::tempdir().unwrap();
        for (name, len) in [
            ("empty", 0usize),
            ("tiny", 7),
            ("exact_page", 4096),
            ("medium", 32 * 1024 + 13),
        ] {
            let p = dir.path().join(name);
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            std::fs::write(&p, &data).unwrap();
            let mut f = std::fs::File::open(&p).unwrap();
            let meta = f.metadata().unwrap();
            let got = read_all_from_file(&mut f, meta.len()).unwrap();
            assert_eq!(got, data, "mismatch for {name} ({len} B)");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn elf64_dynsym_tail_gnuhash_coalesce_parity() {
        // Build an ELF64 where `.dynsym` (~12 KiB, 512 entries) ends
        // immediately at `.gnu.hash` (<= 16 KiB) with `Py_Version` and
        // `PyInit__sqlite3` in the trailing 8 KiB of `.dynsym` and
        // `PyInit__ssl` earlier in `.dynsym`, verifying exact parity and
        // that `.dynsym` tail entries require zero extra `pread64`s.
        const TEXT_VA: u64 = 0x10_0000;
        const RODATA_VA: u64 = 0x20_0000;
        const SYM_OFF: u32 = 1;
        const NBUCKETS: usize = 64;

        let gnu_hash_fn = |name: &[u8]| -> u32 {
            let mut h: u32 = 5381;
            for &b in name {
                h = h.wrapping_mul(33).wrapping_add(u32::from(b));
            }
            h
        };

        let mut rodata = vec![0u8; 4096];
        let pv_off = 64u64;
        rodata[pv_off as usize..pv_off as usize + 4].copy_from_slice(&0x030e_04f0u32.to_le_bytes());
        let sq_off = 128u64;
        let sq_bytes = b"3.50.4\0";
        rodata[sq_off as usize..sq_off as usize + sq_bytes.len()].copy_from_slice(sq_bytes);
        let ssl_off = 256u64;
        let ssl_bytes = b"OpenSSL 3.5.6 7 Apr 2026\0";
        rodata[ssl_off as usize..ssl_off as usize + ssl_bytes.len()].copy_from_slice(ssl_bytes);

        // `test %edi, %edi; jne +10; lea ssl_str(%rip), %rax; ret`
        let fn_va = TEXT_VA + 64;
        let mut text = vec![0x90u8; 1024];
        let mut fc = Vec::new();
        fc.extend_from_slice(&[0x85, 0xff, 0x75, 0x08]);
        let lea_next_va = fn_va + fc.len() as u64 + 7;
        let disp = ((RODATA_VA + ssl_off) as i64 - lea_next_va as i64) as i32;
        fc.extend_from_slice(&[0x48, 0x8d, 0x05]);
        fc.extend_from_slice(&disp.to_le_bytes());
        fc.push(0xc3);
        text[64..64 + fc.len()].copy_from_slice(&fc);

        let mut dynstr = vec![0u8];
        let push_cstr = |buf: &mut Vec<u8>, s: &[u8]| -> u32 {
            let o = buf.len() as u32;
            buf.extend_from_slice(s);
            buf.push(0);
            o
        };
        let libc_off = push_cstr(&mut dynstr, b"libc.so.6");
        let ssl_init_off = push_cstr(&mut dynstr, b"PyInit__ssl");
        let sq_init_off = push_cstr(&mut dynstr, b"PyInit__sqlite3");
        let pv_name_off = push_cstr(&mut dynstr, b"Py_Version");
        let pad_name_off = push_cstr(&mut dynstr, b"dummy_pad_sym");

        // Place `PyInit__ssl` at low bucket, padding in middle, and
        // `Py_Version` + `PyInit__sqlite3` in the trailing 8 KiB of `.dynsym`.
        let mut dynsym = vec![0u8; 24]; // STN_UNDEF
        let mut buckets = vec![0u32; NBUCKETS];
        let mut chains: Vec<u32> = Vec::new();
        let mut push_sym = |st_name: u32, info: u8, shndx: u16, val: u64, sz: u64| {
            dynsym.extend_from_slice(&st_name.to_le_bytes());
            dynsym.push(info);
            dynsym.push(0);
            dynsym.extend_from_slice(&shndx.to_le_bytes());
            dynsym.extend_from_slice(&val.to_le_bytes());
            dynsym.extend_from_slice(&sz.to_le_bytes());
        };

        type BucketSym = (u32, u32, u8, u16, u64, u64);
        let mut by_bucket: BTreeMap<usize, Vec<BucketSym>> = BTreeMap::new();
        // Ensure >= 500 symbols (~12 KiB `.dynsym`) so index 1 is outside the
        // trailing 8 KiB while the highest buckets sit inside it.
        for i in 0..500u32 {
            let fake_h = i.wrapping_mul(2654435761);
            let b = (fake_h as usize) % NBUCKETS;
            by_bucket.entry(b).or_default().push((
                fake_h,
                pad_name_off,
                (1 << 4) | 2,
                1,
                TEXT_VA,
                4,
            ));
        }
        for (nm, nm_off, info, shndx, val, sz) in [
            (
                &b"PyInit__ssl"[..],
                ssl_init_off,
                (1 << 4) | 2,
                1u16,
                TEXT_VA,
                4u64,
            ),
            (
                &b"PyInit__sqlite3"[..],
                sq_init_off,
                (1 << 4) | 2,
                1,
                TEXT_VA,
                4,
            ),
            (
                &b"Py_Version"[..],
                pv_name_off,
                (1 << 4) | 1,
                2,
                RODATA_VA + pv_off,
                4,
            ),
        ] {
            let h = gnu_hash_fn(nm);
            by_bucket
                .entry((h as usize) % NBUCKETS)
                .or_default()
                .push((h, nm_off, info, shndx, val, sz));
        }
        let mut cur_idx = SYM_OFF;
        for (b, entries) in by_bucket {
            buckets[b] = cur_idx;
            let last = entries.len() - 1;
            for (k, (h, nm_off, info, shndx, val, sz)) in entries.into_iter().enumerate() {
                push_sym(nm_off, info, shndx, val, sz);
                chains.push(if k == last { h | 1 } else { h & !1 });
                cur_idx += 1;
            }
        }
        let mut gnuhash = Vec::new();
        gnuhash.extend_from_slice(&(NBUCKETS as u32).to_le_bytes());
        gnuhash.extend_from_slice(&SYM_OFF.to_le_bytes());
        gnuhash.extend_from_slice(&1u32.to_le_bytes()); // bloom_size
        gnuhash.extend_from_slice(&6u32.to_le_bytes()); // bloom_shift
        gnuhash.extend_from_slice(&u64::MAX.to_le_bytes());
        for b in &buckets {
            gnuhash.extend_from_slice(&b.to_le_bytes());
        }
        for c in &chains {
            gnuhash.extend_from_slice(&c.to_le_bytes());
        }
        assert!(dynsym.len() > 8192);
        assert!(gnuhash.len() <= 16 * 1024);

        let mut dynamic = Vec::new();
        dynamic.extend_from_slice(&1i64.to_le_bytes());
        dynamic.extend_from_slice(&u64::from(libc_off).to_le_bytes());
        dynamic.extend_from_slice(&0i64.to_le_bytes());
        dynamic.extend_from_slice(&0u64.to_le_bytes());

        let mut strtab = vec![0u8];
        let sq_st = push_cstr(&mut strtab, b"sqlite3_version");
        let ssl_st = push_cstr(&mut strtab, b"OpenSSL_version");
        let mut symtab = vec![0u8; 24];
        for (st_name, info, shndx, val, sz) in [
            (
                sq_st,
                (1 << 4) | 1,
                2u16,
                RODATA_VA + sq_off,
                sq_bytes.len() as u64,
            ),
            (ssl_st, (1 << 4) | 2, 1u16, fn_va, fc.len() as u64),
        ] {
            symtab.extend_from_slice(&st_name.to_le_bytes());
            symtab.push(info);
            symtab.push(0);
            symtab.extend_from_slice(&shndx.to_le_bytes());
            symtab.extend_from_slice(&val.to_le_bytes());
            symtab.extend_from_slice(&sz.to_le_bytes());
        }

        let mut shstr = vec![0u8];
        let n_text = push_cstr(&mut shstr, b".text");
        let n_rodata = push_cstr(&mut shstr, b".rodata");
        let n_dyn = push_cstr(&mut shstr, b".dynamic");
        let n_dynstr = push_cstr(&mut shstr, b".dynstr");
        let n_dynsym = push_cstr(&mut shstr, b".dynsym");
        let n_gnuhash = push_cstr(&mut shstr, b".gnu.hash");
        let n_symtab = push_cstr(&mut shstr, b".symtab");
        let n_strtab = push_cstr(&mut shstr, b".strtab");
        let n_shstr = push_cstr(&mut shstr, b".shstrtab");

        let mut img = vec![0u8; 64];
        let append = |buf: &mut Vec<u8>, bytes: &[u8]| -> (u64, u64) {
            let o = buf.len() as u64;
            buf.extend_from_slice(bytes);
            (o, bytes.len() as u64)
        };
        let (dn_off, dn_sz) = append(&mut img, &dynamic);
        // Pad past 4 KiB head edge so `.dynsym` + `.gnu.hash` sit in the file body
        // with `.gnu.hash` immediately adjacent to `.dynsym`.
        img.resize(8192, 0);
        let (dy_off, dy_sz) = append(&mut img, &dynsym);
        let (gh_off, gh_sz) = append(&mut img, &gnuhash);
        assert_eq!(dy_off + dy_sz, gh_off);
        img.resize(img.len().div_ceil(4096) * 4096, 0);
        let (t_off, t_sz) = append(&mut img, &text);
        let (r_off, r_sz) = append(&mut img, &rodata);
        let (ds_off, ds_sz) = append(&mut img, &dynstr);
        let (sy_off, sy_sz) = append(&mut img, &symtab);
        let (st_off, st_sz) = append(&mut img, &strtab);
        let (sh_off, sh_sz) = append(&mut img, &shstr);
        while !img.len().is_multiple_of(8) {
            img.push(0);
        }
        let e_shoff = img.len() as u64;
        let push_shdr = |buf: &mut Vec<u8>,
                         name: u32,
                         ty: u32,
                         flags: u64,
                         addr: u64,
                         off: u64,
                         sz: u64,
                         entsz: u64| {
            buf.extend_from_slice(&name.to_le_bytes());
            buf.extend_from_slice(&ty.to_le_bytes());
            buf.extend_from_slice(&flags.to_le_bytes());
            buf.extend_from_slice(&addr.to_le_bytes());
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&sz.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&8u64.to_le_bytes());
            buf.extend_from_slice(&entsz.to_le_bytes());
        };
        push_shdr(&mut img, 0, 0, 0, 0, 0, 0, 0);
        push_shdr(&mut img, n_text, 1, 0x6, TEXT_VA, t_off, t_sz, 0);
        push_shdr(&mut img, n_rodata, 1, 0x2, RODATA_VA, r_off, r_sz, 0);
        push_shdr(&mut img, n_dyn, 6, 0x3, 0, dn_off, dn_sz, 16);
        push_shdr(&mut img, n_dynstr, 3, 0x2, 0, ds_off, ds_sz, 0);
        push_shdr(&mut img, n_dynsym, 11, 0x2, 0, dy_off, dy_sz, 24);
        push_shdr(&mut img, n_gnuhash, 0x6fff_fff6, 0x2, 0, gh_off, gh_sz, 0);
        push_shdr(&mut img, n_symtab, 2, 0, 0, sy_off, sy_sz, 24);
        push_shdr(&mut img, n_strtab, 3, 0, 0, st_off, st_sz, 0);
        push_shdr(&mut img, n_shstr, 3, 0, 0, sh_off, sh_sz, 0);

        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&3u16.to_le_bytes());
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[40..48].copy_from_slice(&e_shoff.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[58..60].copy_from_slice(&64u16.to_le_bytes());
        img[60..62].copy_from_slice(&10u16.to_le_bytes());
        img[62..64].copy_from_slice(&9u16.to_le_bytes());

        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("py_coalesce.elf");
        std::fs::write(&p, &img).unwrap();
        let (_, f, edges) = native_binary_identity_file_and_edges(&p, None).unwrap();
        let (libs, stats) = extract_elf64_static_builtin_libs_from_file_with_edges_and_stats(
            &f,
            Some(&edges),
            (3, 14, 4),
        )
        .expect("coalesced ELF must parse");
        assert_eq!(libs, "sqlite=3.50.4;openssl=OpenSSL 3.5.6 7 Apr 2026");
        let (libs_no_edges, _) =
            extract_elf64_static_builtin_libs_from_file_with_stats(&f, (3, 14, 4))
                .expect("edge-less ELF must match");
        assert_eq!(libs, libs_no_edges);
        assert!(
            stats.pread_calls <= 6,
            "coalesced dynsym-tail + gnuhash + edges must keep pread_calls <= 6 (got {})",
            stats.pread_calls
        );

        // Verify `preparse_elf64_from_edges` + `prefetch_elf64_wave1` produces
        // identical library versions and exact same `pread_calls`/`pread_bytes`.
        let pre = preparse_elf64_from_edges(&edges).expect("edges must preparse");
        prefetch_elf64_wave1(&f, Some(&edges), &pre);
        let (libs_pre, stats_pre) =
            extract_elf64_static_builtin_libs_from_file_with_edges_and_stats_inner(
                &f,
                Some(&edges),
                (3, 14, 4),
                Some(pre),
            )
            .expect("preparsed ELF must parse");
        assert_eq!(libs_pre, libs);
        assert_eq!(stats_pre.pread_calls, stats.pread_calls);
        assert_eq!(stats_pre.pread_bytes, stats.pread_bytes);
    }

    #[test]
    fn canon_cache_canonicalize_seeds_all_canonical_ancestors() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let deep = base.join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();

        let cache = CanonCache::default();
        let got = cache.canonicalize(&deep).unwrap();
        assert_eq!(got, deep);

        let entries = cache.entries.lock().unwrap();
        assert!(
            entries.contains_key(&base.join("a/b")),
            "parent ancestor must be seeded when canonicalizing an already-canonical path"
        );
        assert!(
            entries.contains_key(&base.join("a")),
            "grandparent ancestor must be seeded"
        );
        assert!(entries.contains_key(&base));
    }

    #[test]
    fn uv_lock_cache_deduplicates_across_adapters_and_invalidates_on_racy_or_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let lock = proj.join("uv.lock");
        std::fs::write(&lock, "version = 1\n# alpha\n").unwrap();

        // Set mtime/ctime outside the racy window so stable caching activates.
        #[cfg(unix)]
        {
            let past = std::time::SystemTime::now()
                .checked_sub(std::time::Duration::from_secs(10))
                .unwrap();
            let ft = std::fs::FileTimes::new().set_modified(past);
            std::fs::File::options()
                .write(true)
                .open(&lock)
                .unwrap()
                .set_times(ft)
                .unwrap();
        }

        let a1 = PytestAdapter::new(&proj);
        let a2 = PytestAdapter::new(&proj);

        let first = a1.load_project_uv_lock().expect("first load");
        assert_eq!(a1.uv_lock_disk_reads.load(Ordering::Relaxed), 1);

        // On Unix, `ctime` updates when `set_times` runs, so only assert cross-adapter
        // hit when `stat_is_stable_for_cache` actually holds (non-racy ctime & mtime).
        let is_stable = first.stat.as_ref().is_some_and(|st| {
            current_unix_time().is_some_and(|now| stat_is_stable_for_cache(st, now))
        });
        let second = a2.load_project_uv_lock().expect("second adapter load");
        assert_eq!(second.bytes.as_slice(), first.bytes.as_slice());
        if is_stable {
            assert_eq!(
                a2.uv_lock_disk_reads.load(Ordering::Relaxed),
                0,
                "second adapter must reuse process-wide uv_lock_cache when stat is stable"
            );
        }

        // Mutation must invalidate immediately.
        std::fs::write(&lock, "version = 1\n# beta-updated\n").unwrap();
        let third = a2.load_project_uv_lock().expect("post-mutation load");
        assert_eq!(third.bytes.as_slice(), b"version = 1\n# beta-updated\n");

        // Deletion must fail closed.
        std::fs::remove_file(&lock).unwrap();
        assert!(a1.load_project_uv_lock().is_none());
        assert!(a2.load_project_uv_lock().is_none());
    }

    #[test]
    fn git_root_with_presences_finds_git_dir_and_handles_worktree_git_file() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();

        // Standard repo: `<base>/repo/.git` directory + nested project `<base>/repo/demo/app`.
        let repo = base.join("repo");
        let app = repo.join("demo/app");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("pyproject.toml"), "[project]\nname = \"app\"\n").unwrap();

        let adapter = PytestAdapter::new(&app);
        let (root, presences) = adapter.git_root_with_presences();
        assert_eq!(root.as_deref(), Some(repo.as_path()));
        assert_eq!(
            presences.get(&repo).and_then(|p| p.get(".git")),
            Some(ConfigEntryPresence::Dir)
        );
        assert_eq!(
            presences.get(&app).and_then(|p| p.get("pyproject.toml")),
            Some(ConfigEntryPresence::RegularFile)
        );
        // Full `git_repo()` starts at `root` and resolves the matching `common_dir`.
        let full = adapter.git_repo().expect("git_repo must resolve");
        assert_eq!(full.root, repo);
        assert_eq!(full.common_dir, repo.join(".git"));

        // Linked worktree: `<base>/wt/.git` is a regular file pointing to `common_git/worktrees/w1`.
        let common_git = base.join("common.git");
        let wt_git = common_git.join("worktrees/w1");
        let wt_app = base.join("wt/sub/app");
        std::fs::create_dir_all(&wt_git).unwrap();
        std::fs::create_dir_all(&wt_app).unwrap();
        std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        std::fs::write(base.join("wt/.git"), format!("gitdir: {wt_git}\n")).unwrap();

        let wt_adapter = PytestAdapter::new(&wt_app);
        let (wt_root, wt_presences) = wt_adapter.git_root_with_presences();
        assert_eq!(wt_root.as_deref(), Some(base.join("wt").as_path()));
        assert_eq!(
            wt_presences
                .get(&base.join("wt"))
                .and_then(|p| p.get(".git")),
            Some(ConfigEntryPresence::RegularFile)
        );
        let wt_full = wt_adapter.git_repo().expect("worktree git_repo");
        assert_eq!(wt_full.root, base.join("wt"));
        assert_eq!(wt_full.common_dir, common_git);

        // Malformed `.git` file must fail closed (`None`), matching `find_git_repo`.
        let bad_app = base.join("bad/pkg");
        std::fs::create_dir_all(&bad_app).unwrap();
        std::fs::write(base.join("bad/.git"), "not-a-gitdir-pointer\n").unwrap();
        let bad_adapter = PytestAdapter::new(&bad_app);
        let (bad_root, _) = bad_adapter.git_root_with_presences();
        assert!(bad_root.is_none());
        assert!(bad_adapter.git_repo().is_none());
    }

    #[test]
    fn pytest_cache_roots_lazy_xdg_fast_path_and_canon_containment() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let repo = base.join("repo");
        let xdg = base.join("xdg");
        let home = base.join("home");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(xdg.join("vci").join(PYTEST_PROBE_STAT_CACHE_BUCKET)).unwrap();
        std::fs::create_dir_all(&home).unwrap();

        let canon = Arc::new(CanonCache::default());
        canon.seed_canonical(repo.as_std_path());

        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
            ("HOME".into(), home.clone().into_os_string()),
        ]);
        let roots = PytestCacheRoots::resolve_lazy(
            &repo,
            &repo,
            Some(&repo),
            None,
            None,
            Some(Arc::clone(&canon)),
            &env,
        );
        // Fast warm XDG stat bucket lookup must succeed without resolving `git_common`
        // or touching `default_user`.
        assert_eq!(
            roots.explicit_xdg_existing_dir(PYTEST_PROBE_STAT_CACHE_BUCKET),
            Some(xdg.join("vci").join(PYTEST_PROBE_STAT_CACHE_BUCKET))
        );
        assert!(roots.git_common.get().is_none());
        assert!(roots.default_user.get().is_none());

        // Symlinked XDG pointing into working tree must be rejected fail-closed.
        #[cfg(unix)]
        {
            let inside = repo.join("inside-cache");
            let link_xdg = base.join("link-xdg");
            std::fs::create_dir_all(&inside).unwrap();
            std::os::unix::fs::symlink(&inside, &link_xdg).unwrap();
            let env_escape: ChildEnv = Some(vec![
                ("XDG_CACHE_HOME".into(), link_xdg.into_os_string()),
                ("HOME".into(), home.into_os_string()),
            ]);
            let escaped = PytestCacheRoots::resolve_lazy(
                &repo,
                &repo,
                Some(&repo),
                None,
                None,
                Some(canon),
                &env_escape,
            );
            assert!(
                escaped
                    .explicit_xdg_existing_dir(PYTEST_PROBE_STAT_CACHE_BUCKET)
                    .is_none()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn canon_cache_records_known_real_dirs_and_leaf_stat() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let bin = base.join(".venv/bin");
        let target = base.join("py/bin/python3.14");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"#!/bin/sh\n").unwrap();
        let link = bin.join("python");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let cache = CanonCache::default();
        cache.seed_canonical(&base);
        let (canon, leaf_stat) = cache.canonicalize_with_leaf_stat(&link).unwrap();
        assert_eq!(canon, target);
        assert_eq!(leaf_stat, stat_fingerprint(&target));
        assert!(cache.is_known_real_dir(&bin));
    }

    #[cfg(unix)]
    #[test]
    fn uv_lock_disk_cache_encoding_matches_vciuvlk1_schema_and_respects_guards() {
        use std::os::unix::ffi::OsStrExt as _;

        let lock_text = concat!(
            "version = 1\n",
            "revision = 3\n",
            "requires-python = \">=3.12\"\n\n",
            "[[package]]\n",
            "name = \"My_App\"\n",
            "source = { virtual = \".\" }\n\n",
            "[[package]]\n",
            "name = \"Local.Pkg\"\n",
            "version = \"0.1.0\"\n",
            "source = { directory = \"./local-pkg\" }\n\n",
            "[[package]]\n",
            "name = \"PyTest__Core\"\n",
            "version = \"9.1.1\"\n",
            "source = { registry = \"https://pypi.org/simple\" }\n",
        );
        let fast = parse_uv_lock_fast(lock_text).expect("fast parser must accept canonical lock");
        let dom: UvLockFile = toml::from_str(lock_text).unwrap();
        assert_eq!(fast, dom);
        assert_eq!(fast.package[0].version, None);
        assert_eq!(fast.package[1].version.as_deref(), Some("0.1.0"));
        assert_eq!(fast.package[2].version.as_deref(), Some("9.1.1"));

        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();
        let lock_path = proj.join("uv.lock");
        std::fs::write(&lock_path, lock_text).unwrap();

        let real_st = stat_fingerprint(&lock_path).unwrap();
        let old_st = StatFingerprint {
            mtime_sec: real_st.mtime_sec.saturating_sub(60),
            ctime_sec: real_st.ctime_sec.saturating_sub(60),
            ..real_st.clone()
        };

        let encoded = encode_vci_uv_lock_disk_cache(&lock_path, &old_st, &fast).unwrap();
        assert_eq!(&encoded[..8], UV_LOCK_DISK_MAGIC);
        let (payload, sig) = encoded.split_at(encoded.len() - 32);
        assert_eq!(Sha256::digest(payload).as_slice(), sig);

        // Decode header + versions + local fields to verify byte-for-byte parity
        // with `vci-cli/src/externals.rs::decode_uv_lock_disk_cache`.
        let mut pos = 8usize;
        let read_u64 = |p: &mut usize| -> u64 {
            let v = u64::from_le_bytes(payload[*p..*p + 8].try_into().unwrap());
            *p += 8;
            v
        };
        let read_i64 = |p: &mut usize| -> i64 {
            let v = i64::from_le_bytes(payload[*p..*p + 8].try_into().unwrap());
            *p += 8;
            v
        };
        let read_u32 = |p: &mut usize| -> u32 {
            let v = u32::from_le_bytes(payload[*p..*p + 4].try_into().unwrap());
            *p += 4;
            v
        };
        assert_eq!(read_u64(&mut pos), old_st.dev);
        assert_eq!(read_u64(&mut pos), old_st.ino);
        assert_eq!(read_u64(&mut pos), old_st.size);
        assert_eq!(read_i64(&mut pos), old_st.mtime_sec);
        assert_eq!(read_i64(&mut pos), i64::from(old_st.mtime_nsec));
        assert_eq!(read_i64(&mut pos), old_st.ctime_sec);
        assert_eq!(read_i64(&mut pos), i64::from(old_st.ctime_nsec));
        let plen = read_u32(&mut pos) as usize;
        assert_eq!(&payload[pos..pos + plen], lock_path.as_os_str().as_bytes());
        pos += plen;

        let vcnt = read_u32(&mut pos);
        assert_eq!(vcnt, 2, "virtual unversioned root must not enter versions");
        let mut got_versions = BTreeMap::new();
        for _ in 0..vcnt {
            let nlen = read_u32(&mut pos) as usize;
            let name = std::str::from_utf8(&payload[pos..pos + nlen])
                .unwrap()
                .to_owned();
            pos += nlen;
            let cnt = read_u32(&mut pos);
            let mut vs = BTreeSet::new();
            for _ in 0..cnt {
                let vlen = read_u32(&mut pos) as usize;
                vs.insert(
                    std::str::from_utf8(&payload[pos..pos + vlen])
                        .unwrap()
                        .to_owned(),
                );
                pos += vlen;
            }
            got_versions.insert(name, vs);
        }
        assert_eq!(
            got_versions.get("local-pkg").unwrap(),
            &BTreeSet::from(["0.1.0".to_owned()])
        );
        assert_eq!(
            got_versions.get("pytest-core").unwrap(),
            &BTreeSet::from(["9.1.1".to_owned()])
        );
        let lcnt = read_u32(&mut pos);
        assert_eq!(lcnt, 1);
        let lnlen = read_u32(&mut pos) as usize;
        assert_eq!(&payload[pos..pos + lnlen], b"local-pkg");
        pos += lnlen;
        assert_eq!(pos, payload.len());

        // Disabled cache env must skip writing.
        let env_disabled: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()),
            ("VCI_PYTEST_PROBE_CACHE".into(), "false".into()),
        ]);
        seed_vci_uv_lock_disk_cache(&lock_path, &old_st, &fast, &env_disabled, None);
        let expected_file = uv_lock_disk_cache_file_path(&xdg.join("vci"), &lock_path);
        assert!(!expected_file.exists());

        // Racy same-second stat must skip writing.
        let env_ok: ChildEnv = Some(vec![(
            "XDG_CACHE_HOME".into(),
            xdg.clone().into_os_string(),
        )]);
        seed_vci_uv_lock_disk_cache(&lock_path, &real_st, &fast, &env_ok, None);
        assert!(!expected_file.exists());

        // Non-racy stat writes exact encoded payload atomically.
        seed_vci_uv_lock_disk_cache(&lock_path, &old_st, &fast, &env_ok, None);
        assert_eq!(std::fs::read(&expected_file).unwrap(), encoded);
    }

    #[cfg(unix)]
    #[test]
    fn canon_cache_not_found_persists_ancestors_and_rejects_symlinked_vci_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let repo = base.join("repo");
        let home = base.join("home");
        let home_cache = home.join(".cache");
        let xdg = base.join("xdg");
        std::fs::create_dir_all(repo.join("inside")).unwrap();
        std::fs::create_dir_all(&home_cache).unwrap();
        std::fs::create_dir_all(&xdg).unwrap();

        let canon = Arc::new(CanonCache::default());
        canon.seed_canonical(base.as_std_path());

        let missing_vci = home_cache.join("vci");
        let err = canon
            .canonicalize_with_leaf_stat(missing_vci.as_std_path())
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(canon.is_known_real_dir(home_cache.as_std_path()));

        let (resolved, exists) = canon.resolve_for_containment(&missing_vci).unwrap();
        assert_eq!(resolved, missing_vci);
        assert!(!exists);

        // Symlinked `$XDG_CACHE_HOME/vci` pointing inside `repo` must be
        // rejected fail-closed even when `$XDG_CACHE_HOME` itself is outside.
        std::os::unix::fs::symlink(repo.join("inside"), xdg.join("vci")).unwrap();
        let env: ChildEnv = Some(vec![
            ("XDG_CACHE_HOME".into(), xdg.into_os_string()),
            ("HOME".into(), home.into_os_string()),
        ]);
        let roots = PytestCacheRoots::resolve_lazy(
            &repo,
            &repo,
            Some(&repo),
            None,
            None,
            Some(canon),
            &env,
        );
        assert!(
            roots
                .explicit_xdg_existing_dir(PYTEST_PROBE_STAT_CACHE_BUCKET)
                .is_none(),
            "symlinked $XDG_CACHE_HOME/vci pointing into working tree must be rejected"
        );
        // Missing `$HOME/.cache/vci` is seeded as `Absent` without re-opening.
        let default_root = roots.default_user_root().unwrap();
        assert!(matches!(
            default_root.state.get(),
            Some(VciRootScanState::Absent)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dist_info_metadata_prefix_only_mode_avoids_inlining_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let meta_small = base.join("small_METADATA");
        std::fs::write(
            &meta_small,
            "Metadata-Version: 2.4\nName: Demo-Pkg\nVersion: 1.2.3\n\nShort body\n",
        )
        .unwrap();

        let (name, ver, src, _st) = read_non_symlink_prefix_and_parse_metadata_with_inline_limit(
            meta_small.as_std_path(),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(name, "demo-pkg");
        assert_eq!(ver, "1.2.3");
        assert!(
            matches!(src, MetaDigestSource::File { .. }),
            "inline_max_bytes=0 must avoid eager MetaDigestSource::Bytes allocation"
        );

        // Header > 512 B before Name/Version exercises NeedMore path and still
        // drops full buffer when inline_max_bytes == 0.
        let meta_long_hdr = base.join("long_hdr_METADATA");
        let mut long_content = String::from("Metadata-Version: 2.4\n");
        for i in 0..20 {
            long_content.push_str(&format!(
                "Classifier: Topic :: Software Development :: Test{i:02}\n"
            ));
        }
        long_content.push_str("Name: Long-Header\nVersion: 2.0.0\n\nBody\n");
        std::fs::write(&meta_long_hdr, &long_content).unwrap();
        let (lname, lver, lsrc, _) = read_non_symlink_prefix_and_parse_metadata_with_inline_limit(
            meta_long_hdr.as_std_path(),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(lname, "long-header");
        assert_eq!(lver, "2.0.0");
        assert!(matches!(lsrc, MetaDigestSource::File { .. }));

        // Symlinked METADATA must fail closed.
        let meta_link = base.join("link_METADATA");
        std::os::unix::fs::symlink(&meta_small, &meta_link).unwrap();
        assert!(
            read_non_symlink_prefix_and_parse_metadata_with_inline_limit(
                meta_link.as_std_path(),
                0
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn coalesced_cache_entries_are_backward_compatible_and_fail_closed_on_mutation() {
        // Legacy `PythonElfCacheEntry` JSON without `base_interp` deserializes cleanly.
        let legacy_elf = serde_json::json!({
            "canonical_path": "/usr/bin/python3.14",
            "stat": {
                "dev": 1, "ino": 2, "size": 100, "mode": 33261,
                "mtime_sec": 1000, "mtime_nsec": 0, "ctime_sec": 1000, "ctime_nsec": 0
            },
            "head_sha256": "aa",
            "edge_sha256": "bb",
            "stable_at_write": true
        });
        let parsed_elf: PythonElfCacheEntry = serde_json::from_value(legacy_elf).unwrap();
        assert!(parsed_elf.base_interp.is_none());

        // Legacy `PytestStatCacheEntry` JSON without `direct_venv` deserializes cleanly.
        let legacy_stat = serde_json::json!({
            "stop_root": "/tmp/repo",
            "content_cache_path": "/tmp/xdg/vci/pytest-probe-v2/k.json",
            "content_cache_stat": {
                "dev": 1, "ino": 3, "size": 200, "mode": 33188,
                "mtime_sec": 1000, "mtime_nsec": 0, "ctime_sec": 1000, "ctime_nsec": 0
            },
            "uv_canonical_path": "/usr/bin/uv",
            "uv_stat": {
                "dev": 1, "ino": 4, "size": 300, "mode": 33261,
                "mtime_sec": 1000, "mtime_nsec": 0, "ctime_sec": 1000, "ctime_nsec": 0
            },
            "input_stats": [],
            "pyvenv_cfg_path": "/tmp/repo/.venv/pyvenv.cfg",
            "pyvenv_cfg_stat": null,
            "sys_executable": "/tmp/repo/.venv/bin/python",
            "executable_canonical_path": "/usr/bin/python3.14",
            "executable_stat": {
                "dev": 1, "ino": 2, "size": 100, "mode": 33261,
                "mtime_sec": 1000, "mtime_nsec": 0, "ctime_sec": 1000, "ctime_nsec": 0
            },
            "ext_files": [],
            "sys_path_stats": [],
            "probe_line": "{}"
        });
        let parsed_stat: PytestStatCacheEntry = serde_json::from_value(legacy_stat).unwrap();
        assert!(parsed_stat.direct_venv.is_none());

        // Now verify full coalesced `PytestStatDirectVenvMeta` hit and fail-closed
        // invalidation on `lib_dir` / `METADATA` mutation.
        let tmp = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(tmp.path()).unwrap()).unwrap();
        let proj = base.join("proj");
        let xdg = base.join("xdg");
        let stat_dir = xdg.join("vci").join(PYTEST_PROBE_STAT_CACHE_BUCKET);
        let content_path = xdg.join("vci").join("pytest-probe-v2").join("c.json");
        let venv = proj.join(".venv");
        let bin_dir = venv.join("bin");
        let lib_dir = venv.join("lib");
        let site_pkgs = lib_dir.join("python3.14").join("site-packages");
        let dist_dir = site_pkgs.join("pytest-9.1.1.dist-info");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&dist_dir).unwrap();
        std::fs::create_dir_all(&stat_dir).unwrap();
        std::fs::create_dir_all(content_path.parent().unwrap()).unwrap();

        let fake_uv = base.join("uv");
        let fake_py = base.join("python3.14");
        std::fs::write(&fake_uv, b"\x7fELFfake-uv").unwrap();
        std::fs::write(&fake_py, b"\x7fELFfake-py").unwrap();
        let py_exe = bin_dir.join("python");
        std::os::unix::fs::symlink(&fake_py, &py_exe).unwrap();
        let pytest_script = bin_dir.join("pytest");
        std::fs::write(
            &pytest_script,
            format!("#!{py_exe}\nfrom pytest import console_main\n"),
        )
        .unwrap();
        let pyvenv_cfg = venv.join("pyvenv.cfg");
        std::fs::write(&pyvenv_cfg, "home = /usr/bin\nversion = 3.14.4\n").unwrap();
        let pyproject = proj.join("pyproject.toml");
        let uv_lock = proj.join("uv.lock");
        std::fs::write(&pyproject, "[project]\nname = \"demo\"\n").unwrap();
        std::fs::write(&uv_lock, "version = 1\n").unwrap();
        std::fs::write(&content_path, b"{}").unwrap();
        let meta_file = dist_dir.join("METADATA");
        std::fs::write(&meta_file, "Name: pytest\nVersion: 9.1.1\n").unwrap();

        let probe_line = serde_json::json!({
            "pytest": "9.1.1",
            "python": "3.14.4",
            "implementation": "cpython",
            "libs": "sqlite=3.50.4",
            "dists": { "pytest": ["9.1.1"] },
            "base_prefix": "/usr",
            "prefix": venv.as_str(),
            "exec_prefix": venv.as_str(),
            "executable": fake_py.as_str(),
            "cache_tag": "cpython-314"
        })
        .to_string();

        let entry = PytestStatCacheEntry {
            stop_root: proj.as_str().to_owned(),
            content_cache_path: content_path.as_str().to_owned(),
            content_cache_stat: stat_fingerprint(content_path.as_std_path()).unwrap(),
            uv_canonical_path: fake_uv.as_str().to_owned(),
            uv_stat: stat_fingerprint(fake_uv.as_std_path()).unwrap(),
            input_stats: vec![
                (
                    pyproject.as_str().to_owned(),
                    stat_non_symlink(pyproject.as_std_path()),
                ),
                (
                    uv_lock.as_str().to_owned(),
                    stat_non_symlink(uv_lock.as_std_path()),
                ),
            ],
            pyvenv_cfg_path: pyvenv_cfg.as_str().to_owned(),
            pyvenv_cfg_stat: stat_non_symlink(pyvenv_cfg.as_std_path()),
            sys_executable: py_exe.as_str().to_owned(),
            executable_canonical_path: fake_py.as_str().to_owned(),
            executable_stat: stat_fingerprint(fake_py.as_std_path()).unwrap(),
            ext_files: Vec::new(),
            sys_path_stats: vec![PytestSysPathStatCheck {
                path: site_pkgs.as_str().to_owned(),
                dir_stat: stat_non_symlink(site_pkgs.as_std_path()),
                child_stats: vec![
                    (
                        dist_dir.as_str().to_owned(),
                        stat_non_symlink(dist_dir.as_std_path()).unwrap(),
                    ),
                    (
                        meta_file.as_str().to_owned(),
                        stat_non_symlink(meta_file.as_std_path()).unwrap(),
                    ),
                ],
            }],
            probe_line,
            uv_config_clean: true,
            direct_venv: Some(PytestStatDirectVenvMeta {
                venv_raw_path: venv.as_str().to_owned(),
                canon_venv: venv.as_str().to_owned(),
                bin_dir: bin_dir.as_str().to_owned(),
                py_exe: py_exe.as_str().to_owned(),
                pytest_script: pytest_script.as_str().to_owned(),
                pyvenv_home: "/usr/bin".to_owned(),
                base_lib_dir: None,
                lib_dir_path: lib_dir.as_str().to_owned(),
                lib_dir_stat: stat_non_symlink(lib_dir.as_std_path()).unwrap(),
                site_packages_path: site_pkgs.as_str().to_owned(),
            }),
        };
        let key = "coalesced-stat-test-key";
        write_checked_cache(std::slice::from_ref(&stat_dir), key, &entry);

        let uv_resolver = || {
            Some((
                fake_uv.as_std_path().to_path_buf(),
                fake_uv.as_std_path().to_path_buf(),
            ))
        };
        let env: ChildEnv = Some(Vec::new());
        let hit = read_direct_venv_from_probe_stat_cache(
            std::slice::from_ref(&stat_dir),
            key,
            &proj,
            None,
            OsStr::new("uv"),
            &env,
            true,
            None,
            Some(&uv_resolver),
        )
        .expect("coalesced pytest-probe-stat-v1 direct_venv must hit");
        assert_eq!(
            hit.expected_dists.get("pytest").unwrap(),
            &vec!["9.1.1".to_owned()]
        );

        // Mutating METADATA size must invalidate fail-closed.
        std::fs::write(&meta_file, "Name: pytest\nVersion: 9.1.2\nExtra: changed\n").unwrap();
        assert!(
            read_direct_venv_from_probe_stat_cache(
                std::slice::from_ref(&stat_dir),
                key,
                &proj,
                None,
                OsStr::new("uv"),
                &env,
                true,
                None,
                Some(&uv_resolver),
            )
            .is_none(),
            "METADATA mutation must invalidate coalesced direct_venv stat hit"
        );
    }
}
