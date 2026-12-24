"""Dependency collector for one pytest process (pure stdlib).

Installed at import time of the plugin (``-p vci_pytest`` imports it before
conftest files, entry-point plugins and collection). It combines:

* a ``sys.addaudithook`` hook: ``open`` (builtins/io/os.open/io.open_code/FileIO),
  ``os.listdir``/``os.scandir``, file-mutating ``os.*`` events, ``exec`` of code
  objects (every Python module body), process/network/ctypes events (taint),
  ``tempfile.mkstemp``/``tempfile.mkdtemp`` (self-produced temp files);
* wrappers on ``os.stat``/``os.lstat``/``os.access``/``os.readlink``/``os.open``,
  which also cover ``os.path.exists/isfile/isdir/...`` and ``pathlib`` because those
  look ``os.stat`` up at call time; failures with ENOENT/ENOTDIR become probes;
* a wrapper on ``importlib.machinery.FileFinder.find_spec`` that records, per
  import lookup in a directory, every candidate path the finder could have used
  (so a module created later that would shadow or satisfy an import is noticed);
* wrappers on ``os._Environ`` for env reads.

Fail-open rules: anything we cannot classify is recorded; anything we cannot
track at all becomes a ``taint`` record. Activity is ignored only when the
Python stack of the *main thread* consists solely of pytest/pluggy/stdlib/plugin
frames (pytest's own bookkeeping); activity on any other thread (thread pools,
``asyncio.to_thread``) is always the test's. pytest's own *semantic* lookups (ini
files, conftest.py and ``__init__.py`` along the test path) are added
explicitly at the end.

This module deliberately imports nothing that plain pytest would not have
imported already (no ``hashlib``, no ``sysconfig``): a module the collector
loaded would be found in ``sys.modules`` by the test's own ``import``, so the
lookup a plain run makes (and that a shadowing ``src/hashlib.py`` would win)
would never happen. Modules imported anyway are reported by ``__init__`` and
their lookups added at the end.

PYTEST_DONT_REWRITE
"""

from __future__ import annotations

import importlib.machinery
import json
from json.encoder import encode_basestring_ascii as _enc_str
import marshal
import os
import platform
import re
import site
import stat as _stat
import sys
import threading
import time
import types

try:  # macOS: F_GETPATH resolves an fd to its path.
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

VERSION = "0.1.0"
COLLECTOR = f"vci_pytest@{VERSION}"

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
PLUGIN_ENTRY = os.path.dirname(PKG_DIR)
_IS_POSIX_SEP = os.sep == "/"

# Pre-fork batch warmup state populated once in `_batch.py` before `os.fork()`.
_PREWARM_OWN: frozenset = frozenset()
_PREWARM_REAL_CACHE: dict = {}
_PREWARM_PREFIX_KEY = None
_PREWARM_PREFIXES = None
_PREWARM_DIST = None
_PREWARM_SYS_PATH: tuple = ()
_PREWARM_DIST_DIRS: tuple = ()
_PY_VER_CACHE: str | None = None
_PY_ARCH_CACHE: str | None = None
_JSON_ENCODE = json.JSONEncoder(sort_keys=False, separators=(",", ":")).encode


def _set_prewarm_own(names: frozenset) -> None:
    global _PREWARM_OWN
    _PREWARM_OWN = frozenset(names)


def _prefix_cache_key():
    return (
        os.path.dirname(os.__file__),
        tuple(e for e in sys.path if isinstance(e, str)),
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        getattr(site, "ENABLE_USER_SITE", None),
        getattr(sys, "pycache_prefix", None),
    )


def _compute_static_prefixes(rc: dict):
    stdlib = _prefixes([os.path.dirname(os.__file__)], rc)
    stdlib_exact, stdlib_seps = _prep_under(stdlib)
    sites_raw = []
    try:
        sites_raw.extend(site.getsitepackages())
    except Exception:
        pass
    try:
        if site.ENABLE_USER_SITE:
            sites_raw.append(site.getusersitepackages())
    except Exception:
        pass
    for e in sys.path:
        if e and os.path.basename(_fast_normpath(e)) in ("site-packages", "dist-packages"):
            sites_raw.append(e)
    sites = _prefixes(sites_raw, rc)
    sites_seps = tuple(pre if pre.endswith(os.sep) else pre + os.sep for pre in sites)
    venv_raw = []
    if sys.prefix != sys.base_prefix:
        venv_raw.append(sys.prefix)
    if sys.exec_prefix != sys.base_exec_prefix:
        venv_raw.append(sys.exec_prefix)
    venv = _prefixes(venv_raw, rc)
    venv_exact, venv_seps = _prep_under(venv)
    base = _prefixes({sys.base_prefix, sys.base_exec_prefix, sys.prefix, sys.exec_prefix}, rc)
    scripts_raw = []
    for pre in {sys.prefix, sys.exec_prefix}:
        scripts_raw.append(os.path.join(pre, "bin"))
        scripts_raw.append(os.path.join(pre, "Scripts"))
    scripts = _prefixes(scripts_raw, rc)
    scripts_exact, scripts_seps = _prep_under(scripts)
    pkg = _prefixes([PKG_DIR], rc)
    pkg_exact, pkg_seps = _prep_under(pkg)
    plugin_entry = _prefixes([PLUGIN_ENTRY], rc)
    py_pfx = getattr(sys, "pycache_prefix", None)
    pycache = _prefixes([py_pfx], rc) if py_pfx else ()
    return (
        stdlib,
        stdlib_exact,
        stdlib_seps,
        sites,
        sites_seps,
        venv,
        venv_exact,
        venv_seps,
        base,
        scripts,
        scripts_exact,
        scripts_seps,
        pkg,
        pkg_exact,
        pkg_seps,
        plugin_entry,
        pycache,
    )


def _prewarm_batch(root: str | None = None) -> None:
    """Pre-populate realpath cache, static prefix tuples, sqlite3 authorizer,
    and `_DistIndex` once in the batch parent before `os.fork()` so forked
    children share read-only metadata via copy-on-write and avoid duplicate
    import, prefix, and RECORD/SHA-256 work."""
    global _PREWARM_OWN, _PREWARM_PREFIX_KEY, _PREWARM_PREFIXES
    global _PREWARM_DIST, _PREWARM_SYS_PATH, _PREWARM_DIST_DIRS, _PY_VER_CACHE, _PY_ARCH_CACHE
    if _PY_VER_CACHE is None:
        _PY_VER_CACHE = platform.python_version()
    if _PY_ARCH_CACHE is None:
        _PY_ARCH_CACHE = platform.machine()
    # Pre-warm sqlite3 instrumentation once before fork while recording any
    # newly imported modules in `_PREWARM_OWN` so children's `own_modules` and
    # manifest probes remain byte-identical to a fresh `-p vci_pytest` run.
    before_sq = frozenset(sys.modules)
    _instrument_sqlite()
    added_sq = frozenset(n for n in set(sys.modules) - before_sq if isinstance(n, str))
    if added_sq:
        _PREWARM_OWN = _PREWARM_OWN | added_sq
    rc: dict = {}
    if root:
        _prefixes([root], rc)
    pfx_key = _prefix_cache_key()
    _PREWARM_PREFIXES = _compute_static_prefixes(rc)
    _PREWARM_PREFIX_KEY = pfx_key
    _PREWARM_REAL_CACHE.clear()
    _PREWARM_REAL_CACHE.update(rc)

    real_root = rc.get(root) or (os.path.realpath(root) if root else None)
    di = _DistIndex(root=real_root, real_cache=rc)
    di._build()
    # Pre-verify already-imported external modules (pytest, pluggy, etc.) once
    # in the parent before forking, persisting the warm marshal cache once.
    for m in list(sys.modules.values()):
        if not isinstance(m, types.ModuleType):
            continue
        d = getattr(m, "__dict__", None)
        if not d:
            continue
        f = d.get("__file__")
        if isinstance(f, str) and f and (f[0] == "/" if _IS_POSIX_SEP else os.path.isabs(f)):
            nf = _fast_normpath(f)
            if nf in di._files:
                _, is_mod = di.lookup_and_modified(nf)
                if not is_mod:
                    spec = di._files[nf][2]
                    if spec is not None:
                        vs = di._verified_stats.get(nf)
                        if vs is not None:
                            di._prewarm_verified[nf] = vs
                        else:
                            st = _lstat_reg(nf)
                            if st is not None:
                                di._prewarm_verified[nf] = (spec[0], spec[1], _file_sig(st))
    di.save()
    di._verified.clear()
    _PREWARM_DIST = di
    _PREWARM_SYS_PATH = tuple(_fast_normpath(os.path.abspath(sp)) for sp in sys.path if sp)
    _PREWARM_DIST_DIRS = tuple(di._scanned_dist_dirs)

# Originals, captured before patching.
_o_stat = os.stat
_o_lstat = os.lstat
_o_access = os.access
_o_readlink = os.readlink
_o_open = os.open
_o_getcwd = os.getcwd
_Environ = type(os.environ)
_o_env_getitem = _Environ.__getitem__
_o_env_iter = _Environ.__iter__
_o_env_len = _Environ.__len__
_o_env_repr = _Environ.__repr__
_o_env_copy = _Environ.copy
_o_find_spec = importlib.machinery.FileFinder.find_spec

class _TLS(threading.local):
    busy = False
    open_override = None


_tls = _TLS()
_MAIN_TID = threading.main_thread().ident

# sqlite3 authorizer action code for ATTACH (sqlite3.SQLITE_ATTACH).
_SQLITE_ATTACH = 24

# Distributions whose frames count as "the tool" (pytest and its own deps).
TOOL_TOPS = frozenset(
    {
        "_pytest",
        "pytest",
        "pluggy",
        "iniconfig",
        "packaging",
        "pygments",
        "exceptiongroup",
        "tomli",
        "colorama",
        "py",
        "_virtualenv",
        "_distutils_hack",
    }
)
# Venv tooling artifacts in site-packages that belong to no distribution.
UNOWNED_ENV_MODULES = frozenset({"_virtualenv"})

INI_NAMES = (
    "pytest.toml",
    ".pytest.toml",
    "pytest.ini",
    ".pytest.ini",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
)
# Env vars read by pytest/the interpreter before this plugin could observe them.
EXPLICIT_ENV = (
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTHONHASHSEED",
    "PYTHONWARNINGS",
    "PYTHONOPTIMIZE",
    "PYTHONDEVMODE",
    "PYTHONUTF8",
    "PYTHONSAFEPATH",
    "PYTHONNOUSERSITE",
    "PYTHONUSERBASE",
    "PYTHONHOME",
    "PYTHONINTMAXSTRDIGITS",
    "PYTHONIOENCODING",
    "TZ",
)

TAINT_EVENTS = frozenset(
    {
        # processes
        "subprocess.Popen",
        "_posixsubprocess.fork_exec",
        "os.system",
        "os.exec",
        "os.fork",
        "os.forkpty",
        "os.posix_spawn",
        "os.spawn",
        "os.startfile",
        "pty.spawn",
        # network
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "socket.getnameinfo",
        "socket.getservbyname",
        "socket.getservbyport",
        "urllib.Request",
        "http.client.connect",
        "ftplib.connect",
        "imaplib.open",
        "nntplib.connect",
        "poplib.connect",
        "smtplib.connect",
        "telnetlib.Telnet.open",
        "webbrowser.open",
        # native code loaded into the process
        "sqlite3.load_extension",
    }
)
# (event, index of the path argument(s), index of dir_fd or None)
WRITE_EVENTS = {
    "os.remove": ((0,), 1),
    "os.rmdir": ((0,), 1),
    "os.mkdir": ((0,), 2),
    "os.chmod": ((0,), 2),
    "os.chown": ((0,), 3),
    "os.utime": ((0,), 3),
    "os.mkfifo": ((0,), 2),
    "os.mknod": ((0,), 3),
    "os.truncate": ((0,), None),
    "os.chflags": ((0,), None),
    "os.lchflags": ((0,), None),
    "os.setxattr": ((0,), None),
    "os.removexattr": ((0,), None),
    "os.symlink": ((1,), 2),
    "shutil.rmtree": ((0,), 1),
}

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC
_REALPATH_FUNCS = frozenset({"realpath", "_realpath", "_joinrealpath"})


def _norm_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _prefixes(paths, _real_cache=None) -> tuple:
    out = []
    seen = set()
    for p in paths:
        if not p:
            continue
        ap = os.path.normpath(os.path.abspath(p))
        if ap not in seen:
            seen.add(ap)
            out.append(ap)
        if _real_cache is not None:
            rp = _real_cache.get(ap)
            if rp is None:
                rp = os.path.realpath(ap)
                _real_cache[ap] = rp
        else:
            rp = os.path.realpath(ap)
        if rp not in seen:
            seen.add(rp)
            out.append(rp)
    return tuple(out)


def _prep_under(prefixes: tuple) -> tuple:
    return (
        frozenset(prefixes),
        tuple(pre if pre.endswith(os.sep) else pre + os.sep for pre in prefixes),
    )


def _under(p: str, prefixes) -> bool:
    for pre in prefixes:
        if p == pre or p.startswith(pre if pre.endswith(os.sep) else pre + os.sep):
            return True
    return False


def _is_site_component(p: str) -> bool:
    if "site-packages" not in p and "dist-packages" not in p:
        return False
    parts = p.split(os.sep)
    return "site-packages" in parts or "dist-packages" in parts


def _fast_normpath(p: str) -> str:
    if (
        _IS_POSIX_SEP
        and p
        and p[0] == "/"
        and "//" not in p
        and "/./" not in p
        and "/../" not in p
        and not p.endswith(("/", "/.", "/.."))
    ):
        return p
    return os.path.normpath(p)


class _Unresolvable(Exception):
    pass


def _to_str(p):
    if p is None or isinstance(p, int):
        return None
    try:
        p = os.fspath(p)
    except TypeError:
        return None
    if isinstance(p, bytes):
        p = os.fsdecode(p)
    if not isinstance(p, str) or not p or "\0" in p:
        return None
    return p


def _fd_path(fd):
    try:
        fd = int(fd)
        if fcntl is not None and hasattr(fcntl, "F_GETPATH"):
            b = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))  # MAXPATHLEN; fcntl caps buffers at 1024
            return os.fsdecode(b.split(b"\0", 1)[0])
        if sys.platform.startswith("linux"):
            return _o_readlink(f"/proc/self/fd/{fd}")
    except (OSError, ValueError, TypeError):
        return None
    return None


def _busy() -> bool:
    return _tls.busy


def _is_import_frame(f) -> bool:
    """The import system itself (bytecode caches, pytest's assertion rewriter)."""
    if f is None:
        return False
    fn = f.f_code.co_filename
    return fn.startswith("<frozen importlib") or fn.replace(os.sep, "/").endswith("_pytest/assertion/rewrite.py")


def _is_bytecode_cache(p: str) -> bool:
    return p.endswith((".pyc", ".pyo")) or "__pycache__" in p.split(os.sep)


class Collector:
    def __init__(self, out_dir: str):
        self.out_dir = os.path.abspath(out_dir)
        self.active = True
        self.t0 = time.perf_counter()
        # raw observations (absolute, lexically normalised paths)
        self.reads: set = set()
        self.probes: set = set()
        self.readdirs: set = set()
        self.writes: set = set()
        self.env: set = set()
        self.taints: dict = {}  # ordered set
        self.modules: dict = {}  # path -> via
        self.finder: set = set()  # (dir, tail, suffixes)
        self.symlink_reads: set = set()
        # os.stat of an existing path (hashed like a read, but never an unowned env read)
        self.statreads: set = set()
        # realpath(): components that are real (non-symlink) directories or files,
        # and components that did not exist
        self.realpath_stats: set = set()
        self.realpath_probes: set = set()
        # sources of os.symlink(src, dst)
        self.symlink_srcs: set = set()
        # activity of the import system itself: (kind, path)
        self.import_fs: set = set()
        # file-backed sqlite3 databases the test connected to
        self.sqlite_paths: set = set()
        # modules imported because of this plugin (set by __init__)
        self.own_modules: set = set()
        # code objects of pytest functions whose callees act for the test
        # (consuming parametrize argvalues/ids; set by __init__)
        self.user_ctx_codes: frozenset = frozenset()
        self.self_dirs: list = []
        self.self_files: set = set()
        self.sys_path_seen: set = set()
        # pytest-side state
        self.config = None
        self.items: dict = {}  # nodeid -> outcome
        self.item_files: set = set()
        self.collect_errors = 0
        self.deselected = 0
        self.finished = False
        self._frame_cache: dict = {}
        self._code_kind: dict = {}
        self._safe_bottom_frames: set = set()
        self._finder_path_cache: dict = {}
        self._finder_suffix_cache: dict = {}
        self._user_exec_seen = True
        self._init_prefixes()
        # Imports done before this plugin loaded (pytest start-up) were looked up on
        # the sys.path of that time without us seeing it; remember where each
        # top-level module came from so the finalizer can add the lookups it implies.
        cwd = _o_getcwd()
        self.preload_path = tuple(os.path.normpath(os.path.join(cwd, e)) for e in sys.path if isinstance(e, str))
        self.preload = []  # (top-level name, directory it was found in or None if unknown)
        for n, m in list(sys.modules.items()):
            if (
                not isinstance(n, str)
                or "." in n
                or n == "__main__"
                or n in sys.builtin_module_names
                or n in _PREWARM_OWN
            ):
                continue
            spec = getattr(m, "__spec__", None)
            origin = getattr(spec, "origin", None)
            if origin in ("built-in", "frozen"):
                continue  # BuiltinImporter/FrozenImporter run before the path finder
            loc = None
            if isinstance(origin, str) and os.path.isabs(origin):
                loc = os.path.dirname(origin)
                if os.path.basename(origin).startswith("__init__."):
                    loc = os.path.dirname(loc)
                loc = _fast_normpath(loc)
            self.preload.append((n, loc))

    # ----- classification helpers -------------------------------------------------

    def _init_prefixes(self):
        # The directory of os.py is the stdlib (lib-dynload lies inside it). sysconfig
        # is not used: plain pytest does not import it (see the module docstring).
        rc = dict(_PREWARM_REAL_CACHE)
        self._real_cache = rc
        if _PREWARM_PREFIXES is not None and _prefix_cache_key() == _PREWARM_PREFIX_KEY:
            (
                self.stdlib,
                self._stdlib_exact,
                self._stdlib_seps,
                self.sites,
                self._sites_seps,
                self.venv,
                self._venv_exact,
                self._venv_seps,
                self.base,
                self.scripts,
                self._scripts_exact,
                self._scripts_seps,
                self.pkg,
                self._pkg_exact,
                self._pkg_seps,
                self.plugin_entry,
                pycache,
            ) = _PREWARM_PREFIXES
        else:
            (
                self.stdlib,
                self._stdlib_exact,
                self._stdlib_seps,
                self.sites,
                self._sites_seps,
                self.venv,
                self._venv_exact,
                self._venv_seps,
                self.base,
                self.scripts,
                self._scripts_exact,
                self._scripts_seps,
                self.pkg,
                self._pkg_exact,
                self._pkg_seps,
                self.plugin_entry,
                pycache,
            ) = _compute_static_prefixes(rc)
        argv0 = sys.argv[0] if sys.argv else ""
        self.entry_script = None
        if os.path.basename(argv0).split(".")[0] in ("pytest", "py"):
            self.entry_script = _fast_normpath(os.path.abspath(argv0))
        self.out = _prefixes([self.out_dir], rc)
        self._ignore_seps = tuple(
            pre if pre.endswith(os.sep) else pre + os.sep
            for pre in (self.pkg + self.out + pycache)
        )

    def set_user_ctx_codes(self, codes: frozenset):
        self.user_ctx_codes = codes
        for code in codes:
            self._code_kind[code] = 2
        if self._safe_bottom_frames:
            self._safe_bottom_frames = {
                bf for bf in self._safe_bottom_frames if bf.f_code not in codes
            }

    def frame_is_tool(self, fn: str) -> bool:
        k = self._frame_cache.get(fn)
        if k is None:
            k = self._classify_frame(fn)
            self._frame_cache[fn] = k
        return k

    def _classify_frame(self, fn: str) -> bool:
        if fn.startswith("<frozen "):
            return True
        if fn.startswith("<"):
            return False  # exec'd / generated code: treat as user code
        p = os.path.normpath(fn) if os.path.isabs(fn) else os.path.normpath(os.path.join(_o_getcwd(), fn))
        if p.startswith(self._pkg_seps) or p in self._pkg_exact:
            return True
        if p == self.entry_script or (
            (p.startswith(self._scripts_seps) or p in self._scripts_exact)
            and (p.startswith(self._venv_seps) or p in self._venv_exact)
        ):
            return True
        if (p.startswith(self._stdlib_seps) or p in self._stdlib_exact) and not _is_site_component(p):
            return True
        for pre, pre_sep in zip(self.sites, self._sites_seps):
            if p.startswith(pre_sep) or p == pre:
                rel = p[len(pre) :].lstrip(os.sep)
                top = rel.split(os.sep, 1)[0]
                if top.endswith(".py"):
                    top = top[:-3]
                return top in TOOL_TOPS
        return False

    def stack(
        self,
        _get_ident=threading.get_ident,
        _getframe=sys._getframe,
        _pkg_dir=PKG_DIR,
        _main_tid=_MAIN_TID,
    ):
        """Return (first frame outside this plugin, any user frame on the stack).

        Everything on a thread other than the main thread counts as the test's:
        a worker thread's stack holds only stdlib frames (concurrent.futures,
        pathlib) even when the test submitted the work. So does anything below
        a frame of ``user_ctx_codes`` (pytest consuming lazy parametrize
        argvalues/ids for the test)."""
        if _get_ident() != _main_tid:
            f = _getframe(1)
            while f is not None and f.f_code.co_filename.startswith(_pkg_dir):
                f = f.f_back
            return f, True
        if not self._user_exec_seen:
            return None, False
        f = _getframe(1)
        first = None
        code_kind = self._code_kind
        ck_get = code_kind.get
        ctx = self.user_ctx_codes
        safe_bottom = self._safe_bottom_frames
        if safe_bottom:
            while f is not None:
                if f in safe_bottom:
                    return first, False
                code = f.f_code
                kind = ck_get(code)
                if kind is None:
                    fn = code.co_filename
                    if fn.startswith(_pkg_dir):
                        kind = 1
                    elif code in ctx or not self.frame_is_tool(fn):
                        kind = 2
                    else:
                        kind = 0
                    code_kind[code] = kind
                if kind == 2:
                    return (f if first is None else first), True
                if kind == 0 and first is None:
                    first = f
                f = f.f_back
        else:
            while f is not None:
                code = f.f_code
                kind = ck_get(code)
                if kind is None:
                    fn = code.co_filename
                    if fn.startswith(_pkg_dir):
                        kind = 1
                    elif code in ctx or not self.frame_is_tool(fn):
                        kind = 2
                    else:
                        kind = 0
                    code_kind[code] = kind
                if kind == 2:
                    return (f if first is None else first), True
                if kind == 0 and first is None:
                    first = f
                f = f.f_back
        return first, False

    def abspath(self, p, dir_fd=None):
        s = _to_str(p)
        if s is None:
            return None
        if not os.path.isabs(s):
            if dir_fd is not None and dir_fd != -1 and not (isinstance(dir_fd, int) and dir_fd < 0):
                base = _fd_path(dir_fd)
                if base is None:
                    raise _Unresolvable(s)
            else:
                base = _o_getcwd()
            s = os.path.join(base, s)
        n = os.path.normpath(s)
        if ".." in s.split(os.sep):
            # Lexical and physical resolution only agree if no symlink precedes the '..'.
            try:
                if os.path.realpath(s) != os.path.realpath(n):
                    self.taint(f"vci:ambiguous-dotdot-path:{s}")
            except OSError:
                pass
        return n

    def taint(self, reason: str):
        self.taints.setdefault(reason, None)

    # ----- event sinks ------------------------------------------------------------

    def fs(self, kind: str, abs_path, first=None):
        if abs_path is None:
            return
        if _is_import_frame(first):
            # The import system's own bytecode-cache traffic is dropped at the
            # end; everything else it touches is recorded like any read.
            self.import_fs.add((kind, abs_path))
            return
        getattr(self, kind + "s").add(abs_path)

    def on_open(self, args):
        path = args[0] if args else None
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        override = _tls.open_override
        if override is not None:
            _tls.open_override = None
            if override is False:
                return  # os.open(dir_fd=...) we could not resolve; already tainted
        if isinstance(path, int) or path is None:
            return
        if override is None and isinstance(path, str) and path.startswith(self._ignore_seps) and ".." not in path:
            return
        first, user = self.stack()
        if not user:
            return
        abs_path = override if (override is not None and mode is None) else self.abspath(path)
        if isinstance(mode, str):
            write = any(c in mode for c in "wax+")
            reads = "r" in mode or "+" in mode
        else:
            try:
                fl = int(flags or 0)
            except (TypeError, ValueError):
                fl = _WRITE_FLAGS
            write = bool(fl & _WRITE_FLAGS)
            reads = (fl & (os.O_WRONLY | os.O_RDWR)) != os.O_WRONLY
        if write:
            self.fs("write", abs_path, first)
        if reads:
            self.fs("read", abs_path, first)

    def on_listdir(self, args):
        p = args[0] if args else "."
        if p is None:
            p = "."
        first, user = self.stack()
        if (
            first is not None
            and first.f_code.co_name == "_fill_cache"
            and "_bootstrap_external" in first.f_code.co_filename
        ):
            return  # FileFinder cache fill: replaced by precise candidate probes
        if not user:
            return
        if isinstance(p, int):
            abs_path = _fd_path(p)
            if abs_path is None:
                self.taint("vci:unresolvable-fd-listing")
                return
        else:
            abs_path = self.abspath(p)
        self.fs("readdir", abs_path)

    def on_write_event(self, event, args):
        idxs, fd_idx = WRITE_EVENTS[event]
        first, user = self.stack()
        if not user:
            return
        dir_fd = args[fd_idx] if fd_idx is not None and len(args) > fd_idx else None
        for i in idxs:
            if len(args) <= i:
                continue
            p = args[i]
            if isinstance(p, int):
                abs_path = _fd_path(p)
                if abs_path is None:
                    self.taint(f"vci:unresolvable-fd:{event}")
                    continue
            else:
                abs_path = self.abspath(p, dir_fd if isinstance(dir_fd, int) else None)
            self.fs("write", abs_path, first)
            if event == "os.symlink" and abs_path is not None:
                # A link to a repository file (e.g. into tmp_path) makes the file
                # readable under another name: record the target itself.
                src = _to_str(args[0] if args else None)
                if src is not None:
                    if not os.path.isabs(src):
                        src = os.path.join(os.path.dirname(abs_path), src)
                    self.symlink_srcs.add(os.path.normpath(src))

    def on_two_path_write(self, event, args):
        # os.rename(src, dst, src_dir_fd, dst_dir_fd) / os.link(src, dst, src_dir_fd, dst_dir_fd)
        first, user = self.stack()
        if not user:
            return
        src = args[0] if args else None
        dst = args[1] if len(args) > 1 else None
        sfd = args[2] if len(args) > 2 else None
        dfd = args[3] if len(args) > 3 else None
        if event == "os.rename":
            self.fs("write", self.abspath(src, sfd), first)
        else:
            self.fs("read", self.abspath(src, sfd), first)
        self.fs("write", self.abspath(dst, dfd), first)

    def on_exec(self, args):
        code = args[0] if args else None
        fn = getattr(code, "co_filename", None)
        if isinstance(fn, str):
            if os.path.isabs(fn):
                self.modules.setdefault(os.path.normpath(fn), "exec")
            if not self._user_exec_seen and not self.frame_is_tool(fn):
                self._user_exec_seen = True
        elif code is not None:
            self._user_exec_seen = True

    def on_import(self, args):
        name = args[0] if args else ""
        if isinstance(name, str) and (
            name.startswith("multiprocessing.popen_") or name == "multiprocessing.forkserver"
        ):
            self.taint(f"multiprocessing:{name}")

    def on_dlopen(self, args):
        name = args[0] if args else None
        if name is not None:
            self.taint(f"ctypes.dlopen:{os.path.basename(str(name))}")

    def on_sqlite(self, args):
        db = _to_str(args[0] if args else None)
        if not db or db == ":memory:" or db.startswith("file:"):
            if db and db.startswith("file:"):
                self.taint("sqlite3.connect:uri")
            return
        first, user = self.stack()
        if not user:
            return
        p = self.abspath(db)
        # SQLite reads and writes the database, its -journal/-wal/-shm files and
        # attached databases in C: a database inside the repository is tainted
        # at the end (outside the repository or temp is fine).
        self.sqlite_paths.add(p)
        try:
            _o_stat(p)
            self.fs("read", p)
        except OSError:
            self.fs("write", p)

    def on_sqlite_handle(self, args):
        """Every connection (``:memory:`` included) can ATTACH any file in C.
        Connections made through ``sqlite3.connect`` get an authorizer that sees
        the ATTACH (see ``_instrument_sqlite``); any other connection taints."""
        con = args[0] if args else None
        if con is None or _SQLITE_CONN is None or not isinstance(con, _SQLITE_CONN):
            self.taint("sqlite3:connection-without-authorizer")

    def on_tempdir(self, args):
        p = self.abspath(args[0] if args else None)
        if p:
            self.self_dirs.append(p)

    def on_tempfile(self, args):
        p = self.abspath(args[0] if args else None)
        if p:
            self.self_files.add(p)

    # ----- wrappers ---------------------------------------------------------------

    def on_stat(self, path, dir_fd, result, missing, lstat_call):
        if isinstance(path, int):
            return
        if dir_fd is None and isinstance(path, str) and path.startswith(self._ignore_seps) and ".." not in path:
            return
        first, user = self.stack()
        if not user:
            return
        abs_path = self.abspath(path, dir_fd)
        if first is not None and first.f_code.co_name in _REALPATH_FUNCS and "posixpath" in first.f_code.co_filename:
            # realpath() lstat()s every component. Its result depends on which
            # components are symlinks (recorded with their targets), which are
            # real directories/files (type observations) and where the path
            # stops existing (probes). Only components inside the repository
            # are kept at the end: the ancestors of the checkout differ anyway.
            if missing:
                self.realpath_probes.add(abs_path)
            elif result is not None and _stat.S_ISLNK(result.st_mode):
                self.symlink_reads.add(abs_path)
            elif result is not None:
                self.realpath_stats.add(abs_path)
            return
        if missing:
            self.fs("probe", abs_path, first)
        else:
            self.fs("statread", abs_path, first)

    def on_find_spec(self, finder, fullname, spec):
        raw_path = finder.path
        if raw_path:
            cached = self._finder_path_cache.get(raw_path)
            if cached is None:
                p = raw_path if os.path.isabs(raw_path) else os.path.join(_o_getcwd(), raw_path)
                path = os.path.normpath(p)
                skip = (
                    (path.startswith(self._pkg_seps) or path in self._pkg_exact)
                    or (
                        (path.startswith(self._stdlib_seps) or path in self._stdlib_exact)
                        and not _is_site_component(path)
                    )
                    or path.startswith(self._sites_seps)
                    or path in self.sites
                )
                cached = (path, skip)
                self._finder_path_cache[raw_path] = cached
            path, skip = cached
        else:
            path = os.path.normpath(_o_getcwd())
            skip = False
        if not skip:
            tail = fullname.rpartition(".")[2]
            loaders = getattr(finder, "_loaders", None)
            if loaders is not None:
                lid = id(loaders)
                suffixes = self._finder_suffix_cache.get(lid)
                if suffixes is None:
                    try:
                        suffixes = tuple(s for s, _ in loaders)
                    except Exception:
                        suffixes = tuple(importlib.machinery.all_suffixes())
                    self._finder_suffix_cache[lid] = suffixes
            else:
                suffixes = tuple(importlib.machinery.all_suffixes())
            self.finder.add((path, tail, suffixes))
        if spec is not None:
            origin = getattr(spec, "origin", None)
            if isinstance(origin, str) and origin and (origin[0] == "/" if _IS_POSIX_SEP else os.path.isabs(origin)) and getattr(spec, "has_location", True):
                if origin not in self.modules:
                    self.modules.setdefault(_fast_normpath(origin), "finder")

    def env_read(self, key):
        first, user = self.stack()
        if user:
            if isinstance(key, bytes):
                key = os.fsdecode(key)
            if isinstance(key, str):
                self.env.add(key)

    def env_all(self):
        first, user = self.stack()
        if user:
            self.env.add("*")


_COLLECTOR: Collector | None = None
_SQLITE_CONN = None  # sqlite3.Connection subclass that installs the ATTACH authorizer
_SQLITE_WRAPPED = None


def _sqlite_authorizer(action, *_rest):
    if action == _SQLITE_ATTACH:
        c = _COLLECTOR
        if c is not None and c.active:
            c.taint("sqlite3:attach")
    return 0  # SQLITE_OK: allow everything, the test sees no difference


def _instrument_sqlite():
    """Make ``sqlite3.connect`` build connections that carry an authorizer which
    taints on ATTACH (SQLite opens attached files in C, unseen by audit hooks).

    ``sqlite3.connect`` becomes ``functools.partial(connect, factory=...)`` (no
    Python frame is added in front of the caller). A connection made any other
    way (an explicit ``factory=``, ``sqlite3.Connection(...)``, a ``connect``
    bound before this ran) has no authorizer and taints. A test that replaces
    the authorizer with its own hides later ATTACHes (documented).

    sqlite3 is imported here, before any test module: the lookups a plain run
    would make for it are added at the end like for every module this plugin
    imports."""
    global _SQLITE_CONN, _SQLITE_WRAPPED
    if _SQLITE_CONN is not None and _SQLITE_WRAPPED is not None:
        s3 = sys.modules.get("sqlite3")
        db2 = sys.modules.get("sqlite3.dbapi2")
        if (
            s3 is not None
            and db2 is not None
            and getattr(s3, "connect", None) is _SQLITE_WRAPPED
            and getattr(db2, "connect", None) is _SQLITE_WRAPPED
        ):
            return
    try:
        import functools
        import sqlite3
        import sqlite3.dbapi2 as dbapi2
    except Exception:
        return
    base = sqlite3.Connection

    class Connection(base):
        __slots__ = ()

        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.set_authorizer(_sqlite_authorizer)

    Connection.__module__ = base.__module__
    Connection.__qualname__ = base.__qualname__
    _SQLITE_CONN = Connection
    wrapped = functools.partial(dbapi2.connect, factory=Connection)
    _SQLITE_WRAPPED = wrapped
    sqlite3.connect = wrapped
    dbapi2.connect = wrapped


def _guarded(fn, *args):
    c = _COLLECTOR
    if c is None or not c.active or _tls.busy:
        return
    _tls.busy = True
    try:
        fn(*args)
    except _Unresolvable as e:
        c.taint(f"vci:unresolvable-dir-fd:{e}")
    except Exception as e:  # never break the test because of the collector
        c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
    finally:
        _tls.busy = False


_AUDIT_TABLE = {
    "open": (3, Collector.on_open),
    "exec": (6, Collector.on_exec),
    "os.listdir": (3, Collector.on_listdir),
    "os.scandir": (3, Collector.on_listdir),
    "import": (5, Collector.on_import),
    "ctypes.dlopen": (0, Collector.on_dlopen),
    "sqlite3.connect": (0, Collector.on_sqlite),
    "sqlite3.connect/handle": (0, Collector.on_sqlite_handle),
    "tempfile.mkdtemp": (0, Collector.on_tempdir),
    "tempfile.mkstemp": (0, Collector.on_tempfile),
    "os.rename": (4, Collector.on_two_path_write),
    "os.link": (4, Collector.on_two_path_write),
}
for _e in WRITE_EVENTS:
    _AUDIT_TABLE[_e] = (4, Collector.on_write_event)
for _e in TAINT_EVENTS:
    _AUDIT_TABLE[_e] = (1, None)


def _audit(
    event,
    args,
    _get=_AUDIT_TABLE.get,
    _get_ident=threading.get_ident,
    _tls_ref=_tls,
    _main_tid=_MAIN_TID,
):
    # Called for every audit event in the process: keep the common path cheap.
    entry = _get(event)
    if entry is None:
        return
    c = _COLLECTOR
    if c is None or not c.active:
        return
    kind = entry[0]
    if kind == 1:
        c.taint(event)
        return
    if kind == 5:
        if not args or type(args[0]) is not str or not args[0].startswith("multiprocessing."):
            return
    elif kind == 6:
        if args:
            fn = getattr(args[0], "co_filename", None)
            if not fn or fn[0] == "<":
                return
            if c._user_exec_seen and fn in c.modules:
                return
    if _tls_ref.busy:
        return
    if (
        (kind == 3 or kind == 4)
        and not c._user_exec_seen
        and _get_ident() == _main_tid
        and _tls_ref.open_override is None
    ):
        return
    _tls_ref.busy = True
    try:
        if kind == 4:
            entry[1](c, event, args)
        else:
            entry[1](c, args)
    except _Unresolvable as e:
        c.taint(f"vci:unresolvable-dir-fd:{e}")
    except Exception as e:  # never break the test because of the collector
        c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
    finally:
        _tls_ref.busy = False


def _stat_wrapper(orig, lstat_call, _get_ident=threading.get_ident, _tls_ref=_tls, _main_tid=_MAIN_TID):
    def wrapper(path, *args, **kwargs):
        c = _COLLECTOR
        if (
            c is None
            or not c.active
            or _tls_ref.busy
            or isinstance(path, int)
            or (not c._user_exec_seen and _get_ident() == _main_tid)
        ):
            return orig(path, *args, **kwargs)
        dir_fd = kwargs.get("dir_fd") if kwargs else None
        if dir_fd is None and type(path) is str and path.startswith(c._ignore_seps) and ".." not in path:
            return orig(path, *args, **kwargs)
        try:
            r = orig(path, *args, **kwargs)
        except (FileNotFoundError, NotADirectoryError):
            _tls_ref.busy = True
            try:
                c.on_stat(path, dir_fd, None, True, lstat_call)
            except _Unresolvable as e:
                c.taint(f"vci:unresolvable-dir-fd:{e}")
            except Exception as e:
                c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
            finally:
                _tls_ref.busy = False
            raise
        except OSError:
            _tls_ref.busy = True
            try:
                c.on_stat(path, dir_fd, None, False, lstat_call)
            except _Unresolvable as e:
                c.taint(f"vci:unresolvable-dir-fd:{e}")
            except Exception as e:
                c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
            finally:
                _tls_ref.busy = False
            raise
        _tls_ref.busy = True
        try:
            c.on_stat(path, dir_fd, r, False, lstat_call)
        except _Unresolvable as e:
            c.taint(f"vci:unresolvable-dir-fd:{e}")
        except Exception as e:
            c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
        finally:
            _tls_ref.busy = False
        return r

    wrapper.__name__ = orig.__name__
    wrapper.__qualname__ = orig.__name__
    wrapper.__doc__ = orig.__doc__
    wrapper.__wrapped__ = orig
    return wrapper


def _access(path, mode, *args, **kwargs):
    c = _COLLECTOR
    r = _o_access(path, mode, *args, **kwargs)
    if (
        c is None
        or not c.active
        or _tls.busy
        or isinstance(path, int)
        or (not c._user_exec_seen and threading.get_ident() == _MAIN_TID)
    ):
        return r
    missing = False
    if not r:
        try:
            _o_stat(path, dir_fd=kwargs.get("dir_fd"))
        except (FileNotFoundError, NotADirectoryError):
            missing = True
        except OSError:
            pass
    _guarded(c.on_stat, path, kwargs.get("dir_fd"), None, missing, False)
    return r


def _readlink(path, *args, **kwargs):
    c = _COLLECTOR
    if (
        c is None
        or not c.active
        or _tls.busy
        or isinstance(path, int)
        or (not c._user_exec_seen and threading.get_ident() == _MAIN_TID)
    ):
        return _o_readlink(path, *args, **kwargs)
    try:
        r = _o_readlink(path, *args, **kwargs)
    except (FileNotFoundError, NotADirectoryError):
        _guarded(c.on_stat, path, kwargs.get("dir_fd"), None, True, True)
        raise
    except OSError:
        _guarded(c.on_stat, path, kwargs.get("dir_fd"), None, False, True)
        raise
    # A successful readlink means the path is a symlink.
    _guarded(c.on_stat, path, kwargs.get("dir_fd"), _o_lstat(path, dir_fd=kwargs.get("dir_fd")), False, True)
    return r


def _open(path, flags, mode=0o777, *, dir_fd=None):
    c = _COLLECTOR
    if c is not None and c.active and not _tls.busy and dir_fd is not None and not isinstance(path, int):
        s = _to_str(path)
        if s is not None and not os.path.isabs(s):
            base = _fd_path(dir_fd)
            if base is None:
                c.taint("vci:unresolvable-dir-fd:os.open")
                _tls.open_override = False
            else:
                _tls.open_override = os.path.normpath(os.path.join(base, s))
    try:
        return _o_open(path, flags, mode, dir_fd=dir_fd)
    finally:
        _tls.open_override = None


def _env_getitem(self, key, _get_ident=threading.get_ident, _tls_ref=_tls, _main_tid=_MAIN_TID):
    c = _COLLECTOR
    if (
        c is not None
        and c.active
        and not _tls_ref.busy
        and (c._user_exec_seen or _get_ident() != _main_tid)
    ):
        _tls_ref.busy = True
        try:
            c.env_read(key)
        except Exception as e:
            c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
        finally:
            _tls_ref.busy = False
    return _o_env_getitem(self, key)


def _env_all_wrapper(orig, _get_ident=threading.get_ident, _tls_ref=_tls, _main_tid=_MAIN_TID):
    def wrapper(self, *a, **k):
        c = _COLLECTOR
        if (
            c is not None
            and c.active
            and not _tls_ref.busy
            and (c._user_exec_seen or _get_ident() != _main_tid)
        ):
            _guarded(c.env_all)
        return orig(self, *a, **k)

    wrapper.__name__ = orig.__name__
    return wrapper


def _find_spec(self, fullname, target=None, _tls_ref=_tls):
    spec = _o_find_spec(self, fullname, target)
    c = _COLLECTOR
    if c is not None and c.active and not _tls_ref.busy:
        _tls_ref.busy = True
        try:
            c.on_find_spec(self, fullname, spec)
        except Exception as e:
            c.taint(f"vci:collector-error:{type(e).__name__}:{e}")
        finally:
            _tls_ref.busy = False
    return spec


def install(out_dir: str) -> Collector:
    global _COLLECTOR
    if _COLLECTOR is not None:
        return _COLLECTOR
    c = Collector(out_dir)
    # Only skip main-thread stack walks before the first non-tool exec when the
    # startup call stack itself contains no user frames (e.g. `.venv/bin/pytest`).
    # Record those proven tool-only startup frames so later `stack()` walks stop
    # as soon as they reach them (cleared in `finalize()`).
    user_now = False
    startup_frames = []
    f = sys._getframe(1)
    while f is not None:
        if not c.frame_is_tool(f.f_code.co_filename):
            user_now = True
            break
        startup_frames.append(f)
        f = f.f_back
    c._user_exec_seen = user_now
    if not user_now and startup_frames:
        c._safe_bottom_frames = set(startup_frames)
    _COLLECTOR = c
    sys.addaudithook(_audit)
    _instrument_sqlite()
    patches = {
        "stat": _stat_wrapper(_o_stat, False),
        "lstat": _stat_wrapper(_o_lstat, True),
        "access": _access,
        "readlink": _readlink,
        "open": _open,
    }
    originals = {"stat": _o_stat, "lstat": _o_lstat, "access": _o_access, "readlink": _o_readlink, "open": _o_open}
    for name, fn in patches.items():
        setattr(os, name, fn)
        # Keep `os.X in os.supports_*` checks (shutil, pathlib) truthful.
        for sname in ("supports_dir_fd", "supports_fd", "supports_follow_symlinks", "supports_effective_ids"):
            s = getattr(os, sname, None)
            if isinstance(s, set) and originals[name] in s:
                s.add(fn)
    _Environ.__getitem__ = _env_getitem
    _Environ.__iter__ = _env_all_wrapper(_o_env_iter)
    _Environ.__len__ = _env_all_wrapper(_o_env_len)
    _Environ.__repr__ = _env_all_wrapper(_o_env_repr)
    _Environ.copy = _env_all_wrapper(_o_env_copy)
    importlib.machinery.FileFinder.find_spec = _find_spec
    # Subinterpreters have their own audit hooks, sys.modules and os module: nothing
    # they do is visible here (verified: no audit event reaches this interpreter).
    for modname in ("_interpreters", "_xxsubinterpreters"):
        try:
            mod = importlib.import_module(modname)
        except ImportError:
            continue
        orig = getattr(mod, "create", None)
        if callable(orig):

            def create(*a, _orig=orig, _name=modname, **k):
                if _COLLECTOR is not None and _COLLECTOR.active:
                    _COLLECTOR.taint(f"subinterpreter:{_name}.create")
                return _orig(*a, **k)

            try:
                mod.create = create
            except (AttributeError, TypeError):
                _COLLECTOR.taint(f"vci:cannot-wrap:{modname}.create")
    return _COLLECTOR


def get() -> Collector | None:
    return _COLLECTOR


# ----- finalisation -----------------------------------------------------------------


_B64_URLSAFE = bytes.maketrans(b"+/", b"-_")
_DIST_CACHE_VERSION = 3
_DIST_CACHE_TAG = sys.implementation.cache_tag or f"{sys.version_info[0]}.{sys.version_info[1]}"
_SHA256_FN = None
_B2A_B64_FN = None


def _sha256(data: bytes = b""):
    global _SHA256_FN
    fn = _SHA256_FN
    if fn is None:
        try:
            import _sha2

            fn = _sha2.sha256
        except ImportError:
            try:
                import _sha256

                fn = _sha256.sha256
            except ImportError:
                import hashlib

                fn = hashlib.sha256
        _SHA256_FN = fn
    return fn(data)


def _b64url_nopad(digest: bytes) -> str:
    global _B2A_B64_FN
    fn = _B2A_B64_FN
    if fn is None:
        try:
            import binascii

            fn = binascii.b2a_base64
            _B2A_B64_FN = fn
        except Exception:
            fn = False
            _B2A_B64_FN = fn
    if fn:
        return fn(digest, newline=False).rstrip(b"=").translate(_B64_URLSAFE).decode("ascii")
    import base64

    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _stat_is_stable(st, now_ns: int) -> bool:
    """Racy-timestamp guard matching Rust's `stat_is_stable_for_cache`:
    refuse to cache entries whose latest mtime/ctime is in the future or within
    the coarse clock tick window (20 ms on sub-second FS, 2 s on 1-second FS)."""
    if os.name != "posix":
        return False
    m = st.st_mtime_ns
    c = st.st_ctime_ns
    latest = m if m >= c else c
    if latest > now_ns:
        return False
    if m % 1_000_000_000 == 0 and c % 1_000_000_000 == 0:
        return now_ns - latest >= 2_000_000_000
    return now_ns - latest >= 20_000_000


def _file_sig(st) -> list:
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def _file_sig_eq(st, sig) -> bool:
    return (
        isinstance(sig, (list, tuple))
        and len(sig) == 5
        and st.st_dev == sig[0]
        and st.st_ino == sig[1]
        and st.st_size == sig[2]
        and st.st_mtime_ns == sig[3]
        and st.st_ctime_ns == sig[4]
    )


def _dir_sig(st) -> list:
    return [st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns]


def _lstat_reg(path: str):
    try:
        st = _o_lstat(path)
    except OSError:
        return None
    if not _stat.S_ISREG(st.st_mode):
        return None
    return st


def _dist_cache_dir(root: str | None, real_cache: dict | None = None) -> str | None:
    if os.environ.get("VCI_PYTEST_DIST_CACHE") == "0" or os.environ.get("VCI_PROBE_CACHE") == "0":
        return None
    if os.name != "posix":
        return None
    root_prefixes = _prefixes([root], real_cache) if root else ()
    cands = []
    py_pfx = getattr(sys, "pycache_prefix", None)
    if isinstance(py_pfx, str) and py_pfx and os.path.isabs(py_pfx):
        p = _fast_normpath(py_pfx)
        parent = os.path.dirname(p)
        grand = os.path.dirname(parent)
        if os.path.basename(parent) == "pycache" and os.path.basename(grand) == "vci":
            cands.append(os.path.join(grand, "pytest-dist-v1"))
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg and os.path.isabs(xdg):
        cands.append(os.path.join(_fast_normpath(xdg), "vci", "pytest-dist-v1"))
    home = os.environ.get("HOME")
    if home and os.path.isabs(home):
        cands.append(os.path.join(_fast_normpath(home), ".cache", "vci", "pytest-dist-v1"))
    for cand in cands:
        nc = _fast_normpath(os.path.abspath(cand))
        if root_prefixes:
            if _under(nc, root_prefixes):
                continue
            rnc = real_cache.get(nc) if real_cache is not None else None
            if rnc is None:
                rnc = os.path.realpath(nc)
                if real_cache is not None:
                    real_cache[nc] = rnc
            if _under(rnc, root_prefixes):
                continue
        return nc
    return None


def _uv_lock_digest(root: str | None) -> str:
    if not root:
        return ""
    p = os.path.join(root, "uv.lock")
    try:
        with open(p, "rb") as f:
            return _sha256(f.read()).hexdigest()
    except OSError:
        return ""


class _Classifier:
    IGNORE, STDLIB, ENV, ROOT, OUTSIDE, PLUGIN, CACHE = range(7)
    _TEMP = 100  # internal: a temp path of this run (ignored unless it links elsewhere)

    def __init__(self, c: Collector, root: str, temp_dirs, cache_dirs, real_cache: dict | None = None):
        rc = real_cache if real_cache is not None else {}
        self.c = c
        self.root_raw = _fast_normpath(os.path.abspath(root))
        self.root = rc.get(self.root_raw)
        if self.root is None:
            self.root = os.path.realpath(root)
            rc[self.root_raw] = self.root
        self._root_sep = self.root if self.root.endswith(os.sep) else self.root + os.sep
        self._root_sep_len = len(self._root_sep)
        self.roots = _prefixes([root], rc)
        self._roots_exact, self._roots_seps = _prep_under(self.roots)
        self.self_dirs = _prefixes(list(c.self_dirs) + list(temp_dirs), rc)
        self._self_exact, self._self_seps = _prep_under(self.self_dirs)
        self.self_files = set(c.self_files) | {rc.setdefault(p, os.path.realpath(p)) for p in c.self_files}
        self.cache_dirs = _prefixes(cache_dirs, rc)
        self._cache_exact, self._cache_seps = _prep_under(self.cache_dirs)
        # vci runs pytest with PYTHONPYCACHEPREFIX=<fresh dir>: bytecode lives there
        self.pycache = _prefixes([sys.pycache_prefix] if getattr(sys, "pycache_prefix", None) else [], rc)
        self._out_exact, self._out_seps = _prep_under(c.out + self.pycache)
        self._plug_exact, self._plug_seps = _prep_under(c.plugin_entry)
        self._env_exact, self._env_seps = _prep_under(c.sites + c.venv)
        self._base_exact, self._base_seps = _prep_under(c.base)
        self._cache: dict = {}

    def _raw(self, p: str) -> int:
        if p == "/dev/null" or p == os.devnull:
            return self.IGNORE
        c = self.c
        if p.startswith(c._pkg_seps) or p in c._pkg_exact:
            return self.IGNORE
        if (p.startswith(self._plug_seps) or p in self._plug_exact) and not (
            p.startswith(self._roots_seps) or p in self._roots_exact
        ):
            return self.PLUGIN
        if p.startswith(self._out_seps) or p in self._out_exact:
            return self.IGNORE
        if p.startswith(self._cache_seps) or p in self._cache_exact:
            return self.CACHE
        if p in self.self_files or p.startswith(self._self_seps) or p in self._self_exact:
            return self._TEMP
        if (p.startswith(c._stdlib_seps) or p in c._stdlib_exact) and not _is_site_component(p):
            return self.STDLIB
        if p.startswith(self._env_seps) or p in self._env_exact:
            return self.ENV
        if p.startswith(self._roots_seps) or p in self._roots_exact:
            if ".pytest_cache" in self.rel(self.emit(p)).split(os.sep):
                return self.CACHE
            return self.ROOT
        if p.startswith(self._base_seps) or p in self._base_exact:
            return self.ENV
        return self.OUTSIDE

    def _follow(self, p: str):
        """Resolve symlinks in `p` the way the OS would, but stop as soon as the
        resolved prefix lies inside the root: the rest (including symlinks inside
        the repository) is left to the manifest, which records every hop.
        Returns None when the path cannot be resolved (loop)."""
        parts = [x for x in p.split(os.sep) if x]
        cur = os.sep
        hops = 0
        i = 0
        while i < len(parts):
            name = parts[i]
            i += 1
            if name == ".":
                continue
            if name == "..":
                cur = os.path.dirname(cur)
                continue
            nxt = os.path.join(cur, name)
            if (nxt.startswith(self._roots_seps) or nxt in self._roots_exact) and not (
                nxt.startswith(self._self_seps) or nxt in self._self_exact
            ):
                return os.path.normpath(os.path.join(nxt, *parts[i:]))
            try:
                st = _o_lstat(nxt)
            except OSError:
                return os.path.normpath(os.path.join(nxt, *parts[i:]))
            if _stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > 40:
                    return None
                try:
                    t = _o_readlink(nxt)
                except OSError:
                    return None
                if os.path.isabs(t):
                    cur = os.sep
                parts = [x for x in t.split(os.sep) if x] + parts[i:]
                i = 0
                continue
            cur = nxt
        return cur

    def classify(self, p: str):
        """Return (class, path to emit)."""
        hit = self._cache.get(p)
        if hit is not None:
            return hit
        k = self._raw(p)
        if k in (self.OUTSIDE, self._TEMP):
            # A temp path (tmp_path, mkdtemp) or an outside path may be a symlink
            # into the repository: then it is the repository file that is used.
            try:
                q = self._follow(p)
            except (OSError, ValueError):
                q = None
            if q is None:
                res = (self.OUTSIDE, p)
            elif q != p:
                k2 = self._raw(q)
                if k2 != self._TEMP:
                    res = (k2, (self.emit(q) if k2 == self.ROOT else q))
                else:
                    res = (self.IGNORE if k == self._TEMP else k), p
            else:
                res = (self.IGNORE if k == self._TEMP else k), p
        elif k == self.ROOT:
            res = (k, self.emit(p))
        else:
            res = (k, p)
        self._cache[p] = res
        return res

    def emit(self, p: str) -> str:
        if p.startswith(self._root_sep) or p == self.root:
            return p
        for pre in self.roots:
            if p == pre:
                return self.root
            if p.startswith(pre + os.sep):
                return self.root + p[len(pre) :]
        return p

    def rel(self, p: str) -> str:
        if p.startswith(self._root_sep):
            return p[self._root_sep_len :]
        if p == self.root:
            return "."
        return os.path.relpath(p, self.root)

    def is_ancestor_of_root(self, p: str) -> bool:
        return any(pre == p or pre.startswith(p.rstrip(os.sep) + os.sep) for pre in self.roots)


def _exists(p: str):
    """'file' | 'dir' | 'other' | None (absent)."""
    try:
        st = _o_stat(p)
    except (FileNotFoundError, NotADirectoryError):
        try:
            _o_lstat(p)
            return "other"  # dangling symlink
        except OSError:
            return None
    except OSError:
        return "other"
    if _stat.S_ISREG(st.st_mode):
        return "file"
    if _stat.S_ISDIR(st.st_mode):
        return "dir"
    return "other"


class _DistIndex:
    """Installed files -> (distribution, version), from the RECORD files, with the
    RECORD hash to check that a file used by the test is the one installed."""

    def __init__(self, dists=None, root: str | None = None, real_cache: dict | None = None):
        self._dists = dists
        self._root = root
        self._files = None
        self._pkgs = None
        self._has_recordless = False
        self._verified: dict = {}
        self._real_cache: dict = real_cache if real_cache is not None else {}
        # Cache state for external site-packages directories.
        self._cache_dir: str | None = None
        self._lock_hash: str = ""
        self._root_prefixes: tuple = ()
        # ap -> dict(path, prefix, dir_stat, dist_names, dists_meta, files, has_recordless, verified, dirty)
        self._dir_caches: dict = {}
        # full path -> (mode, want, sig_list) loaded from cache
        self._verified_stats: dict = {}
        self._shared_verified_stats: bool = False
        # full path -> (mode, want, sig_list) pre-verified in batch parent before fork
        self._prewarm_verified: dict = {}
        # ordered list of sys.path directories containing distributions scanned in _build
        self._scanned_dist_dirs: list = []

    def clone_for_child(self, root: str, real_cache: dict, allow_prewarm_verified: bool):
        """Return a child `_DistIndex` reusing pre-fork read-only `_files` and
        verified-stat tables when `sys.path` still has the exact same dist dirs
        in the same order and cache settings match; otherwise return `None`."""
        if (
            self._files is None
            or self._has_recordless
            or self._root != root
            or self._cache_dir != _dist_cache_dir(root, real_cache)
        ):
            return None
        prewarm_set = set(_PREWARM_SYS_PATH)
        dist_dir_set = set(_PREWARM_DIST_DIRS)
        seen = set()
        seen_dist_order = []
        for sp in sys.path:
            if not sp:
                continue
            ap = _fast_normpath(os.path.abspath(sp))
            if ap in seen:
                continue
            seen.add(ap)
            if ap in prewarm_set:
                if ap in dist_dir_set:
                    seen_dist_order.append(ap)
                continue
            try:
                entries = os.listdir(ap)
            except OSError:
                if os.path.isfile(ap):
                    return None
                continue
            if any(e.lower().endswith((".dist-info", ".egg-info", ".egg")) for e in entries):
                return None
        if tuple(seen_dist_order) != _PREWARM_DIST_DIRS:
            return None

        child = _DistIndex(root=root, real_cache=real_cache)
        child._files = self._files
        child._has_recordless = False
        child._cache_dir = self._cache_dir
        child._lock_hash = self._lock_hash
        child._root_prefixes = self._root_prefixes
        child._verified_stats = self._verified_stats
        child._shared_verified_stats = True
        child._prewarm_verified = self._prewarm_verified if allow_prewarm_verified else {}
        child._scanned_dist_dirs = list(self._scanned_dist_dirs)
        child._dir_caches = {
            ap: {
                "path": dc["path"],
                "prefix": dc["prefix"],
                "dir_stat": dc["dir_stat"],
                "dist_names": dc["dist_names"],
                "dists_meta": dc["dists_meta"],
                "files": dc["files"],
                "has_recordless": dc["has_recordless"],
                "verified": dc["verified"],
                "shared_verified": True,
                "dirty": False,
            }
            for ap, dc in self._dir_caches.items()
        }
        return child

    def _cache_path_for(self, ap: str) -> str:
        key = _sha256(
            f"v{_DIST_CACHE_VERSION}\0{_DIST_CACHE_TAG}\0{ap}\0{self._lock_hash}".encode("utf-8")
        ).hexdigest()
        return os.path.join(self._cache_dir, key + ".m")

    def _try_load_dir_cache(self, ap: str, dist_names: list, dir_st):
        cpath = self._cache_path_for(ap)
        try:
            with open(cpath, "rb") as f:
                doc = marshal.loads(f.read())
        except Exception:
            return None
        if not isinstance(doc, dict) or doc.get("v") != _DIST_CACHE_VERSION or doc.get("ap") != ap:
            return None
        if doc.get("dir_stat") != _dir_sig(dir_st):
            return None
        if doc.get("dist_names") != dist_names:
            return None
        dists_meta = doc.get("dists_meta")
        if not isinstance(dists_meta, list):
            return None
        prefix = ap + os.sep
        for item in dists_meta:
            if not isinstance(item, list) or len(item) != 4:
                return None
            entry_name, meta_name, want_meta_sig, want_rec_sig = item
            dpath = prefix + entry_name
            mst = _lstat_reg(dpath + os.sep + meta_name)
            if mst is None or not _file_sig_eq(mst, want_meta_sig):
                return None
            if want_rec_sig is None:
                # Was recordless; ensure RECORD still does not exist.
                if _exists(dpath + os.sep + "RECORD") is not None:
                    return None
            else:
                rst = _lstat_reg(dpath + os.sep + "RECORD")
                if rst is None or not _file_sig_eq(rst, want_rec_sig):
                    return None
        dir_files = doc.get("files")
        if not isinstance(dir_files, dict):
            return None
        verified_map = doc.get("verified")
        if not isinstance(verified_map, dict):
            verified_map = {}
        if doc.get("has_recordless"):
            self._has_recordless = True
        self._dir_caches[ap] = {
            "path": cpath,
            "prefix": prefix,
            "dir_stat": doc["dir_stat"],
            "dist_names": dist_names,
            "dists_meta": dists_meta,
            "files": dir_files,
            "has_recordless": bool(doc.get("has_recordless")),
            "verified": verified_map,
            "dirty": False,
        }
        return dir_files, verified_map

    def _build(self):
        self._has_recordless = False
        if self._dists is not None:
            self._has_recordless = True
            self._build_importlib()
            return
        self._cache_dir = _dist_cache_dir(self._root, self._real_cache)
        if self._cache_dir is not None:
            self._lock_hash = _uv_lock_digest(self._root)
            self._root_prefixes = _prefixes([self._root], self._real_cache) if self._root else ()
        now_ns = time.time_ns()
        files = None
        verified_stats = None
        seen_dirs = set()
        need_fallback = False
        for sp in sys.path:
            if not sp:
                continue
            ap = _fast_normpath(os.path.abspath(sp))
            if ap in seen_dirs:
                continue
            seen_dirs.add(ap)
            try:
                entries = os.listdir(ap)
            except OSError:
                if os.path.isfile(ap):
                    need_fallback = True
                continue
            dist_names = [
                e for e in entries if e.lower().endswith((".dist-info", ".egg-info", ".egg"))
            ]
            if not dist_names:
                continue
            self._scanned_dist_dirs.append(ap)
            dist_names.sort()
            can_cache_dir = self._cache_dir is not None
            dir_st = None
            if can_cache_dir:
                try:
                    dir_st = _o_lstat(ap)
                    if not _stat.S_ISDIR(dir_st.st_mode):
                        can_cache_dir = False
                except OSError:
                    can_cache_dir = False
            if can_cache_dir:
                loaded = self._try_load_dir_cache(ap, dist_names, dir_st)
                if loaded is not None:
                    dir_files, dir_verified = loaded
                    if files is None:
                        files = dir_files
                    else:
                        if files is self._dir_caches[next(iter(self._dir_caches))]["files"]:
                            files = dict(files)
                        for k, v in dir_files.items():
                            files.setdefault(k, v)
                    if verified_stats is None:
                        verified_stats = dir_verified
                    else:
                        if verified_stats is self._dir_caches[next(iter(self._dir_caches))]["verified"]:
                            verified_stats = dict(verified_stats)
                        verified_stats.update(dir_verified)
                    continue

            if files is None:
                files = {}
            elif self._dir_caches and any(files is dc["files"] for dc in self._dir_caches.values()):
                files = dict(files)
            prefix = ap + os.sep
            dir_need_fallback = False
            dir_has_recordless = False
            dir_cacheable = can_cache_dir and _stat_is_stable(dir_st, now_ns)
            dists_meta = []
            dir_files_map = {} if dir_cacheable else None
            for entry in dist_names:
                low = entry.lower()
                if low.endswith((".egg-info", ".egg")):
                    need_fallback = True
                    dir_need_fallback = True
                    dir_cacheable = False
                    continue
                dpath = prefix + entry
                meta_name = "METADATA"
                meta = dpath + os.sep + meta_name
                mst = _lstat_reg(meta)
                if mst is None and not os.path.isfile(meta):
                    meta_name = "PKG-INFO"
                    meta = dpath + os.sep + meta_name
                    mst = _lstat_reg(meta)
                    if mst is None and not os.path.isfile(meta):
                        need_fallback = True
                        dir_need_fallback = True
                        dir_cacheable = False
                        continue
                rec = dpath + os.sep + "RECORD"
                rst = _lstat_reg(rec)
                if rst is None and not os.path.isfile(rec):
                    self._has_recordless = True
                    dir_has_recordless = True
                    if dir_cacheable:
                        if mst is None or not _stat_is_stable(mst, now_ns):
                            dir_cacheable = False
                        else:
                            dists_meta.append([entry, meta_name, _file_sig(mst), None])
                    continue
                if dir_cacheable:
                    if (
                        mst is None
                        or rst is None
                        or not _stat_is_stable(mst, now_ns)
                        or not _stat_is_stable(rst, now_ns)
                    ):
                        dir_cacheable = False
                    else:
                        dists_meta.append([entry, meta_name, _file_sig(mst), _file_sig(rst)])
                name = ver = None
                try:
                    with open(meta, "rb") as mf:
                        for raw in mf:
                            if raw in (b"\n", b"\r\n", b""):
                                break
                            if raw[:1] in (b" ", b"\t"):
                                continue
                            if raw[:5].lower() == b"name:" and name is None:
                                name = _norm_dist(raw[5:].decode("utf-8", "replace").strip())
                            elif raw[:8].lower() == b"version:" and ver is None:
                                ver = raw[8:].decode("utf-8", "replace").strip()
                            if name and ver:
                                break
                except OSError:
                    need_fallback = True
                    dir_need_fallback = True
                    dir_cacheable = False
                    continue
                if not name or not ver:
                    need_fallback = True
                    dir_need_fallback = True
                    dir_cacheable = False
                    continue
                try:
                    with open(rec, "r", encoding="utf-8", errors="replace") as rf:
                        text = rf.read()
                except OSError:
                    need_fallback = True
                    dir_need_fallback = True
                    dir_cacheable = False
                    continue
                if '"' in text:
                    import csv

                    rows = csv.reader(text.splitlines())
                else:
                    rows = (line.split(",") for line in text.splitlines() if line)
                for row in rows:
                    if not row or not row[0]:
                        continue
                    rel = row[0]
                    if os.path.isabs(rel):
                        p = os.path.normpath(rel)
                    elif ".." in rel or "//" in rel or rel.startswith("./"):
                        p = os.path.normpath(prefix + rel)
                    else:
                        norm_rel = rel if os.sep == "/" else rel.replace("/", os.sep)
                        p = prefix + norm_rel
                    spec = None
                    if len(row) > 1 and row[1] and "=" in row[1]:
                        mode, val = row[1].split("=", 1)
                        if mode:
                            spec = (mode, val)
                    val_entry = (name, ver, spec)
                    if p not in files:
                        files[p] = val_entry
                    if dir_files_map is not None and p not in dir_files_map:
                        dir_files_map[p] = val_entry

            if dir_cacheable and not dir_need_fallback and dist_names and dir_files_map is not None:
                dists_meta.sort(key=lambda x: x[0])
                self._dir_caches[ap] = {
                    "path": self._cache_path_for(ap),
                    "prefix": prefix,
                    "dir_stat": _dir_sig(dir_st),
                    "dist_names": dist_names,
                    "dists_meta": dists_meta,
                    "files": dir_files_map,
                    "has_recordless": dir_has_recordless,
                    "verified": {},
                    "dirty": True,
                }
        self._files = files if files is not None else {}
        self._verified_stats = verified_stats if verified_stats is not None else {}
        if need_fallback:
            self._has_recordless = True
            self._build_importlib(merge=True)

    def _build_importlib(self, merge=False):
        import importlib.metadata

        if not merge:
            self._files = {}
        dists = self._dists if self._dists is not None else importlib.metadata.distributions()
        for dist in dists:
            try:
                name = dist.metadata["Name"]
                ver = dist.version
                files = dist.files
            except Exception:
                continue
            if not name or not ver or files is None:
                continue
            for f in files:
                try:
                    p = os.path.normpath(os.path.abspath(str(dist.locate_file(f))))
                except Exception:
                    continue
                h = getattr(f, "hash", None)
                spec = (h.mode, h.value) if h is not None and getattr(h, "mode", None) else None
                self._files.setdefault(p, (_norm_dist(name), ver, spec))

    def _entry(self, p: str):
        if self._files is None:
            self._build()
        hit = self._files.get(p)
        if hit is None:
            rp = self._real_cache.get(p)
            if rp is None:
                rp = os.path.realpath(p)
                self._real_cache[p] = rp
            hit = self._files.get(rp)
        return hit

    def lookup(self, p: str):
        hit = self._entry(p)
        return None if hit is None else hit[:2]

    def lookup_and_modified(self, p: str):
        hit = self._entry(p)
        if hit is None:
            return None, False
        if hit[2] is None:
            return hit[:2], False
        return hit[:2], self._is_modified(p, hit[2])

    def modified(self, p: str) -> bool:
        """True if `p` belongs to a distribution whose RECORD hash it no longer
        matches (a hot-patched site-packages file keeps its version)."""
        hit = self._entry(p)
        if hit is None or hit[2] is None:
            return False
        return self._is_modified(p, hit[2])

    def _is_modified(self, p: str, hash_spec) -> bool:
        hit = self._verified.get(p)
        if hit is not None:
            return hit
        mode, want = hash_spec
        st = _lstat_reg(p)
        cached = self._verified_stats.get(p)
        if cached is None and self._prewarm_verified:
            cached = self._prewarm_verified.get(p)
        if (
            st is not None
            and cached is not None
            and cached[0] == mode
            and cached[1] == want
            and _file_sig_eq(st, cached[2])
        ):
            self._verified[p] = False
            return False
        try:
            if mode == "sha256":
                h = _sha256()
            else:
                import hashlib  # imported only now: see the module docstring

                h = hashlib.new(mode)
            if st is not None:
                fd = _o_open(p, os.O_RDONLY | getattr(os, "O_BINARY", 0))
                try:
                    sz = st.st_size
                    if sz <= (1 << 20):
                        rem = sz
                        while rem > 0:
                            chunk = os.read(fd, rem)
                            if not chunk:
                                break
                            h.update(chunk)
                            rem -= len(chunk)
                        # Drain any trailing bytes if the file grew concurrently.
                        tail = os.read(fd, 1 << 16)
                        while tail:
                            h.update(tail)
                            tail = os.read(fd, 1 << 16)
                    else:
                        chunk = os.read(fd, 1 << 16)
                        while chunk:
                            h.update(chunk)
                            chunk = os.read(fd, 1 << 16)
                finally:
                    os.close(fd)
            else:
                with open(p, "rb") as f:
                    chunk = f.read(1 << 16)
                    while chunk:
                        h.update(chunk)
                        chunk = f.read(1 << 16)
            if mode == "sha256":
                got = _b64url_nopad(h.digest())
            else:
                import base64

                got = base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode("ascii")
            bad = got != want
        except (OSError, ValueError):
            bad = True
        self._verified[p] = bad
        if not bad and self._dir_caches and st is not None:
            for ap, dc in self._dir_caches.items():
                if p in dc["files"]:
                    if _stat_is_stable(st, time.time_ns()):
                        sig = _file_sig(st)
                        v_entry = (mode, want, sig)
                        if dc.get("shared_verified"):
                            dc["verified"] = dict(dc["verified"])
                            dc["shared_verified"] = False
                        if self._shared_verified_stats:
                            self._verified_stats = dict(self._verified_stats)
                            self._shared_verified_stats = False
                        dc["verified"][p] = v_entry
                        self._verified_stats[p] = v_entry
                        dc["dirty"] = True
                    break
        return bad

    def save(self) -> None:
        if not self._cache_dir or not self._dir_caches:
            return
        made = False
        for ap, dc in self._dir_caches.items():
            if not dc["dirty"]:
                continue
            try:
                if not made:
                    os.makedirs(self._cache_dir, exist_ok=True)
                    made = True
                cpath = dc["path"]
                merged_verified = dc["verified"]
                # Merge any verified entries written concurrently by sibling workers.
                try:
                    with open(cpath, "rb") as ef:
                        existing = marshal.loads(ef.read())
                    if (
                        isinstance(existing, dict)
                        and existing.get("v") == _DIST_CACHE_VERSION
                        and existing.get("dir_stat") == dc["dir_stat"]
                        and existing.get("dists_meta") == dc["dists_meta"]
                        and isinstance(existing.get("verified"), dict)
                    ):
                        merged_verified = dict(existing["verified"])
                        merged_verified.update(dc["verified"])
                except Exception:
                    pass
                payload = {
                    "v": _DIST_CACHE_VERSION,
                    "ap": ap,
                    "dir_stat": dc["dir_stat"],
                    "dist_names": dc["dist_names"],
                    "dists_meta": dc["dists_meta"],
                    "files": dc["files"],
                    "has_recordless": dc["has_recordless"],
                    "verified": merged_verified,
                }
                tmp = f"{cpath}.tmp.{os.getpid()}"
                with open(tmp, "wb") as f:
                    f.write(marshal.dumps(payload))
                os.replace(tmp, cpath)
                dc["dirty"] = False
            except OSError:
                pass

    def lookup_module(self, modname: str):
        """Fallback via packages_distributions (only for dists without a RECORD)."""
        if self._files is None:
            self._build()
        if not self._has_recordless:
            return None
        import importlib.metadata

        if self._pkgs is None:
            try:
                self._pkgs = importlib.metadata.packages_distributions()
            except Exception:
                self._pkgs = {}
        top = modname.split(".", 1)[0]
        dists = self._pkgs.get(top) or []
        if len(dists) != 1:
            return None
        try:
            d = importlib.metadata.distribution(dists[0])
            if d.files is not None:
                return None  # it has a RECORD and the file is not in it
            return (_norm_dist(dists[0]), d.version)
        except Exception:
            return None


def _dirs_between(start_dir: str, root: str):
    """start_dir, its parents ... up to and including root (all inside root)."""
    out = []
    d = start_dir
    while True:
        out.append(d)
        if d == root:
            break
        parent = os.path.dirname(d)
        if parent == d or not _under(parent, (root,)):
            break
        d = parent
    return out


def finalize(session, exitstatus) -> list:
    """Compute records and write one JSONL file per collected test file. Returns paths."""
    c = _COLLECTOR
    if c is None or c.finished:
        return []
    _tls.busy = True
    try:
        return _finalize(c, session, exitstatus)
    finally:
        c._safe_bottom_frames.clear()
        c.finished = True
        c.active = False
        _tls.busy = False


def _finalize(c: Collector, session, exitstatus) -> list:
    import pytest  # already imported

    config = session.config
    root_path = str(config.rootpath)
    temp_dirs = []
    try:
        factory = getattr(config, "_tmp_path_factory", None)
        bt = getattr(factory, "_basetemp", None) if factory is not None else None
        if bt is not None:
            temp_dirs.append(str(bt))
    except Exception:
        pass
    cache_dirs = []
    try:
        cache = getattr(config, "cache", None)
        cd = getattr(cache, "_cachedir", None)
        if cd is not None:
            cache_dirs.append(str(cd))
    except Exception:
        pass
    real_cache = c._real_cache
    cl = _Classifier(c, root_path, temp_dirs, cache_dirs, real_cache=real_cache)
    root = cl.root
    env_written = any(cl.classify(p)[0] == cl.ENV for p in c.writes)
    dists = None
    if not env_written and _PREWARM_DIST is not None:
        dists = _PREWARM_DIST.clone_for_child(root, real_cache, allow_prewarm_verified=True)
    if dists is None:
        dists = _DistIndex(root=root, real_cache=real_cache)

    exists_cache: dict = {}

    def exists_c(p: str):
        try:
            return exists_cache[p]
        except KeyError:
            r = _exists(p)
            exists_cache[p] = r
            return r

    def real_c(p: str) -> str:
        r = real_cache.get(p)
        if r is None:
            r = os.path.realpath(p)
            real_cache[p] = r
        return r

    modules: dict = {}  # emitted path -> via
    externals: set = set()
    reads: set = set()
    probes: set = set()
    readdirs: set = set()
    stats: set = set()
    writes: set = set()
    outside_paths_taint = []

    def noise(ep: str) -> bool:
        """Import-system territory inside the root (bytecode caches)."""
        return _is_bytecode_cache(cl.rel(ep))

    # --- module sources ---
    mod_sources = dict(c.modules)
    modname_by_file = {}
    for name, m in list(sys.modules.items()):
        if not isinstance(m, types.ModuleType):
            continue
        d = getattr(m, "__dict__", None)
        if not d:
            continue
        f = d.get("__file__")
        if isinstance(f, str) and f:
            nf = _fast_normpath(f)
            modname_by_file.setdefault(nf, name)
            if f[0] == "/" if _IS_POSIX_SEP else os.path.isabs(f):
                mod_sources.setdefault(nf, "sys.modules")
    try:
        for plugin in config.pluginmanager.get_plugins():
            f = getattr(plugin, "__file__", None) if isinstance(plugin, types.ModuleType) else None
            if isinstance(f, str) and f and (f[0] == "/" if _IS_POSIX_SEP else os.path.isabs(f)):
                mod_sources.setdefault(_fast_normpath(f), "pytest-plugin")
    except Exception:
        pass
    ext_suffixes = tuple(importlib.machinery.EXTENSION_SUFFIXES)

    for p, via in sorted(mod_sources.items()):
        k, ep = cl.classify(p)
        if k in (cl.IGNORE, cl.STDLIB):
            continue
        if k == cl.PLUGIN:
            c.taint(f"vci:module-from-plugin-dir:{p}")
        elif k == cl.ENV:
            hit, is_mod = dists.lookup_and_modified(p)
            if hit is None:
                mn = modname_by_file.get(p, "")
                hit = dists.lookup_module(mn) if mn else None
            if hit is not None:
                externals.add(hit)
                if is_mod:
                    c.taint(f"external-file-modified:{hit[0]}:{p}")
            else:
                top = os.path.basename(p).split(".", 1)[0]
                if top in UNOWNED_ENV_MODULES:
                    continue
                c.taint(f"unmapped-module:{p}")
        elif k == cl.CACHE:
            c.taint(f"pytest:cache-dir-access:module:{p}")
        else:
            modules.setdefault(ep, via)
            if k == cl.ROOT and p.endswith(ext_suffixes):
                c.taint(f"native-extension-in-root:{cl.rel(ep)}")

    # --- fs observations ---
    sink_map = {"read": reads, "probe": probes, "readdir": readdirs, "write": writes, "stat": stats}

    def put(kind, p, from_import=False):
        k, ep = cl.classify(p)
        if k in (cl.IGNORE, cl.STDLIB, cl.PLUGIN):
            return
        if from_import and _is_bytecode_cache(p):
            return  # the import system's bytecode cache (written/read for any import)
        if k == cl.CACHE:
            # pytest's cache is state outside the checkout (and `--lf` & co.)
            c.taint(f"pytest:cache-dir-access:{kind}:{p}")
            return
        if k == cl.ENV:
            if kind in ("read", "statread"):
                if kind == "read":
                    hit, is_mod = dists.lookup_and_modified(p)
                else:
                    hit, is_mod = dists.lookup(p), False
                if hit is not None:
                    externals.add(hit)
                    if is_mod:
                        c.taint(f"external-file-modified:{hit[0]}:{p}")
                elif (
                    kind == "read"
                    and exists_c(p) == "file"
                    and not _is_bytecode_cache(p)
                    and os.path.basename(p).split(".", 1)[0] not in UNOWNED_ENV_MODULES
                ):
                    # A file of the environment that belongs to no installed
                    # distribution (pyvenv.cfg, a file dropped into site-packages):
                    # nothing identifies its content.
                    c.taint(f"unmapped-env-read:{p}")
            return
        if kind == "statread":
            kind = "read"
        sink_map[kind].add(ep)

    for p in c.writes:
        put("write", p)
    for p in c.reads:
        put("read", p)
    for p in c.statreads:
        put("statread", p)
    for p in c.probes:
        put("probe", p)
    for p in c.readdirs:
        put("readdir", p)
    for kind, p in c.import_fs:
        put(kind, p, from_import=True)
    # Persist any newly built/verified site-packages dist-info cache entries.
    dists.save()
    # realpath(): only what lies inside the repository (its ancestors, and paths
    # outside, differ between checkouts and are not inputs).
    for src, kind in ((c.symlink_reads, "read"), (c.realpath_stats, "stat"), (c.realpath_probes, "probe")):
        sink = sink_map[kind]
        for p in src:
            k, ep = cl.classify(p)
            if k == cl.ROOT and ep != root:  # the checkout root is a directory by definition
                sink.add(ep)
    # os.symlink(src, dst): the link target inside the repository is readable
    # through the link.
    for p in c.symlink_srcs:
        k, ep = cl.classify(p)
        if k == cl.ROOT:
            (probes if exists_c(ep) is None else reads).add(ep)
    # sqlite3 works on the database file, its -journal/-wal/-shm companions and
    # attached files in C: none of that is visible, so a database inside the
    # repository is not attestable.
    for p in sorted(c.sqlite_paths):
        k, ep = cl.classify(p)
        if k == cl.ROOT:
            c.taint(f"sqlite3:database-in-repository:{cl.rel(ep)}")

    # Start-up imports (before the plugin was loaded) could be shadowed by a module
    # created in a root directory that was already on sys.path then (e.g. the cwd
    # with `python -m pytest`, or a .pth entry). A module found in sys.path entry k
    # consulted entries 0..k-1. pytest >= 8 inserts `pythonpath` ini entries right
    # before importing `-p` plugins, so those only matter if another `-p` plugin was
    # imported before this one.
    all_suffixes = tuple(
        importlib.machinery.EXTENSION_SUFFIXES
        + importlib.machinery.SOURCE_SUFFIXES
        + importlib.machinery.BYTECODE_SUFFIXES
    )
    late = set()
    if not _plugins_before_us(config, include_builtin=True):
        try:
            for pth in config.getini("pythonpath") or []:
                late.add(os.path.normpath(str(pth)))
        except Exception:
            pass
    root_entries = [
        (i, e) for i, e in enumerate(c.preload_path) if e not in late and cl.classify(e)[0] == cl.ROOT
    ]
    if root_entries:
        index = {}
        for i, e in enumerate(c.preload_path):
            index.setdefault(e, i)
            index.setdefault(real_c(e), i)
        for top, loc in c.preload:
            k = len(c.preload_path)
            if loc is not None:
                k = index.get(loc, index.get(real_c(loc), k))
            for i, e in root_entries:
                if i < k:
                    c.finder.add((e, top, all_suffixes))

    # Import lookups: every candidate the FileFinder could have used.
    # Modules this plugin imported (plain pytest would not have): the test's own
    # import of such a module found it in sys.modules, so the lookup a plain run
    # makes through every sys.path entry is added here.
    cwd = _o_getcwd()
    seen_entries = []
    for e in list(c.sys_path_seen) + list(sys.path):
        if isinstance(e, str):
            pe = os.path.normpath(os.path.join(cwd, e))
            if pe not in seen_entries and cl.classify(pe)[0] == cl.ROOT:
                seen_entries.append(pe)
    own_tops = {name.split(".", 1)[0] for name in c.own_modules}
    for top in sorted(own_tops):
        if top in sys.builtin_module_names or top == "vci_pytest":
            continue
        for e in seen_entries:
            c.finder.add((e, top, all_suffixes))

    case_sensitive = sys.platform.startswith("linux")
    dir_entries_cache: dict = {}

    def dir_names(d: str):
        try:
            return dir_entries_cache[d]
        except KeyError:
            try:
                raw = os.listdir(d)
                res = set(raw) if case_sensitive else {x.lower() for x in raw}
            except OSError:
                res = None
            dir_entries_cache[d] = res
            return res

    sep = os.sep
    finder_dir_cache: dict = {}
    for d, tail, suffixes in c.finder:
        info = finder_dir_cache.get(d)
        if info is None:
            k, ed = cl.classify(d)
            if k != cl.ROOT or noise(ed):
                if k == cl.OUTSIDE:
                    outside_paths_taint.append(d)
                finder_dir_cache[d] = False
                continue
            ed_pfx = ed if ed.endswith(sep) else ed + sep
            info = (ed_pfx, dir_names(ed))
            finder_dir_cache[d] = info
        elif info is False:
            continue
        ed_pfx, names = info
        base = ed_pfx + tail
        if names is not None:
            if case_sensitive:
                if tail not in names:
                    probes.add(base)
                    init_pfx = base + sep + "__init__"
                    for s in suffixes:
                        probes.add(init_pfx + s)
                else:
                    state = exists_c(base)
                    if state is None:
                        probes.add(base)
                    elif state != "dir":
                        reads.add(base)
                    sub_names = dir_names(base) if state == "dir" else None
                    init_pfx = base + sep + "__init__"
                    for s in suffixes:
                        cp = init_pfx + s
                        if sub_names is not None and ("__init__" + s) not in sub_names:
                            probes.add(cp)
                            continue
                        st2 = exists_c(cp)
                        if st2 is None:
                            probes.add(cp)
                        elif st2 != "file":
                            reads.add(cp)
                for s in suffixes:
                    if (tail + s) not in names:
                        probes.add(base + s)
                        continue
                    cp = base + s
                    st2 = exists_c(cp)
                    if st2 is None:
                        probes.add(cp)
                    elif st2 != "file":
                        reads.add(cp)
            else:
                tail_key = tail.lower()
                if tail_key not in names:
                    probes.add(base)
                    init_pfx = base + sep + "__init__"
                    for s in suffixes:
                        probes.add(init_pfx + s)
                else:
                    state = exists_c(base)
                    if state is None:
                        probes.add(base)
                    elif state != "dir":
                        reads.add(base)
                    sub_names = dir_names(base) if state == "dir" else None
                    init_pfx = base + sep + "__init__"
                    for s in suffixes:
                        cp = init_pfx + s
                        if sub_names is not None and ("__init__" + s).lower() not in sub_names:
                            probes.add(cp)
                            continue
                        st2 = exists_c(cp)
                        if st2 is None:
                            probes.add(cp)
                        elif st2 != "file":
                            reads.add(cp)
                for s in suffixes:
                    if (tail + s).lower() not in names:
                        probes.add(base + s)
                        continue
                    cp = base + s
                    st2 = exists_c(cp)
                    if st2 is None:
                        probes.add(cp)
                    elif st2 != "file":
                        reads.add(cp)
        else:
            cands = [(base, "dir")]
            cands += [(base + sep + "__init__" + s, "file") for s in suffixes]
            cands += [(base + s, "file") for s in suffixes]
            for cp, want in cands:
                state = exists_c(cp)
                if state is None:
                    probes.add(cp)
                elif state != want:
                    # Exists but cannot serve this role today (e.g. a directory named
                    # x.py): hash it so a change of type is noticed.
                    reads.add(cp)

    # sys.path entries and every directory the path finder consulted.
    entries = set(c.sys_path_seen) | set(sys.path)
    try:
        entries |= set(k for k in sys.path_importer_cache.keys() if isinstance(k, str))
    except Exception:
        pass
    for e in entries:
        p = os.path.normpath(os.path.join(cwd, e)) if not os.path.isabs(e or ".") else os.path.normpath(e)
        k, ep = cl.classify(p)
        if k == cl.ROOT:
            if noise(ep):
                continue
            st = exists_c(ep)
            if st is None:
                probes.add(ep)
            elif st != "dir":
                reads.add(ep)
        elif k == cl.OUTSIDE:
            outside_paths_taint.append(p)
    for p in sorted(set(outside_paths_taint)):
        c.taint(f"sys.path-outside-root:{p}")

    # --- pytest's own inputs ---
    test_files = _test_files(c, session, config)
    inipath = getattr(config, "inipath", None)
    if inipath is None:
        c.taint("pytest:no-config-file")
    else:
        ini = os.path.normpath(str(inipath))
        k, ep = cl.classify(ini)
        reads.add(ep)
        if os.path.basename(ini) == "pyproject.toml" and not _has_pytest_table(ini):
            c.taint("pytest:pyproject-without-pytest-table")
        if k != cl.ROOT:
            c.taint(f"pytest:config-outside-root:{ini}")
    for name in ("pyproject.toml", "uv.lock", ".python-version"):
        p = os.path.join(root, name)
        if exists_c(p) == "file":
            reads.add(p)
    confcut = getattr(config.pluginmanager, "_confcutdir", None)
    confcut = real_c(str(confcut)) if confcut is not None else root
    if not _under(confcut, (root,)):
        c.taint(f"pytest:confcutdir-outside-root:{confcut}")
        confcut = root
    for tf in test_files:
        k, etf = cl.classify(tf)
        if k != cl.ROOT:
            continue
        modules.setdefault(etf, "test-file")
        for d in _dirs_between(os.path.dirname(etf), root):
            for name in INI_NAMES:
                p = os.path.join(d, name)
                st = exists_c(p)
                (probes if st is None else reads).add(p)
            p = os.path.join(d, "__init__.py")
            st = exists_c(p)
            (probes if st is None else reads).add(p)
            if _under(d, (confcut,)):
                p = os.path.join(d, "conftest.py")
                st = exists_c(p)
                if st is None:
                    probes.add(p)
                elif st == "file":
                    modules.setdefault(p, "conftest")
                else:
                    reads.add(p)

    # A read of something that no longer exists was a failed open(): a probe.
    for p in list(reads):
        if exists_c(p) is None:
            reads.discard(p)
            probes.add(p)
    for p in list(readdirs):
        if exists_c(p) is None:
            readdirs.discard(p)
            probes.add(p)
    for p in list(stats):
        if exists_c(p) is None:
            stats.discard(p)
            probes.add(p)
        elif p in reads or p in readdirs:
            stats.discard(p)  # a read or listing already covers the type

    # --- configuration taints ---
    _config_taints(c, config)
    early = _plugins_before_us(config)
    if early:
        # pytest imports `-p` plugins from addopts/PYTEST_ADDOPTS before the
        # command line's `-p vci_pytest`: what they read or imported then was
        # never seen.
        c.taint("pytest:plugin-imported-before-collector:" + ",".join(early))

    # --- env ---
    env = set(c.env)
    env.update(EXPLICIT_ENV)
    pp = os.environ.get("PYTHONPATH", "")  # collector is busy here: not recorded as a test read
    plugin_entry_real = real_c(PLUGIN_ENTRY)
    for e in [x for x in pp.split(os.pathsep) if x]:
        if real_c(e) != plugin_entry_real:
            c.taint(f"env:PYTHONPATH-entry:{e}")

    # --- result ---
    outcomes = list(c.items.values())
    n = len(outcomes)
    failed = sum(1 for o in outcomes if o == "failed") + c.collect_errors
    skipped = sum(1 for o in outcomes if o == "skipped")
    ran = sum(1 for o in outcomes if o == "passed")
    state = "passed" if (exitstatus == 0 and failed == 0 and ran > 0) else "failed"
    result = {
        "kind": "result",
        "state": state,
        "tests": n,
        "failed": failed,
        "skipped": skipped,
        "durationMs": int((time.perf_counter() - c.t0) * 1000),
        "deselected": c.deselected,
        "exitStatus": int(exitstatus),
    }

    if len(test_files) > 1:
        c.taint("pytest:multiple-test-files-in-process")
    if not test_files:
        c.taint("pytest:no-test-file")

    common_lines = [
        f'{{"kind":"module","path":{_enc_str(p)},"via":{_enc_str(modules[p])}}}' for p in sorted(modules)
    ]
    common_lines.extend(
        f'{{"kind":"external","name":{_enc_str(name)},"version":{_enc_str(ver)}}}'
        for name, ver in sorted(externals)
    )
    common_lines.extend(f'{{"kind":"read","path":{_enc_str(p)}}}' for p in sorted(reads))
    common_lines.extend(f'{{"kind":"probe","path":{_enc_str(p)}}}' for p in sorted(probes))
    common_lines.extend(f'{{"kind":"readdir","path":{_enc_str(p)}}}' for p in sorted(readdirs))
    common_lines.extend(f'{{"kind":"stat","path":{_enc_str(p)}}}' for p in sorted(stats))
    common_lines.extend(f'{{"kind":"write","path":{_enc_str(p)}}}' for p in sorted(writes))
    common_lines.extend(f'{{"kind":"env","key":{_enc_str(k)}}}' for k in sorted(env))

    written = []
    os.makedirs(c.out_dir, exist_ok=True)
    ids = []
    for tf in test_files or [None]:
        if tf is None:
            test_id = " ".join(str(a) for a in getattr(config, "args", [])) or "<none>"
        else:
            k, etf = cl.classify(tf)
            test_id = cl.rel(etf).replace(os.sep, "/") if k == cl.ROOT else tf
            if k != cl.ROOT:
                c.taint(f"pytest:test-file-outside-rootdir:{tf}")
        ids.append(test_id)
    global _PY_VER_CACHE, _PY_ARCH_CACHE
    encode = _JSON_ENCODE
    py_ver = _PY_VER_CACHE
    if py_ver is None:
        py_ver = platform.python_version()
        _PY_VER_CACHE = py_ver
    py_impl = sys.implementation.name
    pytest_ver = pytest.__version__
    py_arch = _PY_ARCH_CACHE
    if py_arch is None:
        py_arch = platform.machine()
        _PY_ARCH_CACHE = py_arch
    taint_lines = [f'{{"kind":"taint","reason":{_enc_str(r)}}}' for r in c.taints]
    result_line = encode(result)
    tail_lines = common_lines + taint_lines + [result_line]
    tail_body = "\n".join(tail_lines) + "\n"
    for test_id in ids:
        meta = {
            "v": 1,
            "kind": "meta",
            "testId": test_id,
            "adapter": "pytest",
            "python": py_ver,
            "implementation": py_impl,
            "pytest": pytest_ver,
            "root": root,
            "platform": sys.platform,
            "arch": py_arch,
            "collector": COLLECTOR,
        }
        name = _sha256(test_id.encode("utf-8")).hexdigest() + ".jsonl"
        dest = os.path.join(c.out_dir, name)
        tmp = dest + f".tmp{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(encode(meta) + "\n" + tail_body)
        os.replace(tmp, dest)
        written.append(dest)
    return written


def _plugins_before_us(config, include_builtin: bool = False) -> list:
    """Names of `-p` plugins (other than blocks, vci_pytest and, unless
    `include_builtin`, pytest's own built-in plugins) that may have been
    imported before us."""
    try:
        from _pytest.config import builtin_plugins
    except Exception:
        builtin_plugins = set()
    try:
        args = list(config.getini("addopts") or [])
    except Exception:
        args = []
    args += os.environ.get("PYTEST_ADDOPTS", "").split()
    try:
        inv = list(config.invocation_params.args)
    except Exception:
        return ["<unknown invocation>"]
    try:
        inv = inv[: inv.index("vci_pytest") + 1] if "vci_pytest" in inv else inv
    except ValueError:
        pass
    args += inv
    out = []
    for i, a in enumerate(args):
        a = str(a)
        name = None
        if a == "-p" and i + 1 < len(args):
            name = str(args[i + 1])
        elif a.startswith("-p") and len(a) > 2:
            name = a[2:]
        if (
            name
            and not name.startswith("no:")
            and name != "vci_pytest"
            and (include_builtin or name not in builtin_plugins)
        ):
            out.append(name)
    return out


def _has_pytest_table(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return False
    try:
        import tomllib  # 3.11+

        doc = tomllib.loads(data.decode("utf-8"))
        return isinstance(doc.get("tool", {}).get("pytest"), dict)
    except ImportError:
        return re.search(rb"^\s*\[\s*tool\s*\.\s*pytest", data, re.M) is not None
    except Exception:
        return False


def _test_files(c: Collector, session, config) -> list:
    files = set(c.item_files)
    inv = str(getattr(getattr(config, "invocation_params", None), "dir", "") or _o_getcwd())
    for a in getattr(config, "args", []) or []:
        a = str(a)
        part = a.split("::", 1)[0]
        if "::" in a:
            c.taint("pytest:partial-file-selection")
        p = os.path.normpath(os.path.join(inv, part))
        st = _exists(p)
        if st == "file":
            files.add(p)
        elif st == "dir":
            c.taint("pytest:directory-argument")
    if len(getattr(config, "args", []) or []) > 1:
        c.taint("pytest:multiple-arguments")
    # dedupe by real path
    by_real = {}
    for f in sorted(files):
        by_real.setdefault(os.path.realpath(f), f)
    return sorted(by_real.values())


def _config_taints(c: Collector, config):
    opt = config.option
    for attr, reason in (
        ("lf", "pytest:--lf"),
        ("last_failed", "pytest:--lf"),
        ("failedfirst", "pytest:--ff"),
        ("newfirst", "pytest:--nf"),
        ("stepwise", "pytest:--sw"),
        ("stepwise_skip", "pytest:--sw-skip"),
    ):
        if getattr(opt, attr, False):
            c.taint(reason)
    pm = config.pluginmanager
    xdist = False
    try:
        n = getattr(opt, "numprocesses", None)
        if n not in (None, 0, "0"):
            xdist = True
        if getattr(opt, "dist", "no") not in ("no", None):
            xdist = True
        if pm.hasplugin("dsession") or pm.hasplugin("xdist.looponfail"):
            xdist = True
        if hasattr(config, "workerinput"):
            xdist = True
    except Exception:
        pass
    if xdist:
        c.taint("pytest:xdist")
    # Random ordering plugins: tainted unless a seed was given explicitly.
    try:
        argv = list(config.invocation_params.args)
    except Exception:
        argv = []
    try:
        argv += list(config.getini("addopts") or [])
    except Exception:
        pass
    argv += os.environ.get("PYTEST_ADDOPTS", "").split()
    joined = " ".join(str(a) for a in argv)
    names = set()
    try:
        for name, plugin in pm.list_name_plugin():
            if plugin is not None:
                names.add(str(name))
                names.add(str(getattr(plugin, "__name__", "")))
    except Exception:
        pass
    if any("randomly" in n for n in names):
        if not re.search(r"--randomly-seed[= ]\d+", joined):
            c.taint("pytest:random-order(pytest-randomly)")
    if any("random_order" in n or "random-order" in n for n in names):
        bucket = getattr(opt, "random_order_bucket", None)
        enabled = getattr(opt, "random_order", False) or (bucket not in (None, "none"))
        if enabled and not re.search(r"--random-order-seed[= ]\d+", joined):
            c.taint("pytest:random-order(pytest-random-order)")
    if getattr(opt, "reruns", 0):
        c.taint("pytest:reruns")
