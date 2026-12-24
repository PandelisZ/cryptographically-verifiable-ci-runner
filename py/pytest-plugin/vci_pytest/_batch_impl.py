"""Pytest launcher and fork-per-file batch coordinator.

Supports two modes:

* **Single-file mode** (``_batch.py --single <venv-bin> [pytest args...]``, all
  platforms): matches ``.venv/bin/pytest``'s ``sys.path[0]`` and ``sys.argv``,
  installs fail-closed read-only shipped-``.pyc`` lookup for stdlib and
  unmodified ``.venv/site-packages`` modules, and runs ``console_main()``
  in-process with zero extra ``sys.modules`` entries.
* **Fork-batch mode** (``_batch.py <config-file>``, Unix only): boots the
  Python interpreter, pytest's built-in plugin registry, and (when collecting)
  ``vci_pytest._collector`` + ``_DistIndex`` once before reading any project
  configuration, conftest files, entry-point plugins, or test modules, then
  freezes pre-fork GC generations and forks one isolated child process per test
  file, up to ``jobs`` in parallel.

Each child has its own address space, ``sys.modules``, ``sys.meta_path``, audit
hooks, ``os.environ``, and ``VCI_OUT`` directory, and activates ``vci_pytest``
at the exact ``-p vci_pytest`` point inside pytest while propagating the
recorded pre-fork ``sys.modules`` baseline, so per-file dependency collection
and test execution are strictly isolated with byte-for-byte parity against one
fresh pytest process per file.

Deliberately imports no extra stdlib modules beyond what CPython startup
already loads (``os``, ``stat``, ``sys``) in single-file mode, and nothing
beyond what pytest and ``vci_pytest._collector`` load before ``os.fork()`` in
fork-batch mode, so children observe the exact same initial ``sys.modules`` as
``.venv/bin/pytest``.

PYTEST_DONT_REWRITE
"""

import os
import stat as _stat
import sys


def _norm_roots(paths):
    sep = os.sep
    out = []
    seen = set()
    for p in paths:
        if not p:
            continue
        for q in (os.path.normpath(os.path.abspath(p)), os.path.realpath(p)):
            if q and q not in seen:
                seen.add(q)
                out.append(q if q.endswith(sep) else q + sep)
    return tuple(out)


def _discover_venv_site_roots():
    if sys.prefix == sys.base_prefix and sys.exec_prefix == sys.base_exec_prefix:
        return (), ()
    sep = os.sep
    venv_roots = _norm_roots([sys.prefix, sys.exec_prefix])
    site_cands = []
    for sp in sys.path:
        if not sp:
            continue
        asp = os.path.normpath(os.path.abspath(sp))
        if (asp + sep).startswith(venv_roots) and os.path.basename(asp) in (
            "site-packages",
            "dist-packages",
        ):
            site_cands.append(asp)
    site_mod = sys.modules.get("site")
    get_site = getattr(site_mod, "getsitepackages", None) if site_mod is not None else None
    if callable(get_site):
        try:
            for sp in get_site():
                if not sp:
                    continue
                asp = os.path.normpath(os.path.abspath(sp))
                if (asp + sep).startswith(venv_roots) and os.path.basename(asp) in (
                    "site-packages",
                    "dist-packages",
                ):
                    site_cands.append(asp)
        except Exception:
            pass
    return venv_roots, _norm_roots(site_cands)


_LAST_VENV_SITE_ROOTS = ()

# Hot stdlib modules imported by pytest + vci_pytest during cold empty-XDG runs
# that python-build-standalone does not ship precompiled `.pyc` files for.
# Encoded as one string literal so compiling `_batch.py` on warm runs pays 1
# AST constant node; missing paths on older Python versions skip on ENOENT.
_COLD_STDLIB_SPEC = (
    "typing.py pdb.py argparse.py subprocess.py difflib.py shutil.py ssl.py "
    "threading.py locale.py bdb.py platform.py socket.py tempfile.py uuid.py "
    "random.py pprint.py selectors.py base64.py gettext.py cmd.py heapq.py "
    "lzma.py code.py shlex.py bz2.py numbers.py signal.py bisect.py decimal.py "
    "datetime.py contextvars.py encodings/punycode.py "
    "zipfile/__init__.py zipfile/_path/__init__.py zipfile/_path/glob.py "
    "html/__init__.py html/entities.py logging/__init__.py "
    "asyncio/__init__.py asyncio/base_events.py asyncio/base_futures.py "
    "asyncio/base_subprocess.py asyncio/base_tasks.py asyncio/constants.py "
    "asyncio/coroutines.py asyncio/events.py asyncio/exceptions.py "
    "asyncio/format_helpers.py asyncio/futures.py asyncio/graph.py "
    "asyncio/locks.py asyncio/log.py asyncio/mixins.py asyncio/protocols.py "
    "asyncio/queues.py asyncio/runners.py asyncio/selector_events.py "
    "asyncio/sslproto.py asyncio/staggered.py asyncio/streams.py "
    "asyncio/subprocess.py asyncio/taskgroups.py asyncio/tasks.py "
    "asyncio/threads.py asyncio/timeouts.py asyncio/transports.py "
    "asyncio/trsock.py asyncio/unix_events.py "
    "xml/__init__.py xml/etree/__init__.py xml/etree/ElementPath.py "
    "xml/etree/ElementTree.py "
    "unittest/__init__.py unittest/case.py unittest/loader.py unittest/main.py "
    "unittest/result.py unittest/runner.py unittest/signals.py unittest/suite.py "
    "unittest/util.py "
    "importlib/_abc.py importlib/abc.py importlib/metadata/__init__.py "
    "importlib/metadata/_collections.py importlib/metadata/_functools.py "
    "importlib/metadata/_itertools.py importlib/metadata/_meta.py "
    "importlib/resources/__init__.py importlib/resources/_common.py "
    "importlib/resources/_functional.py importlib/resources/_itertools.py "
    "importlib/resources/abc.py importlib/resources/readers.py "
    "tomllib/__init__.py tomllib/_parser.py tomllib/_re.py "
    "concurrent/__init__.py concurrent/futures/__init__.py "
    "concurrent/futures/_base.py "
    "_pyrepl/__init__.py _pyrepl/_colorize.py _pyrepl/trace.py "
    "_pyrepl/types.py _pyrepl/utils.py "
    "json/__init__.py json/decoder.py json/encoder.py json/scanner.py "
    "compression/__init__.py compression/_common/__init__.py "
    "compression/_common/_streams.py compression/zstd/__init__.py "
    "compression/zstd/_zstdfile.py "
    "string/__init__.py sqlite3/__init__.py sqlite3/dbapi2.py "
    "re/__init__.py re/_casefix.py re/_compiler.py re/_constants.py re/_parser.py"
)

_COLD_VENV_PACKAGES = ("_pytest", "pytest", "pluggy", "iniconfig", "packaging")


def _precompile_cold_pycache(plugin_dir: str = "") -> int:
    """Parallel-precompile missing hot stdlib, plugin, and pytest-stack `.py`
    files into ``PYTHONPYCACHEPREFIX`` on cold-cache Unix runs.

    Fail-closed guarantees:
    * Never imports any extra module into ``sys.modules`` (pure `compile()` +
      `importlib._bootstrap_external._code_to_timestamp_pyc()`).
    * Writes strictly inside ``sys.pycache_prefix`` via atomic ``O_EXCL`` temp
      files + ``os.replace``; never touches the repo, ``.venv``, or stdlib.
    * Skips files that already have a valid shipped ``__pycache__/*.pyc`` or a
      cached ``PYTHONPYCACHEPREFIX`` ``.pyc``, and skips symlinks.
    * Warm runs return after ~3 ``lstat`` sentinel checks (~0.03 ms).
    """
    if (
        sys.dont_write_bytecode
        or not getattr(sys, "pycache_prefix", None)
        or not hasattr(os, "fork")
        or os.environ.get("VCI_PYTEST_PRECOMPILE") == "0"
    ):
        return 0
    ncpu = os.cpu_count() or 1
    if ncpu < 2:
        return 0

    imp_ext = sys.modules.get("importlib._bootstrap_external") or sys.modules.get(
        "_frozen_importlib_external"
    )
    if imp_ext is None:
        return 0
    cache_from_source = getattr(imp_ext, "cache_from_source", None)
    code_to_ts_pyc = getattr(imp_ext, "_code_to_timestamp_pyc", None)
    tag = getattr(sys.implementation, "cache_tag", None)
    if not callable(cache_from_source) or not callable(code_to_ts_pyc) or not tag:
        return 0

    os_file = getattr(os, "__file__", None)
    if not isinstance(os_file, str) or not os_file:
        return 0
    stdlib_dir = os.path.dirname(os.path.abspath(os_file))

    sep = os.sep
    pfx_norm = os.path.normpath(os.path.abspath(sys.pycache_prefix))
    pfx_sep = pfx_norm if pfx_norm.endswith(sep) else pfx_norm + sep
    opt = sys.flags.optimize
    opt_sfx = f".opt-{opt}" if opt else ""
    pyc_sfx = f".{tag}{opt_sfx}.pyc"
    lstat = os.lstat
    s_isreg = _stat.S_ISREG
    s_isdir = _stat.S_ISDIR

    def _has_shipped_pyc(src: str) -> bool:
        head, _, tail = src.rpartition(sep)
        if not head or not tail.endswith(".py"):
            return False
        try:
            return s_isreg(lstat(f"{head}{sep}__pycache__{sep}{tail[:-3]}{pyc_sfx}").st_mode)
        except OSError:
            return False

    def _has_cached_pyc(src: str) -> bool:
        try:
            return s_isreg(lstat(cache_from_source(src)).st_mode)
        except OSError:
            return False

    def _needs_compile(src: str, allow_shipped: bool) -> bool:
        return (not allow_shipped or not _has_shipped_pyc(src)) and not _has_cached_pyc(src)

    # Fast warm-cache sentinel check (~3 lstats when cache is already warm).
    need_stdlib = _needs_compile(
        stdlib_dir + sep + "typing.py", True
    ) or _needs_compile(stdlib_dir + sep + "pdb.py", True)

    plugin_vci_dir = ""
    need_plugin = False
    if plugin_dir:
        cand = os.path.join(os.path.normpath(os.path.abspath(plugin_dir)), "vci_pytest")
        coll = cand + sep + "_collector.py"
        try:
            if s_isreg(lstat(coll).st_mode):
                plugin_vci_dir = cand
                need_plugin = not _has_cached_pyc(coll)
        except OSError:
            pass

    venv_site_roots = _LAST_VENV_SITE_ROOTS or _discover_venv_site_roots()[1]
    venv_site_dirs = []
    need_venv = False
    for sp_sep in venv_site_roots:
        sp = sp_sep.rstrip(sep)
        if not sp:
            continue
        sentinel = sp + sep + "_pytest" + sep + "config" + sep + "__init__.py"
        try:
            if s_isreg(lstat(sentinel).st_mode):
                venv_site_dirs.append(sp)
                if _needs_compile(sentinel, True):
                    need_venv = True
                break
        except OSError:
            continue

    if not need_stdlib and not need_plugin and not need_venv:
        return 0

    todo = []
    seen_src = set()

    def _enqueue(src: str, allow_shipped: bool):
        if src in seen_src:
            return
        try:
            st = lstat(src)
        except OSError:
            return
        if not s_isreg(st.st_mode) or (allow_shipped and _has_shipped_pyc(src)):
            return
        try:
            cpath = os.path.normpath(cache_from_source(src))
        except Exception:
            return
        if not cpath.startswith(pfx_sep):
            return
        try:
            if s_isreg(lstat(cpath).st_mode):
                return
        except OSError:
            pass
        seen_src.add(src)
        todo.append((st.st_size, src, cpath, st.st_mtime))

    if need_stdlib:
        for rel in _COLD_STDLIB_SPEC.split():
            _enqueue(stdlib_dir + sep + rel, True)

    if need_plugin and plugin_vci_dir:
        for name in ("_collector.py", "__init__.py"):
            _enqueue(plugin_vci_dir + sep + name, False)

    if need_venv:
        for sp in venv_site_dirs:
            for pkg in _COLD_VENV_PACKAGES:
                root = sp + sep + pkg
                try:
                    rst = lstat(root)
                except OSError:
                    continue
                if s_isreg(rst.st_mode) and root.endswith(".py"):
                    _enqueue(root, True)
                    continue
                if not s_isdir(rst.st_mode):
                    continue
                stack = [root]
                while stack:
                    cur = stack.pop()
                    try:
                        entries = os.listdir(cur)
                    except OSError:
                        continue
                    for name in entries:
                        if name == "__pycache__":
                            continue
                        full = cur + sep + name
                        try:
                            est = lstat(full)
                        except OSError:
                            continue
                        mode = est.st_mode
                        if s_isdir(mode):
                            stack.append(full)
                        elif s_isreg(mode) and name.endswith(".py"):
                            _enqueue(full, True)

    if len(todo) < 4:
        return 0

    # Longest-Processing-Time bin packing by source byte size across up to 8 cores.
    nworkers = min(8, ncpu, len(todo))
    todo.sort(key=lambda item: item[0], reverse=True)
    buckets = [[] for _ in range(nworkers)]
    loads = [0] * nworkers
    for item in todo:
        bi = min(range(nworkers), key=loads.__getitem__)
        buckets[bi].append(item)
        loads[bi] += item[0]

    o_rdonly = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    o_wrexcl = os.O_WRONLY | os.O_CREAT | os.O_EXCL

    def _compile_bucket(items):
        pid = os.getpid()
        made_dirs = set()
        for sz, src, cpath, mtime in items:
            try:
                fd = os.open(src, o_rdonly)
                try:
                    raw = os.read(fd, sz + 1) if sz > 0 else b""
                    if sz > 0 and len(raw) != sz:
                        chunks = [raw]
                        while True:
                            more = os.read(fd, 65536)
                            if not more:
                                break
                            chunks.append(more)
                        raw = b"".join(chunks)
                finally:
                    os.close(fd)
                code = compile(raw, src, "exec", dont_inherit=True, optimize=opt)
                data = code_to_ts_pyc(code, int(mtime), len(raw))
                parent = os.path.dirname(cpath)
                if parent not in made_dirs:
                    os.makedirs(parent, exist_ok=True)
                    made_dirs.add(parent)
                tmp = f"{cpath}.vci.{pid}"
                tfd = os.open(tmp, o_wrexcl, 0o600)
                try:
                    view = memoryview(data)
                    off = 0
                    total = len(data)
                    while off < total:
                        off += os.write(tfd, view[off:])
                finally:
                    os.close(tfd)
                os.replace(tmp, cpath)
            except Exception:
                try:
                    os.unlink(f"{cpath}.vci.{pid}")
                except OSError:
                    pass

    sys.stdout.flush()
    sys.stderr.flush()
    pids = []
    for bi in range(1, nworkers):
        if not buckets[bi]:
            continue
        try:
            pid = os.fork()
        except OSError:
            _compile_bucket(buckets[bi])
            continue
        if pid == 0:
            try:
                _compile_bucket(buckets[bi])
            finally:
                os._exit(0)
        pids.append(pid)

    _compile_bucket(buckets[0])
    for pid in pids:
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    return len(todo)


def _install_readonly_shipped_pyc():
    """Let ``SourceFileLoader.get_code`` read valid precompiled ``__pycache__/*.pyc``
    files shipped alongside stdlib and ``.venv`` ``site-packages`` sources even
    when ``PYTHONPYCACHEPREFIX`` is set.

    Fail-closed guarantees:
    * Never mutates ``importlib._bootstrap_external.cache_from_source`` or
      writes into the repository, ``.venv``, or ``sys.base_prefix``.
    * Project/test/plugin ``.py`` files are never eligible and always use normal
      ``PYTHONPYCACHEPREFIX`` handling.
    * Rejects symlinks on the directory, ``.py`` source, ``__pycache__`` dir, or
      ``.pyc`` file, and verifies ``realpath(head)`` stays inside the eligible
      stdlib or ``.venv/site-packages`` root.
    * Uses CPython's native ``.pyc`` header validation (magic, flags,
      timestamp+size or source hash); any missing, stale, or corrupt shipped
      ``.pyc`` falls through to CPython's original ``get_code``, compiling from
      source into ``PYTHONPYCACHEPREFIX``.
    """
    py_pfx = getattr(sys, "pycache_prefix", None)
    if not py_pfx:
        return None
    imp_ext = sys.modules.get("importlib._bootstrap_external") or sys.modules.get(
        "_frozen_importlib_external"
    )
    if imp_ext is None:
        return None
    sfl = getattr(imp_ext, "SourceFileLoader", None)
    orig_get_code = getattr(sfl, "get_code", None)
    classify_pyc = getattr(imp_ext, "_classify_pyc", None)
    val_ts = getattr(imp_ext, "_validate_timestamp_pyc", None)
    val_hash = getattr(imp_ext, "_validate_hash_pyc", None)
    compile_bc = getattr(imp_ext, "_compile_bytecode", None)
    imp_mod = getattr(imp_ext, "_imp", None)
    tag = getattr(sys.implementation, "cache_tag", None)
    if (
        not all(
            callable(x)
            for x in (
                orig_get_code,
                classify_pyc,
                val_ts,
                val_hash,
                compile_bc,
            )
        )
        or imp_mod is None
        or not tag
    ):
        return None

    opt = sys.flags.optimize
    opt_sfx = f".opt-{opt}" if opt else ""
    pyc_sfx = f".{tag}{opt_sfx}.pyc"
    orig_lstat = os.lstat
    orig_open = os.open
    orig_read = os.read
    orig_close = os.close
    o_rdonly = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    s_isreg = _stat.S_ISREG
    s_isdir = _stat.S_ISDIR
    sep = os.sep
    collector_tls = [None]

    def _get_collector_tls():
        tls = collector_tls[0]
        if tls is None:
            cm = sys.modules.get("vci_pytest._collector")
            if cm is not None:
                tls = getattr(cm, "_tls", None)
                collector_tls[0] = tls
        return tls

    def _read_shipped_bytes(path: str, size: int) -> bytes:
        tls = _get_collector_tls()
        if tls is not None and not tls.busy:
            tls.busy = True
            try:
                fd = orig_open(path, o_rdonly)
            finally:
                tls.busy = False
        else:
            fd = orig_open(path, o_rdonly)
        try:
            if size <= 0:
                return b""
            buf = orig_read(fd, size + 1)
            if len(buf) == size:
                return buf
            if not buf:
                return b""
            chunks = [buf]
            while True:
                more = orig_read(fd, 65536)
                if not more:
                    break
                chunks.append(more)
            return chunks[0] if len(chunks) == 1 else b"".join(chunks)
        finally:
            orig_close(fd)

    global _LAST_VENV_SITE_ROOTS
    base_roots = _norm_roots([sys.base_prefix, sys.base_exec_prefix])
    venv_roots, venv_site_roots = _discover_venv_site_roots()
    _LAST_VENV_SITE_ROOTS = venv_site_roots

    pycache_dir_cache = {}

    def _realpath_quiet(p: str) -> str:
        tls = _get_collector_tls()
        if tls is not None and not tls.busy:
            tls.busy = True
            try:
                return os.path.realpath(p)
            finally:
                tls.busy = False
        return os.path.realpath(p)

    def _listdir_quiet(p: str):
        tls = _get_collector_tls()
        if tls is not None and not tls.busy:
            tls.busy = True
            try:
                return os.listdir(p)
            finally:
                tls.busy = False
        return os.listdir(p)

    def _pycache_dir_for(head: str):
        nh = os.path.normpath(head) if ".." in head else head
        head_sep = nh if nh.endswith(sep) else nh + sep
        if head_sep.startswith(base_roots) and not head_sep.startswith(venv_roots):
            rh = _realpath_quiet(nh)
            rh_sep = rh if rh.endswith(sep) else rh + sep
            in_root = rh_sep.startswith(base_roots) and not rh_sep.startswith(venv_roots)
        elif venv_site_roots and head_sep.startswith(venv_site_roots):
            rh = _realpath_quiet(nh)
            rh_sep = rh if rh.endswith(sep) else rh + sep
            in_root = rh_sep.startswith(venv_site_roots)
        else:
            in_root = False
        if not in_root:
            pycache_dir_cache[head] = False
            return False
        pc_dir = f"{nh}{sep}__pycache__" if not nh.endswith(sep) else f"{nh}__pycache__"
        try:
            pc_st = orig_lstat(pc_dir)
            if s_isdir(pc_st.st_mode):
                names = frozenset(_listdir_quiet(pc_dir))
                res = (f"{pc_dir}{sep}", names) if names else False
            else:
                res = False
        except OSError:
            res = False
        pycache_dir_cache[head] = res
        return res

    def _vci_get_code(self, fullname):
        if type(self) is sfl and sys.pycache_prefix:
            source_path = getattr(self, "path", None)
            if isinstance(source_path, str) and source_path.endswith(".py"):
                head, _, tail = source_path.rpartition(sep)
                if head:
                    pc_dir = pycache_dir_cache.get(head)
                    if pc_dir is None:
                        pc_dir = _pycache_dir_for(head)
                    if pc_dir:
                        pyc_name = f"{tail[:-3]}{pyc_sfx}"
                        if pyc_name in pc_dir[1]:
                            shipped = f"{pc_dir[0]}{pyc_name}"
                            try:
                                pyc_st = orig_lstat(shipped)
                                if s_isreg(pyc_st.st_mode):
                                    src_st = orig_lstat(source_path)
                                    if s_isreg(src_st.st_mode):
                                        data = _read_shipped_bytes(shipped, pyc_st.st_size)
                                        exc_details = {"name": fullname, "path": shipped}
                                        flags = classify_pyc(data, fullname, exc_details)
                                        bytes_data = memoryview(data)[16:]
                                        if flags & 0b1:
                                            check_src = flags & 0b10
                                            if imp_mod.check_hash_based_pycs != "never" and (
                                                check_src
                                                or imp_mod.check_hash_based_pycs == "always"
                                            ):
                                                src_bytes = self.get_data(source_path)
                                                src_hash = imp_mod.source_hash(
                                                    imp_mod.pyc_magic_number_token, src_bytes
                                                )
                                                val_hash(data, src_hash, fullname, exc_details)
                                        else:
                                            val_ts(
                                                data,
                                                int(src_st.st_mtime),
                                                src_st.st_size,
                                                fullname,
                                                exc_details,
                                            )
                                        return compile_bc(
                                            bytes_data,
                                            name=fullname,
                                            bytecode_path=shipped,
                                            source_path=source_path,
                                        )
                            except (ImportError, EOFError, OSError):
                                pass
        return orig_get_code(self, fullname)

    sfl.get_code = _vci_get_code

    def _restore():
        sfl.get_code = orig_get_code

    return _restore


def _has_plugin_exclusion(args) -> bool:
    if not args:
        return False
    it = iter(args)
    for a in it:
        s = str(a)
        if s == "-p":
            nxt = next(it, "")
            if str(nxt).startswith("no:"):
                return True
        elif s.startswith("-pno:"):
            return True
    return False


def _run_single(venv_bin: str, pytest_args: list) -> int:
    if not venv_bin:
        venv_bin = os.path.dirname(os.path.abspath(sys.executable))

    # Match `.venv/bin/pytest` sys.path[0] before importing pytest.
    script_dir = sys.path[0] if sys.path else ""
    if sys.path:
        sys.path[0] = venv_bin
    else:
        sys.path.insert(0, venv_bin)
    if script_dir and script_dir != venv_bin:
        sys.path_importer_cache.pop(script_dir, None)

    pytest_exe = os.path.join(venv_bin, "pytest.exe" if os.name == "nt" else "pytest")
    restore_pyc = _install_readonly_shipped_pyc()
    try:
        plugin_dir = os.environ.get("PYTHONPATH", "") if "-p" in pytest_args else ""
        if plugin_dir and os.pathsep in plugin_dir:
            plugin_dir = plugin_dir.split(os.pathsep, 1)[0]
        _precompile_cold_pycache(plugin_dir=plugin_dir)

        import _pytest.config as _pytest_config

        console_main = getattr(_pytest_config, "_console_main", None)
        if console_main is None:
            from pytest import console_main  # type: ignore[assignment]

        sys.argv = [pytest_exe, *pytest_args]
        rc = console_main()
        return int(rc) if isinstance(rc, int) else 0
    finally:
        if restore_pyc is not None:
            restore_pyc()


def _main() -> int:
    if len(sys.argv) >= 3 and sys.argv[1] == "--single":
        return _run_single(sys.argv[2], sys.argv[3:])

    if len(sys.argv) != 2:
        sys.stderr.write("usage: _batch.py <config-file> | _batch.py --single <venv-bin> [args...]\n")
        return 2

    import gc
    import importlib

    cfg_path = sys.argv[1]
    with open(cfg_path, "r", encoding="utf-8") as f:
        lines = [line.rstrip("\r\n") for line in f]
    if len(lines) < 5:
        sys.stderr.write("vci pytest batch: malformed config\n")
        return 2

    venv_bin = lines[0]
    out_dir = lines[1]
    log_dir = lines[2]
    jobs = max(1, int(lines[3]))
    files = lines[4:]

    # Match `.venv/bin/pytest` sys.path[0] before importing pytest.
    script_dir = sys.path[0] if sys.path else ""
    if sys.path:
        sys.path[0] = venv_bin
    else:
        sys.path.insert(0, venv_bin)
    if script_dir and script_dir != venv_bin:
        sys.path_importer_cache.pop(script_dir, None)

    pytest_exe = os.path.join(venv_bin, "pytest")

    restore_pyc = _install_readonly_shipped_pyc()

    # Preload `.venv/bin/pytest` + `get_config()` (built-in plugins only,
    # before reading pyproject.toml, addopts, pythonpath, plugins, or tests).
    try:
        plugin_dir = os.environ.get("PYTHONPATH", "") if out_dir else ""
        if plugin_dir and os.pathsep in plugin_dir:
            plugin_dir = plugin_dir.split(os.pathsep, 1)[0]
        _precompile_cold_pycache(plugin_dir=plugin_dir)

        import _pytest.config as _pytest_config

        console_main = getattr(_pytest_config, "_console_main", None)
        if console_main is None:
            from pytest import console_main  # type: ignore[assignment]

        pre_config = None
        pre_prog = None
        orig_get_config = getattr(_pytest_config, "get_config", None)
        inv_params_cls = getattr(
            getattr(_pytest_config, "Config", None), "InvocationParams", None
        )
        pathlib_mod = sys.modules.get("pathlib")
        path_cls = getattr(pathlib_mod, "Path", None) if pathlib_mod is not None else None
        if callable(orig_get_config) and inv_params_cls is not None and path_cls is not None:
            try:
                get_prog = getattr(_pytest_config, "_get_prog_name", None)
                pre_prog = (
                    get_prog([pytest_exe])
                    if callable(get_prog)
                    else os.path.basename(pytest_exe)
                )
                pre_config = orig_get_config(prog=pre_prog)
            except Exception:
                pre_config = None
        if pre_config is None:
            for spec in getattr(_pytest_config, "default_plugins", ()):
                if isinstance(spec, str) and not spec.startswith("no:"):
                    mod = spec if "." in spec else "_pytest." + spec
                    try:
                        importlib.import_module(mod)
                    except Exception:
                        pass

        collect = bool(out_dir)
        if collect:
            # Warm `vci_pytest._collector` and `_DistIndex` once before fork while
            # recording the exact pre-fork module delta so each child's `own_modules`
            # matches a fresh `-p vci_pytest` process byte-for-byte.
            os.environ.pop("VCI_OUT", None)
            before_vci = frozenset(sys.modules)
            try:
                import vci_pytest._collector as _collector

                _collector._set_prewarm_own(
                    frozenset(
                        n for n in set(sys.modules) - before_vci if isinstance(n, str)
                    )
                )
                _collector._prewarm_batch(root=os.path.realpath(os.getcwd()))
            except Exception:
                pass

        if hasattr(gc, "freeze"):
            gc.freeze()

        active = {}
        results = {}
        idx = 0

        sys.stdout.flush()
        sys.stderr.flush()

        def spawn(i: int, tf: str) -> int:
            log_path = os.path.join(log_dir, f"{i}.log")
            child_out = os.path.join(out_dir, f"u{i}") if collect else ""
            if collect:
                os.makedirs(child_out, exist_ok=True)
            pid = os.fork()
            if pid == 0:
                code = 1
                try:
                    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    os.dup2(fd, 1)
                    os.dup2(fd, 2)
                    if fd > 2:
                        os.close(fd)
                    if pre_config is not None:
                        def _once_get_config(args=None, plugins=None, *, prog=None):
                            _pytest_config.get_config = orig_get_config
                            if (
                                plugins
                                or prog != pre_prog
                                or _has_plugin_exclusion(args)
                            ):
                                return orig_get_config(args=args, plugins=plugins, prog=prog)
                            pre_config.invocation_params = inv_params_cls(
                                args=args or (),
                                plugins=plugins,
                                dir=path_cls.cwd(),
                            )
                            return pre_config

                        _pytest_config.get_config = _once_get_config
                    if collect:
                        sys.modules.pop("vci_pytest", None)
                        os.environ["VCI_OUT"] = child_out
                        sys.argv = [pytest_exe, "-p", "vci_pytest", tf]
                    else:
                        os.environ.pop("VCI_OUT", None)
                        sys.argv = [pytest_exe, tf]
                    rc = console_main()
                    code = int(rc) if isinstance(rc, int) else 0
                except SystemExit as e:
                    if e.code is None:
                        code = 0
                    elif isinstance(e.code, int):
                        code = e.code
                    else:
                        try:
                            sys.stderr.write(f"{e.code}\n")
                        except Exception:
                            pass
                        code = 1
                except BaseException as e:
                    try:
                        sys.stderr.write(f"vci pytest batch child error: {e}\n")
                    except Exception:
                        pass
                    code = 1
                finally:
                    try:
                        sys.stdout.flush()
                        sys.stderr.flush()
                    except Exception:
                        pass
                    os._exit(code)
            return pid

        while idx < len(files) or active:
            while idx < len(files) and len(active) < jobs:
                pid = spawn(idx, files[idx])
                active[pid] = idx
                idx += 1
            pid, status = os.waitpid(-1, 0)
            i = active.pop(pid)
            if os.WIFEXITED(status):
                results[i] = str(os.WEXITSTATUS(status))
            else:
                results[i] = "signal"

        res_path = os.path.join(log_dir, "results.tsv")
        tmp_path = f"{res_path}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as f:
            for i in range(len(files)):
                f.write(f"{i}\t{results[i]}\n")
        os.replace(tmp_path, res_path)
        return 0
    finally:
        if restore_pyc is not None:
            restore_pyc()


def _fast_exit(code: int, *, run_atexit: bool) -> None:
    """Exit via ``os._exit`` after running registered atexit hooks and
    flushing stdio, skipping CPython's expensive interpreter module teardown
    once pytest / fork-batch has finished and flushed its outputs.

    Falls back cleanly to normal ``sys.exit`` when disabled via
    ``VCI_PYTEST_FAST_EXIT=0``, when a tracer/profiler is active, or when any
    non-daemon background thread is still alive.
    """
    if os.environ.get("VCI_PYTEST_FAST_EXIT") == "0":
        return
    if sys.gettrace() is not None or sys.getprofile() is not None:
        return
    if run_atexit:
        ae = sys.modules.get("atexit")
        if ae is not None and hasattr(ae, "_run_exitfuncs"):
            try:
                ae._run_exitfuncs()
            except BaseException:
                return
    th = sys.modules.get("threading")
    if th is not None:
        try:
            main_t = th.main_thread()
            if any(t.is_alive() and not t.daemon and t is not main_t for t in th.enumerate()):
                return
        except Exception:
            return
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            try:
                stream.flush()
            except Exception:
                pass
    os._exit(code)


if __name__ == "__main__":
    _is_single = len(sys.argv) >= 3 and sys.argv[1] == "--single"
    try:
        _code = _main()
    except SystemExit as _e:
        if _e.code is None:
            _code = 0
        elif isinstance(_e.code, int):
            _code = _e.code
        else:
            try:
                sys.stderr.write(f"{_e.code}\n")
            except Exception:
                pass
            _code = 1
    _fast_exit(_code, run_atexit=_is_single)
    sys.exit(_code)
