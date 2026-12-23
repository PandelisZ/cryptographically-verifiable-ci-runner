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

    def _norm_roots(paths):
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

    base_roots = _norm_roots([sys.base_prefix, sys.base_exec_prefix])
    venv_roots = ()
    venv_site_roots = ()
    if sys.prefix != sys.base_prefix or sys.exec_prefix != sys.base_exec_prefix:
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
        venv_site_roots = _norm_roots(site_cands)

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
            res = f"{pc_dir}{sep}" if s_isdir(pc_st.st_mode) else False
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
                        shipped = f"{pc_dir}{tail[:-3]}{pyc_sfx}"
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


if __name__ == "__main__":
    sys.exit(_main())
