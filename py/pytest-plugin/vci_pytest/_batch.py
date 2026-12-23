"""Fork-per-file pytest batch coordinator (Unix only).

Boots the Python interpreter, pytest's built-in plugin registry, and (when
collecting) ``vci_pytest._collector`` + ``_DistIndex`` once before reading any
project configuration, conftest files, entry-point plugins, or test modules,
then freezes pre-fork GC generations and forks one isolated child process per
test file, up to ``jobs`` in parallel.

Each child has its own address space, ``sys.modules``, ``sys.meta_path``, audit
hooks, ``os.environ``, and ``VCI_OUT`` directory, and activates ``vci_pytest``
at the exact ``-p vci_pytest`` point inside pytest while propagating the
recorded pre-fork ``sys.modules`` baseline, so per-file dependency collection
and test execution are strictly isolated with byte-for-byte parity against one
fresh pytest process per file.

Deliberately imports no extra stdlib modules beyond what pytest and
``vci_pytest._collector`` already load before ``os.fork()`` so children observe
the exact same initial ``sys.modules`` as ``.venv/bin/pytest``.

PYTEST_DONT_REWRITE
"""

import gc
import importlib
import os
import sys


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


def _main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write("usage: _batch.py <config-file>\n")
        return 2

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

    # On a cold `PYTHONPYCACHEPREFIX`, CPython normally ignores its own
    # precompiled stdlib `__pycache__/*.pyc` files and recompiles ~160 stdlib
    # modules from source (~450-500 ms). While warming the parent pre-fork, let
    # stdlib reads hit existing shipped `.pyc` files read-only and restore the
    # original `cache_from_source` before `os.fork()` so children see an
    # unmodified importlib.
    _imp_ext = None
    _orig_cfs = None
    _py_pfx = getattr(sys, "pycache_prefix", None)
    if _py_pfx and sys.base_prefix and sys.prefix != sys.base_prefix:
        _imp_ext = sys.modules.get("importlib._bootstrap_external")
        _orig_cfs = getattr(_imp_ext, "cache_from_source", None)
        _tag = getattr(sys.implementation, "cache_tag", None)
        if callable(_orig_cfs) and _tag:
            _base_roots = tuple(
                p if p.endswith(os.sep) else p + os.sep
                for p in {
                    sys.base_prefix,
                    sys.base_exec_prefix,
                    os.path.realpath(sys.base_prefix),
                    os.path.realpath(sys.base_exec_prefix),
                }
                if p
            )
            _venv_roots = tuple(
                p if p.endswith(os.sep) else p + os.sep
                for p in {
                    sys.prefix,
                    sys.exec_prefix,
                    os.path.realpath(sys.prefix),
                    os.path.realpath(sys.exec_prefix),
                }
                if p
            )

            def _vci_stdlib_cfs(path, debug_override=None, *, optimization=None):
                if debug_override is None and optimization is None:
                    s = os.fspath(path)
                    if (
                        isinstance(s, str)
                        and s.endswith(".py")
                        and s.startswith(_base_roots)
                        and not s.startswith(_venv_roots)
                    ):
                        head, tail = os.path.split(s)
                        shipped = os.path.join(
                            head, "__pycache__", f"{tail[:-3]}.{_tag}.pyc"
                        )
                        if os.path.isfile(shipped):
                            return shipped
                return _orig_cfs(
                    path, debug_override=debug_override, optimization=optimization
                )

            _imp_ext.cache_from_source = _vci_stdlib_cfs
        else:
            _imp_ext = None
            _orig_cfs = None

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
    finally:
        if _imp_ext is not None and _orig_cfs is not None:
            _imp_ext.cache_from_source = _orig_cfs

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


if __name__ == "__main__":
    sys.exit(_main())
