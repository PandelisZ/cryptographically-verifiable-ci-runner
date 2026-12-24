"""Bytecode-cached entrypoint for ``vci_pytest._batch``.

CPython never reads or writes ``.pyc`` files for a script executed directly as
``__main__``. Keeping this entrypoint tiny and loading ``_batch_impl.py`` from
its timestamp-validated bytecode inside ``PYTHONPYCACHEPREFIX`` avoids
re-parsing and compiling the ~33 KB launcher on every warm run while keeping
every call-stack frame inside ``vci_pytest`` (no ``<string>`` frame) and
adding zero extra ``sys.modules`` entries.

PYTEST_DONT_REWRITE
"""

import _frozen_importlib_external as _imp_ext
import marshal as _marshal
import os as _os
import sys as _sys


def _pkg_dir():
    if _os.sep == "/" and __file__.startswith("/"):
        return __file__.rsplit("/", 1)[0]
    return _os.path.dirname(_os.path.abspath(__file__))


def _compile_file_to_pyc(src: str) -> None:
    cp = _imp_ext.cache_from_source(src)
    try:
        _os.lstat(cp)
        return
    except OSError:
        pass
    st = _os.stat(src)
    with open(src, "rb") as f:
        data = f.read()
    code = compile(data, src, "exec", dont_inherit=True)
    _os.makedirs(_os.path.dirname(cp), exist_ok=True)
    _imp_ext._write_atomic(
        cp,
        _imp_ext._code_to_timestamp_pyc(code, int(st.st_mtime), st.st_size & 0xFFFFFFFF),
        0o644,
    )


def _precompile_plugin_bg(pkg_dir: str) -> None:
    """Overlap cold ``_collector.py`` / ``__init__.py`` compilation with
    ``_batch_impl`` + ``pytest`` startup using a double-forked helper so the
    batch parent's ``os.waitpid(-1, 0)`` loop never sees an unknown child."""
    if (
        _os.name != "posix"
        or not _sys.pycache_prefix
        or _sys.dont_write_bytecode
        or not hasattr(_os, "fork")
        or _os.environ.get("VCI_PYTEST_PRECOMPILE") == "0"
    ):
        return
    targets = (
        _os.path.join(pkg_dir, "_collector.py"),
        _os.path.join(pkg_dir, "__init__.py"),
    )
    missing = []
    for src in targets:
        try:
            _os.lstat(_imp_ext.cache_from_source(src))
        except OSError:
            missing.append(src)
    if not missing:
        return
    try:
        pid = _os.fork()
    except OSError:
        return
    if pid == 0:
        try:
            pid2 = _os.fork()
            if pid2 == 0:
                for src in missing:
                    try:
                        _compile_file_to_pyc(src)
                    except Exception:
                        pass
                _os._exit(0)
        except Exception:
            pass
        _os._exit(0)
    try:
        _os.waitpid(pid, 0)
    except OSError:
        pass


def _skip_vci_assertion_rewrite() -> None:
    """Skip pytest's AST assertion-rewriter for ``vci_pytest`` (already marked
    ``PYTEST_DONT_REWRITE``) so single-unit runs load ``_collector.py`` straight
    from ``PYTHONPYCACHEPREFIX`` via CPython's ``SourceFileLoader`` instead of
    re-parsing its AST on every cold cache."""
    try:
        import _pytest.assertion.rewrite as _rw

        hook_cls = getattr(_rw, "AssertionRewritingHook", None)
        orig = getattr(hook_cls, "mark_rewrite", None)
        if not callable(orig) or getattr(orig, "_vci_filtered", False):
            return

        def _filtered_mark_rewrite(self, *names):
            filtered = tuple(
                n for n in names if n != "vci_pytest" and not n.startswith("vci_pytest.")
            )
            if filtered:
                return orig(self, *filtered)
            return None

        _filtered_mark_rewrite._vci_filtered = True  # type: ignore[attr-defined]
        hook_cls.mark_rewrite = _filtered_mark_rewrite
    except Exception:
        pass


def _load_batch_impl(pkg_dir: str):
    impl = pkg_dir + "/_batch_impl.py" if _os.sep == "/" and pkg_dir.startswith("/") else _os.path.join(pkg_dir, "_batch_impl.py")
    code = None
    if _sys.pycache_prefix:
        try:
            cp = _imp_ext.cache_from_source(impl)
            st = _os.stat(impl)
            with open(cp, "rb") as f:
                data = f.read()
            if _imp_ext._classify_pyc(data, __name__, {}) == 0:
                _imp_ext._validate_timestamp_pyc(
                    data, int(st.st_mtime), st.st_size & 0xFFFFFFFF, __name__, cp
                )
                code = _marshal.loads(memoryview(data)[16:])
        except Exception:
            pass
    if code is None:
        with open(impl, "rb") as f:
            src = f.read()
        code = compile(src, impl, "exec", dont_inherit=True)
        if _sys.pycache_prefix and not _sys.dont_write_bytecode:
            try:
                st = _os.stat(impl)
                cp = _imp_ext.cache_from_source(impl)
                _os.makedirs(_os.path.dirname(cp), exist_ok=True)
                _imp_ext._write_atomic(
                    cp,
                    _imp_ext._code_to_timestamp_pyc(
                        code, int(st.st_mtime), st.st_size & 0xFFFFFFFF
                    ),
                    0o644,
                )
            except Exception:
                pass
    return code


def _run_entry() -> None:
    pkg_dir = _pkg_dir()
    if __name__ == "__main__":
        _precompile_plugin_bg(pkg_dir)
    code = _load_batch_impl(pkg_dir)
    is_single_vci = (
        __name__ == "__main__"
        and len(_sys.argv) >= 3
        and _sys.argv[1] == "--single"
        and bool(_os.environ.get("VCI_OUT"))
        and "-p" in _sys.argv[3:]
        and not any("no:assertion" in a for a in _sys.argv[3:])
        and "no:assertion" not in _os.environ.get("PYTEST_ADDOPTS", "")
    )
    if not is_single_vci:
        exec(code, globals())
        return
    ns = {
        "__name__": "_vci_batch_impl",
        "__file__": __file__,
        "__package__": __package__,
        "__spec__": __spec__,
    }
    exec(code, ns)
    orig_pre = ns.get("_precompile_cold_pycache")
    if callable(orig_pre):

        def _pre_and_skip_rewrite(*args, **kwargs):
            try:
                return orig_pre(*args, **kwargs)
            finally:
                _skip_vci_assertion_rewrite()

        ns["_precompile_cold_pycache"] = _pre_and_skip_rewrite
    else:
        _skip_vci_assertion_rewrite()
    try:
        rc = ns["_main"]()
    except SystemExit as e:
        if e.code is None:
            rc = 0
        elif isinstance(e.code, int):
            rc = e.code
        else:
            try:
                _sys.stderr.write(f"{e.code}\n")
            except Exception:
                pass
            rc = 1
    fast_exit = ns.get("_fast_exit")
    if callable(fast_exit):
        fast_exit(rc, run_atexit=True)
    _sys.exit(rc)


_run_entry()
