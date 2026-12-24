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


def _load_batch_impl():
    if _os.sep == "/" and __file__.startswith("/"):
        impl = __file__.rsplit("/", 1)[0] + "/_batch_impl.py"
    else:
        impl = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "_batch_impl.py")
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


exec(_load_batch_impl(), globals())
