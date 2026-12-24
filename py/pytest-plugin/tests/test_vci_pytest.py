"""End-to-end tests: run the fixture project through the plugin in subprocesses.

Run from the repository root:

    uv run --project fixtures/pytest-abcd pytest py/pytest-plugin/tests
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
PLUGIN_DIR = REPO / "py" / "pytest-plugin"
# VCI_FIXTURE_DIR lets the suite run against a copy of the fixture synced with another Python.
FIXTURE = Path(os.environ.get("VCI_FIXTURE_DIR") or REPO / "fixtures" / "pytest-abcd").resolve()
VENV_BIN = FIXTURE / ".venv" / ("Scripts" if os.name == "nt" else "bin")


@dataclass
class Records:
    meta: dict
    raw: list
    modules: set = field(default_factory=set)
    reads: set = field(default_factory=set)
    probes: set = field(default_factory=set)
    readdirs: set = field(default_factory=set)
    stats: set = field(default_factory=set)
    writes: set = field(default_factory=set)
    env: set = field(default_factory=set)
    externals: set = field(default_factory=set)
    taints: list = field(default_factory=list)
    result: dict | None = None

    @property
    def root(self) -> Path:
        return Path(self.meta["root"])

    def rel(self, kind: str) -> set:
        """Paths of one kind, relative to the root ('/'-separated); outside paths stay absolute."""
        out = set()
        for p in getattr(self, kind):
            pp = Path(p)
            try:
                out.add(pp.relative_to(self.root).as_posix())
            except ValueError:
                out.add(p)
        return out

    def all_paths(self) -> set:
        return self.modules | self.reads | self.probes | self.readdirs | self.stats | self.writes


def load(out: Path) -> dict:
    res = {}
    for f in sorted(out.glob("*.jsonl")):
        lines = [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
        assert lines[0]["kind"] == "meta", lines[0]
        assert lines[-1]["kind"] == "result", lines[-1]
        r = Records(meta=lines[0], raw=lines)
        for rec in lines[1:]:
            k = rec["kind"]
            if k == "module":
                r.modules.add(rec["path"])
            elif k in ("read", "probe", "readdir", "write", "stat"):
                getattr(r, k + "s").add(rec["path"])
            elif k == "env":
                r.env.add(rec["key"])
            elif k == "external":
                r.externals.add((rec["name"], rec["version"]))
            elif k == "taint":
                r.taints.append(rec["reason"])
            elif k == "result":
                r.result = rec
            else:
                raise AssertionError(f"unexpected record kind {k}: {rec}")
        # file name must be sha256(testId)
        assert f.stem == hashlib.sha256(r.meta["testId"].encode()).hexdigest()
        res[r.meta["testId"]] = r
    return res


def child_env(out: Path, temproot: Path) -> dict:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PYTEST_", "VCI_", "UV_")) and k not in ("VIRTUAL_ENV", "PYTHONPATH")
    }
    env["PYTHONPATH"] = str(PLUGIN_DIR)
    env["VCI_OUT"] = str(out)
    env["PYTEST_DEBUG_TEMPROOT"] = str(temproot)
    return env


def run(cwd: Path, args: list, out: Path, temproot: Path, via_uv: bool = False):
    temproot.mkdir(parents=True, exist_ok=True)
    if via_uv:
        cmd = ["uv", "run", "--locked", "pytest", "-p", "vci_pytest", *args]
    else:
        # Temp copies reuse the fixture's venv (a venv outside the project root).
        cmd = [str(VENV_BIN / "pytest"), "-p", "vci_pytest", *args]
    p = subprocess.run(cmd, cwd=cwd, env=child_env(out, temproot), capture_output=True, text=True, timeout=120)
    return p


# --------------------------------------------------------------------------- A-D


@pytest.fixture(scope="session")
def abcd(tmp_path_factory):
    """Run each fixture test file in its own process, exactly like the Rust adapter will."""
    base = tmp_path_factory.mktemp("abcd")
    results = {}
    for name in ("a", "b", "c", "d"):
        out = base / f"out-{name}"
        p = run(FIXTURE, [f"tests/test_{name}.py"], out, base / "temproot", via_uv=True)
        assert p.returncode == 0, p.stdout + p.stderr
        recs = load(out)
        assert list(recs) == [f"tests/test_{name}.py"], recs.keys()
        results[name] = recs[f"tests/test_{name}.py"]
    return results


def test_meta(abcd):
    import platform

    m = abcd["a"].meta
    assert m["v"] == 1 and m["adapter"] == "pytest"
    assert m["root"] == os.path.realpath(FIXTURE)
    assert m["pytest"] == pytest.__version__
    assert m["python"] == platform.python_version()
    assert m["implementation"] == sys.implementation.name
    assert m["platform"] == sys.platform
    assert m["arch"] == platform.machine()


def test_abcd_pass_untainted_and_inside_root(abcd):
    for name, r in abcd.items():
        assert r.taints == [], (name, r.taints)
        assert r.result["state"] == "passed" and r.result["tests"] == 1 and r.result["failed"] == 0
        root = str(r.root) + os.sep
        outside = {p for p in r.all_paths() if not p.startswith(root)}
        assert outside == set(), (name, outside)  # the Rust side rejects anything outside the root
        assert "*" not in r.env


def test_b_reads_fixture(abcd):
    b = abcd["b"]
    assert "fixtures/b.json" in b.rel("reads")
    assert "src/b.py" in b.rel("modules")


def test_c_computed_import(abcd):
    c = abcd["c"]
    assert {"src/c.py", "src/pkg/__init__.py", "src/pkg/impl_x.py"} <= c.rel("modules")
    # a sibling implementation that does not exist yet is a recorded probe of the import lookup
    assert "src/pkg/impl_x/__init__.py" in c.rel("probes")


def test_d_external_exact_version(abcd):
    lock = (FIXTURE / "uv.lock").read_text()
    i = lock.index('name = "idna"')
    version = lock[i:].split('version = "', 1)[1].split('"', 1)[0]
    assert ("idna", version) in abcd["d"].externals
    assert "src/d.py" in abcd["d"].rel("modules")


def test_no_cross_contamination(abcd):
    a = abcd["a"]
    paths = {Path(p).relative_to(a.root).as_posix() for p in a.modules | a.reads}
    assert "fixtures/b.json" not in paths
    assert not any(p.startswith("src/pkg/") for p in paths)
    assert not {"src/b.py", "src/c.py", "src/d.py"} & paths
    assert not any(n == "idna" for n, _ in a.externals)
    assert "fixtures/b.json" not in abcd["c"].rel("reads") | abcd["d"].rel("reads")
    assert "src/pkg/impl_x.py" not in abcd["b"].rel("modules") | abcd["d"].rel("modules")


def test_conftest_and_config_inputs_everywhere(abcd):
    for name, r in abcd.items():
        assert "tests/conftest.py" in r.rel("modules"), name
        assert f"tests/test_{name}.py" in r.rel("modules"), name
        assert {"pyproject.toml", "uv.lock"} <= r.rel("reads"), name
        # pytest's own lookups: a conftest.py / pytest.ini / __init__.py appearing later changes collection
        assert {"conftest.py", "pytest.ini", "tests/__init__.py", "tests/pytest.ini"} <= r.rel("probes"), name
        assert "PYTEST_ADDOPTS" in r.env


# --------------------------------------------------------------------------- temp copy

EXTRA_FILES = {
    "data/pathlib.txt": "p\n",
    "data/io.txt": "i\n",
    "data/bound.txt": "b\n",
    "data/module_level.txt": "m\n",
    "data/config.json": '{"k": 1}\n',
    "data/fd.txt": "fd\n",
    "src/helper_cfg.py": """
        import json
        from pathlib import Path

        # read at import time, i.e. during collection
        CONFIG = json.loads((Path(__file__).resolve().parent.parent / "data" / "config.json").read_text())
    """,
    "tests/test_subprocess.py": """
        import subprocess, sys

        def test_spawn():
            subprocess.run([sys.executable, "-c", "pass"], check=True)
    """,
    "tests/test_socket.py": """
        import socket

        def test_socket():
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            cli = socket.create_connection(srv.getsockname())
            cli.close()
            srv.close()
    """,
    "tests/test_probe.py": """
        import os
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_missing():
            assert not os.path.exists(ROOT / "does-not-exist.txt")
            assert not (ROOT / "missing-dir" / "x.json").is_file()
            try:
                import optional_helper  # noqa: F401
            except ImportError:
                pass
    """,
    "tests/test_listdir.py": """
        import os
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_listdir():
            assert "b.json" in os.listdir(ROOT / "fixtures")
            assert sorted(p.name for p in (ROOT / "data").glob("*.json")) == ["config.json"]
    """,
    "tests/test_env.py": """
        import os

        def test_env():
            os.environ.get("FOO")
            os.getenv("BAR_GETENV")
            "BAZ_CONTAINS" in os.environ
            try:
                os.environ["QUX_ITEM"]
            except KeyError:
                pass
    """,
    "tests/test_env_iter.py": """
        import os

        def test_env_iter():
            assert isinstance(dict(os.environ), dict)
    """,
    "tests/test_reads.py": """
        import io
        import os
        from builtins import open as bound_open  # bound at import time, before any patching could matter
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent
        MODULE_LEVEL = (ROOT / "data" / "module_level.txt").read_text()  # read during collection

        def test_reads():
            assert (ROOT / "data" / "pathlib.txt").read_text() == "p\\n"
            with io.open(ROOT / "data" / "io.txt") as f:
                assert f.read() == "i\\n"
            with bound_open(ROOT / "data" / "bound.txt") as f:
                assert f.read() == "b\\n"
            dfd = os.open(ROOT / "data", os.O_RDONLY)
            try:
                fd = os.open("fd.txt", os.O_RDONLY, dir_fd=dfd)
                assert os.read(fd, 10) == b"fd\\n"
                os.close(fd)
            finally:
                os.close(dfd)
    """,
    "tests/test_import_read.py": """
        from helper_cfg import CONFIG

        def test_cfg():
            assert CONFIG["k"] == 1
    """,
    "tests/test_fail.py": """
        def test_fail():
            assert 1 == 2

        def test_ok():
            pass
    """,
    "tests/test_write.py": """
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_write():
            (ROOT / "generated.txt").write_text("x")
    """,
    "tests/test_tmp_path.py": """
        import tempfile
        from pathlib import Path

        def test_tmp(tmp_path):
            (tmp_path / "x.txt").write_text("x")
            assert (tmp_path / "x.txt").read_text() == "x"
            with tempfile.TemporaryDirectory() as d:
                (Path(d) / "y").write_text("y")
                assert (Path(d) / "y").exists()
    """,
    "tests/test_ctypes.py": """
        import ctypes, ctypes.util

        def test_dlopen():
            ctypes.CDLL(ctypes.util.find_library("c"))
    """,
    "tests/test_mp.py": """
        import multiprocessing as mp

        def test_process():
            p = mp.get_context("spawn").Process(target=print)
            p.start()
            p.join()
    """,
    "tests/test_native.py": """
        def test_native_extension_lookup():
            try:
                import fakeext  # noqa: F401  (an invalid .so inside the root)
            except ImportError:
                pass
    """,
    "tests/test_asyncio.py": """
        import asyncio

        def test_loop():
            async def main():
                await asyncio.sleep(0)
                return 1

            assert asyncio.run(main()) == 1
    """,
    "tests/test_subinterp.py": """
        import pytest

        interpreters = pytest.importorskip("concurrent.interpreters")

        def test_subinterpreter():
            i = interpreters.create()
            i.exec("x = 1")
            i.close()
    """,
    "tests/test_empty.py": """
        # no tests
    """,
    "tests/test_skip_all.py": """
        import pytest

        @pytest.mark.skip(reason="x")
        def test_skipped():
            pass
    """,
    # ---- regressions from adversarial verification (false skips) ----
    "data/thread.txt": "1\n",
    "data/thread_map.txt": "1\n",
    "tests/test_thread.py": """
        import asyncio
        import os
        from concurrent.futures import ThreadPoolExecutor
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_thread():
            with ThreadPoolExecutor(1) as ex:
                assert ex.submit((ROOT / "data" / "thread.txt").read_text).result() == "1\\n"
                assert list(ex.map(Path.read_text, [ROOT / "data" / "thread_map.txt"])) == ["1\\n"]
                assert ex.submit(os.getenv, "THREAD_FLAG", "on").result() == "on"

            async def main():
                return await asyncio.to_thread(os.getenv, "TO_THREAD_FLAG", "on")

            assert asyncio.run(main()) == "on"
    """,
    "data/cases/one.txt": "1\n",
    "data/cases/two.txt": "1\n",
    "data/lazy.txt": "1\n",
    "tests/test_lazy_param.py": """
        import glob
        from pathlib import Path

        import pytest

        ROOT = Path(__file__).resolve().parent.parent
        CASES = ROOT / "data" / "cases"

        @pytest.mark.parametrize("case", CASES.glob("*.txt"))
        def test_glob(case):
            assert case.name.endswith(".txt")

        @pytest.mark.parametrize("case", glob.iglob(str(CASES / "*.txt")))
        def test_iglob(case):
            assert case.endswith(".txt")

        @pytest.mark.parametrize("text", map(Path.read_text, [ROOT / "data" / "lazy.txt"]))
        def test_map(text):
            assert text == "1\\n"
    """,
    "data/sym_src.txt": "s\n",
    "data/symdir/x.txt": "x\n",
    "tests/test_symlink.py": """
        import os
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_symlink(tmp_path):
            os.symlink(ROOT / "data" / "sym_src.txt", tmp_path / "l")
            assert (tmp_path / "l").read_text() == "s\\n"
            os.symlink(ROOT / "data" / "symdir", tmp_path / "d")
            assert os.listdir(tmp_path / "d") == ["x.txt"]
    """,
    "tests/test_shadow_stdlib.py": """
        def test_hash():
            import hashlib
            import sysconfig
            assert hashlib.sha256(b"").hexdigest().startswith("e3b0")
            assert sysconfig.get_python_version()
    """,
    "tests/test_realpath.py": """
        import os
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_realpath():
            assert (ROOT / "data" / "ghost").resolve() == ROOT / "data" / "ghost"
            assert os.path.realpath(ROOT / "data" / "pathlib.txt") == str(ROOT / "data" / "pathlib.txt")
            assert (ROOT / "data").resolve() == ROOT / "data"
    """,
    "data/data.pyc": "\x01",
    "tests/test_pyc_data.py": """
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_pyc():
            assert (ROOT / "data" / "data.pyc").read_bytes() == b"\\x01"
    """,
    "tests/test_venv_cfg.py": """
        import sys
        from pathlib import Path

        def test_cfg():
            assert "home" in (Path(sys.prefix) / "pyvenv.cfg").read_text()
    """,
    "tests/test_cache_key.py": """
        def test_cache(request):
            assert request.config.cache.get("cache/lastfailed", {}) is not None
    """,
    "tests/test_cache_dir.py": """
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_cache_dir():
            p = ROOT / ".pytest_cache" / "v" / "cache" / "lastfailed"
            assert not p.exists() or p.read_text() is not None
    """,
    "tests/test_sqlite_attach.py": """
        import sqlite3
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_attach(tmp_path):
            con = sqlite3.connect(":memory:")
            con.execute("ATTACH DATABASE ? AS o", (str(tmp_path / "other.db"),))
            con.close()
    """,
    "tests/test_sqlite_repo.py": """
        import sqlite3
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent.parent

        def test_repo_db():
            con = sqlite3.connect(ROOT / "data" / "repo.db")
            con.execute("select 1")
            con.close()
    """,
    "tests/test_partly_skipped.py": """
        import sys
        import pytest

        def test_ok():
            pass

        @pytest.mark.skipif(sys.platform != "nonexistent-os", reason="other platforms only")
        def test_other_platform():
            assert False
    """,
}


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    dst = tmp_path_factory.mktemp("proj") / "pytest-abcd"
    shutil.copytree(FIXTURE, dst, ignore=shutil.ignore_patterns(".venv", ".pytest_cache", "__pycache__"))
    import importlib.machinery

    (dst / "src" / ("fakeext" + importlib.machinery.EXTENSION_SUFFIXES[0])).write_bytes(b"not a real extension")
    for rel, body in EXTRA_FILES.items():
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip())
    import sqlite3

    con = sqlite3.connect(dst / "data" / "repo.db")
    con.execute("create table t (v integer)")
    con.commit()
    con.close()
    return dst


@pytest.fixture
def run_one(project, tmp_path):
    def go(*args, expect_rc=None):
        out = tmp_path / "out"
        p = run(project, list(args), out, tmp_path / "temproot")
        if expect_rc is not None:
            assert p.returncode == expect_rc, p.stdout + p.stderr
        recs = load(out)
        assert recs, p.stdout + p.stderr
        return recs

    return go


def one(recs: dict) -> Records:
    assert len(recs) == 1, list(recs)
    return next(iter(recs.values()))


def test_copy_with_external_venv_is_clean(run_one):
    r = one(run_one("tests/test_b.py", expect_rc=0))
    assert r.taints == []
    assert "fixtures/b.json" in r.rel("reads")
    root = str(r.root) + os.sep
    assert {p for p in r.all_paths() if not p.startswith(root)} == set()


def test_subprocess_taints(run_one):
    r = one(run_one("tests/test_subprocess.py", expect_rc=0))
    assert "subprocess.Popen" in r.taints


def test_socket_taints(run_one):
    r = one(run_one("tests/test_socket.py", expect_rc=0))
    assert {"socket.bind", "socket.connect"} <= set(r.taints), r.taints


def test_missing_paths_are_probes(run_one):
    r = one(run_one("tests/test_probe.py", expect_rc=0))
    probes = r.rel("probes")
    assert {"does-not-exist.txt", "missing-dir/x.json"} <= probes
    # failed optional import: every candidate on sys.path inside the root
    assert {"src/optional_helper.py", "src/optional_helper/__init__.py", "tests/optional_helper.py"} <= probes
    assert r.taints == []


def test_listdir_and_glob_are_readdirs(run_one):
    r = one(run_one("tests/test_listdir.py", expect_rc=0))
    assert {"fixtures", "data"} <= r.rel("readdirs")


def test_env_reads(run_one):
    r = one(run_one("tests/test_env.py", expect_rc=0))
    assert {"FOO", "BAR_GETENV", "BAZ_CONTAINS", "QUX_ITEM"} <= r.env
    assert "*" not in r.env


def test_env_enumeration_is_star(run_one):
    r = one(run_one("tests/test_env_iter.py", expect_rc=0))
    assert "*" in r.env


def test_reads_via_pathlib_io_bound_open_and_dir_fd(run_one):
    r = one(run_one("tests/test_reads.py", expect_rc=0))
    assert {
        "data/pathlib.txt",
        "data/io.txt",
        "data/bound.txt",
        "data/module_level.txt",
        "data/fd.txt",
    } <= r.rel("reads")
    assert r.taints == []


def test_import_time_read_during_collection(run_one):
    r = one(run_one("tests/test_import_read.py", expect_rc=0))
    assert "data/config.json" in r.rel("reads")
    assert "src/helper_cfg.py" in r.rel("modules")


def test_failing_test_gives_failed_state(run_one):
    r = one(run_one("tests/test_fail.py", expect_rc=1))
    assert r.result["state"] == "failed"
    assert r.result["tests"] == 2 and r.result["failed"] == 1


def test_write_inside_root(run_one):
    r = one(run_one("tests/test_write.py", expect_rc=0))
    assert "generated.txt" in r.rel("writes")


def test_tmp_path_and_tempfile_are_not_inputs(run_one):
    r = one(run_one("tests/test_tmp_path.py", expect_rc=0))
    assert r.taints == []
    root = str(r.root) + os.sep
    assert {p for p in r.all_paths() if not p.startswith(root)} == set()


def test_ctypes_dlopen_taints(run_one):
    r = one(run_one("tests/test_ctypes.py", expect_rc=0))
    assert any(t.startswith("ctypes.dlopen:") for t in r.taints), r.taints


def test_multiprocessing_taints(run_one):
    r = one(run_one("tests/test_mp.py", expect_rc=0))
    assert any(t.startswith("multiprocessing:") or t == "_posixsubprocess.fork_exec" for t in r.taints), r.taints


def test_zero_tests_is_failed(run_one):
    r = one(run_one("tests/test_empty.py", expect_rc=5))
    assert r.meta["testId"] == "tests/test_empty.py"
    assert r.result["state"] == "failed" and r.result["tests"] == 0


def test_all_skipped_is_not_passed(run_one):
    r = one(run_one("tests/test_skip_all.py", expect_rc=0))
    assert r.result["state"] == "failed" and r.result["skipped"] == 1


def test_two_files_in_one_process_taint(run_one):
    recs = run_one("tests/test_a.py", "tests/test_b.py", expect_rc=0)
    assert set(recs) == {"tests/test_a.py", "tests/test_b.py"}
    for r in recs.values():
        assert "pytest:multiple-test-files-in-process" in r.taints


def test_node_selection_taints(run_one):
    r = one(run_one("tests/test_fail.py::test_ok", expect_rc=0))
    assert "pytest:partial-file-selection" in r.taints


def test_cache_dependent_options_taint(run_one):
    r = one(run_one("--lf", "tests/test_a.py", expect_rc=0))
    assert "pytest:--lf" in r.taints


def test_native_extension_in_root_taints(run_one):
    r = one(run_one("tests/test_native.py", expect_rc=0))
    assert any(t.startswith("native-extension-in-root:src/fakeext") for t in r.taints), r.taints


def test_asyncio_does_not_taint(run_one):
    r = one(run_one("tests/test_asyncio.py", expect_rc=0))
    assert r.taints == []


def test_python_dash_m_records_startup_import_shadowing(project, tmp_path):
    """`python -m pytest` puts the cwd (the root) first on sys.path before the plugin loads."""
    out = tmp_path / "out"
    env = child_env(out, tmp_path / "temproot")
    p = subprocess.run(
        [str(VENV_BIN / "python"), "-m", "pytest", "-p", "vci_pytest", "tests/test_a.py"],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert p.returncode == 0, p.stdout + p.stderr
    r = one(load(out))
    probes = r.rel("probes")
    # modules imported before vci_pytest was loaded would be shadowed by these files
    assert {"pytest.py", "_pytest/__init__.py", "pluggy.py", "argparse.py"} <= probes
    assert r.taints == []


def test_subinterpreter_taints(run_one):
    r = one(run_one("tests/test_subinterp.py"))
    if r.result["skipped"] or r.result["tests"] == 0:  # module-level importorskip
        pytest.skip("concurrent.interpreters not available on this Python")
    assert any(t.startswith("subinterpreter:") for t in r.taints), r.taints


# --------------------------------------------------------------------------- regressions
# Each of these reproduced a false skip found by adversarial verification.


def test_worker_thread_reads_and_env_are_recorded(run_one):
    r = one(run_one("tests/test_thread.py", expect_rc=0))
    assert {"data/thread.txt", "data/thread_map.txt"} <= r.rel("reads"), r.rel("reads")
    assert {"THREAD_FLAG", "TO_THREAD_FLAG"} <= r.env, r.env
    assert r.taints == []


def test_lazy_parametrize_iterables_are_recorded(run_one, project, tmp_path):
    r = one(run_one("tests/test_lazy_param.py", expect_rc=0))
    assert "data/cases" in r.rel("readdirs"), r.rel("readdirs")
    assert "data/lazy.txt" in r.rel("reads"), r.rel("reads")

    # The collector must not change pytest's own behaviour: the same warnings
    # (naming the iterable's type) are emitted with and without it.
    def warnings_of(extra):
        p = subprocess.run(
            [str(VENV_BIN / "pytest"), *extra, "-q", "-W", "always", "tests/test_lazy_param.py"],
            cwd=project,
            env=child_env(tmp_path / "out2", tmp_path / "temproot2"),
            capture_output=True,
            text=True,
            timeout=120,
        )
        return sorted(l for l in p.stdout.splitlines() if "RemovedIn" in l or "non-Collection" in l)

    assert warnings_of(["-p", "vci_pytest"]) == warnings_of([])


def test_symlink_into_repo_from_tmp_path_is_recorded(run_one):
    r = one(run_one("tests/test_symlink.py", expect_rc=0))
    assert "data/sym_src.txt" in r.rel("reads"), r.rel("reads")
    assert "data/symdir" in r.rel("readdirs"), r.rel("readdirs")
    assert r.taints == []
    root = str(r.root) + os.sep
    assert {p for p in r.all_paths() if not p.startswith(root)} == set()


def test_stdlib_modules_are_not_preloaded_by_the_collector(run_one):
    """A module the collector imported itself would never be looked up by the test,
    so a shadowing src/hashlib.py created later would go unnoticed."""
    r = one(run_one("tests/test_shadow_stdlib.py", expect_rc=0))
    probes = r.rel("probes")
    for name in ("hashlib", "sysconfig"):
        assert {f"src/{name}.py", f"tests/{name}.py"} <= probes, (name, sorted(p for p in probes if name in p))


def test_realpath_records_missing_and_regular_components(run_one):
    r = one(run_one("tests/test_realpath.py", expect_rc=0))
    assert "data/ghost" in r.rel("probes"), r.rel("probes")
    assert "data/pathlib.txt" in r.rel("reads") | r.rel("stats"), r.rel("reads")
    assert "data" in r.rel("stats"), r.rel("stats")
    assert r.taints == []


def test_user_reads_of_pyc_files_are_recorded(run_one):
    r = one(run_one("tests/test_pyc_data.py", expect_rc=0))
    assert "data/data.pyc" in r.rel("reads"), r.rel("reads")
    assert not any("__pycache__" in p for p in r.rel("reads") | r.rel("writes")), r.rel("reads")


def test_unowned_environment_file_read_taints(run_one):
    r = one(run_one("tests/test_venv_cfg.py", expect_rc=0))
    assert any(t.startswith("unmapped-env-read:") and t.endswith("pyvenv.cfg") for t in r.taints), r.taints


def test_user_cache_key_read_taints(run_one):
    r = one(run_one("tests/test_cache_key.py", expect_rc=0))
    assert any(t.startswith("pytest:cache.get:cache/lastfailed") for t in r.taints), r.taints


def test_user_cache_dir_access_taints(run_one):
    r = one(run_one("tests/test_cache_dir.py", expect_rc=0))
    assert any(t.startswith("pytest:cache-dir-access") for t in r.taints), r.taints


def test_sqlite_attach_taints(run_one):
    r = one(run_one("tests/test_sqlite_attach.py", expect_rc=0))
    assert "sqlite3:attach" in r.taints, r.taints


def test_sqlite_database_in_repository_taints(run_one):
    r = one(run_one("tests/test_sqlite_repo.py", expect_rc=0))
    assert any(t.startswith("sqlite3:database-in-repository:") for t in r.taints), r.taints


def test_partly_skipped_file_reports_skips(run_one):
    r = one(run_one("tests/test_partly_skipped.py", expect_rc=0))
    assert r.result["skipped"] == 1 and r.result["failed"] == 0


def test_plugin_from_addopts_imported_before_collector_taints(project, tmp_path):
    """`addopts = "-p myplug"` is imported before the command line's `-p vci_pytest`,
    so what it read at import time was never seen."""
    dst = tmp_path / "addopts-proj"
    shutil.copytree(project, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    pp = dst / "pyproject.toml"
    pp.write_text(pp.read_text().replace('testpaths = ["tests"]', 'testpaths = ["tests"]\naddopts = "-p myplug"'))
    (dst / "src" / "myplug.py").write_text(
        "from pathlib import Path\nDATA = (Path(__file__).resolve().parent.parent / 'data' / 'io.txt').read_text()\n"
    )
    out = tmp_path / "out"
    p = run(dst, ["tests/test_a.py"], out, tmp_path / "temproot")
    assert p.returncode == 0, p.stdout + p.stderr
    r = one(load(out))
    assert any(t.startswith("pytest:plugin-imported-before-collector:myplug") for t in r.taints), r.taints


def test_hot_patched_distribution_file_is_detected(tmp_path):
    """A site-packages file edited in place keeps its distribution's version; the
    collector compares every file it maps to a distribution with its RECORD hash."""
    import base64
    import importlib.metadata

    sys.path.insert(0, str(PLUGIN_DIR))
    try:
        from vci_pytest import _collector
    finally:
        sys.path.remove(str(PLUGIN_DIR))
    site = tmp_path / "site-packages"
    (site / "mylib").mkdir(parents=True)
    src = b"VALUE = 1\n"
    (site / "mylib" / "__init__.py").write_bytes(src)
    info = site / "mylib-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: MyLib\nVersion: 1.0\n")
    digest = base64.urlsafe_b64encode(hashlib.sha256(src).digest()).rstrip(b"=").decode()
    (info / "RECORD").write_text(
        f"mylib/__init__.py,sha256={digest},{len(src)}\nmylib-1.0.dist-info/METADATA,,\nmylib-1.0.dist-info/RECORD,,\n"
    )
    idx = _collector._DistIndex([importlib.metadata.PathDistribution(info)])
    f = str(site / "mylib" / "__init__.py")
    assert idx.lookup(f) == ("mylib", "1.0")
    assert idx.modified(f) is False
    assert idx.modified(str(info / "METADATA")) is False  # no hash recorded
    (site / "mylib" / "__init__.py").write_bytes(b"VALUE = 2\n")
    idx2 = _collector._DistIndex([importlib.metadata.PathDistribution(info)])
    assert idx2.modified(f) is True


def test_fast_dist_index_matches_importlib_metadata_and_handles_quoted_records(tmp_path):
    """Direct .dist-info/METADATA + RECORD scanning matches importlib.metadata
    exactly, handles CSV-quoted paths, detects hot-patched files, and falls back
    for distributions without RECORD."""
    import base64
    import importlib.metadata

    sys.path.insert(0, str(PLUGIN_DIR))
    try:
        from vci_pytest import _collector
    finally:
        sys.path.remove(str(PLUGIN_DIR))

    # 1. Exact parity against importlib.metadata on the active sys.path.
    fast_idx = _collector._DistIndex()
    fast_idx._build()
    ref_idx = _collector._DistIndex(importlib.metadata.distributions())
    ref_idx._build()
    assert fast_idx._files == ref_idx._files

    # 2. Synthetic site-packages with quoted CSV RECORD path + recordless dist.
    site = tmp_path / "site-packages"
    pkg_dir = site / "pkg,comma"
    pkg_dir.mkdir(parents=True)
    src = b"X = 42\n"
    mod_file = pkg_dir / "__init__.py"
    mod_file.write_bytes(src)
    info = site / "pkg_comma-2.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: Pkg_Comma\nVersion: 2.0\n")
    digest = base64.urlsafe_b64encode(hashlib.sha256(src).digest()).rstrip(b"=").decode()
    (info / "RECORD").write_text(f'"pkg,comma/__init__.py",sha256={digest},{len(src)}\n')

    # Also add a recordless .dist-info so _has_recordless flips True cleanly.
    norec = site / "norec-1.0.dist-info"
    norec.mkdir()
    (norec / "METADATA").write_text("Metadata-Version: 2.1\nName: NoRec\nVersion: 1.0\n")

    old_sys_path = list(sys.path)
    try:
        sys.path = [str(site)]
        idx = _collector._DistIndex()
        idx._build()
    finally:
        sys.path = old_sys_path

    assert idx.lookup(str(mod_file)) == ("pkg-comma", "2.0")
    assert idx.modified(str(mod_file)) is False
    assert idx._has_recordless is True
    mod_file.write_bytes(b"X = 99\n")
    try:
        sys.path = [str(site)]
        idx2 = _collector._DistIndex()
        idx2._build()
    finally:
        sys.path = old_sys_path
    assert idx2.modified(str(mod_file)) is True


@pytest.mark.skipif(not hasattr(os, "fork"), reason="fork-per-file batch requires Unix os.fork")
def test_batch_runner_isolation_exit_codes_and_jsonl_parity(project, tmp_path):
    """_batch.py isolates per-file state across forked children, records exact
    exit codes (0, 1, 5), and matches standalone pytest -p vci_pytest JSONL output."""
    dst = tmp_path / "batch-proj"
    shutil.copytree(project, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))

    # Add tests proving cross-file isolation + fail + no-tests-collected (exit 5).
    (dst / "tests" / "test_mutate.py").write_text(
        "import os, sys, types\n"
        "os.environ['VCI_BATCH_LEAK'] = '1'\n"
        "sys.modules['vci_batch_fake_mod'] = types.ModuleType('vci_batch_fake_mod')\n"
        "def test_mutate():\n"
        "    assert os.environ['VCI_BATCH_LEAK'] == '1'\n"
    )
    (dst / "tests" / "test_clean.py").write_text(
        "import os, sys\n"
        "def test_no_leak():\n"
        "    assert 'VCI_BATCH_LEAK' not in os.environ\n"
        "    assert 'vci_batch_fake_mod' not in sys.modules\n"
    )
    (dst / "tests" / "test_fail.py").write_text("def test_fail():\n    assert 1 == 2\n")
    (dst / "tests" / "test_empty.py").write_text("# no tests here\n")

    # Standalone reference for tests/test_a.py.
    ref_out = tmp_path / "ref-out"
    p_ref = run(dst, ["tests/test_a.py"], ref_out, tmp_path / "ref-tmp")
    assert p_ref.returncode == 0, p_ref.stdout + p_ref.stderr
    ref_rec = one(load(ref_out))

    # Run _batch.py with jobs=1 (sequential reuse of parent) and jobs=3 (parallel).
    batch_script = PLUGIN_DIR / "vci_pytest" / "_batch.py"
    out_root = tmp_path / "batch-out"
    log_root = tmp_path / "batch-logs"
    out_root.mkdir()
    log_root.mkdir()
    files = [
        "tests/test_a.py",
        "tests/test_mutate.py",
        "tests/test_clean.py",
        "tests/test_fail.py",
        "tests/test_empty.py",
    ]
    cfg = tmp_path / "batch.cfg"
    bin_dir = str(Path(sys.executable).parent)
    cfg.write_text("\n".join([bin_dir, str(out_root), str(log_root), "2", *files]) + "\n")

    env = os.environ.copy()
    env["PYTHONPATH"] = str(PLUGIN_DIR)
    env["TMPDIR"] = str(tmp_path / "batch-tmp")
    env["PYTHONPYCACHEPREFIX"] = str(tmp_path / "batch-pyc")
    (tmp_path / "batch-tmp").mkdir()
    (tmp_path / "batch-pyc").mkdir()
    p = subprocess.run(
        [sys.executable, str(batch_script), str(cfg)],
        cwd=dst,
        env=env,
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0, p.stdout + p.stderr

    results = {}
    for line in (log_root / "results.tsv").read_text().splitlines():
        idx_s, code_s = line.split("\t")
        results[int(idx_s)] = int(code_s)
    assert results == {0: 0, 1: 0, 2: 0, 3: 1, 4: 5}

    batch_rec = one(load(out_root / "u0"))
    assert batch_rec.modules == ref_rec.modules
    assert batch_rec.reads == ref_rec.reads
    assert batch_rec.stats == ref_rec.stats
    assert batch_rec.probes == ref_rec.probes
    assert batch_rec.writes == ref_rec.writes
    assert batch_rec.env == ref_rec.env
    assert batch_rec.externals == ref_rec.externals
    assert batch_rec.taints == ref_rec.taints
    assert {k: v for k, v in batch_rec.result.items() if k != "durationMs"} == {
        k: v for k, v in ref_rec.result.items() if k != "durationMs"
    }


def _wait_stat_stable() -> None:
    """Sleep past the 20 ms sub-second racy-timestamp guard so entries are cacheable."""
    import time

    time.sleep(0.03)


def test_dist_index_cache_hit_and_fail_closed_invalidation(tmp_path, monkeypatch):
    """_DistIndex caches RECORD/METADATA + verified hashes fail-closed under
    XDG_CACHE_HOME/vci/pytest-dist-v1 and invalidates on site-packages entry
    changes, METADATA/RECORD edits, uv.lock changes, hot-patched .py files,
    corrupted cache files, and VCI_PYTEST_DIST_CACHE=0 opt-out."""
    import base64
    import hashlib
    import importlib
    import vci_pytest._collector as _collector

    def rec_hash(data: bytes) -> str:
        return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")

    root = tmp_path / "proj"
    root.mkdir()
    lock = root / "uv.lock"
    lock.write_text("version = 1\n# lock-a\n")

    site = tmp_path / "venv" / "site-packages"
    site.mkdir(parents=True)
    mod_file = site / "demo_pkg.py"
    mod_bytes = b"VALUE = 1\n"
    mod_file.write_bytes(mod_bytes)
    di = site / "demo_pkg-1.0.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text("Name: demo-pkg\nVersion: 1.0.0\n")
    (di / "RECORD").write_text(f"demo_pkg.py,{rec_hash(mod_bytes)},{len(mod_bytes)}\n")
    _wait_stat_stable()

    xdg = tmp_path / "xdg"
    xdg.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    monkeypatch.delenv("VCI_PYTEST_DIST_CACHE", raising=False)
    monkeypatch.delenv("VCI_PROBE_CACHE", raising=False)
    monkeypatch.setattr(sys, "pycache_prefix", None, raising=False)
    monkeypatch.setattr(sys, "path", [str(site)])

    # 1. Cold build populates cache and verifies demo_pkg.py.
    idx1 = _collector._DistIndex(root=str(root))
    hit1, mod1 = idx1.lookup_and_modified(str(mod_file))
    idx1.save()
    assert hit1 == ("demo-pkg", "1.0.0")
    assert mod1 is False
    cache_dir = xdg / "vci" / "pytest-dist-v1"
    cache_files = list(cache_dir.glob("*.m"))
    assert len(cache_files) == 1

    # 2. Warm build hits cache (no RECORD re-read, no re-hash of mod_file).
    idx2 = _collector._DistIndex(root=str(root))
    real_open = open
    opened = []

    def tracking_open(p, *a, **k):
        opened.append(str(p))
        return real_open(p, *a, **k)

    monkeypatch.setattr("builtins.open", tracking_open)
    hit2, mod2 = idx2.lookup_and_modified(str(mod_file))
    monkeypatch.undo()
    # Re-apply env/sys.path after undo.
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    monkeypatch.delenv("VCI_PYTEST_DIST_CACHE", raising=False)
    monkeypatch.delenv("VCI_PROBE_CACHE", raising=False)
    monkeypatch.setattr(sys, "pycache_prefix", None, raising=False)
    monkeypatch.setattr(sys, "path", [str(site)])
    assert hit2 == ("demo-pkg", "1.0.0")
    assert mod2 is False
    assert not any(p.endswith("RECORD") or p.endswith("demo_pkg.py") for p in opened), opened

    # 3. Hot-patching demo_pkg.py in place MUST invalidate verified stat and report modified=True!
    mod_file.write_bytes(b"VALUE = 999\n")
    idx3 = _collector._DistIndex(root=str(root))
    hit3, mod3 = idx3.lookup_and_modified(str(mod_file))
    assert hit3 == ("demo-pkg", "1.0.0")
    assert mod3 is True
    # Restore mod_file for subsequent checks.
    mod_file.write_bytes(mod_bytes)
    _wait_stat_stable()

    # 4. Editing METADATA invalidates the directory cache fail-closed.
    (di / "METADATA").write_text("Name: demo-pkg\nVersion: 2.0.0\n")
    _wait_stat_stable()
    idx4 = _collector._DistIndex(root=str(root))
    assert idx4.lookup(str(mod_file)) == ("demo-pkg", "2.0.0")
    idx4.save()

    # 5. Adding a new .dist-info in site-packages invalidates via dir_stat + dist_names.
    extra_mod = site / "extra_pkg.py"
    extra_bytes = b"EXTRA = True\n"
    extra_mod.write_bytes(extra_bytes)
    di2 = site / "extra_pkg-0.5.0.dist-info"
    di2.mkdir()
    (di2 / "METADATA").write_text("Name: extra-pkg\nVersion: 0.5.0\n")
    (di2 / "RECORD").write_text(f"extra_pkg.py,{rec_hash(extra_bytes)},{len(extra_bytes)}\n")
    _wait_stat_stable()
    idx5 = _collector._DistIndex(root=str(root))
    assert idx5.lookup(str(extra_mod)) == ("extra-pkg", "0.5.0")
    assert idx5.modified(str(extra_mod)) is False
    idx5.save()

    # 6. Changing uv.lock changes the cache key (creates a distinct cache file).
    lock.write_text("version = 1\n# lock-b\n")
    _wait_stat_stable()
    idx6 = _collector._DistIndex(root=str(root))
    assert idx6.lookup(str(mod_file)) == ("demo-pkg", "2.0.0")
    idx6.save()
    assert len(list(cache_dir.glob("*.m"))) == 2

    # 7. Corrupted cache file falls back cleanly to rebuilding from disk.
    for cf in cache_dir.glob("*.m"):
        cf.write_bytes(b"corrupt-not-marshal-data")
    idx7 = _collector._DistIndex(root=str(root))
    assert idx7.lookup(str(mod_file)) == ("demo-pkg", "2.0.0")
    assert idx7.modified(str(mod_file)) is False

    # 8. VCI_PYTEST_DIST_CACHE=0 disables reading and writing cache completely.
    xdg_off = tmp_path / "xdg-off"
    xdg_off.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_off))
    monkeypatch.setenv("VCI_PYTEST_DIST_CACHE", "0")
    idx8 = _collector._DistIndex(root=str(root))
    assert idx8.lookup(str(mod_file)) == ("demo-pkg", "2.0.0")
    idx8.save()
    assert not (xdg_off / "vci" / "pytest-dist-v1").exists()
    _ = importlib


@pytest.mark.skipif(sys.platform == "win32", reason="os.fork batch coordinator is Unix-only")
def test_batch_prewarm_parity_and_invalidation(tmp_path, monkeypatch):
    """Pre-warmed fork-batch (`_batch.py`) must produce byte-for-byte identical
    JSONL observations to fresh per-file `pytest -p vci_pytest` invocations,
    leave `cache_from_source` unmodified inside children, handle `-p no:`
    exclusions, and fail closed when `_DistIndex.clone_for_child` sees new
    `sys.path` entries or hot-patched site-packages files."""
    import base64
    import hashlib
    import importlib._bootstrap_external as imp_ext
    import vci_pytest._batch as batch_mod
    import vci_pytest._collector as _collector

    # 1. `_has_plugin_exclusion` detects both `-p no:...` and `-pno:...`.
    assert batch_mod._has_plugin_exclusion(["-p", "no:cacheprovider", "test_a.py"])
    assert batch_mod._has_plugin_exclusion(["-pno:warnings", "test_a.py"])
    assert not batch_mod._has_plugin_exclusion(["-p", "vci_pytest", "test_a.py"])

    # 2. Parity test: run `_batch.py` vs two independent fresh pytest processes.
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "tests").mkdir()
    (proj / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\npythonpath = ['src']\n"
    )
    (proj / "src" / "helper_one.py").write_text("VALUE = 42\n")
    (proj / "src" / "helper_two.py").write_text("VALUE = 43\n")
    (proj / "tests" / "test_one.py").write_text(
        "import importlib._bootstrap_external as ie\n"
        "from helper_one import VALUE\n"
        "def test_one():\n"
        "    assert VALUE == 42\n"
        "    assert ie.cache_from_source.__name__ == 'cache_from_source'\n"
    )
    (proj / "tests" / "test_two.py").write_text(
        "from helper_two import VALUE\n"
        "def test_two():\n"
        "    assert VALUE == 43\n"
    )

    pyc = tmp_path / "pyc"
    pyc.mkdir()
    out_batch = tmp_path / "out-batch"
    out_batch.mkdir()
    log_batch = tmp_path / "log-batch"
    log_batch.mkdir()

    venv_bin = str(Path(sys.executable).parent)
    cfg = tmp_path / "batch.cfg"
    cfg.write_text(
        "\n".join([
            venv_bin,
            str(out_batch),
            str(log_batch),
            "2",
            "tests/test_one.py",
            "tests/test_two.py",
        ]) + "\n"
    )
    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("VCI_OUT", "PYTEST_ADDOPTS", "PYTHONPATH")
    }
    base_env["PYTHONPATH"] = str(PLUGIN_DIR)
    base_env["PYTHONPYCACHEPREFIX"] = str(pyc)

    batch_script = PLUGIN_DIR / "vci_pytest" / "_batch.py"
    r_batch = subprocess.run(
        [sys.executable, str(batch_script), str(cfg)],
        cwd=proj,
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert r_batch.returncode == 0, r_batch.stderr
    assert (log_batch / "results.tsv").read_text().splitlines() == ["0\t0", "1\t0"]

    def read_jsonl(d: Path):
        files = sorted(d.glob("*.jsonl"))
        assert len(files) == 1, files
        out = []
        for line in files[0].read_text().splitlines():
            rec = json.loads(line)
            if rec.get("kind") == "result":
                rec.pop("durationMs", None)
            out.append(rec)
        return out

    for idx, tf in enumerate(("tests/test_one.py", "tests/test_two.py")):
        out_single = tmp_path / f"out-single-{idx}"
        out_single.mkdir()
        pyc_single = tmp_path / f"pyc-single-{idx}"
        pyc_single.mkdir()
        env_s = dict(base_env, VCI_OUT=str(out_single), PYTHONPYCACHEPREFIX=str(pyc_single))
        r_single = subprocess.run(
            [sys.executable, os.path.join(venv_bin, "pytest"), "-p", "vci_pytest", tf],
            cwd=proj,
            env=env_s,
            capture_output=True,
            text=True,
        )
        assert r_single.returncode == 0, r_single.stderr
        assert read_jsonl(out_batch / f"u{idx}") == read_jsonl(out_single), (
            f"batch JSONL differed from single-process JSONL for {tf}"
        )

    # 3. `_prewarm_batch` + `_DistIndex.clone_for_child` fail-closed invalidation on sys.path change & hot-patch.
    root = tmp_path / "dist-proj"
    site = tmp_path / "dist-site"
    site2 = tmp_path / "dist-site2"
    root.mkdir()
    site.mkdir()
    site2.mkdir()
    (root / "uv.lock").write_text("version = 1\n")
    mod_file = site / "pkg_a.py"
    mod_bytes = b"X = 1\n"
    mod_file.write_bytes(mod_bytes)
    di = site / "pkg_a-1.0.0.dist-info"
    di.mkdir()
    (di / "METADATA").write_text("Name: pkg-a\nVersion: 1.0.0\n")
    digest = base64.urlsafe_b64encode(hashlib.sha256(mod_bytes).digest()).rstrip(b"=").decode("ascii")
    (di / "RECORD").write_text(f"pkg_a.py,sha256={digest},{len(mod_bytes)}\n")

    xdg = tmp_path / "xdg-clone"
    xdg.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    monkeypatch.delenv("VCI_PYTEST_DIST_CACHE", raising=False)
    monkeypatch.setattr(sys, "path", [str(site)])
    monkeypatch.setattr(_collector, "_PREWARM_DIST", None)
    monkeypatch.setattr(_collector, "_PREWARM_REAL_CACHE", {})
    monkeypatch.setattr(_collector, "_PREWARM_SYS_PATH", ())
    monkeypatch.setattr(_collector, "_PREWARM_DIST_DIRS", ())

    _collector._prewarm_batch(root=str(root))
    parent_idx = _collector._PREWARM_DIST
    assert parent_idx is not None
    hit, mod = parent_idx.lookup_and_modified(str(mod_file))
    assert hit == ("pkg-a", "1.0.0") and mod is False
    parent_idx._prewarm_verified = dict(parent_idx._verified_stats)
    parent_idx._verified.clear()

    # Unchanged sys.path -> clone succeeds and reuses prewarmed index.
    child_ok = parent_idx.clone_for_child(str(root), {}, allow_prewarm_verified=True)
    assert child_ok is not None
    assert child_ok.lookup_and_modified(str(mod_file)) == (("pkg-a", "1.0.0"), False)

    # Hot-patching mod_file in place -> child MUST detect modified=True fail-closed!
    mod_file.write_bytes(b"X = 999\n")
    child_hp = parent_idx.clone_for_child(str(root), {}, allow_prewarm_verified=True)
    assert child_hp is not None
    assert child_hp.lookup_and_modified(str(mod_file)) == (("pkg-a", "1.0.0"), True)

    # Adding a new dist dir to sys.path -> clone_for_child MUST return None fail-closed!
    (site2 / "pkg_b-0.1.dist-info").mkdir()
    monkeypatch.setattr(sys, "path", [str(site), str(site2)])
    assert parent_idx.clone_for_child(str(root), {}, allow_prewarm_verified=True) is None
    _ = imp_ext


def test_single_mode_readonly_shipped_pyc_and_stale_fallback(tmp_path):
    """Single-unit `_batch.py --single` after empty-XDG fork-batch must reuse
    read-only shipped `.pyc` files for both stdlib and unmodified
    `.venv/site-packages`, NEVER mutate `.venv`/repo, fall back to
    `$PYTHONPYCACHEPREFIX` on stale/symlinked `.pyc`, and produce 100%
    identical JSONL observations to plain `pytest -p vci_pytest`."""
    import importlib.util
    import py_compile

    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "tests").mkdir()
    (proj / "pyproject.toml").write_text(
        "[tool.pytest.ini_options]\npythonpath = ['src']\n"
    )
    (proj / "src" / "helper.py").write_text("VAL = 7\n")
    # Place a deliberately stale/poisoned .pyc inside repo __pycache__:
    # read-only shipped-pyc MUST NEVER trust repo __pycache__!
    repo_pyc_dir = proj / "src" / "__pycache__"
    repo_pyc_dir.mkdir()
    repo_pyc = Path(
        importlib.util.cache_from_source(str(proj / "src" / "helper.py"))
    )
    (proj / "src" / "helper.py").write_text("VAL = 999\n")
    py_compile.compile(str(proj / "src" / "helper.py"), cfile=str(repo_pyc), doraise=True)
    (proj / "src" / "helper.py").write_text("VAL = 7\n")
    repo_pyc_bytes = repo_pyc.read_bytes()

    (proj / "tests" / "test_a.py").write_text(
        "import importlib._bootstrap_external as ie\n"
        "from helper import VAL\n"
        "def test_a():\n"
        "    assert VAL == 7\n"
        "    assert ie.cache_from_source.__name__ == 'cache_from_source'\n"
    )
    (proj / "tests" / "test_b.py").write_text(
        "from helper import VAL\n"
        "def test_b():\n"
        "    assert VAL == 7\n"
    )

    # 1. Empty-XDG fork-batch (py_4u-like) followed by single-unit --single (py_1u)
    #    sharing the same PYTHONPYCACHEPREFIX.
    shared_pyc = tmp_path / "shared-pyc"
    shared_pyc.mkdir()
    venv_bin = str(Path(sys.executable).parent)
    batch_script = PLUGIN_DIR / "vci_pytest" / "_batch.py"
    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("VCI_OUT", "PYTEST_ADDOPTS", "PYTHONPATH")
    }
    base_env["PYTHONPATH"] = str(PLUGIN_DIR)
    base_env["PYTHONPYCACHEPREFIX"] = str(shared_pyc)

    if sys.platform != "win32":
        out_batch = tmp_path / "out-batch"
        log_batch = tmp_path / "log-batch"
        out_batch.mkdir()
        log_batch.mkdir()
        cfg = tmp_path / "batch.cfg"
        cfg.write_text(
            "\n".join([
                venv_bin,
                str(out_batch),
                str(log_batch),
                "2",
                "tests/test_a.py",
                "tests/test_b.py",
            ]) + "\n"
        )
        rb = subprocess.run(
            [sys.executable, str(batch_script), str(cfg)],
            cwd=proj,
            env=base_env,
            capture_output=True,
            text=True,
        )
        assert rb.returncode == 0, rb.stderr

    pyc_after_batch = set(shared_pyc.rglob("*.pyc"))

    # Mirror Rust's `prepare_pycache`: purge the project working tree's subtree
    # from `shared_pyc` before the next run (leaving stdlib and `.venv` intact).
    import shutil
    proj_sub = shared_pyc / str(proj.resolve()).lstrip("/")
    if proj_sub.exists():
        shutil.rmtree(proj_sub)

    out_single = tmp_path / "out-single"
    out_single.mkdir()
    rs = subprocess.run(
        [
            sys.executable,
            str(batch_script),
            "--single",
            venv_bin,
            "-p",
            "vci_pytest",
            "tests/test_a.py",
        ],
        cwd=proj,
        env=dict(base_env, VCI_OUT=str(out_single)),
        capture_output=True,
        text=True,
    )
    assert rs.returncode == 0, rs.stderr
    assert repo_pyc.read_bytes() == repo_pyc_bytes, "repo __pycache__ must never be mutated"

    # Compare against plain pytest -p vci_pytest for bit-identical JSONL parity.
    out_plain = tmp_path / "out-plain"
    out_plain.mkdir()
    pyc_plain = tmp_path / "pyc-plain"
    pyc_plain.mkdir()
    rp = subprocess.run(
        [sys.executable, os.path.join(venv_bin, "pytest"), "-p", "vci_pytest", "tests/test_a.py"],
        cwd=proj,
        env=dict(base_env, VCI_OUT=str(out_plain), PYTHONPYCACHEPREFIX=str(pyc_plain)),
        capture_output=True,
        text=True,
    )
    assert rp.returncode == 0, rp.stderr

    def read_jsonl(d: Path):
        files = sorted(d.glob("*.jsonl"))
        assert len(files) == 1, files
        out = []
        for line in files[0].read_text().splitlines():
            rec = json.loads(line)
            if rec.get("kind") == "result":
                rec.pop("durationMs", None)
            out.append(rec)
        return out

    assert read_jsonl(out_single) == read_jsonl(out_plain)

    # Single-unit after empty-XDG fork-batch must NOT compile dozens of stdlib modules into shared_pyc.
    new_pycs_in_single = set(shared_pyc.rglob("*.pyc")) - pyc_after_batch
    assert len(new_pycs_in_single) < 20, (
        f"single-unit after empty-XDG batch compiled too many pycs: {len(new_pycs_in_single)}"
    )

    # 2. Direct unit verification of read-only `.venv/site-packages` `.pyc` reuse,
    #    stale-`.pyc` fallback into PYTHONPYCACHEPREFIX without mutating `.venv`,
    #    and symlink refusal — run inside an isolated subprocess with fake sys.prefix.
    fake_venv = tmp_path / "fake-venv"
    fake_site = fake_venv / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
    fake_site.mkdir(parents=True)
    fresh_mod = fake_site / "vci_fresh_pkg.py"
    fresh_mod.write_text("ANSWER = 'fresh-v1'\n")
    fresh_shipped_pyc = Path(importlib.util.cache_from_source(str(fresh_mod)))
    py_compile.compile(str(fresh_mod), cfile=str(fresh_shipped_pyc), doraise=True)
    fresh_pyc_stat = fresh_shipped_pyc.stat()

    stale_mod = fake_site / "vci_stale_pkg.py"
    stale_mod.write_text("ANSWER = 'old-v1'\n")
    stale_shipped_pyc = Path(importlib.util.cache_from_source(str(stale_mod)))
    py_compile.compile(str(stale_mod), cfile=str(stale_shipped_pyc), doraise=True)
    # Overwrite .py with different length so shipped .pyc is provably stale.
    stale_mod.write_text("ANSWER = 'updated-hotpatch-v2'\n")
    stale_pyc_bytes = stale_shipped_pyc.read_bytes()
    stale_pyc_stat = stale_shipped_pyc.stat()

    ext_pyc = tmp_path / "ext-pyc"
    ext_pyc.mkdir()
    probe_code = f"""
import importlib, sys
sys.prefix = {str(fake_venv)!r}
sys.exec_prefix = {str(fake_venv)!r}
sys.path.insert(0, {str(fake_site)!r})
sys.path.insert(0, {str(PLUGIN_DIR)!r})
import vci_pytest._batch as b
restore = b._install_readonly_shipped_pyc()
try:
    import vci_fresh_pkg
    import vci_stale_pkg
    assert vci_fresh_pkg.ANSWER == 'fresh-v1', vci_fresh_pkg.ANSWER
    assert vci_stale_pkg.ANSWER == 'updated-hotpatch-v2', vci_stale_pkg.ANSWER
finally:
    restore()
"""
    env_sub = {
        k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONPYCACHEPREFIX")
    }
    env_sub["PYTHONPYCACHEPREFIX"] = str(ext_pyc)
    r_sub = subprocess.run(
        [sys.executable, "-c", probe_code],
        env=env_sub,
        capture_output=True,
        text=True,
    )
    assert r_sub.returncode == 0, r_sub.stderr

    # Fresh shipped .pyc was reused read-only: NOT copied into ext_pyc and NOT mutated in fake_venv!
    ext_pycs = [p.name for p in ext_pyc.rglob("*.pyc")]
    assert not any(n.startswith("vci_fresh_pkg.") for n in ext_pycs), (
        f"unmodified venv module should reuse shipped .pyc without writing to ext_pyc: {ext_pycs}"
    )
    assert fresh_shipped_pyc.stat().st_mtime_ns == fresh_pyc_stat.st_mtime_ns

    # Stale shipped .pyc fell back to ext_pyc AND left fake_venv's shipped .pyc 100% untouched!
    assert any(n.startswith("vci_stale_pkg.") for n in ext_pycs), (
        f"stale venv module should compile into ext_pyc: {ext_pycs}"
    )
    assert stale_shipped_pyc.read_bytes() == stale_pyc_bytes
    assert stale_shipped_pyc.stat().st_mtime_ns == stale_pyc_stat.st_mtime_ns

    # 3. Symlinked __pycache__ inside site-packages must be refused fail-closed!
    if sys.platform != "win32":
        sym_venv = tmp_path / "sym-venv"
        sym_site = sym_venv / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
        sym_site.mkdir(parents=True)
        sym_mod = sym_site / "vci_sym_pkg.py"
        sym_mod.write_text("VALUE = 123\n")
        target_cache = tmp_path / "escaped-pycache"
        target_cache.mkdir()
        escaped_pyc = target_cache / f"vci_sym_pkg.{sys.implementation.cache_tag}.pyc"
        py_compile.compile(str(sym_mod), cfile=str(escaped_pyc), doraise=True)
        os.symlink(target_cache, sym_site / "__pycache__")

        ext_pyc_sym = tmp_path / "ext-pyc-sym"
        ext_pyc_sym.mkdir()
        sym_code = f"""
import sys
sys.prefix = {str(sym_venv)!r}
sys.exec_prefix = {str(sym_venv)!r}
sys.path.insert(0, {str(sym_site)!r})
sys.path.insert(0, {str(PLUGIN_DIR)!r})
import vci_pytest._batch as b
restore = b._install_readonly_shipped_pyc()
try:
    import vci_sym_pkg
    assert vci_sym_pkg.VALUE == 123
finally:
    restore()
"""
        env_sym = dict(env_sub, PYTHONPYCACHEPREFIX=str(ext_pyc_sym))
        r_sym = subprocess.run(
            [sys.executable, "-c", sym_code],
            env=env_sym,
            capture_output=True,
            text=True,
        )
        assert r_sym.returncode == 0, r_sym.stderr
        sym_pycs = [p.name for p in ext_pyc_sym.rglob("*.pyc")]
        assert any(n.startswith("vci_sym_pkg.") for n in sym_pycs), (
            f"symlinked __pycache__ must be refused fail-closed and fall back to ext_pyc: {sym_pycs}"
        )


def test_precompile_cold_pycache_parallel_fail_closed_and_warm_noop(tmp_path):
    """`_precompile_cold_pycache` populates only `PYTHONPYCACHEPREFIX`, adds zero
    extra `sys.modules` entries, skips already-cached files on warm runs, respects
    `VCI_PYTEST_PRECOMPILE=0` and `sys.dont_write_bytecode`, and refuses symlinks.
    """
    if sys.platform == "win32" or (os.cpu_count() or 1) < 2:
        pytest.skip("parallel fork precompiler requires Unix with >= 2 CPUs")

    # Build a synthetic venv with uncompiled `_pytest/config/__init__.py` + 4 modules
    # plus a symlinked `.py` file to verify fail-closed symlink skipping.
    fake_venv = tmp_path / "venv"
    fake_site = (
        fake_venv
        / "lib"
        / f"python{sys.version_info.major}.{sys.version_info.minor}"
        / "site-packages"
    )
    (fake_site / "_pytest" / "config").mkdir(parents=True)
    (fake_site / "_pytest" / "config" / "__init__.py").write_text("X = 1\n")
    for i in range(4):
        (fake_site / "_pytest" / f"mod_{i}.py").write_text(f"VAL = {i}\n")
    outside_py = tmp_path / "outside.py"
    outside_py.write_text("SECRET = 1\n")
    os.symlink(outside_py, fake_site / "_pytest" / "sym_mod.py")

    ext_pyc = tmp_path / "ext-pyc"
    ext_pyc.mkdir()
    probe_code = f"""
import os, sys
sys.prefix = {str(fake_venv)!r}
sys.exec_prefix = {str(fake_venv)!r}
sys.path.insert(0, {str(fake_site)!r})
sys.path.insert(0, {str(PLUGIN_DIR)!r})
import vci_pytest._batch as b

# 1. Opt-out via VCI_PYTEST_PRECOMPILE=0
os.environ["VCI_PYTEST_PRECOMPILE"] = "0"
assert b._precompile_cold_pycache(plugin_dir={str(PLUGIN_DIR)!r}) == 0
del os.environ["VCI_PYTEST_PRECOMPILE"]

# 2. Opt-out via sys.dont_write_bytecode
sys.dont_write_bytecode = True
assert b._precompile_cold_pycache(plugin_dir={str(PLUGIN_DIR)!r}) == 0
sys.dont_write_bytecode = False

# 3. Cold parallel precompile: zero new sys.modules entries!
before_mods = set(sys.modules)
n1 = b._precompile_cold_pycache(plugin_dir={str(PLUGIN_DIR)!r})
after_mods = set(sys.modules)
assert after_mods == before_mods, f"precompile polluted sys.modules: {{after_mods - before_mods}}"
assert n1 >= 5, f"expected >= 5 precompiled files, got {{n1}}"

# 4. Warm second call is a fast no-op (returns 0)
n2 = b._precompile_cold_pycache(plugin_dir={str(PLUGIN_DIR)!r})
assert n2 == 0, f"expected warm no-op (0), got {{n2}}"
"""
    env_sub = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "VCI_PYTEST_PRECOMPILE")
    }
    env_sub["PYTHONPYCACHEPREFIX"] = str(ext_pyc)
    r = subprocess.run(
        [sys.executable, "-c", probe_code],
        env=env_sub,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr

    # Zero writes inside fake_venv; all .pyc files strictly inside ext_pyc; symlink skipped!
    assert list(fake_venv.rglob("*.pyc")) == [], "precompiler must never mutate .venv"
    written_names = {p.name for p in ext_pyc.rglob("*.pyc")}
    assert any(n.startswith("mod_0.") for n in written_names), written_names
    assert any(n.startswith("_collector.") for n in written_names), written_names
    assert not any(n.startswith("sym_mod.") for n in written_names), (
        f"symlinked .py must be skipped fail-closed: {written_names}"
    )


def test_batch_entrypoint_caches_impl_pyc_without_sys_modules_pollution(tmp_path):
    """Running `_batch.py --single` populates and reuses `_batch_impl.*.pyc`
    under `PYTHONPYCACHEPREFIX` without polluting `sys.modules` or writing into
    the plugin source directory."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "pyproject.toml").write_text('[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    tests_dir = proj / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_ok.py").write_text(
        "import sys\n"
        "def test_ok():\n"
        "    assert '_batch_impl' not in sys.modules\n"
        "    assert 'vci_pytest._batch_impl' not in sys.modules\n"
    )

    ext_pyc = tmp_path / "ext-pyc"
    ext_pyc.mkdir()
    batch_script = PLUGIN_DIR / "vci_pytest" / "_batch.py"
    env_sub = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "VCI_OUT")
    }
    env_sub["PYTHONPYCACHEPREFIX"] = str(ext_pyc)

    # First run compiles `_batch_impl.py` into `PYTHONPYCACHEPREFIX`.
    r1 = subprocess.run(
        [sys.executable, str(batch_script), "--single", "", "tests/test_ok.py"],
        cwd=str(proj),
        env=env_sub,
        capture_output=True,
        text=True,
    )
    assert r1.returncode == 0, r1.stderr
    impl_pycs = [p for p in ext_pyc.rglob("_batch_impl.*.pyc")]
    assert len(impl_pycs) == 1, f"expected cached _batch_impl.pyc, got {impl_pycs}"
    mtime_1 = impl_pycs[0].stat().st_mtime_ns

    # Second run reuses the exact cached `_batch_impl.*.pyc` without rewriting it.
    r2 = subprocess.run(
        [sys.executable, str(batch_script), "--single", "", "tests/test_ok.py"],
        cwd=str(proj),
        env=env_sub,
        capture_output=True,
        text=True,
    )
    assert r2.returncode == 0, r2.stderr
    assert impl_pycs[0].stat().st_mtime_ns == mtime_1


def test_batch_fast_exit_runs_atexit_joins_nondaemon_threads_and_respects_optout(tmp_path):
    """`_batch.py --single` fast-exit must run `atexit` hooks, fall back to
    normal shutdown when non-daemon threads are alive, and honor
    `VCI_PYTEST_FAST_EXIT=0`."""
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "pyproject.toml").write_text('[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    tests_dir = proj / "tests"
    tests_dir.mkdir()
    atexit_marker = tmp_path / "atexit.done"
    thread_marker = tmp_path / "thread.done"
    (tests_dir / "test_atexit.py").write_text(
        f"import atexit, pathlib\n"
        f"def test_atexit():\n"
        f"    atexit.register(lambda: pathlib.Path({str(atexit_marker)!r}).write_text('ok'))\n"
    )
    (tests_dir / "test_thread.py").write_text(
        f"import pathlib, threading, time\n"
        f"def test_nondaemon_thread():\n"
        f"    def work():\n"
        f"        time.sleep(0.08)\n"
        f"        pathlib.Path({str(thread_marker)!r}).write_text('joined')\n"
        f"    t = threading.Thread(target=work, daemon=False)\n"
        f"    t.start()\n"
    )

    ext_pyc = tmp_path / "ext-pyc"
    ext_pyc.mkdir()
    batch_script = PLUGIN_DIR / "vci_pytest" / "_batch.py"
    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "VCI_OUT", "VCI_PYTEST_FAST_EXIT")
    }
    base_env["PYTHONPYCACHEPREFIX"] = str(ext_pyc)

    # 1. atexit handler executes under fast-exit.
    r1 = subprocess.run(
        [sys.executable, str(batch_script), "--single", "", "tests/test_atexit.py"],
        cwd=str(proj),
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert r1.returncode == 0, r1.stderr
    assert atexit_marker.read_text() == "ok"

    # 2. Live non-daemon thread triggers fallback to normal shutdown so thread completes.
    r2 = subprocess.run(
        [sys.executable, str(batch_script), "--single", "", "tests/test_thread.py"],
        cwd=str(proj),
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert r2.returncode == 0, r2.stderr
    assert thread_marker.read_text() == "joined"

    # 3. Opt-out VCI_PYTEST_FAST_EXIT=0 exits cleanly via normal sys.exit.
    atexit_marker.unlink()
    env_off = dict(base_env, VCI_PYTEST_FAST_EXIT="0")
    r3 = subprocess.run(
        [sys.executable, str(batch_script), "--single", "", "tests/test_atexit.py"],
        cwd=str(proj),
        env=env_off,
        capture_output=True,
        text=True,
    )
    assert r3.returncode == 0, r3.stderr
    assert atexit_marker.read_text() == "ok"


def test_dist_index_clone_for_child_cow_preserves_parent_state(tmp_path, monkeypatch):
    """Copy-on-write `_DistIndex.clone_for_child` shares parent verified dicts
    until a child verifies a new file, then isolates mutations to the child."""
    import time
    import vci_pytest._collector as col

    site_dir = tmp_path / "site-packages"
    dist_dir = site_dir / "demo_pkg-1.0.0.dist-info"
    dist_dir.mkdir(parents=True)
    mod_file = site_dir / "demo_pkg.py"
    mod_file.write_bytes(b"X = 1\n")
    digest = col._b64url_nopad(col._sha256(b"X = 1\n").digest())
    (dist_dir / "METADATA").write_text("Name: demo-pkg\nVersion: 1.0.0\n")
    (dist_dir / "RECORD").write_text(f"demo_pkg.py,sha256={digest},6\n")
    # Age timestamps past the 20 ms racy-stat window so caching triggers.
    old_t = time.time() - 5.0
    for p in (site_dir, dist_dir, dist_dir / "METADATA", dist_dir / "RECORD", mod_file):
        os.utime(p, (old_t, old_t))

    xdg = tmp_path / "xdg"
    xdg.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg))
    monkeypatch.delenv("VCI_PYTEST_DIST_CACHE", raising=False)
    monkeypatch.delenv("VCI_PROBE_CACHE", raising=False)
    monkeypatch.setattr(col, "_stat_is_stable", lambda st, now_ns: True)
    monkeypatch.setattr(sys, "pycache_prefix", None, raising=False)
    monkeypatch.setattr(sys, "path", [str(site_dir)])

    root = str(tmp_path / "repo")
    os.makedirs(root)
    parent = col._DistIndex(root=root, real_cache={})
    parent._build()
    monkeypatch.setattr(col, "_PREWARM_SYS_PATH", (str(site_dir),))
    monkeypatch.setattr(col, "_PREWARM_DIST_DIRS", (str(site_dir),))

    child = parent.clone_for_child(root, {}, allow_prewarm_verified=True)
    assert child is not None
    # Initially shares parent dict read-only.
    assert child._verified_stats is parent._verified_stats
    assert child._dir_caches[str(site_dir)]["verified"] is parent._dir_caches[str(site_dir)]["verified"]

    # Verifying a file in the child triggers COW and does not mutate parent.
    hit, is_mod = child.lookup_and_modified(str(mod_file))
    assert hit == ("demo-pkg", "1.0.0")
    assert is_mod is False
    assert str(mod_file) in child._verified_stats
    assert str(mod_file) not in parent._verified_stats
    assert child._verified_stats is not parent._verified_stats
    assert child._dir_caches[str(site_dir)]["verified"] is not parent._dir_caches[str(site_dir)]["verified"]


def test_batch_single_skips_vci_rewrite_and_matches_plain_pytest_parity(tmp_path):
    """`_batch.py --single` with `-p vci_pytest` skips pytest's AST assertion
    rewriter for `vci_pytest` (loading from `PYTHONPYCACHEPREFIX` instead of
    generating `-pytest-*.pyc`), preserves assertion rewriting for user tests,
    and produces byte-identical attestation records to plain `pytest -p vci_pytest`."""
    proj = tmp_path / "proj"
    (proj / "tests").mkdir(parents=True)
    (proj / "pyproject.toml").write_text("[tool.pytest.ini_options]\n")
    (proj / "tests" / "test_rewrite.py").write_text(
        "def test_ok():\n"
        "    assert 1 + 1 == 2\n"
        "def test_user_assertion_rewritten():\n"
        "    x = [1, 2, 3]\n"
        "    assert len(x) == 3\n"
    )
    (proj / "tests" / "test_fail_msg.py").write_text(
        "def test_detailed_assert():\n"
        "    a = 10\n"
        "    b = 20\n"
        "    assert a == b\n"
    )

    venv_bin = str(Path(sys.executable).parent)
    batch_script = PLUGIN_DIR / "vci_pytest" / "_batch.py"
    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("VCI_OUT", "PYTEST_ADDOPTS", "PYTHONPATH")
    }
    base_env["PYTHONPATH"] = str(PLUGIN_DIR)

    # 1. Run via `_batch.py --single` with cold PYTHONPYCACHEPREFIX.
    pyc_batch = tmp_path / "pyc-batch"
    out_batch = tmp_path / "out-batch"
    pyc_batch.mkdir()
    out_batch.mkdir()
    r_b = subprocess.run(
        [
            sys.executable,
            str(batch_script),
            "--single",
            venv_bin,
            "-p",
            "vci_pytest",
            "tests/test_rewrite.py",
        ],
        cwd=str(proj),
        env=dict(base_env, VCI_OUT=str(out_batch), PYTHONPYCACHEPREFIX=str(pyc_batch)),
        capture_output=True,
        text=True,
    )
    assert r_b.returncode == 0, r_b.stderr

    # `_collector.py` must NOT have a pytest-rewritten `-pytest-*.pyc` file.
    rewritten_vci = list(pyc_batch.rglob("_collector.*-pytest-*.pyc"))
    assert rewritten_vci == [], f"unexpected pytest-rewritten collector pyc: {rewritten_vci}"

    # 2. Run plain `pytest -p vci_pytest` and verify exact record parity.
    pyc_plain = tmp_path / "pyc-plain"
    out_plain = tmp_path / "out-plain"
    pyc_plain.mkdir()
    out_plain.mkdir()
    r_p = subprocess.run(
        [sys.executable, os.path.join(venv_bin, "pytest"), "-p", "vci_pytest", "tests/test_rewrite.py"],
        cwd=str(proj),
        env=dict(base_env, VCI_OUT=str(out_plain), PYTHONPYCACHEPREFIX=str(pyc_plain)),
        capture_output=True,
        text=True,
    )
    assert r_p.returncode == 0, r_p.stderr

    def load_recs(d: Path):
        files = sorted(d.glob("*.jsonl"))
        assert len(files) == 1, files
        out = []
        for line in files[0].read_text().splitlines():
            rec = json.loads(line)
            if rec.get("kind") == "result":
                rec.pop("durationMs", None)
            out.append(rec)
        return out

    assert load_recs(out_batch) == load_recs(out_plain)

    # 3. User test files still get full pytest assertion rewriting introspection.
    out_fail = tmp_path / "out-fail"
    out_fail.mkdir()
    r_f = subprocess.run(
        [
            sys.executable,
            str(batch_script),
            "--single",
            venv_bin,
            "-p",
            "vci_pytest",
            "tests/test_fail_msg.py",
        ],
        cwd=str(proj),
        env=dict(base_env, VCI_OUT=str(out_fail), PYTHONPYCACHEPREFIX=str(pyc_batch)),
        capture_output=True,
        text=True,
    )
    assert r_f.returncode == 1
    assert "assert 10 == 20" in r_f.stdout


def test_prewarm_batch_sqlite_idempotent_and_prefix_cache(tmp_path):
    """`_prewarm_batch` pre-installs the sqlite3 authorizer once (idempotently)
    and populates `_PREWARM_PREFIXES` matching `_compute_static_prefixes`."""
    import sqlite3
    import vci_pytest._collector as col

    col._prewarm_batch(root=str(tmp_path))
    assert col._SQLITE_CONN is not None
    assert col._SQLITE_WRAPPED is not None
    assert sqlite3.connect is col._SQLITE_WRAPPED
    first_conn = col._SQLITE_CONN
    first_wrapped = col._SQLITE_WRAPPED

    # Calling `_instrument_sqlite()` again is a no-op returning the same wrapper.
    col._instrument_sqlite()
    assert col._SQLITE_CONN is first_conn
    assert col._SQLITE_WRAPPED is first_wrapped

    # Static prefix cache matches fresh computation.
    assert col._PREWARM_PREFIX_KEY == col._prefix_cache_key()
    assert col._PREWARM_PREFIXES == col._compute_static_prefixes({})






