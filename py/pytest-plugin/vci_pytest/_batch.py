"""Fork-per-file pytest batch coordinator (Unix only).

Boots the Python interpreter and pytest's built-in plugins once (before reading
any project configuration, conftest files, entry-point plugins, or test
modules), then forks one isolated child process per test file, up to ``jobs``
in parallel.

Each child has its own address space, ``sys.modules``, ``sys.meta_path``, audit
hooks, ``os.environ``, and ``VCI_OUT`` directory, so per-file dependency
collection and test execution are strictly isolated with byte-for-byte parity
against one fresh pytest process per file.

Deliberately imports no extra stdlib modules (no ``json``, ``hashlib``,
``sysconfig``, ``sqlite3``, ``vci_pytest``) before ``os.fork()`` so children
observe the exact same initial ``sys.modules`` as ``.venv/bin/pytest``.

PYTEST_DONT_REWRITE
"""

import importlib
import os
import sys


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

    # Preload the exact modules `.venv/bin/pytest` + `get_config()` import
    # before reading pyproject.toml, addopts, pythonpath, plugins, or tests.
    import _pytest.config as _pytest_config

    console_main = getattr(_pytest_config, "_console_main", None)
    if console_main is None:
        from pytest import console_main  # type: ignore[assignment]

    for spec in getattr(_pytest_config, "default_plugins", ()):
        if isinstance(spec, str) and not spec.startswith("no:"):
            mod = spec if "." in spec else "_pytest." + spec
            try:
                importlib.import_module(mod)
            except Exception:
                pass

    collect = bool(out_dir)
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
                if collect:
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
