//! Runs the real `fixtures/pytest-abcd` project through the pytest adapter.
//! Skipped (with a message) when `uv` is not installed or cannot set up the
//! fixture's environment.

use std::process::Command;

use camino::{Utf8Path, Utf8PathBuf};
use vci_adapter::{Adapter, PytestAdapter};

fn workspace_root() -> Utf8PathBuf {
    Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Utf8Path::parent)
        .unwrap()
        .to_owned()
}

fn uv_available() -> bool {
    match Command::new("uv").arg("--version").output() {
        Ok(o) if o.status.success() => true,
        _ => {
            eprintln!("SKIPPED: `uv` is not installed; the pytest adapter tests need uv on PATH");
            false
        }
    }
}

/// Copy the fixture (without its venv and caches) and set up its venv.
fn copy_fixture() -> Option<(tempfile::TempDir, Utf8PathBuf)> {
    let t = tempfile::tempdir().unwrap();
    let dir = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap())
        .unwrap()
        .join("proj");
    std::fs::create_dir(&dir).unwrap();
    let src = workspace_root().join("fixtures/pytest-abcd");
    for name in [
        "src",
        "tests",
        "fixtures",
        "pyproject.toml",
        "uv.lock",
        ".python-version",
    ] {
        let st = Command::new("cp")
            .arg("-R")
            .arg(src.join(name).as_str())
            .arg(dir.join(name).as_str())
            .status()
            .unwrap();
        assert!(st.success());
    }
    for pc in [
        "src/__pycache__",
        "src/pkg/__pycache__",
        "tests/__pycache__",
    ] {
        let _ = std::fs::remove_dir_all(dir.join(pc));
    }
    let out = Command::new("uv")
        .args(["sync", "--locked", "--quiet"])
        .current_dir(&dir)
        .output()
        .unwrap();
    if !out.status.success() {
        eprintln!(
            "SKIPPED: `uv sync --locked` failed for the fixture (offline without a cache?): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some((t, dir))
}

fn adapter(dir: &Utf8Path) -> PytestAdapter {
    PytestAdapter::new(dir).with_py_plugin(workspace_root().join("py/pytest-plugin"))
}

#[test]
fn lists_and_collects_the_abcd_fixture() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    let a = adapter(&dir);

    let listed: Vec<String> = a
        .list_test_files(&None)
        .unwrap()
        .into_iter()
        .map(|f| f.abs.strip_prefix(&dir).unwrap().to_string())
        .collect();
    assert_eq!(
        listed,
        [
            "tests/test_a.py",
            "tests/test_b.py",
            "tests/test_c.py",
            "tests/test_d.py"
        ]
    );

    let v = a.tool_versions().unwrap();
    assert_eq!(v.runner, "9.1.1");
    assert_eq!(v.python.split('.').count(), 3, "{v:?}");
    assert!(!v.implementation.is_empty());
    let ext = a.installed_externals(&None).unwrap().unwrap();
    assert_eq!(ext["idna"], ["3.20"]);
    assert_eq!(ext["pytest"], ["9.1.1"]);

    let out = a
        .run_collect(
            &[
                "tests/test_b.py".into(),
                "tests/test_c.py".into(),
                "tests/test_d.py".into(),
            ],
            &None,
        )
        .unwrap();
    assert_eq!(out.exit_code, Some(0));
    let get = |id: &str| out.files.iter().find(|o| o.test_id == id).unwrap();
    assert_eq!(out.files.len(), 3);
    let b = get("tests/test_b.py");
    assert!(b.taints.is_empty(), "{:?}", b.taints);
    assert_eq!(b.adapter, "pytest");
    assert_eq!(b.runner_version, v.runner);
    assert_eq!(b.python, v.python);
    assert_eq!(b.implementation, v.implementation);
    assert!(b.reads.contains(&dir.join("fixtures/b.json")));
    assert!(b.modules.contains(&dir.join("src/b.py")));
    assert!(b.modules.contains(&dir.join("tests/conftest.py")));
    assert!(b.writes.is_empty());
    assert!(b.result.as_ref().unwrap().is_pass());
    let c = get("tests/test_c.py");
    assert!(c.modules.contains(&dir.join("src/pkg/impl_x.py")), "{c:?}");
    let d = get("tests/test_d.py");
    assert!(d.externals.contains(&("idna".into(), "3.20".into())));
    assert!(!d.reads.contains(&dir.join("fixtures/b.json")));
}

#[test]
fn strict_env_writes_and_failures_are_reported() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    std::fs::write(
        dir.join("tests/test_e.py"),
        "import os\n\ndef test_env():\n    assert os.environ.get('VCI_ADAPTER_PROBE') is None\n    assert 1 == 2\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/test_w.py"),
        "from pathlib import Path\n\ndef test_write():\n    Path(__file__).with_name('out.txt').write_text('x')\n",
    )
    .unwrap();
    let a = adapter(&dir);
    let mut vars = vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())];
    if let Some(h) = std::env::var_os("HOME") {
        vars.push(("HOME".into(), h));
    }
    let env = Some(vars);
    let out = a
        .run_collect(&["tests/test_e.py".into(), "tests/test_w.py".into()], &env)
        .unwrap();
    assert_ne!(out.exit_code, Some(0));
    let e = out
        .files
        .iter()
        .find(|o| o.test_id == "tests/test_e.py")
        .unwrap();
    assert!(e.env_keys.contains("VCI_ADAPTER_PROBE"));
    assert!(!e.result.as_ref().unwrap().is_pass());
    let w = out
        .files
        .iter()
        .find(|o| o.test_id == "tests/test_w.py")
        .unwrap();
    assert!(w.writes.contains(&dir.join("tests/out.txt")), "{w:?}");

    // The listing imports nothing: a file that fails to import is listed
    // (its own run fails).
    std::fs::write(dir.join("tests/test_broken.py"), "import does_not_exist\n").unwrap();
    let listed = a.list_test_files(&None).unwrap();
    assert!(
        listed
            .iter()
            .any(|f| f.abs.ends_with("tests/test_broken.py")),
        "{listed:?}"
    );
    // A configuration file it cannot read makes it fail (vci plan then runs
    // everything).
    std::fs::write(dir.join("pytest.ini"), "not an ini file\n").unwrap();
    let err = a.list_test_files(&None).unwrap_err().to_string();
    assert!(err.contains("pytest.ini"), "{err}");
}

/// A listed file in which pytest collects no test (none defined, or all
/// deselected by `-m` in addopts) exits 5 when run on its own; the per-file
/// runs count it as passing, also when it is the only file run (it is never
/// attested, so it is what `vci ci` runs once everything else is).
#[test]
fn a_file_without_tests_counts_as_passing() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    std::fs::write(dir.join("tests/test_ok.py"), "def test_ok():\n    pass\n").unwrap();
    std::fs::write(dir.join("tests/test_empty.py"), "X = 1\n").unwrap();
    let a = adapter(&dir);
    let both = [
        "tests/test_ok.py".to_owned(),
        "tests/test_empty.py".to_owned(),
    ];
    assert_eq!(a.run_plain(&both, &None).unwrap(), Some(0));
    assert_eq!(a.run_collect(&both, &None).unwrap().exit_code, Some(0));
    let empty = ["tests/test_empty.py".to_owned()];
    assert_eq!(a.run_plain(&empty, &None).unwrap(), Some(0));
    let run = a.run_collect(&empty, &None).unwrap();
    assert_eq!(run.exit_code, Some(0));
    // The collector still reports that no test ran (`vci run` refuses to
    // attest it).
    let r = run
        .files
        .iter()
        .find(|o| o.test_id == "tests/test_empty.py")
        .and_then(|o| o.result.clone())
        .unwrap();
    assert_eq!((r.state.as_str(), r.tests), ("failed", 0), "{r:?}");
    // A failure still fails.
    std::fs::write(
        dir.join("tests/test_ok.py"),
        "def test_ok():\n    assert False\n",
    )
    .unwrap();
    assert_eq!(a.run_plain(&both, &None).unwrap(), Some(1));
}

/// Regression: stale `__pycache__` bytecode (source edited with its mtime and
/// size preserved: `cp -p`, `rsync -t`, `tar`, an edit within the same
/// second) ran during the collecting run while the attestation hashed the new
/// source. The collecting run must compile from the source it hashes.
#[test]
fn stale_bytecode_is_never_used_by_the_collecting_run() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    // A plain run writes src/__pycache__/a.cpython-*.pyc.
    let st = Command::new("uv")
        .args(["run", "--locked", "pytest", "-q", "tests/test_a.py"])
        .current_dir(&dir)
        .env_remove("PYTHONPYCACHEPREFIX")
        // The setup needs the plain run to write bytecode.
        .env_remove("PYTHONDONTWRITEBYTECODE")
        .env_remove("VIRTUAL_ENV")
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stdout)
    );
    assert!(
        std::fs::read_dir(dir.join("src/__pycache__"))
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("a.")),
        "the plain run must have cached a.py's bytecode"
    );
    // Same size, same mtime, different behaviour.
    let a = dir.join("src/a.py");
    let before = std::fs::metadata(&a).unwrap().modified().unwrap();
    let src = std::fs::read_to_string(&a).unwrap();
    assert!(src.contains("x + y"));
    std::fs::write(&a, src.replace("x + y", "x - y")).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&a)
        .unwrap()
        .set_modified(before)
        .unwrap();
    let out = adapter(&dir)
        .run_collect(&["tests/test_a.py".into()], &None)
        .unwrap();
    let r = out.files[0].result.as_ref().unwrap();
    assert!(
        !r.is_pass(),
        "the edited source (x - y) must be what runs, not the cached bytecode: {r:?}"
    );
}

/// Regression: `UV_ENV_FILE` (uv's variables are pass-through) made `uv run`
/// load a repository `.env` after vci computed the env it hashes, so a test
/// depending on it was attested with none of those values recorded.
#[test]
fn uv_env_files_are_never_loaded() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    std::fs::write(dir.join(".env"), "APP_FLAG=on\n").unwrap();
    std::fs::write(
        dir.join("tests/test_envfile.py"),
        "import os\n\ndef test_envfile():\n    assert os.environ.get('APP_FLAG') == 'on'\n",
    )
    .unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != "VIRTUAL_ENV" && k != "APP_FLAG")
        .collect();
    vars.push(("UV_ENV_FILE".into(), ".env".into()));
    let env = Some(vars);
    let a = adapter(&dir);
    let out = a
        .run_collect(&["tests/test_envfile.py".into()], &env)
        .unwrap();
    let r = out.files[0].result.as_ref().unwrap();
    assert!(!r.is_pass(), "the .env file must not reach the test: {r:?}");
    // CI runs the same way.
    assert_ne!(
        a.run_plain(&["tests/test_envfile.py".into()], &env)
            .unwrap(),
        Some(0)
    );
}

/// Regression: attestations are made one file per process, but `vci ci`
/// ran the remaining files in one pytest process, where a module-level side
/// effect of one file can break another. CI must use the same isolation.
#[test]
fn plain_runs_isolate_files_like_the_attestations() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    std::fs::write(dir.join("src/cfgmod.py"), "MODE = 'ok'\n").unwrap();
    std::fs::write(
        dir.join("tests/test_p.py"),
        "import cfgmod\ncfgmod.MODE = 'patched'\n\ndef test_p():\n    pass\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("tests/test_q.py"),
        "import cfgmod\n\ndef test_q():\n    assert cfgmod.MODE == 'ok'\n",
    )
    .unwrap();
    let a = adapter(&dir);
    // Each file passes on its own (that is what gets attested).
    let out = a
        .run_collect(&["tests/test_p.py".into(), "tests/test_q.py".into()], &None)
        .unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert!(
        out.files
            .iter()
            .all(|o| o.result.as_ref().unwrap().is_pass())
    );
    // CI's run of the same files gives the same verdict.
    assert_eq!(
        a.run_plain(&["tests/test_p.py".into(), "tests/test_q.py".into()], &None)
            .unwrap(),
        Some(0)
    );
    // Control: in one process the side effect breaks test_q.
    let st = Command::new("uv")
        .args([
            "run",
            "--locked",
            "pytest",
            "-q",
            "tests/test_p.py",
            "tests/test_q.py",
        ])
        .current_dir(&dir)
        .env_remove("VIRTUAL_ENV")
        .output()
        .unwrap();
    assert!(!st.status.success(), "control: shared process must fail");
}

fn find_files_with_suffix(dir: &std::path::Path, suffix: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.to_string_lossy().ends_with(suffix) {
                out.push(p);
            }
        }
    }
    out
}

/// Persistent `PYTHONPYCACHEPREFIX` keeps stdlib + `.venv` bytecode warm in
/// `$XDG_CACHE_HOME/vci/pycache/<key>` without touching the working tree, purges
/// repo `.pyc` files before every run (so same-second `.py` edits with preserved
/// size and mtime cannot execute stale bytecode), and records `.py` source
/// paths (never `.pyc`) in collector observations.
#[test]
fn persistent_pycache_keeps_tree_clean_purges_repo_bytecode_and_catches_same_second_edits() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    std::fs::create_dir(dir.join(".git")).unwrap();
    let xdg = dir.parent().unwrap().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != "VIRTUAL_ENV" && k != "XDG_CACHE_HOME")
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env = Some(vars);

    let src_mtime = std::fs::metadata(dir.join("src"))
        .unwrap()
        .modified()
        .unwrap();
    let tests_mtime = std::fs::metadata(dir.join("tests"))
        .unwrap()
        .modified()
        .unwrap();

    let a = adapter(&dir);
    let out1 = a
        .run_collect(&["tests/test_a.py".into(), "tests/test_b.py".into()], &env)
        .unwrap();
    assert_eq!(out1.exit_code, Some(0));

    // Cache lives under `$XDG_CACHE_HOME/vci/pycache/<key>`, ahead of `.git/vci/pycache`,
    // populated with `.venv` + stdlib `.pyc`.
    let pycache_root = xdg.join("vci/pycache");
    assert!(
        pycache_root.is_dir(),
        "expected persistent cache at {pycache_root}"
    );
    assert!(
        !dir.join(".git/vci/pycache").exists(),
        "expected XDG cache to be preferred over .git/vci/pycache"
    );
    let cached_pycs = find_files_with_suffix(pycache_root.as_std_path(), ".pyc");
    assert!(
        cached_pycs
            .iter()
            .any(|p| p.to_string_lossy().contains(".venv")),
        "expected .venv bytecode in persistent cache: {cached_pycs:?}"
    );

    // Working tree must remain untouched: no `__pycache__`, no `.pyc`, unchanged dir mtimes.
    assert!(!dir.join("src/__pycache__").exists());
    assert!(!dir.join("tests/__pycache__").exists());
    assert!(find_files_with_suffix(dir.join("src").as_std_path(), ".pyc").is_empty());
    assert!(find_files_with_suffix(dir.join("tests").as_std_path(), ".pyc").is_empty());
    assert_eq!(
        std::fs::metadata(dir.join("src"))
            .unwrap()
            .modified()
            .unwrap(),
        src_mtime,
        "src/ directory mtime must not change"
    );
    assert_eq!(
        std::fs::metadata(dir.join("tests"))
            .unwrap()
            .modified()
            .unwrap(),
        tests_mtime,
        "tests/ directory mtime must not change"
    );

    // Warm second run: still records `.py` source paths (never `.pyc`), zero taints.
    let out2 = a
        .run_collect(&["tests/test_a.py".into(), "tests/test_b.py".into()], &env)
        .unwrap();
    assert_eq!(out2.exit_code, Some(0));
    for obs in &out2.files {
        assert!(obs.taints.is_empty(), "{:?}", obs.taints);
        for p in obs
            .modules
            .iter()
            .chain(obs.reads.iter())
            .chain(obs.writes.iter())
        {
            assert!(
                !p.as_str().ends_with(".pyc"),
                "collector must record .py sources, not .pyc: {p}"
            );
        }
        for p in &obs.probes {
            assert!(
                !p.starts_with(&pycache_root),
                "pycache paths must never leak into probes: {p}"
            );
        }
    }
    let obs_a = out2
        .files
        .iter()
        .find(|o| o.test_id == "tests/test_a.py")
        .unwrap();
    assert!(obs_a.modules.contains(&dir.join("src/a.py")));
    assert!(obs_a.modules.contains(&dir.join("tests/test_a.py")));

    // Edit `src/a.py` with identical byte length and identical mtime (same-second edit).
    let src_a = dir.join("src/a.py");
    let before_a = std::fs::metadata(&src_a).unwrap().modified().unwrap();
    let orig_a = std::fs::read_to_string(&src_a).unwrap();
    assert!(orig_a.contains("x + y"));
    let edited_a = orig_a.replace("x + y", "x - y");
    assert_eq!(edited_a.len(), orig_a.len());
    std::fs::write(&src_a, &edited_a).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&src_a)
        .unwrap()
        .set_modified(before_a)
        .unwrap();

    let out3 = a.run_collect(&["tests/test_a.py".into()], &env).unwrap();
    let r3 = out3.files[0].result.as_ref().unwrap();
    assert!(
        !r3.is_pass(),
        "same-second edit to src/a.py must not execute cached repo bytecode: {r3:?}"
    );
    // `.venv` bytecode survived the repo-subtree purge.
    assert!(
        find_files_with_suffix(pycache_root.as_std_path(), ".pyc")
            .iter()
            .any(|p| p.to_string_lossy().contains(".venv")),
        ".venv bytecode must survive repo-subtree purge"
    );

    // Restore `src/a.py` and make a same-second, same-size edit to `tests/test_a.py`
    // (verifying pytest's assertion-rewritten `.pyc` is also purged).
    std::fs::write(&src_a, &orig_a).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&src_a)
        .unwrap()
        .set_modified(before_a)
        .unwrap();
    let test_a = dir.join("tests/test_a.py");
    let before_t = std::fs::metadata(&test_a).unwrap().modified().unwrap();
    let orig_t = std::fs::read_to_string(&test_a).unwrap();
    assert!(orig_t.contains("== 3"));
    let edited_t = orig_t.replace("== 3", "== 4");
    assert_eq!(edited_t.len(), orig_t.len());
    std::fs::write(&test_a, &edited_t).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&test_a)
        .unwrap()
        .set_modified(before_t)
        .unwrap();

    let out4 = a.run_collect(&["tests/test_a.py".into()], &env).unwrap();
    let r4 = out4.files[0].result.as_ref().unwrap();
    assert!(
        !r4.is_pass(),
        "same-second edit to tests/test_a.py must not execute cached assertion-rewritten bytecode: {r4:?}"
    );
}

#[test]
fn persistent_pycache_falls_back_cleanly_when_cache_dirs_are_unwritable() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    // 1. Block only `$XDG_CACHE_HOME/vci` with a regular file (while `$XDG_CACHE_HOME/uv`
    // remains writable for `uv` itself): verify fallback to `.git/vci/pycache`.
    std::fs::create_dir(dir.join(".git")).unwrap();
    let xdg = dir.parent().unwrap().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::write(xdg.join("vci"), b"not-a-dir").unwrap();

    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != "VIRTUAL_ENV" && k != "XDG_CACHE_HOME")
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.into_os_string()));
    let env = Some(vars);

    let a = adapter(&dir);
    let out_git = a.run_collect(&["tests/test_a.py".into()], &env).unwrap();
    assert_eq!(out_git.exit_code, Some(0));
    assert!(
        dir.join(".git/vci/pycache").is_dir(),
        "expected fallback to .git/vci/pycache when XDG is unwritable"
    );

    // 2. Also block `.git/vci` with a regular file: verify the tempdir fallback works cleanly.
    std::fs::remove_dir_all(dir.join(".git/vci")).unwrap();
    std::fs::write(dir.join(".git/vci"), b"not-a-dir").unwrap();

    let out = a.run_collect(&["tests/test_a.py".into()], &env).unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert!(out.files[0].taints.is_empty(), "{:?}", out.files[0].taints);
    assert!(out.files[0].result.as_ref().unwrap().is_pass());
    assert!(!dir.join("src/__pycache__").exists());
    assert!(!dir.join("tests/__pycache__").exists());
}

#[test]
fn pytest_probe_cache_matches_live_probe_and_invalidates_on_mutations() {
    if !uv_available() {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    let xdg = dir.parent().unwrap().join("xdg-probe");
    std::fs::create_dir_all(&xdg).unwrap();

    let make_env = |extra: &[(&str, &str)]| {
        let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                k != "VIRTUAL_ENV"
                    && k != "XDG_CACHE_HOME"
                    && k != "VCI_PYTEST_PROBE_CACHE"
                    && k != "VCI_PROBE_CACHE"
                    && !extra.iter().any(|(ek, _)| k == *ek)
            })
            .collect();
        vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
        for (k, v) in extra {
            vars.push(((*k).into(), (*v).into()));
        }
        Some(vars)
    };

    // 1. Live probe (cache disabled) vs first cached probe vs warm cached probe
    // must return identical ToolVersions and InstalledExternals.
    let live_env = make_env(&[("VCI_PYTEST_PROBE_CACHE", "0")]);
    let live_adapter = adapter(&dir);
    let live_v = live_adapter.tool_versions_with_env(&live_env).unwrap();
    let live_ext = live_adapter
        .installed_externals(&live_env)
        .unwrap()
        .unwrap();

    let cache_dir = xdg.join("vci/pytest-probe-v2");
    assert!(
        !cache_dir.exists(),
        "VCI_PYTEST_PROBE_CACHE=0 must not create cache files"
    );

    let cached_env = make_env(&[]);
    let cold_adapter = adapter(&dir);
    let cold_v = cold_adapter.tool_versions_with_env(&cached_env).unwrap();
    let cold_ext = cold_adapter
        .installed_externals(&cached_env)
        .unwrap()
        .unwrap();
    drop(cold_adapter);
    assert_eq!(cold_v, live_v);
    assert_eq!(cold_ext, live_ext);

    let entries: Vec<_> = std::fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "expected 1 probe cache entry: {entries:?}"
    );
    let cache_file = entries[0].path();

    // Warm cache hit on a fresh adapter instance.
    let warm_adapter = adapter(&dir);
    assert_eq!(
        warm_adapter.tool_versions_with_env(&cached_env).unwrap(),
        live_v
    );
    assert_eq!(
        warm_adapter
            .installed_externals(&cached_env)
            .unwrap()
            .unwrap(),
        live_ext
    );

    // 2. Corrupt cache file: must fall back cleanly to live probe and repair cache.
    std::fs::write(&cache_file, b"{corrupt json").unwrap();
    let repair_adapter = adapter(&dir);
    assert_eq!(
        repair_adapter.tool_versions_with_env(&cached_env).unwrap(),
        live_v
    );
    drop(repair_adapter);
    let repaired = std::fs::read_to_string(&cache_file).unwrap();
    assert!(
        repaired.contains("sha256"),
        "cache should be rewritten: {repaired}"
    );

    // 3. Mutating venv site-packages (dropping a stray dist-info) invalidates the
    // cache and triggers live `uv run`, which observes the new distribution (and
    // removing it invalidates back to the original clean ToolVersions).
    let site_packages = std::fs::read_dir(dir.join(".venv/lib"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("site-packages"))
        .find(|p| p.is_dir())
        .expect("venv site-packages");
    let stray = site_packages.join("stray_pkg-1.0.0.dist-info");
    std::fs::create_dir_all(&stray).unwrap();
    std::fs::write(stray.join("METADATA"), "Name: stray-pkg\nVersion: 1.0.0\n").unwrap();
    let after_venv_edit = adapter(&dir);
    let v_after = after_venv_edit.tool_versions_with_env(&cached_env).unwrap();
    assert!(
        v_after
            .python_dists
            .contains(&"stray-pkg==1.0.0".to_owned()),
        "venv mutation must invalidate cache and observe stray-pkg: {v_after:?}"
    );
    drop(after_venv_edit);
    std::fs::remove_dir_all(&stray).unwrap();
    let after_cleanup = adapter(&dir);
    assert_eq!(
        after_cleanup.tool_versions_with_env(&cached_env).unwrap(),
        live_v
    );

    // 4. Env var change creates a distinct cache key.
    let env_utf8 = make_env(&[("PYTHONUTF8", "1")]);
    let utf8_adapter = adapter(&dir);
    assert_eq!(
        utf8_adapter.tool_versions_with_env(&env_utf8).unwrap(),
        live_v
    );
    drop(utf8_adapter);
    let count_after_env = std::fs::read_dir(&cache_dir).unwrap().count();
    assert_eq!(
        count_after_env, 2,
        "env change must produce a new cache key"
    );

    // 5. Unwritable cache directory falls back cleanly without failing.
    let blocked_xdg = dir.parent().unwrap().join("blocked-xdg");
    std::fs::create_dir_all(&blocked_xdg).unwrap();
    std::fs::write(blocked_xdg.join("vci"), b"not-a-dir").unwrap();
    let mut blocked_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != "VIRTUAL_ENV" && k != "XDG_CACHE_HOME" && k != "HOME")
        .collect();
    blocked_vars.push((
        "XDG_CACHE_HOME".into(),
        blocked_xdg.clone().into_os_string(),
    ));
    blocked_vars.push(("HOME".into(), blocked_xdg.into_os_string()));
    let blocked_env = Some(blocked_vars);
    let unwritable_adapter = adapter(&dir);
    assert_eq!(
        unwritable_adapter
            .tool_versions_with_env(&blocked_env)
            .unwrap(),
        live_v
    );
}

#[test]
fn pytest_probe_cache_hits_across_fresh_clones_via_xdg() {
    if !uv_available() {
        return;
    }
    let Some((_ta, dir_a)) = copy_fixture() else {
        return;
    };
    let Some((_tb, dir_b)) = copy_fixture() else {
        return;
    };
    assert_ne!(dir_a, dir_b);

    // Sync clone B's .venv upfront so both clones have identical locked venvs.
    let sync_b = std::process::Command::new("uv")
        .args(["sync", "--locked"])
        .current_dir(&dir_b)
        .env_remove("VIRTUAL_ENV")
        .status()
        .unwrap();
    assert!(sync_b.success(), "uv sync --locked failed in clone B");

    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = camino::Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();

    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
        })
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env = Some(vars);

    // Clone A populates the portable XDG probe cache.
    let a = adapter(&dir_a);
    let tv_a = a.tool_versions_with_env(&env).unwrap();
    let ext_a = a.installed_externals(&env).unwrap().unwrap();
    drop(a);

    let cache_dir = xdg.join("vci/pytest-probe-v2");
    let entries_a: Vec<_> = std::fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries_a.len(), 1, "expected 1 portable cache file");
    let cache_file = entries_a[0].path();
    let mtime_before = std::fs::metadata(&cache_file).unwrap().modified().unwrap();

    // Clone B hits Clone A's portable XDG entry (file count stays 1, mtime untouched).
    let b = adapter(&dir_b);
    let tv_b = b.tool_versions_with_env(&env).unwrap();
    let ext_b = b.installed_externals(&env).unwrap().unwrap();
    drop(b);
    assert_eq!(tv_b, tv_a);
    assert_eq!(ext_b, ext_a);
    assert_eq!(
        std::fs::read_dir(&cache_dir).unwrap().count(),
        1,
        "clone B must reuse clone A's portable XDG cache key"
    );
    assert_eq!(
        std::fs::metadata(&cache_file).unwrap().modified().unwrap(),
        mtime_before,
        "clone B must hit without rewriting the portable XDG cache entry"
    );

    // Mutating clone B's .venv invalidates the cross-clone hit fail-closed.
    let site_b = std::fs::read_dir(dir_b.join(".venv/lib"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("site-packages"))
        .find(|p| p.is_dir())
        .expect("clone B site-packages");
    let stray = site_b.join("cross_clone_stray-1.0.0.dist-info");
    std::fs::create_dir_all(&stray).unwrap();
    std::fs::write(
        stray.join("METADATA"),
        "Name: cross-clone-stray\nVersion: 1.0.0\n",
    )
    .unwrap();
    let b_after = adapter(&dir_b);
    let tv_after = b_after.tool_versions_with_env(&env).unwrap();
    assert!(
        tv_after
            .python_dists
            .contains(&"cross-clone-stray==1.0.0".to_owned()),
        "mutating clone B venv must invalidate portable cache hit: {tv_after:?}"
    );
}

#[cfg(unix)]
#[test]
fn pytest_run_precompiles_empty_xdg_despite_shipped_pycache_and_invalidates_fail_closed() {
    if !uv_available()
        || std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            < 2
    {
        return;
    }
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    // `fixtures/pytest-abcd` ships a 2-component `.python-version` (`3.14`),
    // which `verify_direct_venv` intentionally fails closed on; pin the exact
    // 3-component patch version (matching `demo/pytest-app`) and re-sync
    // `.venv` so the direct-venv path and background pycache precompiler
    // exercise end-to-end.
    let py_ver_out = std::process::Command::new(dir.join(".venv/bin/python").as_str())
        .args([
            "-S",
            "-c",
            "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')",
        ])
        .output()
        .unwrap();
    assert!(py_ver_out.status.success());
    let exact_py_ver = String::from_utf8_lossy(&py_ver_out.stdout)
        .trim()
        .to_owned();
    std::fs::write(dir.join(".python-version"), format!("{exact_py_ver}\n")).unwrap();
    let _ = std::fs::remove_dir_all(dir.join(".venv"));
    let sync = std::process::Command::new("uv")
        .args(["sync", "--locked", "--quiet"])
        .current_dir(&dir)
        .env_remove("VIRTUAL_ENV")
        .status()
        .unwrap();
    assert!(sync.success(), "uv sync --locked failed");

    // Run bare `uv run --locked pytest` first so shipped `__pycache__/*.pyc`
    // exists in `.venv` site-packages and stdlib.
    let bare = std::process::Command::new("uv")
        .args(["run", "--locked", "pytest", "-q", "tests/test_a.py"])
        .current_dir(&dir)
        .env_remove("VIRTUAL_ENV")
        .env_remove("PYTHONPYCACHEPREFIX")
        .status()
        .unwrap();
    assert!(bare.success(), "bare uv run pytest failed");

    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = camino::Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "PYTHONDONTWRITEBYTECODE"
                && k != "PYTHONOPTIMIZE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
        })
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env = Some(vars);

    // Cold XDG run with shipped `__pycache__` present must still populate
    // `XDG_CACHE_HOME/vci/pycache` via the background precompiler.
    let a = adapter(&dir);
    let r1 = a.run_collect(&["tests/test_a.py".into()], &env).unwrap();
    assert_eq!(r1.exit_code, Some(0));
    drop(a);

    fn count_matching_pycs(root: &std::path::Path, needle: &str) -> usize {
        let mut n = 0;
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.to_string_lossy().contains(needle)
                    && p.extension().and_then(|s| s.to_str()) == Some("pyc")
                {
                    n += 1;
                }
            }
        }
        n
    }

    let pycache_root = xdg.join("vci/pycache");
    assert!(
        count_matching_pycs(pycache_root.as_std_path(), "_pytest/config/__init__.") >= 1,
        "expected bg precompiler to populate _pytest/config/__init__.*.pyc inside empty XDG despite shipped __pycache__"
    );
    assert!(
        count_matching_pycs(pycache_root.as_std_path(), "/inspect.") >= 1,
        "expected bg precompiler to populate stdlib inspect.*.pyc inside empty XDG despite shipped __pycache__"
    );

    // Warm XDG run succeeds and preserves cache contents.
    let a2 = adapter(&dir);
    let r2 = a2.run_collect(&["tests/test_a.py".into()], &env).unwrap();
    assert_eq!(r2.exit_code, Some(0));
    drop(a2);

    // Fail-closed invalidation check: mutating `uv.toml` must invalidate the
    // cached probe & direct-venv entries cleanly without stale hits.
    let tv_before = adapter(&dir).tool_versions_with_env(&env).unwrap();
    std::fs::write(dir.join("uv.toml"), "# trigger config invalidation\n").unwrap();
    let tv_after = adapter(&dir).tool_versions_with_env(&env).unwrap();
    assert_eq!(tv_after, tv_before);
    let probe_cache_dir = xdg.join("vci/pytest-probe-v2");
    assert!(
        std::fs::read_dir(&probe_cache_dir).unwrap().count() >= 2,
        "adding uv.toml must miss previous portable probe cache key fail-closed"
    );
}

#[test]
#[cfg(unix)]
fn cold_xdg_single_and_multi_unit_preserve_toolchain_and_attestation_parity() {
    if !uv_available() {
        return;
    }
    let Some((_tmp, dir)) = copy_fixture() else {
        return;
    };
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(std::fs::canonicalize(xdg_tmp.path()).unwrap()).unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
        })
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env = Some(vars);

    let cold_tv = adapter(&dir).tool_versions_with_env(&env).unwrap();
    let warm_tv = adapter(&dir).tool_versions_with_env(&env).unwrap();
    assert_eq!(cold_tv, warm_tv);

    let single = adapter(&dir)
        .run_collect(&["tests/test_a.py".into()], &env)
        .unwrap();
    assert_eq!(single.exit_code, Some(0));
    assert_eq!(single.files.len(), 1);

    let multi = adapter(&dir)
        .run_collect(&["tests/test_a.py".into(), "tests/test_b.py".into()], &env)
        .unwrap();
    assert_eq!(multi.exit_code, Some(0));
    assert_eq!(multi.files.len(), 2);
}

#[test]
#[cfg(unix)]
fn python_elf_v1_xdg_cache_reused_across_fresh_project_copy() {
    if !uv_available() {
        return;
    }
    let Some((_tmp_a, dir_a)) = copy_fixture() else {
        return;
    };
    let Some((_tmp_b, dir_b)) = copy_fixture() else {
        return;
    };
    // Pin `.python-version` to the exact installed CPython patch version so the
    // pure-Rust direct-venv + Linux ELF probe path is guaranteed to engage.
    let py_ver_out = Command::new(dir_a.join(".venv/bin/python"))
        .args([
            "-c",
            "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')",
        ])
        .output()
        .unwrap();
    assert!(py_ver_out.status.success());
    let exact_py_ver = String::from_utf8_lossy(&py_ver_out.stdout)
        .trim()
        .to_owned();
    for d in [&dir_a, &dir_b] {
        std::fs::write(d.join(".python-version"), format!("{exact_py_ver}\n")).unwrap();
        let _ = std::fs::remove_dir_all(d.join(".venv"));
        let sync = Command::new("uv")
            .args(["sync", "--locked", "--link-mode=copy", "--quiet"])
            .current_dir(d)
            .env_remove("VIRTUAL_ENV")
            .status()
            .unwrap();
        assert!(sync.success(), "uv sync --locked failed");
    }
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(std::fs::canonicalize(xdg_tmp.path()).unwrap()).unwrap();
    let base_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
                && k != "LD_LIBRARY_PATH"
        })
        .collect();

    let mut vars_cached = base_vars.clone();
    vars_cached.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env_cached = Some(vars_cached);

    let mut vars_nocache = base_vars;
    vars_nocache.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    vars_nocache.push(("VCI_PYTEST_PROBE_CACHE".into(), "0".into()));
    let env_nocache = Some(vars_nocache);

    // 1. Cold run on project A populates XDG `python-elf-v1` (when direct venv
    //    probe runs on Linux) and produces authoritative ToolVersions.
    let tv_a = adapter(&dir_a).tool_versions_with_env(&env_cached).unwrap();
    #[cfg(target_os = "linux")]
    {
        let elf_dir = xdg.join("vci/python-elf-v1");
        assert!(
            elf_dir.as_std_path().is_dir()
                && std::fs::read_dir(&elf_dir)
                    .unwrap()
                    .filter_map(Result::ok)
                    .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json")),
            "expected Linux pure-Rust probe to populate XDG python-elf-v1 cache"
        );
    }

    // 2. Strip every other XDG bucket so project B starts like a brand-new
    //    repo/worktree sharing only `vci/python-elf-v1` for the host CPython.
    let vci_xdg = xdg.join("vci");
    if let Ok(rd) = std::fs::read_dir(&vci_xdg) {
        for ent in rd.flatten() {
            if ent.file_name() != "python-elf-v1" {
                let p = ent.path();
                if p.is_dir() {
                    let _ = std::fs::remove_dir_all(&p);
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }

    let tv_b_cached = adapter(&dir_b).tool_versions_with_env(&env_cached).unwrap();
    let tv_b_uncached = adapter(&dir_b)
        .tool_versions_with_env(&env_nocache)
        .unwrap();
    assert_eq!(tv_b_cached, tv_a);
    assert_eq!(tv_b_cached, tv_b_uncached);
}

#[test]
#[cfg(unix)]
fn pytest_adapter_coalesced_elf_and_memo_parity_live() {
    if !uv_available() {
        return;
    }
    let Some((_tmp, dir)) = copy_fixture() else {
        return;
    };
    let py_ver_out = Command::new(dir.join(".venv/bin/python"))
        .args([
            "-c",
            "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')",
        ])
        .output()
        .unwrap();
    assert!(py_ver_out.status.success());
    let exact_py_ver = String::from_utf8_lossy(&py_ver_out.stdout)
        .trim()
        .to_owned();
    std::fs::write(dir.join(".python-version"), format!("{exact_py_ver}\n")).unwrap();
    let _ = std::fs::remove_dir_all(dir.join(".venv"));
    let sync = Command::new("uv")
        .args(["sync", "--locked", "--link-mode=copy", "--quiet"])
        .current_dir(&dir)
        .env_remove("VIRTUAL_ENV")
        .status()
        .unwrap();
    assert!(sync.success(), "uv sync --locked failed");

    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(std::fs::canonicalize(xdg_tmp.path()).unwrap()).unwrap();
    let base_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
                && k != "VCI_PYTEST_NO_PURE_RUST_ELF"
                && k != "LD_LIBRARY_PATH"
        })
        .collect();

    let mut vars_elf = base_vars.clone();
    vars_elf.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    vars_elf.push(("VCI_PYTEST_PROBE_CACHE".into(), "0".into()));
    let env_elf = Some(vars_elf);

    let mut vars_subproc = base_vars;
    vars_subproc.push(("XDG_CACHE_HOME".into(), xdg.into_os_string()));
    vars_subproc.push(("VCI_PYTEST_PROBE_CACHE".into(), "0".into()));
    vars_subproc.push(("VCI_PYTEST_NO_PURE_RUST_ELF".into(), "1".into()));
    let env_subproc = Some(vars_subproc);

    let tv_elf = adapter(&dir).tool_versions_with_env(&env_elf).unwrap();
    let tv_subproc = adapter(&dir).tool_versions_with_env(&env_subproc).unwrap();
    assert_eq!(
        tv_elf, tv_subproc,
        "coalesced pure-Rust ELF probe must match real Python subprocess probe byte-for-byte"
    );
}

#[test]
#[cfg(unix)]
fn pytest_adapter_uv_lock_same_tick_invalidation_and_worktree_commondir() {
    if !uv_available() {
        return;
    }
    let Some((_tmp, dir)) = copy_fixture() else {
        return;
    };

    // Set up a linked-worktree `.git` pointer + `commondir` pointing to an
    // external common git dir so `cache_util::find_git_repo_from_canonical`
    // and its `commondir` cache are exercised end-to-end.
    let git_parent = tempfile::tempdir().unwrap();
    let git_base =
        Utf8PathBuf::from_path_buf(std::fs::canonicalize(git_parent.path()).unwrap()).unwrap();
    let common_git_1 = git_base.join("common1.git");
    let common_git_2 = git_base.join("common2.git");
    let wt_git = common_git_1.join("worktrees/wt1");
    std::fs::create_dir_all(&wt_git).unwrap();
    std::fs::create_dir_all(&common_git_2).unwrap();
    std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
    std::fs::write(dir.join(".git"), format!("gitdir: {wt_git}\n")).unwrap();

    let blocked_xdg = git_base.join("blocked-xdg");
    std::fs::create_dir_all(&blocked_xdg).unwrap();
    std::fs::write(blocked_xdg.join("vci"), b"not-a-dir").unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
                && k != "LD_LIBRARY_PATH"
        })
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), blocked_xdg.into_os_string()));
    let mut vars2 = vars.clone();
    vars2.push(("PYTHONUTF8".into(), "1".into()));
    let env = Some(vars);
    let env2 = Some(vars2);

    let wait_for_dir = |p: &Utf8Path| {
        for _ in 0..50 {
            if p.as_std_path().is_dir() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        p.as_std_path().is_dir()
    };

    let tv1 = adapter(&dir).tool_versions_with_env(&env).unwrap();
    let tv2 = adapter(&dir).tool_versions_with_env(&env).unwrap();
    assert_eq!(tv1, tv2);
    assert!(
        wait_for_dir(&common_git_1.join("vci")),
        "worktree commondir must route repo-scoped cache to common_git_1/vci"
    );

    // Mutate `commondir` to point at `common_git_2` (after > 20 ms so directory
    // mtime advances) and verify `cache_util`'s commondir cache invalidates and
    // routes subsequent cache writes to `common_git_2/vci`.
    std::thread::sleep(std::time::Duration::from_millis(25));
    std::fs::write(wt_git.join("commondir"), format!("{common_git_2}\n")).unwrap();
    let tv_wt2 = adapter(&dir).tool_versions_with_env(&env2).unwrap();
    assert_eq!(tv_wt2, tv1);
    assert!(
        wait_for_dir(&common_git_2.join("vci")),
        "mutated commondir must invalidate commondir cache and populate common_git_2/vci"
    );

    // Same-tick same-length corruption of `uv.lock` must invalidate the probe
    // cache and `verify_direct_venv` fail-closed rather than serving stale bytes.
    let lock_path = dir.join("uv.lock");
    let orig_lock = std::fs::read(&lock_path).unwrap();
    assert!(orig_lock.len() >= 16);
    let mut mutated = orig_lock.clone();
    mutated[0] = b'!';
    mutated[1] = b'!';
    std::fs::write(&lock_path, &mutated).unwrap();

    assert!(
        adapter(&dir).tool_versions_with_env(&env).is_err(),
        "same-tick same-length uv.lock corruption must invalidate fail-closed"
    );

    // Restore original `uv.lock` and confirm recovery.
    std::fs::write(&lock_path, &orig_lock).unwrap();
    let tv3 = adapter(&dir).tool_versions_with_env(&env).unwrap();
    assert_eq!(tv3, tv1);
}

#[test]
#[cfg(target_os = "linux")]
fn pytest_adapter_cold_xdg_coalesces_cache_buckets_and_preserves_parity() {
    if !uv_available() {
        return;
    }
    let Some((_tmp, dir)) = copy_fixture() else {
        return;
    };
    // Pin `.python-version` to the exact installed CPython patch version so the
    // pure-Rust direct-venv + Linux ELF probe path is guaranteed to engage.
    let py_ver_out = Command::new(dir.join(".venv/bin/python"))
        .args([
            "-c",
            "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}')",
        ])
        .output()
        .unwrap();
    assert!(py_ver_out.status.success());
    let exact_py_ver = String::from_utf8_lossy(&py_ver_out.stdout)
        .trim()
        .to_owned();
    std::fs::write(dir.join(".python-version"), format!("{exact_py_ver}\n")).unwrap();
    let _ = std::fs::remove_dir_all(dir.join(".venv"));
    let sync = Command::new("uv")
        .args(["sync", "--locked", "--link-mode=copy", "--quiet"])
        .current_dir(&dir)
        .env_remove("VIRTUAL_ENV")
        .status()
        .unwrap();
    assert!(sync.success(), "uv sync --locked failed");
    // Ensure fixture files are past the 20 ms racy-stat window so
    // `pytest-probe-stat-v1` and `python-elf-v1` both stabilize on cold write.
    std::thread::sleep(std::time::Duration::from_millis(50));

    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(std::fs::canonicalize(xdg_tmp.path()).unwrap()).unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
                && k != "LD_LIBRARY_PATH"
        })
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env_cached = Some(vars.clone());
    let mut vars_nocache = vars;
    vars_nocache.push(("VCI_PYTEST_PROBE_CACHE".into(), "0".into()));
    let env_nocache = Some(vars_nocache);

    // Cold probe populates coalesced XDG buckets (dropping adapter joins bg writes).
    let tv_cold = adapter(&dir).tool_versions_with_env(&env_cached).unwrap();
    let tv_nocache = adapter(&dir).tool_versions_with_env(&env_nocache).unwrap();
    assert_eq!(tv_cold, tv_nocache);

    let vci_dir = xdg.join("vci");
    assert!(
        vci_dir.join("python-elf-v1").as_std_path().is_dir(),
        "expected python-elf-v1 bucket"
    );
    assert!(
        vci_dir.join("pytest-probe-v2").as_std_path().is_dir(),
        "expected pytest-probe-v2 bucket"
    );
    assert!(
        vci_dir.join("pytest-probe-stat-v1").as_std_path().is_dir(),
        "expected pytest-probe-stat-v1 bucket"
    );
    assert!(
        !vci_dir.join("pytest-base-interp-v1").as_std_path().exists(),
        "base_interp must coalesce into python-elf-v1 on cold pure-Rust probe"
    );
    assert!(
        !vci_dir.join("pytest-direct-venv-v1").as_std_path().exists(),
        "direct_venv must coalesce into pytest-probe-stat-v1 on cold probe"
    );

    // Warm follow-up probe and a fresh `run_plain` execution must both hit the
    // coalesced caches cleanly with identical results.
    let tv_warm = adapter(&dir).tool_versions_with_env(&env_cached).unwrap();
    assert_eq!(tv_warm, tv_cold);
}

#[test]
#[cfg(target_os = "linux")]
fn pytest_adapter_warm_precompile_stamp_and_cold_lazy_walk_parity() {
    if !uv_available() {
        return;
    }
    let Some((_tmp, dir)) = copy_fixture() else {
        return;
    };
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(std::fs::canonicalize(xdg_tmp.path()).unwrap()).unwrap();
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            k != "VIRTUAL_ENV"
                && k != "XDG_CACHE_HOME"
                && k != "PYTHONPYCACHEPREFIX"
                && k != "VCI_PYTEST_PRECOMPILE"
                && k != "VCI_PYTEST_PROBE_CACHE"
                && k != "VCI_PROBE_CACHE"
                && k != "LD_LIBRARY_PATH"
        })
        .collect();
    vars.push(("XDG_CACHE_HOME".into(), xdg.clone().into_os_string()));
    let env = Some(vars);

    let units = vec!["tests/test_a.py".to_owned()];
    let ad = adapter(&dir);
    let r1 = ad.run_plain(&units, &env).unwrap();
    assert_eq!(r1, Some(0), "cold run failed");

    // Wait briefly so `.pyc` files written during the cold run age past the
    // 20 ms racy-stat window before the warm follow-up verifies sentinels.
    std::thread::sleep(std::time::Duration::from_millis(50));

    let r2 = ad.run_plain(&units, &env).unwrap();
    assert_eq!(r2, Some(0), "warm run #1 failed");

    let r3 = ad.run_plain(&units, &env).unwrap();
    assert_eq!(r3, Some(0), "warm run #2 failed");

    // Persistent pycache root must live under `$XDG_CACHE_HOME/vci/pycache`.
    let pycache_root = xdg.join("vci/pycache");
    assert!(
        pycache_root.as_std_path().is_dir(),
        "expected persistent pycache root at {pycache_root}"
    );
}
