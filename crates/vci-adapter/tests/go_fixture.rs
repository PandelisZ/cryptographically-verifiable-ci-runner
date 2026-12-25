//! Runs the real `fixtures/go-abcd` module through the Go adapter. Skipped
//! (with a message) when `go` is not installed or the fixture's modules
//! cannot be downloaded.

use std::process::Command;
use std::sync::Mutex;

use camino::{Utf8Path, Utf8PathBuf};
use vci_adapter::{Adapter, GoAdapter};

static GO_BIN_LOCK: Mutex<()> = Mutex::new(());

fn workspace_root() -> Utf8PathBuf {
    Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Utf8Path::parent)
        .unwrap()
        .to_owned()
}

/// Copy the fixture and download its modules; `None` (skipped) without go.
fn copy_fixture() -> Option<(tempfile::TempDir, Utf8PathBuf)> {
    match Command::new("go").arg("version").output() {
        Ok(o) if o.status.success() => {}
        _ => {
            eprintln!("SKIPPED: `go` is not installed; the Go adapter tests need it on PATH");
            return None;
        }
    }
    let t = tempfile::tempdir().unwrap();
    let dir = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap())
        .unwrap()
        .join("proj");
    let st = Command::new("cp")
        .arg("-R")
        .arg(workspace_root().join("fixtures/go-abcd").as_str())
        .arg(dir.as_str())
        .status()
        .unwrap();
    assert!(st.success());
    let out = Command::new("go")
        .args(["mod", "download"])
        .current_dir(&dir)
        .env_remove("GOFLAGS")
        .env_remove("GOWORK")
        .output()
        .unwrap();
    if !out.status.success() {
        eprintln!(
            "SKIPPED: `go mod download` failed for the fixture (offline without a module cache?): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some((t, dir))
}

/// A strict-mode-like environment: PATH and HOME (and the go locations if
/// set), nothing else.
fn env() -> vci_adapter::ChildEnv {
    let mut v = Vec::new();
    for k in [
        "PATH",
        "HOME",
        "GOPATH",
        "GOMODCACHE",
        "GOCACHE",
        "GOROOT",
        "TMPDIR",
    ] {
        if let Some(x) = std::env::var_os(k) {
            v.push((k.into(), x));
        }
    }
    Some(v)
}

#[test]
fn lists_and_collects_the_abcd_fixture() {
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    let a = {
        let _g = GO_BIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        GoAdapter::new(&dir)
    };
    let env = env();
    let listed: Vec<String> = a
        .list_test_files(&env)
        .unwrap()
        .iter()
        .map(|f| f.abs.strip_prefix(&dir).unwrap().to_string())
        .collect();
    assert_eq!(listed, ["a", "b", "c", "d"], "internal/text has no tests");

    let v = a.tool_versions_with_env(&env).unwrap();
    assert!(v.runner.starts_with("go1."), "{v:?}");
    assert!(
        v.go_env.iter().any(|e| e.starts_with("CGO_ENABLED=")),
        "{v:?}"
    );
    assert!(v.go_env.contains(&"GOWORK=".to_owned()), "{v:?}");

    let files: Vec<String> = ["b", "c", "d"].iter().map(|s| s.to_string()).collect();
    let out = a.run_collect(&files, &env).unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(out.files.len(), 3);
    let by = |id: &str| out.files.iter().find(|o| o.test_id == id).unwrap();

    let b = by("b");
    assert!(b.taints.is_empty(), "{:?}", b.taints);
    assert!(b.result.as_ref().unwrap().is_pass());
    assert_eq!(b.adapter, "go");
    assert_eq!(b.runner_version, v.runner);
    // Compile time: sources of b and of the package it imports, their
    // directory listings, go.mod.
    for f in ["b/b.go", "b/b_test.go", "internal/text/text.go", "go.mod"] {
        assert!(b.modules.contains(&dir.join(f)), "{f}: {:?}", b.modules);
    }
    assert!(b.readdirs.contains(&dir.join("b")));
    assert!(b.readdirs.contains(&dir.join("internal/text")));
    // Run time: the fixture, and the file read during package init.
    assert!(
        b.reads.contains(&dir.join("b/testdata/b.json")),
        "{:?}",
        b.reads
    );
    assert!(
        b.reads.contains(&dir.join("b/testdata/golden.txt")),
        "{:?}",
        b.reads
    );
    assert!(b.env_keys.contains("TZ") && !b.env_keys.contains("PWD"));
    assert!(b.externals.is_empty() && b.platform_files.is_empty());

    let c = by("c");
    assert!(c.taints.is_empty(), "{:?}", c.taints);
    assert!(
        c.modules.contains(&dir.join("c/data/x.txt")),
        "embedded file"
    );
    assert!(
        c.readdirs.contains(&dir.join("c/data")),
        "embed directory listing"
    );
    assert!(
        c.reads.contains(&dir.join("c/testdata/impl-x.txt")),
        "{:?}",
        c.reads
    );

    // d: the external module is recorded by version, and its extracted copy
    // in the module cache matched its go.sum hash (no module-cache taint).
    let d = by("d");
    assert!(d.taints.is_empty(), "{:?}", d.taints);
    assert!(
        d.externals
            .contains(&("golang.org/x/sync".to_owned(), "v0.20.0".to_owned())),
        "{:?}",
        d.externals
    );
    assert!(!d.modules.iter().any(|m| m.as_str().contains("x/sync@")));

    // The build list CI checks externals against.
    let ext = a.installed_externals(&env).unwrap().unwrap();
    assert_eq!(ext["golang.org/x/sync"], ["v0.20.0"]);
}

#[test]
fn run_collect_invokes_single_go_test_process_for_multiple_packages() {
    let Some((t, dir)) = copy_fixture() else {
        return;
    };
    let Some(real_go) = Command::new("which")
        .arg("go")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    else {
        return;
    };
    let inv_log = t.path().join("go-invocations.log");
    let wrapper = t.path().join("go-wrapper.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"test\" ]; then\n  printf '%s\\n' \"$*\" >> \"{}\"\nfi\nexec \"{}\" \"$@\"\n",
            inv_log.display(),
            real_go
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Point VCI_GO at the recording wrapper to prove all 4 packages run in one `go test` spawn.
    let a = {
        let _g = GO_BIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os(vci_adapter::GO_BIN_ENV);
        unsafe {
            std::env::set_var(vci_adapter::GO_BIN_ENV, &wrapper);
        }
        let adapter = GoAdapter::new(&dir);
        match prev {
            Some(v) => unsafe { std::env::set_var(vci_adapter::GO_BIN_ENV, v) },
            None => unsafe { std::env::remove_var(vci_adapter::GO_BIN_ENV) },
        }
        adapter
    };

    let env = env();
    let files: Vec<String> = ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect();
    let out = a.run_collect(&files, &env).unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(out.files.len(), 4);
    for o in &out.files {
        assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        assert!(
            o.result.as_ref().unwrap().is_pass(),
            "{}: {:?}",
            o.test_id,
            o.result
        );
    }

    let lines: Vec<String> = std::fs::read_to_string(&inv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly 1 `go test` process for 4 packages, got: {lines:?}"
    );
    for pkg in ["./a", "./b", "./c", "./d"] {
        assert!(lines[0].contains(pkg), "{pkg} missing from {:?}", lines[0]);
    }
}

#[test]
fn run_collect_multi_package_edge_cases_and_tmpdir_isolation() {
    let Some((_t, dir)) = copy_fixture() else {
        return;
    };
    let put = |rel: &str, body: &str| {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    // External _test package (`package xtest_test`).
    put(
        "xtest/x_test.go",
        "package xtest_test\n\nimport \"testing\"\n\nfunc TestExt(t *testing.T) { t.Run(\"sub\", func(t *testing.T) {}) }\n",
    );
    // Failing test package.
    put(
        "failpkg/fail_test.go",
        "package failpkg\n\nimport \"testing\"\n\nfunc TestFail(t *testing.T) { t.Fatal(\"boom\") }\n",
    );
    // Build failure package.
    put(
        "builderr/b_test.go",
        "package builderr\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) { _ = undefinedSymbol }\n",
    );
    // No test functions.
    put(
        "notests/n_test.go",
        "package notests\n\nfunc helper() int { return 1 }\n\nvar _ = helper\n",
    );
    // Skipped test.
    put(
        "skippkg/s_test.go",
        "package skippkg\n\nimport \"testing\"\n\nfunc TestS(t *testing.T) { t.Skip(\"later\") }\n",
    );
    // Two packages writing/reading the SAME fixed filename in os.TempDir():
    // private per-package TMPDIR ensures zero collision and zero taint.
    for (pkg, val) in [("tmpiso1", "one"), ("tmpiso2", "two")] {
        put(
            &format!("{pkg}/{pkg}_test.go"),
            &format!(
                "package {pkg}\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n\t\"testing\"\n)\n\nfunc TestTmp(t *testing.T) {{\n\tp := filepath.Join(os.TempDir(), \"fixed-name.txt\")\n\tif err := os.WriteFile(p, []byte(\"{val}\"), 0o600); err != nil {{\n\t\tt.Fatal(err)\n\t}}\n\tb, err := os.ReadFile(p)\n\tif err != nil || string(b) != \"{val}\" {{\n\t\tt.Fatalf(\"got %q, %v\", b, err)\n\t}}\n}}\n"
            ),
        );
    }
    // Build-tagged test package.
    put(
        "tagpkg/tag_test.go",
        "//go:build extra\n\npackage tagpkg\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) {}\n",
    );

    let a = {
        let _g = GO_BIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        GoAdapter::new(&dir)
    };
    let env = env();
    let files: Vec<String> = [
        "a", "xtest", "failpkg", "builderr", "notests", "skippkg", "tmpiso1", "tmpiso2",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let out = a.run_collect(&files, &env).unwrap();
    assert_eq!(out.exit_code, Some(1));
    assert_eq!(out.files.len(), files.len());
    let by = |id: &str| out.files.iter().find(|o| o.test_id == id).unwrap();

    for ok_id in ["a", "xtest", "tmpiso1", "tmpiso2"] {
        let o = by(ok_id);
        assert!(o.taints.is_empty(), "{ok_id} taints: {:?}", o.taints);
        assert!(
            o.result.as_ref().unwrap().is_pass(),
            "{ok_id} result: {:?}",
            o.result
        );
    }
    assert_eq!(by("xtest").result.as_ref().unwrap().tests, 2);

    assert_eq!(by("failpkg").result.as_ref().unwrap().state, "failed");
    assert_eq!(by("failpkg").result.as_ref().unwrap().failed, 1);

    assert_eq!(by("builderr").result.as_ref().unwrap().state, "failed");
    assert!(
        by("builderr")
            .taints
            .iter()
            .any(|t| t.contains("vci:no-testlog")),
        "{:?}",
        by("builderr").taints
    );

    assert_eq!(by("notests").result.as_ref().unwrap().state, "no-tests");
    assert_eq!(by("skippkg").result.as_ref().unwrap().skipped, 1);
    assert!(!by("skippkg").result.as_ref().unwrap().is_pass());

    // Multi-package run with GOFLAGS=-tags=extra.
    let mut tag_env = env.unwrap();
    tag_env.push(("GOFLAGS".into(), "-tags=extra".into()));
    let a_tag = {
        let _g = GO_BIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        GoAdapter::new(&dir)
    };
    let out_tag = a_tag
        .run_collect(&["a".into(), "tagpkg".into()], &Some(tag_env))
        .unwrap();
    assert_eq!(out_tag.exit_code, Some(0));
    for o in &out_tag.files {
        assert!(o.taints.is_empty(), "{}: {:?}", o.test_id, o.taints);
        assert!(
            o.result.as_ref().unwrap().is_pass(),
            "{}: {:?}",
            o.test_id,
            o.result
        );
    }
}

#[test]
fn run_collect_warm_hits_go_deps_cache_and_invalidates_on_edit() {
    let Some((t, dir)) = copy_fixture() else {
        return;
    };
    let Some(real_go) = Command::new("which")
        .arg("go")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    else {
        return;
    };
    let inv_log = t.path().join("go-all-invocations.log");
    let wrap_src_dir = t.path().join("go-wrapper-src");
    std::fs::create_dir_all(&wrap_src_dir).unwrap();
    std::fs::write(wrap_src_dir.join("go.mod"), "module wrapper\ngo 1.22\n").unwrap();
    std::fs::write(
        wrap_src_dir.join("main.go"),
        format!(
            r#"package main

import (
	"os"
	"os/exec"
)

func main() {{
	if len(os.Args) > 1 {{
		f, err := os.OpenFile({log:?}, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {{
			_, _ = f.WriteString(os.Args[1] + "\n")
			_ = f.Close()
		}}
	}}
	cmd := exec.Command({real_go:?}, os.Args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {{
		if ee, ok := err.(*exec.ExitError); ok {{
			os.Exit(ee.ExitCode())
		}}
		os.Exit(1)
	}}
}}
"#,
            log = inv_log.to_string_lossy(),
            real_go = real_go,
        ),
    )
    .unwrap();
    let wrapper = t.path().join(if cfg!(windows) {
        "go-all-wrapper.exe"
    } else {
        "go-all-wrapper"
    });
    let build = Command::new(&real_go)
        .args(["build", "-o"])
        .arg(&wrapper)
        .arg(".")
        .current_dir(&wrap_src_dir)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build native go wrapper failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let make_adapter = || {
        let _g = GO_BIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os(vci_adapter::GO_BIN_ENV);
        unsafe {
            std::env::set_var(vci_adapter::GO_BIN_ENV, &wrapper);
        }
        let adapter = GoAdapter::new(&dir);
        match prev {
            Some(v) => unsafe { std::env::set_var(vci_adapter::GO_BIN_ENV, v) },
            None => unsafe { std::env::remove_var(vci_adapter::GO_BIN_ENV) },
        }
        adapter
    };

    let xdg = t.path().join("xdg-cache");
    std::fs::create_dir_all(&xdg).unwrap();
    let mut vars = env().unwrap();
    vars.push(("XDG_CACHE_HOME".into(), xdg.into_os_string()));
    let run_env: vci_adapter::ChildEnv = Some(vars);
    let files: Vec<String> = ["a", "b", "c", "d"].iter().map(|s| s.to_string()).collect();

    // Run 1 (cold XDG): runs go env, go list -e -deps, and go test.
    let out1 = make_adapter().run_collect(&files, &run_env).unwrap();
    assert_eq!(out1.exit_code, Some(0));
    let log1 = std::fs::read_to_string(&inv_log).unwrap();
    assert!(
        log1.lines().any(|l| l == "list"),
        "cold run must invoke go list: {log1}"
    );
    assert!(
        log1.lines().any(|l| l == "test"),
        "cold run must invoke go test: {log1}"
    );

    // Run 2 (warm XDG, fresh GoAdapter): ONLY invokes `go test` (0 `go list`, 0 `go env`)!
    std::fs::write(&inv_log, "").unwrap();
    let out2 = make_adapter().run_collect(&files, &run_env).unwrap();
    assert_eq!(out2.exit_code, Some(0));
    let log2: Vec<String> = std::fs::read_to_string(&inv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        log2,
        vec!["test".to_owned()],
        "warm run_collect must hit go-probe-v2 and go-deps-v2 and only spawn `go test`, got: {log2:?}"
    );
    for (o1, o2) in out1.files.iter().zip(&out2.files) {
        assert_eq!(o1.test_id, o2.test_id);
        assert_eq!(o1.modules, o2.modules, "{}", o1.test_id);
        assert_eq!(o1.readdirs, o2.readdirs, "{}", o1.test_id);
        assert_eq!(o1.externals, o2.externals, "{}", o1.test_id);
        assert_eq!(o1.taints, o2.taints, "{}", o1.test_id);
    }

    // Run 3 (comment + body-only edit to b/b.go): hits header-keyed go-deps-v2 with 0 `go list`!
    let b_go = dir.join("b/b.go");
    let orig_b = std::fs::read_to_string(&b_go).unwrap();
    let body_edited = orig_b.replace(
        "func Greet(greeting string) string { return text.Shout(greeting) }",
        "// body/comment edit hits go-deps-v2\nfunc Greet(greeting string) string {\n\ts := text.Shout(greeting)\n\treturn s\n}",
    );
    assert_ne!(body_edited, orig_b);
    std::fs::write(&b_go, &body_edited).unwrap();
    std::fs::write(&inv_log, "").unwrap();
    let out3 = make_adapter().run_collect(&files, &run_env).unwrap();
    assert_eq!(out3.exit_code, Some(0));
    let log3: Vec<String> = std::fs::read_to_string(&inv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        log3,
        vec!["test".to_owned()],
        "comment/body-only edit to b/b.go must hit go-deps-v2 with 0 `go list`, got: {log3:?}"
    );
    for (o1, o3) in out1.files.iter().zip(&out3.files) {
        assert_eq!(o1.test_id, o3.test_id);
        assert_eq!(o1.modules, o3.modules, "{}", o1.test_id);
        assert_eq!(o1.readdirs, o3.readdirs, "{}", o1.test_id);
        assert_eq!(o1.externals, o3.externals, "{}", o1.test_id);
        assert_eq!(o1.taints, o3.taints, "{}", o1.test_id);
    }

    // Run 4 (import edit to b/b.go): invalidates go-deps-v2 fail-closed and re-runs `go list`.
    let import_edited = "// Package b turns a greeting into a shout.\npackage b\n\nimport (\n\t\"strings\"\n\n\t\"example.com/abcd/internal/text\"\n)\n\n// Greet shouts the greeting.\nfunc Greet(greeting string) string { return strings.TrimSpace(text.Shout(greeting)) }\n";
    std::fs::write(&b_go, import_edited).unwrap();
    std::fs::write(&inv_log, "").unwrap();
    let out4 = make_adapter().run_collect(&files, &run_env).unwrap();
    assert_eq!(out4.exit_code, Some(0));
    let log4: Vec<String> = std::fs::read_to_string(&inv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        log4.iter().any(|l| l == "list"),
        "import edit to b/b.go must invalidate go-deps-v2 and re-run `go list`, got: {log4:?}"
    );
    assert!(log4.iter().any(|l| l == "test"), "{log4:?}");

    // Run 5 (directive edit to b/b.go with identical imports): invalidates go-deps-v2 fail-closed and re-runs `go list`.
    let directive_edited = import_edited.replace("func Greet(", "//go:noinline\nfunc Greet(");
    assert_ne!(directive_edited, import_edited);
    std::fs::write(&b_go, directive_edited).unwrap();
    std::fs::write(&inv_log, "").unwrap();
    let out5 = make_adapter().run_collect(&files, &run_env).unwrap();
    assert_eq!(out5.exit_code, Some(0));
    let log5: Vec<String> = std::fs::read_to_string(&inv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        log5.iter().any(|l| l == "list"),
        "directive edit to b/b.go must invalidate go-deps-v2 and re-run `go list`, got: {log5:?}"
    );
    assert!(log5.iter().any(|l| l == "test"), "{log5:?}");
}

#[test]
fn direct_go_env_cold_plan_parity_and_fail_closed_fallback() {
    let Some((_fixture_tmp, dir)) = copy_fixture() else {
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let xdg_cache = t.path().join("xdg-cache");
    let xdg_cfg = t.path().join("xdg-cfg");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&xdg_cache).unwrap();
    std::fs::create_dir_all(&xdg_cfg).unwrap();

    let mut base_vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = vec![
        ("HOME".into(), home.clone().into_os_string()),
        ("XDG_CACHE_HOME".into(), xdg_cache.clone().into_os_string()),
        ("XDG_CONFIG_HOME".into(), xdg_cfg.clone().into_os_string()),
    ];
    for k in ["PATH", "GOCACHE"] {
        if let Some(v) = std::env::var_os(k) {
            base_vars.push((k.into(), v));
        }
    }
    let direct_env: vci_adapter::ChildEnv = Some(base_vars.clone());

    // 1. Direct cold plan probe on real `go` binary.
    let a_direct = GoAdapter::new(&dir);
    let direct_files = a_direct.list_test_files(&direct_env).unwrap();
    let direct_tv = a_direct.tool_versions_with_env(&direct_env).unwrap();
    let direct_ext = a_direct.installed_externals(&direct_env).unwrap();

    // 2. Force fallback to live `go env -json` via explicit empty GOENV file + cache off,
    //    and prove exact parity on ToolVersions, InstalledExternals, and ListedFiles.
    let empty_goenv = t.path().join("empty.goenv");
    std::fs::write(&empty_goenv, "").unwrap();
    let mut live_vars = base_vars.clone();
    live_vars.push(("GOENV".into(), empty_goenv.into_os_string()));
    live_vars.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
    let live_env: vci_adapter::ChildEnv = Some(live_vars);

    let a_live = GoAdapter::new(&dir);
    let live_files = a_live.list_test_files(&live_env).unwrap();
    let live_tv = a_live.tool_versions_with_env(&live_env).unwrap();
    let live_ext = a_live.installed_externals(&live_env).unwrap();

    assert_eq!(direct_files, live_files, "listed files parity");
    assert_eq!(direct_tv, live_tv, "ToolVersions parity");
    assert_eq!(direct_ext, live_ext, "InstalledExternals parity");

    // 3. Non-empty default user go/env file forces fail-closed fallback (picks up GOFLAGS).
    let default_goenv = xdg_cfg.join("go/env");
    std::fs::create_dir_all(default_goenv.parent().unwrap()).unwrap();
    std::fs::write(&default_goenv, "GOFLAGS=-trimpath\n").unwrap();
    let mut cfg_vars = base_vars.clone();
    cfg_vars.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
    let cfg_env: vci_adapter::ChildEnv = Some(cfg_vars);
    let tv_cfg = GoAdapter::new(&dir)
        .tool_versions_with_env(&cfg_env)
        .unwrap();
    assert!(
        tv_cfg.go_env.iter().any(|s| s == "GOFLAGS=-trimpath"),
        "non-empty user go/env must force fallback and record GOFLAGS=-trimpath: {:?}",
        tv_cfg.go_env
    );
    std::fs::remove_file(&default_goenv).unwrap();

    // 4. CGO_ENABLED=0 is handled directly (matching vci.toml set) and records CGO_ENABLED=0.
    let mut cgo_vars = base_vars.clone();
    cgo_vars.push(("CGO_ENABLED".into(), "0".into()));
    let cgo_env: vci_adapter::ChildEnv = Some(cgo_vars);
    let tv_cgo = GoAdapter::new(&dir)
        .tool_versions_with_env(&cgo_env)
        .unwrap();
    assert!(
        tv_cgo.go_env.iter().any(|s| s == "CGO_ENABLED=0"),
        "CGO_ENABLED=0 must record CGO_ENABLED=0: {:?}",
        tv_cgo.go_env
    );

    // 5. CGO_CFLAGS override forces fail-closed fallback cleanly.
    let mut cgo_flags_vars = base_vars;
    cgo_flags_vars.push(("CGO_CFLAGS".into(), "-O2".into()));
    cgo_flags_vars.push(("VCI_GO_PROBE_CACHE".into(), "0".into()));
    let cgo_flags_env: vci_adapter::ChildEnv = Some(cgo_flags_vars);
    let tv_cgo_flags = GoAdapter::new(&dir)
        .tool_versions_with_env(&cgo_flags_env)
        .unwrap();
    assert_eq!(tv_cgo_flags.runner, live_tv.runner);
}
