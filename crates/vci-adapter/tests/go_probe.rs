//! Soundness & regression tests for Go adapter probing: stat-free regular file
//! reads, conditional `fstat` elision (`VCI_PLAN_RECHECK=1` / `VCI_GO_PROBE_CACHE=0`),
//! direct-plan coalescing across concurrent `list_test_files` + `tool_versions` +
//! `installed_externals`, FIFO/symlink fail-closed behavior, and ancestor `go.work`
//! cache invalidation.

use std::ffi::OsString;
use std::process::Command;

use camino::Utf8PathBuf;
use vci_adapter::{Adapter, ChildEnv, GoAdapter};

fn have_go() -> bool {
    Command::new("go")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn base_env(xdg: &Utf8PathBuf, extra: &[(&str, &str)]) -> ChildEnv {
    let mut vars: Vec<(OsString, OsString)> = Vec::new();
    for k in [
        "PATH",
        "HOME",
        "GOPATH",
        "GOMODCACHE",
        "GOCACHE",
        "GOROOT",
        "TMPDIR",
    ] {
        if let Some(v) = std::env::var_os(k) {
            vars.push((k.into(), v));
        }
    }
    vars.push(("XDG_CACHE_HOME".into(), xdg.as_str().into()));
    for (k, v) in extra {
        vars.push(((*k).into(), (*v).into()));
    }
    Some(vars)
}

fn write_sample_module(proj: &Utf8PathBuf) {
    std::fs::create_dir_all(proj.join("a")).unwrap();
    std::fs::create_dir_all(proj.join("c/data")).unwrap();
    std::fs::create_dir_all(proj.join("big")).unwrap();
    std::fs::write(
        proj.join("go.mod"),
        "module example.com/probetest\n\ngo 1.22\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("a/a.go"),
        "package a\nfunc A() int { return 1 }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("a/a_test.go"),
        "package a\nimport \"testing\"\nfunc TestA(t *testing.T) { if A() != 1 { t.Fatal() } }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("c/c.go"),
        "package c\nimport _ \"embed\"\n//go:embed data/x.txt\nvar X string\n",
    )
    .unwrap();
    std::fs::write(proj.join("c/data/x.txt"), "hello\n").unwrap();
    std::fs::write(
        proj.join("c/c_test.go"),
        "package c\nimport \"testing\"\nfunc TestC(t *testing.T) { if X == \"\" { t.Fatal() } }\n",
    )
    .unwrap();

    // > 32 KiB `.go` test file exercises the stat-free `pread` -> `fstat` +
    // `lseek` + `read_to_end` fallback path under `VCI_PLAN_RECHECK=1`.
    let mut big_src = String::from("package big\n\nimport \"testing\"\n\n");
    for i in 0..700 {
        big_src.push_str(&format!(
            "// padding line {i:04}: deterministic comment filler to exceed 32768 bytes\n"
        ));
    }
    big_src.push_str("func TestBig(t *testing.T) {}\n");
    assert!(big_src.len() > 32 * 1024);
    std::fs::write(proj.join("big/big_test.go"), big_src).unwrap();
}

#[test]
fn go_probe_cold_warm_recheck_and_large_source_parity() {
    if !have_go() {
        eprintln!("SKIPPED: `go` is not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
    let proj = root.join("proj");
    let xdg = root.join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    write_sample_module(&proj);

    let expected: Vec<Utf8PathBuf> = vec![proj.join("a"), proj.join("big"), proj.join("c")];

    // 1. Concurrent cold probe (`list_test_files` + `tool_versions_with_env` +
    //    `installed_externals`) exercises `DirectPlanCoalesceGuard` and
    //    4-slot `dirfd_scope` across `c/data` embed scans.
    let env_normal = base_env(&xdg, &[]);
    let cold_adapter = GoAdapter::new(&proj);
    let (cold_listed, cold_tv, cold_ext) = std::thread::scope(|sc| {
        let a = &cold_adapter;
        let e = &env_normal;
        let h_list = sc.spawn(move || a.list_test_files(e).unwrap());
        let h_tv = sc.spawn(move || a.tool_versions_with_env(e).unwrap());
        let h_ext = sc.spawn(move || a.installed_externals(e).unwrap());
        (
            h_list.join().unwrap(),
            h_tv.join().unwrap(),
            h_ext.join().unwrap(),
        )
    });
    let cold_dirs: Vec<Utf8PathBuf> = cold_listed.into_iter().map(|f| f.abs).collect();
    assert_eq!(cold_dirs, expected);
    assert!(cold_ext.is_some());

    // 2. Warm probe on a fresh adapter matches cold output identically.
    let warm_adapter = GoAdapter::new(&proj);
    let warm_dirs: Vec<Utf8PathBuf> = warm_adapter
        .list_test_files(&env_normal)
        .unwrap()
        .into_iter()
        .map(|f| f.abs)
        .collect();
    assert_eq!(warm_dirs, expected);
    assert_eq!(
        warm_adapter.tool_versions_with_env(&env_normal).unwrap(),
        cold_tv
    );
    assert_eq!(
        warm_adapter.installed_externals(&env_normal).unwrap(),
        cold_ext
    );

    // 3. `VCI_PLAN_RECHECK=1` and `VCI_GO_PROBE_CACHE=0` exercise stat-elided
    //    file/dir reads (including > 32 KiB `big_test.go`) and ancestor checks,
    //    matching normal cold/warm output and never poisoning a subsequent
    //    cache-enabled call on the SAME `GoAdapter`.
    for (k, v) in [("VCI_PLAN_RECHECK", "1"), ("VCI_GO_PROBE_CACHE", "0")] {
        let env_recheck = base_env(&xdg, &[(k, v)]);
        let recheck_adapter = GoAdapter::new(&proj);
        let recheck_dirs: Vec<Utf8PathBuf> = recheck_adapter
            .list_test_files(&env_recheck)
            .unwrap()
            .into_iter()
            .map(|f| f.abs)
            .collect();
        assert_eq!(recheck_dirs, expected, "parity failed for {k}={v}");
        assert_eq!(
            recheck_adapter
                .tool_versions_with_env(&env_recheck)
                .unwrap(),
            cold_tv
        );
        assert_eq!(
            recheck_adapter.installed_externals(&env_recheck).unwrap(),
            cold_ext
        );

        // Subsequent cache-enabled call on the same adapter must still succeed
        // and never persist an elided sentinel stamp.
        let xdg2 = root.join(format!("xdg-after-{k}"));
        std::fs::create_dir_all(&xdg2).unwrap();
        let env_after = base_env(&xdg2, &[]);
        let after_dirs: Vec<Utf8PathBuf> = recheck_adapter
            .list_test_files(&env_after)
            .unwrap()
            .into_iter()
            .map(|f| f.abs)
            .collect();
        assert_eq!(after_dirs, expected);
    }
}

#[cfg(unix)]
#[test]
fn go_probe_fifo_and_symlink_fail_closed_without_blocking() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;

    if !have_go() {
        eprintln!("SKIPPED: `go` is not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
    let xdg = root.join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();

    // 1. Symlinked `.go` file inside a package fails closed out of the pure-Rust
    //    scanner and falls back cleanly to live `go list` matching all packages.
    let proj_sym = root.join("proj-sym");
    write_sample_module(&proj_sym);
    let real_helper = root.join("helper.go");
    std::fs::write(&real_helper, "package a\nfunc Helper() int { return 2 }\n").unwrap();
    symlink(
        real_helper.as_std_path(),
        proj_sym.join("a/helper_link.go").as_std_path(),
    )
    .unwrap();

    for extra in [&[][..], &[("VCI_PLAN_RECHECK", "1")][..]] {
        let env = base_env(&xdg, extra);
        let a = GoAdapter::new(&proj_sym);
        let dirs: Vec<Utf8PathBuf> = a
            .list_test_files(&env)
            .unwrap()
            .into_iter()
            .map(|f| f.abs)
            .collect();
        assert_eq!(
            dirs,
            vec![proj_sym.join("a"), proj_sym.join("big"), proj_sym.join("c")]
        );
    }

    // 2. Named FIFO inside a package (`a/nonregular.txt`, ignored by `go list`
    //    or failing closed out of direct scan) must NEVER block on open/read.
    let proj_fifo = root.join("proj-fifo");
    write_sample_module(&proj_fifo);
    let fifo = proj_fifo.join("a/pipe.txt");
    let c_fifo = CString::new(fifo.as_std_path().as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    let env_recheck = base_env(&xdg, &[("VCI_PLAN_RECHECK", "1")]);
    let a_fifo = GoAdapter::new(&proj_fifo);
    let dirs: Vec<Utf8PathBuf> = a_fifo
        .list_test_files(&env_recheck)
        .unwrap()
        .into_iter()
        .map(|f| f.abs)
        .collect();
    assert_eq!(
        dirs,
        vec![
            proj_fifo.join("a"),
            proj_fifo.join("big"),
            proj_fifo.join("c")
        ]
    );
}

#[test]
fn go_probe_ancestor_go_work_invalidates_clean_cache_immediately() {
    if !have_go() {
        eprintln!("SKIPPED: `go` is not installed");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
    let ws = root.join("ws");
    let proj1 = ws.join("p1");
    let proj2 = ws.join("p2");
    let xdg = root.join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    write_sample_module(&proj1);
    write_sample_module(&proj2);

    let env = base_env(&xdg, &[]);
    let a1 = GoAdapter::new(&proj1);
    let tv1 = a1.tool_versions_with_env(&env).unwrap();
    assert!(tv1.go_work.is_empty());
    let a2 = GoAdapter::new(&proj2);
    let tv2 = a2.tool_versions_with_env(&env).unwrap();
    assert!(tv2.go_work.is_empty());

    // Add `go.work` in the shared ancestor directory: both normal and recheck
    // adapters must immediately observe a non-empty `go_work`.
    std::fs::write(ws.join("go.work"), "go 1.22\n\nuse (\n\t./p1\n\t./p2\n)\n").unwrap();

    let a1_after = GoAdapter::new(&proj1);
    let tv_after = a1_after.tool_versions_with_env(&env).unwrap();
    assert!(
        !tv_after.go_work.is_empty(),
        "appearing ancestor go.work must invalidate cached env immediately"
    );

    let env_recheck = base_env(&xdg, &[("VCI_PLAN_RECHECK", "1")]);
    let a2_recheck = GoAdapter::new(&proj2);
    let tv_recheck = a2_recheck.tool_versions_with_env(&env_recheck).unwrap();
    assert!(
        !tv_recheck.go_work.is_empty(),
        "VCI_PLAN_RECHECK=1 must observe appearing ancestor go.work"
    );
}
