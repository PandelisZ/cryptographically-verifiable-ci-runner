//! Integration tests for scoping `vci explain` to the target unit's owning
//! project(s) without probing unrelated projects, while preserving exact
//! diagnostics for unknown units, broken base refs/trust, and config
//! boundaries between base and working tree.

use std::path::Path;
use std::process::{Command, Output};

fn vci_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vci")
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn gen_key(dir: &Path) -> (std::path::PathBuf, String) {
    let key = dir.join("id_ed25519");
    let out = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-q", "-f"])
        .arg(&key)
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success(), "ssh-keygen: {out:?}");
    let pub_key = std::fs::read_to_string(dir.join("id_ed25519.pub")).unwrap();
    let allowed = format!("dev@test {}\n", pub_key.trim());
    (key, allowed)
}

fn run_vci(dir: &Path, args: &[&str], extra_path: Option<&Path>) -> Output {
    let mut cmd = Command::new(vci_bin());
    cmd.current_dir(dir)
        .args(args)
        .env("VCI_METRICS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    if let Some(p) = extra_path {
        let cur = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![p.to_path_buf()];
        paths.extend(std::env::split_paths(&cur));
        cmd.env("PATH", std::env::join_paths(paths).unwrap());
    }
    cmd.output().expect("spawn vci")
}

#[test]
fn explain_scopes_to_owning_project_and_preserves_edge_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let shim_bin = tmp.path().join("bin");
    let key_dir = tmp.path().join("keys");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&shim_bin).unwrap();
    std::fs::create_dir_all(&key_dir).unwrap();

    // Fake `go` shim that records any invocation to a marker file. If
    // `vci explain` on a `proj-a` unit probes `proj-b` (go), this marker
    // will appear and fail the test.
    let go_marker = tmp.path().join("go-was-probed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let go_shim = shim_bin.join("go");
        std::fs::write(
            &go_shim,
            format!(
                "#!/bin/sh\necho \"$*\" >> {:?}\nexit 1\n",
                go_marker.to_str().unwrap()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&go_shim).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&go_shim, perms).unwrap();
    }

    let (key, allowed_signers) = gen_key(&key_dir);

    std::fs::create_dir_all(repo.join(".vci")).unwrap();
    std::fs::write(repo.join(".vci/allowed_signers"), &allowed_signers).unwrap();
    std::fs::write(
        repo.join("vci.toml"),
        r#"[env]
set = { TZ = "UTC" }

[[projects]]
name = "proj-a"
path = "proj-a"
adapter = "node-test"
test_globs = ["*.test.mjs"]

[[projects]]
name = "proj-b"
path = "proj-b"
adapter = "go"
"#,
    )
    .unwrap();

    std::fs::create_dir_all(repo.join("proj-a")).unwrap();
    std::fs::write(
        repo.join("proj-a/package.json"),
        "{\"name\":\"proj-a\",\"version\":\"0.0.0\"}\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("proj-a/a.test.mjs"),
        "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('ok', () => assert.equal(1, 1));\n",
    )
    .unwrap();

    std::fs::create_dir_all(repo.join("proj-b")).unwrap();
    std::fs::write(
        repo.join("proj-b/go.mod"),
        "module example.com/b\n\ngo 1.22\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("proj-b/b_test.go"),
        "package b\nimport \"testing\"\nfunc TestB(t *testing.T) {}\n",
    )
    .unwrap();

    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    // Attest `proj-a/a.test.mjs` so explain has a real passing candidate too.
    let run_out = run_vci(
        &repo,
        &["run", "proj-a/a.test.mjs", "--key", key.to_str().unwrap()],
        Some(&shim_bin),
    );
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success() && run_stderr.contains("1 attested"),
        "vci run did not attest:\nstdout: {}\nstderr: {run_stderr}",
        String::from_utf8_lossy(&run_out.stdout),
    );

    // 1. Explaining `proj-a/a.test.mjs` skips probing `proj-b` (go).
    let out = run_vci(
        &repo,
        &["explain", "proj-a/a.test.mjs", "--base-ref", "main"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("proj-a/a.test.mjs: SKIP"),
        "expected SKIP:\n{stdout}"
    );
    assert!(
        !go_marker.exists(),
        "vci explain probed unrelated go project: {}",
        std::fs::read_to_string(&go_marker).unwrap_or_default()
    );

    // 2. Explaining from inside `proj-a` with a cwd-relative path also scopes to `proj-a`.
    let out = run_vci(
        &repo.join("proj-a"),
        &["explain", "a.test.mjs", "--base-ref", "main"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("proj-a/a.test.mjs: SKIP"), "{stdout}");
    assert!(
        !go_marker.exists(),
        "cwd-relative explain probed unrelated go project"
    );

    // 3. Unknown unit inside `proj-a`: exits 1 with "not a listed test file", still skips `proj-b`.
    let out = run_vci(
        &repo,
        &["explain", "proj-a/missing.test.mjs", "--base-ref", "main"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("proj-a/missing.test.mjs: not a listed test file"),
        "{stdout}"
    );
    assert!(
        !go_marker.exists(),
        "unknown unit inside proj-a probed unrelated go project"
    );

    // 4. Config boundary: working tree adds `proj-c` not present in base `vci.toml`.
    //    Explaining `proj-a` still scopes cleanly; explaining `proj-c` falls back
    //    without failing `select_projects` and reports "not a listed test file".
    std::fs::create_dir_all(repo.join("proj-c")).unwrap();
    std::fs::write(
        repo.join("proj-c/c.test.mjs"),
        "import test from 'node:test';\ntest('c', () => {});\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("vci.toml"),
        r#"[env]
set = { TZ = "UTC" }

[[projects]]
name = "proj-a"
path = "proj-a"
adapter = "node-test"
test_globs = ["*.test.mjs"]

[[projects]]
name = "proj-b"
path = "proj-b"
adapter = "go"

[[projects]]
name = "proj-c"
path = "proj-c"
adapter = "node-test"
test_globs = ["*.test.mjs"]
"#,
    )
    .unwrap();

    let out = run_vci(
        &repo,
        &["explain", "proj-a/a.test.mjs", "--base-ref", "main"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("proj-a/a.test.mjs: SKIP"), "{stdout}");
    assert!(
        !go_marker.exists(),
        "config-boundary explain probed unrelated go project"
    );

    let out = run_vci(
        &repo,
        &["explain", "proj-c/c.test.mjs", "--base-ref", "main"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("proj-c/c.test.mjs: not a listed test file"),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("no such project"),
        "unexpected select_projects error:\n{stderr}"
    );

    // 5. Unresolvable `--base-ref`: preserves exact run-all diagnostic and exit 0.
    let out = run_vci(
        &repo,
        &["explain", "proj-a/a.test.mjs", "--base-ref", "no-such-ref"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout
            .contains("proj-a/a.test.mjs: RUN, running everything: no base ref could be resolved"),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // 6. Missing `.vci/allowed_signers` at base: still reports RUN, running everything (exit 0).
    let _ = std::fs::remove_file(&go_marker);
    std::fs::remove_file(repo.join(".vci/allowed_signers")).unwrap();
    git(&repo, &["add", "-A", ".vci"]);
    git(&repo, &["commit", "-q", "-m", "drop allowed_signers"]);
    let out = run_vci(
        &repo,
        &["explain", "proj-a/a.test.mjs", "--base-ref", "HEAD"],
        Some(&shim_bin),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("proj-a/a.test.mjs: RUN, running everything: .vci/allowed_signers is missing at the base commit"),
        "{stdout}"
    );
    assert!(
        !go_marker.exists(),
        "run-all explain for proj-a probed unrelated go project"
    );
}
