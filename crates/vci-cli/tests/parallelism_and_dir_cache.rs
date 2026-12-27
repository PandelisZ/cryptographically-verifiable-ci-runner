//! Deterministic integration tests for cross-crate `available_parallelism`
//! unification (`vci-cli` -> `vci_git::available_parallelism_cached()`),
//! dynamic `VCI_JOBS` overrides, and `global::dir_stat_cache` parity,
//! mutation invalidation, symlink fail-closed semantics, and concurrency.

use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Barrier};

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
    let allowed = format!("dev@test namespaces=\"vci-attest\" {}\n", pub_key.trim());
    (key, allowed)
}

fn run_vci(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(vci_bin());
    cmd.current_dir(dir)
        .args(args)
        .env("VCI_METRICS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("http_proxy", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("GIT_SSH_COMMAND", "/bin/false");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn vci")
}

fn setup_multi_node_repo(
    tmp: &Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let repo = tmp.join("repo");
    let bare = tmp.join("remote.git");
    let key_dir = tmp.join("keys");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&key_dir).unwrap();
    let (key, allowed_signers) = gen_key(&key_dir);

    std::fs::create_dir_all(repo.join(".vci")).unwrap();
    std::fs::write(repo.join(".vci/allowed_signers"), &allowed_signers).unwrap();
    std::fs::write(
        repo.join("vci.toml"),
        r#"[policy]
allow_dirty = true

[env]
set = { TZ = "UTC" }

[[projects]]
name = "svc-a"
path = "apps/svc-a"
adapter = "node-test"
test_globs = ["*.test.mjs"]

[[projects]]
name = "svc-b"
path = "apps/svc-b"
adapter = "node-test"
test_globs = ["*.test.mjs"]
"#,
    )
    .unwrap();

    for svc in ["svc-a", "svc-b"] {
        let dir = repo.join("apps").join(svc);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("package.json"),
            format!("{{\"name\":\"{svc}\",\"version\":\"0.0.0\"}}\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("one.test.mjs"),
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('one', () => assert.equal(1 + 1, 2));\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("two.test.mjs"),
            "import test from 'node:test';\nimport assert from 'node:assert/strict';\ntest('two', () => assert.equal(2 + 2, 4));\n",
        )
        .unwrap();
    }

    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    git(
        &repo,
        &[
            "clone",
            "--bare",
            "-q",
            repo.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git(&repo, &["checkout", "-q", "-b", "feat"]);

    (repo, bare, key)
}

#[test]
fn available_parallelism_matches_std_across_concurrent_threads() {
    let expected = std::thread::available_parallelism().map_or(1, |n| n.get());
    assert!(expected >= 1);
    let barrier = Arc::new(Barrier::new(16));
    let observed: Vec<usize> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let b = Arc::clone(&barrier);
                s.spawn(move || {
                    b.wait();
                    vci_git::available_parallelism_cached()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(observed.iter().all(|&n| n == expected));
}

#[test]
fn vci_jobs_override_works_dynamically_for_plan_push_fetch_and_prune() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _bare, key) = setup_multi_node_repo(tmp.path());
    let xdg = tmp.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let xdg_s = xdg.to_str().unwrap();

    let run = run_vci(
        &repo,
        &["run", "--key", key.to_str().unwrap()],
        &[("XDG_CACHE_HOME", xdg_s), ("VCI_JOBS", "2")],
    );
    assert!(
        run.status.success(),
        "vci run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    // Exercise `VCI_JOBS` overrides (valid positive values + fallback on 0/invalid)
    // across `push`, `fetch`, `plan`, and `prune` sharing `vci_git::available_parallelism_cached()`.
    for (cmd, jobs) in [
        (&["push"][..], "1"),
        (&["fetch"][..], "4"),
        (&["plan", "--base-ref", "main"][..], "0"),
        (&["plan", "--base-ref", "main"][..], "not-a-number"),
        (&["prune"][..], "2"),
    ] {
        let out = run_vci(&repo, cmd, &[("XDG_CACHE_HOME", xdg_s), ("VCI_JOBS", jobs)]);
        assert!(
            out.status.success(),
            "vci {cmd:?} VCI_JOBS={jobs} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if cmd[0] == "plan" {
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("4 to skip, 0 to run"),
                "expected 4 to skip for VCI_JOBS={jobs}, got:\n{stdout}"
            );
        }
    }
}

#[test]
fn dir_stat_cache_plan_recheck_parity_mutations_symlinks_and_parallel_invocations() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, _bare, key) = setup_multi_node_repo(tmp.path());
    let xdg = tmp.path().join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    let xdg_s = xdg.to_str().unwrap();

    let run = run_vci(
        &repo,
        &["run", "--key", key.to_str().unwrap()],
        &[("XDG_CACHE_HOME", xdg_s)],
    );
    assert!(
        run.status.success(),
        "vci run failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    // 1. Concurrent `vci plan` (both default snapshot mode and `VCI_PLAN_RECHECK=1`)
    //    must produce byte-identical stdout and `4 to skip, 0 to run`.
    let barrier = Arc::new(Barrier::new(6));
    let outputs: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..6)
            .map(|i| {
                let b = Arc::clone(&barrier);
                let repo_ref = &repo;
                s.spawn(move || {
                    b.wait();
                    let envs: Vec<(&str, &str)> = if i % 2 == 0 {
                        vec![("XDG_CACHE_HOME", xdg_s)]
                    } else {
                        vec![("XDG_CACHE_HOME", xdg_s), ("VCI_PLAN_RECHECK", "1")]
                    };
                    let out = run_vci(repo_ref, &["plan", "--base-ref", "main"], &envs);
                    assert!(
                        out.status.success(),
                        "plan {i} failed:\n{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    String::from_utf8(out.stdout).unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(
        outputs[0].contains("4 to skip, 0 to run"),
        "unexpected plan:\n{}",
        outputs[0]
    );
    for out in &outputs[1..] {
        assert_eq!(out, &outputs[0], "snapshot vs recheck plan output diverged");
    }

    // 2. Creating a shared ancestor file (`apps/.npmrc`) invalidates both projects
    //    immediately in both default and `VCI_PLAN_RECHECK=1` modes.
    std::fs::write(
        repo.join("apps/.npmrc"),
        "registry=https://example.invalid\n",
    )
    .unwrap();
    for recheck in [false, true] {
        let envs: Vec<(&str, &str)> = if recheck {
            vec![("XDG_CACHE_HOME", xdg_s), ("VCI_PLAN_RECHECK", "1")]
        } else {
            vec![("XDG_CACHE_HOME", xdg_s)]
        };
        let out = run_vci(&repo, &["plan", "--base-ref", "main"], &envs);
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("0 to skip, 4 to run"),
            "creating apps/.npmrc must invalidate all 4 units (recheck={recheck}):\n{stdout}"
        );
    }
    std::fs::remove_file(repo.join("apps/.npmrc")).unwrap();

    // 3. Symlink fail-closed check: replacing `apps/svc-a/.npmrc` with a valid
    //    symlink invalidates `svc-a` (leaving `svc-b` skipped), and removing
    //    its target (dangling symlink) restores `4 to skip, 0 to run`.
    #[cfg(unix)]
    {
        let ext = repo.join("apps/svc-a/ext_npmrc");
        std::fs::write(&ext, "strict-ssl=true\n").unwrap();
        let sym = repo.join("apps/svc-a/.npmrc");
        std::os::unix::fs::symlink(&ext, &sym).unwrap();

        for recheck in [false, true] {
            let envs: Vec<(&str, &str)> = if recheck {
                vec![("XDG_CACHE_HOME", xdg_s), ("VCI_PLAN_RECHECK", "1")]
            } else {
                vec![("XDG_CACHE_HOME", xdg_s)]
            };
            let out = run_vci(&repo, &["plan", "--base-ref", "main"], &envs);
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("2 to skip, 2 to run"),
                "valid symlink apps/svc-a/.npmrc must invalidate svc-a only (recheck={recheck}):\n{stdout}"
            );
        }

        // Remove target -> dangling symlink: symlink entry still exists in the
        // directory, so both default and `VCI_PLAN_RECHECK=1` must still fail
        // closed and invalidate `svc-a` (never trusting cached `Absent`).
        std::fs::remove_file(&ext).unwrap();
        for recheck in [false, true] {
            let envs: Vec<(&str, &str)> = if recheck {
                vec![("XDG_CACHE_HOME", xdg_s), ("VCI_PLAN_RECHECK", "1")]
            } else {
                vec![("XDG_CACHE_HOME", xdg_s)]
            };
            let out = run_vci(&repo, &["plan", "--base-ref", "main"], &envs);
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("2 to skip, 2 to run") && stdout.contains("apps/svc-a/.npmrc"),
                "dangling symlink must still invalidate svc-a (recheck={recheck}):\n{stdout}"
            );
        }

        // Remove the symlink itself -> back to attested `Absent` state.
        std::fs::remove_file(&sym).unwrap();
        for recheck in [false, true] {
            let envs: Vec<(&str, &str)> = if recheck {
                vec![("XDG_CACHE_HOME", xdg_s), ("VCI_PLAN_RECHECK", "1")]
            } else {
                vec![("XDG_CACHE_HOME", xdg_s)]
            };
            let out = run_vci(&repo, &["plan", "--base-ref", "main"], &envs);
            assert!(out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("4 to skip, 0 to run"),
                "removing dangling symlink must restore full skip (recheck={recheck}):\n{stdout}"
            );
        }
    }
}
