//! End-to-end fixture tests for the Cargo adapter:
//! - static-env `build.rs` XDG-agnostic receipt reuse, exact input parity, and
//!   invalidation on sibling file / non-XDG env changes;
//! - fail-closed strict keying for `build.rs` crates that read `XDG_CACHE_HOME`
//!   directly, read dynamic env vars, or use `[build-dependencies]`;
//! - cold probe version parity across uncached, cold-cache, and warm-cache runs.

use std::ffi::OsString;
use std::process::Command;

use camino::{Utf8Path, Utf8PathBuf};
use vci_adapter::{Adapter, CargoAdapter, ChildEnv};

fn base_env(extra: &[(&str, &str)]) -> ChildEnv {
    let mut v: Vec<(OsString, OsString)> = Vec::new();
    for k in [
        "PATH",
        "HOME",
        "USER",
        "TMPDIR",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "CARGO",
        "RUSTC",
    ] {
        if let Ok(val) = std::env::var(k) {
            v.push((OsString::from(k), OsString::from(val)));
        }
    }
    for (k, val) in extra {
        v.retain(|(ek, _)| ek != *k);
        v.push((OsString::from(k), OsString::from(val)));
    }
    Some(v)
}

fn canonical(p: &Utf8Path) -> Utf8PathBuf {
    Utf8PathBuf::from_path_buf(std::fs::canonicalize(p).unwrap()).unwrap()
}

fn find_build_output_file(target_dir: &Utf8Path, crate_prefix: &str) -> Option<Utf8PathBuf> {
    let build_dir = target_dir.join("debug/build");
    let crate_name = crate_prefix.strip_suffix('-').unwrap_or(crate_prefix);
    for ent in build_dir.read_dir_utf8().ok()? {
        let ent = ent.ok()?;
        let name = ent.file_name();
        if name.starts_with(crate_prefix) {
            let classic = ent.path().join("output");
            if classic.is_file() {
                return Some(classic);
            }
            let new_layout = ent.path().join("run/stdout");
            if new_layout.is_file() {
                return Some(new_layout);
            }
        } else if name == crate_name && ent.path().is_dir() {
            for sub in ent.path().read_dir_utf8().ok()? {
                let sub = sub.ok()?;
                let stdout = sub.path().join("run/stdout");
                if stdout.is_file() {
                    return Some(stdout);
                }
            }
        }
    }
    None
}

#[test]
fn static_vs_dynamic_and_xdg_build_rs_receipt_reuse_and_invalidation() {
    if Command::new("cargo").arg("--version").output().is_err() {
        eprintln!("SKIPPED: cargo is not installed");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
    let ws = root.join("ws");
    let xdg1 = root.join("xdg-1");
    let xdg2 = root.join("xdg-2");
    std::fs::create_dir_all(&xdg1).unwrap();
    std::fs::create_dir_all(&xdg2).unwrap();
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    for d in [
        "shared",
        "static_c/src",
        "xdg_c/src",
        "dyn_c/src",
        "bdep_helper/src",
        "bdep_c/src",
    ] {
        std::fs::create_dir_all(ws.join(d)).unwrap();
    }

    std::fs::write(ws.join("shared/val.txt"), "first\n").unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"static_c\", \"xdg_c\", \"dyn_c\", \"bdep_helper\", \"bdep_c\"]\n",
    )
    .unwrap();

    // 1) Static-env build.rs (modeled after demo/cargo-app/c/build.rs).
    std::fs::write(
        ws.join("static_c/Cargo.toml"),
        "[package]\nname = \"static_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("static_c/build.rs"),
        r#"fn main() {
    println!("cargo::rerun-if-changed=../shared/val.txt");
    println!("cargo::rerun-if-env-changed=APP_MODE");
    let v = std::fs::read_to_string("../shared/val.txt").unwrap();
    let mode = std::env::var("APP_MODE").unwrap_or_else(|_| "none".into());
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(
        format!("{out}/gen.rs"),
        format!(
            "pub const VAL: &str = {:?};\npub const MODE: &str = {:?};\n",
            v.trim(),
            mode
        ),
    )
    .unwrap();
}
"#,
    )
    .unwrap();
    std::fs::write(
        ws.join("static_c/src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
#[test]
fn matches_disk_and_mode() {
    let want_val = std::fs::read_to_string("../shared/val.txt").unwrap();
    assert_eq!(VAL, want_val.trim());
    let want_mode = std::env::var("APP_MODE").unwrap_or_else(|_| "none".into());
    assert_eq!(MODE, want_mode);
}
"#,
    )
    .unwrap();

    // 2) build.rs directly reading XDG_CACHE_HOME and embedding it in generated.rs.
    //    If a stale receipt were ever reused across XDG changes, the test would fail!
    std::fs::write(
        ws.join("xdg_c/Cargo.toml"),
        "[package]\nname = \"xdg_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("xdg_c/build.rs"),
        r#"fn main() {
    println!("cargo::rerun-if-env-changed=XDG_CACHE_HOME");
    let xdg = std::env::var("XDG_CACHE_HOME").unwrap_or_default();
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/gen.rs"), format!("pub const XDG: &str = {xdg:?};\n")).unwrap();
}
"#,
    )
    .unwrap();
    std::fs::write(
        ws.join("xdg_c/src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
#[test]
fn matches_live_xdg() {
    assert_eq!(XDG, std::env::var("XDG_CACHE_HOME").unwrap_or_default());
}
"#,
    )
    .unwrap();

    // 3) build.rs reading XDG_CACHE_HOME through a dynamic key (`env::var(&k)`).
    //    Must fail closed and recompile when XDG_CACHE_HOME changes.
    std::fs::write(
        ws.join("dyn_c/Cargo.toml"),
        "[package]\nname = \"dyn_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("dyn_c/build.rs"),
        r#"fn main() {
    let k = ["XDG", "CACHE", "HOME"].join("_");
    let xdg = std::env::var(&k).unwrap_or_default();
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/gen.rs"), format!("pub const XDG: &str = {xdg:?};\n")).unwrap();
}
"#,
    )
    .unwrap();
    std::fs::write(
        ws.join("dyn_c/src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
#[test]
fn matches_live_xdg() {
    assert_eq!(XDG, std::env::var("XDG_CACHE_HOME").unwrap_or_default());
}
"#,
    )
    .unwrap();

    // 4) build.rs calling a [build-dependencies] helper that reads XDG_CACHE_HOME.
    //    Must fail closed and recompile when XDG_CACHE_HOME changes.
    std::fs::write(
        ws.join("bdep_helper/Cargo.toml"),
        "[package]\nname = \"bdep_helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("bdep_helper/src/lib.rs"),
        "pub fn xdg() -> String { std::env::var(\"XDG_CACHE_HOME\").unwrap_or_default() }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("bdep_c/Cargo.toml"),
        "[package]\nname = \"bdep_c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[build-dependencies]\nbdep_helper = { path = \"../bdep_helper\" }\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("bdep_c/build.rs"),
        r#"fn main() {
    let xdg = bdep_helper::xdg();
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/gen.rs"), format!("pub const XDG: &str = {xdg:?};\n")).unwrap();
}
"#,
    )
    .unwrap();
    std::fs::write(
        ws.join("bdep_c/src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
#[test]
fn matches_live_xdg() {
    assert_eq!(XDG, std::env::var("XDG_CACHE_HOME").unwrap_or_default());
}
"#,
    )
    .unwrap();

    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    let units = vec![
        "static_c#lib".to_owned(),
        "xdg_c#lib".to_owned(),
        "dyn_c#lib".to_owned(),
        "bdep_c#lib".to_owned(),
    ];

    // Run 1: populate warm target/vci under xdg1.
    let env1 = base_env(&[("XDG_CACHE_HOME", xdg1.as_str()), ("APP_MODE", "m1")]);
    let r1 = CargoAdapter::new(&ws).run_collect(&units, &env1).unwrap();
    assert_eq!(r1.exit_code, Some(0));
    let s1 = r1
        .files
        .iter()
        .find(|o| o.test_id == "static_c#lib")
        .unwrap();
    assert!(s1.taints.is_empty(), "static_c taints: {:?}", s1.taints);

    let vci_target = ws.join("target/vci");
    let static_out_before = find_build_output_file(&vci_target, "static_c-").unwrap();
    let static_meta_before = std::fs::metadata(&static_out_before).unwrap();

    // Run 2: switch to completely empty xdg2 (same APP_MODE).
    // - `static_c#lib` MUST reuse its receipt (no rebuild of its build script output)
    //   and report identical observed inputs;
    // - `xdg_c#lib`, `dyn_c#lib`, `bdep_c#lib` MUST all recompile and pass against xdg2!
    let env2 = base_env(&[("XDG_CACHE_HOME", xdg2.as_str()), ("APP_MODE", "m1")]);
    let r2 = CargoAdapter::new(&ws).run_collect(&units, &env2).unwrap();
    assert_eq!(
        r2.exit_code,
        Some(0),
        "all crates must pass under xdg2 (stale receipt reuse on xdg_c/dyn_c/bdep_c would fail): {:?}",
        r2.files
            .iter()
            .map(|o| (&o.test_id, o.result.as_ref().map(|r| &r.state)))
            .collect::<Vec<_>>()
    );
    let s2 = r2
        .files
        .iter()
        .find(|o| o.test_id == "static_c#lib")
        .unwrap();
    assert!(s2.taints.is_empty());
    assert_eq!(s1.modules, s2.modules);
    assert_eq!(s1.reads, s2.reads);
    assert_eq!(s1.readdirs, s2.readdirs);
    assert_eq!(s1.externals, s2.externals);
    assert_eq!(s1.env_keys, s2.env_keys);
    assert_eq!(s1.runner_version, s2.runner_version);

    let static_meta_after = std::fs::metadata(&static_out_before).unwrap();
    assert_eq!(
        static_meta_before.modified().unwrap(),
        static_meta_after.modified().unwrap(),
        "static_c build.rs output should not have been rebuilt across XDG_CACHE_HOME change"
    );

    // Run 3: edit sibling file AND change APP_MODE -> static_c MUST invalidate,
    // recompile, and pass with the new values.
    std::fs::write(ws.join("shared/val.txt"), "second\n").unwrap();
    let env3 = base_env(&[("XDG_CACHE_HOME", xdg2.as_str()), ("APP_MODE", "m2")]);
    let r3 = CargoAdapter::new(&ws)
        .run_collect(&["static_c#lib".to_owned()], &env3)
        .unwrap();
    assert_eq!(r3.exit_code, Some(0));
    assert!(r3.files[0].taints.is_empty());
}

#[test]
fn cold_probe_versions_match_across_uncached_cold_and_warm_xdg() {
    if Command::new("cargo").arg("--version").output().is_err() {
        eprintln!("SKIPPED: cargo is not installed");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
    let ws = root.join("ws");
    let xdg = root.join("xdg");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::create_dir_all(ws.join("p/src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"p\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("p/Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("p/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    let env_nocache = base_env(&[
        ("XDG_CACHE_HOME", xdg.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
    ]);
    let env_cached = base_env(&[("XDG_CACHE_HOME", xdg.as_str())]);

    let v_uncached = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_nocache)
        .unwrap();
    let v_cold = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_cached)
        .unwrap();
    let v_warm = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_cached)
        .unwrap();

    assert_eq!(v_uncached, v_cold);
    assert_eq!(v_cold, v_warm);
}

#[test]
fn cold_probe_direct_inspection_matches_forced_subprocess_and_falls_back_cleanly() {
    if Command::new("cargo").arg("--version").output().is_err() {
        eprintln!("SKIPPED: cargo is not installed");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
    let ws = root.join("ws");
    let xdg_direct = root.join("xdg-direct");
    let xdg_fallback = root.join("xdg-fallback");
    let xdg_flags = root.join("xdg-flags");
    std::fs::create_dir_all(&xdg_direct).unwrap();
    std::fs::create_dir_all(&xdg_fallback).unwrap();
    std::fs::create_dir_all(&xdg_flags).unwrap();
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    std::fs::create_dir_all(ws.join("p/src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"p\"]\n",
    )
    .unwrap();
    std::fs::write(
        ws.join("p/Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("p/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    // 1. Cold uncached probe (uses direct manifest + ELF inspection on Linux x86_64).
    let env_direct = base_env(&[
        ("XDG_CACHE_HOME", xdg_direct.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
    ]);
    let v_direct = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_direct)
        .unwrap();

    // 2. Forced subprocess fallback via `CARGO=cargo` (disables direct toolchain).
    let env_fallback = base_env(&[
        ("XDG_CACHE_HOME", xdg_fallback.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
        ("CARGO", "cargo"),
    ]);
    let v_fallback = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_fallback)
        .unwrap();
    assert_eq!(
        v_direct, v_fallback,
        "direct rustup inspection must match live cargo -vV / rustc -vV byte-for-byte"
    );

    // 3. Forced subprocess fallback via custom RUSTFLAGS: runner/cargo/host match,
    //    and custom `--cfg` is reflected in `rust_cfg`.
    let env_flags = base_env(&[
        ("XDG_CACHE_HOME", xdg_flags.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
        ("RUSTFLAGS", "--cfg vci_direct_inspect_fallback_test"),
    ]);
    let v_flags = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_flags)
        .unwrap();
    assert_eq!(v_flags.runner, v_direct.runner);
    assert_eq!(v_flags.cargo, v_direct.cargo);
    assert_eq!(v_flags.rust_host, v_direct.rust_host);
    assert!(
        v_flags
            .rust_cfg
            .iter()
            .any(|c| c == "vci_direct_inspect_fallback_test")
    );

    // 4. Verify byte-for-byte parity across every installed rustup toolchain
    //    (both `stable-<host>` and numeric `<X.Y.Z>-<host>`).
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".rustup")));
    if let Some(tc_root) = rustup_home.map(|h| h.join("toolchains"))
        && let Ok(rd) = std::fs::read_dir(&tc_root)
    {
        for ent in rd.flatten() {
            let tc_name = ent.file_name().to_string_lossy().into_owned();
            if !ent.path().join("bin/rustc").is_file() || !ent.path().join("bin/cargo").is_file() {
                continue;
            }
            let xdg_tc_a = root.join(format!("xdg-tc-a-{tc_name}"));
            let xdg_tc_b = root.join(format!("xdg-tc-b-{tc_name}"));
            std::fs::create_dir_all(&xdg_tc_a).unwrap();
            std::fs::create_dir_all(&xdg_tc_b).unwrap();
            let env_tc_direct = base_env(&[
                ("XDG_CACHE_HOME", xdg_tc_a.as_str()),
                ("VCI_CARGO_PROBE_CACHE", "0"),
                ("RUSTUP_TOOLCHAIN", tc_name.as_str()),
            ]);
            let env_tc_live = base_env(&[
                ("XDG_CACHE_HOME", xdg_tc_b.as_str()),
                ("VCI_CARGO_PROBE_CACHE", "0"),
                ("RUSTUP_TOOLCHAIN", tc_name.as_str()),
                ("CARGO", "cargo"),
            ]);
            let direct_v = CargoAdapter::new(&ws)
                .tool_versions_with_env(&env_tc_direct)
                .unwrap();
            let live_v = CargoAdapter::new(&ws)
                .tool_versions_with_env(&env_tc_live)
                .unwrap();
            assert_eq!(
                direct_v, live_v,
                "zero-spawn direct probe must match live rustc/cargo for toolchain {tc_name}"
            );
        }
    }
}

#[test]
fn direct_versions_xdg_cache_writes_async_joins_on_drop_and_matches_uncached() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
    let ws = root.join("ws");
    let xdg = root.join("xdg");
    let xdg_off = root.join("xdg-off");
    std::fs::create_dir_all(ws.join("p/src")).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&xdg_off).unwrap();
    std::fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"p\"]\n").unwrap();
    std::fs::write(
        ws.join("p/Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("p/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    let env_cached = base_env(&[("XDG_CACHE_HOME", xdg.as_str())]);
    let env_uncached = base_env(&[
        ("XDG_CACHE_HOME", xdg_off.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
    ]);

    // 1. Cold XDG run writes cache asynchronously and joins deterministically on Drop.
    let v_cold = {
        let adapter = CargoAdapter::new(&ws);
        adapter.tool_versions_with_env(&env_cached).unwrap()
    };

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let dv_dir = xdg.join("vci/cargo-direct-versions-v1");
        if dv_dir.is_dir() {
            let entries: Vec<_> = std::fs::read_dir(&dv_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                entries.iter().any(|n| n.ends_with(".json")),
                "expected finalized .json entry after Drop: {entries:?}"
            );
            assert!(
                entries.iter().all(|n| !n.starts_with(".tmp")),
                "expected no leftover atomic temp files after Drop: {entries:?}"
            );
        }
    }

    // 2. Warm XDG run on a fresh adapter hits cache and matches uncached byte-for-byte.
    let v_warm = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_cached)
        .unwrap();
    let v_uncached = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_uncached)
        .unwrap();
    assert_eq!(v_cold, v_uncached);
    assert_eq!(v_warm, v_uncached);

    // 3. VCI_CARGO_PROBE_CACHE=0 must never populate `cargo-direct-versions-v1`.
    assert!(
        !xdg_off.join("vci/cargo-direct-versions-v1").exists(),
        "VCI_CARGO_PROBE_CACHE=0 must not write cargo-direct-versions-v1"
    );

    // 4. Corrupt/truncated XDG cache files fail closed and recover identical ToolVersions.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        for bucket in [
            "cargo-direct-versions-v1",
            "cargo-direct-tc-v1",
            "cargo-probe-v2",
        ] {
            let dir = xdg.join("vci").join(bucket);
            if dir.is_dir() {
                for ent in std::fs::read_dir(&dir).unwrap().flatten() {
                    if ent.path().extension().and_then(|e| e.to_str()) == Some("json") {
                        std::fs::write(ent.path(), b"{corrupt-json-truncated").unwrap();
                    }
                }
            }
        }
        let v_recovered = CargoAdapter::new(&ws)
            .tool_versions_with_env(&env_cached)
            .unwrap();
        assert_eq!(
            v_recovered, v_uncached,
            "corrupt XDG cache files must fall back cleanly to exact ToolVersions"
        );
    }
}

#[test]
fn direct_versions_xdg_cache_tamper_rustflags_and_cargo_lock_single_read_parity() {
    if Command::new("cargo").arg("--version").output().is_err() {
        eprintln!("SKIPPED: cargo is not installed");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
    let ws = root.join("ws");
    let xdg = root.join("xdg");
    let xdg_off = root.join("xdg-off");
    std::fs::create_dir_all(ws.join("p/src")).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&xdg_off).unwrap();
    std::fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"p\"]\n").unwrap();
    std::fs::write(
        ws.join("p/Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("p/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    let env_cached = base_env(&[("XDG_CACHE_HOME", xdg.as_str())]);
    let env_uncached = base_env(&[
        ("XDG_CACHE_HOME", xdg_off.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
    ]);

    // 1. Cold run populates cargo-direct-versions-v1 via lazy BgCacheWriter and drains on Drop.
    let (v_cold, files_a, ext_a) = {
        let a = CargoAdapter::new(&ws);
        let tv = a.tool_versions_with_env(&env_cached).unwrap();
        let files = a.list_test_files(&env_cached).unwrap();
        let ext = a.installed_externals(&env_cached).unwrap();
        (tv, files, ext)
    };
    // Opposite call order (installed_externals -> list_test_files) must match byte-for-byte
    // while sharing the memoized Cargo.lock bytes.
    let (files_b, ext_b) = {
        let b = CargoAdapter::new(&ws);
        let ext = b.installed_externals(&env_cached).unwrap();
        let files = b.list_test_files(&env_cached).unwrap();
        (files, ext)
    };
    assert_eq!(files_a, files_b);
    assert_eq!(ext_a, ext_b);

    let v_uncached = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_uncached)
        .unwrap();
    assert_eq!(v_cold, v_uncached);

    // 2. Custom RUSTFLAGS reuses warm cargo-direct-versions-v1 for cargo/rustc identity
    // while recomputing exact flag-adjusted rust_cfg.
    let env_flags = base_env(&[
        ("XDG_CACHE_HOME", xdg.as_str()),
        ("RUSTFLAGS", "--cfg vci_fixture_custom_flag"),
    ]);
    let env_flags_uncached = base_env(&[
        ("XDG_CACHE_HOME", xdg_off.as_str()),
        ("VCI_CARGO_PROBE_CACHE", "0"),
        ("RUSTFLAGS", "--cfg vci_fixture_custom_flag"),
    ]);
    let v_flags_cached = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_flags)
        .unwrap();
    let v_flags_uncached = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env_flags_uncached)
        .unwrap();
    assert_eq!(v_flags_cached, v_flags_uncached);
    assert!(
        v_flags_cached
            .rust_cfg
            .iter()
            .any(|c| c == "vci_fixture_custom_flag")
    );

    // 3. Semantic tamper of cached cargo-direct-versions-v1 JSON (forged cargo_vv or mutated proof
    // stat size) must fail closed and recover exact ToolVersions with zero leftover .tmp* files.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let dv_dir = xdg.join("vci/cargo-direct-versions-v1");
        if dv_dir.is_dir() {
            let mut tampered = 0usize;
            for ent in std::fs::read_dir(&dv_dir).unwrap().flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json") {
                    let raw = std::fs::read_to_string(&p).unwrap();
                    let mut val: serde_json::Value = serde_json::from_str(&raw).unwrap();
                    if let Some(size) = val.pointer_mut("/proof/cargo_stat/size") {
                        *size = serde_json::json!(0);
                        tampered += 1;
                    }
                    if let Some(cvv) = val.pointer_mut("/versions/cargo_vv") {
                        *cvv = serde_json::json!("cargo 0.0.0 (deadbeef0 1970-01-01)\n");
                    }
                    std::fs::write(&p, serde_json::to_vec(&val).unwrap()).unwrap();
                }
            }
            if tampered > 0 {
                let v_recovered = {
                    let a = CargoAdapter::new(&ws);
                    a.tool_versions_with_env(&env_cached).unwrap()
                };
                assert_eq!(
                    v_recovered, v_uncached,
                    "tampered proof stat in cargo-direct-versions-v1 must fail closed"
                );
                for ent in std::fs::read_dir(&dv_dir).unwrap().flatten() {
                    let n = ent.file_name().to_string_lossy().into_owned();
                    assert!(!n.starts_with(".tmp"), "leftover temp file after Drop: {n}");
                }
            }
        }
    }
}

#[test]
fn cargo_config_walk_and_cargo_home_edits_invalidate_probe_and_path_dedup() {
    if Command::new("cargo").arg("--version").output().is_err() {
        eprintln!("SKIPPED: cargo is not installed");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let root = canonical(Utf8Path::from_path(tmp.path()).unwrap());
    let ws = root.join("ws");
    let xdg = root.join("xdg");
    let ch = root.join("cargo-home");
    std::fs::create_dir_all(ws.join("p/src")).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&ch).unwrap();
    std::fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"p\"]\n").unwrap();
    std::fs::write(
        ws.join("p/Cargo.toml"),
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("p/src/lib.rs"), "#[test] fn ok() {}\n").unwrap();
    assert!(
        Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    // Duplicate the real PATH entries to exercise CargoBinCache PATH deduplication.
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ";" } else { ":" };
    let dup_path = format!("{orig_path}{sep}{orig_path}");

    let env = base_env(&[
        ("XDG_CACHE_HOME", xdg.as_str()),
        ("CARGO_HOME", ch.as_str()),
        ("PATH", &dup_path),
    ]);

    // 1. Baseline probe with absent .cargo and absent $CARGO_HOME/config.toml.
    let v_base = CargoAdapter::new(&ws).tool_versions_with_env(&env).unwrap();
    assert!(
        !v_base
            .rust_cfg
            .iter()
            .any(|c| c == "vci_dot_cargo_edit_flag" || c == "vci_cargo_home_edit_flag")
    );

    // 2. Adding `<ws>/.cargo/config.toml` must immediately invalidate any
    // memoized absent `.cargo` entry and reflect the new rustflag.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::create_dir_all(ws.join(".cargo")).unwrap();
    std::fs::write(
        ws.join(".cargo/config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"vci_dot_cargo_edit_flag\"]\n",
    )
    .unwrap();
    let v_dot = CargoAdapter::new(&ws).tool_versions_with_env(&env).unwrap();
    assert!(
        v_dot
            .rust_cfg
            .iter()
            .any(|c| c == "vci_dot_cargo_edit_flag"),
        "creating .cargo/config.toml must invalidate absent .cargo cache"
    );

    // 3. Removing `<ws>/.cargo` and creating `$CARGO_HOME/config.toml` with
    // `build.rustflags` must invalidate both `.cargo` and `$CARGO_HOME` absence
    // caches immediately so vci fails closed on the unhashed external rustflags,
    // and removing `$CARGO_HOME/config.toml` must recover the baseline versions.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_dir_all(ws.join(".cargo")).unwrap();
    std::fs::write(
        ch.join("config.toml"),
        "[build]\nrustflags = [\"--cfg\", \"vci_cargo_home_edit_flag\"]\n",
    )
    .unwrap();
    let err = CargoAdapter::new(&ws)
        .tool_versions_with_env(&env)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("config.toml") && err.contains("build.rustflags"),
        "creating $CARGO_HOME/config.toml must invalidate absence cache and fail closed: {err}"
    );

    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_file(ch.join("config.toml")).unwrap();
    let v_recovered = CargoAdapter::new(&ws).tool_versions_with_env(&env).unwrap();
    assert_eq!(v_recovered, v_base);
}
