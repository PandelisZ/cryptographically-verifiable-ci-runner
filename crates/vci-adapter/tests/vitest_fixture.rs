//! Runs the real `fixtures/vitest-abcd` project through the Vitest adapter.

use std::process::{Command, Stdio};

use camino::{Utf8Path, Utf8PathBuf};
use vci_adapter::{Adapter, ChildEnv, VitestAdapter};

fn workspace_root() -> Utf8PathBuf {
    Utf8PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Utf8Path::parent)
        .unwrap()
        .to_owned()
}

fn copy_fixture() -> (tempfile::TempDir, Utf8PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let dir = Utf8PathBuf::from_path_buf(t.path().canonicalize().unwrap())
        .unwrap()
        .join("proj");
    let src = workspace_root().join("fixtures/vitest-abcd");
    let st = Command::new("cp")
        .arg("-R")
        .arg(src.as_str())
        .arg(dir.as_str())
        .status()
        .unwrap();
    assert!(st.success());
    (t, dir)
}

fn env_with_xdg(xdg: &Utf8Path) -> ChildEnv {
    let path = std::env::var_os("PATH").unwrap();
    let home = xdg.join("home");
    std::fs::create_dir_all(&home).unwrap();
    Some(vec![
        ("PATH".into(), path),
        ("HOME".into(), home.as_str().into()),
        ("XDG_CACHE_HOME".into(), xdg.as_str().into()),
    ])
}

fn sorted_rel(dir: &Utf8Path, files: Vec<vci_adapter::ListedFile>) -> Vec<String> {
    let mut out: Vec<String> = files
        .into_iter()
        .map(|f| f.abs.strip_prefix(dir).unwrap().to_string())
        .collect();
    out.sort();
    out
}

fn count_json_files(dir: &Utf8Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .count()
}

fn first_json_file(dir: &Utf8Path) -> Utf8PathBuf {
    let mut files: Vec<Utf8PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| Utf8PathBuf::from_path_buf(e.path()).ok())
        .filter(|p| p.extension() == Some("json"))
        .collect();
    files.sort();
    files.into_iter().next().expect("expected cache json file")
}

/// Run the JS `writeWrapperConfig` directly with Node to verify byte-for-byte
/// parity with the pure-Rust `VitestAdapter::write_wrapper`.
fn js_write_wrapper(root: &Utf8Path, plugin_dir: &Utf8Path, out_file: &Utf8Path) -> String {
    let wrapper_js = plugin_dir.join("src/wrapper.js");
    let script = "const [root, outFile, wrapperPath] = process.argv.slice(1);\
        const { pathToFileURL } = await import('node:url');\
        const m = await import(pathToFileURL(wrapperPath).href);\
        process.stdout.write(m.writeWrapperConfig({ root, outFile }));";
    let out = Command::new("node")
        .args(["--input-type=module", "-e", script])
        .arg(root.as_str())
        .arg(out_file.as_str())
        .arg(wrapper_js.as_str())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "js writeWrapperConfig failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    std::fs::read_to_string(written).unwrap()
}

#[test]
fn cold_static_discovery_matches_real_vitest_list() {
    let (_t, dir) = copy_fixture();
    let a = VitestAdapter::new(&dir);
    let env = env_with_xdg(&dir.parent().unwrap().join("xdg"));
    // Disabling the probe cache also disables its validated directory snapshot,
    // forcing the exact subprocess used by the fallback.
    let mut live_env = env.clone().unwrap();
    live_env.push(("VCI_VITEST_PROBE_CACHE".into(), "0".into()));
    let live_env = Some(live_env);
    let cfg = dir.join("vitest.config.ts");
    std::fs::remove_file(&cfg).unwrap();
    for file in [
        ".test.ts",
        ".hidden/example.spec.mtsx",
        ".vci/helper.test.cjs",
        "src/.dot.test.ts",
        "src/.git/a.test.ts",
        "src/node_modules/b.test.ts",
        "src/nested/café.test.ts",
        "src/nested/a.test.ts.bak",
        "dist/ok.spec.ctsx",
        "src/foo.test.[jt]s",
        "src/Foo.Test.js",
        "src/skip/example.test.ts",
    ] {
        let path = dir.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
    }
    for prefix in ["", "m", "c", "cm"] {
        for ext in ["ts", "tsx", "js", "jsx", "json"] {
            std::fs::write(dir.join(format!("ext.spec.{prefix}{ext}")), "").unwrap();
        }
    }
    for source in [
        None,
        Some("export default { test: { globals: true, environment: 'node' } };"),
        Some(
            "export default { test: { include: ['src/**/*.test.ts', 'src/a.test.ts', '*.spec.ts'], exclude: ['**/node_modules/**', '**/.git/**', 'src/skip/**'] } };",
        ),
        Some("export default { test: { include: [] } };"),
    ] {
        if let Some(src) = source {
            std::fs::write(&cfg, src).unwrap();
        }
        let _ = std::fs::remove_dir_all(dir.join("node_modules/.vite-temp"));
        let files = a.list_test_files(&env).unwrap();
        assert!(!dir.join("node_modules/.vite-temp").exists(), "{source:?}");
        let pairs = |files: Vec<vci_adapter::ListedFile>| {
            files
                .into_iter()
                .map(|f| (f.abs.to_string(), f.project))
                .collect::<Vec<_>>()
        };
        let mut expected = pairs(a.list_test_files(&live_env).unwrap());
        expected.sort();
        assert_eq!(pairs(files), expected, "{source:?}");
    }
    // A warm default listing must also notice new test files under .vci.
    std::fs::remove_file(&cfg).unwrap();
    std::fs::write(dir.join(".vci/new.test.ts"), "").unwrap();
    assert!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()).contains(&".vci/new.test.ts".into())
    );
}

#[test]
fn ambiguous_config_uses_vitest_and_preserves_project_names() {
    let (_t, dir) = copy_fixture();
    let a = VitestAdapter::new(&dir);
    let env = env_with_xdg(&dir.parent().unwrap().join("xdg"));
    for src in [
        "export default { test: { name: 'named', include: ['src/b.test.ts'] } };",
        "export default { test: { projects: [{ test: { name: 'named', include: ['src/b.test.ts'] } }] } };",
        "export default () => ({ test: { name: 'named', include: ['src/b.test.ts'] } });",
    ] {
        std::fs::write(dir.join("vitest.config.ts"), src).unwrap();
        let _ = std::fs::remove_dir_all(dir.join("node_modules/.vite-temp"));
        let files = a.list_test_files(&env).unwrap();
        assert!(dir.join("node_modules/.vite-temp").exists());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].abs, dir.join("src/b.test.ts"));
        assert_eq!(files[0].project, "named");
    }
    std::fs::write(dir.join("vitest.config.ts"), "export default {};").unwrap();
    std::fs::write(dir.join("vitest.workspace.cjs"), "module.exports = [];").unwrap();
    std::fs::remove_dir_all(dir.join("node_modules/.vite-temp")).unwrap();
    assert_eq!(a.list_test_files(&env).unwrap().len(), 4);
    assert!(dir.join("node_modules/.vite-temp").exists());
}

#[test]
fn lists_and_collects_the_abcd_fixture() {
    let (_t, dir) = copy_fixture();
    let a = VitestAdapter::new(&dir).with_js_plugin(workspace_root().join("js/vitest-plugin"));

    let mut listed: Vec<String> = a
        .list_test_files(&None)
        .unwrap()
        .into_iter()
        .map(|f| f.abs.strip_prefix(&dir).unwrap().to_string())
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts"
        ]
    );

    let v = a.tool_versions().unwrap();
    assert_eq!(v.runner, "5.0.2");
    assert!(!v.node.is_empty() && !v.bundler.is_empty());

    let out = a
        .run_collect(&["src/b.test.ts".into(), "src/d.test.ts".into()], &None)
        .unwrap();
    assert_eq!(out.exit_code, Some(0));
    let ids: Vec<&str> = out.files.iter().map(|o| o.test_id.as_str()).collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    let b = out
        .files
        .iter()
        .find(|o| o.test_id == "src/b.test.ts")
        .unwrap();
    assert!(b.taints.is_empty(), "{:?}", b.taints);
    assert!(b.reads.contains(&dir.join("fixtures/b.json")));
    assert!(b.modules.contains(&dir.join("src/b.ts")));
    assert_eq!(b.runner_version, v.runner);
    assert_eq!(b.bundler_version, v.bundler);
    assert!(b.result.as_ref().unwrap().is_pass());
    let d = out
        .files
        .iter()
        .find(|o| o.test_id == "src/d.test.ts")
        .unwrap();
    assert!(d.externals.contains(&("ms".into(), "2.1.3".into())));
    assert!(!d.reads.contains(&dir.join("fixtures/b.json")));
}

#[test]
fn strict_env_is_applied_and_failures_reported() {
    let (_t, dir) = copy_fixture();
    std::fs::write(
        dir.join("src/e.test.ts"),
        "import { expect, test } from 'vitest';\n\
         test('env', () => { expect(process.env.VCI_ADAPTER_PROBE).toBe(undefined); expect(1).toBe(2); });\n",
    )
    .unwrap();
    let a = VitestAdapter::new(&dir).with_js_plugin(workspace_root().join("js/vitest-plugin"));
    let path = std::env::var_os("PATH").unwrap();
    let env = Some(vec![("PATH".into(), path)]);
    let out = a.run_collect(&["src/e.test.ts".into()], &env).unwrap();
    assert_ne!(out.exit_code, Some(0));
    let e = &out.files[0];
    assert!(e.env_keys.contains("VCI_ADAPTER_PROBE"));
    assert!(!e.result.as_ref().unwrap().is_pass());
}

#[test]
fn pure_rust_write_wrapper_matches_js_wrapper_byte_for_byte() {
    let plugin_src = workspace_root().join("js/vitest-plugin");

    // 1. Standard project with vitest.config.ts
    let (_t1, dir1) = copy_fixture();
    let out_rs1 = tempfile::tempdir().unwrap();
    let out_js1 = tempfile::tempdir().unwrap();
    let rs_dir1 = Utf8PathBuf::from_path_buf(out_rs1.path().canonicalize().unwrap()).unwrap();
    let js_file1 = Utf8PathBuf::from_path_buf(out_js1.path().canonicalize().unwrap())
        .unwrap()
        .join("vitest.config.vci.mjs");
    let a1 = VitestAdapter::new(&dir1).with_js_plugin(&plugin_src);
    let rs_written1 = a1.write_wrapper(&plugin_src, &rs_dir1).unwrap();
    let rs_content1 = std::fs::read_to_string(&rs_written1).unwrap();
    let js_content1 = js_write_wrapper(&dir1, &plugin_src, &js_file1);
    assert_eq!(rs_content1, js_content1, "parity with vitest.config.ts");

    // 2. Project with no user config (and vitest.workspace.ts must NOT be treated as user config)
    let t2 = tempfile::tempdir().unwrap();
    let dir2 = Utf8PathBuf::from_path_buf(t2.path().canonicalize().unwrap())
        .unwrap()
        .join("no config #1 @scope 'quoted' café");
    std::fs::create_dir_all(&dir2).unwrap();
    std::fs::write(dir2.join("vitest.workspace.ts"), "export default [];\n").unwrap();
    let out_rs2 = tempfile::tempdir().unwrap();
    let out_js2 = tempfile::tempdir().unwrap();
    let rs_dir2 = Utf8PathBuf::from_path_buf(out_rs2.path().canonicalize().unwrap()).unwrap();
    let js_file2 = Utf8PathBuf::from_path_buf(out_js2.path().canonicalize().unwrap())
        .unwrap()
        .join("vitest.config.vci.mjs");
    let a2 = VitestAdapter::new(&dir2).with_js_plugin(&plugin_src);
    let rs_written2 = a2.write_wrapper(&plugin_src, &rs_dir2).unwrap();
    let rs_content2 = std::fs::read_to_string(&rs_written2).unwrap();
    let js_content2 = js_write_wrapper(&dir2, &plugin_src, &js_file2);
    assert_eq!(
        rs_content2, js_content2,
        "parity without user config and with special characters in root"
    );

    // 3. Project with vite.config.mjs and a plugin path containing `@vci/vitest`, spaces, `#`, `~`, `[brackets]`
    let t3 = tempfile::tempdir().unwrap();
    let base3 = Utf8PathBuf::from_path_buf(t3.path().canonicalize().unwrap()).unwrap();
    let dir3 = base3.join("proj \"with\" #hash+plus");
    std::fs::create_dir_all(&dir3).unwrap();
    std::fs::write(dir3.join("vite.config.mjs"), "export default {};\n").unwrap();
    let plugin_copy = base3.join("node_modules/@vci/vitest [test]~#1");
    std::fs::create_dir_all(plugin_copy.parent().unwrap()).unwrap();
    let st = Command::new("cp")
        .arg("-R")
        .arg(plugin_src.as_str())
        .arg(plugin_copy.as_str())
        .status()
        .unwrap();
    assert!(st.success());
    let out_rs3 = tempfile::tempdir().unwrap();
    let out_js3 = tempfile::tempdir().unwrap();
    let rs_dir3 = Utf8PathBuf::from_path_buf(out_rs3.path().canonicalize().unwrap()).unwrap();
    let js_file3 = Utf8PathBuf::from_path_buf(out_js3.path().canonicalize().unwrap())
        .unwrap()
        .join("vitest.config.vci.mjs");
    let a3 = VitestAdapter::new(&dir3).with_js_plugin(&plugin_copy);
    let rs_written3 = a3.write_wrapper(&plugin_copy, &rs_dir3).unwrap();
    let rs_content3 = std::fs::read_to_string(&rs_written3).unwrap();
    let js_content3 = js_write_wrapper(&dir3, &plugin_copy, &js_file3);
    assert_eq!(
        rs_content3, js_content3,
        "parity with vite.config.mjs and special characters in plugin path"
    );
}

#[test]
fn list_and_tools_caches_hit_and_invalidate_fail_closed() {
    let (_t, dir) = copy_fixture();
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let env = env_with_xdg(&xdg);
    let a = VitestAdapter::new(&dir).with_js_plugin(workspace_root().join("js/vitest-plugin"));

    // 1. Cold calls populate XDG cache buckets.
    let initial = sorted_rel(&dir, a.list_test_files(&env).unwrap());
    a.flush_cache_writes();
    assert_eq!(
        initial,
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts"
        ]
    );
    let list_bucket = xdg.join("vci/vitest-list-v2");
    assert_eq!(
        count_json_files(&list_bucket),
        1,
        "list_test_files must write a cache entry under XDG_CACHE_HOME"
    );

    let v1 = a.tool_versions_with_env(&env).unwrap();
    a.flush_cache_writes();
    assert_eq!(v1.runner, "5.0.2");
    assert_eq!(count_json_files(&xdg.join("vci/vitest-node-v1")), 1);
    assert_eq!(count_json_files(&xdg.join("vci/vitest-tools-v2")), 1);

    // 2. Warm hit: editing an existing test file's body or churning `.git/`
    // must NOT invalidate `list_test_files`.
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join(".git/FETCH_HEAD"), "dummy\n").unwrap();
    let a_test = dir.join("src/a.test.ts");
    let orig_a = std::fs::read_to_string(&a_test).unwrap();
    std::fs::write(&a_test, format!("{orig_a}\n// comment\n")).unwrap();
    let list_entry = first_json_file(&list_bucket);
    let list_mtime_before = std::fs::metadata(&list_entry).unwrap().modified().unwrap();
    // Wait past racy window so a miss+rewrite would visibly advance cache file mtime.
    std::thread::sleep(std::time::Duration::from_millis(30));
    let warm = sorted_rel(&dir, a.list_test_files(&env).unwrap());
    assert_eq!(warm, initial);
    assert_eq!(
        std::fs::metadata(&list_entry).unwrap().modified().unwrap(),
        list_mtime_before,
        "creating .git and editing test body must not bust vitest-list-v2 cache"
    );
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let warm2 = sorted_rel(&dir, a.list_test_files(&env).unwrap());
    assert_eq!(warm2, initial);
    assert_eq!(
        std::fs::metadata(&list_entry).unwrap().modified().unwrap(),
        list_mtime_before,
        ".git churn must not bust vitest-list-v2 cache"
    );

    // 3. Adding a test file invalidates immediately (no sleep required).
    std::fs::write(
        dir.join("src/e.test.ts"),
        "import { expect, test } from 'vitest'; test('e', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
            "src/e.test.ts"
        ]
    );

    // 4. Renaming a test file invalidates immediately.
    std::fs::rename(dir.join("src/e.test.ts"), dir.join("src/z.test.ts")).unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
            "src/z.test.ts"
        ]
    );

    // 5. Removing a test file invalidates immediately.
    std::fs::remove_file(dir.join("src/z.test.ts")).unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);

    // 6. Adding a test file inside a new nested subdirectory invalidates immediately.
    std::fs::create_dir_all(dir.join("src/nested")).unwrap();
    std::fs::write(
        dir.join("src/nested/n.test.ts"),
        "import { expect, test } from 'vitest'; test('n', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
            "src/nested/n.test.ts"
        ]
    );
    std::fs::remove_dir_all(dir.join("src/nested")).unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);

    // 7. Modifying `vitest.config.ts` invalidates immediately.
    let cfg = dir.join("vitest.config.ts");
    let orig_cfg = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        "import { defineConfig } from 'vitest/config';\n\
         export default defineConfig({ test: { include: ['src/a.test.ts', 'src/b.test.ts'] } });\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        ["src/a.test.ts", "src/b.test.ts"]
    );

    // 8. Config importing a local helper module: editing the helper invalidates immediately.
    std::fs::write(
        dir.join("vitest.shared.ts"),
        "export const include = ['src/a.test.ts'];\n",
    )
    .unwrap();
    std::fs::write(
        &cfg,
        "import { defineConfig } from 'vitest/config';\n\
         import { include } from './vitest.shared';\n\
         export default defineConfig({ test: { include } });\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        ["src/a.test.ts"]
    );
    std::fs::write(
        dir.join("vitest.shared.ts"),
        "export const include = ['src/c.test.ts'];\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        ["src/c.test.ts"]
    );
    std::fs::remove_file(dir.join("vitest.shared.ts")).unwrap();
    std::fs::write(&cfg, &orig_cfg).unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);

    // 9. Lockfile mutation (`package-lock.json` or adding `pnpm-lock.yaml`) invalidates tool & list caches.
    let tools_bucket = xdg.join("vci/vitest-tools-v2");
    let _ = a.tool_versions_with_env(&env).unwrap();
    a.flush_cache_writes();
    let tools_count_before = count_json_files(&tools_bucket);
    std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    let _ = a.tool_versions_with_env(&env).unwrap();
    a.flush_cache_writes();
    assert!(
        count_json_files(&tools_bucket) > tools_count_before,
        "adding pnpm-lock.yaml must invalidate vitest-tools-v2 cache with a distinct content key"
    );

    // 10. Changing vitest package.json version invalidates `tool_versions_with_env`.
    let vitest_pj = dir.join("node_modules/vitest/package.json");
    let orig_vitest_pj = std::fs::read_to_string(&vitest_pj).unwrap();
    let patched = orig_vitest_pj.replacen("\"5.0.2\"", "\"5.0.99\"", 1);
    std::fs::write(&vitest_pj, patched).unwrap();
    let v2 = a.tool_versions_with_env(&env).unwrap();
    assert_eq!(v2.runner, "5.0.99");
    std::fs::write(&vitest_pj, orig_vitest_pj).unwrap();
    let v3 = a.tool_versions_with_env(&env).unwrap();
    a.flush_cache_writes();
    assert_eq!(v3.runner, "5.0.2");

    // 11. Corrupt / tampered cache files fall back cleanly to live discovery.
    let corrupt_all = |bucket: &Utf8Path, body: &[u8]| {
        for ent in std::fs::read_dir(bucket).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                std::fs::write(p, body).unwrap();
            }
        }
    };
    corrupt_all(&list_bucket, b"{corrupt json");
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);
    a.flush_cache_writes();
    // Tamper envelope payload sha256 on every entry in `list_bucket`.
    for ent in std::fs::read_dir(&list_bucket).unwrap() {
        let p = ent.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("json")
            && let Ok(valid_text) = std::fs::read_to_string(&p)
            && let Ok(mut env_json) = serde_json::from_str::<serde_json::Value>(&valid_text)
        {
            env_json["sha256"] = serde_json::Value::String("0".repeat(64));
            std::fs::write(p, serde_json::to_vec(&env_json).unwrap()).unwrap();
        }
    }
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);
    a.flush_cache_writes();

    corrupt_all(&tools_bucket, b"not json at all");
    assert_eq!(a.tool_versions_with_env(&env).unwrap(), v1);
    a.flush_cache_writes();

    let node_entry = first_json_file(&xdg.join("vci/vitest-node-v1"));
    std::fs::write(&node_entry, "{}").unwrap();
    assert_eq!(a.tool_versions_with_env(&env).unwrap(), v1);
    a.flush_cache_writes();

    // 12. `NODE_OPTIONS` non-empty skips tool cache (fails closed on bad flag).
    let mut bad_opts_vars = env.clone().unwrap();
    bad_opts_vars.push(("NODE_OPTIONS".into(), "--definitely-not-a-node-flag".into()));
    assert!(a.tool_versions_with_env(&Some(bad_opts_vars)).is_err());

    // 13. `VCI_VITEST_PROBE_CACHE=0` bypasses cache without error.
    let mut nocache_vars = env.clone().unwrap();
    nocache_vars.push(("VCI_VITEST_PROBE_CACHE".into(), "0".into()));
    let nocache_env = Some(nocache_vars);
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&nocache_env).unwrap()),
        initial
    );
    assert_eq!(a.tool_versions_with_env(&nocache_env).unwrap(), v1);

    // 14. `tsconfig.json` creation/modification invalidates list cache.
    a.flush_cache_writes();
    let list_count_pre_ts = count_json_files(&list_bucket);
    std::fs::write(dir.join("tsconfig.json"), "{ \"compilerOptions\": {} }\n").unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);
    a.flush_cache_writes();
    assert!(
        count_json_files(&list_bucket) > list_count_pre_ts,
        "creating tsconfig.json must invalidate vitest-list-v2 cache with a distinct content key"
    );

    // 15. Adding a shadowing higher-priority config (`vitest.config.ts` over `vite.config.ts`) invalidates.
    std::fs::remove_file(&cfg).unwrap();
    std::fs::write(
        dir.join("vite.config.ts"),
        "export default { test: { include: ['src/a.test.ts'] } };\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        ["src/a.test.ts"]
    );
    std::fs::write(
        &cfg,
        "import { defineConfig } from 'vitest/config';\n\
         export default defineConfig({ test: { include: ['src/d.test.ts'] } });\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&dir, a.list_test_files(&env).unwrap()),
        ["src/d.test.ts"]
    );

    // 16. In-tree XDG_CACHE_HOME must be rejected (never pollute working tree).
    let in_tree_xdg = dir.join(".in-tree-cache");
    let in_tree_env = env_with_xdg(&in_tree_xdg);
    let _ = a.list_test_files(&in_tree_env).unwrap();
    assert!(
        !in_tree_xdg.join("vci").exists(),
        "must not write cache files inside the project working tree"
    );
}

#[test]
fn uncacheable_config_or_symlinked_dir_fails_closed() {
    let (_t, dir) = copy_fixture();
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let env = env_with_xdg(&xdg);
    let a = VitestAdapter::new(&dir).with_js_plugin(workspace_root().join("js/vitest-plugin"));

    // Config with `includeSource` must not write a list cache entry.
    std::fs::write(
        dir.join("vitest.config.ts"),
        "import { defineConfig } from 'vitest/config';\n\
         export default defineConfig({ test: { include: ['src/**/*.test.ts'], includeSource: ['src/**/*.ts'] } });\n",
    )
    .unwrap();
    let listed = a.list_test_files(&env).unwrap();
    assert!(!listed.is_empty());
    assert_eq!(
        count_json_files(&xdg.join("vci/vitest-list-v2")),
        0,
        "includeSource config must fail closed and refuse to cache"
    );

    // Restore normal config and add a symlinked directory inside `src/`.
    std::fs::write(
        dir.join("vitest.config.ts"),
        "import { defineConfig } from 'vitest/config';\n\
         export default defineConfig({ test: { include: ['src/**/*.test.ts'] } });\n",
    )
    .unwrap();
    let ext = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(ext.path(), dir.join("src/linked_dir")).unwrap();
    let listed2 = a.list_test_files(&env).unwrap();
    assert!(!listed2.is_empty());
    assert_eq!(
        count_json_files(&xdg.join("vci/vitest-list-v2")),
        0,
        "symlinked directory inside project tree must fail closed and refuse to cache"
    );
}

fn env_with_xdg_home_pwd(xdg: Option<&Utf8Path>, home: &Utf8Path, pwd: &Utf8Path) -> ChildEnv {
    let path = std::env::var_os("PATH").unwrap();
    let mut vars = vec![
        ("PATH".into(), path),
        ("HOME".into(), home.as_str().into()),
        ("PWD".into(), pwd.as_str().into()),
    ];
    if let Some(x) = xdg {
        vars.push(("XDG_CACHE_HOME".into(), x.as_str().into()));
    }
    Some(vars)
}

#[test]
fn cross_clone_portable_xdg_caches_hit_with_zero_spawns_and_invalidate_fail_closed() {
    let (_t_a, clone_a) = copy_fixture();
    let (_t_b, clone_b) = copy_fixture();
    assert_ne!(clone_a, clone_b);
    std::fs::create_dir_all(clone_a.join(".git")).unwrap();
    std::fs::create_dir_all(clone_b.join(".git")).unwrap();
    // Ensure neither clone starts with Vitest's ephemeral `.vite-temp` dir.
    let _ = std::fs::remove_dir_all(clone_a.join("node_modules/.vite-temp"));
    let _ = std::fs::remove_dir_all(clone_b.join("node_modules/.vite-temp"));

    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg_base = Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let xdg = xdg_base.join("xdg");
    let home = xdg_base.join("home");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&home).unwrap();

    // Seed old v1 cache entries to confirm schema bump cleanly ignores v1 files.
    std::fs::create_dir_all(xdg.join("vci/vitest-list-v1")).unwrap();
    std::fs::write(xdg.join("vci/vitest-list-v1/stale.json"), "{stale v1").unwrap();
    std::fs::create_dir_all(xdg.join("vci/vitest-tools-v1")).unwrap();
    std::fs::write(xdg.join("vci/vitest-tools-v1/stale.json"), "{stale v1").unwrap();

    let env_a = env_with_xdg_home_pwd(Some(&xdg), &home, &clone_a);
    let env_b = env_with_xdg_home_pwd(Some(&xdg), &home, &clone_b);
    let plugin = workspace_root().join("js/vitest-plugin");
    let a = VitestAdapter::new(&clone_a).with_js_plugin(&plugin);
    let b = VitestAdapter::new(&clone_b).with_js_plugin(&plugin);

    // 1. Cold run on clone_a populates portable XDG caches (vitest-node-v1, vitest-tools-v2, vitest-list-v2).
    let tools_a = a.tool_versions_with_env(&env_a).unwrap();
    let files_a = a.list_test_files(&env_a).unwrap();
    a.flush_cache_writes();
    assert_eq!(count_json_files(&xdg.join("vci/vitest-node-v1")), 1);
    assert_eq!(count_json_files(&xdg.join("vci/vitest-tools-v2")), 1);
    assert_eq!(count_json_files(&xdg.join("vci/vitest-list-v2")), 1);
    assert!(
        !clone_a.join("node_modules/.vite-temp").exists(),
        "cold static discovery must not launch Vitest"
    );
    assert!(
        !clone_a.join(".git/vci").exists(),
        "XDG-first portable cache must not write into clone_a/.git/vci"
    );

    // Verify portable XDG cache JSON files contain ZERO clone_a absolute paths.
    for bucket in ["vitest-tools-v2", "vitest-list-v2"] {
        let entry_path = first_json_file(&xdg.join("vci").join(bucket));
        let json = std::fs::read_to_string(&entry_path).unwrap();
        assert!(
            !json.contains(clone_a.as_str()),
            "portable cache {entry_path} must not leak clone_a path: {json}"
        );
    }

    // 2. Fresh clone_b (distinct path, distinct inodes/mtimes, empty .git/vci,
    //    no node_modules/.vite-temp, different PWD) hits BOTH caches with 0 spawns!
    // Remove vitest-node-v1 so any tools-cache miss would re-spawn `node --version`
    // and recreate it; similarly, any list-cache miss would spawn `vitest list` and
    // create `clone_b/node_modules/.vite-temp`.
    std::fs::remove_dir_all(xdg.join("vci/vitest-node-v1")).unwrap();
    let tools_entry = first_json_file(&xdg.join("vci/vitest-tools-v2"));
    let list_entry = first_json_file(&xdg.join("vci/vitest-list-v2"));
    let tools_mtime = std::fs::metadata(&tools_entry).unwrap().modified().unwrap();
    let list_mtime = std::fs::metadata(&list_entry).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));

    let tools_b = b.tool_versions_with_env(&env_b).unwrap();
    let files_b = b.list_test_files(&env_b).unwrap();
    assert_eq!(
        count_json_files(&xdg.join("vci/vitest-node-v1")),
        0,
        "clone_b must hit vitest-tools-v2 without spawning node --version"
    );
    assert!(
        !clone_b.join("node_modules/.vite-temp").exists(),
        "clone_b must hit vitest-list-v2 with 0 vitest list spawns"
    );
    assert_eq!(count_json_files(&xdg.join("vci/vitest-tools-v2")), 1);
    assert_eq!(count_json_files(&xdg.join("vci/vitest-list-v2")), 1);
    assert_eq!(
        std::fs::metadata(&tools_entry).unwrap().modified().unwrap(),
        tools_mtime
    );
    assert_eq!(
        std::fs::metadata(&list_entry).unwrap().modified().unwrap(),
        list_mtime
    );
    assert!(!clone_b.join(".git/vci").exists());
    assert_eq!(tools_b, tools_a);
    assert_eq!(
        sorted_rel(&clone_b, files_b.clone()),
        sorted_rel(&clone_a, files_a.clone())
    );
    for f in &files_b {
        assert!(
            f.abs.starts_with(&clone_b),
            "materialized ListedFile must point inside clone_b, got {}",
            f.abs
        );
    }

    // Verify byte-identical Merkle roots across clone_a (cold) and clone_b (portable XDG hit).
    let build_root = |root: &Utf8Path,
                      files: &[vci_adapter::ListedFile],
                      tools: &vci_adapter::ToolVersions|
     -> String {
        let mut obs: Vec<(vci_core::RepoPath, vci_core::Observation)> = files
            .iter()
            .map(|f| {
                (
                    vci_core::RepoPath::from_abs(root, &f.abs).unwrap(),
                    vci_core::Observation::Read,
                )
            })
            .collect();
        obs.push((
            vci_core::RepoPath::new("vitest.config.ts").unwrap(),
            vci_core::Observation::Read,
        ));
        let externals = vec![
            vci_core::External {
                name: "node".into(),
                version: tools.node.clone(),
            },
            vci_core::External {
                name: "vitest".into(),
                version: tools.runner.clone(),
            },
            vci_core::External {
                name: "vite".into(),
                version: tools.bundler.clone(),
            },
        ];
        vci_core::InputManifest::capture(root, &obs, externals, &[])
            .unwrap()
            .root()
    };
    assert_eq!(
        build_root(&clone_a, &files_a, &tools_a),
        build_root(&clone_b, &files_b, &tools_b),
        "Merkle root must match identically between clone_a (cold) and clone_b (portable XDG hit)"
    );

    // 3. Fail-closed invalidation on clone_b:
    // 3a. vitest.config.ts edit
    let cfg_b = clone_b.join("vitest.config.ts");
    let orig_cfg = std::fs::read_to_string(&cfg_b).unwrap();
    std::fs::write(
        &cfg_b,
        "import { defineConfig } from 'vitest/config';\n\
         export default defineConfig({ test: { include: ['src/a.test.ts', 'src/b.test.ts'] } });\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&env_b).unwrap()),
        ["src/a.test.ts", "src/b.test.ts"]
    );
    assert!(
        !clone_b.join("node_modules/.vite-temp").exists(),
        "config edit must miss cache but still use static discovery"
    );
    std::fs::write(&cfg_b, &orig_cfg).unwrap();

    // 3b. Test file add / rename / remove
    std::fs::write(
        clone_b.join("src/e.test.ts"),
        "import { expect, test } from 'vitest'; test('e', () => expect(1).toBe(1));\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&env_b).unwrap()),
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
            "src/e.test.ts",
        ]
    );
    std::fs::rename(clone_b.join("src/e.test.ts"), clone_b.join("src/z.test.ts")).unwrap();
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&env_b).unwrap()),
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
            "src/z.test.ts",
        ]
    );
    std::fs::remove_file(clone_b.join("src/z.test.ts")).unwrap();
    // Back to original state -> hits clone_a's cached entry with 0 vitest list spawns!
    assert!(!clone_b.join("node_modules/.vite-temp").exists());
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&env_b).unwrap()),
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
        ]
    );
    assert!(
        !clone_b.join("node_modules/.vite-temp").exists(),
        "restored state must hit original portable list cache entry with 0 spawns"
    );

    // 3c. package.json edit & vitest package.json version edit
    let pj_b = clone_b.join("package.json");
    let orig_pj = std::fs::read_to_string(&pj_b).unwrap();
    b.flush_cache_writes();
    let tools_count_before = count_json_files(&xdg.join("vci/vitest-tools-v2"));
    std::fs::write(
        &pj_b,
        orig_pj.replace("\"vitest-abcd\"", "\"vitest-abcd-edited\""),
    )
    .unwrap();
    let _ = b.tool_versions_with_env(&env_b).unwrap();
    b.flush_cache_writes();
    assert!(
        count_json_files(&xdg.join("vci/vitest-tools-v2")) > tools_count_before,
        "package.json edit must invalidate tools cache key"
    );
    std::fs::write(&pj_b, &orig_pj).unwrap();

    let vpj_b = clone_b.join("node_modules/vitest/package.json");
    let orig_vpj = std::fs::read_to_string(&vpj_b).unwrap();
    std::fs::write(&vpj_b, orig_vpj.replacen("\"5.0.2\"", "\"5.0.88\"", 1)).unwrap();
    assert_eq!(b.tool_versions_with_env(&env_b).unwrap().runner, "5.0.88");
    std::fs::write(&vpj_b, &orig_vpj).unwrap();

    // 3d. Relevant env var change invalidates across clones and hits when identical
    let env_cfg = "import { defineConfig } from 'vitest/config';\n\
        export default defineConfig({\n\
          test: { include: process.env.MY_VITEST_FILTER ? [process.env.MY_VITEST_FILTER] : ['src/**/*.test.ts'] },\n\
        });\n";
    std::fs::write(clone_a.join("vitest.config.ts"), env_cfg).unwrap();
    std::fs::write(&cfg_b, env_cfg).unwrap();

    let mut env_a_c = env_a.clone().unwrap();
    env_a_c.push(("MY_VITEST_FILTER".into(), "src/c.test.ts".into()));
    let mut env_b_c = env_b.clone().unwrap();
    env_b_c.push(("MY_VITEST_FILTER".into(), "src/c.test.ts".into()));
    let mut env_b_d = env_b.clone().unwrap();
    env_b_d.push(("MY_VITEST_FILTER".into(), "src/d.test.ts".into()));

    assert_eq!(
        sorted_rel(&clone_a, a.list_test_files(&Some(env_a_c)).unwrap()),
        ["src/c.test.ts"]
    );
    a.flush_cache_writes();
    let _ = std::fs::remove_dir_all(clone_b.join("node_modules/.vite-temp"));
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&Some(env_b_c)).unwrap()),
        ["src/c.test.ts"]
    );
    assert!(
        !clone_b.join("node_modules/.vite-temp").exists(),
        "identical MY_VITEST_FILTER across clones must hit portable cache with 0 spawns"
    );
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&Some(env_b_d)).unwrap()),
        ["src/d.test.ts"]
    );
    assert!(
        clone_b.join("node_modules/.vite-temp").exists(),
        "changing MY_VITEST_FILTER must invalidate portable list cache"
    );

    // 4. Default `$HOME/.cache` (XDG_CACHE_HOME unset) also hits across clones with 0 spawns!
    std::fs::write(clone_a.join("vitest.config.ts"), &orig_cfg).unwrap();
    std::fs::write(&cfg_b, &orig_cfg).unwrap();
    let _ = std::fs::remove_dir_all(clone_b.join("node_modules/.vite-temp"));
    let home2 = xdg_base.join("home-default-cache");
    std::fs::create_dir_all(&home2).unwrap();
    if std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .is_none()
    {
        let env_a_home = env_with_xdg_home_pwd(None, &home2, &clone_a);
        let env_b_home = env_with_xdg_home_pwd(None, &home2, &clone_b);
        let _ = a.tool_versions_with_env(&env_a_home).unwrap();
        let _ = a.list_test_files(&env_a_home).unwrap();
        a.flush_cache_writes();
        assert_eq!(
            count_json_files(&home2.join(".cache/vci/vitest-list-v2")),
            1
        );
        assert_eq!(
            count_json_files(&home2.join(".cache/vci/vitest-tools-v2")),
            1
        );
        std::fs::remove_dir_all(home2.join(".cache/vci/vitest-node-v1")).unwrap();
        let _ = b.tool_versions_with_env(&env_b_home).unwrap();
        let _ = b.list_test_files(&env_b_home).unwrap();
        b.flush_cache_writes();
        assert_eq!(
            count_json_files(&home2.join(".cache/vci/vitest-node-v1")),
            0
        );
        assert!(
            !clone_b.join("node_modules/.vite-temp").exists(),
            "clone_b must hit default $HOME/.cache portable cache with 0 spawns"
        );
    }
}

#[test]
fn path_sensitive_and_unsafe_env_configs_fail_closed_across_clones() {
    let (_t_a, clone_a) = copy_fixture();
    let (_t_b, clone_b) = copy_fixture();
    std::fs::create_dir_all(clone_a.join(".git")).unwrap();
    std::fs::create_dir_all(clone_b.join(".git")).unwrap();

    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let env_a = env_with_xdg(&xdg);
    let env_b = env_with_xdg(&xdg);
    let plugin = workspace_root().join("js/vitest-plugin");
    let a = VitestAdapter::new(&clone_a).with_js_plugin(&plugin);
    let b = VitestAdapter::new(&clone_b).with_js_plugin(&plugin);

    // 1. Config branching on `process.cwd()` must fail closed and return distinct per-clone lists.
    let cwd_cfg = format!(
        "import {{ defineConfig }} from 'vitest/config';\n\
         export default defineConfig({{ test: {{ include: process.cwd() === {} ? ['src/b.test.ts'] : ['src/a.test.ts'] }} }});\n",
        serde_json::to_string(clone_b.as_str()).unwrap()
    );
    std::fs::write(clone_a.join("vitest.config.ts"), &cwd_cfg).unwrap();
    std::fs::write(clone_b.join("vitest.config.ts"), &cwd_cfg).unwrap();
    assert_eq!(
        sorted_rel(&clone_a, a.list_test_files(&env_a).unwrap()),
        ["src/a.test.ts"]
    );
    assert_eq!(
        sorted_rel(&clone_b, b.list_test_files(&env_b).unwrap()),
        ["src/b.test.ts"]
    );
    assert_eq!(
        count_json_files(&xdg.join("vci/vitest-list-v2")),
        0,
        "process.cwd() config must fail closed and write 0 cache entries"
    );

    // 2. Config referencing `__dirname` or `import.meta.url` must fail closed.
    for (label, cfg) in [
        (
            "__dirname",
            "import { defineConfig } from 'vitest/config';\n\
             const _d = typeof __dirname;\n\
             export default defineConfig({ test: { include: ['src/a.test.ts'] } });\n",
        ),
        (
            "import.meta.url",
            "import { defineConfig } from 'vitest/config';\n\
             const _u = import.meta.url;\n\
             export default defineConfig({ test: { include: ['src/a.test.ts'] } });\n",
        ),
        (
            "process.env.PWD",
            "import { defineConfig } from 'vitest/config';\n\
             const _p = process.env.PWD;\n\
             export default defineConfig({ test: { include: ['src/a.test.ts'] } });\n",
        ),
        (
            "dynamic process.env[k]",
            "import { defineConfig } from 'vitest/config';\n\
             const k = 'PWD'; const _p = process.env[k];\n\
             export default defineConfig({ test: { include: ['src/a.test.ts'] } });\n",
        ),
    ] {
        std::fs::write(clone_a.join("vitest.config.ts"), cfg).unwrap();
        assert_eq!(
            sorted_rel(&clone_a, a.list_test_files(&env_a).unwrap()),
            ["src/a.test.ts"]
        );
        assert_eq!(
            count_json_files(&xdg.join("vci/vitest-list-v2")),
            0,
            "{label} config must fail closed and write 0 cache entries"
        );
    }

    // 3. Config importing a helper outside the repository (`../outside-helper.ts`) must fail closed.
    let outside = clone_a.parent().unwrap().join("outside-helper.ts");
    std::fs::write(&outside, "export const include = ['src/d.test.ts'];\n").unwrap();
    std::fs::write(
        clone_a.join("vitest.config.ts"),
        "import { defineConfig } from 'vitest/config';\n\
         import { include } from '../outside-helper';\n\
         export default defineConfig({ test: { include } });\n",
    )
    .unwrap();
    assert_eq!(
        sorted_rel(&clone_a, a.list_test_files(&env_a).unwrap()),
        ["src/d.test.ts"]
    );
    assert_eq!(
        count_json_files(&xdg.join("vci/vitest-list-v2")),
        0,
        "outside-repo config import must fail closed and write 0 cache entries"
    );
}

#[cfg(unix)]
#[test]
fn vitest_node_elf_and_stat_memo_xdg_cache_hit_invalidation_and_corrupt_fallback() {
    let (_t, dir) = copy_fixture();
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let env = env_with_xdg(&xdg);

    // Wait past the 20 ms racy-timestamp guard after `cp -R` so freshly copied
    // lockfiles/configs are eligible for `vitest-stat-memo-v1` persistence.
    std::thread::sleep(std::time::Duration::from_millis(30));

    // 1. Cold run populates both `node-elf-v1` and `vitest-stat-memo-v1`.
    // Dropping `a1` (without calling `flush_cache_writes()`) must join the
    // background writer and leave every XDG cache file durable with 0 `.tmp` leftovers.
    let (tv1, files1) = {
        let a1 = VitestAdapter::new(&dir);
        let tv1 = a1.tool_versions_with_env(&env).unwrap();
        let files1 = sorted_rel(&dir, a1.list_test_files(&env).unwrap());
        (tv1, files1)
    };
    assert_eq!(
        files1,
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
        ]
    );

    let assert_no_tmp_files = |root: &Utf8Path| {
        let mut stack = vec![root.as_std_path().to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for ent in rd.filter_map(Result::ok) {
                let p = ent.path();
                let name = ent.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".tmp"),
                    "leftover atomic temp file found: {}",
                    p.display()
                );
                if p.is_dir() {
                    stack.push(p);
                }
            }
        }
    };
    assert_no_tmp_files(&xdg.join("vci"));

    let node_elf_dir = xdg.join("vci/node-elf-v1");
    let stat_memo_dir = xdg.join("vci/vitest-stat-memo-v1");
    assert_eq!(
        count_json_files(&node_elf_dir),
        1,
        "cold run must persist node-elf-v1 cache entry on adapter drop"
    );
    assert_eq!(
        count_json_files(&stat_memo_dir),
        1,
        "cold run must persist vitest-stat-memo-v1 cache entry on adapter drop"
    );
    let node_elf_file = first_json_file(&node_elf_dir);
    let stat_memo_file = first_json_file(&stat_memo_dir);
    let node_elf_mtime = std::fs::metadata(&node_elf_file)
        .unwrap()
        .modified()
        .unwrap();
    let stat_memo_mtime = std::fs::metadata(&stat_memo_file)
        .unwrap()
        .modified()
        .unwrap();

    // 2. Warm second adapter hits both caches without rewriting them.
    std::thread::sleep(std::time::Duration::from_millis(30));
    let (tv2, files2) = {
        let a2 = VitestAdapter::new(&dir);
        let tv2 = a2.tool_versions_with_env(&env).unwrap();
        let files2 = sorted_rel(&dir, a2.list_test_files(&env).unwrap());
        (tv2, files2)
    };
    assert_eq!(tv2, tv1);
    assert_eq!(files2, files1);
    assert_eq!(
        std::fs::metadata(&node_elf_file)
            .unwrap()
            .modified()
            .unwrap(),
        node_elf_mtime,
        "warm hit must not rewrite node-elf-v1"
    );
    assert_eq!(
        std::fs::metadata(&stat_memo_file)
            .unwrap()
            .modified()
            .unwrap(),
        stat_memo_mtime,
        "warm hit must not rewrite vitest-stat-memo-v1"
    );
    assert_no_tmp_files(&xdg.join("vci"));

    // 3. Corrupting both cache files falls back cleanly and repopulates valid entries on drop.
    std::fs::write(&node_elf_file, "{corrupt node-elf").unwrap();
    std::fs::write(&stat_memo_file, "{corrupt stat-memo").unwrap();
    let (tv3, files3) = {
        let a3 = VitestAdapter::new(&dir);
        let tv3 = a3.tool_versions_with_env(&env).unwrap();
        let files3 = sorted_rel(&dir, a3.list_test_files(&env).unwrap());
        (tv3, files3)
    };
    assert_eq!(tv3, tv1);
    assert_eq!(files3, files1);
    assert!(
        serde_json::from_str::<serde_json::Value>(
            &std::fs::read_to_string(&node_elf_file).unwrap()
        )
        .is_ok(),
        "corrupt node-elf-v1 must be overwritten with valid JSON"
    );
    assert!(
        serde_json::from_str::<serde_json::Value>(
            &std::fs::read_to_string(&stat_memo_file).unwrap()
        )
        .is_ok(),
        "corrupt vitest-stat-memo-v1 must be overwritten with valid JSON"
    );
    assert_no_tmp_files(&xdg.join("vci"));

    // 4. Lockfile + config mutation invalidates cached memos cleanly and leaves 0 `.tmp` files.
    let lock_path = dir.join("package-lock.json");
    let mut lock_txt = std::fs::read_to_string(&lock_path).unwrap();
    lock_txt.push('\n');
    std::fs::write(&lock_path, lock_txt).unwrap();
    std::fs::write(
        dir.join("vitest.config.ts"),
        "import { defineConfig } from 'vitest/config';\n\
         export default defineConfig({ test: { include: ['src/a.test.ts', 'src/b.test.ts'] } });\n",
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    {
        let a4 = VitestAdapter::new(&dir);
        assert_eq!(a4.tool_versions_with_env(&env).unwrap(), tv1);
        assert_eq!(
            sorted_rel(&dir, a4.list_test_files(&env).unwrap()),
            ["src/a.test.ts", "src/b.test.ts"]
        );
    }
    assert_no_tmp_files(&xdg.join("vci"));

    // 5. Mutating the `node` binary invalidates `node-elf-v1` cleanly without stale hits.
    {
        use std::os::unix::fs::PermissionsExt as _;

        let node_orig = Command::new("which")
            .arg("node")
            .output()
            .expect("locate node");
        assert!(node_orig.status.success());
        let node_orig_path = String::from_utf8_lossy(&node_orig.stdout).trim().to_owned();
        let node_bytes = std::fs::read(&node_orig_path).unwrap();

        let fake_bin = xdg.join("fake-node-bin");
        std::fs::create_dir_all(&fake_bin).unwrap();
        let node_copy = fake_bin.join("node");
        std::fs::write(&node_copy, &node_bytes).unwrap();
        std::fs::set_permissions(&node_copy, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));

        let xdg_node = xdg.join("xdg-node-invalidation");
        std::fs::create_dir_all(&xdg_node).unwrap();
        let home_node = xdg_node.join("home");
        std::fs::create_dir_all(&home_node).unwrap();
        let node_env: ChildEnv = Some(vec![
            ("PATH".into(), fake_bin.as_str().into()),
            ("HOME".into(), home_node.as_str().into()),
            ("XDG_CACHE_HOME".into(), xdg_node.as_str().into()),
        ]);

        let tv_copy_1 = {
            let a_copy = VitestAdapter::new(&dir);
            a_copy.tool_versions_with_env(&node_env).unwrap()
        };
        assert_eq!(tv_copy_1, tv1);
        assert_eq!(count_json_files(&xdg_node.join("vci/node-elf-v1")), 1);
        let copy_elf_file = first_json_file(&xdg_node.join("vci/node-elf-v1"));
        let copy_elf_before = std::fs::read_to_string(&copy_elf_file).unwrap();
        assert_no_tmp_files(&xdg_node.join("vci"));

        // Overwrite `node` copy with a non-ELF wrapper script reporting a distinct version;
        // stat invalidation must bypass `node-elf-v1` and observe the new version.
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::write(&node_copy, "#!/bin/sh\necho v99.88.77\n").unwrap();
        std::fs::set_permissions(&node_copy, std::fs::Permissions::from_mode(0o755)).unwrap();
        let tv_copy_2 = {
            let a_mut = VitestAdapter::new(&dir);
            a_mut.tool_versions_with_env(&node_env).unwrap()
        };
        assert_eq!(tv_copy_2.node, "99.88.77");
        // Verify original ELF cache entry was not reused for the mutated binary.
        assert!(!copy_elf_before.contains("99.88.77"));
        assert_no_tmp_files(&xdg_node.join("vci"));
    }

    // 6. `VCI_VITEST_PROBE_CACHE=0` bypasses and writes 0 entries to a fresh XDG.
    let xdg_bypass_tmp = tempfile::tempdir().unwrap();
    let xdg_bypass =
        Utf8PathBuf::from_path_buf(xdg_bypass_tmp.path().canonicalize().unwrap()).unwrap();
    let mut env_bypass = env_with_xdg(&xdg_bypass).unwrap();
    env_bypass.push(("VCI_VITEST_PROBE_CACHE".into(), "0".into()));
    {
        let a5 = VitestAdapter::new(&dir);
        assert_eq!(
            a5.tool_versions_with_env(&Some(env_bypass.clone()))
                .unwrap(),
            tv1
        );
        assert_eq!(
            sorted_rel(&dir, a5.list_test_files(&Some(env_bypass)).unwrap()),
            ["src/a.test.ts", "src/b.test.ts"]
        );
    }
    assert_eq!(count_json_files(&xdg_bypass.join("vci/node-elf-v1")), 0);
    assert_eq!(
        count_json_files(&xdg_bypass.join("vci/vitest-stat-memo-v1")),
        0
    );
    assert_no_tmp_files(&xdg_bypass);
}

#[cfg(unix)]
#[test]
fn vitest_stat_memo_dirs_warm_bridge_and_same_tick_invalidation() {
    use std::os::unix::fs::MetadataExt as _;

    let (_tmp, dir) = copy_fixture();
    let xdg_tmp = tempfile::tempdir().unwrap();
    let xdg = Utf8PathBuf::from_path_buf(xdg_tmp.path().canonicalize().unwrap()).unwrap();
    let env = env_with_xdg(&xdg);
    // Wait past the 20 ms racy-timestamp guard before cold seeding.
    std::thread::sleep(std::time::Duration::from_millis(30));

    // 1. Cold pass persists `vitest-stat-memo-v1` including `dirs` and `small_utf8`.
    let initial = {
        let a1 = VitestAdapter::new(&dir);
        let files = sorted_rel(&dir, a1.list_test_files(&env).unwrap());
        let _ = a1.tool_versions_with_env(&env).unwrap();
        files
    };
    assert_eq!(
        initial,
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
        ]
    );
    let memo_file = first_json_file(&xdg.join("vci/vitest-stat-memo-v1"));
    let memo_raw = std::fs::read_to_string(&memo_file).unwrap();
    assert!(
        memo_raw.contains("dirs"),
        "vitest-stat-memo-v1 should persist non-symlink project directory snapshots"
    );

    // 2. Warm adapter loads `vitest-stat-memo-v1` and populates the shared UTF-8
    //    and directory bridge for `vci-cli::global` with exact live stat match.
    {
        let a2 = VitestAdapter::new(&dir);
        assert_eq!(sorted_rel(&dir, a2.list_test_files(&env).unwrap()), initial);
        let _ = a2.tool_versions_with_env(&env).unwrap();
    }
    let cfg = dir.join("vitest.config.ts");
    let cfg_meta = std::fs::symlink_metadata(&cfg).unwrap();
    let bridged_cfg = VitestAdapter::lookup_cached_utf8_if_stat_matches(
        cfg.as_std_path(),
        cfg_meta.dev(),
        cfg_meta.ino(),
        cfg_meta.len(),
        cfg_meta.mtime(),
        cfg_meta.mtime_nsec(),
        cfg_meta.ctime(),
        cfg_meta.ctime_nsec(),
    );
    assert!(
        bridged_cfg.is_some(),
        "warm vitest pass must expose vitest.config.ts via stat-validated UTF-8 bridge"
    );
    let src_dir = dir.join("src");
    let src_meta = std::fs::symlink_metadata(&src_dir).unwrap();
    let bridged_src = VitestAdapter::lookup_cached_dir_if_stat_matches(
        src_dir.as_std_path(),
        src_meta.dev(),
        src_meta.ino(),
        src_meta.mtime(),
        src_meta.mtime_nsec(),
        src_meta.ctime(),
        src_meta.ctime_nsec(),
    );
    assert!(
        bridged_src
            .as_deref()
            .is_some_and(|ents| ents.iter().any(|(n, tag)| n == "a.test.ts" && *tag == 0)),
        "warm vitest pass must expose src/ listing via stat-validated dir bridge"
    );

    // 3. Same-tick mutation (no sleep) adding a test file and rewriting config
    //    must fail closed and be observed immediately on a fresh adapter.
    std::fs::write(
        src_dir.join("e.test.ts"),
        "import { expect, test } from 'vitest';\ntest('e', () => { expect(1).toBe(1); });\n",
    )
    .unwrap();
    let a3 = VitestAdapter::new(&dir);
    let after_add = sorted_rel(&dir, a3.list_test_files(&env).unwrap());
    assert_eq!(
        after_add,
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts",
            "src/e.test.ts",
        ]
    );
}
