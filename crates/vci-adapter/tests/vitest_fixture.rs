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
    assert_eq!(
        initial,
        [
            "src/a.test.ts",
            "src/b.test.ts",
            "src/c.test.ts",
            "src/d.test.ts"
        ]
    );
    let list_bucket = xdg.join("vci/vitest-list-v1");
    assert_eq!(
        count_json_files(&list_bucket),
        1,
        "list_test_files must write a cache entry under XDG_CACHE_HOME"
    );

    let v1 = a.tool_versions_with_env(&env).unwrap();
    assert_eq!(v1.runner, "5.0.2");
    assert_eq!(count_json_files(&xdg.join("vci/vitest-node-v1")), 1);
    assert_eq!(count_json_files(&xdg.join("vci/vitest-tools-v1")), 1);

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
    // Note: adding `.git` changes `stop_root` once, so let's populate once more after `.git` exists
    // and then verify `.git` churn does not invalidate.
    let list_mtime_after_git = std::fs::metadata(&list_entry).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let warm2 = sorted_rel(&dir, a.list_test_files(&env).unwrap());
    assert_eq!(warm2, initial);
    assert_eq!(
        std::fs::metadata(&list_entry).unwrap().modified().unwrap(),
        list_mtime_after_git,
        ".git churn must not bust vitest-list-v1 cache"
    );
    let _ = list_mtime_before;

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
    let tools_bucket = xdg.join("vci/vitest-tools-v1");
    let tools_entry = first_json_file(&tools_bucket);
    let _ = a.tool_versions_with_env(&env).unwrap();
    let tools_mtime_before = std::fs::metadata(&tools_entry).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    let _ = a.tool_versions_with_env(&env).unwrap();
    assert!(
        std::fs::metadata(&tools_entry).unwrap().modified().unwrap() > tools_mtime_before,
        "adding pnpm-lock.yaml must invalidate vitest-tools-v1 cache"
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
    assert_eq!(v3.runner, "5.0.2");

    // 11. Corrupt / tampered cache files fall back cleanly to live discovery.
    std::fs::write(&list_entry, "{corrupt json").unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);
    // Tamper envelope payload sha256.
    let valid_text = std::fs::read_to_string(&list_entry).unwrap();
    let mut env_json: serde_json::Value = serde_json::from_str(&valid_text).unwrap();
    env_json["sha256"] = serde_json::Value::String("0".repeat(64));
    std::fs::write(&list_entry, serde_json::to_vec(&env_json).unwrap()).unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);

    std::fs::write(&tools_entry, "not json at all").unwrap();
    assert_eq!(a.tool_versions_with_env(&env).unwrap(), v1);

    let node_entry = first_json_file(&xdg.join("vci/vitest-node-v1"));
    std::fs::write(&node_entry, "{}").unwrap();
    assert_eq!(a.tool_versions_with_env(&env).unwrap(), v1);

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
    let list_mtime_pre_ts = std::fs::metadata(&list_entry).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(30));
    std::fs::write(dir.join("tsconfig.json"), "{ \"compilerOptions\": {} }\n").unwrap();
    assert_eq!(sorted_rel(&dir, a.list_test_files(&env).unwrap()), initial);
    assert!(
        std::fs::metadata(&list_entry).unwrap().modified().unwrap() > list_mtime_pre_ts,
        "creating tsconfig.json must invalidate vitest-list-v1 cache"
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
        count_json_files(&xdg.join("vci/vitest-list-v1")),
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
        count_json_files(&xdg.join("vci/vitest-list-v1")),
        0,
        "symlinked directory inside project tree must fail closed and refuse to cache"
    );
}
