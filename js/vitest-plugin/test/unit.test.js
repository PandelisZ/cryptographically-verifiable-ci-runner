import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

import { scanSource, staticDirOf } from "../src/scan.js";
import { VciReporter } from "../src/reporter.js";
import { PACKAGE_DIR, idToFsPath, installsCode, isOwnPath, packageOf, resolutionCandidates, vitestPartKey } from "../src/util.js";
import { FIXTURE, tmpDir } from "./helpers.js";

test("worker parts: short keys are distinct and long Unicode paths retain SHA-256", () => {
  const short = "/tmp/café.test.ts";
  assert.equal(Buffer.from(vitestPartKey(short).slice(1), "hex").toString(), short);
  assert.notEqual(vitestPartKey(short), vitestPartKey(short.toUpperCase()));
  const long = "/tmp/" + "é".repeat(50) + ".test.ts";
  assert.equal(vitestPartKey(long), createHash("sha256").update(long).digest("hex"));
});

test("resolution candidates preserve path.join normalization and custom extensions", () => {
  for (const base of ["/", "/tmp/foo/../.hidden", "/tmp/foo//", "/tmp/foo/.."]) {
    const paths = resolutionCandidates(base, [".custom"]);
    for (const child of ["index.ts", "index.js", "index.custom", "package.json"]) {
      assert.ok(paths.includes(path.join(base, child)));
    }
  }
});

test("graph and global setup visits deduplicate per file, retaining query siblings, cycles and new edges", () => {
  const reporter = new VciReporter();
  const moduleId = "/src/a.test.ts";
  const first = { file: "/src/mod.ts", importedModules: new Set() };
  const second = { file: first.file, importedModules: new Set([{ file: "/src/child.ts" }]) };
  const root = { id: moduleId, importedModules: new Set([first, second]) };
  first.importedModules.add(root);
  const graph = { getModuleById: () => root, getModulesByFile: () => new Set([root]) };
  const map = new Map([["/setup.ts", {}]]);
  const project = {
    config: { globalSetup: ["/setup.ts"] },
    vite: { environments: { ssr: { moduleGraph: graph } } },
    runner: { evaluatedModules: { idToModuleMap: map } },
  };
  const collect = () => {
    const entry = { project, moduleId, projectName: "", modulePaths: new Set(), records: new Map(), result: null };
    reporter.collectGraph(entry, { project, moduleId });
    return entry;
  };
  const before = collect();
  assert.deepEqual([...before.modulePaths].sort(), ["/setup.ts", moduleId, "/src/child.ts", first.file]);
  map.set("/later.ts", {});
  second.importedModules.add({ file: "/src/later.ts" });
  const after = collect();
  assert.ok(after.modulePaths.has("/later.ts") && after.modulePaths.has("/src/later.ts"));
  assert.ok(!before.modulePaths.has("/later.ts"));
  project.runner.evaluatedModules.idToModuleMap = null;
  assert.ok([...collect().records.values()].some((r) => r.reason === "vci:global-setup-modules-unavailable"));
});

test("staticDirOf", () => {
  assert.deepEqual(staticDirOf("./impl-*.ts", "/r/src", "/r"), { dir: "/r/src", recursive: false });
  assert.deepEqual(staticDirOf("./locales/*/index.ts", "/r/src", "/r"), { dir: "/r/src/locales", recursive: true });
  assert.deepEqual(staticDirOf("../data/**/*.json", "/r/src", "/r"), { dir: "/r/data", recursive: true });
  assert.deepEqual(staticDirOf("/pages/*.ts", "/r/src", "/r"), { dir: "/r/pages", recursive: false });
  assert.equal(staticDirOf("@/x/*.ts", "/r/src", "/r"), null);
});

test("scanSource finds globs and computed imports", () => {
  const code = [
    "const a = import.meta.glob('./globbed/*.ts', { eager: true });",
    "const b = import.meta.glob(['./x/**/*.json', '!./x/skip/*.json']);",
    "const c = (n) => import(`./impl-${n}.ts`);",
    "const d = (n) => import(/* @vite-ignore */ './plugins/' + n);",
    "const e = import('./static.ts');",
  ].join("\n");
  const r = scanSource(code, "/r/src/mod.ts", "/r");
  assert.ok(r);
  assert.deepEqual(r.taints, []);
  assert.deepEqual(
    r.dirs.map((d) => `${d.dir}:${d.recursive}`).sort(),
    ["/r/src/globbed:false", "/r/src/x:true", "/r/src:false", "/r/src/plugins:true"].sort(),
  );
  assert.equal(scanSource("import x from './y'", "/r/a.ts", "/r"), null);
  const bad = scanSource("import.meta.glob(pattern)", "/r/a.ts", "/r");
  assert.ok(bad && bad.taints.length === 1);
});

test("packageOf uses the nearest package.json with name and version", () => {
  assert.deepEqual(packageOf(path.join(FIXTURE, "node_modules/ms/index.js")), { name: "ms", version: "2.1.3", dir: path.join(FIXTURE, "node_modules/ms") });
  assert.equal(packageOf(path.join(FIXTURE, "src/a.ts")), undefined);
  const d = tmpDir("vci-pkg-");
  fs.mkdirSync(path.join(d, "node_modules/@s/p/dist"), { recursive: true });
  fs.writeFileSync(path.join(d, "node_modules/@s/p/package.json"), JSON.stringify({ name: "@s/p", version: "1.2.3" }));
  fs.writeFileSync(path.join(d, "node_modules/@s/p/dist/package.json"), JSON.stringify({ type: "module" }));
  assert.deepEqual(packageOf(path.join(d, "node_modules/@s/p/dist/x.js")), { name: "@s/p", version: "1.2.3", dir: path.join(d, "node_modules/@s/p") });
  fs.mkdirSync(path.join(d, "node_modules/nover"), { recursive: true });
  assert.equal(packageOf(path.join(d, "node_modules/nover/x.js")), null);
});

test("installsCode: install scripts and binding.gyp, and any doubt", () => {
  const d = tmpDir("vci-installs-");
  /** @param {string} name @param {any} pj @param {Record<string, string>} [files] */
  const pkg = (name, pj, files = {}) => {
    const dir = path.join(d, name);
    fs.mkdirSync(dir, { recursive: true });
    if (pj !== undefined) fs.writeFileSync(path.join(dir, "package.json"), typeof pj === "string" ? pj : JSON.stringify(pj));
    for (const [f, c] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), c);
    return dir;
  };
  assert.equal(installsCode(pkg("plain", { name: "a", version: "1.0.0", scripts: { build: "napi build", version: "napi version" } })), false);
  for (const k of ["preinstall", "install", "postinstall"]) {
    assert.equal(installsCode(pkg(k, { name: "a", version: "1.0.0", scripts: { [k]: "node x.js" } })), true, k);
  }
  assert.equal(installsCode(pkg("gyp", { name: "a", version: "1.0.0" }, { "binding.gyp": "{}" })), true);
  assert.equal(installsCode(pkg("nopj", undefined)), true);
  assert.equal(installsCode(pkg("badpj", "{")), true);
});

test("idToFsPath", () => {
  assert.equal(idToFsPath("\0virtual"), null);
  assert.equal(idToFsPath("/a/b.ts?raw"), "/a/b.ts");
  assert.equal(idToFsPath("file:///a/b.ts"), "/a/b.ts");
  assert.equal(idToFsPath("/@fs/a/b.ts"), "/a/b.ts");
  assert.equal(idToFsPath("fs"), null);
});

// Regression: through a symlinked install prefix (Homebrew's opt/vci -> Cellar/vci/<version>) the
// collector's own files have two paths, and the one Node did not load them by was recorded as an
// input outside the repository.
test("isOwnPath recognises the collector's files through any symlink", () => {
  const dir = tmpDir("vci-own-");
  const link = path.join(dir, "opt-vci");
  fs.symlinkSync(PACKAGE_DIR, link);
  assert.equal(isOwnPath(path.join(PACKAGE_DIR, "src/node-test/late.js")), true);
  assert.equal(isOwnPath(path.join(link, "src/node-test/late.js")), true);
  assert.equal(isOwnPath(path.join(link, "src/node-test/no-such-file.ts")), true, "a probe next to a collector file");
  const fileLink = path.join(dir, "late-link.js");
  fs.symlinkSync(path.join(PACKAGE_DIR, "src/node-test/late.js"), fileLink);
  assert.equal(isOwnPath(fileLink), true);
  fs.writeFileSync(path.join(dir, "mine.js"), "");
  assert.equal(isOwnPath(path.join(dir, "mine.js")), false);
  assert.equal(isOwnPath(path.join(dir, "absent.js")), false);
  assert.equal(isOwnPath(PACKAGE_DIR + "-other/x.js"), false);
  // Memoized directory realpath handles sibling files and probes in the same symlinked dir.
  assert.equal(isOwnPath(path.join(link, "src/worker/collector.js")), true);
  assert.equal(isOwnPath(path.join(link, "src/worker/preload.js")), true);
  assert.equal(isOwnPath(path.join(link, "src/worker/nonexistent.js")), true);
});
