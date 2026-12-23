// node:test collector entry points, kept separate from src/worker/collector.js so Vitest
// main/worker processes do not parse or allocate node:test-only hooks on startup.

import fs from "node:fs";
import module from "node:module";
import path from "node:path";
import workerThreads from "node:worker_threads";

import { nodeOptionsProblems, packageOf, toSlash } from "../util.js";
import { _nodeTestInternals } from "../worker/collector.js";

const {
  Collector,
  KEY,
  MAIN_KEY,
  isWriteFlag,
  patch,
  patchFs,
  patchNativeReaders,
  patchGlobalTaints,
  patchAllTaints,
  registerResolveHooks,
  proxyEnv,
} = _nodeTestInternals;

/**
 * node-test: every call that creates, changes or removes a path records a `write` (the paths at
 * the given argument indexes; for `open`, only with a write flag).
 * @param {any} c
 */
function patchWrites(c) {
  const fsp = fs.promises;
  /** @type {Array<[any, string, number[], number?]>} */
  const specs = [];
  /** @param {string} name @param {number[]} idx @param {number} [flagIdx] */
  const all = (name, idx, flagIdx) => {
    specs.push([fs, `${name}Sync`, idx, flagIdx], [fs, name, idx, flagIdx], [fsp, name, idx, flagIdx]);
  };
  all("appendFile", [0]);
  all("writeFile", [0]);
  all("mkdir", [0]);
  all("rm", [0]);
  all("rmdir", [0]);
  all("unlink", [0]);
  all("rename", [0, 1]);
  all("copyFile", [1]);
  all("cp", [1]);
  all("link", [1]);
  all("symlink", [1]);
  all("truncate", [0]);
  all("chmod", [0]);
  all("lchmod", [0]);
  all("chown", [0]);
  all("lchown", [0]);
  all("utimes", [0]);
  all("lutimes", [0]);
  all("open", [0], 1);
  specs.push([fs, "createWriteStream", [0]]);
  for (const [obj, name, idx, flagIdx] of specs) {
    if (!obj) continue;
    const o = obj[name];
    if (typeof o !== "function" || o.__vciW) continue;
    const w = function (/** @type {any[]} */ ...args) {
      try {
        if (flagIdx === undefined || (typeof args[flagIdx] !== "function" && isWriteFlag(args[flagIdx]))) {
          for (const i of idx) c.onWrite(args[i]);
        }
      } catch {
        // never break the test because of the collector
      }
      return Reflect.apply(o, this, args);
    };
    try {
      Object.defineProperty(w, "name", { value: o.name });
      Object.defineProperty(w, "length", { value: o.length });
    } catch {
      // ignore
    }
    for (const k of Object.keys(o)) {
      if (!(k in w)) /** @type {any} */ (w)[k] = o[k];
    }
    /** @type {any} */ (w).__vciW = true;
    try {
      obj[name] = w;
    } catch {
      // non-writable: leave it
    }
  }
}

/**
 * Packages whose `module.register` hooks are accepted (their configuration is a global input):
 * those that only strip types or map extensions. tsx, @swc-node/register and
 * @esbuild-kit/esm-loader resolve tsconfig `paths` on the hooks thread, trying targets in order
 * where vci sees no probe, so their `module.register` is refused.
 */
const LOADER_PACKAGES = new Set(["ts-node", "amaro"]);

/**
 * node-test specifics: `process.exit` from user code (the rest of the file never runs, and node:test
 * reports the file as one passing test), and `module.register` hooks, which run on another thread
 * where nothing is observed (accepted only from known TypeScript loaders).
 * @param {any} c
 */
function patchNodeTest(c) {
  patch(process, "exit", (o) =>
    function (/** @type {any[]} */ ...args) {
      try {
        if (!c.busy) {
          c.busy = true;
          try {
            const s = c.stack();
            if (s.syncUser || s.asyncUser) c.emit({ kind: "taint", reason: "process.exit" });
          } finally {
            c.busy = false;
          }
        }
      } catch {
        // ignore
      }
      return Reflect.apply(o, this, args);
    },
  );
  patch(module, "register", (o) =>
    function (/** @type {any[]} */ ...args) {
      try {
        const wasBusy = c.busy;
        c.busy = true;
        try {
          const from = c.nearestFrameFile();
          const pkg = from ? packageOf(from) : undefined;
          if (pkg && LOADER_PACKAGES.has(pkg.name)) {
            c.emit({ kind: "external", name: pkg.name, version: pkg.version });
          } else {
            const spec = args[0] instanceof URL ? args[0].href : String(args[0]);
            c.emit({ kind: "taint", reason: `module.register:${spec}` });
          }
        } finally {
          c.busy = wasBusy;
        }
      } catch {
        c.emit({ kind: "taint", reason: "module.register" });
      }
      return Reflect.apply(o, this, args);
    },
  );
}

/**
 * node-test: what reached this process through the environment rather than the command line.
 *  - NODE_OPTIONS as it is here (from vci's environment, an `--env-file`, or set by a `--require`
 *    preload of the `node --test` process): it applies before the collector, so only memory,
 *    warning and stack-trace options are accepted;
 *  - (test process) TZ: unset, ICU takes the machine's zone, which is not an input; LANG, LC_ALL
 *    and LC_MESSAGES (ICU's default locale) are recorded as read.
 * @param {any} c
 * @param {boolean} child
 */
function checkNodeTestEnv(c, child) {
  const env = process.env; // read while busy: not recorded as the test's reads
  const wasBusy = c.busy;
  c.busy = true;
  try {
    for (const tok of nodeOptionsProblems(env.NODE_OPTIONS)) {
      c.emit({
        kind: "taint",
        reason: `node-test:NODE_OPTIONS:${tok} (NODE_OPTIONS, from the environment, an --env-file or a preload, reaches every process before vci's collector; only memory, warning and stack-trace options are accepted there)`,
      });
    }
    if (!child) return;
    const tz = env.TZ;
    if (tz === undefined || tz === "") {
      c.emit({ kind: "taint", reason: "node-test:TZ-unset (the local time zone comes from the machine, which is not an input: set TZ, e.g. TZ=UTC, where vci runs and in CI)" });
    } else if (tz.startsWith(":") || tz.startsWith("/")) {
      c.emit({ kind: "taint", reason: `node-test:TZ-file:${tz} (a zoneinfo file is not an input)` });
    }
    for (const k of ["TZ", "LANG", "LC_ALL", "LC_MESSAGES"]) c.emit({ kind: "env", key: k });
  } finally {
    c.busy = wasBusy;
  }
}

/**
 * Install the collector in the process `node --test` starts for one test file (from
 * src/node-test/preload.js, loaded with `--require` before the user's preloads). Inert unless
 * VCI_OUT and VCI_TEST_FILE are set and this is a node:test child process.
 * @returns {any}
 */
export function installNodeTest() {
  const g = /** @type {any} */ (globalThis);
  if (g[KEY] !== undefined) return g[KEY];
  const out = process.env.VCI_OUT;
  const file = process.env.VCI_TEST_FILE;
  if (!out || !file || process.env.NODE_TEST_CONTEXT === undefined || !workerThreads.isMainThread) {
    g[KEY] = null;
    return null;
  }
  const c = new Collector(
    {
      partsDir: path.join(out, ".vci-parts"),
      ignoreDirs: [toSlash(out)],
      root: process.env.VCI_ROOT || process.cwd(),
      file: path.resolve(file),
    },
    { preload: true, mode: "node-test" },
  );
  g[KEY] = c;
  c.busy = true;
  try {
    patchFs(c);
    patchWrites(c);
    patchNativeReaders(c);
    patchGlobalTaints(c);
    patchNodeTest(c);
    c.hooks = registerResolveHooks(c);
    if (!c.hooks) patchAllTaints(c);
    module.syncBuiltinESMExports();
    proxyEnv(c);
  } finally {
    c.busy = false;
  }
  c.emit({ kind: "vci-node-test", hooks: c.hooks, pid: process.pid });
  checkNodeTestEnv(c, true);
  return c;
}

/**
 * node-test: the `node --test` process itself also loads `--require` preloads (not `--import`
 * ones), so the user's `--require` modules run there too, before it starts the child process
 * for the test file (which inherits its environment). This records what user code does there,
 * like the Vitest main-process collector; the node:test reporter adds the records to the file.
 * @returns {any}
 */
export function installNodeTestParent() {
  const g = /** @type {any} */ (globalThis);
  if (g[MAIN_KEY] !== undefined) return g[MAIN_KEY];
  if (
    !process.env.VCI_OUT ||
    !process.env.VCI_TEST_FILE ||
    process.env.NODE_TEST_CONTEXT !== undefined ||
    !workerThreads.isMainThread
  ) {
    g[MAIN_KEY] = null;
    return null;
  }
  const c = new Collector({ partsDir: "", ignoreDirs: [], root: process.cwd() }, { preload: true, mode: "main" });
  c.nodeTestParent = true;
  g[MAIN_KEY] = c;
  c.busy = true;
  try {
    patchFs(c);
    patchNativeReaders(c);
    patchGlobalTaints(c);
    // Every module the user's preloads load here (a computed `require(path.join(...))` too).
    c.hooks = registerResolveHooks(c, { load: true });
    if (!c.hooks) patchAllTaints(c);
    module.syncBuiltinESMExports();
    proxyEnv(c);
  } finally {
    c.busy = false;
  }
  c.emit({ kind: "vci-main" });
  if (!c.hooks) c.emit({ kind: "taint", reason: "vci:module-hooks-unavailable (Node 22.15 or later is needed)" });
  checkNodeTestEnv(c, false);
  return c;
}

/**
 * node-test: register a second set of hooks after the user's preloads (src/node-test/late.js).
 * Hooks registered last run first, so these see every specifier and the final result of the
 * whole chain, including resolutions and loads the user's hooks answer themselves.
 * @returns {boolean}
 */
export function installLateHooks() {
  const c = /** @type {any} */ (/** @type {any} */ (globalThis)[KEY]);
  if (!c || c.mode !== "node-test") return false;
  const ok = registerResolveHooks(c, { load: true });
  c.emit({ kind: "vci-late-hooks", ok });
  return ok;
}
