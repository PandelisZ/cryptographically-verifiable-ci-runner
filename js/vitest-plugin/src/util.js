// Shared helpers used by both the main process (plugin/reporter) and the worker collectors.
// Keep this module dependency-free: it is loaded by the worker preload before anything else.

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

// Captured at module load, before the worker/main collector patches `fs`.
const readFileSync = fs.readFileSync;
const lstatSync = fs.lstatSync;
const realpathSync = fs.realpathSync;
export const origFs = {
  readFileSync,
  lstatSync,
  realpathSync,
  statSync: fs.statSync,
  readdirSync: fs.readdirSync,
  writeFileSync: fs.writeFileSync,
  renameSync: fs.renameSync,
  mkdirSync: fs.mkdirSync,
  rmSync: fs.rmSync,
  appendFileSync: fs.appendFileSync,
};

/** Directory of this package (…/vitest-plugin), used to recognise our own stack frames. */
export const PACKAGE_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

/**
 * Every spelling of this package's directory: as Node loaded it and its real path. An install
 * reached through a symlinked prefix (Homebrew's `opt/vci` -> `Cellar/vci/<version>`, a pnpm
 * link) has two, and module URLs or a module-hook resolution may name either.
 */
export const PACKAGE_DIRS = (() => {
  const dirs = [toSlash(PACKAGE_DIR)];
  try {
    const real = toSlash(realpathSync(PACKAGE_DIR));
    if (!dirs.includes(real)) dirs.push(real);
  } catch {
    // keep the one spelling
  }
  return dirs;
})();

/** @type {Map<string, boolean>} */
const ownCache = new Map();
/** @type {Map<string, string | null>} */
const dirRealCache = new Map();
/** The directory the test process started in (the project dir vci runs it in). */
const PROJECT_DIRS = [toSlash(process.cwd())];

/**
 * Memoized `realpathSync` for a directory path.
 * @param {string} dir
 * @returns {string | null}
 */
function cachedDirRealpath(dir) {
  let hit = dirRealCache.get(dir);
  if (hit !== undefined) return hit;
  try {
    hit = toSlash(realpathSync(dir));
  } catch {
    hit = null;
  }
  dirRealCache.set(dir, hit);
  return hit;
}

/**
 * Whether `p` is one of vci's own collector files (this package), however it is spelt: under
 * one of `PACKAGE_DIRS`, or a path whose real path is (a symlink to the package, or a path
 * through a symlinked directory). These files are vci's tooling, not inputs of a test.
 * @param {string} p absolute path
 */
export function isOwnPath(p) {
  const s = toSlash(p);
  if (isUnder(s, PACKAGE_DIRS)) return true;
  // A path in the project (outside node_modules) is the project's, even when it is a symlink into
  // this package: it is recorded like any other file there.
  if (!isInNodeModules(s) && isUnder(s, PROJECT_DIRS)) return false;
  let hit = ownCache.get(s);
  if (hit === undefined) {
    hit = false;
    let isSymlink = false;
    try {
      isSymlink = lstatSync(s, { throwIfNoEntry: false })?.isSymbolicLink() ?? false;
    } catch {
      isSymlink = false;
    }
    if (isSymlink) {
      try {
        hit = isUnder(toSlash(realpathSync(s)), PACKAGE_DIRS);
      } catch {
        const realDir = cachedDirRealpath(path.dirname(s));
        hit = realDir !== null && isUnder(toSlash(path.join(realDir, path.basename(s))), PACKAGE_DIRS);
      }
    } else {
      const realDir = cachedDirRealpath(path.dirname(s));
      hit = realDir !== null && isUnder(toSlash(path.join(realDir, path.basename(s))), PACKAGE_DIRS);
    }
    ownCache.set(s, hit);
  }
  return hit;
}

/** Name of the env var the main process uses to hand configuration to workers. */
export const WORKER_ENV = "VCI_WORKER";

/** Env keys that belong to vci itself and are never reported as dependencies. */
export const OWN_ENV_KEYS = new Set([
  WORKER_ENV,
  "VCI_OUT",
  "VCI_TEST_FILE",
  "VCI_ROOT",
  "VCI_INTERNAL_COMPILE_CACHE",
  "VCI_STATIC_WRAPPER",
]);

/**
 * @param {string} s
 * @returns {string} lowercase sha256 hex
 */
export function sha256(s) {
  return process.getBuiltinModule("crypto").hash("sha256", s, "hex");
}

/**
 * Internal worker-to-reporter filenames only, not public JSONL filenames.
 * Use a reversible, case-insensitive-filesystem-safe spelling for short paths
 * so ordinary Vitest workers don't have to initialize node:crypto. Leave room
 * for the process/thread suffix under NAME_MAX; retain the hash for long paths.
 * @param {string} file
 */
export function vitestPartKey(file) {
  return Buffer.byteLength(file) <= 100 ? "p" + Buffer.from(file).toString("hex") : sha256(file);
}

/**
 * Convert slashes to '/'. Paths stay absolute.
 * @param {string} p
 */
export function toSlash(p) {
  return p.indexOf("\\") < 0 ? p : p.replace(/\\/g, "/");
}

/**
 * Strip `?query` or `#hash` suffix without allocating a RegExp when neither is present.
 * @param {string} s
 */
export function stripQuery(s) {
  const q = s.indexOf("?");
  const h = s.indexOf("#");
  if (q < 0) return h < 0 ? s : s.slice(0, h);
  if (h < 0) return s.slice(0, q);
  return s.slice(0, q < h ? q : h);
}

/**
 * Packages whose own activity is not a dependency of the test (Vitest/Vite internals).
 * Matched against '/'-normalised absolute paths.
 */
export const INTERNAL_PKG_RE =
  /\/node_modules\/(?:vitest|vite|vite-node|tinypool|tinyspy|@vitest\/[^/]+)\//;

/**
 * @param {string} p '/'-normalised absolute path
 */
export function isInternalPath(p) {
  return p.includes("/node_modules/") && INTERNAL_PKG_RE.test(p);
}

/**
 * @param {string} p '/'-normalised absolute path
 */
export function isInNodeModules(p) {
  return p.includes("/node_modules/");
}

/** @type {Map<string, string | null>} */
const fileUrlCache = new Map();

/**
 * Cached `fileURLToPath` for `file://` URLs (query/hash already stripped or stripped here).
 * @param {string} url
 * @returns {string | null}
 */
export function cachedFileURLToPath(url) {
  const hit = fileUrlCache.get(url);
  if (hit !== undefined) return hit;
  let out = null;
  try {
    out = fileURLToPath(url);
  } catch {
    out = null;
  }
  if (fileUrlCache.size < 4096) fileUrlCache.set(url, out);
  return out;
}

/**
 * Turn a Vite module id / file / URL into an absolute filesystem path, or null for virtual ids.
 * @param {string | null | undefined} id
 * @returns {string | null}
 */
export function idToFsPath(id) {
  if (!id || typeof id !== "string") return null;
  if (id.charCodeAt(0) === 0 || id.startsWith("virtual:")) return null;
  let p = id;
  if (p.startsWith("file://")) {
    const clean = stripQuery(p);
    p = cachedFileURLToPath(clean);
    if (!p) return null;
  } else {
    if (p.startsWith("/@fs/")) p = p.slice(4);
    p = stripQuery(p);
  }
  if (!path.isAbsolute(p)) return null;
  return p;
}

/** @type {Map<string, {name: string, version: string, dir: string} | null>} */
const pkgCache = new Map();

/**
 * Resolve the package owning a file inside node_modules: nearest package.json with both
 * `name` and `version`, walking up but not beyond the package root that follows the last
 * `node_modules` segment.
 * @param {string} file absolute path
 * @returns {{name: string, version: string, dir: string} | null | undefined} undefined if not in
 *   node_modules, null if in node_modules but no usable package.json; `dir` holds that
 *   package.json
 */
export function packageOf(file) {
  const p = toSlash(file);
  const marker = "/node_modules/";
  const idx = p.lastIndexOf(marker);
  if (idx < 0) return undefined;
  const start = idx + marker.length;
  const slash1 = p.indexOf("/", start);
  const seg0 = slash1 < 0 ? p.slice(start) : p.slice(start, slash1);
  if (!seg0) return null;
  let pkgRoot;
  if (seg0.charCodeAt(0) === 64 /* '@' */) {
    if (slash1 < 0) {
      pkgRoot = p;
    } else {
      const slash2 = p.indexOf("/", slash1 + 1);
      pkgRoot = slash2 < 0 ? p : p.slice(0, slash2);
    }
  } else {
    pkgRoot = slash1 < 0 ? p : p.slice(0, slash1);
  }
  const fileDir = path.dirname(p);
  const cacheKey = pkgRoot + "|" + fileDir;
  const cached = pkgCache.get(cacheKey);
  if (cached !== undefined) return cached;
  let dir = fileDir;
  /** @type {{name: string, version: string, dir: string} | null} */
  let result = null;
  /** @type {string[]} */
  const visited = [];
  // Walk from the file's directory up to pkgRoot (inclusive).
  while (dir.length >= pkgRoot.length) {
    const stepKey = pkgRoot + "|" + dir;
    const stepHit = pkgCache.get(stepKey);
    if (stepHit !== undefined) {
      result = stepHit;
      break;
    }
    visited.push(stepKey);
    try {
      const json = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8"));
      if (json && typeof json.name === "string" && typeof json.version === "string") {
        result = { name: json.name, version: json.version, dir };
        break;
      }
    } catch {
      // no package.json here, keep walking
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  for (const k of visited) pkgCache.set(k, result);
  return result;
}

/** @type {Map<string, boolean>} */
const installsCache = new Map();

/** Lifecycle scripts npm and pnpm run when they install a package from the registry. */
const INSTALL_SCRIPTS = ["preinstall", "install", "postinstall"];

/**
 * Whether installing the package in `dir` runs code that may build or download files into it:
 * a `preinstall`, `install` or `postinstall` script, or a `binding.gyp` (for which npm and pnpm
 * run `node-gyp rebuild` when there is no install script). Such files are not in the package's
 * tarball, so its name and version do not pin them. Any doubt (an unreadable package.json):
 * true.
 * @param {string} dir a package directory (holding its package.json)
 */
export function installsCode(dir) {
  const cached = installsCache.get(dir);
  if (cached !== undefined) return cached;
  let out = true;
  try {
    const json = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8"));
    const scripts = (json && typeof json.scripts === "object" && json.scripts) || {};
    out = INSTALL_SCRIPTS.some((k) => typeof scripts[k] === "string" && scripts[k].trim() !== "");
    if (!out) {
      try {
        lstatSync(path.join(dir, "binding.gyp"));
        out = true;
      } catch (e) {
        const code = /** @type {any} */ (e).code;
        out = !(code === "ENOENT" || code === "ENOTDIR");
      }
    }
  } catch {
    out = true;
  }
  installsCache.set(dir, out);
  return out;
}

/**
 * Whether the only code installing the package in `dir` runs is `node-gyp-build` (its `install`
 * script, no `preinstall` or `postinstall`): it loads or builds nothing at install when a prebuilt
 * binary under the package's `prebuilds/` (from its tarball) fits, and otherwise builds into
 * `build/` with node-gyp. It never writes under `prebuilds/`. Any doubt: false.
 * @param {string} dir a package directory (holding its package.json)
 */
export function installsOnlyNodeGypBuild(dir) {
  try {
    const json = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8"));
    const scripts = (json && typeof json.scripts === "object" && json.scripts) || {};
    const set = (/** @type {string} */ k) => typeof scripts[k] === "string" && scripts[k].trim() !== "";
    return !set("preinstall") && !set("postinstall") && set("install") && scripts.install.trim() === "node-gyp-build";
  } catch {
    return false;
  }
}

/**
 * The installed package directory a file below `node_modules` belongs to: the path up to the
 * package name (`@scope/name` or `name`) after the last `node_modules/` segment; null when there is
 * none (a file directly in `node_modules`, or `.pnpm`'s own files).
 * @param {string} file absolute path
 * @returns {string | null}
 */
export function installedPackageRoot(file) {
  const p = toSlash(file);
  const marker = "/node_modules/";
  const idx = p.lastIndexOf(marker);
  if (idx < 0) return null;
  const rest = p.slice(idx + marker.length).split("/");
  if (!rest[0] || rest[0].startsWith(".")) return null;
  const n = rest[0].startsWith("@") ? 2 : 1;
  if (rest.length <= n) return null;
  return p.slice(0, idx + marker.length) + rest.slice(0, n).join("/");
}

/** @type {Map<string, string | null>} */
const linkedRealCache = new Map();

/**
 * For a path below `node_modules/<pkg>` where `<pkg>` is a link to a directory outside every
 * `node_modules` (a linked workspace package: pnpm, npm and yarn workspaces link them), the same
 * path below the link's real target. That code is repository content: it must be hashed, never
 * identified by the package's version. Otherwise null.
 * @param {string} file absolute path
 * @returns {string | null}
 */
export function linkedPackagePath(file) {
  const p = toSlash(file);
  const marker = "/node_modules/";
  const idx = p.lastIndexOf(marker);
  if (idx < 0) return null;
  const rest = p.slice(idx + marker.length).split("/");
  if (!rest[0] || rest[0].startsWith(".")) return null;
  const n = rest[0].startsWith("@") ? 2 : 1;
  if (rest.length < n) return null;
  const pkgRoot = p.slice(0, idx + marker.length) + rest.slice(0, n).join("/");
  let real = linkedRealCache.get(pkgRoot);
  if (real === undefined) {
    try {
      const r = toSlash(realpathSync(pkgRoot));
      real = r === pkgRoot || r.includes(marker) ? null : r;
    } catch {
      real = null;
    }
    linkedRealCache.set(pkgRoot, real);
  }
  if (real === null) return null;
  const tail = rest.slice(n).join("/");
  return tail ? `${real}/${tail}` : real;
}

/** @type {Map<string, string | null>} */
const localCopyCache = new Map();

/**
 * For a file of an installed package that is a copy of a directory of the repository, the
 * package's name; otherwise null. Such a package is identified by the version in its
 * package.json, which does not change when its source in the repository does, so it must never be
 * accepted as an external:
 *  - pnpm's virtual store entry of a `file:` dependency (`node_modules/.pnpm/lib@file+lib/...`),
 *    also used for injected workspace packages;
 *  - a real directory `node_modules/<name>` (npm with install-links, yarn 1) that the
 *    package.json beside that `node_modules` declares as `file:<directory>`.
 * @param {string} file absolute path
 * @returns {string | null}
 */
export function localCopyPackage(file) {
  const p = toSlash(file);
  const marker = "/node_modules/";
  const idx = p.lastIndexOf(marker);
  if (idx < 0) return null;
  const rest = p.slice(idx + marker.length).split("/");
  if (!rest[0] || rest[0].startsWith(".")) return null;
  const n = rest[0].startsWith("@") ? 2 : 1;
  const name = rest.slice(0, n).join("/");
  const pkgRoot = p.slice(0, idx + marker.length) + name;
  const cached = localCopyCache.get(pkgRoot);
  if (cached !== undefined) return cached;
  let out = null;
  const store = /\/node_modules\/\.pnpm\/([^/]+)\/node_modules\/$/.exec(p.slice(0, idx + marker.length));
  if (store && /@file\+/.test(store[1])) {
    out = name;
  } else if (!store) {
    try {
      if (!lstatSync(pkgRoot).isSymbolicLink()) {
        const owner = JSON.parse(readFileSync(path.join(p.slice(0, idx), "package.json"), "utf8"));
        for (const k of ["dependencies", "devDependencies", "optionalDependencies"]) {
          const spec = owner && owner[k] && owner[k][name];
          if (typeof spec === "string" && spec.startsWith("file:") && !/\.(tgz|tar\.gz|tar)$/.test(spec)) out = name;
        }
      }
    } catch {
      // no owner package.json: an ordinary install
    }
  }
  localCopyCache.set(pkgRoot, out);
  return out;
}

/** Node options accepted in NODE_OPTIONS (as in the Rust adapter): memory, warning, stack-trace. */
const NODE_OPTIONS_OK = new Set([
  "--max-old-space-size",
  "--max-semi-space-size",
  "--stack-trace-limit",
  "--stack-size",
  "--test-concurrency",
  "--test-reporter",
  "--test-reporter-destination",
  "--enable-source-maps",
  "--no-warnings",
  "--trace-warnings",
  "--no-deprecation",
  "--trace-deprecation",
  "--disable-warning",
  "--unhandled-rejections",
  "--trace-uncaught",
]);

/**
 * The NODE_OPTIONS tokens vci does not accept (anything but memory, warning and stack-trace
 * options; a quoted value is never accepted).
 * @param {string | undefined} value
 * @returns {string[]}
 */
export function nodeOptionsProblems(value) {
  if (!value) return [];
  /** @type {string[]} */
  const out = [];
  for (const tok of value.split(/\s+/)) {
    if (!tok) continue;
    const raw = tok.includes("=") ? tok.slice(0, tok.indexOf("=")) : tok;
    const name = raw.startsWith("--") ? `--${raw.slice(2).replace(/_/g, "-")}` : raw;
    if (!NODE_OPTIONS_OK.has(name) || /["'\\]/.test(tok)) out.push(tok);
  }
  return out;
}

const DEFAULT_CANDIDATE_EXTS = [".js", ".mjs", ".cjs", ".json", ".node", ".ts", ".mts", ".cts", ".tsx", ".jsx"];
const DEFAULT_INDEX_FILES = [
  "index.js",
  "index.json",
  "index.node",
  "index.mjs",
  "index.cjs",
  "index.ts",
  "index.tsx",
  "index.jsx",
  "index.mts",
  "index.cts",
];

/**
 * Candidate files Node/Vite might look at for a relative/absolute specifier (a superset of
 * Node's and Vite's default `resolve.extensions` order, plus `extraExts`).
 * @param {string} base absolute path of the specifier
 * @param {string[]} [extraExts] additional extensions (Vite `resolve.extensions`)
 * @returns {string[]}
 */
export function resolutionCandidates(base, extraExts = []) {
  const out = [base];
  for (let i = 0; i < DEFAULT_CANDIDATE_EXTS.length; i++) out.push(base + DEFAULT_CANDIDATE_EXTS[i]);
  if (extraExts.length) {
    for (let i = 0; i < extraExts.length; i++) {
      const e = extraExts[i];
      if (typeof e === "string" && e.startsWith(".") && !DEFAULT_CANDIDATE_EXTS.includes(e)) out.push(base + e);
    }
  }
  // Normalize the parent only once for the fixed, single-component names.
  // User-provided extensions below still need full path normalization.
  const dir = path.join(base, "./");
  for (let i = 0; i < DEFAULT_INDEX_FILES.length; i++) out.push(dir + DEFAULT_INDEX_FILES[i]);
  if (extraExts.length) {
    for (let i = 0; i < extraExts.length; i++) {
      const e = extraExts[i];
      if (typeof e === "string" && e.startsWith(".")) out.push(path.join(base, "index" + e));
    }
  }
  out.push(dir + "package.json");
  return out;
}

/**
 * How a resolution candidate is recorded: `probe` if nothing is there (creating it later may
 * change what the specifier resolves to), `read` for a file or symlink (so a symlinked module is
 * an input by its link path, not only by the realpath Vite reports), nothing for a directory
 * (its `index.*` / `package.json` candidates are recorded on their own).
 * @param {string} p absolute path
 * @returns {"probe" | "read" | null}
 */
export function candidateKind(p) {
  try {
    const st = lstatSync(p, { throwIfNoEntry: false });
    if (!st) return "probe";
    return st.isDirectory() ? null : "read";
  } catch (e) {
    const code = /** @type {any} */ (e).code;
    return code === "ENOENT" || code === "ENOTDIR" ? "probe" : "read";
  }
}

/**
 * @param {string} p absolute path
 * @param {string[]} dirs absolute directories ('/'-normalised, no trailing slash)
 */
export function isUnder(p, dirs) {
  const s = toSlash(p);
  for (let i = 0; i < dirs.length; i++) {
    const d = dirs[i];
    if (!d) continue;
    if (s === d) return true;
    const len = d.length;
    if (s.length > len && s.startsWith(d) && (d.charCodeAt(len - 1) === 47 || s.charCodeAt(len) === 47)) return true;
  }
  return false;
}
