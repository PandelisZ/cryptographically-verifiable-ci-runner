"use strict";

// Lazy taint-builtin patching: loaded synchronously on first import of a taint-tracked Node
// builtin (`child_process`, `net`, `dgram`, `dns`, `tls`, `http`, `https`, `http2`), or eagerly
// only when another preload / unavailable resolve hooks require upfront patching.

const nodeModule = require("node:module");

const DNS_FNS = [
  "lookup", "lookupService", "resolve", "resolve4", "resolve6", "resolveAny", "resolveCname",
  "resolveMx", "resolveNs", "resolveTxt", "resolveSrv", "resolvePtr", "resolveNaptr", "resolveSoa", "reverse",
];

/**
 * Transitive closure of taint-tracked Node builtins so loading e.g. `node:https` also patches
 * `http`, `tls`, and `net` even though Node loads them internally without hitting user hooks.
 */
const TAINT_DEPS = /** @type {Record<string, string[]>} */ ({
  child_process: ["child_process"],
  net: ["net"],
  dgram: ["dgram"],
  dns: ["dns"],
  "dns/promises": ["dns"],
  tls: ["tls", "net"],
  http: ["http", "net"],
  https: ["https", "http", "tls", "net"],
  http2: ["http2", "http", "https", "tls", "net"],
});

const ALL_TAINT_BUILTINS = ["child_process", "net", "dgram", "dns", "tls", "http", "https", "http2"];

/**
 * Patch a single taint-tracked builtin module in place.
 * @param {any} c
 * @param {string} name bare builtin name (e.g. "http", "net", "child_process")
 * @param {Function} getBuiltin unpatched `process.getBuiltinModule`
 * @param {Function} taintOn
 */
function patchOneTaintBuiltin(c, name, getBuiltin, taintOn) {
  const mod = getBuiltin(`node:${name}`);
  if (!mod) return;
  if (name === "child_process") {
    for (const n of ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]) {
      taintOn(c, mod, n, `child_process.${n}`);
    }
  } else if (name === "net") {
    for (const n of ["connect", "createConnection", "createServer"]) taintOn(c, mod, n, `net.${n}`);
    // `new net.Socket().connect()` (and net.Stream, its alias; database drivers do this) never
    // goes through net.connect.
    for (const n of ["connect"]) taintOn(c, mod.Socket && mod.Socket.prototype, n, `net.Socket.${n}`);
  } else if (name === "dgram") {
    taintOn(c, mod, "createSocket", "dgram.createSocket");
    for (const n of ["bind", "send", "connect"]) taintOn(c, mod.Socket && mod.Socket.prototype, n, `dgram.Socket.${n}`);
  } else if (name === "http" || name === "https") {
    for (const n of ["request", "get", "createServer"]) taintOn(c, mod, n, `${name}.${n}`);
  } else if (name === "http2") {
    for (const n of ["connect", "createServer", "createSecureServer"]) taintOn(c, mod, n, `http2.${n}`);
  } else if (name === "tls") {
    for (const n of ["connect", "createServer"]) taintOn(c, mod, n, `tls.${n}`);
  } else if (name === "dns") {
    const dnsPromises = getBuiltin("node:dns/promises");
    for (const n of DNS_FNS) {
      taintOn(c, mod, n, `dns.${n}`);
      taintOn(c, mod.promises, n, `dns.promises.${n}`);
      if (dnsPromises && dnsPromises !== mod.promises) taintOn(c, dnsPromises, n, `dns.promises.${n}`);
    }
  }
}

/**
 * Patch a taint builtin (and its transitive builtin deps) if not already patched.
 * @param {any} c
 * @param {string} key key in TAINT_DEPS
 * @param {Function} taintOn
 */
function patchTaintGroup(c, key, taintOn) {
  const deps = TAINT_DEPS[key];
  if (!deps) return;
  let need = false;
  for (let i = 0; i < deps.length; i++) {
    if (!c.patchedTaints.has(deps[i])) {
      need = true;
      break;
    }
  }
  if (!need) return;
  const getBuiltinFn = /** @type {any} */ (process).getBuiltinModule;
  const getBuiltin = getBuiltinFn && (getBuiltinFn.__vciOrig || getBuiltinFn);
  const loadBuiltin = typeof getBuiltin === "function" ? getBuiltin : require;
  const wasBusy = c.busy;
  c.busy = true;
  try {
    for (let i = 0; i < deps.length; i++) {
      const name = deps[i];
      if (c.patchedTaints.has(name)) continue;
      c.patchedTaints.add(name);
      patchOneTaintBuiltin(c, name, loadBuiltin, taintOn);
    }
    nodeModule.syncBuiltinESMExports();
  } finally {
    c.busy = wasBusy;
  }
}

/**
 * Eagerly patch every taint-tracked builtin (fallback when resolve hooks are unavailable or
 * when another preload / late setup may already have imported them).
 * @param {any} c
 * @param {Function} taintOn
 */
function patchAllTaints(c, taintOn) {
  const g = /** @type {any} */ (globalThis);
  if (typeof g.WebSocket === "function") taintOn(c, g, "WebSocket", "WebSocket");
  const getBuiltinFn = /** @type {any} */ (process).getBuiltinModule;
  const getBuiltin = getBuiltinFn && (getBuiltinFn.__vciOrig || getBuiltinFn);
  const loadBuiltin = typeof getBuiltin === "function" ? getBuiltin : require;
  let any = false;
  for (const name of ALL_TAINT_BUILTINS) {
    if (c.patchedTaints.has(name)) continue;
    c.patchedTaints.add(name);
    patchOneTaintBuiltin(c, name, loadBuiltin, taintOn);
    any = true;
  }
  if (any) nodeModule.syncBuiltinESMExports();
}

module.exports = { patchTaintGroup, patchAllTaints };
