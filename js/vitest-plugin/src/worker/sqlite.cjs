"use strict";

// Lazy node:sqlite patching: loaded synchronously on first `node:sqlite` / `sqlite` import or
// `process.getBuiltinModule("node:sqlite")` call so Vitest runs that never touch SQLite skip it.

const nodeModule = require("node:module");
const path = require("node:path");

/** SQL that makes SQLite open another file natively (or load code). */
const SQL_FILE_RE = /\b(attach|load_extension)\b|\bvacuum\b[\s\S]*\binto\b/i;

/**
 * The file a node:sqlite database name opens, or null for an in-memory database. SQLite reads a
 * `file:` name as a URI relative to the working directory (`file:data/db.sqlite?mode=ro`).
 * @param {any} name
 * @returns {any}
 */
function sqliteFile(name) {
  if (name == null || name === "" || name === ":memory:") return null;
  if (typeof name !== "string" || !name.startsWith("file:")) return name;
  const q = name.indexOf("?");
  const query = q < 0 ? "" : name.slice(q + 1).replace(/#.*$/, "");
  if (/(^|&)mode=memory(&|$)/.test(query)) return null;
  let rest = name.slice(5).replace(/[?#].*$/, "");
  if (rest.startsWith("//")) {
    const i = rest.indexOf("/", 2);
    const host = rest.slice(2, i < 0 ? undefined : i);
    // Another host: never a file of the repository (recorded as given, outside it).
    if (host && host !== "localhost") return `//${host}/`;
    rest = i < 0 ? "/" : rest.slice(i);
  }
  try {
    rest = decodeURIComponent(rest);
  } catch {
    // keep it as written
  }
  if (rest === "" || rest === ":memory:") return null;
  return path.resolve(rest);
}

/**
 * node:sqlite statements: SQL that attaches another database (`ATTACH`), writes one (`VACUUM
 * INTO`) or loads an extension is read natively, where vci sees nothing: taint.
 * @param {any} c
 * @param {any} proto DatabaseSync.prototype (or Database.prototype)
 * @param {Function} patch
 */
function patchSqlStatements(c, proto, patch) {
  if (!proto) return;
  /** @param {any} sql */
  const check = (sql) => {
    const text = Array.isArray(sql) ? sql.join(" ") : typeof sql === "string" ? sql : "";
    const m = SQL_FILE_RE.exec(text);
    if (m) c.taint(`sqlite:${m[1] ? m[1].toLowerCase() : "vacuum-into"} (SQLite opens files the SQL names natively)`);
  };
  for (const n of ["exec", "prepare"]) {
    patch(proto, n, (o) =>
      function (/** @type {any[]} */ ...args) {
        check(args[0]);
        return Reflect.apply(o, this, args);
      },
    );
  }
  patch(proto, "loadExtension", (o) =>
    function (/** @type {any[]} */ ...args) {
      c.taint("sqlite.loadExtension");
      return Reflect.apply(o, this, args);
    },
  );
  patch(proto, "enableLoadExtension", (o) =>
    function (/** @type {any[]} */ ...args) {
      if (args[0]) c.taint("sqlite.enableLoadExtension");
      return Reflect.apply(o, this, args);
    },
  );
  patch(proto, "createTagStore", (o) =>
    function (/** @type {any[]} */ ...args) {
      const store = Reflect.apply(o, this, args);
      try {
        const sp = store && Object.getPrototypeOf(store);
        for (const n of ["get", "all", "iterate", "run"]) {
          patch(sp, n, (f) =>
            function (/** @type {any[]} */ ...a) {
              check(a[0]);
              return Reflect.apply(f, this, a);
            },
          );
        }
      } catch {
        c.taint("vci:sqlite-tag-store-unpatched");
      }
      return store;
    },
  );
}

/**
 * @param {any} c
 * @param {Function} patch
 */
function patchSqlite(c, patch) {
  const g = /** @type {any} */ (globalThis);
  const key = Symbol.for("vci.vitest.sqlite-patched");
  if (g[key]) return;
  g[key] = true;
  const wasBusy = c.busy;
  c.busy = true;
  try {
    const getBuiltin = /** @type {any} */ (process).getBuiltinModule;
    const sqlite = getBuiltin && (getBuiltin.__vciOrig || getBuiltin)("node:sqlite");
    if (!sqlite) return;
    for (const name of ["DatabaseSync", "Database"]) {
      patchSqlStatements(c, sqlite[name] && sqlite[name].prototype, patch);
      patch(sqlite, name, (o) => {
        const w = function (/** @type {any[]} */ ...args) {
          const p = sqliteFile(args[0]);
          if (p != null) {
            const ctx = c.pre("read", p);
            c.post(ctx, true, true);
          }
          return new.target ? Reflect.construct(o, args, new.target) : Reflect.apply(o, this, args);
        };
        Object.setPrototypeOf(w, o);
        w.prototype = o.prototype;
        return w;
      });
    }
    patch(sqlite, "backup", (o) =>
      function (/** @type {any[]} */ ...args) {
        c.taint("sqlite.backup");
        return Reflect.apply(o, this, args);
      },
    );
    nodeModule.syncBuiltinESMExports();
  } catch {
    c.emit({ kind: "taint", reason: "vci:sqlite-patch-failed" });
  } finally {
    c.busy = wasBusy;
  }
}

module.exports = { patchSqlite };
