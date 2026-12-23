// Vitest setup file injected by the plugin (first in `setupFiles`). Runs inside the worker for
// every test file, once Vitest's worker state exists.
//
// Deliberately has zero static imports so Vite does not transform and transfer collector.js and
// util.js through the module runner in every worker (worker/preload.js already loaded them
// natively and stored the Collector on globalThis).

const KEY = Symbol.for("vci.vitest.worker-collector");
let collector = /** @type {any} */ (globalThis)[KEY];
if (collector === undefined) {
  try {
    const url = import.meta.url;
    const base = url.slice(0, url.lastIndexOf("/") + 1);
    const mod = await import(/* @vite-ignore */ `${base}collector.js`);
    collector = mod.install({ preload: false });
  } catch {
    collector = null;
  }
}
if (collector && typeof collector.onSetup === "function") {
  await collector.onSetup();
}
