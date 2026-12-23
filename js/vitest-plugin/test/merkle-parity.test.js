// Opt-in comparison with a second worktree. Set VCI_PARITY_BASE to the
// baseline worktree; by default both CLIs come from target/release/vci.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { test } from "node:test";

import { FIXTURE, PKG_DIR, tmpDir } from "./helpers.js";

const base = process.env.VCI_PARITY_BASE;
test("both CLIs attest identical ABCD roots and accept each other's proofs", { skip: !base }, async (t) => {
  const { DatabaseSync } = await import("node:sqlite");
  const tmp = tmpDir("vci-parity-");
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const project = path.join(tmp, "fixture");
  const key = path.join(tmp, "test-key");
  fs.cpSync(FIXTURE, project, { recursive: true, verbatimSymlinks: true });
  const env = { PATH: process.env.PATH, HOME: tmp, GIT_CONFIG_NOSYSTEM: "1", NO_COLOR: "1" };
  const run = (exe, args, extra = {}) =>
    execFileSync(exe, args, { cwd: project, env: { ...env, ...extra }, encoding: "utf8" });
  run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key]);
  fs.mkdirSync(path.join(project, ".vci"));
  fs.writeFileSync(path.join(project, ".vci/allowed_signers"),
    `test@example.com namespaces="vci-attest" ${fs.readFileSync(key + ".pub", "utf8")}`);
  fs.writeFileSync(path.join(project, "vci.toml"), 'project = "."\n[policy]\nplatform = "any"\n[env]\nhash = ["NODE_ENV"]\n');
  run("git", ["init", "-q", "-b", "main"]);
  run("git", ["add", "-f", ".vci/allowed_signers", "src", "fixtures", "vci.toml", "package*.json", "vitest.config.ts"]);
  run("git", ["-c", "user.name=test", "-c", "user.email=test@example.com", "commit", "-qm", "fixture"]);
  const plugins = [path.resolve(base, "js/vitest-plugin"), PKG_DIR];
  const bins = [process.env.VCI_PARITY_BASE_BIN, process.env.VCI_PARITY_HEAD_BIN];
  const roots = plugins.map((_, i) => {
    const dir = path.join(tmp, `run${i}`);
    fs.cpSync(project, dir, { recursive: true, verbatimSymlinks: true });
    const vci = (j, args) => execFileSync(bins[j] || path.resolve(plugins[j], "../../target/release/vci"), args, {
      cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
      env: { ...env, VCI_JS_PLUGIN: plugins[j], XDG_CACHE_HOME: path.join(tmp, `cache${i}-${j}`) },
    });
    vci(i, ["run", "--key", key]);
    const db = new DatabaseSync(path.join(dir, ".git/git-meta.sqlite"), { readOnly: true });
    try {
      const rows = db.prepare("SELECT value FROM metadata WHERE key LIKE 'vci:attestation:%'").all();
      const digests = rows.map(({ value }) => {
        const statement = JSON.parse(JSON.parse(value).split("\n")[1]);
        const digest = statement.subject[0].digest.blake3;
        assert.match(digest, /^[a-f0-9]{64}$/);
        return [statement.predicate.testId, digest];
      }).sort();
      assert.deepEqual(digests.map(([id]) => id), [..."abcd"].map((s) => `src/${s}.test.ts`));
      assert.match(vci(1 - i, ["plan", "--base-ref", "main"]), /4 to skip, 0 to run/);
      return digests;
    } finally {
      db.close();
    }
  });
  assert.deepEqual(roots[0], roots[1]);
});
