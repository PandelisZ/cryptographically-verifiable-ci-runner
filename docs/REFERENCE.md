# vci reference

The complete reference: every runner, everything that is hashed, every refusal, the verification algorithm, the threat model and known gaps. For an overview start with the [README](../README.md) or the [docs site](https://pandelisz.github.io/cryptographically-verifiable-ci-runner/).

If a developer (or an agent) already ran test file `b.test.ts` (or `test_b.py`, `test/models/b_test.rb` or
`spec/models/b_spec.rb` of a Rails app, Go package `./b`, or the cargo test target `b#test:b`) against exactly the files it depends on, CI should not have
to run it again. `vci` makes that safe:

1. `vci run` runs Vitest, `node --test`, pytest, `go test`, Rails' `bin/rails test` or RSpec with runtime dependency collectors, hashes
   every file, directory listing, missing-file probe, package version and env var each test file actually used, and
   signs an in-toto attestation with your SSH key. For Rust (`cargo test`), which has no hook for run-time reads, the inputs are decided conservatively
   instead (see [Quick start (Cargo)](#quick-start-cargo)).
2. Attestations are [git-meta](https://git-meta.com/) metadata on the test unit's path (`git meta get
   path:src/b.test.ts`), exchanged on `refs/meta/main` by ordinary git push and fetch (`vci push`, `vci fetch`, or
   `git meta push` / `git meta pull`). With git-meta, the default, vci adds no database or files of its own; git is
   the transport and the authority. Since 2.8.0 a repository can keep them in a local SQLite file or on a shared
   PostgreSQL server instead. See [Where attestations live](#where-attestations-live).
3. In CI, `vci plan` checks each attestation against the **base commit's** `.vci/allowed_signers` (SSH keys) or
   `.vci/identities.toml` (CI jobs that sign keylessly with their OIDC token, since 2.0) and `vci.toml`, re-hashes
   every recorded input from CI's own checkout, and skips a test file only when everything matches.
   `vci ci` then runs the rest.

The core rule is **fail open**: the default verdict is RUN. Any error, doubt or unrecognised behaviour means the test runs.

Status: 2.0, Vitest `>=3.2 <6` (tested on 5.0.2 and 4.1.11), Node 22.15+; Node's built-in test runner
(`node --test`, tested on Node 22.23, 24.13 and 26.9); pytest 9 (tested on 9.1.1) on CPython
3.11-3.14 through `uv`; Go modules with Go 1.26 (tested on 1.26.2); Cargo workspaces (tested with Rust and cargo
1.96.0); Rails 8 with Minitest or RSpec on Ruby 3.4 (tested with Rails 8.1.3.1, Minitest 6.0.6, rspec-core 3.13.6 with
rspec-rails 8.0.4 and factory_bot_rails 6.5.1, Ruby 3.4.9, SQLite), and RSpec in plain Ruby projects; macOS and Linux.

## Install

```sh
brew install pandelisz/tap/vci                   # macOS and Linux: prebuilt binary, collectors included
```

Or, without Homebrew, the install script clones the repository to `~/.local/share/vci` and builds with cargo:

```sh
curl -fsSL https://raw.githubusercontent.com/PandelisZ/cryptographically-verifiable-ci-runner/main/scripts/install.sh | sh
```

`vci update` keeps either install current (see [Commands](#commands)). Full guide: [INSTALL.md](INSTALL.md).

## GitHub Actions

After your toolchain setup steps, add:

```yaml
- uses: PandelisZ/cryptographically-verifiable-ci-runner@v2
```

(`@v2` follows the latest 2.x release; `@v1` stays on 1.9.2.) It builds `vci`, fetches attestations, and runs only
what is not already attested. Setup, inputs and security rules: [docs/GITHUB_ACTIONS.md](GITHUB_ACTIONS.md).

With a `signing-key`, or with `oidc: true` and no secret at all (the job's OIDC token, since 2.0), CI attests what it
runs too, so the next commit skips every unit whose inputs did not change: see [CI attests its own
runs](#ci-attests-its-own-runs) and [Keyless signing (OIDC)](#keyless-signing-oidc).

## Quick start (Vitest)

Prerequisites: `git`, `node`, `ssh-keygen` (OpenSSH 8.1+), a Rust toolchain to build the CLI, and an `origin` remote
(where attestations are pushed; without one pass `vci init --meta-url URL`, or `.git-meta` is not written).

```sh
cargo install --path crates/vci-cli            # installs the `vci` binary

cd your-project                                # a git repo with at least one commit and an origin remote
npm install --save-dev /path/to/js/vitest-plugin   # the @vci/vitest collectors
#   (or leave it out and set VCI_JS_PLUGIN=/path/to/js/vitest-plugin)

vci init --key ~/.ssh/id_ed25519.pub --no-install  # writes vci.toml, .vci/allowed_signers, .git-meta
git add vci.toml .vci/allowed_signers .git-meta && git commit -m "Enable vci"
git push origin main
# The trust root is read from the base branch, so merge this commit to main first.

git checkout -b my-change                       # main itself never skips (no_skip_refs in vci.toml)
vci run src/b.test.ts --key ~/.ssh/id_ed25519   # run, collect, sign, store
vci plan --base-ref origin/main                 # SKIP src/b.test.ts, RUN the rest
vci push                                        # publish attestations (git-meta, refs/meta/main)
```

In CI (see [`examples/github-actions.yml`](../examples/github-actions.yml)):

```sh
vci fetch --remote origin                       # git-meta pull: fetch refs/meta/main, materialize it
vci ci --base-ref "$BASE_SHA" --audit-log vci-audit.json
```

## Quick start (node:test)

For projects whose tests run with Node's built-in test runner, `node --test`, usually through a package.json script:

```json
"scripts": {
  "test": "NODE_ENV=test node --import ./test/register-hooks.mjs --test 'src/**/*.test.ts' 'server/**/*.test.ts'"
}
```

Prerequisites: `git`, `node` 22.15 or later (`module.registerHooks`), `ssh-keygen` (OpenSSH 8.1+), a Rust toolchain,
and an `origin` remote (without one pass `vci init --meta-url URL`, or `.git-meta` is not written). The project dir is
the package whose `package.json` holds the script (in a pnpm/npm workspace, one `[[projects]]` entry per package).
`TZ` must reach the tests: the template sets it (`[env] set = { TZ = "UTC", LANG = "C.UTF-8" }`, applied by vci
where it runs and in CI); with `TZ` unset every file is refused, since the machine's own zone is not an input.
`LANG`/`LC_ALL`/`LC_MESSAGES` (ICU's default locale) are inputs of every file: `set` gives them the same value on both
sides.

```sh
cargo install --path crates/vci-cli            # the collector (js/vitest-plugin/src/node-test) is found in this
                                               # checkout, or set VCI_JS_PLUGIN=/path/to/js/vitest-plugin
cd your-project                                # a git repo with at least one commit and an origin remote
vci init --adapter node-test --key ~/.ssh/id_ed25519.pub   # writes vci.toml (adapter = "node-test"), allowed_signers,
                                               # .git-meta; prints the test command it read from the script
git add vci.toml .vci/allowed_signers .git-meta && git commit -m "Enable vci"
git push origin main                           # the trust root is read from the base branch

git checkout -b my-change                      # main itself never skips (no_skip_refs in vci.toml)
vci run src/b.test.ts --key ~/.ssh/id_ed25519  # one `node --test` process per file, collect, sign, store
vci plan --base-ref origin/main                # SKIP src/b.test.ts, RUN the rest
vci push
```

**The command.** `vci.toml` names the script (`test_script`, default `"test"`), or gives the command itself
(`test_globs = ["src/**/*.test.ts"]`, `node_args = ["--import", "./test/register-hooks.mjs"]`). vci reads the script
as `sh -c` would, with a strict subset of `sh`: quotes, `$VAR`/`${VAR}`/`${VAR:-word}`/`${VAR:+word}` (expanded from
vci's own environment, as `npm run` would), field splitting and `sh` globbing of unquoted words (`src/*.test.ts`; no
`**` globstar), leading `NAME=value` assignments, and a `cross-env`/`env` prefix. Pipes, `&&`, redirections, command
substitution, brace and tilde expansion are refused. Every node option is classified:

- **kept** and recorded in the attestation's argv (compared exactly in CI): `--import`, `--require`/`-r`,
  `--conditions`/`-C`, `--env-file`, `--env-file-if-exists`, `--experimental-strip-types` (and `--no-` / transform
  variants), `--experimental-test-module-mocks`, `--experimental-test-snapshots`, `--experimental-vm-modules`, other
  module-format switches, `--test-timeout`, `--test-force-exit`, `--enable-source-maps`, warning and deprecation
  switches, `--preserve-symlinks`, and the V8 memory/stack options (`--max-old-space-size=N`, `--stack-trace-limit=N`);
- **dropped** (per-run plumbing): `--test-concurrency` (each file has its own process; its value still bounds how
  many files vci runs at once, so a suite that needs `--test-concurrency=1` keeps running one file at a time), `--test-reporter`,
  `--test-reporter-destination`, `--test-isolation=process` (the default);
- **refused** (nothing is attested; CI runs everything): `--test-only`, `--test-name-pattern`, `--test-skip-pattern`,
  `--experimental-test-tag-filter`, `--test-shard` (a filtered run cannot vouch for the file),
  `--test-isolation=none`, `--watch`, `--test-update-snapshots`, `--test-randomize`, `--test-rerun-failures`,
  coverage options, `--experimental-config-file`/`--experimental-default-config-file`, `--loader` (off-thread hooks:
  use `--import` with `module.registerHooks`), `--test-global-setup`, `--inspect*`, the permission model, and every
  option vci does not know.

What `npm run`/`pnpm run` do besides the script is not something vci's per-file runs reproduce, so these projects are
refused as a whole (nothing is attested, `vci plan` runs everything, `vci ci` runs the script with the package
manager): a `pre<script>`/`post<script>` script (`pretest`, `posttest`); `node-options` other than memory, warning and
stack-trace options in an `.npmrc` (from the project dir up to the repository root, the user's `~/.npmrc` or
`$NPM_CONFIG_USERCONFIG`, npm's global `<prefix>/etc/npmrc` or `$NPM_CONFIG_GLOBALCONFIG`, pnpm's `rc` files) or in
`npm_config_node_options`, which npm hands the script as `NODE_OPTIONS`; and **install lifecycle scripts**
(`preinstall`, `install`, `postinstall`, `prepare`, ...) in the package.json files from the project dir up to the
repository root or in a workspace package linked into their `node_modules`, since what they change in `node_modules`
(packages are identified by version) or in the repository is not an input. Accepted install scripts: git hook
installers (`husky`, `husky install [dir]`, `is-ci || husky`, `simple-git-hooks`, `lefthook install`) and
`patch-package` (every `patches/` directory from the project dir up to the repository root is a global input). A
listing that matches no file (a build step may create the test files) runs the script too, never "nothing to run".

`NODE_ENV` and every variable the script assigns (`NODE_ENV=test node ...`) are declared automatically: vci sets the
script's value for the test processes and hashes it. The test files are listed with node:test's own rules (Node's
glob from the project dir, `node_modules` excluded; without a pattern node:test's default pattern, with TypeScript
extensions when type stripping is on) by the project's `node` with the script's type-stripping options. A pattern
that names a directory is refused (Node 26 searches it, older versions do not).

`vci run` runs `node --require <collector> <the script's options> --import <late hooks> --test-reporter=<vci reporter>
--test-reporter=spec --test <file>` once per file (in parallel, `$VCI_JOBS` at a time, default: CPUs up to 8, and
since 2.11.1, in a container that limits its processes and threads (cgroup `pids.max`), no more than one file per
256 of those left; the script's `--test-concurrency` bounds either), with
the script's assignments set. node:test starts a child process for the file, which inherits the options: the
collector is installed there before any of your `--require`/`--import` preloads, and a second set of module hooks
after them sees every resolution and load of the whole hook chain, including what your hooks answer themselves (an
`@/` alias, extensionless imports, `?raw` loads). The reporter counts the file's tests from node:test's events.
Since 2.11.1 each file's processes run in a process group of their own and write to a file rather than a pipe:
a file whose processes run past `VCI_NODE_TEST_FILE_TIMEOUT` seconds (default 600, `0`: no limit) is stopped with its
whole group (`vci: <file>: its processes ran for N s, past 600 s, and were stopped (VCI_NODE_TEST_FILE_TIMEOUT); not
attested`), fails the run and is not attested, while the other files go on (2.10.3 waited for each file without a
limit, and once waited 57 minutes for a file that never ended). A process stopped with `SIGSTOP` meets its deadline
too. A process the test leaves running that holds the file's output open still keeps that file running, because
`node --test` waits for its file process's output to close: the deadline bounds it. The deadline's kill reaches the
group only: a process a test starts in another group or session (`detached: true`, `setsid`) is not stopped. A file
whose process cannot be started for want of resources (`EAGAIN`, a container's process or thread limit) is tried
again with one file fewer at once each time, for about 7 seconds, then fails unattested (`vci: <file>: its process
could not be started (...); not attested`). `SIGINT`, `SIGTERM` or `SIGHUP` to vci kills every running file's
process group before vci goes, as the signal would have reached them in vci's own group (`vci: <file>: its processes
were stopped because vci was asked to stop (a signal); not attested`). `SIGKILL` to vci (`timeout -s KILL`, a
runner's last resort) cannot be caught and no longer reaches the files' groups: on Linux the kernel then kills each
file's `node --test` process (`PR_SET_PDEATHSIG`), but not the file's own process that one started, nor anything
detached; on macOS nothing is killed, and those processes run until they end.
`vci ci --key` runs the remaining files the same way (one process per file, recorded and attested). `vci ci` without
`--key` records nothing, so it runs the remaining files in **one** `node --test` process, the script restricted to
them: from the project dir, with the script's assignments, `node <every option of the script> --test <files>` (the
options a recording run drops are kept: `--test-concurrency`, `--test-reporter[-destination]`; `--test-reporter=spec`
is added when the script names no reporter; each file is a literal glob). It prints the command (`vci: node-test:
NODE_ENV=test node --experimental-strip-types --import=./test/hooks.mjs --test-reporter=spec --test src/a.test.ts
...`, the first 20 files) and its exit code is node's. When nothing of the project is skipped, or everything must
run, it runs the script itself with the project's package manager (`pnpm run test`; detected from `packageManager`,
then the nearest lockfile); when everything is skipped nothing starts. CI example:
[`examples/github-actions-node-test.yml`](../examples/github-actions-node-test.yml). **An attestation vouches for the
file run on its own** (node:test's default process isolation already does that).

### What the node:test adapter records

Per test file, from the collector (`js/vitest-plugin/src/node-test/`, the `@vci/vitest` package's node:test
entries): every module resolved or loaded through Node's module hooks (`import`, `require`, `import()` with a
computed specifier, `import.meta.resolve`; your hook files and what they import), the candidates of every relative
resolution (a missing candidate is a probe, so creating `src/c.ts` beside the `src/c.mjs` an extensionless import
reached is noticed; an existing one is a read), files read, stat'ed, listed or probed through `node:fs` (sync,
callback and promise APIs, by the test, your hooks or packages), packages under `node_modules` as `name@version` (a
**linked workspace package**, `node_modules/@acme/lib -> packages/lib`, is repository content: its files are hashed,
never identified by version, also with `--preserve-symlinks`), the nearest `package.json` of every module, env vars
read, snapshot files node:test reads (`t.assert.snapshot`, custom `snapshot.setResolveSnapshotPath` paths,
`t.assert.fileSnapshot`), `--env-file` contents (as a global input), `TZ`, `LANG`, `LC_ALL` and `LC_MESSAGES` (read
natively by ICU) as env reads, and what your `--require` preloads do in the `node --test` process itself before it
starts the file's process (files read and every module loaded there, through module hooks, so a computed
`require(path.join(__dirname, ...))` is an input). A bare or aliased specifier that Node resolves to a file of the
repository (a workspace package without `exports`, a legacy `main` naming a directory, a `Module._resolveFilename`
alias) also records the candidates Node would have tried first (`util`, `util.js`, ... before `util/index.js`), so
creating one of them is noticed. A package that is a **copy of a repository directory** (pnpm's
`node_modules/.pnpm/<name>@file+...` store entries of `file:` and injected dependencies, or a real
`node_modules/<name>` directory that the package.json beside it declares as `file:<dir>`, as npm with
`install-links` and yarn 1 install them) is not identified by its version: the file is refused
(`external-local-directory:<name>`). Since 2.11.1 a relative `require` that fails inside an installed package (the
napi-rs and rolldown loaders try `require('./skia.linux-x64-gnu.node')` beside themselves before the platform package
`@napi-rs/canvas-linux-x64-gnu`) records that package's `name@version`, as its other files do (2.10.3 recorded the
candidates as paths inside `node_modules`, so every file that loaded @napi-rs/canvas or rolldown was refused: `input
cannot be checked for changes: ...: inside a directory vci does not track`); the platform package that is loaded is
recorded as its own `name@version`. A native addon (`*.node`) loaded, read or looked for in a package whose
installation runs code (a `preinstall`, `install` or `postinstall` script, or a `binding.gyp`, for which npm and pnpm
run `node-gyp rebuild`) is refused instead (`external-native-installed:<name>@<version>`): what it builds or
downloads is not in the tarball its version names (better-sqlite3, node-pty, isolated-vm, tree-sitter and sqlite3
build or download into `build/Release`, and stay refused). The exception is a package whose only install code is
`"install": "node-gyp-build"` (bufferutil, utf-8-validate, classic-level) and that has no `build/` directory: its
addon is a prebuilt binary under `prebuilds/` from its tarball (node-gyp-build only ever builds into `build/`), so it
is identified by `name@version`, and the absent `build/` is recorded, so that a later local build runs the file
again. Whether installation runs code is judged by the installed package (the directory after the last
`node_modules/`) and by the nearest `package.json` with a name and version, when it is another one below it. A git
dependency's `prepare` script, which npm runs when it installs one, is not considered. Since 2.11.1 a path looked for and absent directly in a
`node_modules` directory (npm's hidden lockfile `node_modules/.package-lock.json`, which pnpm never writes), or below
a name absent there, or in a `node_modules` directory that does not exist, is an absent input like any other: checked
as absent before the run (the snapshot lists each `node_modules` directory it meets, without walking it) and after,
and a file whose run looked for it runs again once it exists. A deeper absent path (inside a package) is an input
when the run only ever found it absent (no read, listing or load of it) and it is absent after the run.

Global inputs of every file: the project's settings in `vci.toml` (the `vci:config` external, 2.7.0); `package.json`, lockfiles (`package-lock.json`, `pnpm-lock.yaml`,
`yarn.lock`, `bun.lock`), `pnpm-workspace.yaml`, `.npmrc` and every `patches/` directory (its listing and files:
what patch-package applies to installed packages) from the project dir up to the repository root; the
`--import`/`--require` files of the command, with the files they name by relative path; the `--env-file`s; the test's
default snapshot file (`<file>.snapshot`, absent recorded as absent); with a TypeScript loader preloaded (`tsx`,
`ts-node`, `@swc-node/register`, `amaro`, `@esbuild-kit/esm-loader`, `esbuild-register`) the `tsconfig.json` chain
from the test's directory up (Node's own type stripping reads no tsconfig, so without a loader tsconfig is not an
input); and `NODE_OPTIONS`.

Toolchain: the Node version, compared by major version (`policy.node_exact = true`: the exact version). node:test is
part of Node, so a minor Node release can change its behaviour: set `node_exact` if you pin Node exactly on both sides.
External packages are checked as installed now: `node_modules/<name>/package.json` from the project dir up, npm's
hidden lockfile, or pnpm's virtual store (`node_modules/.pnpm/<name>@<version>.../node_modules/<name>`).

Refusals specific to node:test (on top of those of every adapter, see below): a skipped or todo test or suite
(`{ skip }`, `t.skip()`, `describe.skip`, `test.todo`); a test that uses `only`; a failing test, a failure outside tests (a load error,
`process.exitCode`, asynchronous activity after a test ended, a cancelled test); **no per-file summary** (node:test
reports none for a file without tests, `no-tests`, or when the process ended early: `process.exit()` in a test is
also tainted `process.exit`); counts that disagree with node:test's summary; a non-zero exit of the `node --test`
process (`vci:process-exit:<code>`); writes inside the repository (`write` records, as for pytest); child processes,
network, `worker_threads`, `fetch`, enumerating `process.env`, recursive readdir and `fs.glob` (as for Vitest);
`process.binding`/`process._linkedBinding` (`process.binding:<name>`: `process.binding('fs')` reads files natively);
node:sqlite SQL that opens or writes another file natively, `ATTACH`, `VACUUM INTO`, `load_extension()`
(`sqlite:<what>`, through `exec`, `prepare` and tag stores), and `loadExtension`/`enableLoadExtension(true)` (a
database the constructor opens, also as a `file:` URI relative to the working directory, is recorded as read);
`module.register` hooks (they run on another thread where reads are not seen) except from `ts-node` and `amaro`,
which only map extensions and strip types (`module.register:<specifier>`; tsx, `@swc-node/register` and
`@esbuild-kit/esm-loader` resolve tsconfig `paths` on that thread, trying targets in an order vci cannot see);
`NODE_OPTIONS` with anything but memory, warning and stack-trace options, as vci's environment holds it and as each
process sees it (`node-test:NODE_OPTIONS:<option>`: from an `--env-file`, or set by a `--require` preload of the `node
--test` process for the file's process, it reaches the process before the collector); **`TZ` unset** in the test
process (`node-test:TZ-unset`: ICU then takes the machine's zone, which is not an input; macOS laptops are rarely on
UTC, runners are) or naming a zoneinfo file (`node-test:TZ-file`); a package copied from a repository directory
(`external-local-directory:<name>`); a missing collector (`vci:collector-missing`, `vci:late-hooks-missing`,
`vci:parent-collector-missing`, Node older than 22.15: `vci:module-hooks-unavailable`).

A test that uses `only` (`test.only`, `{ only: true }`) taints its file (`node-test:only`): without `--test-only`
(refused) Node 22 to 26 still run every test, but the file asks for a filtered run, which a later Node or a
`--test-only` run would honour. Set the time zone in vci.toml (`[env] set = { TZ = "UTC" }`, as the `vci init` template does: vci sets it here and
in CI), or in the script (`TZ=UTC node --test ...`: an assignment there is hashed).

## Quick start (pytest)

Prerequisites: `git`, [`uv`](https://docs.astral.sh/uv/), `ssh-keygen` (OpenSSH 8.1+), a Rust toolchain. The project
must be a uv project with a committed `uv.lock` (tests run with `uv run --locked`) and a pytest config file
(`[tool.pytest.ini_options]` in `pyproject.toml`, `pytest.ini`, ...) in the project dir, so pytest's rootdir is the
project dir.

```sh
cargo install --path crates/vci-cli            # the collector (py/pytest-plugin) is found in this checkout,
                                               # or set VCI_PY_PLUGIN=/path/to/py/pytest-plugin
cd your-project                                # a git repo with at least one commit
uv python install 3.14.4                       # a uv-managed build that uv also ships for the CI platform
echo 3.14.4 > .python-version                  # pin the full version: attestations only match the same patch
export UV_PYTHON_PREFERENCE=only-managed       # never pick up Homebrew's or the system's Python
uv lock

vci init --adapter pytest --key ~/.ssh/id_ed25519.pub   # writes vci.toml (adapter = "pytest") and allowed_signers
git add vci.toml .vci/allowed_signers .git-meta uv.lock .python-version && git commit -m "Enable vci"

vci run tests/test_b.py --key ~/.ssh/id_ed25519   # one pytest process per file, collect, sign, store
vci plan --base-ref origin/main                    # SKIP tests/test_b.py, RUN the rest
vci push
```

`vci run` runs `PYTHONPATH=<py/pytest-plugin> VCI_OUT=<tmp> PYTHONPYCACHEPREFIX=<cache> uv run --locked --exact
--no-env-file pytest -p vci_pytest <file>` once per test file (in parallel, `$VCI_JOBS` at a time, default: CPUs up to
8), so each file's inputs are recorded in isolation. Every `uv run` of vci (listing, probing, `vci ci`) is `--exact`
(packages not in `uv.lock` are removed from the environment first, so pytest must be in the project's default
dependency groups) and `--no-env-file` (`UV_ENV_FILE` is ignored), and bytecode is kept in a persistent
`PYTHONPYCACHEPREFIX` outside the working tree whose repository subtree is purged before every run (keeping stdlib and
virtualenv bytecode warm while ensuring a stale `__pycache__` can never run in place of the hashed source). `vci ci` runs each remaining
file in its own `uv run pytest <file>` process, the same isolation the attestations were made with, and exits
non-zero if any fails. **An attestation vouches for the file run on its own**: a module-level side effect of one test
file that breaks another only when both share a process is not reproduced by `vci run` or `vci ci` (it would be by a
plain full-suite `pytest`). CI example: [`examples/github-actions-pytest.yml`](../examples/github-actions-pytest.yml).

**Which files are test files.** `vci plan`, `vci ci` and `vci run` (without file arguments) list the files a plain
`pytest` in the project dir collects without starting Python, by pytest's documented collection rules: the
configuration file (the first of `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml` with
`[tool.pytest]` or `[tool.pytest.ini_options]`, `tox.ini` with `[pytest]`, `setup.cfg` with `[tool:pytest]`, in the
project dir or the nearest parent holding one), `testpaths` (globs included; used only when that file is in the
project dir, as pytest uses it only from its rootdir; default: the project dir), paths given in `addopts`,
`python_files` (default `test_*.py *_test.py`), `norecursedirs` (default `*.egg .* _darcs build CVS dist node_modules
venv {arch}`; a configured list replaces it), `__pycache__` and virtualenvs (a `pyvenv.cfg` or `conda-meta/history`,
unless `--collect-in-virtualenv`), `--ignore` and `--ignore-glob` in `addopts` or `PYTEST_ADDOPTS`, `-o`/
`--override-ini`, and doctest files (`test*.txt` or `--doctest-glob`, and every module with `--doctest-modules`) that
hold a `>>>` example. Symlinked directories are followed, as pytest follows them (a file reached outside the project
dir runs everything). `__init__.py` packages change nothing. **What conftest.py files and plugins decide is not
seen**: `collect_ignore` and `collect_ignore_glob` are not honoured (such files are listed and each runs on its own:
it fails open, so a file that only imports on another Python version fails its run), and neither are
`pytest_ignore_collect`/`pytest_collect_file` hooks or files a plugin collects (pytest-mypy, pytest-ruff and the like:
not listed, not run by `vci ci`). A listed file with no test, or whose tests `-k`/`-m` in `addopts` all deselect,
collects nothing when it runs (pytest's exit code 5), which counts as passing as in a whole-suite run, also when it is
the only file `vci ci` runs. No test ran, so `vci run` does not attest it: it runs (one short pytest process) on every
`vci ci`. `--pyargs`, and `-c`/`--config-file`/`--rootdir` or paths in `PYTEST_ADDOPTS`, are not followed: the
listing fails and the project runs everything, as does a configuration file pytest cannot read.

### Attesting on macOS, verifying on Linux (`platform = "any"`)

Attestations made on a laptop can be accepted by a GitHub Actions `ubuntu-latest` runner when everything the
toolchain check compares is identical there:

- **the Python build**: attest with a uv-managed interpreter (python-build-standalone) whose exact patch version uv
  also ships for `x86_64-linux-gnu` (`uv python list --all-platforms`; e.g. 3.14.4 with uv 0.11.7; Homebrew's 3.14.7
  has no Linux build), pinned in `.python-version`, with `UV_PYTHON_PREFERENCE=only-managed` on both sides. The
  bundled sqlite and OpenSSL versions are compared too (`python libraries`). `vci run` warns when the interpreter is
  not uv-managed. Or set `policy.libraries = "any"` in the base `vci.toml`: the SQLite and OpenSSL versions are then
  not compared (the Python version, implementation and installed distributions still are);
- **uv**: pin the same uv version locally and in `astral-sh/setup-uv` (`version:`), so both resolve the same builds;
- **the installed distributions**: the full `name==version` set must be equal (`python distributions`). A dependency
  with a platform marker (`sys_platform == 'linux'`) installs only on one side, so every file runs there;
- **directory listings**: a test that lists a directory records its entries without the ones git ignores
  (`.DS_Store`, `__pycache__`, `dist/`, `node_modules/`: build outputs and junk a fresh checkout does not have and
  every machine has differently; since 2.0.3, as `Excluded` entries of the manifest), and a verification leaves
  what git ignores there out of the listing too. An ignored file a test reads directly is still an input, and
  `vci run` warns that a fresh checkout will not have it;
- **environment**: only the variables `[env]` and the built-in lists name reach tests (docs/ENV.md). A test that
  reads `HOME`, `USER`, `TMPDIR`, ... records their values, so it is skipped only where they are equal (on a runner:
  never); `set` gives a variable the same value everywhere.

Everything else (a different OS, `sys.platform`-dependent code paths in your tests or dependencies) is what
`platform = "any"` accepts; use `platform_overrides` with `"exact"` for files that behave differently per platform.
Files with skipped tests (`skipif(sys.platform == ...)`) are not attested unless the base policy waives
`result:skipped` (see [Waiving taints](#waiving-taints-policyignore_taints)).

## Quick start (Go)

Prerequisites: `git`, `go` (1.26), `ssh-keygen` (OpenSSH 8.1+), a Rust toolchain. The project is a Go module
(`project` is the directory holding `go.mod`); the unit is a **package**: every directory with `_test.go` files.
Test ids are package directories relative to the repository root (`b`, `svc/internal/store`; the module's root
package is its directory, `.` at the repository root).

```sh
cargo install --path crates/vci-cli
cd your-module                                  # a git repo with at least one commit
vci init --adapter go --key ~/.ssh/id_ed25519.pub   # writes vci.toml (adapter = "go") and allowed_signers
git add vci.toml .vci/allowed_signers .git-meta && git commit -m "Enable vci"

vci run ./b --key ~/.ssh/id_ed25519   # package directories (default: every package with tests)
vci plan --base-ref origin/main        # SKIP b, RUN the rest
vci push
```

`vci run` runs one `go test` process per package (`$VCI_JOBS` at a time):

```
TMPDIR=<fresh empty dir> VCI_GO_TESTLOG=<file> go test -count=1 -json -overlay=<tmp>/overlay.json ./b
```

The overlay adds one file to the standard library's `internal/testlog` for this build only: a logger that records
every file package os opens or stats, every environment variable it looks up and every chdir, from the moment the
runtime initialises package os (so package-level `var golden = mustRead("testdata/x")` and `TestMain` are
covered, which `go test`'s own cache misses), and every `os.StartProcess`. `go list -e -deps -test -json` gives the
compile-time inputs. `vci ci` runs the remaining packages with `go test -count=1 -json <pkgs>` (the same flags,
output printed as text, a fresh `TMPDIR`) and exits non-zero if any fails; `-count=1` means Go's own test cache
never stands in for a run. Findings behind this design: [`docs/spike-go.md`](spike-go.md). CI example:
[`examples/github-actions-go.yml`](../examples/github-actions-go.yml).

### Attesting on macOS, verifying on Linux (Go)

Under `platform = "any"` a package attested on macOS arm64 is skipped on an ubuntu-latest x86_64 runner when:

- **the Go version is identical** (`go env GOVERSION`; pin it in `actions/setup-go`), and so are the effective
  `CGO_ENABLED`, `GOFLAGS`, `GOEXPERIMENT`, `GOFIPS140`, `GODEBUG` and `GOWORK`. `CGO_ENABLED` defaults to 1 only
  where a C compiler is found (Xcode's command line tools, the runner's gcc; a container without one defaults to 0),
  so the robust setting is `[env] set = { CGO_ENABLED = "0" }` (vci sets it on both sides; cgo is refused
  anyway). The architecture level (`GOARM64`, `GOAMD64`) is compared only between machines of
  the same architecture, and another architecture is accepted only between 64-bit little-endian ones (amd64,
  arm64, riscv64, loong64);
- **no file of the test's own code is platform-specific**: if the package, or any package of the repository it
  imports, has a file whose inclusion depends on GOOS/GOARCH (`b_linux.go`, `x_amd64.s`, `//go:build darwin`,
  `//go:build unix`) **or whose code refers to `GOOS`, `GOARCH` or `Getpagesize`** (`runtime.GOOS`, an aliased
  `rt.GOARCH`, `build.Default.GOOS`, `os.Getpagesize`: a test that reads `testdata/` + `runtime.GOOS` + `.golden`
  only read the macOS file), the
  attestation records those files (`platformSpecific`) and is only accepted on the same OS and architecture,
  whatever the policy says. Files excluded here are hashed anyway (so editing `b_linux.go` on a Mac invalidates the
  attestation). A test that skips itself on some OS with `runtime.GOOS` is pinned too;
- **no floating-point code in the closure**, or the same architecture: the compiler may fuse `x*y + z` into one
  instruction on arm64 but not on amd64, so the same Go code can compute different results. A package whose closure
  has floating-point types or literals in non-standard code (the repository's or an external module's), or a
  non-standard package importing `math`, `math/cmplx`, `math/rand` or `math/rand/v2`, is recorded as
  `archSpecific` and accepted only on the attesting architecture (another OS is fine). This covers modules such as
  go-cmp and testify that mention `float64`; the rest of the standard library is assumed to compute the same on
  every architecture;
- **the local time zone is not used**, or `TZ` is set: a test that uses `time.Local` (`time.Now().Zone()`,
  formatting a local time, `time.Unix`, the `log` package's timestamps) with `TZ` unset reads `/etc/localtime`,
  which is not an input (macOS laptops are rarely on UTC; runners are), and is refused. Set it in vci.toml
  (`[env] set = { TZ = "UTC" }`, as `vci init` writes): vci sets it on both sides;
- the directory listings match (what git ignores is left out of them since 2.0.3), and the test
  read no variable whose value differs (`HOME`, `CI`, `USER`, ...).

What is accepted under `any` without a same-platform check: platform-dependent code in the standard library and in
external modules (a module's `_linux.go` file, its `runtime.GOOS` switches, its imports on the other platform), and
behaviour that differs between machines without an input (the number of CPUs, data races that only show under
arm64's weaker memory model). Use `"exact"` (or `platform_overrides`) for packages where that matters.

## Quick start (Cargo)

Prerequisites: `git`, `cargo`/`rustc` (tested with 1.96.0), `ssh-keygen` (OpenSSH 8.1+). The project is a Cargo
workspace (or a single package) with a committed `Cargo.lock`; `project` is the directory holding the workspace's
`Cargo.toml` and `Cargo.lock`. The unit is a **cargo test target** of a workspace member:

| Test id | What `cargo test` runs |
|---|---|
| `<package dir>#lib` | the library's unit tests (`--lib`) |
| `<package dir>#doc` | the library's doctests (`--doc`), a unit of their own |
| `<package dir>#bin:<name>` | a binary's unit tests (`--bin <name>`) |
| `<package dir>#test:<name>` | an integration test file `tests/<name>.rs` (`--test <name>`) |
| `<package dir>#example:<name>`, `#bench:<name>` | examples/benches with `test = true` |

The package dir is relative to the repository root (`crates/vci-core#lib`; `.#lib` for a package at the root). The
units are exactly what `cargo test --workspace` runs: targets with `test = true` (doctests: `doctest = true`) whose
`required-features` are on by default.

```sh
cargo install --path crates/vci-cli
cd your-workspace                                  # a git repo with at least one commit
vci init --adapter cargo --key ~/.ssh/id_ed25519.pub   # writes vci.toml (adapter = "cargo") and allowed_signers
git add vci.toml .vci/allowed_signers .git-meta Cargo.lock && git commit -m "Enable vci"

vci run crates/b#test:b --key ~/.ssh/id_ed25519   # one unit; `vci run crates/b` = every unit of that package;
                                                   # no arguments = every unit
vci plan --base-ref origin/main                    # SKIP crates/b#test:b, RUN the rest
vci explain crates/b#test:b --base-ref origin/main
vci push
```

`vci run` builds and runs the units in three parts (`crates/vci-adapter/src/cargo/lane.rs`):

1. **A warm-up build**: `cargo test --locked --no-run --manifest-path <pkg>/Cargo.toml --message-format=json
   --target-dir <target>/vci` for each package with a requested unit, one package after another, each with cargo's
   full job parallelism. Each package is built alone so that its dependencies' features are unified as they are for
   its units (a build of several packages can turn on more features, and each unit's own build would then compile
   again). A failed warm-up does not stop the run: each unit's own build then compiles what it needs.
2. **The cargo lane**: one thread makes every cargo call of the run, in order (cargo locks the build directory). For
   each unit it runs the unit's own build, the unit alone:

   ```
   cargo test --locked --manifest-path crates/b/Cargo.toml --test b --no-run --message-format=json --target-dir <target>/vci
   ```

   After the warm-up this mostly finds everything fresh. The unit's inputs are derived from this build's messages,
   and the test executable it reports (the unit's package, `profile.test`, the unit's target kind and name) is the
   one that runs, so the artifacts analysed and the binary executed come from the same cargo invocation. `#doc` units
   run `cargo test --locked --manifest-path <pkg>/Cargo.toml --doc --message-format=json --target-dir <target>/vci`
   in the lane instead: doctests cannot be built without running them.
3. **The execution pool**: `VCI_CARGO_JOBS` threads (default: the number of CPUs) run the test executables as the
   lane hands them over, several at a time, each in its package directory, with a fresh empty `TMPDIR` and with what
   `cargo test` adds to a test's environment (below). A unit's output (its cargo calls, then `vci: (in <package dir>)
   <executable> (exit N)` and the test output) is printed as one block when the unit is done: blocks come in the
   order units finish, and nothing is shown while a test runs. A failing test executable counts as exit 101, the
   code `cargo test` exits with.

Once every test of the run has run, the units are analysed, in parallel, with run-wide caches (directory walks,
dep-info, source scans, manifest scans, registry and git source checks); a package directory shared by several units
is walked after all of their tests ran. A unit whose build fails, whose build reports no test executable for it, or
whose executable cannot be started is not attested (the reason says which); the other units go on.

What a test executable gets on top of the run's environment is what cargo adds (`fill_env` in cargo's
`core/compiler/compilation.rs`), compared with the environment a test sees under cargo 1.96's own `cargo test`
(Homebrew's and rustup's, on macOS; Linux and Windows are covered by unit tests only):

- `CARGO` (the cargo binary, as cargo reports it: `$CARGO`, or the toolchain's own cargo under rustup's proxy),
  `CARGO_MANIFEST_DIR`, `CARGO_MANIFEST_PATH`, and the package's `CARGO_PKG_NAME`, `CARGO_PKG_VERSION` (and its
  `_MAJOR`, `_MINOR`, `_PATCH`, `_PRE` parts), `CARGO_PKG_AUTHORS`, `CARGO_PKG_DESCRIPTION`, `CARGO_PKG_HOMEPAGE`,
  `CARGO_PKG_REPOSITORY`, `CARGO_PKG_LICENSE`, `CARGO_PKG_LICENSE_FILE`, `CARGO_PKG_RUST_VERSION`, `CARGO_PKG_README`;
- `CARGO_BIN_EXE_<name>` for each binary of the package (integration tests and benches only);
- `OUT_DIR` and the `cargo::rustc-env` variables of the package's build script;
- the library search path (`DYLD_FALLBACK_LIBRARY_PATH` on macOS, `LD_LIBRARY_PATH` on Linux, `PATH` on Windows):
  the build scripts' link directories inside `<target>/vci/debug`, then `<target>/vci/debug`, its `deps`, and the
  sysroot's `lib/rustlib/<host>/lib`, then the variable's existing value (macOS's defaults when it had none);
- the `[env]` table of the cargo configuration (`force` and `relative` as cargo reads them);
- under rustup's proxy, what the proxy sets for cargo: `CARGO_HOME`, `RUSTUP_HOME`, `RUSTUP_TOOLCHAIN`,
  `RUSTUP_TOOLCHAIN_SOURCE`, `RUST_RECURSION_COUNT`, and `<sysroot>/lib` in front of the library search path.

`CARGO_CRATE_NAME` and `CARGO_TARGET_TMPDIR` are set at compile time only; `cargo test` does not give them to the test
process, so vci does not either.

**Measured** on vex (a workspace of 26 members, 242 units, 955 packages) on a 14-CPU Mac, 2026-10-16, with the
compiler cache (sccache) warm. All 242 units in one `vci run`: 1304 s with nothing built yet (the 26 warm-up builds
took 684 s of that; the units' own builds, the tests, the analysis and the signing the remaining 10 minutes), and
653 s with the dependencies already in `target/vci`. The units' own builds after the warm-up were 247 cargo steps
totalling 218 s (median 0.5 s), 36 of which compiled something again (a build script that hashes a directory it
rewrites). `cargo nextest run --workspace --exclude vex-jj` on the same machine, with the same compiler cache: 440 s
(83 s of compilation, 254 s of tests). Six units alone: 39.6 s against 109.4 s for vci 1.7.1 with the dependencies
built (182.0 s cold), both attesting the same three with byte-identical attestations. What the 242-unit run attested
with `ignore_taints = ["*"]`: 172 units (91 of them through a waived `cargo:undeclared-reads`; the 72 units of
the package whose build script embeds a prebuilt UI bundle needed that bundle's path ignored in `[env]`, else the
script rebuilt the bundle during the run and changed its own inputs), with 64 refused for having no tests (23 doctest
units, 23 binaries, 12 integration tests, 6 libraries) and 6 failing on that machine. Before 1.8.0 the same workspace
attested 13 of 242: integration tests of packages with a binary (107 units) were refused for a missing dep-info
file, every unit building jj-lib for a glob pattern taken as a path, and every vex-cli unit for a file reached
through a symlinked directory (`jj/cli/docs -> ../docs`), which 1.8.0 records at its real path.

A `$CARGO_HOME` inside the repository (CI mounting `.cargo-home/` under the checkout) is not part of it: the
registry crates and git checkouts there are external packages, verified against Cargo.lock, never walked or
cleaned, and left out of the pre-run snapshot (since 1.8.1).

`--manifest-path` selects the package the way `-p <name>` would (package names can be ambiguous; the path cannot). vci
builds into `<target dir>/vci`, which only ever sees builds made with vci's environment policy, and **rebuilds the
repository's crates in every `vci run`** (`cargo clean -p <every workspace member>` there first; a crate of the
repository found reused later, such as a path dependency outside the workspace, is cleaned and its unit run again):
cargo decides freshness by modification times and by what build scripts declare, vci by content, so a file restored with
an older mtime (`cp -p`, `tar`, `rsync -t`), a build script reading a file or a variable it does not declare, or a proc
macro reading a variable, would otherwise be attested against a stale build. External crates stay cached. `vci ci` runs
every remaining unit the same way (warm-up, lane and pool, without the clean and without analysis), so each unit is
still built alone, with the features the attestation was made with (Cargo resolves features per selected package); it
exits non-zero if any fails. If it cannot set that up (the toolchain probe, `cargo metadata` or `Cargo.lock` fails), it
runs each unit with its own `cargo test --locked --manifest-path <pkg>/Cargo.toml <selector> --target-dir <target>/vci`,
one at a time, as before. **An attestation vouches for the unit run on its own**: a plain `cargo test --workspace` can
unify features differently. `cargo test` also compiles examples that are not test targets; the warm-up compiles those of
the packages it builds, but not of a package with no unit left to run, and a failed warm-up does not fail `vci ci` (the
example workflow keeps a `cargo build --examples` step). CI example:
[`examples/github-actions-cargo.yml`](../examples/github-actions-cargo.yml). Findings behind this design:
[`docs/spike-cargo.md`](spike-cargo.md).

### What the cargo adapter can and cannot see (read this)

Rust has no hook for what a test reads at run time. The cargo adapter therefore uses a **conservative rule** instead of
observed reads: every file (and every directory listing) in the package directory of the unit's package **and of every
crate of the repository the unit builds** is an input, `.gitignore`d files included (they are not in a fresh checkout,
so a unit whose package directory holds some will run in CI; `vci run` warns). The target dir and the repository's
`.git` and `.vci/out` are not inputs and are left out of their parent's listing (so a package at the repository root
matches a fresh checkout without `target/`); a symlinked directory is walked at its target (inside the repository; one
leading outside refuses the unit); another repository (a `.git` directory) inside a package directory refuses it. A
package at the repository root has every file of the repository below it as input, other packages' included: any
change runs its units (prefer a virtual workspace manifest at the root). **A test that reads files elsewhere in the
repository must declare them** in `vci.toml`:

```toml
[[inputs]]
match = ["crates/b#test:*"]       # unit ids, relative to the project dir (globs)
extra = ["testdata/**", "shared/config.json"]   # files, relative to the project dir (globs)
```

vci looks for such reads in the source (string literals starting with `../` or `/` passed to file APIs, directly or
through a `const`/`static`/`let` binding; paths built from `CARGO_MANIFEST_DIR` with `concat!`/`format!`;
`CARGO_MANIFEST_DIR` combined with `parent()`) and refuses the unit when a path it finds is not a recorded input, but
that is a heuristic: a path built at run time is not seen. **Reads outside the repository cannot be declared**: a
literal one refuses the unit, one built at run time (`$HOME/...`, `std::env::temp_dir()` joined with a name the test
did not create) is not detected. **This guarantee is weaker than the Vitest, pytest and Go
adapters'**, which record what a test actually opened. Everything else the adapter cannot observe (child processes,
sockets, native code, enumerating the environment) is refused by static checks listed under
[When `vci run` refuses to attest](#when-vci-run-refuses-to-attest), which are heuristics too.

### Attesting on macOS, verifying on Linux (Cargo)

Under `platform = "any"` a unit attested on macOS arm64 is skipped on an ubuntu-latest x86_64 runner when:

- **rustc and cargo are identical**: `rustc -vV` release, commit hash and LLVM version, and `cargo -vV` release and
  commit hash. Use rustup on both sides with a pinned toolchain (`rust-toolchain.toml` with `channel = "1.96.0"` and
  `dtolnay/rust-toolchain` in CI). Homebrew's rustc is built against Homebrew's LLVM and can report another LLVM
  version than rustup's build of the same release (Homebrew's 1.96.0 here: LLVM 22.1.6; rustup's 1.95.0: LLVM
  22.1.2), in which case its attestations never match a rustup runner. vci probes the `rustc` next to the `cargo`
  it runs (`$RUSTC` if declared): with Homebrew's `cargo` first on PATH, `rust-toolchain.toml` is ignored, so put
  `~/.cargo/bin` first or set `VCI_CARGO=~/.cargo/bin/cargo`. Checked with rustup's 1.95.0 on macOS arm64 and in a
  `rust:1.95.0` Linux arm64 container: `rustc -vV` (commit `59807616e`, LLVM 22.1.2) and `cargo -vV` are identical, and
  the container, as a non-root user, skipped every attested unit without platform-specific code and ran the others;
- **every target-dependent `cfg` in the unit's repository code evaluates the same there**. vci records each `cfg(...)`,
  `cfg!(...)` and `cfg_attr(<pred>, ...)` predicate of the unit's repository sources and manifests
  (`[target.'cfg(windows)'.dependencies]`) that mentions the target (`unix`, `target_os`, `target_arch`,
  `target_feature`, ...), and the attesting host's `rustc --print cfg`. `vci plan` evaluates each predicate on both
  cfg sets, other atoms (`feature = "x"`, `test`) being the same on both sides: `cfg(unix)` holds on both macOS and
  Linux, so vci's own crates are accepted; `cfg(target_os = "linux")` does not, so the unit runs. A predicate vci
  cannot parse (a macro-built `cfg($meta)`), a runtime check (`std::env::consts::OS`), a build script reading
  `TARGET`/`CARGO_CFG_*`, or a `[target.<triple>]` table pins the unit to the attesting OS and architecture
  (`platformSpecific`);
- **the repository's cargo config applies the same way**: a `[target.'cfg(..)']` table is recorded like a `cfg` in the
  code (a table for `target_os = "macos"` makes the unit run on Linux), a `[target.<triple>]` table pins the unit to
  the attesting OS and architecture, and the flags the build uses (`RUSTFLAGS`, else the matching target tables, else
  `build.rustflags`) are applied to the `rustc --print cfg` probe on both sides;
- **no runtime platform constant**: code of the unit's repository crates (tests, build scripts, proc macros, generated
  `OUT_DIR` code) that uses `std::env::consts` (`OS`, `ARCH`, `FAMILY`, `DLL_PREFIX`, `DLL_SUFFIX`, `DLL_EXTENSION`,
  `EXE_SUFFIX`, `EXE_EXTENSION`), or a floating-point function std takes from the platform's C math library (`sin`,
  `cos`, `tan`, `exp`, `ln`, `log2`, `log10`, `powf`, `powi`, `cbrt`, `hypot`, the hyperbolic and inverse functions),
  pins the unit to the attesting OS and architecture (`platformSpecific`); a build script that emits a custom cfg
  after checking `consts::OS` is pinned the same way;
- **file names match in letter case**: macOS's default filesystem ignores case, Linux's does not. A path literal whose
  case differs from the file on disk (`"tests/Data/B.json"` for `tests/data/b.json`) refuses the unit; a path built at
  run time with the wrong case is not detected;
- **the same privileges**: the tests run as root on one side only (a GitHub `container:` job) is a toolchain
  difference (`superuser`), for every adapter, unless the base branch sets `policy.allow_superuser_mismatch = true`
  (see [`vci.toml`](#vcitoml));
- the environment matches (`RUSTFLAGS`, `CARGO_PROFILE_*`, the C toolchain variables and the other built-in hash
  variables are hashed when present, other `RUST*`/`CARGO*` variables are removed unless listed; see docs/ENV.md) and no input is missing in the checkout (`.DS_Store` in a package directory breaks that).

Accepted under `any` without a check: platform-dependent code **outside the repository** (a crate from crates.io with
`cfg(target_os)` code or target-specific dependencies, its `consts::OS` checks and float math), the C compiler and
system libraries used by build scripts of external crates, the platform's C math library behind the float functions of
external crates, and behaviour that differs without an input (the number of CPUs, the kernel, time). Use `"exact"` (or
`platform_overrides`) where that matters.

## Quick start (Rails)

Prerequisites: `git`, `ssh-keygen` (OpenSSH 8.1+), a Rust toolchain, and the project's Ruby with its bundle installed
(tested with Ruby 3.4.9 through [mise](https://mise.jdx.dev/), Bundler 4.0.9, Rails 8.1.3.1, Minitest 6.0.6, SQLite
through the `sqlite3` gem 2.9.6). The project is a Rails application (`project` is the directory holding `Gemfile` and
`bin/rails`); the unit is a **Minitest test file**, the files `bin/rails test` runs by default (`test/**/*_test.rb`
without `test/system`, `test/dummy` and `test/fixtures`), or an **RSpec spec file** (see
[Quick start (RSpec)](#quick-start-rspec)). Test ids are repo-relative paths.

```sh
cargo install --path crates/vci-cli            # the collector (ruby/vci-collector) is found in this checkout,
                                               # or set VCI_RUBY_COLLECTOR=/path/to/ruby/vci-collector
cd your-app                                    # a git repo with at least one commit and an origin remote
bundle lock --add-platform x86_64-linux        # so the CI runner can install the same bundle
vci init --adapter rails --key ~/.ssh/id_ed25519.pub   # writes vci.toml (adapter = "rails"), allowed_signers, .git-meta
git add vci.toml .vci/allowed_signers .git-meta Gemfile.lock && git commit -m "Enable vci"
# .git-meta is written only when the repository has an origin remote (or with --meta-url <url>); without one,
# leave it out of `git add`. The trust root is read from the base branch: push or merge this commit to main first.

vci run test/models/b_test.rb --key ~/.ssh/id_ed25519   # collect, sign, store (several files: one boot)
vci plan --base-ref origin/main                          # SKIP test/models/b_test.rb, RUN the rest
vci push
```

`vci run` (and `vci ci --key`) of several files starts **one process per runner**, as `bin/rails test` does, with
the collector in batch mode (vci 2.0): it boots the application once, then forks one process per file, one at a time
(the files of a project share the test database), each of which runs that file alone. One file, or
`VCI_RAILS_PER_FILE=1` in vci's environment, runs one process per file from the start:

```
RUBYOPT=-r<abs>/ruby/vci-collector/vci_collector.rb VCI_RAILS_MODE=collect VCI_OUT=<fresh dir> \
  TMPDIR=<fresh dir> RAILS_ENV=test PARALLEL_WORKERS=1 DISABLE_SPRING=1 \
  DISABLE_BOOTSNAP=1 BUNDLE_GEMFILE=<project>/Gemfile ruby bin/rails test test/models/b_test.rb --seed 0
# several files: VCI_RAILS_BATCH=<list of their test ids> ... ruby bin/rails test <files> --seed 0
```

In batch mode the process waits until the test runner asks for the first test file (Rails' `Runner.load_tests`,
RSpec's `load_spec_files`), loads none of them, and forks: once per group of files whose first statement requires the
same helper (`require "test_helper"`, `require "rails_helper"`), a process that requires it (the boot), and from it
one process per file, which skips the runner's requests for the other files, loads its own, runs its tests and writes
its output as a one-file run does. Each file's inputs, result and exit status are therefore those of a run of that
file on its own, with the boot observed once: nothing one file's code defines, patches, caches or loads reaches
another file's process, and what a file's process leaves in vci's temp dir is removed before the next one starts. A
file whose first statement is not such a require boots in its own process. What the batch cannot run this way (a helper
that fails in the boot, a process that writes no output, a runner whose loader vci does not know) runs again one
process per file, and `vci run` says so. Since 2.1.5 so does a file whose process fails in a slot (below): an earlier
file of the slot may have left rows its tests collide with, as in a Rails worker, so it runs again on its own from a
fresh boot and database, and the retry's result is the file's (a failure on its own fails the run as before). Details
and measurements: [`docs/spike-rails.md`](spike-rails.md) ("Batch mode").

**Slots (vci 2.1).** When the project runs its tests in Rails' parallel worker processes (`parallelize` in
`test_helper.rb`, with processes, as `rails new` writes it), a group's files run W at a time: W is `VCI_RAILS_JOBS`,
else `PARALLEL_WORKERS` above 1 (in vci's environment; the test processes still get 1), else `VCI_JOBS` or the
number of CPUs, at most as many as `parallelize(workers: n)` asks for, and at most one per piece of work (a file, or
each shard of a file that runs as shards; before 2.7.34, one per file: a job with 8 files, four of them 3 to 5 shards
each, ran its 20 pieces on 8 slots). `PARALLEL_WORKERS=1`
in vci's environment or `parallelize(workers: 1)` turns Rails' workers off, and the slots with them. A group whose
files' first statement is not a require of a shared helper has no boot and runs one file at a time. After the boot, vci forks one process per slot and sets it up exactly as Rails
sets up a parallel worker: Rails' before-fork hooks once, then in each slot `parallel_worker_id = i` and every
after-fork hook (Rails' own creates and loads the database `<database>_<i>`, as `bin/rails test` does with workers;
`parallelize_setup` blocks; Oaken's seed load). Each slot then forks one process per file, as above, against its own
database, which a file's process does not seed again (Minitest's executor answers `should_parallelize?` as in a
worker), and runs `parallelize_teardown` at its end. Files share a slot's database with the files the slot ran
before them, as tests share a worker's: what the database holds is not an input either way. `VCI_RAILS_JOBS` set to
a number applies to any project (`1`: one file at a time, as in vci 2.0); without `parallelize` and without it, a
batch runs one file at a time. RSpec has no parallel workers: slots there share the test database (set
`VCI_RAILS_JOBS` only if your specs can share it). Details: [`docs/spike-rails.md`](spike-rails.md) ("Slots").

Autoload lookups (since 2.6, opt-in): with `rails_autoload_lookups = true` in `[policy]` (or a project's), a directory Zeitwerk lists only to set up autoloads (never to eager load) is not an input as a listing. vci records instead the constant names the test's process looked up without loading them: a miss (`const_missing`, which a plain reference, `const_get`, `constantize` and `safe_constantize` reach), and `const_defined?` answering false, or true for an autoload not loaded yet. A unit then runs again only when one of its autoload directories gains, loses or renames a child whose name matches one of those names (`html_parser.rb` matches `HTMLParser`; names compare without underscores or case, and in any autoload directory, whatever namespace asked). A file added to an autoload directory (by the change, or on the base branch since the attestation) otherwise runs every test that booted the application again. A namespace whose constants are enumerated (`Module#constants`) keeps its directories' listings. Ruby answers `defined?(Constant)` without a method vci can hook, so (since 2.6.1) the constant paths after `defined?` in every repository Ruby file the test loaded are names it looked up too. What remains unseen is a gem's own code asking `defined?` about one of the application's constants: a test may then pass without having seen a constant a new file defines. The base commit's policy must set it for `vci plan` to accept such an attestation; the collector records lookups when the policy `vci run` or `vci ci` reads sets it. Since 2.7.36 `rails_inputs = "loose"` (the default) records lookups too and leaves the records out of the manifest, so the lookups no longer decide anything there: with loose inputs, a new file in an autoload directory runs nothing again (see [Boot-time files are not inputs](#boot-time-files-are-not-inputs-rails_inputs-since-2736)); this policy matters with `rails_inputs = "strict"`.

Long files run as shards (since 2.3): when slots run a Minitest file whose last attested run took at least twice
`VCI_RAILS_SHARD_SECONDS` (default 30; `0` turns it off), the file runs as `ceil(duration / that)` processes, at most
one per slot, each forked as a file's process is and running a share of the file's test methods (of each class,
every k-th method of its sorted list, so each method runs once between them), as Rails' parallel workers split
tests by method. The file is attested from its shards together: every shard's inputs, one result (passed only when
every shard passed). A shard that failed, or did not run, makes the file run again whole on its own.

**Shared output (vci 2.1).** Most of what a file's process records is its boot's (on vex-api about 14,400 of 14,500
lines). The boot (or each slot, after its setup) writes those lines once, before any file's process forks from it;
each file's process then writes only the lines that are not among them, and names the shared lines it does not have
(a path it wrote that the boot found absent, an environment variable read from another place too). vci reads the two
together: the same lines a file's process writes when nothing is shared, so the attestations are the same.
`VCI_RAILS_SHARED_OUTPUT=0` (in vci's environment) makes each file's process write all of its output. Details:
[`docs/spike-rails.md`](spike-rails.md) ("Shared output").

**What a batch file's process costs (vci 2.11).** Five changes make a file's process cheaper without changing what
it records, except the first, which records more:

- *The routes are drawn in the boot.* A Rails application that does not eager-load (the test environment, unless
  `CI` turns `eager_load` on) draws its routes, and builds its router's tables, the first time a process needs them:
  every file's process that makes a request or uses a URL helper did it again. With `rails_inputs = "loose"` (the
  default), a batch's boot now draws them once, after the helper its files require and before any file's process
  forks (`vci: the batch drew the application's routes in its boot in N s ...`). What the draw reads and loads
  (`config/routes.rb` and the files it draws, which loose mode leaves out of every manifest anyway, and what they
  load: a route's constraint class, an engine) is recorded in the boot, so it is an input of every file of the
  group, as everything the boot loads is, including files that never use a route: a change to a constraint class
  runs all of them again, where before it ran the files that drew the routes. Every file still records what it
  loads, reads and looks up itself. A draw that raises in the boot sends the group's files to run one process per
  file. With `rails_inputs = "strict"`, where the routes files are inputs, vci does not ask for it (they would become
  inputs of every file); `VCI_RAILS_PRELOAD_ROUTES=0` in vci's environment turns it off.
- *A file's process makes only its own lines.* Before 2.11 each file's process made the lines of everything it had
  recorded, the boot's 14,000 included, and then split off the shared ones; it now makes the lines of what it
  recorded after the fork, on top of the shared lines, and drops the shared lines whose meaning what it did changed
  (a path it created that the boot found absent, a directory it wrote in whose absent paths the shared lines had
  folded into its listing: those come back as absent paths). The lines vci reads are the same: on vex-api's 907
  files the two were compared line for line in each file's process (`VCI_RAILS_OWN_OUTPUT=0` makes them all again
  and splits them, as before).
- *A gem's archive is read once per batch.* A gem file a test loads is compared with the gem's archive; the archive's
  index (each entry's SHA-256) is now kept under the run's output directory for the batch's other processes, instead
  of each file's process decompressing it again. What the bundle's gems are, and their directories, is worked out
  once in each slot instead of once per file (it loaded every gem's full gemspec).
- *The heap is collected before the files fork.* Each slot (or a group without slots) runs a full garbage
  collection, swept at once, before its files' processes fork, which otherwise swept the heap their parent left
  unswept, writing to pages they share with it.
- *vci reads the outputs on several threads* (one per CPU), and a file's process collects no garbage while it writes
  its output.

Measured on 13 and 14 November 2026 on vex's own Rails suite (`vex-api`, the 908 files of CI shard 2 of 2, SQLite,
12 slots and 12 workers, a local SQLite store), on a 14-core laptop that other jobs were also using, so each figure is
the median of four or five runs interleaved with the others: plain `bin/rails test` 30 s and 275 CPU-seconds; vci
2.10.3's `vci run` 83 s (its Ruby batch 69 s) and 680 CPU-seconds; vci 2.11.0 58 s (its batch 47 s) and 480
CPU-seconds. Per file's process: its output 0.20 s to 0.06 s; the routes 0.05 s on average to nothing (0.4 s once, in
the boot). vci reading the 908 outputs: 2.9 s to 0.3 s. Not measured: vex's 8-core CI runners, a plan, a push or the
git-meta store. What remains between vci and plain is the cost of a process per file: each loads the classes its
tests use on its own (about 66 files, 0.1 s), collects its garbage and copies the pages it writes (0.08 s of system
time), where a Rails worker pays that once for all of its files.

**Slot zygotes (vci 2.12, `rails_zygote`).** Most of what a file's process loads on its own after the fork, other
files' processes load too: on vex-api's shard of 908 files, half of their 56,711 loads were of 130 files (123 gem
files, from Action Pack, Action View, Action Mailer, Active Record's associations, and 7 application files: two
token models, a concern and four authentication services that the tests' common setup loads, loaded by 896 of the
908 files). With `rails_zygote` set to `"gems"` or `"common"` (it is off by default), a slot loads those once, in a
process between it and its files:

- each slot runs the batch's first files from its boot, as before, and each of those processes notes the Ruby files
  it loaded after the fork (`loads-<group>-<slot>.txt` in the run's output directory). The first files are spread over the
  batch (every n-th file), not its first directory. There are twice as many as the slots, 16 at least, and only in a
  batch that leaves each slot at least 20 files after them (264 files at 12 slots, 176 at 8): a smaller batch gets
  no zygote. A zygote's preload and garbage collection cost 0.7 to 1.7 s a slot on vex-api; with the earlier
  threshold (four times the samples) 100 files over 12 slots formed 11 zygotes of about 6 files each and used 4 to
  15% more CPU than without them in 8 of 8 interleaved sessions (median 70.2 against 67.1 CPU-seconds), and 200
  files used the same CPU (132 against 130). The break-even lies between those, and was not measured more finely;
- once that many have ended, each slot forks a *zygote*, which loads, in the order the files loaded them: the files
  of the bundle's gems (and Ruby's own library files) that at least a tenth of those files loaded; and with
  `rails_zygote = "common"` also the application's files that Rails' loaders autoload (outside `test/` and `spec/`)
  that at least 90% of them loaded, each by its constant, as a test autoloads it. It then writes the lines its files
  share (as the slot did) and collects its garbage, and runs the slot's remaining files, each forked from it;
- what the zygote loads is recorded in it before any file's process forks from it, as what the boot loads is: it is
  an input of every file forked from it, whether or not the file would have loaded it (a superset of what the file's
  own process recorded before). The files sampled only decide what is loaded, never what is recorded. A gem's files
  cost no precision: a gem is recorded by name and version, and the toolchain records the whole bundle, so a change
  to a gem already runs every file. Neither do the absent load-path candidates in `lib/` and `vendor/` that a gem
  file's own requires look for (`lib/active_record/associations/preloader.rb`), which a file that requires it records
  anyway. An application file under `"common"` does: a file that never loaded it runs again when it changes;
- a preload that raises, or takes longer than a minute, ends the zygote before it takes a file, and its slot runs its
  files as before (`vci: N slot zygote(s) failed, their slots ran their files as before: ...`). With `VCI_TIMING=1`
  vci says what the zygotes preloaded (`vci: 12 slot zygote(s) preloaded what 35 files of the batch loaded: up to 127
  gem or Ruby files and 7 application files (643 records, 511 in the repository outside gems), ...`: the 7 files and
  the absent load-path candidates above), and each file's CPU time (`vci: a file's process used 0.45
  CPU-s on average ...`).

`rails_zygote` is set in the project's table of `vci.toml` (or at the top in the single-project form): `"off"`, the
default, forks every file from its slot, as 2.11 did, and every file records exactly the inputs it recorded under
2.11; `"gems"` preloads gem and Ruby files only; `"common"` also the application files.

**What a zygote costs, and why it is off by default.** Under `"gems"` a file records as externals the gems its
zygote loaded that it never used itself: on 101 of vex-api's files, 75 gained `et-orbi 1.4.2`, `fugit 1.14.0` and
`raabro 1.5.0` and nothing else changed (on vex's full shard 806 of 907 input roots differed from 2.11.1's, against 60
between two 2.11.1 runs). That costs no precision (the bundle is part of the toolchain and `Gemfile.lock` an input
of every file, so a gem change already runs every file), but it is a change to what is attested. Each zygote is a
process of its own: on vex-api it dirtied about 150 MB, and the batch's peak resident memory (all processes, summed,
medians of six rounds) went from 4.74 GB with 2.11.1 to 6.55 GB with `"gems"` and 6.49 GB with `"common"` at 12
slots, 3.36 to 4.55 GB at 8 (28 processes became 40; the largest one stayed at about 650 to 680 MB). On a runner
short of memory, leave it off. And the saving was measured at 12 slots only: there `"gems"` used 0.93 of 2.11.1's
CPU time (paired over six interleaved rounds; 0.96 with a history of earlier runs), `"common"` 0.92, and the Ruby
batch took 0.90 of 2.11.1's time with `"common"` (medians 56.9 s against 67.4 s; 0.92 with a history, the pairs
ranging from 0.57 to 1.22). At 8 slots, as on vex's 8-core runners, `"gems"` was within noise of 2.11.1 (paired CPU
1.01, wall 1.08; medians 467 CPU-seconds and 81.1 s against 483 and 80.0 s) and `"common"` used 0.93 of its CPU and
0.94 of its wall time. Those 8-slot runs had the laptop's 14 cores, not an 8-core Linux runner. In the review's model
of vex's CI jobs (the Ruby batch is 23% of a vci job, and a zygote forms only in a third of them) neither setting
changes vex's runner time measurably (14.3 runner-hours a day either way): a zygote is a choice for suites whose
runs are mostly full.

Measured again after the review's fixes (14 November 2026, 22:49 to 23:02, vex-api's shard 2 of 2, 908
files, 12 slots, a local SQLite store, release builds, three lock sessions with the builds in a different order in
each, load average 9 to 67 on the 14-core laptop shared with other agents, so only comparisons within a session
hold). CPU is the user and system time of every process of the run. 2.11.1: 79.4, 76.0 and 99.9 s, 560, 544 and 575
CPU-seconds (its Ruby batch 66.3, 64.9 and 87.7 s). The new default (`"off"`): 70.1, 83.2 and 89.0 s, 551, 560 and
584 CPU-seconds (batch 59.4, 72.0 and 77.2 s): the same as 2.11.1 within the noise, as it should be. `"gems"`: 64.6,
70.3 and 79.9 s, 510, 516 and 556 CPU-seconds (batch 53.8, 59.1 and 67.2 s), 0.91 to 0.97 of 2.11.1's CPU in the
same session. Plain `bin/rails test`: 50.7 s and 336 CPU-seconds (one run). The input roots of the 907 attested files:
the default's differed from 2.11.1's in 60, exactly as many as between two 2.11.1 runs (random ids in absent
`public/` paths); `"gems"`' differed in 808. `VCI_RAILS_ZYGOTE` (`off`, `gems`, `common`) in vci's environment overrides it. It is not part of
`vci:config`: an attestation made with any setting is accepted with any other, as each records a superset of what
the file loaded. Diagnostic switches: `VCI_RAILS_ZYGOTE_HINTS` (a file of absolute paths, one a line: each zygote
forms at once and preloads those, classified as above) and `VCI_RAILS_ZYGOTE_SAMPLES` (how many files to wait for).

Measured and left out: leaving a file's process with `exit!` once its output is written, instead of Ruby's own exit
(finalizers; Ruby 3.4 does not free the heap at exit unless `RUBY_FREE_AT_EXIT` is set): over three interleaved
pairs on 303 of the shard's files a file's process used 0.62 CPU-seconds either way. Turning off the garbage
collector's full marks in a file's process (`VCI_RAILS_EXPERIMENT=nomajor`): with zygotes a file's process ran 0.1
of them on average, and its CPU time did not change (0.46 and 0.45 against 0.45 and 0.48).

Measured on 14 November 2026 on the same shard (908 files, 12 slots, a local SQLite store, release builds, runs of
each build interleaved) on the 14-core laptop while other agents' jobs kept its load average between 35 and 180, so
every figure is inflated against an idle machine and only the comparisons within a round hold. A file's process used
0.48 CPU-seconds on average with `"common"` (0.52, 0.45, 0.48, 0.48 and 0.48 in five rounds), 0.52 with `"gems"`
(0.61, 0.48, 0.47) and 0.57 with `"off"` (0.63, 0.53, 0.54); its top-level requires took 68 ms instead of 123 ms (20
of them instead of 29). The zygotes formed after 35 files and each preloaded 127 to 162 gem or Ruby files and, with
`"common"`, the 7 application files above, in 0.2 to 1.3 s (0.6 to 5.2 s with their shared output). The whole `vci
run`, against vci 2.11.1, from the review's six interleaved rounds per setting (each paired with 2.11.1 in the same
lock session, medians): `"common"` cut the Ruby batch by about 7 to 10% (56.9 s against 67.4 s; pairs 0.57 to 1.22,
median 0.90; 0.92 with a history of earlier runs, 0.93 at 8 slots) and the CPU by about 8% (paired 0.92); `"gems"` used
0.93 of 2.11.1's CPU. (The builder's last two rounds, 52 s against 66 and 67 s, were the best of a noisy series.)
Wall-time gains on vex's own runners are not measured. Precision, from each file's own loads with the zygote's 7 application files added, replayed
over the 30 most recent commits that touched vex-api: 1,207 file runs either way, none more; 84 more inputs in all
(0.09 a file). Not measured: vex's 8-core CI runners, a plan, a push or the git-meta store. What still separates a
file's process from a Rails worker's share of the work: the application files each loads on its own (about 30, most
of them used by few other files), the collector's hooks on every file operation of its tests, its own output (0.05 s,
where 2.11.1's took 0.10 s: what the zygote loaded is in the lines it shares, and its gem files are checked against
their archives once, in the zygote; of the rest, a third is folding absent paths into listings, with a `git
check-ignore` of its own), and the memory pages it copies from its slot (0.09 s of system time).

**Several files per process: `rails_worker_files` (since 2.12, opt-in, Minitest).** A trade of precision for speed,
off by default. With `rails_worker_files = K` above 1 (in the project's table, or `VCI_RAILS_WORKER_FILES=K` in
vci's environment, which overrides it; `1` is one process per file, as before), each slot of a Minitest batch forks
a *worker* that runs up to K test files one after the other, as a Rails parallel worker runs many, so what one file
autoloads is loaded once for the worker's files instead of once per file. An RSpec project ignores it.

```toml
[[projects]]
name = "api"
path = "api"
adapter = "rails"
rails_worker_files = 5   # default 1: one process per test file
```

*What a file records.* Each file's inputs are everything its worker observed from its fork to the end of that file:
the boot's and the slot's records, then every earlier file of the worker (its source, which the worker loaded, and
everything it loaded, read, listed, looked up in the environment or was tainted by: a child process or a socket in
one file taints every later file of its worker), then the file's own. A later file's result can depend on what an
earlier one left behind (a constant it autoloaded, a patch, a memoized read, a global): all of that came from what
the earlier file observed, which is recorded for the later file too, so its inputs remain a superset of what its
result depends on. The price is precision: a file runs again when anything an earlier file of its worker read
changes, or when one of those earlier files is changed, renamed or deleted. A file's output is written by a process
forked from the worker at the end of the file's tests, which ends as that file's own process would (Minitest's
`after_run` hooks, the `at_exit` handlers, its exit status); the worker goes on with the next file.

*Which files share a worker, and in what order.* The batch's files that do not run as shards, sorted by test id
(path), cut into runs of K; a worker runs its files in that order. The order is not recorded beside the inputs: it
follows from the earlier files' paths, which are inputs. A file attested after files A and B is skipped only while
A and B (and what they observed) are unchanged; a new file sorting between them does not make it run (its
attestation did not depend on the new file), and its next run records whatever then runs before it. Since vci runs
only the files a plan did not skip, workers are made of the files that run, so a file's inputs are those of the
last worker it ran in.

*Each file runs as its one-file run does.* Each file runs through `Minitest.run` with the batch's seed and that
file alone: fresh reporters, Minitest's own seeding, and only the test classes of the boot and of that file. A worker
gives the rest of its files back to the slots, to a fresh worker where they come first, when that would not hold: a
file an earlier file of the worker already loaded (its tests ran there), a file that requires a file of the batch an
earlier file loaded, a file that adds tests to a test class an earlier file defined. The database, fixtures and the
slot's temp directory are shared by a worker's files as by a slot's files with one process each (and by a Rails
worker's): what the database holds is not an input either way. On vex-api's shard, the 907 files had the same
results (state, tests, failures, skips) with K = 5 as with one process per file.

*Failures fail open.* A file that fails (its process exits non-zero) ends its worker: the files after it run in a
fresh worker, never in a process a failure went through, and the failed file runs again on its own, which gives its
result (`its process failed in slot 2, file 3 of its worker process (exit 1): it runs again on its own`). A worker
that crashes or is killed gives no result for the file it was running (it runs on its own) and gives the rest
back. `VCI_RAILS_FILE_TIMEOUT` holds for each file, counted from the end of the file before it in its worker. A test
that passes only after another file has run (it uses a constant that file autoloaded without requiring it) is
attested with that file among its inputs, as a Rails worker would pass it; run on its own, or in another worker, it
fails and runs again on its own.

*What it buys, and what it costs, on vex-api* (shard 2 of 2: 908 files, 12 slots, a local SQLite store; a 14-core
laptop that other agents' jobs loaded to a load average of 37 to 140 during these runs, so the figures are noisy;
user plus system CPU of all processes beside wall time, 2 to 4 runs each, interleaved):

| Run | wall (median) | Ruby batch | CPU-seconds | runs |
|---|---|---|---|---|
| plain `bin/rails test` (12 workers) | 111 s | | 397 | 3 |
| `vci run`, K = 1 (one process per file) | 129 s | 107 s | 587 | 4 |
| K = 5 | 101 s | 86 s | 478 | 4 |
| K = 20 | 167 s | 147 s | 538 | 3 |
| K = 75 | 134 s | 116 s | 541 | 3 |

In the four rounds where K = 1 and K = 5 ran one after the other, K = 5 took 0.68 to 1.03 of K = 1's CPU time
(median 0.82) and 0.61 to 0.95 of its wall time (median 0.72). On the same laptop with little else running, plain
took 30 s and 275 CPU-seconds and K = 1 58 s and 480 (2.11.0's measurements above); K = 5 was not measured there.

Precision, from those runs' attestations: for each of the last 30 commits that touched `vex-api` before vex
`739417357`, the paths that commit changed were changed in the working tree (a modified file modified, an added or
deleted file deleted or created) and `vci plan --project vex-api` counted the shard's files that would run. 9 of the
30 commits changed `db/schema.rb` or another input of every file: about 896 of 908 run at any K. For the other 21:

| K | files that run, all 21 commits | median per commit | most | against K = 1 |
|---|---|---|---|---|
| 1 | 663 | 18 | 114 | 1.0x |
| 5 | 1,355 | 44 | 232 | 2.0x |
| 20 | 2,813 | 101 | 474 | 4.2x |
| 75 | 6,389 | 315 | 701 | 9.6x |

A file's manifest grew from 539 inputs on average (K = 1) to 574 (K = 5), 670 (K = 20) and 927 (K = 75). Above
K = 5 vci got slower again on vex-api (more CPU than K = 5, more wall time than K = 1): a file's output holds everything its worker observed, so it takes
longer to write the later a file comes in its worker (0.10 s at K = 5, 0.20 s at K = 20 and 75), and a worker of 20
or 75 consecutive files holds the slow ones of one directory together, so its slot ends last.

For vex, K = 5 is a fair trade and nothing above it is. A commit that runs everything (9 in 30) costs about a fifth
less CPU and finishes its batch about a quarter sooner; a typical commit runs about twice as many files again (44
instead of 18, a few seconds across 12 slots); over the 30 commits, files run times CPU per file comes to about 12%
less than with K = 1 (a rough estimate: the CPU per file is a full run's divided by its files). Whether that is worth
a plan that names twice as many files to run is the project's choice. The mode suits a suite where many changes run
most files anyway and a file's own process is a large share of its cost (short files that autoload much of the
application); it does not suit one whose pull requests mostly run a few files and whose files are slow, where
vci's per-file precision is what saves the time. Not measured: vex's 8-core CI runners, K between 5 and 20, and
precision on a store built up by partial runs (each figure here starts from one full run's attestations; a partial
run's workers group the files that run, which may come from unrelated directories, so a file's inputs after it can
be wider than here).

**Zygotes and workers together.** The two settings combine: a slot's zygote forms as above and then forks the slot's
workers instead of its files' processes, so a worker's files find what the zygote preloaded and record it as inputs,
as a file's own process does. The zygote is planned from what the first file of each of the first workers loaded
after the fork: a later file of a worker loads nothing an earlier one already loaded, so its loads would understate
what a file loads on its own (with every worker file noting, `"common"` preloaded none of vex-api's 7 application
files on a sample of 100 of its files at K = 3; with only the first, all 7). The figures above for K = 5 were measured
against one process per file *without* zygotes. With zygotes, over six interleaved rounds on 14 November (vex-api's
shard 2 of 2, 908 files, 12 slots, a local SQLite store, release builds, each round paired with 2.11.1 in the same
lock session): K = 5 with `"gems"` used 444 CPU-seconds and with `"common"` 447, against 496 for `"gems"` with one
process per file and 538 for 2.11.1; paired with 2.11.1, 0.84 and 0.82 of its CPU against 0.93 for `"gems"` alone
(0.43 CPU-seconds a file against 0.49). So a worker still saves about a tenth of the CPU on top of the zygote. Its
batch ends later, by about 10 s (67.2 s against 56.9 s for `"gems"` alone, medians of different sessions; 0.97 of
2.11.1's in the same session), because its runs of five sorted files leave some slots 14 to 17 s behind the others.
(A first measurement of two runs each said K = 5 saved no CPU with zygotes and ended 20 to 60 s later; six rounds did
not reproduce that.) `rails_worker_files` stays 1 by default for its precision, which is the reason: about twice as
many files run again on a typical commit. In the review's model of vex's CI jobs, K = 5 raises runner time on a suite
shaped like vex's (15.8 runner-hours a day with `"gems"`, 15.1 with `"common"`, against 14.3 without workers; 14.1
with workers and no zygote, a figure that rests on a heavily loaded laptop's CPU ratio of 0.72), because most of
vex's jobs run few files and those then run about twice as many.

The collector (`ruby/vci-collector/vci_collector.rb`, plain Ruby, nothing is installed into your project) is loaded
through `RUBYOPT` before `bin/rails`, Bundler and Rails. It sets these run conditions:

- **the database is the test engine's**: vci does not manage it. It uses the databases `config/database.yml`
  configures for the test environment as they are (`db/test.sqlite3`, Rails 8's `storage/test.sqlite3`, a MySQL or
  PostgreSQL server). Rails gives each test its starting state the way it does in a plain `bin/rails test`:
  `rails/test_help`'s `maintain_test_schema!` loads the schema when it is not current (on a fresh checkout it creates
  the database through `bin/rails db:test:prepare`, a child process of Active Record's that vci does not refuse), then
  fixtures and transactional tests. What the database holds is **not an input** (see
  [vci does not manage the database](#vci-does-not-manage-the-database-read-this));
- **one process**: `PARALLEL_WORKERS=1` (Rails' `parallelize` then runs in-process; a fork is refused), no Spring, no
  Bootsnap caches (`DISABLE_BOOTSNAP=1`, which `bootsnap/setup` honours; a compile or load-path cache still in use,
  such as one an explicit `Bootsnap.setup(...)` in `config/boot.rb` installs whatever the variable says, is refused);
- **a fixed Minitest seed** (`--seed 0`): the order of the tests in the file and `rand` (Minitest seeds it) are the
  same where the file was attested and in CI. (A test that passes only in some orders passes in neither or both.)
- **a fresh local secret**: the development/test `secret_key_base` Rails would keep in `tmp/local_secret.txt` is
  generated in memory for each process, as on a fresh checkout, so its random content is not an input.

`vci ci` runs the remaining files of a project the engine's own way, in **one process per runner**
(`bin/rails test <files> --seed 0`, `rspec --options .rspec <files>`; `VCI_RAILS_MODE=plain`: the same run conditions,
nothing recorded), and exits non-zero if any fails. **An attestation vouches for the file's result with the inputs
recorded for it**, as a run of that file on its own gives them (in batch mode too); what the database holds is not an
input (one file's leftovers there can reach the next file, as with one process per file). CI example:
[`examples/github-actions-rails.yml`](../examples/github-actions-rails.yml). Findings behind this design:
[`docs/spike-rails.md`](spike-rails.md).

### What the Rails adapter records

Ruby has no audit hook. The collector wraps the Ruby entry points instead (`File`, `FileTest`, `IO`, `Dir`
including `Dir.open`, `File::Stat`, `Pathname` through them, `Kernel#open`/`require`/`load`/`test` and their
`Kernel.require`/`Kernel.load` copies, which every plain `require` goes through under Bundler on Ruby 3.4, `ENV`,
`Process`, sockets), and records per file. Libraries with C entry points it must hook (`PTY`, `Fiddle`, FFI, SQLite,
database clients, Nokogiri, `Zlib`, Prism's `parse_file`/`lex_file`/... and `RubyVM::InstructionSequence.compile_file`,
which read a source file in C) are hooked when their constants are defined, however they were loaded; one loaded but
never hooked refuses the file (`vci:not-hooked:`).

Paths under the fresh temp dirs vci gives the process are not inputs. The collector fixes them when it loads: a test
that sets `ENV["TMPDIR"]` (to `/tmp`, `HOME`, `/`) moves its own temp files, not what the collector ignores, so its
reads there are still recorded (outside the repository: refused). This and every other exemption (Ruby's own library
directories, the zone database, vci's collector directory) holds for where a path really leads, not how it is spelt:
a path outside the repository is resolved when it is used (a symlink may be gone when the process exits), so a read
through a symlink there into the repository is a read of that repository file, and one leading anywhere else is a
read outside the repository (refused). File names are taken as Ruby's `File`, `Dir` and `IO` entry points take them:
`File.read("~note.txt")` and `File.open("|x")` open files of those names in the working directory (only `Kernel#open`
and `IO.read`/`readlines`/`foreach`/`write` called on `IO` run a command for `"|cmd"`, which is refused); a name the
collector cannot resolve refuses the file (`vci:unresolvable-path:`). `/etc/resolv.conf`, read by Ruby's `resolv` while
it loads (`require "net/http"` does that), is not an input; any other read of it is.

- **code**: every Ruby file compiled from disk (`require`, `require_relative`, `load`, `autoload`, Zeitwerk), and for
  every `require` of a feature name, each repository `$LOAD_PATH` entry Ruby searched before the one that held it
  (`<entry>/<feature>.rb`, `.so`, `.bundle` as absent), so a file that would shadow it invalidates; a failed `require`
  (an optional dependency, `Bundler.require` of a gem with no file of its name) records every candidate as absent;
- **Zeitwerk**: the listing of every autoload directory it scans (`app/models`, `lib`, ... and namespaces as they
  load). A new file in `app/models` therefore runs every test that boots Rails: whether a new constant changes
  resolution is decided by Zeitwerk at run time, and vci does not model it. With `rails_inputs = "loose"` (the
  default since 2.7.36, below) the collector records autoload lookups instead and leaves them out: a new file there
  runs nothing again;
- **files**: every read, existence or type check (absent paths as probes), glob (the listing of every directory the
  pattern reads, and every literal path it checks) and directory listing: `config/database.yml`, initializers, locale
  files, view templates (read when rendered), `test/fixtures` (`fixtures :all` lists the directory and loads every
  `.yml`), files a test picks at run time, `db/schema.rb`. Reading a file after the same process created it (or
  truncated it, or renamed its own file onto it) is not an input; reading or checking it before that is (see the
  writes rule below); deleting, renaming or `chmod`-ing a file records that it existed, and creating one records
  its directory;
- **gems**: every gem of the bundle whose files the test loaded or read, as `name` + `version` (a git source: its
  locked revision too). When the file is attested, each such gem's archive in the RubyGems cache must have the sha256
  `Gemfile.lock` records (`CHECKSUMS`), and every file of the gem the test used must be the archive's copy (a
  hot-patched installed gem refuses the file; a gem without its cached `.gem` is refused as unverifiable). The
  toolchain records the whole resolved bundle (`name==version`);
- **environment**: every variable read through `ENV` (`[]`, `fetch`, `key?`, `values_at`, ...), and always `TZ`,
  `RUBYLIB`, `RUBY_*` variables Ruby reads at startup and `RUBYGEMS_GEMDEPS`. Reads that RubyGems and Bundler make of
  their own variables (`HOME`, `PATH`, `GEM_*`, `BUNDLE_*`, ...) while they set up the bundle are not inputs: their
  outcome, the bundle, is.

Global inputs of every file: the project's settings in `vci.toml` (the `vci:config` external, 2.7.0); in the project dir `Gemfile`, `Gemfile.lock` (or `gems.rb`/`gems.locked`),
`config/application.rb`, `config/boot.rb`, `config/environment.rb`, `config/environments/test.rb`, `config.ru`,
`bin/rails`, `test/test_helper.rb` and `Rakefile`; and `.ruby-version`, `.tool-versions`, `mise.toml` (and its
variants) from the project dir up to the repository root. Missing ones are recorded as absent. **Any `Gemfile.lock`
change runs everything.** With `rails_inputs = "loose"` (the default since 2.7.36) the boot files among them
(`config/application.rb`, `config/boot.rb`, `config/environment.rb`, `config/environments/test.rb`, `config.ru`) are
not global inputs.

### Boot-time files are not inputs (`rails_inputs`, since 2.7.36)

Rails reads its routes, initializers, environment files, migrations and translations while it boots, and Zeitwerk
lists every autoload directory. Recorded, each of them is an input of every test file of the project, so a pull
request that adds a route, an initializer or a model file ran the whole suite again. Since 2.7.36 a Rails project
(Minitest and RSpec alike) leaves them out of its manifests by default:

```toml
adapter = "rails"
rails_inputs = "loose"                        # the default; "strict": every file a test's process read is an input
ignore_inputs = ["config/credentials/**"]     # more globs, relative to the project dir (in either mode)
```

In `[[projects]]` both go in the project's own table, next to `adapter` and `runner`. In loose mode these are never
inputs (globs relative to the Rails root; `dir/**` covers the directory's listing too):

| Glob | What |
| --- | --- |
| `config/application.rb`, `config/boot.rb`, `config/environment.rb` | the boot files |
| `config/environments/**` | per-environment settings (`test.rb`) |
| `config/initializers/**` | initializers |
| `config/routes.rb`, `config/routes/**` | routes (and `draw`n route files) |
| `config/locales/**` | translations |
| `config/puma.rb`, `config/spring.rb`, `config.ru` | server and preloader configuration |
| `db/migrate/**` | migrations (the schema they produce, `db/schema.rb`/`db/structure.sql`, stays an input) |
| `.vci-autoload` | the autoload lookup records (`<dir>/.vci-autoload`, `.vci-autoload/<name>`): in loose mode the collector records lookups instead of autoload directory listings, as `policy.rails_autoload_lookups` does, and leaves them out, so a file added to `app/models` (or any autoload directory) runs nothing again |

What stays an input: `Gemfile`, `Gemfile.lock` and the gems (a gem change runs everything), `db/schema.rb` and
`db/structure.sql`, `config/database.yml`, `test/test_helper.rb`, `test/support/**`, `spec/*_helper.rb`,
`spec/support/**`, the Ruby version files, and every file the test's process read that is not in the list: models,
services, controllers, views, fixtures, the test file itself. `ignore_inputs` adds to the list (in strict mode it is
the whole list); `.vci-autoload` in it leaves out the lookup records in strict mode too.

**The trade-off, plainly:** a change to a boot file no longer runs any test again on a pull request. A test whose
outcome depends on a route, an initializer, a migration, a translation or which constants exist can pass on the pull
request's branch with a skip it should not have had. A run that skips nothing catches it: the default branch's
(`policy.no_skip_refs` covers it in the `vci init` template), whose full run then attests every unit again. Set
`rails_inputs = "strict"` where that is not acceptable.

The filter is applied when a unit is recorded: a loose attestation's manifests simply do not contain those paths, and
its predicate says so (`railsInputs`, `"loose"` or `"strict"`, and `ignoredInputs`, the globs left out). `vci plan`
re-checks what an attestation records, as always, and leaves the base vci.toml's list out of the current global inputs
only for an attestation that records `railsInputs`. An attestation made before 2.7.36 records every input: it stays
usable (loose mode's default settings do not change the `vci:config` external) and keeps running again on a change
to a boot file until the unit is attested in loose mode, which the default branch's first full run after the upgrade
does. `rails_inputs = "strict"` or any `ignore_inputs` is part of `vci:config`, so an attestation made in the other mode
or with another list is not accepted. `vci run` says once per project what it left out (`vci: rails inputs are loose:
N boot-time files are not inputs (config/routes.rb, ...); set rails_inputs = "strict" to record them`), and
`vci explain` prints the base vci.toml's mode and list, and the mode each candidate was recorded with.

Toolchain: Ruby's version and patchlevel (`3.4.9p82`) and engine, Rails (`Rails::VERSION`, or the bundle's `railties`
for a test file that never loads Rails, such as a Minitest file under `test/lib` that requires only `minitest` and
plain Ruby, or a spec that loads only `spec_helper`: both runners report what the probe reports), Bundler and Minitest
versions, the SQLite library the `sqlite3` gem loaded, libyaml, the time zone data (the
`tzinfo-data` gem, or the system zoneinfo directory and its version), the default external/internal encodings, the
collector's version (`vci_collector.rb`'s `VERSION`, bumped whenever what it records or refuses changes, so CI must run
the same collector: pin the action or the vci checkout to the commit you attest with; vci 1.4.0 ships 0.5.0), the
database adapters of the test environment (`rubyDb`: the adapter names of Active Record's test configurations,
`DATABASE_URL` included, such as `sqlite3`, `mysql2`, `trilogy` or `postgresql`; sorted and joined with `;` for
several, such as `postgresql;sqlite3`; compared exactly, as a test that passes on SQLite may fail on MySQL; no server
version), the full bundle, and whether the tests ran as root (unless `policy.allow_superuser_mismatch`); OS/arch per
`policy.platform`. Under `policy.libraries = "any"` the versions of the SQLite library, libyaml and the
time zone data are not compared (whether each is loaded still is).

vci reads this toolchain without booting the application, in `vci plan` and in what `vci run` records alike: one
Ruby process sets up the bundle (Bundler fails there, as every test process would, when the bundle is not installed),
loads YAML and TZInfo as every booted Rails application does, `sqlite3` when `Bundler.require(*Rails.groups)` would
require it, sets both default encodings to UTF-8 as Rails' `config.encoding` does, and reads the test environment's
database adapters from `config/database.yml` as Rails reads it (ERB, `shared`, `DATABASE_URL`). Only when that file's
ERB needs the application (`Rails.root`, credentials) is the application booted for it. `vci run` also boots the
application once and refuses to attest when it does not boot (a native extension of the bundle that fails to load),
when the booted application reports anything else (a custom `config.encoding`, a gem that loads `sqlite3` itself), or
when the boot finds a reason the application cannot be attested. `vci plan` does not: it compares the toolchain read
without booting with what the attestation recorded, and boots the application only for the native libraries an
attestation records (once per project, and only when a candidate attestation lists one: see "Native libraries" below).
The trade-off: an application that cannot boot where the plan runs, for a reason outside its recorded inputs and
toolchain (a corrupt native extension of an unchanged gem version, a system library removed from the runner), is not
detected by the plan, which skips what was attested. The attested run booted it, and CI's own full runs (on
`policy.no_skip_refs`) still boot it.

Test results: a file is attested only when the process exits 0 and every test passed: **any failure, error or skip,
no test at all, or a test that made no assertion** refuses it.

**Writes.** A test may write to git-ignored paths in the project's `log/`, `tmp/`, `storage/` and `coverage/`
(Rails' log, caches, uploads): derived state that no checkout has. Any other write inside the repository (a tracked or
unignored file, `db/`, `app/`, `public/`) refuses the file. Reading back what the same process wrote is not an input;
reading a file there that existed before the process started (a cache a previous run left, `tmp/local_secret.txt`
from a plain `bin/rails test`, a file another test file wrote) is an input, which a fresh CI checkout will not match,
so that file runs in CI (`vci run` warns about recorded inputs git ignores, such as `config/master.key`). This holds
when the process later overwrites that file (`File.write`, `File.atomic_write`, delete and recreate): what it read
first is recorded, and the overwrite then refuses the file as an input changed during the run.

**Credentials.** `config/credentials*.yml.enc` and the key files are recorded when the test reads them (Rails reads
them lazily). `config/master.key` is git-ignored and secret: only its BLAKE3 hash is stored, and a fresh checkout does
not have it, so a test that read it runs in CI. A key given as `RAILS_MASTER_KEY` follows the env policy (removed unless listed;
listed in `hash`, its hash is stored, as for any hashed variable).

**In an app generated with credentials (`rails new` writes `config/master.key` and `config/credentials.yml.enc`),
Active Record reads `config/master.key` while Rails boots** (its encryption settings come from the credentials), so
every test that boots Rails reads it and **nothing is ever skipped in CI**: `vci run` warns (`it read
config/master.key, Rails' credentials key`). Nothing is wrong (it fails open), but to get skips, do one of:

- give the test environment its own credentials with a key you commit (it guards nothing secret):
  `bin/rails credentials:edit --environment test`, then commit `config/credentials/test.key` (un-ignore it if
  `.gitignore` lists it) and `config/credentials/test.yml.enc`. Rails then reads those in the test environment
  instead of `config/master.key`;
- remove `config/master.key` and `config/credentials.yml.enc` if nothing needs them;
- or list `RAILS_MASTER_KEY` (`[env] hash = ["RAILS_MASTER_KEY"]`) and set it to the same value where you attest
  and in CI (a secret there): Rails then reads the key from the environment, not the file.

**Native libraries (FFI) and Active Storage's libvips.** Opening a library through FFI (`ffi_lib`,
`FFI::DynamicLibrary.open`) is not a read of test inputs: the collector records the library as an external,
`native:<file name>` (`native:libvips.42.dylib`), whose version is the sha256 of the file FFI resolved it to (or
`unresolved` when FFI gave no path, such as a system library in macOS's shared cache). `vci plan` compares it with
the library the booted application opens where the attestation is checked (`vci plan` boots the application for this
once per project, only when a candidate attestation records a native library), like a gem: a
different libvips build, another platform's, or none at all runs the file (with `policy.libraries = "any"` in the base
`vci.toml`, a libvips of any file name and build is accepted, as long as one is loaded: see `policy.libraries` under
"`vci.toml`" and "Attest on macOS, skip on Linux"). Finding the library (FFI's search of `LD_LIBRARY_PATH`, its
library directories) is not an input; the file it found is. A failed `ffi_lib` (an optional
library that is not installed, a `LoadError` the caller rescues) records nothing and refuses nothing. (Opening a
library also runs its initialisers, C code vci does not see; that is accepted as part of loading the library, which is
identified by its file.) What the library's C code may read is reached by **calling** it, so:

- **every call of a function attached with `attach_function`** (and `attach_variable`'s accessors, an
  `FFI::Function` called directly, a `VariadicInvoker` invoked directly, a function attached by hand with
  `Function#attach`)
  **refuses the file** (`native:FFI call Libc.getpid (C code of libc.dylib: ...)`), unless the library has explicit
  hooks. Loading a gem that attaches functions without calling them is attestable; SQLite through `ffi`, libxml
  through `ffi` or any other FFI binding stays refused as soon as it is used;
- **ruby-vips has explicit hooks** (the modules `Vips`, `GLib` and `GObject`, attached in ruby-vips' own installed
  files over libvips, GLib or GObject). libvips reads and writes files only through operations whose file names
  ruby-vips passes from Ruby, so the collector hooks `Vips::Operation.call` (which `Vips::Image.new_from_file`,
  `.thumbnail`, `.new_from_buffer`, `.new_from_source`, `#write_to_file`, `#write_to_buffer`, `#write_to_target`
  and every image method go through) and the libvips functions ruby-vips attaches:

  | What | Under vci |
  |---|---|
  | loaders and savers of a file of a single-file format: `jpeg`, `png`, `webp`, `gif`, `tiff`, `heif`, `jp2k`, `jxl`, `rad`, `ppm`, `csv`, `matrix` (`pngload`, `jpegsave`, ...), and `thumbnail` | the file is recorded: a read (an input, like any file a test reads), or a write (refused inside the repository except in the git-ignored `log/`, `tmp/`, `storage/`, `coverage/`) |
  | `vips_foreign_find_load` (the format sniffer `new_from_file` calls; it reads the file's header), `Vips::Source.new_from_file`, `Vips::Target.new_to_file` | a read / a write of that file |
  | the same formats' `_buffer`, `_source`, `_target` and `_mime` variants, `thumbnail_buffer`, `thumbnail_source`, `thumbnail_image`; memory sources and targets; custom sources and targets (their data passes through Ruby, which the collector sees) | allowed |
  | every other operation (`resize`, `crop`, `autorot`, `avg`, ...) and the libvips/GLib functions that only work on memory (`vips_init`, `vips_image_get`, `g_object_set_property`, ...) | allowed |
  | loaders and savers of other formats (PDF, SVG, ImageMagick, OpenSlide, FITS, `vipsload`, `dzsave`, ...: they may read further files), `text` (fonts), `system` | refused (`native:vips:<operation>`) |
  | an ICC profile that is a file (`icc_transform("x.icc")`, `input_profile:`, `import_profile:`, `export_profile:`, a saver's `profile=`) or a `filename`/`font` option, in arguments or an option string (`"x.jpg[...]"`) | refused; the built-in profiles `srgb`, `cmyk`, `p3` (and `none`) are fine |
  | a file loader or saver built anywhere but inside `Vips::Operation.call` for itself (`Vips::Operation.new("pngload")` then `#build`, a direct `Vips.vips_cache_operation_build`), descriptor sources and targets, a libvips function this list does not name (a newer ruby-vips attaching something new) | refused |

  An operation is classified by the nickname of the operation libvips builds for the name given: libvips finds it
  with `vips_type_find`, which compares nicknames and class names without regard to case, so `"PNGLOAD"`, `"PngLoad"`
  and `"VipsForeignLoadPngFile"` are `pngload` and `"SYSTEM"` is `system` (the collector asks libvips the same way);
  a name libvips does not resolve is refused.

  `VIPS_*` and `G_*` variables (read by libvips and GLib in C) are removed from the test processes unless
  listed in `[env]` (then hashed, or ignored).

**Active Storage** loads ruby-vips at boot whenever it is in the bundle (`image_processing`, which `rails new` adds,
depends on it). With these rules, on a machine with libvips installed:

- a test that never touches storage (a model test) is attested; libvips is an external of it;
- a test that attaches an image and analyses it (`blob.analyze`, which runs the Vips analyzer:
  `Vips::Image.new_from_file` of a copy of the blob in the process's temp dir) is attested with the image as an
  input: the fixture file is read by Ruby (`file_fixture("x.png").open`), its copies in `tmp/storage` and the temp dir
  are the process's own output, and editing the fixture runs the test. Variants (`image_processing`'s `thumbnail`,
  `#write_to_file`) are recorded the same way;
- previewers (PDF and video) run `mutool`, `pdftoppm` or `ffmpeg`, child processes: refused;
- a test that calls a C function through FFI itself is refused.

The check on an attached function replaces FFI's method in place (it is not a prepended module), so
`method(:f).super_method` cannot reach the C function past it. The collector runs inside the test process, so a test
that sets out to defeat it (calling `VciCollector.quiet`, removing its hooks, reaching FFI's internals through
`ObjectSpace`) is outside what it defends against: vci attests honest tests, it does not sandbox hostile ones (see
"Threat model").

**OpenSSL** (Ruby's `openssl` extension) reads certificates and its configuration in C. `X509::Store#add_file` and an
`SSLContext`'s `ca_file` are recorded as reads of the file named, `OpenSSL::Config.new(file)` and
`Random.load_random_file` too (a configuration with `.include` directives is refused). A store given
`set_default_paths` (as `SSLContext::DEFAULT_CERT_STORE` is when `openssl/ssl` loads) or `add_path` reads the system
CA certificates, `SSL_CERT_FILE` and `SSL_CERT_DIR` (a directory by certificate hash, on demand): verifying with such a
store (`Store#verify`, `StoreContext.new`, a TLS handshake that verifies) refuses the file, as does an `SSLContext`
with `ca_path` and loading an OpenSSL provider or engine. `OPENSSL_*` variables (`OPENSSL_CONF`, read when the library
loads) are hashed whenever present.

What is accepted by this rule (stated here so it can be judged): the libraries libvips links (GLib, libjpeg, libpng,
libheif, its loadable modules) are identified only through libvips' own file hash, so a Homebrew upgrade of libjpeg
alone does not run the tests that decoded a JPEG; and libvips' operation cache keeps an image loaded within one
process. Checked locally on macOS with Rails 8.1.3.1, image_processing 1.14.0, ruby-vips 2.3.0, ffi 1.17.4 and Homebrew
libvips 8.18 (`fixtures/rails-vips`, `rails_active_storage_with_libvips` in the e2e tests, skipped where libvips is not
installed). A runner without libvips runs every file that recorded it (Active Storage then sets `VIPS_AVAILABLE` to
false, which a test could observe), and so does a runner whose libvips is another build: to skip there, attest where
the same libvips file is installed, set `policy.libraries = "any"` (the libvips of the runner's platform is then
accepted by name), or remove `image_processing` and `ruby-vips` if the app does not process images.

### vci does not manage the database (read this)

The test database is **the test engine's business**, as it is when you run `bin/rails test` or `rspec` yourself. vci
does not redirect, create, prepare, purge or load any database. It uses the databases `config/database.yml` configures
for the test environment as they are: every entry of `test` (with `DATABASE_URL` merged in, as Rails reads it),
including each database of a multi-database app such as Rails 8's `storage/test_cache.sqlite3`. Rails gives each test
its starting state: `maintain_test_schema!` (`rails/test_help`, or rspec-rails' `rails_helper`) loads the schema when
it is not current by running `bin/rails db:test:prepare` (on a fresh checkout, this creates `db/test.sqlite3`); then
fixtures and transactional tests do the rest.

**What is an input.** What the database holds is **never an input** and is never hashed: rows written into
`db/test.sqlite3` (or into a MySQL or PostgreSQL test database) behind the tests' back, a database an earlier run left,
or no database at all change no verdict and no attestation. vci records what it can see in Ruby: `config/database.yml`,
every fixture file a test loads, and the code. The schema file of every database of the test environment
(`db/schema.rb` or `db/structure.sql`, and in a multi-database app `db/cache_schema.rb`, `db/queue_schema.rb` and the
like; none for a database with `schema_dump: false`) is an input of every test that loads Active Record, whether or not
the test process read it (on a fresh database `bin/rails db:test:prepare` reads them, not the test process): a change to
any of them runs those tests. The adapter names of the test environment are part of the toolchain (`sqlite3`, `mysql2`,
`trilogy`, `postgresql`; sorted and joined with `;` for several), compared exactly: a test that passes on SQLite may
fail on MySQL. No server version is recorded. The SQLite library version stays in `ruby libraries` (subject to
`policy.libraries`).

**What an attestation no longer promises.** Before vci 1.4.0 an attestation also meant "this test passed on a database
built from the schema and nothing else". It no longer does: **vci promises what CI promises, that the test passed on a
database the engine set up.** A test whose outcome depends on rows left behind (a test that commits outside its
transaction, `use_transactional_tests = false` without cleanup, data loaded by hand, another process writing to a
shared server) can pass where it was attested and fail on a fresh database, or the other way round, and vci will not
notice. Keep tests independent of leftover data, as you would for `bin/rails test`.

The rules:

- **The test environment's SQLite files** (every SQLite database `config/database.yml` configures for `test`) and their
  `-wal`, `-shm` and `-journal` files: no read, stat, existence check or write of them is recorded, and opening them is
  accepted, although they are inside the repository, as long as what is there is a SQLite database (a file that starts
  with SQLite's header; an absent or empty one is only exempt from existence checks, not from reads of its content).
  Any other file an entry names (`database: data/ref.yml` under an entry with `database_tasks: false`, which Rails never
  opens) is recorded like any file. A listing of the directory holding one (`Dir.children("db")`) is still an input,
  without them (they are recorded as `excluded`), so a fresh checkout, which has no database, matches. No other
  manifest entry names them.
- **The working tree**: these files are written during every run. Keep them git-ignored, as Rails generates
  (`/storage/*` in Rails 8; `/db/*.sqlite3*` for databases in `db/`): then they never make the tree dirty and are never
  a written or modified input. A committed test database, or an untracked one that is not ignored, makes the working
  tree dirty.
- **An in-memory test database** in `database.yml` (`database: ":memory:"`) is accepted: there is nothing to hash. Only
  `:memory:` (plain or as a `file:` URI's path) and a `file:` URI whose `mode` parameter is `memory` are in memory, as
  SQLite reads them; any other name opens a file (`file::memory:x` is a file named `:memory:x`, and a name that merely
  contains `mode=memory` is a file too).
- **Database servers** (`mysql2`, `trilogy`, `postgresql`) configured for the test environment are accepted with no
  policy: Active Record's own connections are the engine's when they reach one of the test environment's databases
  (the same host, address, port, socket and database as an entry of `config/database.yml` for `test`, with
  `DATABASE_URL` merged in as Rails read it at boot). Active Record connecting anywhere else is refused like a socket:
  `establish_connection` to another host, port or database (another environment's, the server's `mysql` database), a
  raw client made through an adapter's `new_client`, or a `DATABASE_URL` the test changes.
- **Still refused**: a SQLite file that is not one of the test environment's configured databases
  (`SQLite3::Database.new("db/other.sqlite3")`, `establish_connection` to another file, a `DATABASE_URL` naming another
  file, another environment's database: `rails:sqlite-file:<path>`), `ATTACH`, SQLite extensions (SQLite reads and
  writes those files in C, where vci cannot see them; an in-memory database or a file in vci's temp dir a test opens for
  itself is fine), and any database client a test opens itself (`PG.connect`, `Mysql2::Client.new`, `Trilogy.new`:
  `network:<adapter> client`; Redis, anything over a socket).
- **Child processes**: the one Active Record's schema maintenance starts (`ActiveRecord::Migration.load_schema!` in the
  bundle's activerecord gem, which `rails/test_help` and rspec-rails' `maintain_test_schema!` call, running exactly
  `bin/rails db:test:prepare` from the project dir) is the engine's and is not refused: it runs with
  `VCI_RAILS_MODE=engine`, in which the collector records nothing, and its only effect is the database's state. Every
  other child process a test starts is refused, including the same command run by the test itself.
- **One file at a time, or one slot's database each**: the files of a project share the database, as in `bin/rails
  test`, so `vci run` runs them one after another, unless the project runs Rails' parallel workers (or
  `VCI_RAILS_JOBS` asks): then each slot has a database of its own, as each worker has (see "Slots" above;
  `PARALLEL_WORKERS=1` as always inside each process). `vci ci` runs the remaining files of a
  project the engine's own way, in one `bin/rails test <files> --seed 0` (or `rspec --options .rspec <files>`) process
  per runner: the files share one process and one order, so a file that passes only on its own can fail there, the
  verdict a plain `bin/rails test` gives. `vci ci --key` runs each file it attests on its own, as `vci run` does.

**MySQL and PostgreSQL need nothing but the normal test database**: no policy and no vci setting. Run the same adapter
where you attest and in CI (a service container; see [`docs/GITHUB_ACTIONS.md`](GITHUB_ACTIONS.md)), and create the
test database before the tests as any Rails CI job does (`bin/rails db:test:prepare`; SQLite needs no step, the engine
creates the file). The server's version and configuration are not compared. `config/database.yml` is an input, and so
is `DATABASE_URL` (built-in hash: it reaches the tests and is hashed whenever present): name the same host, port and
database on both sides, and put a password `database.yml` reads from the environment in `[env] ignore`.

**Collector 0.5.0.** The collector's version is part of the toolchain, and vci 1.4.0 changes it (0.4.2 to 0.5.0): every
Rails and RSpec attestation made with an earlier vci runs once more in CI, and is skipped again once attested anew.

`policy.rails_allow_db` was **removed in vci 1.4.0**. It is a deprecated no-op kept for compatibility: a `vci.toml`
that still sets it (top level or in a project's `policy`) parses, so a base commit that has it does not make every file
run; it has no effect, and `vci run` and `vci plan` print one warning (`vci: warning: policy.rails_allow_db in vci.toml
is ignored: rails_allow_db was removed in vci 1.4.0 (...). Remove it from vci.toml`; `vci plan` names `vci.toml at the
base commit`). An attestation made under it (its `waived` lists `rails:network-db:`) is not accepted
(`policy.rails_allow_db was removed in vci 1.4.0: attest the file again`).
### Attesting on macOS, verifying on Linux (Rails)

Under `platform = "any"` a file attested on macOS arm64 is skipped on an ubuntu-latest x86_64 runner when:

- **Ruby is the same release and patchlevel** (pin it in `.ruby-version` and `ruby/setup-ruby`), and so are Rails,
  Bundler (the lockfile's `BUNDLED WITH`, which `setup-ruby` installs), Minitest, and every gem version of the bundle;
- **`Gemfile.lock` lists both platforms** (`arm64-darwin`, `x86_64-linux`): native gems such as `nokogiri` and
  `sqlite3` are then installed from their precompiled builds for each platform. vci matches a gem by name and version,
  not platform: **the macOS and Linux builds of one version are accepted as the same gem** (their contents differ;
  this is what `platform = "any"` accepts, as for the Python interpreter of the pytest adapter). The SQLite library
  those builds bundle is compared (the `sqlite3` gem 2.9.6 bundles SQLite 3.53.2 in both), and so is libyaml (unless
  `policy.libraries = "any"`: see "Attest on macOS, skip on Linux" below). Gems
  compiled at install time (`bigdecimal`, `json`, `racc`, ...) are matched by version; the compiler and system
  headers are not compared. Use `"same-os"` or `"exact"` (or `platform_overrides`) where a native gem's platform
  build matters;
- **time zone data comes from the `tzinfo-data` gem** (`gem "tzinfo-data"` for every platform, not the generator's
  `platforms: %i[ windows jruby ]`): without it Rails reads the system's zoneinfo, whose version is compared (macOS
  and Ubuntu rarely ship the same one), and nothing is skipped across them (under `policy.libraries = "any"` the
  version is not compared, but the zone rules then are those of each machine). `TZ` is set in vci.toml
  (`[env] set = { TZ = "UTC" }`, vci applies it on both sides): Ruby's local time zone otherwise comes from the machine (`/etc/localtime`, which
  is not an input);
- **`CI` is the same on both sides**: the generator writes `config.eager_load = ENV["CI"].present?` in
  `config/environments/test.rb`, which makes every test depend on `CI`. Since vci 1.6.0 `CI` is removed from the test
  processes unless vci.toml lists it, so it is unset on both sides and this is fine; listing it in `[env] hash` would
  make nothing skip on a runner (unset on a laptop, `true` there). `[env] set = { CI = "true" }` gives both sides
  eager loading, which loads every application file in every test process (each becomes an input of every test), so
  leave `CI` out;
- **`vendor/` exists in the repository** (`vendor/.keep`, which `rails new` creates): `ruby/setup-ruby`'s
  `bundler-cache` installs gems into `vendor/bundle`, and Rails checks whether `vendor` exists; with it committed only
  its type is recorded. A bundle installed inside the repository this way (`BUNDLE_PATH=vendor/bundle`) is handled
  like any other bundle: nothing under `vendor/bundle` is an input, the gems there are externals by version, and
  RubyGems' and Bundler's own bookkeeping there (checks of its directories, the listing and the `.gemspec`s of its
  `specifications/`) is not recorded, nor are the checks `realpath` makes of each directory above a gem of the bundle
  when a gem resolves its own root (`Rails::Engine.find_root`). Collector 0.4.1 refused every file there with
  `ruby:read-outside-bundle:stat .../vendor/bundle/ruby/3.4.0`; 0.4.2 attests them, and its new version fails the
  `toolchain` check of every older Rails and RSpec attestation, so CI runs each file once more. Still refused,
  wherever the bundle is installed: loading code from, reading, listing or evaluating a file there that belongs to no
  gem of the bundle (another gem, another Ruby's `vendor/bundle/ruby/<abi>`: `ruby:gem-outside-bundle`,
  `ruby:read-outside-bundle`), also through RubyGems' and Bundler's helpers (`Gem.read_binary`, `Bundler.read_file`,
  `Gem::Util.glob_files_in_dir`, `Gem::Specification.load`), and a test's own check of where gems are installed
  (`File.directory?("vendor/bundle")`, `File.realpath` of a gem's directory), which no input records;
- the default external encoding is the same (`LANG=C.UTF-8` on runners, a UTF-8 locale on a Mac), and the tests do
  not read variables whose values differ (`HOME`, `CI`, `USER`, ...);
- **the tests do not read `config/master.key`**, which a generated app's Active Record reads at boot (see
  "Credentials" above: commit test-environment credentials, or drop the credentials, or declare `RAILS_MASTER_KEY`);
- **`config/boot.rb` does not call `Bootsnap.setup(...)` with a compile cache** (the generator's `require
  "bootsnap/setup"` is fine: it honours `DISABLE_BOOTSNAP`).

Checked locally (not on a GitHub runner): `fixtures/rails-abcd` attested on macOS arm64 (mise Ruby 3.4.9) was
skipped entirely by the static Linux `vci` in a `linux/amd64` `ruby:3.4.9` container (as a non-root user, gems
installed into `vendor/bundle` like `bundler-cache` does); editing the view template there ran only the file that
renders it, and another `TZ` ran everything. The same holds for `fixtures/rails-rspec-abcd`'s spec files, and `vci
ci` there ran the remaining spec files with RSpec (a `~/.rspec` in the container changed nothing).

**OpenSSL is not compared**: Ruby links the platform's OpenSSL (Homebrew's 3.6 on a Mac, a 3.0 or 3.5 build on Linux),
so comparing it would rule out every cross-platform skip. Algorithms give the same results across these versions; what
differs (which legacy ciphers exist, default security levels) is accepted under `platform = "any"`.

### Attest on macOS, skip on Linux (`libraries = "any"`)

Even with everything above in place, two things bind a file to the platform it was attested on: a native library
opened through FFI is recorded by file name and hash (`native:libvips.42.dylib` from Homebrew on a Mac,
`native:libvips.so.42` from apt on the runner), and the versions of the SQLite library, libyaml and the time zone data
are compared (`ruby libraries`), which Homebrew and apt build differently. A file that loaded libvips (every file that
boots an app with Active Storage and `image_processing`) then runs on every runner. To skip it there, set in the base
`vci.toml`:

```toml
[policy]
platform = "any"
libraries = "any"   # native libraries by name, library versions not compared
```

and install the library on the runner too (`sudo apt-get install -y libvips-dev` pulls it in): under `"any"` libvips
is matched by library name, but one must still be loaded where CI checks (otherwise `native library libvips:
not loaded here (looked for a native library named libvips, policy.libraries = "any")`). The same key lets a pytest
file through when the SQLite or OpenSSL of the interpreter differs (`python libraries`). Nothing changes in what `vci
run` records, so attestations already made are accepted once the key is on the base branch.

**Still compared, exactly:** the Ruby release and patchlevel (pin it in `.ruby-version`, used by mise locally and by
`ruby/setup-ruby` in CI), Rails, Bundler, the test frameworks and every gem of the bundle (through `Gemfile.lock`, with
both platforms listed), the default encodings, the collector version, the database adapters, root or not; every input
file; the hashed environment variables (`TZ`, which vci sets) and the `[env]` configuration. For pytest: the Python version and
implementation, pytest and the installed distributions. Whether each library is loaded at all is compared too: a
Python without `_sqlite3`, or a Ruby process that loaded no SQLite where the attestation did, runs the file.

**What you state by setting it:** that the library's behaviour is the same on both platforms for these tests, so a
test that passed with Homebrew's libvips (or SQLite, libyaml, time zone data, OpenSSL) on a Mac would pass with the
runner's build. vci does not check that; it shows what it accepted (`vci explain` prints `policy: libraries = "any"
(base vci.toml): ...` and, under each candidate, `accepted by policy.libraries = "any": ...` for every difference let
through), and the full run on the default branch (`no_skip_refs`) is where a difference would show. Keep the files
where it does not hold (pixel-exact image comparisons, SQL that depends on the SQLite version, zone rules of a recent
change) on `"exact"`:

```toml
[[policy.platform_overrides]]
match = ["test/images/**"]
libraries = "exact"
```

### The early plan: skip the toolchain setup (`vci plan --early`, since 2.12.0)

A Rails job spends most of its fixed cost before vci runs at all: on vex's runners a plain job of one shard took
116 s, of which 48 s went to the toolchain (system packages, mise's Ruby, the gems, the database setup) and 39 s to
the tests. A job whose plan then says "N to skip, 0 to run" paid the 48 s for nothing. `vci plan --early` is a plan
made right after the checkout, with only the vci binary, that answers one question: is every unit of these projects
skipped? A workflow then runs the toolchain setup and the tests only when the answer is no:

```yaml
- uses: actions/checkout@v4
- id: early
  uses: PandelisZ/cryptographically-verifiable-ci-runner@v2
  with:
    command: early
    project: vex-api
    partition: ${{ matrix.partition }}   # optional: the same I/N the job's `vci ci` uses
# every step below, the toolchain setup included:
- if: steps.early.outputs.skip-all != 'true'
  run: bash scripts/ci/rails-system-dependencies.sh
# ... mise, bundle install, database setup ...
- if: steps.early.outputs.skip-all != 'true'
  uses: PandelisZ/cryptographically-verifiable-ci-runner@v2
  with:
    project: vex-api
    partition: ${{ matrix.partition }}
```

Without the action: `vci plan --early --fetch --base-ref "$BASE" --project vex-api --format github` writes
`skip_all=true|false`, `skipped_count=N` and `run_count=N` to `$GITHUB_OUTPUT` (besides the outputs `--format github`
always writes); `--format text` ends with `early: skip all: N unit(s) skipped, ...` or `early: run:
<why>`; `--format json` carries `"early": {"skipAll": ..., "skipped": N, "run": N, "why": ...}`. `--partition I/N`
answers for partition I of `vci ci --partition I/N` (a unit's partition does not depend on what the plan skips, so a
partition the early plan finds empty is empty for the full plan too). `--json-file FILE` also writes the JSON plan
to a file. The command writes nothing to the store, never starts Ruby, and exits 0 whatever happens: a plan that
fails, a base it cannot read, a fetch that fails (then only what is stored locally counts) all answer "run".

**What it decides, and how.** The early plan runs the full plan's check chain (trust, policy and `no_skip_refs` from
the base commit, expiry, every input file, the hashed environment, the externals) with one difference: where the full
plan probes the installed toolchain (one Ruby process that sets up the bundle and reports versions), the early plan
takes the toolchain from what the checkout declares, and only for a Rails project whose **base** `vci.toml` opts in:

```toml
[[projects]]
name = "vex-api"
adapter = "rails"
[projects.policy]
libraries = "any"
toolchain = "declared"   # since 2.12.0; default "probed"; read only by `vci plan --early`
```

Every other project, a Rails project without the key, and a Rails project under `libraries = "exact"` (whose library
versions only Ruby can read) runs everything in the early plan, unlisted. So does a multi-project repository unless
`--project` names the Rails projects only. Under the opt-in, a unit's attested toolchain must match these facts of the
checkout, or the unit runs:

| Attested fact (full plan: compared with the probe) | Early plan: compared with |
|---|---|
| Ruby `X.Y.Zp<n>` and `ruby X.Y.Z` | the exact `X.Y.Z` every version file names, from the project dir up to the repository root: `.ruby-version`, `.tool-versions`, every mise config file there (`mise.toml`, `mise.local.toml`, `mise.<env>.toml`, `mise.<env>.local.toml`, each with or without a leading dot, the same names in `.config/`, and every `*.toml` at any depth under `mise/`, `.mise/` and `.config/mise/`, which holds `config.toml`, `config.<env>.toml`, `config.local.toml` and `conf.d/*.toml`; files of every `MISE_ENV`, not only the job's: one more can only make it run), and since the 2.12.0 review the variables that pick a Ruby where the early plan runs (`MISE_RUBY_VERSION`, `RBENV_VERSION`, `ASDF_RUBY_VERSION`, `RUBY_VERSION`); none, an inexact one (`3.4`, `latest`), two that disagree, a config file that is not TOML, or a variable that points mise at other config files (`MISE_CONFIG_FILE`, `MISE_DEFAULT_CONFIG_FILENAME`, `MISE_OVERRIDE_CONFIG_FILENAMES`, ...): run. The patchlevel is not compared (MRI has one per release). The lockfile's `RUBY VERSION`, when present, must agree too |
| Bundler | the lockfile's `BUNDLED WITH` (Bundler switches to it) |
| Rails, the test frameworks | the lockfile's `railties`, `minitest`, `rspec-*` |
| the bundle (every gem, `name==version`) | every attested gem pinned in that version by the lockfile (`Gemfile.lock`, or `gems.locked`; `BUNDLE_GEMFILE` set: run). Both files are inputs of every Rails unit as well, so any change to them runs everything anyway |
| OS and architecture | this runner's, whatever `platform` accepts (the bundle, the gems' native builds and Ruby's own build are per platform) |
| root or not | this runner's, unless `allow_superuser_mismatch` |
| the collector version | this vci's collector (`VCI_RUBY_COLLECTOR`, or the one beside the binary) |
| encodings | `UTF-8/UTF-8` (what a Rails application's probe reports; `config/environment.rb` missing: run) |
| SQLite, libyaml, time zone data loaded or not (versions not compared under `"any"`) | SQLite loaded exactly when the lockfile has `sqlite3` (attested not loaded with it there: run), TZInfo loaded exactly when it has `tzinfo`, libyaml recorded as loaded (not loaded: run) |
| a native library (`native:libvips.so.42`; by name under `"any"`) | not compared: taken as installed by the job's setup (recorded by `vci explain` as accepted) |
| any other item of the attested libraries | run |
| a variable mise exports from those files' `[env]` that the project's env policy hashes, or an `[env]` directive (`_.file`, `_.source`, `_.path`) | run (the early plan's environment does not have it yet) |
| the database adapters (`database`: what the probe reads from `config/database.yml` with its ERB, and `DATABASE_URL`) | not compared, when each variable the file's ERB reads by literal name (`ENV["X"]`, `ENV.fetch("X", ...)`) is one the tests get fixed (`set`), compared (`hash`, built-in hash such as `DATABASE_URL` and `*_DATABASE_URL`) or not at all (unlisted, strict mode): then the adapters follow from the file, an input of every unit, and the compared environment. A variable passed to the tests uncompared (`ignore`, built-in ignore, or any under `mode = "loose"`), or ERB that does anything else (`ENV` by a computed name, `Rails`, `File`, the application's code, a shell command, an interpolated string, a global): run. vex's file (17 tags, 9 variables, none passed uncompared) is decided |

**The guarantee.** The early plan skips a unit only when every check of the full chain passes with the facts above,
and answers `skip_all=true` only when every unit of the listed projects (of the partition) is skipped. Given that the
job's setup installs what the checkout declares, it never skips a unit the full plan would run. What it cannot see,
and the full plan would (each one makes the full plan run units that the early plan skips):

- a toolchain the setup installs other than the declared one: another build of the same Ruby `X.Y.Z` (its
  patchlevel aside), a Bundler that does not switch to `BUNDLED WITH`;
- Bundler settings the setup writes outside the checkout (`bundle config set without ...` in `~/.bundle`, or a
  `BUNDLE_*` variable a later step exports), which change which of the lockfile's gems the bundle holds;
- a system library the setup fails to install, or installs other than when the attestation was made, where the full
  plan compares whether it is loaded: a native library opened through FFI (libvips), libyaml; under `libraries =
  "any"` their versions are not compared by the full plan either;
- an environment variable a later step exports through `$GITHUB_ENV` (mise's `[env]` in the version files is read),
  and mise config outside the checkout (`~/.config/mise/`, `/etc/mise/`, `MISE_GLOBAL_CONFIG_FILE`).

Until the review of 14 November 2026 (before 2.12.0 was released) the early plan read only nine fixed version file
names and did not look at the database adapters: a `mise/config.toml`, `.config/mise/conf.d/*.toml`,
`.config/mise/config.local.toml` or `.config/mise/config.<env>.toml` naming another Ruby or exporting a hashed
variable, `MISE_RUBY_VERSION` set to another Ruby, or a `config/database.yml` taking its adapter from an `ignore`d
variable (a CI matrix over databases) all made it skip every unit that the full plan ran. These are tested
(`rails_early_plan_reads_every_mise_config_file`, `rails_early_plan_and_ruby_version_variables`,
`rails_early_plan_database_adapter_from_erb`). The extra mise locations are read by the early plan only; they are not
global inputs of the full plan, which probes the Ruby the setup installed and compares the environment it exported
(adding them would change every Rails unit's global input set and run every Rails file once after an upgrade).

**A time limit (the action).** The early plan fetches the store first, and on vex the plan step's fetch has a long
tail (p90 30 s, about 500 s on one job of 40 sampled). The action's `early-timeout` input (seconds, default 90, `0`:
none) stops the early plan when it runs past it and answers `skip_all=false`: the job then sets up and plans in full
as it would have anyway. It needs `timeout` (coreutils) on the runner; without it there is no limit. The fetch's own
time is the `fetch attestations (--fetch, in the background)` line under `VCI_TIMING=1`.

**What it saves, and what it does not.** A job the early plan answers "skip all" for leaves out its toolchain setup
and tests, nothing else: on 40 sampled vex jobs that had nothing to run (vci 2.10), setup, checkout, the
attestation-store cache and the plan took 37 to 549 s, median 57.5 s and mean 75.8 s (the store cache restore 9.7 s
and the plan step 23.6 s on average, median 11 s), not the 40 s estimated before; such a job's mean fell from 2.18 to
1.26 runner-minutes in the model of those jobs. That applies to 18% of vex's Rails jobs. With the rest of vci's fixed
cost per job as it is (store cache, a separate plan step, a second plan, publishing: about 46 s against plain's 43 s
test step), the early plan alone pays for itself only when about 43% of a repository's jobs have nothing to run. The
steps it gates are every step that needs the toolchain, including ones that are not tests: on vex `bundler-audit`
(both shards) and `rails zeitwerk:check` (shard 1, 5 s) run in the same job, and gating the setup removes them from
skip-all jobs. Either accept that (they still run on every job that runs tests, and on the default branch), or keep
the toolchain for the job that runs them (in the economics model, keeping shard 1's: 13.8 runner-hours a day against
13.5 dropping both; moving the checks to a job of their own per run: 17.0, worse than not gating at all, 14.3).
Figures from the 2.12.0 review's model of vex's Rails job history (7 to 14 November 2026), checked against observed jobs to within 3%.

On vex (`platform = "any"`, `libraries = "any"`, Ruby from `mise.toml` and `vex-api/.ruby-version`, the gems from
`vex-api/Gemfile.lock` installed with `BUNDLE_FROZEN`), what remains unchecked is whether the setup installs the same
system packages, Ruby build and Bundler configuration as the job that attested, which is the same workflow. The full
plan in the same job, whenever the early plan says "run", compares everything as before; nothing about the full plan
changes with `toolchain = "declared"`.

**Other adapters.** node:test, Vitest, pytest, Go and Cargo always answer "run" in the early plan: their attested
toolchains hold facts no checkout file pins exactly. Node: the major (or exact) version and the resolved packages
of `node_modules` (including prebuilt addons) are read from the installed tree; Go: `go env` settings
(`CGO_ENABLED`, `GOFLAGS`, `GOEXPERIMENT`, ...) and the architecture level come from the installed Go and the
environment, and a `go.mod` `toolchain` line names a release, not the build; Cargo: `rustc -vV` (commit hash and
LLVM version) and `rustc --print cfg` cannot be derived from `rust-toolchain.toml`'s channel without a table of
releases. A declared form of these would be possible (e.g. a pinned `rust-toolchain.toml` channel mapped to its
commit), but it is not implemented.

## Quick start (RSpec)

RSpec runs under the Rails adapter (`adapter = "rails"`), with the same collector, run conditions and checks as
Minitest files (everything in [Quick start (Rails)](#quick-start-rails) applies) plus what this section adds. Tested
with rspec-core 3.13.6, rspec-expectations 3.13.5, rspec-mocks 3.13.8, rspec-rails 8.0.4, factory_bot_rails 6.5.1,
Rails 8.1.3.1 and Ruby 3.4.9 through mise; the fixture is `fixtures/rails-rspec-abcd`.

```sh
cd your-app                                    # Gemfile.lock has rspec-core (through rspec-rails), and spec/;
                                               # a git repo with an origin remote
bundle lock --add-platform x86_64-linux
vci init --adapter rails --key ~/.ssh/id_ed25519.pub   # writes vci.toml (adapter = "rails"; runner is detected)
git add vci.toml .vci/allowed_signers .git-meta Gemfile.lock && git commit -m "Enable vci"
# .git-meta is written only with an origin remote (or --meta-url <url>); without one, leave it out of `git add`.
# The trust root is read from the base branch: push or merge this commit to main first.

vci run spec/models/b_spec.rb --key ~/.ssh/id_ed25519   # one RSpec process per spec file
vci plan --base-ref origin/main                          # SKIP spec/models/b_spec.rb, RUN the rest
vci push
```

**A stock `rails new` app with rspec-rails** needs these edits before anything is skipped (all but the pending specs
apply to Minitest too; each is explained under [Quick start (Rails)](#quick-start-rails)):

- replace the generator's `pending "add some examples to (or delete) ..."` specs with real examples (or delete them):
  a pending example refuses its file;
- `CI` left out of `[env]` (removed, it is unset on both sides, so the generator's `config.eager_load =
  ENV["CI"].present?` is false everywhere), or `config.eager_load = false` in `config/environments/test.rb`;
- credentials: commit test-environment credentials and their key, drop `config/master.key` and
  `config/credentials.yml.enc`, or declare `RAILS_MASTER_KEY` (otherwise every file reads `config/master.key`);
- `gem "tzinfo-data"` for every platform (not `platforms: %i[ windows jruby ]`), and `TZ` set (`[env] set = { TZ = "UTC" }`);
- `image_processing` on a machine with libvips installed: attested, with libvips recorded by its file hash (see
  "Native libraries (FFI) and Active Storage's libvips" under the Rails section), so CI skips only where the same
  libvips file is installed, or any libvips under `policy.libraries = "any"` (see "Attest on macOS, skip on Linux");
- `vendor/.keep` committed (the generator creates it).

Nothing is needed for the database: the generator's `config/database.yml` (`storage/test.sqlite3`) and `.gitignore`
(`/storage/*`) are what vci expects, and Rails creates the test database on the first run.

Capybara in the `:test` group is fine: `rack_test` feature specs are attested; specs that drive a browser are refused.

**Which runner.** `runner = "minitest"` or `runner = "rspec"` in `vci.toml` (top level next to `adapter`, or in the
project's `[[projects]]` entry; like all policy, `vci plan` reads it from the base commit). Without it vci detects:

| The project has | Runner |
|---|---|
| `rspec-core` in `Gemfile.lock` (rspec-rails brings it), a `spec/` directory (or `.rspec`), no `test/**/*_test.rb` | RSpec |
| both that and Minitest files | both: a file under the Minitest rule (`test/**/*_test.rb`, not `test/system`, ...) runs with `bin/rails test`, every other file RSpec lists runs with RSpec. If RSpec's own pattern also lists a Minitest file, the project's files are not listed (`vci plan` runs everything, `vci ci` fails) until `runner` decides |
| anything else | Minitest (as before; RSpec files are reported, and a project with only RSpec files and no `rspec-core` in the lockfile is an error) |

With `runner` set while the project also has the other runner's files, those files are **not run by vci at all**
(neither `vci run` nor `vci ci`, broken or not): `vci run`, `vci plan` and `vci ci` print a warning (`N Minitest
file(s) in test/ are not run by vci`), and `vci ci` records it under `warnings` in the audit log. Run them some other
way in CI, or remove the setting so each file runs with its own runner.

The runner of a file is part of its attestation: its argv (`rails rspec --root . --options .rspec --default-seed 0
spec/models/b_spec.rb`) and the toolchain's test framework field (`minitest 6.0.6; rspec-core 3.13.6, rspec-expectations
3.13.5, rspec-mocks 3.13.8, rspec-rails 8.0.4, rspec-support 3.13.7`) are compared by `vci plan`. The RSpec gems are
also part of the bundle, which is compared exactly, and are externals of every spec that loaded them: bumping
`rspec-core` in `Gemfile.lock` runs everything.

**What vci runs.** The unit is a spec file: the files `rspec` with no argument would run, **as RSpec's own
configuration lists them** (`default_path`, `pattern`, `exclude_pattern` from `.rspec` and `SPEC_OPTS`; a custom
pattern is honoured). Shared examples, support files and factories are not units. Every file runs in its own process,
one at a time (they share the test database):

```
RUBYOPT=-r<abs>/ruby/vci-collector/vci_collector.rb VCI_RAILS_RUNNER=rspec VCI_RAILS_MODE=collect ... \
  ruby -e 'require "bundler/setup"; require "rspec/core"; $0 = "rspec"; RSpec::Core::Runner.invoke' \
  -- --options .rspec spec/models/b_spec.rb
```

(what `bundle exec rspec` does, without a `bin/rspec` binstub or Spring, which stay disabled). `vci ci` runs the
remaining files in one `rspec ... <files>` process (`VCI_RAILS_MODE=plain`) and exits non-zero if any fails; with
nothing attestable at all (`no_skip_refs`, an unreadable base policy) it runs the whole suite in one `rspec` process.

**Option sources.** RSpec reads options from several places; each one is either an input or never read, on both
sides:

| Source | Under vci |
|---|---|
| `.rspec` in the project | read (vci passes `--options .rspec`), and a **global input** of every spec file: any edit runs everything |
| `~/.rspec`, `$XDG_CONFIG_HOME/rspec/options` (`~/.config/rspec/options`) | **never read**: `--options` replaces every options file, so the laptop's and the runner's are both ignored (nothing to configure in CI) |
| `.rspec-local` | **never read**, for the same reason: it is usually git-ignored, so CI could not have the same one. Put options vci should use in `.rspec` |
| `SPEC_OPTS` | the env policy: removed unless listed (`[env] hash = ["SPEC_OPTS"]`, then its value must match; or `set`) |
| the command line | vci's: `--options .rspec <file>` and nothing else |

A plain `bundle exec rspec` still reads all of them; only vci's runs do not.

**Run conditions** (installed by the collector in `vci run` and `vci ci` alike):

- **the seed**: RSpec's default seed is random; under vci it is 0, so `config.order = :random` and `Kernel.srand
  config.seed` give the same order where the file was attested and in CI (the counterpart of Minitest's `--seed 0`).
  Defined order stays defined; a seed you set (`--seed` in `.rspec` or `SPEC_OPTS`, `config.seed =`) is used and is
  an input like the rest of the file;
- **the example status file** (`config.example_status_persistence_file_path`, typically `spec/examples.txt`): RSpec
  reads it at start (for `--only-failures`, `--next-failure` and `example.metadata[:last_run_status]`) and rewrites it
  at exit. vci points it at a fresh file in the process's temp dir: nothing is written in the repository and no earlier
  run's statuses are read, so `--only-failures` runs nothing (refused) and `last_run_status` is always `"unknown"`;
- **the database**: as for Minitest, the test environment's configured database is used as it is:
  `rails_helper`'s `ActiveRecord::Migration.maintain_test_schema!` loads the schema when it is not current (through
  `bin/rails db:test:prepare`, Active Record's child process, which is not refused), and a pending migration makes it
  abort (the file is refused as a failure). `config.use_transactional_fixtures` works as usual. Its contents are not an
  input (see [vci does not manage the database](#vci-does-not-manage-the-database-read-this));
- **SimpleCov**: in an RSpec process its results (and the earlier results it would merge, `.last_run.json`) are
  written to the process's temp dir instead of `coverage/`, and its configuration files outside the repository
  (`~/.simplecov`, `.simplecov` in directories above the repository, which its upward search would try) look absent.
  A `.simplecov` in the project is read (an input). SimpleCov 1.x's git lookups (the branch and commit its history
  and JSON report record; the branch picks the `maximum_coverage_drop` baseline) run no git: the project looks like no
  git checkout to SimpleCov, so its exit status cannot depend on the checkout's branch. So a coverage run of your own
  is not affected, and vci's runs neither leave reports nor read old ones. `SimpleCov.minimum_coverage` is checked per
  file: a file whose own run is below it exits 2 and is refused (`vci:process-exit:2`, see "Results"). (Minitest processes keep SimpleCov's own
  directory: writes to the git-ignored `coverage/` are allowed there.)

**What is recorded** for a spec file, on top of the Rails list: `.rspec` (global), `spec/spec_helper.rb` and
`spec/rails_helper.rb` when loaded (with their `require`/`require_relative` lookups); the **listing** of every
directory `rails_helper`'s `Rails.root.glob("spec/support/**/*.rb")` reads and every file it loads (a new support file
runs every spec that loads `rails_helper`, not those that only load `spec_helper`); shared examples, shared contexts and
custom matchers as the files that define them; FactoryBot's definitions (factory_bot_rails loads them at boot by
scanning `spec/factories`, `test/factories` and `factories`: those listings and files are inputs of every spec that
boots Rails, so a new factory file runs them); fixtures (`config.fixture_paths`, `fixtures :all` lists the directory);
files read through `file_fixture`; templates rendered by view and request specs. rspec-rails 8 globs
`spec/**/*_spec.rb` at boot to register `bin/rails stats` directories: that listing is **not** an input (otherwise every
new spec file would run every spec that boots Rails); a spec that reads `Rails::CodeStatistics`' directories is
refused instead.

**Results.** A reporter hook (independent of your formatters) counts the examples. A file is attested only when
the **process** exits 0, at least one example ran, none failed, none is pending or skipped (`pending`, `skip`, `xit`,
`xdescribe`, `skip: true`), no error happened outside an example (a load error, an error in `before(:suite)`,
`after(:suite)` or `after(:context)`), and **every example the file declares ran**: a run filtered by
`filter_run_when_matching :focus` with `fit`/`fdescribe`, by a tag filter (`--tag`, `filter_run`,
`filter_run_excluding`), by `--only-failures` or `--example`, or stopped by `--fail-fast`, is refused (`rspec:filtered`).
A failing `aggregate_failures` block is one failed example. Unlike Minitest, an example without expectations passes
(RSpec does not count expectations; vci does not either).

The exit code is checked after every `at_exit` handler ran, not only RSpec's: SimpleCov's `minimum_coverage` check
(exit 2), `minitest/autorun` loaded into the RSpec process (its handler rejects RSpec's arguments and exits 1), or a
test's own `at_exit { exit 1 }` fail a plain `rspec` run, so they refuse the file (`vci:process-exit:N`), however
cleanly RSpec reported. Every example's failure is tracked where RSpec records it (`Example#set_exception`): one that
is cleared before the example finishes and then reported as passed is refused (`rspec:failure-cleared`): a home-grown
retry (an `around` hook that clears `@exception` and runs the example again, which is also how rspec-retry works; the
gem itself was not tried), a prepended `Example#finish` that drops the exception, and a reporter override that reports
a failure as a pass. The reporter's counts are also checked against RSpec's per-example statuses
(`rspec:status-mismatch`). Support code that swallows a failure before RSpec records it (rescuing it inside the
example, or prepending over `Example#set_exception` itself) is not detected; a plain `rspec` run passes too.

**Refused** (on top of the Rails refusals: child processes, sockets, writes, ...):

- `--bisect`, `--drb`, `--init`, `--version`, `--help` (from `.rspec` or `SPEC_OPTS`; `rspec:invocation`), `--dry-run`
  (`rspec:dry-run`), a run without vci's `--options` (`rspec:option-files`);
- **rspec-retry** (and rspec-rebound) loaded: a flaky example that failed and then passed is reported as passed
  (`rspec:retry`); a retry without those gems is caught by the failure that was cleared (`rspec:failure-cleared`,
  above);
- **parallel_tests / turbo_tests** loaded (`rspec:parallel-tests`; vci runs one file per process itself). Loading them
  through `Bundler.require` counts: use `require: false` in the Gemfile;
- **Spring** (`spring-commands-rspec`, a `bin/rspec` binstub): vci never runs binstubs and sets `DISABLE_SPRING=1`; Spring
  loaded anyway is refused;
- **system and feature specs that drive a browser** (Capybara with Selenium or Cuprite): the browser and its driver are
  child processes and sockets, refused like Minitest system tests. Unlike Minitest's `test/system`, RSpec's
  `spec/system` and `spec/features` files are listed (RSpec runs them); a feature spec on Capybara's `rack_test`
  driver that opens no socket and starts no process is attested like any other spec (checked locally, not in the e2e
  tests: a stock `rails new` app with capybara 3.40.0 and selenium-webdriver 4.50.0 in its `:test` group, a model
  spec and a `type: :feature` spec visiting `/up` were both attested and then skipped). With Capybara in the bundle
  rspec-rails requires `capybara/rspec` at boot, which loads `net/http` and Ruby's `resolv`; `resolv` reads
  `/etc/resolv.conf` while it loads. That one read is not an input (the DNS settings only matter to lookups, which
  open sockets and are refused); a test that reads the file itself (`Resolv::DNS::Config`) still refuses;
- Minitest tests that also ran in the RSpec process (`rspec:minitest-also-ran`).

**Mocks and time helpers.** rspec-mocks needs nothing special: `allow(File).to receive(:read)` (or `ENV`'s `[]`,
`Kernel.require`, `File.exist?`, `File.directory?`, `Dir.children`, `File.expand_path`) changes what the spec sees, not
what vci records. A stubbed call that returns a canned value reads nothing; `and_call_original` reaches vci's hooks;
real reads elsewhere in the process (through `File.open`, an unstubbed key, a `Dir.glob`) are recorded; and the
collector's own file system checks use the methods captured before anything could stub them (a stubbed
`File.directory?` would otherwise hide a real glob's listing). `travel_to` and other time helpers do not affect
recording. (The e2e tests prove each of these with a changed input that then runs the spec.)

**Plain Ruby projects.** The same code path works without Rails: a project with a `Gemfile`, `Gemfile.lock` (with
`rspec-core`) and `spec/`, but no `config/environment.rb`, is a plain Ruby project. `adapter = "rails"` (the name is
historical) with `runner = "rspec"` or detection; the probe only sets up the bundle, the Rails version is empty, and
everything else (the bundle as toolchain, option sources, results, refusals) is the same. Tested with a small project
of `rspec-core` and `rspec-expectations` (`rspec_plain_ruby_project` in the e2e tests).

**RSpec limitations** (on top of the Rails ones):

- `.rspec-local`, `~/.rspec` and the XDG options file are ignored under vci, so a `vci run` can differ from your plain
  `rspec` run (fail open: a spec that needs them fails under vci and is not attested);
- every example must run: a deliberately excluded tag (`filter_run_excluding :slow`) refuses every file with such an
  example. Run those files without vci, or move the examples;
- `rails_helper`'s support glob and FactoryBot's definitions are loaded by every spec that boots Rails, so editing any
  support file or factory runs all of them; whether a spec actually used a factory or shared example is not modelled;
- an example's expectations are not counted (see "Results"): `it("does nothing") { }` is attested. It passes in
  every run, so this is not a wrong skip, but it vouches for nothing (Minitest refuses a test with no assertion);
- **per-file isolation**: one spec file per process, as in CI; a spec that passes only after another file ran first
  (in a full `rspec` run) is not reproduced; neither is the random seed of a plain run;
- SimpleCov's reports from vci processes are not kept (they live in the process's temp dir); collect coverage with a
  plain `rspec` run.

When something is not skipped and you expected it to be:

```sh
vci explain src/b.test.ts --base-ref origin/main
```

```
src/b.test.ts: RUN (no valid attestation (1 candidates; best failed inputs: entry:fixtures/b.json))
candidate 1: git-meta path:src/b.test.ts vci:attestation:3b9f…:b6c35e2a042def43:2002a8ce…
  signer: alice@example.com SHA256:tsNeKgQt70OZTfF07nIc2YrOeC6pHt7EvMF3r8USWEs
  issued 2026-09-28T00:26:18Z, expires 2026-10-12T00:26:18Z
  failed check: inputs
    (expected: recorded in the attestation; actual: this checkout / CI now)
    entry:fixtures/b.json
      expected: file exec=false size=24 blake3=b67128f7…
      actual:   file exec=false size=25 blake3=342a1f57…
```

In every check, `expected` is what the attestation recorded or claims and `actual` is what CI computes from its own
checkout, clock, policy and environment.

## Commands

| Command | Purpose |
|---|---|
| `vci init [--key K] [--principal P] [--project DIR] [--adapter vitest\|pytest\|go\|cargo\|rails\|node-test] [--no-install] [--meta-url URL] [--oidc]` | Write `vci.toml`, `.vci/allowed_signers` (adding key `K`) and `.git-meta` (`url:` the metadata remote, default origin's URL), configure the git-meta remote, `npm install` `@vci/vitest` (Vitest; node-test prints the test command it read instead), print a CI snippet. `--oidc` (since 2.0) also writes `.vci/identities.toml`, trusting pushes to origin's default branch by the repository's workflow (its only file under `.github/workflows`, else `*`, to narrow) as principal `github-actions` (an existing file is left alone), and `.vci/sigstore-trusted-root.json` from `gh attestation trusted-root` (refreshed each time; without `gh`, a note says to write it): see [Keyless signing (OIDC)](#keyless-signing-oidc) |
| `vci run [FILES…] [--key PATH \| --oidc[=github\|public-good]] [--ttl 14d] [--summary FILE]` | Run tests with collection on; sign and store an attestation for every attestable file (Go: package directory; Cargo: `<package dir>#<target>` unit, or a package directory for all its units). Exit code is the runner's (non-zero if any pytest, `go test`, `cargo test`, `bin/rails test` or `rspec` process failed). Prints one line per unit not attested and a count of files per reason (see below); `--summary FILE` writes every unit with its reasons as JSON. Since 1.9.0 each distinct input manifest is stored once, as its own value (`vci:manifest:<input root>`), and the attestation references it; storing an attestation deletes the same signer's attestations of that unit it supersedes (an earlier commit of this line of history, other files: see [git-meta](#git-meta); every store does the same), printing `vci: removed N superseded attestation(s) ...` and how many manifests nothing references any more (since 2.0 it first fetches, in one batch, the stored attestations of those units that were not fetched yet; one that cannot be fetched is kept). `--oidc` (since 2.0; GitHub Actions with `permissions: id-token: write`) signs keylessly with the job's OIDC token instead of a key, through GitHub's Sigstore instance or, with `--oidc=public-good`, sigstore.dev's; the instance needs the `=` (`vci run --oidc a_test.go` runs `a_test.go`). See [Keyless signing (OIDC)](#keyless-signing-oidc). Since 2.1, once a project's tests have finished, its units are checked and signed in parallel (`$VCI_JOBS` at a time, default one per CPU; `ssh-keygen` processes, or keyless signatures, several at once), and each path of the checkout is read once for the whole run (its contents hash, a directory's children, git's answer to whether it is ignored), since the tree no longer changes (each unit still compares its inputs with the snapshot taken before the tests ran); the lines, `--summary` and the exit code are as before, in the units' order, and the store is written one unit at a time in that order. Since 2.1.3 the units are handed to the runner longest first, by the duration their newest stored attestation records (units without one first, in the listing's order), so that a runner that takes several at once does not end on its longest file; the lines, summary and store keep the listing's order. The attestations a new one supersedes are found in parallel too, and removed as it is stored. `VCI_TIMING=1` prints `read the last duration of N unit(s)`, `check, sign and store N unit(s) of P (J at a time)` and the thread-seconds of each part. Since 2.9.0, on a store that keeps objects (SQLite, PostgreSQL, libSQL, git-meta) and unless `[store] record_format = 1` keeps the 1.9.0 manifest behaviour above, a run stores no manifest: it puts its four objects (hdr, tables, shape, state: [docs/STORE-BACKENDS.md](STORE-BACKENDS.md), "Format-3 records") in the batch before its records, and when they cannot be put prints `vci: warning: storing the run's N object(s) in the <kind> store: <error>` and refuses every format-3 unit after it (`signing or storing failed`), so that no record names an object the store does not hold; after supersession it removes the superseded records' objects nothing references any more (`vci: removed N object(s) no attestation references any more`) and, on a store with listing columns (not git-meta, which leaves them to `vci prune`), the state objects older than `[store] explain_hashes_days` (`vci: removed N state object(s) older than D day(s) ([store] explain_hashes_days)`), each writer applying its own working tree's setting |
| `vci plan [--base-ref R] [--format text\|json\|github] [--fetch [R]] [--project NAME]... [--early [--partition I/N]] [--json-file FILE]` | Print which test files can be skipped and why the others run. `--fetch` first fetches attestations as `vci fetch [--remote R]` does, while the projects are probed; a failed fetch is a warning (stderr; a `::warning title=vci::` line unless the format is `json`) and the plan uses what is stored locally. `--project NAME` (repeatable) plans only those `[[projects]]` entries (by `name`, as the base commit's vci.toml names them): the other projects are not listed, probed or verified (their toolchains need not be installed) and are absent from the output. An unknown name is an error (exit 2) naming the configured projects; the single-project form has no names, so `--project` is an error there. Since 2.1 files are verified in parallel (`$VCI_JOBS` threads, default one per CPU), each file's candidates newest first, and each path of the checkout is read once per plan (see [Verification](#verification-vci-plan), "Cost"). Since 2.10 a unit that runs because a format-3 record's inputs changed names the input as a format-1 record did, `no valid attestation (3 candidates; best failed inputs: entry:app/models/organization.rb (+2 more))`, from its run's state object, which the plan loads after the verdicts for the units that run (at most `[store] plan_states` = 8 objects asked for and fetched, of which it reads at most `plan_states_mib` = 16 MiB; with either at 0 none is asked for, fetched or read; none is asked for or read when every unit skips, though on a git-meta clone round 2 may already have downloaded up to `plan_states` of them beside its candidates, see "Round 2 in one round trip" under [Verification](#verification-vci-plan)); where it cannot, the text says why: `entry: changed (attested hash not loaded: state expired)`, `... over the plan's budget)` or `... no state object for the run)` (see [Verification](#verification-vci-plan), "Naming the input that changed"). The text format then lists, before its last line, the inputs that made the most units run: `changed inputs, by the units each made run (top 5 of 12):`, then one `  <units>  <path>` line each, and `  <N>  unit(s) ran on changed inputs not named (attested hash not loaded)` for the rest. Since 2.10 the text format and the github format's notices print every path, key and reason with its control characters escaped (`\n`, `\u{1b}`), so a file name cannot add a line, while the github format's file lists give names as they are, a file to run whose name holds a line break making `run_all=true` (see [Verification](#verification-vci-plan), "What the text output escapes"); `--format json` gives the exact names `--early` (since 2.12.0): plan before the toolchain is installed and answer whether every unit is skipped (`skip_all`); exits 0 whatever happens; see [The early plan](#the-early-plan-skip-the-toolchain-setup-vci-plan---early-since-2120). `--json-file FILE` (since 2.12.0) also writes the JSON plan to FILE |
| `vci ci [--base-ref R] [--audit-log PATH] [--fetch [R]] [--project NAME]... [--partition I/N] [--key PATH \| --oidc[=INSTANCE] [--ttl 14d] [--push [--remote R]]]` | `--fetch` as for `vci plan` (a failed fetch is also in the audit log's `warnings`). `--project` as for `vci plan`: only those projects are planned, run (and with `--key` attested), and only they appear in the printed plan and in the audit log's `projects`, `skipped` and `ran`; one CI job per suite (`vci ci --fetch origin --base-ref "$BASE" --project web`). `--partition I/N` (since 2.0; `1 <= I <= N`, anything else is a usage error, exit 2) splits a suite over N jobs: of the units the plan runs (for a project that runs everything, every unit it lists), this job runs only those in partition I. Since 2.4, a project whose units are all files is split by size: every unit it lists, skipped or not, largest file first, goes to the partition with the fewest bytes so far (ties: the lowest partition, then the smaller test id), so the jobs get about the same amount of tests (a file's size stands for how long it takes; vex's two Rails jobs had 2,762 and 3,231 s of tests split by test id, 3,047 and 2,946 s by size). Any other project (a unit that is not a file, such as a cargo unit), and every project with `VCI_PARTITION_BY=hash`, is split by test id: the first 8 bytes of the unit's storage key, BLAKE3 of the test id, big-endian, modulo N, plus one. Either way the split depends only on the checkout, never on what the plan skips or on the order or the other jobs, so every unit runs in exactly one partition, and a job run again after the others pushed agrees with them. What the plan skips is skipped in every partition. A project that runs everything and whose units cannot be listed runs whole in every partition that cannot list it, with a `::warning` (each job lists on its own and cannot know whether another listed it, so such a project may run in more than one job, never in none); without any readable project every partition runs the default project. After the plan it prints `partition 2/3: 41 of 120 units to run`; the exit code is this partition's tests'; the audit log's `ran` holds this partition's units and `partition` is `{index, count, units, total, unlisted}` (`units`: this partition's, `total`: all partitions', `unlisted`: projects this partition runs whole because it could not list them), `null` without the flag. With `--key --push` each job attests and publishes its own share (concurrent pushes merge and retry), so the next plan skips every partition's units: `vci ci --fetch origin --base-ref "$BASE" --project rust --partition ${{ matrix.part }}/3 --key ci-key --push --remote origin`. `--partition 1/1` runs what `vci ci` without it runs. Plan, run the remainder, write a JSON audit log of every skip. With `--key`, the remainder runs as `vci run --key` runs it (collectors on, inputs recorded, an attestation signed and stored for every unit that passed and is attestable; a unit that refuses still runs, and only test failures make the exit code non-zero); when the plan runs everything (`policy.no_skip_refs`, an unreadable base policy), every unit is attested: the run the next commit's plan reuses. `--push` then publishes as `vci push --remote R` does, whatever the tests did; a failed push prints a `::warning title=vci::` line and does not change the exit code. When a project cannot be listed or run with the collectors, the others are still run and attested and that project alone runs without attesting (a `::warning`); nothing that ran is run again, and the exit code is every test's. When nothing can be attested (the key cannot be read, the run cannot be prepared) everything runs without attesting. `--key` attests nothing (a `::warning`; the tests still run, nothing is pushed) when its principal is in `policy.no_skip_refs_except` and the current ref does not match `policy.no_skip_refs` (or the base `allowed_signers` cannot be read there): such a run, e.g. a pull request's, would let main skip code only it ran; give other refs a key outside that list, or name the principal in `policy.attest_on_any_ref` (since 1.9.2) to let pull requests attest with it on purpose. `--oidc[=INSTANCE]` (since 2.0) attests as `--key` does, keylessly as `vci run --oidc` signs, and refuses on the same terms with the principals of the base `.vci/identities.toml` entries the job's identity matches (or when that file cannot be read there); a job without a token (no `permissions: id-token: write`) fails before anything runs, and an identity that matches no entry attests with a `::warning` that nothing will trust it. `--key` and `--oidc` exclude each other; `--ttl` and `--push` need one of them. The audit log lists `attested` units, `attestErrors` (units or projects that could not be attested or run with the collectors), `notAttested` (why nothing was attested, or `null`) and `pushed` (`true`, `false`, or `null` without `--push` or when nothing was attested on purpose). On a shared store (PostgreSQL, since 2.8.0) `--push` is what stores: without it `vci ci` signs but stores nothing, its `attested` entries carry `"stored": false` and `pushed` is `false` (the publication gate, see [PostgreSQL](#postgresql)); on SQLite `--push` has nothing to do |
| `vci verify <envelope\|-> [--allowed-signers F] [--identities F --trusted-root F] [--base-ref R] [--manifest FILE] [--envelope]` | Verify one DSSE envelope against `.vci/allowed_signers` (SSH-signed) or `.vci/identities.toml` and `.vci/sigstore-trusted-root.json` (keyless) at `--base-ref` or HEAD, or against the files given: once any trust file is given, an envelope whose kind needs one that was not is INVALID (the repository's files are then not used). It prints its claims, including the input manifest: inline (before 1.9.0) or the one it references, read from `--manifest FILE` (its compact encoding, as `git meta get project vci:manifest:<root>` prints it) or else from the attestation store of the repository it runs in, whichever it is (since 2.8.0; on git-meta, since 2.0 fetched from the metadata remote when it was not fetched yet), which runs `[store] token_command` as any command reading the store does (a compact `--manifest FILE` on a base manifest reads the base from there too); its root must be the signed input root (exit 1 otherwise, or when it is not available). A keyless envelope prints the identity, the principal it matched, the timestamp authority and the run URL. Since 2.9.0 the file may be a format-3 record (the `vci3` text frame a store holds): it is verified as the DSSE envelope rebuilt from it, the statement bytes unchanged and the signature re-armored; its input set is resolved from the run's objects in the repository's store (every object is taken by the id asked for, recomputed over the bytes the store returned: a missing or mismatched hdr or tables object, or a descriptor that does not resolve, is INVALID with `repo id: (in the hdr object <id>: <why>)`, and a shape object whose bytes are not its id with `manifest: INVALID: the shape object <id> is corrupt (its BLAKE3 is <found>)`, exit 1), and its root is recomputed only against `--manifest FILE` (the compact JSON of the resolved manifest, `InputManifest::to_compact`, or its JSON; no base support), since the attested hashes are in no signed object: without the file it prints the set's size and `root not recomputed: the attested hashes are in no signed object, pass --manifest FILE` and exits 0, and it never observes HEAD (that is the plan's check). `--envelope` prints the envelope JSON of the record and verifies nothing (exit 0): for a frame the rebuilt envelope, which in-toto tooling verifies as it does a stored one; for an envelope its bytes as read; a file that is neither exits 2 |
| `vci push [--rewrite-history]` / `vci fetch` `[--remote R]` | On SQLite, PostgreSQL and libSQL (since 2.8.0) there is nothing to exchange: each says so, `vci fetch` with the number of attestations stored, and exits 0 (a libSQL replica that cannot sync exits 2), and `--remote` and `--rewrite-history` exit 2 (see [Where attestations live](#where-attestations-live)). On git-meta, the default: git-meta push / pull of `refs/meta/main` (git-meta's merge; push retried as a single fast-forward commit when the remote moved; `vci push` says `nothing to push` when nothing was sent). `R`: a git-meta remote, or a git remote or URL to use as one; default: the configured git-meta remote, else `.git-meta`'s `url:`, else origin. `--rewrite-history` (since 1.8.2) publishes the metadata as one commit without parents (with a lease on the tip just fetched): what a fetch downloads is then the attestations the tree holds, not every version ever published; other clones merge onto it at their next fetch. Use it after `vci prune`, whose deletions otherwise leave the deleted values in the history (since 2.10 `vci prune` does it itself in CI once the fetched history passes `[store] history_max_commits`, and since 2.10 a clone that last fetched before the rewrite merges it three-way on the newest tip it had, so what was deleted since is not published again, and without such a tip the new tip's deletion record of an attestation, or of a manifest or object the clone put before the record, wins over the value a clone still holds; the local metadata commit moves to the rewrite only once it is published, and the rewrite's commit names the local commit it publishes (`Rewrite-of: <id>`), so a clone killed in between merges what follows on it: [Keeping the store small](#keeping-the-store-small)). Since 1.9.0 a fetched tip that the local metadata commit is an ancestor of is merged by applying only the tree entries that changed; since 2.0 a fetch downloads keys, not values (blobless; values are fetched when a plan, verify, run or prune reads them), and every merge is done from the trees' paths (`VCI_TIMING=1` prints `materialize (from paths, N changed entries, M not fetched)` or `materialize (full)`); and every merge puts back the input manifests an attestation in the store still references that a prune or supersession elsewhere deleted (`put back N input manifest(s) ...`; the next push publishes them). See "What `vci fetch` and `vci push` guard against": since 2.10 the local metadata commit only ever moves to a checked serialization, even when a command is killed, and a push or fetch puts back the values of the remote tip the local commit lost without this store deleting them (`note: restored N value(s) of <remote>'s refs/meta/main that this store had lost without deleting them (first: ...)`) instead of refusing to push. Since 2.1.3 `VCI_TIMING=1` prints a push's parts: fetch and materialize the remote's metadata, check what the push would delete and what it sends, put the local metadata on top of the remote's, `git push`. Since 2.1.11 the values a plan or run reads are fetched by several `git fetch` processes at once, `VCI_FETCH_JOBS` of them (default 4; `1` fetches one batch after the other): a plan's 16,000 values came in 20 s instead of 37 on one laptop. Since 2.7.34 (2.7.35 on git 2.43, which merges commits only) a merge whose only paths changed on both sides are deletion records (a run's two jobs deleting the same superseded attestations) writes ours into the tip's tree before `git merge-tree` merges, with `-X no-renames`, so a blobless clone merges trees alone instead of failing on a missing blob and falling back to git-meta's merge of three listed trees (20 to 120 s on vex). Since 2.10.3 `vci push` first removes each unit's attestations beyond the 4 newest, and since 2.11 the ones issued longer ago than the longest `max_ttl`, the format-3 objects no remaining attestation names and the run links of runs with none left (all from keys), and in CI publishes a history past `[store] history_max_commits` as one commit: see [Keeping the store small](#keeping-the-store-small) |
| `vci prune [--dry-run] [--superseded] [--keep N] [--max-age DAYS] [--objects] [--older-than DAYS]` | Since 2.10, also: per unit and signer, the attestations issued more than `[store] max_age_days` ago (14; `--max-age DAYS` for one run, 0 for no limit) other than the newest, whatever tree they were made on, and the format-1 attestations issued before the unit's newest format-3 one by the same signer (not while `[store] record_format = 1`, nor one made on a tree some branch or tag has at its tip within `max_age_days`); never, but by expiry and `--superseded`, one a plan of the checked-out commit used (`vci plan` and `vci run` remember those in the store for a week); on git-meta the deletion records older than `[store] deletion_records_hours` (6), the publication of the store as one commit once the fetched metadata history passes `[store] history_max_commits` (2000), in CI only (`CI` set; elsewhere a note says to run `vci push --rewrite-history`), unless the history the push fetches is short again (another clone rewrote it), and on git-meta and SQLite the local file's free pages; on git-meta its deletions are published by the next `vci push`, so prune, then push; it prints a count per rule (`vci prune: attestations by rule: N expired, N beyond the K newest of their unit and signer, N older than D day(s) (not their unit's newest), N format-1 (...)`) and whether a format-1 attestation remains, and a dry run says what each step would do. See [Keeping the store small](#keeping-the-store-small). As before 2.10, it deletes attestations whose claimed expiry has passed from the attestation store (git-meta: the local store, as tombstones `vci push` publishes; SQLite, PostgreSQL and libSQL: at once, and a shared server, PostgreSQL or libSQL, removes the unreferenced manifests without its hour of grace), and (since 2.2) per unit and signer every attestation but the `N` issued last (default 2; `--superseded`, since 1.8.2, is `--keep 1`), except one made on a tree some branch, remote-tracking branch or tag still has at its tip (2.1.12's rule): an older one vouches for inputs the tree no longer has, or soon will not, and every stored attestation costs each plan a download. Since 1.9.0 it then deletes the stored input manifests (`vci:manifest:<root>`) no remaining attestation references (none while an attestation, or the manifest reference of one it leaves alone, cannot be read), and prints how many (since 2.1.8 the base manifests the kept manifests list their entries on top of count as referenced, and a kept manifest that cannot be read keeps every manifest). Since 2.0 it reads every attestation, so it first fetches the ones a blobless fetch left out (one batch; on a large store most of what a fetch downloaded before 2.0); one that cannot be fetched is left alone, with a warning. Since 2.9.0, on a store that keeps listing columns (SQLite, PostgreSQL, libSQL) it reads only the expired candidates, the records of a unit and signer with one beyond `keep` by the keys' hints, and the rows the columns do not describe; a candidate is deleted only when its signed `expiresAt` has passed, and a unit's records are ordered by their signed `issuedAt` and `tree` (a record the hints put beyond `keep` that the statements keep is counted `unconfirmed (left alone)`). While the store holds an input manifest (the migration window from 2.8, whose writer may have put a format-1 value under a frame's columns) every row is read as before. A manifest the store keeps against the removal (referenced since the listing, or within a shared store's grace) is said so and not counted. git-meta's prune reads every value as before. It then removes the format-3 objects no attestation references (hdr, tables, shape and state objects put more than an hour ago: `removed project object <id> (unreferenced object)`) and the state objects older than `--older-than DAYS` (default `[store] explain_hashes_days`, 2), whether or not an attestation references them; `--objects` runs only these two passes and leaves every attestation and manifest alone. A dry run lists the orphan objects and says `state objects older than N day(s): removed on a run without --dry-run` |
| `vci store info [--format text\|json]` | Since 2.8.0: which attestation store the repository uses (git-meta, SQLite, PostgreSQL or libSQL) and how it was chosen: its location (never a password or a token; git-meta's in a linked worktree is the common git directory's store it shares), every setting with its source (`$VCI_STORE_URL`, `vci.toml`, the default), what it can do, whether it exists and how many attestations it holds. Exit 0 when the store can be read (also when nothing is stored yet), 2 otherwise, after the error. See [Choosing a store](#choosing-a-store) |
| `vci store upgrade --begin \| --finish` | Since 2.9.0: the store format 3 migration of a SQLite, PostgreSQL or libSQL store (git-meta has no schema: `--begin` has nothing to do; since 2.10 `--finish` reads every attestation, fetching the ones not fetched yet, and is refused with the count, `store: git-meta: not finished: N attestation(s) are format-1 records` and exit 1, while a format-1 attestation or one that cannot be read remains; at zero it removes the input manifests left, which the next `vci push` publishes, and prints `store: git-meta: finished: no format-1 attestation remains; N input manifest(s) removed`). `--begin` adds the format-3 columns and tables in a request of its own, ahead of a rollout (idempotent; the first `vci run` of 2.9 does the same before its first write on a store that lacks them). `--finish` ends the migration window once every attestation is a format-3 record: it drops the input manifests and sets schema version 2, after which a vci before 2.9 reads the store as too new and fails open; refused, with the count, while a format-1 attestation remains (exit 1; the count is by each value's first byte, never by a column), and on libSQL this release ends the migration at gate 3: `--finish` at zero prints `vci: error: the libsql store does not support finishing the format-3 upgrade (dropping the manifests table and the change log): a later vci does it` and exits 2 (run it to read the count all the same), the namespace stays at schema version 1, a 2.8 writer is never turned away (rotate the Turso write token, or run `vci update` on every machine that writes), and each 2.8 write re-opens the manifest-collection path until a 2.9 `vci prune` or supersession removes its manifest (libSQL's `--finish` lands in 2.10). Exits 2 when the store cannot be opened. Order and gates: [docs/STORE-BACKENDS.md](STORE-BACKENDS.md), section 2, "Migration from format 1" |
| `vci explain <test-file> [--base-ref R]` | Every candidate attestation checked (newest first since 2.1, up to the first that passes) and the first check it failed, with expected vs actual (an env failure names the variable and its class under the base policy, `env:DATABASE_URL (hash)`, never its value). It plans as `vci plan` does, fetching the values it reads; one that could not be fetched fails its candidate's `envelope` check with ``unreadable: value not fetched: run `vci fetch` online``. Since 2.9.0 a format-3 candidate whose inputs differ names the entry from the run's state object when the plan loaded it, its hash labelled `attested (unsigned, from the run's state object)`, since no signed field names that object; without it the detail is `entry:<path>` with expected `<kind> exec=<bool> changed (attested hash not loaded)` for an entry whose kind or exec bit differs, else one `entry: changed (attested hash not loaded)` with both roots. Since 2.10 the state objects are loaded after the verdicts, for every candidate of the file that failed this way (2.9.0 loaded the first 16 a plan needed, in candidate order, during the verdicts), within `[store] plan_states` and `plan_states_mib`, the state object of the candidate the reason names first (so `vci explain` names the input `vci plan` names), and git-meta names them too (a run-state link the run writes; a record a vci before 2.10 wrote on git-meta has none); without one the text says why after `attested hash not loaded`: `state expired` (the store names the object and says it no longer holds it: `[store] explain_hashes_days`, 2 by default), `over the plan's budget`, or `no state object for the run` (the run wrote none, `explain_hashes = false`, or nothing names it); a state object the store holds but cannot read (a value that is not base64) leaves the text as it was. Paths, keys, reasons and details are printed escaped, as in `vci plan`'s text |
| `vci env [--base-ref R] [--project NAME] [--format text\|json]` | Print the effective environment policy of each project: every variable `[env]` and the runner's built-in lists name, its class (`set`, `hash`, `ignore`, `built-in hash`, `built-in ignore`, `stripped`), where the rule comes from (`vci.toml set`, `vci.toml hash`, an old key name, `built-in <adapter>`, `test script`) and what it is here (the value vci sets; `present (<hash prefix>)` or `absent`); variables present here that the tests will not see are listed as removed. With `--base-ref`, a `BASE` column says where the base commit's policy differs (CI judges with it). Runs nothing (docs/ENV.md, "vci env") |
| `vci update [--check] [--version X.Y.Z] [--keep-old]` (alias `vci upgrade`) | Since 2.7.33: install the latest release the way this `vci` was installed. The latest release is where `https://github.com/PandelisZ/cryptographically-verifiable-ci-runner/releases/latest` redirects (one request through `curl`, no API call, no token; curl's proxy variables apply); when it is the running version, it prints `vci: 2.7.33 is the latest release` and exits 0. Otherwise, by the running executable's real path: under `Cellar/vci/` (or `$HOMEBREW_PREFIX/opt/vci`) it runs `brew update` and `brew upgrade pandelisz/tap/vci`, showing their output; in `$CARGO_HOME/bin` (`~/.cargo/bin`), or with `VCI_HOME` set or `~/.local/share/vci/.git` present, it runs that clone's `scripts/install.sh` with `VCI_REF=vX.Y.Z`, or prints the `curl ... install.sh \| VCI_REF=vX.Y.Z sh` command when there is no clone (exit 1); beside cargo's `.fingerprint` (built in a checkout) it refuses; anywhere else it downloads `vci-<target>.tar.gz` and `SHA256SUMS-<target>` from the release, checks the SHA-256 (a mismatch changes nothing), unpacks the binary, runs its `--version` (it must name the release), writes it to a temporary file in the executable's directory and renames it over the executable. A directory it cannot write to is refused with the `sudo <path> update` command to run; `--keep-old` keeps the replaced binary as `vci.old`; collectors in a `share/vci` above the binary are not updated, and it says so. `--check` only prints both versions: exit 0 when current, 1 when there is an update. `--version X.Y.Z` installs that release (a release binary, or the install script at its tag; Homebrew installs only the tap's version). A failed lookup or download is an error (exit 2). `VCI_UPDATE_REPO=owner/name` reads another repository's releases; `VCI_UPDATE_BASE_URL` replaces `https://github.com/<repo>/releases` (`<base>/latest`, `<base>/download/<tag>/<asset>`; http and `file://` allowed; a `latest` without a redirect may hold the tag or the API's JSON) |

Signing key: `--key`, else `$VCI_SIGNING_KEY`, else `git config user.signingkey` when `gpg.format = ssh` (a GPG
signing key is never used). Errors name the source the key came from. A `.pub` path works when the private
half is in `ssh-agent` (hardware keys included). Since 2.8 an unencrypted ed25519 or ECDSA (P-256, P-384, P-521)
private key file that only its owner can read is read once per run and signs in process, making the signature
`ssh-keygen -Y sign` makes (sha512; byte for byte for ed25519), every P-521 key included (`ssh-keygen` writes about
half of their private scalars a byte short, which vci reads at full width); a `.pub` signs through `ssh-agent`
(`SSH_AUTH_SOCK`) over connections vci keeps open. RSA keys (the Rust `rsa` crate's private-key operation is not constant-time,
RUSTSEC-2023-0071), encrypted, PEM-format and security keys, and any signature the agent does not make, sign with
`ssh-keygen -Y sign` as before, and so do the key files `ssh-keygen` refuses: one whose `.pub` holds another key,
and one with CRLF line ends. Every signature is checked before it is stored, and refused when a key other than the
one the signer id names made it. The signer id (a segment of the git-meta key) is the first 16 hex chars of SHA-256 over the
public key blob. Keyless (since 2.0): `--oidc` instead of a key, in a GitHub Actions job with `permissions: id-token:
write`; the signer id is then the first 16 hex chars of SHA-256 over the job's identity claims (see [Keyless signing
(OIDC)](#keyless-signing-oidc)).

Base ref: `--base-ref`, else `$VCI_BASE_REF`, else `origin/$GITHUB_BASE_REF`, else the first of `origin/HEAD`,
`origin/main`, `origin/master`, `main`, `master` that exists. If none resolves, everything runs. The base ref is the
trust boundary: `vci plan` prints a warning (and `--format json` lists it under `warnings`) when the base commit is
HEAD or contains it, because then `allowed_signers` and policy come from the commit under test.

Environment: `VCI_JS_PLUGIN` (path of the `@vci/vitest` package; default `node_modules/@vci/vitest` above the
project; for node:test, then `js/vitest-plugin` or `share/vci/vitest-plugin` above the `vci` executable), `VCI_NODE` (node binary), `VCI_PY_PLUGIN` (the `py/pytest-plugin` directory holding `vci_pytest`; default:
`py/pytest-plugin` or `share/vci/pytest-plugin` above the `vci` executable, then the source checkout `vci` was built
from, then `py/pytest-plugin` above the project; a clear error names the variable when none is found), `VCI_UV` (uv
binary), `VCI_JOBS` (parallel pytest or `go test` processes in `vci run`, and the units `vci run` checks and signs at once after the tests (since 2.1, default one per CPU: since 2.8 a key file signs in process, so these threads hash inputs rather than wait for `ssh-keygen`, and twice as many as CPUs were not faster); the files `vci plan` verifies at once (since 2.1, default one per CPU); for Rails, the slots of a batch when neither `VCI_RAILS_JOBS` nor `PARALLEL_WORKERS` sets them), `VCI_PLAN_RECHECK` (`1`, since
2.10.1: a plan, and so `vci ci` and `vci explain`, keeps nothing from one round to the next and checks every candidate
in full in every round, each observing its inputs on its own, as 2.10.0 did: the same verdicts and text, slower; for
comparing, see [Verification](#verification-vci-plan)), `VCI_RAILS_JOBS` (the slots of a Rails batch: files at once, each slot with a database of its own as Rails' parallel workers have; `1`: one at a time; default: `PARALLEL_WORKERS` above 1, `VCI_JOBS`, or the number of CPUs, capped by `parallelize(workers:)`, for projects that call Rails' `parallelize`; `PARALLEL_WORKERS=1` or `workers: 1` turns them off), `VCI_METRICS` (since 2.5: every vci command appends one JSON line to `<git common dir>/vci-metrics.jsonl` with its version, command, flag names (never their values), exit code, duration, machine (OS, architecture, CPUs, CI or not) and every step it timed, the lines `VCI_TIMING` prints; `vci metrics [--last N] [--command C] [--format json]` gives each step's median, 95th percentile and maximum over recent commands; `VCI_METRICS=<file>` writes elsewhere, `VCI_METRICS=0` writes nothing; in GitHub Actions `vci ci` also adds its slowest steps to the job's step summary; the log keeps about its last 4 MB), `VCI_RAILS_SHARD_SECONDS` (a Minitest file whose last run took at least twice this many seconds runs as shards of about this long, one process each, in a batch's slots; default 30, `0`: off; since 2.3), `VCI_RAILS_FILE_TIMEOUT` (seconds a Rails test file's process may run, in a batch's slot or on its own, before it is stopped; default 600, `0`: no limit; a stopped file fails, is not attested and is not run again, and a file still running after two minutes is named on stderr; since 2.7.2), `VCI_NODE_TEST_FILE_TIMEOUT` (seconds a node:test file's processes may run in `vci run` and `vci ci --key` before
they are stopped with their process group; default 600, `0`: no limit; a stopped file fails and is not attested;
since 2.11.1), `VCI_RAILS_PER_FILE` (`1`: `vci run` starts one Ruby process per Rails file instead of booting once per runner and forking one process per file), `VCI_RAILS_SHARED_OUTPUT` (`0`: in a Rails batch, each file's process writes all of its output instead of only what it does not share with the other files of its boot), `VCI_RAILS_OWN_OUTPUT` (`0`, since 2.11: in a Rails batch, each file's process makes all of its lines and splits off the shared ones, instead of making only the lines of what it recorded after the fork; the same lines either way), `VCI_RAILS_WORKER_FILES` (since 2.12: a number overrides the project's `rails_worker_files`, the test files one process of a Minitest batch's slot runs one after the other; `1`: one process per file; see "Several files per process"), `VCI_RAILS_PRELOAD_ROUTES` (`0`, since 2.11: a Rails batch does not draw the application's routes in its boot; see "What a batch file's process costs"), `VCI_RAILS_ZYGOTE` (`off`, `gems` or `common`, since 2.12: overrides the project's `rails_zygote`; see "Slot zygotes"), `VCI_RAILS_ZYGOTE_HINTS` and `VCI_RAILS_ZYGOTE_SAMPLES` (since 2.12, diagnostic: a file of absolute paths every slot's zygote preloads at once; how many files' loads a zygote waits for), `VCI_RAILS_PROFILE` (`1`, since 2.7.34: each Rails file's process prints one `vci-profile` line with its top-level requires' time and count, the routes' first draw, the garbage collector's time and count (since 2.11 also its major and minor collections), its own time from the fork, and since 2.11 its user and system CPU time; the batch's output carries them; with `VCI_RAILS_PROFILE_LOADS` naming a directory, since 2.12, each also writes there the Ruby files it loaded after the fork), `VCI_RAILS_EXPERIMENT` (since 2.7.34, measurement switches of a Rails batch, comma separated, each measured on vex's runners and found not to change a file's process beyond noise: `eager` eager-loads the application and draws its routes in the batch's process before the slots fork, so every file records them as inputs; `routes` draws the routes only (since 2.11 a batch does it by default with `rails_inputs = "loose"`); `warmup` calls `Process.warmup` in each slot once it is set up; `iseq` keeps each source file's compiled instruction sequence under this run's output directory, keyed by path, size and mtime, so a batch compiles a file once instead of once per process; `nomajor`, since 2.12, turns off the garbage collector's full marks in each file's process (`GC.config(rgengc_allow_full_mark: false)`): with slot zygotes a file's process ran 0.1 full marks on average and its CPU time did not change), `VCI_GO`
(go binary), `VCI_CARGO` (cargo binary; rustc is `$RUSTC` when declared, else `rustc` on PATH), `VCI_CARGO_JOBS` (Cargo test
executables run at once in `vci run` and `vci ci`; default: the number of CPUs; cargo itself runs one build at a
time), `VCI_RUBY` (ruby binary, default `ruby` on PATH), `VCI_RUBY_COLLECTOR` (the `ruby/vci-collector` directory
holding `vci_collector.rb`; looked up like `VCI_PY_PLUGIN`). The attestation store: `VCI_STORE`, `VCI_STORE_URL`,
`VCI_STORE_NAMESPACE`, `VCI_STORE_CONNECT_TIMEOUT_SECS`, `VCI_STORE_TIMEOUT_SECS` (since 2.8.0; see [Choosing a
store](#choosing-a-store)), `VCI_STORE_COMPRESS` (`zstd`: the libSQL store writes values to its server compressed,
`off`: not; it wins over `[store] compress`; since 2.9.0, see [libSQL](#libsql-turso)), `VCI_STORE_RECORD_FORMAT`
(`3`, the default, or `1`: the record format `vci run` writes; wins over `[store] record_format`; since 2.9.0),
`VCI_STORE_EXPLAIN_HASHES` (`true`, the default, or `false`: whether `vci run` writes the run's state object; wins
over `[store] explain_hashes`; since 2.9.0), `VCI_STORE_EXPLAIN_HASHES_DAYS` (days a state object is kept while
referenced, default 2, at most 365; 0 writes the run's state object and removes it at the end of the same run, so
`VCI_STORE_EXPLAIN_HASHES=false` is the setting for a run that wants none; every writer applies its own setting to
the shared store; wins over `[store] explain_hashes_days`; since 2.9.0), `VCI_STORE_PLAN_STATES` (how many state
objects a plan asks for, fetches and reads after its verdicts to name the inputs that changed for the units that
run, default 8, at most 256, 0: none; wins over `[store] plan_states`; since 2.10) and `VCI_STORE_PLAN_STATES_MIB`
(how many MiB of them it reads, default 16, at most 4096, 0: none asked for, fetched or read; wins over `[store]
plan_states_mib`; since 2.10). An invalid value of any of them is an
error of the store's selection, as for the others: the plan then runs everything.

Every collector directory is resolved to its real path before use, and what a test process reads of vci's own
collector files is never an input, whichever path reached them: Homebrew installs them in
`Cellar/vci/<version>/share/vci` and its formula passes `opt/vci/share/vci/vitest-plugin` (a symlink) as
`VCI_JS_PLUGIN`, and pnpm links `node_modules/@vci/vitest`. (Each adapter drops reads, listings and module loads
outside the repository whose real path lies in its collector directory; inside the repository they are hashed like any
file. The Go adapter's standard library hooks are compiled into `vci` and written to a fresh temp dir for each run.)
The collectors are vci's tooling: the Ruby collector's `VERSION` is part of the Rails toolchain; the versions of the
JavaScript and Python collectors are not compared by `vci plan`, so pin the vci you attest with in CI (the action's
`@v2`, the same Homebrew version).

**Refusal summary.** After the per-unit lines (`vci: not attesting <unit>: <why>`, unchanged), `vci run` prints how
many files each reason refused, most first, every reason listed:

```
vci: 3 attested, 5 not attested
vci: why not attested (files per reason; a file can have several):
vci:   4 native:FFI
vci:   1 process:system
vci:   1 result failed
```

A reason is a stable key: for a taint, its category (the text up to the first `:`, space or `(`, plus the name after
a single `:`: `native:FFI attach_function(...)` -> `native:FFI`, `cargo:process: Command::new in ...` ->
`cargo:process`, `go:source: ...` -> `go:source`, `vci:not-hooked:ffi (...)` -> `vci:not-hooked`); for the three
refusals `policy.ignore_taints` can waive that are not collector taints, the key that waives them
(`outside-repository`, `wrote-inside-repository`, `result:skipped`); for any other refusal, its text up to the first
`:` or `(` (`result failed`, `no result`). On a unit's line, taints that share a key are shown once, as the first of them with the number of the
others (`native:FFI call Vips.vips_init (...) (+129 more native:FFI)`), most frequent first. `--summary FILE` writes:

```json
{
  "version": 1,
  "attested": 3,
  "notAttested": 5,
  "reasons": [{ "reason": "native:FFI", "files": 4 }, { "reason": "process:system", "files": 1 }],
  "units": [
    { "testId": "test/models/b_test.rb", "project": null, "adapter": "rails", "attested": false,
      "reasons": ["native:FFI", "process:system"], "detail": "tainted: ...", "taints": ["native:FFI call ...", "..."],
      "waived": [] }
  ]
}
```

(`project` is the `[[projects]]` name, `null` in the single-project form; `taints` lists every refusing taint as the
collector reported it; `waived`, for an attested unit, the taints `policy.ignore_taints` or `go_allow_net` waived,
which the `attested` line summarises as `(waived: process:system, +2)`.)

The environment policy is three lists in `[env]` (docs/ENV.md has the details and the built-in table per runner):
`set` (vci sets the variable in every test process, on every machine, so it is the same everywhere), `hash` (taken
from the machine, hashed: another value re-runs the test) and `ignore` (taken from the machine, never hashed). A short
built-in list per runner adds the variables the runtime reads natively that change results (built-in hash: `TZ`
everywhere; `NODE_OPTIONS` and ICU's `LANG`/`LC_ALL`/`LC_MESSAGES` for Node; `RUSTFLAGS`, `CARGO_PROFILE_*`, the C
toolchain for Cargo; `GOFLAGS`, `GODEBUG`, `CGO_*` for Go; `PYTHONHASHSEED`, `PYTEST_ADDOPTS`, ... for pytest;
`RUBYLIB`, `RUBY_YJIT_ENABLE`, `DATABASE_URL` for Rails) and what the runner needs to work (built-in ignore: `PATH`,
`HOME`, caches, version managers; never hashed, since 2.0.2 not even when a test reads one: `hash` opts one in). Every other variable is removed from the test
processes, including `CI`, `NO_COLOR` and `FORCE_COLOR` (so `NO_COLOR=1 vci ci` still prints Vitest's colours): list
one to keep it. `vci env` prints the effective lists per project and what each variable is on this machine.

Reads are observed (Vitest, node:test, pytest, Go, Rails; Cargo by the names written literally in the source): a
read of a variable is hashed unless it is in `ignore` or is vci's own plumbing (`VCI_OUT`, `VCI_WORKER`,
`VCI_LIST_OUT`, `VCI_GO_TESTLOG`; Vitest's `VITEST*`; pytest's `PYTHONPATH`, which vci sets to its collector and a
test that reads it is not attested; what vci sets for every Rails process: `RUBYOPT`, `RAILS_ENV`/`RACK_ENV`,
`BUNDLE_GEMFILE`, `PARALLEL_WORKERS=1`, `DISABLE_SPRING=1`, `DISABLE_BOOTSNAP=1`, a fresh `TMPDIR`); a read of a
removed variable is recorded as absent. Reading the whole environment (`dict(os.environ)`, `os.Environ`,
`env::vars()`, `ENV.to_h`, ...) refuses the test, except Bundler's own copy for child processes and its selection of
`BUNDLE_*` settings while it sets up the bundle. The cargo adapter does not attest under the deprecated
`mode = "loose"`.

The old key names `global` (now `hash`), `pass_through` (now `ignore`) and `env` in `[[env.files]]` (now `hash`) still
work, with one warning naming each key to rename; `mode = "strict"` is accepted silently and `mode = "loose"` with a
deprecation warning. Attestations made before vci 1.6.0 re-run once: the env config digest changed (docs/ENV.md).

## Where attestations live

An attestation (the signed DSSE envelope) and the input manifest it references are kept in the repository's
**attestation store**. Since 2.8.0 there are four; git-meta stays the default, and a repository that configures
nothing behaves exactly as before:

| store | where | shared how | selected by |
|---|---|---|---|
| [git-meta](#git-meta) (the default) | `<git common dir>/git-meta.sqlite` (`.git/git-meta.sqlite`, shared by the clone's worktrees since 2.7.33), exchanged on `refs/meta/main` of a git remote | `vci push` and `vci fetch` (`vci ci --push`, `--fetch`) | nothing, or `VCI_STORE=git-meta` |
| [SQLite](#sqlite) | one file, `<git common dir>/vci-store.sqlite` | not shared: the clone and its worktrees (a CI cache can carry the file) | `VCI_STORE=sqlite` |
| [PostgreSQL](#postgresql) | tables in schema `vci` of a server, one namespace per repository | at once: every write is seen by every reader | `VCI_STORE_URL=postgres://…` |
| [libSQL](#libsql-turso) (Turso) | a libSQL database (Turso, or a `sqld` of your own), tables per repository; or a local replica of one; or a local file | at once on a server; the file is not shared | `VCI_STORE_URL=libsql://…` and `VCI_STORE_TOKEN`; `VCI_STORE=libsql` for the file |

[Choosing a store](#choosing-a-store) says how one is selected and configured, and `vci store info` which one a
repository uses. [docs/STORE-BACKENDS.md](STORE-BACKENDS.md) is the design: the store contract every backend
implements, how the commands use it, each backend's internals, and the guide for writing another.

What every store has in common:

- **The store is never trusted.** `vci plan` verifies every envelope against the base commit's allowed signers and
  identities and recomputes every manifest's root, so a record that is forged, altered, replayed, missing or
  deleted can only make a unit run, never skip. Write access to a store (push rights on `refs/meta/main`, a
  PostgreSQL role with INSERT and DELETE, a libSQL token that may write, a writable SQLite file) is an availability
  privilege, not an integrity one.
- **The same keys everywhere.** An attestation is stored under `vci:attestation:<test key>:<signer id>:<storage
  key>[:<hint>]` on its unit's target and a manifest under `vci:manifest:<input root>` (described under
  [git-meta](#git-meta)), whatever the store, so `by.metaKey` and `by.target` in `vci plan --format json` read the same
  way and `vci explain` prints `candidate 1: <store> <target> <key>` (`candidate 1: sqlite project
  vci:attestation:…`). A re-attestation of the same unit and inputs by the same signer replaces the earlier one;
  supersession and `vci prune` work the same on every store.
- **Two record formats (since 2.9.0).** A value under that key is either the DSSE envelope JSON every vci before 2.9
  wrote (format 1: the signed statement as base64, an armored signature, and `manifestRef` naming a stored
  `vci:manifest:<root>`) or a **text frame** (format 3: the line `vci3`, the signed statement bytes, base64 of the
  signature frame, base64 of a descriptor), told apart by the first byte. A frame's statement carries the unit's own
  facts and two digests, of a **hdr** object (toolchain, global manifest and project scalars, shared by every run at
  the same toolchain and global inputs) and a per-run **tables** object (the waiver table, env names and externals of
  the run); its descriptor indexes a per-run **shape** object (the paths and kinds of every unit of the run), and the
  attested sizes and hashes live in a per-run **state** object that only `vci explain` reads, kept
  `[store] explain_hashes_days` (2) and not written under `explain_hashes = false`. Objects are stored under the
  BLAKE3 of their bytes (`vci:object:<kind>:<id>` on git-meta, an `objects` table on the SQL stores) and the plan
  recomputes every id it loads; the store contributes paths, kinds and ids, and the signed root over what the plan
  observes at HEAD decides. No signed field names the state object: a SQL store keeps its id in the record's
  `state_obj` listing column, and since 2.10 a run on git-meta, which keeps no columns, writes a run-state link
  `vci:run-state:<shape id>:<the records' key hint>:<state id>` beside its objects (a string value on the `project`
  target, its value the state id again), which the plan finds from a record's key and descriptor alone; `vci prune`
  and `vci run`'s orphan pass remove a link once no record carries its hint (it outlives its state object while
  the run's records stay, so the plan can say the state expired). On vex's sample of 1,175 units a record is 1,782 B instead of 36,320 B, and a run's
  records and objects together 2,499 B a unit, 14.5x less ([docs/STORE-BACKENDS.md](STORE-BACKENDS.md), section 2,
  "Measured (format 3)"). vci 2.9 reads both formats and writes format 3 on a store that keeps objects (every store
  does); `[store] record_format = 1` keeps writing format 1 for one release while readers are upgraded. A vci before
  2.9 reads a frame as a value it cannot parse and runs the unit, never skipping it wrongly, and keeps planning on
  the format-1 records until they expire. Migration order, and when to run `vci store upgrade --begin` and
  `--finish`: STORE-BACKENDS.md, section 2, "Migration from format 1".
- **Failing open.** When the store cannot be used (a server that cannot be reached, a file that is not a vci store,
  a role without the privilege, a schema newer than this vci, a `[store]` that cannot be read), `vci plan` and `vci
  explain` warn and run every test; `vci run` and `vci ci` still run the tests, refuse to attest each unit with the
  reason (`vci: not attesting b: signing or storing failed: postgres store unavailable: …`) and keep the tests' exit
  code; `vci fetch`, `vci push`, `vci prune` and `vci store info` exit 2 with the error. An error of git-meta's own
  is a problem of the run, as before 2.8.0 (`vci run` exits 2).

### git-meta

vci keeps no storage format of its own. Every attestation is one [git-meta](https://git-meta.com/) string value:

- **target**: the unit's path, `path:<test file>`, `path:<Go package dir>` or `path:<cargo package dir>` (the part of
  a cargo test id before `#`). git-meta cannot hold the repository root (`.`, e.g. a Go module's root package or a
  cargo package at the root) or a path shorter than three bytes (git-meta's minimum target length, e.g. a crate in
  `rs/`) as a path target; such units are stored on the `project` target, with the same key;
- **key**: `vci:attestation:<test key>:<signer id>:<storage key>[:<hint>]`. The test key (BLAKE3 of the test id) separates units
  that share a path (the cargo targets of one package); the signer id separates signers, so two signers never write the
  same key; the storage key hashes everything that makes two attestations interchangeable (input root, global inputs,
  toolchain, argv, env configuration, project). Re-attesting the same unit with the same inputs rewrites the same key
  (whatever the hint). Since 2.2 the key ends with a hint, `<issuedAt in seconds, hex>.<the first 16 hex digits of the
  tree the attestation records, or ->`: a plan reads from the keys which candidate of each unit to download first (one
  made on this checkout's tree, else the newest) instead of downloading every candidate to find out (on vex, 10,500
  envelopes a job for 2,000 units), and fetches the others only for the units it could not skip. A vci before 2.2 does
  not read hinted keys: such a unit runs there (fail open), and a push from it never deletes them;
- **value**: the signed DSSE envelope, byte for byte (git-meta keeps values over 1 KiB as blobs; nothing truncates).

Since vci 1.9.0 the envelope does not embed the unit's input manifest (every path, hash, external and env hash it
recorded): its predicate carries `manifestRef`, the input root, and the manifest is a value of its own on the
`project` target, key `vci:manifest:<input root>`, in a compact JSON encoding (`{"v":2,"entries":[[path,kind,size,
hash,exec?],...],"externals":[...],"env":[...]}`). It is written once per distinct manifest and shared by every
attestation, unit and signer with that root (the cargo targets of one package often share one). The signed root
makes it tamper-evident: `vci plan` recomputes the stored manifest's root and uses it only when it is the root the
attestation signed; a manifest missing from the store (``manifest <root> not in the store: run `vci fetch` `` in `vci
explain`), unreadable or forged makes the unit run. Attestations made before 1.9.0, with the manifest inline, verify
as before; vci before 1.9.0 cannot read a new attestation (the unit runs there).

Since 2.1.8 a run stores the entries every unit it attests shares (a Rails batch's files share the boot's
observations, most of each manifest) once, as a plain manifest under its own root, and each unit's manifest is stored
on top of it: `{"v":2,"base":"<base root>","entries":[<the unit's own entries>],...}`. Reading it puts the base's
entries back, and the result's root is still the signed one; the base is fetched with the manifests that name it (a
blobless clone's plan fetches the attestations, their manifests, then the bases). A base nothing names any more is
deleted by `vci prune` with the other unreferenced manifests; `vci run`'s supersession never deletes one. vci before
2.1.8 cannot read a manifest on a base (the unit runs there), and `vci prune` before 2.1.8 would delete the bases,
so every clone that prunes must be on 2.1.8 or later.

`vci run` (and `vci ci --key`) deletes the signer's earlier attestations of a unit it re-attests (same OS and
architecture) when their files differ from the new one's and they were made on an earlier commit of the same line of
history that nothing else still contains: the new commit descends from it, and every branch, remote-tracking branch
and tag containing it contains the new commit too (`origin/<branch>` of the branch being worked on counts as the same
line); or, since 2.1.3, a commit this clone has that is on no branch, remote-tracking branch or tag at all (rebased
or amended away: no name can check its files out), as a pull request's earlier pushes are after a rebase.
Kept: one made on a sibling branch or pull request, on a commit `main` (or a tag, or another branch) still
contains, such as an attestation of `main`'s tip when a feature branch re-attests the unit, one made on the same
commit (work in progress), one of the same files under another environment or toolchain, one on a commit this clone
does not have at all (since 2.9.1, full clone or shallow: another pull request's merge commit is never in a pull
request's checkout, and 2.1.3 to 2.9.0 took it for one rebased away, so each pull request job deleted the other pull
requests' attestations of the units it ran; `vci prune` removes what is left behind), and (since 2.1.12) one made on a tree some branch, remote-tracking branch or tag still has at its
tip, whatever its commit (an attestation records the checkout's git tree when the working tree was clean): a pull
request's merge commit is on no ref once the pull request is squash-merged, yet master's tip has its tree and master's
next run skips with it, so another pull request's run must not delete it. The published tree so keeps one attestation per unit and signer as a line of work moves on,
without deleting what other branches still use (`vci prune --superseded` keeps only the newest, whatever the branch).
The manifests only the deleted attestations referenced are deleted with them, and `vci prune` deletes the stored
manifests no remaining attestation references. A clone that still references a deleted manifest (it attested, or
fetched an attestation, before it saw the deletion) puts it back when it merges the deletion in, and its next push
publishes it again: a deletion never takes the manifest of an attestation another clone holds.

```sh
git meta get path:src/b.test.ts             # keys and (abbreviated) envelopes
git meta get path:src/b.test.ts vci:attestation:<test key>:<signer>:<storage key> --json
git meta get project vci:manifest:<input root>  # a stored input manifest (vci 1.9.0+), compact JSON
```

No other fields (signer, expiry, result) are stored next to the envelope: the envelope already carries them, `vci
explain` shows them, and every extra key would count against git-meta's auto-prune limit (`meta:prune:max-keys`, 10000
when a remote was initialized by `git meta setup`; the stored input manifests count too, one key per distinct
manifest, and one it prunes makes every unit whose attestation references it run). The standard commit-target
`attestation` list is not used either: vci attestations are content-addressed by unit and inputs, not tied to a
commit, so they survive rebases and apply on every branch.

**One store per repository.** Since 2.7.33 the store is `<common git dir>/git-meta.sqlite`: in the main worktree (and
any clone without linked worktrees) `.git/git-meta.sqlite`, the path it always was, and a linked worktree (`git
worktree add`) uses that same file instead of one of its own in `.git/worktrees/<name>/`, as it already shared the
`refs/meta/*` refs. (vci opens git-meta's session on the common git directory, so git-meta's own files, such as its
history-index checkpoint, are the shared ones too; the stock `git meta` CLI run in a linked worktree still uses that
worktree's own file.) What `vci run` stores in one worktree is read by `vci plan` in every other at once, with nothing
pushed or fetched (the attestations are signed and every plan re-hashes its inputs, so this is as safe as reading a
fetched one), one `vci fetch` serves them all, and `vci push` from any of them publishes everything stored. The lock
taken while git-meta opens the store (`git-meta.sqlite.vci-lock`) sits next to it, and fetches and pushes take the
repository's exchange lock (`git-meta.vci-exchange.lock`) as before. A linked worktree's own store left by an earlier
vci (`.git/worktrees/<name>/git-meta.sqlite`) is handled by the first vci command run there: when the repository has
no shared store yet, it becomes the shared one (moved, under the exchange lock, when no process has it open; vci then
prints `vci: note: moved this worktree's git-meta store ...`); when it is in use, or a shared store exists already,
it is left where it is, unused and never deleted, and vci prints once `vci: note: <path> is no longer used: every
worktree of this repository now shares the git-meta store <path>; the old file (with its -wal and -shm files) can be
deleted`. Attestations only that old file held (made in that worktree and never pushed) are not read any more; `vci
run` makes them again. A shared store made anew gets what `refs/meta/local/main` holds the way any new store does
(see "A store that does not match the shared metadata ref" below).

**Exchange.** Metadata lives locally in git-meta's SQLite store (`.git/git-meta.sqlite`, one per repository, written
by `vci run`; your index, `HEAD` and work tree are never touched) and is exchanged on the remote's `refs/meta/main`:

- `vci fetch` fetches `refs/meta/main` into `refs/meta/remotes/main`, serializes local values and materializes the
  remote's (git-meta's merge) into the store, like `git meta pull`. Since 2.0 it downloads keys, not values: `git
  fetch --filter=blob:none` (commits and trees), and for the first fetch of `refs/meta/remotes/main` `--filter=tree:0`
  (every commit of the metadata history, no tree) followed by the tip's tree alone, fetched by object id (and, since 2.1.15, the subtrees that fetch left out, by id, in up to five more rounds: GitHub served vex's 108,000-subtree tip without 12 of them), so a fresh
  clone's download does not grow with the length of the history; later fetches take the commits since, with their
  trees, so merges keep their base (a merge base whose tree was never fetched gets it first). The repository is never
  made shallow. A tree's paths are its
  keys, so the store gets a row per key without reading a value: a value whose blob is already here is stored as a
  reference to it, any other one as a git-meta *promised* row (not fetched). Only deletion records (tiny) are
  downloaded and read. `vci plan` (and `vci ci`, `vci explain`) then fetches the values it reads in one `git fetch
  --stdin` of blob ids each: the attestations of the units it verifies, then the input manifests of each unit's
  newest attestation (since 2.1.13; every candidate's before, six times as many on vex), and after its first pass,
  in one more batch, the other candidates of the units it could not skip and their manifests, which are checked
  again (`VCI_TIMING=1` prints `round 2: fetch N more value(s) for M unit(s) not skipped, ...`; since 2.8.0 a round
  that fetched nothing still reads the candidates the plan set aside when they are already here, see
  [Verification](#verification-vci-plan)). Since 2.10.1 that batch also fetches, in a `git fetch` of its own run at
  the same time, the format-3 objects the round's verdicts and the failure text after them will read, so that the
  plan makes one round trip to the remote after its first verdicts instead of three (two when those state objects are
  more than `[store] plan_states` or a run's publishing commit added more than 64 objects; see "Round 2 in one round
  trip" under [Verification](#verification-vci-plan)). Since 2.11 `vci plan --fetch` has the fetch itself download
the values the plan reads first and the objects they name while it merges (see "A fresh clone's plan" under
[Verification](#verification-vci-plan)). The store's promised rows and the local
  metadata tree are listed once for all of a plan's batches (2.1.13: listing them for each took 12 of a vex job's 24 s);
  `vci verify` fetches the one manifest it reads, `vci run` the attestations of the units it attests (supersession
  reads them), and `vci prune` every attestation (on a large store, what a fetch downloaded before 2.0). A value that
  cannot be fetched (offline) reads as ``value not fetched: run `vci fetch` online`` and makes its unit run (a
  warning, never an error); a vci before 2.0 reading such a row reports it unreadable and runs the unit too. On vex
  (4,540 entries, 1,257 values, 38.6 MiB packed, 24 commits; a local copy of the remote) a fresh clone's fetch went
  from 40.6 MB in 5.5 s to 1.8 MB in 1.0 s, and a plan of one project then fetched 1.4 MB (621 values) in 0.5 s; on a
  later copy (6,006 entries, 85 commits) the fetch is 2.1 MB, of which the 84 earlier commits are 36 KB (their trees
  would be 2 MB more). The merge is done from the trees' paths too, with
  the result git-meta's gives: a fetched tip the local metadata commit is an ancestor of is merged by applying what
  `git diff-tree` reports between the two trees (new and changed values and deletion records, git-meta's delete for
  values the tip no longer has, the local ref moved to the tip); local metadata commits not yet pushed are merged by
  git-meta's three-way merge (two-way without a common history) of the trees' entries, blob ids standing in for the
  values (its rules only compare them), as a merge commit; a clone's first fetch takes the tip's entries. A side
  remote, and any entry it does not read the way git-meta does (a set or list value, an unexpected path or mode: a
  `vci: note:` says so), go through git-meta's full merge after fetching every value of the trees it reads
  (`VCI_TIMING=1` prints `materialize (from paths, ...)` or `materialize (full)`, and since 2.1.14 each step before it: `fetch: git fetch (commits and trees)`, `complete the tip's tree`, `list the tip's keys`, `cover the local ref`, `serialize the local metadata`). A serialization rebuilds a changed
  target's subtree from the values it holds and puts the values not fetched back at the blob ids the previous commit
  held, so a push from such a clone sends only what it wrote (a pack that is not thin, `git push --no-thin`: a thin
  one would be deltified against the remote's values, which the clone does not have); a value whose blob the clone
  never fetched that a merge would keep although the tip no longer holds it (the remote's history rewritten or
  forced back without it) takes the tip's state instead, since no push could publish it, and a push that finds such
  a value in the local metadata commit (made by a 2.0 pre-release) fetches it, or deletes it when the remote says it
  does not have it any more. `--rewrite-history` sends the whole tree, so from such a clone it fetches every value
  first. When a merge's tree is exactly the tip's (after the
  remote's history was rewritten), the local ref is pointed at the tip, so the next fetch is a fast-forward again;
- `vci push` does the same, then rewrites the local metadata commit (`refs/meta/local/main`) as one commit on top of
  the remote tip and pushes it as a fast-forward, retrying from the fetch when the remote moved, like `git meta push`.
  It refuses to push a tree that does not contain the remote tip (that would drop other people's values), and pushes
  only to the primary git-meta remote: a side remote (`remote.<name>.metaside = true`, e.g. `vci fetch --remote <url>`
  for a second URL) is read from, as git-meta does;
- the git-meta remote is the one `git meta remote add` / `git meta setup` configure (`remote.<name>.meta = true`,
  fetch `+refs/meta/main:refs/meta/remotes/main`). `vci init` writes `.git-meta` (`url: <origin's URL>` unless
  `--meta-url`), the file `git meta setup` reads, and configures a remote named `meta` (in a linked worktree,
  `git worktree add`, git writes remotes to the repository's shared `.git/config`, so the main checkout and every
  other worktree get it too; `vci init` prints a note saying so); `vci fetch --remote origin`
  (what the GitHub Action runs) configures one with origin's URL in a fresh clone. With a remote already configured
  under the name `meta`, `git meta setup` refuses ("remote 'meta' already exists"); `git meta pull` and `git meta push`
  work as they are. A plain `vci fetch`/`vci push` with no git-meta remote configured yet takes the URL from
  `.git-meta` **in the checked-out commit** (a pull request can change it) and prints the URL it uses; that URL must
  be an https, http, ssh, git or file URL, an scp-like address or a path (remote helpers such as `fd::3` or
  `ext::<command>` are refused). **CI should always pass `--remote`** (the action passes `--remote origin`), so the
  checkout never chooses where attestations come from. (Even a hostile metadata remote can only make units run: its
  envelopes are verified like any other.)

What `vci fetch` and `vci push` guard against (both take one lock per repository, shared by its worktrees, so
concurrent runs in one clone wait for each other instead of failing on ref locks):

- **A store that does not match the shared metadata ref.** git-meta serializes its SQLite store as a commit on top of
  `refs/meta/local/main`, and that commit is what gets pushed. A store that lacks values the ref holds (a new, deleted
  or emptied `.git/git-meta.sqlite`; before 2.7.33 a **linked worktree**, which had its own store while the refs are
  shared; a ref fetched by hand) would publish their deletion. vci first copies into the store every value of the ref it has no row
  and no deletion record for (and the ref's deletion records that are newer than the store's row), printing
  `note: restored N entries`. `vci run`, `vci fetch` and `vci push` work in any worktree;
- **a serialization or push that would drop someone's values.** vci serializes the store's changes onto
  `refs/meta/local/main` itself; when git-meta must do it instead (filter or prune rules, a set or list value, a
  changed value this clone never fetched), git-meta rebuilds each changed target from the rows it holds values for,
  which leaves out the values this clone never fetched. Since 2.10 git-meta writes that
  commit in a scratch git directory of its own (`<git common dir>/vci-serialize-<pid>`, whose objects and store are
  symbolic links to the repository's), vci puts the left-out values back at the blobs the previous commit held, and
  only then moves `refs/meta/local/main`, from the commit it read (compare-and-swap): a process killed at any instant,
  or a step that fails, leaves the ref at the previous commit or at a checked one, and the store's marker of what is
  serialized, which git-meta moves first, is put back (at once, or by the next command after a kill) so the next
  serialization writes the same changes again. Before, git-meta moved the ref itself and vci checked afterwards: on
  6 November 2026 a vex laptop's push failed on the marker write (most likely `database is locked`) between the
  two, and its local metadata commit dropped 4,484 shared manifests and objects. A failed marker write after vci's own
  serialization moved the ref is no longer an error at all (the next serialization writes the same entries again,
  which changes nothing); it used to hand the same changes to git-meta. If serializing would drop a value without a
  deletion record in the store (a `meta:filter` / `local:meta:filter` rule that excludes or routes `vci:` keys), vci
  moves nothing and stops with an error;
- **a local metadata commit that lost shared values** (since 2.10). The published tree holds every value of the
  remote tip except those this store holds a deletion record for. A push that finds values of the remote tip missing
  from the local metadata without a deletion record (a clone that a vci before 2.10 left with an unchecked git-meta
  serialization, as above) puts them back at the remote's blobs, without downloading them, gives the store a row for
  each it has none for (not fetched, as a fetch makes it), prints `note: restored N value(s) of <remote>'s
  refs/meta/main that this store had lost without deleting them (first: <target> <key>)` and pushes; before, it
  refused (`pushing would delete N value(s) of <remote>'s refs/meta/main that this store never deleted`) on every
  attempt until the store was reset by hand. `vci fetch` does the same after merging (from the difference between
  the fetched tip and the local commit, so a fetch with nothing lost pays one `git diff-tree`), so this clone's plans
  read those values again; a failure there is a warning, never a failed fetch. Only `vci prune`, `git meta rm` and
  deletion records fetched from the remote delete anything;
- **a fetch or push killed half-way** (since 2.10). `git fetch` moves the tracking ref (`refs/meta/remotes/main`)
  before vci merges, and `git push` moves it too (the remote's fetch refspec maps it), before vci moves its own refs.
  A merge with a history rewritten since (see [Keeping the store small](#keeping-the-store-small), item 5) needs the
  newest tip this clone had; the marker beside the store (`vci-materialized-<ref>`) now names the commit each push
  published as well as each merged tip, a fetch notes the tip it moves the ref from (`vci-materialized-<ref>.unmerged`)
  until its merge is done, and a rewrite's commit names the local commit it publishes (`Rewrite-of: <id>` in its
  message), so a process killed between git's move and vci's (the 5-minute timeout of a CI step, a cancel) leaves
  nothing a later merge takes for this clone's own additions, and a CI cache saved in that state publishes nothing
  deleted since, however often it is restored. Before, the merge took the tip before this clone's last push as its
  base: what that push published, if another clone then deleted it and rewrote the history, was published again (by
  every job restoring such a cache), and the clone's own deletion of a value its killed rewrite had published was
  undone. Whatever the base, a merged tree no longer holds both a value and the deletion record of its key where the
  record is the newer change: an attestation's record always is (its key is never written twice), a manifest's or
  object's when this store wrote the value no later than the record; the record is kept (`note: the merge held both
  a value and a deletion record of N key(s); the record, the newer change, was kept`). A key the fetched tip itself
  holds both of keeps the value, as git-meta's parse does;
- **a metadata ref naming a commit this clone lacks** (since 2.10: a CI cache restored with its refs but not every
  object they name). Every `git fetch` failed (`fatal: bad object refs/meta/local/main`: git checks every ref), and so
  did every serialization, until the ref was removed by hand. A fetch or push now deletes such a local metadata ref
  or tracking ref with a warning (`refs/meta/local/main named <id>, which this clone does not have ...: deleted it`):
  the next serialization writes the whole store as a new local commit, which is merged with the remote's tip like any
  local history, and the tracking ref is fetched again. (A marker naming the remote's tip no longer skips that merge:
  only a local commit that contains the tip does, for the primary remote);
- **entries git-meta cannot read.** One tree entry whose name is not UTF-8, or whose target git-meta cannot serialize
  (a path target under 3 bytes), used to make every fetch and push fail, and the second kind stayed in each clone's
  store. vci leaves such entries out (a deterministic commit on top of the fetched tip without them, which the next
  `vci push` publishes), deletes store rows git-meta cannot serialize, and warns. The stock `git meta pull` still
  fails on such a tree until a vci push removes the entries;
- **shared settings.** git-meta's auto-prune (`meta:prune:max-keys`, `meta:prune:max-size`) and filter rules
  (`meta:filter`) are metadata on the `project` target: **anyone who can push metadata can turn them on for everyone**.
  With auto-prune set, every `git meta serialize`/`git meta push` by anyone drops the least recently written keys,
  attestations included, from the remote, and a fetch then removes them from every store, the signer's own included
  (git-meta applies a drop without a deletion record as a delete). vci's own push never prunes; `vci fetch` and
  `vci push` warn when such a setting is present and when a fetch removed attestations that had no deletion record.
  Pruned attestations only make their units run until they are attested again. To turn it off: `git meta rm project
  meta:prune:max-keys` (and `max-size`), then `git meta push`.

**Merges cannot cost more than a skip.** Two signers, or one signer's two machines attesting different units or
inputs, write different keys, and git-meta's merge keeps keys added on either side (three-way merge: "only in local" /
"only in remote"; baseless two-way merge: union of non-overlapping keys). The one overlap is the same signer attesting
the same unit and inputs on two machines: both envelopes vouch for the same thing, and git-meta keeps one of them. A
deletion (tombstone, `git meta rm`, `vci prune`) loses to a concurrent re-attestation of the same key. A value deleted,
overwritten, pruned by git-meta's auto-prune, or never fetched only means the unit runs. Nothing in the store is
trusted: only an envelope signed by a key in the base commit's `allowed_signers` (or keylessly, by an identity of its
`identities.toml`), for exactly this unit, repository, toolchain and inputs, skips anything. Anyone with push access
to the metadata remote can write or delete metadata, exactly as with any other ref.

Interoperability, checked by the tests against `git-meta` 0.1.13 when it is installed: values vci pushes are
readable with `git meta pull` + `git meta get`; values set (`git meta set`) or deleted (`git meta rm`) with the CLI and
`git meta push`ed are what `vci fetch` + `vci plan` see.

`vci run` writes a project's units into git-meta's local store (`<git common dir>/git-meta.sqlite`, the one every
worktree of the clone shares) in one transaction (since 2.8;
before, a commit for each manifest, attestation and removal), with the statements git-meta's own `set` and `rm` run,
and prints each `vci: attested …` line once it has committed: another `git meta` or vci command sees all of them or
none, and a transaction that fails refuses every unit it held.

### SQLite

`VCI_STORE=sqlite` (since 2.8.0) keeps the attestations of one repository in one SQLite file, by default
`<git common dir>/vci-store.sqlite` (`.git/vci-store.sqlite`): the clone's linked worktrees share it, as they share
git-meta's store since 2.7.33. `[store.sqlite] path` (relative to the git common directory, without `..`) or
`VCI_STORE_URL=sqlite:<path>` (absolute, or relative to the git common directory) puts it elsewhere. It is never
`.git/git-meta.sqlite`. Keep it off network file systems: SQLite's WAL mode needs shared memory.

- **Created by the first write.** Reading a missing file (`vci plan`, `vci fetch`, `vci store info`) creates nothing:
  the store is absent, and the plan warns `no attestations are available in the sqlite store (the first `vci run`
  creates it)` and runs everything. The first `vci run` creates the file and its schema (version 1).
- **Writes** (WAL, `synchronous=NORMAL`; `VCI_STORE_SYNC=off` turns syncing off, and unlike git-meta's store it does
  not do so on its own when `CI` is set): `vci run` writes a project's units in one transaction (since 2.8), and each
  `vci: attested …` line is printed once it has committed; other writes commit one by one. Two vci processes writing
  at once wait for each other, at most the store timeout (`[store] timeout`, `VCI_STORE_TIMEOUT_SECS`, default 30 s),
  after which the unit is refused. A removal (supersession, `vci prune`) is immediate, and a manifest is removed only when no attestation
  references it and no other manifest is built on it.
- **Nothing to exchange.** `vci fetch` prints `vci: the sqlite store at <path> is local: nothing to fetch (N
  attestations stored)`, `vci push` prints `vci: nothing to push: the sqlite store is local; attestations were stored
  when vci run made them`, and both exit 0, so a workflow that switches store keeps working; `--remote` and `vci push
  --rewrite-history` exit 2. To share the file, copy it, for example as a CI cache; parallel jobs writing copies of
  one file lose each other's writes (the last cache saved wins).
- **One consistent file.** Each command checkpoints the write-ahead log when it closes the store, so no `-wal` or
  `-shm` file is left behind and a cache of the file captures everything.
- **Files it will not use.** A read-only file, or one in a read-only directory, is read, and writes to it are refused
  (`sqlite store refused to write: …`). A file that is not a vci store (another SQLite database, git-meta's store, a
  file that is not a database) is never written, and the store is unavailable; a vci store of a newer schema says to
  upgrade vci. Both fail open.
- **Hints.** The plan's memo of passing attestations and its flags are kept in the file (memo entries older than a
  week are forgotten), as git-meta keeps them in its store.

### PostgreSQL

`VCI_STORE_URL=postgres://<user>:<password>@<host>[:<port>]/<database>` (since 2.8.0; also `postgresql://`, or a
libpq `key=value` string) keeps the attestations on a PostgreSQL server that every machine reads and writes at once:
no push, no fetch, no cache.

- **The URL is a secret** when it holds the password, and comes from `VCI_STORE_URL`, else from `[store] url` in
  `vci.toml` without a password (`postgres://vci@db.example.com/ci`), the password then printed by `[store]
  token_command` (see [The credential from a command](#the-credential-from-a-command)). vci removes `VCI_STORE_URL`
  from its own environment as it starts, so it is in no environment vci builds for a test, probe or hook (`VCI_*`
  variables otherwise reach every test process), and never prints it: `vci store info`, errors and `vci fetch` show
  `postgres://***@db.example.com:5432/ci`, and the metrics log records only the store's kind. A test that goes
  looking can still read it from the environment vci, or the CI step's shell, started with (see [what vci cannot hide
  from a test](#what-vci-cannot-hide-from-a-test)), so a job that runs untrusted pull-request code gets a role with
  `SELECT` only, or no URL. In GitHub Actions, put it in a secret of an environment; pull requests from forks get no
  secrets, so their jobs cannot read the store and run every test.
- **TLS.** Without `sslmode`, TLS is required, except for `localhost`, `127.0.0.1`, `::1` and Unix sockets, where it is
  preferred. Certificates are always verified, against the webpki roots plus the CA file of
  `?sslrootcert=/path/to/ca.pem`, which vci reads itself; `verify-ca` and `verify-full` mean `require`, `allow` means
  `prefer`. A server whose certificate cannot be verified fails even under `prefer` (no fall back to plain text): give
  a self-signed local server `sslrootcert`, or `sslmode=disable`.
- **Schema and namespace.** The tables live in schema `vci` (`[store.postgres] schema`), which the first write of a
  role allowed to create it creates (under an advisory lock, so concurrent first writers are safe). Until then reads
  answer as an empty store, and a role that may not create it gets `postgres store is not set up: the first vci run
  with a role allowed to create schema vci creates it`. Every row carries the repository's namespace: by default its
  repository id (its first commit), so forks and mirrors share their attestations and unrelated repositories never
  do; `VCI_STORE_NAMESPACE` or `[store.postgres] namespace` sets another. A shallow clone cannot give the repository
  id (its first commit is where the clone was cut), so there the store needs `VCI_STORE_NAMESPACE`, with the same
  value everywhere, and fails open without it.
- **Bounded time.** Connecting waits at most 5 s (`VCI_STORE_CONNECT_TIMEOUT_SECS`, `[store] connect_timeout`), the
  TLS request, startup and authentication included, so a server or proxy that accepts and never answers costs the
  same as one that refuses; a
  statement at most 30 s (`VCI_STORE_TIMEOUT_SECS`, `[store] timeout`; ten minutes for `vci prune`), a lock at most
  10 s. After the first failure to connect, or the first wait that ran out, every later call of the command fails at
  once, so a server that is down costs one connect timeout per command, and the plan runs everything. Each vci process
  opens at most 8 connections (`[store.postgres] pool`, 1 to 64), named `vci <version> <command>` in
  `pg_stat_activity`.
- **The publication gate.** On git-meta nothing leaves a CI job unless it runs `vci ci --push`. A shared store would
  publish every write at once, so on PostgreSQL `vci ci` without `--push` signs but stores and removes nothing: it
  prints `vci: not storing N attestation(s): the postgres store is shared and vci ci was not given --push`, its
  `attested` line adds `(not stored: the postgres store is shared and --push was not given)`, and the audit log's
  `attested` entries carry `"stored": false` and `pushed` is `false`. `vci ci --push` stores (`pushed: true` means
  stored), as does a plain `vci run`: a developer publishing directly. Give pull request jobs and developers who should
  not publish a role that cannot write (below); a job that runs untrusted pull-request code must hold no password
  that can write, whatever it runs (see [what vci cannot hide from a test](#what-vci-cannot-hide-from-a-test)).
- **Batches.** A project's attestations are written in one transaction once its units are signed (in a few for more
  than 2,000 writes), and each `vci: attested …` line is printed only once that transaction committed. A transaction
  that fails refuses every unit it held (`signing or storing failed: storing the batch: …`), and nothing claims an
  attestation that was not stored.
- **Manifests.** A manifest nothing references is kept for an hour after it was last stored
  (`[store.postgres] manifest_grace`, at most 30 days), so another run storing the same manifest at that moment does
  not lose it; `vci prune` removes such manifests at once.
- **Hints.** The memo and the flags are tables on the server, per namespace, shared by everyone: a pull request's plan
  reads what main's plans remembered without any cache. They never fail: a role that cannot write them just leaves
  them alone.
- **Cost.** A plan reads with about a dozen statements, whatever the number of units (14 for 1,200 units in the
  tests), from a cache the handle fills in a few statements; a run writes 1,000 units in 5. Transfer, measured on a
  synthetic store of 600 Go units with three attestations of about 3 KB each and small manifests: 5.1 MiB for a plan
  that skips every unit and 11.4 MiB for one that runs every unit. On a real repository the input manifests (often
  megabytes) dominate.
- **Nothing to exchange.** `vci fetch` and `vci push` say the store is shared (`vci: the postgres store at
  postgres://***@…/ci schema vci namespace <id> is shared: nothing to fetch (N attestations stored)`) and exit 0;
  `--remote` and `--rewrite-history` exit 2.

Roles (one schema per deployment; there is no row-level security per namespace in this version, so any role that can
read the schema reads every repository's test ids, paths and content hashes on it, and any role that can write it can
write or delete any repository's rows, which only ever makes units run; set this up once per group of repositories
with the same readers, in a database, or a schema (`[store.postgres] schema`), of their own):

```sql
-- in psql, as an administrator
CREATE DATABASE ci;
CREATE ROLE vci_owner  LOGIN;   -- creates the schema: its first `vci run` does
CREATE ROLE vci_writer LOGIN;   -- trusted CI only: the default branch (vci ci --push)
CREATE ROLE vci_reader LOGIN;   -- pull-request jobs, and anyone who only plans
GRANT CREATE ON DATABASE ci TO vci_owner;
\c ci
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
\password vci_owner
\password vci_writer
\password vci_reader
-- once vci_owner's first `vci run` created schema vci, in database ci, where it is
-- (as the administrator, or as vci_owner, which owns it)
\c ci
GRANT USAGE ON SCHEMA vci TO vci_writer, vci_reader;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA vci TO vci_writer;
GRANT SELECT ON ALL TABLES IN SCHEMA vci TO vci_reader;
GRANT INSERT, UPDATE ON vci.memo, vci.flags TO vci_reader;  -- optional: the plan's hints
```

PostgreSQL 14 and earlier, and clusters upgraded from them, let every role create objects in schema `public`, where
`vci_reader` could create a function that vci, run later as `vci_writer` or any other role, calls in place of a
built-in one, with that role's rights; the `REVOKE` takes that away, and changes nothing on a cluster made by
PostgreSQL 15 or later. `\password` asks for the password without showing it and sends it to the server already
encrypted, so it lands in neither psql's history nor the server's log, as `PASSWORD '…'` in the SQL would. Never put a
password in SQL text or on a command line. Build each URL into its secret without showing it: paste one of these
lines, press Enter, and paste that role's password at the prompt (`read -s` shows nothing; `printf` is built into the
shell, so the password is never a program's argument). First `vci_reader`'s, for the repository secret:

```sh
printf 'vci_reader password: '; read -rs pw; echo; printf 'postgres://vci_reader:%s@db.example.com:5432/ci' "$pw" | gh secret set VCI_STORE_URL; unset pw
```

then `vci_writer`'s, for the `vci-attest` environment's:

```sh
printf 'vci_writer password: '; read -rs pw; echo; printf 'postgres://vci_writer:%s@db.example.com:5432/ci' "$pw" | gh secret set VCI_STORE_URL --env vci-attest; unset pw
```

One line at a time: pasted together, the first `read` takes the second line as its password, and the password typed
after it runs as a command and lands in the shell's history. Do not add a comment to them: zsh at its prompt reads
`#` as a word unless `interactivecomments` is set, and an apostrophe in such a comment opens a quote. They are for
bash and zsh: fish and dash reject `read -rs`, and ksh's `-s` saves what you paste to its history, so in those shells
run `bash` first.

The password goes in the URL percent-encoded where it holds `@`, `/`, `?` or `:`, so make it of letters and digits
only. A reader's `vci run` refuses each unit (`postgres store refused to write: permission denied for table
manifests`) and keeps the tests' exit code. Back up with `pg_dump -n vci`; `vci prune` keeps the tables small. The
site's [Choosing a store](https://pandelisz.github.io/cryptographically-verifiable-ci-runner/stores.html#postgresql)
page has every step.

### libSQL (Turso)

`VCI_STORE_URL=libsql://<database>-<organization>.turso.io` with `VCI_STORE_TOKEN=<a database token>` (since 2.8.0)
keeps the attestations in a [libSQL](https://github.com/tursodatabase/libsql) database, on Turso or on a `sqld` of
your own, which every machine reads and writes at once, with nothing to cache, fetch or push. Getting started, with
an ordinary database (not `--tursodb`: vci refuses `turso://` URLs), its URL
(`libsql://vci-<organization>.<region>.turso.io`, not a secret), a read-only token for pull-request jobs, which read
and store nothing, and one that can write for the default branch's job, which stores:

```sh
turso db create vci
turso db show vci --url | gh secret set VCI_STORE_URL
turso db tokens create vci --read-only | gh secret set VCI_STORE_TOKEN
turso db tokens create vci | gh secret set VCI_STORE_TOKEN --env vci-attest
```

Each token goes from standard input into its secret, never on screen or on a command line. `vci-attest` is an
environment limited to the default branch, whose secret wins over the repository's in the job that names it: that
job gets the token that can write, and pull-request jobs the read-only one. Give the two variables to the step that
runs vci, not to the job, so that the setup steps before it never see the token:

```yaml
- uses: PandelisZ/cryptographically-verifiable-ci-runner@v2
  env:
    VCI_STORE_URL: ${{ secrets.VCI_STORE_URL }}
    VCI_STORE_TOKEN: ${{ secrets.VCI_STORE_TOKEN }}
```

The main-branch job (`environment: vci-attest`) stores what it attests with the action's `signing-key` or `oidc`,
which pass `--push`. Without the action, run `vci ci` as before, with `--push` in that job only, and drop a `vci fetch
--remote origin` step, which exits 2 on any store but git-meta. Developers whose `vci run` should store get a token
that can write through `[store] token_command` (below), signed in to its tool on their own machines, so that nothing
needs exporting. A machine that should only plan, or an agent's sandbox, gets `VCI_STORE_URL` and a token of its own
(read-only unless it should store) in its environment instead, never a person's `com` or 1Password session, which
would open every secret the account can read to the code it runs. The site's
[Choosing a store](https://pandelisz.github.io/cryptographically-verifiable-ci-runner/stores.html#turso) page has
every step. `vci.toml` can name the database and how to fetch a token (since 2.8.0; see [The credential from a
command](#the-credential-from-a-command)), and CI's two secrets still win there:

```toml
[store]
backend = "libsql"
url = "libsql://vci-vex-composal.aws-eu-west-1.turso.io"
token_command = ["com", "secrets", "get", "vci-store-token", "--org", "vex"]
```

The store has three modes:

| mode | selected by | reads | writes |
|---|---|---|---|
| remote | a `libsql://` `VCI_STORE_URL` or `[store] url` (an `https://` or `http://` one with `VCI_STORE=libsql` or `[store] backend = "libsql"`) | from the server, a plan in a few dozen requests | to the server, a project's units in transactions of whole units of at most 1 MiB each |
| replica | the same plus `VCI_STORE_SYNC=replica`, `VCI_STORE_REPLICA=<file>` or `[store.libsql] replica = true` | from a local file, `<git common dir>/vci-store.libsql`, synced from the server when a command first reads it (and at its later prefetches) | to the server, then to the file |
| local | `VCI_STORE=libsql` without a URL, or `VCI_STORE_URL=file:<path>` (no `?query` or `#fragment`) | from `<git common dir>/vci-store.libsql` | to the file |

- **The token is a secret**, like PostgreSQL's password: `VCI_STORE_TOKEN`, else the URL's `authToken` parameter,
  else what `[store] token_command` prints. vci removes both variables from its own environment as it starts, so they
  are in no environment it builds for a test, probe, hook or token command (a test that goes looking can still read
  them: [what vci cannot hide from a test](#what-vci-cannot-hide-from-a-test); give a job that runs untrusted
  pull-request code a read-only token, or none), and never prints a token: `vci store info` says `token: (set)` (or
  `token: (from token_command: <command>)`), and shows the URL with its host and port only (a path as
  `/<path>`; of the query only `tls`, `authToken=***` and `***` for anything else). A URL with another query
  parameter (a `token=` or `jwt=` by mistake) is refused without printing it or its name. A read-only
  token reads, and stores nothing (`libsql store refused to write: …`, keeping the tests' exit code); a missing or
  refused token (`the server asks for a token: set $VCI_STORE_TOKEN (or [store] token_command)`) makes the store
  unavailable, and every unit runs.
- **A database that takes no more writes** (over its quota: `Operation was blocked: …`; at its size limit: `database
  or disk is full`) is treated as a read-only token is: the plan reads it, and `vci run` stores nothing (`libsql
  store refused to write: … the server takes no more writes …`), keeping the tests' exit code.
- **Shared at once** (remote and replica), as PostgreSQL: `vci ci` without `--push` signs but stores nothing (the
  publication gate), the plan's memo and flags are shared on the server, a manifest nothing references is kept for an
  hour after it was last stored (`vci prune` removes it at once), and `vci fetch` and `vci push` say the store is
  shared.
- **Namespaces.** One database can hold many repositories, each in tables of its own (`vci_<hash>_attestations`, …)
  named after its namespace: the repository id, or `VCI_STORE_NAMESPACE` or `[store.libsql] namespace` (a shallow
  clone needs one). A token covers the whole database: it reads every repository's test ids, paths and content hashes
  there, and one that can write can delete them, so use a database per repository, or per group of repositories with
  the same readers. The first `vci run` with a token allowed to create tables creates them; until then reads find an
  empty store.
- **TLS.** `libsql://` and `https://` are HTTPS, verified against the webpki roots; `libsql://…?tls=0` and `http://` are
  plain HTTP (a local `sqld`, `turso dev`).
- **Bounded time.** Connecting, and waiting for the server's first answer, takes at most 5 s
  (`VCI_STORE_CONNECT_TIMEOUT_SECS`): a server or proxy that accepts and never answers costs that. A later request
  waits at most 30 s (`VCI_STORE_TIMEOUT_SECS`; ten minutes for `vci prune`); one that runs out of time is sent once
  more on a new connection (since 2.9.0), so a slow answer while other jobs write costs that request a second try. A
  server that cannot be reached, or a request out of time twice, makes every later call of the command fail at
  once, so a server that is down costs one or two timeouts, and the plan runs everything. A plan reads its values in
  several requests (since 2.9.0), so a request that fails costs only its own units, which run: 100 values to each of
  the first ones, as many at once as `min(VCI_JOBS, 4)`, then requests sized from how long the answers took beyond
  the wait every answer has (each aimed at 15% of the timeout, 25 to 400 values), fewer at once when one takes more than half of the timeout; each
  request brings the input manifests and base manifests its values need; a request out of time is read again in
  halves, not whole. The whole read is given two timeouts (one more per 800 values beyond 1,600), the units not read
  by then running, and once a read ran out of time the plan's later reads of values end when it did, so a slow link
  costs the plan that once, not once per round. `vci run` writes its units in transactions of at most a megabyte, one
  right after the other (since 2.9.0), so that none holds the database's one write lock for long, halving them (down
  to 256 KiB) after one runs out of time and doubling them again while they commit fast, and never splits a unit
  across two transactions; a transaction that runs out of time asks the server (within a quarter of the timeout, at
  most 5 s) whether it was stored and is sent again as it was after a pause if not (each transaction carries a nonce,
  so that should the first copy commit late, whichever copy comes second is refused and it is applied once), and only
  the units whose transaction still fails are not attested (`signing or storing failed: storing the batch: …`); the
  rest are. A command spends at most two timeouts in all on writes that fail (60 s at the default) before it stops
  writing, and on writes in all, those that succeed included, at most six timeouts plus one for each 4 MiB its
  transactions stored (180 s at the default, and 7.5 s more for each MiB stored): then the units it has not sent are
  not attested (`this process's writes … timed out after …`) and run again next time, and removing unreferenced input
  manifests after the run is skipped with a warning, so a server that takes writes slowly costs a job a bounded time
  while one that keeps storing finishes a large job's writes. A unit reported not attested may still have been
  stored, when its transaction ran out of time, was given up and committed afterwards; the next plan then finds it.
  The timeout (`[store] timeout`, `VCI_STORE_TIMEOUT_SECS`) sets both. The plan's memo and flags are written
  only when new, and each such write waits at most 5 s and never stops the command. A command sends the store one
  write transaction at a time (since 2.10.1): the server applies one at a time anyway, so a write another of the
  command's threads has meanwhile waits in vci, holding no connection, until the one before it was answered, rather
  than in the server's queue for its write lock, which `sqld` 0.24.32 can leave stalled for good when several writers
  wait in it. The wait is the other write's time, not the server's answer to this one: it counts against no request
  timeout, no retry time and no transaction's size, and a waiter gives up (`waiting for this handle's write under way
  timed out after …`, a write not sent, latching nothing) only when the write before it holds its turn past the most
  its requests may take, which a working client never does; a hint's write gives up after at most 5 s. A transaction that
  failed keeps the turn until its failure is counted, so a server that stops answering writes fails a command's
  threads together within the retry time above (two request timeouts of writes that failed, one at a time: about
  4 s for six threads at a 2 s timeout), the breaker naming the server's timeout (`writes kept failing (libsql store:
  a request timed out after 2s), ...`). A turn lasts the whole round trip, so one command's writes take turns over
  the link's latency too: 12 puts from four threads behind a link that held each answer 100 ms took 1.3 s instead of
  0.34 s sent at once. `vci run` writes from one thread, so this costs it nothing (2.10.1 as first merged gave each
  wait the request timeout and counted one that ran out as a write that failed: four threads behind a link that held
  each answer 1.5 s, at a 4 s timeout, lost 6 to 9 of their 12 puts to a healthy server and latched the breaker
  naming the wait). A statement the server refuses (a trigger, say) costs the unit it writes: `vci run` reports it
  and exits 2 after the run.
- **Compressed values** (since 2.9.0). `[store] compress = "zstd"` in `vci.toml`, or `VCI_STORE_COMPRESS=zstd` (which
  wins: `VCI_STORE_COMPRESS=off` turns it off for one command), stores each attestation and input manifest
  compressed (about 3x smaller for vex's; they travel at about two thirds of their size, as hex). On vex's Turso database,
  measured from a laptop while vex's CI wrote, the time a write took swung more with that load than with
  compression (three processes of 100 units each, interleaved: 8.2 to 104.9 s compressed, 10.3 to 132.4 s as they are), so
  compression is no promise of faster writes on a busy database.
  `vci store info` shows `compress` and where it came from. A vci older than 2.9.0 refuses a `vci.toml` that sets
  `[store] compress`. Every vci from
  2.9.0 reads both forms; 2.8.1 and earlier read a compressed value as one they cannot read, and run its unit (never
  skip it wrongly). A replica file (`VCI_STORE_SYNC=replica`) that 2.8.1 synced while compressed values were written
  left them out and keeps lacking them after the upgrade until it syncs in full, which 2.9.0 does once on a file
  2.8.1 synced (deleting `<file>.sync` beside it forces that with any version). So set it for every writer of a database (CI's jobs, and developers who store) once every machine
  that plans from it runs 2.9.0 or later (in `vci.toml`, once every vci that reads the repository is); values stored
  before stay as they were until their units are attested again.
- **Superseded manifests go with their attestations** (since 2.9.0): a write that replaces or removes an attestation
  also removes the input manifest only it referenced, once that was stored more than an hour before (vex's database
  held ten unreferenced manifests for each referenced one, 730 MB). `vci prune` removes the ones left from earlier.
- **A record of 5,000,000 bytes or more is not stored on a server.** `sqld` refuses such a row, so vci refuses a unit
  whose attestation or input manifest is that large, alone (`signing or storing failed: the libsql store does not
  support storing a record of 5,000,000 bytes or more …`, keeping the tests' exit code), and stores the rest of the
  project. That unit runs every time on a libSQL server; the other stores have no such limit. When the units' shared
  input manifest is that large, it is not stored (a warning), and each unit's manifest is stored whole instead.
- **The replica** suits machines that keep their clone (a laptop, a self-hosted runner): each command syncs only what
  changed since the last, in one request, then reads locally, and syncs the changes again where it reads the store
  again (`vci run` before it supersedes, the plan's later rounds). A sync that fails warns `vci: warning: cannot sync
  the libsql replica …; reading the replica as it is`, and `vci plan`, `vci run` and `vci ci` read the file as it was
  (a stale replica only makes units run; writes then fail and units are not stored), while `vci store info`, `vci
  fetch`, `vci push` and `vci prune` exit 2. An ephemeral runner's first sync reads the whole namespace, which grows
  over time, while a remote plan reads only the attestations it checks, so there the replica is no faster than remote
  (Cost, below). `vci-store.libsql.sync` beside the file records which server and namespace it copies, and up to
  where; a namespace dropped and created again, or restored, is synced again in full. A file without it, such as a
  local-mode store, or one that is not a database, is never used as a replica, and stores nothing.
- **The local mode** is the SQLite store under another name: the same file format, writes and limits (see
  [SQLite](#sqlite)); a `vci-store.sqlite` can be copied to `vci-store.libsql` and back.
- **Cost.** A plan reads a server in a few dozen requests (vex-api's 1,652 values in 8 to 11), and `vci run` writes
  a project's units in transactions of at most 1 MiB of values or 64 attestations, one request each (2.8.1: one of
  up to 8 MiB, which held the database's one write lock while it was applied). From a laptop to vex's Turso database
  on 28 October 2026, a read-only plan of vex-api took 7.3 s median (2.8.1: 13.2 s), and 2.8.1 lost every attestation
  of a 500-unit write in two of three runs, and of three 350-unit writes at once, where 2.8.2 lost none; three Rails-sized writers at once (800
  units, 28 to 31 MB each) took 142 to 152 s each on a quiet database, uncompressed, and compressed wrote 2.5 to 3
  times faster than uncompressed ([STORE-BACKENDS.md](STORE-BACKENDS.md), section 18, "Measured"). On a synthetic store of 1,200 Go units attested
  three times (3,600 attestations of about 3 KB) on a local `sqld`, the store's part of a plan that skipped every unit
  took 0.5-0.6 s remote against 0.01 s from a SQLite file, a replica's first sync of everything 0.6-9 s on a heavily
  loaded laptop and a sync with nothing new 0.04 s, and `vci run` wrote 1,200 attestations and manifests in one
  request of 0.14-0.25 s. Over the internet each request adds a round trip: from vex's GitHub runners to Turso's
  hosted service (aws-eu-west-1, 27 October 2026, 2.8.0), a plan of 2,291 Rails units that read 1,638 attestations
  took 4.8-10.1 s, one on an empty namespace 1.2 s, and storing 819 attestations 22-42 s, in a namespace of at most
  3,276 attestations ([benchmarks](https://pandelisz.github.io/cryptographically-verifiable-ci-runner/benchmarks.html#turso-hosted)).
  A replica on an ephemeral runner was no faster than remote there.

### Keeping the store small

**Since 2.10.3 a push does it, and since 2.11 all of it.** On git-meta, `vci push` (and `vci ci --push`) cleans the
store before it publishes, decided from the keys and from what is already in the clone: nothing is fetched or read
from the remote, so a CI job's lazy clone does it in the time it takes to list the keys. Nothing needs scheduling or
running by hand for the store to stay the size of what plans use. `VCI_STORE_AUTO_PRUNE=0` turns all of it off;
`VCI_STORE_AUTO_PRUNE=N` keeps N attestations a unit instead of 4. A failure is a warning and the push goes on. In
order:

1. **Expired attestations (2.11).** An attestation whose key says it was issued longer ago than the longest
   `max_ttl` (the top-level `[policy]` one and every project's) of `vci.toml` in the working tree, at the base
   commit (`vci ci --base-ref`, else resolved as `vci plan` resolves it: `VCI_BASE_REF`, `GITHUB_BASE_REF`,
   `origin/HEAD`, `origin/main`, ...) and at the tip of every branch, remote-tracking branch and tag in the clone,
   plus an hour for clock skew, goes: under each of those policies it has expired, or was signed for longer than the
   policy allows, and a plan skips with neither. `vci: removed N of M attestation(s): issued more than 30d ago, the
   longest [policy] max_ttl of vci.toml here, at the base commit and at every branch and tag tip, so expired or
   refused by every plan`. A plan judges an attestation by its base commit's policy, so a branch that lowers
   `max_ttl` in its own `vci.toml` (or a typo such as `"1h"`) does not shorten what its base or another branch in
   the clone accepts. Nothing is removed by age when the base commit cannot be resolved, a
   tip's `vci.toml` is not in the clone (a partial clone of the code) or a `max_ttl` does not parse. Not covered: a
   branch the clone does not have whose `vci.toml` allows longer than all of these (a CI clone has only its own
   branch and its base); its older attestations go, and its units run once and are attested again.
2. **Superseded attestations (2.10.3).** Of each unit's attestations by one signer, those older than the 4 newest,
   except one made on a tree some branch or tag has at its tip: `vci: removed N of M attestation(s): older than the 4
   newest of their unit and signer, ...`. A key that does not say when it was issued (before vci 2.2) is left alone
   by both rules.
3. **Objects and run links (2.11).** Since 2.11 a run writes, beside its records and in the same transaction, a
   *run-object link* for each format-3 object it put or named again (`vci:run-object:<hint>:<signer>:<kind>:<id>`:
   the key hint and signer its records carry, and the object). A record names only objects of its own run, so a
   push knows from keys alone which objects the remaining records may name: those the links of runs with a record
   left name (and the shape and state of each run-state link whose hint a record carries). It removes the hdr,
   tables and shape objects nothing names, the state objects nothing names or whose newest such run was issued more
   than `[store] explain_hashes_days` ago, and the links of runs with no record left: `vci: removed N object(s) no
   remaining attestation names, N state object(s) (...) and N link(s) of runs with no attestation left`. An object
   or link written after the push began (a `vci run` beside it names an object again) stays, checked in the same
   transaction as the delete, and a run whose hint was issued less than an hour ago counts as having records
   (`VCI_STORE_RUN_GRACE_SECS`). **Records made before 2.11** wrote no links and may name any object: a push reads
   their values when every one of them is in the clone (local reads, at most 10,000) and keeps what they name;
   otherwise (a CI job's lazy clone) it removes no hdr, tables or shape object and says `vci: note: kept every hdr,
   tables and shape object: N of the M attestation(s) made before vci 2.11 have no value here ...`. Such records go
   as they are superseded (rule 2) or expire (rule 1, at most `max_ttl` after the last one was made), and the push
   after that removes every object nothing names, those older runs left included. **Another clone** that names an
   object again (the same inputs give the same object) after this one fetched, and pushes first: this clone's push
   merges that clone's records and links before it publishes, and the merge puts back an object it removed that a
   link of a run with a record left names (keys only: that record's value need not be here), as it has put back,
   since 2.10, the objects of the records whose values are here. The object's value is fetched from the remote's tip
   when the clone does not hold it (a CI job's blobless clone never fetched the values of objects only other runs
   name); when that fetch fails the push fails as a whole and publishes nothing (`cannot put back N object(s) ...:
   fetching their values failed`), and the next push tries again. **A vci before 2.11 writing meanwhile** (a laptop
   or a pinned workflow still on 2.10, while CI runs 2.11): its record has no links, so while the clone holds such a record whose value is
   not here (one arrived in the merge), the merge puts back every object this clone removed that the remote still
   holds (the cleanup of objects waits until such writers have moved to 2.11; an object the remote has already
   removed, by a `vci prune` elsewhere for instance, is put back only when a record read here or a live link names
   it). A clone that holds the values of more than 10,000 records made
   before 2.11 does not read them and keeps every hdr, tables and shape object: `vci: note: kept every hdr, tables
   and shape object: the N attestation(s) made before vci 2.11 may name any of them and they are more than the 10000
   a push reads`. One push removes at most 10,000 objects and links (`VCI_STORE_REMOVALS_MAX`), hdr, tables and
   shape objects first, and leaves the rest for the next push: `vci: note: left N more object(s) and link(s)
   nothing names for the next push (at most 10000 a push)`; each removal is a changed entry and a deletion record to
   serialize and send, so the first cleanup of a store of vex's size is spread over several CI jobs. **Not
   covered:** a family of links is a run's key hint and signer, and the hint has one-second resolution and names a
   tree, so a vci before 2.11 and a 2.11 run signing the same tree with the same key in the same second (parallel
   jobs of one commit in a mixed fleet) share it: the older vci's records then count as the 2.11 run's, and an hdr,
   tables or shape object only they name can go; their units run once and are attested again. Telling such records
   apart needs a key per record (about 34,000 more entries on vex) or a record key 2.10 cannot read. Before 2.11 only `vci prune` removed unreferenced
   objects, by reading every attestation, and its hour of grace counted from when a row was last fetched, so a prune
   from a fresh clone removed none (vex, 12 November 2026: 0); on 14 November vex's store held 40,753 objects no
   record named, 39% of its 104,721 entries.
4. **A long history (2.11, in CI).** In CI (`CI` set, as for `vci prune`), once the fetched metadata history is longer
   than `[store] history_max_commits` plus a share of up to half of it chosen per job (from `GITHUB_RUN_ID`,
   `GITHUB_RUN_ATTEMPT`, `GITHUB_JOB` and the process id), the push drops the published deletion records past
   `[store] deletion_records_hours` and publishes the store as one commit, as `vci prune` in CI does (item 5 below:
   with a lease, counted again after each attempt's fetch, on top of another clone's rewrite when it finds one):
   `vci: the metadata history has N commits, more than this job's limit of L ...: publishing the store as one
   commit`. A rewrite fetches every value the clone lacks (git sends a parentless commit's whole tree), so the share
   spreads the jobs that cross the limit at the same time: the first one rewrites, and the others, whose fetch then
   finds a short history, push on top of it. At the default the history never passes 3,000 commits.
5. **Fewer repacks.** A batched value fetch that leaves 24 packs or more merges them (gix reads at most 32): a
   geometric repack, and where that fails (a partial clone on git before 2.45, Ubuntu 24.04's 2.43) since 2.11 the
   packs of at most 32 MB each, the smallest first and 256 MB at most, into one with `git pack-objects` of exactly
   their objects, instead of `git repack -A -d` of the whole object database (214 s on a vex runner on 12 November).

What a push does not remove: attestations under no project directory of `vci.toml`. A push from a branch cannot tell
whether another branch's `vci.toml` adds a project there (a CI clone has only its own branch's trees), so removing
them would take a new project's attestations from its branch whenever another branch pushed; rule 1 removes them
once `max_ttl` has passed. `vci prune` remains for the 2 newest instead of 4, `max_age_days`, the format-1 rule,
unreferenced manifests and the local file.

**Measured** (release build, macOS laptop, local bare remote, `crates/vci-cli/tests/measure_store_cleanup.rs`): a
synthetic store shaped like vex's of 14 November, 33,800 attestations (8,450 units, 4 each) from 1,032 runs that
each wrote 13 hdr objects, a tables, a shape and a state object, plus 43,488 hdr objects of 2,718 earlier runs none
of whose attestations remain (60,000 objects in all; 1,032 run-state links), pushed from a fresh lazy clone (`vci
fetch` 9 to 25 s). With the runs' links (records made by 2.11): the first push lists the keys and decides in 0.10 s,
removes 43,488 objects, 825 state objects (of runs issued more than 2 days ago) and 43,488 links in 2.8 s, and takes
33 s in all against 0.7 s with `VCI_STORE_AUTO_PRUNE=0` (13.5 s of it the push's fetch and merge, the rest
serializing and sending the deletions); the remote then holds 15,687 objects, exactly those the remaining
attestations' runs name. (That was one push removing all 87,801; a push now removes at most 10,000, so the same
cleanup is spread over 9 pushes. Their times were not measured; an independent run of the uncapped first push on
a vex-shaped store took 36 s against 8.3 s for 2.10.3, 11.6 s of it serializing 108,716 changed entries.) The next job's push spends 0.15 s on the cleanup (0.07 s for the attestations, 0.08 s for
the objects) and removes nothing. Without links (the store as vex's is, every record made before 2.11, no value in
the clone): 0.25 s, 824 state objects removed, no hdr, tables or shape object, and the note. A CI push past the
limit on that store after the cleanup (66,000 entries) published it as one commit in 9.5 s, 5.2 s of it fetching
the values the clone lacked. (A first version that removed everything in one SQLite savepoint took 281 s for the
87,000 removals: the statement journal is scanned after every statement; they are removed 500 to a savepoint now.)

**Why fewer hdr objects cannot be written without changing what is attested.** An hdr object is the global part of
a unit's attestation (toolchain, global inputs and their manifest), shared by a run's units whose global part is
the same. For node-test and Vitest the global manifest holds each test file's own snapshot file (`<file>.snapshot`,
`__snapshots__/<file>.snap`; a probe when missing), so each file has an hdr of its own; pytest has one per directory
(its `conftest.py` chain), Cargo one per package, Rails and Go one per run. vex's store held 53,855 hdr objects for
33,800 attestations (and 2,935 tables objects): its node:test projects write one per file whenever a global input
such as a lock file changes, and the hdr of every superseded attestation stayed. Moving the snapshot file into the unit's own manifest would let a run share one
hdr, but it changes the global input root every such attestation signs, so every node-test and Vitest unit would
run once; with rule 3 the per-file hdr objects go with their attestations, so their number follows the
attestations kept instead of growing.

Why: on vex the only `vci prune` ran in an hourly job. From 8 to 12 November 2026 that job was switched off, and
pull request jobs, each publishing an attestation of every file they ran, took the store from about 30,000
attestations to 289,159 (125 of each Rails file). A plan went from 9 s to 400 s: 99 s to fetch and merge the store,
then 288 s in round 2, which fetched and read every one of the 180,033 candidates of the 1,798 files it could not
skip (214 s of it in a `git repack` of the packs those fetches left).

**Round 2 reads a unit's newest candidates (2.10.3).** After its first pass a plan reads, for each unit it could not
skip, at most its 16 newest candidates not read yet (fewer when many units are left: 16,384 in all, 2 a unit at
least); `VCI_PLAN_CANDIDATES=N` sets the number a unit, `0` reads every one as before. A unit only an older
attestation covers then runs, and the plan warns: `the git-meta store holds more attestations of N unit(s) this plan
could not skip than a plan reads (16 newest each after its first pass): M older one(s) were not read, ...`. A store
a push or a prune keeps small never reaches the cap (vex's held about 10 a unit).

Since 2.10 a plain `vci prune`, run where attestations are made (a CI job that attests the default branch, before its
`vci push`), is what keeps every store small; nothing else needs scheduling. On git-meta the prune's deletions are
written in the local store only, and the push after it publishes them: prune, then push (vex's attest jobs end with
`vci prune || true; vci push || true`); a prune after the job's last push leaves its deletions unpublished until some
later push. Its steps, each with a setting under
`[store]` in `vci.toml` (the variable beside it wins; a vci before 2.10 refuses a `vci.toml` that sets one of these
keys, so during a rollout set the variable instead):

1. **Attestations.** Expired ones go, as before. Then, for each unit and signer, the current ones are ranked newest
   first by their signed `issuedAt`, and, in this order:
   - one that a plan of the checked-out commit's tree used (`vci plan` and `vci run` remember which attestation passed
     for each unit, in the store, for a week) stays: on the default branch's attest job, what that branch's plan uses is
     never removed by these rules (only by expiry; `--superseded` ignores this, as it ignores branches);
   - a format-1 record issued before the unit's newest format-3 record by the same signer goes (store format 3,
     2.9.0: the signer has moved on), unless `record_format = 1` is set (the fleet still reads format 1), or it was
     made on a tree some branch, remote-tracking branch or tag has at its tip and is within `max_age_days`, as any
     record there is (that branch's plan still skips the unit on it; such a record does not count towards `--keep`,
     and goes once it is older than `max_age_days`); a format-1 record issued after it (a writer still on format 1)
     is ranked with the rest;
   - of the rest, the newest stays: no rule but expiry leaves a unit without an attestation by a signer that had one;
   - one issued more than `max_age_days` ago goes (default 14, `VCI_STORE_MAX_AGE_DAYS`, `--max-age DAYS` for one run,
     0 for no limit), **even when it was made on a tree some branch or tag still has at its tip**: before 2.10 such
     an attestation was kept until it expired, however stale the branch;
   - one of the `--keep` newest (2), or made on a tree some branch, remote-tracking branch or tag has at its tip, stays;
     the others go.

   The summary line counts each rule: `vci prune: attestations by rule: 60 expired, 4237 beyond the 2 newest of their
   unit and signer, 0 older than 14 day(s) (not their unit's newest), 291 format-1 (older than their unit's newest
   format-3 attestation by the same signer)`, then `vci prune: N format-1 attestation(s) remain (...)` or `vci prune: no format-1
   attestation remains` (`vci store upgrade --finish` then ends the migration, on git-meta too). On SQLite,
   PostgreSQL and libSQL the same rules run on the signed statements the columns and key hints point to (a column
   or hint only chooses what is read).
2. **Input manifests** no remaining attestation references go, as before; since 2.10 a referenced manifest the store
   does not hold at all no longer keeps every manifest (its attestation cannot be verified anyway; on vex one such
   reference kept all 24,681), only one that is stored and cannot be read does.
3. **Objects**: the unreferenced ones and the state objects older than `explain_hashes_days`, as in 2.9.0.
4. **git-meta: deletion records.** The deletion records older than `deletion_records_hours` (default 6, 0 to 720,
   `VCI_STORE_DELETION_RECORDS_HOURS`; 24 before 2.10) whose deletion is published are dropped from the local store
   and the local metadata tree, and the next push publishes the drop (a push also drops them once there are 2,000
   past the window, `VCI_DELETION_RECORDS_DROP_AT`; `VCI_DELETION_RECORDS_KEEP_SECS` still wins over the setting).
   A deletion is published once neither the local metadata tree nor the remote tip this clone last fetched or pushed
   holds the value; until then its record stays however old, and the prune says so: `vci prune: 0 of 2 deletion
   record(s) older than 0 hour(s) dropped ([store] deletion_records_hours); 2 more past the window kept until a `vci
   push` publishes their deletion` (the records a prune has just written, with `deletion_records_hours = 0`, go at
   the first prune after the push that publishes them). Dropped before, the record of a deletion nothing had
   serialized left the store with neither the value nor a record of its deletion, and every push and fetch from that
   clone was refused; one serialized but not pushed let the push put the value back. On vex on 6 November 2026 the
   shared tree held 148,423 attestation deletion records: 145,306 written in the 24 hours before (each run
   supersedes the last one's attestations, most within hours of their issue) and 22,897 in the last 6, so the
   window decided the tree's size, not the drop. A record only matters to a clone whose metadata history does not
   reach the deletion: any merge with a history that has the value deletes it without one, and so does a merge of a
   rewritten history with a clone that fetched before the rewrite (item 5). A clone that has never fetched a tip
   holding the value cannot bring it back; one whose last fetched tip is not in its local metadata history (for
   example a tip of another remote) publishes the value again once; the value is an attestation that was superseded,
   has expired or aged out, or a manifest or object nothing references, so it costs at most a candidate read, the
   next `vci prune` deletes it again, and the clone, whose history now reaches that deletion, does not bring it back.
   No push is refused for it: the push check only refuses to drop a value of the remote tip that this store never
   deleted.
5. **git-meta: history.** Once the metadata history fetched from the remote has more than `history_max_commits`
   commits (default 2000, `VCI_STORE_HISTORY_MAX_COMMITS`, 0: never), `vci prune` in CI (the `CI` variable set to
   anything but empty, `false` or `0`, as GitHub Actions and most CI services set it) publishes the store as one
   commit without parents, as `vci push --rewrite-history` does (with a lease on the tip it fetched; it fetches every
   value the tree holds that this clone lacks, since git sends a parentless commit's whole tree), and prints `vci
   prune: published the store to <remote>'s refs/meta/main as one commit`; then `vci push` has nothing to send.
   Elsewhere (a laptop) it publishes nothing and says how: `vci prune: note: the metadata history has N commits, more
   than [store] history_max_commits = 2000: `vci push --rewrite-history` publishes the store as one commit (`vci
   prune` does that itself only in CI, where CI is set)`; `CI=true vci prune` does what CI does (before, a prune past
   the limit published a rewrite wherever it ran). The history this clone last fetched only decides whether to try: the push
   counts again after its own fetch, on every attempt, and when another clone has rewritten the history since (vex's
   two hourly attest jobs, `attest` and `attest-rust`, prune at the same time), it publishes the store on top of that
   rewrite instead (`vci prune: <remote>'s refs/meta/main was published as one commit since this clone last fetched
   it: published the store on top of it`). Of two rewrites racing, the second one's lease fails, and its next attempt
   finds the first one's: crossing the limit leads to one rewrite. Before, such a clone rewrote the history again,
   dropping the first rewrite and what had been pushed on it from the history, and forcing every other clone into
   another merge without a common ancestor. A failure is a warning, and a later prune tries again. On vex the
   history had 7,426 commits in three weeks (650 to 1,000 a day),
   whose trees are 21.3 million objects (a full blobless fetch of them passed 3 GB before it was stopped), against
   377,200 tree objects (33 MB) for the tip; at the default the history is rewritten every two to three days.
   Another clone still holding the old history merges the new one at its next fetch without a common ancestor, on
   the newest tip it had from the remote as the base, when the new history's root is the rewrite's commit: that
   commit itself when it was made from a commit the clone's local metadata history contains (its message names it:
   the clone's own rewrite, killed before its local commit moved to it), else the first of the tracking ref
   `refs/meta/remotes/main` before the fetch moves it, the tips earlier fetches killed before their merge moved it
   from, and the marker (the tip it last merged, or since 2.10 the commit it last pushed) that its local metadata
   history contains (see "a fetch or push killed half-way" in [git-meta](#git-meta)): values it alone holds are
   kept (its own attestations are published on top), and a value it had from the remote that the new tip lacks was
   deleted there, before or after the rewrite, so it is deleted here too, whether or not a deletion record is left
   (`note: meta's metadata history was rewritten since this clone last fetched it:
   merged it on the tip this clone last fetched (<id>), so the N value(s) deleted there since are deleted here
   too`). A CI cache saved before the rewrite therefore publishes nothing deleted since, however many times it is
   restored; before, each restore published again every value deleted since it was saved whose record had passed
   the window (on vex a day-old cache holds about 34,000 attestations, most superseded within the day). Without
   such a base, a deletion record of an attestation in the new tip wins over the value the clone still holds (an
   attestation's key is never written twice, so the record is newer), and so does one of a manifest or object
   (keyed by content: a later run may store it again) over a value the clone put or fetched no later than the
   record was made; one it put since is kept and published (2.10; before, the clone published every such manifest
   and object again, until the next prune). Its push is one commit on top of the new history, never the old one. A
   clone that pushes while the rewrite is in flight makes the rewrite's lease fail; its next round merges that push
   on the tip both shared, so what that clone added and what it deleted both stay, and publishes one commit again
   (the local metadata commit moves to the rewrite only once it is published; it used to move before the push, so
   that round merged without a common ancestor, the local side won, and a manifest the other clone had deleted came
   back). **Rolling out:** a vci before 2.10 merges a rewritten history without a common ancestor, keeping every
   value it holds, so a clone on 2.9 that last fetched before the first rewrite publishes again what was deleted
   since, and the records dropped (on a copy of vex just after the rewrite, a 2.9.1 clone's fetch and push put back
   845 deleted values, 354 attestations and 491 manifests, and about 74,000 dropped deletion records, taking the
   tree from 91,383 entries back to 168,106; once per such clone and rewrite, the next 2.10 prune deleting them
   again). Upgrade every clone that pushes (laptops included) and let the jobs already running 2.9 finish before the
   first rewrite, or set `VCI_STORE_HISTORY_MAX_COMMITS=0` in the jobs that prune until then.
6. **The local file.** On git-meta, git-meta's log rows older than both the last materialization and a day are
   removed (an incremental serialization reads only later ones, and the materialization is the one a serialization
   that did not finish recorded, which it puts back; a developer's `.git/git-meta.sqlite` on vex had grown
   to 1.8 GB, a fresh clone's to 390 MB, two thirds of it deletion records and the log of applying them). On
   git-meta and SQLite the file's free pages are given back once they are a quarter of it and at least 16 MiB
   (`PRAGMA incremental_vacuum`, after the one `VACUUM` that turns the file's incremental mode on): `vci prune:
   compacted the <kind> store's file from X MB to Y MB`; on a copy of a fresh vex clone's store, dropping the records
   past the window, removing those log rows and compacting took it from 397 to 294 MB (a long-lived store gains more
   from the log). PostgreSQL and libSQL servers reclaim their own space, and libSQL's local file is compacted like
   SQLite's.

`vci prune --dry-run` lists what each step would remove and says what the git-meta steps would do (`N of M deletion
record(s) are older than H hour(s) ...: dropped on a run without --dry-run`, followed by `; K more past the window
would be kept until a `vci push` publishes their deletion` when some are not published, `the metadata history has N commits, more
than [store] history_max_commits = 2000: a run without --dry-run publishes the store as one commit (`vci push
--rewrite-history`), unless another clone has since` in CI, the note above elsewhere). Measured with
this release's dry run (`CI=true vci prune --dry-run`, defaults) on a copy of vex's store at its tip of 7 November 2026
04:57 UTC (195,083 tree entries: 34,893 attestations, 121,034 attestation deletion records, 24,935 manifests, 6,790
objects and 7,431 deletion records of manifests and objects; 7,612 commits): 60 attestations expired, 4,237 beyond the 2 newest of their unit and signer (not a 2.10
rule: 2.9.1's dry run of the same store removes 4,248 as superseded), none older than 14 days and 291 format-1 ones
(older than their unit's newest format-3 one; the others were made within `max_age_days` on a tree a branch has at
its tip, item 1), 4,588 in all; 18,658 unreferenced manifests, 51 unreferenced objects, and 103,692 of 128,465
deletion records past 6 hours; `--max-age 7` would remove 7,771 attestations, `--max-age 3` 14,038. The prune itself
(117 s on that copy, a local remote) published the store as one commit of 91,383 entries (30,305 attestations, 23,777
attestation deletion records, 6,277 manifests, 6,736 objects, the rest their records; 192,590 tree objects against
352,606), and compacted `git-meta.sqlite` from 455 to 238 MB; the `vci push` after it had nothing to send. (The
figures 2.10's development builds printed here, 2,008 format-1 attestations and 4 beyond `--keep` on the tip of 6
November, were made before item 1 kept format-1 records made on a live branch's tree, and before 2.9.1, whose own
runs stopped superseding the attestations of other pull requests.)

### Choosing a store

The store is chosen once per command, from the first of:

1. **`VCI_STORE`**: `git-meta`, `sqlite`, `postgres` or `libsql` (also `gitmeta`, `sqlite3`, `postgresql`, `pg`,
   `turso`). Never a URL: a value with `://` is refused and not printed.
2. **The scheme of `VCI_STORE_URL`**: `postgres://` or `postgresql://` is PostgreSQL, `sqlite:` is SQLite, `libsql://`
   is libSQL. An `https://` or `http://` URL selects nothing on its own (it could be any service's): give
   `VCI_STORE=libsql` with it.
3. **`[store] backend`** in the working tree's `vci.toml` (see [`vci.toml`](#vcitoml)).
4. **The scheme of `[store] url`**, as for `VCI_STORE_URL`, when `VCI_STORE_URL` is unset.
5. **git-meta.**

Empty variables count as unset. `VCI_STORE` that disagrees with the scheme of `VCI_STORE_URL`, PostgreSQL without
`VCI_STORE_URL`, a `VCI_STORE_URL` libSQL cannot use, an unknown backend or one this vci was built without, and a
value out of range are errors: the store is then unusable and every command fails open as above. A `[store] backend` the environment overrides, and settings
for a backend that is not selected, are warnings (on stderr, and in the plan's `warnings`). The environment variables
are listed in [docs/ENV.md](ENV.md#store-selection).

- **Credentials never in `vci.toml`.** `vci.toml` is in every checkout, a pull request's included, so it may name a
  kind, tune it, say where the server is (`[store] url`) and how to fetch its credential (`[store] token_command`),
  but never hold a credential: a `[store] url` with a password, a user (a libSQL server's), an `authToken` or another
  query parameter that may hold one, or a `#fragment`, is refused, and so are `url`, `host`, `user`, `password`,
  `dbname`, `token` and `authToken` under `[store.postgres]` and `[store.libsql]` (the errors name the key, never the
  value). `VCI_STORE_URL` wins over `[store] url`. `VCI_STORE_URL`, `VCI_STORE_TOKEN` and `VCI_STORE` are in no
  environment vci builds for a test, a probe, a hook or a token command; a test can still read them elsewhere (below).
- **A credential from the environment goes only to a URL from the environment.** `VCI_STORE_TOKEN` with the URL from
  `[store] url` is refused (`$VCI_STORE_TOKEN is set but the store's URL comes from vci.toml [store] url: … set
  $VCI_STORE_URL as well`), and the store fails open: otherwise a pull request could point CI's secret at a server it
  controls. In CI set both as secrets; on a developer's machine set neither. Since no store is trusted, the most a
  pull request can do with `[store]` in CI is make its own units run.
- **On your own machine, `[store] url` is as sensitive as `[store] token_command`.** The token the command prints is
  sent to whatever `[store] url` names, and both come from the checkout. A pull request that changes only the url,
  leaving the command alone, therefore has your token sent to its server by any vci command that reads the store in
  that checkout (`vci plan`, `vci run`, `vci ci`, `vci store info`, `vci fetch`, `vci push`), before any test runs. Review
  a change to either, and in a checkout you have not reviewed run vci with `VCI_STORE=git-meta` ([The credential from a
  command](#the-credential-from-a-command), "Trust").
- **`[store]` is never an input**: switching store invalidates no attestation. A new store starts empty, though, so
  its units run (and are attested) once; there is no command that copies a store yet.
- **The working tree's `vci.toml`.** The store is chosen from the checkout, not from the base commit, so that `vci
  plan --fetch` can start before the base is resolved and the plan and run of one `vci ci` agree. Only `[store]` is
  read from it; a `[store]` that cannot be read, or a `vci.toml` that is not TOML at all, makes the store unusable
  (fail open), with an error naming the file and line, never values.
- **Rolling out.** A vci before 2.8.0 rejects a `vci.toml` with `[store]` (an unknown key), so at a base commit with it
  that vci runs every test. Introduce a store with `VCI_STORE` and `VCI_STORE_URL` in the CI jobs and developers'
  environments first, and add `[store]` only once every runner and developer has 2.8.0 or later.
- **CI.** In a job that has the store's secrets, `VCI_STORE_URL` and `VCI_STORE_TOKEN` win over `[store] url` and
  `[store] token_command`, and the command does not run while `VCI_STORE_TOKEN` is set and not empty (GitHub gives a
  secret that does not exist as an empty string, which vci treats as unset; a fork's pull request has no secrets: the
  command runs, fails where its program is not installed or signed in, and the plan runs everything). git-meta jobs keep
  `vci ci --fetch origin ... --push --remote origin`. On SQLite, PostgreSQL and libSQL `--fetch`'s remote and `--push`'s
  `--remote` are ignored with a warning, so the same command works; on PostgreSQL and a libSQL server `--push` is what
  stores (the publication gate above), and the job needs `VCI_STORE_URL` (and for libSQL `VCI_STORE_TOKEN`) from a
  secret and, with a shallow checkout, `VCI_STORE_NAMESPACE`.

`vci store info [--format json]` prints the store, its location (password hidden), every setting with where it came
from, what the store can do, whether it exists and how many attestations it holds:

```
store: postgres
location: postgres://***@127.0.0.1:55451/postgres schema vci namespace a72c5449cd64e8837a3a4dd8c75a6334c5d70de9
settings:
  backend: postgres ($VCI_STORE_URL)
  url: postgres://***@127.0.0.1:55451/postgres ($VCI_STORE_URL)
  schema: vci (the default)
  namespace: (the repository id) (the default)
  pool: 8 (the default)
  manifest_grace: 3600s (the default)
  connect_timeout: 5s (the default)
  timeout: 30s (the default)
capabilities: shared writes yes, lazy values no, keeps hints yes
exchange: none (vci fetch and vci push have nothing to do)
status: absent: nothing is stored yet (the first vci run with a role allowed to create schema vci creates it)
attestations: 0
```

It exits 0 when the store can be read (also before anything is stored) and 2 otherwise, after printing what it knows
and the error: run it first when a plan says `reading attestations from postgres: …`. The JSON form has `kind`,
`location`, `settings` (`name`, `value`, `source`), `caps`, `exchange`, `status` (`ready`, `absent` or
`unavailable`), `advice`, `schemaVersion`, `count`, `error` (`code`, `transient`, `message`) and `warnings`.

### The credential from a command

Since 2.8.0, `[store] token_command` in `vci.toml` fetches the store's credential (a libSQL server's token, or a
PostgreSQL password the URL does not carry) when nothing in the environment gives one, so developers and agents need
not export a secret:

```toml
[store]
backend = "libsql"
url = "libsql://vci-vex-composal.aws-eu-west-1.turso.io"
token_command = ["com", "secrets", "get", "vci-store-token", "--org", "vex"]
```

- **The command** is an array, the program and its arguments, run directly (preferred), or a string, run with `sh -c`
  for a pipeline. It runs in the repository's top level (a relative program path such as `scripts/vci-token` is the
  checkout's), with stdin from `/dev/null` and vci's environment without `VCI_STORE_URL`, `VCI_STORE_TOKEN` and
  `VCI_STORE`. It must print the credential alone on standard output: one line of UTF-8 text (surrounding whitespace
  is trimmed), at most 64 KiB.
- **Only when needed, once.** It runs when a command first connects to the store (`vci plan`, `vci run`, `vci ci`, `vci
  store info`, ...), never for one that does not reach it (`vci --version`, `vci init`, `vci update`, `vci env`) nor
  for a plan that never reads the store (no base ref: everything runs), at most once per vci process, and its output
  is kept in memory only. A store that takes no credential (git-meta,
  SQLite, libSQL's local file) ignores it with a warning and never runs it.
- **The environment comes first.** `VCI_STORE_TOKEN`, then the URL's own credential (`authToken` in `VCI_STORE_URL`, a
  password in a PostgreSQL connection string), then the command; when the environment gives a token the command is never
  run. CI, which sets `VCI_STORE_URL` and `VCI_STORE_TOKEN` from secrets, never runs it, as long as `VCI_STORE_TOKEN` is
  not empty: an empty variable counts as unset.
- **Bounded.** After 60 s (or the connect timeout, when longer; `VCI_TOKEN_COMMAND_TIMEOUT_SECS` sets the 60 s) it is stopped with every process it started: it runs
  in a process group of its own, which is killed. So it cannot prompt on the terminal (the system stops it until the
  timeout; sign in first: `com login`, `op signin`, `ssh-add`), and a Ctrl-C that stops vci does not reach it.
- **When it fails** (it is not found, exits non-zero, is killed by a signal or stopped after its time, or prints
  nothing, more than one line, something that is not UTF-8 or more than 64 KiB), the store is unavailable, as when a
  server cannot be reached: `vci plan` runs everything with a warning saying what happened and naming the command as
  `vci.toml` gives it (`the token_command (com secrets get vci-store-token --org vex) exited 1; vci shows none of its
  output, which may hold the credential: run the command yourself with its standard output discarded (> /dev/null) to
  see why`), `vci run` keeps the tests' exit code and stores nothing, and `vci fetch`, `vci push`, `vci prune` and `vci
  store info` exit 2. **Nothing the command printed is ever shown, on standard output or standard error**: a command
  that fails may print the credential on either, framed in ways no scrubbing finds (a pipeline stage that echoes its
  input, as `jq` does when it cannot parse it; a wrapper that logs the token; a passphrase with spaces), so its
  standard error is read and dropped. Run the command yourself, in your own terminal and the repository's top level,
  with its standard output discarded, to see its error: `com secrets get vci-store-token --org vex > /dev/null`. That
  discards the credential a command that works prints on standard output. Standard error still shows, and for the
  reasons above it can hold the credential too, so never have an agent run the command, or any other command that
  reads a secret: the agent tells the person what failed and the command, and the person runs it.
- **Since 2.8.1** the message ends as above and names the command quoted for a shell (sh, bash, zsh), so that it can
  be pasted with `> /dev/null` after it: every argument holding anything but ASCII letters, digits and `@%+=:,./-_` is
  in single quotes. 2.8.0's message ends `run the command yourself to see why`, and it quotes only an argument holding
  whitespace, a quote, a backslash, `$` or a backquote. An argument with `&`, `;`, `|`, `#`, `<`, `>`, `(`, `)`, `!`,
  `{`, `}`, `~` or a glob character is then shown bare, and pasted as it is, the shell can end the command before the
  redirect (`&` runs it in the background with its standard output on the terminal), make the redirect part of a
  comment (`#`) or expand the glob, and a command that works then prints the token. With 2.8.0, discard standard
  output all the same, and copy the command from `vci.toml` rather than from the message, with every argument in
  single quotes (`'com' 'secrets' 'get' 'vci-store-token' '--org' 'vex' > /dev/null`; a `'` inside an argument is
  written `'\''`; a string `token_command` is `sh -c '<the string>'`).
- **`vci store info`** names it, never the token: `token: (from token_command: com secrets get vci-store-token --org
  vex) (vci.toml [store])` (`password:` for PostgreSQL). No message vci prints about the command holds anything it
  printed.
- **Trust.** The command, and the URL what it prints is sent to, both come from the checkout's `vci.toml`. Any vci
  command that reads the store runs the command with your own privileges, `vci plan` included (which for some adapters
  runs nothing else of the checkout's: Go's plan only runs `go list`), and sends its token to the checkout's `[store]
  url`. So running vci in a checkout takes the trust of running its tests, and a pull request that changes only `[store]
  url` has your token sent to its server. Review a change to `[store] url` or to `token_command` as you would a change
  to a test helper. In a checkout you have not reviewed (someone else's pull request, an agent's sandbox), run vci with
  `VCI_STORE=git-meta`: the url and the command are then ignored with a warning, and the command never runs. In CI the
  environment's secrets win, and the command does not run while `VCI_STORE_TOKEN` is set and not empty. Do not sign a CI
  runner in to the command's tool: a job whose secret is empty would get its token.

Examples:

```toml
# Composal: an admin's read of an organization secret, each read audited
token_command = ["com", "secrets", "get", "vci-store-token", "--org", "vex"]

# 1Password
token_command = ["op", "read", "op://Engineering/vci-store/credential"]

# a file (weaker: the token sits on disk, readable by anything you run, never audited)
token_command = ["cat", "/Users/me/.config/vci/store-token"]

# a pipeline, through sh -c
token_command = "pass show vci/store | head -n 1"
```

### What vci cannot hide from a test

vci reads `VCI_STORE_URL`, `VCI_STORE_TOKEN` and `VCI_STORE` as it starts, removes them from its own environment and
leaves them out of every environment it builds for another process: no test, probe, hook, git command or token
command inherits them, and the token a `[store] token_command` prints is never put in any environment. That keeps
them from code that reads its own environment, not from code that goes looking. The environment a process started
with stays readable to every other process of the same user (`/proc/<pid>/environ` on Linux, `ps eww <pid>` on
macOS): vci's own, whatever it removed since, and that of the CI step's shell, which set them. A test the job runs can
read the store's credential that way, and vci cannot prevent it (starting itself again with a clean environment would
not help, since the step's shell still holds them). The token a `[store] token_command` prints is in vci's memory
only, out of reach of that read (a process the system lets debug vci could read its memory); on a developer's machine
a test can run the command itself anyway (see "Trust" above).

So a CI job's store credential is only as safe as the least trusted code the job runs:

- **A job that runs untrusted pull-request code** (a fork's, through `pull_request_target`, or on a runner that gives
  such jobs secrets) holds no store credential, or one that can only read: a read-only libSQL token (`turso db tokens
  create <db> --read-only`), or a PostgreSQL role with `SELECT` only (`vci_reader` in [PostgreSQL](#postgresql),
  without its optional grant on the hints). Its plans read the store, and anything it tries to write is refused.
- **Only trusted jobs hold a credential that can write**: the default branch's, or pull requests from the same
  repository, whose authors could change the workflow, and read its secrets, anyway.

## CI attests its own runs

Without a key, `vci ci` only consumes attestations, so a commit whose only change is a README still runs every unit
nobody attested on a laptop, and every push to main runs the whole suite. With `--key`, CI leaves attestations of its
own behind, and the next commit's CI skips every unit whose inputs did not change:

1. **Commit A** is pushed to main. Nothing is attested yet, so every unit runs. `vci ci --key ci-key --push --remote
   origin` runs them as `vci run --key` does (collectors on, inputs recorded, one process per unit), signs an
   attestation for every unit that passed and is attestable, stores them locally and publishes them on
   `refs/meta/main`.
2. **Commit B** changes `src/b.ts`, which only `src/b.test.ts` reads. Its CI fetches A's attestations. They are keyed
   by unit, signer and input root, not by commit (see [Where attestations
   live](#where-attestations-live)), so every unit whose recorded inputs hash the same in B's checkout
   skips. `src/b.test.ts` fails the `inputs` check (`entry:src/b.ts`), runs, is attested and pushed.
3. **Commit C** changes only `README.md`, which no test reads. Every unit skips: `vci ci` prints `vci ci: every test
   file is covered by a valid attestation; nothing to run` and exits 0 without starting the test runner. The job
   costs the fetch and the verification, about ten seconds. `--push` then finds `nothing to push`.

Pull requests use the same attestations: a branch made from B skips every unit it did not change, whether or not
anyone attested it locally.

**What a run attests.** The units the plan says to RUN. When the plan runs everything (`running everything:
policy.no_skip_refs matches ...` with an empty `no_skip_refs_except`, an unreadable base `vci.toml` or
`allowed_signers`, a project that could not be listed), every unit of every project: that full run is the one the
next commit reuses. A unit that fails or that `vci run` refuses (see [When `vci run` refuses to
attest](#when-vci-run-refuses-to-attest)) still runs and is not attested, so it runs on the next commit too; only test
failures make the exit code non-zero. The run uses the configuration the plan was made from (the base commit's
`vci.toml`, or the working tree's when that cannot be read), so the attested test ids are the plan's. Attestations
expire after `--ttl` (default `14d`, at most `policy.max_ttl`): a unit skipped for that long fails `expiry`, runs
again and is attested again, so every unit still gets a real run at least once per `ttl`.

**Flags** (`vci ci`; without `--key` or `--oidc` nothing changes):

| Flag | Meaning |
|---|---|
| `--key PATH` | Run the remainder as `vci run --key` does and attest it with this SSH key (a private key, or a `.pub` with the private half in `ssh-agent`) |
| `--oidc[=INSTANCE]` | Since 2.0: attest as `--key` does, keylessly, with the GitHub Actions job's OIDC token (`permissions: id-token: write`) and no secret; `github` (the default) or `public-good`. See [Keyless signing (OIDC)](#keyless-signing-oidc) |
| `--ttl DURATION` | Lifetime of those attestations, default `14d`; only with `--key` or `--oidc` |
| `--push` | After the run, whatever the tests did, publish as `vci push` does (only passing units have attestations, so pushing after a failure is right). A failed push prints `::warning title=vci::could not push attestations ...` and does not change the exit code; only with `--key` or `--oidc` |
| `--remote R` | Where `--push` pushes, as `vci push --remote R`; only with `--push`. CI should pass it (the action passes `origin`) |

The audit log adds `attested` (`[{testId, project}]`), `attestErrors`, `notAttested` and `pushed` (`true`, `false`,
or `null` without `--push` or when nothing was attested on purpose). When attesting cannot start (the key cannot be
read, a collector is missing), `vci ci` prints a `::warning`, runs everything it would have run without attesting
and pushes nothing; the Commands table above has the remaining cases.

**On main: `policy.no_skip_refs_except`.** `no_skip_refs` makes main run everything, CI's attestations included, so
on its own it would keep every push to main at full cost. `no_skip_refs_except = ["github-actions"]` (per project,
default `[]`) names the principals whose attestations may still skip on a ref matching `no_skip_refs`: the one on
the `allowed_signers` line that verified the signature, or, for a keyless attestation (since 2.0), the one of the first
`[[identity]]` in `.vci/identities.toml` its certificate matches. On such a ref
`vci plan` prints `vci: note: policy.no_skip_refs matches refs/heads/main: only attestations by github-actions
(policy.no_skip_refs_except) can skip`, and every other signer's candidate fails the `signer` check; `vci explain`
shows `policy.no_skip_refs matches refs/heads/main and signer dev@example.com is not in no_skip_refs_except`. With the
list empty, those refs run everything with `policy.no_skip_refs matches <ref>`, as before. On other refs (pull
requests, feature branches) the list changes nothing. Like every policy key it is read from the base commit, and
values are principals: non-empty, without whitespace.

`vci ci --key` attests nothing (a `::warning`, recorded under `notAttested`; the tests still run and nothing is
pushed) when the key signs as a principal in `no_skip_refs_except` and the current ref does not match `no_skip_refs`,
or the base `allowed_signers` cannot be read there: attestations made by a pull request's run would let main skip
code that only that branch ran. That is a guard against a misconfigured workflow. The boundary is not giving such
runs the key at all (see [docs/GITHUB_ACTIONS.md](GITHUB_ACTIONS.md#attesting-in-ci)). To attest pull request runs
too, give them a different key whose principal is not in the list: pull requests then skip on its word, main never
does.

**What trusting CI's key means.** Its attestations replace the full run on main that was the backstop against a
trusted signer's false claim, so treat the key as the most powerful signer in `allowed_signers`:

- **Whoever holds it can make main and every pull request skip any unit** until its line is removed. Keep it out of
  every run but pushes to the default branch: a secret of a GitHub Environment restricted to that branch, never a
  repository or organization secret, which a `pull_request` run (using the branch's own copy of the workflow) can
  read. Every process of that job (the tests, their dependencies, other steps) can read the key file, so it is
  shared with every locked dependency of the job.
- **Scope it per repository**: one key and one principal per repository. Attestations name the repository's root
  commit and never replay across repositories, but one key trusted in several repositories leaks from all of them
  at once.
- **Rotate** by replacing its line in `.vci/allowed_signers` on the default branch (a new key under the same
  principal), then the secret. Attestations signed by the old key stop counting at once; the next push to main runs,
  and attests, everything again. Keep `ttl` short, and rotate whenever a dependency of the attested job is found
  compromised.
- **List only CI's own principal in `no_skip_refs_except`.** Developers' and agents' attestations keep skipping on
  pull requests; main runs whatever only they vouched for.
- **Inputs no collector sees** (see [Threat model (v1)](#threat-model-v1)) now go untested on main for as long as the
  recorded inputs do not change, up to `ttl`. List such tests in `policy.never_skip`.

`vci ci --oidc` replaces the key with the job's identity: there is no secret to keep out of other runs, and the
`[[identity]]` whose principal main skips on takes its place. It must match only main's runs: see [Keyless signing
(OIDC)](#keyless-signing-oidc).

## Keyless signing (OIDC)

Since 2.0 a CI job can attest without a key: `vci ci --oidc` (the action's `oidc: true`) and `vci run --oidc` prove
the job's identity with the OIDC token GitHub Actions gives a job that has `permissions: id-token: write`, and sign
through [Sigstore](https://www.sigstore.dev/) the way `npm publish --provenance` and `actions/attest` do. Trust is a
policy on the job's identity (repository, workflow file, ref, event, environment), committed on the base branch next
to `allowed_signers`. Laptops keep SSH keys; both kinds of attestation live in the same store under the same key
layout and go through the same policy. Research, endpoints and the CI run that proved it:
[docs/spike-oidc.md](spike-oidc.md); the workflow recipe:
[docs/GITHUB_ACTIONS.md](GITHUB_ACTIONS.md#keyless-attestation-oidc).

**Signing.** Once per job: an ephemeral ECDSA P-256 key, held in memory only; the job's token (`GET
$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sigstore`, or a ready token in `$SIGSTORE_ID_TOKEN`); a certificate for the key
from Fulcio, valid ten minutes, requested again when less than a minute is left. Per attestation: an ECDSA-SHA256
signature over the DSSE PAE and an RFC 3161 timestamp of that signature from the instance's timestamp authority (about
0.1 s each on a GitHub-hosted runner). The instance is GitHub's (`--oidc`, `--oidc=github`: `fulcio.githubapp.com`,
`timestamp.githubapp.com`), for public repositories too, so no public transparency log entry names the repository and
workflow of every unit; `--oidc=public-good` uses `fulcio.sigstore.dev` and `timestamp.sigstore.dev`, also without a
Rekor entry. Neither needs `attestations: write` or a GitHub API call. HTTP goes through `curl` (every GitHub-hosted
runner has it), with the tokens on its standard input, never on a command line. Without a token `--oidc` fails before
any test runs (`no OIDC token: the job needs permissions: id-token: write ...`). `vci run` prints whom it signs as:
`vci: signing keylessly as repo:owner/name workflow:.github/workflows/ci.yml ref:refs/heads/main event:push (Sigstore:
...)`.

**Stored form.** The DSSE envelope JSON as for an SSH signature (one signature, `keyid` empty, `sig` the DER ECDSA
signature), plus a top-level `sigstore` member: the verification material of a Sigstore v0.3 bundle (the leaf
certificate and the timestamp); with `dsseEnvelope` added from the envelope's fields it is a standard bundle
(docs/CONTRACTS.md). An SSH envelope is stored byte for byte as before. The git-meta key layout is unchanged: the
signer id is the first 16 hex chars of SHA-256 over the identity claims an `[[identity]]` can match (issuer,
repository, workflow file, ref, event, environment, runner environment), with a pull request's number
(`refs/pull/12/merge` is `refs/pull/*/merge`) and a merge queue entry folded, so all pull requests are one signer, as
one pull request key would be. Main's runs and pull requests' runs of the same workflow file are different signers:
supersession never lets one replace the other's attestation.

**Trust: `.vci/identities.toml`**, read from the base commit like `allowed_signers`:

```toml
[[identity]]
principal = "github-actions"                           # the name policy lists use
issuer = "https://token.actions.githubusercontent.com" # exactly
repository = "owner/name"                              # exactly (ASCII case-insensitive); no glob
workflow = ".github/workflows/ci.yml"                  # glob: the file the signing job is defined in
ref = "refs/heads/main"                                # glob
event = "push"                                         # optional, glob
environment = "vci-attest"                             # optional, glob: the job's GitHub Environment
runner_environment = "github-hosted"                   # optional, glob: or "self-hosted"
```

Every field present must match what Fulcio wrote into the certificate from the token (`*` and `?` do not cross `/`,
`**` does, as in `no_skip_refs`). `workflow` is the path in the repository, or `owner/name/<path>` for a reusable
workflow of another repository (the job's `job_workflow_ref` without `@ref`). The first matching entry names the
principal. Unknown keys, a principal that is empty or has whitespace, an issuer that is not an https URL and a
repository that is not `owner/name` make the file invalid. A principal from identities.toml behaves exactly like one
from `allowed_signers` in `policy.no_skip_refs_except` and `policy.attest_on_any_ref`: name it in
`no_skip_refs_except` for main to skip on CI's attestations. With identities.toml at the base commit,
`.vci/allowed_signers` may be absent (no SSH key is then trusted); with neither, everything runs.

**The trust root: `.vci/sigstore-trusted-root.json`**, read from the base commit too: what `gh attestation
trusted-root` prints (JSON Lines: the certificate and timestamp authorities of GitHub's instance and of the public-good
one). It is the trust anchor, as `allowed_signers` is: vci runs no TUF update and checks no transparency log or SCT.
GitHub renews its Fulcio and timestamp intermediates yearly (the current one is valid until 12 June 2027 and is
published in GitHub's TUF repository weeks before use). A committed copy then goes stale: attestations certified under
the new intermediate fail the `signature` check (their units run; `vci explain` names the issuer) until the file is
refreshed on the default branch with the same command. `vci init --oidc` writes both files.

**Verification** (`vci plan`, `vci explain`, `vci verify`), offline: exactly one signature; the leaf certificate's key
verifies it over the PAE; an RFC 3161 timestamp of the signature verifies with a timestamp authority of the trust
root (its certificate and `validFor` at that time); that time is within the leaf's ten minutes and at most five minutes
in the future; the leaf is issued by a certificate authority of the trust root, at that time within the authority's
`validFor` and every chain certificate's validity, for code signing; its repository and workflow URIs are https URLs
on the issuer's host (`github.com` for `https://token.actions.githubusercontent.com`, `<name>.ghe.com` for GHE.com's
`https://token.actions.<name>.ghe.com`, else the issuer's own host); and its identity matches an `[[identity]]`. The
attestation's own expiry, subject and every later check are as for an SSH signature. A failure is the `signature`
check (chain, timestamp, signature: ``the certificate's issuer (...) is no certificate authority of the trust root
(refresh .vci/sigstore-trusted-root.json with `gh attestation trusted-root`)``, `signed at ..., outside the
certificate's validity ...`) or the `signer` check (`identity repo:owner/name workflow:.github/workflows/ci.yml
ref:refs/pull/12/merge event:pull_request (issuer ...) matches no [[identity]] in .vci/identities.toml`, or a principal
not in `no_skip_refs_except` on such a ref). Without identities.toml at the base commit every keyless candidate fails
(`a keyless signature, and .vci/identities.toml is missing at the base commit`); an invalid one, or a missing or
invalid trust root, does too, with a warning (`... attestations signed keylessly (vci --oidc) are not trusted`): those
units run. `vci plan` names the signer as `github-actions (oidc repo:... workflow:... ref:... event:...)`. vci before
2.0 cannot verify a keyless attestation, and runs its unit.

**The action.** `oidc: true` (or `github`, `public-good`) runs `vci ci --oidc=<instance>` where `signing-key` would
run `vci ci --key`, with `ttl` and `push` as for a key; setting both is an error. The job needs `permissions: id-token:
write` (and `contents: write` to push). [docs/GITHUB_ACTIONS.md](GITHUB_ACTIONS.md#keyless-attestation-oidc) has the
workflow.

**What it trusts.** The certificate binds a signature to the job's identity at the time a timestamp authority vouches
for, not to possession of a file: there is nothing secret to store, rotate or leak, and a certificate is useless ten
minutes after it was issued. What does not change: any step of the attesting job (the tests, their dependencies) can
request a token while the job runs and sign as its identity. So the rules for CI's key hold for the identity main
skips on: it must match only runs on main (pin `ref` and `event`, and best an `environment` restricted to the default
branch), and its principal alone goes in `no_skip_refs_except`. A second identity for pull requests (`ref =
"refs/pull/*/merge"`, `event = "pull_request"`) under a principal outside that list lets pull requests skip on each
other's runs; listing that principal in `policy.attest_on_any_ref` too (with `no_skip_refs_except`) lets main skip what
they ran, with 1.9.2's trade-off. `vci ci --oidc` refuses to attest when the job's identity signs as a principal of
`no_skip_refs_except` on a ref `no_skip_refs` does not match, exactly as for `--key`.

## `vci.toml`

```toml
project = "."          # project dir (Vitest root / pytest rootdir / Go module root / Cargo workspace root / Rails app root), relative to the repo root
adapter = "vitest"     # or "pytest", "go", "cargo", "rails", "node-test"
# runner = "rspec"     # rails only: "minitest" or "rspec" (unset: detected, see Quick start (RSpec)); in [[projects]] per project
# rails_inputs = "strict"  # rails only: "loose" (default since 2.7.36: routes, initializers, boot files, migrations, locales,
                           # autoload records are not inputs) or "strict"; in [[projects]] per project
# rails_zygote = "common"  # rails only (2.12): what a batch's slot zygote preloads, "off" (default, no zygote), "gems" or "common";
                           # see "Slot zygotes" under Quick start (Rails); in [[projects]] per project
# ignore_inputs = ["config/credentials/**"]  # rails only: more globs (relative to the project dir) that are never inputs
# rails_worker_files = 5  # rails (Minitest) only, since 2.12: test files one process of a batch's slot runs one after
                          # the other (default 1: one process per file); each file's inputs are everything its process
                          # observed up to its end, so more files run again (see "Several files per process")
# test_script = "test" # node-test only: the package.json script that runs `node --test` (default "test"); or instead:
# test_globs = ["src/**/*.test.ts"]                  # node-test only: test file globs (node:test's glob syntax)
# node_args = ["--import", "./test/hooks.mjs"]       # node-test only, with test_globs: node options

[policy]
platform = "any"       # "any" | "same-os" | "exact": which OS/arch may satisfy CI
libraries = "exact"    # "exact" | "any": native libraries (FFI) by file and hash, interpreter library versions (see below)
max_ttl = "30d"        # longest accepted attestation lifetime (since 2.11 a push removes attestations issued longer
                       # ago than the longest max_ttl of this file, the base commit's and every branch tip's, from their keys)
allow_dirty = true     # accept attestations made from an uncommitted working tree
no_skip_refs = ["refs/heads/main", "refs/tags/**"]   # never skip on these refs (the `vci init` default)
no_skip_refs_except = ["github-actions"]             # ...except attestations by these principals (allowed_signers or
                                                      # .vci/identities.toml; default [])
attest_on_any_ref = []                                # of those, principals `vci ci --key` (or `--oidc`) may attest as off
                                                      # no_skip_refs: a pull request's run then attests, and main skips what
                                                      # it ran (since 1.9.2; only for a key the repository's own pull
                                                      # requests get and forks never do)
never_skip = ["tests/test_attach_db.py"]             # never skip these files (project-relative globs)
go_allow_net = false   # Go: attest packages whose test links package net (see "When vci run refuses"); = ignore_taints = ["go:net"]
ignore_taints = []     # taints that do not refuse a unit (globs over reason keys, "*" = all; see "Waiving taints: policy.ignore_taints")
node_exact = false     # Vitest and node-test: require the exact Node version (default: the same major)
allow_superuser_mismatch = false # accept attestations made as root where CI is not, or the other way round (risky: see below)
toolchain = "probed"   # since 2.12.0, Rails: "declared" lets `vci plan --early` take the toolchain from the checkout
                       # (version files, Gemfile.lock) instead of probing it; see "The early plan"

[[policy.platform_overrides]]
match = ["src/native/**"]   # project-relative globs
platform = "exact"          # an entry sets platform, libraries, or both
# libraries = "exact"

[env]                  # see docs/ENV.md; every variable not named here or built in is removed
set = { TZ = "UTC" }   # vci sets these in every test process, on every machine (exact names, string values)
hash = ["NODE_ENV"]    # taken from the machine and hashed: another value re-runs (patterns: *, !exclude)
ignore = ["GITHUB_TOKEN"]  # taken from the machine, never hashed (patterns)
# Precedence: set > hash > ignore > built-in hash > built-in ignore. Old names: global = hash, pass_through = ignore.

[[env.files]]          # extra lists for the matching test files (project-relative globs)
match = ["src/db/**/*.test.ts"]
hash = ["DATABASE_URL"]
ignore = ["PGPASSWORD"]

[[inputs]]             # extra inputs of matching test ids (any adapter; needed by Cargo, see above)
match = ["crates/b#test:*"]
extra = ["testdata/**"]

# [store]                # since 2.8.0; read from the working tree, never an input (see "Choosing a store")
# backend = "sqlite"     # "git-meta" (default) | "sqlite" | "postgres" | "libsql"; VCI_STORE and VCI_STORE_URL win
# url = "libsql://vci-acme.turso.io"  # a server, never a credential; selects by its scheme; VCI_STORE_URL wins
# token_command = ["com", "secrets", "get", "vci-store-token", "--org", "acme"]  # prints the credential; VCI_STORE_TOKEN wins
# connect_timeout = "5s" # a network store's connect bound (VCI_STORE_CONNECT_TIMEOUT_SECS wins)
# timeout = "30s"        # one statement or wait (VCI_STORE_TIMEOUT_SECS wins)
# compress = "zstd"      # since 2.9.0: the libsql store writes values compressed; "off" (default); VCI_STORE_COMPRESS wins;
#                        # only once every vci reading the repository is 2.9.0 or later (older ones refuse the key)
# record_format = 3      # since 2.9.0: 3 (default) writes format-3 records; 1 writes the envelope JSON a vci 2.8 reads,
#                        # for one release; VCI_STORE_RECORD_FORMAT wins (older vci refuse the key)
# explain_hashes = true  # since 2.9.0: write the run's state object (the attested hashes `vci explain` prints; no verdict
#                        # reads it); false: do not; VCI_STORE_EXPLAIN_HASHES wins
# explain_hashes_days = 2  # since 2.9.0: days a state object is kept while referenced, 0 to 365 (0: written, then removed at
#                        # the end of the same run; prefer explain_hashes = false); every writer applies its own setting
#                        # to the shared store; VCI_STORE_EXPLAIN_HASHES_DAYS wins
# max_age_days = 14      # since 2.10: vci prune removes a unit's attestations issued more than this many days ago but its
#                        # newest by each signer, whatever tree they were made on (0: no limit, at most 3650);
#                        # VCI_STORE_MAX_AGE_DAYS wins (older vci refuse the key: set the variable during a rollout)
# deletion_records_hours = 6   # since 2.10, git-meta: hours a deletion record stays in the metadata tree (0 to 720)
#                        # once its deletion is published; VCI_STORE_DELETION_RECORDS_HOURS wins
# history_max_commits = 2000   # since 2.10, git-meta: vci prune in CI (CI set) publishes the store as one commit once
#                        # the fetched metadata history has more commits (0: never); VCI_STORE_HISTORY_MAX_COMMITS wins;
#                        # since 2.11 a push in CI does too, past this plus a share of up to half of it per job
# plan_states = 8        # since 2.10: state objects a plan loads after its verdicts to name the inputs that changed for
#                        # the units that run, 0 to 256 (0: none); VCI_STORE_PLAN_STATES wins (older vci refuse the key)
# plan_states_mib = 16   # since 2.10: and reads at most this many MiB of them, 0 to 4096 (0: none asked for,
#                        # fetched or read); VCI_STORE_PLAN_STATES_MIB wins

# [store.sqlite]
# path = "vci-store.sqlite"   # relative to the git common directory, no `..` (absolute: VCI_STORE_URL=sqlite:<path>)

# [store.postgres]       # tuning only: an address or a credential here is an error ([store] url, VCI_STORE_URL)
# schema = "vci"
# namespace = "acme-web" # default: the repository id; VCI_STORE_NAMESPACE wins
# pool = 8               # connections per vci process, 1 to 64
# manifest_grace = "1h"  # keep an unreferenced manifest stored this recently (at most 30 days; vci prune: none)

# [store.libsql]         # never an address or a token ([store] url and token_command, or the environment)
# path = "vci-store.libsql"   # the local file or the replica, relative to the git common directory, no `..`
# replica = true         # read a local replica of the VCI_STORE_URL server, synced as each command reads it
# namespace = "acme-web" # default: the repository id; VCI_STORE_NAMESPACE wins
```

**`[store]`** (since 2.8.0) chooses the attestation store, after `VCI_STORE` and `VCI_STORE_URL`: see [Choosing a
store](#choosing-a-store). Unlike the rest of the file it is read from the **working tree**, not the base commit, and
it is never an input. Durations are `"500ms"`, `"5s"`, `"2m"`, `"1h"`, `"1d"` or a number of seconds. `[store] url`
names the server without a credential, and `[store] token_command` how to fetch the credential (see [The credential
from a command](#the-credential-from-a-command)); a credential in `[store] url`, and `url`, `host`, `user`,
`password` and `dbname` (in `[store.postgres]`) and `url`, `token` and `authToken` (in `[store.libsql]`), are
refused, naming the keys and never their values. **A vci before 2.8.0 rejects a `vci.toml` with `[store]`** and so runs every test against such a base
commit: select the store with `VCI_STORE` or `VCI_STORE_URL` until every runner and developer has 2.8.0.

**`policy.allow_superuser_mismatch`** (default `false`). Every toolchain records whether the tests ran as root
(`superuser`), and `vci plan` normally requires the same: a CI job that runs as root (a GitHub `container:` job, many
self-hosted runners) never accepts an attestation made on a laptop, and fails the toolchain check with `privileges`.
Setting this key in the **base branch's** `vci.toml` (top level or a project's `policy`) stops comparing that one
field; every other toolchain field is still compared. `vci plan` and `vci explain` name the key when the check fails
on it. **Why it is risky:** permission checks do not apply to root, and root is another user. A test whose outcome
depends on file permissions (it expects a mode-000 file to be unreadable, a read-only directory to refuse a write,
`File.writable?` to be false, `EACCES` from an `open`) or on who runs it (the uid, the user name, the home directory
from the password database) can pass as one user and fail as the other, and the attestation then vouches for a result
CI would not reproduce. Set it only when no test depends on permissions or identity (or such tests are in
`never_skip`). The Rails collector refuses a test that reads the uid or the user's identity whatever this key says
(`ruby:process-identity:`); the other adapters do not observe it.

**`policy.libraries`** (`"exact"` | `"any"`, default `"exact"`). Two things bind a Rails or pytest attestation to
the platform it was made on even under `platform = "any"`: native libraries opened through FFI, recorded as
`native:<file name>` with the file's sha256 (`native:libvips.42.dylib` on macOS, `native:libvips.so.42` on Linux;
see "Native libraries (FFI) and Active Storage's libvips"), and the versions of the libraries the interpreter bundles
or links, which Homebrew, apt and python-build-standalone build differently (`ruby libraries`: the SQLite library,
libyaml, the time zone data; `python libraries`: SQLite, OpenSSL). Under `"exact"` both must be identical. Under
`"any"`:

- a `native:` external matches by **library name**: the file name up to its first `.` (`libvips.42.dylib`,
  `libvips.so.42` and `libvips.so` are all `libvips`; `libglib-2.0.0.dylib` and `libglib-2.0.so.0` are both
  `libglib-2`). A library of that name must still be among those the probe's process loads where the attestation is
  checked (otherwise the file runs: `native library libvips: not loaded here (looked for a native library named
  libvips, policy.libraries = "any")`); its file name and hash are not compared;
- the versions in the `sqlite`, `yaml` and `tz` items of `ruby libraries` and the `sqlite` and `openssl` items of
  `python libraries` are not compared. Whether each library is loaded still is: a Python without `_sqlite3` or `_ssl`
  (`sqlite=none`, `openssl=none`), a Ruby process without SQLite3, Psych's libyaml or TZInfo (no `sqlite` item, an
  empty `tz=`) does not match an attestation where it was loaded (`ruby libraries: sqlite, yaml, tz loaded or not`,
  `python libraries: sqlite, openssl loaded or not`), and the reverse. The other items of `ruby libraries` (the
  default encodings, the collector version: `ruby libraries except sqlite, yaml, tz`) and everything else in the
  toolchain (Ruby, Rails, Bundler, the test frameworks, the database adapters, the bundle; Python, its implementation,
  pytest, the installed distributions; root or not) still are, exactly.

Like `platform` it is read from the **base commit**, decided per test file (a `[[policy.platform_overrides]]` entry
may set `libraries`, and the strictest of the default and every matching entry applies, so an entry can only make a
file `"exact"`), and set per project in `[[projects]]`. Nothing changes in what `vci run` records, so attestations
made before the key existed verify under it. `vci explain` prints `policy: libraries = "any" (base vci.toml): ...`
for such a file, and under each candidate every difference the key accepted (`accepted by policy.libraries = "any":
external:native:libvips.42.dylib: native library libvips: loaded here as native:libvips.so.42 sha256:...`); a skip
that needed it says so in `vci plan` (`; policy.libraries = "any" accepted 1 difference(s)`; `--format json` gives the
file `"libraries": "any"` and the candidate `acceptedByPolicy`, both left out under `"exact"`). Under `"exact"`, a
native library loaded here under another file name is named in the failure (`not loaded here under this file name;
loaded here: native:libvips.so.42 sha256:... (policy.libraries = "any" would match native library libvips by name)`).
**What it accepts:** another build of the library (another version, other patches, other dependencies of its own:
libvips' libjpeg, libpng, ...), and another SQLite, libyaml, OpenSSL or zoneinfo (not a missing one), whose behaviour
can differ (SQLite's query planner and its JSON functions, the zone rules of a recent change). Use it where these
differences do not reach the tests (or set `"exact"` for the files they reach with `platform_overrides`); the setup
is in "Attest on macOS, skip on Linux" under Quick start (Rails).

`[[inputs]]` globs are relative to the project dir. A glob without wildcards names a file, a directory (walked) or a
path that must stay absent; otherwise the directory before the first wildcard is walked, every directory in it is a
listing (so a new matching file is noticed) and every matching file is hashed. The declared globs are recorded in the
attestation (`declaredInputs`) and must equal the base commit's declaration for that test id. In the `[[projects]]`
form a project's `inputs = [...]` replaces the top-level list.

Unknown keys are errors, with one exception: `rails_allow_db` (top level or in a project's `policy`), removed in vci
1.4.0, is a deprecated no-op kept for compatibility. It still parses, so a base `vci.toml` that sets it stays valid
(an invalid one would run every file); it has no effect, and `vci run` and `vci plan` warn once (see "vci does not
manage the database" under Quick start (Rails)). In `vci plan` an unreadable or missing `vci.toml` or
`.vci/allowed_signers` at the base commit means everything runs (a missing `allowed_signers` does not when the base
commit has `.vci/identities.toml`: then only CI identities are trusted, see [Keyless signing
(OIDC)](#keyless-signing-oidc)).

### Several projects in one repository

Instead of `project`/`adapter`, list projects; `[policy]` and `[env]` are shared defaults, and each key given in a
project's `policy`/`env` table replaces the top-level key for that project (keys not given are inherited; a project's
`set` replaces the whole top-level `set` table, it does not merge with it):

```toml
[policy]
max_ttl = "30d"

[env]
hash = ["NODE_ENV"]

[[projects]]
name = "web"           # unique: letters, digits, '.', '_', '-'
path = "web"
adapter = "vitest"

[[projects]]
name = "api"
path = "services/api"
adapter = "pytest"
[projects.policy]
platform = "same-os"
[projects.env]
hash = ["APP_*"]
```

Test ids stay repo-relative paths (`services/api/tests/test_b.py`), so they are unambiguous across projects; a file
listed by two projects is never attested or skipped. Attestations record the project name and are only accepted for
the same project. `vci run`, `plan`, `ci` and `explain` work across all projects (`vci run FILE…` finds each file's
project, listing only the projects whose directory contains a file it names, so another project's toolchain need not be
installed); `vci plan --format json` names each file's `project` and lists `projects` with a per-project `runAll`, and
`--format github` adds `run_<name>=` per project. `vci ci` runs each project's remainder with its own runner.
`vci plan --project NAME` and `vci ci --project NAME` (repeatable) work on the named projects only, so a job that owns
one suite needs only that project's toolchain: the others are not listed, probed, verified or run, and are absent from
the plan and the audit log. The single-project form keeps working unchanged (its attestations carry no project name).

## What is hashed

Per test file (from the `@vci/vitest` collectors, see `js/vitest-plugin/README.md`): every module in the Vite graph
and every module the worker's module runner evaluated (this catches computed `import()`), every file or directory read
or stat'ed, every failed lookup (so creating a file that was probed as absent invalidates), directory listings
(including the static prefix of `import.meta.glob` and template `import()`, aliased prefixes included), external
packages as `name@version`, and env vars (`set` and `hash` variables, built-in hash ones such as `VITE_*`, and anything read that is not `ignore`).
Since 2.11.1 a native addon (`*.node`) a test loads, reads or looks for in a package whose installation runs code (a
`preinstall`, `install` or `postinstall` script, or a `binding.gyp`) refuses the file
(`external-native-installed:<name>@<version>`, Vitest and node:test alike): node-gyp's output, or a binary an install
script downloads, is not in the tarball the version names. A package whose only install code is `node-gyp-build` and
that has no `build/` directory is the exception (see the node:test adapter).
Also:

- the resolution candidates of every relative or absolute import: candidates that do not exist are probes (so an
  `ext.js` created beside `ext.ts`, or a `dirmod.ts` beside `dirmod/index.ts`, invalidates) and existing files or
  symlinks are reads (so retargeting a symlinked module invalidates, not only editing its target);
- the nearest `package.json` of every module (`imports`, `exports`, `main`, `type`; workspace packages reached through
  a `node_modules` symlink included) and its nearest `tsconfig.json` with the `extends` chain;
- snapshot files Vitest reads for the test (`toMatchFileSnapshot` targets, custom `resolveSnapshotPath` locations);
- the sources of `fs.cp`/`cpSync` (whole tree), `link`, `symlink` and `rename`, `fs.openAsBlob`, `fs.watch`,
  `statfs`, `process.loadEnvFile` and `node:sqlite` database files;
- main-process activity, attributed to every test file of the run: reads and env lookups made by the Vitest config
  file (including inline plugins), and the globalSetup files with everything they import and read.

Global inputs of every test file: `package.json`, lockfiles and `.npmrc` from the project dir up to the repo root,
every Vitest config candidate plus files it references by relative path (directories are not inputs), the
`tsconfig.json` chain from the test's directory up to the repo root (following relative `extends`, and package
`extends` that resolve to a workspace package inside the repository), `vci.toml`, the test's
`__snapshots__/<file>.snap`, and `NODE_OPTIONS`. Missing candidates are recorded as absent.

Toolchain: Node major version, Vitest version and Vite version must match; OS/arch per `policy.platform`.

### node:test

See [What the node:test adapter records](#what-the-nodetest-adapter-records): per file the modules resolved or loaded
through Node's module hooks with the candidates of relative resolutions, `node:fs` reads, stats, listings and probes,
packages as `name@version` (linked workspace packages as files), each module's `package.json`, env vars read and
snapshot files; globally `package.json`, lockfiles and `.npmrc` up to the repository root, the preloaded files and
`--env-file`s of the command, `<file>.snapshot`, the tsconfig chain only with a TypeScript loader, and `NODE_OPTIONS`.
Toolchain: the Node major version (`policy.node_exact`: the exact version), and the command's node options in the
attestation's argv.

### pytest

Per test file (from the `vci_pytest` collector, see `docs/spike-pytest.md`): every module executed or found by the
import system inside the repository (including `conftest.py` files and modules reached by `importlib.import_module`
with a computed name), every candidate path each import lookup could have used (so a module created later that would
shadow or satisfy an import is noticed: a new `tests/pkg/__init__.py` in front of `src/pkg`), every file opened or
stat'ed, failed lookups, directory listings, installed distributions as `name@version` (PEP 503 names, as in
`uv.lock`), env vars read through `os.environ`/`os.getenv`, and always `TZ` and the variables pytest and the interpreter read before the plugin loads (`PYTEST_ADDOPTS`,
`PYTEST_PLUGINS`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD`, `PYTHONHASHSEED`, `PYTHONWARNINGS`, ...: pytest's built-in hash
list, docs/ENV.md). Also:

- activity on any thread other than the main one (thread pools, `asyncio.to_thread`, `run_in_executor`) is the
  test's, whatever the stack looks like;
- lazy `parametrize` argvalues and ids (generators, `map`, `Path.glob`, `glob.iglob`) that pytest consumes in its own
  frames are attributed to the test;
- `realpath()`/`Path.resolve()`: every component inside the repository, as a symlink (with its target), a real
  directory (type only: its contents are not an input), a file, or a missing path;
- paths reached through a symlink in a temp dir (`os.symlink(repo_file, tmp_path / "l")`), and the targets of
  `os.symlink`, are recorded as the repository paths they resolve to;
- reads of `.pyc` (or `__pycache__`) files by the test itself; only the import system's own bytecode traffic is
  dropped;
- the modules the collector itself imports (`sqlite3`): the lookups a plain run would make for them through every
  `sys.path` entry in the repository, so a shadowing `src/sqlite3.py` is noticed.

Global inputs of every pytest file: the project's settings in `vci.toml` (the `vci:config` external, 2.7.0); `pyproject.toml`, `uv.lock`, `.python-version` and `uv.toml` from the
project dir up to the repo root; and in every directory from the test file up to the project dir, every pytest config
file name (`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`, `tox.ini`, `setup.cfg`) and
`conftest.py`. Missing candidates are recorded as absent, so creating a `conftest.py` or a config file that would move
pytest's rootdir invalidates.

Toolchain: the exact Python version (`major.minor.patch`), the implementation (`cpython`, `pypy`), the pytest
version, the interpreter's bundled sqlite and OpenSSL versions, and the complete set of installed distributions
(`name==version`, so a package installed only in CI or only on one platform runs everything) must match; OS/arch per
`policy.platform`. `uv.lock` is a global input, so any lock change runs everything.
Externals are checked against the environment CI runs in: `vci plan` enumerates the distributions installed in the
`uv run --locked` environment, and each attested `name@version` must be installed in exactly that version (a missing
package, a different version or two installed versions is a mismatch) and pinned to it by `uv.lock`. A package that
`uv.lock` builds from a local directory or file (`source = { directory = ... }` / `{ path = ... }`, e.g. an
`editable = false` path dependency) is never matched: its code is in the repository but only its version would be
recorded (`vci run` refuses such files; editable path dependencies are imported from the repository and hashed).
Every file the test used from an installed distribution is checked against the distribution's `RECORD` hash when the
file is attested (a hot-patched `site-packages` file taints).

### Go

Per package, from `go list -e -deps -test -json` over the import closure of the package's test variants (the
package compiled with its `_test.go` files, and its external `_test` package):

- every package **inside the repository** in the closure (including `vendor/`, go.work members and `replace`
  directories): its directory listing (a new `.go` file changes the build), every file `go list` names (`GoFiles`,
  `CgoFiles`, `SFiles`, `HFiles`, ..., `EmbedFiles`; for the package under test also `TestGoFiles`, `XTestGoFiles`
  and the test embeds, which a dependency's test does not compile), the files build constraints exclude on this
  machine (`IgnoredGoFiles`, `IgnoredOtherFiles`: another platform or other tags may compile them), the listing of
  every directory a `go:embed` pattern can take files from (the pattern's static prefix and everything below it, so
  a newly matching file invalidates), its module's `go.mod`, and the package under test's `default.pgo`;
- every header an **assembly file** of such a package `#include`s, resolved as the assembler does (relative to the
  package directory, then `$GOROOT/pkg/include`, whose headers belong to the Go version, and the generated
  `go_asm.h`), headers included by headers too: `#include "../shared/consts.h"` is an input, and a lookup that
  fell through to `$GOROOT/pkg/include` is recorded as absent in the package;
- every package of an **external module**: the module as `path@version` (with its replacement,
  `v1.2.0 => example.com/fork@v1.3.0`). When the attestation is made, the extracted module in the cache must match
  its `go.sum` hash (`h1:`, what `go mod verify` checks), so a hot-patched module cache taints;
- the standard library is covered by the exact Go version.

At run time (the overlaid logger, from package initialisation on): every file opened (a directory open is a
listing) or stat'ed (type and content for files), every failed lookup (so creating a file that was probed as absent
invalidates), every chdir, and every environment variable looked up (`os.Getenv`, `os.LookupEnv`,
`os.ExpandEnv`, `os.UserHomeDir`, ...). The same overlay inserts one call at the top of a few standard library
functions package os does not log (copies of the GOROOT files with the call added; if an insertion point is not
found exactly once, as a future Go version may move it, every package is refused): `os.Readlink` and
`os.Root.Readlink` record a stat of the link, so the link and its target are inputs, whatever reaches them
(`io/fs.ReadLink` over `os.DirFS` or `Root.FS()`, `os.CopyFS`, `filepath.EvalSymlinks`, a function value);
`os.Symlink`, `os.Link` and their `os.Root` forms record the new link's target (see the refusals);
`os.Environ` refuses; `File.Chdir` marks the working directory as changed; and package time's first use of the
local time zone is checked against `TZ`. Paths under vci's fresh `TMPDIR` (`t.TempDir()`) and `/dev/null` are not
inputs; any other path outside the repository refuses the package (with `GOTMPDIR` set, which is removed
unless `[env]` lists it, `t.TempDir()` uses it instead and the package is refused). Fuzz seed corpora (`testdata/fuzz/FuzzX`) are
read through package os and recorded like any other testdata.

### Cargo

Per unit, from the unit's own `cargo test --locked --no-run --message-format=json <unit>` (`--doc` instead of `--no-run`
for doctests; see [Quick start (Cargo)](#quick-start-cargo)), which reports every crate the unit builds, including
build scripts, proc macros and dev-dependencies, with the features actually enabled:

- **every crate of the repository the unit builds** (the package under test and its path dependencies, workspace
  members or not): every file in its package directory and every directory listing there (a new file anywhere in it
  runs the unit), except the target dir and the repository's `.git` and `.vci/out`, which are recorded as
  `excluded` (not inputs, and left out of their parent's listing whether they exist or not); symlinked directories are
  walked at their target;
- **rustc's dep-info** (`.d` files) of those crates: sources, `include_str!`/`include_bytes!` targets and `#[path]`
  files, including files outside the package directories (`include_str!("../../shared/c.txt")`), and the variables
  `env!`/`option_env!` read (cargo's own `CARGO_PKG_*`, `CARGO_MANIFEST_DIR`, `OUT_DIR`, ... excepted). Generated files
  in the target dir (`OUT_DIR`) are outputs of hashed inputs; files in the toolchain's sysroot are covered by the rustc
  version; any other compile-time input outside the repository refuses the unit;
- **build scripts**: their `rerun-if-changed` paths (files; directories walked; missing paths as absent) and
  `rerun-if-env-changed` variables. A build script without `rerun-if-changed` makes cargo treat its whole package as
  input, which the package directory rule already does;
- **external crates** as `name` + `version source checksum` from `Cargo.lock` (git sources carry the locked commit).
  `vci plan` checks each against the checkout's `Cargo.lock`. When the unit is attested, what cargo compiled must be
  what `Cargo.lock` pins (cargo itself never re-checks an extracted crate): a registry crate's directory in
  `$CARGO_HOME/registry/src` must equal its downloaded `.crate` archive, whose SHA-256 must be the `Cargo.lock`
  checksum; a git dependency's checkout must be clean (untracked and ignored files included) at the locked commit; a
  crate served from anywhere else outside the repository (a `[source]` directory or local-registry replacement)
  refuses the unit. A crate vendored into the repository (source replacement) is hashed file by file instead. (If a
  `.crate` archive is missing, e.g. removed by cargo's cache cleaning, `cargo fetch` downloads it again.)
- **every file rustc read for the repository's crates is also scanned** by the static checks below, whatever its
  extension: `include!`d code, `#[path]` modules, a README included as documentation (`#![doc =
  include_str!("../README.md")]`, whose doctests run), data, and the code build scripts generate into `OUT_DIR`;
- `[[inputs]]` files declared for the unit.

Global inputs of every unit: the project's settings in `vci.toml` (the `vci:config` external, 2.7.0); `Cargo.toml` in every directory from the package dir up to the repo root (the
workspace root and its `[workspace.dependencies]`, `[patch]`, `[profile.*]`); `Cargo.lock`, `rust-toolchain`,
`rust-toolchain.toml`, `.cargo/config.toml` and `.cargo/config` from the project dir up to the repo root (missing ones
as absent, so creating one runs everything). **Any `Cargo.lock` change runs everything.** Cargo config files outside the
repository (above it, or in `$CARGO_HOME`) may only set keys that do not change the build (`[net]`, `[http]`,
`[registries]`, `[source]` (the crates it serves are verified, see above), `[alias]`, `[term]`, `build.jobs`,
`build.target-dir`, ...); any other key (`build.rustflags`, `[target]`, `[env]`, `[profile]`, `[patch]`, ...) makes `vci
run` stop and `vci plan` run everything. In-repository config setting `build.rustc`, `build.rustdoc` or `build.target`
is refused the same way. In-repository `[target.*]` tables are recorded or pin the unit (see "Attesting on macOS,
verifying on Linux (Cargo)"); a `runner` or `linker` in one (or `CARGO_TARGET_<TRIPLE>_RUNNER`/`_LINKER`, or `-C
linker=` in the rustflags) refuses every unit: the program it names is not hashed. A rustc wrapper
(`build.rustc-wrapper`/`rustc-workspace-wrapper` in any config, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` and their
`CARGO_BUILD_` forms) other than `sccache` refuses every unit for the same reason.

The profile (`test`), the enabled features and the compiled code follow from these inputs and the unit's command line,
which is part of the attestation (`argv`); Cargo resolves features for the selected package only, and `vci ci` runs each
unit on its own for that reason.

Toolchain: `rustc -vV` (release, commit hash, LLVM version) and `cargo -vV` (release, commit hash) exactly; the host
triple and `rustc --print cfg` (with the flags the build uses: `CARGO_ENCODED_RUSTFLAGS`/`RUSTFLAGS`, else the
repository config's matching `[target]` tables, else `build.rustflags`) exactly on the same OS and
architecture; on another platform the attested `cfgPredicates` must evaluate the same (see
[Attesting on macOS, verifying on Linux (Cargo)](#attesting-on-macos-verifying-on-linux-cargo)); OS/arch per
`policy.platform`, and exactly when the attestation lists `platformSpecific` files.

**Test results**: a unit passes when `cargo test` exits 0, libtest's summary reports no failures and nothing filtered
out. A target without tests (`0 passed; 0 failed`, no doctests) passes with 0 tests since 1.9.1: cargo filters nothing,
so it stays empty wherever the same sources build, and skipping it saves its build. A custom harness that prints no
libtest summary, or a target whose every test is `#[ignore]`d, is never attested and always runs. **`#[ignore]`d tests do not prevent an attestation**, unlike skipped pytest or Go tests:
pytest's `skipif` and Go's `t.Skip` decide at run time (on the platform, `CI`, an optional import), so the skipped test
may run elsewhere. `#[ignore]` is decided at compile time from hashed inputs, so CI's `cargo test` ignores the same tests;
the one exception, `#[cfg_attr(target_os = "linux", ignore)]`, is a target cfg and is checked like any other (the unit
runs where it evaluates differently). A test that returns early based on the environment is covered by the literal
`env::var` rule above.

Global inputs of every Go package: the project's settings in `vci.toml` (the `vci:config` external, 2.7.0); `go.mod`, `go.sum`, `go.work` and `go.work.sum` from the project dir
up to the repo root (missing ones as absent, so creating a `go.work` invalidates); `vendor/modules.txt` in the
project dir (present or absent: it switches the build to `vendor/`). A module version change touches `go.mod` and
`go.sum`, so it runs everything.

Toolchain: `go env GOVERSION` exactly (after any `GOTOOLCHAIN` switch; the test binary's `runtime.Version()` must
agree), the effective `CGO_ENABLED`, `GOFLAGS`, `GOEXPERIMENT`, `GOFIPS140`, `GODEBUG` and `GOWORK` (relative to the
project dir; `go env -w` settings included), the architecture level on the same architecture; OS/arch per
`policy.platform`, exactly when the attestation lists `platformSpecific` files, the architecture when it lists
`archSpecific` reasons, and another architecture only between 64-bit little-endian ones. `vci plan` checks every attested
module against the build list (`go list -m -json all`) of the checkout.

### Rails

See [What the Rails adapter records](#what-the-rails-adapter-records) and
[vci does not manage the database](#vci-does-not-manage-the-database-read-this) under Quick start (Rails): every Ruby
file compiled from disk with the shadowing candidates of each `require`, Zeitwerk's directory listings, every file read,
checked, globbed or listed (fixtures, templates, configuration, the schema files of every test database), the loaded
gems by version (their installed files checked against their archives when attested), `ENV` reads, and global inputs
(`Gemfile`, `Gemfile.lock`, the boot files, `test/test_helper.rb` for Minitest files and `.rspec` for RSpec files, the
Ruby version files). Except with `rails_inputs = "strict"`, what Rails reads while it boots (routes, initializers,
environments, the boot files, migrations, locales, the autoload records) is left out: see
[Boot-time files are not inputs](#boot-time-files-are-not-inputs-rails_inputs-since-2736). The test database is the engine's and its contents are not an input. RSpec files also record
`spec_helper`/`rails_helper`, the `spec/support` glob's listings, FactoryBot's definition directories and everything
else under [Quick start (RSpec)](#quick-start-rspec).

## When `vci run` refuses to attest

A test file gets no attestation (and will run in CI) if any of these hold. The collector taints below (every reason
`vci run` prints as `tainted: ...`) can be waived with `policy.ignore_taints` (see [Waiving taints](#waiving-taints-policyignore_taints)
at the end of this section), and since vci 1.7.1 so can three of vci's own refusals, by their key: a passing file
with skipped tests (`result:skipped`), a read outside the repository (`outside-repository`) and a write inside it
(`wrote-inside-repository`). The other refusals (a failed test, an input changed during the run, a toolchain
mismatch, ...) cannot.

- a collector tainted it: child processes, network (including `new net.Socket().connect()` and `dgram` sockets),
  `worker_threads`, `fetch`, enumerating `process.env`, recursive readdir/glob, snapshot writes, `isolate: false`,
  vm/browser pools, experimental module caches, typecheck mode, or any of these done by the Vitest config or a
  globalSetup file in the main process (that taints every file of the run);
- it did not pass (failed, missing result), or **any of its tests was skipped or xfailed**: a skip is usually
  conditional (platform, `CI`, an optional import), and the skipped test did not run, so the attestation cannot
  vouch for it where the condition differs (`vci: not attesting <unit>: result passed (0 failed, 1 skipped or
  xfailed of 4; a skipped test did not run, so it cannot be vouched for elsewhere)`, key `result:skipped`; waivable,
  recorded as `result:skipped:1 of 4`; a failed result never is. Since 2.1.7 Minitest and RSpec report a skipped
  or pending test the same way, so the waiver applies to them too; before, as a failed result, which no policy
  waived). A run in which no test ran (`result no-tests`) is refused unless `result:no-tests` is waived (2.1.7);
- any input lies outside the repository (e.g. a read of `/etc/hosts`, `/proc/sys/net/core/somaxconn`,
  `/etc/lsb-release` or an unowned temp file): `vci: not attesting <unit>: input outside the repository: <path>`,
  key `outside-repository`; waivable, and then the path is not hashed, only recorded as
  `outside-repository:<path>`;
- the test wrote inside the repository (below; every runner whose collector records writes: node:test, pytest,
  Rails): `vci: not attesting <unit>: wrote inside the repository: <paths>`, key `wrote-inside-repository`;
  waivable, and then the written paths are neither inputs nor a refusal, recorded as
  `wrote-inside-repository: <paths>`. Writes to tool caches under any `node_modules` directory (`node_modules/.vite`,
  `node_modules/.vite-temp`, `node_modules/.cache`: Vite's dependency optimizer and bundled config, babel-loader and
  the like) are never writes, with or without a policy, as Rails' `log/` and `tmp/` are not;
- any input changed during the run: the working tree's metadata (size, mtime, ctime, inode, mode) is snapshotted
  before the run and every attested entry must be untouched afterwards, and the global inputs (including snapshot
  files) are hashed before and after. Hard-linking a repository file (`fs.link`) changes its ctime and link count, so
  a test that links a fixture into a temp dir is refused;
- two inputs collide under case folding (since 2.1.7 not when nothing exists under either: two absent probes such as
  `public/ACME` and `public/acme` are no file to be the same one), a symlink leaves the repo, the collector's toolchain differs from the
  project's, or the test file is listed under more than one Vitest project (or by more than one vci project).

pytest specifics:

- collector taints: `subprocess`/`os.system`/`os.exec*`/`fork`/`posix_spawn`, sockets and HTTP clients,
  `ctypes.dlopen`, multiprocessing process start, subinterpreters, native extension modules inside the repository,
  reading the pytest cache, `--lf`/`--ff`/`--nf`/`--sw`, xdist, reruns, random ordering without a seed, `sys.path`
  entries outside the repository, a `PYTHONPATH` entry other than the collector, no pytest config file (or a
  `pyproject.toml` without a pytest table), more than one test file or a `file::test` selection in one process;
  a `-p` plugin in `addopts`/`PYTEST_ADDOPTS` (imported before the collector, so what it read then was not seen;
  pytest's own built-in plugins and `-p no:...` are fine); reading the pytest cache (`request.config.cache.get`,
  including `cache/...` keys, or files under `.pytest_cache`); an SQLite database inside the repository (SQLite reads
  and writes it and its `-journal`/`-wal`/`-shm` files in C), `ATTACH`, a connection not made through
  `sqlite3.connect` (so without vci's authorizer), `sqlite3` extension loading; reading a file of the environment
  that belongs to no installed distribution (`.venv/pyvenv.cfg`); a distribution file that no longer matches its
  `RECORD` hash; reading `PYTHONPATH`; a dependency built from a local path (see "What is hashed");
- the test **enumerated the environment** (`dict(os.environ)`, iteration, `len`, `repr`: collector env key `*`);
- the test **wrote inside the repository** (created, modified, deleted, renamed a file or made a directory there;
  collector `write` records). Writes outside the repository (temp dirs, `tmp_path`) are allowed; reading such a file
  back is an input outside the repository and refused;
- pytest's rootdir is not the project dir, or the collector's Python/pytest version differs from the one
  `uv run --locked` resolves.

node:test specifics (details in [What the node:test adapter records](#what-the-nodetest-adapter-records)):

- a skipped or todo test or suite, a test that uses `only`, a failure anywhere in the file (load errors, `process.exitCode`, asynchronous
  activity after a test ended, cancelled tests), no per-file summary from node:test (no tests, or the process ended
  early: `process.exit()` in a test is tainted `process.exit`), counts that disagree with that summary, or a non-zero
  exit of the `node --test` process;
- a write inside the repository; `module.register` hooks other than `ts-node`'s and `amaro`'s; `NODE_OPTIONS` with
  anything but memory, warning and stack-trace options (from the environment, an `--env-file`, or a preload of the
  `node --test` process); `TZ` unset; `process.binding`; SQLite `ATTACH`/`VACUUM INTO`/extensions; a package copied
  from a repository directory;
- a test command vci does not accept (a filtering, watching, coverage, config-file or loader option, an unknown
  option, `--test-isolation=none`, shell operators in the script), a `pre`/`post` script around it, `.npmrc`
  `node-options`, an install lifecycle script other than a git hook installer or `patch-package`, or a listing that
  matches no file: nothing of the project is attested, `vci plan` runs everything.

Go specifics (the log only sees what package os reports; everything else that could reach an input refuses the
package, decided from the import closure of the test and the source of every non-standard package in it):

- **a child process**: `os.StartProcess` (all of `os/exec`) is recorded at run time (`exec: <program>`); the child's
  reads are invisible. Only an actual start refuses: importing `os/exec` is fine;
- **network**: package `net` anywhere in the closure (`net/http`, database drivers, and testify's `assert`, which
  imports `net/http`). vci cannot observe connections, so this is refused by default. `policy.go_allow_net = true`
  is your statement that these tests do no network I/O: the refusal is waived, the attestation records the waiver
  (`waived`), and `vci plan` accepts it only while the **base commit's** policy still sets it. It is the same as
  `ignore_taints = ["go:net"]`, and either one in the base policy accepts an attestation made under the other; the
  other Go refusals below are waived only by `ignore_taints` (`go:syscall`, `go:source`, `exec`, ...);
- **system calls and native code**: a non-standard package that imports `syscall`, any `golang.org/x/sys` package
  other than `cpu`, cgo (`import "C"`, `runtime/cgo` linked, a standard package built with cgo), C/C++/Objective-C/
  Fortran/SWIG files or `.syso` objects; `os/user` (reads the user database outside package os) and `plugin`;
- **source that uses what package os does not log**, in the test's own files and every non-standard package it
  imports: the identifier `Environ` in code (`os.Environ`, `syscall.Environ`, `exec.Cmd.Environ`, whether called or
  used as a function value such as `var environ = os.Environ`; a lexical scan of identifiers outside comments and
  strings, so an aliased import resolves the same way), and `//go:linkname` (a text match, comments included);
- **what the standard library hooks report** (see "What is hashed"): `os.Environ` called at run time (also from a
  third-party module or the standard library), and a symbolic or hard link created with `os.Symlink`, `os.Link` or
  their `os.Root` forms whose target is outside vci's temp dir (a read through `t.TempDir()/link` would be logged
  as a temp file, not as the repository file it reaches); links within the temp dir are fine (`os.CopyFS` of a
  fixture with relative links);
- **a relative name package os built from an earlier open after the working directory changed**: `File.Readdir`,
  `ReadDir` + `DirEntry.Info`, and `os.Root` operations log `<the file's or root's name>/<entry>`; when that name
  is relative and the test has changed directory (`t.Chdir`, `os.Chdir`, `File.Chdir`), it would be resolved
  against the new directory, so the package is refused. Plain relative opens after a chdir are resolved correctly;
- **the local time zone with `TZ` unset** (it comes from `/etc/localtime`, not an input), or a `TZ` that names a
  file;
- **not every test ran**: `go test` reports a package where no test ran as `ok` (a `TestMain` that returns or
  calls `os.Exit(0)` before `m.Run`, perhaps because `os.Getuid() != 0`; a `_test.go` file without tests); vci
  requires at least one test and every `Test*`/`Fuzz*` function of the compiled `_test.go` files (found by a
  line scan for top-level `func Test...(`, `TestMain` excluded) to have run and passed, so a `TestMain` that filters
  with `-test.run` is refused too. Examples are not required individually;
- **an assembler `#include`** that cannot be resolved (only the package directory, `$GOROOT/pkg/include` and
  `go_asm.h` are searched) or that resolves outside the repository;
- **the repository changed during the run** (a file written, removed, renamed; a directory created): package os
  logs writes as opens but not removals, so every package of that `vci run` is refused;
- a skipped test or subtest (`t.Skip`; waivable as `result:skipped`), a failed or unbuilt package (including `go vet` failures, which fail
  `go test`), no log (`vci:no-testlog`: the overlay did not apply), the standard library hooks not installable
  for this Go version, a module cache that does not match `go.sum`, a `go.work` outside the repository;
- `GOFLAGS` naming programs or files vci does not hash (`vci run` stops with an error; only the flag text is
  compared, so a change to what it names would go unnoticed): `-overlay` (vci's own), `-modfile`, `-pgo=<file>`,
  `-toolexec`, `-exec`, `-pkgdir`, `-compiler` other than `gc`, `-gccgoflags`, and `-asmflags`/`-gcflags`/
  `-ldflags` values with a path, an `-I` search path, an `@file` argument file, `-importcfg`/`-embedcfg`, or an
  external linker (`-linkmode`, `-extld`). `GOCACHEPROG` is trusted like the module cache: a cache program that
  returns wrong build results would fool `go test` itself.

Cargo specifics (static checks of every repository source file the unit compiles, comments included since doc
comments hold doctests; a text match, so a mention in a comment refuses too, and an aliased import or a macro that
builds the call evades it):

- **child processes**: `Command::new`, `process::Command`, `CommandExt`, `posix_spawn`, `libc::fork`/`exec`/`system`
  (in test code, build scripts and proc macros). This refuses every unit of vci's own repository except `vci-core`'s:
  `vci-git` runs `git`, `vci-attest` runs `ssh-keygen`, and the `vci-cli` end-to-end tests run `vci`;
- **network**: `TcpStream`, `TcpListener`, `UdpSocket`, `Unix{Stream,Listener,Datagram}`, `ToSocketAddrs`; and building
  a crate whose purpose is network I/O or processes (`reqwest`, `hyper`, `ureq`, `curl`, `socket2`, `async-std`,
  `sqlx`, `postgres`, `redis`, `tonic`, `axum`, `assert_cmd`, `escargot`, `duct`, `git2`, `wiremock`, ..., `tokio`
  with `net`/`process`/`full`, `mio` or `rustix` with `net`, `nix` with `process`/`socket`/`net`). The list is not
  exhaustive, and dev-dependencies count for every test target of their package;
- **native code**: `libc::`, `extern "C" {` blocks, `#[link(`, `asm!`; a build script linking a library from outside
  the build (`cargo:rustc-link-lib` without a search path in the target dir: system libraries such as
  `libsqlite3-sys` without `bundled`);
- **environment enumeration**: `env::vars()`, `env::vars_os()`;
- **reads the rules above do not cover**: a path literal (`"../x"`, `"/etc/hosts"`) used with file APIs that is not a
  recorded input, `include_str!` in a doctest outside the package, `CARGO_MANIFEST_DIR` with `parent()`/`ancestors()`
  (waived by declaring `[[inputs]]` for the unit), and `CARGO_TARGET_TMPDIR` (it persists between runs);
- **procedural macros of the repository** that mention file access (`std::fs`, `File::open`, `read_to_string`, ...):
  what a proc macro reads is invisible to rustc unless it is `include_bytes!`-tracked;
- **a path literal in another letter case than the file** (`cargo:path-case`), a symlinked directory leading outside
  the repository, another git repository inside a package directory;
- **programs vci does not hash**: a test runner or linker in cargo config, a rustc wrapper other than `sccache`
  (`cargo:config`, `cargo:wrapper`);
- **an external crate whose sources are not what Cargo.lock pins** (`cargo:source`, see "What is hashed");
- **a crate of the repository cargo reused from a build vci did not make in this run** (should not happen: vci
  cleans them first and retries once);
- a failed unit, a unit where no test ran, a path dependency or dep-info path outside the repository, a git dependency
  without a locked commit, a crate not in `Cargo.lock`, and the deprecated env mode `"loose"` (Rust environment reads
  are not observed; under the default policy a variable no list names is unset both where the unit was attested and
  in CI).

Rails specifics (collector taints and checks; see [Quick start (Rails)](#quick-start-rails)):

- **child processes**: backticks and `%x`, `system`, `spawn`, `exec` (`Kernel`'s and `Process`'), `IO.popen`, `Open3`,
  `PTY.spawn`, `Kernel#open("|cmd")` (except the `bin/rails db:test:prepare` Active Record's schema maintenance runs,
  see "vci does not manage the database"), and **any fork** (`fork`, `Process.fork`, `IO.popen("-")`: every one goes
  through `Process._fork`), which is how Rails' parallel test workers would run (vci sets `PARALLEL_WORKERS=1`, so
  they do not);
- **network**: creating a `TCPSocket`, `UDPSocket`, `UNIXSocket`, a server socket or a `Socket`, `Socket.tcp`, DNS
  lookups (`Addrinfo.getaddrinfo`, `Socket.getaddrinfo`, ...), and therefore `Net::HTTP`, Redis, browsers of system
  tests (also a child process); a database client a test opens itself (`PG.connect`, `Mysql2::Client.new`,
  `Trilogy.new`: `network:<adapter> client`), and Active Record connecting to a server or database that is not one of
  the test environment's (`network:<adapter> (an Active Record connection to ...)`);
- **a SQLite file that is not one of the test environment's databases** in `config/database.yml`
  (`rails:sqlite-file:<path>`), `ATTACH` (`rails:sqlite-attach`), SQLite extensions (`rails:sqlite-load-extension`).
  The test environment's configured databases (SQLite files, in-memory ones and servers) are accepted with no policy,
  and their contents are not an input (see "vci does not manage the database"). Only `policy.ignore_taints` waives a
  Rails taint (`network:postgresql`, `rails:sqlite-file`, ...);
- **native code**: a native extension (`.so`/`.bundle`) inside the repository; Fiddle (`Fiddle.dlopen`, also of
  `nil`, and any `Fiddle::Function`); FFI: a **call** of an attached function or variable, an `FFI::Function` or
  `VariadicInvoker` invoked directly (`native:FFI`; opening a library is recorded, not refused, and a failed `ffi_lib`
  is nothing), and for ruby-vips the operations and functions its hooks cannot see through (`native:vips:`, see
  "Native libraries (FFI) and Active Storage's libvips" under Quick start (Rails)); libxml2 (Nokogiri) reading files in C: parse options `NOENT`, `DTDLOAD`, `DTDATTR` or `XINCLUDE`
  (external entities and DTDs), `do_xinclude`, an XSD or RelaxNG schema with includes or imports, `validate` of a file
  by name, any XSLT stylesheet, a SAX parser with `replace_entities` (a SAX `parse_file` records the file it parses);
  OpenSSL verifying with a store that holds its default paths or a certificate directory, an `SSLContext` with
  `ca_path`, a configuration file with `.include`, loading a provider or engine (`native:openssl:`, see "OpenSSL"
  under Quick start (Rails)); a library vci hooks that was loaded but never hooked (`vci:not-hooked:`);
- **who the process runs as** (`ruby:process-identity:`): `Process.uid`/`euid`/`gid`/`egid`/`groups`,
  `Process::UID`, `Process::GID`, `Process::Sys`, `Etc.getlogin`/`getpwuid`/`getpwnam`/`getgrgid`/`getgrnam`/
  `passwd`/`group`, read by the test (not by RubyGems, Bundler or Ruby's standard library for itself): the user a laptop
  runs as is not CI's, and nothing records it;
- a file name the collector cannot resolve (`vci:unresolvable-path:`);
- **file metadata git does not keep** (`ruby:file-metadata:`): a test reading the times of a repository file
  (`File.mtime`/`atime`/`ctime`/`birthtime`, `File#mtime`, `File::Stat#mtime` and friends, comparing `File::Stat`s),
  its permission bits other than the executable bit (`File::Stat#mode`, `world_readable?`, `readable?`,
  `writable?`, `setuid?`, ...) or its owner (`uid`, `gid`, `owned?`). A checkout's times are when it was checked
  out and its modes 644/755, so the attested result is not reproducible. Not refused: the same reads of a file the
  process created, ActiveSupport's file watchers (which compare mtimes only to decide whether to reload), and
  Ruby's standard library reading permission bits for itself (`FileUtils.cp` copying a mode); the executable bit and
  the size are hashed with the content;
- **network**: `Socket.ip_address_list` and `Socket.getifaddrs` (the machine's interfaces);
- **the test enumerated the environment** (`ENV.to_h`, `ENV.each`, `ENV.keys`, `ENV.inspect`, ...);
- **a file descriptor opened where vci cannot see it** (`IO.for_fd`/`IO.new(fd)`/`File.new(fd)` of a file no hooked
  entry point opened), `ARGF`/`gets` reading the files named in `ARGV`;
- **writes inside the repository** outside the git-ignored `log/`, `tmp/`, `storage/` and `coverage/` of the project;
- **gems**: code loaded from an installed gem that is not in the bundle, and any read, existence or type check or
  listing the test makes under a gem directory of something that is not a gem of the bundle (`GEM_PATH`, `Gem.dir`,
  the user gem dir, Bundler's install path such as `vendor/bundle`: what is installed there differs between machines),
  also through RubyGems' and Bundler's helpers (only their own bookkeeping is not: their checks, and their reads of
  `specifications/`), a gem whose installed files differ from its cached archive or whose archive does not have
  `Gemfile.lock`'s checksum, a gem without a cached archive, a path gem outside the repository, a git gem without a
  locked revision, a `$LOAD_PATH` entry outside the repository, the bundle, Ruby and RubyGems' directories, a Bundler
  other than the project's `Gemfile` (`BUNDLE_GEMFILE`), not running under Bundler at all;
- **caches and preloaders**: a compiled-code cache (`RubyVM::InstructionSequence.load_iseq` defined, as Bootsnap's
  compile cache does), Bootsnap's YAML or JSON compile cache (`YAML.load_file` answered from `tmp/cache/bootsnap`, read
  in C, not from the file vci hashes), Bootsnap's load-path cache, Spring; `Dir.for_fd`;
- not every test passed (a failure, an error, **a skip**), no test ran, **a test made no assertion** (Minitest), the
  process exited non-zero (also after the framework reported a pass: an `at_exit` handler such as SimpleCov's
  `minimum_coverage`, `vci:process-exit:N`), or the collector wrote nothing (a crash, `exit!`); the collector's Ruby, Rails, Bundler or
  test framework versions differ from the project's;
- **RSpec**: a failed, pending or skipped example, an error outside an example (a load error, a `before`/`after(:suite)`
  or `after(:context)` error: `rspec:error-outside-examples`), no example, an example the file declares that did not run (`fit`/`fdescribe` with
  `filter_run_when_matching :focus`, tag filters, `--only-failures`, `--example`, `--fail-fast`), `--dry-run`,
  `--bisect`/`--drb`/`--init` (`rspec:invocation`), rspec-retry or parallel_tests/turbo_tests loaded, an example
  whose failure was cleared or reported as a pass (`rspec:failure-cleared`, `rspec:status-mismatch`), a run without
  vci's `--options .rspec`, a spec reading `Rails::CodeStatistics`' directories (see
  [Quick start (RSpec)](#quick-start-rspec)); reads outside the repository other than the bundle's gems, Ruby's own files,
  vci's temp dirs, `/dev/null`/`/dev/urandom` and the time zone data (the toolchain records which).

### Waiving taints: `policy.ignore_taints`

Since vci 1.7.0 a project can attest units the collectors would refuse. `ignore_taints` (top level in `[policy]` or
in a project's `policy`, default `[]`) lists glob patterns over a taint's **reason key**, the same `category:kind`
key the "why not attested" lines print (`process:system`, `native:FFI`, `go:syscall`, `cargo:process`,
`network:postgresql`; node:test and Vitest report the API they saw, `child_process.execSync`, `fetch`,
`process.env.enumerate`, `fs.readdir.recursive`; pytest its audit event, `subprocess.Popen`, `socket.connect`;
`external-without-version` for a module read outside the repository that no package version identifies):

```toml
[policy]
ignore_taints = ["process:*", "child_process.*", "fetch", "go:syscall", "external-without-version"]
# ignore_taints = ["*"]   # every taint
```

- `*` matches any run of characters, `:` included, so `"*"` matches every key; a pattern without `:` also matches
  every key of that category (`"process"` is `"process:*"`, `"go"` every `go:` key). Patterns are matched against
  the key, not the full text (`process:system`, not `process:system at app/x.rb:3`).
- A unit whose every taint matches is attested: `vci run` prints `vci: attested <unit> (waived: process:system, +2)
  (...)` (the most frequent waived key and the number of other keys), the taints are recorded, as the collector
  reported them, in the attestation's `waived` list, `--summary` lists them under the unit's `waived`, and the "why
  not attested" lines no longer count them. A unit with one taint no pattern matches is refused as before, and its
  refusal line names only the taints that refused it.
- `vci plan` accepts such an attestation only while the **base commit's** policy still waives every recorded taint
  (its `ignore_taints`, or `go_allow_net` for `go:net`, or for Cargo's `cargo:undeclared-reads` the unit's declared
  `[[inputs]]` or, since 1.8.0, an `ignore_taints` pattern matching that key: the undeclared path is then recorded as
  waived instead of refusing the unit); otherwise the candidate fails the `waived` check and `vci explain` names each taint that is no longer
  waived (`waived taint child_process.execSync`, `not waived by the base policy: no policy.ignore_taints pattern
  matches child_process.execSync`). Removing a pattern from the default branch's `vci.toml` therefore re-runs every
  unit attested under it.
- `vci:` taints (vci's own record of the unit is incomplete: a missing result, a collector hook that failed, an
  unparsable line) are never waived, `"*"` included. Neither is a failed result. Other refusals that are not taints
  (an input changed during the run, a toolchain mismatch, Go's "the repository changed during the run") are not
  affected.
- Since vci 1.7.1 three of vci's own refusals are taints too, waived the same way and recorded the same way:

  | Key | Refusal without the waiver | Recorded in `waived` | Waived, the unit is attested and |
  | --- | --- | --- | --- |
  | `outside-repository` | `input outside the repository: /proc/sys/net/core/somaxconn` | `outside-repository:/proc/sys/net/core/somaxconn`, one per path | the path is not hashed |
  | `wrote-inside-repository` | `wrote inside the repository: web/node_modules/other.txt` | `wrote-inside-repository: web/node_modules/other.txt` (every path, comma-separated) | the written paths are not inputs |
  | `result:skipped` | `result passed (0 failed, 1 skipped or xfailed of 4; ...)` | `result:skipped:1 of 4` | `vci plan` accepts the passed-with-skips result |
  | `result:no-tests` (since 2.1.7) | `result no-tests (0 tests; no test ran ...)` | `result:no-tests` | `vci plan` accepts the result in which no test ran (a file whose tests are all gated by an environment variable); a run with tests filtered out (`result filtered`) is never waived |

  The key is the category: `ignore_taints = ["outside-repository"]` waives every read outside the repository, and
  a path pattern such as `"outside-repository:/proc/*"` matches nothing (patterns match the key, never the path).
  `"result"` is `"result:*"`: `result:skipped` and `result:no-tests`. `"*"` waives them all. Writes to `node_modules/.vite`,
  `node_modules/.vite-temp` and `node_modules/.cache` need no waiver (tool caches, never writes).
- `go_allow_net = true` is the same waiver as `ignore_taints = ["go:net"]`.

**The trade-off, plainly.** A taint means the collector saw the unit do something whose effect it cannot record: a
child process's reads, a network response, the whole environment, a directory listed recursively, a native call. A
waived unit's attestation therefore vouches only for what was observed; the inputs the taint stands for are not in
it, so a change to them (the program a child process runs, a server's answer, an undeclared environment variable)
does not re-run the unit, and a skip can hide a failure CI would have seen. The same holds for vci's own refusals:
with `["*"]`, a unit that read a kernel parameter (`/proc/sys/net/core/somaxconn`), the OS release file
(`/etc/lsb-release`, `/etc/alpine-release`) or `/proc/self/exe` is attested although that file is not hashed, and a
different value on a runner does not re-run it; a skipped test (`skipif(sys.platform == "darwin")`, `t.Skip` without
a database) is vouched for where it never ran, and on a platform where it runs it may fail; a written file is no
input, so a test that depends on what it wrote earlier is not re-run when that changes. The attestation records each
of them as waived, and `vci plan` re-checks them against the base policy. That is the intended exchange: "it's fine
if it's not 100% deterministic, the important thing is optimising for CI cost". The attestation says what was
observed and what could not be recorded (`waived`), and the decision is the base branch's (the policy is read from the
base commit, like every other key), so a pull request cannot widen it for itself. Keep `refs/heads/main` in
`no_skip_refs` so the default branch still runs everything, and list units whose waived behaviour does matter in
`never_skip`. Agents must not add `ignore_taints` to a repository's policy on their own: it is the maintainers'
decision.

### What of `vci.toml` is an input

Since 2.7.0 a unit's attestation records its project's settings as one external, `vci:config`: a hash of the
project's directory, adapter and adapter settings (`runner`, the node:test command), its effective `[env]` and its
`[[inputs]]`, and (since 2.7.36) Rails' `rails_inputs` and `ignore_inputs` when they are not the default (`"strict"`,
or any `ignore_inputs`; the default leaves the hash as 2.7.33 computed it, so earlier attestations, which record every
input, stay usable). Nothing else of the file is an input: not `[policy]` (read from the base commit when planning), not
comments or formatting, not other projects. Before 2.7.0 the whole file was a global input of every unit, so any
edit to it ran every unit of every project again. A project whose directory the checkout does not have is left out
with a warning (2.7.0; it has no units), instead of every project running. `[store]` (2.8.0) is never an input either:
switching the attestation store invalidates no attestation.

## Verification (`vci plan`)

For each listed test file, each stored candidate for its test id is checked in this order; the first candidate that
passes every check means SKIP, otherwise RUN (with the furthest-reaching failure as the reason; of several that
reach as far, the last in the store's order). Since 2.1 the
candidates are checked newest first, by the `issuedAt` each one's payload states (read before its signature only to
order them; a candidate whose payload cannot be read comes last, ties keep the store's order), so when several pass,
the plan names the newest, and `vci explain` lists them newest first. The cheap checks come first and the rehashing of
the checkout (global inputs, then inputs) last:

1. **envelope** parses as DSSE with the in-toto payload type;
2. **signature**: SSHSIG over the DSSE PAE of the exact stored payload bytes, namespace `vci-attest`, SHA-2 only; for a
   keyless attestation (since 2.0), the certificate's ECDSA signature over the PAE, an RFC 3161 timestamp of it by an
   authority of the base `.vci/sigstore-trusted-root.json` within the certificate's validity, and the certificate
   issued by a certificate authority of that trust root (see [Keyless signing (OIDC)](#keyless-signing-oidc));
3. **signer**: the key is in the base commit's `allowed_signers` (`namespaces=`, `valid-after`, `valid-before`
   honoured; `cert-authority` rejected), or the keyless certificate's identity matches an `[[identity]]` of the base
   `.vci/identities.toml`; since 2.9.0 the store key's signer segment equals the verified key's signer id (the
   16 hex of SHA-256 over the key blob, or the keyless identity's), for a record of either format, so a record
   copied under another signer's slot fails here; on a ref matching `policy.no_skip_refs`, its principal is in
   `no_skip_refs_except`;
4. **statement**: predicate type and subject match, and the predicate has exactly one of `manifest` (the input
   manifest inline: attestations made before 1.9.0) and `manifestRef`, which must be the input root; for a format-3
   record (since 2.9.0) the v2 predicate deserializes, its `waived` ids are sorted, distinct and within the waiver
   table, and the hdr and tables objects it names are in the store with the BLAKE3 the statement says and decode;
5. **expiry**: not expired, not issued in the future (5 min skew), lifetime within `max_ttl`;
6. **repo** (root commit), **test-id**, **adapter**, **argv** (including project dir) match;
7. **toolchain**: Node major, Vitest, Vite (pytest: exact Python version, implementation, pytest; Go: exact Go
   version, effective build settings, architecture level; Cargo: exact rustc and cargo, host triple and cfg set on the
   same platform, attested cfg predicates evaluated for this host), whether the tests ran as root (unless the base
   policy sets `allow_superuser_mismatch`; effective uid 0:
   permission checks do not apply to root, so a test that expects a mode-000 file to be unreadable passes only for
   other users), and OS/arch per policy (Go and Cargo: the same OS
   and architecture when the attestation lists platform-specific files; Go: the same architecture when it lists
   arch-specific reasons, and otherwise another architecture only between 64-bit little-endian ones; Rails: Ruby
   version and patchlevel, engine, Rails, Bundler, the test frameworks (Minitest, and rspec-core, -expectations,
   -mocks, -rails, -support), SQLite library, libyaml, time zone data, encodings, collector version, database adapters
   and the whole bundle, exactly; under the base policy's `libraries = "any"` for the file, the SQLite/libyaml/time
   zone data versions of Rails and the SQLite/OpenSSL versions of pytest are not compared, whether each is loaded is);
8. **env-config**: digest of the effective env configuration (the base `vci.toml`'s `set` values and `hash`/`ignore`
   lists, and this vci's built-in lists) matches; attestations made before vci 1.6.0 fail it once;
9. **result**: passed and untainted (passed with skipped tests only when the attestation recorded `result:skipped`
   as waived, which the waived check then requires the base policy to waive); **inputs-config**: the `[[inputs]]` globs recorded equal the base config's for
   the test id; **waived**: every taint recorded in `waived` still waived by the base policy (`ignore_taints`,
   `go_allow_net`, or for `cargo:undeclared-reads` declared `[[inputs]]`; one recorded under the removed
   `rails_allow_db` never is); **dirty** only if `allow_dirty = false`;
10. **global-inputs**: every attested global entry re-hashed from the checkout, and the current global input set
    has the same root;
11. **inputs**: the input manifest is the inline one or the stored one `manifestRef` names, whose recomputed root
    must be the signed input root (otherwise ``manifest <root> not in the store: run `vci fetch` ``, `... unreadable`,
    `... corrupt`, or `inputRoot` against the root recomputed from it); every attested per-file entry re-hashed (files,
    symlinks, directory listings, directory types, absences); pytest: no native extension module for another platform (`b.cpython-314-x86_64-linux-gnu.so`,
    `b.cp314-win_amd64.pyd`) next to a probed extension candidate; for a format-3 record (since 2.9.0) the set of
    paths and kinds is the descriptor resolved against the run's shape and tables objects (an index out of range, a
    missing or mismatched shape, or an object past the plan's 16 MiB of verdict objects fails here), every path is
    observed at HEAD, and the root of what was observed, with the attested externals and env, must be the signed
    input root: the attested hashes are compared with nothing, so a store that alters a shape or a descriptor can
    only make the root differ;
12. **externals**: every `name@version` is what is installed now (pytest: in the `uv run --locked` environment, and
    pinned by `uv.lock`; Go: the module is in the build list in exactly that version and replacement; Cargo: the
    checkout's `Cargo.lock` pins that version, source and checksum; Rails: the gem is in the bundle Bundler resolves in
   this checkout in exactly that version, a git source's revision included; a native library opened through FFI,
   `native:<file name>`, must be loaded by the probe's process with the same file name and sha256, or under
   `policy.libraries = "any"` one of the same library name);
13. **env**: every hashed variable has the same value in the environment the tests get here (with `set` applied, so a
    `set` variable always matches), and every variable the base policy requires (every `set` name, every `hash` or
    built-in hash variable present here, every exact `hash` name) is covered by the attestation; `vci explain` names
    the variable and its class (`env:FEATURE_X (hash)`, expected `blake3=...`, actual `unset`).

Before any candidate is checked, a file matching `policy.never_skip` (base commit) runs.

Each candidate is checked inside an error boundary (panics included): an error is a failed check, never a skip.

**Cost** (since 2.1). The test files are verified in parallel (`$VCI_JOBS` threads, default one per CPU; the result
keeps the listing's order), and the checkout is read once per plan, not once per candidate: each path's type, a
file's contents hash, a symlink's target and a directory's children are read the first time any candidate names
them and shared by every other candidate of every file; a directory's listing hash is computed once per set of
children left out, and which children of a listed directory git ignores (left out of its listing since 2.0.3) is
asked once per directory, in one `git check-ignore` for the directories a manifest lists that no other manifest
listed before. The current global input manifest is captured once per distinct set of global observations (a Rails
project has one per runner, Minitest or RSpec; pytest and Vitest one per conftest or tsconfig chain). Nothing invalidates
these: the checkout must not change while the plan runs (a change during a plan could already be half-seen before;
now the first observation of a path is the one every candidate is compared with). A path whose observation fails (an
I/O error) is read again by the next candidate, and fails it as before. `git check-ignore` stops with an error on
some paths (a path inside a submodule, or beyond a symbolic link) after printing what it found before them; a directory
git cannot answer about this way is not cached, and a manifest that lists one is asked about as before 2.1, in one
`git check-ignore` of its own whose partial answer counts, so verdicts do not depend on which file was verified
first. `vci run` does the same: when git stops, a unit's answer is git's for that unit's paths alone. `VCI_TIMING=1`
prints the phase as `verdicts (rehash inputs, check candidates)`.

Since 2.0 `vci fetch` downloads the store's keys, not its values (see [git-meta](#git-meta); SQLite and PostgreSQL
hold every value, and nothing is fetched). Before the checks, the plan fetches the values it reads that are not
here yet: the candidates of every unit of the projects it verifies (not of projects that run everything), in one `git
fetch` of blob ids, then the input manifests they reference, in a second. A fetch that fails is a warning (`could not
fetch N stored attestation value(s): ...; their units run`); a value that still cannot be read fails only its own
candidate, at the `envelope` check (``unreadable: value not fetched: run `vci fetch` online``), or, for a manifest,
the `inputs` check.

**Candidates set aside** (since 2.8.0). Before its first verdicts the plan reads only a few candidates of each unit
(the one its memo names, those made on this tree, the newest) and sets the others aside. For the units it could not
skip it then reads those too and checks the units again (round 2, and round 3 when round 2 made more of them
readable); a lazy git-meta store fetches them first. Before 2.8.0 a round ended as soon as its fetch found nothing more
to download, so on a store that already held every value (a fully fetched git-meta clone, and SQLite and PostgreSQL
always) the candidates set aside were never checked, and a unit whose two newest attestations failed while an older
one passed ran. A round now ends only when it fetched nothing and its read made no candidate readable. A unit whose
remembered attestation failed on its inputs is still not read again (2.7.30). `VCI_TIMING=1` prints `round N: read K
candidate value(s) of U unit(s) again` and `round N: read K candidate(s) set aside for U unit(s) not skipped, check
them again (R still not)`. On a synthetic, fully fetched store of 600 Go units with three attestations each, the
added read took 0.02 to 0.03 s and the whole round, which checks the units not skipped again, 0.16 to 0.21 s; on
1,200 units that all ran (release build) 0.03 s and 0.10 to 0.15 s on git-meta, with plan totals within noise.

**What a round keeps from the rounds before** (since 2.10.1). A round after the first checks each unit not skipped
again with every candidate it has read, in the same order, and before 2.10.1 each candidate the first pass had
checked was checked a second time, and each candidate observed its inputs on its own: on a vex pull request whose
change made all 2,208 Rails files run, round 2 took 4.06 s, 0.77 s of it to read the 16,968 candidates set aside and
the rest to check them and the ones checked already. A profile of a synthetic plan of that shape showed where: each
candidate's entries (about 2,850 for a vex Rails unit) went through the checkout cache one by one, the same paths for
every candidate on every thread, and much of the round went to waiting for the cache's locks and to hashing each
candidate's root field by field. A plan now keeps, within one plan:

- **Each candidate's outcome.** What a format-3 candidate's checks filled in (what `vci explain` prints of it) and
  how it passed or failed is kept, and a later round takes it instead of checking the candidate again, when its value
  is the same bytes. It is not kept when a later round could change it: a value the store could not read, a hdr,
  tables or shape object not at hand (a round may load it), a failure to make the unit's global manifests or to
  observe an input (the checkout cache keeps no failed observation), a check that panicked, and any format-1 record
  (a round may fetch its manifest or base).
- **Each run's observations.** Every entry of a run's shape is observed at HEAD for the first candidate that names it
  and given as it was to every later candidate of that run, except a directory listing (it leaves out each unit's own
  exclusions and git-ignored children) and an autoload lookup (it reads each unit's autoload directories), which are
  observed for each candidate as before, and an entry whose observation failed.
- **Each descriptor's root.** The root of what a descriptor's set observes (and, for a candidate whose signed root is
  another, the entries whose kind or exec bit is not the set's) is kept by tables object and descriptor: two runs of
  one shape that attested the same unit name the same set, and the second candidate's root is the first's.
- **Each unit's global manifests,** made once for all its rounds instead of once per round.

A failing candidate's root is also computed once, not twice, and hashing a root no longer makes two hasher calls per
field. None of this changes what a plan decides or prints: `VCI_PLAN_RECHECK=1` keeps nothing of the above and checks
every candidate in full in every round, observing each one's inputs on its own, as 2.10.0 did, to compare
(`crates/vci-cli/tests/plan_rounds.rs` compares the two, and a vci built before when `VCI_TEST_VCI_BEFORE` names one,
on a store whose units have five or six candidates each: one that passes, one by a signer the base does not trust,
one expired, one whose signature was edited, and ones made on other inputs; the plan's text and JSON and `vci explain`
of every unit are the same). `VCI_TIMING=1` prints `round N: K candidate outcome(s) kept from the rounds before`, and
the verdicts' count of candidates checked leaves out the ones kept. Measured with release builds on a 14-core laptop
shared with other jobs (load average 14 to 19; three plans each, the old and the new binary alternating), on a Vitest
project of 2,000 test files of about 4,450 entries each (`node_modules` included) attested by 8 runs on as many
branches, which all share one shape, and a pull request from an unattested `main` that makes every file run (16,000
candidates; the first pass reads 4,000, round 2 the 12,000 set aside): round 2 took 3.25, 3.75 and 7.69 s with 2.10.0
and 0.38, 0.43 and 0.41 s now, the whole plan 5.54, 5.43 and 9.52 s and 1.38, 1.46 and 1.57 s, the verdicts' rehash
50 to 113 thread-seconds and 1.6 to 2.5. On 500 files and 6 runs that each add a file, so that no two runs share a
shape and no root is kept for another run, round 2 took 0.67, 0.79 and 0.63 s and 0.12, 0.14 and 0.13 s, the plan 1.79,
1.50 and 1.40 s and 0.71, 0.75 and 0.70 s (rehash 10.8 to 12.8 and 1.2 to 1.4 thread-seconds); there the time left is
mostly hashing each candidate's root, about a millisecond for 4,450 entries. With the laptop loaded to an average of
150 to 600, the first project's round 2 took 8.0 to 36.9 s with 2.10.0 and 0.44 to 1.57 s now. The
`measure_round_two_when_every_unit_runs` test of the same file builds such projects (`VCI_MEASURE_SHAPES=distinct`
for the second).

**Format-3 records** (since 2.9.0). The plan tells a candidate's format by its value's first byte and checks a
format-3 record with the checks above, in the same order, from the frame and the run's objects: the hdr, tables and
shape objects its candidates name are loaded in one request per round (`get_objects`, deduplicated: a vex plan
names about 11 hdr and a few dozen tables and shape objects), in candidate-priority order, up to **16 MiB** of
verdict objects per plan, past which a candidate fails `inputs` and is counted; each object's BLAKE3 is recomputed
and its kind byte must be the one expected. The hdr's global-manifest checks (its root against the signed
`globalInputRoot` and the rehash of its entries) run once per hdr per project per plan instead of once per
candidate; its scalar checks (repo id, adapter, project, env configuration, toolchain, platform) run per candidate.
A shape group's case-collision check runs once per group and a candidate folds its own entries against it. The
verdicts load no state object (2.9.0 loaded up to 16 during them, named by a listing column fetched every round, for
the failure text of any candidate that failed on an entry, whether its unit then skipped or not). `VCI_TIMING=1`
prints `objects: N hdr, M tables, K shape, S state, B bytes, C candidate(s) past the cap, R distinct run(s)`. A
plan whose `get_objects` fails runs the candidates that needed them. A libSQL replica (`VCI_STORE_SYNC=replica`)
keeps no objects and no columns in 2.9.0 and asks the server for them, so a replica cut off from its server
verifies no format-3 candidate (every such unit runs).

**Naming the input that changed** (since 2.10). A format-3 record keeps no per-input hash: the attested sizes and
hashes are in its run's state object, which no verdict reads, so a unit whose inputs changed fails `inputs` with
`entry: changed (attested hash not loaded)` (2.9.0 printed that for 477,407 of 500,784 Rails re-runs in a day at
vex, where format 1 had named the file). After the verdicts and their rounds, for each unit that runs whose best
candidate failed that way (every such candidate of the file `vci explain` asks about), the plan groups the candidates
by run (the shape their descriptor names and their key's hint) and ranks the runs: the one holding the most units'
best candidates first (in `vci explain`, the run of the candidate its reason names), then the one with the most
candidates, then the newest. It asks the store which state object a run wrote only for the runs whose state objects
the budget can load, in that order, until `[store] plan_states` distinct ones are named (one request for that many
runs, more only while the runs asked named fewer, each for twice as many runs: the record's `state_obj` listing column on SQLite, PostgreSQL and libSQL; on git-meta, which keeps no columns, the
run-state link `vci:run-state:<shape id>:<hint>:<state id>` that `vci run` writes beside its objects since 2.10,
found from the record's key hint and the shape, one range of the store's index a run, without reading a value); a
candidate of a run not asked is over the budget. It loads each distinct state object once, in the runs' order,
within the budget, which bounds exactly this:

- `[store] plan_states` (default 8): how many state objects are asked for, fetched and read. Past it an object is not
  asked for. On a git-meta clone that has not fetched them, the ones within it are fetched in one `git fetch` before
  their sizes are known, so a plan downloads at most `plan_states` state objects (each at most 16 MiB).
- `[store] plan_states_mib` (default 16): how many bytes of state objects are read and kept. The store first says,
  reading none, which it holds and how big they are (`object_sizes`: a git-meta value's length, or its blob's size
  from `git cat-file --batch-check`; a SQL store's `length`), and they are read in order, as many at a time as fit;
  the first whose bytes would pass the budget is not read, and neither is any after it. One whose size the store
  cannot say is read alone and kept only if it fits.
- Either at 0: nothing is asked for, fetched or read, and every such unit's text says `over the plan's budget`.

It then makes the candidates' `entry:` details again from it, once per run:
the entries every unit observes the same way (files, symlinks, absences, directory types) are observed once for all
of the run's units, and each unit's directory listings and autoload lookups with its own exclusions, ignored children
and autoload directories, as its verdict observed them, all through the plan's checkout cache. The reason then reads
as format 1's did, `best failed inputs:
entry:vex-api/app/models/organization.rb (+3 more)`, the hashes labelled `attested (unsigned, from the run's state
object)` in `vci explain`. Where it cannot, the reason says why: `entry: changed (attested hash not loaded: state
expired)` (the store names an object and says it no longer holds it, `[store] explain_hashes_days`), `(attested hash
not loaded: over the plan's budget)`, `(attested hash not loaded: no state object for the run)` (the run wrote none,
`explain_hashes = false`, or a vci before 2.10 wrote the record on git-meta); any other failure (the store cannot
say, the fetch fails, the store holds a value it cannot read, such as one that is not base64, or the object is
corrupt) leaves the text as it was. It is text only: no verdict changes, every error leaves the 2.9.0
text, and a plan in which every unit skips asks the store nothing here (on a git-meta clone round 2 may already have
downloaded state objects beside its candidates that no text then reads: see "Round 2 in one round trip" below). The
text format sums it up before its last line:

```text
RUN  test/models/organization_test.rb  (no valid attestation (3 candidates; best failed inputs: entry:app/models/organization.rb))
RUN  test/models/team_test.rb  (no valid attestation (2 candidates; best failed inputs: entry:app/models/organization.rb (+1 more)))
changed inputs, by the units each made run (top 5 of 7):
  412  app/models/organization.rb
   37  config/routes.rb
  ...
   12  unit(s) ran on changed inputs not named (attested hash not loaded)
88 to skip, 461 to run
```

counting, for each unit that runs, every input its reason's best failure names (`inputs` and `global-inputs`), once
per unit. `VCI_TIMING=1` prints `name the inputs that changed for the units that run` and `changed inputs: N
candidate(s) without the attested hashes, M named, E state expired, O over the budget, S without a state object;
state objects: W wanted, L loaded; runs: Q asked of R; ask A s, load B s, details C s`. On a copy of vex's git-meta
store (32,358 `project` rows, 1,117 runs), one run's lookup takes 0.003 ms (the 2.10 development builds tested
every `project` key with `substr`: 3.2 ms a lookup, 4.1 s for a plan whose running units came from all 1,117 runs,
which they all asked about whatever the budget; `measure_run_state` in `crates/vci-git/tests`). Measured (the ignored test
`measure_naming_the_changed_input` of `crates/vci-cli/tests/e2e_m3.rs`, a release build): on 1,004 Vitest units that
share 500 modules (about 505 entries a unit, one run, one state object), a plan in which every unit skips spends
nothing here; with one shared module edited, naming it for the 1,000 units that run took a median 0.18 s on git-meta
and on SQLite, and 0.29 to 0.30 s in a fresh git-meta clone, where the plan fetches the state object first. The
details are made once per run (made once per unit, as the verdicts observe, they cost about 40 ms a unit).

**Round 2 in one round trip** (since 2.10.1, git-meta). On a lazy clone the values a plan reads after its first
verdicts came in three `git fetch` round trips, one after the other: round 2's candidates (those set aside or not
fetched, of the units the first verdicts could not skip), then the hdr, tables and shape objects those candidates
name (known only once they are read), then, after the verdicts, the state objects that name the changed inputs. On
vex's Rails pull request jobs each took about 0.8 s against GitHub (`fetch 2 value(s) (2 blob(s) downloaded):
0.85s`, `fetch 4 value(s) ...: 0.81s`, `fetch 5 value(s) ...: 0.88s` in a plan of 9.01 s). Round 2 now fetches,
beside its candidates and in the same round trip, the objects it can name from keys alone:

- the hdr, tables and shape objects of the runs of the candidates it fetches (at most 64): the shape and state of
  every run-state link that carries a candidate's key hint (a run's links name them), and the objects the metadata
  commit that published the candidate added (the run's hdr and tables too, when they were new then; at most 8 runs
  looked up, from the commits `vci fetch` brought with their trees, within 300 ms in all: a `git log` still walking
  the history then is stopped and its run names nothing (2.10.2; on vex, walks to records published hundreds of
  commits before took 2.9 to 3.8 s); a commit that added more than 64 objects names none);
- the state objects the failure text after the verdicts could load: those of the runs of the candidates it would
  name for the units round 2 does not check again, and of every candidate of the units it does check again, from
  their runs' links. Only when they are at most `[store] plan_states` (and `plan_states_mib` is not 0): then every
  state object the text loads is among them, so a plan still downloads at most `plan_states` state objects;
  otherwise none is fetched beside the candidates and the text fetches its own after the verdicts, as in 2.10.0.

They are fetched by a `git fetch` of their own, started with the candidates', tried once: a failure there (a remote
that no longer serves one of the objects fails the whole `git fetch`) never fails the candidates' fetch, and nothing
is fetched beside the candidates when the candidates themselves need no fetch, so a guess never costs a round trip of
its own. Nor does it hold the candidates' round trip up for long: once the candidates' fetch ended, the objects' is
given as long again as the candidates' took (at least 1 s), then stopped, its process group killed (`fetch N
object(s) beside them (M blob(s) downloaded, the fetch stopped after its grace)`), and the objects it did not bring
are fetched where 2.10.0 fetched them, as after a failure. 2.10.1 as first merged waited for it: with every `git
fetch` asking for a state object only the guess asks for stalled 20 s, a plan of 3.35 s took 22.74 s
(`e2e_round_trips.rs` stalls one 60 s). Which objects are fetched decides nothing: every object is still checked
against its id when read, the verdicts read the same candidates, and an object still missing is fetched where 2.10.0
fetched it. The plan decides, says and explains exactly what 2.10.0 does (`crates/vci-cli/tests/e2e_round_trips.rs`
compares both on the same clone, and with the objects' fetch failing). `VCI_TIMING=1` prints `round 2: N object(s) to
fetch beside the candidates`, `fetch N object(s) beside them (M blob(s) downloaded)` beside the candidates' `fetch N
value(s)` line, and `round trips for values after the first verdicts: N` at the end of every plan on git-meta.
`VCI_FETCH_BESIDE=0` fetches round 2's candidates alone, as 2.10.0 did (to compare). Measured with release builds on
a cached clone of 68 Vitest units, every `git fetch` slowed by 0.8 s as a round trip to GitHub (five plans each,
medians, on a loaded machine): its pull request changes one module that 12 units import, which another clone attested
in a run of its own since the clone last fetched, and one that 12 other units import; from the end of the first
verdicts to the end of the plan took 1.64 s instead of 3.57 s (plan total 4.42 s instead of 5.88 s), and the plan
downloaded 15 blobs instead of 14 (1.7 KB more: the other run's state object, which no text then read). With that run
made on a changed global input as well (12 new hdr objects, found from the commit that published them): 1.54 s
instead of 3.57 s (plan total 3.85 s instead of 5.75 s), 27 blobs instead of 26. The same units skipped and ran, with
the same reasons.

It is one round trip after the first verdicts when the state objects the text could load are at most `plan_states`
and the commit that published each run of round 2's candidates added at most 64 objects and was found within 300 ms
(or its hdr and tables objects are loaded already); otherwise it is two, or three when the state objects do not fit
either. Measured independently with release builds on lazy clones of local
remotes, every `git fetch` slowed by 0.8 s (medians of 7 to 9 plans each, 2.10.0 against this release): with 150
Vitest files, a pull request whose changed units round 2 checks again were attested by 4 runs took one round trip
instead of three, 1.17 s instead of 3.08 s from the end of the first verdicts (plan total 2.80 s instead of 4.72 s);
with those units attested by 16 runs (11 state objects, more than 8) two instead of three, 2.70 s instead of 3.72 s
(the text fetched its own 8 state objects after the verdicts, as in 2.10.0); on 2,000 files whose runs' publishing
commits each added more than 64 objects, two instead of three (the second round trip the hdr objects of the
candidates read: 80 of them when another clone had attested every file since the cache), 2.73 s instead of 4.87 s.

State objects fetched beside the candidates are downloaded whether or not a text then reads them: when every unit
round 2 checks again then skips, none is read. From keys alone a plan cannot tell the units round 2 will skip from
those it will not (a newer candidate made on the pull request's change and one made on another change look the
same until they are read), and guessing state objects only for the units round 2 does not check again would bring
back the third round trip whenever a unit it checks again still runs, the case of vex's small pull requests. The
cost is at most `plan_states` state objects (each at most 16 MiB), fetched while the candidates are and stopped after
the grace. Measured the same way: 2 state objects of 8,292 bytes in all on 16 units that all skipped; on 2,000 Vitest
files of about 4,458 inputs each (a state object of 714,820 bytes), 167 KB more added to `.git/objects` per plan
(283,176 bytes instead of 116,067) when the 50 units round 2 checked again all skipped, and 307 KB when all 2,000
went to round 2 and skipped; 12 to 30 KB on 150 files. Those plans were still faster (7.42 s instead of 13.08 s,
median, on the 2,000 files).

**A fresh clone's plan** (since 2.11, git-meta). A CI job without a cached store (no `refs/meta`, no
`.git/git-meta.sqlite`) that runs `vci plan --fetch` (or `vci ci --fetch`) first fetches and merges the whole store,
then reads its units' values. On vex's node:test jobs (462 files, about 454 skipped, two of the store's ~25
projects) that plan step took 18 to 28 s, about as long as running the suite plainly. Measured on a local copy of a
store shaped like vex's of 14 November 2026 (104,705 entries: about 33,800 attestations, 23,785 of one project,
60,400 objects, 9,240 deletion records, 300 commits of history), every `git fetch` slowed by 0.8 s as a round trip to
GitHub, planning one Vitest project of 4 units, a95974f (2.10.3) took 20.3 s: 0.9 s fetching the history's
commits (`--filter=tree:0`), 2.3 s fetching the tip's tree (most of the plan's 24.1 MB), 0.5 s listing its
keys, 1.7 s fetching its 9,240 deletion records, 10.2 s writing the 95,461 promised rows, of which 8 s in a `git
rev-list` asking which of those values the clone already had (git reads the pack directory again for every object
it does not find, and a fresh clone has none of them), then, after the fetch, three round trips one after the other:
the candidates (1.1 s), the hdr, tables and shape objects they name (1.2 s) and the state object that names the input
that changed for the unit that runs (1.2 s). Three changes, none of which changes what is fetched or stored or what
the plan decides or says:

- which values are here is read in the vci process from the pack indexes, read once (a missing object is missing at
  once; nothing is fetched); `VCI_PRESENT_WITH_GIT=1` asks git as before;
- into a store without a row or a local metadata commit, the deletion records are fetched while the rows are
  written, and the rows are committed once the records are read (records that cannot be fetched or read leave the
  store as it was, as before); into any other store they are fetched first, as before, so that the store is not held
  for writing during a fetch;
- `vci plan --fetch` tells the fetch, once it has listed its units, which units it reads and how it chooses their
  candidates: once the fetched tip's keys are listed, the fetch downloads in a thread of its own the values of the
  candidates the plan will choose and then the hdr, tables and shape objects those values name, while it merges.
  Only blobs are downloaded: the rows are the merge's, and the plan's own fetches find them here and download nothing
  (`VCI_TIMING=1`: `fetch ahead: 4 candidate value(s) of 4 unit(s): 0.99s; 7 object(s) they name: 0.98s`, then
  `fetch 7 value(s) (0 blob(s) downloaded)`). A failure there is met again by the plan's own fetch, as before. The
  state objects that name a changed input are still fetched after the verdicts: which of them a text loads is known
  only then, and fetching them ahead would download more than `[store] plan_states` of them.
  `VCI_FETCH_AHEAD=0` fetches after the fetch, as 2.10 did (to compare).

On the same store, five plans each, medians, on a 14-core laptop shared with other jobs (load average 12 to 13):
26.60 s with a95974f, 11.22 s now (12.50 s with `VCI_FETCH_AHEAD=0`); the plan waits for 5 `git fetch` round trips
one after the other instead of 6 (the fetch ahead runs beside the merge), and downloads the same 24.1 MB.
Unloaded, a single plan took 20.33 s with a95974f and 9.88 s now. What remains is mostly proportional to the whole
store, not to the projects planned: the tip's tree (2.3 to 3.1 s with its round trip), listing and comparing its
keys (0.9 to 1.4 s), writing its rows (1.2 to 2.3 s, the deletion records' fetch beside it), and a
`.git/git-meta.sqlite` of 108.6 MB. Fetching only the planned projects' subtrees was measured and left out: the
store's tree is laid out by target path, but the objects every plan reads are one target's (`project/vci/object/`,
63,244 trees and 6.9 MB of the 24.1 MB; its hdr listing alone is a 6.4 MB tree of 53,855 entries), against 34 trees
and 2 KB for the planned project's paths. A tree is fetched by id after its parent arrives, so reaching an object's
value takes as many round trips as its path is deep unless the whole subtree comes at once; and a clone whose store
lacks the rows of keys its local metadata commit holds is what every fetch and push repairs before it serializes
(the store must hold a row or a deletion record of each, or a push would publish their deletion). `crates/vci-cli/
tests/fresh_fetch.rs` measures this (`measure_fresh_clone_plan`, ignored), and checks that a fresh clone's plan
decides, says and explains what it did before (also against a vci built before this change, with
`VCI_TEST_VCI_BEFORE`), that its store holds the values and deletion records git-meta's full merge leaves, that it
waits for fewer round trips, and that its pushes afterwards (beside a full clone's push, and onto a history another
clone rewrote) publish the remote's metadata and its own run, losing nothing and publishing nothing deleted again.

**What the text output escapes** (since 2.10). The text format of `vci plan`, the github format's notices and
warnings, the plan `vci ci` prints and `vci explain` print every path, key, name and reason with these characters
escaped as a Rust string literal writes them: the control characters (C0, DEL and C1: `\t`, `\n` and `\r`, the
others as `\u{hex}`, ESC as `\u{1b}`), the Unicode line and paragraph separators (`\u{2028}`, `\u{2029}`) and the
bidirectional formatting characters (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069). The github format's
file lists (`run=`, `skip=`, `run_<name>=`) are what a runner is given, so they name each file as it is on disk (a
tab, U+061C or ESC included: no escaped form of a name is a file the runner can find); only a line break would end
the output's line, so a file to run whose name holds `\n` or `\r` makes `run_all=true` (and `run_all_<name>=true`)
with `::warning title=vci::running everything: N test file(s) to run have a line break in their name, which an
output line cannot hold (first: ...)`, and a skipped one is left out of `skip=`. A committed file named
`fixtures/x<newline>SKIP forged.test.ts  (…)` is then one line, `RUN  src/b.test.ts  (… entry:fixtures/x\nSKIP
forged.test.ts  (…))`, and cannot add a `SKIP` line the action's `grep -c '^SKIP '` counts, a `N to skip, M to run`
line its step summary stops at, an output line in `$GITHUB_OUTPUT` or a workflow command (the github format also
writes `%` as `%25` in its `::notice` and `::warning` lines). Every other character, a backslash too, is printed as
it is, so the text is for reading: `--format json` gives the exact names, which JSON escapes. vci 2.9 and earlier
printed format-1 and SQLite reasons raw; the 2.10 development builds printed git-meta's raw too, and in the new
changed-input summary, and one escaped the github format's file lists too (a runner given `src/t\tab.test.ts`
found no such file and ran the others only).

## Threat model (v1)

Protected against:

- **Forged or tampered attestations**: the signature covers the exact payload bytes; one flipped byte fails. A stored
  input manifest (since 1.9.0 a value of its own, outside the signed payload) is used only when its recomputed root is
  the input root the payload signed: a forged or swapped manifest makes the unit run.
- **Untrusted signers**, including a pull request that adds its own key to `.vci/allowed_signers`, or its own
  identity to `.vci/identities.toml` or authority to `.vci/sigstore-trusted-root.json`: trust and policy come only
  from the base commit, never from the working tree.
- **A stolen CI signing credential, with keyless signing**: there is no key file; the ephemeral key never leaves the
  job's memory and its certificate is valid for ten minutes.
- **Replay** across repositories (root commit), test files, argv/project, toolchains, env configuration, or after
  expiry.
- **Stale inputs**: every recorded input is re-hashed from CI's checkout, including files that must still be absent
  and directory listings.

Not protected against:

- A trusted signer lying, or a stolen signing key. An attestation proves who made a claim, not that the test ran.
  With keyless signing, any process of a job whose identity is trusted can request the job's token while it runs
  and sign as that identity; and a certificate or timestamp authority of the committed trust root issuing a false
  certificate or time is not detected (vci checks no transparency log).
  In particular `vci plan` re-hashes only the inputs the signed manifest lists and cannot check that the list is
  complete, so a signer can under-declare inputs and get a changed dependency skipped. Keep `allowed_signers` short,
  use hardware-backed keys, and set `valid-before` on entries. Spot-check re-runs or a second-signer requirement on
  protected refs are possible follow-ups.
- Inputs the collectors cannot see: native addons, time, locale, randomness, network (network use taints the file,
  but only through the patched Node APIs), data captured before the collectors were installed, and the user and group
  the tests run as beyond root versus non-root (which is recorded; the Rails collector refuses a test that reads the
  uid or the user's identity): file ownership, group membership, capabilities.
- What a Rails test database holds: the database is the test engine's, and its contents are not an input (see "vci
  does not manage the database"). A Rails attestation does not show that the test was independent of rows left
  behind; it shows what CI shows, that the test passed on a database the engine set up.
- Test code deliberately evading the collectors (the collectors run inside the test process: code that undoes their
  hooks, calls their own quiet paths or reaches the original methods through reflection is not defended against).
- Malicious `node_modules` that match the lockfile and package versions (packages are identified by version, not by
  file hashes).
- A CI job whose `--base-ref` points at a ref the pull request controls (its head or merge commit, or `HEAD`). Pass
  the base branch's commit (`github.event.pull_request.base.sha`, as in the example workflow). `vci plan` warns when
  the base commit is HEAD or contains it.
- Third-party Vite plugins (code under `node_modules`) reading files in the main process: only their package version
  is an input. Reads by the config file itself, inline plugins and globalSetup files are recorded.
- Timezone and locale: `TZ`, `LANG`, `LC_ALL` and `LC_MESSAGES` are built-in hash for Vitest (hashed when
  present; the `vci init` template sets `TZ` and `LANG` with `[env] set`, so both sides get the same values); with
  `TZ` unset the system timezone is not hashed. In the deprecated loose mode `TZ` is always hashed. (Go refuses a package
  that uses the system timezone, see "Go specifics"; node:test refuses every file when `TZ` is unset and records
  `LANG`, `LC_ALL` and `LC_MESSAGES` as read by every file.)

Use `no_skip_refs` to run everything on the default branch and release refs. To keep that backstop and still
skip on main what CI itself already ran, give CI its own key (`vci ci --key`, the action's `signing-key`) or identity
(`vci ci --oidc`, the action's `oidc`) and name its principal in `no_skip_refs_except`: on a ref matching
`no_skip_refs`, only attestations whose signature verifies against an `allowed_signers` line, or whose certificate
matches an `[[identity]]`, of one of those principals can skip; every other signer's candidate
fails the `signer` check (`vci explain`: `policy.no_skip_refs matches refs/heads/main and signer dev@example.com is
not in no_skip_refs_except`). With the list empty (the default), those refs run everything, as before. Like every
policy key it is read from the base commit, per project in `[[projects]]`. See [CI attests its own
runs](#ci-attests-its-own-runs) for what trusting CI's key means.

pytest limitations (details and the measured audit-hook coverage in `docs/spike-pytest.md`):

- **C extensions and linked libraries opening files themselves** are not seen: OpenSSL `cafile`,
  `lxml.etree.parse(path)`, pyarrow/h5py, `numpy.fromfile`. Installed extensions are covered by their distribution
  version only; `ctypes.dlopen` and native extensions inside the repository taint. SQLite: databases inside the
  repository and `ATTACH` taint; a test that replaces vci's authorizer with its own (`set_authorizer`) hides later
  `ATTACH`es. List such files in `policy.never_skip`.
- **C-level `getenv`** is not seen: `TZ` (hashed always) and the interpreter/pytest variables are handled, but
  `LANG`/`LC_*` read by `locale`, `os.environ._data` and `posix.environ` bypass the collector (`LANG`/`LC_*` are
  removed from pytest's tests unless `[env]` lists them; `set` gives them the same value on both sides).
- `posix.stat` called directly, or `os.stat` bound before the plugin loaded; `DirEntry.stat()` after `scandir` (the
  listing is recorded, not sizes); custom meta-path finders and zipimport misses; threads outliving the session;
  `realpath()` of paths outside the repository.
- **Per-file isolation**: attestations and `vci ci` run one file per process. A file whose module-level side effect
  breaks another file only in a shared process (a plain full-suite `pytest` run) is not caught.
- **Interpreter builds**: the Python version, sqlite and OpenSSL versions are compared (sqlite and OpenSSL only
  whether they are loaded under `policy.libraries = "any"`); other bundled or linked libraries (zlib, expat, libffi,
  readline) and the compiler are not, so under `platform = "any"` a test that depends on them is accepted from another
  build of the same version.
- **Time, randomness, locale and hostname** are not inputs (as on the Vitest side); random-order plugins taint unless
  seeded.
- Platform-specific extension suffixes: attestations probe only the attesting interpreter's suffixes
  (`.cpython-314-darwin.so`); `vci plan` instead rejects any native extension named like a probed module in a probed
  directory (`<name>.*.so`, `<name>.*.pyd`), whatever its platform tag.

Go limitations:

- **Standard library and linked system libraries reading outside package os** are not seen: the zoneinfo files
  package time reads for a `TZ` name or `time.LoadLocation` (`TZ` and `ZONEINFO` are hashed, the tzdata version is
  not; `/etc/localtime` itself is never used by an attested package: with `TZ` unset, using the local zone refuses),
  system certificate roots on macOS (`crypto/x509` asks the Security framework), DNS configuration through libc
  (but `net` is refused anyway), `os.Hostname`, `os.Getuid` and friends. Hardware (`runtime.NumCPU`), time and
  randomness are not inputs, as for the other adapters; whether the tests run as root is recorded (see the
  toolchain check), the user and groups otherwise are not.
- **Platform-dependent code outside the repository** under `platform = "any"`: an external module's `_linux.go`
  file, its `runtime.GOOS` switches, or its imports on the CI platform, are not what ran on the attesting machine;
  the refusal analysis (`syscall`, `net`, source identifiers) also only sees the files compiled on the attesting
  platform. Floating-point code there pins the architecture (`archSpecific`), but the standard library outside
  `math` is assumed to compute the same on every 64-bit little-endian architecture. Use `"exact"` where it matters.
- **Assembly** in the closure is assumed not to make system calls (a `SYSCALL` instruction in a `.s` file would be
  deliberate evasion); cgo, which commonly does I/O, is refused.
- **Module cache contents in CI** are trusted once downloaded and verified by the go command (as `node_modules` is);
  the attesting machine's cache is checked against `go.sum`. `GOCACHEPROG` is trusted the same way. A patched
  GOROOT with an unchanged version string is not noticed.
- Paths: `PWD` and the absolute checkout location are not inputs. The logger records names as package os received
  them, made absolute with the working directory at the time of the call; a relative name package os derived from
  an earlier open is refused after a chdir (see the refusals).
- **Dependencies' directories are listed whole**: a dependency's `_test.go` files and test embeds are not inputs of
  a dependent's test (editing them runs the dependency only), but a **new** file anywhere in a dependency's package
  directory (a new `_test.go`, a new `testdata` directory, a `//go:build ignore` file) changes its listing and runs
  the dependents too. This fails open (an extra run, never a false skip).
- **Tests that run**: examples are not checked one by one (a `TestMain` that filters so that only examples are
  skipped is not noticed if at least one test ran and every `Test*`/`Fuzz*` function did); the line scan for test
  functions can over-count (a `func TestX(` line inside a raw string refuses the package).
- **Package isolation**: `go test` runs every package in its own process in both `vci run` and `vci ci`, so a
  package attested alone behaves as in CI; `vci ci` runs the remaining packages in one `go test` invocation (in
  parallel, sharing one fresh `TMPDIR`).

Cargo limitations (on top of the rule that reads outside the package directories must be declared):

- **Run-time behaviour is not observed at all.** Reads, environment lookups, processes and sockets are inferred from
  the source text; a path, variable name or program built at run time, a call through an alias or a macro, and anything
  an **external crate** does (`dotenvy` reading `.env`, `tempfile` honouring `TMPDIR`, `jiff`/`chrono` reading the time
  zone database, a crate spawning a helper) is not seen. Non-literal `env::var(name)` is accepted: variables no list
  names are removed on both sides, but a computed read of a built-in ignore variable (`HOME`,
  `PATH`) is not hashed.
- **Build scripts and proc macros** may read files or variables they do not declare (`rerun-if-*`). vci rebuilds the
  repository's crates in every `vci run` (in its own target subdirectory, with vci's environment policy), so what they
  read is read again; but a build script reading a built-in ignore variable (`HOME`) or a file outside the repository is
  not seen, and neither is a proc macro in an external crate reading files. External crates are reused from earlier
  builds of vci's target subdirectory (cargo identifies them by version): an artifact built from an extracted crate
  that was edited and later restored is not noticed (`cargo clean` if you ever edited `$CARGO_HOME`).
- **C toolchains and system libraries**: build scripts compiling C (`cc`) record neither the compiler version nor
  system headers; system libraries linked by the build are refused, those linked by `#[link]` in external crates'
  sources (libc, macOS frameworks) are not seen.
- **`#[link]`/FFI detection** only looks at repository sources; the platform-cfg evaluation only at repository code and
  manifests (external crates' `cfg(target_os)` code is accepted under `platform = "any"`).
- **Ignored files in package directories** are inputs (a fresh CI checkout does not have them, so such units run in
  CI); `vci run` warns. `node_modules` or `.venv` inside a package directory refuse the unit.
- **Per-unit isolation**: attestations and `vci ci` build each unit with the features its own `cargo test` selection
  resolves; `cargo test --workspace` may build other feature combinations. Examples that are not test targets are not
  built by `vci ci`.
- Cross-compiled test runs (`--target`, `build.target`, `CARGO_BUILD_TARGET`), custom test runners and linkers
  (`target.<triple>.runner`/`linker`) and rustc wrappers other than `sccache` are not supported (refused); vendored
  crates edited without changing their `Cargo.lock` checksum are noticed only because vendored directories are hashed.
  A declared `RUSTC` or `RUSTDOC` is compared by its path (hashed) and, for rustc, its `-vV` output only.
- **Letter case**: a path built at run time that differs in case from the file (found on macOS, missing on Linux) is
  not detected; only literals are checked.

Rails limitations (details and the verified mechanisms in [`docs/spike-rails.md`](spike-rails.md)):

- **C code opening files is not seen**: Ruby has no audit hook, so vci wraps the Ruby entry points. A C extension
  that opens a path itself (ImageMagick or libvips opening an image by path, a database client's certificate files,
  libxml2 through a catalog or an API vci does not hook) reads unseen; installed gems are covered by their version
  (and their loaded files by the archive check), not by what their C code reads. The libxml2 entry points that read
  files (external entities, XInclude, schema includes, XSLT) and Fiddle and FFI are refused (above). SQLite, the
  common case, is handled (above). Neither are reads by the C library of the user database (`Etc.getpwuid`), the
  host name (`Socket.gethostname`), the number of CPUs (`Etc.nprocessors`, which concurrent-ruby and other gems
  read for their own sizing), `/etc/localtime` (set `TZ`), or reads made through a method captured before the
  collector loaded (nothing of the application loads before it, as it comes first through `RUBYOPT`). A test whose
  result depends on these is not reproduced in CI; they are not refused.
- **What RubyGems and Bundler look up while setting up the bundle** (`HOME`, `PATH`, `GEM_*`, `BUNDLE_*`, `~/.gem`,
  `~/.bundle/config`, `.bundle/config`) is not an input: the bundle it produces is (every gem version, the toolchain's
  gem set, the `Gemfile` used). A setting that changes how a gem was built (`BUNDLE_FORCE_RUBY_PLATFORM`, build flags)
  is not compared. A test that itself calls into RubyGems (`Gem.user_home`) reads those values unrecorded.
- **File metadata**: times, permission bits other than the executable bit, and owners are not inputs; a test reading
  them refuses (above), except ActiveSupport's file watchers' mtimes and Ruby's standard library reading modes for
  itself (`FileUtils.cp` copies a mode: a test asserting the copy's mode is not refused).
- **The type or size of a file is hashed as its content**, and a `File.exist?` of an existing file records the file:
  Rails checks `config/routes.rb` at boot, so a routes change runs every test that boots Rails, not only those that
  draw the routes (it never skips one that does). The same holds for `app/models` (any new file runs every test that
  boots Rails) and `test/fixtures` (`fixtures :all` loads every fixture into every `ActiveSupport::TestCase`).
- **The test database's contents** are not inputs (see "vci does not manage the database"): a test whose outcome
  depends on rows left behind (by earlier runs, by hand, by another process writing to a shared server) can pass where
  it was attested and fail on a fresh database. vci promises what CI promises: the test passed on a database the engine
  set up. Neither the server's version nor its configuration is compared.
- **Per-file isolation and order**: `vci run` runs one file per process with a fixed seed; `vci ci` runs the remaining
  files of a project together (`bin/rails test <files> --seed 0`). A file that depends on another having run first is
  not reproduced; neither is a time-dependent test (time, randomness other than `rand`, `SecureRandom`, the number of
  CPUs are not inputs, as for the other adapters).
- **Background work after the tests** (threads still running when Minitest reports) is recorded only until the
  collector writes its output at exit.
- **OpenSSL** is not compared (see "Attesting on macOS, verifying on Linux (Rails)"), and neither is the C compiler of
  gems built at install time.
- **Whether the application boots where `vci plan` runs** is not checked (unless an attestation records a native
  library): the plan reads the toolchain without booting it. An application that boots where it was attested but not
  on the verifier, for a reason outside its recorded inputs and toolchain (a corrupt native extension of an unchanged
  gem version, a missing system library), has its attested files skipped there. `vci run` boots it before attesting
  anything, and CI's own full runs (`policy.no_skip_refs`) boot it.
- **RSpec**: supported (see [Quick start (RSpec)](#quick-start-rspec) and its limitations). A project with RSpec files
  but no `rspec-core` in `Gemfile.lock`, or with `runner = "minitest"`, runs its Minitest files only: an RSpec-only
  one is an error (`vci plan` runs everything, `vci ci` fails rather than run nothing), beside Minitest files the RSpec
  files are reported and left to you.
- **System tests** (`test/system`, driving a browser) are not listed, as `bin/rails test` does not run them; run them
  with `bin/rails test:system`. A test that starts a browser anyway is refused (a child process and sockets).
- Assets: what a test reads from `public/assets`, `app/assets/builds` or `node_modules` is recorded (a fresh checkout
  without them, or with other builds, runs the test); a JavaScript or CSS build step before the tests (`test:prepare`
  hooks of jsbundling/cssbundling) runs only when `bin/rails test` gets no file (`vci ci` when it runs everything,
  never `vci run`), so build assets before `vci run` and `vci ci` if tests need them.

## Layout

```
crates/vci-core       repo paths, input manifests, input roots, predicate types
crates/vci-attest     in-toto Statement, DSSE + PAE, SSHSIG verification, allowed_signers, ssh-keygen signing;
                      src/keyless/: keyless (Sigstore) signing through curl, offline verification of the certificate,
                      RFC 3161 timestamp and identity, identities.toml, the trust root
crates/vci-store      the attestation store contract (AttestationStore, its records and errors), store selection
                      (VCI_STORE, VCI_STORE_URL, [store]), the key format, and the conformance suite (feature
                      conformance) every backend runs; docs/STORE-BACKENDS.md is its design
crates/vci-git        the git-meta store (git-meta-lib): blobless fetch, values fetched on demand,
                      merges from paths; base-commit file reads, repo identity
crates/vci-store-sqlite    the SQLite store (one file in the git common directory)
crates/vci-store-postgres  the PostgreSQL store (rustls with the ring provider), and testkit: a throwaway
                      PostgreSQL cluster for tests
crates/vci-store-libsql    the libSQL store (Turso, sqld): a server over Hrana (libsql's HTTP client, rustls with the
                      ring provider), a local replica of one, or a local file in the SQLite store's format; and
                      testkit: a throwaway sqld for tests
crates/vci-adapter    Adapter trait + Vitest, node:test, pytest, Go, Cargo and Rails adapters (list, run, JSONL / go test log
                      parsing; src/golang/vci_testlog.go is the logger overlaid into Go's internal/testlog; src/cargo/
                      reads cargo's JSON messages, rustc dep-info and build script output, and scans sources;
                      src/rails.rs runs bin/rails test and RSpec with the Ruby collector; src/nodetest/ reads
                      package.json test scripts and runs `node --test` per file)
crates/vci-cli        the `vci` binary
js/vitest-plugin      @vci/vitest collectors (Vitest; src/node-test/ for node:test)
py/pytest-plugin      vci_pytest collector (pure stdlib pytest plugin)
ruby/vci-collector    vci_collector.rb, the Rails collector (plain Ruby, loaded through RUBYOPT), and its tests
fixtures/vitest-abcd  Vitest end-to-end fixture
fixtures/node-test-abcd  node:test end-to-end fixture (the shape of a real script: NODE_ENV=test, an --import hooks
                      file with an `@/` alias and extensionless imports, --experimental-strip-types, quoted globs;
                      a: TypeScript, b: reads fixtures/b.json, c: computed import(), d: the ms package)
fixtures/node-test-pnpm  a pnpm workspace: apps/web (unquoted `src/*.test.ts`) uses the workspace package
                      packages/lib and ms from pnpm's virtual store (node_modules is made by the test)
fixtures/pytest-abcd  pytest end-to-end fixture (uv project)
fixtures/go-abcd      Go end-to-end fixture (module using golang.org/x/sync)
fixtures/cargo-abcd   Cargo end-to-end fixture (workspace a, b, c, d; d uses the hex crate)
fixtures/rails-abcd   Rails 8 end-to-end fixture (SQLite; a: lib, b: models and fixtures, c: a view, d: a route
                      using the hashids gem)
fixtures/rails-rspec-abcd  the same app with rspec-rails and factory_bot_rails (a: lib spec with spec_helper only,
                      b: model spec with a factory, a fixture and a shared example, c: view spec with file_fixture,
                      d: request spec)
fixtures/rails-vips   Rails 8.1 with Active Storage, image_processing and ruby-vips (a model test that never touches
                      storage, one that attaches and analyses test/fixtures/files/pixel.png, one that calls C through FFI)
docs/                 PLAN.md (design), CONTRACTS.md (interfaces), ENV.md (env vars), spike.md (Vitest findings),
                      spike-pytest.md (pytest findings), spike-go.md (Go findings), spike-cargo.md (Cargo findings),
                      spike-rails.md (Rails findings), spike-oidc.md (keyless signing findings),
                      STORE-BACKENDS.md (the attestation store and its backends)
```

## Development

```sh
cargo test --workspace                     # unit + integration + end-to-end (needs node, git, ssh-keygen; uv, go, cargo)
cargo clippy --workspace --all-targets -- -D warnings
(cd fixtures/vitest-abcd && npm ci)        # the fixture's node_modules, used by the e2e tests
(cd js/vitest-plugin && npm test)          # collector tests (Vitest and node:test)
uv run --project fixtures/pytest-abcd pytest py/pytest-plugin/tests   # pytest collector tests
(cd fixtures/go-abcd && go mod download)   # the Go fixture's module, used by the Go tests
(cd fixtures/rails-abcd && bundle install) # the Rails fixture's bundle, with its Ruby (.ruby-version, e.g. through mise)
(cd fixtures/rails-rspec-abcd && bundle install) # the RSpec fixture's bundle (rspec-rails, factory_bot_rails)
(cd fixtures/rails-vips && bundle install) # Active Storage with image_processing/ruby-vips (libvips: brew install vips)
ruby ruby/vci-collector/test/collector_test.rb   # Ruby collector tests (also run by cargo test)
cargo test --locked -p vci-store --features vci-store/conformance -p vci-git -p vci-store-sqlite -p vci-store-postgres
                                           # the attestation stores and the conformance suite on all three
cargo test --locked -p vci-cli --test store_select --test store_backends   # the command line on each store (go)
```

**The attestation stores** (since 2.8.0). `crates/vci-store` holds the contract and a conformance suite of 34
scenarios (feature `conformance`; docs/STORE-BACKENDS.md section 14), which each backend runs from its own
`tests/conformance.rs`: git-meta (a bare remote and blobless clones synced by push and fetch), SQLite (handles on one
file), PostgreSQL (handles on a schema of their own) and libSQL (its local file; a server, in a namespace of its own;
replicas of it). Each backend keeps its own tests as well (`crates/vci-git/tests/store*.rs`,
`crates/vci-store-sqlite/tests/sqlite.rs`, `crates/vci-store-postgres/tests/pg.rs`,
`crates/vci-store-libsql/tests/libsql.rs`). `crates/vci-cli/tests/store_select.rs` checks the store's selection and
that `VCI_STORE_URL` is in no test's environment and no output (`store_credential.rs` does the same for a token
`[store] token_command` prints, and checks that nothing a failing command printed, on standard output or standard
error, reaches any output, warning or audit log), and `store_backends.rs` runs `run`, `plan`, `explain`,
supersession, `prune`, `fetch`, `push` and `ci` on SQLite, PostgreSQL and libSQL (local, remote and replica) against a
copy of `fixtures/go-abcd`, and checks that an unreachable libSQL server fails open without showing its tokens.

The PostgreSQL tests take their server from `vci_store_postgres::testkit`: `VCI_TEST_POSTGRES_URL` when it is set (a
role that may create schemas, roles and databases; `sslmode=prefer` is added when the URL names none), otherwise one
throwaway cluster per test process, made with `initdb` (from `VCI_TEST_PG_BINDIR`, `PATH`, `pg_config --bindir`,
`/usr/lib/postgresql/*/bin` or Homebrew's `postgresql@*`) in `en_US.UTF-8` (else `C`), listening on 127.0.0.1 only,
and stopped and deleted by a watcher process when the test process exits, however it exits. Each test gets a schema
of its own, dropped with its roles and databases. Without a server, or as root (`initdb` refuses root), the tests say
`skipping` and pass; `VCI_TEST_POSTGRES=require` makes them fail instead. CI (`.github/workflows/ci.yml`) runs the
store crates against a `postgres:16` service container with stock Ubuntu's git (`store-stock-git`), the libSQL crate's tests
(`store-stock-git-libsql`), the store crates' rustdoc (`store-docs`), the CLI suites with Go and a service container
(`store-cli`, with the credential tests in `store-cli-credential`), and the testkit and the
PostgreSQL conformance suite on a cluster `initdb` starts (`store-pg-initdb`).

The libSQL tests take their server from `vci_store_libsql::testkit`: `VCI_TEST_LIBSQL_URL` (and
`VCI_TEST_LIBSQL_TOKEN`) when set, otherwise one throwaway `sqld` per test thread (from `PATH`, as Homebrew's `libsql`
formula installs it), else `turso dev`, else the Docker image `ghcr.io/tursodatabase/libsql-server:v0.24.32`, on a free
port of 127.0.0.1 and stopped by a watcher process when the test process exits. Tests that share a server keep apart
by namespace. Without a server they say `skipping` and pass; `VCI_TEST_LIBSQL=require` makes them fail. CI's
`store-cli` job runs them against that image, started on localhost beside the compile;
`store-stock-git-libsql` and `store-cli-credential` install the matching `sqld` binary and let the tests start a server of their own.

Every runner's end-to-end suite (`e2e.rs` for Vitest, `e2e_node_test.rs`, `e2e_pytest.rs`, `e2e_go.rs`,
`e2e_cargo.rs`, `e2e_rails.rs`, `e2e_rspec.rs`) has one environment policy test built on
`crates/vci-cli/tests/env_common/mod.rs`. It proves: a `set` variable reaches the test, and an attestation made where
the machine has another value still skips for a verifier with a third value; a `hash` variable's change re-runs and
`vci explain` names it with its class (`env:APP_HASH (hash)`); an `ignore` variable's change and an undeclared
variable's change both skip, and the undeclared variable is absent in the test; `vci ci`, plain and with `--key`,
applies `set`; the `vci env` rows for the `vci.toml` variables are exactly as expected; and a base commit that still
uses `global`/`pass_through` verifies the same attestation, with one deprecation warning and the same digest.

The Rails end-to-end tests (`crates/vci-cli/tests/e2e_rails.rs`) copy `fixtures/rails-abcd` into a temporary repository
and print `SKIPPED:` (and pass) when the Ruby of its `.ruby-version` is not found (`$VCI_TEST_RUBY_BIN`, `mise where
ruby@<version>`, or `ruby` on PATH) or `bundle check` fails for it; `crates/vci-adapter/tests/rails_collector.rs` runs
the collector's own tests the same way. They prove: attesting b skips only b, and Rails created the configured
`db/test.sqlite3` itself (`bin/rails db:test:prepare`, not refused); editing the fixture yml runs b and `explain` names
it; a model only b uses runs b alone; the view template runs c alone, and of the two files c could read only the one it
read matters; `config/routes.rb` runs d; a new file in
`app/models` that takes over a constant (`Calc`) runs a; `db/schema.rb`, a gem version in `Gemfile.lock` and
`.ruby-version` (another version, and the same one spelled differently) run everything; tampered payloads, unknown
signers and PR-only `allowed_signers` are rejected; a `hash` env var with another value runs b; each refusal
(backticks, `system`, a failure, a skip, no assertions, `ENV.to_h`, a write into `app/`, a read outside the repository,
a socket) while writing to `tmp/` is attested; rows written into `db/test.sqlite3` directly, its journal files, a
database in `storage/` and a fresh checkout without any database change no verdict, no manifest names them (a listing of
`db/` leaves them out), and a base `vci.toml` that still sets `rails_allow_db` parses and warns once; another SQLite
file, `ATTACH`, a `file:` name that merely contains `mode=memory`, and a database client a test opens itself
(`Mysql2::Client`, `PG::Connection`) are refused; a database server (SQLite registered under another adapter name) is
attested with no policy and `rubyDb` is its adapter name; in a multi-database app both schema files are inputs on a
fresh database (`db/cache_schema.rb` runs the test that uses it) and a non-SQLite file an entry names is an input; with
docker, a MySQL 8.0 test database (mysql2) is attested with no policy, `rubyDb` is `mysql2`, rows written into the
server and removing the server change nothing, and `establish_connection` or `new_client` to another server or
database is refused (`SKIPPED:` without docker); push/fetch into a fresh clone, `vci ci` running only the rest in one
`bin/rails test` process with exit codes and the audit log, `no_skip_refs`; `vci init --adapter rails`.
With the bundle installed into `vendor/bundle` inside the copy (`bundle install --local` from the archives this Ruby
already has, else from rubygems.org; `SKIPPED:` when neither works), every file attests and is skipped with nothing
under `vendor/bundle` as an input and the gem it read as an external, a stray file there changes nothing, and code,
reads, existence checks, `Gem.read_binary`, `Bundler.read_file`, a glob and `Gem::Specification.load` of what belongs
to no gem of the bundle, another Ruby's gems, and a test's check of `vendor/bundle` or of a gem's real path are
refused.

The node:test end-to-end tests (`crates/vci-cli/tests/e2e_node_test.rs`) copy `fixtures/node-test-abcd` (with `ms` from
`fixtures/vitest-abcd/node_modules`) and `fixtures/node-test-pnpm` into temporary repositories. They prove: attesting b
skips only b; editing `fixtures/b.json` runs b and `explain` names it with both hashes; creating the
`fixtures/b.local.json` b probed runs b; editing the computed import's target runs c alone, and so does creating the
`src/c.ts` the hook would resolve first; `src/a.ts` (reached through the hook's `@/` alias) runs a alone; the `--import`
hooks file, an option added to the script and the lockfile run everything; another installed `ms` version runs d; a
`hash` variable with another value and `NODE_OPTIONS` run everything, while the environment's `NODE_ENV` (the script
sets it) and `TEST_CONCURRENCY` (it only sets a dropped option) skip as before, and a `TEST_CONCURRENCY` that smuggles
in `--test-only` runs everything; tampered payloads, unknown signers and PR-only `allowed_signers` are rejected; each
refusal (a skipped or todo test, `describe.skip`, `test.only`, a failure, a child process, `process.exit`, no tests, a
write inside the repository, a read outside it) and each refused script (`--test-only`, `--test-name-pattern`,
`--test-isolation=none`, `--loader`, `--watch`, `&&`) attests nothing, and a script that is not `node --test` makes `vci
ci` run it with the package manager; push/fetch into a fresh clone gives the same plan, `vci ci` runs only the rest (and
fails when it fails), `no_skip_refs`; in the pnpm workspace, editing the workspace package's source or `package.json`
runs the file that uses it, the root `pnpm-lock.yaml` runs everything, and a new file matching the script's shell glob
is listed; `test_globs`/`node_args` in vci.toml replace the script; `vci init --adapter node-test` (printing the
command as `sh` reads it); a `pretest` that builds the test files, a listing without files, `.npmrc` `node-options` and
a `postinstall` script run everything (`vci ci` runs the script), while `patch-package` is accepted and a new file in
`patches/` runs the attested file; an unset `TZ` and an `--env-file` setting `NODE_OPTIONS=--test-name-pattern=...`
refuse the file.

The RSpec end-to-end tests (`crates/vci-cli/tests/e2e_rspec.rs`) copy `fixtures/rails-rspec-abcd` the same way (and
print `SKIPPED:` the same way, also when `bundle check` fails for it). They prove: attesting b skips only b (argv and
toolchain name RSpec and its gem versions), with the database prepared outside `db/` and no `spec/examples.txt`
written; editing b's factory runs b and `explain` names it, and so does its fixture yml; a new file in `spec/support`
runs every spec that loads `rails_helper` while a (`spec_helper` only) stays skipped; a new factory file runs b; the
shared example runs b; `.rspec` runs everything; the view runs c alone (and only the `file_fixture` it read matters);
`config/routes.rb` runs d; a new spec file elsewhere in `spec/` runs only itself; an `rspec-core` bump in
`Gemfile.lock` and `SPEC_OPTS` (declared) with another value run everything; tampered payloads, unknown signers and
PR-only `allowed_signers` are rejected. `~/.rspec`, `$XDG_CONFIG_HOME/rspec/options` and `.rspec-local` filter or break
a plain run but change nothing under vci (`vci run`, `plan`, `ci`). Each refusal: pending, `xit`, `xdescribe`, `fit`
and `fdescribe` with `filter_run_when_matching :focus`, an excluded tag, a failing example, a failing
`aggregate_failures` block, a load error, `before(:suite)` and `after(:context)` errors, no examples, backticks,
`system`, rspec-retry, parallel_tests, reading `Rails::CodeStatistics`, a write into `app/`, `--dry-run` and `--bisect`
from `SPEC_OPTS`; a pending migration is refused as a failure (the `db:test:prepare` child that loads the schema into
the configured database is Active Record's, not refused), and nothing but the test database is written in `db/`; rows
written into the test database directly change no verdict and no manifest names it; a
non-zero exit after RSpec's report (`at_exit { exit 1 }`, an `exit 2` like SimpleCov's, `minitest/autorun`); a retry
in an `around` hook, a prepended `Example#finish` and a reporter override that turn a failure into a pass. A spec that
sets `ENV["TMPDIR"]` still has its reads outside the repository refused, and Prism's `parse_file`,
`parse_file_success?` and `lex_file` reads are inputs (editing each file runs the spec). The
example status file is never written or read (`--only-failures` is refused). A spec stubbing `File.read`, `ENV[]`,
`Kernel.require`, `File.directory?`, `File.exist?` and `Dir.children` (and using `travel_to`) is attested with its
real reads, each of which then runs it. Push/fetch into a fresh clone and `vci ci` (only the rest, in one RSpec
process, non-zero on a failure, the whole suite on `no_skip_refs`); a Minitest app and an RSpec app in one
`vci.toml`; Minitest and RSpec files in one app (each with its own runner; a pattern overlap runs everything; `runner =
"rspec"` from the base commit lists only spec files, and `vci plan`/`ci` warn that the Minitest files are not run, also
in the audit log); a plain Ruby project with RSpec; `vci init --adapter rails`; the bundle installed into
`vendor/bundle` inside the copy (spec files attest and are skipped, nothing there is an input, and a stray file's
code, content, `Gem.read_binary` and a spec's check of `vendor/bundle` are refused).

The pytest end-to-end tests (`crates/vci-cli/tests/e2e_pytest.rs`, `crates/vci-adapter/tests/pytest_fixture.rs`)
copy `fixtures/pytest-abcd` the same way and print `SKIPPED:` (and pass) when `uv` is not installed or cannot set up
the fixture's environment. They prove the same steps for pytest (fixture edit, computed import target, shadowing
package, `conftest.py`, `uv.lock` and dependency changes, tampering, untrusted and PR-added signers, a `hash` env
var), each refusal (`subprocess`, failure, writes in the repo, env enumeration, outside reads), push/fetch into a fresh
clone, `vci ci` exit codes, and a repository with a Vitest and a pytest project.

The Go end-to-end tests (`crates/vci-cli/tests/e2e_go.rs`, `crates/vci-adapter/tests/go_fixture.rs`) copy
`fixtures/go-abcd` into a temporary repository and print `SKIPPED:` (and pass) when `go` is not installed or cannot
download the fixture's module (`golang.org/x/sync`). They prove: attesting b skips only b; editing its testdata (and
a file read during package initialisation) runs it and `explain` names the file; a file only a uses leaves b
skipped; a new `.go` file in b's directory, a change to the repository package b imports, a new file matching c's
`go:embed` pattern and the file c picks by name at run time each run the right package; a `//go:build linux` file is
hashed and marks the attestation platform-specific; a module bump in `go.mod`/`go.sum` runs everything; tampered
payloads, unknown signers and PR-only `allowed_signers` are rejected; a `hash` env var with another value in CI
runs b; each refusal (a child process, `net`, `os.Environ`, `syscall`, a read outside the repository, a failing
test, `t.Skip`, a change to the repository during the run); `go_allow_net` and `ignore_taints` (`go:net` and `go:syscall`) only with the base policy's consent;
push/fetch into a fresh clone, `vci ci` exit codes, a module in a subdirectory, `vci init --adapter go`, and that
another Go version (another go binary, or a `GOTOOLCHAIN` switch to a toolchain already in the module cache) runs
everything. Regression tests for adversarial findings prove: link targets read through `io/fs.ReadLink` (over
`os.DirFS` and `os.Root`), `os.CopyFS` and a `var readlink = os.Readlink` function value are inputs; `os.Environ`
as a function value (in the repository and in a third-party module served from a `file://` GOPROXY),
`exec.Cmd.Environ`, and symbolic or hard links from the temp dir to repository files are refused (a link inside the
temp dir is not); a header an assembly file includes from outside its package is an input; `runtime.GOOS`/an aliased
`GOARCH` pin the attestation to the platform and floating-point code to the architecture; a package where no test or
not every declared test ran is refused; `GOFLAGS=-toolexec=...` stops `vci run`; `File.Readdir` after `t.Chdir` is
refused (a plain relative read after `t.Chdir` is recorded); editing a dependency's `_test.go` leaves its
dependents skipped; the local time zone with `TZ` unset is refused and attested with a declared `TZ`. Cross-platform
acceptance is covered by unit tests of the comparison (`platform_diff`, `go_arch_diff`); a manual run with a
linux/amd64 container (a static musl `vci`, Go 1.26.2 for linux/amd64, attestations made on macOS arm64) skipped
exactly the packages that pass there, and ran the `runtime.GOOS`, floating-point and platform-specific assembly
packages (the first two fail there).

The Cargo end-to-end tests (`crates/vci-cli/tests/e2e_cargo.rs`) copy `fixtures/cargo-abcd` into a temporary
repository (with `CARGO_NET_OFFLINE=true` once `cargo fetch` has the `hex` crate; `SKIPPED:` without cargo or the
crate). They prove: attesting b's integration test skips only it; editing the file it reads at run time runs it and
`explain` names the file; a new file in b's package directory runs it; editing crate a runs d (and a) while b stays
skipped; a's unit tests (with an `#[ignore]`d test) and doctests are separate units; c runs when its `include_str!`
target or its build script's `rerun-if-changed` file (both outside its package) changes, not for a neighbouring file;
a `Cargo.lock` version bump and a new `rust-toolchain.toml` run everything; tampered payloads, unknown signers and
PR-only `allowed_signers` are rejected; a `hash` env var with another value runs b; each refusal (a child process, a
failing test, `env::vars()`, a socket, no tests, an undeclared read outside the package that `[[inputs]]` then
allows, FFI, loose env mode); push/fetch into a fresh clone, `vci ci` exit codes, a missing `Cargo.lock`, cargo
missing; cfg predicates and runtime platform checks recorded (and evaluated against the real
`x86_64-unknown-linux-gnu` cfg set that rustc prints); `vci init --adapter cargo`; and on a copy of **vci's own
workspace**: `crates/vci-core#lib` is attested and then skipped, `crates/vci-git#test:repo` (runs `git`) is refused,
and editing `vci-core` runs it while editing `vci-git` does not. Regression tests for adversarial findings prove: a
build script's undeclared file, a listed variable read by a build script without `rerun-if-env-changed` or by a
proc macro, and an edit restored with an old mtime are rebuilt (the unit fails and is not attested); a README
doctest, an `include!`d `.inc` file and `OUT_DIR` code are scanned; a runner or rustc wrapper in cargo config and
`RUSTC_WRAPPER` are refused; `[target.'cfg(..)']` tables are recorded (and their flags probed) and `[target.<triple>]`
tables pin the unit; `DLL_SUFFIX` and a build script's `consts::OS` pin it; a symlinked directory's files and a
nested `.vci/out` fixture are inputs, a nested `.git` is refused; a package at the repository root is attested on its
first run and still matches without `target/`; a path in a `const` and a path in the wrong letter case are refused;
an out-of-repository `[source]` replacement and an edited git checkout in `$CARGO_HOME` are refused (an edited
registry crate: unit test). `VCI_E2E_BIN=<vci binary>` runs the end-to-end tests against another build (to see a
regression test fail on a build without the fix).

The end-to-end test (`crates/vci-cli/tests/e2e.rs`) copies `fixtures/vitest-abcd` into a temporary git repo with a
bare remote and throwaway SSH keys and proves every step of "End-to-end verification" in `docs/PLAN.md`, plus
expiry, foreign-repo replay, push/fetch into a fresh clone, `vci ci`, `no_skip_refs`, missing base policy, and each
reason `vci run` refuses to attest. Regression tests for adversarial findings against the git-meta exchange (there and
in `crates/vci-git/tests/store_robustness.rs`) prove: a linked worktree, a deleted or emptied
`.git/git-meta.sqlite` and a hand-fetched `refs/meta/local/main` see what was published and never delete it when they
push; a filter rule hiding `vci:` keys makes the push fail instead of deleting them; a non-UTF-8 entry and a 2-byte
path target on the remote are ignored, and a store poisoned by an earlier fetch recovers; a missing blob runs only its
unit; `vci plan` reads a read-only `.git`; concurrent pushes in one clone (with a git-meta writer alongside) all
succeed; shared auto-prune and the attestations it dropped are reported; `vci push` says when nothing was sent;
`.git-meta` URLs naming remote helpers (`fd::3`, `ext::`) are refused; and `vci run <file>` in a multi-project
repository does not need the other projects' toolchains (`e2e_pytest.rs`).

The blobless exchange (since 2.0) has its own suite, `crates/vci-git/tests/store_lazy.rs`, which counts the objects in
each clone. It proves: a fresh clone fetches keys only and reads exactly the values it fetches; a push from a blobless
clone downloads nothing and drops nothing; a second fetch takes only what changed; diverged clones merge from paths
and push the union; `--rewrite-history` from a blobless clone keeps every value; offline, values read as not fetched;
a full clone and a server without filter support keep working, as does one refusing tree filters; set and list values
fall back to git-meta's full merge; the code repository is never made a partial or shallow clone; a merge base fetched
without its tree is completed; a stale blobless clone pushes after a prune, a history rewrite and a gc elsewhere; and
supersession fetches the attestations that could still reference a manifest before deleting it.
`e2e_cargo.rs` repeats the fetch and the plan in a blobless clone through the CLI, and the orphan manifest removal.

Keyless signing is tested offline (`crates/vci-attest/tests/keyless.rs`, the unit tests in
`crates/vci-attest/src/keyless/`, `crates/vci-cli/tests/e2e_keyless.rs`) against an envelope a GitHub Actions job of
this repository signed with `fulcio.githubapp.com` and `timestamp.githubapp.com`
(`crates/vci-attest/tests/fixtures/keyless/`), real responses of both timestamp authorities and the trust root `gh
attestation trusted-root` printed on 2026-10-16. They prove: the real envelope verifies and names the principal; a
tampered payload, signature or timestamp, an expired certificate, a timestamp in the future or of other data, a trust
root without the authority (or an intermediate with the same name and another key) and repository URIs on another host
all fail; an identity outside identities.toml is named; SSH verification rejects a keyless envelope; `vci verify` with
trust pinned on the command line does not use the repository's; and `vci run --oidc` without a token fails before
anything runs. The end-to-end proof (a job that attests with only `id-token: write`, then a plan that skips on its
word) is the `demo-oidc` job of `.github/workflows/ci.yml`.

## Known gaps

- Vitest config imports are found by scanning for relative string literals (per-module `tsconfig.json` files and
  custom snapshot paths are covered by the collectors, see "What is hashed").
- External packages are identified by `name@version`: editing code inside `node_modules` without changing the
  version is not noticed (documented above; hashing reached package directories would be a stricter policy). So
  is creating a file inside an installed package that the test looked for and did not find, at the same version
  and lockfile (node:test since 2.11.1: a failed relative `require('./x.node')` inside a package is that package's
  `name@version`, as an `fs.existsSync` of the same path already was; 2.10.3 refused such a file instead).
- Resolution candidates follow Node's and Vite's default extension lists plus `resolve.extensions`; custom resolvers
  in third-party plugins (e.g. tsconfig `paths` plugins) are covered only through the modules they resolve to.
- `DirListing` includes ignored files, so listings of directories with build output differ between machines (those
  tests run; never a false skip). Only the cargo adapter leaves build output (its target dir, `.vci/out`, the
  repository's `.git`) out of a listing, as `excluded` entries.
- The externals check understands npm layouts (`node_modules` lookup plus npm's hidden lockfile) and pnpm's virtual
  store (`node_modules/.pnpm`); other layouts (Yarn Plug'n'Play) make tests with nested externals run.
- node:test: vci reads the test script with a subset of `sh` and refuses the rest (`&&`, pipes, substitutions): such
  projects set `test_globs`/`node_args`. What the collector cannot see: reads by the `module.register` hooks of
  `ts-node` and `amaro` (their configuration, `tsconfig.json`, is a global input instead), and native addons that open
  files themselves. Node's ICU takes the default locale from `LANG`/`LC_ALL`/`LC_MESSAGES` (recorded as env reads, so
  hashed) and nothing else; an unset `TZ` is refused. npm's builtin config file (`<npm dir>/npmrc`) is not read for
  `node-options`, and yarn Plug'n'Play layouts are not supported. Each file runs in its own `node --test` process, as node:test's default process isolation does; the
  `@vci/vitest` version is not part of the attestation (like the other collectors).
- Attestation metadata grows unless `vci prune` runs where attestations are made (since 2.10 it also removes old,
  stale-branch and replaced format-1 attestations, drops old deletion records and rewrites a long git-meta history:
  [Keeping the store small](#keeping-the-store-small)); `vci prune` deletes expired attestations (`--superseded`: and those a newer one of the
  same unit by the same signer replaced) and, since 1.9.0, the input manifests nothing references any more; `vci run`
  deletes the attestations a re-attestation supersedes on the same line of history (see [git-meta](#git-meta)); `vci push --rewrite-history` drops what was deleted from the published history, and git-meta's own auto-prune (`meta:prune:max-keys`) may drop the least recently written keys (those units
  then run). No spot-check re-runs or transparency log.
- What `vci fetch` and `vci push` read: since 1.8.2 the keys of a metadata tree come from its paths, and the fetched
  tree is materialized into the store only when its tip changed since the last time (recorded in the git directory),
  and the store is serialized only when it holds modified rows, so with nothing new neither reads a single
  attestation. Measured on a 1.8 GB store (3980 attestations) against a local copy of the remote: a fetch with
  nothing new took 51 s with 1.8.1 and takes 3 s; a push with nothing new, 206 s and 1.4 s. Since 1.9.0 a fetch whose
  tip did change applies only the tree entries that changed (when the local metadata commit is an ancestor of the
  tip): on a copy of that store (3805 attestations) with one attestation added, one deleted and one deletion record
  published, such a fetch took 31 s with 1.8.2 and takes 3.4 s (the merge itself 0.04 s), leaving a store identical
  to git-meta's full merge. The first fetch of a clone still parses the whole tree once (52 s on that store). Not
  fixed yet: once the local metadata tree holds a deletion record (a published `vci prune` or supersession), the
  check that the store covers `refs/meta/local/main` parses the whole tree in every fetch and push, tip changed or
  not: 11.8 s on that store, with 1.8.2 and 1.9.0 alike.
- Attestation size: since 1.9.0 an attestation references its input manifest instead of embedding it, and each
  distinct manifest is stored once. Measured on 10 cargo units of the same workspace attested into a scratch
  metadata remote: the attestation values went from 667,512 to 92,104 bytes (6 to 20 KB each instead of 14 to 241
  KB), the whole tree with the 7 distinct manifests they reference (303,655 bytes; the three test targets of one
  package share one) from 667,512 to 395,759 bytes (-41%), and a fresh clone's `vci fetch` downloaded 127,055 bytes
  instead of 184,800 (-31%). On a store that small, fetch and plan take 0.2 to 0.3 s with either version. What is
  left in an attestation is mostly `toolchain` (about 1.6 KB), `globalManifest` (1.3 KB), `waived` (up to 10 KB) and
  the signature; a manifest repeats each external crate's full source string. Attestations already published keep
  their inline manifest until the unit is re-attested (or `vci prune --superseded` and `vci push --rewrite-history`
  shed them).
- git-meta keeps its store per git directory; before 2.7.33 a linked worktree (`git worktree add`) therefore had its
  own `.git/worktrees/<name>/git-meta.sqlite`, each a full copy of the metadata paying its own fetch and merge (one
  laptop had 145 of them). Since 2.7.33 vci opens it on the common git directory, so all worktrees share one store
  (see "One store per repository"); the stock `git meta` CLI run in a linked worktree still uses that worktree's own
  file, which vci does not read.
- git-meta's auto-prune and filter rules are shared settings any metadata writer can change (see above): vci warns,
  but cannot stop another client's `git meta push` from pruning attestations (their units then run until re-attested).
  A manual `git meta prune` rewrites only the serialized tree; while the store still holds the values, the next `vci
  push` publishes them again (vci serializes the whole store). Delete attestations with `vci prune` (deletion records).
- A tree entry git-meta cannot read is left out and warned about; if a non-git-meta writer keeps such an entry on the
  remote while moving it, the merge can still need the old commit and fail (an error: everything runs).
- `vci plan` reads `.git/git-meta.sqlite` read-only (a read-only `.git` works; when SQLite cannot open it in WAL mode
  without writing, the file is read as it is, so changes still only in its `-wal` file are not seen: those units
  run). A value that cannot be read (its blob missing from the object database) fails only its own candidate.
- `vci fetch` and `vci push` need the remote to serve partial clones (`uploadpack.allowFilter`, as GitHub does); a
  server that ignores the filter sends every value, which then reads as before 2.0 (one that refuses tree filters
  gets `--filter=blob:none` for the first fetch too). Values, and a tip's tree, are fetched by object id from the
  primary git-meta remote, which must allow that (protocol v2 servers do for reachable objects). Promised rows `git
  meta pull` writes for keys of earlier commits (its history index) stay not fetched: vci fetches the values of the
  local metadata commit's tree only.
- What a blobless metadata fetch changes in the repository (since 2.0): git accepts objects left out of a fetch
  (`git gc`, `git fsck`, connectivity checks) only with a *promisor* remote configured, and asks a promisor remote
  for any object it misses, code included, with that object's whole history. vci therefore never records the
  metadata remote as one (its own fetches say so on their command line, `-c remote.<name>.promisor=true`); it
  configures `remote.vci-no-lazy-fetch.promisor = true`, a remote without a URL (`skipFetchAll`,
  `skipDefaultUpdate`: `git fetch --all` and `git remote update` leave it alone; `git remote` lists it). A git
  command that looks up an object this clone lacks (a commit outside a shallow checkout, a metadata value) then fails
  at once, as before 2.0, after git tries that remote (`fatal: 'vci-no-lazy-fetch' does not appear to be a git
  repository`), instead of downloading it; vci's own commit lookups (the base ref, supersession's ancestry checks)
  also set `GIT_NO_LAZY_FETCH=1` (git 2.45 and later, and the 2024 security releases 2.39.4 to 2.44.1, honour it; with an
  older git they rely on that remote failing). Reading the metadata history's values with plain git (`git log --all -p`,
  `git show refs/meta/...:<path>`) fails for values never fetched. The repository is never made shallow by vci:
  `.git/shallow`, `git rev-parse --is-shallow-repository` and `git fetch --unshallow` only ever concern the code.
  `core.repositoryformatversion` is left alone.
- Moving a clone to 2.0 is one way: a vci before 2.0 run in a clone 2.0 fetched into fails its fetch and push
  (`git-meta: An object with id ... could not be found`: git-meta reads every value of the trees it merges) and
  runs every unit in a plan. To go back, push what is stored with 2.0, then download every value as a 1.9 fetch
  would and rebuild the store from the local metadata commit:
  `git fetch --refetch <metadata remote> '+refs/meta/main:refs/meta/remotes/main'` (git 2.36 or later; the whole
  metadata history, values included) and `rm -f .git/git-meta.sqlite* .git/vci-materialized-*`; `git config
  --remove-section remote.vci-no-lazy-fetch` is then optional. Checked on the vex copy above: 1.9.2's fetch restores
  every entry and its plan matches 2.0's, and `git gc` and `git fsck` pass with and without that remote. Fresh CI
  clones are not affected.
- pytest: the adapter requires uv (`uv run --locked --exact`, which removes packages not in `uv.lock` from the
  project environment and syncs only the default dependency groups, so pytest must be in them); plain virtualenvs or
  Poetry are not supported yet. The `vci_pytest` version is not part of the attestation (as with `@vci/vitest`), so a
  collector fix does not by itself invalidate older attestations (the toolchain fields added with this version do:
  older pytest attestations never match). `vci plan` lists the test files from pytest's collection rules without
  starting Python (see "Which files are test files" under the pytest quick start): what conftest.py files and plugins
  decide about collection is not seen, and a file that fails to import is listed and fails its own run (it no longer
  makes the plan run everything).
- Go: the adapter needs a module (GOPATH mode is not supported) and runs tests natively (`GOOS`/`GOARCH` must be
  the host's). The overlaid logger compiles for Unix only (it uses `syscall.Open` with an `int` descriptor): on
  Windows every package fails to build under `vci run` and is refused. Its source is not part of the attestation,
  like the other collectors. Test ids are package directories, so `vci run`/`explain` take directories, not files.
- Cargo: the adapter decides inputs conservatively and refuses from source text (see "Cargo limitations"); test ids
  are `<package dir>#<target>`, so `vci run`/`explain` take unit ids or package directories, not files.
- Rails: Minitest and RSpec; the unit is a test or spec file, so `vci run`/`explain` take files (not directories). The
  collector's source is not part of the attestation, like the other collectors (its version is). RSpec under vci
  never reads `.rspec-local`, `~/.rspec` or the XDG options file, and requires every declared example of a file to
  run (see "RSpec limitations"); an RSpec example without expectations is attested. An explicit `runner` leaves the
  other runner's files unrun by vci (`vci run`, `plan` and `ci` warn). C code a test calls that opens files itself is
  not seen, apart from the libraries the collector hooks (and refuses when it cannot): of Ruby's own extensions,
  `openssl`, `zlib`, `etc`, `pty`, `fiddle`, `socket` and `RubyVM::InstructionSequence.compile_file` are hooked;
  `io/console` (`IO.console` opens the terminal) and `Etc.uname`/`Etc.sysconf` (the machine) are not.
- Other adapters' collectors (Vitest, node:test, pytest) report paths as spelt; vci drops their reads of its own
  collector directory only when the real path is there, but a symlink in that directory created and removed by a test
  can no longer be resolved after the run (the Rails collector resolves paths when they are used).
- Shared stores (PostgreSQL, since 2.8.0): GitHub does not pass secrets to workflows of pull requests from forks, so
  their jobs cannot read the store and run every test. A test can read the store's credential from the environment
  vci, or the CI step's shell, started with, which vci cannot hide ([What vci cannot hide from a
  test](#what-vci-cannot-hide-from-a-test)): a job that runs untrusted code holds a read-only credential, or none.
  The default namespace is the repository's first commit, which
  forks and mirrors share (they then share attestations, as they do through git-meta) and a shallow clone cannot
  give (set `VCI_STORE_NAMESPACE`). There is no row-level security per namespace: a role that can read the schema reads
  every repository's rows on it (test ids, paths, content hashes), and one that can write it can write or delete them,
  which can only make units run; use one database or schema per group of repositories with the same readers. A libSQL
  token likewise covers its whole database.
- SQLite is not shared between machines: parallel CI jobs that each restore and save the file in a cache lose each
  other's writes, and a store that switches kind starts empty (there is no command to copy one store into another
  yet).
- Only tested on macOS arm64 (Node 26, git 2.54, OpenSSH 10.3; CPython 3.14.7, uv 0.11.7; Go 1.26.2; Rust 1.96.0
  from Homebrew; Ruby 3.4.9 through mise), plus a `linux/amd64` container check of Rails attestations (Minitest and
  RSpec: `docs/spike-rails.md` F14, R14). Not run on a GitHub Actions runner. Windows paths compile but are untested.

## License

MIT License. See [LICENSE](../LICENSE).
