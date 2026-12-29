#!/usr/bin/env bash
# Manage otel-build's lean workspace-crate cache (content-hashed mtime
# restoration) and start or wait for the release compile so the demo
# toolchains and collector binary restore while cargo is still running.
#
# Usage:
#   scripts/ci-otel-build.sh bins-key [prefix]
#   scripts/ci-otel-build.sh demo-key
#   scripts/ci-otel-build.sh prepare-cache [--toolchain-target <target>]
#   scripts/ci-otel-build.sh clean-ws
#   scripts/ci-otel-build.sh prune-deps
#   scripts/ci-otel-build.sh start
#   scripts/ci-otel-build.sh wait
#   scripts/ci-otel-build.sh prune-ws
#   scripts/ci-otel-build.sh save-manifest
#   scripts/ci-otel-build.sh install-otelcol [otelcol-dir]
#   scripts/ci-otel-build.sh pre-smoke
#   scripts/ci-otel-build.sh smoke <otelcol-dir>
set -euo pipefail

cmd=${1:-}
dir=${RUNNER_TEMP:-/tmp}/otel-build
mkdir -p "$dir"

MANIFEST="target/release/.vci-ci-src-manifest.tsv"

bins_key() {
  local prefix=${1:-otel-bin-v2}
  python3 - "$prefix" <<'PY'
import hashlib, os, subprocess, sys

prefix = sys.argv[1]

def git_files(paths):
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *paths]
    )
    files = sorted({p.decode() for p in out.split(b"\0") if p})
    return [f for f in files if os.path.isfile(f)]

file_cache = {}
def read_bytes(rel):
    data = file_cache.get(rel)
    if data is None:
        with open(rel, "rb") as f:
            data = f.read()
        file_cache[rel] = data
    return data

def hash_files(paths):
    h = hashlib.sha256()
    for rel in paths:
        h.update(rel.encode())
        h.update(b"\0")
        h.update(read_bytes(rel))
        h.update(b"\0")
    return h.hexdigest()[:16]

try:
    ldd_ver = subprocess.check_output(["ldd", "--version"], text=True, stderr=subprocess.STDOUT).splitlines()[0]
except Exception:
    ldd_ver = ""

env_h = hashlib.sha256()
for val in (
    os.environ.get("RUNNER_OS", "Linux"),
    os.environ.get("RUNNER_ARCH", "X64"),
    ldd_ver,
    os.environ.get("RUSTFLAGS", ""),
):
    env_h.update(val.encode())
    env_h.update(b"\0")
env_hash = env_h.hexdigest()[:16]

# Exclude crates/*/tests/** (except crates/vci-attest/tests/fixtures, which
# crates/vci-attest/src/keyless/identity.rs embeds under cfg(test)) so
# test-only PRs hit otel-bin directly without rebuilding target/release/vci.
src_paths = [
    "Cargo.toml",
    "Cargo.lock",
    "examples",
    "js/vitest-plugin/src/node-test/list.js",
]
if os.path.exists("crates/vci-attest/tests/fixtures"):
    src_paths.append("crates/vci-attest/tests/fixtures")
lock_inputs = ["Cargo.toml", "Cargo.lock"]
for entry in sorted(os.listdir("crates")):
    base = os.path.join("crates", entry)
    manifest = os.path.join(base, "Cargo.toml")
    if os.path.isfile(manifest):
        lock_inputs.append(manifest)
    for rel in ("Cargo.toml", "build.rs", "src"):
        cand = os.path.join(base, rel)
        if os.path.exists(cand):
            src_paths.append(cand)
src_inputs = git_files(src_paths)
src_hash = hash_files(src_inputs)

# Reuse the single file-read pass to precompute otel-ws / otel-deps hashes so
# prepare-cache skips a second Python + git ls-files + 116-file SHA-256 pass on
# bins-cache miss.
ws_src_inputs = [
    rel for rel in src_inputs
    if not rel.startswith("examples/")
    and not rel.startswith("crates/vci-cli/src/")
    and rel != "crates/vci-cli/build.rs"
]
ws_lock_hash = hash_files(lock_inputs)
ws_src_hash = hash_files(ws_src_inputs)

# Skip the exact-only otel-bin-v11 restore probe on first-attempt PR/push runs
# whose diff against HEAD^1 modifies any otel-bin input (since PRs never save
# caches and a new non-revert code commit on main cannot exact-hit). Keep
# probing on CI-only/non-code runs, test-only runs, reverts, workflow_dispatch,
# and run_attempt > 1 so exact-hit behavior is preserved.
probe_bin = "1"
event_name = os.environ.get("GITHUB_EVENT_NAME", "")
run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
if event_name in ("pull_request", "push") and run_attempt == "1":
    try:
        subj = subprocess.check_output(
            ["git", "log", "--no-merges", "-n", "1", "--format=%s"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if not subj.startswith("Revert "):
            changed = set(
                subprocess.check_output(
                    ["git", "diff", "--name-only", "-z", "HEAD^1", "HEAD"],
                    stderr=subprocess.DEVNULL,
                )
                .decode("utf-8", "replace")
                .split("\0")
            )
            changed.discard("")
            src_set = set(src_inputs)

            def is_bin_input(rel):
                if rel in src_set or rel in (
                    "Cargo.toml",
                    "Cargo.lock",
                    "js/vitest-plugin/src/node-test/list.js",
                ):
                    return True
                if rel.startswith("examples/") or rel.startswith(
                    "crates/vci-attest/tests/fixtures/"
                ):
                    return True
                if rel.startswith("crates/"):
                    parts = rel.split("/")
                    if len(parts) >= 3 and parts[2] in ("Cargo.toml", "build.rs", "src"):
                        return True
                return False

            if any(is_bin_input(rel) for rel in changed):
                probe_bin = "0"
    except Exception:
        pass

runner_os = os.environ.get("RUNNER_OS", "Linux")
runner_arch = os.environ.get("RUNNER_ARCH", "X64")
print(f"key={prefix}-{runner_os}-{runner_arch}-{env_hash}-{src_hash}")
print(f"ws_lock_hash={ws_lock_hash}")
print(f"ws_src_hash={ws_src_hash}")
print(f"probe_bin={probe_bin}")
PY
}

demo_key() {
  local os_hash files_hash
  os_hash=$(sha256sum /etc/os-release | cut -c1-12)
  files_hash=$(sha256sum \
    demo/rails-app/.ruby-version \
    demo/rails-app/Gemfile.lock \
    demo/rspec-app/.ruby-version \
    demo/rspec-app/Gemfile.lock \
    demo/pytest-app/.python-version \
    demo/pytest-app/pyproject.toml \
    demo/pytest-app/uv.lock \
    demo/go-app/go.mod \
    demo/go-app/go.sum \
    demo/cargo-app/rust-toolchain.toml \
    | sha256sum | cut -c1-16)
  echo "demo_key=demo-setup-v1-${RUNNER_OS:-Linux}-${RUNNER_ARCH:-X64}-${os_hash}-uv0.11.7-go1.26.2-rb3.4.9-b4.0.9-${files_hash}"
}

clean_ws() {
  # Remove any stale workspace artifacts restored by a fallback deps cache so
  # the workspace cache layer restores a single clean generation of the 10
  # workspace crates without old-hash leftovers.
  rm -rf \
    target/release/vci \
    target/release/vci.d \
    target/release/.vci-ci-otel-ws-pack \
    target/release/build/vci-* \
    target/release/deps/vci-* \
    target/release/deps/vci_* \
    target/release/deps/libvci_* \
    target/release/.fingerprint/vci-* \
    target/release/incremental \
    "$MANIFEST"
}

prune_deps() {
  # Strip workspace crates, intermediate C object files (lib*.a stays intact),
  # and unpacked registry/src before saving the immutable third-party release
  # dependency cache (otel-toolchain-deps-v1).
  clean_ws
  if [ -d target/release/build ]; then
    find target/release/build -path '*/out/*' \( -name '*.o' -o -name '*.obj' \) -delete 2>/dev/null || true
  fi
  rm -rf "${CARGO_HOME:-$HOME/.cargo}/registry/src"
}

prepare_cache() {
  local toolchain_target=""
  local lock_hash=""
  local src_hash=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --toolchain-target)
        toolchain_target=${2:-}
        if [ -z "$toolchain_target" ]; then
          echo "ci-otel-build: --toolchain-target requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      --lock-hash)
        lock_hash=${2:-}
        if [ -z "$lock_hash" ]; then
          echo "ci-otel-build: --lock-hash requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      --src-hash)
        src_hash=${2:-}
        if [ -z "$src_hash" ]; then
          echo "ci-otel-build: --src-hash requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      *)
        echo "usage: scripts/ci-otel-build.sh prepare-cache [--toolchain-target <target>] [--lock-hash <hash> --src-hash <hash>]" >&2
        exit 2
        ;;
    esac
  done

  if [ -n "$toolchain_target" ] && [ -n "$lock_hash" ] && [ -n "$src_hash" ]; then
    local runner_os="${RUNNER_OS:-Linux}"
    local runner_arch="${RUNNER_ARCH:-X64}"
    local deps_restore_key="otel-toolchain-deps-v1-${runner_os}-${runner_arch}-${toolchain_target}-"
    local restore_key="otel-ws-v10-${runner_os}-${toolchain_target}-${lock_hash}-"
    printf 'deps_key=%s%s\n' "$deps_restore_key" "$lock_hash"
    printf 'deps_restore_key=%s\n' "$deps_restore_key"
    printf 'key=%s%s\n' "$restore_key" "$src_hash"
    printf 'restore_key=%s\n' "$restore_key"
    return 0
  fi

  python3 - "$toolchain_target" <<'PY'
import hashlib, os, subprocess, sys

toolchain_target = sys.argv[1]

def git_files(paths):
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *paths]
    )
    files = sorted({p.decode() for p in out.split(b"\0") if p})
    return [f for f in files if os.path.isfile(f)]

def hash_files(paths):
    h = hashlib.sha256()
    for rel in paths:
        h.update(rel.encode())
        h.update(b"\0")
        with open(rel, "rb") as f:
            h.update(f.read())
        h.update(b"\0")
    return h.hexdigest()[:16]

lock_inputs = ["Cargo.toml", "Cargo.lock"]
for entry in sorted(os.listdir("crates")):
    manifest = os.path.join("crates", entry, "Cargo.toml")
    if os.path.isfile(manifest):
        lock_inputs.append(manifest)
lock_hash = hash_files(lock_inputs)

# otel-ws only archives workspace library crates (libvci_*); vci-cli is
# [[bin]]-only and cached separately in otel-bin, so key otel-ws strictly on
# library inputs to skip ws-cache saves on vci-cli-only, examples-only, and
# test-only PRs.
src_paths = [
    "Cargo.toml",
    "Cargo.lock",
    "js/vitest-plugin/src/node-test/list.js",
]
if os.path.exists("crates/vci-attest/tests/fixtures"):
    src_paths.append("crates/vci-attest/tests/fixtures")
for entry in sorted(os.listdir("crates")):
    base = os.path.join("crates", entry)
    manifest = os.path.join(base, "Cargo.toml")
    if os.path.isfile(manifest):
        src_paths.append(manifest)
    if entry == "vci-cli":
        continue
    for rel in ("build.rs", "src"):
        cand = os.path.join(base, rel)
        if os.path.exists(cand):
            src_paths.append(cand)
src_inputs = git_files(src_paths)
src_hash = hash_files(src_inputs)

runner_os = os.environ.get("RUNNER_OS", "Linux")
runner_arch = os.environ.get("RUNNER_ARCH", "X64")
if toolchain_target:
    deps_restore_key = f"otel-toolchain-deps-v1-{runner_os}-{runner_arch}-{toolchain_target}-"
    deps_key = f"{deps_restore_key}{lock_hash}"
    restore_key = f"otel-ws-v10-{runner_os}-{toolchain_target}-{lock_hash}-"
    key = f"{restore_key}{src_hash}"
else:
    rustc_vv = subprocess.check_output(["rustc", "-vV"])
    rustc_hash = hashlib.sha256(rustc_vv).hexdigest()[:16]
    deps_restore_key = f"otel-deps-v1-{runner_os}-{runner_arch}-{rustc_hash}-"
    deps_key = f"{deps_restore_key}{lock_hash}"
    restore_key = f"otel-ws-v9-{runner_os}-{rustc_hash}-{lock_hash}-"
    key = f"{restore_key}{src_hash}"
print(f"deps_key={deps_key}")
print(f"deps_restore_key={deps_restore_key}")
print(f"key={key}")
print(f"restore_key={restore_key}")
PY
}

restore_mtimes() {
  if [ ! -f "$MANIFEST" ]; then
    echo "ci-otel-build: no workspace source manifest (cold workspace build)"
    return 0
  fi

  python3 - "$MANIFEST" <<'PY'
import hashlib, os, subprocess, sys, time

manifest = sys.argv[1]
saved_src = {}
saved_art = {}
max_ns = 0

with open(manifest, "r", encoding="utf-8") as f:
    for raw in f:
        line = raw.rstrip("\n")
        if not line:
            continue
        kind, digest, ns_str, rel = line.split("\t", 3)
        ns = int(ns_str)
        if ns > max_ns:
            max_ns = ns
        if kind == "SRC":
            saved_src[rel] = (digest, ns)
        elif kind == "ART":
            saved_art[rel] = ns

# GNU tar truncates mtimes to whole seconds; restore exact nanosecond mtimes on
# cached workspace fingerprints and artifacts so Cargo compares against the
# exact timestamps recorded during the cached build.
art_restored = 0
for rel, ns in saved_art.items():
    if os.path.isfile(rel):
        os.utime(rel, ns=(ns, ns))
        art_restored += 1

git_scope = ["Cargo.toml", "Cargo.lock", "js/vitest-plugin/src/node-test/list.js"]
if os.path.exists("crates/vci-attest/tests/fixtures"):
    git_scope.append("crates/vci-attest/tests/fixtures")
for entry in sorted(os.listdir("crates")):
    base = os.path.join("crates", entry)
    manifest_toml = os.path.join(base, "Cargo.toml")
    if os.path.isfile(manifest_toml):
        git_scope.append(manifest_toml)
    if entry == "vci-cli":
        continue
    for rel in ("build.rs", "src"):
        cand = os.path.join(base, rel)
        if os.path.exists(cand):
            git_scope.append(cand)
out = subprocess.check_output([
    "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
    *git_scope,
])
current_files = {p.decode() for p in out.split(b"\0") if p}
# Also inspect any additional repo-relative inputs captured from rustc .d files.
for rel in saved_src:
    if os.path.isfile(rel):
        current_files.add(rel)

current_files = sorted(
    rel for rel in current_files
    if os.path.isfile(rel) and not rel.startswith("demo/") and not rel.startswith("target/")
)

bump_ns = max(time.time_ns(), max_ns + 2_000_000_000)
restored = 0
changed = 0
deleted = 0

file_digest = getattr(hashlib, "file_digest", None)
for rel in current_files:
    with open(rel, "rb") as f:
        if file_digest is not None:
            digest = file_digest(f, "sha256").hexdigest()
        else:
            digest = hashlib.sha256(f.read()).hexdigest()
    prev = saved_src.get(rel)
    if prev is not None and prev[0] == digest:
        os.utime(rel, ns=(prev[1], prev[1]))
        restored += 1
    else:
        os.utime(rel, ns=(bump_ns, bump_ns))
        changed += 1

touched_manifests = set()
for rel in saved_src:
    if not os.path.exists(rel):
        deleted += 1
        parts = rel.split("/")
        if len(parts) >= 3 and parts[0] == "crates":
            crate_toml = os.path.join("crates", parts[1], "Cargo.toml")
            if os.path.isfile(crate_toml) and crate_toml not in touched_manifests:
                os.utime(crate_toml, ns=(bump_ns, bump_ns))
                touched_manifests.add(crate_toml)

print(
    f"ci-otel-build: restored mtimes for {restored}/{len(current_files)} source file(s) "
    f"and {art_restored} artifact(s) ({changed} changed, {deleted} deleted)"
)
PY
}

prune_ws() {
  python3 - <<'PY'
import glob, os, re, shutil

removed = 0
bytes_freed = 0

def dir_size_and_mtime(path):
    total = 0
    newest = 0
    for dp, _, fns in os.walk(path):
        for fn in fns:
            full = os.path.join(dp, fn)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            total += st.st_size
            if st.st_mtime_ns > newest:
                newest = st.st_mtime_ns
    if newest == 0:
        try:
            newest = os.lstat(path).st_mtime_ns
        except OSError:
            newest = 0
    return total, newest

def rm_tree(path):
    global removed, bytes_freed
    sz, _ = dir_size_and_mtime(path)
    shutil.rmtree(path, ignore_errors=True)
    removed += 1
    bytes_freed += sz

def rm_file(path):
    global removed, bytes_freed
    try:
        st = os.lstat(path)
        os.unlink(path)
        removed += 1
        bytes_freed += st.st_size
    except OSError:
        pass

def prune_session_dir(session_dir):
    # Remove temporary / ThinLTO bitcode leftovers (unused at opt-level=0) and
    # any CGU .o file not referenced by work-products.bin (fail-closed: only
    # prune unreferenced .o files when work-products.bin confirms the ASCII
    # filename encoding by matching at least one existing .o file).
    o_files = []
    for entry in sorted(os.listdir(session_dir)):
        full = os.path.join(session_dir, entry)
        if not os.path.isfile(full):
            continue
        if (
            entry.endswith(".tmp")
            or entry.endswith(".part.bin")
            or entry.endswith(".pre-lto.bc")
            or entry == "thin-lto-past-keys.bin"
        ):
            rm_file(full)
        elif entry.endswith(".o"):
            o_files.append((entry, full))
    if o_files:
        wp_path = os.path.join(session_dir, "work-products.bin")
        try:
            with open(wp_path, "rb") as f:
                wp_bytes = f.read()
        except OSError:
            wp_bytes = b""
        if wp_bytes:
            matched = [fn for fn, _ in o_files if fn.encode("ascii", "ignore") in wp_bytes]
            if matched:
                keep = set(matched)
                for fn, full in o_files:
                    if fn not in keep:
                        rm_file(full)

# otel-ws-bin-v14 drops target/release/incremental/vci-* (vci-cli rebuilds in
# ~3 s) and keeps only vci_adapter-* and vci_git-* single-session incremental
# dirs so the cache never carries vci-cli 64-CGU incremental bloat or stale
# generations.
inc_root = "target/release/incremental"
if os.path.isdir(inc_root):
    for entry in sorted(os.listdir(inc_root)):
        if not (entry.startswith("vci_adapter-") or entry.startswith("vci_git-")):
            sub = os.path.join(inc_root, entry)
            if os.path.isdir(sub):
                rm_tree(sub)
            else:
                rm_file(sub)

for prefix in ("vci_adapter", "vci_git"):
    crate_dirs = sorted(
        d for d in glob.glob(f"{inc_root}/{prefix}-*")
        if os.path.isdir(d)
    )
    if len(crate_dirs) > 1:
        ranked = sorted(crate_dirs, key=lambda d: dir_size_and_mtime(d)[1], reverse=True)
        for stale in ranked[1:]:
            rm_tree(stale)
        crate_dirs = ranked[:1]
    for crate_dir in crate_dirs:
        for working in glob.glob(os.path.join(crate_dir, "*-working")):
            if os.path.isdir(working):
                rm_tree(working)
        sessions = sorted(
            d for d in glob.glob(os.path.join(crate_dir, "s-*"))
            if os.path.isdir(d) and not d.endswith("-working")
        )
        kept_session = None
        kept_lock = None
        if len(sessions) > 1:
            ranked_s = sorted(sessions, key=lambda d: dir_size_and_mtime(d)[1], reverse=True)
            for stale in ranked_s[1:]:
                rm_tree(stale)
            sessions = ranked_s[:1]
        if sessions:
            kept_session = os.path.basename(sessions[0])
            prune_session_dir(sessions[0])
            parts = kept_session.split("-")
            if len(parts) >= 3:
                kept_lock = "-".join(parts[:3]) + ".lock"
        for entry in sorted(os.listdir(crate_dir)):
            if entry in (kept_session, kept_lock):
                continue
            full = os.path.join(crate_dir, entry)
            if os.path.isdir(full):
                rm_tree(full)
            else:
                rm_file(full)

# Keep only the newest libvci_*.rlib build-dir hash per workspace library crate.
for crate_dir in sorted(glob.glob("target/release/build/vci-*")):
    if os.path.basename(crate_dir) == "vci-cli" or not os.path.isdir(crate_dir):
        continue
    lib_hashes = []
    for entry in sorted(os.listdir(crate_dir)):
        sub = os.path.join(crate_dir, entry)
        out_dir = os.path.join(sub, "out")
        if os.path.isdir(out_dir) and glob.glob(os.path.join(out_dir, "libvci_*.rlib")):
            lib_hashes.append(sub)
    if len(lib_hashes) > 1:
        ranked = sorted(lib_hashes, key=lambda d: dir_size_and_mtime(d)[1], reverse=True)
        for stale in ranked[1:]:
            rm_tree(stale)

# Prune stale multi-generation libvci_* (.rlib/.rmeta/.d) in target/release/deps
# and matching stale target/release/.fingerprint/vci-* directories, keeping
# strictly the newest hash per workspace library crate.
deps_dir = "target/release/deps"
if os.path.isdir(deps_dir):
    crate_mtimes = {}
    for name in os.listdir(deps_dir):
        m = re.fullmatch(r"libvci_([a-z0-9_]+)-([0-9a-f]{16})\.rlib", name)
        if not m:
            continue
        p = os.path.join(deps_dir, name)
        if not os.path.isfile(p):
            continue
        try:
            mt = os.lstat(p).st_mtime_ns
        except OSError:
            continue
        crate, h = m.group(1), m.group(2)
        prev = crate_mtimes.get(crate)
        if prev is None or mt > prev[0]:
            crate_mtimes[crate] = (mt, h)
    keep_hashes = {c: h for c, (_, h) in crate_mtimes.items()}
    if keep_hashes:
        for name in sorted(os.listdir(deps_dir)):
            m = re.match(r"^libvci_([a-z0-9_]+)-([0-9a-f]{16})(?:\..+)?$", name)
            if m:
                crate, h = m.group(1), m.group(2)
                if crate in keep_hashes and h != keep_hashes[crate]:
                    rm_file(os.path.join(deps_dir, name))
        fp_dir = "target/release/.fingerprint"
        if os.path.isdir(fp_dir):
            for crate, keep_h in sorted(keep_hashes.items()):
                fp_prefix = f"vci-{crate.replace('_', '-')}-"
                if not os.path.isdir(os.path.join(fp_dir, f"{fp_prefix}{keep_h}")):
                    continue
                for entry in sorted(os.listdir(fp_dir)):
                    if not entry.startswith(fp_prefix):
                        continue
                    suffix = entry[len(fp_prefix):]
                    if re.fullmatch(r"[0-9a-f]{16}", suffix) and suffix != keep_h:
                        sub = os.path.join(fp_dir, entry)
                        if os.path.isdir(sub):
                            rm_tree(sub)

def sum_glob(pat):
    total = 0
    for p in glob.glob(pat):
        if os.path.isdir(p):
            total += dir_size_and_mtime(p)[0]
        elif os.path.isfile(p):
            try:
                total += os.lstat(p).st_size
            except OSError:
                pass
    return total

if removed:
    print(f"ci-otel-build: pruned {removed} stale ws entry(s) ({bytes_freed / (1024 * 1024):.1f} MiB)")
print(
    "ci-otel-build: ws-bin raw sizes: "
    f"vci={sum_glob('target/release/vci') / 1048576:.1f} MiB, "
    f"deps={sum_glob('target/release/deps/libvci_*') / 1048576:.1f} MiB, "
    f"inc_adapter={sum_glob('target/release/incremental/vci_adapter-*') / 1048576:.1f} MiB, "
    f"inc_git={sum_glob('target/release/incremental/vci_git-*') / 1048576:.1f} MiB"
)
PY
}

save_manifest() {
  python3 - "$MANIFEST" <<'PY'
import glob, hashlib, os, subprocess, sys

manifest = sys.argv[1]
repo_root = os.path.realpath(".")

def parse_dep_file(path):
    deps = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    # Join backslash-newline continuations and read RHS of Makefile rules.
    text = text.replace("\\\n", " ")
    for line in text.splitlines():
        if ":" not in line:
            continue
        _, rhs = line.split(":", 1)
        tok = []
        i = 0
        n = len(rhs)
        while i < n:
            c = rhs[i]
            if c == "\\" and i + 1 < n and rhs[i + 1] == " ":
                tok.append(" ")
                i += 2
            elif c.isspace():
                if tok:
                    deps.append("".join(tok))
                    tok = []
                i += 1
            else:
                tok.append(c)
                i += 1
        if tok:
            deps.append("".join(tok))
    return deps

git_scope = ["Cargo.toml", "Cargo.lock", "js/vitest-plugin/src/node-test/list.js"]
if os.path.exists("crates/vci-attest/tests/fixtures"):
    git_scope.append("crates/vci-attest/tests/fixtures")
for entry in sorted(os.listdir("crates")):
    base = os.path.join("crates", entry)
    manifest_toml = os.path.join(base, "Cargo.toml")
    if os.path.isfile(manifest_toml):
        git_scope.append(manifest_toml)
    if entry == "vci-cli":
        continue
    for rel in ("build.rs", "src"):
        cand = os.path.join(base, rel)
        if os.path.exists(cand):
            git_scope.append(cand)
out = subprocess.check_output([
    "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
    *git_scope,
])
src_files = {p.decode() for p in out.split(b"\0") if p}

dep_files = set(glob.glob("target/release/deps/libvci_*.d"))
for build_dir in glob.glob("target/release/build/vci-*"):
    if os.path.basename(build_dir) == "vci-cli":
        continue
    for dp, _, fns in os.walk(build_dir):
        for fn in fns:
            if fn.endswith(".d"):
                dep_files.add(os.path.join(dp, fn))

for dep_path in sorted(dep_files):
    for raw in parse_dep_file(dep_path):
        real = os.path.realpath(raw)
        if not real.startswith(repo_root + os.sep):
            continue
        rel = os.path.relpath(real, repo_root)
        if rel.startswith("target/") or rel.startswith("demo/") or not os.path.isfile(rel):
            continue
        src_files.add(rel)

file_digest = getattr(hashlib, "file_digest", None)
lines = []
for rel in sorted(p for p in src_files if os.path.isfile(p)):
    st = os.stat(rel)
    with open(rel, "rb") as f:
        if file_digest is not None:
            digest = file_digest(f, "sha256").hexdigest()
        else:
            digest = hashlib.sha256(f.read()).hexdigest()
    lines.append(f"SRC\t{digest}\t{st.st_mtime_ns}\t{rel}\n")

art_paths = set()
for pat in (
    "target/release/deps/libvci_*",
):
    for p in glob.glob(pat):
        if os.path.isfile(p):
            art_paths.add(p)

for dir_pat in (
    "target/release/build/vci-*",
    "target/release/.fingerprint/vci-*",
):
    for d in glob.glob(dir_pat):
        base = os.path.basename(d)
        if base == "vci-cli" or base.startswith("vci-cli-"):
            continue
        for dp, _, fns in os.walk(d):
            for fn in fns:
                full = os.path.join(dp, fn)
                if os.path.isfile(full):
                    art_paths.add(full)

for rel in sorted(art_paths):
    st = os.stat(rel)
    lines.append(f"ART\t-\t{st.st_mtime_ns}\t{rel}\n")

tmp = manifest + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    f.writelines(lines)
os.replace(tmp, manifest)
print(
    f"ci-otel-build: recorded manifest for {sum(1 for l in lines if l.startswith('SRC'))} source file(s) "
    f"and {sum(1 for l in lines if l.startswith('ART'))} workspace artifact(s)"
)
PY
}

start() {
  local tc_bin="${VCI_RUSTUP_TOOLCHAIN_BIN:-}"
  local rustup_pid=""
  if [ -n "$tc_bin" ] && [ -x "$tc_bin/cargo" ] && [ -x "$tc_bin/rustc" ]; then
    export PATH="${tc_bin}:${PATH}"
  elif [ "${VCI_ACTIVATE_RUSTUP:-0}" = "1" ]; then
    rustup default stable --force-non-host >/dev/null &
    rustup_pid=$!
  fi
  restore_mtimes
  if [ -n "$rustup_pid" ]; then
    wait "$rustup_pid"
  fi
  : >"$dir/build.log"
  rm -f "$dir/build.status"
  # nohup: GitHub Actions ends the step's process group when the step exits.
  # Keep third-party dependencies and core hashing/store crates at release
  # opt-level=3 (preserving otel-deps-v1 reuse and near-release vci.plan OTel
  # span timings) while lowering LLVM optimization, using codegen-units=64 on
  # the three large, frequently edited workspace crates (vci-cli, vci-adapter,
  # vci-git), and stripping symbols from vci-cli so incremental builds finish
  # faster and otel-bin-v8 stays slim. Boost scheduler priority slightly when
  # sudo is available so otelcol + demo-setup cache extraction absorbs its
  # slack instead of starving rustc on 4 vCPU. Pass --offline when
  # otel-deps-v1 hit to avoid crates.io index stalls, falling back online if
  # incomplete.
  nohup bash -c '
    set +e
    sudo -n renice -n -14 -p $$ >/dev/null 2>&1 || true
    ionice -c 2 -n 0 -p $$ >/dev/null 2>&1 || true
    export CARGO_INCREMENTAL=1
    status_file=$1
    log_file=$2
    offline=$3
    args=(
      build --locked --release -p vci-cli --features otel
      --config profile.release.package.vci-cli.opt-level=0
      --config profile.release.package.vci-cli.codegen-units=64
      --config '\''profile.release.package.vci-cli.strip="symbols"'\''
      --config profile.release.package.vci-adapter.opt-level=0
      --config profile.release.package.vci-adapter.codegen-units=64
      --config profile.release.package.vci-git.opt-level=0
      --config profile.release.package.vci-git.codegen-units=64
    )
    if [ "$offline" = "1" ] && [ -d "${CARGO_HOME:-$HOME/.cargo}/registry/index" ]; then
      cargo "${args[@]}" --offline
      rc=$?
      if [ "$rc" -ne 0 ] && grep -qiE "offline|no matching package named|not cached locally" "$log_file"; then
        echo "ci-otel-build: --offline missed local registry; retrying online"
        cargo "${args[@]}"
        rc=$?
      fi
    else
      cargo "${args[@]}"
      rc=$?
    fi
    echo "$rc" >"$status_file"
  ' _ "$dir/build.status" "$dir/build.log" "${VCI_CARGO_OFFLINE:-0}" >"$dir/build.log" 2>&1 &
  echo $! >"$dir/build.pid"
  echo "ci-otel-build: started release build pid $(cat "$dir/build.pid") (offline=${VCI_CARGO_OFFLINE:-0})"
}

wait_file() {
  local file=$1
  local label=$2
  local i
  for i in $(seq 1 18000); do
    if [ -f "$file" ]; then
      return 0
    fi
    sleep 0.05
  done
  echo "ci-otel-build: timed out waiting for $label" >&2
  return 1
}

wait_done() {
  wait_file "$dir/build.status" "release build"
  cat "$dir/build.log"
  local build_status
  build_status=$(cat "$dir/build.status")
  if [ "$build_status" -ne 0 ]; then
    echo "ci-otel-build: release build failed ($build_status)" >&2
    exit "$build_status"
  fi
  test ! -L target/release/vci
  test -x target/release/vci
  # target/release/vci is cached in otel-ws-bin-v14; remove Cargo's vci-cli
  # build/deps/fingerprint/incremental entries before saving so only workspace
  # library rlibs (libvci_*) and vci_adapter/vci_git incremental dirs remain.
  rm -rf \
    target/release/build/vci-cli \
    target/release/.fingerprint/vci-cli-* \
    target/release/deps/vci-* \
    target/release/incremental/vci-*
  test -x target/release/vci
  if [ "${VCI_SAVE_WS_MANIFEST:-0}" = "1" ]; then
    prune_ws
    save_manifest
  fi
}

install_otelcol() {
  local dest_dir=${1:-"${RUNNER_TOOL_CACHE:-$HOME/.cache/vci-ci}/otelcol/0.116.1/x64"}
  local bin="$dest_dir/otelcol"
  if [ -x "$bin" ]; then
    "$bin" --version
    return 0
  fi

  local version="0.116.1"
  local asset="otelcol_${version}_linux_amd64.tar.gz"
  local sha256="9ec026e6e29e4caf631a4c1b415ddeb3ea7e941f349f675e2a4cea43886a7821"
  local url="https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${version}/${asset}"

  (
    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --retry 3 -o "$tmp/$asset" "$url"
    echo "${sha256}  $tmp/$asset" | sha256sum -c -
    tar -xzf "$tmp/$asset" -C "$tmp" otelcol
    mkdir -p "$dest_dir"
    install -m 755 "$tmp/otelcol" "$bin"
  )
  "$bin" --version
}

resolve_otelcol_bin() {
  local d=${1:-}
  if [ -n "$d" ] && [ -x "$d/otelcol" ]; then
    printf '%s\n' "$d/otelcol"
  elif [ -n "$d" ] && [ -x "$d/otelcol-contrib" ]; then
    printf '%s\n' "$d/otelcol-contrib"
  fi
}

write_otelcol_config() {
  local out=$1
  cat > "$out/config.yaml" <<YAML
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  file:
    path: $out/vci-traces.jsonl
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [file]
YAML
}

pre_smoke() {
  local otelcol_dir=${1:-}
  local otelcol_bin=""
  if [ -n "$otelcol_dir" ]; then
    otelcol_bin=$(resolve_otelcol_bin "$otelcol_dir")
    if [ -z "$otelcol_bin" ]; then
      scripts/ci-bg.sh wait otelcol-install 2>/dev/null || true
      otelcol_bin=$(resolve_otelcol_bin "$otelcol_dir")
    fi
  fi
  if [ -n "$otelcol_bin" ]; then
    local out="${RUNNER_TEMP:-/tmp}/otel"
    mkdir -p "$out"
    rm -f "$out/vci-plan.txt" "$out/vci-plan.status" "$out/vci-traces.jsonl" "$dir/otelcol.pid"
    write_otelcol_config "$out"
    nohup "$otelcol_bin" --config "$out/config.yaml" >"$out/otelcol.log" 2>&1 </dev/null &
    echo $! >"$dir/otelcol.pid"
    disown || true
  fi
  renice -n 19 -p $$ >/dev/null 2>&1 || true
  ionice -c 3 -p $$ >/dev/null 2>&1 || true
  activate_demo
  : >"$dir/pre-smoke.done"
  # Pre-populate demo/cargo-app's Cargo cache while cargo build --release is
  # still compiling so smoke() skips the redundant offline fetch.
  if (cd demo/cargo-app && cargo fetch --locked --offline 2>/dev/null); then
    : >"$dir/cargo-fetched"
  fi
}

activate_demo() {
  local tool_cache="${RUNNER_TOOL_CACHE:-/opt/hostedtoolcache}"
  local ruby_bin="${tool_cache}/Ruby/3.4.9/x64/bin"
  local go_bin="${tool_cache}/go/1.26.2/x64/bin"
  local uv_bin="${tool_cache}/uv/0.11.7/x86_64"
  export PATH="$ruby_bin:$uv_bin:$go_bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
  export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

  local app
  for app in demo/rails-app demo/rspec-app; do
    mkdir -p "$app/.bundle"
    printf -- '---\nBUNDLE_PATH: "%s/%s/vendor/bundle"\nBUNDLE_DEPLOYMENT: "true"\n' "$PWD" "$app" > "$app/.bundle/config"
  done

  local expected_py="$PWD/demo/pytest-app/.venv/bin/python"
  # Long runner paths (>127 bytes) cause uv to emit a #!/bin/sh exec wrapper
  # referencing expected_py on line 2, so inspect the first 3 lines.
  if [ ! -x "$expected_py" ] || ! head -n3 demo/pytest-app/.venv/bin/pytest 2>/dev/null | grep -qF "$expected_py"; then
    (cd demo/pytest-app && uv sync --locked)
  fi
}

smoke() {
  local otelcol_dir=${1:-}
  if [ -z "$otelcol_dir" ]; then
    echo "usage: scripts/ci-otel-build.sh smoke <otelcol-dir>" >&2
    exit 2
  fi
  test -x target/release/vci
  sudo -n renice -n -14 -p $$ >/dev/null 2>&1 || true
  ionice -c 2 -n 0 -p $$ >/dev/null 2>&1 || true
  if [ -f "$dir/pre-smoke.done" ]; then
    local tool_cache="${RUNNER_TOOL_CACHE:-/opt/hostedtoolcache}"
    export PATH="${tool_cache}/Ruby/3.4.9/x64/bin:${tool_cache}/uv/0.11.7/x86_64:${tool_cache}/go/1.26.2/x64/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
    export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
  else
    activate_demo
  fi

  local out="${RUNNER_TEMP:-/tmp}/otel"
  mkdir -p "$out"
  rm -f "$out/vci-plan.txt" "$out/vci-plan.status"

  local otelcol_bin
  otelcol_bin=$(resolve_otelcol_bin "$otelcol_dir")
  local otelcol_pid=""
  local reused_otelcol=0
  if [ -f "$dir/otelcol.pid" ]; then
    local pre_pid
    pre_pid=$(cat "$dir/otelcol.pid" 2>/dev/null || true)
    if [ -n "$pre_pid" ] && kill -0 "$pre_pid" 2>/dev/null; then
      otelcol_pid=$pre_pid
      reused_otelcol=1
      sudo -n renice -n -14 -p "$otelcol_pid" >/dev/null 2>&1 || true
      ionice -c 2 -n 0 -p "$otelcol_pid" >/dev/null 2>&1 || true
    fi
    rm -f "$dir/otelcol.pid"
  fi
  if [ "$reused_otelcol" -eq 0 ]; then
    rm -f "$out/vci-traces.jsonl"
    if [ -n "$otelcol_bin" ] && [ -x "$otelcol_bin" ]; then
      write_otelcol_config "$out"
      "$otelcol_bin" --config "$out/config.yaml" >"$out/otelcol.log" 2>&1 &
      otelcol_pid=$!
    fi
  fi

  # Wait for the background read-only refs/meta/main pre-fetch (started right
  # after checkout) before running vci fetch so they never race on git locks,
  # and populate demo/cargo-app's Cargo cache only if pre-smoke did not already
  # warm it offline.
  local p_cargo=""
  if [ ! -f "$dir/cargo-fetched" ]; then
    (
      cd demo/cargo-app
      cargo fetch --locked --offline 2>/dev/null || cargo fetch --locked
    ) &
    p_cargo=$!
  fi
  (
    scripts/ci-bg.sh wait otel-meta-fetch 2>/dev/null || true
    target/release/vci fetch --remote origin
  ) &
  local p_vci=$!
  local fail=0
  if [ -n "$p_cargo" ]; then
    wait "$p_cargo" || fail=1
  fi
  wait "$p_vci" || fail=1
  if [ "$fail" -ne 0 ]; then
    if [ -n "$otelcol_pid" ]; then
      kill -TERM "$otelcol_pid" 2>/dev/null || true
      if [ "$reused_otelcol" -eq 0 ]; then
        wait "$otelcol_pid" 2>/dev/null || true
      fi
    fi
    exit "$fail"
  fi

  if [ -z "$otelcol_pid" ] && [ -z "$otelcol_bin" ]; then
    scripts/ci-bg.sh wait otelcol-install || install_otelcol "$otelcol_dir" || true
    otelcol_bin=$(resolve_otelcol_bin "$otelcol_dir")
  fi

  if [ -z "$otelcol_pid" ] && [ -n "$otelcol_bin" ] && [ -x "$otelcol_bin" ]; then
    write_otelcol_config "$out"
    "$otelcol_bin" --config "$out/config.yaml" >"$out/otelcol.log" 2>&1 &
    otelcol_pid=$!
  fi

  if [ -n "$otelcol_pid" ]; then
    local i
    for i in $(seq 100); do
      if bash -c 'echo >/dev/tcp/127.0.0.1/4317' 2>/dev/null; then
        break
      fi
      sleep 0.02
    done
    set +e
    OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4317 OTEL_SERVICE_NAME=vci-ci \
      target/release/vci plan --base-ref HEAD^1 | tee "$out/vci-plan.txt"
    echo "${PIPESTATUS[0]}" > "$out/vci-plan.status"
    set -e
    for i in $(seq 100); do
      if [ -s "$out/vci-traces.jsonl" ]; then
        break
      fi
      sleep 0.02
    done
    kill -TERM "$otelcol_pid" 2>/dev/null || true
    if [ "$reused_otelcol" -eq 0 ]; then
      wait "$otelcol_pid" 2>/dev/null || true
    else
      for i in $(seq 50); do
        if ! kill -0 "$otelcol_pid" 2>/dev/null; then
          break
        fi
        sleep 0.02
      done
    fi
    tail -n 20 "$out/otelcol.log" || true
    ls -l "$out"
  fi

  if [ ! -s "$out/vci-plan.txt" ] || [ ! -f "$out/vci-plan.status" ]; then
    set +e
    target/release/vci plan --base-ref HEAD^1 | tee "$out/vci-plan.txt"
    echo "${PIPESTATUS[0]}" > "$out/vci-plan.status"
    set -e
  fi
  scripts/ci-otel-plan-check.sh "$out/vci-plan.txt" "$out/vci-plan.status"
}

case "$cmd" in
  bins-key) shift; bins_key "$@" ;;
  demo-key) demo_key ;;
  prepare-cache) shift; prepare_cache "$@" ;;
  clean-ws) clean_ws ;;
  prune-deps) prune_deps ;;
  start) start ;;
  wait) wait_done ;;
  prune-ws) prune_ws ;;
  save-manifest) save_manifest ;;
  install-otelcol) shift; install_otelcol "$@" ;;
  pre-smoke) shift; pre_smoke "$@" ;;
  smoke) shift; smoke "$@" ;;
  *)
    echo "usage: scripts/ci-otel-build.sh bins-key|demo-key|prepare-cache|clean-ws|prune-deps|start|wait|prune-ws|save-manifest|install-otelcol|pre-smoke|smoke" >&2
    exit 2
    ;;
esac
