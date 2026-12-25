#!/usr/bin/env bash
# Manage a lean single-generation debug workspace-crate cache (content-hashed
# mtime restoration) for store-cli* and store-stock-git* jobs so unchanged
# workspace crates stay Fresh across commits and actions/checkout.
#
# Usage:
#   scripts/ci-ws-cache.sh bins-key <prefix> [--cred|--unit-linux]
#   scripts/ci-ws-cache.sh prepare-cache <prefix> [--vci-git|--unit-linux]
#   scripts/ci-ws-cache.sh restore-mtimes [--vci-git|--unit-linux]
#   scripts/ci-ws-cache.sh save-manifest [--with-cred-crypto|--vci-git|--unit-linux]
set -euo pipefail

cmd=${1:-}
MANIFEST="target/debug/.vci-ci-src-manifest.tsv"

bins_key() {
  local prefix=${1:-}
  local scope=${2:-}
  if [ -z "$prefix" ]; then
    echo "usage: scripts/ci-ws-cache.sh bins-key <prefix> [--cred|--unit-linux]" >&2
    exit 2
  fi

  local mode="store-cli"
  case "$scope" in
    --cred) mode="cred" ;;
    --unit-linux) mode="unit-linux" ;;
  esac

  python3 - "$prefix" "$mode" <<'PY'
import hashlib, os, subprocess, sys

prefix = sys.argv[1]
mode = sys.argv[2]

def git_files(paths):
    existing = [p for p in paths if os.path.exists(p)]
    if not existing:
        return []
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *existing]
    )
    files = sorted({p.decode() for p in out.split(b"\0") if p})
    return [f for f in files if os.path.isfile(f)]

def hash_files(paths):
    h = hashlib.sha256()
    for rel in paths:
        h.update(rel.encode())
        h.update(b"\0")
        with open(rel, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        h.update(b"\0")
    return h.hexdigest()[:16]

# Build environment + host libc version so OS/glibc upgrades invalidate
# prebuilt binaries without requiring rustup/rustc before lookup.
try:
    ldd_ver = subprocess.check_output(["ldd", "--version"], text=True, stderr=subprocess.STDOUT).splitlines()[0]
except Exception:
    ldd_ver = ""

env_h = hashlib.sha256()
for val in (
    os.environ.get("RUNNER_OS", "Linux"),
    os.environ.get("RUNNER_ARCH", "X64"),
    ldd_ver,
    os.environ.get("CARGO_PROFILE_DEV_DEBUG", ""),
    os.environ.get("CARGO_PROFILE_TEST_DEBUG", ""),
    os.environ.get("RUSTFLAGS", ""),
):
    env_h.update(val.encode())
    env_h.update(b"\0")
env_hash = env_h.hexdigest()[:16]

if mode == "unit-linux":
    paths = [
        "Cargo.toml",
        "Cargo.lock",
        "js/vitest-plugin/src/node-test/list.js",
    ]
    for crate in ("vci-core", "vci-adapter"):
        base = os.path.join("crates", crate)
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join(base, rel)
            if os.path.exists(cand):
                paths.append(cand)
    src_inputs = git_files(paths)
else:
    # Store CLI tests (store_backends, store_credential, store_select, libsql)
    # exclusively exercise adapter = "go" on fixtures/go-abcd and never run
    # `vci init` (examples/) or non-Go adapters. Hash every workspace crate
    # manifest/build.rs/src fail-closed while excluding only the non-Go adapter
    # modules unreachable from GoAdapter (all of which remain compiled and
    # tested by unit-linux and otel-build). Note: golang/mod.rs imports shared
    # helpers from pytest.rs and vitest.rs, so those stay hashed.
    paths = [
        "Cargo.toml",
        "Cargo.lock",
    ]
    for entry in sorted(os.listdir("crates")):
        base = os.path.join("crates", entry)
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join(base, rel)
            if os.path.exists(cand):
                paths.append(cand)

    if mode == "cred":
        paths.extend([
            "crates/vci-store-libsql/tests/libsql.rs",
            "crates/vci-cli/tests/store_credential.rs",
            "crates/vci-cli/tests/store_select.rs",
        ])
    else:
        paths.append("crates/vci-cli/tests/store_backends.rs")

    if os.path.exists("crates/vci-cli/tests/common"):
        paths.append("crates/vci-cli/tests/common")

    excluded_exact = {
        "crates/vci-adapter/src/rails.rs",
        "crates/vci-adapter/src/rails_probe.rs",
        "crates/vci-adapter/src/pytest_list.rs",
    }
    excluded_prefixes = (
        "crates/vci-adapter/src/cargo/",
        "crates/vci-adapter/src/nodetest/",
    )
    src_inputs = [
        f
        for f in git_files(paths)
        if f not in excluded_exact and not f.startswith(excluded_prefixes)
    ]

src_hash = hash_files(src_inputs)

runner_os = os.environ.get("RUNNER_OS", "Linux")
runner_arch = os.environ.get("RUNNER_ARCH", "X64")
print(f"key={prefix}-{runner_os}-{runner_arch}-{env_hash}-{src_hash}")
PY
}

prepare_cache() {
  local prefix=${1:-}
  local scope=${2:-}
  if [ -z "$prefix" ]; then
    echo "usage: scripts/ci-ws-cache.sh prepare-cache <prefix> [--vci-git|--unit-linux]" >&2
    exit 2
  fi

  local mode="all"
  case "$scope" in
    --vci-git) mode="vci-git" ;;
    --unit-linux) mode="unit-linux" ;;
  esac

  # Remove any stale workspace artifacts restored by Swatinem/rust-cache so
  # the workspace cache overlay restores a single clean generation without
  # old-hash leftovers.
  if [ "$mode" = "vci-git" ]; then
    rm -rf \
      target/debug/build/vci-core \
      target/debug/build/vci-store \
      target/debug/build/vci-git \
      target/debug/deps/libvci_core* \
      target/debug/deps/libvci_store* \
      target/debug/deps/libvci_git* \
      target/debug/deps/vci_git-* \
      target/debug/deps/conformance-* \
      target/debug/deps/store-* \
      target/debug/deps/store_* \
      target/debug/deps/repo-* \
      target/debug/deps/measure_run_state-* \
      target/debug/.fingerprint/vci-core-* \
      target/debug/.fingerprint/vci-store-* \
      target/debug/.fingerprint/vci-git-* \
      "$MANIFEST"
  elif [ "$mode" = "unit-linux" ]; then
    rm -rf \
      target/debug/.vci-ci-unit-* \
      target/debug/build/vci-core \
      target/debug/build/vci-adapter \
      target/debug/deps/libvci_core* \
      target/debug/deps/libvci_adapter* \
      target/debug/deps/vci_core-* \
      target/debug/deps/vci_adapter-* \
      target/debug/.fingerprint/vci-core-* \
      target/debug/.fingerprint/vci-adapter-* \
      target/debug/incremental \
      "$MANIFEST"
  else
    rm -rf \
      target/debug/vci \
      target/debug/vci.d \
      target/debug/.vci-ci-store-backends \
      target/debug/.vci-ci-cred-* \
      target/debug/.vci-ci-unit-* \
      target/debug/build/vci-* \
      target/debug/deps/vci-* \
      target/debug/deps/vci_* \
      target/debug/deps/libvci_* \
      target/debug/deps/conformance-* \
      target/debug/deps/format3-* \
      target/debug/deps/store_backends-* \
      target/debug/deps/store_credential-* \
      target/debug/deps/store_select-* \
      target/debug/deps/libsql-* \
      target/debug/.fingerprint/vci-* \
      target/debug/incremental \
      "$MANIFEST"
  fi

  python3 - "$prefix" "$mode" <<'PY'
import hashlib, os, subprocess, sys

prefix = sys.argv[1]
mode = sys.argv[2]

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
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        h.update(b"\0")
    return h.hexdigest()[:16]

rustc_vv = subprocess.check_output(["rustc", "-vV"])
env_h = hashlib.sha256()
env_h.update(rustc_vv)
env_h.update(b"\0")
env_h.update(os.environ.get("CARGO_INCREMENTAL", "").encode())
env_h.update(b"\0")
env_h.update(os.environ.get("RUSTFLAGS", "").encode())
env_h.update(b"\0")
env_h.update(os.environ.get("CARGO_PROFILE_DEV_DEBUG", "").encode())
env_h.update(b"\0")
env_h.update(os.environ.get("CARGO_PROFILE_TEST_DEBUG", "").encode())
env_hash = env_h.hexdigest()[:16]

lock_inputs = ["Cargo.toml", "Cargo.lock"]
if mode == "vci-git":
    for crate in ("vci-core", "vci-store", "vci-git"):
        manifest = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    src_inputs = git_files([
        "Cargo.toml",
        "Cargo.lock",
        "crates/vci-core",
        "crates/vci-store",
        "crates/vci-git",
    ])
elif mode == "unit-linux":
    for crate in ("vci-core", "vci-adapter"):
        manifest = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    src_inputs = git_files([
        "Cargo.toml",
        "Cargo.lock",
        "crates/vci-core",
        "crates/vci-adapter",
        "js/vitest-plugin/src/node-test/list.js",
    ])
else:
    for entry in sorted(os.listdir("crates")):
        manifest = os.path.join("crates", entry, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    src_inputs = git_files([
        "Cargo.toml",
        "Cargo.lock",
        "crates",
        "examples",
        "js/vitest-plugin/src/node-test/list.js",
    ])
lock_hash = hash_files(lock_inputs)
src_hash = hash_files(src_inputs)

runner_os = os.environ.get("RUNNER_OS", "Linux")
restore_key = f"{prefix}-{runner_os}-{env_hash}-{lock_hash}-"
key = f"{restore_key}{src_hash}"
print(f"key={key}")
print(f"restore_key={restore_key}")
PY
}

restore_mtimes() {
  local mode="all"
  case "${1:-}" in
    --vci-git) mode="vci-git" ;;
    --unit-linux) mode="unit-linux" ;;
  esac

  if [ ! -f "$MANIFEST" ]; then
    echo "ci-ws-cache: no workspace source manifest (cold workspace build)"
    return 0
  fi

  python3 - "$MANIFEST" "$mode" <<'PY'
import hashlib, os, subprocess, sys, time

manifest = sys.argv[1]
mode = sys.argv[2]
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

if mode == "vci-git":
    git_scope = ["Cargo.toml", "Cargo.lock", "crates/vci-core", "crates/vci-store", "crates/vci-git"]
elif mode == "unit-linux":
    git_scope = ["Cargo.toml", "Cargo.lock", "crates/vci-core", "crates/vci-adapter", "js/vitest-plugin/src/node-test/list.js"]
else:
    git_scope = ["Cargo.toml", "Cargo.lock", "crates", "examples", "js/vitest-plugin/src/node-test/list.js"]
out = subprocess.check_output([
    "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
    *git_scope,
])
current_files = {p.decode() for p in out.split(b"\0") if p}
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

for rel in current_files:
    h = hashlib.sha256()
    with open(rel, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    digest = h.hexdigest()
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
    f"ci-ws-cache: restored mtimes for {restored}/{len(current_files)} source file(s) "
    f"and {art_restored} artifact(s) ({changed} changed, {deleted} deleted)"
)
PY
}

save_manifest() {
  local with_cred_crypto=0
  local mode="all"
  for arg in "$@"; do
    case "$arg" in
      --with-cred-crypto) with_cred_crypto=1 ;;
      --vci-git) mode="vci-git" ;;
      --unit-linux) mode="unit-linux" ;;
    esac
  done

  python3 - "$MANIFEST" "$with_cred_crypto" "$mode" <<'PY'
import glob, hashlib, os, subprocess, sys

manifest = sys.argv[1]
with_cred_crypto = sys.argv[2] == "1"
mode = sys.argv[3]
repo_root = os.path.realpath(".")

def parse_dep_file(path):
    deps = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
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

if mode == "vci-git":
    git_scope = ["Cargo.toml", "Cargo.lock", "crates/vci-core", "crates/vci-store", "crates/vci-git"]
elif mode == "unit-linux":
    git_scope = ["Cargo.toml", "Cargo.lock", "crates/vci-core", "crates/vci-adapter", "js/vitest-plugin/src/node-test/list.js"]
else:
    git_scope = ["Cargo.toml", "Cargo.lock", "crates", "examples", "js/vitest-plugin/src/node-test/list.js"]
out = subprocess.check_output([
    "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
    *git_scope,
])
src_files = {p.decode() for p in out.split(b"\0") if p}

if mode == "vci-git":
    dep_files = set(
        glob.glob("target/debug/deps/libvci_core*.d")
        + glob.glob("target/debug/deps/libvci_store*.d")
        + glob.glob("target/debug/deps/libvci_git*.d")
        + glob.glob("target/debug/deps/vci_git-*.d")
        + glob.glob("target/debug/deps/conformance-*.d")
        + glob.glob("target/debug/deps/store-*.d")
        + glob.glob("target/debug/deps/store_*.d")
        + glob.glob("target/debug/deps/repo-*.d")
        + glob.glob("target/debug/deps/measure_run_state-*.d")
    )
    build_dirs = (
        glob.glob("target/debug/build/vci-core")
        + glob.glob("target/debug/build/vci-store")
        + glob.glob("target/debug/build/vci-git")
    )
elif mode == "unit-linux":
    dep_files = set(
        glob.glob("target/debug/deps/libvci_core*.d")
        + glob.glob("target/debug/deps/libvci_adapter*.d")
        + glob.glob("target/debug/deps/vci_core-*.d")
        + glob.glob("target/debug/deps/vci_adapter-*.d")
    )
    build_dirs = (
        glob.glob("target/debug/build/vci-core")
        + glob.glob("target/debug/build/vci-adapter")
    )
else:
    dep_files = set(
        glob.glob("target/debug/vci.d")
        + glob.glob("target/debug/deps/vci-*.d")
        + glob.glob("target/debug/deps/vci_*.d")
        + glob.glob("target/debug/deps/conformance-*.d")
        + glob.glob("target/debug/deps/format3-*.d")
        + glob.glob("target/debug/deps/store_*.d")
        + glob.glob("target/debug/deps/libsql-*.d")
    )
    build_dirs = glob.glob("target/debug/build/vci-*")

for build_dir in build_dirs:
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

lines = []
for rel in sorted(p for p in src_files if os.path.isfile(p)):
    st = os.stat(rel)
    h = hashlib.sha256()
    with open(rel, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    lines.append(f"SRC\t{h.hexdigest()}\t{st.st_mtime_ns}\t{rel}\n")

if mode == "vci-git":
    file_pats = [
        "target/debug/deps/libvci_core*",
        "target/debug/deps/libvci_store*",
        "target/debug/deps/libvci_git*",
        "target/debug/deps/vci_git-*",
        "target/debug/deps/conformance-*",
        "target/debug/deps/store-*",
        "target/debug/deps/store_*",
        "target/debug/deps/repo-*",
        "target/debug/deps/measure_run_state-*",
    ]
    dir_pats = [
        "target/debug/build/vci-core",
        "target/debug/build/vci-store",
        "target/debug/build/vci-git",
        "target/debug/.fingerprint/vci-core-*",
        "target/debug/.fingerprint/vci-store-*",
        "target/debug/.fingerprint/vci-git-*",
    ]
elif mode == "unit-linux":
    file_pats = [
        "target/debug/deps/libvci_core*",
        "target/debug/deps/libvci_adapter*",
        "target/debug/deps/vci_core-*",
        "target/debug/deps/vci_adapter-*",
    ]
    dir_pats = [
        "target/debug/build/vci-core",
        "target/debug/build/vci-adapter",
        "target/debug/.fingerprint/vci-core-*",
        "target/debug/.fingerprint/vci-adapter-*",
    ]
else:
    file_pats = [
        "target/debug/vci",
        "target/debug/vci.d",
        "target/debug/deps/vci-*",
        "target/debug/deps/vci_*",
        "target/debug/deps/libvci_*",
        "target/debug/deps/conformance-*",
        "target/debug/deps/format3-*",
        "target/debug/deps/store_backends-*",
        "target/debug/deps/store_credential-*",
        "target/debug/deps/store_select-*",
        "target/debug/deps/libsql-*",
    ]
    dir_pats = [
        "target/debug/build/vci-*",
        "target/debug/.fingerprint/vci-*",
    ]
    if with_cred_crypto:
        file_pats.extend([
            "target/debug/deps/libcurve25519_dalek*",
            "target/debug/deps/libed25519*",
            "target/debug/deps/libssh_key*",
        ])
        dir_pats.extend([
            "target/debug/build/curve25519-dalek",
            "target/debug/build/ed25519",
            "target/debug/build/ed25519-dalek",
            "target/debug/build/ssh-key",
            "target/debug/.fingerprint/curve25519-dalek-*",
            "target/debug/.fingerprint/ed25519-*",
            "target/debug/.fingerprint/ssh-key-*",
        ])

art_paths = set()
for pat in file_pats:
    for p in glob.glob(pat):
        if os.path.isfile(p):
            art_paths.add(p)

for dir_pat in dir_pats:
    for d in glob.glob(dir_pat):
        for dp, _, fns in os.walk(d):
            for fn in fns:
                full = os.path.join(dp, fn)
                if os.path.isfile(full):
                    art_paths.add(full)

for rel in sorted(art_paths):
    st = os.stat(rel)
    lines.append(f"ART\t-\t{st.st_mtime_ns}\t{rel}\n")

os.makedirs(os.path.dirname(manifest), exist_ok=True)
tmp = manifest + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    f.writelines(lines)
os.replace(tmp, manifest)
print(
    f"ci-ws-cache: recorded manifest for {sum(1 for l in lines if l.startswith('SRC'))} source file(s) "
    f"and {sum(1 for l in lines if l.startswith('ART'))} workspace artifact(s)"
)
PY
}

case "$cmd" in
  bins-key)
    shift
    bins_key "$@"
    ;;
  prepare-cache)
    shift
    prepare_cache "$@"
    ;;
  restore-mtimes)
    shift
    restore_mtimes "$@"
    ;;
  save-manifest)
    shift
    save_manifest "$@"
    ;;
  *)
    echo "usage: scripts/ci-ws-cache.sh bins-key <prefix> [--cred|--unit-linux]|prepare-cache <prefix> [--vci-git|--unit-linux]|restore-mtimes [--vci-git|--unit-linux]|save-manifest [--with-cred-crypto|--vci-git|--unit-linux]" >&2
    exit 2
    ;;
esac
