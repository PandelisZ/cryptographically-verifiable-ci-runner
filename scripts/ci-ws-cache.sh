#!/usr/bin/env bash
# Manage a lean single-generation debug workspace-crate cache (content-hashed
# mtime restoration) for store-cli* and store-stock-git* jobs so unchanged
# workspace crates stay Fresh across commits and actions/checkout.
#
# Usage:
#   scripts/ci-ws-cache.sh rustup-check-prefetch
#   scripts/ci-ws-cache.sh rustup-minimal
#   scripts/ci-ws-cache.sh bins-key <prefix> [--cred|--cred-libsql|--cred-harnesses|--store-backends-harness|--unit-linux|--libsql|--sqlite-postgres|--pg-initdb|--vci-git-main|--vci-git-conformance|--vci-git-rewrite|--vci-git-lazy]
#   scripts/ci-ws-cache.sh prepare-cache <prefix> [--vci-git|--unit-linux|--libsql|--sqlite-postgres] [--deps-prefix <deps-prefix>] [--toolchain-target <target>]
#   scripts/ci-ws-cache.sh clean-ws [--vci-git|--unit-linux|--libsql|--sqlite-postgres]
#   scripts/ci-ws-cache.sh prune-deps [--vci-git|--unit-linux|--libsql|--sqlite-postgres]
#   scripts/ci-ws-cache.sh restore-mtimes [--vci-git|--unit-linux|--libsql|--sqlite-postgres]
#   scripts/ci-ws-cache.sh bump-preserved
#   scripts/ci-ws-cache.sh prune-ws [--unit-linux|--vci-git]
#   scripts/ci-ws-cache.sh save-manifest [--with-cred-crypto|--vci-git|--unit-linux|--libsql|--sqlite-postgres]
set -euo pipefail

cmd=${1:-}
MANIFEST="target/debug/.vci-ci-src-manifest.tsv"
PRESERVED_NON_GO="target/.vci-preserved-non-go"
RUSTUP_CHECK_BASE="${RUNNER_TEMP:-/tmp}/vci-rustup-check"

rustup_check_prefetch() {
  if ! command -v rustup >/dev/null 2>&1; then
    return 0
  fi
  if [ -f "${RUSTUP_CHECK_BASE}.done" ] || [ -f "${RUSTUP_CHECK_BASE}.pending" ]; then
    return 0
  fi
  rm -f "${RUSTUP_CHECK_BASE}.out" "${RUSTUP_CHECK_BASE}.tmp" "${RUSTUP_CHECK_BASE}.done"
  : >"${RUSTUP_CHECK_BASE}.pending"
  nohup bash -c '
    out=$(rustup check --no-self-update 2>/dev/null || true)
    printf "%s\n" "$out" >"$1.tmp"
    mv -f "$1.tmp" "$1.out"
    : >"$1.done"
    rm -f "$1.pending"
  ' _ "$RUSTUP_CHECK_BASE" </dev/null >/dev/null 2>&1 &
  disown || true
}

rustup_minimal() {
  if ! command -v rustup >/dev/null 2>&1; then
    return 0
  fi
  local out line triple target rhome
  if [ -n "${RUSTUP_HOME:-}" ]; then
    rhome="$RUSTUP_HOME"
  elif [ -d "${HOME:-}/.rustup" ]; then
    rhome="$HOME/.rustup"
  else
    rhome=$(rustup show home)
  fi
  if [ -f "${RUSTUP_CHECK_BASE}.pending" ] && [ ! -f "${RUSTUP_CHECK_BASE}.done" ]; then
    local i
    for i in $(seq 1 250); do
      if [ -f "${RUSTUP_CHECK_BASE}.done" ] || [ ! -f "${RUSTUP_CHECK_BASE}.pending" ]; then
        break
      fi
      sleep 0.02
    done
  fi
  if [ -f "${RUSTUP_CHECK_BASE}.done" ] && [ -f "${RUSTUP_CHECK_BASE}.out" ]; then
    out=$(cat "${RUSTUP_CHECK_BASE}.out")
    rm -f "${RUSTUP_CHECK_BASE}.out" "${RUSTUP_CHECK_BASE}.done" "${RUSTUP_CHECK_BASE}.pending"
  else
    out=$(rustup check --no-self-update 2>/dev/null || true)
  fi
  # Minimal profile only matters if a deps-cache miss invokes dtolnay/rust-toolchain;
  # apply it asynchronously after rustup check finishes so settings.toml is never contended.
  nohup bash -c 'rustup set profile minimal >/dev/null 2>&1 || true' </dev/null >/dev/null 2>&1 &
  disown || true
  line=$(printf '%s\n' "$out" | grep '^stable-' | head -n1 || true)
  triple=""
  target=""
  if printf '%s\n' "$line" | grep -qi 'update available'; then
    triple=${line%% *}
    target=$(printf '%s\n' "$line" | sed -n 's/.*-> *\([0-9][0-9.]*\) (\([0-9a-f]\{7,\}\).*/\1-\2/p')
    if [ -n "$triple" ] && [ -n "$target" ]; then
      echo "rustup_home=$rhome"
      echo "triple=$triple"
      echo "target=$target"
      echo "rustup_cache_key=rustup-stable-minimal-${RUNNER_OS:-Linux}-${RUNNER_ARCH:-X64}-${target}"
      local trash_dir="$rhome/tmp/.vci-old-tc-$$"
      mkdir -p "$trash_dir"
      if [ -e "$rhome/toolchains/$triple" ]; then
        mv "$rhome/toolchains/$triple" "$trash_dir/toolchain" 2>/dev/null || rm -rf "$rhome/toolchains/$triple"
      fi
      if [ -e "$rhome/update-hashes/$triple" ]; then
        mv "$rhome/update-hashes/$triple" "$trash_dir/hash" 2>/dev/null || rm -rf "$rhome/update-hashes/$triple"
      fi
      nohup bash -c 'nice -n 19 ionice -c 3 rm -rf "$1" >/dev/null 2>&1 || true' _ "$trash_dir" </dev/null >/dev/null 2>&1 &
      return 0
    else
      rustup component remove --toolchain stable clippy rustfmt 2>/dev/null || true
    fi
  elif printf '%s\n' "$line" | grep -qi 'up to date'; then
    triple=${line%% *}
    target=$(printf '%s\n' "$line" | sed -n 's/.*: *\([0-9][0-9.]*\) (\([0-9a-f]\{7,\}\).*/\1-\2/p')
  else
    rustup component remove --toolchain stable clippy rustfmt 2>/dev/null || true
  fi
  if [ -z "$triple" ]; then
    triple=$(rustup show active-toolchain 2>/dev/null | awk '{print $1}' || true)
  fi
  if [ -z "$target" ]; then
    target=$(rustc -V 2>/dev/null | sed -n 's/^rustc \([0-9][0-9.]*\) (\([0-9a-f]\{7,\}\).*/\1-\2/p' || true)
  fi
  echo "rustup_home=$rhome"
  echo "triple=$triple"
  echo "target=$target"
  echo "rustup_cache_key="
}

bins_key() {
  local prefix=${1:-}
  if [ -z "$prefix" ]; then
    echo "usage: scripts/ci-ws-cache.sh bins-key <prefix> [--cred|--cred-libsql|--cred-harnesses|--store-backends-harness|--unit-linux|--libsql|--sqlite-postgres|--pg-initdb|--vci-git-main|--vci-git-conformance|--vci-git-rewrite|--vci-git-lazy] [--harness-prefix <prefix>]" >&2
    exit 2
  fi
  shift

  local mode="store-cli"
  local harness_prefix=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --cred) mode="cred"; shift ;;
      --cred-libsql) mode="cred-libsql"; shift ;;
      --cred-harnesses) mode="cred-harnesses"; shift ;;
      --store-backends-harness) mode="store-backends-harness"; shift ;;
      --unit-linux) mode="unit-linux"; shift ;;
      --libsql) mode="libsql"; shift ;;
      --sqlite-postgres) mode="sqlite-postgres"; shift ;;
      --pg-initdb) mode="pg-initdb"; shift ;;
      --vci-git-main) mode="vci-git-main"; shift ;;
      --vci-git-conformance) mode="vci-git-conformance"; shift ;;
      --vci-git-rewrite) mode="vci-git-rewrite"; shift ;;
      --vci-git-lazy) mode="vci-git-lazy"; shift ;;
      --harness-prefix)
        harness_prefix=${2:-}
        if [ -z "$harness_prefix" ]; then
          echo "ci-ws-cache: --harness-prefix requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      *)
        echo "ci-ws-cache: unknown bins-key option: $1" >&2
        exit 2
        ;;
    esac
  done

  python3 - "$prefix" "$mode" "$harness_prefix" <<'PY'
import hashlib, os, re, subprocess, sys

prefix = sys.argv[1]
mode = sys.argv[2]
harness_prefix = sys.argv[3]

def git_files(paths):
    existing = [p for p in paths if os.path.exists(p)]
    if not existing:
        return []
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *existing]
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

def add_crate_sources(paths, crates):
    for crate in crates:
        base = os.path.join("crates", crate)
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join(base, rel)
            if os.path.exists(cand):
                paths.append(cand)

def inputs_for_mode(m):
    if m == "unit-linux":
        paths = [
            "Cargo.toml",
            "Cargo.lock",
            "js/vitest-plugin/src/node-test/list.js",
        ]
        add_crate_sources(paths, ("vci-core", "vci-adapter"))
        return git_files(paths)
    if m in ("libsql", "cred-libsql", "cred-harnesses", "store-backends-harness"):
        paths = ["Cargo.toml", "Cargo.lock"]
        crates = (
            "vci-core",
            "vci-store",
            "vci-store-sqlite",
            "vci-telemetry",
            "vci-attest",
            "vci-store-libsql",
        )
        if m == "store-backends-harness":
            crates = (*crates, "vci-store-postgres")
        add_crate_sources(paths, crates)
        if os.path.exists("crates/vci-attest/tests/fixtures"):
            paths.append("crates/vci-attest/tests/fixtures")
        if m == "cred-libsql":
            paths.append("crates/vci-store-libsql/tests/libsql.rs")
            if os.path.exists("crates/vci-store-libsql/tests/common"):
                paths.append("crates/vci-store-libsql/tests/common")
        elif m == "cred-harnesses":
            paths.extend([
                "crates/vci-cli/Cargo.toml",
                "crates/vci-cli/tests/store_credential.rs",
                "crates/vci-cli/tests/store_select.rs",
                "crates/vci-store-libsql/tests/libsql.rs",
            ])
            if os.path.exists("crates/vci-cli/tests/common"):
                paths.append("crates/vci-cli/tests/common")
            if os.path.exists("crates/vci-store-libsql/tests/common"):
                paths.append("crates/vci-store-libsql/tests/common")
        elif m == "store-backends-harness":
            paths.extend([
                "crates/vci-cli/Cargo.toml",
                "crates/vci-cli/tests/store_backends.rs",
            ])
            if os.path.exists("crates/vci-cli/tests/common"):
                paths.append("crates/vci-cli/tests/common")
        elif os.path.exists("crates/vci-store-libsql/tests"):
            paths.append("crates/vci-store-libsql/tests")
        return git_files(paths)
    if m == "sqlite-postgres":
        paths = ["Cargo.toml", "Cargo.lock"]
        add_crate_sources(
            paths,
            ("vci-core", "vci-store", "vci-store-sqlite", "vci-store-postgres"),
        )
        for crate in ("vci-store", "vci-store-sqlite", "vci-store-postgres"):
            tdir = os.path.join("crates", crate, "tests")
            if os.path.exists(tdir):
                paths.append(tdir)
        return git_files(paths)
    if m == "pg-initdb":
        paths = ["Cargo.toml", "Cargo.lock"]
        add_crate_sources(
            paths,
            ("vci-core", "vci-store", "vci-store-postgres"),
        )
        if os.path.exists("crates/vci-store-postgres/tests/common"):
            paths.append("crates/vci-store-postgres/tests/common")
        paths.extend([
            "crates/vci-store-postgres/tests/testkit.rs",
            "crates/vci-store-postgres/tests/conformance.rs",
        ])
        return git_files(paths)
    if m in ("vci-git-main", "vci-git-conformance", "vci-git-rewrite", "vci-git-lazy"):
        paths = ["Cargo.toml", "Cargo.lock"]
        add_crate_sources(paths, ("vci-core", "vci-store", "vci-git"))
        if os.path.exists("crates/vci-git/tests/common"):
            paths.append("crates/vci-git/tests/common")
        conformance_tests = [
            "crates/vci-git/tests/conformance.rs",
            "crates/vci-git/tests/store_trait.rs",
            "crates/vci-git/tests/store_gix_and_coalesce.rs",
            "crates/vci-git/tests/ro_scope_diverged_prune_opt.rs",
            "crates/vci-git/tests/store_opt2_regressions.rs",
            "crates/vci-git/tests/live_row_prune_pool_and_push_opt.rs",
            "crates/vci-git/tests/shm_pool_fetched_prune_and_direct_ops.rs",
            "crates/vci-git/tests/single_tx_wal_skip.rs",
            "crates/vci-git/tests/commondir_statx_push_batch.rs",
            "crates/vci-git/tests/store_crash_safety.rs",
            "crates/vci-git/tests/store_deletion_records.rs",
            "crates/vci-git/tests/store_deletion_records_unpublished.rs",
            "crates/vci-git/tests/measure_run_state.rs",
        ]
        rewrite_tests = [
            "crates/vci-git/tests/store_rewrite_killed.rs",
            "crates/vci-git/tests/store_rewrite_stale_cache.rs",
            "crates/vci-git/tests/store_ref_damage.rs",
            "crates/vci-git/tests/store_history_rewrite.rs",
            "crates/vci-git/tests/store_robustness.rs",
            "crates/vci-git/tests/store.rs",
            "crates/vci-git/tests/store_worktrees.rs",
            "crates/vci-git/tests/hydrate_null_lm_prune_opt.rs",
            "crates/vci-git/tests/diverged_merge_opt.rs",
            "crates/vci-git/tests/prune_batch_and_push_io.rs",
        ]
        lazy_tests = [
            "crates/vci-git/tests/store_lazy.rs",
            "crates/vci-git/tests/store_drop_cost.rs",
            "crates/vci-git/tests/repo.rs",
            "crates/vci-git/tests/store_objects.rs",
            "crates/vci-git/tests/post_prune_serialize_precheck.rs",
        ]
        split_tests = set(conformance_tests) | set(rewrite_tests) | set(lazy_tests)
        if m == "vci-git-conformance":
            paths.extend(conformance_tests)
            return git_files(paths)
        if m == "vci-git-lazy":
            paths.extend(lazy_tests)
            return git_files(paths)
        if m == "vci-git-rewrite":
            paths.extend(rewrite_tests)
            return git_files(paths)
        paths.append("crates/vci-git/tests")
        return [f for f in git_files(paths) if f not in split_tests]

    # Store CLI tests (store_backends, store_credential, store_select, libsql)
    # exclusively exercise adapter = "go" on fixtures/go-abcd and never run
    # `vci init` (examples/) or non-Go adapters. Hash every workspace crate
    # manifest/build.rs/src fail-closed (including cache_util.rs whenever it
    # exists) while excluding only non-Go adapter modules unreachable from
    # GoAdapter (all of which remain compiled and tested by unit-linux and
    # otel-build). Exclude pytest.rs / vitest.rs fail-closed only once
    # crates/vci-adapter/src/golang/ has zero references to them.
    paths = [
        "Cargo.toml",
        "Cargo.lock",
    ]
    add_crate_sources(paths, sorted(os.listdir("crates")))

    if m == "cred":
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

    def golang_references_module(mod_name):
        go_files = git_files(["crates/vci-adapter/src/golang"])
        if not go_files:
            # Fail closed if golang sources cannot be inspected.
            return True
        pat = re.compile(rf"\b{re.escape(mod_name)}\b", re.IGNORECASE)
        for rel in go_files:
            if pat.search(read_bytes(rel).decode("utf-8", errors="replace")):
                return True
        return False

    if not golang_references_module("pytest"):
        excluded_exact.add("crates/vci-adapter/src/pytest.rs")
    if not golang_references_module("vitest"):
        excluded_exact.add("crates/vci-adapter/src/vitest.rs")

    excluded_prefixes = (
        "crates/vci-adapter/src/cargo/",
        "crates/vci-adapter/src/nodetest/",
    )
    return [
        f
        for f in git_files(paths)
        if f not in excluded_exact and not f.startswith(excluded_prefixes)
    ]

src_hash = hash_files(inputs_for_mode(mode))

runner_os = os.environ.get("RUNNER_OS", "Linux")
runner_arch = os.environ.get("RUNNER_ARCH", "X64")
print(f"key={prefix}-{runner_os}-{runner_arch}-{env_hash}-{src_hash}")
if harness_prefix:
    if mode == "store-cli":
        h_hash = hash_files(inputs_for_mode("store-backends-harness"))
        print(f"harness_key={harness_prefix}-{runner_os}-{runner_arch}-{env_hash}-{h_hash}")
    elif mode == "cred":
        h_hash = hash_files(inputs_for_mode("cred-harnesses"))
        print(f"harnesses_key={harness_prefix}-{runner_os}-{runner_arch}-{env_hash}-{h_hash}")
PY
}

clean_ws_mode() {
  local mode=$1
  # Remove any stale workspace artifacts restored by Swatinem/rust-cache or a
  # fallback deps cache so the workspace cache overlay restores a single clean
  # generation without old-hash leftovers.
  if [ "$mode" = "vci-git" ]; then
    rm -rf \
      target/debug/.vci-ci-git-* \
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
      target/debug/deps/commondir_statx_push_batch-* \
      target/debug/deps/diverged_merge_opt-* \
      target/debug/deps/hydrate_null_lm_prune_opt-* \
      target/debug/deps/live_row_prune_pool_and_push_opt-* \
      target/debug/deps/memo_probe_deferred_prune_opt-* \
      target/debug/deps/post_prune_serialize_precheck-* \
      target/debug/deps/prune_batch_and_push_io-* \
      target/debug/deps/ro_scope_diverged_prune_opt-* \
      target/debug/deps/shm_pool_fetched_prune_and_direct_ops-* \
      target/debug/deps/single_tx_wal_skip-* \
      target/debug/.fingerprint/vci-core-* \
      target/debug/.fingerprint/vci-store-* \
      target/debug/.fingerprint/vci-git-* \
      target/debug/incremental \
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
  elif [ "$mode" = "libsql" ]; then
    rm -rf \
      target/debug/.vci-ci-libsql-* \
      target/debug/build/vci-* \
      target/debug/deps/libvci_* \
      target/debug/deps/vci_* \
      target/debug/deps/libsql-* \
      target/debug/deps/conformance-* \
      target/debug/deps/format3-* \
      target/debug/.fingerprint/vci-* \
      target/debug/incremental \
      "$MANIFEST"
  elif [ "$mode" = "sqlite-postgres" ]; then
    rm -rf \
      target/debug/.vci-ci-sqlite-pg \
      target/debug/.vci-ci-pg-initdb \
      target/debug/build/vci-* \
      target/debug/deps/libvci_* \
      target/debug/deps/vci_* \
      target/debug/deps/conformance-* \
      target/debug/deps/credential-* \
      target/debug/deps/keys-* \
      target/debug/deps/pg-* \
      target/debug/deps/records-* \
      target/debug/deps/select-* \
      target/debug/deps/sqlite-* \
      target/debug/deps/testkit-* \
      target/debug/deps/token_command-* \
      target/debug/.fingerprint/vci-* \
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
      target/debug/deps/workflow_key-* \
      target/debug/deps/libsql-* \
      target/debug/.fingerprint/vci-* \
      target/debug/incremental \
      "$MANIFEST"
  fi
}

parse_mode_arg() {
  case "${1:-}" in
    --vci-git) echo "vci-git" ;;
    --unit-linux) echo "unit-linux" ;;
    --libsql) echo "libsql" ;;
    --sqlite-postgres) echo "sqlite-postgres" ;;
    *) echo "all" ;;
  esac
}

clean_ws() {
  clean_ws_mode "$(parse_mode_arg "${1:-}")"
}

prune_deps() {
  # Strip workspace crates, test binaries, incremental state, intermediate C
  # object files (lib*.a stays intact), and unpacked registry/src before saving
  # the immutable third-party dependency cache.
  clean_ws_mode "$(parse_mode_arg "${1:-}")"
  if [ -d target/debug/build ]; then
    find target/debug/build -path '*/out/*' \( -name '*.o' -o -name '*.obj' \) -delete 2>/dev/null || true
  fi
  rm -rf "${CARGO_HOME:-$HOME/.cargo}/registry/src"
}

prepare_cache() {
  local prefix=${1:-}
  if [ -z "$prefix" ]; then
    echo "usage: scripts/ci-ws-cache.sh prepare-cache <prefix> [--vci-git|--unit-linux|--libsql|--sqlite-postgres] [--deps-prefix <deps-prefix>]" >&2
    exit 2
  fi
  shift

  local mode="all"
  local deps_prefix=""
  local toolchain_target=""
  local fallback_prefix=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --vci-git) mode="vci-git"; shift ;;
      --unit-linux) mode="unit-linux"; shift ;;
      --libsql) mode="libsql"; shift ;;
      --sqlite-postgres) mode="sqlite-postgres"; shift ;;
      --deps-prefix)
        deps_prefix=${2:-}
        if [ -z "$deps_prefix" ]; then
          echo "ci-ws-cache: --deps-prefix requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      --toolchain-target)
        toolchain_target=${2:-}
        if [ -z "$toolchain_target" ]; then
          echo "ci-ws-cache: --toolchain-target requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      --fallback-prefix)
        fallback_prefix=${2:-}
        if [ -z "$fallback_prefix" ]; then
          echo "ci-ws-cache: --fallback-prefix requires a value" >&2
          exit 2
        fi
        shift 2
        ;;
      *)
        echo "usage: scripts/ci-ws-cache.sh prepare-cache <prefix> [--vci-git|--unit-linux|--libsql|--sqlite-postgres] [--deps-prefix <deps-prefix>] [--toolchain-target <target>] [--fallback-prefix <prefix>]" >&2
        exit 2
        ;;
    esac
  done

  # When --deps-prefix is omitted, prepare-cache runs after Swatinem/rust-cache
  # and must clean stale workspace artifacts before ws-cache restore. When
  # --deps-prefix is provided, prepare-cache runs BEFORE direct deps-cache
  # restore, and clean-ws runs only on a fallback deps-cache miss.
  if [ -z "$deps_prefix" ]; then
    clean_ws_mode "$mode"
  fi

  python3 - "$prefix" "$mode" "$deps_prefix" "$toolchain_target" "$fallback_prefix" <<'PY'
import hashlib, os, subprocess, sys

prefix = sys.argv[1]
mode = sys.argv[2]
deps_prefix = sys.argv[3]
toolchain_target = sys.argv[4]
fallback_prefix = sys.argv[5]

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

env_h = hashlib.sha256()
if toolchain_target:
    env_h.update(toolchain_target.encode())
else:
    rustc_vv = subprocess.check_output(["rustc", "-vV"])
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
    crates = ("vci-core", "vci-store", "vci-git")
    src_paths = ["Cargo.toml", "Cargo.lock"]
    for crate in crates:
        manifest = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join("crates", crate, rel)
            if os.path.exists(cand):
                src_paths.append(cand)
    # store-stock-git-ws-bin coalesces prebuilt .vci-ci-git-main test binaries
    # with vci-{core,store,git} library artifacts and vci-git's incremental
    # cache, keyed on lib + main-test inputs (excluding the 28 split tests
    # owned by conformance/rewrite/lazy) so non-main test edits still exact-hit.
    split_tests = {
        "crates/vci-git/tests/conformance.rs",
        "crates/vci-git/tests/store_trait.rs",
        "crates/vci-git/tests/store_gix_and_coalesce.rs",
        "crates/vci-git/tests/ro_scope_diverged_prune_opt.rs",
        "crates/vci-git/tests/store_opt2_regressions.rs",
        "crates/vci-git/tests/live_row_prune_pool_and_push_opt.rs",
        "crates/vci-git/tests/shm_pool_fetched_prune_and_direct_ops.rs",
        "crates/vci-git/tests/single_tx_wal_skip.rs",
        "crates/vci-git/tests/commondir_statx_push_batch.rs",
        "crates/vci-git/tests/store_crash_safety.rs",
        "crates/vci-git/tests/store_deletion_records.rs",
        "crates/vci-git/tests/store_deletion_records_unpublished.rs",
        "crates/vci-git/tests/measure_run_state.rs",
        "crates/vci-git/tests/store_rewrite_killed.rs",
        "crates/vci-git/tests/store_rewrite_stale_cache.rs",
        "crates/vci-git/tests/store_ref_damage.rs",
        "crates/vci-git/tests/store_history_rewrite.rs",
        "crates/vci-git/tests/store_robustness.rs",
        "crates/vci-git/tests/store.rs",
        "crates/vci-git/tests/store_worktrees.rs",
        "crates/vci-git/tests/hydrate_null_lm_prune_opt.rs",
        "crates/vci-git/tests/diverged_merge_opt.rs",
        "crates/vci-git/tests/prune_batch_and_push_io.rs",
        "crates/vci-git/tests/store_lazy.rs",
        "crates/vci-git/tests/store_drop_cost.rs",
        "crates/vci-git/tests/repo.rs",
        "crates/vci-git/tests/store_objects.rs",
        "crates/vci-git/tests/post_prune_serialize_precheck.rs",
    }
    if os.path.exists("crates/vci-git/tests"):
        src_paths.append("crates/vci-git/tests")
    src_inputs = [f for f in git_files(src_paths) if f not in split_tests]
elif mode == "unit-linux":
    crates = ("vci-core", "vci-adapter")
    for crate in crates:
        manifest = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    # unit-linux-ws-bin coalesces prebuilt .vci-ci-unit-{adapter,core} binaries
    # with vci-core artifacts and vci-adapter's incremental query cache
    # (target/debug/incremental/vci_adapter-*), keyed strictly on --lib inputs
    # (excluding crates/*/tests/**) so non-lib changes exact-hit.
    unit_paths = [
        "Cargo.toml",
        "Cargo.lock",
    ]
    for crate in crates:
        base = os.path.join("crates", crate)
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join(base, rel)
            if os.path.exists(cand):
                unit_paths.append(cand)
    if os.path.exists("js/vitest-plugin/src/node-test/list.js"):
        unit_paths.append("js/vitest-plugin/src/node-test/list.js")
    src_inputs = git_files(unit_paths)
elif mode == "libsql":
    crates = ("vci-core", "vci-store", "vci-store-sqlite", "vci-telemetry", "vci-attest", "vci-store-libsql")
    for crate in crates:
        manifest = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    src_inputs = git_files(["Cargo.toml", "Cargo.lock", *(os.path.join("crates", c) for c in crates)])
elif mode == "sqlite-postgres":
    crates = ("vci-core", "vci-store", "vci-store-sqlite", "vci-store-postgres")
    for crate in crates:
        manifest = os.path.join("crates", crate, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    src_inputs = git_files(["Cargo.toml", "Cargo.lock", *(os.path.join("crates", c) for c in crates)])
else:
    for entry in sorted(os.listdir("crates")):
        manifest = os.path.join("crates", entry, "Cargo.toml")
        if os.path.isfile(manifest):
            lock_inputs.append(manifest)
    # store-cli-ws archives workspace library crates (libvci_*) plus the
    # incremental query caches for vci-git and vci-cli (vci_git-*, vci-*), so
    # key ws-cache on library + vci-cli src/build.rs inputs (skipping
    # examples-only and tests-only merges).
    src_paths = [
        "Cargo.toml",
        "Cargo.lock",
        "js/vitest-plugin/src/node-test/list.js",
    ]
    if os.path.exists("crates/vci-attest/tests/fixtures"):
        src_paths.append("crates/vci-attest/tests/fixtures")
    for entry in sorted(os.listdir("crates")):
        base = os.path.join("crates", entry)
        manifest_toml = os.path.join(base, "Cargo.toml")
        if os.path.isfile(manifest_toml):
            src_paths.append(manifest_toml)
        for rel in ("build.rs", "src"):
            cand = os.path.join(base, rel)
            if os.path.exists(cand):
                src_paths.append(cand)
    src_inputs = git_files(src_paths)
lock_hash = hash_files(lock_inputs)
src_hash = hash_files(src_inputs)

runner_os = os.environ.get("RUNNER_OS", "Linux")
runner_arch = os.environ.get("RUNNER_ARCH", "X64")
if deps_prefix:
    deps_restore_key = f"{deps_prefix}-{runner_os}-{runner_arch}-{env_hash}-"
    deps_key = f"{deps_restore_key}{lock_hash}"
    print(f"deps_key={deps_key}")
    print(f"deps_restore_key={deps_restore_key}")
if mode in ("unit-linux", "vci-git"):
    try:
        ldd_ver = subprocess.check_output(
            ["ldd", "--version"], text=True, stderr=subprocess.STDOUT
        ).splitlines()[0]
    except Exception:
        ldd_ver = ""
    libc_hash = hashlib.sha256(ldd_ver.encode()).hexdigest()[:12]
    restore_key = f"{prefix}-{runner_os}-{runner_arch}-{env_hash}-{libc_hash}-{lock_hash}-"
else:
    restore_key = f"{prefix}-{runner_os}-{env_hash}-{lock_hash}-"
key = f"{restore_key}{src_hash}"
print(f"key={key}")
print(f"restore_key={restore_key}")
if fallback_prefix:
    if mode in ("unit-linux", "vci-git") and "-ws-bin-" in fallback_prefix:
        print(
            f"fallback_restore_key={fallback_prefix}-{runner_os}-{runner_arch}-{env_hash}-{libc_hash}-{lock_hash}-"
        )
    else:
        print(f"fallback_restore_key={fallback_prefix}-{runner_os}-{env_hash}-{lock_hash}-")
PY
}

restore_mtimes() {
  local mode="all"
  case "${1:-}" in
    --vci-git) mode="vci-git" ;;
    --unit-linux) mode="unit-linux" ;;
    --libsql) mode="libsql" ;;
    --sqlite-postgres) mode="sqlite-postgres" ;;
  esac

  rm -f "$PRESERVED_NON_GO"

  if [ ! -f "$MANIFEST" ]; then
    echo "ci-ws-cache: no workspace source manifest (cold workspace build)"
    return 0
  fi

  python3 - "$MANIFEST" "$mode" "$PRESERVED_NON_GO" <<'PY'
import hashlib, os, re, subprocess, sys, time

manifest = sys.argv[1]
mode = sys.argv[2]
preserved_marker = sys.argv[3]
saved_src = {}
saved_art = {}
saved_cli_hash = None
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
        elif kind == "CLI":
            saved_cli_hash = digest

# GNU tar truncates mtimes to whole seconds; restore exact nanosecond mtimes on
# cached workspace fingerprints and artifacts so Cargo compares against the
# exact timestamps recorded during the cached build.
art_restored = 0
for rel, ns in saved_art.items():
    if os.path.isfile(rel):
        os.utime(rel, ns=(ns, ns))
        art_restored += 1

def git_files(paths):
    existing = [p for p in paths if os.path.exists(p)]
    if not existing:
        return []
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *existing]
    )
    files = sorted({p.decode() for p in out.split(b"\0") if p})
    return [f for f in files if os.path.isfile(f)]

def non_go_adapter_exclusions():
    excluded_exact = {
        "crates/vci-adapter/src/rails.rs",
        "crates/vci-adapter/src/rails_probe.rs",
        "crates/vci-adapter/src/pytest_list.rs",
    }
    go_files = git_files(["crates/vci-adapter/src/golang"])
    def golang_references_module(mod_name):
        if not go_files:
            return True
        pat = re.compile(rf"\b{re.escape(mod_name)}\b", re.IGNORECASE)
        for rel in go_files:
            with open(rel, "r", encoding="utf-8", errors="replace") as f:
                if pat.search(f.read()):
                    return True
        return False
    if not golang_references_module("pytest"):
        excluded_exact.add("crates/vci-adapter/src/pytest.rs")
    if not golang_references_module("vitest"):
        excluded_exact.add("crates/vci-adapter/src/vitest.rs")
    excluded_prefixes = (
        "crates/vci-adapter/src/cargo/",
        "crates/vci-adapter/src/nodetest/",
    )
    return excluded_exact, excluded_prefixes

if mode == "vci-git":
    git_scope = ["Cargo.toml", "Cargo.lock"]
    for crate in ("vci-core", "vci-store", "vci-git"):
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join("crates", crate, rel)
            if os.path.exists(cand):
                git_scope.append(cand)
elif mode == "unit-linux":
    git_scope = ["Cargo.toml", "Cargo.lock", "crates/vci-core"]
elif mode == "libsql":
    git_scope = [
        "Cargo.toml", "Cargo.lock",
        "crates/vci-core", "crates/vci-store", "crates/vci-store-sqlite",
        "crates/vci-telemetry", "crates/vci-attest", "crates/vci-store-libsql",
    ]
elif mode == "sqlite-postgres":
    git_scope = [
        "Cargo.toml", "Cargo.lock",
        "crates/vci-core", "crates/vci-store", "crates/vci-store-sqlite", "crates/vci-store-postgres",
    ]
else:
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
for rel in saved_src:
    if os.path.isfile(rel):
        current_files.add(rel)

current_files = sorted(
    rel for rel in current_files
    if os.path.isfile(rel) and not rel.startswith("demo/") and not rel.startswith("target/")
)

file_digest = getattr(hashlib, "file_digest", None)
def sha256_file(rel):
    with open(rel, "rb") as f:
        if file_digest is not None:
            return file_digest(f, "sha256").hexdigest()
        return hashlib.sha256(f.read()).hexdigest()

current_digests = {rel: sha256_file(rel) for rel in current_files}

# In mode == "all" (exclusively store-cli*), store-cli-bins excludes non-Go
# adapter modules unreachable from GoAdapter, so adapter-only PRs hit
# bins-cache and leave store-cli-ws older than HEAD on those modules. When no
# Go/shared vci-adapter file changed (and no adapter module was added or
# deleted), keep those non-Go adapter files at their cached mtime so Cargo
# treats the 110k-line libvci_adapter rlib as Fresh instead of recompiling it
# on every subsequent vci-git/vci-store PR (even if an earlier vci-cli-only PR
# hit ws-cache and left saved_cli_hash older than HEAD). When vci-cli changed
# since the saved manifest, record the preserved paths in preserved_marker so
# the compile step can bump them and retry fail-closed if rustc reports an ABI
# mismatch against libvci_adapter.rlib.
preserve_non_go = False
cli_unchanged = True
excluded_exact = set()
excluded_prefixes = ()
if mode == "all":
    excluded_exact, excluded_prefixes = non_go_adapter_exclusions()
    def is_excluded_non_go(rel):
        return rel in excluded_exact or rel.startswith(excluded_prefixes)

    adapter_ok = True
    for rel in current_files:
        if not rel.startswith("crates/vci-adapter/"):
            continue
        prev = saved_src.get(rel)
        if prev is None:
            adapter_ok = False
            break
        if not is_excluded_non_go(rel) and prev[0] != current_digests[rel]:
            adapter_ok = False
            break
    if adapter_ok:
        for rel in saved_src:
            if rel.startswith("crates/vci-adapter/") and not os.path.exists(rel):
                adapter_ok = False
                break
    if adapter_ok:
        preserve_non_go = True
        cli_files = git_files(["crates/vci-cli/Cargo.toml", "crates/vci-cli/build.rs", "crates/vci-cli/src"])
        if saved_cli_hash is not None:
            h = hashlib.sha256()
            for rel in cli_files:
                h.update(rel.encode())
                h.update(b"\0")
                with open(rel, "rb") as f:
                    h.update(f.read())
                h.update(b"\0")
            cli_unchanged = (h.hexdigest() == saved_cli_hash)
        else:
            res = subprocess.run(
                [
                    "git", "diff", "--quiet", "HEAD^1", "--",
                    "crates/vci-cli/Cargo.toml", "crates/vci-cli/build.rs", "crates/vci-cli/src",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            cli_unchanged = (res.returncode == 0)

bump_ns = max(time.time_ns(), max_ns + 2_000_000_000)
restored = 0
preserved_files = []
changed = 0
deleted = 0

for rel in current_files:
    digest = current_digests[rel]
    prev = saved_src.get(rel)
    if prev is not None and prev[0] == digest:
        os.utime(rel, ns=(prev[1], prev[1]))
        restored += 1
    elif (
        preserve_non_go
        and prev is not None
        and (rel in excluded_exact or rel.startswith(excluded_prefixes))
    ):
        os.utime(rel, ns=(prev[1], prev[1]))
        preserved_files.append(rel)
    else:
        os.utime(rel, ns=(bump_ns, bump_ns))
        changed += 1

if preserved_files and not cli_unchanged:
    os.makedirs(os.path.dirname(preserved_marker), exist_ok=True)
    with open(preserved_marker, "w", encoding="utf-8") as f:
        for rel in preserved_files:
            f.write(rel + "\n")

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

preserved = len(preserved_files)
if preserved:
    spec = " (speculative across vci-cli change)" if not cli_unchanged else ""
    extra = f", {preserved} non-Go adapter preserved{spec}"
else:
    extra = ""
print(
    f"ci-ws-cache: restored mtimes for {restored}/{len(current_files)} source file(s) "
    f"and {art_restored} artifact(s) ({changed} changed, {deleted} deleted{extra})"
)
PY
}

bump_preserved() {
  if [ ! -s "$PRESERVED_NON_GO" ]; then
    rm -f "$PRESERVED_NON_GO"
    return 1
  fi

  python3 - "$PRESERVED_NON_GO" <<'PY'
import os, sys, time

marker = sys.argv[1]
with open(marker, "r", encoding="utf-8") as f:
    paths = [line.rstrip("\n") for line in f if line.strip()]
os.remove(marker)

existing = [p for p in paths if os.path.isfile(p)]
if not existing:
    sys.exit(1)

max_ns = max(os.stat(p).st_mtime_ns for p in existing)
bump_ns = max(time.time_ns(), max_ns + 2_000_000_000)
for p in existing:
    os.utime(p, ns=(bump_ns, bump_ns))
print(
    f"ci-ws-cache: bumped mtimes for {len(existing)} speculatively preserved non-Go adapter file(s)",
    file=sys.stderr,
)
PY
}

prune_ws() {
  local mode="all"
  case "${1:-}" in
    --unit-linux) mode="unit-linux" ;;
    --vci-git) mode="vci-git" ;;
  esac

  python3 - "$mode" <<'PY'
import glob, os, re, shutil, sys

mode = sys.argv[1]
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
    # Prune temporary/partial dep-graph or ThinLTO bitcode leftovers and any
    # unreferenced CGU .o files not present in work-products.bin (fail-closed:
    # only prune unreferenced .o files when work-products.bin matches at least
    # one existing .o filename, confirming ASCII filename encoding).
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

if mode == "vci-git":
    # store-stock-git-ws-bin-v8 drops target/debug/incremental (326 MiB raw
    # across libvci_git + vci-git --lib test crate; vci-git builds faster with
    # CARGO_INCREMENTAL=0 at opt-level=0, debug=0, codegen-units=64 while
    # cutting the cache shared by all four store-stock-git* jobs by >55%).
    inc_prefixes = ()
    max_crate_dirs = 0
    if os.path.isdir("target/debug/incremental"):
        rm_tree("target/debug/incremental")
elif mode == "unit-linux":
    inc_prefixes = ("vci_adapter",)
    max_crate_dirs = 1
else:
    inc_prefixes = ("vci_git", "vci")
    max_crate_dirs = 1

if mode == "unit-linux" and os.path.isdir("target/debug/incremental"):
    for entry in sorted(os.listdir("target/debug/incremental")):
        if not entry.startswith("vci_adapter-"):
            sub = os.path.join("target/debug/incremental", entry)
            if os.path.isdir(sub):
                rm_tree(sub)
            else:
                rm_file(sub)

for prefix in inc_prefixes:
    crate_dirs = sorted(
        d for d in glob.glob(f"target/debug/incremental/{prefix}-*")
        if os.path.isdir(d)
    )
    if len(crate_dirs) > max_crate_dirs:
        ranked = sorted(crate_dirs, key=lambda d: dir_size_and_mtime(d)[1], reverse=True)
        for stale in ranked[max_crate_dirs:]:
            rm_tree(stale)
        crate_dirs = ranked[:max_crate_dirs]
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

if mode == "vci-git":
    for crate in ("vci-core", "vci-store", "vci-git"):
        crate_dir = os.path.join("target/debug/build", crate)
        if not os.path.isdir(crate_dir):
            continue
        lib_hashes = []
        other_entries = []
        for entry in sorted(os.listdir(crate_dir)):
            sub = os.path.join(crate_dir, entry)
            out_dir = os.path.join(sub, "out")
            if os.path.isdir(out_dir) and glob.glob(os.path.join(out_dir, "libvci_*.rlib")):
                lib_hashes.append(sub)
            else:
                other_entries.append(sub)
        if lib_hashes:
            ranked = sorted(lib_hashes, key=lambda d: dir_size_and_mtime(d)[1], reverse=True)
            for stale in ranked[1:]:
                rm_tree(stale)
            # Fail-closed: only remove non-library test-target <hash> dirs
            # (left behind after staging target/debug/.vci-ci-git-main) once a
            # live libvci_*.rlib build dir is confirmed present for this crate.
            for other in other_entries:
                if os.path.isdir(other):
                    rm_tree(other)
                else:
                    rm_file(other)

    # Also prune stale multi-generation libvci_{core,store,git} artifacts and
    # stray test-harness .d files in target/debug/deps + target/debug/.fingerprint
    # (legacy layout / mixed fallback safety), keeping only the newest hash per
    # workspace library crate.
    deps_dir = "target/debug/deps"
    if os.path.isdir(deps_dir):
        crate_mtimes = {}
        for name in os.listdir(deps_dir):
            m = re.fullmatch(r"libvci_(core|store|git)-([0-9a-f]{16})\.rlib", name)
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
        for name in sorted(os.listdir(deps_dir)):
            p = os.path.join(deps_dir, name)
            if not os.path.isfile(p):
                continue
            m = re.match(r"^libvci_(core|store|git)-([0-9a-f]{16})(?:\..+)?$", name)
            if m and m.group(1) in keep_hashes and m.group(2) != keep_hashes[m.group(1)]:
                rm_file(p)
                continue
            if re.fullmatch(r"vci_git-[0-9a-f]{16}\.d", name):
                rm_file(p)
        fp_dir = "target/debug/.fingerprint"
        if keep_hashes and os.path.isdir(fp_dir):
            for crate, keep_h in sorted(keep_hashes.items()):
                fp_prefix = f"vci-{crate}-"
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
elif mode == "unit-linux":
    core_dir = "target/debug/build/vci-core"
    if os.path.isdir(core_dir):
        lib_hashes = []
        test_hashes = []
        for entry in sorted(os.listdir(core_dir)):
            sub = os.path.join(core_dir, entry)
            out_dir = os.path.join(sub, "out")
            if not os.path.isdir(out_dir):
                continue
            if glob.glob(os.path.join(out_dir, "libvci_core-*.rlib")):
                lib_hashes.append(sub)
            elif any(
                os.path.isfile(p) and os.access(p, os.X_OK)
                for p in glob.glob(os.path.join(out_dir, "vci_core-*"))
            ):
                test_hashes.append(sub)
        for group in (lib_hashes, test_hashes):
            if len(group) > 1:
                ranked = sorted(group, key=lambda d: dir_size_and_mtime(d)[1], reverse=True)
                for stale in ranked[1:]:
                    rm_tree(stale)

    # Also prune stale multi-generation vci_core artifacts in target/debug/deps
    # and target/debug/.fingerprint so unit-linux-ws-bin-v8 keeps only the
    # newest lib + unit-test hashes.
    deps_dir = "target/debug/deps"
    if os.path.isdir(deps_dir):
        lib_mtimes = {}
        test_mtimes = {}
        for name in os.listdir(deps_dir):
            p = os.path.join(deps_dir, name)
            m_lib = re.fullmatch(r"libvci_core-([0-9a-f]{16})\.rlib", name)
            if m_lib and os.path.isfile(p):
                try:
                    lib_mtimes[m_lib.group(1)] = os.lstat(p).st_mtime
                except OSError:
                    pass
                continue
            m_test = re.fullmatch(r"vci_core-([0-9a-f]{16})", name)
            if m_test and os.path.isfile(p) and os.access(p, os.X_OK):
                try:
                    test_mtimes[m_test.group(1)] = os.lstat(p).st_mtime
                except OSError:
                    pass
        keep_lib = max(lib_mtimes, key=lib_mtimes.get) if lib_mtimes else None
        keep_test = max(test_mtimes, key=test_mtimes.get) if test_mtimes else None
        if keep_lib or keep_test:
            for name in sorted(os.listdir(deps_dir)):
                p = os.path.join(deps_dir, name)
                m = re.match(r"^libvci_core-([0-9a-f]{16})(?:\..+)?$", name)
                if m and keep_lib and m.group(1) != keep_lib:
                    try:
                        st = os.lstat(p)
                        os.unlink(p)
                        removed += 1
                        bytes_freed += st.st_size
                    except OSError:
                        pass
                    continue
                m = re.match(r"^vci_core-([0-9a-f]{16})(?:\..+)?$", name)
                if m and keep_test and m.group(1) != keep_test:
                    try:
                        st = os.lstat(p)
                        os.unlink(p)
                        removed += 1
                        bytes_freed += st.st_size
                    except OSError:
                        pass
            kept_all = {h for h in (keep_lib, keep_test) if h}
            fp_dir = "target/debug/.fingerprint"
            if kept_all and os.path.isdir(fp_dir) and all(
                os.path.isdir(os.path.join(fp_dir, f"vci-core-{h}")) for h in kept_all
            ):
                for entry in sorted(os.listdir(fp_dir)):
                    m = re.fullmatch(r"vci-core-([0-9a-f]{16})", entry)
                    if m and m.group(1) not in kept_all:
                        sub = os.path.join(fp_dir, entry)
                        if os.path.isdir(sub):
                            rm_tree(sub)
else:
    for crate_dir in sorted(glob.glob("target/debug/build/vci-*")):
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

if removed:
    print(f"ci-ws-cache: pruned {removed} stale ws entry(s) ({bytes_freed / (1024 * 1024):.1f} MiB)")
if mode in ("unit-linux", "vci-git"):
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
    if mode == "unit-linux":
        print(
            "ci-ws-cache: unit-linux raw sizes: "
            f"adapter_bin={sum_glob('target/debug/.vci-ci-unit-adapter') / 1048576:.1f} MiB, "
            f"core_bin={sum_glob('target/debug/.vci-ci-unit-core') / 1048576:.1f} MiB, "
            f"core_deps={sum_glob('target/debug/deps/libvci_core*') / 1048576:.1f} MiB, "
            f"inc_adapter={sum_glob('target/debug/incremental/vci_adapter-*') / 1048576:.1f} MiB"
        )
    else:
        print(
            "ci-ws-cache: vci-git raw sizes: "
            f"main_bins={sum_glob('target/debug/.vci-ci-git-main') / 1048576:.1f} MiB, "
            f"build_core={sum_glob('target/debug/build/vci-core') / 1048576:.1f} MiB, "
            f"build_store={sum_glob('target/debug/build/vci-store') / 1048576:.1f} MiB, "
            f"build_git={sum_glob('target/debug/build/vci-git') / 1048576:.1f} MiB, "
            f"deps={sum_glob('target/debug/deps/libvci_*') / 1048576:.1f} MiB"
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
      --libsql) mode="libsql" ;;
      --sqlite-postgres) mode="sqlite-postgres" ;;
    esac
  done

  python3 - "$MANIFEST" "$with_cred_crypto" "$mode" <<'PY'
import glob, hashlib, os, re, subprocess, sys

manifest = sys.argv[1]
with_cred_crypto = sys.argv[2] == "1"
mode = sys.argv[3]
repo_root = os.path.realpath(".")

prev_src = {}
adapter_fresh = False
excluded_exact = set()
excluded_prefixes = ()
if mode == "all" and os.path.isfile(manifest):
    prev_adapter_art = {}
    with open(manifest, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\n")
            if not line:
                continue
            kind, digest, ns_str, rel = line.split("\t", 3)
            ns = int(ns_str)
            if kind == "SRC":
                prev_src[rel] = (digest, ns)
            elif kind == "ART" and (
                rel.startswith("target/debug/deps/libvci_adapter")
                or (
                    rel.startswith("target/debug/build/vci-adapter/")
                    and "/out/libvci_adapter" in rel
                )
            ):
                prev_adapter_art[rel] = ns
    if prev_adapter_art and all(
        os.path.isfile(rel) and os.stat(rel).st_mtime_ns == ns
        for rel, ns in prev_adapter_art.items()
    ):
        adapter_fresh = True
        excluded_exact = {
            "crates/vci-adapter/src/rails.rs",
            "crates/vci-adapter/src/rails_probe.rs",
            "crates/vci-adapter/src/pytest_list.rs",
        }
        go_out = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "crates/vci-adapter/src/golang"]
        ) if os.path.exists("crates/vci-adapter/src/golang") else b""
        go_files = sorted({p.decode() for p in go_out.split(b"\0") if p and os.path.isfile(p.decode())})
        def golang_references_module(mod_name):
            if not go_files:
                return True
            pat = re.compile(rf"\b{re.escape(mod_name)}\b", re.IGNORECASE)
            for rel in go_files:
                with open(rel, "r", encoding="utf-8", errors="replace") as f:
                    if pat.search(f.read()):
                        return True
            return False
        if not golang_references_module("pytest"):
            excluded_exact.add("crates/vci-adapter/src/pytest.rs")
        if not golang_references_module("vitest"):
            excluded_exact.add("crates/vci-adapter/src/vitest.rs")
        excluded_prefixes = (
            "crates/vci-adapter/src/cargo/",
            "crates/vci-adapter/src/nodetest/",
        )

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
    git_scope = ["Cargo.toml", "Cargo.lock"]
    for crate in ("vci-core", "vci-store", "vci-git"):
        for rel in ("Cargo.toml", "build.rs", "src"):
            cand = os.path.join("crates", crate, rel)
            if os.path.exists(cand):
                git_scope.append(cand)
elif mode == "unit-linux":
    git_scope = ["Cargo.toml", "Cargo.lock", "crates/vci-core"]
elif mode == "libsql":
    git_scope = [
        "Cargo.toml", "Cargo.lock",
        "crates/vci-core", "crates/vci-store", "crates/vci-store-sqlite",
        "crates/vci-telemetry", "crates/vci-attest", "crates/vci-store-libsql",
    ]
elif mode == "sqlite-postgres":
    git_scope = [
        "Cargo.toml", "Cargo.lock",
        "crates/vci-core", "crates/vci-store", "crates/vci-store-sqlite", "crates/vci-store-postgres",
    ]
else:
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

if mode == "vci-git":
    dep_files = set(
        glob.glob("target/debug/deps/libvci_core*.d")
        + glob.glob("target/debug/deps/libvci_store*.d")
        + glob.glob("target/debug/deps/libvci_git*.d")
    )
    build_dirs = (
        glob.glob("target/debug/build/vci-core")
        + glob.glob("target/debug/build/vci-store")
        + glob.glob("target/debug/build/vci-git")
    )
elif mode == "unit-linux":
    dep_files = set(
        glob.glob("target/debug/deps/libvci_core*.d")
        + glob.glob("target/debug/deps/vci_core-*.d")
    )
    build_dirs = glob.glob("target/debug/build/vci-core")
elif mode == "libsql":
    dep_files = set(
        glob.glob("target/debug/deps/libvci_*.d")
        + glob.glob("target/debug/deps/vci_*.d")
        + glob.glob("target/debug/deps/libsql-*.d")
        + glob.glob("target/debug/deps/conformance-*.d")
        + glob.glob("target/debug/deps/format3-*.d")
    )
    build_dirs = glob.glob("target/debug/build/vci-*")
elif mode == "sqlite-postgres":
    dep_files = set(
        glob.glob("target/debug/deps/libvci_*.d")
        + glob.glob("target/debug/deps/vci_*.d")
        + glob.glob("target/debug/deps/conformance-*.d")
        + glob.glob("target/debug/deps/credential-*.d")
        + glob.glob("target/debug/deps/keys-*.d")
        + glob.glob("target/debug/deps/pg-*.d")
        + glob.glob("target/debug/deps/records-*.d")
        + glob.glob("target/debug/deps/select-*.d")
        + glob.glob("target/debug/deps/sqlite-*.d")
        + glob.glob("target/debug/deps/testkit-*.d")
        + glob.glob("target/debug/deps/token_command-*.d")
    )
    build_dirs = glob.glob("target/debug/build/vci-*")
else:
    dep_files = set(glob.glob("target/debug/deps/libvci_*.d"))
    build_dirs = [
        d for d in glob.glob("target/debug/build/vci-*")
        if os.path.basename(d) != "vci-cli"
    ]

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

file_digest = getattr(hashlib, "file_digest", None)
lines = []
for rel in sorted(p for p in src_files if os.path.isfile(p)):
    st = os.stat(rel)
    with open(rel, "rb") as f:
        if file_digest is not None:
            digest = file_digest(f, "sha256").hexdigest()
        else:
            digest = hashlib.sha256(f.read()).hexdigest()
    if (
        adapter_fresh
        and rel in prev_src
        and prev_src[rel][0] != digest
        and (rel in excluded_exact or rel.startswith(excluded_prefixes))
    ):
        # libvci_adapter.rlib was not recompiled; preserve the source digest/mtime
        # it was actually built from so future vci-cli or vci-adapter/lib.rs edits
        # still detect the divergence fail-closed.
        lines.append(f"SRC\t{prev_src[rel][0]}\t{prev_src[rel][1]}\t{rel}\n")
    else:
        lines.append(f"SRC\t{digest}\t{st.st_mtime_ns}\t{rel}\n")

if mode == "all":
    cli_roots = [p for p in ("crates/vci-cli/Cargo.toml", "crates/vci-cli/build.rs", "crates/vci-cli/src") if os.path.exists(p)]
    if cli_roots:
        cli_out = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *cli_roots]
        )
        cli_files = sorted({p.decode() for p in cli_out.split(b"\0") if p and os.path.isfile(p.decode())})
        h = hashlib.sha256()
        for rel in cli_files:
            h.update(rel.encode())
            h.update(b"\0")
            with open(rel, "rb") as f:
                h.update(f.read())
            h.update(b"\0")
        lines.append(f"CLI\t{h.hexdigest()}\t0\tcrates/vci-cli\n")

if mode == "vci-git":
    file_pats = [
        "target/debug/deps/libvci_core*",
        "target/debug/deps/libvci_store*",
        "target/debug/deps/libvci_git*",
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
        "target/debug/deps/vci_core-*",
    ]
    dir_pats = [
        "target/debug/build/vci-core",
        "target/debug/.fingerprint/vci-core-*",
    ]
elif mode == "libsql":
    file_pats = [
        "target/debug/deps/libvci_*",
        "target/debug/deps/vci_*",
        "target/debug/deps/libsql-*",
        "target/debug/deps/conformance-*",
        "target/debug/deps/format3-*",
    ]
    dir_pats = [
        "target/debug/build/vci-*",
        "target/debug/.fingerprint/vci-*",
    ]
elif mode == "sqlite-postgres":
    file_pats = [
        "target/debug/deps/libvci_*",
        "target/debug/deps/vci_*",
        "target/debug/deps/conformance-*",
        "target/debug/deps/credential-*",
        "target/debug/deps/keys-*",
        "target/debug/deps/pg-*",
        "target/debug/deps/records-*",
        "target/debug/deps/select-*",
        "target/debug/deps/sqlite-*",
        "target/debug/deps/testkit-*",
        "target/debug/deps/token_command-*",
    ]
    dir_pats = [
        "target/debug/build/vci-*",
        "target/debug/.fingerprint/vci-*",
    ]
else:
    file_pats = [
        "target/debug/deps/libvci_*",
    ]
    dir_pats = [
        "target/debug/build/vci-*",
        "target/debug/.fingerprint/vci-*",
    ]
    if with_cred_crypto:
        file_pats.extend([
            "target/debug/deps/libsql-*",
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
        base = os.path.basename(d)
        if mode == "all" and (base == "vci-cli" or base.startswith("vci-cli-")):
            continue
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
  rustup-check-prefetch)
    rustup_check_prefetch
    ;;
  rustup-minimal)
    rustup_minimal
    ;;
  bins-key)
    shift
    bins_key "$@"
    ;;
  prepare-cache)
    shift
    prepare_cache "$@"
    ;;
  clean-ws)
    shift
    clean_ws "$@"
    ;;
  prune-deps)
    shift
    prune_deps "$@"
    ;;
  restore-mtimes)
    shift
    restore_mtimes "$@"
    ;;
  bump-preserved)
    shift
    bump_preserved "$@"
    ;;
  prune-ws)
    shift
    prune_ws "$@"
    ;;
  save-manifest)
    shift
    save_manifest "$@"
    ;;
  *)
    echo "usage: scripts/ci-ws-cache.sh rustup-check-prefetch|rustup-minimal|bins-key <prefix> [--cred|--cred-libsql|--cred-harnesses|--store-backends-harness|--unit-linux|--libsql|--sqlite-postgres|--pg-initdb|--vci-git-main|--vci-git-conformance|--vci-git-rewrite|--vci-git-lazy]|prepare-cache <prefix> [--vci-git|--unit-linux|--libsql|--sqlite-postgres] [--deps-prefix <deps-prefix>] [--toolchain-target <target>]|clean-ws [--vci-git|--unit-linux|--libsql|--sqlite-postgres]|prune-deps [--vci-git|--unit-linux|--libsql|--sqlite-postgres]|restore-mtimes [--vci-git|--unit-linux|--libsql|--sqlite-postgres]|bump-preserved|prune-ws [--unit-linux|--vci-git]|save-manifest [--with-cred-crypto|--vci-git|--unit-linux|--libsql|--sqlite-postgres]" >&2
    exit 2
    ;;
esac
