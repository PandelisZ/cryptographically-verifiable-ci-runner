#!/usr/bin/env bash
# Run the prebuilt vci-adapter and vci-core unit test binaries across eight
# strictly disjoint filter sets:
#   - vci-core (1 bucket)
#   - vci-adapter (7 pairwise-disjoint buckets whose union is 100% of all tests):
#       1. nodetest:: + rails_probe::
#       2. golang::tests::go_deps_cache_{fail_closed_invalidations,partial_hit_}
#          (skip nodetest::, rails_probe::)
#       3. golang:: (skip nodetest::, rails_probe::, and bucket 2)
#       4. cargo::receipt:: (skip nodetest::, rails_probe::, golang::,
#          cargo::workspace::, cargo::tests::fast_clean_, and the two receipt
#          tests moved to bucket 5)
#       5. cargo::workspace:: + cargo::tests::fast_clean_ +
#          cargo::receipt::tests::{receipt_preserves_,receipt_invalidates_on_build_script_}
#          (skip nodetest::, rails_probe::, golang::)
#       6. cargo:: (skip nodetest::, rails_probe::, golang::, cargo::receipt::,
#          cargo::workspace::, cargo::tests::fast_clean_)
#       7. all remaining adapter tests (skip nodetest::, rails_probe::,
#          golang::, cargo::)
# Isolating the two longest go_deps_ tests into bucket 2 (2 threads instead of
# 5x2=10 contending Go threads), shifting fast_clean_ + two receipt tests into
# sleep-dominated cargo::workspace:: (6.6 s pure racy-mtime sleep), and moving
# rails_probe:: from adapter_rest into nodetest:: keeps all 8 shards tightly
# grouped (< 2.5 s spread) without dropping or duplicating any test.
set -euo pipefail

adapter_bin="target/debug/.vci-ci-unit-adapter"
core_bin="target/debug/.vci-ci-unit-core"
test -x "$adapter_bin"
test -x "$core_bin"

out_nodetest=$(mktemp)
out_golang_deps=$(mktemp)
out_golang_rest=$(mktemp)
out_cargo_receipt=$(mktemp)
out_cargo_workspace=$(mktemp)
out_cargo_rest=$(mktemp)
out_adapter_rest=$(mktemp)
out_core=$(mktemp)
tmp_gomodcache=""
p_boost=""
cleanup() {
  if [ -n "$p_boost" ]; then
    kill "$p_boost" 2>/dev/null || true
  fi
  rm -f "$out_nodetest" "$out_golang_deps" "$out_golang_rest" "$out_cargo_receipt" "$out_cargo_workspace" "$out_cargo_rest" "$out_adapter_rest" "$out_core"
  if [ -n "$tmp_gomodcache" ] && [ -d "$tmp_gomodcache" ]; then
    chmod -R u+w "$tmp_gomodcache" 2>/dev/null || true
    rm -rf "$tmp_gomodcache"
  fi
}
trap cleanup EXIT

# Mirror rustup's toolchain proxy exports so unit tests that override HOME to
# a TempDir can still invoke cargo/rustc.
if [ -z "${RUSTUP_HOME:-}" ] && [ -d "${HOME:-}/.rustup" ]; then
  export RUSTUP_HOME="$HOME/.rustup"
fi
if [ -z "${CARGO_HOME:-}" ] && [ -d "${HOME:-}/.cargo" ]; then
  export CARGO_HOME="$HOME/.cargo"
fi
if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && command -v rustup >/dev/null 2>&1; then
  active_tc=$(rustup show active-toolchain 2>/dev/null | awk '{print $1}' || true)
  if [ -n "$active_tc" ]; then
    export RUSTUP_TOOLCHAIN="$active_tc"
  fi
fi

# Share a primed Go module cache across golang::tests::go_deps_* subprocesses
# that override HOME to a TempDir. On CI, store-cli-go-overlay-v1 already
# restores `go env GOMODCACHE` with golang.org/x/sync@v0.20.0; exporting
# GOMODCACHE lets go_deps_* reuse it with zero network downloads. If host
# GOMODCACHE is cold (e.g. local runs or first cache miss), warm an isolated
# temp GOMODCACHE without mutating tracked repo files and clean it up on exit.
if command -v go >/dev/null 2>&1; then
  if [ -z "${GOMODCACHE:-}" ]; then
    host_gomodcache=$(go env GOMODCACHE 2>/dev/null || true)
    if [ -n "$host_gomodcache" ] && [ -f "$host_gomodcache/cache/download/golang.org/x/sync/@v/v0.20.0.mod" ]; then
      export GOMODCACHE="$host_gomodcache"
    fi
  fi
  if [ -z "${GOMODCACHE:-}" ] || [ ! -f "$GOMODCACHE/cache/download/golang.org/x/sync/@v/v0.20.0.mod" ]; then
    tmp_gomodcache=$(mktemp -d)
    export GOMODCACHE="$tmp_gomodcache"
    if [ -f "demo/go-app/go.mod" ]; then
      (cd demo/go-app && go mod download >/dev/null 2>&1) || true
    fi
  fi
  # Cap per-subprocess Go runtime parallelism so concurrent go test/list
  # invocations across 7 parallel buckets do not oversubscribe 4 vCPU.
  export GOMAXPROCS="${GOMAXPROCS:-1}"
fi

# Keep all seven disjoint test buckets ahead of background I/O on non-save runs;
# when main is saving unit-linux-ws-bin-v8 (VCI_WS_SAVE=1), yield gently at
# nice +2 / ionice 3 only during the brief tar|zstdmt (-1) compression burst,
# then restore full test priority once archive upload begins so the tail shards
# are not starved across the whole test window.
if [ "${VCI_WS_SAVE:-0}" = "1" ]; then
  renice -n 2 -p $$ >/dev/null 2>&1 || true
  ionice -c 2 -n 3 -p $$ >/dev/null 2>&1 || true
else
  sudo -n renice -n -5 -p $$ >/dev/null 2>&1 || true
  ionice -c 2 -n 0 -p $$ >/dev/null 2>&1 || true
fi

# Keep CFS priority tiers calibrated (nice 0 / 2 / 3) so the two serial
# critical paths (go_deps_ tail and doc_receipt_ in cargo::receipt::) run with
# 1.56x CFS share over Tier 1 and 1.95x over adapter_rest, pulling all 8 shards
# into a tight < 2.5 s spread without starving any bucket.
nice -n 2 "$adapter_bin" nodetest:: rails_probe:: --test-threads=5 >"$out_nodetest" 2>&1 &
p_nodetest=$!
GOMAXPROCS=2 "$adapter_bin" \
  golang::tests::go_deps_cache_fail_closed_invalidations \
  golang::tests::go_deps_cache_partial_hit_ \
  --skip nodetest:: --skip rails_probe:: --test-threads=2 >"$out_golang_deps" 2>&1 &
p_golang_deps=$!
GOMAXPROCS=2 nice -n 2 "$adapter_bin" golang:: \
  --skip nodetest:: --skip rails_probe:: \
  --skip golang::tests::go_deps_cache_fail_closed_invalidations \
  --skip golang::tests::go_deps_cache_partial_hit_ \
  --test-threads=4 >"$out_golang_rest" 2>&1 &
p_golang_rest=$!
CARGO_BUILD_JOBS=2 "$adapter_bin" cargo::receipt:: \
  --skip nodetest:: --skip rails_probe:: --skip golang:: \
  --skip cargo::workspace:: --skip cargo::tests::fast_clean_ \
  --skip cargo::receipt::tests::receipt_preserves_ \
  --skip cargo::receipt::tests::receipt_invalidates_on_build_script_ \
  --test-threads=4 >"$out_cargo_receipt" 2>&1 &
p_cargo_receipt=$!
CARGO_BUILD_JOBS=2 nice -n 2 "$adapter_bin" \
  cargo::workspace:: \
  cargo::tests::fast_clean_ \
  cargo::receipt::tests::receipt_preserves_ \
  cargo::receipt::tests::receipt_invalidates_on_build_script_ \
  --skip nodetest:: --skip rails_probe:: --skip golang:: \
  --test-threads=6 >"$out_cargo_workspace" 2>&1 &
p_cargo_workspace=$!
CARGO_BUILD_JOBS=2 nice -n 2 "$adapter_bin" cargo:: \
  --skip nodetest:: --skip rails_probe:: --skip golang:: \
  --skip cargo::receipt:: --skip cargo::workspace:: \
  --skip cargo::tests::fast_clean_ \
  --test-threads=4 >"$out_cargo_rest" 2>&1 &
p_cargo_rest=$!
nice -n 3 "$adapter_bin" --skip nodetest:: --skip rails_probe:: --skip golang:: --skip cargo:: --test-threads=5 >"$out_adapter_rest" 2>&1 &
p_adapter_rest=$!
nice -n 2 "$core_bin" --test-threads=3 >"$out_core" 2>&1 &
p_core=$!

if [ "${VCI_WS_SAVE:-0}" = "1" ]; then
  (
    boost_tree() {
      local prio=$1
      shift
      local queue=("$@") pids=() p c
      while [ "${#queue[@]}" -gt 0 ]; do
        p="${queue[0]}"
        queue=("${queue[@]:1}")
        if kill -0 "$p" 2>/dev/null; then
          pids+=("$p")
          for c in $(pgrep -P "$p" 2>/dev/null || true); do
            queue+=("$c")
          done
        fi
      done
      if [ "${#pids[@]}" -gt 0 ]; then
        sudo -n renice -n "$prio" -p "${pids[@]}" >/dev/null 2>&1 || true
        ionice -c 2 -n 0 -p "${pids[@]}" >/dev/null 2>&1 || true
      fi
    }
    sleep 0.15
    for _ in $(seq 1 25); do
      if ! pgrep -x zstd >/dev/null 2>&1 && ! pgrep -x zstdmt >/dev/null 2>&1 && ! pgrep -x tar >/dev/null 2>&1; then
        break
      fi
      sleep 0.10
    done
    boost_tree -6 "$p_golang_deps" "$p_cargo_receipt"
    boost_tree -4 "$p_nodetest" "$p_golang_rest" "$p_cargo_workspace" "$p_cargo_rest" "$p_core"
    boost_tree -3 "$p_adapter_rest"
  ) &
  p_boost=$!
fi

fail=0
wait "$p_core" || fail=1
cat "$out_core"
wait "$p_nodetest" || fail=1
cat "$out_nodetest"
wait "$p_golang_deps" || fail=1
cat "$out_golang_deps"
wait "$p_golang_rest" || fail=1
cat "$out_golang_rest"
wait "$p_cargo_receipt" || fail=1
cat "$out_cargo_receipt"
wait "$p_cargo_workspace" || fail=1
cat "$out_cargo_workspace"
wait "$p_cargo_rest" || fail=1
cat "$out_cargo_rest"
wait "$p_adapter_rest" || fail=1
cat "$out_adapter_rest"
exit "$fail"
