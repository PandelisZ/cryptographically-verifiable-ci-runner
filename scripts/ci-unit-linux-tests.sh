#!/usr/bin/env bash
# Run the prebuilt vci-adapter and vci-core unit test binaries across four
# strictly disjoint filter sets so late-alphabetical nodetest sleep/retry
# tests and golang subprocess tests start at t=0 rather than trailing behind
# cargo unit tests.
set -euo pipefail

adapter_bin="target/debug/.vci-ci-unit-adapter"
core_bin="target/debug/.vci-ci-unit-core"
test -x "$adapter_bin"
test -x "$core_bin"

out_nodetest=$(mktemp)
out_golang=$(mktemp)
out_adapter_rest=$(mktemp)
out_core=$(mktemp)
trap 'rm -f "$out_nodetest" "$out_golang" "$out_adapter_rest" "$out_core"' EXIT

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

"$adapter_bin" nodetest:: --test-threads=4 >"$out_nodetest" 2>&1 &
p_nodetest=$!
"$adapter_bin" golang:: --skip nodetest:: --test-threads=2 >"$out_golang" 2>&1 &
p_golang=$!
"$adapter_bin" --skip nodetest:: --skip golang:: --test-threads=3 >"$out_adapter_rest" 2>&1 &
p_adapter_rest=$!
"$core_bin" --test-threads=2 >"$out_core" 2>&1 &
p_core=$!

fail=0
wait "$p_core" || fail=1
cat "$out_core"
wait "$p_nodetest" || fail=1
cat "$out_nodetest"
wait "$p_golang" || fail=1
cat "$out_golang"
wait "$p_adapter_rest" || fail=1
cat "$out_adapter_rest"
exit "$fail"
