#!/usr/bin/env bash
# Build the credential-job test binaries once, then run the libSQL token
# tests, store_select, the rest of store_credential, and the hanging
# token_command case together. The hang test proves the command is stopped
# after its bound (2 s in that test; the product default remains 60 s).
set -euo pipefail

json=$(mktemp)
trap 'rm -f "$json"' EXIT

cargo test --locked --no-run --message-format=json \
  -p vci-store-libsql --test libsql \
  -p vci-cli --test store_credential --test store_select >"$json"

mapfile -t bins < <(
  grep '"reason":"compiler-artifact"' "$json" | grep '"overflow_checks":true,"test":true' \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | awk 'NF && !seen[$0]++'
)

target_dir=${CARGO_TARGET_DIR:-target}
if [ -x "$target_dir/debug/vci" ]; then
  CARGO_BIN_EXE_vci=$(cd "$target_dir/debug" && pwd)/vci
  export CARGO_BIN_EXE_vci
fi

libsql_bin=
cred_bin=
select_bin=
for bin in "${bins[@]}"; do
  name=$(basename "$bin")
  case "$name" in
    libsql-*) libsql_bin=$bin ;;
    store_credential-*) cred_bin=$bin ;;
    store_select-*) select_bin=$bin ;;
  esac
done

if [ -z "$cred_bin" ]; then
  echo "ci-credential-tests: store_credential test binary missing" >&2
  exit 1
fi
if [ -z "$libsql_bin" ]; then
  echo "ci-credential-tests: libsql test binary missing" >&2
  exit 1
fi
if [ -z "$select_bin" ]; then
  echo "ci-credential-tests: store_select test binary missing" >&2
  exit 1
fi

fail=0

"$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture &
pid_libsql=$!
"$cred_bin" a_token_command_that_hangs_is_stopped_and_fails_open --exact &
pid_hang=$!

# When CI restored a GOCACHE that already holds the vci-overlaid Go stdlib for
# this checkout (VCI_GO_OVERLAY_WARM=1), skip the phase-1 serial gate and
# launch all remaining store_credential and store_select tests from t=0. On a
# cold or unverified GOCACHE, run one short Go-backed test alone first so the
# overlaid stdlib (internal/testlog + os/time hooks) is compiled once instead
# of 8+x concurrently.
select_args=(--test-threads=2)
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  echo "ci-credential-tests: Go overlay cache cold; running phase-1 overlay warmup"
  "$select_bin" nothing_configured_is_git_meta --exact || fail=1
  select_args=(--skip nothing_configured_is_git_meta --test-threads=2)
else
  echo "ci-credential-tests: Go overlay cache hit; launching full parallel pool at t=0"
fi

# Launch the 2 s sleep-containing token_command test in its own process and
# weight concurrency toward store_credential (4) over store_select (2) so
# both binaries finish together without oversubscribing 4-vCPU runners.
"$cred_bin" the_token_command_supplies_the_token_and_nothing_else_sees_it --exact &
pid_supplies=$!
"$cred_bin" \
  --skip a_token_command_that_hangs_is_stopped_and_fails_open \
  --skip the_token_command_supplies_the_token_and_nothing_else_sees_it \
  --test-threads=4 &
pid_cred=$!
"$select_bin" "${select_args[@]}" &
pid_select=$!
wait "$pid_libsql" || fail=1
wait "$pid_hang" || fail=1
wait "$pid_supplies" || fail=1
wait "$pid_cred" || fail=1
wait "$pid_select" || fail=1
exit "$fail"
