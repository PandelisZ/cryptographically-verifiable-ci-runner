#!/usr/bin/env bash
# Build the credential-job test binaries once, then run the requested group.
# The hang test waits out vci's 60 s token_command timeout, so CI runs it in
# its own job; the other credential and libSQL token tests stay together.
#
# Usage: scripts/ci-credential-tests.sh rest|hang
set -euo pipefail

mode=${1:-}
case "$mode" in
  rest|hang) ;;
  *)
    echo "usage: scripts/ci-credential-tests.sh rest|hang" >&2
    exit 2
    ;;
esac

json=$(mktemp)
trap 'rm -f "$json"' EXIT

if [ "$mode" = rest ]; then
  cargo test --locked --no-run --message-format=json \
    -p vci-store-libsql --test libsql \
    -p vci-cli --test store_credential >"$json"
else
  cargo test --locked --no-run --message-format=json \
    -p vci-cli --test store_credential >"$json"
fi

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
for bin in "${bins[@]}"; do
  name=$(basename "$bin")
  case "$name" in
    libsql-*) libsql_bin=$bin ;;
    store_credential-*) cred_bin=$bin ;;
  esac
done

if [ -z "$cred_bin" ]; then
  echo "ci-credential-tests: store_credential test binary missing" >&2
  exit 1
fi
if [ "$mode" = rest ] && [ -z "$libsql_bin" ]; then
  echo "ci-credential-tests: libsql test binary missing" >&2
  exit 1
fi

if [ "$mode" = hang ]; then
  exec "$cred_bin" a_token_command_that_hangs_is_stopped_and_fails_open --exact
fi

fail=0
"$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture &
pid_libsql=$!
"$cred_bin" --skip a_token_command_that_hangs_is_stopped_and_fails_open &
pid_cred=$!
wait "$pid_libsql" || fail=1
wait "$pid_cred" || fail=1
exit "$fail"
