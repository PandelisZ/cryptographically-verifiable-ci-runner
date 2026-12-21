#!/usr/bin/env bash
# Build the credential-job test binaries once, then run the libSQL token
# tests, the rest of store_credential, and the 60 s hanging token_command
# case together. The hang test waits out vci's timeout, so overlapping it
# keeps that wait off the job's critical path without a second cold job.
set -euo pipefail

json=$(mktemp)
trap 'rm -f "$json"' EXIT

cargo test --locked --no-run --message-format=json \
  -p vci-store-libsql --test libsql \
  -p vci-cli --test store_credential >"$json"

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
if [ -z "$libsql_bin" ]; then
  echo "ci-credential-tests: libsql test binary missing" >&2
  exit 1
fi

fail=0
"$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture &
pid_libsql=$!
"$cred_bin" --skip a_token_command_that_hangs_is_stopped_and_fails_open &
pid_cred=$!
"$cred_bin" a_token_command_that_hangs_is_stopped_and_fails_open --exact &
pid_hang=$!
wait "$pid_libsql" || fail=1
wait "$pid_cred" || fail=1
wait "$pid_hang" || fail=1
exit "$fail"
