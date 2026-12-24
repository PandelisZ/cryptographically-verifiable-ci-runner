#!/usr/bin/env bash
# Build the credential-job test binaries once, then run the libSQL token
# tests, the hanging token_command case, and an LPT-ordered dynamic worker
# pool over store_credential and store_select. The hang test proves the
# command is stopped after its bound (2 s in that test; the product default
# remains 60 s).
set -euo pipefail

json=$(mktemp)
err_log=$(mktemp)
trap 'rm -f "$json" "$err_log"' EXIT

cargo_args=(
  --locked --no-run --message-format=json
  -p vci-store-libsql --test libsql
  -p vci-cli --test store_credential --test store_select
)

if [ "${VCI_CARGO_OFFLINE:-0}" = "1" ] && [ -d "${CARGO_HOME:-$HOME/.cargo}/registry/index" ]; then
  rc=0
  cargo test "${cargo_args[@]}" --offline >"$json" 2>"$err_log" || rc=$?
  cat "$err_log" >&2
  if [ "$rc" -ne 0 ]; then
    if grep -qiE "offline|no matching package named|not cached locally" "$err_log"; then
      echo "ci-credential-tests: --offline metadata missed local registry; retrying online" >&2
      cargo test "${cargo_args[@]}" >"$json"
    else
      exit "$rc"
    fi
  fi
else
  cargo test "${cargo_args[@]}" >"$json"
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

hang_test="a_token_command_that_hangs_is_stopped_and_fails_open"
"$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture &
pid_libsql=$!
"$cred_bin" "$hang_test" --exact &
pid_hang=$!

# When CI restored a GOCACHE that already holds the vci-overlaid Go stdlib for
# this checkout (VCI_GO_OVERLAY_WARM=1), skip the phase-1 serial gate and
# launch the full LPT worker pool at t=0. On a cold or unverified GOCACHE, run
# one short Go-backed test alone first so the overlaid stdlib (internal/testlog
# + os/time hooks) is compiled once instead of concurrently.
warm_skip=""
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  echo "ci-credential-tests: Go overlay cache cold; running phase-1 overlay warmup"
  warm_skip="nothing_configured_is_git_meta"
  "$select_bin" "$warm_skip" --exact || fail=1
else
  echo "ci-credential-tests: Go overlay cache hit; launching LPT worker pool at t=0"
fi

# Dynamically discover every test in store_credential and store_select so new
# tests are picked up automatically, then schedule longest-processing-time
# first across a 4-worker pool to eliminate oversubscription and idle tails.
run_one() {
  local item=$1
  local bin name out rc
  IFS=$'\t' read -r bin name <<<"$item"
  out=$(mktemp)
  rc=0
  "$bin" --exact "$name" --test-threads=1 >"$out" 2>&1 || rc=$?
  cat "$out"
  rm -f "$out"
  return "$rc"
}
export -f run_one

jobs=${CARGO_TEST_JOBS:-$(nproc 2>/dev/null || echo 4)}
python3 - "$cred_bin" "$select_bin" "$hang_test" "$warm_skip" <<'PY' \
  | xargs -0 -n1 -P "$jobs" bash -c 'run_one "$1"' _ || fail=1
import subprocess, sys

cred_bin, select_bin, hang_test, warm_skip = sys.argv[1:5]

def list_tests(exe):
    out = subprocess.check_output([exe, "--list"], text=True)
    tests = []
    for line in out.splitlines():
        if line.endswith(": test"):
            tests.append(line[:-6])
    return tests

priority = {
    "a_token_command_that_fails_fails_open_exit_empty_and_missing": 0,
    "a_token_command_that_fails_fails_open_multiline_output": 1,
    "the_token_command_supplies_the_token_and_nothing_else_sees_it": 2,
    "a_token_command_that_fails_fails_open_query_and_passphrase": 3,
    "a_local_file_url_with_a_query_is_refused_and_never_printed": 4,
    "a_token_command_that_fails_fails_open_pipeline_and_wrapper": 5,
    "an_environment_token_is_never_sent_to_a_url_from_vci_toml": 6,
    "a_password_in_vci_toml_is_refused_and_never_printed": 7,
    "the_environment_overrides_vci_toml_with_a_warning": 8,
    "the_store_url_reaches_no_test_and_no_output": 9,
    "a_url_in_vci_store_is_refused_and_never_printed": 10,
    "an_unknown_store_fails_open": 11,
    "postgres_without_a_url_fails_open": 12,
    "nothing_configured_is_git_meta": 13,
    "a_plan_that_runs_everything_never_runs_the_token_command": 99,
}

items = []
for name in list_tests(cred_bin):
    if name == hang_test:
        continue
    items.append((priority.get(name, 20), cred_bin, name))
for name in list_tests(select_bin):
    if warm_skip and name == warm_skip:
        continue
    items.append((priority.get(name, 25), select_bin, name))

items.sort(key=lambda x: (x[0], x[2]))
for _, exe, name in items:
    sys.stdout.write(f"{exe}\t{name}\0")
PY

wait "$pid_libsql" || fail=1
wait "$pid_hang" || fail=1
exit "$fail"
