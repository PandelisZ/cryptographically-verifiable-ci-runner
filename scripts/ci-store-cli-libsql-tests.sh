#!/usr/bin/env bash
# Run the 20 libSQL end-to-end tests of `store_backends` (strictly disjoint
# from store-cli's 22 tests: 42 total, 0 overlap) in balanced LPT buckets
# against one shared native sqld 0.24.32 server started beside the compile.
set -euo pipefail

json="${RUNNER_TEMP:-/tmp}/store-cli-compile.json"
shared_dir="${VCI_SHARED_SQLD_DIR:-}"
sqld_dir=""
out_timeout=$(mktemp)
out_heavy=$(mktemp)
out_mid=$(mktemp)
out_fast=$(mktemp)
bucket_dir=$(mktemp -d)
sqld_pid=""
cleanup() {
  if [ -n "${sqld_pid:-}" ]; then
    kill -9 "$sqld_pid" 2>/dev/null || true
  fi
  if [ -n "${sqld_dir:-}" ]; then
    rm -rf "$sqld_dir"
  fi
  rm -rf "$bucket_dir" "$json" "$out_timeout" "$out_heavy" "$out_mid" "$out_fast"
}
trap cleanup EXIT

if [ "${VCI_PREBUILT_BINS:-0}" = "1" ] && [ -x target/debug/.vci-ci-store-backends ] && [ -x target/debug/vci ]; then
  bin="target/debug/.vci-ci-store-backends"
else
  if [ ! -s "$json" ]; then
    cargo test --locked --offline --no-run --message-format=json -p vci-cli --test store_backends >"$json"
  fi
  bin=$(grep '"reason":"compiler-artifact"' "$json" \
    | grep '"overflow_checks":true,"test":true' \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | awk 'NF && !seen[$0]++' | head -n1)
fi
test -x "$bin"
export CARGO_BIN_EXE_vci="$PWD/target/debug/vci"

# Reuse the shared sqld 0.24.32 server already started during compile/cache
# restore, falling back to starting one locally if invoked standalone.
sqld_url=""
if [ -n "$shared_dir" ] && [ -s "$shared_dir/sqld.pid" ] && [ -s "$shared_dir/sqld.url" ]; then
  cand_pid=$(cat "$shared_dir/sqld.pid")
  cand_url=$(cat "$shared_dir/sqld.url")
  if [ -n "$cand_pid" ] && kill -0 "$cand_pid" 2>/dev/null && curl -fsS "${cand_url}/health" >/dev/null 2>&1; then
    sqld_pid="$cand_pid"
    sqld_dir="$shared_dir"
    sqld_url="$cand_url"
  fi
fi

if [ -z "$sqld_url" ]; then
  sqld_dir=$(mktemp -d)
  sqld_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  sqld --db-path "$sqld_dir/data.sqld" --http-listen-addr "127.0.0.1:${sqld_port}" --no-welcome >"$sqld_dir/sqld.log" 2>&1 &
  sqld_pid=$!
  ready=0
  for _ in $(seq 1 300); do
    if curl -fsS "http://127.0.0.1:${sqld_port}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "$sqld_pid" 2>/dev/null; then
      echo "store-cli-libsql: shared sqld exited early" >&2
      cat "$sqld_dir/sqld.log" >&2 || true
      exit 1
    fi
    sleep 0.05
  done
  if [ "$ready" -ne 1 ]; then
    echo "store-cli-libsql: shared sqld did not answer /health" >&2
    cat "$sqld_dir/sqld.log" >&2 || true
    exit 1
  fi
  sqld_url="http://127.0.0.1:${sqld_port}"
fi
export VCI_TEST_LIBSQL_URL="$sqld_url"

fail=0
timeout_test="a_libsql_server_that_never_answers_fails_open_in_time"
warm_skip=""
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  # Run one short libSQL test alone first so the vci-overlaid Go stdlib
  # is compiled once into GOCACHE instead of colliding with the timeout
  # test or parallel worker pool.
  warm_skip="libsql_has_nothing_to_fetch_or_push"
  "$bin" --exact "$warm_skip" || fail=1
fi

# Partition the 20 libSQL tests in one --list pass into strictly disjoint
# LPT buckets (normal priority across all 4 buckets; fast is no longer nice'd):
# - timeout (5 tests, --test-threads=1): the sleeping fail-open timeout test
#   paired with four fast non-heavy checks (including the no-sqld token test)
# - heavy (4 tests, --test-threads=4): all 3 supersedes_and_prunes +
#   remote_reads_newer_candidates start together at t=0 (1 wave)
# - mid (5 tests, --test-threads=3): 3 runs_plans_and_explains + write-block
#   admin sqld + no-sqld error-page test (2 waves, still only 2 shared-sqld tests)
# - fast (6 tests, --test-threads=4): remaining 6 tests (3 medium + 3 fast)
#   at normal priority so fast finishes beside heavy/mid instead of trailing.
python3 - "$bin" "$bucket_dir" "$timeout_test" "$warm_skip" <<'PY'
import os, subprocess, sys

exe, bucket_dir, timeout_test, warm_skip = sys.argv[1:5]
out = subprocess.check_output([exe, "--list"], text=True)
libsql_extra = {"a_shared_input_manifest_the_store_refuses_is_not_relied_on"}
timeout_tail = {
    "a_2_8_binary_fails_open_on_a_format_3_libsql_namespace",
    "a_2_8_binary_fails_open_on_a_format_3_libsql_replica",
    "a_shared_input_manifest_the_store_refuses_is_not_relied_on",
    "a_libsql_token_anywhere_in_the_settings_is_never_printed",
}
heavy = {
    "libsql_remote_supersedes_and_prunes",
    "libsql_replica_supersedes_and_prunes",
    "libsql_supersedes_and_prunes",
    "libsql_remote_reads_newer_candidates_after_an_inputs_failure",
}
mid = {
    "a_libsql_server_that_blocks_writes_keeps_the_tests_exit_code",
    "libsql_remote_runs_plans_and_explains",
    "libsql_replica_runs_plans_and_explains",
    "libsql_runs_plans_and_explains",
    "a_libsql_error_page_the_client_cannot_read_fails_open",
}
buckets = {"timeout": [timeout_test], "heavy": [], "mid": [], "fast": []}
for line in out.splitlines():
    if not line.endswith(": test"):
        continue
    name = line[:-6]
    if "libsql" not in name and name not in libsql_extra:
        continue
    if name == timeout_test or (warm_skip and name == warm_skip):
        continue
    if name in timeout_tail:
        buckets["timeout"].append(name)
    elif name in heavy:
        buckets["heavy"].append(name)
    elif name in mid:
        buckets["mid"].append(name)
    else:
        buckets["fast"].append(name)
for key, items in buckets.items():
    with open(os.path.join(bucket_dir, key), "w", encoding="utf-8") as f:
        for item in items:
            f.write(item + "\n")
PY

mapfile -t timeout_bucket < "$bucket_dir/timeout"
mapfile -t heavy < "$bucket_dir/heavy"
mapfile -t mid < "$bucket_dir/mid"
mapfile -t fast < "$bucket_dir/fast"

"$bin" --exact "${timeout_bucket[@]}" --test-threads=1 >"$out_timeout" 2>&1 &
p_timeout=$!
p_heavy=""
if [ "${#heavy[@]}" -gt 0 ]; then
  "$bin" --exact "${heavy[@]}" --test-threads=4 >"$out_heavy" 2>&1 &
  p_heavy=$!
fi
p_mid=""
if [ "${#mid[@]}" -gt 0 ]; then
  "$bin" --exact "${mid[@]}" --test-threads=3 >"$out_mid" 2>&1 &
  p_mid=$!
fi
p_fast=""
if [ "${#fast[@]}" -gt 0 ]; then
  "$bin" --exact "${fast[@]}" --test-threads=3 >"$out_fast" 2>&1 &
  p_fast=$!
fi

wait "$p_timeout" || fail=1
cat "$out_timeout"
if [ -n "$p_heavy" ]; then
  wait "$p_heavy" || fail=1
  cat "$out_heavy"
fi
if [ -n "$p_mid" ]; then
  wait "$p_mid" || fail=1
  cat "$out_mid"
fi
if [ -n "$p_fast" ]; then
  wait "$p_fast" || fail=1
  cat "$out_fast"
fi
exit "$fail"
