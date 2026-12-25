#!/usr/bin/env bash
# Run the 22 non-libsql end-to-end tests of `store_backends` in balanced LPT
# process groups so heavy SQLite/PostgreSQL/fail-open tests start at t=0
# without starving on 4-vCPU runners.
set -euo pipefail

json="${RUNNER_TEMP:-/tmp}/store-cli-compile.json"
out_timeout=$(mktemp)
out_sqlite_slow=$(mktemp)
out_non_pg_heavy=$(mktemp)
out_non_pg_rest=$(mktemp)
out_pg_slow=$(mktemp)
out_pg_rest=$(mktemp)
bucket_dir=$(mktemp -d)
trap 'rm -rf "$bucket_dir" "$json" "$out_timeout" "$out_sqlite_slow" "$out_non_pg_heavy" "$out_non_pg_rest" "$out_pg_slow" "$out_pg_rest"' EXIT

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

fail=0
timeout_test="a_postgres_server_that_never_answers_fails_open_in_time"
warm_skip=""
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  # Run one short Go-backed test alone first so the vci-overlaid Go stdlib
  # (internal/testlog + os/time hooks) is compiled once into GOCACHE instead
  # of colliding with the parallel pool.
  warm_skip="nothing_configured_is_git_meta_and_pushes"
  "$bin" --exact "$warm_skip" || fail=1
fi

# Partition the 22 non-libsql tests in one --list pass into strictly disjoint
# LPT buckets: give postgres_supersedes_and_prunes, sqlite_supersedes_and_prunes,
# and the timeout worker the only 3 top-priority slots on 4 vCPU, and run
# non_pg_heavy (nice +3, 3 threads), pg_rest (nice +4, 2 threads), and
# non_pg_rest (nice +6, 2 threads) below them so the solo pg_slow straggler
# never starves under 15-thread oversubscription.
python3 - "$bin" "$bucket_dir" "$timeout_test" "$warm_skip" <<'PY'
import os, subprocess, sys

exe, bucket_dir, timeout_test, warm_skip = sys.argv[1:5]
out = subprocess.check_output([exe, "--list"], text=True)
libsql_extra = {"a_shared_input_manifest_the_store_refuses_is_not_relied_on"}
timeout_tail = {"nothing_configured_is_git_meta_and_pushes"}
sqlite_slow = {"sqlite_supersedes_and_prunes"}
non_pg_heavy = {
    "a_connection_string_in_vci_store_reaches_no_test_and_no_output",
    "a_password_git_meta_ignores_is_never_printed",
    "sqlite_prunes_format_3_records_by_columns_confirmed_by_the_statement",
    "sqlite_reads_the_candidates_it_set_aside",
    "sqlite_runs_plans_and_explains",
    "sqlite_store_upgrade_begins_and_finishes",
    "unreachable_postgres_fails_open_and_keeps_its_secret",
}
pg_slow = {"postgres_supersedes_and_prunes"}
buckets = {
    "timeout": [timeout_test],
    "sqlite_slow": [],
    "non_pg_heavy": [],
    "non_pg_rest": [],
    "pg_slow": [],
    "pg_rest": [],
}
for line in out.splitlines():
    if not line.endswith(": test"):
        continue
    name = line[:-6]
    if "libsql" in name or name in libsql_extra:
        continue
    if name == timeout_test or (warm_skip and name == warm_skip):
        continue
    is_live_pg = name.startswith("postgres_")
    if name in pg_slow:
        buckets["pg_slow"].append(name)
    elif is_live_pg:
        buckets["pg_rest"].append(name)
    elif name in timeout_tail:
        buckets["timeout"].append(name)
    elif name in sqlite_slow:
        buckets["sqlite_slow"].append(name)
    elif name in non_pg_heavy:
        buckets["non_pg_heavy"].append(name)
    else:
        buckets["non_pg_rest"].append(name)
for key, items in buckets.items():
    with open(os.path.join(bucket_dir, key), "w", encoding="utf-8") as f:
        for item in items:
            f.write(item + "\n")
PY

mapfile -t timeout_bucket < "$bucket_dir/timeout"
mapfile -t sqlite_slow < "$bucket_dir/sqlite_slow"
mapfile -t non_pg_heavy < "$bucket_dir/non_pg_heavy"
mapfile -t non_pg_rest < "$bucket_dir/non_pg_rest"
mapfile -t pg_slow < "$bucket_dir/pg_slow"
mapfile -t pg_rest < "$bucket_dir/pg_rest"

"$bin" --exact "${timeout_bucket[@]}" --test-threads=1 >"$out_timeout" 2>&1 &
p_timeout=$!
p_sqlite_slow=""
if [ "${#sqlite_slow[@]}" -gt 0 ]; then
  "$bin" --exact "${sqlite_slow[@]}" --test-threads=1 >"$out_sqlite_slow" 2>&1 &
  p_sqlite_slow=$!
fi
p_non_pg_heavy=""
if [ "${#non_pg_heavy[@]}" -gt 0 ]; then
  nice -n 3 "$bin" --exact "${non_pg_heavy[@]}" --test-threads=3 >"$out_non_pg_heavy" 2>&1 &
  p_non_pg_heavy=$!
fi

p_pg_slow=""
p_pg_rest=""
if scripts/ci-bg.sh wait store-cli-services; then
  if [ "${#pg_slow[@]}" -gt 0 ]; then
    "$bin" --exact "${pg_slow[@]}" --test-threads=1 >"$out_pg_slow" 2>&1 &
    p_pg_slow=$!
  fi
  if [ "${#pg_rest[@]}" -gt 0 ]; then
    nice -n 4 "$bin" --exact "${pg_rest[@]}" --test-threads=2 >"$out_pg_rest" 2>&1 &
    p_pg_rest=$!
  fi
else
  fail=1
fi

p_non_pg_rest=""
if [ "${#non_pg_rest[@]}" -gt 0 ]; then
  nice -n 6 "$bin" --exact "${non_pg_rest[@]}" --test-threads=2 >"$out_non_pg_rest" 2>&1 &
  p_non_pg_rest=$!
fi

wait "$p_timeout" || fail=1
cat "$out_timeout"
if [ -n "$p_sqlite_slow" ]; then
  wait "$p_sqlite_slow" || fail=1
  cat "$out_sqlite_slow"
fi
if [ -n "$p_non_pg_heavy" ]; then
  wait "$p_non_pg_heavy" || fail=1
  cat "$out_non_pg_heavy"
fi
if [ -n "$p_non_pg_rest" ]; then
  wait "$p_non_pg_rest" || fail=1
  cat "$out_non_pg_rest"
fi
if [ -n "$p_pg_slow" ]; then
  wait "$p_pg_slow" || fail=1
  cat "$out_pg_slow"
fi
if [ -n "$p_pg_rest" ]; then
  wait "$p_pg_rest" || fail=1
  cat "$out_pg_rest"
fi
exit "$fail"
