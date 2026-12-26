#!/usr/bin/env bash
# Run the 20 libSQL end-to-end tests of `store_backends` (strictly disjoint
# from store-cli's 22 tests: 42 total, 0 overlap) in priority-differentiated
# LPT buckets, each server-using bucket backed by its own native sqld 0.24.32
# server so tests never serialize on sqld's single write lock or cross-pollute
# embedded-replica replication logs.
set -euo pipefail

json="${RUNNER_TEMP:-/tmp}/store-cli-compile.json"
shared_dir="${VCI_SHARED_SQLD_DIR:-}"
out_remote_super=$(mktemp)
out_replica_super=$(mktemp)
out_pool_a=$(mktemp)
out_pool_b=$(mktemp)
bucket_dir=$(mktemp -d)
sqld_pids=()
sqld_dirs=()
sqld_urls=()
cleanup() {
  local p d
  for p in "${sqld_pids[@]}"; do
    if [ -n "$p" ]; then
      kill -9 "$p" 2>/dev/null || true
    fi
  done
  for d in "${sqld_dirs[@]}"; do
    if [ -n "$d" ]; then
      rm -rf "$d"
    fi
  done
  rm -rf "$bucket_dir" "$json" "$out_remote_super" "$out_replica_super" "$out_pool_a" "$out_pool_b"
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

boost_sqld() {
  local pid=$1
  local nice_val=${2:--7}
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    sudo -n renice -n "$nice_val" -p "$pid" >/dev/null 2>&1 || true
    sudo -n ionice -c 2 -n 0 -p "$pid" >/dev/null 2>&1 || true
  fi
}

# Reuse the pre-started shared sqld 0.24.32 server as bucket 0 when healthy,
# and spawn the remaining dedicated sqld servers in parallel so each bucket has
# its own write lock and replication log (overlapping boot with --list below).
need_extra=4
if [ -n "$shared_dir" ] && [ -s "$shared_dir/sqld.pid" ] && [ -s "$shared_dir/sqld.url" ]; then
  cand_pid=$(cat "$shared_dir/sqld.pid")
  cand_url=$(cat "$shared_dir/sqld.url")
  if [ -n "$cand_pid" ] && kill -0 "$cand_pid" 2>/dev/null && curl -fsS "${cand_url}/health" >/dev/null 2>&1; then
    sqld_pids+=("$cand_pid")
    sqld_dirs+=("$shared_dir")
    sqld_urls+=("$cand_url")
    boost_sqld "$cand_pid" -14
    need_extra=3
  fi
fi

extra_start_idx=${#sqld_pids[@]}
if [ "$need_extra" -gt 0 ]; then
  mapfile -t extra_ports < <(python3 - "$need_extra" <<'PY'
import socket, sys
n = int(sys.argv[1])
socks = []
for _ in range(n):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    socks.append(s)
for s in socks:
    print(s.getsockname()[1])
for s in socks:
    s.close()
PY
  )
  for port in "${extra_ports[@]}"; do
    d=$(mktemp -d)
    sqld --db-path "$d/data.sqld" --http-listen-addr "127.0.0.1:${port}" --no-welcome >"$d/sqld.log" 2>&1 &
    p=$!
    if [ "${#sqld_pids[@]}" -eq 0 ]; then
      boost_sqld "$p" -14
    else
      boost_sqld "$p" -7
    fi
    sqld_pids+=("$p")
    sqld_dirs+=("$d")
    sqld_urls+=("http://127.0.0.1:${port}")
  done
fi

fail=0
warm_skip=""
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  # Run one short local-file libSQL test alone first so the vci-overlaid Go
  # stdlib is compiled once into GOCACHE instead of colliding with parallel
  # buckets.
  warm_skip="libsql_has_nothing_to_fetch_or_push"
  VCI_TEST_LIBSQL_URL="${sqld_urls[0]}" "$bin" --exact "$warm_skip" || fail=1
fi

# Partition the 20 libSQL tests in one --list pass into 4 strictly disjoint
# priority-differentiated LPT buckets (asserting 0 drops and 0 overlap):
# - remote_super (1 test, --test-threads=1, renice -14, sqld_0):
#   libsql_remote_supersedes_and_prunes alone on dedicated sqld_0 so the
#   heaviest 5-run remote test never contends with local supersedes_and_prunes.
# - replica_super (5 tests, --test-threads=3, renice -7, sqld_1):
#   two 0.00s vci 2.8 skips + a_libsql_server_that_never_answers_fails_open_in_time
#   (pure sleep timeout, no sqld) + libsql_replica_supersedes_and_prunes (sqld_1)
#   + libsql_supersedes_and_prunes (local file, zero sqld contention) all at t=0.
# - pool_a (6 tests, --test-threads=3, nice +2, sqld_2):
#   heavy wave-1 starts (blocks_writes [own admin sqld], remote_ci,
#   remote_reads_newer_candidates) followed by remote_runs, local_runs,
#   unreachable.
# - pool_b (8 tests, --test-threads=3, nice +2, sqld_3):
#   remaining medium/fast tests (and any newly added libSQL tests fail-closed).
python3 - "$bin" "$bucket_dir" "$warm_skip" <<'PY'
import os, subprocess, sys

exe, bucket_dir, warm_skip = sys.argv[1:4]
out = subprocess.check_output([exe, "--list"], text=True)
libsql_extra = {"a_shared_input_manifest_the_store_refuses_is_not_relied_on"}

expected = []
for line in out.splitlines():
    if not line.endswith(": test"):
        continue
    name = line[:-6]
    if "libsql" not in name and name not in libsql_extra:
        continue
    if warm_skip and name == warm_skip:
        continue
    expected.append(name)

remote_super = {
    "libsql_remote_supersedes_and_prunes",
}
replica_super = {
    "a_2_8_binary_fails_open_on_a_format_3_libsql_namespace",
    "a_2_8_binary_fails_open_on_a_format_3_libsql_replica",
    "a_libsql_server_that_never_answers_fails_open_in_time",
    "libsql_replica_supersedes_and_prunes",
    "libsql_supersedes_and_prunes",
}
pool_a = {
    "a_libsql_server_that_blocks_writes_keeps_the_tests_exit_code",
    "libsql_remote_ci_stores_only_with_push",
    "libsql_remote_reads_newer_candidates_after_an_inputs_failure",
    "libsql_remote_runs_plans_and_explains",
    "libsql_runs_plans_and_explains",
    "unreachable_libsql_fails_open_and_keeps_its_tokens",
}

buckets = {"remote_super": [], "replica_super": [], "pool_a": [], "pool_b": []}
for name in expected:
    if name in remote_super:
        buckets["remote_super"].append(name)
    elif name in replica_super:
        buckets["replica_super"].append(name)
    elif name in pool_a:
        buckets["pool_a"].append(name)
    else:
        buckets["pool_b"].append(name)

assigned = [item for items in buckets.values() for item in items]
if len(assigned) != len(expected) or len(set(assigned)) != len(expected):
    sys.exit(f"store-cli-libsql: LPT partition mismatch ({len(assigned)} vs {len(expected)})")

for key, items in buckets.items():
    with open(os.path.join(bucket_dir, key), "w", encoding="utf-8") as f:
        for item in items:
            f.write(item + "\n")
PY

# Wait for any newly launched sqld servers to answer /health (most or all are
# already healthy after python3 --list above).
for ((i = extra_start_idx; i < ${#sqld_pids[@]}; i++)); do
  p="${sqld_pids[$i]}"
  u="${sqld_urls[$i]}"
  d="${sqld_dirs[$i]}"
  ready=0
  for _ in $(seq 1 300); do
    if curl -fsS "${u}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "$p" 2>/dev/null; then
      echo "store-cli-libsql: sqld[$i] exited early" >&2
      cat "$d/sqld.log" >&2 || true
      exit 1
    fi
    sleep 0.02
  done
  if [ "$ready" -ne 1 ]; then
    echo "store-cli-libsql: sqld[$i] did not answer /health" >&2
    cat "$d/sqld.log" >&2 || true
    exit 1
  fi
done

mapfile -t remote_super < "$bucket_dir/remote_super"
mapfile -t replica_super < "$bucket_dir/replica_super"
mapfile -t pool_a < "$bucket_dir/pool_a"
mapfile -t pool_b < "$bucket_dir/pool_b"

p_remote_super=""
if [ "${#remote_super[@]}" -gt 0 ]; then
  (
    sudo -n renice -n -14 -p $$ >/dev/null 2>&1 || true
    export VCI_TEST_LIBSQL_URL="${sqld_urls[0]}"
    exec "$bin" --exact "${remote_super[@]}" --test-threads=1
  ) >"$out_remote_super" 2>&1 &
  p_remote_super=$!
fi

p_replica_super=""
if [ "${#replica_super[@]}" -gt 0 ]; then
  (
    sudo -n renice -n -7 -p $$ >/dev/null 2>&1 || true
    export VCI_TEST_LIBSQL_URL="${sqld_urls[1]}"
    exec "$bin" --exact "${replica_super[@]}" --test-threads=3
  ) >"$out_replica_super" 2>&1 &
  p_replica_super=$!
fi

p_pool_a=""
if [ "${#pool_a[@]}" -gt 0 ]; then
  VCI_TEST_LIBSQL_URL="${sqld_urls[2]}" nice -n 2 "$bin" --exact "${pool_a[@]}" --test-threads=3 >"$out_pool_a" 2>&1 &
  p_pool_a=$!
fi

p_pool_b=""
if [ "${#pool_b[@]}" -gt 0 ]; then
  VCI_TEST_LIBSQL_URL="${sqld_urls[3]}" nice -n 2 "$bin" --exact "${pool_b[@]}" --test-threads=3 >"$out_pool_b" 2>&1 &
  p_pool_b=$!
fi

for pair in \
  "$p_remote_super:$out_remote_super" \
  "$p_replica_super:$out_replica_super" \
  "$p_pool_a:$out_pool_a" \
  "$p_pool_b:$out_pool_b"; do
  p=${pair%%:*}
  f=${pair#*:}
  if [ -n "$p" ]; then
    wait "$p" || fail=1
    cat "$f"
  fi
done
exit "$fail"
