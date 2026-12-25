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

target_dir=${CARGO_TARGET_DIR:-target}
prebuilt_libsql="$target_dir/debug/.vci-ci-cred-libsql"
prebuilt_cred="$target_dir/debug/.vci-ci-cred-credential"
prebuilt_select="$target_dir/debug/.vci-ci-cred-select"

libsql_bin=
cred_bin=
select_bin=

if [ "${VCI_PREBUILT_BINS:-0}" = "1" ] \
  && [ -x "$target_dir/debug/vci" ] \
  && [ -x "$prebuilt_libsql" ] \
  && [ -x "$prebuilt_cred" ] \
  && [ -x "$prebuilt_select" ]; then
  libsql_bin=$prebuilt_libsql
  cred_bin=$prebuilt_cred
  select_bin=$prebuilt_select
  echo "ci-credential-tests: using prebuilt credential test binaries"
else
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

  for bin in "${bins[@]}"; do
    name=$(basename "$bin")
    case "$name" in
      libsql-*) libsql_bin=$bin ;;
      store_credential-*) cred_bin=$bin ;;
      store_select-*) select_bin=$bin ;;
    esac
  done

  if [ -n "$libsql_bin" ]; then
    ln -f "$libsql_bin" "$prebuilt_libsql" 2>/dev/null || cp -f "$libsql_bin" "$prebuilt_libsql"
  fi
  if [ -n "$cred_bin" ]; then
    ln -f "$cred_bin" "$prebuilt_cred" 2>/dev/null || cp -f "$cred_bin" "$prebuilt_cred"
  fi
  if [ -n "$select_bin" ]; then
    ln -f "$select_bin" "$prebuilt_select" 2>/dev/null || cp -f "$select_bin" "$prebuilt_select"
  fi
fi

if [ -x "$target_dir/debug/vci" ]; then
  CARGO_BIN_EXE_vci=$(cd "$target_dir/debug" && pwd)/vci
  export CARGO_BIN_EXE_vci
fi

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

# When CI restored a GOCACHE that already holds the vci-overlaid Go stdlib for
# this checkout (VCI_GO_OVERLAY_WARM=1), skip the phase-1 serial gate and
# launch all buckets at t=0. On a cold or unverified GOCACHE, run one short
# Go-backed test alone first so the overlaid stdlib (internal/testlog + os/time
# hooks) is compiled once instead of concurrently.
warm_skip=""
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  echo "ci-credential-tests: Go overlay cache cold; running phase-1 overlay warmup"
  warm_skip="nothing_configured_is_git_meta"
  "$select_bin" "$warm_skip" --exact || fail=1
else
  echo "ci-credential-tests: Go overlay cache hit; launching credential binaries at t=0"
fi

# Partition store_select (8 tests) and store_credential (14 tests) dynamically
# via --list into strictly disjoint LPT buckets so the slowest tests
# (a_local_file_url_with_a_query_is_refused_and_never_printed in store_select,
# plus the 2 s-sleeping/multi-run tests in store_credential that otherwise sit
# alphabetically last in wave 2) start at t=0 at normal priority while the
# remaining tests run alongside at nice -n 5 without starving them.
bucket_dir=$(mktemp -d)
out_libsql=$(mktemp)
out_select_heavy=$(mktemp)
out_select_rest=$(mktemp)
out_cred_heavy=$(mktemp)
out_cred_rest=$(mktemp)
trap 'rm -rf "$bucket_dir" "$json" "$err_log" "$out_libsql" "$out_select_heavy" "$out_select_rest" "$out_cred_heavy" "$out_cred_rest"' EXIT

python3 - "$select_bin" "$cred_bin" "$bucket_dir" "$warm_skip" <<'PY'
import os, subprocess, sys

select_bin, cred_bin, bucket_dir, warm_skip = sys.argv[1:5]

def list_tests(exe):
    out = subprocess.check_output([exe, "--list"], text=True)
    return [line[:-6] for line in out.splitlines() if line.endswith(": test")]

select_heavy_set = {
    "a_local_file_url_with_a_query_is_refused_and_never_printed",
}
cred_heavy_set = {
    "the_token_command_supplies_the_token_and_nothing_else_sees_it",
    "an_environment_token_is_never_sent_to_a_url_from_vci_toml",
    "a_token_command_that_hangs_is_stopped_and_fails_open",
    "a_token_command_that_fails_fails_open_exit_nonzero",
    "a_token_command_that_fails_fails_open_two_lines",
    "a_token_command_that_fails_fails_open_wrapper",
    "a_token_command_that_fails_fails_open_pipeline",
}

buckets = {
    "select_heavy": [],
    "select_rest": [],
    "cred_heavy": [],
    "cred_rest": [],
}

for name in list_tests(select_bin):
    if warm_skip and name == warm_skip:
        continue
    if name in select_heavy_set:
        buckets["select_heavy"].append(name)
    else:
        buckets["select_rest"].append(name)

for name in list_tests(cred_bin):
    if name in cred_heavy_set:
        buckets["cred_heavy"].append(name)
    else:
        buckets["cred_rest"].append(name)

for key, items in buckets.items():
    with open(os.path.join(bucket_dir, key), "w", encoding="utf-8") as f:
        for item in items:
            f.write(item + "\n")
PY

mapfile -t select_heavy < "$bucket_dir/select_heavy"
mapfile -t select_rest < "$bucket_dir/select_rest"
mapfile -t cred_heavy < "$bucket_dir/cred_heavy"
mapfile -t cred_rest < "$bucket_dir/cred_rest"

"$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture >"$out_libsql" 2>&1 &
pid_libsql=$!

pid_select_heavy=""
if [ "${#select_heavy[@]}" -gt 0 ]; then
  "$select_bin" --exact "${select_heavy[@]}" --test-threads=1 >"$out_select_heavy" 2>&1 &
  pid_select_heavy=$!
fi

pid_cred_heavy=""
if [ "${#cred_heavy[@]}" -gt 0 ]; then
  "$cred_bin" --exact "${cred_heavy[@]}" --test-threads=3 >"$out_cred_heavy" 2>&1 &
  pid_cred_heavy=$!
fi

pid_select_rest=""
if [ "${#select_rest[@]}" -gt 0 ]; then
  nice -n 3 "$select_bin" --exact "${select_rest[@]}" --test-threads=2 >"$out_select_rest" 2>&1 &
  pid_select_rest=$!
fi

cred_rest_threads=${CARGO_TEST_CRED_REST_THREADS:-3}
pid_cred_rest=""
if [ "${#cred_rest[@]}" -gt 0 ]; then
  nice -n 1 "$cred_bin" --exact "${cred_rest[@]}" --test-threads="$cred_rest_threads" >"$out_cred_rest" 2>&1 &
  pid_cred_rest=$!
fi

wait "$pid_libsql" || fail=1
cat "$out_libsql"
if [ -n "$pid_select_heavy" ]; then
  wait "$pid_select_heavy" || fail=1
  cat "$out_select_heavy"
fi
if [ -n "$pid_select_rest" ]; then
  wait "$pid_select_rest" || fail=1
  cat "$out_select_rest"
fi
if [ -n "$pid_cred_heavy" ]; then
  wait "$pid_cred_heavy" || fail=1
  cat "$out_cred_heavy"
fi
if [ -n "$pid_cred_rest" ]; then
  wait "$pid_cred_rest" || fail=1
  cat "$out_cred_rest"
fi
exit "$fail"
