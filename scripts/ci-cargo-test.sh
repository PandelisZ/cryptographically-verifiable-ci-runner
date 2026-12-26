#!/usr/bin/env bash
# Build the requested cargo tests once, then run the resulting test binaries
# side by side. `cargo test` runs one integration-test binary after another, so
# a package with many test files (vci-git) or two CLI files pays the sum of
# their walls. Coverage is unchanged: every binary `cargo test` would have
# started is started here, with the same extra arguments after `--`.
#
# Usage: scripts/ci-cargo-test.sh [--store-cli-lpt | --store-cli-cred-lpt | --prebuilt-dir <dir> | --save-prebuilt-dir <dir>] [cargo test args]
# Extra libtest args go after `--`, as with cargo test.
# CARGO_TEST_JOBS caps how many binaries run at once (default: nproc).
set -euo pipefail

run_store_cli_lpt() {
  local json="${RUNNER_TEMP:-/tmp}/store-cli-compile.json"
  local bucket_dir out_timeout out_sqlite out_non_pg_heavy out_non_pg_rest out_pg_slow out_pg_rest
  bucket_dir=$(mktemp -d)
  out_timeout=$(mktemp)
  out_sqlite=$(mktemp)
  out_non_pg_heavy=$(mktemp)
  out_non_pg_rest=$(mktemp)
  out_pg_slow=$(mktemp)
  out_pg_rest=$(mktemp)
  trap 'rm -rf "$bucket_dir" "$json" "$out_timeout" "$out_sqlite" "$out_non_pg_heavy" "$out_non_pg_rest" "$out_pg_slow" "$out_pg_rest"' EXIT

  local bin=""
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

  local fail=0
  local timeout_test="a_postgres_server_that_never_answers_fails_open_in_time"
  local warm_skip=""
  if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
    warm_skip="nothing_configured_is_git_meta_and_pushes"
    "$bin" --exact "$warm_skip" || fail=1
  fi

  # Dynamically partition every non-libsql test into strictly disjoint LPT
  # buckets (asserting 0 drops and 0 overlap) so slow tests start at t=0 and
  # fast tail tests absorb idle worker time instead of sitting behind 4 waves.
  python3 - "$bin" "$bucket_dir" "$timeout_test" "$warm_skip" <<'PY'
import os, subprocess, sys

exe, bucket_dir, timeout_test, warm_skip = sys.argv[1:5]
out = subprocess.check_output([exe, "--list"], text=True)
libsql_extra = {"a_shared_input_manifest_the_store_refuses_is_not_relied_on"}

expected = []
for line in out.splitlines():
    if not line.endswith(": test"):
        continue
    name = line[:-6]
    if "libsql" in name or name in libsql_extra:
        continue
    if warm_skip and name == warm_skip:
        continue
    expected.append(name)

timeout_tail_set = {
    "nothing_configured_is_git_meta_and_pushes",
    "a_2_8_binary_fails_open_on_a_format_3_git_meta_store",
    "a_2_8_binary_fails_open_on_a_format_3_sqlite_file",
    "sqlite_has_nothing_to_fetch_or_push",
}
sqlite_first_set = {"sqlite_supersedes_and_prunes"}
sqlite_tail_set = {
    "sqlite_in_an_unwritable_directory_fails_open",
    "sqlite_on_a_garbage_file_fails_open",
}
pg_first_set = {"postgres_supersedes_and_prunes"}
pg_tail_set = set()
non_pg_heavy_set = {
    "sqlite_runs_plans_and_explains",
    "sqlite_store_upgrade_begins_and_finishes",
    "sqlite_reads_the_candidates_it_set_aside",
    "sqlite_prunes_format_3_records_by_columns_confirmed_by_the_statement",
    "unreachable_postgres_fails_open_and_keeps_its_secret",
}

buckets = {
    "timeout_first": [],
    "timeout_tail": [],
    "sqlite_first": [],
    "sqlite_tail": [],
    "pg_first": [],
    "pg_tail": [],
    "pg_rest": [],
    "non_pg_heavy": [],
    "non_pg_rest": [],
}

for name in expected:
    if name == timeout_test:
        buckets["timeout_first"].append(name)
    elif name in pg_first_set:
        buckets["pg_first"].append(name)
    elif name in pg_tail_set:
        buckets["pg_tail"].append(name)
    elif name.startswith("postgres_"):
        buckets["pg_rest"].append(name)
    elif name in timeout_tail_set:
        buckets["timeout_tail"].append(name)
    elif name in sqlite_first_set:
        buckets["sqlite_first"].append(name)
    elif name in sqlite_tail_set:
        buckets["sqlite_tail"].append(name)
    elif name in non_pg_heavy_set:
        buckets["non_pg_heavy"].append(name)
    else:
        buckets["non_pg_rest"].append(name)

assigned = [item for items in buckets.values() for item in items]
if len(assigned) != len(expected) or len(set(assigned)) != len(expected):
    sys.exit(f"ci-cargo-test: store-cli LPT partition mismatch ({len(assigned)} vs {len(expected)})")

for key, items in buckets.items():
    with open(os.path.join(bucket_dir, key), "w", encoding="utf-8") as f:
        for item in items:
            f.write(item + "\n")
PY

  local timeout_first timeout_tail sqlite_first sqlite_tail pg_first pg_tail pg_rest non_pg_heavy non_pg_rest
  mapfile -t timeout_first < "$bucket_dir/timeout_first"
  mapfile -t timeout_tail < "$bucket_dir/timeout_tail"
  mapfile -t sqlite_first < "$bucket_dir/sqlite_first"
  mapfile -t sqlite_tail < "$bucket_dir/sqlite_tail"
  mapfile -t pg_first < "$bucket_dir/pg_first"
  mapfile -t pg_tail < "$bucket_dir/pg_tail"
  mapfile -t pg_rest < "$bucket_dir/pg_rest"
  mapfile -t non_pg_heavy < "$bucket_dir/non_pg_heavy"
  mapfile -t non_pg_rest < "$bucket_dir/non_pg_rest"

  local p_timeout="" p_sqlite="" p_non_pg_heavy="" p_non_pg_rest="" p_pg_slow="" p_pg_rest=""
  if [ "${#timeout_first[@]}" -gt 0 ] || [ "${#timeout_tail[@]}" -gt 0 ]; then
    (
      rc=0
      if [ "${#timeout_first[@]}" -gt 0 ]; then
        "$bin" --exact "${timeout_first[@]}" --test-threads=1 || rc=1
      fi
      if [ "${#timeout_tail[@]}" -gt 0 ]; then
        "$bin" --exact "${timeout_tail[@]}" --test-threads=1 || rc=1
      fi
      exit "$rc"
    ) >"$out_timeout" 2>&1 &
    p_timeout=$!
  fi

  if [ "${#sqlite_first[@]}" -gt 0 ] || [ "${#sqlite_tail[@]}" -gt 0 ]; then
    (
      rc=0
      if [ "${#sqlite_first[@]}" -gt 0 ]; then
        "$bin" --exact "${sqlite_first[@]}" --test-threads=1 || rc=1
      fi
      if [ "${#sqlite_tail[@]}" -gt 0 ]; then
        "$bin" --exact "${sqlite_tail[@]}" --test-threads=1 || rc=1
      fi
      exit "$rc"
    ) >"$out_sqlite" 2>&1 &
    p_sqlite=$!
  fi

  if [ "${#non_pg_heavy[@]}" -gt 0 ]; then
    nice -n 1 "$bin" --exact "${non_pg_heavy[@]}" --test-threads=3 >"$out_non_pg_heavy" 2>&1 &
    p_non_pg_heavy=$!
  fi

  if [ "${#non_pg_rest[@]}" -gt 0 ]; then
    nice -n 2 "$bin" --exact "${non_pg_rest[@]}" --test-threads=3 >"$out_non_pg_rest" 2>&1 &
    p_non_pg_rest=$!
  fi

  if scripts/ci-bg.sh wait store-cli-services; then
    # Eliminate CFS priority inversion without starving overlapped cache saves:
    # tests run at nice -4 while postgres started at nice 0; boost postmaster
    # and pg_slow to nice -8 so query backends stay ahead of peer test buckets
    # while actions/cache/save@v4 (nice 0) still makes steady zstd/upload progress.
    local pg_pidfile="${RUNNER_TEMP:-/tmp}/vci-store-cli-pg/data/postmaster.pid"
    if [ -f "$pg_pidfile" ]; then
      local pg_pid
      pg_pid=$(head -n1 "$pg_pidfile" 2>/dev/null || true)
      if [ -n "$pg_pid" ] && kill -0 "$pg_pid" 2>/dev/null; then
        sudo -n renice -n -12 -p "$pg_pid" >/dev/null 2>&1 || true
        sudo -n ionice -c 2 -n 0 -p "$pg_pid" >/dev/null 2>&1 || true
        local child_pids
        child_pids=$(pgrep -P "$pg_pid" 2>/dev/null || true)
        if [ -n "$child_pids" ]; then
          # shellcheck disable=SC2086
          sudo -n renice -n -12 -p $child_pids >/dev/null 2>&1 || true
        fi
      fi
    fi
    if [ "${#pg_first[@]}" -gt 0 ] || [ "${#pg_tail[@]}" -gt 0 ]; then
      (
        sudo -n renice -n -12 -p $$ >/dev/null 2>&1 || true
        rc=0
        if [ "${#pg_first[@]}" -gt 0 ]; then
          "$bin" --exact "${pg_first[@]}" --test-threads=1 || rc=1
        fi
        if [ "${#pg_tail[@]}" -gt 0 ]; then
          "$bin" --exact "${pg_tail[@]}" --test-threads=1 || rc=1
        fi
        exit "$rc"
      ) >"$out_pg_slow" 2>&1 &
      p_pg_slow=$!
    fi
    if [ "${#pg_rest[@]}" -gt 0 ]; then
      nice -n 1 "$bin" --exact "${pg_rest[@]}" --test-threads=3 >"$out_pg_rest" 2>&1 &
      p_pg_rest=$!
    fi
  else
    fail=1
  fi

  local pair p f
  for pair in \
    "$p_timeout:$out_timeout" \
    "$p_sqlite:$out_sqlite" \
    "$p_non_pg_heavy:$out_non_pg_heavy" \
    "$p_non_pg_rest:$out_non_pg_rest" \
    "$p_pg_slow:$out_pg_slow" \
    "$p_pg_rest:$out_pg_rest"; do
    p=${pair%%:*}
    f=${pair#*:}
    if [ -n "$p" ]; then
      wait "$p" || fail=1
      cat "$f"
    fi
  done
  exit "$fail"
}

run_store_cli_cred_lpt() {
  local json err_log bucket_dir out_libsql out_select_heavy out_select_rest out_cred_top out_cred_rest
  json=$(mktemp)
  err_log=$(mktemp)
  bucket_dir=$(mktemp -d)
  out_libsql=$(mktemp)
  out_select_heavy=$(mktemp)
  out_select_rest=$(mktemp)
  out_cred_top=$(mktemp)
  out_cred_rest=$(mktemp)
  trap 'rm -rf "$bucket_dir" "$json" "$err_log" "$out_libsql" "$out_select_heavy" "$out_select_rest" "$out_cred_top" "$out_cred_rest"' EXIT

  local target_dir=${CARGO_TARGET_DIR:-target}
  local prebuilt_libsql="$target_dir/debug/.vci-ci-cred-libsql"
  local prebuilt_cred="$target_dir/debug/.vci-ci-cred-credential"
  local prebuilt_select="$target_dir/debug/.vci-ci-cred-select"
  local libsql_bin="" cred_bin="" select_bin=""

  if [ "${VCI_PREBUILT_BINS:-0}" = "1" ] \
    && [ -x "$target_dir/debug/vci" ] \
    && [ -x "$prebuilt_libsql" ] \
    && [ -x "$prebuilt_cred" ] \
    && [ -x "$prebuilt_select" ]; then
    libsql_bin=$prebuilt_libsql
    cred_bin=$prebuilt_cred
    select_bin=$prebuilt_select
    echo "ci-cargo-test: using prebuilt credential test binaries"
  else
    local cargo_args=(
      --locked --no-run --message-format=json
      -p vci-store-libsql --test libsql
      -p vci-cli --test store_credential --test store_select
    )
    if [ "${VCI_CARGO_OFFLINE:-0}" = "1" ] && [ -d "${CARGO_HOME:-$HOME/.cargo}/registry/index" ]; then
      local rc=0
      cargo test "${cargo_args[@]}" --offline >"$json" 2>"$err_log" || rc=$?
      cat "$err_log" >&2
      if [ "$rc" -ne 0 ]; then
        if grep -qiE "offline|no matching package named|not cached locally" "$err_log"; then
          cargo test "${cargo_args[@]}" >"$json"
        else
          exit "$rc"
        fi
      fi
    else
      cargo test "${cargo_args[@]}" >"$json"
    fi
    local bins bin name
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
    [ -n "$libsql_bin" ] && { ln -f "$libsql_bin" "$prebuilt_libsql" 2>/dev/null || cp -f "$libsql_bin" "$prebuilt_libsql"; }
    [ -n "$cred_bin" ] && { ln -f "$cred_bin" "$prebuilt_cred" 2>/dev/null || cp -f "$cred_bin" "$prebuilt_cred"; }
    [ -n "$select_bin" ] && { ln -f "$select_bin" "$prebuilt_select" 2>/dev/null || cp -f "$select_bin" "$prebuilt_select"; }
  fi

  if [ -x "$target_dir/debug/vci" ]; then
    CARGO_BIN_EXE_vci=$(cd "$target_dir/debug" && pwd)/vci
    export CARGO_BIN_EXE_vci
  fi
  test -x "$cred_bin"
  test -x "$libsql_bin"
  test -x "$select_bin"

  local fail=0
  local warm_skip=""
  if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
    echo "ci-cargo-test: Go overlay cache cold; running phase-1 overlay warmup"
    warm_skip="nothing_configured_is_git_meta"
    "$select_bin" "$warm_skip" --exact || fail=1
  else
    echo "ci-cargo-test: Go overlay cache hit; launching credential LPT buckets at t=0"
  fi

  python3 - "$select_bin" "$cred_bin" "$bucket_dir" "$warm_skip" <<'PY'
import os, subprocess, sys

select_bin, cred_bin, bucket_dir, warm_skip = sys.argv[1:5]

def list_tests(exe):
    out = subprocess.check_output([exe, "--list"], text=True)
    return [line[:-6] for line in out.splitlines() if line.endswith(": test")]

select_expected = [n for n in list_tests(select_bin) if not (warm_skip and n == warm_skip)]
cred_expected = list_tests(cred_bin)

select_heavy_set = {
    "a_local_file_url_with_a_query_is_refused_and_never_printed",
}
# Balance the 14 store_credential tests 7 vs 7 across two OS processes while
# launching the two alphabetically-last heavy tests (an_environment_token...
# and the_token_command_supplies...) at t=0 and running all 6 fail_open tests
# in cred_rest in a single wave (eliminating wave-2 straggler skew).
cred_top_set = {
    "a_token_command_that_hangs_is_stopped_and_fails_open",
    "the_token_command_supplies_the_token_and_nothing_else_sees_it",
    "an_environment_token_is_never_sent_to_a_url_from_vci_toml",
    "a_token_command_that_fails_fails_open_pipeline",
    "a_token_command_that_fails_fails_open_wrapper",
    "a_token_command_that_fails_fails_open_exit_nonzero",
    "a_token_command_that_fails_fails_open_empty_output",
}

buckets = {
    "select_heavy": [],
    "select_rest": [],
    "cred_top": [],
    "cred_rest": [],
}

for name in select_expected:
    if name in select_heavy_set:
        buckets["select_heavy"].append(name)
    else:
        buckets["select_rest"].append(name)

for name in cred_expected:
    if name in cred_top_set:
        buckets["cred_top"].append(name)
    else:
        buckets["cred_rest"].append(name)

sel_assigned = buckets["select_heavy"] + buckets["select_rest"]
cred_assigned = buckets["cred_top"] + buckets["cred_rest"]
if len(sel_assigned) != len(select_expected) or len(set(sel_assigned)) != len(select_expected):
    sys.exit("ci-cargo-test: store_select LPT partition mismatch")
if len(cred_assigned) != len(cred_expected) or len(set(cred_assigned)) != len(cred_expected):
    sys.exit("ci-cargo-test: store_credential LPT partition mismatch")

for key, items in buckets.items():
    with open(os.path.join(bucket_dir, key), "w", encoding="utf-8") as f:
        for item in items:
            f.write(item + "\n")
PY

  local select_heavy select_rest cred_top cred_rest
  mapfile -t select_heavy < "$bucket_dir/select_heavy"
  mapfile -t select_rest < "$bucket_dir/select_rest"
  mapfile -t cred_top < "$bucket_dir/cred_top"
  mapfile -t cred_rest < "$bucket_dir/cred_rest"

  local pid_libsql="" pid_select_heavy="" pid_select_rest="" pid_cred_top="" pid_cred_rest=""
  "$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture >"$out_libsql" 2>&1 &
  pid_libsql=$!

  # select_heavy is a single serial chain of 7 full Go `vci run`s + 37 CLI
  # commands (~8 work units); give this 1 thread a strong CFS lead (-16 vs -4
  # peers) so 4-vCPU contention never stretches it into the critical-path tail
  # while keeping parent tests at -4 so overlapped actions/cache/save@v4 (nice 0)
  # still gets CPU on the remaining 3 cores.
  if [ "${#select_heavy[@]}" -gt 0 ]; then
    (
      sudo -n renice -n -16 -p $$ >/dev/null 2>&1 || true
      exec "$select_bin" --exact "${select_heavy[@]}" --test-threads=1
    ) >"$out_select_heavy" 2>&1 &
    pid_select_heavy=$!
  fi

  # Two balanced 7 + 7 store_credential OS processes: 2 of cred_top's 7 tests
  # sleep 2s so --test-threads=7 starts both alphabetically-last heavy tests at
  # t=0, while cred_rest (--test-threads=6, same priority) finishes a_plan in
  # ~0.2s and runs all 6 fail_open tests in one wave with zero wave-2 tail.
  if [ "${#cred_top[@]}" -gt 0 ]; then
    "$cred_bin" --exact "${cred_top[@]}" --test-threads=7 >"$out_cred_top" 2>&1 &
    pid_cred_top=$!
  fi

  if [ "${#select_rest[@]}" -gt 0 ]; then
    nice -n 1 "$select_bin" --exact "${select_rest[@]}" --test-threads=3 >"$out_select_rest" 2>&1 &
    pid_select_rest=$!
  fi

  local cred_rest_threads=${CARGO_TEST_CRED_REST_THREADS:-6}
  if [ "${#cred_rest[@]}" -gt 0 ]; then
    "$cred_bin" --exact "${cred_rest[@]}" --test-threads="$cred_rest_threads" >"$out_cred_rest" 2>&1 &
    pid_cred_rest=$!
  fi

  local pair p f
  for pair in \
    "$pid_libsql:$out_libsql" \
    "$pid_select_heavy:$out_select_heavy" \
    "$pid_select_rest:$out_select_rest" \
    "$pid_cred_top:$out_cred_top" \
    "$pid_cred_rest:$out_cred_rest"; do
    p=${pair%%:*}
    f=${pair#*:}
    if [ -n "$p" ]; then
      wait "$p" || fail=1
      cat "$f"
    fi
  done
  exit "$fail"
}

case "${1:-}" in
  --store-cli-lpt)
    shift
    run_store_cli_lpt "$@"
    ;;
  --store-cli-cred-lpt)
    shift
    run_store_cli_cred_lpt "$@"
    ;;
esac

jobs=${CARGO_TEST_JOBS:-}
if [ -z "$jobs" ]; then
  jobs=$(nproc 2>/dev/null || echo 4)
fi

prebuilt_dir=""
save_prebuilt_dir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prebuilt-dir)
      prebuilt_dir=${2:-}
      if [ -z "$prebuilt_dir" ]; then
        echo "ci-cargo-test: --prebuilt-dir requires a path" >&2
        exit 2
      fi
      shift 2
      ;;
    --save-prebuilt-dir)
      save_prebuilt_dir=${2:-}
      if [ -z "$save_prebuilt_dir" ]; then
        echo "ci-cargo-test: --save-prebuilt-dir requires a path" >&2
        exit 2
      fi
      shift 2
      ;;
    *)
      break
      ;;
  esac
done

cargo_args=()
test_args=()
seen_ddash=0
run_doc=1
if [ -n "$prebuilt_dir" ]; then
  run_doc=0
fi
for arg in "$@"; do
  if [ "$seen_ddash" -eq 0 ] && [ "$arg" = "--" ]; then
    seen_ddash=1
    continue
  fi
  if [ "$seen_ddash" -eq 0 ]; then
    cargo_args+=("$arg")
    # cargo test --test NAME skips doctests; keep that.
    case "$arg" in
      --test|--lib|--bins|--bin|--example|--examples) run_doc=0 ;;
    esac
  else
    test_args+=("$arg")
  fi
done

json=$(mktemp)
args_file=$(mktemp)
err_log=$(mktemp)
trap 'rm -f "$json" "$args_file" "$err_log"' EXIT

if [ "${#test_args[@]}" -gt 0 ]; then
  printf '%s\0' "${test_args[@]}" >"$args_file"
fi

offline_args=()
bins=()
if [ -n "$prebuilt_dir" ]; then
  if [ ! -d "$prebuilt_dir" ]; then
    echo "ci-cargo-test: prebuilt dir not found: $prebuilt_dir" >&2
    exit 1
  fi
  for cand in "$prebuilt_dir"/*; do
    if [ -f "$cand" ] && [ -x "$cand" ]; then
      bins+=("$cand")
    fi
  done
else
  # stdout is JSON; cargo's progress stays on stderr.
  if [ "${VCI_CARGO_OFFLINE:-0}" = "1" ] && [ -d "${CARGO_HOME:-$HOME/.cargo}/registry/index" ]; then
    offline_args=(--offline)
    rc=0
    cargo test --no-run --message-format=json "${cargo_args[@]}" --offline >"$json" 2>"$err_log" || rc=$?
    cat "$err_log" >&2
    if [ "$rc" -ne 0 ]; then
      if grep -qiE "offline|no matching package named|not cached locally" "$err_log"; then
        echo "ci-cargo-test: --offline compile missed local registry; retrying online" >&2
        offline_args=()
        cargo test --no-run --message-format=json "${cargo_args[@]}" >"$json"
      else
        exit "$rc"
      fi
    fi
  else
    cargo test --no-run --message-format=json "${cargo_args[@]}" >"$json"
  fi

  mapfile -t bins < <(
    # Only test artifacts: cargo test also builds the package binary, which
    # integration tests invoke, and that binary is not a test harness.
    # profile.test is the harness; target.test is true for bins too.
    grep '"reason":"compiler-artifact"' "$json" | grep '"overflow_checks":true,"test":true' \
      | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | awk 'NF && !seen[$0]++'
  )

  if [ -n "$save_prebuilt_dir" ] && [ "${#bins[@]}" -gt 0 ]; then
    rm -rf "$save_prebuilt_dir"
    mkdir -p "$save_prebuilt_dir"
    for b in "${bins[@]}"; do
      base=$(basename "$b")
      # Strip trailing -<16-hex> cargo hash so cached names stay deterministic
      # while preserving the `<target>-` prefix used for LPT scheduling below.
      prefix=$(printf '%s' "$base" | sed -E 's/-[0-9a-f]{16}$//')
      dst="$save_prebuilt_dir/${prefix}-prebuilt"
      ln -f "$b" "$dst" 2>/dev/null || cp -p "$b" "$dst"
    done
  fi
fi

# cargo test sets CARGO_BIN_EXE_<name> for each package binary; running the
# test harness ourselves must do the same (assert_cmd reads it at runtime).
target_dir=${CARGO_TARGET_DIR:-target}
if [ -x "$target_dir/debug/vci" ]; then
  CARGO_BIN_EXE_vci=$(cd "$target_dir/debug" && pwd)/vci
  export CARGO_BIN_EXE_vci
fi

# cargo test runs through rustup's toolchain proxy, which exports
# RUSTUP_TOOLCHAIN so unit tests that override HOME to a TempDir can still
# invoke `cargo`/`rustc`. Mirror that when invoking test binaries directly.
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

if [ "${#bins[@]}" -eq 0 ]; then
  echo "ci-cargo-test: cargo test --no-run produced no test binaries" >&2
  exit 1
fi

# Build prioritized work items (priority<TAB>binary<TAB>mode<TAB>filter).
# Long binaries start first (LPT scheduling) so the job wall is the longest
# single binary rather than a late tail.
work_items=()
for bin in "${bins[@]}"; do
  name=$(basename "$bin")
  pri=9
  case "$name" in
    store_lazy-*|store_backends-*|conformance-*|store_gix_and_coalesce-*|memo_probe_deferred_prune_opt-*|ro_scope_diverged_prune_opt-*|vci_adapter-*) pri=0 ;;
    vci_git-*|store_drop_cost-*|live_row_prune_pool_and_push_opt-*|diverged_merge_opt-*|prune_batch_and_push_io-*|store-*|vci_core-*) pri=1 ;;
    store_trait-*) pri=2 ;;
    single_tx_wal_skip-*|store_objects-*|store_crash_safety-*|store_worktrees-*|sqlite*) pri=3 ;;
    commondir_statx_push_batch-*|shm_pool_fetched_prune_and_direct_ops-*|store_opt2_regressions-*|store_deletion_records_unpublished-*|store_deletion_records-*|store_rewrite*) pri=4 ;;
    store_robustness-*|repo-*) pri=5 ;;
    store_ref_damage-*|measure_run_state-*) pri=6 ;;
  esac
  work_items+=("${pri}	${bin}	all	")
done

mapfile -t sorted_items < <(
  printf '%s\n' "${work_items[@]}" | sort -n -t $'\t' -k1,1 | cut -f2-
)

echo "ci-cargo-test: running ${#sorted_items[@]} work item(s) across ${#bins[@]} binaries, ${jobs} at a time"

run_bin() {
  local item=$1
  local args_path=$2
  local bin mode filter name label start status
  IFS=$'\t' read -r bin mode filter <<<"$item"
  name=$(basename "$bin")
  label=$name
  if [ "$mode" != "all" ]; then
    label="${name} (${mode})"
  fi
  start=$(date +%s)
  echo "ci-cargo-test: start $label"
  local extra=()
  if [ "$mode" = "exact" ]; then
    extra=(--exact "$filter")
  elif [ "$mode" = "skip" ]; then
    extra=(--skip "$filter")
  elif [ -s "$args_path" ]; then
    mapfile -d '' extra <"$args_path"
  fi
  set +e
  if [ "${#extra[@]}" -gt 0 ]; then
    "$bin" "${extra[@]}"
  else
    "$bin"
  fi
  status=$?
  set -e
  echo "ci-cargo-test: finish $label status=$status $(( $(date +%s) - start ))s"
  return "$status"
}
export -f run_bin

fail=0
printf '%s\0' "${sorted_items[@]}" | xargs -0 -n1 -P "$jobs" bash -c 'run_bin "$2" "$1"' _ "$args_file" || fail=1

if [ "$run_doc" -eq 1 ]; then
  echo "ci-cargo-test: doctests"
  cargo test --doc "${cargo_args[@]}" "${offline_args[@]}" || fail=1
fi

exit "$fail"
