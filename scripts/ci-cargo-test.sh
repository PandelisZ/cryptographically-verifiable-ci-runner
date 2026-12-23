#!/usr/bin/env bash
# Build the requested cargo tests once, then run the resulting test binaries
# side by side. `cargo test` runs one integration-test binary after another, so
# a package with many test files (vci-git) or two CLI files pays the sum of
# their walls. Coverage is unchanged: every binary `cargo test` would have
# started is started here, with the same extra arguments after `--`.
#
# Usage: scripts/ci-cargo-test.sh [cargo test args]
# Extra libtest args go after `--`, as with cargo test.
# CARGO_TEST_JOBS caps how many binaries run at once (default: nproc).
set -euo pipefail

jobs=${CARGO_TEST_JOBS:-}
if [ -z "$jobs" ]; then
  jobs=$(nproc 2>/dev/null || echo 4)
fi

cargo_args=()
test_args=()
seen_ddash=0
run_doc=1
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
trap 'rm -f "$json" "$args_file"' EXIT

if [ "${#test_args[@]}" -gt 0 ]; then
  printf '%s\0' "${test_args[@]}" >"$args_file"
fi

# stdout is JSON; cargo's progress stays on stderr.
cargo test --no-run --message-format=json "${cargo_args[@]}" >"$json"

mapfile -t bins < <(
  # Only test artifacts: cargo test also builds the package binary, which
  # integration tests invoke, and that binary is not a test harness.
  # profile.test is the harness; target.test is true for bins too.
  # Long files start first so the job wall is the longest file, not the
  # sum of whatever happened to be queued ahead of it.
  grep '"reason":"compiler-artifact"' "$json" | grep '"overflow_checks":true,"test":true' \
    | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | awk 'NF && !seen[$0]++' \
    | awk '{
        name=$0
        sub(/.*\//, "", name)
        pri=9
        if (name ~ /^store_lazy/) pri=0
        else if (name ~ /^store_drop_cost/) pri=1
        else if (name ~ /^conformance/) pri=2
        else if (name ~ /^store_worktrees/) pri=2
        else if (name ~ /^store_gix_and_coalesce/) pri=2
        else if (name ~ /^store_deletion_records-/) pri=2
        else if (name ~ /^store-/) pri=3
        else if (name ~ /^sqlite/) pri=3
        else if (name ~ /^store_rewrite/) pri=4
        else if (name ~ /^store_robustness/) pri=5
        else if (name ~ /^store_ref_damage/) pri=6
        else if (name ~ /^store_backends/) pri=0
        print pri "\t" $0
      }' | sort -n -k1,1 | cut -f2-
)

# cargo test sets CARGO_BIN_EXE_<name> for each package binary; running the
# test harness ourselves must do the same (assert_cmd reads it at runtime).
target_dir=${CARGO_TARGET_DIR:-target}
if [ -x "$target_dir/debug/vci" ]; then
  CARGO_BIN_EXE_vci=$(cd "$target_dir/debug" && pwd)/vci
  export CARGO_BIN_EXE_vci
fi

if [ "${#bins[@]}" -eq 0 ]; then
  echo "ci-cargo-test: cargo test --no-run produced no test binaries" >&2
  exit 1
fi

echo "ci-cargo-test: running ${#bins[@]} binaries, ${jobs} at a time"

run_bin() {
  local bin=$1
  local args_path=$2
  local name start status
  name=$(basename "$bin")
  start=$(date +%s)
  echo "ci-cargo-test: start $name"
  local extra=()
  if [ -s "$args_path" ]; then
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
  echo "ci-cargo-test: finish $name status=$status $(( $(date +%s) - start ))s"
  return "$status"
}
export -f run_bin

fail=0
printf '%s\0' "${bins[@]}" | xargs -0 -n1 -P "$jobs" bash -c 'run_bin "$2" "$1"' _ "$args_file" || fail=1

if [ "$run_doc" -eq 1 ]; then
  echo "ci-cargo-test: doctests"
  cargo test --doc "${cargo_args[@]}" || fail=1
fi

exit "$fail"
