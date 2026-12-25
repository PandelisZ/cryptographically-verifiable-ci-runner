#!/usr/bin/env bash
# Build the requested cargo tests once, then run the resulting test binaries
# side by side. `cargo test` runs one integration-test binary after another, so
# a package with many test files (vci-git) or two CLI files pays the sum of
# their walls. Coverage is unchanged: every binary `cargo test` would have
# started is started here, with the same extra arguments after `--`.
#
# Usage: scripts/ci-cargo-test.sh [--prebuilt-dir <dir> | --save-prebuilt-dir <dir>] [cargo test args]
# Extra libtest args go after `--`, as with cargo test.
# CARGO_TEST_JOBS caps how many binaries run at once (default: nproc).
set -euo pipefail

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
# Long binaries and known solo straggler tests start first (LPT scheduling) so
# the job wall is the longest single test rather than a late tail.
split_store_trait="drop_deletion_records_in_batch_and_finish_and_compact_preserve_coverage_and_ro_fast_path"
work_items=()
for bin in "${bins[@]}"; do
  name=$(basename "$bin")
  if [ "${#test_args[@]}" -eq 0 ] && [[ "$name" == store_trait-* ]] \
    && "$bin" --list 2>/dev/null | grep -qx "${split_store_trait}: test"; then
    work_items+=("0	${bin}	exact	${split_store_trait}")
    work_items+=("2	${bin}	skip	${split_store_trait}")
    continue
  fi
  pri=9
  case "$name" in
    store_lazy-*|store_backends-*|store_trait-*|vci_adapter-*) pri=0 ;;
    store_drop_cost-*|store-*|vci_core-*) pri=1 ;;
    conformance-*|vci_git-*) pri=2 ;;
    store_objects-*|store_crash_safety-*|store_worktrees-*|sqlite*) pri=3 ;;
    store_deletion_records_unpublished-*|store_deletion_records-*|store_gix_and_coalesce-*|store_rewrite*) pri=4 ;;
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
