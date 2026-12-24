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
# launch all three test binaries at t=0. On a cold or unverified GOCACHE, run
# one short Go-backed test alone first so the overlaid stdlib (internal/testlog
# + os/time hooks) is compiled once instead of concurrently.
select_args=(--test-threads=3)
if [ "${VCI_GO_OVERLAY_WARM:-0}" != "1" ]; then
  echo "ci-credential-tests: Go overlay cache cold; running phase-1 overlay warmup"
  warm_skip="nothing_configured_is_git_meta"
  "$select_bin" "$warm_skip" --exact || fail=1
  select_args+=(--skip "$warm_skip")
else
  echo "ci-credential-tests: Go overlay cache hit; launching credential binaries at t=0"
fi

# Run store_credential in one process so all 14 tests share a single JWT-checking
# sqld instance via OnceLock instead of starting 14 servers, and give it enough
# threads to overlap the 10 fail-open tests' write-retry backoff sleeps and the
# hang/warm-up sleeps concurrently alongside store_select and libsql.
out_libsql=$(mktemp)
out_cred=$(mktemp)
out_select=$(mktemp)
trap 'rm -f "$json" "$err_log" "$out_libsql" "$out_cred" "$out_select"' EXIT

"$libsql_bin" tokens_are_sent_and_never_shown a_token_command_supplies_the_token --nocapture >"$out_libsql" 2>&1 &
pid_libsql=$!

cred_threads=${CARGO_TEST_CRED_THREADS:-10}
"$cred_bin" --test-threads="$cred_threads" >"$out_cred" 2>&1 &
pid_cred=$!

"$select_bin" "${select_args[@]}" >"$out_select" 2>&1 &
pid_select=$!

wait "$pid_libsql" || fail=1
cat "$out_libsql"
wait "$pid_select" || fail=1
cat "$out_select"
wait "$pid_cred" || fail=1
cat "$out_cred"
exit "$fail"
