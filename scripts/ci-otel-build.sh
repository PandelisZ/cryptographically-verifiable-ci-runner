#!/usr/bin/env bash
# Start or wait for otel-build's release compile (and the collector image
# pull) so the demo toolchains can install while cargo is still running.
#
# Usage:
#   scripts/ci-otel-build.sh start
#   scripts/ci-otel-build.sh wait
set -euo pipefail

cmd=${1:-}
dir=${RUNNER_TEMP:-/tmp}/otel-build
mkdir -p "$dir"

start() {
  : >"$dir/build.log"
  rm -f "$dir/build.status" "$dir/pull.status"
  # nohup: GitHub Actions ends the step's process group when the step exits.
  nohup bash -c 'set +e; cargo build --locked --release -p vci-cli --features otel; echo $? >"$1"' \
    _ "$dir/build.status" >"$dir/build.log" 2>&1 &
  echo $! >"$dir/build.pid"
  nohup bash -c 'set +e; docker pull otel/opentelemetry-collector-contrib:0.116.1; echo $? >"$1"' \
    _ "$dir/pull.status" >"$dir/pull.log" 2>&1 &
  echo $! >"$dir/pull.pid"
  echo "ci-otel-build: started release build pid $(cat "$dir/build.pid")"
}

wait_file() {
  local file=$1
  local label=$2
  local i
  for i in $(seq 1 900); do
    if [ -f "$file" ]; then
      return 0
    fi
    sleep 1
  done
  echo "ci-otel-build: timed out waiting for $label" >&2
  return 1
}

wait_done() {
  wait_file "$dir/build.status" "release build"
  cat "$dir/build.log"
  local build_status
  build_status=$(cat "$dir/build.status")
  if [ "$build_status" -ne 0 ]; then
    echo "ci-otel-build: release build failed ($build_status)" >&2
    exit "$build_status"
  fi
  # Collector setup is continue-on-error; a failed pull must not fail the job.
  # The smoke plan itself is checked afterwards.
  if wait_file "$dir/pull.status" "collector image pull"; then
    cat "$dir/pull.log"
    local pull_status
    pull_status=$(cat "$dir/pull.status")
    if [ "$pull_status" -ne 0 ]; then
      echo "ci-otel-build: collector image pull failed ($pull_status); capture will retry" >&2
    fi
  fi
  test -x target/release/vci
}

case "$cmd" in
  start) start ;;
  wait) wait_done ;;
  *)
    echo "usage: scripts/ci-otel-build.sh start|wait" >&2
    exit 2
    ;;
esac
