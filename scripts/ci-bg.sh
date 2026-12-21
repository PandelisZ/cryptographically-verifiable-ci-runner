#!/usr/bin/env bash
# Start a command in the background and wait for it later, so independent
# CI setup (Go, sqld) can run while cargo compiles.
#
# Usage:
#   scripts/ci-bg.sh start <name> -- <command> [args...]
#   scripts/ci-bg.sh wait <name>
set -euo pipefail

cmd=${1:-}
name=${2:-}
dir=${RUNNER_TEMP:-/tmp}/ci-bg
mkdir -p "$dir"

start() {
  shift 2
  if [ "${1:-}" = "--" ]; then
    shift
  fi
  if [ "$#" -eq 0 ]; then
    echo "ci-bg: start needs a command" >&2
    exit 2
  fi
  : >"$dir/$name.log"
  rm -f "$dir/$name.status"
  # nohup: GitHub Actions ends the step's process group when the step exits.
  nohup bash -c 'set +e; "$@" ; echo $? >"$0"' "$dir/$name.status" "$@" \
    >"$dir/$name.log" 2>&1 &
  echo $! >"$dir/$name.pid"
  disown || true
  echo "ci-bg: started $name pid $(cat "$dir/$name.pid")"
}

wait_done() {
  local i
  for i in $(seq 1 1500); do
    if [ -f "$dir/$name.status" ]; then
      cat "$dir/$name.log"
      local status
      status=$(cat "$dir/$name.status")
      if [ "$status" -ne 0 ]; then
        echo "ci-bg: $name failed ($status)" >&2
        exit "$status"
      fi
      return 0
    fi
    sleep 0.2
  done
  echo "ci-bg: timed out waiting for $name" >&2
  cat "$dir/$name.log" >&2 || true
  exit 1
}

case "$cmd" in
  start)
    if [ -z "$name" ]; then
      echo "usage: scripts/ci-bg.sh start <name> -- <command> [args...]" >&2
      exit 2
    fi
    start "$@"
    ;;
  wait)
    if [ -z "$name" ]; then
      echo "usage: scripts/ci-bg.sh wait <name>" >&2
      exit 2
    fi
    wait_done
    ;;
  *)
    echo "usage: scripts/ci-bg.sh start|wait ..." >&2
    exit 2
    ;;
esac
