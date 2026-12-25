#!/usr/bin/env bash
# Install the sqld 0.24.32 binary the libSQL tests use, and optionally launch
# one shared namespace-isolated sqld daemon in the background so it is already
# healthy before compilation finishes.
#
# Usage:
#   scripts/ci-install-sqld.sh [--start-shared <state-dir>]
set -euo pipefail

shared_dir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --start-shared)
      shared_dir=${2:-}
      if [ -z "$shared_dir" ]; then
        echo "ci-install-sqld: --start-shared requires a directory" >&2
        exit 2
      fi
      shift 2
      ;;
    *)
      echo "usage: scripts/ci-install-sqld.sh [--start-shared <state-dir>]" >&2
      exit 2
      ;;
  esac
done

if ! command -v sqld >/dev/null 2>&1; then
  curl -fsSL --retry 3 -o /tmp/libsql-server.tar.xz \
    https://github.com/tursodatabase/libsql/releases/download/libsql-server-v0.24.32/libsql-server-x86_64-unknown-linux-gnu.tar.xz
  echo "71720fc8648c19efef416efebd47145ef59b62e198770533530a858e1336879f  /tmp/libsql-server.tar.xz" | sha256sum -c -
  tar -xJf /tmp/libsql-server.tar.xz -C /tmp
  sudo install -m 755 /tmp/libsql-server-x86_64-unknown-linux-gnu/sqld /usr/local/bin/sqld
fi
sqld --version

if [ -n "$shared_dir" ]; then
  if [ -f "$shared_dir/sqld.pid" ]; then
    old_pid=$(cat "$shared_dir/sqld.pid" 2>/dev/null || true)
    if [ -n "$old_pid" ]; then
      kill -9 "$old_pid" 2>/dev/null || true
    fi
  fi
  rm -rf "$shared_dir"
  mkdir -p "$shared_dir"
  sqld_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
  nohup sqld --db-path "$shared_dir/data.sqld" --http-listen-addr "127.0.0.1:${sqld_port}" --no-welcome \
    >"$shared_dir/sqld.log" 2>&1 </dev/null &
  sqld_pid=$!
  disown || true
  printf '%s\n' "$sqld_pid" >"$shared_dir/sqld.pid"
  printf 'http://127.0.0.1:%s\n' "$sqld_port" >"$shared_dir/sqld.url"
  ready=0
  for _ in $(seq 1 300); do
    if curl -fsS "http://127.0.0.1:${sqld_port}/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "$sqld_pid" 2>/dev/null; then
      echo "ci-install-sqld: shared sqld exited early" >&2
      cat "$shared_dir/sqld.log" >&2 || true
      exit 1
    fi
    sleep 0.05
  done
  if [ "$ready" -ne 1 ]; then
    echo "ci-install-sqld: shared sqld did not answer /health" >&2
    cat "$shared_dir/sqld.log" >&2 || true
    kill -9 "$sqld_pid" 2>/dev/null || true
    exit 1
  fi
  echo "ci-install-sqld: shared sqld ready at http://127.0.0.1:${sqld_port} (pid $sqld_pid)"
fi
