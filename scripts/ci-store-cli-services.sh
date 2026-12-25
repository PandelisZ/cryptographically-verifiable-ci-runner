#!/usr/bin/env bash
# Start PostgreSQL on localhost:5432 and optionally install the native sqld
# 0.24.32 binary beside the Rust compile / cache restore. Prefers the runner's
# preinstalled PostgreSQL binaries (initdb + pg_ctl, ready in <1 s with zero
# Docker Hub pull) and falls back to docker postgres:16 when unavailable.
set -euo pipefail

script_dir=$(cd "$(dirname "$0")" && pwd)
postgres_image=postgres:16
postgres_name=vci-store-cli-postgres
postgres_only=0
if [ "${1:-}" = "--postgres-only" ]; then
  postgres_only=1
fi

sqld_pid=""
if [ "$postgres_only" -eq 0 ]; then
  "$script_dir/ci-install-sqld.sh" &
  sqld_pid=$!
fi

start_native_postgres() {
  if [ "$(id -u)" -eq 0 ]; then
    return 1
  fi
  local pg_bin="" d
  for d in /usr/lib/postgresql/*/bin; do
    if [ -x "$d/initdb" ] && [ -x "$d/pg_ctl" ] && [ -x "$d/pg_isready" ]; then
      pg_bin=$d
    fi
  done
  if [ -z "$pg_bin" ]; then
    return 1
  fi

  local pg_dir="${RUNNER_TEMP:-/tmp}/vci-store-cli-pg"
  if [ -d "$pg_dir/data" ]; then
    "$pg_bin/pg_ctl" -D "$pg_dir/data" -m immediate stop >/dev/null 2>&1 || true
  fi
  rm -rf "$pg_dir"
  mkdir -p "$pg_dir/data" "$pg_dir/sock"
  printf 'vci\n' >"$pg_dir/pwfile"
  chmod 600 "$pg_dir/pwfile"

  "$pg_bin/initdb" -D "$pg_dir/data" -U postgres --auth=scram-sha-256 \
    --pwfile="$pg_dir/pwfile" --no-sync --encoding=UTF8 --locale=C >/dev/null
  rm -f "$pg_dir/pwfile"

  if ! "$pg_bin/pg_ctl" -D "$pg_dir/data" -l "$pg_dir/postgres.log" \
    -o "-h localhost -p 5432 -k $pg_dir/sock -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300" \
    -w start </dev/null >/dev/null 2>&1; then
    cat "$pg_dir/postgres.log" >&2 || true
    return 1
  fi
  "$pg_bin/pg_isready" -h localhost -p 5432 -U postgres >/dev/null 2>&1
}

pg_label="postgres:16"
if start_native_postgres; then
  pg_label="native postgresql"
else
  docker rm -f "$postgres_name" >/dev/null 2>&1 || true
  docker pull "$postgres_image" >/dev/null

  docker run -d --name "$postgres_name" \
    -e POSTGRES_PASSWORD=vci \
    -p 5432:5432 \
    "$postgres_image" \
    -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300 >/dev/null

  ready=0
  for _ in $(seq 240); do
    if docker exec "$postgres_name" pg_isready -h 127.0.0.1 -p 5432 -U postgres >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if [ "$ready" -ne 1 ]; then
    echo "store-cli services did not become ready" >&2
    docker logs "$postgres_name" >&2 || true
    exit 1
  fi
fi

if [ -n "$sqld_pid" ]; then
  wait "$sqld_pid"
fi

if [ "$postgres_only" -eq 1 ]; then
  echo "store-cli services ready: ${pg_label} on localhost:5432"
else
  echo "store-cli services ready: ${pg_label} on localhost:5432, $(sqld --version)"
fi
