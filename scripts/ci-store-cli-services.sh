#!/usr/bin/env bash
# Start PostgreSQL 16 on localhost:5432 and install the native sqld 0.24.32
# binary beside the Rust compile, so store-cli does not wait on GitHub
# service-container pulls before checkout or pull the libsql-server Docker
# image when sqld installs in ~1 s.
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

docker rm -f "$postgres_name" >/dev/null 2>&1 || true
docker pull "$postgres_image" >/dev/null

docker run -d --name "$postgres_name" \
  -e POSTGRES_PASSWORD=vci \
  -p 5432:5432 \
  "$postgres_image" \
  -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c max_connections=300 >/dev/null

if [ -n "$sqld_pid" ]; then
  wait "$sqld_pid"
fi

for _ in $(seq 240); do
  if docker exec "$postgres_name" pg_isready -h 127.0.0.1 -p 5432 -U postgres >/dev/null 2>&1; then
    if [ "$postgres_only" -eq 1 ]; then
      echo "store-cli services ready: postgres:16 on localhost:5432"
    else
      echo "store-cli services ready: postgres:16 on localhost:5432, $(sqld --version)"
    fi
    exit 0
  fi
  sleep 0.25
done

echo "store-cli services did not become ready" >&2
docker logs "$postgres_name" >&2 || true
exit 1
