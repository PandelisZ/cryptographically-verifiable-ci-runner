#!/usr/bin/env bash
# Start the same PostgreSQL 16 and libsql-server images store-cli used as
# GitHub service containers, on the same localhost ports. GitHub starts
# service containers before any step, so that pull sat on the job's
# critical path. This script is meant to run in the background beside the
# Rust compile; it returns when both servers answer.
set -euo pipefail

postgres_image=postgres:16
libsql_image=ghcr.io/tursodatabase/libsql-server:v0.24.32
postgres_name=vci-store-cli-postgres
libsql_name=vci-store-cli-libsql

docker pull "$postgres_image" &
pg_pull=$!
docker pull "$libsql_image" &
ls_pull=$!
wait "$pg_pull"
wait "$ls_pull"

docker run -d --name "$postgres_name" \
  -e POSTGRES_PASSWORD=vci \
  -p 5432:5432 \
  --health-cmd "pg_isready -U postgres" \
  --health-interval 2s \
  --health-timeout 5s \
  --health-retries 30 \
  "$postgres_image" >/dev/null

docker run -d --name "$libsql_name" \
  -p 8080:8080 \
  "$libsql_image" >/dev/null

for _ in $(seq 60); do
  if docker exec "$postgres_name" pg_isready -U postgres >/dev/null 2>&1 \
    && curl -sf http://127.0.0.1:8080/health >/dev/null; then
    echo "store-cli services ready: postgres:16 on localhost:5432, libsql-server v0.24.32 on localhost:8080"
    exit 0
  fi
  sleep 1
done

echo "store-cli services did not become ready" >&2
docker logs "$postgres_name" >&2 || true
docker logs "$libsql_name" >&2 || true
exit 1
