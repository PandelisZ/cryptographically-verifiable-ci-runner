#!/usr/bin/env bash
# Install the sqld 0.24.32 binary the libSQL tests use (reusing a cached copy
# when present and verified), and optionally launch one shared
# namespace-isolated sqld daemon in the background so it is already healthy
# before compilation finishes.
#
# Usage:
#   scripts/ci-install-sqld.sh [--start-shared <state-dir>]
set -euo pipefail

SQLD_VERSION="0.24.32"
SQLD_TARBALL_SHA256="71720fc8648c19efef416efebd47145ef59b62e198770533530a858e1336879f"
SQLD_URL="https://github.com/tursodatabase/libsql/releases/download/libsql-server-v${SQLD_VERSION}/libsql-server-x86_64-unknown-linux-gnu.tar.xz"
cache_dir="${VCI_SQLD_CACHE_DIR:-$HOME/.local/vci-sqld-${SQLD_VERSION}}"
cache_bin="${cache_dir}/sqld"
cache_marker="${cache_dir}/.tarball-sha256"
cache_bin_sha="${cache_dir}/.bin-sha256"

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

install_cached_link() {
  if ! sudo ln -sf "$cache_bin" /usr/local/bin/sqld 2>/dev/null; then
    sudo install -m 755 "$cache_bin" /usr/local/bin/sqld
  fi
}

sqld_ready=0
if command -v sqld >/dev/null 2>&1 && sqld --version 2>&1 | grep -qF "$SQLD_VERSION"; then
  sqld_ready=1
elif [ -x "$cache_bin" ] \
  && [ -f "$cache_marker" ] \
  && [ -f "$cache_bin_sha" ] \
  && [ "$(cat "$cache_marker" 2>/dev/null || true)" = "$SQLD_TARBALL_SHA256" ] \
  && (cd "$cache_dir" && sha256sum -c --status .bin-sha256) \
  && "$cache_bin" --version 2>&1 | grep -qF "$SQLD_VERSION"; then
  install_cached_link
  if command -v sqld >/dev/null 2>&1 && sqld --version 2>&1 | grep -qF "$SQLD_VERSION"; then
    echo "ci-install-sqld: reused cached sqld ${SQLD_VERSION} from ${cache_bin}"
    sqld_ready=1
  fi
fi

if [ "$sqld_ready" -ne 1 ]; then
  tmp_dir=$(mktemp -d)
  trap 'rm -rf "$tmp_dir"' EXIT
  curl -fsSL --retry 3 -o "$tmp_dir/libsql-server.tar.xz" "$SQLD_URL"
  echo "${SQLD_TARBALL_SHA256}  $tmp_dir/libsql-server.tar.xz" | sha256sum -c -
  tar -xJf "$tmp_dir/libsql-server.tar.xz" -C "$tmp_dir"
  mkdir -p "$cache_dir"
  install -m 755 "$tmp_dir/libsql-server-x86_64-unknown-linux-gnu/sqld" "$cache_bin"
  (cd "$cache_dir" && sha256sum sqld > .bin-sha256)
  printf '%s\n' "$SQLD_TARBALL_SHA256" >"$cache_marker"
  install_cached_link
  rm -rf "$tmp_dir"
  trap - EXIT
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
