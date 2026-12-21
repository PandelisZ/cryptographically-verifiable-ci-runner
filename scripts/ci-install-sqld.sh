#!/usr/bin/env bash
# Install the sqld 0.24.32 binary the libSQL token tests start themselves.
set -euo pipefail

curl -fsSL --retry 3 -o /tmp/libsql-server.tar.xz \
  https://github.com/tursodatabase/libsql/releases/download/libsql-server-v0.24.32/libsql-server-x86_64-unknown-linux-gnu.tar.xz
echo "71720fc8648c19efef416efebd47145ef59b62e198770533530a858e1336879f  /tmp/libsql-server.tar.xz" | sha256sum -c -
tar -xJf /tmp/libsql-server.tar.xz -C /tmp
sudo install -m 755 /tmp/libsql-server-x86_64-unknown-linux-gnu/sqld /usr/local/bin/sqld
sqld --version
