#!/usr/bin/env bash
# Install a Go toolchain without writing GitHub's hosted tool cache.
# setup-go downloads the same tarball, then spends tens of seconds copying
# it into /opt/hostedtoolcache; extracting into RUNNER_TEMP is enough for
# the rest of the job.
#
# Usage: scripts/ci-install-go.sh <version>
set -euo pipefail

ver=${1:-}
if [ -z "$ver" ]; then
  echo "usage: scripts/ci-install-go.sh <version>" >&2
  exit 2
fi

use_go() {
  local root=$1
  echo "$root/bin" >>"${GITHUB_PATH:-/dev/null}"
  # Later steps must use this toolchain, not download another.
  if [ -n "${GITHUB_ENV:-}" ]; then
    echo "GOROOT=$root" >>"$GITHUB_ENV"
    echo "GOTOOLCHAIN=local" >>"$GITHUB_ENV"
  fi
  export PATH="$root/bin:$PATH"
  export GOROOT="$root"
  export GOTOOLCHAIN=local
  "$root/bin/go" version
}

tc="/opt/hostedtoolcache/go/${ver}/x64"
if [ -x "$tc/bin/go" ]; then
  use_go "$tc"
  exit 0
fi

dest="${RUNNER_TEMP:-/tmp}/go-${ver}"
mkdir -p "$dest"
curl -fsSL --retry 3 -o /tmp/go.tgz "https://go.dev/dl/go${ver}.linux-amd64.tar.gz"
tar -C "$dest" --strip-components=1 -xzf /tmp/go.tgz
use_go "$dest"
