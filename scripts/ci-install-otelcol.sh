#!/usr/bin/env bash
# Install the pinned OpenTelemetry Collector Contrib 0.116.1 Linux binary for
# otel-build into the given directory so CI can cache and run it natively
# without Docker Hub pull or container-start latency.
set -euo pipefail

dest_dir=${1:-"${RUNNER_TOOL_CACHE:-$HOME/.cache/vci-ci}/otelcol-contrib/0.116.1/x64"}
bin="$dest_dir/otelcol-contrib"
if [ -x "$bin" ]; then
  "$bin" --version
  exit 0
fi

version="0.116.1"
asset="otelcol-contrib_${version}_linux_amd64.tar.gz"
sha256="7dbe6063bb158910beecb4699688401dd42241202e27a0a8c7a111852f3ed78b"
url="https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${version}/${asset}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 -o "$tmp/$asset" "$url"
echo "${sha256}  $tmp/$asset" | sha256sum -c -
tar -xzf "$tmp/$asset" -C "$tmp" otelcol-contrib
mkdir -p "$dest_dir"
install -m 755 "$tmp/otelcol-contrib" "$bin"
"$bin" --version
