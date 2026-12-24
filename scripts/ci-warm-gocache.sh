#!/usr/bin/env bash
# Populate GOCACHE once when cold so parallel store-cli* Rust test threads do
# not launch 16-24 concurrent `go test` processes that all compile the Go
# standard library from scratch at once (which stalls the first wave for
# 90-120 s and trips the 60 s fail-open timeout assertions).
#
# When actions/setup-go restored a populated GOCACHE (>=500 cached build
# objects), skip the non-overlaid warmup (~0.01 s instead of 6-10 s).
set -euo pipefail

gocache=$(go env GOCACHE)
count=0
if [ -n "$gocache" ] && [ -d "$gocache" ]; then
  count=$(( $( (find "$gocache" -mindepth 2 -maxdepth 2 -type f 2>/dev/null || true) | wc -l ) ))
fi
if [ "$count" -lt 500 ]; then
  echo "ci-warm-gocache: GOCACHE has $count entries (< 500); warming Go stdlib"
  (cd fixtures/go-abcd && go test -run='^$' ./...)
else
  echo "ci-warm-gocache: GOCACHE warm ($count entries); skipping warmup"
fi
