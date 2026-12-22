#!/usr/bin/env bash
# Fail otel-build when the smoke plan failed or did not skip the demo units
# whose attestations still match. A listing failure prints
# "N to skip, 0 to run, and everything in <project>" and a toolchain mismatch
# prints units to run; both used to leave the job green because the capture
# step ignored the plan's exit status.
#
# Cargo units hash every Cargo.lock from demo/cargo-app up to the repository
# root. A pull request that changes the root lockfile therefore runs those
# units: the stored attestations name the base lockfile. That run is the plan
# telling the truth. The check still requires every other demo unit to skip,
# and it still requires every cargo unit to skip when no Cargo.lock changed.
#
# Usage: scripts/ci-otel-plan-check.sh PLAN.txt [PLAN.status]
set -euo pipefail

plan=${1:-}
status_file=${2:-}
if [ -z "$plan" ]; then
  echo "usage: scripts/ci-otel-plan-check.sh PLAN.txt [PLAN.status]" >&2
  exit 2
fi

if [ -n "$status_file" ]; then
  if [ ! -f "$status_file" ]; then
    echo "::error title=vci::smoke plan status was not recorded"
    exit 1
  fi
  status=$(cat "$status_file")
  if [ "$status" -ne 0 ]; then
    echo "::error title=vci::vci plan exited $status"
    [ -f "$plan" ] && cat "$plan"
    exit 1
  fi
fi

if [ ! -s "$plan" ]; then
  echo "::error title=vci::smoke plan output is missing"
  exit 1
fi

# Demo units this checkout lists: pytest files, Go packages, cargo targets
# vci plans for demo/cargo-app, Rails test files, RSpec files.
py=$(find demo/pytest-app/tests -name 'test_*.py' | wc -l)
go=$(find demo/go-app -name '*_test.go' -printf '%h\n' | sort -u | wc -l)
rails=$(find demo/rails-app/test -name '*_test.rb' | wc -l)
rspec=$(find demo/rspec-app/spec -name '*_spec.rb' | wc -l)
# Cargo adapter units: each workspace member's lib (unless test = false),
# its doctests (unless doctest = false), and each tests/*.rs integration
# test. demo/cargo-app is a#lib a#doc b#test:b c#lib d#lib today.
cargo=0
for manifest in demo/cargo-app/*/Cargo.toml; do
  pkg=$(dirname "$manifest")
  if [ -f "$pkg/src/lib.rs" ]; then
    if ! grep -qE '^[[:space:]]*test[[:space:]]*=[[:space:]]*false' "$manifest"; then
      cargo=$((cargo + 1))
    fi
    if ! grep -qE '^[[:space:]]*doctest[[:space:]]*=[[:space:]]*false' "$manifest"; then
      cargo=$((cargo + 1))
    fi
  fi
  if [ -d "$pkg/tests" ]; then
    cargo=$((cargo + $(find "$pkg/tests" -maxdepth 1 -name '*.rs' | wc -l)))
  fi
done
expected=$((py + go + cargo + rails + rspec))

summary=$(grep -E '^[0-9]+ to skip, ' "$plan" | tail -n 1 || true)
skip=$(grep -c '^SKIP ' "$plan" || true)
run=$(grep -c '^RUN ' "$plan" || true)

fail() {
  echo "::error title=vci::$1"
  echo "plan summary: ${summary:-<none>}"
  echo "SKIP $skip, RUN $run, expected $expected to skip, 0 to run"
  cat "$plan"
  exit 1
}

lock_changed=0
if git rev-parse --verify HEAD^1 >/dev/null 2>&1; then
  set +e
  git diff --quiet HEAD^1 -- Cargo.lock demo/cargo-app/Cargo.lock
  diff_status=$?
  set -e
  if [ "$diff_status" -eq 1 ]; then
    lock_changed=1
  elif [ "$diff_status" -ne 0 ]; then
    echo "::error title=vci::could not compare Cargo.lock with HEAD^1"
    exit 1
  fi
fi

if [ "$summary" = "$expected to skip, 0 to run" ] && [ "$skip" -eq "$expected" ] && [ "$run" -eq 0 ]; then
  for tag in py go rust rails rspec; do
    if ! grep -q "\\[$tag\\]" "$plan"; then
      fail "smoke plan listed no [$tag] units"
    fi
  done
  echo "smoke plan skipped every demo unit: $summary"
  exit 0
fi

if [ "$lock_changed" -ne 1 ]; then
  fail "smoke plan did not skip every demo unit ($expected to skip, 0 to run)"
fi

# The root or demo lockfile changed, so cargo units may run. Every other
# demo unit must still skip, and every cargo run must be that lockfile miss.
if [ $((skip + run)) -ne "$expected" ]; then
  fail "smoke plan listed $skip skip and $run run, expected $expected demo units"
fi
if [ "$run" -eq 0 ]; then
  fail "smoke plan did not skip every demo unit ($expected to skip, 0 to run)"
fi
if grep -E '^RUN ' "$plan" | grep -vq '\[rust\].*global-inputs: entry:Cargo.lock'; then
  fail "smoke plan ran a unit for a reason other than the changed Cargo.lock"
fi
if grep -E '^SKIP ' "$plan" | grep -q '\[rust\]'; then
  fail "smoke plan skipped a cargo unit after Cargo.lock changed"
fi
for tag in py go rails rspec; do
  if ! grep -q "SKIP .*\\[$tag\\]" "$plan"; then
    fail "smoke plan skipped no [$tag] units"
  fi
  if grep -q "RUN .*\\[$tag\\]" "$plan"; then
    fail "smoke plan ran a [$tag] unit"
  fi
done
if ! grep -q '\[rust\]' "$plan"; then
  fail "smoke plan listed no [rust] units"
fi

echo "smoke plan skipped every demo unit whose inputs still match: $summary"
