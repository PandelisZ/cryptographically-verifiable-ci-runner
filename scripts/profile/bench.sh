#!/usr/bin/env bash
# Repeatable benchmark of vci itself (not of the tests it runs).
#
#   scripts/profile/bench.sh --vci target/release/vci --label before --out before.json
#   scripts/profile/bench.sh --vci /path/to/new/vci   --label after  --out after.json
#   scripts/profile/compare.py before.json after.json
#
# A synthetic node:test repository (N test files, each reading its own module,
# its neighbour's and one shared one) is attested by K signers, so the
# attestation store holds N*K records. The attested repository is built once
# per (N, K, backend) with the binary under test and kept under --work; every
# later run copies it, so before/after runs read identical stores (the store
# format is unchanged).
#
# Workloads (wall time of the whole `vci` process, ms; REPS repetitions, the
# median and minimum are reported):
#   plan-skip     vci plan: every unit attested and unchanged (all skip)
#   plan-all      vci plan after a change to a file every unit reads (all run)
#   plan-one      vci plan after a change to one unit's own module
#   run-one       vci run <one file> (store open, supersession, one record)
#   store-info    vci store info
#   verify        vci verify <one record>
#   prune-dry     vci prune --dry-run
#   prune         vci prune --superseded on a fresh copy
#   push-first    git-meta: vci push of the whole store to an empty remote
#   push-one      git-meta: vci push after run-one
#   fetch-all     git-meta: vci fetch into a fresh clone
#   run-all       vci run of every file (seeding; includes the node processes)
#
# --seed-only builds the attested repositories and stops; --only a,b limits
# the workloads; --pg-url (or VCI_BENCH_PG_URL) enables the postgres backend.
#
# With --otel ENDPOINT an `otel` build also exports traces (service name
# vci.<backend>.<workload>) for scripts/profile/analyze.py; use RUST_LOG=
# info for coarse spans or info,vci=debug for function-level ones.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
VCI=$ROOT/target/release/vci
LABEL=run
WORK=${TMPDIR:-/tmp}/vci-bench
FILES=300
SIGNERS=3
BACKENDS=git-meta,sqlite
REPS=5
OUT=
OTEL=
PG_URL=${VCI_BENCH_PG_URL:-}
ONLY=
SEED_ONLY=

while [ $# -gt 0 ]; do
  case $1 in
    --vci) VCI=$2; shift 2 ;;
    --label) LABEL=$2; shift 2 ;;
    --work) WORK=$2; shift 2 ;;
    --files) FILES=$2; shift 2 ;;
    --signers) SIGNERS=$2; shift 2 ;;
    --backends) BACKENDS=$2; shift 2 ;;
    --reps) REPS=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --otel) OTEL=$2; shift 2 ;;
    --pg-url) PG_URL=$2; shift 2 ;;
    --only) ONLY=$2; shift 2 ;;
    --seed-only) SEED_ONLY=1; shift ;;
    -h|--help) sed -n 2,40p "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
VCI=$(readlink -f "$VCI")
OUT=${OUT:-$WORK/$LABEL.json}
mkdir -p "$WORK"
: > "$OUT.lines"
KEYS=$WORK/keys
mkdir -p "$KEYS"
for k in $(seq 1 "$SIGNERS"); do
  [ -f "$KEYS/k$k" ] || ssh-keygen -q -t ed25519 -N "" -f "$KEYS/k$k" -C "bench$k@example.com"
done

now_ns() { date +%s%N; }

# record BACKEND WORKLOAD MS
record() {
  printf '{"label":"%s","files":%s,"signers":%s,"backend":"%s","workload":"%s","ms":%s}\n' \
    "$LABEL" "$FILES" "$SIGNERS" "$1" "$2" "$3" >> "$OUT.lines"
}

wanted() { [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]; }

# store_env BACKEND: the environment that selects the backend (file stores sit
# in the git directory, so a copy of the repository is a copy of its store).
store_env() {
  case $1 in
    git-meta) echo "VCI_STORE=git-meta" ;;
    sqlite) echo "VCI_STORE=sqlite VCI_STORE_URL=sqlite:vci-bench.sqlite" ;;
    libsql) echo "VCI_STORE=libsql" ;;
    postgres) echo "VCI_STORE=postgres VCI_STORE_URL=$PG_URL" ;;
  esac
}

# vci DIR BACKEND WORKLOAD args...: run the binary in DIR with the backend's
# environment (and OTEL export when asked).
vcir() {
  local dir=$1 backend=$2 workload=$3; shift 3
  (
    cd "$dir"
    # shellcheck disable=SC2046
    env $(store_env "$backend" "$dir") TZ=UTC VCI_METRICS=0 \
      ${OTEL:+OTEL_EXPORTER_OTLP_ENDPOINT=$OTEL OTEL_SERVICE_NAME=vci.$backend.$workload \
        OTEL_BSP_MAX_QUEUE_SIZE=4000000 OTEL_BSP_MAX_EXPORT_BATCH_SIZE=8192 \
        OTEL_BSP_SCHEDULE_DELAY=500 RUST_LOG=${RUST_LOG:-info}} \
      "$VCI" "$@"
  )
}

# timed DIR BACKEND WORKLOAD args...: one timed run, ms on stdout.
timed() {
  local s e
  s=$(now_ns)
  vcir "$@" >/dev/null 2>&1 || true
  e=$(now_ns)
  echo $(( (e - s) / 1000000 ))
}

# measure BACKEND WORKLOAD PREP DIR args...: PREP (a shell function name, run
# before each repetition, untimed), then REPS timed runs.
measure() {
  local backend=$1 workload=$2 prep=$3 dir=$4; shift 4
  wanted "$workload" || return 0
  local ms
  # One untimed warm-up (page cache, dynamic linking).
  $prep "$dir" "$backend"; timed "$dir" "$backend" "$workload" "$@" >/dev/null
  for _ in $(seq 1 "$REPS"); do
    $prep "$dir" "$backend"
    ms=$(timed "$dir" "$backend" "$workload" "$@")
    record "$backend" "$workload" "$ms"
    printf '  %-12s %-11s %6s ms\n' "$backend" "$workload" "$ms" >&2
  done
}

gen_repo() {
  local d=$1 n=$2
  local origin=$d.origin.git
  rm -rf "$d" "$origin"
  git init -q --bare "$origin"
  mkdir -p "$d/src" "$d/lib"
  (
    cd "$d"
    git init -q -b main
    git config user.email bench@example.com
    git config user.name bench
    git remote add origin "$origin"
    echo '{"name":"web","version":"1.0.0","scripts":{"test":"node --test src/*.test.js"}}' > package.json
    echo 'module.exports = { shared: 1 };' > lib/shared.js
    for i in $(seq 1 "$n"); do
      echo "module.exports = { f: (x) => x + $i };" > "lib/m$i.js"
      cat > "src/t$i.test.js" <<T
const test = require('node:test'); const assert = require('node:assert');
const m = require('../lib/m$i.js'); const k = require('../lib/m$(( (i % n) + 1 )).js'); const s = require('../lib/shared.js');
test('t$i', () => { assert.equal(m.f(1) + k.f(1) + s.shared, 3 + $i + $(( (i % n) + 1 ))); });
T
    done
    "$VCI" init --adapter node-test --key "$KEYS/k1.pub" >/dev/null 2>&1
    for k in $(seq 2 "$SIGNERS"); do
      printf 'bench%s@example.com %s\n' "$k" "$(cut -d' ' -f1,2 "$KEYS/k$k.pub")" >> .vci/allowed_signers
    done
    git add -A
    git commit -qm init
    git push -q origin main
    git checkout -q -b feat
  )
}

# seed BACKEND: the attested repository for this backend, built once.
seed() {
  local backend=$1
  local tag=$FILES-$SIGNERS-$backend
  local seeddir=$WORK/seed-$tag
  if [ ! -d "$seeddir" ]; then
    echo "seeding $tag (vci run, $SIGNERS signers, $FILES files)" >&2
    gen_repo "$seeddir" "$FILES"
    if [ "$backend" = postgres ]; then
      psql "$PG_URL" -qc "DROP SCHEMA IF EXISTS vci CASCADE" >/dev/null 2>&1 || true
    fi
    local k s e
    for k in $(seq 1 "$SIGNERS"); do
      s=$(now_ns)
      vcir "$seeddir" "$backend" run-all run --key "$KEYS/k$k" >/dev/null 2>&1
      e=$(now_ns)
      [ "$k" = 1 ] && record "$backend" run-all $(( (e - s) / 1000000 ))
    done
  fi
  # shellcheck disable=SC2034
  SEED=$seeddir
}

# copy_repo BACKEND: a scratch copy of the seed (and of its origin).
copy_repo() {
  local backend=$1
  local d=$WORK/copy-$backend
  rm -rf "$d" "$d.origin.git"
  cp -a "$SEED" "$d"
  cp -a "$SEED.origin.git" "$d.origin.git"
  git -C "$d" remote set-url origin "$d.origin.git"
  # git-meta's remote ("meta") was set to the seed's origin by `vci init`.
  git -C "$d" remote get-url meta >/dev/null 2>&1 && git -C "$d" remote set-url meta "$d.origin.git"
  echo "$d"
}

prep_none() { :; }
prep_edit_shared() { echo "module.exports = { shared: $RANDOM };" > "$1/lib/shared.js"; }
prep_edit_one() { echo "module.exports = { f: (x) => x + $RANDOM };" > "$1/lib/m1.js"; }
prep_restore() { git -C "$1" checkout -q -- lib 2>/dev/null || true; }

run_backend() {
  local backend=$1
  echo "== $backend ($FILES files x $SIGNERS signers)" >&2
  seed "$backend"
  [ -z "$SEED_ONLY" ] || return 0
  local d
  d=$(copy_repo "$backend")
  local base=origin/main

  measure "$backend" plan-skip prep_none "$d" plan --base-ref $base
  measure "$backend" plan-all prep_edit_shared "$d" plan --base-ref $base
  prep_restore "$d"
  measure "$backend" plan-one prep_edit_one "$d" plan --base-ref $base
  prep_restore "$d"
  measure "$backend" store-info prep_none "$d" store info

  if wanted verify; then
    local rec=$WORK/record-$backend.vci
    "$HERE/record.py" "$d" "$backend" > "$rec" 2>/dev/null || true
    if [ -s "$rec" ]; then
      measure "$backend" verify prep_none "$d" verify "$rec" --base-ref $base
    fi
  fi

  measure "$backend" run-one prep_edit_one "$d" run src/t1.test.js --key "$KEYS/k1"
  prep_restore "$d"
  measure "$backend" prune-dry prep_none "$d" prune --dry-run

  if wanted prune && [ "$backend" != postgres ]; then
    local ms
    for _ in $(seq 1 "$REPS"); do
      d=$(copy_repo "$backend")
      ms=$(timed "$d" "$backend" prune prune --superseded)
      record "$backend" prune "$ms"
      printf '  %-12s %-11s %6s ms\n' "$backend" prune "$ms" >&2
    done
  fi

  if [ "$backend" = git-meta ]; then
    if wanted push-first; then
      local ms
      for _ in $(seq 1 "$REPS"); do
        d=$(copy_repo "$backend")
        ms=$(timed "$d" "$backend" push-first push)
        record "$backend" push-first "$ms"
        printf '  %-12s %-11s %6s ms\n' "$backend" push-first "$ms" >&2
      done
    fi
    if wanted push-one || wanted fetch-all; then
      d=$(copy_repo "$backend")
      vcir "$d" "$backend" push-first push >/dev/null 2>&1 || true
      prep_run_one() { prep_edit_one "$1"; vcir "$1" "$2" run-one run src/t1.test.js --key "$KEYS/k1" >/dev/null 2>&1 || true; }
      measure "$backend" push-one prep_run_one "$d" push
      prep_restore "$d"
      if wanted fetch-all; then
        local ms c
        for _ in $(seq 1 "$REPS"); do
          c=$WORK/clone
          rm -rf "$c"
          git clone -q "$d.origin.git" "$c" 2>/dev/null || git clone -q "$(git -C "$d" remote get-url origin)" "$c"
          git -C "$c" fetch -q origin 'refs/meta/*:refs/meta/*' 2>/dev/null || true
          ms=$(timed "$c" "$backend" fetch-all fetch)
          record "$backend" fetch-all "$ms"
          printf '  %-12s %-11s %6s ms\n' "$backend" fetch-all "$ms" >&2
        done
      fi
    fi
  fi
}

IFS=, read -ra BE <<< "$BACKENDS"
for b in "${BE[@]}"; do run_backend "$b"; done

[ -z "$SEED_ONLY" ] || exit 0
python3 - "$OUT.lines" "$OUT" <<'PY'
import json, statistics, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
groups = {}
for r in rows:
    groups.setdefault((r["backend"], r["workload"]), []).append(r["ms"])
out = {
    "label": rows[0]["label"] if rows else "",
    "files": rows[0]["files"] if rows else 0,
    "signers": rows[0]["signers"] if rows else 0,
    "results": [
        {"backend": b, "workload": w, "n": len(v), "median_ms": statistics.median(v), "min_ms": min(v), "max_ms": max(v), "samples": v}
        for (b, w), v in sorted(groups.items())
    ],
}
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(f"{'backend':10} {'workload':12} {'median':>8} {'min':>8}")
for r in out["results"]:
    print(f"{r['backend']:10} {r['workload']:12} {r['median_ms']:8.0f} {r['min_ms']:8.0f}")
PY
