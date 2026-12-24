#!/usr/bin/env bash
# Select the runner's highest preinstalled Go matching ^1.25.0 (preferring
# hostedtoolcache so GOVERSION matches actions/setup-go@v5) without paying
# setup-go's action download, Node startup, or full `go env` dump, then emit
# go_ver, gocache, gomodcache, and optional overlay cache keys in a single
# `go env` invocation.
#
# Usage:
#   scripts/ci-setup-go.sh [--overlay-hash <hash>] [--export-gocache]
set -euo pipefail

export_gocache=0
overlay_hash=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --export-gocache)
      export_gocache=1
      shift
      ;;
    --overlay-hash)
      overlay_hash=${2:-}
      if [ -z "$overlay_hash" ]; then
        echo "ci-setup-go: --overlay-hash requires a value" >&2
        exit 2
      fi
      shift 2
      ;;
    *)
      echo "usage: scripts/ci-setup-go.sh [--overlay-hash <hash>] [--export-gocache]" >&2
      exit 2
      ;;
  esac
done

case "$(uname -m)" in
  x86_64|amd64) tool_arch="x64" ;;
  aarch64|arm64) tool_arch="arm64" ;;
  *) tool_arch="*" ;;
esac

toolcache_root="${AGENT_TOOLSDIRECTORY:-/opt/hostedtoolcache}/go"

go_bin=$(
  python3 - "$toolcache_root" "$tool_arch" <<'PY'
import glob, os, re, shutil, subprocess, sys

root, arch = sys.argv[1:3]

def parse_ver(s):
    m = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", s)
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    if major == 1 and minor >= 25:
        return (major, minor, patch)
    return None

candidates = []
for path in glob.glob(os.path.join(root, "*", arch, "bin", "go")):
    if not os.access(path, os.X_OK):
        continue
    ver_dir = os.path.basename(os.path.dirname(os.path.dirname(os.path.dirname(path))))
    ver = parse_ver("go" + ver_dir)
    if ver is not None:
        candidates.append((1, ver, path))

path_go = shutil.which("go")
if path_go and os.access(path_go, os.X_OK):
    try:
        out = subprocess.check_output([path_go, "version"], text=True, stderr=subprocess.DEVNULL)
        ver = parse_ver(out)
        if ver is not None:
            candidates.append((0, ver, path_go))
    except Exception:
        pass

if not candidates:
    sys.exit(1)

# Prefer highest semver, breaking ties in favor of hostedtoolcache.
candidates.sort(key=lambda item: (item[1], item[0]), reverse=True)
print(candidates[0][2])
PY
) || {
  echo "ci-setup-go: no preinstalled Go matching ^1.25.0 found under $toolcache_root or PATH" >&2
  exit 1
}

go_bin_dir=$(dirname "$go_bin")
export PATH="$go_bin_dir:$PATH"
if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$go_bin_dir" >> "$GITHUB_PATH"
fi

mapfile -t go_env_vals < <("$go_bin" env GOVERSION GOCACHE GOMODCACHE)
if [ "${#go_env_vals[@]}" -ne 3 ] || [ -z "${go_env_vals[0]}" ] || [ -z "${go_env_vals[1]}" ] || [ -z "${go_env_vals[2]}" ]; then
  echo "ci-setup-go: failed to read GOVERSION/GOCACHE/GOMODCACHE from $go_bin" >&2
  exit 1
fi

go_ver=${go_env_vals[0]}
gocache=${go_env_vals[1]}
gomodcache=${go_env_vals[2]}
runner_os=${RUNNER_OS:-Linux}

echo "ci-setup-go: using $go_bin ($go_ver)" >&2

emit_outputs() {
  echo "go_ver=$go_ver"
  echo "gocache=$gocache"
  echo "gomodcache=$gomodcache"
  if [ -n "$overlay_hash" ]; then
    echo "key=store-cli-go-overlay-v1-${runner_os}-${go_ver}-${overlay_hash}"
    echo "restore_key=store-cli-go-overlay-v1-${runner_os}-${go_ver}-"
  fi
}

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  emit_outputs >> "$GITHUB_OUTPUT"
else
  emit_outputs
fi

if [ "$export_gocache" -eq 1 ] && [ -n "${GITHUB_ENV:-}" ]; then
  echo "GOCACHE=$gocache" >> "$GITHUB_ENV"
fi
