#!/usr/bin/env bash
# Run servers/NAME/smoke.sh inside IMAGE, offline. Usage: run.sh NAME IMAGE
set -euo pipefail
[ "$#" -eq 2 ] || { echo "usage: $0 NAME IMAGE" >&2; exit 2; }
name=$1
image=$2
root=$(cd "$(dirname "$0")/.." && pwd)
script="$root/servers/$name/smoke.sh"
[ -f "$script" ] || { echo "smoke: servers/$name/smoke.sh is missing" >&2; exit 1; }

stage=$(mktemp -d)
container=""
cleanup() {
  [ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$stage"
}
trap cleanup EXIT
mkdir "$stage/smoke"
cp "$root/smoke/lib.sh" "$root/smoke/mcp_probe.py" "$stage/smoke/"
cp "$script" "$stage/smoke/smoke.sh"
# Fixed, non-writable modes, whatever the caller's umask is.
chmod 0755 "$stage/smoke"
chmod 0644 "$stage/smoke/"*

# The image's own user runs the script. No network: every upstream a server
# would call is unreachable, which is the point.
container=$(docker create --network none --cap-drop ALL --security-opt no-new-privileges \
  --shm-size 256m --entrypoint /bin/sh "$image" /smoke/smoke.sh)
# Copied in, not bind-mounted: a VM-based Docker (Colima, for one) can mount an empty directory.
# macOS tar adds extended attributes that `docker cp` refuses, so turn them off there.
tar_flags=()
if [ "$(uname -s)" = Darwin ]; then tar_flags=(--no-mac-metadata --no-xattrs); fi
tar ${tar_flags[@]+"${tar_flags[@]}"} -C "$stage" -cf - smoke | docker cp - "$container:/"
status=0
timeout_cmd=()
if command -v timeout >/dev/null; then timeout_cmd=(timeout "${SMOKE_TIMEOUT:-300}"); fi
${timeout_cmd[@]+"${timeout_cmd[@]}"} docker start --attach "$container" || status=$?
code=$(docker inspect --format '{{.State.ExitCode}}' "$container")
if [ "$status" -ne 0 ] || [ "$code" -ne 0 ]; then
  echo "smoke: $name FAILED (exit $code)" >&2
  exit 1
fi
echo "smoke: $name passed"
