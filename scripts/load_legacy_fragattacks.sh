#!/usr/bin/env bash
# Load the legacy FragAttacks base image (fragattacks:1.0).
# Usage: scripts/load_legacy_fragattacks.sh [image-tag] [path/to/fragattacks.tar.gz]
set -euo pipefail
IMAGE="${1:-fragattacks:1.0}"
ARCHIVE="${2:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if docker image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "[ok] image $IMAGE is already loaded"
  exit 0
fi

if [ -z "$ARCHIVE" ]; then
  for cand in \
    "$ROOT/../Fragattacks/docker_image/fragattacks.tar.gz" \
    "$ROOT/deploy/vm/fragattacks.tar.gz" \
    "./fragattacks.tar.gz"; do
    if [ -f "$cand" ]; then
      ARCHIVE="$cand"
      break
    fi
  done
fi

if [ -z "$ARCHIVE" ] || [ ! -f "$ARCHIVE" ]; then
  echo "legacy fragattacks.tar.gz not found." >&2
  echo "usage: $0 [image-tag] [path/to/fragattacks.tar.gz]" >&2
  echo "The archive ships with the original WIFI_tools/Fragattacks/docker_image/ directory." >&2
  exit 1
fi

echo "[*] loading $ARCHIVE ..."
docker load -i "$ARCHIVE"
echo "[ok] loaded; building WiFi Test Tool can now use the $IMAGE stage"
