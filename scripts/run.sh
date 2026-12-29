#!/usr/bin/env bash
# Run WiFi Test Tool directly on a Linux host (outside Docker).
# Requires root (or CAP_NET_ADMIN/CAP_NET_RAW) for hotspot, monitor and frame
# injection operations; read-only pages/APIs can run without them.
# Usage: sudo scripts/run.sh [--no-build]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NO_BUILD=0

usage() {
  cat <<'EOF'
Run WiFi Test Tool locally on Linux.

Usage: sudo scripts/run.sh [options]

Options:
  --no-build   Run bin/wifi-test-tool without rebuilding
  -h, --help   Show this help

Environment (defaults shown):
  WIFI_LISTEN=0.0.0.0:18080
  WIFI_DATA_DIR=<repo>/data
  WIFI_CAPTURES_DIR=<WIFI_DATA_DIR>/captures
  WIFI_EVIDENCE_DIR=<WIFI_DATA_DIR>/evidence
  WIFI_RUN_DIR=/run/wifi-test-tool
  WIFI_WORDLIST_DIRS=<repo>/deploy/wordlists:<data>/wordlists
  WIFI_BUILTIN_WORDLIST=<repo>/deploy/wordlists/common-wifi.txt
  WIFI_AP_IP=192.168.12.1
  WIFI_PORTAL_PORT=80

For a containerized deployment use docker compose (see docs/DEPLOY.md).
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) NO_BUILD=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [ "$(uname -s)" != "Linux" ]; then
  echo "[!] scripts/run.sh requires Linux (wireless tools operate on the host network namespace)" >&2
  exit 1
fi

if [ "$NO_BUILD" -eq 0 ]; then
  "$ROOT/scripts/build.sh"
fi

BIN="$ROOT/bin/wifi-test-tool"
if [ ! -x "$BIN" ]; then
  echo "[!] $BIN not found; run scripts/build.sh first or omit --no-build" >&2
  exit 1
fi

export WIFI_LISTEN="${WIFI_LISTEN:-0.0.0.0:18080}"
export WIFI_DATA_DIR="${WIFI_DATA_DIR:-$ROOT/data}"
export WIFI_CAPTURES_DIR="${WIFI_CAPTURES_DIR:-$WIFI_DATA_DIR/captures}"
export WIFI_EVIDENCE_DIR="${WIFI_EVIDENCE_DIR:-$WIFI_DATA_DIR/evidence}"
export WIFI_RUN_DIR="${WIFI_RUN_DIR:-/run/wifi-test-tool}"
export WIFI_WORDLIST_DIRS="${WIFI_WORDLIST_DIRS:-$ROOT/deploy/wordlists:$WIFI_DATA_DIR/wordlists}"
export WIFI_WORDLIST_UPLOAD_DIR="${WIFI_WORDLIST_UPLOAD_DIR:-$WIFI_DATA_DIR/wordlists}"
export WIFI_BUILTIN_WORDLIST="${WIFI_BUILTIN_WORDLIST:-$ROOT/deploy/wordlists/common-wifi.txt}"
export WIFI_AP_IP="${WIFI_AP_IP:-192.168.12.1}"
export WIFI_PORTAL_PORT="${WIFI_PORTAL_PORT:-80}"

mkdir -p "$WIFI_DATA_DIR" "$WIFI_RUN_DIR" "$WIFI_WORDLIST_UPLOAD_DIR" \
  "$WIFI_CAPTURES_DIR" "$WIFI_EVIDENCE_DIR" 2>/dev/null || {
  echo "[!] cannot create runtime directories; run with sudo or set WIFI_RUN_DIR/WIFI_DATA_DIR" >&2
  exit 1
}

if [ "$(id -u)" -ne 0 ]; then
  echo "[warn] not running as root: hotspot, monitor, frame injection and admin operations may fail" >&2
fi

echo "[*] starting WiFi Test Tool on http://$WIFI_LISTEN"
echo "[*] data=$WIFI_DATA_DIR run=$WIFI_RUN_DIR"
exec "$BIN"
