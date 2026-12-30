#!/usr/bin/env bash
# Local build: Vue bundle -> embedded into the Go binary.
# Usage: scripts/build.sh [--skip-web]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SKIP_WEB=0

usage() {
  cat <<'EOF'
Build WiFi Test Tool locally.

Usage: scripts/build.sh [options]

Options:
  --skip-web   Reuse existing internal/webui/dist (skip frontend build)
  -h, --help   Show this help

Environment:
  GO   Go binary to use (default: go)
  NPM  npm binary to use (default: npm)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-web) SKIP_WEB=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

GO_BIN="${GO:-go}"
NPM_BIN="${NPM:-npm}"

if ! command -v "$GO_BIN" >/dev/null 2>&1; then
  echo "[!] go is required (Go 1.22+)" >&2
  exit 1
fi

if [ "$SKIP_WEB" -eq 0 ]; then
  if ! command -v "$NPM_BIN" >/dev/null 2>&1; then
    echo "[!] npm is required (Node.js 20+); use --skip-web to reuse existing dist" >&2
    exit 1
  fi
  cd "$ROOT/web"
  if [ ! -d node_modules ]; then
    echo "[*] installing frontend dependencies"
    if [ -f package-lock.json ]; then
      "$NPM_BIN" ci --no-audit --no-fund
    else
      "$NPM_BIN" install --no-audit --no-fund
    fi
  fi
  "$NPM_BIN" run build

  mkdir -p "$ROOT/internal/webui/dist"
  find "$ROOT/internal/webui/dist" -mindepth 1 ! -name .gitkeep -delete
  cp -r "$ROOT/web/dist/." "$ROOT/internal/webui/dist/"
fi

cd "$ROOT"
mkdir -p bin
"$GO_BIN" build -trimpath -ldflags "-s -w" -o bin/wifi-test-tool ./cmd/server
echo "[ok] built $ROOT/bin/wifi-test-tool"
