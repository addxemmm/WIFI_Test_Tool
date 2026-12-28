#!/usr/bin/env bash
# Local build: Vue bundle -> embedded into the Go binary.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

cd "$ROOT/web"
if [ ! -d node_modules ]; then
  npm install --no-audit --no-fund
fi
npm run build

mkdir -p "$ROOT/internal/webui/dist"
find "$ROOT/internal/webui/dist" -mindepth 1 ! -name .gitkeep -delete
cp -r "$ROOT/web/dist/." "$ROOT/internal/webui/dist/"

cd "$ROOT"
mkdir -p bin
go build -trimpath -o bin/wifi-test-tool ./cmd/server
echo "[ok] built $ROOT/bin/wifi-test-tool"
