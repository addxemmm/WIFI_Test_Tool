#!/bin/bash
# Entrypoint: prepare runtime directories, unblock rfkill (best effort) and
# hand PID 1 to the Go server so SIGTERM triggers graceful cleanup.
set -e

DATA_DIR="${WIFI_DATA_DIR:-/data}"
RUN_DIR="${WIFI_RUN_DIR:-/run/wifi-test-tool}"
mkdir -p "$RUN_DIR" "$DATA_DIR/captures" "$DATA_DIR/wordlists"

rfkill unblock wifi >/dev/null 2>&1 || true

echo "[wifi-test-tool] listening on ${WIFI_LISTEN:-0.0.0.0:18080}"
if [ -d /sys/class/net ]; then
  echo "[wifi-test-tool] host netns interfaces: $(ls /sys/class/net 2>/dev/null | tr '\n' ' ')"
fi
if [ -e /dev/kvm ]; then
  echo "[wifi-test-tool] /dev/kvm present (FragAttacks VM enabled when image is built)"
else
  echo "[wifi-test-tool] /dev/kvm missing: FragAttacks VM will report unavailable"
fi

exec /usr/local/bin/wifi-test-tool
