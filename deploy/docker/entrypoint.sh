#!/bin/bash
# Entrypoint: prepare runtime directories, unblock rfkill (best effort), run the
# MT7612U storage-mode auto switch and hand PID 1 to the Go server so SIGTERM
# triggers graceful cleanup.
set -e

DATA_DIR="${WIFI_DATA_DIR:-/data}"
RUN_DIR="${WIFI_RUN_DIR:-/run/wifi-test-tool}"
mkdir -p "$RUN_DIR" "$DATA_DIR/captures" "$DATA_DIR/wordlists" "$DATA_DIR/evidence"

rfkill unblock wifi >/dev/null 2>&1 || true

echo "[wifi-test-tool] listening on ${WIFI_LISTEN:-0.0.0.0:18080}"
if [ -d /sys/class/net ]; then
  echo "[wifi-test-tool] host netns interfaces: $(ls /sys/class/net 2>/dev/null | tr '\n' ' ')"
fi

# Some MediaTek MT7612U adapters (e.g. Mercusys/MERCURY) power up as a virtual
# CD-ROM (USB ID 0e8d:2870) and need a SCSI START_STOP_UNIT eject to expose the
# Wi-Fi interface (2c4e:0103). Run the switch inside this container through
# /dev/bus/usb so the host needs no udev rule or usb_modeswitch package.
auto_switch_mediatek() {
  local max_retries=5
  local backoff=(2 4 8 16 60) # seconds between attempts: initial try + up to 5 retries
  local stop=0
  local sleep_pid=""
  local -A attempts=()
  local -A next_attempt=()
  local -A exhausted=()

  trap 'stop=1; if [ -n "${sleep_pid:-}" ]; then kill "$sleep_pid" 2>/dev/null || true; fi' TERM INT

  pause() {
    sleep "$1" &
    sleep_pid=$!
    wait "$sleep_pid" 2>/dev/null || true
    sleep_pid=""
    [ "$stop" -eq 0 ]
  }

  while [ "$stop" -eq 0 ]; do
    local d key count now attempt delay
    now="$(date +%s)"
    for d in /sys/bus/usb/devices/*; do
      [ -f "$d/idVendor" ] || continue
      if [ "$(cat "$d/idVendor" 2>/dev/null)" != "0e8d" ] || [ "$(cat "$d/idProduct" 2>/dev/null)" != "2870" ]; then
        unset 'attempts[$d]' 'next_attempt[$d]' 'exhausted[$d]' 2>/dev/null || true
        continue
      fi
      key="$d"
      count="${attempts[$key]:-0}"
      if [ "$count" -gt "$max_retries" ]; then
        if [ "${exhausted[$key]:-0}" != "1" ]; then
          echo "[wifi-test-tool] MediaTek 0e8d:2870 still in storage mode after $max_retries retries; giving up on $key"
          exhausted[$key]=1
        fi
        continue
      fi
      if [ "$now" -lt "${next_attempt[$key]:-0}" ]; then
        continue
      fi
      attempt=$((count + 1))
      attempts[$key]="$attempt"
      if [ "$attempt" -eq 1 ]; then
        echo "[wifi-test-tool] MediaTek 0e8d:2870 in storage mode -> switching to Wi-Fi mode (2c4e:0103)"
      else
        echo "[wifi-test-tool] MediaTek 0e8d:2870 still in storage mode -> switch retry $((attempt - 1))/$max_retries"
      fi
      usb_modeswitch -K -W -v 0e8d -p 2870 2>&1 | sed 's/^/[usb_modeswitch] /' || true
      if [ "$attempt" -le "$max_retries" ]; then
        delay="${backoff[$((attempt - 1))]}"
        next_attempt[$key]=$((now + delay))
      fi
    done
    pause 2 || break
  done
}
if command -v usb_modeswitch >/dev/null 2>&1 && [ -d /dev/bus/usb ]; then
  auto_switch_mediatek &
fi

exec /usr/local/bin/wifi-test-tool
