#!/bin/sh
# Minimal PID 1 for the FragAttacks VM.
# The legacy fragattacks:1.0 rootfs is a container image without systemd (and
# without iproute2), so this script mounts pseudo filesystems, configures the
# QEMU user-mode network with net-tools, preloads the patched wireless drivers
# and supervises the agent process.

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root

log() {
  echo "[frag-init] $*" > /dev/console 2>/dev/null || true
}

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs -o mode=1777 tmpfs /tmp 2>/dev/null || true
mount -t tmpfs -o mode=1777 tmpfs /dev/shm 2>/dev/null || true
mount -t tmpfs tmpfs /run 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /run/lock /var/log 2>/dev/null || true
log "pseudo filesystems mounted"

hostname fragattacks 2>/dev/null || true

# QEMU user-mode (SLIRP) network: guest 10.0.2.15/24, gateway 10.0.2.2.
# The legacy rootfs ships net-tools (ifconfig/route) but not iproute2.
ifconfig lo 127.0.0.1 up 2>/dev/null || true
ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up 2>/dev/null || true
route add default gw 10.0.2.2 2>/dev/null || true
rm -f /etc/resolv.conf
echo "nameserver 10.0.2.3" > /etc/resolv.conf
log "network configured: $(ifconfig eth0 2>/dev/null | head -2 | tr '\n' ' ')"

# Load the wireless stack and patched fragattacks drivers. The QEMU usb-host
# device is present before init runs, so loading the modules triggers kernel
# autoprobe; missing modules (for absent hardware) are ignored.
for module in cfg80211 mac80211 \
              mt76 mt76-usb mt76x02-lib mt76x02-usb mt76x2-common mt76x2u mt76x0u \
              ath9k_hw ath9k_common ath9k_htc rtl8xxxu; do
  modprobe "$module" 2>/dev/null || true
done
log "wireless modules loaded: $(lsmod 2>/dev/null | grep -E 'mac80211|mt76x2u|ath9k_htc|rtl8xxxu' | awk '{print $1}' | tr '\n' ' ')"

# Give USB devices time to enumerate and drivers to bind.
sleep 1
log "detected wireless interfaces: $(ls /sys/class/net/*/wireless 2>/dev/null | awk -F/ '{print $(NF-1)}' | tr '\n' ' ')"

# Supervise the FragAttacks agent; PID 1 stays resident here.
(
  while true; do
    log "starting agent"
    /usr/bin/python3 /opt/fragagent/agent.py >> /var/log/fragagent.log 2>&1
    sleep 2
  done
) &

while true; do
  sleep 3600
done
