# syntax=docker/dockerfile:1
# WiFi Test Tool — single container with Go backend, embedded Vue console,
# Wi-Fi test toolchain and the FragAttacks QEMU/KVM verification VM.
#
# Build bases are deliberately limited to ubuntu:22.04 and the legacy
# fragattacks:1.0 image (loaded from the original WIFI_tools archive):
#   scripts/load_legacy_fragattacks.sh
# Node.js and Go toolchains are downloaded as official tarballs inside the
# build stages, so the build does not depend on pulling large language images
# (important behind slow/blocked Docker Hub mirrors). Override GO_MIRROR /
# NODE_MIRROR with a local mirror if needed.
#
# The host kernel and wireless drivers are never modified.

ARG UBUNTU_IMAGE=ubuntu:22.04
ARG FRAG_LEGACY_IMAGE=fragattacks:1.0
ARG GO_VERSION=1.22.12
ARG NODE_VERSION=20.19.0
ARG GO_MIRROR=https://go.dev/dl
ARG NODE_MIRROR=https://nodejs.org/dist
ARG NPM_REGISTRY=https://registry.npmjs.org
ARG OCI_VERSION=1.0.0
ARG OCI_REVISION=unknown
ARG OCI_SOURCE=https://github.com/addxemmm/WIFI_Test_Tool

# ---------- legacy FragAttacks rootfs (Ubuntu 20.04 + Linux 5.8 + patched drivers) ----------
FROM ${FRAG_LEGACY_IMAGE} AS fragroot

# ---------- stage 1: Vue frontend ----------
FROM ${UBUNTU_IMAGE} AS web-builder
ARG NODE_VERSION
ARG NODE_MIRROR
ARG NPM_REGISTRY
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in amd64) NARCH=x64 ;; arm64) NARCH=arm64 ;; *) echo "unsupported arch $ARCH" >&2; exit 1 ;; esac; \
    curl -fsSL "${NODE_MIRROR}/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NARCH}.tar.xz" -o /tmp/node.tar.xz; \
    mkdir -p /usr/local/lib/nodejs; \
    tar -xJf /tmp/node.tar.xz -C /usr/local/lib/nodejs --strip-components=1; \
    ln -sf /usr/local/lib/nodejs/bin/node /usr/local/bin/node; \
    ln -sf /usr/local/lib/nodejs/bin/npm /usr/local/bin/npm; \
    ln -sf /usr/local/lib/nodejs/bin/npx /usr/local/bin/npx; \
    rm -f /tmp/node.tar.xz; \
    node --version; npm --version
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm install --no-audit --no-fund --registry="${NPM_REGISTRY}" --fetch-retries=5 --fetch-timeout=120000
COPY web/ ./
RUN npm run build

# ---------- stage 2: Go backend (embeds the built frontend) ----------
FROM ${UBUNTU_IMAGE} AS go-builder
ARG GO_VERSION
ARG GO_MIRROR
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    curl -fsSL "${GO_MIRROR}/go${GO_VERSION}.linux-${ARCH}.tar.gz" -o /tmp/go.tar.gz; \
    tar -xzf /tmp/go.tar.gz -C /usr/local; \
    rm -f /tmp/go.tar.gz; \
    /usr/local/go/bin/go version
ENV PATH=/usr/local/go/bin:$PATH CGO_ENABLED=0 GOOS=linux
WORKDIR /src
COPY go.mod version.go ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/web/dist ./internal/webui/dist
RUN go build -trimpath -ldflags "-s -w" -o /out/wifi-test-tool ./cmd/server

# ---------- stage 3: FragAttacks VM disk image ----------
FROM ${UBUNTU_IMAGE} AS vm-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      e2fsprogs qemu-utils ca-certificates linux-firmware \
 && rm -rf /var/lib/apt/lists/*
COPY --from=fragroot / /fragroot
COPY deploy/docker/fragagent/init.sh /fragroot/init
COPY deploy/docker/fragagent/agent.py /fragroot/opt/fragagent/agent.py
RUN set -eux; \
    mkdir -p /out /fragroot/opt/fragagent /fragroot/var/log /fragroot/usr/lib/firmware/mediatek; \
    chmod +x /fragroot/init /fragroot/opt/fragagent/agent.py; \
    printf 'fragattacks\n' > /fragroot/etc/hostname; \
    printf '127.0.0.1\tlocalhost\n127.0.1.1\tfragattacks\n' > /fragroot/etc/hosts; \
    printf '# root filesystem is mounted from the kernel cmdline (root=/dev/vda)\n' > /fragroot/etc/fstab; \
    rm -f /fragroot/etc/resolv.conf; \
    printf 'nameserver 10.0.2.3\n' > /fragroot/etc/resolv.conf; \
    # MT76x2u firmware required by the patched 5.8 mt76 driver (from linux-firmware).
    for f in /lib/firmware/mediatek/mt7662*.bin /lib/firmware/mediatek/mt7612*.bin /lib/firmware/mediatek/mt76*.bin; do \
      if [ -e "$f" ]; then cp -fL "$f" /fragroot/usr/lib/firmware/mediatek/; fi; \
    done; \
    # Trim build-only content to keep the qcow2 small.
    rm -rf /fragroot/usr/src /fragroot/root/.cache /fragroot/var/cache/apt /fragroot/var/lib/apt/lists \
           /fragroot/lib/modules/5.15.0-41-generic /fragroot/usr/lib/modules/5.15.0-41-generic; \
    truncate -s 6G /out/fragattacks-vm.raw; \
    mkfs.ext4 -q -F -L fragroot -d /fragroot /out/fragattacks-vm.raw; \
    qemu-img convert -c -f raw -O qcow2 /out/fragattacks-vm.raw /out/fragattacks-vm.qcow2; \
    rm -f /out/fragattacks-vm.raw; \
    cp /fragroot/boot/vmlinuz-5.8.0-63-generic /out/vmlinuz; \
    cp /fragroot/boot/initrd.img-5.8.0-63-generic /out/initrd.img; \
    ls -lh /out

# ---------- stage 4: runtime ----------
FROM ${UBUNTU_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      aircrack-ng mdk4 hostapd dnsmasq-base \
      iw wireless-tools rfkill iproute2 iptables iputils-ping net-tools \
      tcpdump tshark macchanger usbutils pciutils kmod procps psmisc \
      ca-certificates qemu-system-x86 qemu-utils \
 && rm -rf /var/lib/apt/lists/*

COPY --from=go-builder /out/wifi-test-tool /usr/local/bin/wifi-test-tool
COPY deploy/wordlists/common-wifi.txt /usr/share/wifi-test-tool/wordlists/common-wifi.txt
COPY --from=vm-builder /out/vmlinuz /opt/fragattacks/vmlinuz
COPY --from=vm-builder /out/initrd.img /opt/fragattacks/initrd.img
COPY --from=vm-builder /out/fragattacks-vm.qcow2 /opt/fragattacks/fragattacks-vm.qcow2
COPY deploy/docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
 && mkdir -p /data/captures /data/wordlists /run/wifi-test-tool

ENV WIFI_LISTEN=0.0.0.0:18080 \
    WIFI_DATA_DIR=/data \
    WIFI_RUN_DIR=/run/wifi-test-tool \
    WIFI_FRAG_VM=auto \
    WIFI_FRAG_KERNEL=/opt/fragattacks/vmlinuz \
    WIFI_FRAG_INITRD=/opt/fragattacks/initrd.img \
    WIFI_FRAG_DISK=/opt/fragattacks/fragattacks-vm.qcow2 \
    WIFI_FRAG_SERIAL_LOG=/run/wifi-test-tool/frag-vm-serial.log \
    WIFI_BUILTIN_WORDLIST=/usr/share/wifi-test-tool/wordlists/common-wifi.txt

EXPOSE 18080
ENTRYPOINT ["/entrypoint.sh"]

ARG OCI_VERSION
ARG OCI_REVISION
ARG OCI_SOURCE
LABEL org.opencontainers.image.version="${OCI_VERSION}" \
      org.opencontainers.image.revision="${OCI_REVISION}" \
      org.opencontainers.image.source="${OCI_SOURCE}" \
      org.opencontainers.image.title="WiFi Test Tool"
