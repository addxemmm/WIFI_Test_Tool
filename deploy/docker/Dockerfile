# syntax=docker/dockerfile:1
# WiFi Test Tool — single Docker container with the Go backend, embedded Vue
# console and the Wi-Fi test toolchain (aircrack-ng, mdk4, hostapd, dnsmasq,
# tcpdump, tshark, iw, usb-modeswitch).
#
# The container shares the host Linux kernel and does not load custom kernel
# modules. Only ubuntu:22.04 is pulled as a base image; Node.js and Go
# toolchains are downloaded as official tarballs inside the build stages so
# the build works behind slow Docker Hub mirrors. Override GO_MIRROR /
# NODE_MIRROR / NPM_REGISTRY when needed.

ARG UBUNTU_IMAGE=ubuntu:22.04
ARG GO_VERSION=1.22.12
ARG NODE_VERSION=20.19.0
ARG GO_MIRROR=https://go.dev/dl
ARG NODE_MIRROR=https://nodejs.org/dist
ARG NPM_REGISTRY=https://registry.npmjs.org
ARG OCI_VERSION=1.0.0
ARG OCI_REVISION=unknown
ARG OCI_SOURCE=https://github.com/addxemmm/WIFI_Test_Tool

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
RUN npm ci --no-audit --no-fund --registry="${NPM_REGISTRY}" --fetch-retries=5 --fetch-timeout=120000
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

# ---------- stage 3: runtime ----------
FROM ${UBUNTU_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      aircrack-ng mdk4 hostapd dnsmasq-base \
      iw wireless-tools rfkill iproute2 iptables iputils-ping net-tools \
      tcpdump tshark macchanger usbutils pciutils kmod procps psmisc \
      usb-modeswitch usb-modeswitch-data \
      ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

COPY --from=go-builder /out/wifi-test-tool /usr/local/bin/wifi-test-tool
COPY deploy/wordlists/common-wifi.txt /usr/share/wifi-test-tool/wordlists/common-wifi.txt
COPY deploy/docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
 && mkdir -p /data/captures /data/wordlists /data/evidence /run/wifi-test-tool

ENV WIFI_LISTEN=0.0.0.0:18080 \
    WIFI_AP_IP=192.168.12.1 \
    WIFI_PORTAL_PORT=80 \
    WIFI_DATA_DIR=/data \
    WIFI_CAPTURES_DIR=/data/captures \
    WIFI_EVIDENCE_DIR=/data/evidence \
    WIFI_WORDLIST_DIRS=/usr/share/wifi-test-tool/wordlists:/data/wordlists \
    WIFI_WORDLIST_UPLOAD_DIR=/data/wordlists \
    WIFI_RUN_DIR=/run/wifi-test-tool \
    WIFI_BUILTIN_WORDLIST=/usr/share/wifi-test-tool/wordlists/common-wifi.txt \
    WIFI_TOOLS_DIR=/usr/share/wifi-test-tool

EXPOSE 18080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 \
  CMD listen="${WIFI_LISTEN:-0.0.0.0:18080}"; port="${listen##*:}"; curl -fsS -m 3 "http://127.0.0.1:${port}/api/v1/health" >/dev/null || exit 1
ENTRYPOINT ["/entrypoint.sh"]

ARG OCI_VERSION
ARG OCI_REVISION
ARG OCI_SOURCE
LABEL org.opencontainers.image.version="${OCI_VERSION}" \
      org.opencontainers.image.revision="${OCI_REVISION}" \
      org.opencontainers.image.source="${OCI_SOURCE}" \
      org.opencontainers.image.title="WiFi Test Tool" \
      org.opencontainers.image.description="All-in-one Wi-Fi security testing and compliance assessment platform" \
      org.opencontainers.image.licenses="MIT"
