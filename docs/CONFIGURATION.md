# 配置参考

> [项目主页](../README.md) · [文档索引](README.md) · [安全策略](../SECURITY.md)

WiFi Test Tool 不依赖配置文件或数据库，全部运行时配置通过环境变量提供，容器部署时由 `deploy/docker/docker-compose.yml` 与项目根目录 `.env` 注入。

## 目录

- [1. 配置方式](#1-配置方式)
- [2. 应用运行时变量](#2-应用运行时变量)
- [3. 构建与镜像变量](#3-构建与镜像变量)
- [4. 网络、容器与权限](#4-网络容器与权限)
- [5. 上传与资源限制](#5-上传与资源限制)
- [6. 数据与持久化](#6-数据与持久化)
- [7. 配置校验清单](#7-配置校验清单)

## 1. 配置方式

```bash
cp .env.example .env
# 编辑 .env 后使用 --env-file 显式加载：
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d
```

说明：

- `.env` 已被 `.gitignore` 忽略，不要提交到仓库。
- 使用 [`scripts/deploy_to_remote.py`](../scripts/deploy_to_remote.py) 部署时，脚本会透传本地已导出的 `WIFI_*` 构建/运行变量（见脚本中的 `ENV_KEYS`）；远端持久化 `.env` 请放在 `<remote-dir>/.env`（项目根目录，不要放在 `deploy/docker/.env`，因为部署同步时会覆盖 `deploy/` 目录）。
- 未在 `.env` 中设置的项目使用下表默认值。

## 2. 应用运行时变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_LISTEN` | `0.0.0.0:18080` | Web/API 监听地址；修改端口后访问地址与 Docker `HEALTHCHECK` 端口随之变化 |
| `WIFI_API_TOKEN` | 空（不鉴权） | 可选 API 令牌；非空时除 `GET /api/v1/health` 外所有 `/api/v1` 请求需携带 `Authorization: Bearer <token>` 或 `X-API-Key: <token>`，否则返回 401 |
| `WIFI_DATA_DIR` | `/data` | 持久化数据根目录 |
| `WIFI_CAPTURES_DIR` | `<WIFI_DATA_DIR>/captures` | 抓包保存目录（握手、明文、WIDS、上传 PCAP） |
| `WIFI_EVIDENCE_DIR` | `<WIFI_DATA_DIR>/evidence` | 合规证据文件目录 |
| `WIFI_WORDLIST_DIRS` | `/usr/share/wifi-test-tool/wordlists:<WIFI_DATA_DIR>/wordlists` | 字典搜索路径列表，支持 `:`、`,`、`;` 分隔 |
| `WIFI_WORDLIST_UPLOAD_DIR` | `<WIFI_DATA_DIR>/wordlists` | 上传字典保存目录 |
| `WIFI_BUILTIN_WORDLIST` | `/usr/share/wifi-test-tool/wordlists/common-wifi.txt` | 内置弱口令字典路径（规则扩展的基词表） |
| `WIFI_RUN_DIR` | `/run/wifi-test-tool` | 运行期临时目录（热点配置、自定义密码临时文件、扩展字典等） |
| `WIFI_TOOLS_DIR` | `/usr/share/wifi-test-tool` | 内置资源目录 |
| `WIFI_AP_IP` | `192.168.12.1` | 热点网关与钓鱼门户绑定 IP（非 IPv4 时回退默认值） |
| `WIFI_AP_DHCP_START` | 由 `WIFI_AP_IP` 自动派生为 `<ap_prefix>.10`（默认 `192.168.12.10`） | 热点 DHCP 地址池起始 |
| `WIFI_AP_DHCP_END` | 由 `WIFI_AP_IP` 自动派生为 `<ap_prefix>.200`（默认 `192.168.12.200`） | 热点 DHCP 地址池结束 |
| `WIFI_PORTAL_PORT` | `80` | 钓鱼门户 HTTP 端口 |
| `WIFI_HOSTAPD` | `hostapd` | hostapd 可执行文件路径 |
| `WIFI_DNSMASQ` | `dnsmasq` | dnsmasq 可执行文件路径 |
| `WIFI_HOSTAPD_CLI` | `hostapd_cli` | hostapd_cli 可执行文件路径 |
| `TZ` | `Asia/Shanghai` | 容器时区（影响任务时间、报告时间戳） |

> 未显式设置 `WIFI_AP_DHCP_START` / `WIFI_AP_DHCP_END` 时，DHCP 地址池会按 `WIFI_AP_IP` 的 `/24` 前缀自动派生为 `<prefix>.10`–`<prefix>.200`（例如 `192.168.12.1` 对应 `192.168.12.10`–`192.168.12.200`）。

修改热点网段（`WIFI_AP_IP` / DHCP 范围）时，请确保：

- IP 与地址池位于同一 `/24` 子网（当前实现固定前缀 `24`、掩码 `255.255.255.0`）；
- 不与宿主机其他接口、测试目标或上传链路网段冲突；
- 钓鱼门户端口 `WIFI_PORTAL_PORT` 未被宿主机其他服务占用（占用时启动门户返回 409）。

## 3. 构建与镜像变量

这些变量由 Docker Compose 传入 Dockerfile 构建阶段或镜像元数据：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_IMAGE` | `wifi-test-tool:1.1.0` | 本地镜像名称与标签 |
| `WIFI_UBUNTU_IMAGE` | `ubuntu:22.04` | 基础镜像（可用内部镜像仓库覆盖） |
| `WIFI_GO_VERSION` | `1.22.12` | Go 工具链版本（构建阶段下载 tarball） |
| `WIFI_NODE_VERSION` | `20.19.0` | Node.js 版本（构建阶段下载 tarball） |
| `WIFI_GO_MIRROR` | `https://go.dev/dl` | Go 下载源前缀 |
| `WIFI_NODE_MIRROR` | `https://nodejs.org/dist` | Node.js 下载源前缀 |
| `WIFI_NPM_REGISTRY` | `https://registry.npmjs.org` | npm registry |
| `WIFI_VERSION` | `1.1.0` | 写入 OCI 镜像标签 `org.opencontainers.image.version` |
| `WIFI_REVISION` | `unknown` | 写入 OCI 镜像标签 `org.opencontainers.image.revision`（建议传 git commit） |

国内环境常用配置：

```ini
WIFI_GO_MIRROR=https://mirrors.aliyun.com/golang
WIFI_NODE_MIRROR=https://npmmirror.com/mirrors/node
WIFI_NPM_REGISTRY=https://registry.npmmirror.com
```

## 4. 网络、容器与权限

`deploy/docker/docker-compose.yml` 的关键运行参数：

- `network_mode: host`：hostapd、dnsmasq、mdk4、aireplay-ng、tcpdump、tshark 直接操作宿主机网络命名空间中的无线接口；Web 端口直接监听宿主机 `WIFI_LISTEN`。
- `privileged: true`：需要 `NET_ADMIN` / `NET_RAW` 等进行接口模式切换、monitor 接口创建、帧注入、热点 IP/iptables 配置与抓包。
- `init: true`：启用容器 init 进程回收子进程并转发信号，配合 `stop_grace_period: 25s` 实现优雅停止。
- `/dev/bus/usb:/dev/bus/usb`：仅用于容器内 `usb_modeswitch` 将 MediaTek MT7612U 从虚拟 CD-ROM 模式（`0e8d:2870`）切到 Wi-Fi 模式（`2c4e:0103`）；不修改宿主机内核或驱动。
- `wifi-data:/data`：命名卷，保存抓包、上传字典与合规证据。

无线接口限制：

- 需要宿主机原生驱动支持 `nl80211`、managed/monitor/AP 模式与帧注入。
- 默认路由上行接口统一受 `RejectIfUplink` 保护：热点、DeAuth、握手抓包、DoS、WIDS 默认拒绝占用并返回 409，需显式 `force=true` 才能覆盖；Web 界面默认隐藏上行接口，需勾选覆盖选项后才允许选择。
- 进程级 per-PHY 独占租约（`ReservePHY`）覆盖扫描、monitor 任务（DeAuth/握手/DoS/WIDS）、热点与钓鱼门户；冲突返回 409 并在 `GET /api/v1/interfaces` 的 `busy_by` 中显示当前所有者。
- 任务运行期间会在同一 phy 上创建临时 monitor 接口（`wttmonN`），任务结束自动删除并释放 PHY 租约；同一接口被热点/钓鱼/其他任务占用时返回 409。

## 5. 上传与资源限制

| 项目 | 限制 | 说明 |
| --- | --- | --- |
| 抓包文件 | 64 MiB | `POST /analysis/pcap/upload` 上传（`.pcap/.pcapng/.cap`）；空文件与超限上传被拒绝 |
| 字典文件 | 64 MiB / 字典，自定义密码 4 MiB | 字典上传（multipart 或 JSON `content`） |
| 自定义密码 | 4 MiB | `POST /crack` 的 `words` 字段 |
| 合规证据文件 | 32 MiB / 文件 | 合规证据上传接口 |
| 规则扩展候选 | 最多 3,000,000 条 | 内置 370 词词典约生成 1,456,896 条候选 |
| 端口扫描 | 最多 2048 个端口 | 自定义端口列表/区间合并去重后限制 |
| 内存任务 | 最多保留 100 个任务 | 超出后淘汰最旧任务 |
| 合规评估 | 最多保留 100 个评估 | 元数据原子持久化到 `/data/evidence/<id>/assessment.json` 并在重启后重载，证据文件在磁盘 |
| 钓鱼提交 | 每个门户会话最多 200 条 | 仅内存，重启/下次启动清空 |
| 抓包 HTTP 请求样本 | 最多 200 条（`http_requests_truncated` 标记截断） | 明文/PCAP 分析结果；明文凭据最多 100 条 |

## 6. 数据与持久化

| 路径 | 内容 | 重启后 |
| --- | --- | --- |
| `/data/captures` | `hs-*.cap`、`plain-*.pcap`、`wids-*.pcap`、`up-*.pcap`、`fieldtest.pcap` 等 | 保留 |
| `/data/wordlists` | 用户上传字典（内置字典位于镜像 `/usr/share/wifi-test-tool/wordlists/`） | 保留 |
| `/data/evidence` | `<assessment-id>/assessment.json` 元数据与自动/人工证据 | 保留并在重启后重新加载评估 |
| `/run/wifi-test-tool` | 热点/门户运行配置、临时字典 | 容器重建后清空 |
| 进程内存 | 任务历史、热点/钓鱼会话、钓鱼提交、系统信息缓存 | 清空 |

备份建议：

```bash
# 备份命名卷（示例：卷名以 docker volume ls 为准）
docker run --rm -v wifi_test_tool_wifi-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/wifi-data-$(date +%F).tar.gz -C /data .

# 或在运行中的容器内打包证据与抓包
docker exec wifi-test-tool tar czf - -C /data captures evidence wordlists > wifi-data-$(date +%F).tar.gz
```

清理建议：

- 通过 API（`DELETE /api/v1/captures/{name}`、`DELETE /api/v1/wordlists/{name}`、`DELETE /api/v1/compliance/assessments/{id}`）删除不再需要的数据（删除评估时会同步清理其 `<id>/` 证据目录与 `assessment.json`）。
- 不建议在运行中直接删除 `/data/evidence/<id>/assessment.json`；如需清理证据文件，通过评估删除接口或先停止容器后操作，重启后评估元数据会从磁盘重新加载。
- 删除命名卷：`docker compose -f deploy/docker/docker-compose.yml down -v`（会同时删除抓包、字典与证据，请先备份）。

## 7. 配置校验清单

- `docker compose -f deploy/docker/docker-compose.yml --env-file .env config` 检查 Compose 展开结果。
- 启动后访问 `/api/v1/system` 或 `/api/v1/tools` 确认接口、驱动、工具链（14 项，含 `iptables`、`usb_modeswitch`）状态正常。
- 修改 `WIFI_LISTEN` 后同步调整反向代理与防火墙规则；镜像内 Docker `HEALTHCHECK` 会自动从 `WIFI_LISTEN` 解析端口。
- 如需跨网访问，请在反向代理层启用 HTTPS 与认证；内网隔离环境可按需设置 `WIFI_API_TOKEN`，但不要直接将无鉴权的 `18080` 暴露到公网。

## 相关文档

- [部署与运维](DEPLOY.md) — 安装脚本、Docker Compose 与远程发布
- [API 参考](API.md) — `WIFI_API_TOKEN` 与各接口参数限制
- [安全策略](../SECURITY.md) — 授权范围与安全模型
