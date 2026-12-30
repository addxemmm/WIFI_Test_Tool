# 配置参考

WiFi Test Tool 不依赖配置文件或数据库，全部运行时配置通过环境变量提供，容器部署时由 `deploy/docker/docker-compose.yml` 与项目根目录 `.env` 注入。

## 1. 配置方式

```bash
cp .env.example .env
# 编辑 .env 后使用 --env-file 显式加载：
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d
```

说明：

- `.env` 已被 `.gitignore` 忽略，不要提交到仓库。
- 使用 [`scripts/deploy_to_remote.py`](../scripts/deploy_to_remote.py) 部署时，脚本会透传本地已导出的 `WIFI_*` 构建/运行变量（见脚本中的 `env_keys`）；远程主机也可自行维护 `deploy/docker/.env` 或项目根目录 `.env`。
- 未在 `.env` 中设置的项目使用下表默认值。

## 2. 应用运行时变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_LISTEN` | `0.0.0.0:18080` | Web/API 监听地址；修改端口后访问地址随之变化 |
| `WIFI_DATA_DIR` | `/data` | 持久化数据根目录 |
| `WIFI_CAPTURES_DIR` | `<WIFI_DATA_DIR>/captures` | 抓包保存目录（握手、明文、WIDS、上传 PCAP） |
| `WIFI_EVIDENCE_DIR` | `<WIFI_DATA_DIR>/evidence` | 合规证据文件目录 |
| `WIFI_WORDLIST_DIRS` | `/usr/share/wifi-test-tool/wordlists:<WIFI_DATA_DIR>/wordlists` | 字典搜索路径列表，支持 `:`、`,`、`;` 分隔 |
| `WIFI_WORDLIST_UPLOAD_DIR` | `<WIFI_DATA_DIR>/wordlists` | 上传字典保存目录 |
| `WIFI_BUILTIN_WORDLIST` | `/usr/share/wifi-test-tool/wordlists/common-wifi.txt` | 内置弱口令字典路径（规则扩展的基词表） |
| `WIFI_RUN_DIR` | `/run/wifi-test-tool` | 运行期临时目录（热点配置、自定义密码临时文件、扩展字典等） |
| `WIFI_TOOLS_DIR` | `/usr/share/wifi-test-tool` | 内置资源目录 |
| `WIFI_AP_IP` | `192.168.12.1` | 热点网关与钓鱼门户绑定 IP |
| `WIFI_AP_DHCP_START` | `192.168.12.10` | 热点 DHCP 地址池起始 |
| `WIFI_AP_DHCP_END` | `192.168.12.200` | 热点 DHCP 地址池结束 |
| `WIFI_PORTAL_PORT` | `80` | 钓鱼门户 HTTP 端口 |
| `WIFI_HOSTAPD` | `hostapd` | hostapd 可执行文件路径 |
| `WIFI_DNSMASQ` | `dnsmasq` | dnsmasq 可执行文件路径 |
| `WIFI_HOSTAPD_CLI` | `hostapd_cli` | hostapd_cli 可执行文件路径 |
| `TZ` | `Asia/Shanghai` | 容器时区（影响任务时间、报告时间戳） |

修改热点网段（`WIFI_AP_IP` / DHCP 范围）时，请确保：

- IP 与地址池位于同一 `/24` 子网（当前实现固定前缀 `24`、掩码 `255.255.255.0`）；
- 不与宿主机其他接口、测试目标或上传链路网段冲突；
- 钓鱼门户端口 `WIFI_PORTAL_PORT` 未被宿主机其他服务占用（占用时启动门户返回 409）。

## 3. 构建与镜像变量

这些变量由 Docker Compose 传入 Dockerfile 构建阶段或镜像元数据：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_IMAGE` | `wifi-test-tool:1.0.0` | 本地镜像名称与标签 |
| `WIFI_UBUNTU_IMAGE` | `ubuntu:22.04` | 基础镜像（可用内部镜像仓库覆盖） |
| `WIFI_GO_VERSION` | `1.22.12` | Go 工具链版本（构建阶段下载 tarball） |
| `WIFI_NODE_VERSION` | `20.19.0` | Node.js 版本（构建阶段下载 tarball） |
| `WIFI_GO_MIRROR` | `https://go.dev/dl` | Go 下载源前缀 |
| `WIFI_NODE_MIRROR` | `https://nodejs.org/dist` | Node.js 下载源前缀 |
| `WIFI_NPM_REGISTRY` | `https://registry.npmjs.org` | npm registry |
| `WIFI_VERSION` | `1.0.0` | 写入 OCI 镜像标签 `org.opencontainers.image.version` |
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
- 默认路由上行接口在热点启动时受保护：需要显式 `force=true` 才能占用，Web 界面对需要独占射频的操作不提供上行接口选项。
- 任务运行期间会在同一 phy 上创建临时 monitor 接口（`wttmonN`），任务结束自动删除；同一接口被热点/钓鱼/其他任务占用时返回 409。

## 5. 上传与资源限制

| 项目 | 限制 | 说明 |
| --- | --- | --- |
| 抓包文件 | 64 MiB | `POST /captures` 相关上传/PCAP 上传（`.pcap/.pcapng/.cap`） |
| 字典文件 | 64 MiB / 字典，自定义密码 4 MiB | 字典上传（multipart 或 JSON `content`） |
| 自定义密码 | 4 MiB | `POST /crack` 的 `words` 字段 |
| 合规证据文件 | 32 MiB / 文件 | 合规证据上传接口 |
| 规则扩展候选 | 最多 3,000,000 条 | 内置 370 词词典约生成 1,456,896 条候选 |
| 端口扫描 | 最多 2048 个端口 | 自定义端口列表/区间合并去重后限制 |
| 内存任务 | 最多保留 100 个任务 | 超出后淘汰最旧任务 |
| 合规评估 | 最多保留 100 个评估 | 仅元数据在内存，证据文件在磁盘 |
| 钓鱼提交 | 每个门户会话最多 200 条 | 仅内存，重启/下次启动清空 |
| 抓包 HTTP 请求样本 | 最多 100 条（`http_requests_truncated` 标记截断） | 明文/PCAP 分析结果 |

## 6. 数据与持久化

| 路径 | 内容 | 重启后 |
| --- | --- | --- |
| `/data/captures` | `hs-*.cap`、`plain-*.pcap`、`wids-*.pcap`、`up-*.pcap`、`fieldtest.pcap` 等 | 保留 |
| `/data/wordlists` | 用户上传字典（内置字典位于镜像 `/usr/share/wifi-test-tool/wordlists/`） | 保留 |
| `/data/evidence` | `<assessment-id>/` 下的自动与人工证据 | 保留（评估元数据重启后清空） |
| `/run/wifi-test-tool` | 热点/门户运行配置、临时字典 | 容器重建后清空 |
| 进程内存 | 任务历史、热点/钓鱼会话、钓鱼提交、合规评估元数据、系统信息缓存 | 清空 |

备份建议：

```bash
# 备份命名卷（示例：卷名以 docker volume ls 为准）
docker run --rm -v wifi_test_tool_wifi-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/wifi-data-$(date +%F).tar.gz -C /data .

# 或在运行中的容器内打包证据与抓包
docker exec wifi-test-tool tar czf - -C /data captures evidence wordlists > wifi-data-$(date +%F).tar.gz
```

清理建议：

- 通过 API（`DELETE /api/v1/captures/{name}`、`DELETE /api/v1/wordlists/{name}`、`DELETE /api/v1/compliance/assessments/{id}`）删除不再需要的数据。
- 直接清理容器内 `/data/captures` 或 `/data/evidence` 后，建议重启容器以同步内存状态（评估元数据重启后清空，已删除评估的目录不会自动重建）。
- 删除命名卷：`docker compose -f deploy/docker/docker-compose.yml down -v`（会同时删除抓包、字典与证据，请先备份）。

## 7. 配置校验清单

- `docker compose -f deploy/docker/docker-compose.yml --env-file .env config` 检查 Compose 展开结果。
- 启动后访问 `/api/v1/system` 确认接口、驱动、工具链（12 项）状态正常。
- 修改 `WIFI_LISTEN` 后同步调整健康检查、反向代理与防火墙规则。
- 如需跨网访问，请在反向代理层启用 HTTPS 与认证；不要直接将无鉴权的 `18080` 暴露到公网。
