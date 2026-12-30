# 部署与运维

> [项目主页](../README.md) · [文档索引](README.md) · [安全策略](../SECURITY.md)

## 目录

- [1. 环境要求](#1-环境要求)
- [2. 网卡与模式切换](#2-网卡与模式切换)
- [3. 构建与启动](#3-构建与启动)
- [4. 验证](#4-验证)
- [5. 远程发布（deploy_to_remote.py）](#5-远程发布deploy_to_remotepy)
- [6. systemd 自启动（可选）](#6-systemd-自启动可选)
- [7. 升级、回滚与数据备份](#7-升级回滚与数据备份)
- [8. 常用运维命令](#8-常用运维命令)
- [9. 故障排查](#9-故障排查)

## 1. 环境要求

- **主机**：x86_64 Linux（建议 Ubuntu 22.04/24.04），已安装 Docker 24+ 与 Docker Compose v2。
- **权限**：容器以 `privileged: true`、`network_mode: host` 运行，需在专用测试主机上部署。
- **无线网卡**：至少一块宿主机原生驱动支持的 USB 无线网卡（推荐 MediaTek MT7612U，`mt76x2u`；或 TP-Link Archer T9UH v1，`rtw88_8814au`）。
- **可选**：Python 3 + `paramiko`（仅远程发布脚本需要，安装方式见脚本说明）。

检查主机：

```bash
docker version
docker compose version
iw dev
lsusb | grep -Ei '2c4e:0103|2357:0106|0e8d:2870'
```

## 2. 网卡与模式切换

MediaTek MT7612U 冷插时可能先以虚拟 CD-ROM 出现（USB ID `0e8d:2870`，卷标 `MERCURY`），需要切换到 Wi-Fi 模式（`2c4e:0103`）。

- **容器自动处理**：`deploy/docker/entrypoint.sh` 每 2 秒轮询 `/sys/bus/usb/devices`，发现 `0e8d:2870` 时通过 `/dev/bus/usb` 执行 `usb_modeswitch -K -W -v 0e8d -p 2870`；每个设备最多重试 5 次，间隔按 `2, 4, 8, 16, 60` 秒指数退避，耗尽后只记录一次放弃日志；设备离开存储模式后重置重试状态，收到 `TERM`/`INT` 时可干净中断轮询。宿主机无需安装 `usb-modeswitch` 或 udev 规则。
- **手动兜底**：

```bash
sudo usb_modeswitch -K -W -v 0e8d -p 2870   # 或 eject /dev/sr0
lsusb | grep 2c4e:0103
ip -br link | grep wlx
```

## 3. 构建与启动

### 一键安装部署（推荐）

```bash
# 使用默认官方源并自动运行冒烟验证
bash scripts/install.sh

# 国内镜像源 + 自定义端口 + 开启可选 API 令牌鉴权
bash scripts/install.sh --mirror cn --port 18080 --token "<strong-random-token>"
```

脚本支持 `--mirror cn|official`、`--port <1-65535>`、`--token <secret>`、`--no-smoke`、`--force-env`（也可通过 `make install` 执行）。脚本会自动检查 Docker/Compose 与无线网卡、生成权限为 `600` 的 `.env`（已有则保留）、构建启动容器、等待健康检查通过并调用 `scripts/smoke.sh`（若配置了 `WIFI_API_TOKEN`，冒烟脚本会自动校验 401 拦截与 Bearer 鉴权请求）。

### 手动 Docker Compose 部署

在仓库根目录执行：

```bash
cp .env.example .env
# 按需修改端口、时区、镜像源等（见 docs/CONFIGURATION.md）

docker compose -f deploy/docker/docker-compose.yml --env-file .env build
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d
```

仅使用默认配置时可不创建 `.env`，省略 `--env-file .env` 即可。

构建阶段：

1. `web-builder`：安装 Node.js 20 与 npm 依赖，`vite build` 生成前端静态资源；
2. `go-builder`：安装 Go 1.22，内嵌前端资源并静态编译 Go 二进制；
3. 运行时镜像：基于 `ubuntu:22.04` 安装 `aircrack-ng`、`mdk4`、`hostapd`、`dnsmasq-base`、`iw`、`tcpdump`、`tshark`、`macchanger`、`usb-modeswitch`、`curl` 等工具，拷贝二进制、内置字典与 entrypoint。

Compose 运行参数：

- `network_mode: host`：直接操作宿主机无线接口与网络命名空间，Web 监听 `WIFI_LISTEN`（默认 `0.0.0.0:18080`）。
- `privileged: true`：NET_ADMIN/NET_RAW、hostapd 控制、rfkill、iptables 等。
- `init: true`：回收子进程并转发信号；`stop_grace_period: 25s` 等待热点/门户与 HTTP 服务优雅退出。
- `/dev/bus/usb:/dev/bus/usb`：MT7612U 模式切换。
- `wifi-data:/data`：抓包、上传字典与合规证据。
- 内置健康检查：每 15 秒探测 `http://127.0.0.1:<WIFI_LISTEN 端口>/api/v1/health`（端口从运行时 `WIFI_LISTEN` 动态解析，默认 `18080`），`docker ps` 可查看 `healthy` 状态。

常用 Make 目标（在仓库根目录执行）：

```bash
make install     # 调用 scripts/install.sh 一键安装启动
make docker      # 构建镜像（透传 .env）
make up          # 构建并启动（make docker + docker compose up -d）
make down        # 停止并移除容器（保留 wifi-data 卷）
make logs        # 跟踪容器日志
make smoke       # 对 http://127.0.0.1:18080 执行冒烟测试
```

## 4. 验证

```bash
bash scripts/smoke.sh http://127.0.0.1:18080
docker ps --filter name=wifi-test-tool
```

`smoke.sh` 不触发任何主动无线测试，但会创建一个临时合规评估并自动删除；若环境变量中设置了 `WIFI_API_TOKEN`，脚本会额外校验未认证请求返回 401 并携带 Bearer 令牌执行后续请求。检查内容包括：健康状态；系统信息；6 项核心工具（`iw`、`hostapd`、`dnsmasq`、`tshark`、`aircrack-ng`、`mdk4`）可用性；DoS 模式与钓鱼/合规模板；核心只读接口返回 JSON（含 `/api/v1/interfaces` 的 `interfaces` 数组）；未知 API 返回 404 JSON；跨源写请求返回 403；API 参数校验 400；前端入口与 SPA 回退；构建产物 `/assets/*.js` 返回 200 且带 `ETag`、条件请求返回 304；缺失 `/assets/*` 返回 404；以及合规创建 → SBOM 自动评估 → 报告 → ZIP 导出 → 删除的完整往返（失败时也通过 `trap` 清理临时评估）。

手工验证：

```bash
# 健康检查
curl -fsS http://127.0.0.1:18080/api/v1/health

# 系统、接口与工具链
curl -fsS http://127.0.0.1:18080/api/v1/system | python3 -m json.tool | head -80
curl -fsS http://127.0.0.1:18080/api/v1/interfaces | python3 -m json.tool

# 真实扫描（将 <iface> 替换为发现的无线接口名）
curl -fsS -X POST http://127.0.0.1:18080/api/v1/scan \
  -H 'Content-Type: application/json' -d '{"interface":"<iface>"}'

# 合规模板
curl -fsS http://127.0.0.1:18080/api/v1/compliance/templates | python3 -m json.tool | head -40
```

浏览器访问 `http://<宿主机IP>:18080`，依次验证概览、热点扫描与认证检测、热点管理、明文传输检测、端口开放检测、Wi-Fi 钓鱼测试、DeAuth、握手抓包与破解、Wi-Fi DoS、WIDS、PCAP 流量分析、安全合规评估、任务中心、系统与工具链。

## 5. 远程发布（deploy_to_remote.py）

`scripts/deploy_to_remote.py` 用于从开发机将源码打包上传到远程 Linux 主机，并在远端执行 `docker compose build` / `up -d`、等待健康检查与可选冒烟测试。依赖 Python 3 与 `paramiko`：

```bash
pip install -r scripts/requirements.txt
```

使用密码认证（推荐通过环境变量传入，不写入 shell 历史或仓库）：

```bash
export WIFI_REMOTE_HOST=<remote-host>
export WIFI_REMOTE_USER=<remote-user>
export WIFI_REMOTE_PASSWORD='<password>'
python3 scripts/deploy_to_remote.py \
  --remote-dir /opt/wifi-test-tool \
  --up --smoke
```

使用 SSH 密钥认证：

```bash
python3 scripts/deploy_to_remote.py \
  --host <remote-host> --user <remote-user> --key ~/.ssh/id_ed25519 \
  --remote-dir /opt/wifi-test-tool --up --smoke
```

常用选项：

| 选项 / 环境变量 | 说明 |
| --- | --- |
| `--host` / `WIFI_REMOTE_HOST` | 远程主机（必填，可用环境变量提供） |
| `--user` / `WIFI_REMOTE_USER` | SSH 用户名（必填，可用环境变量提供） |
| `--port` / `WIFI_REMOTE_PORT` | SSH 端口，默认 22 |
| `--password` / `WIFI_REMOTE_PASSWORD` | SSH 密码（使用密钥或 agent 时可省略） |
| `--key` / `WIFI_REMOTE_KEY` | SSH 私钥路径（可选；不提供密码与密钥时尝试 SSH agent/默认密钥） |
| `--key-passphrase` / `WIFI_REMOTE_KEY_PASSPHRASE` | 加密 SSH 私钥的口令（可选） |
| `--remote-dir` / `WIFI_REMOTE_DIR` | 远程部署目录，默认 `/opt/wifi-test-tool` |
| `--base-url` / `WIFI_REMOTE_BASE_URL` | 远端健康检查与冒烟测试基础地址；默认取 `WIFI_LISTEN` 的端口（未设置时为 `18080`），即 `http://127.0.0.1:<port>` |
| `--known-hosts` / `WIFI_REMOTE_KNOWN_HOSTS` | 可选 `known_hosts` 文件；提供时加载系统与指定主机密钥并启用 `RejectPolicy` 严格校验，省略时保持接受未知主机密钥的默认行为 |
| `--no-build` | 跳过 `docker compose build`，仅同步源码并可选启动 |
| `--up` | 启动/重建容器，打印 `docker compose ps` 并等待 `/api/v1/health` 返回 `ok` |
| `--smoke` | 服务就绪后执行远端 `scripts/smoke.sh` |

远程主机需要预先安装 Docker、Compose v2，并具备已接入的无线网卡。脚本会透传本地已导出的 `WIFI_*` 构建/运行变量（`WIFI_GO_MIRROR`、`WIFI_NODE_MIRROR`、`WIFI_NPM_REGISTRY`、`WIFI_UBUNTU_IMAGE`、`WIFI_GO_VERSION`、`WIFI_NODE_VERSION`、`WIFI_IMAGE`、`WIFI_VERSION`、`WIFI_REVISION`、`WIFI_LISTEN`、`WIFI_API_TOKEN`、`WIFI_AP_IP`、`WIFI_AP_DHCP_START`、`WIFI_AP_DHCP_END`、`WIFI_PORTAL_PORT`、`TZ`、`WIFI_DATA_DIR`、`WIFI_CAPTURES_DIR`、`WIFI_EVIDENCE_DIR`、`WIFI_RUN_DIR`）到远端 Compose；未导出的变量使用远端环境或默认值。若本地未设置 `WIFI_REVISION`，脚本会用本地 `git rev-parse --short HEAD` 自动填充。远端 `<remote-dir>/.env` 存在时会自动追加 `--env-file .env`；本地 `.env` 不会上传到远端。源码打包排除 `.git`、`.github`、`node_modules`、`__pycache__`、`.deploy`、本地 `.env*` 与抓包/日志文件等；`data/`、`dist/`、`bin/` 仅在顶层排除，`internal/webui/dist` 按相对路径单独排除（保留嵌套源码目录）。上传后会在清理目标目录前执行 `tar -tzf` 归档校验与路径穿越检查。

> 若远端 `<remote-dir>/.env` 启用了 `WIFI_API_TOKEN` 且本地未同步导出该环境变量，请手动在远端携带 `WIFI_API_TOKEN` 执行 `scripts/smoke.sh`。

## 6. systemd 自启动（可选）

使用 Docker Compose 部署时，`restart: unless-stopped` 已保证容器异常退出后自动重启。如需主机启动时自动拉起 Compose 项目，可使用示例单元：

```bash
# 先准备部署目录与 .env（可从 .env.example 复制）
sudo cp deploy/systemd/wifi-test-tool.service /etc/systemd/system/
# 按实际部署路径修改 WorkingDirectory、EnvironmentFile 与 ExecStart/ExecStop
sudo systemctl daemon-reload
sudo systemctl enable --now wifi-test-tool
```

> systemd 单元示例默认部署目录为 `/opt/wifi-test-tool` 且使用该目录下的 `.env`；若不需要 systemd，直接使用 `restart: unless-stopped` 即可。

## 7. 升级、回滚与数据备份

升级：

```bash
git pull --ff-only
# 或使用远程发布脚本 --up --smoke
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
bash scripts/smoke.sh http://127.0.0.1:18080
```

说明：

- 抓包、上传字典与合规证据位于 `wifi-data` 卷，升级/重建容器不会删除。
- 评估元数据持久化在 `/data/evidence/<id>/assessment.json` 并随卷保留，容器启动时自动重新加载；任务历史、热点/钓鱼会话与钓鱼提交保存在内存，容器重建后清空。升级前仍建议导出需要的合规 ZIP 证据包归档。
- 回滚：切换到上一版本 tag/commit 后重新执行 `docker compose ... up -d --build`；或使用旧镜像标签启动。

备份与恢复：

```bash
# 备份命名卷（卷名以 docker volume ls 为准）
docker run --rm -v wifi_test_tool_wifi-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/wifi-data-$(date +%F).tar.gz -C /data .

# 恢复
docker run --rm -v wifi_test_tool_wifi-data:/data -v "$PWD":/backup alpine \
  sh -c 'rm -rf /data/* && tar xzf /backup/wifi-data-<date>.tar.gz -C /data'
```

## 8. 常用运维命令

```bash
docker compose -f deploy/docker/docker-compose.yml ps
docker compose -f deploy/docker/docker-compose.yml logs -f --tail 200 wifi-test-tool
docker compose -f deploy/docker/docker-compose.yml restart
docker compose -f deploy/docker/docker-compose.yml down       # 停止，保留数据卷
docker compose -f deploy/docker/docker-compose.yml down -v    # 停止并删除数据卷（谨慎）
```

容器内数据位置：

- 抓包：`/data/captures`
- 上传字典：`/data/wordlists`
- 合规证据与元数据：`/data/evidence/<assessment-id>/`（含 `assessment.json`）
- 运行期临时文件：`/run/wifi-test-tool/`（容器重建后清空）

## 9. 故障排查

| 现象 | 排查与处理 |
| --- | --- |
| 系统页没有无线网卡 | `docker logs wifi-test-tool` 查看 USB 模式切换日志；`lsusb` 应显示 Wi-Fi USB ID；确认宿主机 `iw dev` 有接口且容器挂载了 `/dev/bus/usb` |
| MT7612U 显示 `0e8d:2870` | 仍处于虚拟 CD-ROM 模式：确认容器运行并挂载 `/dev/bus/usb`；或手动执行 `sudo usb_modeswitch -K -W -v 0e8d -p 2870` |
| 扫描为空或权限错误 | 确认容器 `privileged: true` 与 `network_mode: host`；确认未选择上行链路；在宿主机执行 `iw dev <iface> scan` 对照 |
| 热点启动失败 | 查看 `GET /api/v1/ap` 的 `error` / `log_tail`；确认接口未被 NetworkManager 或残留 hostapd 占用；钓鱼门户端口被占用时返回 409 |
| DeAuth / 注入 / WIDS 失败 | 确认驱动支持 monitor 与帧注入；检查残留 `wttmon*`：`iw dev`；确认接口未被热点占用（409） |
| WIDS / PCAP 分析为空或字段缺失 | 确认 `/api/v1/tools` 中 `tshark` 可用；WIDS 需要成功创建 monitor 接口并捕获到 802.11 帧；检查任务日志 |
| 合规自动评估报未找到目标 BSSID | 目标 AP 需在当前扫描结果中；核对 BSSID 与网卡覆盖范围；扫描操作需要接口可用 |
| 合规评估重启后未出现或证据丢失 | 评估元数据与证据应位于 `/data/evidence/<id>/`（含 `assessment.json`）并在启动时重载；损坏/ID 不匹配文件会被跳过并写入日志。任务历史、热点/钓鱼会话、钓鱼提交按设计仅保存在内存；重要结果请导出 ZIP 归档并检查卷备份 |
| 容器健康检查失败 | `docker logs --tail 100 wifi-test-tool`；确认 `/data` 与 `/run/wifi-test-tool` 可写；健康检查端口动态取自 `WIFI_LISTEN`，确认其格式（如 `0.0.0.0:18080` 或 `:18080`）有效 |
| 构建下载超时 | 在 `.env` 中设置 `WIFI_GO_MIRROR`、`WIFI_NODE_MIRROR`、`WIFI_NPM_REGISTRY` 指向可用镜像源 |
| 远程发布脚本报认证失败 | 检查 `WIFI_REMOTE_HOST/USER/PASSWORD` 或 `--key` 权限；确认 SSH 可登录且远端有 Docker 权限；必要时检查 `WIFI_REMOTE_PORT` |

日志查看：

```bash
docker logs --tail 200 wifi-test-tool
docker compose -f deploy/docker/docker-compose.yml logs --tail 200 wifi-test-tool
```

## 相关文档

- [配置参考](CONFIGURATION.md) — 全部 `WIFI_*` 环境变量与备份说明
- [API 参考](API.md) — 验证接口与常见错误码
- [安全策略](../SECURITY.md) — 授权边界与内网隔离建议
- [开发指南](DEVELOPMENT.md) — 本地源码构建与测试流程
