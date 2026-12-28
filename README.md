# WiFi Test Tool

无状态、单容器、一体化的通用 Wi-Fi 安全测试平台：**Go 后端 + Vue 3 控制台 + 无线测试工具链**，全部运行在同一个普通 Docker 容器中，不再需要在容器外逐条 `docker exec`，也不修改宿主机内核或无线驱动。

> 当前版本定位为通用 Wi-Fi 安全验证工具。依赖定制内核/驱动的独立漏洞验证（如 FragAttacks 及补丁版 mac80211/drivers）**不包含在内**，详见[功能边界](#功能边界)。

## 功能

| 模块 | 能力 | 底层工具 |
| --- | --- | --- |
| 概览 / 系统 | 无线接口、USB 网卡、驱动、工具链版本、热点与钓鱼状态 | `iw`、sysfs |
| 热点扫描与认证检测 | 扫描 2.4/5 GHz 热点，解析 RSN/WPA/WPA3 过渡模式/WPS/PMF/TKIP，给出 pass/warn/fail 认证评估、扫描级风险发现（Evil Twin/同名安全不一致/默认 SSID/隐藏 SSID 等）并映射合规用例 | `iw scan` |
| 热点管理 | 容器内直接管理 WPA2-PSK/开放热点，2.4/5 GHz、隐藏 SSID、隔离、客户端列表、可选 NAT 共享 | `hostapd`、`dnsmasq` |
| Wi-Fi 钓鱼测试 | Evil Twin 开放热点 + 通配 DNS + 内置 Captive Portal（3 套模板），实时捕获表单提交（仅存内存） | `hostapd`、`dnsmasq`、内置 HTTP |
| DeAuth 泛洪检测 | 单播/广播 DeAuth 帧注入测试，支持持续泛洪与限次发送 | `aireplay-ng` |
| 握手抓包与密码破解 | 抓包、EAPOL 1-4 帧识别、自动 DeAuth 辅助、aircrack-ng 流式破解、字典管理与上传；**规则扩展字典**（内置 370 词生成约 150 万候选，覆盖 ≥100 万弱口令要求） | `airodump-ng`、`tshark`、`aircrack-ng` |
| 明文传输检测 | 捕获并识别明文 HTTP 请求、Basic 凭证及 FTP/Telnet/POP/IMAP/SMTP 协议 | `tcpdump`、`tshark` |
| PCAP 流量分析 | 上传/选择已有 pcap/pcapng/cap：协议分布、明文 HTTP 与凭据、遗留明文协议、TLS 版本与弱套件、802.11 无线统计、综合风险与发现 | `tshark` |
| WIDS 无线入侵检测 | 临时 monitor 接口被动抓包分析：DeAuth/Disassoc/Auth/Beacon 泛洪、同名 SSID 安全不一致（Evil Twin）、定向 Probe/PNL 泄露、随机 MAC、开放 AP，抓包自动留存 | `tcpdump`、`tshark` |
| 端口开放检测 | 并发 TCP connect 扫描（top20/top100/top1000/自定义），**高风险端口表 + 合法端口基线（baseline_ports）差异**、发现与整改建议、CSV 导出 | Go net |
| Wi-Fi DoS 测试 | mdk4 7 种模式：Deauth、Authentication、Beacon、Probe、EAPOL Start、EAPOL Logoff、TKIP Michael，限时自动停止 | `mdk4` |
| 安全合规评估 | 按 v2.0/GB 44495 组织 `WIFI_COMP_001~010`：DUT 元数据、自动评估（扫描/PCAP/端口基线/SBOM-CVE 审计）、人工核查清单、证据上传（SHA-256）、Markdown 报告与 ZIP 证据包导出 | Go + `tshark`/`iw` |
| 任务中心 | 内存任务队列（含 wids）、实时增量日志（已清理 ANSI/控制字符）、停止与结果查看 | Go |

## 硬件建议（实测）

项目在 Ubuntu 24.04（内核 `6.17.0-29-generic`）上实测了两块 USB 网卡：

| 网卡 | USB ID | 宿主机驱动 | 实测结果 | 建议 |
| --- | --- | --- | --- | --- |
| MediaTek MT7612U（Mercusys/MERCURY AC1200） | 冷插 `0e8d:2870`（虚拟 CD-ROM，卷标 `MERCURY`）→ 切换后 `2c4e:0103` | `mt76x2u` | 扫描 44–45 个热点（33 个共有 AP 平均信号弱约 2.8 dB）；AP 启停、DeAuth 注入、握手抓包与破解、明文检测、端口扫描、mdk4 全部通过 | **推荐只保留这块** |
| TP-Link Archer T9UH v1（RTL8814AU） | `2357:0106` | `rtw88_8814au` | 扫描 32–34 个热点；AP 启停、DeAuth 注入等同样可用 | 可用，但扫描覆盖略少，无自动模式切换 |

选择 MT7612U 的原因：扫描到的热点更多、开源 `mt76x2u` 驱动对 monitor/注入支持成熟；冷插时会先以 `0e8d:2870` 虚拟 CD-ROM 出现，容器 `entrypoint.sh` 已内置自动 `usb_modeswitch`，插上后几秒内即可在系统页看到 `wlx...` 接口，宿主机无需安装额外软件或 udev 规则。

## 功能边界

- 本工具是**普通 Docker 容器**，与宿主机共享内核，不加载自定义内核模块，不替换内核或驱动。
- 扫描/热点/DeAuth/抓包/注入/DoS 依赖宿主机原生驱动对 nl80211、monitor 模式、帧注入与 AP 模式的支持。
- **不包含 FragAttacks 等需要补丁内核驱动或定制虚拟机的独立漏洞验证**；如需这类验证，需要单独的测试内核或外部测试设备，不在本项目范围内。
- 无数据库、无登录鉴权，任务历史、热点会话、钓鱼提交、合规评估元数据均只保存在进程内存中；容器重启即清空（抓包文件、上传字典和合规证据文件保留在 `/data` 卷，请及时导出 ZIP 归档）。
- 原 `WIFI_tools` 的 Wi-Fi 安全测试点映射、已移植能力与未自动化项见 [docs/SECURITY_TEST_POINTS.md](docs/SECURITY_TEST_POINTS.md)。

## 架构

```mermaid
flowchart LR
  Web["Vue 3 控制台 (go:embed)"] --> API["Go /api/v1"]
  API --> Jobs["内存任务/热点/门户/合规管理器"]
  API --> Tools["hostapd / dnsmasq / airodump-ng / aireplay-ng / mdk4 / tshark / tcpdump / iw"]
  Tools --> HostKernel["宿主机内核原生无线驱动 (mt76x2u / rtw88_8814au)"]
  Tools --> Data["/data 卷: captures + wordlists + evidence"]
  Entry["entrypoint.sh: usb_modeswitch 0e8d:2870 → 2c4e:0103"] --> HostKernel
```

- **前后端一体**：Vue 构建产物通过 `go:embed` 内嵌进 Go 二进制，单个进程同时提供 SPA 与 `/api/v1`。
- **直接执行**：Go 后端以子进程方式直接调用系统工具，无外部 `docker exec` 脚本。
- **无状态**：无数据库；pcap 与上传字典在 `/data` 卷，其余状态在内存。

## 目录结构

```
WiFi_Test_Tool/
├── cmd/server/main.go            # 服务入口、优雅退出
├── internal/
│   ├── api/                      # /api/v1 路由、校验、同源保护、错误模型
│   ├── attack/                   # DeAuth、抓包、破解、明文、端口、DoS、WIDS、PCAP 分析、规则字典
│   ├── compliance/               # WIFI_COMP_001~010 模板、自动评估、证据/报告/ZIP、CVE 基线审计
│   ├── config/                   # 环境变量配置
│   ├── job/                      # 内存任务管理器（日志偏移、超时、取消、ANSI 清理）
│   ├── sysop/                    # 命令执行封装（参数数组、进程组、超时）
│   ├── system/                   # 主机信息、工具版本（缓存）
│   ├── testutil/                 # 单元测试用 Fake Runner
│   ├── webui/                    # go:embed 前端资源 + SPA 回退
│   └── wifi/                     # 接口探测、iw 解析、安全评估、AP 引擎、钓鱼门户
├── web/                          # Vue 3 + Vite 前端（桌面端）
├── deploy/
│   ├── docker/Dockerfile         # 多阶段构建：前端 / Go / 运行时
│   ├── docker/docker-compose.yml
│   ├── docker/entrypoint.sh      # MT7612U 模式自动切换 + 服务启动
│   └── wordlists/common-wifi.txt # 内置弱口令字典
├── scripts/                      # 构建、部署、冒烟测试
├── docs/                         # 架构、API、部署、安全测试点与合规说明
└── Makefile / VERSION
```

## 快速开始（Linux 宿主机）

前置条件：

- x86_64 Linux，Docker + Docker Compose v2
- 一块宿主机内核已驱动的 USB 无线网卡（推荐 MT7612U，T9UH 等 OpenWrt/mac80211 系网卡亦可）

```bash
# 1. 构建并启动
docker compose -f deploy/docker/docker-compose.yml build
docker compose -f deploy/docker/docker-compose.yml up -d

# 2. 访问控制台
#    http://<宿主机IP>:18080
scripts/smoke.sh http://127.0.0.1:18080
```

国内网络可在构建时覆盖下载源（已写入 `.env.example`）：

```bash
WIFI_GO_MIRROR=https://mirrors.aliyun.com/golang \
WIFI_NODE_MIRROR=https://npmmirror.com/mirrors/node \
WIFI_NPM_REGISTRY=https://registry.npmmirror.com \
docker compose -f deploy/docker/docker-compose.yml build
```

容器必需参数（已写入 compose）：

- `network_mode: host`：hostapd/dnsmasq/mdk4/aireplay-ng 直接操作宿主机网络命名空间的无线接口，钓鱼门户绑定 `192.168.12.1:80`。
- `privileged: true`：NET_ADMIN/NET_RAW、rfkill、hostapd 控制等。
- `-v /dev/bus/usb:/dev/bus/usb`：仅用于容器内 `usb_modeswitch` 自动切换 MT7612U 的虚拟 CD-ROM 模式（不修改宿主机内核/驱动）。
- `-v wifi-data:/data`：抓包文件、上传字典与合规证据文件（`/data/evidence`）。

## 配置（环境变量）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_LISTEN` | `0.0.0.0:18080` | Web/API 监听地址 |
| `WIFI_DATA_DIR` | `/data` | 抓包与字典数据目录 |
| `WIFI_CAPTURES_DIR` | `/data/captures` | pcap 保存目录 |
| `WIFI_WORDLIST_DIRS` | `/usr/share/wifi-test-tool/wordlists:/data/wordlists` | 字典搜索路径 |
| `WIFI_EVIDENCE_DIR` | `<data>/evidence`（即 `/data/evidence`） | 合规评估证据文件目录 |
| `WIFI_AP_IP` | `192.168.12.1` | 热点网段网关/DNS |
| `WIFI_PORTAL_PORT` | `80` | 钓鱼门户 HTTP 端口 |
| `WIFI_GO_MIRROR` / `WIFI_NODE_MIRROR` / `WIFI_NPM_REGISTRY` | 官方源 | 构建阶段工具链下载源 |
| `TZ` | `Asia/Shanghai` | 容器时区 |

## 开发

```bash
# 前端（Node 20+）
cd web && npm install && npm run build

# 后端（Go 1.22+，前端需先构建到 internal/webui/dist）
go test ./...
go vet ./...
go build -o bin/wifi-test-tool ./cmd/server

# 一条命令构建前后端（Linux/macOS/Git Bash）
make build
```

## 部署到测试主机（Windows 本机 → 192.168.100.247）

```powershell
cd C:\Onedrive\Workspace\addx\sdr\WIFI_tools\WiFi_Test_Tool
$env:WIFI_REMOTE_PASSWORD = '<remote-password>'
$env:WIFI_GO_MIRROR = 'https://mirrors.aliyun.com/golang'
$env:WIFI_NODE_MIRROR = 'https://npmmirror.com/mirrors/node'
$env:WIFI_NPM_REGISTRY = 'https://registry.npmmirror.com'
python scripts\deploy_to_remote.py --host 192.168.100.247 --user emba `
  --remote-dir /home/emba/workspace/WIFI_Test_Tool --up
```

脚本会打包源码（排除 node_modules/.git/大文件）、上传并同步远端源码目录，执行 `docker compose build` / `up -d` 后轮询 `/api/v1/health`；密码只从命令行或环境变量读取，不写入仓库。

## 文档

- [docs/API.md](docs/API.md)：REST API 参考
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)：架构、任务模型、接口策略与功能边界
- [docs/DEPLOY.md](docs/DEPLOY.md)：构建、部署、验证与故障排查
- [docs/SECURITY_TEST_POINTS.md](docs/SECURITY_TEST_POINTS.md)：Wi-Fi 安全测试点全景、WIFI_COMP 映射与原 WIFI_tools 能力对照
- [SECURITY.md](SECURITY.md)：授权范围、安全模型与输入校验

## 授权声明

本项目会发送 DeAuth、泛洪、伪造热点/钓鱼门户并执行离线握手破解。**仅可在你拥有或已获得明确书面授权的无线网络、设备与实验室环境内使用。** 使用者需自行确保测试活动符合当地法律法规与授权范围。

## License

MIT
