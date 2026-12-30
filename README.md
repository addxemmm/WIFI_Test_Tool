# WiFi Test Tool

[![CI](https://github.com/addxemmm/WIFI_Test_Tool/actions/workflows/ci.yml/badge.svg)](https://github.com/addxemmm/WIFI_Test_Tool/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22-00ADD8.svg)](go.mod)
[![Vue](https://img.shields.io/badge/Vue-3-42b883.svg)](web/package.json)
[![Docker](https://img.shields.io/badge/Docker-single%20container-2496ED.svg)](deploy/docker/Dockerfile)

一体化的 Wi-Fi 安全测试与合规评估平台：**Go 后端 + Vue 3 控制台 + 容器内无线工具链**，以单个 Docker 容器交付，覆盖热点扫描与认证评估、主动无线测试、流量与无线入侵分析、端口暴露面审计，以及 `WIFI_COMP_001~010` 合规评估与证据归档。

> 仅可在你拥有或已获得明确书面授权的无线网络、设备与实验室内使用。

## 目录

- [功能特性](#功能特性)
- [合规评估](#合规评估)
- [系统架构](#系统架构)
- [硬件与运行要求](#硬件与运行要求)
- [快速开始](#快速开始)
- [使用指南](#使用指南)
- [配置项](#配置项)
- [数据与持久化](#数据与持久化)
- [开发](#开发)
- [部署](#部署)
- [目录结构](#目录结构)
- [文档](#文档)
- [安全与授权](#安全与授权)
- [贡献与许可](#贡献与许可)

## 功能特性

| 模块 | 能力 | 底层实现 |
| --- | --- | --- |
| 概览 / 系统 | 运行状态、接口与 USB 网卡、驱动、工具链版本、热点与门户状态 | `iw`、sysfs、`/proc/net/route` |
| 热点扫描与认证评估 | 扫描 2.4/5 GHz 热点；解析 RSN/WPA/WPA3/PMF/WPS/TKIP；输出逐个热点安全等级与修复建议；跨热点发现弱协议、WPA3 过渡模式、WPS 暴露、PMF 缺失、默认 SSID、同名安全不一致与疑似仿冒热点 | `iw scan`、内置评估规则 |
| 热点管理 | 在容器内启动/停止 WPA2-PSK 或开放热点；支持 2.4/5 GHz、隐藏 SSID、客户端隔离、客户端列表与可选 NAT 共享 | `hostapd`、`dnsmasq`、`iptables` |
| Wi-Fi 钓鱼测试 | 同名开放热点 + 通配 DNS + Captive Portal（3 套模板）；实时采集表单提交（仅内存） | `hostapd`、`dnsmasq`、内置 HTTP 服务 |
| DeAuth 泛洪 | 单播/广播 DeAuth 帧注入，支持限次发送与持续泛洪 | `aireplay-ng` |
| 握手抓包与密码破解 | 抓包、EAPOL 1–4 帧识别、自动 DeAuth 辅助、aircrack-ng 流式破解、字典管理与上传；支持规则扩展字典（内置 370 词生成约 146 万候选） | `airodump-ng`、`tshark`、`aircrack-ng` |
| 明文传输检测 | 实时抓包识别明文 HTTP 请求、Basic 凭据及 FTP/Telnet/POP/IMAP/SMTP 等遗留明文协议 | `tcpdump`、`tshark` |
| PCAP 流量分析 | 分析已有或上传的 `.pcap/.pcapng/.cap`：帧数、协议分布、明文 HTTP/凭据/遗留协议、TLS 握手版本与弱套件、802.11 无线统计，输出综合风险与发现 | `tshark` |
| WIDS 无线入侵检测 | 临时 monitor 接口被动抓包并分析 802.11 帧：DeAuth/Disassoc/Auth/Beacon 泛洪、同名 SSID 安全不一致、多 OUI 同名热点、定向 Probe/PNL 泄露、随机 MAC、开放 AP；抓包文件自动留存 | `tcpdump`、`tshark` |
| 端口开放检测 | 并发 TCP connect 扫描（Top 20/100、1–1024、自定义）；高风险端口表与合法端口基线差异比对；发现、整改建议与 CSV 导出 | Go `net` |
| DoS 测试 | mdk4 7 种模式：Deauth、Authentication、Beacon、Probe、EAPOL Start、EAPOL Logoff、TKIP Michael；限时自动停止 | `mdk4` |
| 安全合规评估 | `WIFI_COMP_001~010` 用例包：DUT 元数据、自动评估（扫描/PCAP/端口基线/SBOM-CVE 审计）、人工核查清单、证据上传与 SHA-256、Markdown 报告与 ZIP 证据包导出 | Go + `tshark`/`iw` |
| 任务中心 | 内存任务队列（DeAuth、握手、破解、明文、DoS、WIDS）、实时日志、停止与结果查看 | Go |
| 系统 / 工具链 | 工具可用性与版本、内核/主机信息、接口状态 | 缓存探测 |

### 评分与风险约定

- 扫描安全等级：`pass`（WPA2/WPA3/OWE/Enterprise 且无弱项）、`warn`（存在 WPS、TKIP、WPA1 兼容、WPA3 过渡模式、PMF 未强制等）、`fail`（开放/WEP/仅 WPA1）。
- 端口扫描风险：`pass` / `warn` / `fail`；命中高风险端口或基线外端口时判定为不符合项。
- PCAP/WIDS 风险：`pass` / `warn` / `fail`；发现均包含标题、详情、整改建议、证据摘要与对应合规用例编号。

## 合规评估

安全合规评估页面按 **GB 44495-2024** 与车端 Wi-Fi 安全合规检测方法组织 10 个用例：

| 用例 | 名称 | 自动评估输入 |
| --- | --- | --- |
| `WIFI_COMP_001` | Wi-Fi 接入认证与加密套件合规核查 | 网卡 + 目标 BSSID（扫描） |
| `WIFI_COMP_002` | 热点口令策略与出厂凭证唯一性审计 | 人工核查清单 |
| `WIFI_COMP_003` | 管理帧保护（PMF / 802.11w）与连接可用性核查 | 网卡 + 目标 BSSID（扫描） |
| `WIFI_COMP_004` | 无线通信传输机密性（明文协议被动分析） | 抓包文件（PCAP 分析） |
| `WIFI_COMP_005` | 业务通信完整性保护机制核查 | 人工核查清单 |
| `WIFI_COMP_006` | 业务通信防重放机制核查 | 人工核查清单 |
| `WIFI_COMP_007` | 接入设备端口与服务最小暴露面基线审计 | 目标 IP + 端口预设/基线 |
| `WIFI_COMP_008` | Wi-Fi 网段与车内核心域隔离核查 | 人工核查清单 |
| `WIFI_COMP_009` | 车机 STA 接入策略与 TLS 证书校验核查 | 人工核查清单 |
| `WIFI_COMP_010` | Wi-Fi 协议栈与芯片固件已知漏洞补丁基线审计 | 内核/hostapd/wpa_supplicant/固件版本 + 厂商补丁证明 |

工作流：创建评估任务 → 执行自动评估（自动写入状态、发现与 JSON 证据）→ 完成人工核查清单与结论 → 上传补充证据 → 查看 Markdown 报告或导出 ZIP 证据包（包含 `00_meta/`、`02_evidence/`、`03_report/` 与 `sha256sums.txt`）。详见 [docs/COMPLIANCE.md](docs/COMPLIANCE.md)。

## 系统架构

```mermaid
flowchart LR
  Web["Vue 3 控制台 (go:embed)"] --> API["Go HTTP API /api/v1"]
  API --> Jobs["任务 / 热点 / 门户 / 合规服务"]
  API --> Tools["iw / hostapd / dnsmasq / aircrack-ng / aireplay-ng / mdk4 / tcpdump / tshark"]
  Jobs --> Tools
  Tools --> Host["宿主机网络命名空间与原生无线驱动"]
  API --> Data["/data 卷: captures / wordlists / evidence"]
```

- **前后端一体**：Vue 构建产物通过 `go:embed` 内嵌进单一 Go 二进制，同一进程提供 SPA 与 `/api/v1`。
- **无外部依赖服务**：无数据库、无消息队列；长耗时操作由内存任务管理器调度，实时日志与结果通过任务 API 获取。
- **直接执行工具**：后端以参数数组方式直接调用容器内系统工具，不经过 shell。
- **存储分层**：抓包、上传字典、合规证据保存在 `/data` 卷；任务、热点会话、钓鱼提交、合规评估元数据保存在内存。

详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 硬件与运行要求

- **主机**：x86_64 Linux，Docker 24+ 与 Docker Compose v2（开发与测试环境为 Ubuntu 22.04/24.04）。
- **无线网卡**：推荐使用宿主机原生驱动支持 `nl80211`、monitor 模式与帧注入的 USB 网卡。项目在 Ubuntu 24.04（内核 `6.17.0-29-generic`）上验证过：

  | 网卡 | USB ID | 宿主机驱动 | 说明 |
  | --- | --- | --- | --- |
  | MediaTek MT7612U（Mercusys / MERCURY AC1200） | `2c4e:0103`（冷插先为 `0e8d:2870` 虚拟 CD-ROM） | `mt76x2u` | 推荐；容器自动切换 USB 模式，扫描覆盖与注入稳定 |
  | TP-Link Archer T9UH v1（RTL8814AU） | `2357:0106` | `rtw88_8814au` | 可用；扫描覆盖略少于 MT7612U |

- **网络模式**：容器使用 `network_mode: host` 与 `privileged: true`，以便 hostapd/dnsmasq/mdk4/aireplay-ng 直接操作宿主机无线接口与网络命名空间；USB 设备节点用于 MT7612U 模式切换。
- **运行边界**：容器与宿主机共享内核，不修改或替换宿主机内核与无线驱动；无线功能可用性取决于宿主机原生驱动能力。

## 快速开始

```bash
git clone https://github.com/addxemmm/WIFI_Test_Tool.git
cd WIFI_Test_Tool

# 可选：复制配置模板并按需修改端口、时区与镜像源
cp .env.example .env

# 构建并启动单容器
docker compose -f deploy/docker/docker-compose.yml --env-file .env build
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d

# 访问控制台
# http://<宿主机IP>:18080
```

验证运行状态：

```bash
bash scripts/smoke.sh http://127.0.0.1:18080
```

国内网络环境可在 `.env` 中设置构建镜像源：

```ini
WIFI_GO_MIRROR=https://mirrors.aliyun.com/golang
WIFI_NODE_MIRROR=https://npmmirror.com/mirrors/node
WIFI_NPM_REGISTRY=https://registry.npmmirror.com
```

停止与卸载：

```bash
docker compose -f deploy/docker/docker-compose.yml --env-file .env down       # 停止，保留数据卷
docker compose -f deploy/docker/docker-compose.yml --env-file .env down -v    # 停止并删除 wifi-data 卷
```

## 使用指南

启动后打开控制台，左侧导航按工作流分组：

| 页面 | 用途 |
| --- | --- |
| 概览 | 平台状态、能力入口与常用操作 |
| 热点扫描与认证检测 | 扫描周边热点、查看安全评级与扫描级发现、进入进一步测试 |
| 热点管理 | 创建受控测试热点（WPA2/开放、2.4/5 GHz、隐藏、隔离、NAT） |
| 明文传输检测 | 在热点/指定接口抓包并分析明文协议 |
| 端口开放检测 | 对目标设备执行端口与基线扫描 |
| Wi-Fi 钓鱼测试 | 启动同名热点与 Captive Portal，查看实时提交 |
| DeAuth 泛洪检测 | 对授权测试热点执行 DeAuth 注入验证 |
| 握手抓包与密码破解 | 捕获 WPA/WPA2 握手包、离线破解与规则扩展字典 |
| Wi-Fi DoS 测试 | mdk4 7 种模式的限时抗 DoS 验证 |
| 无线入侵检测 (WIDS) | 被动监听并分析无线管理帧异常 |
| PCAP 流量分析 | 上传/选择抓包，分析明文、TLS 与 802.11 风险 |
| 安全合规评估 | 管理 `WIFI_COMP_001~010` 评估、证据与报告 |
| 任务中心 | 查看运行中任务、实时日志、结果与取消操作 |
| 系统与工具链 | 查看主机、无线接口、USB 网卡与工具版本 |

常用接口示例：

```bash
# 扫描
curl -s -X POST http://127.0.0.1:18080/api/v1/scan \
  -H 'Content-Type: application/json' -d '{"interface":"<iface>"}'

# 端口扫描（带合法基线）
curl -s -X POST http://127.0.0.1:18080/api/v1/portscan \
  -H 'Content-Type: application/json' \
  -d '{"target":"192.168.12.100","preset":"top20","baseline_ports":[443]}'

# WIDS 10 秒被动抓包（返回任务 ID）
curl -s -X POST http://127.0.0.1:18080/api/v1/wids \
  -H 'Content-Type: application/json' \
  -d '{"interface":"<iface>","duration_sec":10,"channel":0}'
```

完整接口定义见 [docs/API.md](docs/API.md)。

## 配置项

所有配置均通过环境变量提供；Docker Compose 可通过项目根目录 `.env` 设置（模板见 [.env.example](.env.example)）。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_LISTEN` | `0.0.0.0:18080` | Web 控制台与 API 监听地址 |
| `WIFI_DATA_DIR` | `/data` | 数据根目录 |
| `WIFI_CAPTURES_DIR` | `<WIFI_DATA_DIR>/captures` | 抓包保存与读取目录 |
| `WIFI_EVIDENCE_DIR` | `<WIFI_DATA_DIR>/evidence` | 合规证据文件目录 |
| `WIFI_WORDLIST_DIRS` | `/usr/share/wifi-test-tool/wordlists:<WIFI_DATA_DIR>/wordlists` | 字典搜索路径（冒号/逗号/分号分隔） |
| `WIFI_WORDLIST_UPLOAD_DIR` | `<WIFI_DATA_DIR>/wordlists` | 上传字典保存目录 |
| `WIFI_BUILTIN_WORDLIST` | `/usr/share/wifi-test-tool/wordlists/common-wifi.txt` | 内置弱口令字典路径 |
| `WIFI_RUN_DIR` | `/run/wifi-test-tool` | 运行时临时目录（热点配置、临时字典等） |
| `WIFI_TOOLS_DIR` | `/usr/share/wifi-test-tool` | 内置资源目录 |
| `WIFI_AP_IP` | `192.168.12.1` | 热点网关与钓鱼门户 IP |
| `WIFI_AP_DHCP_START` / `WIFI_AP_DHCP_END` | `192.168.12.10` / `192.168.12.200` | 热点 DHCP 地址池 |
| `WIFI_PORTAL_PORT` | `80` | 钓鱼门户 HTTP 端口 |
| `WIFI_HOSTAPD` / `WIFI_DNSMASQ` / `WIFI_HOSTAPD_CLI` | 同名系统命令 | 工具可执行文件路径覆盖 |
| `TZ` | `Asia/Shanghai` | 容器时区 |
| `WIFI_IMAGE` | `wifi-test-tool:1.0.0` | 构建/运行使用的镜像名 |
| `WIFI_GO_MIRROR` / `WIFI_NODE_MIRROR` / `WIFI_NPM_REGISTRY` | 官方源 | 构建阶段 Node/Go/npm 下载源 |
| `WIFI_UBUNTU_IMAGE` / `WIFI_GO_VERSION` / `WIFI_NODE_VERSION` | `ubuntu:22.04` / `1.22.12` / `20.19.0` | 构建基础镜像与工具链版本 |

完整配置与安全说明见 [docs/CONFIGURATION.md](docs/CONFIGURATION.md)。

## 数据与持久化

| 路径 | 内容 | 生命周期 |
| --- | --- | --- |
| `/data/captures` | 握手抓包、明文抓包、WIDS 抓包、上传 PCAP | 持久化（Docker 卷 `wifi-data`） |
| `/data/wordlists` | 用户上传的字典 | 持久化 |
| `/data/evidence` | 合规评估证据文件（按评估 ID 分目录） | 持久化；删除评估时同步清理 |
| 进程内存 | 任务历史（最多 100 个）、热点/钓鱼会话、钓鱼提交、合规评估元数据（最多 100 个） | 容器重启清空 |

请对重要合规评估及时导出 ZIP 证据包归档；备份时可直接备份 `wifi-data` 卷或上述三个目录。详见 [docs/DEPLOY.md](docs/DEPLOY.md)。

## 开发

前置条件：Go 1.22+、Node.js 20+（npm）、GNU Make（可选）。

```bash
# 前端构建（web/dist）；build 会把产物复制到 internal/webui/dist 供 go:embed 使用
make web
make build

# 测试与静态检查
make check        # gofmt 检查 + go vet + go test + 前端构建
make test
make vet

# 本地运行（Linux，需 root 以获得网络管理权限）
sudo ./scripts/run.sh
```

更多说明见 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)。

## 部署

标准部署方式为 Docker Compose；也提供脚本将源码同步到远程 Linux 主机并重建/启动：

```bash
WIFI_REMOTE_HOST=<host> WIFI_REMOTE_USER=<user> WIFI_REMOTE_PASSWORD='<password>' \
  python3 scripts/deploy_to_remote.py \
  --remote-dir /opt/wifi-test-tool --up --smoke
```

远程主机需具备 Docker、Compose v2 与已接入的无线网卡。脚本支持密码或 SSH 密钥认证、构建镜像源透传与部署后健康检查/冒烟测试；密码只从环境变量或命令行读取，不写入仓库。详细步骤、升级/回滚与故障排查见 [docs/DEPLOY.md](docs/DEPLOY.md)。

## 目录结构

```text
WiFi_Test_Tool/
├── cmd/server/                 # 服务入口、依赖装配与优雅退出
├── internal/
│   ├── api/                    # /api/v1 路由、校验、同源保护、错误模型
│   ├── attack/                 # DeAuth、握手、破解、明文、端口、DoS、WIDS、PCAP、规则字典
│   ├── compliance/             # WIFI_COMP_001~010 模板、自动评估、证据、报告与 CVE 基线
│   ├── config/                 # 环境变量配置
│   ├── job/                    # 内存任务管理器
│   ├── sysop/                  # 外部命令执行与进程控制
│   ├── system/                 # 主机、接口与工具链探测
│   ├── testutil/               # 测试用 Fake Runner
│   ├── webui/                  # go:embed 前端资源与 SPA 回退
│   └── wifi/                   # 接口探测、iw 解析、安全评估、热点引擎、钓鱼门户
├── web/                        # Vue 3 + Vite 前端（桌面端）
├── deploy/
│   ├── docker/                 # Dockerfile、Compose、entrypoint
│   ├── systemd/                # systemd 单元示例
│   └── wordlists/              # 内置弱口令字典
├── scripts/                    # 构建、本地运行、冒烟测试、远程部署
├── docs/                       # API、架构、部署、配置、合规、测试点、开发文档
├── .github/                    # CI、Issue/PR 模板、Dependabot
├── Makefile / VERSION / version.go
├── SECURITY.md / CONTRIBUTING.md / CHANGELOG.md
└── LICENSE
```

## 文档

- [docs/README.md](docs/README.md) — 文档索引
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 系统架构、组件、任务模型与安全控制
- [docs/API.md](docs/API.md) — REST API 参考
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — 环境变量、数据目录与网络配置
- [docs/SECURITY_TEST_POINTS.md](docs/SECURITY_TEST_POINTS.md) — Wi-Fi 安全测试能力矩阵
- [docs/COMPLIANCE.md](docs/COMPLIANCE.md) — 合规评估流程、用例说明与报告归档
- [docs/DEPLOY.md](docs/DEPLOY.md) — 部署、远程发布、升级回滚与故障排查
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) — 开发环境、构建流程与测试约定
- [SECURITY.md](SECURITY.md) — 安全策略、授权范围与漏洞报告
- [CONTRIBUTING.md](CONTRIBUTING.md) — 贡献指南
- [CHANGELOG.md](CHANGELOG.md) — 版本变更记录

## 安全与授权

本项目用于授权的无线安全测试、设备验证与合规评估，能够发送 DeAuth/管理帧泛洪、发起离线口令破解、托管钓鱼热点、抓取明文流量并扫描端口。**只能在拥有或已获得明确书面授权的网络、设备和场地内使用**，使用者需自行确保测试活动符合当地法律法规与授权范围。

服务默认无登录鉴权，请部署在隔离实验室内网；如需跨网访问，请置于带认证与访问控制的反向代理之后。安全模型与漏洞报告方式见 [SECURITY.md](SECURITY.md)。

## 贡献与许可

欢迎通过 Issue 与 Pull Request 参与改进，提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 并运行 `make check`。本项目基于 [MIT License](LICENSE) 开源。
