# WiFi Test Tool

[![CI](https://github.com/addxemmm/WIFI_Test_Tool/actions/workflows/ci.yml/badge.svg)](https://github.com/addxemmm/WIFI_Test_Tool/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v1.1.0-0c8a67.svg)](https://github.com/addxemmm/WIFI_Test_Tool/releases/tag/v1.1.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](go.mod)
[![Vue](https://img.shields.io/badge/Vue-3-42b883.svg)](web/package.json)
[![Docker](https://img.shields.io/badge/Docker-single%20container-2496ED.svg)](deploy/docker/Dockerfile)

一体化的 Wi-Fi 安全测试与合规评估平台：**Go 后端（纯标准库，零第三方依赖）+ Vue 3 响应式控制台 + 容器内无线工具链**，以单个 Docker 容器交付，覆盖热点扫描与认证评估、主动无线测试、流量与无线入侵分析、端口暴露面审计，以及 `WIFI_COMP_001~010` 合规评估与证据归档。

> [!WARNING]
> **授权使用声明**：本项目具备主动帧注入、离线口令破解、钓鱼门户托管与端口扫描能力。**仅可在你拥有或已获得明确书面授权的无线网络、设备与实验室内使用。**

## 核心亮点

- **单容器零外部依赖**：Go 标准库后端 + `go:embed` 内嵌 Vue 3 控制台，无数据库/消息队列；启动即可用，升级只需重建容器。
- **14 个完整测试与分析模块**：扫描评估、热点管理、钓鱼测试、DeAuth、握手抓包与规则字典破解、明文检测、PCAP/TLS 分析、WIDS 无线入侵检测、端口基线扫描、mdk4 7 模式 DoS、任务中心与系统工具链探测。
- **GB 44495-2024 合规闭环**：`WIFI_COMP_001~010` 用例支持单项或一键批量自动评估、人工核查清单、安全转义 Markdown 报告预览、SHA-256 ZIP 证据包导出，评估元数据原子持久化到 `/data/evidence/<id>/assessment.json`，重启自动恢复。
- **实验室级并发与安全防护**：进程级 per-PHY 独占租约防止多任务抢占同一网卡；默认路由上行网卡保护（需显式 `force=true`）；热点/钓鱼启用 `iptables -I INPUT 1`（及尽力而为 `ip6tables`）隔离接入客户端对控制台的访问；支持可选 `WIFI_API_TOKEN` 令牌鉴权。
- **现代化响应式控制台**：支持桌面/平板/移动端与中英双语、浅色/深色主题，`Ctrl+K` / `Cmd+K` 全局命令面板、2.4/5 GHz SVG 信道占用图、跨页面目标一键带入、拖放上传与可复制/下载的实时任务终端。

## 目录

- [核心亮点](#核心亮点)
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
- [常见问题](#常见问题)
- [目录结构](#目录结构)
- [文档](#文档)
- [安全与授权](#安全与授权)
- [贡献与许可](#贡献与许可)

## 功能特性

| 模块 | 能力 | 底层实现 |
| --- | --- | --- |
| 概览 / 系统 | 运行状态、接口与 USB 网卡、驱动、工具链版本、热点与门户状态 | `iw`、sysfs、`/proc/net/route` |
| 热点扫描与认证评估 | 扫描 2.4/5 GHz 热点；解析 RSN/WPA/WPA3/PMF/WPS/TKIP、BIP 管理帧加密套件（`group_mgmt_cipher`）与 Wi-Fi 6E/7 代际；输出逐个热点安全等级与修复建议；跨热点发现弱协议、WPA3 过渡模式、WPS 暴露、PMF 缺失、默认 SSID、同名安全不一致与疑似仿冒热点 | `iw scan`、内置评估规则 |
| 热点管理 | 在容器内启动/停止 WPA2-PSK 或开放热点；支持 2.4/5 GHz、隐藏 SSID、客户端隔离、客户端列表与可选 NAT 共享；通过 `iptables -I INPUT 1`（及尽力而为 `ip6tables`）隔离接入客户端对控制台的访问 | `hostapd`、`dnsmasq`、`iptables` |
| Wi-Fi 钓鱼测试 | 同名开放热点 + 通配 DNS + Captive Portal（3 套模板）；实时采集表单提交（仅内存）；与普通热点互斥 | `hostapd`、`dnsmasq`、内置 HTTP 服务 |
| DeAuth 泛洪 | 单播/广播 DeAuth 帧注入，支持限次发送与持续泛洪、可选目标信道与上行链路显式覆盖 | `aireplay-ng` |
| 握手抓包与密码破解 | 抓包、EAPOL 1–4 帧识别与可破解 `{1,2}`/`{2,3}` 配对判定、自动 DeAuth 辅助、aircrack-ng 流式破解、字典管理与上传；支持规则扩展字典（内置 370 词生成约 146 万候选） | `airodump-ng`、`tshark`、`aircrack-ng` |
| 明文传输检测 | 实时抓包识别 IPv4/IPv6 明文 HTTP 请求、Basic 凭据及 FTP/Telnet/POP/IMAP/SMTP/MQTT 等遗留明文协议 | `tcpdump`、`tshark` |
| PCAP 流量分析 | 分析已有或上传的 `.pcap/.pcapng/.cap`：帧数、协议分布、明文 HTTP/凭据/遗留协议、仅依据 `ServerHello` 的 TLS 协商版本与弱套件、802.11 无线统计，输出综合风险与发现 | `tshark` |
| WIDS 无线入侵检测 | 临时 monitor 接口被动抓包并分析 802.11 帧（`channel=0` 自动跳频）：DeAuth/Disassoc/Auth/Beacon 泛洪、同名 SSID 安全不一致、多 OUI 同名热点、定向 Probe/PNL 泄露、随机 MAC、开放 AP；抓包文件自动留存 | `tcpdump`、`tshark` |
| 端口开放检测 | 并发 TCP connect 扫描（Top 20/100、1–1024、自定义，支持 IPv6 目标）；高风险端口表与合法端口基线差异比对；超时保护、发现、整改建议与 CSV 导出 | Go `net` |
| DoS 测试 | mdk4 7 种模式：Deauth、Authentication、Beacon、Probe、EAPOL Start、EAPOL Logoff、TKIP Michael；支持目标信道调节、限时自动停止 | `mdk4` |
| 安全合规评估 | `WIFI_COMP_001~010` 用例包：DUT 元数据、自动评估（扫描/PCAP/端口基线/SBOM-CVE 审计）、一键批量自动评估、人工核查清单、证据上传与 SHA-256、Markdown 预览/报告与 ZIP 证据包导出；评估元数据原子持久化并支持重启恢复 | Go + `tshark`/`iw` |
| 任务中心 | 内存任务队列（DeAuth、握手、破解、明文、DoS、WIDS）、实时日志、停止与结果查看；优雅退出时取消并回收运行中任务 | Go |
| 系统 / 工具链 | 工具可用性与版本（14 项）、内核/主机信息、接口状态与 PHY 占用信息 | 并发探测 + 缓存 |

### 评分与风险约定

- 扫描安全等级：`pass`（WPA2/WPA3/OWE/Enterprise 且无弱项）、`warn`（存在 WPS、TKIP、WPA1 兼容、WPA3 过渡模式、PMF 未强制等）、`fail`（开放/WEP/仅 WPA1；WPA3-SAE 未强制 PMF 或 6 GHz 热点未满足 WPA3+PMF-required 时也按高危处理）。
- 端口扫描风险：`pass` / `warn` / `fail`；命中高风险端口或基线外端口时判定为不符合项；扫描超时未完成时至少为 `warn` 且不会误报 `pass`。
- PCAP/WIDS 风险：`pass` / `warn` / `fail`；发现均包含标题、详情、整改建议、证据摘要与对应合规用例编号。抓包损坏或 0 帧时在 `warnings` 中提示，不会据此给出合规通过判定。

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

工作流：创建评估任务 → 执行单项或“一键批量自动评估”（自动写入状态、发现与 JSON 证据）→ 完成人工核查清单与结论（未保存修改有保护提示）→ 上传补充证据 → 在页面内安全预览 Markdown 报告或导出 ZIP 证据包（包含 `00_meta/`、`02_evidence/<caseID>/<evID>_<filename>`、`03_report/` 与 `sha256sums.txt`）。评估元数据在每次变更时原子持久化到 `<WIFI_EVIDENCE_DIR>/<id>/assessment.json`（默认 `/data/evidence/<id>/assessment.json`），容器重启自动重新加载；任务历史、热点/门户会话与钓鱼提交仍为内存态。详见 [docs/COMPLIANCE.md](docs/COMPLIANCE.md)。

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

- **前后端一体**：Vue 3 构建产物通过 `go:embed` 内嵌进单一 Go 二进制，同一进程提供 SPA 与 `/api/v1`；控制台采用桌面/平板/移动端响应式布局，`store.js` 统一轮询实时状态，`Ctrl+K` / `Cmd+K` 打开命令面板，扫描结果可在 DeAuth/握手/DoS/钓鱼/合规等页面间带入。
- **无外部依赖服务**：无数据库、无消息队列；长耗时操作由内存任务管理器调度，实时日志与结果通过任务 API 获取；优雅退出时先排空 HTTP，再依次停止门户/热点并通过 `jobs.Shutdown` 取消和回收运行中任务。
- **直接执行工具**：后端以参数数组方式直接调用容器内系统工具，不经过 shell；进程级 per-PHY 独占租约（`ReservePHY`）防止扫描/监听/热点/钓鱼互相抢占同一射频，默认路由上行接口默认受保护（热点、DeAuth、握手、DoS、WIDS 需显式 `force=true`）。
- **存储分层**：抓包、上传字典、合规证据与评估元数据（`assessment.json`）保存在 `/data` 卷；任务历史、热点/门户会话与钓鱼提交保存在内存。设置 `WIFI_API_TOKEN` 可启用可选 API 令牌鉴权，默认面向隔离实验室内网。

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

### 方式一：一键安装部署（推荐）

```bash
git clone https://github.com/addxemmm/WIFI_Test_Tool.git
cd WIFI_Test_Tool

# 默认官方源部署并自动执行冒烟验证
bash scripts/install.sh

# 国内网络镜像源 + 自定义端口 + 开启 API 令牌鉴权
bash scripts/install.sh --mirror cn --port 18080 --token "<strong-random-token>"
```

脚本会自动检查 Docker/Compose 环境与无线网卡、生成 `.env`（默认权限 `600`）、构建并启动容器、等待健康检查通过并运行 `scripts/smoke.sh`。也可用 `make install` 调用。

### 方式二：Docker Compose 手动部署

```bash
git clone https://github.com/addxemmm/WIFI_Test_Tool.git
cd WIFI_Test_Tool

# 可选：复制配置模板并按需修改端口、API 令牌、时区与镜像源
cp .env.example .env

# 构建并启动单容器
docker compose -f deploy/docker/docker-compose.yml --env-file .env build
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d

# 访问控制台：http://<宿主机IP>:18080
```

验证运行状态：

```bash
bash scripts/smoke.sh http://127.0.0.1:18080
# 如已配置 WIFI_API_TOKEN：
WIFI_API_TOKEN="<your-token>" bash scripts/smoke.sh http://127.0.0.1:18080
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

启动后打开控制台，左侧导航按工作流分组。控制台采用桌面/平板/移动端响应式布局（移动端侧栏为抽屉），顶部实时显示热点、钓鱼门户与运行中任务状态；按 `Ctrl+K` / `Cmd+K` 可打开命令面板，快速跳转任意模块、切换主题/语言、把最近一次扫描到的 AP 带入 DeAuth/握手/DoS 页面，或停止活动热点/任务。跨页面操作（如从扫描结果进入钓鱼、握手、合规目标带入）会复用共享状态中的接口与目标信息。

| 页面 | 用途 |
| --- | --- |
| 概览 | 平台状态、能力入口与常用操作 |
| 热点扫描与认证检测 | 扫描周边热点、查看信道占用、筛选排序与 CSV/JSON 导出、查看安全评级与扫描级发现，并带入 DeAuth/握手/DoS/钓鱼/合规等后续测试 |
| 热点管理 | 创建受控测试热点（WPA2/开放、2.4/5 GHz、隐藏、隔离、NAT），查看客户端并跳转端口扫描/明文/合规 |
| 明文传输检测 | 在热点/指定接口抓包并分析明文协议 |
| 端口开放检测 | 对目标设备执行端口与基线扫描 |
| Wi-Fi 钓鱼测试 | 启动同名热点与 Captive Portal，查看实时提交 |
| DeAuth 泛洪检测 | 对授权测试热点执行 DeAuth 注入验证 |
| 握手抓包与密码破解 | 捕获 WPA/WPA2 握手包、离线破解与规则扩展字典 |
| Wi-Fi DoS 测试 | mdk4 7 种模式的限时抗 DoS 验证 |
| 无线入侵检测 (WIDS) | 被动监听并分析无线管理帧异常 |
| PCAP 流量分析 | 上传/选择抓包，分析明文、TLS 与 802.11 风险 |
| 安全合规评估 | 管理 `WIFI_COMP_001~010` 评估（持久化）、批量自动评估、人工核查、证据与报告预览/导出 |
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
| `WIFI_LISTEN` | `0.0.0.0:18080` | Web 控制台与 API 监听地址（Docker `HEALTHCHECK` 端口动态解析自此） |
| `WIFI_API_TOKEN` | 空（不鉴权） | 可选 API 令牌；非空时除 `GET /api/v1/health` 外请求需携带 `Authorization: Bearer <token>` 或 `X-API-Key: <token>`，否则返回 401 |
| `WIFI_DATA_DIR` | `/data` | 数据根目录 |
| `WIFI_CAPTURES_DIR` | `<WIFI_DATA_DIR>/captures` | 抓包保存与读取目录 |
| `WIFI_EVIDENCE_DIR` | `<WIFI_DATA_DIR>/evidence` | 合规证据文件目录 |
| `WIFI_WORDLIST_DIRS` | `/usr/share/wifi-test-tool/wordlists:<WIFI_DATA_DIR>/wordlists` | 字典搜索路径（冒号/逗号/分号分隔） |
| `WIFI_WORDLIST_UPLOAD_DIR` | `<WIFI_DATA_DIR>/wordlists` | 上传字典保存目录 |
| `WIFI_BUILTIN_WORDLIST` | `/usr/share/wifi-test-tool/wordlists/common-wifi.txt` | 内置弱口令字典路径 |
| `WIFI_RUN_DIR` | `/run/wifi-test-tool` | 运行时临时目录（热点配置、临时字典等） |
| `WIFI_TOOLS_DIR` | `/usr/share/wifi-test-tool` | 内置资源目录 |
| `WIFI_AP_IP` | `192.168.12.1` | 热点网关与钓鱼门户 IP（非 IPv4 时回退默认值） |
| `WIFI_AP_DHCP_START` / `WIFI_AP_DHCP_END` | 由 `WIFI_AP_IP` 自动派生 `<ap_prefix>.10` / `<ap_prefix>.200`（默认 `192.168.12.10` / `192.168.12.200`） | 热点 DHCP 地址池 |
| `WIFI_PORTAL_PORT` | `80` | 钓鱼门户 HTTP 端口 |
| `WIFI_HOSTAPD` / `WIFI_DNSMASQ` / `WIFI_HOSTAPD_CLI` | 同名系统命令 | 工具可执行文件路径覆盖 |
| `TZ` | `Asia/Shanghai` | 容器时区 |
| `WIFI_IMAGE` | `wifi-test-tool:1.1.0` | 构建/运行使用的镜像名 |
| `WIFI_GO_MIRROR` / `WIFI_NODE_MIRROR` / `WIFI_NPM_REGISTRY` | 官方源 | 构建阶段 Node/Go/npm 下载源 |
| `WIFI_UBUNTU_IMAGE` / `WIFI_GO_VERSION` / `WIFI_NODE_VERSION` | `ubuntu:22.04` / `1.22.12` / `20.19.0` | 构建基础镜像与工具链版本 |

完整配置与安全说明见 [docs/CONFIGURATION.md](docs/CONFIGURATION.md)。

## 数据与持久化

| 路径 | 内容 | 生命周期 |
| --- | --- | --- |
| `/data/captures` | 握手抓包、明文抓包、WIDS 抓包、上传 PCAP | 持久化（Docker 卷 `wifi-data`） |
| `/data/wordlists` | 用户上传的字典 | 持久化 |
| `/data/evidence` | 合规评估元数据（`<id>/assessment.json`）及自动/人工证据文件 | 持久化，容器重启时自动重新加载（损坏/无效文件跳过）；删除评估时同步清理 |
| 进程内存 | 任务历史（最多 100 个）、热点/钓鱼会话、钓鱼提交、系统信息缓存 | 容器重启清空 |

请对重要合规评估及时导出 ZIP 证据包归档；备份时可直接备份 `wifi-data` 卷或上述三个目录。评估元数据重启后会从 `/data/evidence/<id>/assessment.json` 恢复，任务历史与热点/钓鱼会话、钓鱼提交仍会随重启清空。详见 [docs/DEPLOY.md](docs/DEPLOY.md)。

## 开发

前置条件：Go 1.22+、Node.js 20+（npm）、GNU Make（可选）。

```bash
# 前端构建（web/dist）；build 会把产物复制到 internal/webui/dist 供 go:embed 使用
make web
make build

# 测试与静态检查
make check        # gofmt 检查 + go vet + go test -race + 前端构建
make test         # go test -race -count=1 ./...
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

## 常见问题

<details>
<summary><b>1. 提示“interface is running as an access point”或“radio busy”怎么办？</b></summary>

平台通过进程级 per-PHY 独占租约保护同一块无线网卡，避免扫描、热点、钓鱼、DeAuth、握手、DoS 与 WIDS 互相抢占。请先在顶部状态条或对应页面停止正在占用该射频的任务/热点后再重试。
</details>

<details>
<summary><b>2. 插上 MT7612U 后系统页看不到无线网卡？</b></summary>

该网卡冷插时会先识别为虚拟 CD-ROM（`0e8d:2870`）。容器内的 `entrypoint.sh` 会自动调用 `usb_modeswitch`（最多 5 次指数退避重试）切换为 `2c4e:0103`。请确认启动时挂载了 `/dev/bus/usb:/dev/bus/usb`，或参考 [docs/DEPLOY.md](docs/DEPLOY.md) 手动切换。
</details>

<details>
<summary><b>3. 容器重启后合规评估与抓包会丢失吗？</b></summary>

不会。抓包（`/data/captures`）、上传字典（`/data/wordlists`）以及合规评估元数据与证据（`/data/evidence/<id>/assessment.json`）均持久化在 Docker 卷 `wifi-data` 中，重启自动重载；仅任务历史、热点/门户会话与钓鱼提交保存在内存中。
</details>

<details>
<summary><b>4. 是否必须配置 `WIFI_API_TOKEN`？</b></summary>

不强制。隔离实验室内网可保持为空免鉴权；若测试机接入多人共享内网，强烈建议设置 `WIFI_API_TOKEN` 或置于带认证的反向代理后使用。
</details>

## 目录结构

```text
WIFI_Test_Tool/
├── cmd/server/                 # 服务入口、依赖装配与优雅退出
├── internal/
│   ├── api/                    # /api/v1 路由、校验、同源保护、可选令牌鉴权、错误模型
│   ├── attack/                 # DeAuth、握手、破解、明文、端口、DoS、WIDS、PCAP、规则字典
│   ├── compliance/             # WIFI_COMP_001~010 模板、持久化、自动评估、证据、报告与 CVE 基线
│   ├── config/                 # 环境变量配置
│   ├── job/                    # 内存任务管理器
│   ├── sysop/                  # 外部命令执行与进程组控制
│   ├── system/                 # 主机、接口与 14 项工具链并发探测
│   ├── testutil/               # 测试用 Fake Runner
│   ├── webui/                  # go:embed 前端资源、ETag/304、SPA 回退
│   └── wifi/                   # 接口探测、per-PHY 租约（radio.go）、iw 解析、安全评估、热点引擎、钓鱼门户
├── web/                        # Vue 3 + Vite 响应式前端（桌面/平板/移动端；store.js、命令面板、图标系统）
├── deploy/
│   ├── docker/                 # Dockerfile、Compose、entrypoint
│   ├── systemd/                # systemd 单元示例
│   └── wordlists/              # 内置弱口令字典
├── scripts/                    # 一键安装、构建、本地运行、冒烟测试、远程部署
├── docs/                       # API、架构、部署、配置、合规、测试点、开发文档
├── .github/                    # CI、Issue/PR 模板
├── Makefile / VERSION / version.go
├── SECURITY.md / CONTRIBUTING.md / CODE_OF_CONDUCT.md / CHANGELOG.md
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
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — 行为准则
- [CHANGELOG.md](CHANGELOG.md) — 版本变更记录

## 安全与授权

本项目用于授权的无线安全测试、设备验证与合规评估，能够发送 DeAuth/管理帧泛洪、发起离线口令破解、托管钓鱼热点、抓取明文流量并扫描端口。**只能在拥有或已获得明确书面授权的网络、设备和场地内使用**，使用者需自行确保测试活动符合当地法律法规与授权范围。

服务默认无登录鉴权，请部署在隔离实验室内网；如需跨网访问，请置于带认证与访问控制的反向代理之后。可在受信内网按需设置 `WIFI_API_TOKEN` 启用 API 令牌鉴权（`Authorization: Bearer <token>` 或 `X-API-Key: <token>`，`/api/v1/health` 豁免）。测试热点/钓鱼启动时会通过 `iptables -I INPUT 1`（及尽力而为的 `ip6tables`）隔离接入客户端对控制台的访问，默认路由上行接口需显式 `force=true` 才能占用。安全模型与漏洞报告方式见 [SECURITY.md](SECURITY.md)。

## 贡献与许可

欢迎通过 Issue 与 Pull Request 参与改进，提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 并运行 `make check`。本项目基于 [MIT License](LICENSE) 开源。
