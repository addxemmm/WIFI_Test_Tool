# WiFi Test Tool

无状态、容器内一体化的 Wi-Fi 安全测试平台：**Go 后端 + Vue 3 控制台 + 无线测试工具链 + FragAttacks 隔离验证虚拟机**，全部运行在同一个 Docker 容器中，不再需要在容器外逐条 `docker exec`，也不需要更换宿主机内核或无线驱动。

仓库地址：<https://github.com/addxemmm/WIFI_Test_Tool>（私有）

## 功能总览

| 模块 | 说明 | 容器内工具 |
| --- | --- | --- |
| 概览 / 系统 | 无线接口、USB 网卡、工具链版本、热点/VM 状态 | `iw`、sysfs、`/dev/kvm` |
| 热点扫描与认证检测 | 解析 `iw scan` 的 RSN/WPA 信息元素，评估开放/WEP/WPA/WPA2/WPA3、WPS、PMF、TKIP，给出评级与修复建议 | `iw` |
| 热点管理 | WPA2-PSK 或开放热点、2.4/5 GHz、隐藏 SSID、客户端隔离、客户端列表、可选 NAT 共享 | `hostapd` + `dnsmasq` |
| Wi-Fi 钓鱼测试 | Evil Twin 开放热点 + 通配 DNS + 内置认证门户（3 套模板），记录内存中的表单提交 | `hostapd` + `dnsmasq` + 内置 HTTP 门户 |
| DeAuth 泛洪检测 | `aireplay-ng -0`，自动创建/销毁 `wttmonN` 监听接口，支持广播/定向与持续模式 | `aireplay-ng`、`iw` |
| 握手抓包与密码破解 | `airodump-ng` 捕获 WPA 4 次握手（自动识别 EAPOL 1-4，可自动 DeAuth 客户端），`aircrack-ng` 离线字典破解；字典上传/管理 | `airodump-ng`、`tshark`、`aircrack-ng` |
| 明文传输检测 | 对热点/上行接口抓包，识别 HTTP 请求、明文认证信息、FTP/Telnet/POP/IMAP/SMTP 等明文协议 | `tcpdump`、`tshark` |
| 端口开放检测 | 并发 TCP connect 扫描，Top20/Top100/1-1024/自定义端口，热点客户端 IP 快速选择 | 纯 Go |
| Wi-Fi DoS 测试 | 7 种 `mdk4` 模式：DeAuth/Disassoc 泛洪、认证泛洪、Beacon 泛洪、Probe 泛洪、EAPOL Start/Logoff、TKIP Michael；限时自动停止 | `mdk4` |
| FragAttacks 漏洞验证 | 容器内 QEMU/KVM 虚拟机运行 Linux 5.8 + fragattack 补丁驱动，9 个 CVE 用例，USB 直通；宿主机内核零改动 | QEMU + 旧版 `fragattacks:1.0` 根文件系统 |
| 任务中心 | 所有后台任务内存管理、实时日志、停止、结果查看；容器重启后清空（无数据库） | 内置 Go Job Manager |

## 架构

```mermaid
flowchart LR
  subgraph Browser["桌面浏览器"]
    UI["Vue 3 控制台<br/>(内嵌 /api/v1 调用)"]
  end
  subgraph Container["wifi-test-tool 容器 (--privileged --net=host)"]
    Web["webui: go:embed dist + API 网关 :18080"]
    API["Go API /api/v1<br/>内存 Job Manager"]
    subgraph Subsystems["业务模块"]
      WIFI["wifi: 扫描 / 安全评估 / 热点 / 钓鱼门户"]
      ATK["attack: DeAuth / 抓包 / 破解 / 明文 / 端口 / DoS"]
      FRAG["fragattacks: VM 管理 + 测试任务"]
    end
    subgraph HostTools["容器内系统工具"]
      T1["iw / hostapd / dnsmasq"]
      T2["airodump-ng / aireplay-ng / aircrack-ng / tshark / tcpdump / mdk4"]
    end
    subgraph VM["QEMU/KVM FragAttacks VM"]
      K["Linux 5.8.0-63 + fragattacks 补丁驱动"]
      A["agent.py :9000"]
      F["/root/fragattacks (fragattack 1.3)"]
    end
  end
  USB["USB 无线网卡"] -->|"/dev/bus/usb 直通"| HostTools
  USB -.->|"启动 VM 时临时直通 / 停止时恢复绑定"| VM
  KVM["/dev/kvm"] --> VM
  UI --> Web --> API
  API --> WIFI --> HostTools
  API --> ATK --> HostTools
  API -->|"127.0.0.1:19090 -> 9000"| FRAG --> A
end
```

- **无状态**：没有数据库。任务、热点会话、钓鱼门户提交记录都只保存在内存中；抓包文件与上传字典保存于 `/data` 数据卷。
- **直接执行**：Go 后端以子进程方式直接调用 `hostapd`、`dnsmasq`、`aireplay-ng`、`aircrack-ng`、`mdk4`、`tshark` 等工具，不再依赖外部 `docker exec`。
- **宿主机内核不改动**：普通容器共享宿主机内核，直接在容器内加载 FragAttacks 补丁驱动仍会污染宿主机内核。本项目的 FragAttacks 验证环境放入容器内的 QEMU/KVM 虚拟机，仅通过 USB 直通把无线网卡交给虚拟机使用，宿主机的 Ubuntu 24.04 内核与 `rtw88_8814au` 等驱动保持原样。

## 目录结构

```
WIFI_Test_Tool/
├── cmd/server/main.go            # 服务入口、优雅退出
├── internal/
│   ├── api/                      # /api/v1 路由、校验、同源保护、错误模型
│   ├── attack/                   # DeAuth、抓包、破解、明文、端口、DoS、字典/抓包存储
│   ├── config/                   # 环境变量配置
│   ├── fragattacks/              # CVE 目录、QEMU VM 管理、Agent 客户端、任务
│   ├── job/                      # 内存任务管理器（日志偏移、超时、取消）
│   ├── sysop/                    # 命令执行封装（参数数组、进程组、超时）
│   ├── system/                   # 主机信息、工具版本（缓存）
│   ├── testutil/                 # 单元测试用 Fake Runner
│   ├── webui/                    # go:embed 前端资源 + SPA 回退
│   └── wifi/                     # 接口探测、iw 解析、安全评估、AP 引擎、钓鱼门户
├── web/                          # Vue 3 + Vite 前端（桌面端）
├── deploy/
│   ├── docker/Dockerfile         # 多阶段构建：前端 / Go / FragAttacks VM 镜像 / 运行时
│   ├── docker/docker-compose.yml
│   ├── docker/entrypoint.sh
│   ├── docker/fragagent/         # VM 内最小 init 脚本与 agent.py
│   └── wordlists/common-wifi.txt # 内置弱口令字典
├── scripts/                      # 构建、部署、冒烟测试、加载旧镜像
├── docs/                         # 架构、API、部署、FragAttacks 说明
└── Makefile / VERSION
```

## 快速开始（Linux 宿主机）

前置条件：

- x86_64 Linux，Docker + Docker Compose v2
- 已加载旧版 FragAttacks 基础镜像 `fragattacks:1.0`（由原 `WIFI_tools/Fragattacks/docker_image/fragattacks.tar.gz` 提供）
- 可用 `/dev/kvm`（BIOS 开启 VT-x/AMD-V）
- 一块可用的 USB 无线网卡（热点/DeAuth/抓包/钓鱼需要；FragAttacks VM 建议使用旧版环境验证过的 MT76x2u/ath9k_htc 网卡）

```bash
# 1. 加载旧版 FragAttacks 根文件系统镜像（提供 Linux 5.8 与补丁驱动）
scripts/load_legacy_fragattacks.sh

# 2. 构建并启动
docker compose -f deploy/docker/docker-compose.yml build
docker compose -f deploy/docker/docker-compose.yml up -d

# 3. 访问控制台
#    http://<宿主机IP>:18080
scripts/smoke.sh http://127.0.0.1:18080
```

容器必需参数（已写入 compose）：

- `network_mode: host`：hostapd/dnsmasq/mdk4/aireplay-ng 需要直接操作宿主机网络命名空间的无线接口，钓鱼门户需要绑定 `192.168.12.1:80`。
- `privileged: true`：NET_ADMIN/NET_RAW、sysfs 绑定/解绑 USB 驱动等。
- `--device /dev/kvm`：FragAttacks 虚拟机硬件加速。
- `-v /dev/bus/usb:/dev/bus/usb`：USB 无线网卡直通。
- `-v wifi-data:/data`：抓包文件与上传字典（容器可随时删除重建）。

## 配置（环境变量）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WIFI_LISTEN` | `0.0.0.0:18080` | Web/API 监听地址 |
| `WIFI_DATA_DIR` | `/data` | 抓包与字典数据目录 |
| `WIFI_CAPTURES_DIR` | `/data/captures` | pcap 保存目录 |
| `WIFI_WORDLIST_DIRS` | `/usr/share/wifi-test-tool/wordlists:/data/wordlists` | 字典搜索路径 |
| `WIFI_AP_IP` | `192.168.12.1` | 热点网段网关/DNS |
| `WIFI_PORTAL_PORT` | `80` | 钓鱼门户 HTTP 端口 |
| `WIFI_FRAG_VM` | `auto` | `1`/`0`/`auto`，是否启用 FragAttacks VM |
| `WIFI_FRAG_USB_IDS` | 空（自动探测） | 显式指定直通给 VM 的 USB ID，例如 `2c4e:0103`；`none` 表示不直通 |
| `WIFI_FRAG_MEM_MB` / `WIFI_FRAG_CPUS` | `1024` / `2` | VM 资源 |
| `WIFI_FRAG_TIMEOUT` | `180` | FragAttacks 用例默认超时（秒） |

## 开发

```bash
# 前端（Node 20+）
cd web && npm install && npm run build

# 后端（Go 1.22+，仅标准库）
go test ./...
go build ./cmd/server

# 本地构建带内嵌前端的二进制
scripts/build.sh
```

开发模式：`cd web && npm run dev`（`/api` 代理到 `http://127.0.0.1:18080`），另开终端 `go run ./cmd/server`（Linux 环境，需 root 权限才能直接调用无线工具）。

## 远程部署（Windows 工作站 → Linux 测试机）

```powershell
$env:WIFI_REMOTE_PASSWORD = "***"
python scripts\deploy_to_remote.py --host 192.168.100.247 --user emba `
  --remote-dir /home/emba/workspace/WIFI_Test_Tool `
  --frag-tar ..\Fragattacks\docker_image\fragattacks.tar.gz --up
```

脚本会打包源码（排除 node_modules/.git/大文件）、上传、上传并按需加载旧版 fragattacks 镜像、执行 `docker compose build` 与 `up -d`，并轮询 `/api/v1/health`。密码只从命令行或环境变量读取，不写入仓库。

## 文档

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)：模块划分、任务模型、热点引擎与安全边界
- [docs/API.md](docs/API.md)：`/api/v1` 接口说明与示例
- [docs/DEPLOY.md](docs/DEPLOY.md)：部署、验证、排障
- [docs/FRAGATTACKS.md](docs/FRAGATTACKS.md)：FragAttacks 隔离 VM 设计、USB 直通、支持网卡与判定标准
- [SECURITY.md](SECURITY.md)：授权使用声明与安全模型

## 授权声明

本项目会发送 DeAuth、泛洪、伪造热点/钓鱼门户以及 FragAttacks 测试帧。**仅可在你拥有或已获得书面授权的无线网络、设备与实验室环境内使用。** 使用者需自行确保测试活动符合当地法律法规与授权范围。
