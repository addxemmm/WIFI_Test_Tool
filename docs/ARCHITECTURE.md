# 架构说明

## 1. 总体

WiFi Test Tool 是一个**单容器、无数据库**的 Wi-Fi 安全测试与合规评估 Web 平台：

- **前端**：Vue 3 + Vite + vue-router（桌面端），构建产物通过 `go:embed` 内嵌进 Go 二进制，由同一个 HTTP 服务在 `:18080` 提供（`/` 为 SPA，`/api/v1/*` 为 JSON API）。
- **后端**：Go 1.22，仅使用标准库。启动时构造各子系统并注入共享的 `sysop.Runner` 与 `job.Manager`。
- **运行环境**：Ubuntu 22.04 单容器，`network_mode: host`、`privileged: true`，挂载 `/dev/bus/usb` 与数据卷 `/data`。容器与宿主机共享内核，不加载自定义内核模块，不替换内核或无线驱动。
- **工具链**：后端以子进程直接调用 `aircrack-ng`、`aireplay-ng`、`airodump-ng`、`mdk4`、`hostapd`、`dnsmasq`、`iw`、`tcpdump`、`tshark` 等系统工具。

```mermaid
flowchart TB
  subgraph Client["浏览器"]
    UI["Vue 3 SPA"]
  end
  subgraph Container["WiFi Test Tool 容器 (host network + privileged)"]
    HTTP["net/http + go:embed 前端资源"]
    API["internal/api 路由/校验/同源保护"]
    WIFI["internal/wifi 扫描/AP/门户"]
    ATK["internal/attack DeAuth/握手/破解/明文/端口/DoS/WIDS/PCAP"]
    COMP["internal/compliance 评估/证据/报告/CVE 基线"]
    JOBS["internal/job 内存任务管理器"]
    SYS["internal/system 主机与工具探测"]
    EXEC["internal/sysop 命令执行器"]
    DATA["/data 卷"]
  end
  UI --> HTTP --> API
  API --> WIFI
  API --> ATK
  API --> COMP
  API --> SYS
  WIFI --> EXEC
  ATK --> EXEC
  ATK --> JOBS
  ATK --> DATA
  COMP --> ATK
  COMP --> WIFI
  COMP --> DATA
```

## 2. 后端分层

| 包 | 职责 |
| --- | --- |
| `internal/config` | 环境变量解析与目录准备 |
| `internal/sysop` | 统一命令执行：参数数组（无 shell）、超时、进程组中断/强杀；`Runner` 接口便于测试注入 |
| `internal/job` | 内存任务管理器：状态机（running/succeeded/failed/canceled/timeout）、512 KiB 日志截断、ANSI/控制字符清理、偏移量读取日志、`SuccessOnTimeout`（限时 DoS 任务到期视为完成）、最多保留 100 个任务 |
| `internal/wifi` | 接口与 USB 网卡探测（sysfs + `iw dev`）、`iw scan` 解析与安全评估规则、`wttmonN` monitor 接口生命周期、hostapd+dnsmasq 热点引擎、钓鱼门户（HTTP 服务器 + 内存提交记录） |
| `internal/attack` | DeAuth、握手抓包（airodump-ng + tshark EAPOL 1–4 检测 + 自动 DeAuth）、aircrack-ng 破解与规则扩展字典、明文流量分析、PCAP 分析、WIDS 帧分析、并发端口扫描（高风险表 + 基线差异）、mdk4 DoS 7 种模式、抓包/字典文件管理 |
| `internal/compliance` | `WIFI_COMP_001~010` 模板与清单、评估 CRUD、自动评估（scan/pcap/ports/sbom）、证据上传与 SHA-256、Markdown 报告、ZIP 证据包、9 个协议栈 CVE 版本基线审计 |
| `internal/system` | 主机信息与工具版本探测（20 秒缓存） |
| `internal/api` | `/api/v1` 路由、JSON 校验、统一错误（`{code,message}`）、同源/跨站拦截、panic 恢复、访问日志、安全响应头 |
| `internal/webui` | `go:embed dist`、SPA 回退、CSP/安全响应头 |
| `cmd/server` | 依赖装配、HTTP Server、SIGINT/SIGTERM 优雅退出（先停门户/热点再关 HTTP） |

## 3. 请求与任务模型

### 3.1 同步接口

- 扫描（`POST /scan`）、安全评估（`POST /security/evaluate`）、端口扫描（`POST /portscan`）、PCAP 分析/上传（`POST /analysis/pcap`、`/analysis/pcap/upload`）、合规 CRUD/自动评估/导出、系统信息等直接同步返回 JSON 或文件。
- 外部工具调用通过 `sysop.Runner` 设置独立超时；HTTP Server 读写超时分别为 60s / 300s。

### 3.2 后台任务

DeAuth、握手抓包、密码破解、明文抓包、DoS、WIDS 作为后台任务启动并立即返回 `202 + job snapshot`：

- HTTP 请求上下文在 handler 返回后取消，因此任务以 `context.Background()` 为父上下文，由任务自身超时或 `DELETE /jobs/{id}` 取消。
- 任务输出写入 `job.Job` 日志缓冲区（带 ANSI/控制字符清理与 512 KiB 上限），并将结构化结果保存到任务快照。
- 前端 `JobTerminal` 每 700ms 通过 `GET /jobs/{id}/log?offset=N` 增量拉取日志与最新任务快照，终态后触发 `finished` 事件展示结果。
- 内存任务列表在容器重启后丢失；任务产生的 pcap 保留在 `/data/captures`。

### 3.3 任务类型

| kind | 触发接口 | 主要结果 |
| --- | --- | --- |
| `deauth` | `POST /deauth` | 发送计数、超时/结束状态、monitor 接口清理 |
| `handshake` | `POST /capture/handshake` | 抓包文件名、字节数、EAPOL 1–4 消息集合、`complete`、耗时 |
| `crack` | `POST /crack` | `found/key/key_not_found`、测试/总候选数、规则扩展候选数 |
| `plaintext` | `POST /plaintext` | 抓包文件、HTTP 请求、明文凭据、遗留协议、风险 |
| `dos` | `POST /dos` | 模式参数、日志、`terminated_by_timeout` |
| `wids` | `POST /wids` | 抓包文件、帧/AP/客户端统计、发送者 Top、reason codes、发现与风险 |

## 4. 无线接口策略

- **接口探测**：`/sys/class/net/*/wireless` + `iw dev`，解析驱动（`device/driver`）、USB VID:PID（向上查找 `idVendor/idProduct`）、IPv4、默认路由上行接口（`/proc/net/route`）。推荐接口优先外部 USB 且非上行链路。
- **上行保护**：热点启动时若接口是默认路由上行链路，默认拒绝（409），需显式 `force=true`；DeAuth/抓包/DoS/WIDS 等需要独占射频或监听的操作对上行接口有所限制，前端不提供上行接口选项。
- **Monitor 接口**：不改变原接口模式，在相同 `phy` 上执行 `iw phy <phy> interface add wttmonN type monitor flags none`，任务结束（包括取消/失败）后执行 `iw dev wttmonN del`。
- **热点**：固定默认网段 `192.168.12.1/24`（可配），启动前写入 hostapd/dnsmasq 配置到 `/run/wifi-test-tool/ap`，配置接口地址、启动进程并等待 hostapd 控制 socket 就绪；任一子进程异常退出即记录日志尾部并停止另一进程；停止时停止进程、清理 iptables NAT 规则、还原接口状态。
- **钓鱼门户**：复用热点引擎（开放网络 + dnsmasq `address=/#/192.168.12.1` 通配解析），在 `192.168.12.1:80` 启动 HTTP 门户，处理常见 Captive Portal 探测路径并 302 跳转到门户；表单 `POST /submit` 记录到内存（最多 200 条）。
- **WIDS**：复用 monitor 接口生命周期，`tcpdump` 抓包到 `/data/captures/wids-<iface>-<time>.pcap`，结束后用 `tshark` 字段提取分析 802.11 帧（管理帧子类型、SA/BSSID/SSID、信道、reason code、RSN AKM/PMF 能力、EAPOL 计数）。

## 5. PCAP 与流量分析链路

- **实时明文抓包**：`tcpdump` 在指定接口抓包 → `tshark` 提取 HTTP 请求、Basic 凭据、FTP/Telnet/POP/IMAP/SMTP 等，结果写入任务并保留抓包。
- **离线 PCAP 分析**：`AnalyzeCapture` 读取 `/data/captures` 中指定文件（或先经上传接口保存），计算 SHA-256，使用 `tshark` 统计协议层级与帧/字节数，复用明文分析提取 HTTP/凭据/遗留协议，解析 TLS 握手版本/密码套件，检测到 802.11 帧时执行 WIDS 分析，最后合并为统一 `findings` 与 `risk`。
- **上传安全**：仅接受 `.pcap/.pcapng/.cap`，服务端生成 `up-<time>-<base><ext>` 文件名（base 白名单清洗），最大 64 MiB。

## 6. 合规评估数据模型与持久化

- 每个 `Assessment` 包含 `id`、名称、DUT 元数据、状态、备注、版本、时间戳与 10 个 `Case`。
- 每个 `Case` 包含模板信息、状态/风险/摘要/整改/备注、核查清单、发现、`auto_result` 与证据元数据。
- 自动评估按 `auto_kind` 调用对应子系统：
  - `scan`：`wifi.Scan` → 按 BSSID 匹配 → 生成安全/PMF 详情与发现；
  - `pcap`：`attack.AnalyzeCapture` → 汇总明文/弱 TLS 发现；
  - `ports`：`attack.PortScan` → 高风险端口与基线差异；
  - `sbom`：基于内核/hostapd/wpa_supplicant 版本与厂商证明的 9 个 CVE 基线审计。
- 每次自动评估写一个 JSON 自动证据并替换该用例旧自动证据；人工证据通过 multipart 上传，按评估 ID 存放在 `/data/evidence/<assessment-id>/`。
- 报告由 `RenderReport` 生成 Markdown；`Export` 打包 `00_meta/`（评估快照、DUT 信息、`sha256sums.txt`）、`02_evidence/<case>/` 与 `03_report/`。
- 评估元数据只保存在内存（最多 100 个，容器重启清空）；证据文件持久化在 `/data/evidence`。

## 7. 安全控制

- 所有外部命令通过 `exec.Command(name, args...)` 调用，不经过 shell。
- 用户输入经过白名单正则与长度/范围校验（接口名、MAC、SSID、PSK、信道、端口列表、文件名、合规字段等）。
- 文件访问限定在 `/data/captures`、`/data/wordlists`、`/data/evidence`；抓包/字典仅允许 base name 与白名单字符，证据 ID 由服务端生成，防止路径穿越。
- 抓包/字典上传限制 64 MiB，合规证据单文件限制 32 MiB，自定义密码限制 4 MiB。
- 写 API 校验 `Origin` / `Sec-Fetch-Site` 同源；未知 API 返回 JSON 404；前端页面启用 CSP（`internal/webui`），预览 iframe 使用 `sandbox`。
- WIDS 临时 monitor 接口在任务结束时删除；规则扩展字典与自定义密码临时文件在任务结束后删除。
- 合规导出 ZIP 为除自身外全部文件生成 `sha256sums.txt`，保证证据可校验。
- 不提供登录鉴权（面向隔离实验室/内网）；部署到不可信网络时需置于带认证与访问控制的反向代理之后。

## 8. 运行期目录与数据

| 路径 | 用途 |
| --- | --- |
| `/data/captures` | 握手、明文、WIDS、上传 PCAP 等抓包 |
| `/data/wordlists` | 用户上传字典 |
| `/data/evidence` | 合规证据文件 |
| `/run/wifi-test-tool` | 热点/门户运行时配置、临时字典、扩展字典 |

详见 [CONFIGURATION.md](CONFIGURATION.md) 与 [DEPLOY.md](DEPLOY.md)。
