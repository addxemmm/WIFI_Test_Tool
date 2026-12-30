# 架构说明

> [项目主页](../README.md) · [文档索引](README.md) · [安全策略](../SECURITY.md)

## 1. 总体

WiFi Test Tool 是一个**单容器、无数据库**的 Wi-Fi 安全测试与合规评估 Web 平台：

- **前端**：Vue 3 + Vite + vue-router（响应式布局，适配桌面/平板/移动端），共享响应式状态库 `web/src/store.js` 统一轮询健康、接口、热点/钓鱼与运行中任务；内置 `Ctrl+K` / `Cmd+K` 命令面板用于跨模块跳转与快捷操作。构建产物通过 `go:embed` 内嵌进 Go 二进制，由同一个 HTTP 服务在 `:18080` 提供（`/` 为 SPA，`/api/v1/*` 为 JSON API）。
- **后端**：Go 1.22，仅使用标准库。启动时构造各子系统并注入共享的 `sysop.Runner` 与 `job.Manager`；可选 `WIFI_API_TOKEN` 开启 API 令牌鉴权。
- **运行环境**：Ubuntu 22.04 单容器，`network_mode: host`、`privileged: true`，挂载 `/dev/bus/usb` 与数据卷 `/data`。容器与宿主机共享内核，不加载自定义内核模块，不替换内核或无线驱动。
- **工具链**：后端以子进程直接调用 `aircrack-ng`、`aireplay-ng`、`airodump-ng`、`mdk4`、`hostapd`、`dnsmasq`、`iw`、`tcpdump`、`tshark` 等系统工具。

```mermaid
flowchart TB
  subgraph Client["浏览器"]
    UI["Vue 3 SPA"]
  end
  subgraph Container["WiFi Test Tool 容器 (host network + privileged)"]
    HTTP["net/http + go:embed 前端资源"]
    API["internal/api 路由/校验/同源/可选鉴权"]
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
| `internal/job` | 内存任务管理器：状态机（running/succeeded/failed/canceled/timeout）、512 KiB 日志截断、ANSI/控制字符清理、偏移量读取日志、`SuccessOnTimeout`（限时 DoS 任务到期视为完成）、最多保留 100 个任务、12 位十六进制任务 ID、`Shutdown(ctx)` 取消并等待全部运行中任务结束 |
| `internal/wifi` | 接口与 USB 网卡探测（sysfs + `iw dev`，含 PHY 租约占用 `busy_by`）、`internal/wifi/radio.go` 进程级 per-PHY 独占租约（`ResolvePHY`/`ReservePHY`/`PHYOwner`）、上行链路保护 `RejectIfUplink`、`iw scan` 解析与安全评估规则（含 `group_mgmt_cipher`、Wi-Fi 6E/7）、`wttmonN` monitor 接口生命周期、hostapd+dnsmasq 热点引擎（控制面 iptables 隔离）、钓鱼门户（HTTP 服务器 + 内存提交记录） |
| `internal/attack` | DeAuth、握手抓包（airodump-ng + tshark EAPOL 1–4 检测 + 自动 DeAuth，支持 `{1,2}`/`{2,3}` 可破解配对）、aircrack-ng 破解与规则扩展字典、明文流量分析、PCAP 分析（`ServerHello` 协商评估）、WIDS 帧分析（`channel=0` 主动跳频）、并发端口扫描（高风险表 + 基线差异 + 超时保护）、mdk4 DoS 7 种模式、抓包/字典文件管理 |
| `internal/compliance` | `WIFI_COMP_001~010` 模板与清单、评估 CRUD、自动评估（scan/pcap/ports/sbom）、评估元数据原子持久化（`<WIFI_EVIDENCE_DIR>/<id>/assessment.json`）与启动重载、证据上传与 SHA-256、Markdown 报告、ZIP 证据包、9 个协议栈 CVE 版本基线审计 |
| `internal/system` | 主机信息与工具版本探测（14 项工具，并发探测，20 秒缓存） |
| `internal/api` | `/api/v1` 路由、JSON 校验、统一错误（`{code,message}`，400 校验错误可选 `field`）、可选 `WIFI_API_TOKEN` 鉴权、同源/跨站拦截（支持 `X-Forwarded-Proto`）、panic 恢复、访问日志、安全响应头 |
| `internal/webui` | `go:embed dist`、内存预计算 SHA-256 `ETag`/`If-None-Match` 304、缺失 `/assets/*` 返回 404、SPA 回退、CSP（含 `frame-ancestors 'self'`）/安全响应头 |
| `cmd/server` | 依赖装配、HTTP Server、SIGINT/SIGTERM 优雅退出：先取消根上下文并 `srv.Shutdown` 排空 HTTP，再依次停止门户、热点与后台任务（`jobs.Shutdown`） |

## 3. 请求与任务模型

### 3.1 同步接口

- 扫描（`POST /scan`）、安全评估（`POST /security/evaluate`）、端口扫描（`POST /portscan`）、PCAP 分析/上传（`POST /analysis/pcap`、`/analysis/pcap/upload`）、合规 CRUD/自动评估/导出、系统信息等直接同步返回 JSON 或文件。
- 外部工具调用通过 `sysop.Runner` 设置独立超时；HTTP Server 读写超时分别为 60s / 300s。

### 3.2 后台任务

DeAuth、握手抓包、密码破解、明文抓包、DoS、WIDS 作为后台任务启动并立即返回 `202 + job snapshot`：

- HTTP 请求上下文在 handler 返回后取消，因此任务以 `context.Background()` 为父上下文，由任务自身超时、`DELETE /jobs/{id}` 或服务优雅退出时的 `jobs.Shutdown(ctx)` 取消。
- `jobs.Shutdown(ctx)` 在所有运行中任务上触发取消并等待其 goroutine 结束（受超时约束），确保 monitor 接口、子进程与临时文件在退出前被清理。
- 任务输出写入 `job.Job` 日志缓冲区（带 ANSI/控制字符清理与 512 KiB 上限），并将结构化结果保存到任务快照；任务 ID 为 12 位随机十六进制字符串。
- 前端 `JobTerminal` 每 700ms 通过 `GET /jobs/{id}/log?offset=N` 增量拉取日志与最新任务快照（请求完成后才安排下一次轮询，避免重复日志），终态后触发 `finished` 事件展示结果。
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

- **接口探测**：`/sys/class/net/*/wireless` + `/sys/class/net/*/phy80211` + `iw dev`，解析驱动（`device/driver`）、USB VID:PID（向上查找 `idVendor/idProduct`）、IPv4、当前 PHY 租约占用 `busy_by`、默认路由上行接口（`/proc/net/route`，要求 `RTF_UP` 且取最低 metric）。推荐接口优先外部 USB 且非上行链路，永不把上行接口作为推荐项。
- **per-PHY 独占租约**：`internal/wifi/radio.go` 的 `ResolvePHY`（`phy80211` 符号链接，回退 `iw dev <iface> info`）与 `ReservePHY(phy, owner)` 提供进程级、跨接口共享的 PHY 互斥；冲突返回带当前所有者的 409（`GET /interfaces` 的 `busy_by` 同步展示）。扫描（解析到 PHY 时）、monitor 任务（DeAuth/握手/DoS/WIDS）、热点与钓鱼门户均需持租约；`release` 幂等，任务取消/失败/异常退出均释放。
- **上行保护**：`RejectIfUplink` 统一应用于热点、DeAuth、握手抓包、DoS、WIDS：接口为默认路由上行链路时默认返回 409，必须显式 `force=true`；前端默认隐藏上行接口并提供需要显式勾选的覆盖开关。
- **Monitor 接口**：不改变原接口模式，在相同 `phy` 上串行分配 `wttmonN` 并执行 `iw phy <phy> interface add wttmonN type monitor flags none`，同时持有 `ReservePHY` 租约；任务结束（包括取消/失败）后执行 `iw dev wttmonN del` 并释放租约。
- **热点**：固定默认网段 `192.168.12.1/24`（可用 `WIFI_AP_IP` 配置，DHCP 默认自动派生 `<prefix>.10`–`<prefix>.200`），启动前写入 hostapd/dnsmasq 配置到 `/run/wifi-test-tool/ap`，配置接口地址、启动进程并等待 hostapd 控制 socket 就绪；启动全过程不持管理锁阻塞状态查询。控制面隔离规则使用 `iptables -I INPUT 1 -i <iface> -p tcp --dport <listenPort> -j DROP`（监听地址可能接受 IPv6 时追加尽力而为的 `ip6tables -I INPUT 1` 规则），阻止接入测试热点的客户端访问未鉴权控制台；NAT 转发规则使用 `-I FORWARD 1` 避免被 UFW/Docker 尾部拒绝规则覆盖。任一子进程异常退出即记录日志尾部并清理另一进程、防火墙规则、接口状态与 PHY 租约；停止时同样完整清理并还原接口为 `managed`。
- **钓鱼门户**：复用热点引擎（开放网络 + dnsmasq `address=/#/192.168.12.1` 通配解析），在 `192.168.12.1:80` 启动 HTTP 门户，处理常见 Captive Portal 探测路径并 302 跳转到门户；表单 `POST /submit` 记录到内存（最多 200 条）。门户与普通热点互斥（启动/停止冲突返回 409）；门户会话持有独立 PHY 租约并同样受控制面隔离规则保护。
- **WIDS**：复用 monitor 接口生命周期，`tcpdump` 抓包到 `/data/captures/wids-<iface>-<time>-<job>.pcap`，`channel=0` 时按约 450ms 间隔在 PHY 支持的 2.4/5 GHz 信道间轮询跳频；结束后用 `tshark` 字段提取分析 802.11 帧（管理帧子类型、SA/BSSID/SSID、信道、reason code、隐私位、RSN/WPA AKM、PMF 能力、EAPOL 计数），并兼容 tshark 字段缺失时的回退列集。

## 5. PCAP 与流量分析链路

- **实时明文抓包**：`tcpdump` 在指定接口抓包 → `tshark` 提取 IPv4/IPv6 HTTP 请求、Basic 凭据、FTP/Telnet/POP/IMAP/SMTP/MQTT 等，结果写入任务并保留抓包；HTTP 请求最多保留 200 条（`http_requests_truncated` 标记截断），凭据最多 100 条。
- **离线 PCAP 分析**：`AnalyzeCapture` 读取 `/data/captures` 中指定文件（或先经上传接口保存），计算 SHA-256，使用 `tshark` 统计协议层级与帧/字节数，复用明文分析提取 HTTP/凭据/遗留协议，仅依据 TLS `ServerHello` 解析协商版本/密码套件（过滤 GREASE），检测到 802.11 帧时执行 WIDS 分析，最后合并为统一 `findings` 与 `risk`；抓包损坏、0 帧或分析失败时在 `warnings` 中说明并避免误报 `pass`。
- **上传安全**：仅接受 `.pcap/.pcapng/.cap`，服务端生成 `up-<YYYYMMDD-HHMMSS>-<8hex>-<base><ext>` 文件名（base 白名单清洗），最大 64 MiB；空文件与超限上传被拒绝。

## 6. 合规评估数据模型与持久化

- 每个 `Assessment` 包含 `id`、名称、DUT 元数据、状态、备注、版本、时间戳与 10 个 `Case`。
- 每个 `Case` 包含模板信息、状态/风险/摘要/整改/备注、核查清单、发现、`auto_result` 与证据元数据。
- 自动评估按 `auto_kind` 调用对应子系统：
  - `scan`：`wifi.Scan` → 按 BSSID 匹配 → 生成安全/PMF 详情与发现；
  - `pcap`：`attack.AnalyzeCapture` → 汇总明文/弱 TLS 发现；
  - `ports`：`attack.PortScan` → 高风险端口与基线差异；
  - `sbom`：基于内核/hostapd/wpa_supplicant 版本与厂商证明的 9 个 CVE 基线审计（支持 `mode` 区分 AP/STA 需核验的用户态组件）。
- 每次自动评估写一个 JSON 自动证据并替换该用例旧自动证据；人工证据通过 multipart 上传，按评估 ID 存放在 `/data/evidence/<assessment-id>/`。
- 每次变更（创建/更新元数据或用例/自动评估/证据增删）都会将评估元数据原子持久化到 `<WIFI_EVIDENCE_DIR>/<id>/assessment.json`（临时文件写入 + `os.Rename`）；启动时扫描 `<WIFI_EVIDENCE_DIR>/*/assessment.json` 重新加载评估，损坏或 ID 不匹配的文件记录日志后跳过；磁盘 DTO 保留证据存储名 `stored_name`，API JSON 不暴露该字段。
- 报告由 `RenderReport` 生成 Markdown；`Export` 打包 `00_meta/`（评估快照、DUT 信息、`sha256sums.txt`）、`02_evidence/<caseID>/<evID>_<filename>`（唯一路径，避免同名覆盖）与 `03_report/`；引用的证据文件缺失时导出返回错误。
- 评估元数据持久化在 `/data/evidence` 并在重启后恢复（活动内存上限 100 个）；任务历史、热点/门户会话、钓鱼提交与系统信息缓存仍仅保存在内存。

## 7. 安全控制

- 所有外部命令通过 `exec.Command(name, args...)` 调用，不经过 shell。
- 用户输入经过白名单正则与长度/范围校验（接口名、MAC、SSID、PSK、信道、端口列表、文件名、合规字段等）。
- 文件访问限定在 `/data/captures`、`/data/wordlists`、`/data/evidence`；抓包/字典仅允许 base name 与白名单字符，证据 ID 由服务端生成，防止路径穿越。
- 抓包/字典上传限制 64 MiB，合规证据单文件限制 32 MiB，自定义密码限制 4 MiB。
- 写 API 校验 `Origin` / `Sec-Fetch-Site` 同源（支持 `X-Forwarded-Proto`）；未知 API 返回 JSON 404；前端页面启用 CSP（含 `frame-ancestors 'self'`），预览 iframe 使用 `sandbox`；缺失的 `/assets/*` 返回 404 而非 SPA 回退。
- 静态资源在启动时预计算 SHA-256 `ETag`，支持 `If-None-Match` 返回 304；带 hash 的 `/assets/*` 使用长期 immutable 缓存，HTML 使用 `no-cache`；所有静态响应带 `X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`。
- 外部子进程（hostapd/dnsmasq/mdk4/aireplay-ng/airodump-ng/tcpdump 等）使用独立进程组，取消时向整个进程组发送 `SIGKILL` 并设置 `WaitDelay`；优雅退出先排空 HTTP 再取消后台任务并清理 monitor/接口/防火墙规则。
- 热点/钓鱼启动时通过 `iptables -I INPUT 1` 隔离控制台端口（可能接受 IPv6 时追加尽力而为的 `ip6tables -I INPUT 1`），阻止连接测试热点的客户端访问未鉴权的控制面；所有规则按会话记录并在停止/异常退出时删除。
- 默认路由上行接口受保护（热点、DeAuth、握手、DoS、WIDS 均需 `force=true` 才能占用）；默认无登录鉴权，面向隔离实验室/内网。可设置 `WIFI_API_TOKEN` 启用 API 令牌鉴权（`Authorization: Bearer <token>` 或 `X-API-Key: <token>`，`/api/v1/health` 豁免）；部署到不可信网络时仍应置于带认证与访问控制的反向代理之后。
- WIDS 临时 monitor 接口在任务结束时删除；规则扩展字典与自定义密码临时文件在任务结束后删除。
- 合规导出 ZIP 为除自身外全部文件生成 `sha256sums.txt`，保证证据可校验。

## 8. 运行期目录与数据

| 路径 | 用途 |
| --- | --- |
| `/data/captures` | 握手、明文、WIDS、上传 PCAP 等抓包 |
| `/data/wordlists` | 用户上传字典 |
| `/data/evidence` | 每个评估的 `assessment.json` 元数据与自动/人工证据文件（按评估 ID 分目录） |
| `/run/wifi-test-tool` | 热点/门户运行时配置、临时字典、扩展字典 |

## 相关文档

- [API 参考](API.md) — `/api/v1` 接口契约与错误码
- [配置参考](CONFIGURATION.md) — 环境变量、资源限制与数据持久化
- [部署与运维](DEPLOY.md) — 容器运行参数、升级备份与排查
- [开发指南](DEVELOPMENT.md) — 后端/前端开发约定与测试策略
