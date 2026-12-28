# 架构说明

## 1. 总体

WiFi Test Tool 是一个**单容器、无状态（无数据库）**的通用 Wi-Fi 安全测试 Web 工具：

- **前端**：Vue 3 + Vite + vue-router，构建产物通过 `go:embed` 内嵌进 Go 二进制，由同一个 HTTP 服务在 `:18080` 提供（`/` 为 SPA，`/api/v1/*` 为 JSON API）。
- **后端**：Go 1.22，仅使用标准库。启动时构造各子系统并注入共享的 `sysop.Runner`、`job.Manager`。
- **运行环境**：Ubuntu 22.04 普通容器，`--privileged --net=host`，挂载 `/dev/bus/usb` 与数据卷 `/data`。容器与宿主机共享内核，**不加载自定义内核模块，不替换内核或无线驱动**。
- **实现细节**：后端直接以子进程调用 `aircrack-ng`、`aireplay-ng`、`airodump-ng`、`mdk4`、`hostapd`、`dnsmasq`、`iw`、`tcpdump`、`tshark` 等工具，不再需要外部 `docker exec` 包装脚本。
- **合规评估**：`internal/compliance` 维护 10 个 `WIFI_COMP_001~010` 用例模板与 DUT 元数据，自动评估复用扫描/PCAP/端口扫描/SBOM-CVE 基线逻辑；评估元数据在内存，证据文件落盘到 `/data/evidence`，报告与证据包 ZIP 可导出。
- **存储**：无数据库；pcap、上传字典与合规证据在 `/data` 卷（`/data/captures`、`/data/wordlists`、`/data/evidence`），其余运行状态在内存。

## 2. 后端分层

| 包 | 职责 |
| --- | --- |
| `internal/config` | 环境变量解析与目录准备，不持有运行状态 |
| `internal/sysop` | 统一命令执行：参数数组（无 shell）、超时、进程组中断/强杀；`Runner` 接口便于测试注入 |
| `internal/job` | 内存任务管理器：状态机（running/succeeded/failed/canceled/timeout）、512 KiB 日志截断、ANSI/控制字符清理、偏移量读取日志、`SuccessOnTimeout`（限时 DoS 任务到期视为完成）、最多保留 100 个任务 |
| `internal/wifi` | 接口/网卡探测（sysfs + `iw dev`）、`iw scan` 解析、安全评估规则、`wittmonN` monitor 接口生命周期、hostapd+dnsmasq 热点引擎、钓鱼门户（HTTP 服务器 + 内存提交记录） |
| `internal/attack` | DeAuth、握手抓包（airodump-ng + tshark EAPOL 1-4 检测 + 自动 DeAuth）、aircrack-ng 破解（流式解析 KEY FOUND + 规则扩展字典生成）、明文流量分析、PCAP 上传分析与 TLS/协议统计、WIDS 帧分析、并发端口扫描（高风险表 + 基线差异）、mdk4 DoS 模式、抓包与字典文件管理 |
| `internal/compliance` | `WIFI_COMP_001~010` 模板/清单、评估 CRUD、自动评估（scan/pcap/ports/sbom）、证据上传与 SHA-256、Markdown 报告与 ZIP 导出、FragAttacks 9 CVE 版本基线审计 |
| `internal/system` | 主机信息与工具版本探测（20 秒缓存） |
| `internal/api` | `/api/v1` 路由、JSON 校验、统一错误（`{code,message}`）、同源/跨站请求拦截、panic 恢复、访问日志 |
| `internal/webui` | `go:embed dist`、SPA 回退、CSP/安全响应头 |
| `cmd/server` | 依赖装配、HTTP Server、SIGINT/SIGTERM 优雅退出（先停门户/热点再关 HTTP） |

## 3. 任务模型

所有长耗时操作（DeAuth、握手抓包、破解、明文抓包、DoS、WIDS 抓包分析）都作为后台任务启动并立即返回 `202 + job snapshot`。HTTP 请求上下文在 handler 返回后即取消，因此任务以 `context.Background()` 为父上下文，由任务自身超时或 `DELETE /jobs/{id}` 取消。

前端 `JobTerminal` 组件每 700ms 调用 `GET /jobs/{id}/log?offset=N` 增量拉取日志与最新任务快照，终态后触发 `finished` 事件展示结果。

内存任务列表在容器重启后丢失；pcap 文件保留在 `/data/captures`，上传字典保留在 `/data/wordlists`，合规证据保留在 `/data/evidence`。合规评估元数据仅保存内存（启动时清空），而证据文件不会自动清理；可通过评估删除接口或导出 ZIP 归档。WIDS 作为 `wids` 类型任务运行，抓包文件自动保存并在结束时调用 tshark 完成 802.11 帧分析。

## 4. 无线接口策略

- **接口探测**：`/sys/class/net/*/wireless` + `iw dev`，解析驱动（`device/driver`）、USB VID:PID（向上查找 `idVendor/idProduct`）、IPv4、默认路由上行接口（`/proc/net/route`）。推荐接口优先外部 USB 且非上行链路。
- **上行保护**：AP 启动时若接口是默认路由上行链路，默认拒绝（409），需显式 `force=true`；DeAuth/抓包/DoS 等需要独占射频的页面不提供上行接口选项。
- **Monitor 接口**：不改变原接口模式，在相同 `phy` 上执行 `iw phy <phy> interface add wttmonN type monitor flags none`，任务结束后 `iw dev wttmonN del`。
- **热点**：固定使用 `192.168.12.1/24`（可配），启动前写入 hostapd/dnsmasq 配置到 `/run/wifi-test-tool/ap`，配置接口地址、启动进程并等待 hostapd 控制 socket 就绪；任一子进程异常退出即记录日志尾部并停止另一进程；停止时停止进程、清理 iptables NAT 规则、还原接口状态。
- **钓鱼门户**：复用热点引擎（开放网络 + dnsmasq `address=/#/192.168.12.1` 通配解析），在 `192.168.12.1:80` 启动 HTTP 门户，处理常见 Captive Portal 探测路径并 302 到门户；表单 POST `/submit` 记录到内存（最多 200 条）。
- **网卡兼容性**：测试基于宿主机原生驱动能力（scan / monitor / 帧注入 / AP）。实测：
  - MediaTek MT7612U（Mercusys/MERCURY AC1200，`2c4e:0103`）：宿主机 `mt76x2u`，扫描 44–45 个热点、AP 与 DeAuth 注入正常。冷插时先以 `0e8d:2870` 虚拟 CD-ROM（卷标 `MERCURY`）出现，容器 entrypoint 每 2 秒检查 `/sys/bus/usb/devices` 并自动执行 `usb_modeswitch -K -W -v 0e8d -p 2870` 切到 Wi-Fi 模式，推荐作为唯一测试网卡。
  - TP-Link Archer T9UH v1（RTL8814AU，`2357:0106`）：宿主机 `rtw88_8814au`，扫描 32–34 个热点、AP 与 DeAuth 注入正常，无需模式切换；同样可用于全部现有功能。

## 5. 功能边界（为什么没有 FragAttacks）

FragAttacks 验证依赖替换过的 `mac80211` 与无线驱动（`fragattacks-drivers58`），并且其测试结果建立在打出补丁驱动版本的 Linux 5.8/5.13 内核上。Docker 容器共享宿主机内核，普通容器内无法加载自定义补丁驱动而不影响宿主机内核；本工具当前定位为**不更换宿主机内核/驱动、不内置虚拟机**的通用 Wi-Fi 安全验证工具，因此不包含 FragAttacks 及其他需要定制内核驱动的漏洞验证模块。

## 6. 安全边界

- 所有外部命令通过 `exec.Command(name, args...)` 调用，不经过 shell；用户输入经过白名单正则与长度校验（接口名、MAC、SSID、PSK、通道、文件名、端口列表等）。
- 文件访问限定在 `/data/captures`、`/data/wordlists` 与 `/data/evidence`；抓包/字典仅允许 base name 与白名单字符，防止路径穿越；抓包/字典上传限制 64 MiB，合规证据单文件限制 32 MiB，证据 ID 由服务端生成。
- PCAP/WIDS 分析只读 tshark/tcpdump 输出并用字段提取；WIDS 临时 monitor 接口在任务结束时删除；规则扩展字典与自定义密码临时文件在任务结束后删除。
- 合规导出 ZIP 对证据内容与报告生成 SHA-256 清单（`00_meta/sha256sums.txt`），发现与证据可追溯。
- 写操作校验 `Origin`/`Sec-Fetch-Site` 同源；未知 API 返回 JSON 404；前端页面带 CSP，除同源外禁止脚本/连接/框架。
- 不提供登录鉴权（设计为隔离实验室/内网工具）。若需暴露到不可信网络，请置于带认证的反向代理或防火墙之后。
- 钓鱼门户页面为测试用途，提交记录仅存内存。
