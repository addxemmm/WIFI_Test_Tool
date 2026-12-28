# Wi-Fi 安全测试点与能力映射

本文档梳理通用 Wi-Fi 安全测试点，并标注在 WiFi Test Tool 中的实现方式、对应的 `WIFI_COMP_001~010` 合规用例，以及与原 `WIFI_tools`（v1.4）资产的映射/差异。

> 说明：项目为普通 Docker 容器，不修改宿主机内核/驱动。原 `WIFI_tools` 中依赖 `fragattacks-drivers58` 补丁内核的主动 FragAttacks 测试已按要求移除，改为 `WIFI_COMP_010` 的 SBOM/版本/补丁证据审计（防御性合规方法）。

## 1. 测试点全景与实现状态

| 类别 | 安全测试点 | 典型风险 | 工具内实现 | 合规用例 |
|---|---|---|---|---|
| 接入认证/加密 | 开放网络 / WEP / 仅 WPA1 / TKIP | 明文或弱加密，易被嗅探/破解 | 扫描 + `EvaluateNetwork` 安全评级（pass/warn/fail） | `WIFI_COMP_001` |
| 接入认证/加密 | WPA2-PSK / WPA3-SAE / OWE / Enterprise 识别 | 弱协议降级 | 扫描解析 RSN/WPA IE 与认证套件 | `WIFI_COMP_001` |
| 接入认证/加密 | WPA3 过渡模式（PSK+SAE 共存） | 可被诱导降级到 WPA2-PSK | 扫描识别 `wpa3_transition` 并给出建议 | `WIFI_COMP_001` |
| 管理帧保护 | PMF (802.11w) 未启用/未强制 | DeAuth/Disassoc 断网、管理帧伪造 | 扫描解析 MFP-required/capable + 自动评估；WIDS 观测 DeAuth | `WIFI_COMP_003` |
| WPS | WPS 启用、AP 设置未锁定、设备型号泄露 | WPS PIN 爆破、固件/型号指纹 | 解析 WPS WSC IE（状态/锁定/厂商/型号/Config Methods）并告警 | `WIFI_COMP_001` |
| 口令/凭证 | 默认口令/弱口令/一机一密/修改策略 | 弱口令被字典破解 | 握手抓包 + aircrack-ng 破解；**规则扩展字典（内置 370 词 → 约 150 万候选）**；人工策略清单 | `WIFI_COMP_002` |
| 口令/凭证 | 握手/PMKID 凭证捕获与离线破解 | 4 次握手/弱 PSK 可离线破解 | airodump-ng + tshark EAPOL 1-4 检测 + 自动 DeAuth；aircrack-ng 流式破解 | `WIFI_COMP_002` |
| 无线接入面 | 同名 SSID 安全配置不一致 / Evil Twin | 钓鱼热点、中间人 | 扫描级 `ssid_security_mismatch`/`evil_twin_suspect`；WIDS 被动捕获同名 SSID 安全差异/同信道多 OUI | `WIFI_COMP_003/009` |
| 无线接入面 | DeAuth / Disassoc / Auth / Beacon 泛洪 | 断网 DoS、伪造热点耗尽信道 | DeAuth 注入测试；WIDS 被动检测 4 类泛洪；mdk4 7 种 DoS 模式（授权测试） | `WIFI_COMP_003` |
| 无线接入面 | 客户端定向 Probe / PNL 泄露 / 随机 MAC | 泄露历史 SSID，便于精准钓鱼 | WIDS 统计 Probe Request、定向 SSID、随机 MAC 客户端 | `WIFI_COMP_009` |
| 无线接入面 | 隐藏 SSID 仅弱混淆 | 误以为安全 | 扫描识别隐藏 SSID 并提示 | `WIFI_COMP_001` |
| 流量机密性 | 明文 HTTP / 凭据 / FTP/Telnet/POP/IMAP/SMTP | 凭据与业务数据泄露 | 实时明文抓包；**PCAP 上传/选择分析**（HTTP/凭据/遗留协议） | `WIFI_COMP_004` |
| 流量机密性 | 过时 TLS (SSLv3/TLS 1.0/1.1) 与弱密码套件 | 降级/解密攻击 | PCAP 分析解析 TLS ServerHello 版本与套件 | `WIFI_COMP_004` |
| 流量机密性 | 明文 MQTT / 私有协议 | 业务数据泄露 | PCAP 协议分布统计 + 明文协议识别；MQTT 建议在抓包中确认 | `WIFI_COMP_004` |
| 流量完整性 | 业务报文缺少 HMAC/AEAD/签名 | 篡改/中间人 | PCAP 分析提供协议证据；人工清单审查完整性设计/拒收日志 | `WIFI_COMP_005` |
| 流量防重放 | 缺少 Nonce/序列号/时间戳窗口 | 会话重放/指令重放 | 人工清单 + 连续抓包对比证据；PCAP 分析辅助 | `WIFI_COMP_006` |
| 暴露面 | 普通端口 + 高风险调试/管理端口（ADB 5555/Telnet 23/SSH 22/FTP 21/SMB 445/RDP 3389/DB/Docker 2375/TR-069 7547） | 未授权访问、横向移动 | 并发 TCP 端口扫描 + 高风险端口表 + **合法端口基线差异（baseline_ports）** + CSV 导出 | `WIFI_COMP_007` |
| 网络隔离 | Wi-Fi 网段与核心域 VLAN/路由/防火墙隔离 | 接入侧直达核心域 | 人工清单（拓扑/路由/iptables/nftables/default deny）+ 端口可达性证据 | `WIFI_COMP_008` |
| STA 客户端策略 | 自动连接未知开放热点、同名降级、TLS 证书校验、Captive Portal 沙箱 | 恶意热点/中间人 | 钓鱼门户验证易感性；人工清单（TLS/Pinning/门户加载与权限审计）；扫描发现弱加密热点 | `WIFI_COMP_009` |
| 协议栈/固件 | FragAttacks 9 CVE、KRACK/Kr00k/Dragonblood/BIAS 等补丁状态 | 协议栈 RCE/信息泄露/DoS | **SBOM/版本基线审计**（已勘误 9 个 CVE：CVE-2020-24588/24587/24586/26146/26147/26140/26143/26145/26144；内核/hostapd/wpa_supplicant 版本阈值判定 + 厂商补丁证明） | `WIFI_COMP_010` |
| 热点管理 | 测试热点 AP 引擎（WPA2/开放、2.4/5G、隐藏、隔离、NAT、客户端列表） | 构造受控测试环境 | 内置 hostapd + dnsmasq 管理 | 证据支撑 |
| 钓鱼测试 | Evil Twin + 通配 DNS + Captive Portal 表单采集（内存） | 凭证钓鱼 | 3 套内置门户模板、静态预览、实时提交记录 | `WIFI_COMP_009` |
| 证据/报告 | 原始证据哈希、标准化报告、归档包 | 结果不可追溯 | 评估任务 + 证据上传/自动证据 + Markdown 报告 + ZIP（含 `sha256sums.txt`） | 全部 |

## 2. 与原 WIFI_tools（v1.4）能力映射

原 `WIFI_tools` 测试用例表（`测试用例/WIFI测试用例.xlsx`）与新工具对照：

| 原用例 | 原编号 | 新工具实现 | 状态 |
|---|---|---|---|
| WIFI 热点扫描/嗅探 | 标品功能表 | Scan 页面（iw scan + WPS/PMF/安全评估 + 扫描级发现） | 已移植并增强 |
| WIFI 接入认证检测 | 3.1 / WIFI_CASE_1008 | Scan 安全评级 + `WIFI_COMP_001` 自动评估 | 已移植并增强（WPA3/过渡模式/TKIP/PMF） |
| WIFI 密码破解测试 | 1.2 / WIFI_CASE_1006 | 握手抓包 + aircrack-ng 破解 + **规则扩展字典（≥1M 候选）** + `WIFI_COMP_002` 策略清单 | 已移植并增强（原镜像 `passwd.list` 约 495 万条改为可扩展生成，无需在仓库携带大字典） |
| WIFI DeAuth 泛洪攻击测试 | 1.1 / WIFI_CASE_1005 | DeAuth 页面 + `WIFI_COMP_003` + WIDS 被动检测 | 已移植并增强 |
| WIFI 钓鱼攻击测试 | 1.3 / WIFI_CASE_1009 | 钓鱼门户 + 3 模板 + `WIFI_COMP_009` STA 策略/TLS 清单 | 已移植并增强（原静态页缺陷已修复，门户运行于 Go 内存服务） |
| WIFI 明文传输检测 | 3.3 | 实时明文抓包 + **PCAP 上传分析**（HTTP/凭据/遗留协议/TLS）+ `WIFI_COMP_004` | 已移植并增强 |
| WIFI 篡改测试（人工） | 1.4 | `WIFI_COMP_005` 完整性保护核查清单（协议规范/AEAD/HMAC/拒收日志）+ 抓包证据 | 合规化改造 |
| WIFI 重放测试（人工） | 1.5 | `WIFI_COMP_006` 防重放核查清单（Nonce/序列号/时间窗）+ 抓包证据 | 合规化改造 |
| WIFI 接入设备端口开放检测 | 3.2 | PortScan 页面（高危端口表 + 基线差异 + CSV）+ `WIFI_COMP_007` | 已移植并增强（原文档提 nmap 但镜像未装，新工具为纯 Go 扫描器） |
| WIFI 中间人攻击检测 | 标品功能表 P2 | 扫描级 Evil Twin/同名安全不一致 + WIDS（同名 SSID 安全差异/多 OUI）+ 钓鱼验证 | 被动检测已补齐（不提供主动 ARP/DNS 劫持注入） |
| WIFI 拒绝服务/断网攻击 | 标品功能表 | mdk4 7 种 DoS 模式（DeAuth/Auth/Beacon/Probe/EAPOL Start/Logoff/TKIP Michael）+ DeAuth | 已移植并增强 |
| WIFI 抓包/握手捕获 | 标品功能表 | 握手抓包（EAPOL 1-4 检测 + 自动 DeAuth） | 已移植并增强 |
| WIFI 频谱数据包拦截/修改/数据还原 | 标品功能表（???） | PCAP 分析 + 抓包下载 + tshark 协议分析；不提供 802.11 帧级修改/重放注入 | 部分覆盖（被动分析/证据恢复），主动帧修改不纳入 |
| FragAttacks CVE 检测 | 2.1-2.9 / WIFI_CASE_1013~1021 | 主动补丁驱动测试已移除；`WIFI_COMP_010` 基于 SBOM/版本/厂商证明的补丁基线审计 | 合规化替代（不修改宿主机内核） |
| 其它“Wi-Fi 漏洞扫描”CVE（CVE-2021-34173 等） | 标品功能表 | 原表备注均非 Wi-Fi 协议栈漏洞；不纳入自动 PoC | 不适用（按 v2.0 文档说明） |

## 3. 尚未自动化的测试点 / 后续可扩展方向

以下测试点需要额外硬件、驱动或主动注入能力，当前未自动化，可在授权实验室内通过外部设备或后续版本补充：

1. **主动 FragAttacks 协议验证**：需补丁版 `mac80211`/驱动（独立测试内核或外部测试设备）。
2. **主动 WPS PIN/PBC 爆破与 Pixie-Dust**：需 `reaver`/`wash` 或专用工具与 AP 配合；当前只做 WPS IE 识别与风险告警。
3. **PMKID 捕获**：需 `hcxdumptool` + `hcxtools`/hashcat mode 22000；当前为 4 次握手抓包 + aircrack-ng。
4. **主动 MITM 注入（ARP/DNS 劫持、HTTP 重定向篡改）**：当前通过扫描/WIDS 被动识别 Evil Twin，钓鱼门户用于验证客户端行为；未提供主动 MITM 代理注入。
5. **6 GHz / WPA3 H2E / MLO / Wi-Fi 7 专项**：扫描可识别 6 GHz、WPA3、MLO SSID 名称；H2E/MLO 深度测试需专用抓包解析与硬件。
6. **WPA-Enterprise EAP 方法枚举/证书校验攻击**：当前扫描识别 Enterprise 认证套件，审计清单审查 TLS 配置；未做 EAP 握手探测。
7. **雷达/射频干扰与物理层 DoS**：需 SDR/频谱仪，不在普通网卡软件范围内。

## 4. 证据与合规工作流（WIFI_COMP_001~010）

1. 在「安全合规评估」创建评估任务（DUT 厂商/型号/VIN/SN/固件/模式/测试人员/地点）。
2. 对可自动化的用例执行自动评估：
   - `001` / `003`：选择网卡 + 目标 BSSID → 扫描并自动评估认证/加密与 PMF；
   - `004`：选择抓包（或先到「PCAP 流量分析」上传）→ 自动分析明文/弱 TLS 并生成证据；
   - `007`：目标 IP + 端口预设 + 可选合法端口基线 → 扫描并比对；
   - `010`：输入内核/hostapd/wpa_supplicant/固件版本 + 厂商补丁证明 → 9 个 FragAttacks CVE 基线审计。
3. 人工用例（002/005/006/008/009）填写核查清单、结论、风险、整改建议并上传证据（配置导出、截图、抓包等，自动计算 SHA-256）。
4. 可随时查看 Markdown 报告或导出 ZIP 证据包（`00_meta/`、`02_evidence/<CASE>/`、`03_report/`、`sha256sums.txt`）。

> 评估任务元数据保存在内存（无数据库，重启清空）；证据文件保存在 `/data/evidence` 卷。请及时导出 ZIP 归档留存。
