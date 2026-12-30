# Wi-Fi 安全测试能力矩阵

> [项目主页](../README.md) · [文档索引](README.md) · [安全策略](../SECURITY.md)

本文档说明 WiFi Test Tool 当前提供的 Wi-Fi 安全测试点、实现位置、产出物与对应合规用例，便于测试方案设计与评估范围确认。

> 所有主动测试（伪造热点/钓鱼门户、DeAuth、泛洪、离线破解、端口扫描等）仅可在拥有或已获明确书面授权的无线网络、设备与实验室内执行。

## 1. 测试能力总览

| 类别 | 测试点 | 工具内实现 | 主要产出 / 证据 | 对应合规用例 |
| --- | --- | --- | --- | --- |
| 接入认证与加密 | 开放网络 / WEP / WPA1 / TKIP 识别与评级 | 热点扫描解析 RSN/WPA IE（含 `group_mgmt_cipher` BIP、Wi-Fi 6E/7），`fail`/`warn` 分级 | 逐热点安全评估 + 发现 + 整改建议 | `WIFI_COMP_001` |
| 接入认证与加密 | WPA2-PSK / WPA3-SAE / OWE / Enterprise 识别 | 扫描解析 `auth_suites` 与加密套件 | 协议标签、能力字段、扫描结果 JSON | `WIFI_COMP_001` |
| 接入认证与加密 | WPA3 过渡模式（PSK+SAE 共存）风险识别 | 识别 `PSK+SAE` 混合模式，给出 `wpa3_transition` 发现 | 逐热点与扫描级发现 | `WIFI_COMP_001` |
| 接入认证与加密 | 隐藏 SSID 与弱混淆识别 | 扫描解析空 SSID 信标并提示风险 | `hidden_ssid_present` 发现 | `WIFI_COMP_001` |
| 管理帧保护 | PMF（802.11w）capable / required 状态检查 | 扫描解析 MFP 能力位；WIDS 观测管理帧行为 | PMF 评估详情、`pmf_not_required` 发现 | `WIFI_COMP_003` |
| 管理帧保护 | DeAuth 断网与连接可用性验证 | DeAuth 页面（aireplay-ng 单播/广播、限次/持续泛洪） | 任务日志、发送帧数、结果快照 | `WIFI_COMP_003` |
| 热点配置 | WPS 启用、AP 设置未锁定、设备型号/厂商泄露 | 解析 WPS WSC IE（状态、锁定、厂商、型号、Config Methods） | 扫描详情与 `wps_exposed` 发现 | `WIFI_COMP_001` |
| 热点命名 | 默认/通用 SSID 识别 | 内置厂商/通用默认 SSID 规则匹配 | `vendor_default_ssid` 发现 | `WIFI_COMP_002` / `009` |
| 无线接入面 | 同名 SSID 安全配置不一致 / 疑似 Evil Twin | 扫描级跨热点分析（同名不同安全/加密）；WIDS 捕获同名 SSID 安全差异与同名同信道多 OUI | `ssid_security_mismatch`、`evil_twin_suspect`、`ssid_duplicate_oui` 发现与证据链 | `WIFI_COMP_003` / `009` |
| 无线接入面 | 热点/客户端主动验证（钓鱼） | 同名开放热点 + 通配 DNS + 3 套 Captive Portal 模板，表单提交仅存内存 | 提交记录、门户日志、任务结果 | `WIFI_COMP_009` |
| 无线接入面 | DeAuth / Disassoc / Auth / Beacon 泛洪检测 | WIDS 在临时 monitor 接口被动抓包，按阈值识别 4 类泛洪 | 帧数统计、发送者 Top、reason code 分布、发现、抓包文件 | `WIFI_COMP_003` |
| 无线接入面 | 客户端定向 Probe / PNL 泄露 / 随机 MAC | WIDS 统计 Probe Request、定向 SSID 列表、随机 MAC 客户端 | 客户端列表、`probe_ssid_leak` 发现 | `WIFI_COMP_009` |
| 无线接入面 | 开放 AP 发现 | WIDS 与 PCAP 802.11 分析识别无加密 AP | `open_ap_present` 发现 | `WIFI_COMP_001` |
| 无线接入面 | mdk4 抗 DoS 验证 | 7 种模式：Deauth、Auth、Beacon、Probe、EAPOL Start、EAPOL Logoff、TKIP Michael；限时自动停止 | 任务日志、模式参数、结果快照 | 支撑 `WIFI_COMP_003` |
| 口令与凭证 | 握手捕获与离线字典破解 | 握手抓包（EAPOL 1–4 检测、可破解 `{1,2}`/`{2,3}` 配对判定、自动 DeAuth 辅助）+ aircrack-ng 流式破解 | 抓包文件、EAPOL 消息、密码结果/未找到结论、进度日志 | `WIFI_COMP_002`（人工核查配合） |
| 口令与凭证 | 弱口令规则扩展验证 | 对字典词条生成大小写、leet、0–999 数字后缀、1990–2026 年份与常见特殊后缀变体；内置 370 词约 146 万候选（上限 300 万） | 扩展候选数、字典标签、破解结果、临时文件自动清理 | `WIFI_COMP_002` |
| 口令与凭证 | 自定义口令测试 | 上传字典或提交自定义密码列表（仅写临时文件，任务结束删除） | 字典列表、破解结果 | `WIFI_COMP_002` |
| 流量机密性 | 实时明文流量检测 | 在指定接口/热点抓包，分析 IPv4/IPv6 明文 HTTP 请求、Basic 凭据、FTP/Telnet/POP/IMAP/SMTP/MQTT | 抓包文件、HTTP 请求列表、明文凭据、协议统计、风险 | `WIFI_COMP_004` |
| 流量机密性 | 离线 PCAP 分析 | 上传或选择已有抓包，分析协议分布、IPv4/IPv6 明文 HTTP/凭据/遗留协议（含 MQTT）、仅基于 `ServerHello` 的 TLS 协商版本/密码套件、802.11 统计 | SHA-256、协议/帧统计、发现、风险、JSON 导出 | `WIFI_COMP_004` |
| 流量机密性 | 弱 TLS 版本与弱密码套件识别 | PCAP 分析解析 TLS ServerHello 版本与套件，判定 SSLv3/TLS 1.0/1.1 或 RC4/3DES 等弱项 | TLS 版本/套件统计、`weak_tls` 发现 | `WIFI_COMP_004` |
| 流量完整性 | 业务报文完整性保护核查 | 人工核查清单 + PCAP 证据（协议类型、抓包文件上传）；模板覆盖 AEAD/HMAC/签名/篡改拒收与日志 | 核查清单、结论、人工证据 | `WIFI_COMP_005` |
| 流量防重放 | 业务报文防重放核查 | 人工核查清单 + 抓包证据；模板覆盖 Nonce/随机数/序列号/时间窗/重放日志 | 核查清单、结论、人工证据 | `WIFI_COMP_006` |
| 暴露面 | 设备端口与服务开放扫描 | 并发 TCP connect 扫描（Top 20 / Top 100 / 1–1024 / 自定义，单端口超时可配） | 开放端口、服务名、延迟、扫描耗时、CSV 导出 | `WIFI_COMP_007` |
| 暴露面 | 高风险端口识别 | 内置高风险端口表：21/22/23/135/139/445/1433/1521/2375/3306/3389/5432/5555/5900/5985/5986/6379/7547/9200/11211/27017 | 风险分级、发现与整改建议 | `WIFI_COMP_007` |
| 暴露面 | 合法端口基线差异比对 | 接收 `baseline_ports`，标记基线外开放端口与基线内未开放端口 | `unexpected_ports`、`missing_baseline_ports`、基线详情 | `WIFI_COMP_007` |
| 网络隔离 | Wi-Fi 接入域与核心域隔离核查 | 人工核查清单 + 端口可达性测试证据；模板覆盖 VLAN/路由/防火墙/双模隔离 | 核查清单、拓扑/规则导出证据 | `WIFI_COMP_008` |
| STA 策略 | 自动连接未知热点/降级连接/TLS 证书校验/门户沙箱 | 人工核查清单 + 扫描发现 + 钓鱼门户行为验证 | 核查清单、门户提交、扫描发现 | `WIFI_COMP_009` |
| 协议栈与固件 | Wi-Fi 协议栈 9 个重点 CVE 补丁基线审计 | 基于内核、hostapd、wpa_supplicant、固件版本与厂商证明的版本基线判定 | 逐 CVE 判定详情、风险发现、自动 JSON 证据 | `WIFI_COMP_010` |

## 2. 测试执行路径

1. **信息收集与基线**：执行热点扫描与认证评估，记录周边热点安全状态与扫描级发现；确认测试授权范围与合法端口基线。
2. **受控环境准备**：使用“热点管理”创建测试 AP；如需验证客户端行为，使用“Wi-Fi 钓鱼测试”启动同名开放热点与 Captive Portal。
3. **主动验证**：按授权选择 DeAuth 泛洪、mdk4 DoS、握手抓包与离线破解、端口扫描等模块；所有长耗时操作在任务中心可查看实时日志与结果，并支持取消。
4. **被动监测与流量分析**：使用 WIDS 对无线管理帧异常进行被动监听；使用明文传输检测或 PCAP 流量分析评估机密性与协议风险。
5. **合规归档**：在“安全合规评估”中创建任务，执行单项或“一键批量自动评估”、完成人工核查并上传证据，预览 Markdown 报告并导出 ZIP 证据包；评估元数据与证据均持久化在 `/data/evidence` 卷中。

## 3. 产出与证据

- **抓包文件**：保存在 `/data/captures`，支持下载与删除；包含握手抓包（`hs-*.cap`）、明文抓包（`plain-*.pcap`）、WIDS 抓包（`wids-*.pcap`）与上传 PCAP（`up-<YYYYMMDD-HHMMSS>-<8hex>-<base><ext>`）。
- **自动证据 JSON**：合规自动评估生成 `auto-<caseID>-<timestamp>.json`，包含输入参数、结果摘要、逐项判定与发现；评估元数据原子持久化到 `/data/evidence/<id>/assessment.json` 并在容器重启后重新加载（任务历史、热点/门户会话与钓鱼提交仍为内存态）。
- **人工证据**：配置文件导出、拓扑/规则导出、截图、SBOM、厂商补丁证明等，最大 32 MiB/文件，自动计算 SHA-256。
- **报告**：Markdown 评估报告与 ZIP 证据包（元数据、`02_evidence/<caseID>/<evID>_<filename>`、报告、`sha256sums.txt`），详见 [COMPLIANCE.md](COMPLIANCE.md)。

## 4. 能力边界

当前版本聚焦通用 Wi-Fi 安全测试与合规证据采集，以下能力不在工具范围内：

- 不修改、替换宿主机内核或无线驱动；所有无线能力依赖宿主机原生驱动对 `nl80211`、monitor 模式、帧注入与 AP 模式的支持。
- 不提供 802.11 帧级篡改/重放注入测试、无线射频干扰或物理层测试。
- 不提供 EAP 认证方法枚举、WPS PIN 主动爆破或 PMKID 专项捕获；相关风险通过扫描识别与人工核查覆盖。
- 不提供主动流量中间人注入（ARP/DNS 劫持或代理篡改）；Evil Twin/同名安全不一致通过扫描与 WIDS 被动识别，钓鱼门户用于验证客户端接入行为。
- 合规评估为基于扫描、抓包、端口基线与 SBOM/版本证据的审计流程，CVE 补丁基线不执行主动内核/驱动测试。

## 相关文档

- [合规评估指南](COMPLIANCE.md) — `WIFI_COMP_001~010` 工作流与证据归档
- [API 参考](API.md) — 各测试模块的接口参数与返回结构
- [系统架构](ARCHITECTURE.md) — 工具调用链与安全隔离机制
