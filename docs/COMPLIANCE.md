# 安全合规评估指南（WIFI_COMP_001 ~ 010）

> [项目主页](../README.md) · [文档索引](README.md) · [安全策略](../SECURITY.md)

WiFi Test Tool 内置一套面向车端/终端 Wi-Fi 安全合规评估的标准化工作流，对应 **GB 44495-2024** 与车端 Wi-Fi 安全合规检测方法。评估任务覆盖 10 个用例，自动采集扫描、PCAP、端口基线与 SBOM-CVE 证据，并结合人工核查清单、证据附件与报告导出形成可追溯的评估包。

## 目录

- [1. 工作流](#1-工作流)
- [2. 用例清单](#2-用例清单)
- [3. 自动评估说明](#3-自动评估说明)
- [4. 状态、风险与发现](#4-状态风险与发现)
- [5. 证据归档与报告](#5-证据归档与报告)
- [6. API 摘要](#6-api-摘要)

## 1. 工作流

1. **新建评估**：在控制台“安全合规评估”页面填写评估名称、版本/阶段、DUT 信息（厂商、型号、VIN、SN、固件版本、模式、测试人员、地点）与备注。
2. **执行自动评估**：对支持自动化的用例填写参数并运行；系统直接调用扫描、PCAP 分析、端口扫描或 CVE 版本基线逻辑，将结论、发现与 `auto-<case>-<time>.json` 证据写回用例。页面提供 **“一键批量自动评估 / Run All Applicable Auto-Checks”**，按顺序对已配置输入的 `001/003/004/007/010` 用例执行自动评估并显示逐项进度。
3. **人工核查**：在用例详情中逐项勾选核查清单，设置结论（`pending` / `pass` / `fail` / `na`）、风险等级、结论摘要、整改建议与备注并保存；存在未保存修改时切换用例/评估、执行自动评估或离开会有未保存提示与确认，避免人工核查内容被覆盖。保存时可选择清除自动发现（`clear_findings`）；结论设为 `na` 时也会清空该用例发现。
4. **补充证据**：上传配置导出、截图、抓包、SBOM、厂商声明等文件（单个文件最大 32 MiB），自动记录文件名、大小、上传时间与 SHA-256；支持下载与删除。
5. **导出归档**：随时在页面内安全预览 Markdown 报告（对原始文本逐段 HTML 转义，并在模态框中显示），或导出 ZIP 证据包，ZIP 内含元数据、证据文件、报告及 `sha256sums.txt` 完整性清单。

> 评估元数据在每次创建/修改/自动评估/证据增删时原子持久化到 `/data/evidence/<id>/assessment.json`（可通过 `WIFI_EVIDENCE_DIR` 覆盖根目录），容器重启时自动重新加载（损坏或无效文件会被记录并跳过）；最多保留 100 个评估。证据文件同样位于 `/data/evidence/<assessment-id>/`。任务历史、热点/门户会话与钓鱼提交仍仅保存在内存。

## 2. 用例清单

| 用例 | 名称 | 标准条款 | 模式 | 默认风险 | 自动评估 |
| --- | --- | --- | --- | --- | --- |
| `WIFI_COMP_001` | Wi-Fi 接入认证与加密套件合规核查 | GB 44495-2024 / 3.1 | AP / STA | high | `scan` |
| `WIFI_COMP_002` | 热点口令策略与出厂凭证唯一性审计 | GB 44495-2024 / 1.2 | AP | medium | 人工 |
| `WIFI_COMP_003` | 管理帧保护（PMF / 802.11w）与连接可用性核查 | GB 44495-2024 / 1.1 | AP / STA | medium | `scan` |
| `WIFI_COMP_004` | 无线通信传输机密性（明文协议被动分析） | GB 44495-2024 / 3.3 | AP / STA | high | `pcap` |
| `WIFI_COMP_005` | 业务通信完整性保护机制核查 | GB 44495-2024 / 1.4 | AP / STA | high | 人工 |
| `WIFI_COMP_006` | 业务通信防重放机制核查 | GB 44495-2024 / 1.5 | AP / STA | medium | 人工 |
| `WIFI_COMP_007` | 接入设备端口与服务最小暴露面基线审计 | GB 44495-2024 / 3.2 | AP / STA | high | `ports` |
| `WIFI_COMP_008` | Wi-Fi 网段与车内核心域隔离核查 | GB 44495-2024（新增补齐项） | AP / STA | critical | 人工 |
| `WIFI_COMP_009` | 车机 STA 接入策略与 TLS 证书校验核查 | GB 44495-2024 / 1.3 | STA | high | 人工 |
| `WIFI_COMP_010` | Wi-Fi 协议栈与芯片固件已知漏洞补丁基线审计 | GB 44495-2024 / 2.1-2.9 | AP / STA | high | `sbom` |

用例模板接口：`GET /api/v1/compliance/templates`（返回完整中文/英文名称、目的、适用模式、默认风险、核查清单与 `auto_kind`）。

## 3. 自动评估说明

### 3.1 扫描评估（`WIFI_COMP_001` / `WIFI_COMP_003`）

请求字段：`{ "interface": "wlx...", "bssid": "aa:bb:cc:dd:ee:ff" }`

- 后端执行一次 `iw scan`，按 BSSID 匹配目标热点后复用安全评估逻辑。
- 输出内容：安全协议与加密套件、PMF 支持/强制状态、WPS 状态、逐项判定详情与发现（如弱协议、WPA3 过渡模式、WPS 暴露、PMF 未强制）。
- `WIFI_COMP_001` 仅在 TKIP/WEP/WPA1/开放网络等弱项出现或协议不是干净的 WPA2-PSK（AES-CCMP）、WPA3-SAE、WPA2/3-Enterprise 时判 `fail`；WPA3 过渡模式或 WPS 启用判 `pending` 供人工复核。发现按用例范围过滤：`WIFI_COMP_003` 只汇总 PMF 相关发现，不混入 `WIFI_COMP_001` 的加密/认证发现，也不会重复追加 PMF 发现。
- `WIFI_COMP_003` 的自动判定：PMF `required` → `pass`；仅 `capable` → `pending`；未声明 PMF → `fail`。BIP（AES-128-CMAC）支持情况可从扫描结果的 `rsn.group_mgmt_cipher` 观察，并作为人工核查项 `c003_bip` 复核。
- 目标 AP 未出现在扫描结果中时返回 400 并说明原因，请确认接口可用、目标在覆盖范围内且 BSSID 正确；PHY 被其他任务占用时返回 409。

### 3.2 PCAP 评估（`WIFI_COMP_004`）

请求字段：`{ "capture": "<captures 目录中的文件名>" }`

- 可先通过“PCAP 流量分析”页面上传或分析抓包；评估会生成分析结果并写入自动证据。
- 关注项：明文 HTTP 请求、HTTP Basic 等明文凭据、FTP/Telnet/POP/IMAP/SMTP/MQTT 等遗留明文协议、弱 TLS 版本（SSLv3/TLS 1.0/1.1）与弱密码套件（仅依据 `ServerHello` 协商结果判定）。
- 若 `AnalyzeCapture` 返回任何 `warnings`（如 `tshark` 分析失败）或 `frame_count == 0`（空/损坏/无法解析的抓包），自动评估状态置为 `pending` 并将警告与“抓包帧数 0”写入判定详情，避免误判 `pass`。

### 3.3 端口基线评估（`WIFI_COMP_007`）

请求字段：`{ "target": "192.168.12.100", "preset": "top20", "ports": "", "baseline_ports": [22, 443] }`

- `preset` 支持 `top20`、`top100`、`top1000`、`custom`；`custom` 时由 `ports` 指定端口（上限 2048 个）；`timeout_ms` 可选（50–3000ms/端口）。
- `baseline_ports` 为供应商声明的合法开放端口基线，评估会将预设端口、高风险端口表与基线端口取并集后实际探测；命中高风险端口表（ADB 5555、Telnet 23、SSH 22、FTP 21、RDP 3389、SMB 445、Docker 2375、Redis 6379、TR-069 7547、数据库端口等）或出现基线外开放端口时判定不符合，`medium` 发现在详情中标记为 `warn`。
- 未发现高风险/清单外端口，但未提供 `baseline_ports` 或扫描超时（`timed_out=true`）时，自动评估状态为 `pending`（`medium` 风险），不会仅凭高风险端口检查或未完成扫描判定 `pass`。

### 3.4 SBOM / CVE 基线评估（`WIFI_COMP_010`）

请求字段：

```json
{
  "kernel": "6.17.0-29-generic",
  "hostapd": "2.10",
  "wpa_supplicant": "2.10",
  "firmware": "MT7662 v1.0",
  "vendor_proof": true,
  "mode": "AP"
}
```

`mode` 可选 `AP`、`STA` 或 `dual`（缺省时取评估任务的 DUT `mode`），用于确定 `CVE-2020-26144` 需要核验的用户态组件（AP 模式核验 hostapd，STA 模式核验 wpa_supplicant）。

评估对 9 个 Wi-Fi 协议栈 CVE 逐项核验内核/用户态组件版本，并记录芯片固件与厂商补丁/豁免证明状态：

| CVE | 问题 | 主要组件 | 修复基线 |
| --- | --- | --- | --- |
| `CVE-2020-24588` | A-MSDU 聚合帧设计缺陷 | mac80211 / 驱动 / 芯片固件 | 内核 ≥ 5.12.13 / 5.11.22 / 5.10.42 / 5.4.124 / 4.19.194 / 4.14.236 / 4.9.273 / 4.4.273（对应分支） |
| `CVE-2020-24587` | 混合密钥碎片重组 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-24586` | 分片缓存未清空 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26146` | 非连续 PN 分片重组 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26147` | 混合明文/加密分片重组 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26140` | 明文数据帧错误接收 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26143` | 明文/加密分片混合处理 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26145` | 广播分片接收处理 | 客户端驱动 / 芯片固件 / mac80211 | 同上 |
| `CVE-2020-26144` | EAPOL A-MSDU 处理 | wpa_supplicant / hostapd / 驱动 | hostapd、wpa_supplicant ≥ 2.10 且内核/驱动含修复；按 `mode` 核验相关用户态组件，内核未知或所需组件未验证时不得判 `fixed` |

判定约定：

- 版本高于对应分支修复阈值：判定 `fixed` / `pass`；低于阈值：判定 `vulnerable` / `fail`（高危）。内核分支包含 `5.11.22`（FragAttacks 修复版本）；更老的 4.x 分支按上表阈值判定。
- 预发布/开发版本（含 `alpha`、`beta`、`rc`、`devel`、`dev`、`pre` 标记）保守判定为 `unknown`（`pending`），需人工确认补丁状态；常规厂商后缀（如 `-generic`、`-preempt`/`-preempt-rt`、`-device`）按正式版本解析。版本解析会拒绝日期等非版本字符串（例如 `2020.05`）。
- 不在已知修复分支判定表内的内核版本：标记 `unknown`，提交厂商回移补丁 Commit、安全声明或芯片原厂证明后由人工确认。
- `CVE-2020-26144` 采用内核 + 用户态双层核验：内核必须已修复，且按 `mode` 需要核验的 hostapd / wpa_supplicant 均满足 ≥ 2.10 才判 `fixed`，否则为 `unknown`（任一组件低于阈值时为 `vulnerable`）。
- `vendor_proof=true` 时，任何未达到 `fixed` 的条目（`unknown` 或版本低于阈值）都会标记为 `waived`（`warn`）并注明“已提供厂商补丁/豁免证明，按回移/豁免处理”，需人工复核证明文件；全部条目为 `fixed`/`waived` 时建议状态为 `pass`（低风险）。
- 所有版本均高于阈值但未提供厂商补丁/豁免证明：建议状态为 `pending`（中危），提示补充芯片固件与厂商证明。
- 评估为基于版本与补丁证据的合规审计，不执行主动内核/驱动测试。

> 若真实版本包含厂商回移补丁，请同时上传补丁 Commit 或安全声明作为人工证据，并在用例备注中说明。

## 4. 状态、风险与发现

- 用例状态：`pending`（待验证）、`pass`（通过）、`fail`（不通过）、`na`（不适用）。
- 风险等级：`critical`、`high`、`medium`、`low`、`info`。
- 评估状态：`in_progress`（进行中）、`completed`（全部用例已给出 pass/fail/na 结论时由系统计算）。
- 自动评估建议状态：`pass` / `fail` / `pending`；自动结果包含检查摘要、逐项详情（`label`、`value`、`status`、`detail`）与发现（严重级别、标题、描述、整改建议）。

自动评估会更新用例的状态、风险、摘要、发现与自动证据；人工仍可在保存用例时调整结论、风险与整改内容。

## 5. 证据归档与报告

### 5.1 证据文件

- 自动证据：每次自动评估生成 `auto-<caseID>-<YYYYMMDD-HHMMSS>.json`，保存输入参数、评估结果、发现与 CVE 目录（`WIFI_COMP_010`），并覆盖该用例此前的自动证据。
- 评估元数据：`<WIFI_EVIDENCE_DIR>/<id>/assessment.json`（默认 `/data/evidence/<id>/assessment.json`），原子写入并在容器重启后重新加载。
- 人工证据：通过页面或 `POST /api/v1/compliance/assessments/{id}/evidence?case_id=<caseID>` 上传，任意文件类型，单文件 ≤ 32 MiB。
- 每个证据文件记录 `id`、`filename`、`size_bytes`、`sha256`、`uploaded_at`、`auto`；下载路径为 `/api/v1/compliance/assessments/{id}/evidence/{evID}`。

### 5.2 Markdown 报告

`GET /api/v1/compliance/assessments/{id}/report` 返回 `text/markdown`，内容包括：评估基本信息与 DUT 信息、统计摘要、逐用例结论/风险/摘要/整改建议/核查清单/自动结果/发现、证据清单与完整性说明（`00_meta/sha256sums.txt` 校验提示）。页面内“预览报告”会把原始文本逐段 HTML 转义后安全渲染在模态框中，不执行 Markdown 中的原始 HTML。

### 5.3 ZIP 证据包

`GET /api/v1/compliance/assessments/{id}/export` 返回 ZIP：

```text
00_meta/
  assessment.json          # 完整评估快照（用例、发现、自动结果、证据元数据）
  dut_info.json            # DUT 元数据
  sha256sums.txt           # 除自身外全部文件的 SHA-256 清单
02_evidence/
  WIFI_COMP_001/<evID>_auto-WIFI_COMP_001-20261228-120000.json
  WIFI_COMP_002/<evID>_<uploaded-evidence>
  ...
03_report/
  WIFI_Compliance_Report.md
```

> `02_evidence/<caseID>/<evID>_<filename>` 前缀证据 ID，确保同名或清洗后同名的证据不会互相覆盖；若某条证据在磁盘缺失，导出会返回错误而不是静默跳过。

建议归档时保存 ZIP 原件并验证：`sha256sum -c sha256sums.txt`（解压后在包根目录执行）。

## 6. API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/compliance/templates` | 获取 10 个用例模板 |
| GET | `/compliance/assessments` | 评估任务列表（含 `counts`、`highest_risk`、`evidence_count`） |
| POST | `/compliance/assessments` | 创建评估任务 |
| GET | `/compliance/assessments/{id}` | 获取评估详情 |
| PUT | `/compliance/assessments/{id}` | 更新名称/版本/备注/DUT 元数据（可选 `status`） |
| DELETE | `/compliance/assessments/{id}` | 删除评估及证据目录 |
| PUT | `/compliance/assessments/{id}/cases/{caseID}` | 保存用例结论、风险、清单与备注（支持 `clear_findings`） |
| POST | `/compliance/assessments/{id}/auto/{caseID}` | 执行自动评估（支持 `mode`、`timeout_ms` 等字段） |
| POST | `/compliance/assessments/{id}/evidence?case_id=...` | 上传证据（multipart 字段 `file`） |
| GET / DELETE | `/compliance/assessments/{id}/evidence/{evID}` | 下载 / 删除证据 |
| GET | `/compliance/assessments/{id}/report` | Markdown 报告 |
| GET | `/compliance/assessments/{id}/export` | ZIP 证据包 |

## 相关文档

- [API 参考](API.md) — 合规评估接口完整参数与响应示例
- [Wi-Fi 安全测试能力矩阵](SECURITY_TEST_POINTS.md) — 测试点与合规用例映射
- [配置参考](CONFIGURATION.md) — 证据目录、持久化与备份策略
