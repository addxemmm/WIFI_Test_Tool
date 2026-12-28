# 安全合规评估指南（WIFI_COMP_001 ~ 010）

WiFi Test Tool 内置一套面向车端/终端 Wi-Fi 安全合规评估的标准化工作流，对应 **GB 44495-2024** 与《车端 Wi-Fi 安全合规检测方案 v2.0》。评估任务覆盖 10 个用例，自动采集扫描、PCAP、端口基线与 SBOM-CVE 证据，并结合人工核查清单、证据附件与报告导出形成可追溯的评估包。

## 1. 工作流

1. **新建评估**：在控制台“安全合规评估”页面填写评估名称、版本/阶段、DUT 信息（厂商、型号、VIN、SN、固件版本、模式、测试人员、地点）与备注。
2. **执行自动评估**：对支持自动化的用例填写参数并运行；系统直接调用扫描、PCAP 分析、端口扫描或 CVE 版本基线逻辑，将结论、发现与 `auto-<case>-<time>.json` 证据写回用例。
3. **人工核查**：在用例详情中逐项勾选核查清单，设置结论（`pending` / `pass` / `fail` / `na`）、风险等级、结论摘要、整改建议与备注并保存。
4. **补充证据**：上传配置导出、截图、抓包、SBOM、厂商声明等文件（单个文件最大 32 MiB），自动记录文件名、大小、上传时间与 SHA-256；支持下载与删除。
5. **导出归档**：随时查看 Markdown 报告或导出 ZIP 证据包，ZIP 内含元数据、证据文件、报告及 `sha256sums.txt` 完整性清单。

> 评估元数据保存在进程内存（最多 100 个任务，容器重启后清空）；证据文件保存在 `/data/evidence/<assessment-id>/`。重要评估请及时导出 ZIP 归档，或通过 Docker 卷备份保留证据目录。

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
- 目标 AP 未出现在扫描结果中时返回 400 并说明原因，请确认接口可用、目标在覆盖范围内且 BSSID 正确。

### 3.2 PCAP 评估（`WIFI_COMP_004`）

请求字段：`{ "capture": "<captures 目录中的文件名>" }`

- 可先通过“PCAP 流量分析”页面上传或分析抓包；评估会生成分析结果并写入自动证据。
- 关注项：明文 HTTP 请求、HTTP Basic 等明文凭据、FTP/Telnet/POP/IMAP/SMTP 等遗留明文协议、弱 TLS 版本（SSLv3/TLS 1.0/1.1）与弱密码套件。

### 3.3 端口基线评估（`WIFI_COMP_007`）

请求字段：`{ "target": "192.168.12.100", "preset": "top20", "ports": "", "baseline_ports": [22, 443] }`

- `preset` 支持 `top20`、`top100`、`top1000`、`custom`；`custom` 时由 `ports` 指定端口（上限 2048 个）。
- `baseline_ports` 为供应商声明的合法开放端口基线；命中高风险端口表（ADB 5555、Telnet 23、SSH 22、FTP 21、RDP 3389、SMB 445、数据库端口等）或出现基线外开放端口时判定不符合。

### 3.4 SBOM / CVE 基线评估（`WIFI_COMP_010`）

请求字段：

```json
{
  "kernel": "6.17.0-29-generic",
  "hostapd": "2.10",
  "wpa_supplicant": "2.10",
  "firmware": "MT7662 v1.0",
  "vendor_proof": true
}
```

评估对 9 个 Wi-Fi 协议栈 CVE 逐项核验内核/用户态组件版本，并记录芯片固件与厂商补丁/豁免证明状态：

| CVE | 问题 | 主要组件 | 修复基线 |
| --- | --- | --- | --- |
| `CVE-2020-24588` | A-MSDU 聚合帧设计缺陷 | mac80211 / 驱动 / 芯片固件 | 内核 ≥ 5.12.13 / 5.10.42 / 5.4.124 / 4.19.194 / 4.14.236 / 4.9.273 / 4.4.273（对应分支） |
| `CVE-2020-24587` | 混合密钥碎片重组 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-24586` | 分片缓存未清空 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26146` | 非连续 PN 分片重组 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26147` | 混合明文/加密分片重组 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26140` | 明文数据帧错误接收 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26143` | 明文/加密分片混合处理 | mac80211 / 驱动 / 芯片固件 | 同上 |
| `CVE-2020-26145` | 广播分片接收处理 | 客户端驱动 / 芯片固件 / mac80211 | 同上 |
| `CVE-2020-26144` | EAPOL A-MSDU 处理 | wpa_supplicant / hostapd / 驱动 | hostapd、wpa_supplicant ≥ 2.10 且内核/驱动含修复 |

判定约定：

- 版本高于对应分支修复阈值：判定 `pass`；低于阈值：判定 `fail`（高危）。
- 不在已知修复分支判定表内的内核版本：标记 `unknown`，提交厂商回移补丁 Commit、安全声明或芯片原厂证明后由人工确认。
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
- 人工证据：通过页面或 `POST /api/v1/compliance/assessments/{id}/evidence?case_id=<caseID>` 上传，任意文件类型，单文件 ≤ 32 MiB。
- 每个证据文件记录 `id`、`filename`、`size_bytes`、`sha256`、`uploaded_at`、`auto`；下载路径为 `/api/v1/compliance/assessments/{id}/evidence/{evID}`。

### 5.2 Markdown 报告

`GET /api/v1/compliance/assessments/{id}/report` 返回 `text/markdown`，内容包括：评估基本信息与 DUT 信息、统计摘要、逐用例结论/风险/摘要/整改建议/核查清单/自动结果/发现、证据清单与完整性说明（`00_meta/sha256sums.txt` 校验提示）。

### 5.3 ZIP 证据包

`GET /api/v1/compliance/assessments/{id}/export` 返回 ZIP：

```text
00_meta/
  assessment.json          # 完整评估快照（用例、发现、自动结果、证据元数据）
  dut_info.json            # DUT 元数据
  sha256sums.txt           # 除自身外全部文件的 SHA-256 清单
02_evidence/
  WIFI_COMP_001/auto-WIFI_COMP_001-20261228-120000.json
  WIFI_COMP_002/<uploaded-evidence>
  ...
03_report/
  WIFI_Compliance_Report.md
```

建议归档时保存 ZIP 原件并验证：`sha256sum -c sha256sums.txt`（解压后在包根目录执行）。

## 6. API 摘要

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/compliance/templates` | 获取 10 个用例模板 |
| GET | `/compliance/assessments` | 评估任务列表（含 `counts`、`highest_risk`、`evidence_count`） |
| POST | `/compliance/assessments` | 创建评估任务 |
| GET | `/compliance/assessments/{id}` | 获取评估详情 |
| PUT | `/compliance/assessments/{id}` | 更新名称/版本/备注/DUT 元数据 |
| DELETE | `/compliance/assessments/{id}` | 删除评估及证据目录 |
| PUT | `/compliance/assessments/{id}/cases/{caseID}` | 保存用例结论、风险、清单与备注 |
| POST | `/compliance/assessments/{id}/auto/{caseID}` | 执行自动评估 |
| POST | `/compliance/assessments/{id}/evidence?case_id=...` | 上传证据（multipart 字段 `file`） |
| GET / DELETE | `/compliance/assessments/{id}/evidence/{evID}` | 下载 / 删除证据 |
| GET | `/compliance/assessments/{id}/report` | Markdown 报告 |
| GET | `/compliance/assessments/{id}/export` | ZIP 证据包 |

完整参数与响应示例见 [API.md](API.md)。
