# API 参考（/api/v1）

基础地址：`http://<host>:18080/api/v1`。请求与响应一般为 JSON（UTF-8）；以下接口使用其他格式：

- `POST /analysis/pcap/upload`、`POST /wordlists`（multipart）与合规证据上传：`multipart/form-data`；
- `GET /captures/{name}`、`GET /compliance/assessments/{id}/evidence/{evID}`：文件下载；
- `GET /compliance/assessments/{id}/report`：`text/markdown`；
- `GET /compliance/assessments/{id}/export`：`application/zip`；
- 钓鱼门户页面由 `WIFI_PORTAL_PORT`（默认 80）上的独立 HTTP 服务提供，不在 `/api/v1` 下。

## 通用约定

- **鉴权**：当前版本无登录鉴权，面向隔离实验室/内网；跨网访问请置于认证反向代理之后。
- **同源保护**：所有非 GET/HEAD/OPTIONS 请求校验 `Origin` / `Sec-Fetch-Site`，跨站请求返回 403；curl 等无 `Origin` 的本地调用可通过。
- **JSON 字段命名**：`snake_case`；时间使用 RFC 3339（带时区）。
- **上传限制**：抓包/字典 ≤ 64 MiB，自定义密码 `words` ≤ 4 MiB，合规证据单文件 ≤ 32 MiB，合规证据字段来自 multipart 字段 `file`。
- **缓存**：`/api/*` 响应带 `Cache-Control: no-store`。
- **错误响应**统一为 `{ "code": <HTTP状态*100+1>, "message": "..." }`：

| HTTP | 含义 |
| --- | --- |
| 400 | 参数校验失败（`ValidationError`）或业务前置条件不满足（如目标 BSSID 未找到、人工用例不支持自动评估） |
| 403 | 跨站写请求被拦截 |
| 404 | 资源/接口/抓包/评估/证据不存在 |
| 409 | 资源冲突：热点占用网卡、接口 busy、门户端口被占用等 |
| 500 | 内部错误或外部工具执行失败 |

后台任务接口返回 `202` + 任务快照；前端通过 `/jobs/{id}/log` 轮询增量日志与最新快照：

```json
{
  "id": "3fa9c1d2", "kind": "deauth", "title": "DeAuth wlx... → aa:bb:...",
  "command": "", "status": "running", "started_at": "...", "elapsed_ms": 120,
  "exit_code": 0, "log_bytes": 0, "result": {}
}
```

任务终态：`succeeded`、`failed`、`canceled`、`timeout`。

## 系统

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health` | `{status:"ok",version,time}` |
| GET | `/system` | 版本、主机信息、无线接口、USB 网卡、工具链、热点/钓鱼状态 |
| GET | `/interfaces` | `{interfaces:[...], recommended}`；接口含 mac/phy/type/driver/usb/ipv4/state/is_uplink |
| GET | `/tools` | 工具可用性与版本（缓存 20s） |

## 扫描与认证检测

### `POST /scan`

```json
{ "interface": "wlx..." }
```

返回：

```json
{
  "interface": "wlx...", "scanned_at": "...", "duration_ms": 4200, "count": 12,
  "networks": [{
    "ssid": "Office-AP", "bssid": "9e:40:88:1a:71:2a", "hidden": false,
    "channel": 6, "freq_mhz": 2437, "band": "2.4 GHz",
    "signal_dbm": -42, "signal_percent": 100, "privacy": true,
    "rsn": {"present":true,"version":1,"group_cipher":"CCMP","pairwise_ciphers":["CCMP"],"auth_suites":["PSK","SAE"],"mfp":"required"},
    "wpa": null, "wps": true,
    "wps_info": {"state":"configured","locked":true,"manufacturer":"...","model_name":"...","model_number":"...","config_methods":"0x1880"},
    "generation": "Wi-Fi 4 (HT)",
    "security": {
      "level": "warn", "protocol": "WPA2/WPA3 (PSK+SAE)",
      "summary": "...",
      "findings": [{"id":"wps_enabled","severity":"medium","title":"WPS 已启用","detail":"...","recommendation":"..."}]
    }
  }],
  "findings": [{
    "id": "evil_twin_suspect", "severity": "high", "title": "疑似同名仿冒热点 (Evil Twin)",
    "detail": "...", "recommendation": "...", "evidence": ["Office-AP · ch 6 · aa:bb:cc:dd:ee:ff"],
    "compliance": ["WIFI_COMP_003", "WIFI_COMP_009"]
  }]
}
```

`security.level`：`pass`（WPA2/WPA3/OWE/Enterprise）、`warn`（WPA2 弱项如 TKIP/WPS/WPA1 兼容 / WPA3 过渡模式 / 缺失 PMF）、`fail`（Open/WEP/仅 WPA1）。`protocol` 在 PSK+SAE 共存时为 `WPA2/WPA3 (PSK+SAE)`。

顶层 `findings` 为 `EvaluateScan` 生成的扫描级发现（id 可能包含 `ssid_security_mismatch`、`evil_twin_suspect`、`deprecated_security`、`wpa3_transition`、`wps_exposed`、`pmf_not_required`、`vendor_default_ssid`、`hidden_ssid_present`）。

### `POST /security/evaluate`

请求体为 `Network` 字段子集（或扫描返回的单个 network），返回 `SecurityAssessment`。

## 热点管理

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/ap` | 当前热点状态、配置（不含密码）、客户端列表、警告/错误/日志尾部 |
| POST | `/ap/start` | 启动热点（见下） |
| POST | `/ap/stop` | 停止热点并清理接口/NAT |

`POST /ap/start` 请求：

```json
{
  "interface": "wlx30b49ec22c32", "ssid": "WiFi-Test-AP", "password": "12345678",
  "band": "2.4", "channel": 6, "hidden": false, "isolate": false,
  "share_interface": "", "force": false
}
```

- `password` 为空表示开放网络；否则 8-63 个可打印 ASCII。
- `channel` 为 0 时自动选择（2.4G→6，5G→36）；`band` 为 `auto|2.4|5`。
- 接口为默认路由上行链路时必须 `force: true`（否则 409）。
- `share_interface` 非空时启用 iptables MASQUERADE + IPv4 转发（尽力而为，失败写入 `warnings`）。

客户端字段：`mac, ip, hostname, signal, connected_seconds, flags`（来源 `hostapd_cli all_sta` + `dnsmasq.leases`）。

## 钓鱼测试

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/phishing/templates` | 3 套模板：`wifi-auth`、`firmware-upgrade`、`wifi-connect` |
| GET | `/phishing/preview/{id}` | HTML 预览（同源 iframe 使用） |
| GET | `/phishing` | 运行状态、门户 URL、客户端、提交记录 |
| POST | `/phishing/start` | 启动开放热点 + 通配 DNS + 门户 |
| POST | `/phishing/stop` | 停止门户与热点（提交记录保留至下次启动） |

`POST /phishing/start`：

```json
{
  "interface": "wlx30b49ec22c32", "ssid": "Free_WiFi",
  "band": "2.4", "channel": 6, "template": "wifi-auth", "title": "", "force": false
}
```

门户监听 `http://192.168.12.1/`（`WIFI_PORTAL_PORT` 可改端口），表单 POST `/submit` 记录 `{id,time,client_ip,user_agent,fields}`。如本机 80 端口已被占用，启动返回 409 并说明。

## DeAuth / 抓包 / 破解

### `POST /deauth`

```json
{ "interface": "wlx...", "bssid": "aa:bb:cc:dd:ee:ff", "client": "", "count": 100, "timeout_sec": 60 }
```

- `count=0` 表示持续泛洪直到 `timeout_sec` 或手动停止；`count>0` 预计很快结束，超时则任务失败。
- 任务结果：`interface, bssid, client, count, timeout_sec, monitor_interface, timed_out, exit_code`。

### `POST /capture/handshake`

```json
{ "interface": "wlx...", "bssid": "aa:bb:cc:dd:ee:ff", "channel": 6, "client": "", "timeout_sec": 120, "auto_deauth": true }
```

任务结果：`capture`（文件名，保存在 `/data/captures`）、`capture_bytes`、`handshake_messages`（EAPOL 1-4 子集）、`complete`、`timed_out`、`elapsed_sec`、`monitor_interface`。

### 抓包文件

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/captures` | `{captures:[{name,size_bytes,modified}]}`；包含 `.pcap/.pcapng/.cap` |
| GET | `/captures/{name}` | 下载 pcap（支持 Range） |
| DELETE | `/captures/{name}` | 删除抓包文件 |

### 字典

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/wordlists` | 内置 + 上传字典列表 |
| POST | `/wordlists` | `multipart/form-data`（字段 `file`）或 JSON `{name, content}`；最大 64 MiB；不可覆盖内置字典 |
| DELETE | `/wordlists/{name}` | 仅删除上传字典 |

### `POST /crack`

```json
{ "capture": "hs-aa...-01.cap", "bssid": "aa:bb:cc:dd:ee:ff", "wordlist": "common-wifi.txt", "timeout_sec": 900, "expand_rules": true }
```

或自定义密码：`{ "capture": "...", "bssid": "...", "words": "12345678\npassword\n" }`（`wordlist` 与 `words` 二选一，自定义内容写临时文件并在任务结束后删除）。

`expand_rules=true` 时先对字典词条做规则扩展（大小写、leet、0-999 数字后缀、1990-2026 年份、常见特殊后缀），生成临时扩展字典再交给 aircrack-ng；内置 370 词约生成 150 万候选（上限 300 万），任务结束自动删除临时文件。

任务结果：`found, key, key_not_found, keys_tested, keys_total, wordlist, exit_code`，启用规则扩展时额外返回 `expand_rules, expanded_candidates`。抓包无 EAPOL 数据或无有效握手时任务失败并说明原因。

## 明文传输检测

### `POST /plaintext`

```json
{ "interface": "wlx...", "duration_sec": 30 }
```

允许在热点接口上抓包（只读）。任务结果：

```json
{
  "pcap": "plain-wlx...-20261228-120000.pcap", "pcap_bytes": 12345, "duration_sec": 30, "risk": "fail",
  "http_requests": [{"time":"...","src_ip":"192.168.12.10","src_port":"43210","dst_ip":"1.2.3.4","dst_port":"80","method":"GET","host":"example.com","uri":"/login?user=a"}],
  "http_requests_truncated": false,
  "cleartext_credentials": [{"time":"...","src_ip":"...","dst_ip":"...","protocol":"HTTP","info":"Authorization: Basic ..."}],
  "protocols": [{"protocol":"FTP","count":3}],
  "warnings": []
}
```

`risk=fail` 当存在 HTTP 请求、明文凭证或 FTP/Telnet/POP/IMAP/SMTP 报文。

## 端口扫描

### `POST /portscan`（同步）

```json
{ "target": "192.168.12.100", "preset": "top100", "ports": "", "timeout_ms": 400, "baseline_ports": [443, 8080] }
```

- `preset`: `top20 | top100 | top1000 | custom`；`custom` 时使用 `ports`（逗号分隔，支持 `8000-8010`），上限 2048 个端口。
- `baseline_ports`（可选）：供应商声明的合法端口基线；提供后清单外开放端口会被标记为不符合项；未提供时仅按高风险端口表判定。
- 返回 `{target, resolved, preset, scanned_ports, open_ports:[{port,service,latency_ms}], duration_ms, baseline_provided, baseline_ports, unexpected_ports, missing_baseline_ports, findings:[{severity,title,detail,recommendation,port}], risk}`。
- `risk`: `pass`（无高风险/清单外端口）/ `warn` / `fail`（命中高风险端口或清单外端口）。高风险端口包含 21/22/23/135/139/445/1433/1521/2375/3306/3389/5432/5555/5900/5985/5986/6379/7547/9200/11211/27017。

## PCAP 流量分析

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/analysis/pcap` | 分析 `/data/captures` 中已有抓包（JSON `{capture:"name"}`） |
| POST | `/analysis/pcap/upload` | `multipart/form-data`（字段 `file`，.pcap/.pcapng/.cap，≤64 MiB）上传到 captures 并分析 |

`POST /analysis/pcap` / 上传响应（同步）：

```json
{
  "capture": "up-20261228-120000-test.pcap", "sha256": "...", "size_bytes": 12345, "analyzed_at": "...",
  "frame_count": 456, "risk": "fail",
  "protocol_stats": [{"protocol": "tcp", "frames": 300, "bytes": 90000, "share": 0.66}],
  "http_requests": [{"time":"...","src_ip":"...","dst_ip":"...","method":"GET","host":"example.com","uri":"/"}],
  "cleartext_credentials": [...],
  "legacy_protocols": [{"protocol":"FTP","count":3}],
  "tls": {
    "handshakes": 2, "weak": true,
    "versions": [{"version":"TLS 1.0","count":2,"weak":true}],
    "cipher_suites": [{"suite":"TLS_RSA_WITH_3DES_EDE_CBC_SHA","count":1,"weak":true}]
  },
  "findings": [{"id":"weak_tls","severity":"high","title":"...","detail":"...","recommendation":"...","compliance":["WIFI_COMP_004"]}],
  "warnings": []
}
```

- `findings` 可能包含 `cleartext_credentials`、`cleartext_http`、`legacy_cleartext_protocol`、`weak_tls`；抓包含 802.11 帧时会同时执行 WIDS 帧分析并在响应中增加 `wireless` 字段（结构同 `POST /wids` 结果，省略 `interface/pcap/pcap_bytes`），其无线发现也会合并进顶层 `findings`。
- `protocol_stats` 的 `share` 为该协议 token 出现的帧数占 `frame_count` 比例；`risk`: `pass` / `warn` / `fail`。
- 抓包不含 802.11 帧时响应中不包含 `wireless` 字段。

## WIDS 无线入侵检测

### `POST /wids`（后台任务，返回 202）

```json
{ "interface": "wlx...", "duration_sec": 20, "channel": 0 }
```

- `duration_sec`: 5-120；`channel`: 0-177，0 为不锁定信道。
- 在同一 phy 上创建临时 monitor 接口，`tcpdump` 抓包到 `/data/captures/wids-<iface>-<time>.pcap`，结束后 `tshark` 分析 802.11 帧并删除 monitor 接口。
- 任务 kind 为 `wids`。结果：

```json
{
  "interface": "wlx...", "duration_sec": 20, "pcap": "wids-wlx...pcap", "pcap_bytes": 78212, "risk": "warn",
  "stats": {"frames": 489, "management": 417, "data": 72, "control": 0, "beacons": 366, "probe_requests": 5, "probe_responses": 46, "deauth": 0, "disassoc": 0, "auth": 0, "eapol": 0, "unique_aps": 9, "unique_clients": 3, "directed_probes": 3, "random_mac_clients": 1, "duration_sec": 9.1},
  "aps": [{"bssid":"...","ssid":"...","channels":[1],"security":"WPA2-PSK","pmf":"capable","beacons":80}],
  "clients": [{"mac":"...","packets":12,"random_mac":false,"directed_ssids":["HomeWiFi"]}],
  "deauth_senders": [{"mac":"...","count":5}],
  "disassoc_senders": [],
  "reason_codes": {"7": 5},
  "findings": [{"id":"deauth_flood","severity":"high","title":"...","detail":"...","recommendation":"...","evidence":["..."],"compliance":["WIFI_COMP_003"]}],
  "warnings": []
}
```

> 上例 `pcap_bytes` 为整数（如 78212）；`reason_codes`、`warnings` 在无内容时省略。

`findings` 规则 id：`deauth_flood`、`disassoc_flood`、`auth_flood`、`beacon_flood`、`evil_twin_suspect`、`ssid_duplicate_oui`、`probe_ssid_leak`、`open_ap_present`。

## 合规评估（WIFI_COMP_001 ~ 010）

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/compliance/templates` | 10 个标准用例模板（含核查清单） |
| GET | `/compliance/assessments` | 评估任务列表 `{assessments:[{id,name,dut,status,version,counts:{total,pass,fail,na,pending},highest_risk,evidence_count,created_at,updated_at}]}` |
| POST | `/compliance/assessments` | 创建评估（见下），返回完整评估 |
| GET | `/compliance/assessments/{id}` | 获取评估详情（DUT、10 用例、状态、证据、自动结果、发现） |
| PUT | `/compliance/assessments/{id}` | 更新任务名称/版本/备注/DUT 元数据 |
| DELETE | `/compliance/assessments/{id}` | 删除评估及其证据目录 |
| PUT | `/compliance/assessments/{id}/cases/{caseID}` | 保存用例（status/risk/summary/remediation/notes/checklist） |
| POST | `/compliance/assessments/{id}/auto/{caseID}` | 运行自动评估并写入用例结果与自动证据 |
| POST | `/compliance/assessments/{id}/evidence?case_id=...` | 上传证据文件（multipart 字段 `file`，≤32 MiB） |
| GET | `/compliance/assessments/{id}/evidence/{evID}` | 下载证据 |
| DELETE | `/compliance/assessments/{id}/evidence/{evID}` | 删除证据 |
| GET | `/compliance/assessments/{id}/report` | 导出 Markdown 报告（`text/markdown`） |
| GET | `/compliance/assessments/{id}/export` | 导出 ZIP 证据包（含 `00_meta/`、`02_evidence/<case>/`、`03_report/`、`sha256sums.txt`） |

创建请求：

```json
{
  "name": "IVI-2026-Q4", "version": "1.0", "notes": "",
  "dut": {"vendor":"...","model":"...","vin":"...","serial":"...","firmware":"...","mode":"AP","tester":"...","location":"..."}
}
```

自动评估请求 `POST .../auto/{caseID}`（按用例 `auto_kind` 使用对应字段）：

- `WIFI_COMP_001` / `003`（`scan`）：`{ "interface": "wlx...", "bssid": "aa:bb:cc:dd:ee:ff" }`
- `WIFI_COMP_004`（`pcap`）：`{ "capture": "up-....pcap" }`
- `WIFI_COMP_007`（`ports`）：`{ "target": "192.168.12.100", "preset": "top20", "ports": "", "baseline_ports": [443] }`
- `WIFI_COMP_010`（`sbom`）：`{ "kernel": "6.17.0-29-generic", "hostapd": "2.10", "wpa_supplicant": "2.10", "firmware": "...", "vendor_proof": true }`
- 人工用例 `002/005/006/008/009` 无 `auto_kind`，调用自动评估返回 400；通过 `PUT .../cases/{caseID}` 与证据上传维护。

`POST .../auto/{caseID}` 返回更新后的完整评估。自动评估会替换该用例之前的自动证据（`auto-<case>-<time>.json`）。评估元数据仅保存在内存（最多 100 个），证据文件在 `/data/evidence/<assessment-id>/`；导出 ZIP 自带 `sha256sums.txt`。

## DoS 测试

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/dos/modes` | 7 种模式及字段能力（是否接受/要求 BSSID、客户端、SSID、PPS、信道） |
| POST | `/dos` | 启动限时 mdk4 任务 |

```json
{
  "mode": "deauth_flood", "interface": "wlx...", "bssid": "aa:bb:cc:dd:ee:ff",
  "client": "", "ssid": "", "pps": 0, "channel": 0, "duration_sec": 60
}
```

| mode | mdk4 调用 |
| --- | --- |
| `deauth_flood` | `mdk4 <mon> d [-B bssid] [-E ssid] [-S client] [-s pps]` |
| `auth_flood` | `mdk4 <mon> a [-a bssid] -m [-s pps]` |
| `beacon_flood` | `mdk4 <mon> b [-n ssid] [-c channel] [-s pps]` |
| `probe_flood` | `mdk4 <mon> p -e ssid [-t bssid] [-s pps]`（需 SSID） |
| `eapol_start` | `mdk4 <mon> e -t bssid [-s pps]`（需 BSSID） |
| `eapol_logoff` | `mdk4 <mon> e -l -t bssid [-s pps]`（需 BSSID） |
| `tkip_michael` | `mdk4 <mon> m -j -t bssid [-s pps]`（需 BSSID） |

`duration_sec` 5-600；到期任务状态为 `succeeded` 且结果标注 `terminated_by_timeout`。热点正在占用同一接口时返回 409。

## 任务

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/jobs?kind=` | 任务列表（新→旧）；`kind` 可选：`deauth`、`handshake`、`crack`、`plaintext`、`dos`、`wids`；不传返回全部 |
| GET | `/jobs/{id}` | 任务快照 |
| GET | `/jobs/{id}/log?offset=N` | `{offset,next_offset,chunk,status,job}` 增量日志（已去除 ANSI 转义与控制字符） |
| DELETE | `/jobs/{id}` | 请求取消任务（进程组终止 + 清理 monitor 接口） |
