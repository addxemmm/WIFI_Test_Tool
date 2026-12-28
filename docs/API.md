# API 参考（/api/v1）

基础地址：`http://<host>:18080/api/v1`。请求与响应均为 JSON（抓包下载、上传与门户页面除外）。

错误响应统一为：

```json
{ "code": 40001, "message": "interface: invalid network interface name" }
```

| HTTP | 含义 |
| --- | --- |
| 400 | 参数校验失败（`ValidationError`） |
| 403 | 跨站写请求被拦截 |
| 404 | 资源/接口不存在 |
| 409 | 资源冲突：热点占用网卡、接口 busy、VM 启动失败等 |
| 501 | 当前环境不支持（如缺少 `/dev/kvm`、VM 镜像） |
| 500 | 内部错误或外部工具执行失败 |

所有后台任务接口返回 `202` + 任务快照：

```json
{
  "id": "3fa9c1d2", "kind": "deauth", "title": "DeAuth wlan0 → aa:bb:...",
  "command": "", "status": "running", "started_at": "...", "elapsed_ms": 120,
  "exit_code": 0, "result": {}
}
```

## 系统

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health` | `{status:"ok",version,time}` |
| GET | `/system` | 版本、主机信息、无线接口、USB 网卡、工具链、热点/钓鱼/VM 状态 |
| GET | `/interfaces` | `{interfaces:[...], recommended}`；接口含 mac/phy/type/driver/usb/ipv4/state/is_uplink |
| GET | `/tools` | 工具可用性与版本（缓存 20s） |

## 扫描与认证检测

### `POST /scan`

```json
{ "interface": "wlx30b49ec22c32" }
```

返回：

```json
{
  "interface": "wlx30b49ec22c32", "scanned_at": "...", "duration_ms": 4200, "count": 12,
  "networks": [{
    "ssid": "Office-AP", "bssid": "9e:40:88:1a:71:2a", "hidden": false,
    "channel": 6, "freq_mhz": 2437, "band": "2.4 GHz",
    "signal_dbm": -42, "signal_percent": 100, "privacy": true,
    "rsn": {"present":true,"version":1,"group_cipher":"CCMP","pairwise_ciphers":["CCMP"],"auth_suites":["PSK"],"mfp":"capable"},
    "wpa": null, "wps": true, "generation": "Wi-Fi 4 (HT)",
    "security": {
      "level": "warn", "protocol": "WPA2-PSK",
      "summary": "已使用 WPA2 及以上安全协议，满足接入认证基线要求。",
      "findings": [{"id":"wps_enabled","severity":"medium","title":"WPS 已启用","detail":"...","recommendation":"..."}]
    }
  }]
}
```

`security.level`：`pass`（WPA2/WPA3/OWE/Enterprise）、`warn`（WPA2 + 弱项如 TKIP/WPS/WPA1 兼容）、`fail`（Open/WEP/仅 WPA1）。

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
| GET | `/captures` | `{captures:[{name,size_bytes,modified}]}` |
| GET | `/captures/{name}` | 下载 pcap（支持 Range） |
| DELETE | `/captures/{name}` | 删除 |

### 字典

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/wordlists` | 内置 + 上传字典列表 |
| POST | `/wordlists` | `multipart/form-data`（字段 `file`）或 JSON `{name, content}`；最大 64 MiB；不可覆盖内置字典 |
| DELETE | `/wordlists/{name}` | 仅删除上传字典 |

### `POST /crack`

```json
{ "capture": "hs-aa...-01.cap", "bssid": "aa:bb:cc:dd:ee:ff", "wordlist": "common-wifi.txt", "timeout_sec": 900 }
```

或自定义密码：`{ "capture": "...", "bssid": "...", "words": "12345678\npassword\n" }`（`wordlist` 与 `words` 二选一，自定义内容写临时文件并在任务结束后删除）。

任务结果：`found, key, key_not_found, keys_tested, keys_total, wordlist, exit_code`。抓包无 EAPOL 数据或无有效握手时任务失败并说明原因。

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
{ "target": "192.168.12.100", "preset": "top100", "ports": "", "timeout_ms": 400 }
```

- `preset`: `top20 | top100 | top1000 | custom`；`custom` 时使用 `ports`（逗号分隔，支持 `8000-8010`），上限 2048 个端口。
- 返回 `{target, resolved, preset, scanned_ports, open_ports:[{port,service,latency_ms}], duration_ms}`。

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

`duration_sec` 5-600；到期任务状态为 `succeeded` 并写入 `timed_out` 含义的结果字段。热点正在占用同一接口时返回 409。

## 任务

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/jobs?kind=` | 任务列表（新→旧） |
| GET | `/jobs/{id}` | 任务快照 |
| GET | `/jobs/{id}/log?offset=N` | `{offset,next_offset,chunk,status,job}` 增量日志 |
| DELETE | `/jobs/{id}` | 请求取消任务（进程组终止 + 清理 monitor/USB） |

## FragAttacks

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/fragattacks/catalog` | 9 条 CVE 用例 + 默认超时 |
| GET | `/fragattacks/status` | VM 可用性、状态、KVM、磁盘大小、Agent 内核/版本、USB 设备与直通列表 |
| POST | `/fragattacks/vm/start` | 启动 VM 并等待 Agent 就绪（最长约 90s；失败返回 409 + `status`） |
| POST | `/fragattacks/vm/stop` | 停止 VM 并恢复 USB 驱动绑定 |
| GET | `/fragattacks/interfaces` | VM 内无线接口列表 |
| POST | `/fragattacks/run` | 启动验证任务（202 + job） |

`POST /fragattacks/run`：

```json
{
  "case_id": "CVE-2020-26147", "interface": "wlx...", "mode": "sta",
  "command": "ping I,E,P", "ssid": "TargetAP", "psk": "12345678", "timeout_sec": 180
}
```

- `mode`: `ap`（工具作为热点 `testnetwork/abcdefgh`，测试客户端设备）或 `sta`（工具连接 `ssid/psk`，测试 AP/热点）。`ap` 模式忽略 `ssid/psk`。
- `case_id` 可省略，此时必须提供 `command`；`command` 首 token 为命令名，其余 token 仅允许 `[A-Za-z0-9_,.\-]`。
- 任务结果含 `verdict: {code, vulnerable?, summary, environment_warning?}`：
  - `vulnerable`：日志出现 `TEST COMPLETED SUCCESSFULLY`（测试不通过）
  - `not_vulnerable`：日志出现 `Test timed out!`（测试通过）
  - `ap_ready`：出现 `AP-ENABLED`，等待客户端连接
  - `environment_warning`：出现 `You are not running patched drivers`
  - `pending` / `inconclusive`
