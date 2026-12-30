# 安全策略 / Security Policy

## 授权使用

WiFi Test Tool 是面向授权的无线安全测试、设备验证与合规评估工具。它能够：

- 扫描并评估周边 AP 的认证/加密配置（WPA2/WPA3/PMF/WPS 等）；
- 发送 IEEE 802.11 DeAuth/Disassociation 帧与 mdk4 多模式泛洪流量；
- 捕获 WPA/WPA2 握手包并执行离线字典/规则扩展破解；
- 创建受控热点与同名钓鱼热点，托管 Captive Portal 并采集表单提交；
- 抓取并分析明文 HTTP/遗留协议/TLS 握手抓包，执行 PCAP 与 WIDS 分析；
- 对测试目标执行并发 TCP 端口扫描与基线比对。

**仅可在你拥有或已获得明确书面授权的网络、设备与场地内使用。** 未经授权对他人无线网络实施上述测试可能违反法律法规。

## 支持版本

| 版本 | 状态 |
| --- | --- |
| `1.1.x` | 当前支持版本，接收安全修复 |
| `1.0.x` | 上一版本，建议升级至 `1.1.x` |

## 运行环境与安全模型

- 本工具以单一 Docker 容器交付，运行在专用 Linux 测试主机上，需要 `network_mode: host`、`privileged: true` 与 `/dev/bus/usb` 访问权限，以操作无线接口、热点与抓包工具。
- 容器与宿主机共享内核，不修改或替换宿主机内核与无线驱动；无线能力取决于宿主机原生驱动支持。
- 服务默认无登录鉴权，直接监听 `0.0.0.0:18080`。请部署在隔离实验室内网；如需在共享内网或跨网使用，请设置可选环境变量 `WIFI_API_TOKEN`（启用 `Authorization: Bearer <token>` 或 `X-API-Key: <token>` 校验，`/api/v1/health` 豁免，详见 [docs/CONFIGURATION.md](docs/CONFIGURATION.md)），并置于带认证与访问控制的反向代理与防火墙之后。
- 热点/钓鱼启动时通过 `iptables -I INPUT 1`（及尽力而为的 `ip6tables -I INPUT 1`）隔离接入客户端对控制台端口的访问；默认路由上行接口受保护，需显式 `force=true` 才允许占用。
- 合规评估元数据（`<id>/assessment.json`）及证据、抓包、上传字典保存在 `/data` 卷并在重启时自动恢复；任务历史、热点/钓鱼会话与钓鱼提交保存在进程内存（钓鱼提交最多 200 条），重启即清空。请自行管理数据卷访问权限、备份与保留周期。

## 输入校验与命令执行

- 所有系统命令均以参数数组执行（`exec.Command`），不经过 shell。
- 接口名、MAC、SSID、PSK、信道、端口列表、文件名、合规字段均经过白名单正则与范围/长度校验。
- 抓包、证据下载/删除与字典删除仅接受服务端或白名单校验后的名称，禁止路径穿越。
- 所有写 API 校验同源（`Origin` / `Sec-Fetch-Site`），跨站请求返回 403。
- 上传大小限制：抓包/字典 64 MiB，自定义密码 4 MiB，合规证据单文件 32 MiB。
- 前端页面启用 CSP（含 `frame-ancestors 'self'`），静态资源统一返回 `X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`；预览 iframe 使用 `sandbox` 限制脚本与表单提交。

## 报告安全问题

请**不要**在公开 Issue 中披露可利用漏洞细节。请通过以下渠道报告：

1. GitHub 仓库的私密漏洞报告（[Security Advisories](https://github.com/addxemmm/WIFI_Test_Tool/security/advisories/new)，推荐）；
2. 或通过仓库维护者（[@addxemmm](https://github.com/addxemmm)）私下联系。

报告时请尽量包含：受影响版本/commit、复现步骤、影响说明与最小 PoC（如适用）。维护者将在确认后评估修复与披露安排。

## 合规与法律声明

使用者应自行确保测试活动符合当地法律法规与授权范围。项目维护者不对未经授权使用造成的任何后果承担责任。
