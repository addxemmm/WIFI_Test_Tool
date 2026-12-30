# Changelog

本项目的所有重要变更均记录在此文件中。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [1.1.0] - 2026-12-29

### 修复

- **射频与接口并发**：新增进程级 per-PHY 独占租约（`internal/wifi/radio.go` 的 `ResolvePHY`/`ReservePHY`/`PHYOwner`），扫描、DeAuth、握手、DoS、WIDS、热点与钓鱼门户互斥并在冲突时返回带所有者的 409；monitor 接口名称分配串行化，`Close` 幂等释放租约。
- **上行链路保护**：热点、DeAuth、握手、DoS、WIDS 统一通过 `RejectIfUplink` 拒绝默认路由上行接口，需显式 `force=true` 覆盖；`Probe.List` 不再推荐上行接口，默认路由解析要求 `RTF_UP` 并取最低 metric。
- **优雅退出与进程回收**：优雅退出先取消根上下文并排空 HTTP，再依次停止门户/热点、调用 `jobs.Shutdown(ctx)` 取消并等待后台任务；子进程组在上下文取消时整组 `SIGKILL` 并设置 `WaitDelay`，`aircrack-ng`/`airodump-ng`/`tcpdump`/`mdk4` 等长任务不再遗留孤儿进程与 `wttmon*` 接口。
- **热点/钓鱼稳定性与清理**：`hostapd`/`dnsmasq` 任一异常退出即清理另一进程、NAT/控制面规则、接口状态与 PHY 租约；启动不持管理锁阻塞状态；停止时在有限时间内等待进程退出后再还原接口为 `managed`；修复接口原状态为 `down` 时未恢复 managed 类型的问题；修复 `PortalManager` 覆盖错误状态与互斥冲突（普通热点与钓鱼门户不可同时运行，冲突返回 409）。
- **防火墙规则**：NAT 转发规则改为 `-I FORWARD 1` 避免被 UFW/Docker 尾部拒绝规则覆盖；按会话记录实际添加的规则并精确删除，失败写入 `warnings`。
- **扫描解析与评估**：修复空 RSN 字段 panic；解码 `iw scan` 的 `\xNN` 转义 SSID 并将全零 SSID 识别为隐藏；保留缺失信号（0 dBm）排序/百分比语义；新增 `rsn.group_mgmt_cipher`（BIP）与 Wi-Fi 6E/7 代际识别；未强制 PMF 的 WPA3-SAE 与不满足 WPA3+PMF-required 的 6 GHz 热点按高危处理；WPS 按锁定与 Active Registrar 区分风险；收紧默认 SSID 误报。
- **主动无线任务**：DeAuth 支持可选 `channel` 与 `force`；DoS 全 7 种模式支持目标信道（`deauth_flood` 附带 `-c`）并修复预检查超时被误判为成功的问题；握手抓包识别可破解 `{1,2}`/`{2,3}` 配对、使用滚动 watcher 避免 512 KiB 日志截断漏检、自动清理 airodump 辅助文件，抓包文件名加唯一后缀；破解使用 `-l` 临时密钥文件精确保存口令并支持提前取消，规则扩展临时文件提前清理；WIDS `channel=0` 按约 450ms 在支持的 2.4/5 GHz 信道间跳频，SSID 十六进制解码、隐私位/WPA IE/PMF 解析及字段缺失回退、禁止安全等级降级；明文抓包与 PCAP 分析支持 `mqtt` 与 IPv6 地址回退；TLS 评估仅采用 `ServerHello` 协商结果并过滤 GREASE、补全弱套件识别。
- **端口扫描**：支持 IPv6 字面量目标；`top100` 增补 `2375/5555/6379/7547`，`top1000` 与高风险端口表取并集；声明的基线端口即使不在预设内也会实际探测；单次扫描 60 秒超时记录 `timed_out` 与实际扫描数并禁止误报 `pass`。
- **合规评估准确性**：`WIFI_COMP_001` 明确在 TKIP/WEP/WPA1/开放网络时 `fail`，仅干净 WPA2-PSK/WPA3-SAE/Enterprise 通过，过渡模式/WPS 为 `pending`；`WIFI_COMP_003` 仅汇总 PMF 发现且不重复追加；`WIFI_COMP_004` 在存在分析警告或 0 帧时置 `pending`；`WIFI_COMP_007` 将预设、高风险端口与基线取并集扫描，无基线或超时置 `pending`；`WIFI_COMP_010` 补齐 5.11.22 修复分支、保守处理预发布版本、`CVE-2020-26144` 内核+相关用户态双层核验、`vendor_proof` 豁免说明；`Summarize` 仅按失败用例计算最高风险。
- **合规持久化与导出**：评估元数据在每次变更时原子写入 `<WIFI_EVIDENCE_DIR>/<id>/assessment.json` 并在启动时重载（跳过损坏/无效文件）；ZIP 证据使用 `02_evidence/<caseID>/<evID>_<filename>` 唯一路径，缺失证据文件时返回错误而非静默跳过；`PUT /assessments/{id}` 支持显式 `status`，`PUT .../cases/{caseID}` 支持 `clear_findings`。
- **API 与静态资源**：`rejectIfAPBusy` 改用无子进程开销的锁查询；字典/抓包上传增加请求体上限，空抓包被拒绝；抓包/上传证据等资源不存在返回 404，热点/钓鱼冲突返回 409；同源校验支持 `X-Forwarded-Proto`；`internal/webui` 预计算 SHA-256 `ETag`/304、缺失 `/assets/*` 返回 404、SPA 请求克隆后再回退；合规上传文件名归一化 Windows 路径；任务 ID 使用 12 位随机十六进制并避免碰撞。
- **前端**：修复 `JobTerminal` 重叠轮询导致日志重复与仅在接近底部时自动滚动；修复状态轮询覆盖启动/停止结果与 `ApView` 无效错误分支；`ComplianceView` 增加未保存修改保护（切换/自动评估/删除确认）、修复英文模式字段取值、批量自动评估、报告模态预览与加载骨架；修复 `Scan → Phishing` 频段归一化、信号缺失排序、端口严重级排序、WIDS warnings/disassoc_senders 展示、`DeauthView` 运行中重复提交与空 count 误触发持续泛洪、`PlaintextView` 取消任务 `NaN KB`、`PcapView` 截断提示与套件/凭据展开等问题。
- **部署与脚本**：Docker `HEALTHCHECK` 从 `WIFI_LISTEN` 动态解析端口；`entrypoint.sh` MT7612U 模式切换改为每设备最多 5 次重试（2/4/8/16/60 秒退避）并响应 `TERM`/`INT`；`run.sh` 导出 `WIFI_CAPTURES_DIR`/`WIFI_EVIDENCE_DIR`；`deploy_to_remote.py` 增加归档校验、路径穿越检查、顶层目录排除、远端 `.env` 自动 `--env-file`、`--known-hosts`、`WIFI_LISTEN` 派生 `--base-url`、自动 `WIFI_REVISION` 与运行时目录变量透传；`smoke.sh` 扩展工具、静态资源 ETag/304、只读接口、404/403 与自清理合规往返检查；`make test` 与 CI 使用 `go test -race -count=1 ./...`，CI 增加容器启动 + 健康检查 + `smoke.sh`。

### 新增

- 控制台响应式布局（桌面/平板/移动端，≤1280/1024/768px 断点）、共享响应式状态库 `web/src/store.js`（可见性感知轮询、跨页面接口/热点/任务状态）、`Ctrl+K` / `Cmd+K` 命令面板（模块跳转、主题/语言切换、扫描目标带入 DeAuth/握手/DoS、停止热点/任务）。
- 统一 `AppIcon.vue` 图标系统、`TargetApPicker.vue` 目标 AP 选择器、`FileDropzone.vue` 拖放上传、`SignalBars.vue` 信号条、`CommandPalette.vue` 命令面板、焦点管理工具 `focusTrap.js`；扫描页增加纯 SVG 2.4/5 GHz 信道占用图、筛选/排序/CSV/JSON 导出与跨页动作；热点/钓鱼/运行任务顶部实时状态条。
- 可选 `WIFI_API_TOKEN` API 令牌鉴权（`Authorization: Bearer <token>` 或 `X-API-Key: <token>`，`/api/v1/health` 豁免）；`GET /api/v1/interfaces` 增加 `busy_by`；`POST /scan` 增加 `rsn.group_mgmt_cipher` 与 Wi-Fi 6E/7 代际；`POST /deauth`/`capture/handshake`/`wids`/`dos` 增加 `force`，`POST /deauth` 增加 `channel`；合规自动评估支持 `mode`/`timeout_ms`，用例更新支持 `clear_findings`，任务列表接口返回 `stopping`。
- 新增一键安装部署脚本 `scripts/install.sh`（支持 `--mirror cn|official`、`--port`、`--token`、`--no-smoke`、`--force-env`）与 `make install` 目标；`docker-compose.yml`、`.env.example` 与 `deploy_to_remote.py` 支持透传 `WIFI_API_TOKEN` 并让 DHCP 范围留空自动派生；`smoke.sh` 支持在配置 `WIFI_API_TOKEN` 时自动校验 401 与 Bearer 请求。
- `internal/webui` 测试改为通过 `handlerWithFS` + `testing/fstest.MapFS` 自包含运行（不依赖预先构建前端产物）；`CrackView` 底部抓包文件与字典管理改为全宽堆叠布局，避免操作按钮被裁切。
- 新增 `internal/wifi/radio.go` 与配套测试，覆盖 per-PHY 租约、上行保护、扫描解析、防火墙规则、热点/门户互斥、任务关闭、并发工具探测、配置派生、合规持久化重载与 CVE 审计、TLS/无线解析/端口扫描加固回归。

### 变更

- `GET /api/v1/tools` 探测 14 项工具（新增 `iptables`、`usb_modeswitch`），并发探测并只缓存完整结果；未显式设置 DHCP 范围时按 `WIFI_AP_IP` 的 `/24` 前缀自动派生 `.10`–`.200`。
- 明文/PCAP 分析最多保留 200 条 HTTP 请求（`http_requests_truncated`），上传 PCAP 文件名改为 `up-<YYYYMMDD-HHMMSS>-<8hex>-<base><ext>`；合规 ZIP 证据路径改为 `<evID>_<filename>`。
- 文档同步：同步更新 README、CHANGELOG 与 `docs/` 全部技术文档至 `v1.1.0` 实际行为（合规持久化、API 字段与错误码、射频互斥/控制面隔离、部署脚本与冒烟测试、前端响应式与命令面板等）。

### 安全

- 热点/钓鱼启动时使用 `iptables -I INPUT 1`（监听地址可能接受 IPv6 时追加尽力而为的 `ip6tables -I INPUT 1`）隔离接入客户端对控制台端口的访问，停止或异常退出时精确清理。
- 控制台 CSP 增加 `frame-ancestors 'self'`，静态资源统一带 `X-Content-Type-Options: nosniff` 与 `Referrer-Policy: no-referrer`；缺失 `/assets/*` 返回 404；可选 `WIFI_API_TOKEN` 为 API 增加令牌鉴权。
- 上传路径/文件名清洗与请求体上限加固，归档解包前校验 tarball 路径，避免路径穿越；进程组级取消避免子进程残留。
- 写入评估/证据时避免同名覆盖并在证据缺失时显式失败，保障合规归档完整性。

## [1.0.0] - 2026-12-28

### 新增

- 单容器一体化平台：Go 1.22 后端 + Vue 3 控制台（`go:embed` 内嵌）+ 容器内无线工具链，Docker Compose 一键部署。
- 热点扫描与认证评估：解析 RSN/WPA/WPA3/PMF/WPS/TKIP，支持逐热点安全评级与扫描级发现（弱协议、WPA3 过渡模式、WPS 暴露、PMF 未强制、默认 SSID、同名安全不一致、疑似仿冒热点等）。
- 热点管理：WPA2-PSK/开放热点、2.4/5 GHz、隐藏 SSID、客户端隔离、客户端列表与可选 NAT 共享。
- 主动无线测试：DeAuth 泛洪、Wi-Fi 钓鱼门户（3 套 Captive Portal 模板）、mdk4 7 种 DoS 模式。
- 握手抓包与离线破解：EAPOL 1–4 帧识别、自动 DeAuth 辅助、aircrack-ng 流式破解、字典上传与管理、规则扩展弱口令生成（内置 370 词约 146 万候选）。
- 流量与暴露面分析：实时明文传输检测、PCAP 上传/离线分析（协议分布、明文 HTTP/凭据、遗留明文协议、TLS 版本与弱套件、802.11 统计）、并发端口扫描（高风险端口表 + 合法端口基线差异）、WIDS 无线入侵检测（泛洪、Evil Twin、定向 Probe/PNL、随机 MAC、开放 AP）。
- 安全合规评估：`WIFI_COMP_001~010` 模板、DUT 元数据、自动评估（扫描/PCAP/端口基线/SBOM-CVE 基线审计）、人工核查清单、证据上传与 SHA-256、Markdown 报告与 ZIP 证据包导出。
- 任务中心：内存任务队列、实时日志、停止与结果查看；系统与工具链状态页。

### 工程与文档

- 单元测试/API 测试覆盖扫描、端口基线、规则字典、WIDS/PCAP 分析、合规流程与 CVE 基线。
- Dockerfile 多阶段构建、OCI 标签、容器健康检查与 systemd 示例单元。
- 构建/运行/冒烟/远程部署脚本，支持 SSH 密码或密钥认证与部署后验证。
- 完整文档体系：README、架构、API、配置、部署、开发、合规、安全测试点、贡献指南与安全策略。
- GitHub Actions CI（后端测试/静态检查/构建、前端构建、Docker 镜像构建）与 Issue/PR 模板。

[1.1.0]: https://github.com/addxemmm/WIFI_Test_Tool/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/addxemmm/WIFI_Test_Tool/releases/tag/v1.0.0
