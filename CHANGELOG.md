# Changelog

本项目的所有重要变更均记录在此文件中。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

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

[1.0.0]: https://github.com/addxemmm/WIFI_Test_Tool/releases/tag/v1.0.0
