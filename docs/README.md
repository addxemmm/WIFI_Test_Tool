# 文档索引

本目录包含 WiFi Test Tool 的完整技术文档。所有文档对应当前仓库版本（见根目录 `VERSION`）。

| 文档 | 面向读者 | 内容 |
| --- | --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 开发者、架构评审 | 总体架构、后端分层、任务模型、无线接口策略、合规数据流与安全控制 |
| [API.md](API.md) | 集成开发者、自动化脚本 | `/api/v1` REST API：请求/响应结构、任务模型、错误码与限制 |
| [CONFIGURATION.md](CONFIGURATION.md) | 运维、部署人员 | 环境变量、数据目录、网络与无线接口配置、持久化说明 |
| [DEPLOY.md](DEPLOY.md) | 运维、测试工程师 | 构建、Docker Compose 部署、远程发布脚本、升级回滚、备份与故障排查 |
| [SECURITY_TEST_POINTS.md](SECURITY_TEST_POINTS.md) | 安全测试工程师 | Wi-Fi 安全测试能力矩阵、工具实现与合规用例映射 |
| [COMPLIANCE.md](COMPLIANCE.md) | 合规评估人员 | `WIFI_COMP_001~010` 用例说明、自动评估输入、证据与报告归档、CVE 基线方法 |
| [DEVELOPMENT.md](DEVELOPMENT.md) | 贡献者 | 开发环境、构建流程、测试约定、代码结构与发布流程 |

## 快速导航

- 想快速运行工具：从根目录 [README](../README.md) 的“快速开始”开始。
- 想了解系统如何工作：[ARCHITECTURE.md](ARCHITECTURE.md)。
- 想集成或编写自动化脚本：[API.md](API.md)。
- 想部署到测试主机：[DEPLOY.md](DEPLOY.md)。
- 想做安全测试设计或合规评估：[SECURITY_TEST_POINTS.md](SECURITY_TEST_POINTS.md)、[COMPLIANCE.md](COMPLIANCE.md)。
- 想参与开发：[DEVELOPMENT.md](DEVELOPMENT.md)、[CONTRIBUTING.md](../CONTRIBUTING.md)、[CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md)。
- 安全策略与版本变更：[SECURITY.md](../SECURITY.md)、[CHANGELOG.md](../CHANGELOG.md)。

## 文档约定

- 接口基础路径统一为 `/api/v1`，默认监听 `http://<host>:18080`。
- 密钥、密码、远程主机地址等敏感信息一律使用环境变量或占位符，不写入仓库。
- 命令行示例默认在 Linux / Git Bash 环境下执行；Windows PowerShell 下请按需调整引号与路径。
