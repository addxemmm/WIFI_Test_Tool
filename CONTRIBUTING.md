# 贡献指南

感谢你考虑为 WiFi Test Tool 做贡献。请先阅读以下约定，以便高效协作。

## 开始之前

- 请确认你的改动符合项目定位：单容器、无数据库、无第三方 Go 依赖、单进程前后端一体。
- 涉及主动无线测试（DeAuth、钓鱼、泛洪、破解、端口扫描等）的功能，仅应在授权环境测试；不要在公开 Issue/PR 中附带真实生产网络数据或未脱敏的抓包。
- 报告安全漏洞请遵循 [SECURITY.md](SECURITY.md)，不要公开提交可利用细节。

## 开发流程

1. Fork 仓库并创建分支（如 `feat/wids-rules`、`fix/scan-parser`）。
2. 安装 Go 1.22+、Node.js 20+ 与 Make（可选）；按需执行 `cd web && npm install`。
3. 修改代码并补充测试。
4. 提交前运行：

```bash
make check        # gofmt 检查 + go vet + go test -race + 前端构建
make install      # 一键 Docker Compose 安装部署与冒烟验证
make docker       # 如修改了 Dockerfile/Compose/entrypoint/依赖，验证镜像构建
bash scripts/smoke.sh http://127.0.0.1:18080   # 如在本地运行了服务
```

5. 创建 Pull Request，填写变更说明、测试方式与影响范围。

## 代码规范

### Go

- 使用 `gofmt`；遵循标准 Go 风格与现有包结构。
- 外部命令只能通过参数数组调用，禁止 shell 拼接。
- 请求参数校验失败返回 `*wifi.ValidationError`（HTTP 400）；资源不存在包装 `os.ErrNotExist`（HTTP 404）；资源/射频冲突返回 `*wifi.ConflictError`（HTTP 409）；环境不支持返回 `*wifi.UnsupportedError`（HTTP 501）。
- 长耗时任务通过 `job.Manager` 异步启动，正确处理 `runCtx` 取消与 `defer` 清理（临时接口、临时文件）。
- 单元测试使用 `internal/testutil.FakeRunner` 模拟外部工具，`internal/webui` 使用 `testing/fstest.MapFS`，均不依赖真实无线硬件、网络或预构建产物。
- 新增接口时同步更新 `docs/API.md` 与对应 API 测试。

### 前端（Vue 3）

- 使用 `<script setup>`、Composition API、`web/src/store.js` 共享状态库与 `web/src/api.js` 统一 API 封装。
- 新页面须在 `web/src/router.js` 注册 `meta.title`、`meta.group`、`meta.icon`（对应 `AppIcon.vue` 图标名，同步纳入 `CommandPalette.vue`）。
- 文案使用 `L('中文', 'English')` 保持双语；沿用 `web/src/styles.css` 的颜色变量与组件类，并检查浅色/深色主题。
- 提交前执行 `npm run build`。

### 文档

- 文档位于 `docs/`，使用中文编写；接口、配置项或用户可见行为变化时同步更新对应文档。
- 文档示例中的主机、密码、密钥、接口名、BSSID 等使用占位符。
- 不要在文档中记录内部服务器地址、账号或密码。

## 提交与 PR 约定

- 提交信息建议采用 Conventional Commits：`feat:`、`fix:`、`docs:`、`refactor:`、`test:`、`chore:`。
- 每个 PR 聚焦一个主题，避免混入无关格式化或重构。
- PR 描述请包含：变更内容、验证结果、关联 Issue（如有）、对兼容性或部署的影响。
- 触及 Docker/Compose/配置时，请说明是否需要更新 `.env.example` 或迁移步骤。

## 测试要求

- 新功能或缺陷修复应包含能捕获问题的单元/API 测试。
- 测试必须确定性、隔离、可重复，不依赖外部网络或真实硬件。
- 不添加仅验证“接线/默认值/不抛异常”的测试；优先覆盖解析、校验、状态转换与错误路径。

## 行为准则

参与本项目即表示同意遵守 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。

## 许可

向本项目提交贡献即表示你同意以 [MIT License](LICENSE) 授权你的贡献。
