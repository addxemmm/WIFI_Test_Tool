# 开发指南

## 1. 环境准备

- **Go**：1.22+（`go.mod` 声明 `go 1.22`，无第三方依赖）
- **Node.js**：20+（npm）
- **Make**（可选，用于快捷目标）
- **Docker / Docker Compose v2**（构建与运行容器镜像）
- **Linux 主机与兼容无线网卡**（仅进行真实无线测试时需要；单元测试与普通构建不需要无线硬件）

```bash
git clone https://github.com/addxemmm/WIFI_Test_Tool.git
cd WIFI_Test_Tool
```

## 2. 常用命令

```bash
make help         # 查看全部目标
make web          # 安装前端依赖并构建 web/dist
make build        # 构建前端 + 嵌入资源 + 编译 bin/wifi-test-tool
make test         # go test ./...
make vet          # go vet ./...
make fmt          # gofmt -w cmd internal version.go
make check        # gofmt 检查 + go vet + go test + 前端构建
make docker       # 构建 Docker 镜像（透传 .env）
make up           # docker compose up -d --build
make smoke        # 对本地服务执行冒烟脚本
```

不使用 Make 时：

```bash
cd web && npm install && npm run build && cd ..
mkdir -p internal/webui/dist
find internal/webui/dist -mindepth 1 ! -name .gitkeep -delete
cp -r web/dist/. internal/webui/dist/
go test ./...
go vet ./...
go build -o bin/wifi-test-tool ./cmd/server
```

或使用脚本：

```bash
./scripts/build.sh              # 等价于 make build
sudo ./scripts/run.sh           # 构建并本地运行（需 root 进行网络操作）
sudo ./scripts/run.sh --no-build # 直接运行已构建二进制
```

运行期环境变量可通过 `WIFI_DATA_DIR`、`WIFI_RUN_DIR`、`WIFI_LISTEN` 等覆盖，完整说明见 [CONFIGURATION.md](CONFIGURATION.md)。

## 3. 代码结构

```text
cmd/server/        入口、依赖装配、优雅退出
internal/api/      HTTP 路由、中间件、handlers、错误映射
internal/attack/   攻击/分析子系统与文件管理
internal/compliance/ 合规模板、评估、CVE 基线、报告与 ZIP
internal/job/      内存任务管理器
internal/sysop/    外部命令执行封装（Runner 接口）
internal/wifi/     接口、扫描解析、安全评估、AP、monitor、门户
internal/system/   主机与工具版本探测
internal/config/   环境变量配置
internal/webui/    go:embed 与 SPA 回退
web/src/           Vue 3 前端（views/components/api/i18n/styles）
deploy/            Dockerfile、Compose、entrypoint、systemd、内置字典
scripts/           构建、运行、冒烟、远程部署脚本
docs/              项目文档
```

架构与数据流详见 [ARCHITECTURE.md](ARCHITECTURE.md)，接口定义详见 [API.md](API.md)。

## 4. 后端开发约定

- **无第三方依赖**：仅使用 Go 标准库；新增能力优先复用现有 `sysop.Runner`、`job.Manager` 与 `wifi.ValidationError`。
- **命令执行**：所有外部命令必须通过 `sysop.Runner` 或 `exec.Command(name, args...)` 以参数数组调用，禁止拼接 shell 命令。
- **错误处理**：参数错误返回 `*wifi.ValidationError`（HTTP 400）；资源不存在使用包装 `os.ErrNotExist` 的错误（HTTP 404）；冲突返回 409；工具执行失败返回明确上下文。
- **异步任务**：长耗时或需独占射频的操作通过 `s.jobs.Start(ctx, kind, title, ...)` 启动；任务函数必须使用传入的 `runCtx` 并正确处理取消；临时接口、临时文件使用 `defer` 清理。
- **接口路由**：在 `internal/api/server.go` 的 `routes` 中注册；写请求自动经过同源校验；处理器在 `handlers_*.go` 中按领域拆分。
- **配置**：从 `internal/config` 读取，不在业务代码直接读取环境变量。
- **格式化**：`gofmt -w cmd internal version.go`；`make check` 会校验 gofmt。

### 新增后台任务步骤（参考现有 WIDS/DoS 实现）

1. 在 `internal/attack` 定义请求结构、校验函数与 `StartXxx` 方法（或复用现有服务）。
2. 在任务函数中记录日志、设置结果、清理临时资源；结果字段使用 JSON tag 命名。
3. 在 `internal/api/handlers_*.go` 增加 handler 并通过 `writeJSON` 返回 202 任务快照。
4. 在 `server.go` 注册路由；如前端需要筛选，更新 `JobsView.vue` 的 kind 列表与标签。
5. 添加 `FakeRunner` 单元测试与 API 测试。

## 5. 前端开发约定

- **技术栈**：Vue 3 `<script setup>` + Vite + vue-router；无状态管理库，页面内使用 `ref`/`reactive`/`computed`。
- **导航与路由**：在 `web/src/router.js` 注册路由并填写 `meta.title`、`meta.group`、`meta.icon`；侧边栏自动生成。
- **国际化**：界面文案通过 `L('中文', 'English')`（模板/脚本）或 `locale` 处理；新增页面保持中英双语。
- **API 调用**：统一通过 `web/src/api.js` 封装；错误使用 `toastError(err)` 提示。
- **样式**：沿用 `web/src/styles.css` 中的颜色变量与现有类（`card`、`page-header`、`form-grid`、`finding`、`badge`、`button` 等）；同时验证浅色/深色主题。
- **后台任务展示**：使用 `JobTerminal` 组件，传入 `job-id` 与 `initial-job`，监听 `update:job`、`log`、`finished`。
- **构建验证**：提交前执行 `npm run build`；前端产物不提交到仓库（`internal/webui/dist` 除 `.gitkeep` 外被忽略）。

## 6. 测试策略

- **单元测试**：使用 `internal/testutil.FakeRunner` 模拟外部命令输出（如 iw/tshark/aircrack-ng/hostapd），不依赖真实网卡与 root 权限。
- **API 测试**：`internal/api/*_test.go` 使用 `httptest` 验证路由、校验、错误码、合规/分析与任务接口。
- **合规测试**：`internal/compliance/compliance_test.go` 覆盖模板、CRUD、自动评估、证据、报告、ZIP 导出与 CVE 基线。
- **测试范围**：`go test ./...` 全部为离线测试；涉及真实无线接口的验证在授权 Linux 测试主机执行（见 [DEPLOY.md](DEPLOY.md)）。
- **CI**：GitHub Actions 执行 `gofmt` 检查、`go vet`、`go test`、Go 构建、前端 `npm ci && npm run build` 与 Docker 镜像构建（见 `.github/workflows/ci.yml`）。

测试要求：

- 新功能或缺陷修复需补充对应的单元/API 测试。
- 测试应确定性、隔离、可重复，不依赖外部网络或真实硬件。
- 不以测试覆盖“接线/默认值”类无意义断言为目标，优先覆盖校验、状态转换、解析与错误路径。

## 7. 添加新页面检查清单

1. 在 `web/src/api.js` 添加 API 方法。
2. 新建 `web/src/views/XxxView.vue`，并在 `web/src/router.js` 注册路由与导航元数据。
3. 验证浅色/深色主题与中英文文案；在桌面宽度（≥1280px）下布局正常。
4. 如涉及新样式，优先复用现有变量与类，必要时补充到 `web/src/styles.css`。
5. 执行 `make check`，并在授权环境完成接口/页面联调。

## 8. 发布流程

1. 更新 `VERSION`、`version.go` 中的 `Version`，以及 `web/package.json` 版本（如发布前端独立版本时有变化）。
2. 更新 `CHANGELOG.md` 与相关文档（API/配置/部署/合规）。
3. 执行 `make check` 与 `bash scripts/smoke.sh <running-instance>`。
4. 提交并打标签：

```bash
git tag -a v1.0.0 -m "WiFi Test Tool v1.0.0"
git push origin main --tags
```

5. 部署到目标测试主机并完成验证（见 [DEPLOY.md](DEPLOY.md)）。
