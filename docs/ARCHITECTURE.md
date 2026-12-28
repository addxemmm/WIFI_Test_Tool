# 架构说明

## 1. 总体

WiFi Test Tool 是一个单容器、无状态（无数据库）的 Web 工具：

- **前端**：Vue 3 + Vite + vue-router，构建产物通过 `go:embed` 内嵌进 Go 二进制，由同一个 HTTP 服务在 `:18080` 提供（`/` 为 SPA，`/api/v1/*` 为 JSON API）。
- **后端**：Go 1.22，仅使用标准库。启动时构造各子系统并注入共享的 `sysop.Runner`、`job.Manager`。
- **运行环境**：Ubuntu 22.04 容器，`--privileged --net=host`，挂载 `/dev/bus/usb` 与 `/dev/kvm`，数据卷 `/data` 保存抓包与上传字典。
- **FragAttacks**：容器内的 QEMU/KVM 虚拟机运行旧版 Ubuntu 20.04 + Linux 5.8 + fragattacks 补丁驱动 + fragattack 1.3；Go 后端通过 `127.0.0.1:<port>` 上的 JSON agent 控制 VM。

## 2. 后端分层

| 包 | 职责 |
| --- | --- |
| `internal/config` | 环境变量解析与目录准备，不持有运行状态 |
| `internal/sysop` | 统一命令执行：参数数组（无 shell）、超时、进程组中断/强杀；`Runner` 接口便于测试注入 |
| `internal/job` | 内存任务管理器：状态机（running/succeeded/failed/canceled/timeout）、512 KiB 日志截断、偏移量读取日志、`SuccessOnTimeout`（限时 DoS 任务到期视为完成）、最多保留 100 个任务 |
| `internal/wifi` | 接口/网卡探测（sysfs + `iw dev`）、`iw scan` 解析、安全评估规则、`wittmonN` monitor 接口生命周期、hostapd+dnsmasq 热点引擎、钓鱼门户（HTTP 服务器 + 内存提交记录） |
| `internal/attack` | DeAuth、握手抓包（airodump-ng + tshark EAPOL 1-4 检测 + 自动 DeAuth）、aircrack-ng 破解（流式解析 KEY FOUND）、明文流量分析、并发端口扫描、mdk4 DoS 模式、抓包与字典文件管理 |
| `internal/fragattacks` | 9 条 CVE 目录、QEMU 启动/停止、USB 驱动解绑/恢复、Agent HTTP 客户端、测试任务与判定解析 |
| `internal/system` | 主机信息与工具版本探测（20 秒缓存） |
| `internal/api` | `/api/v1` 路由、JSON 校验、统一错误（`{code,message}`）、同源/跨站请求拦截、panic 恢复、访问日志 |
| `internal/webui` | `go:embed dist`、SPA 回退、CSP/安全响应头 |
| `cmd/server` | 依赖装配、HTTP Server、SIGINT/SIGTERM 优雅退出（先停门户/热点/VM 再关 HTTP） |

## 3. 任务模型

所有长耗时操作（DeAuth、握手抓包、破解、明文抓包、DoS、FragAttacks）都作为后台任务启动并立即返回 `202 + job snapshot`。HTTP 请求上下文在 handler 返回后即取消，因此任务以 `context.Background()` 为父上下文，由任务自身超时或 `DELETE /jobs/{id}` 取消。

前端 `JobTerminal` 组件每 700ms 调用 `GET /jobs/{id}/log?offset=N` 增量拉取日志与最新任务快照，终态后触发 `finished` 事件展示结果。

内存任务列表在容器重启后丢失；pcap 文件保留在 `/data/captures`，上传字典保留在 `/data/wordlists`。

## 4. 无线接口策略

- **接口探测**：`/sys/class/net/*/wireless` + `iw dev`，解析驱动（`device/driver`）、USB VID:PID（向上查找 `idVendor/idProduct`）、IPv4、默认路由上行接口（`/proc/net/route`）。推荐接口优先外部 USB 且非上行链路。
- **上行保护**：AP 启动时若接口是默认路由上行链路，默认拒绝（409），需显式 `force=true`；DeAuth/抓包/DoS 等需要独占射频的页面不提供上行接口选项。
- **Monitor 接口**：不改变原接口模式，在相同 `phy` 上执行 `iw phy <phy> interface add wttmonN type monitor flags none`，任务结束后 `iw dev wttmonN del`。
- **热点**：固定使用 `192.168.12.1/24`（可配），启动前写入 hostapd/dnsmasq 配置到 `/run/wifi-test-tool/ap`，接口地址配置、启动进程、等待 hostapd 控制 socket 就绪；任一子进程异常退出即记录日志尾部并停止另一进程；停止时停止进程、清理 iptables NAT 规则、还原接口状态。
- **钓鱼门户**：复用热点引擎（开放网络 + dnsmasq `address=/#/192.168.12.1` 通配解析），在 `192.168.12.1:80` 启动 HTTP 门户，处理常见 Captive Portal 探测路径并 302 到门户；表单 POST `/submit` 记录到内存（最多 200 条）。

## 5. FragAttacks VM 设计

详见 [FRAGATTACKS.md](FRAGATTACKS.md)。要点：

- 构建镜像时从 `fragattacks:1.0` 拷贝根文件系统，写入最小 init 脚本 `/init` 与 `/opt/fragagent/agent.py`，使用 `mkfs.ext4 -d` 生成 6G 根盘并压缩为 qcow2；直接使用根文件系统内的 `vmlinuz-5.8.0-63-generic` 与 initrd 引导（无 GRUB、无 systemd）。
- 运行时 `qemu-system-x86_64 -enable-kvm -cpu host -kernel ... -initrd ... -drive if=virtio,snapshot=on -netdev user,hostfwd=127.0.0.1:19090-:9000 -device usb-host,...`。
- `snapshot=on` 保证 VM 每次启动都是干净状态（无状态）。
- USB 直通：启动前把选定 USB 网卡接口从宿主机驱动 `unbind`（仅解绑，不修改/替换驱动），停止或异常退出后 `bind` 恢复；上行链路网卡自动排除。

## 6. 安全边界

- 所有外部命令通过 `exec.Command(name, args...)` 调用，不经过 shell；用户输入经过白名单正则与长度校验（接口名、MAC、SSID、PSK、通道、文件名、端口列表、FragAttacks 命令 token）。
- 文件访问限定在 `/data/captures` 与 `/data/wordlists`，仅允许 base name 与白名单字符，防止路径穿越；上传限制 64 MiB。
- 写操作校验 `Origin`/`Sec-Fetch-Site` 同源；未知 API 返回 JSON 404；前端页面带 CSP，除同源外禁止脚本/连接/框架。
- 不提供登录鉴权（设计为隔离实验室/内网工具）。若需暴露到不可信网络，请置于带认证的反向代理或防火墙之后。
- 钓鱼门户页面为测试用途，提交记录仅存内存。
