# 部署与运维

## 1. 环境要求（目标 Linux 宿主机）

- x86_64 Linux（实测 Ubuntu 24.04.5 LTS，内核 `6.17.0-29-generic`）
- Docker + Docker Compose v2
- 一块宿主机内核已驱动的 USB 无线网卡：
  - **推荐 MediaTek MT7612U（Mercusys/MERCURY AC1200）**：宿主 `mt76x2u` 原生驱动，扫描/热点/DeAuth/抓包/注入/DoS 全部可用；冷插时的虚拟 CD-ROM 模式由容器自动切换（见第 2 节）。
  - TP-Link Archer T9UH v1（`2357:0106`，RTL8814AU，宿主机 `rtw88_8814au`）：同样支持全部功能，无需模式切换。

不需要 `/dev/kvm`，不需要 `fragattacks:1.0` 旧镜像，不需要也不支持更换宿主机内核或无线驱动。

## 2. 网卡与模式切换

MT7612U 每次冷启动或重新上电会先以虚拟 CD-ROM 出现（`0e8d:2870`，卷标 `MERCURY`，出现 `/dev/sr0`），执行一次 SCSI eject 后才变成 Wi-Fi 设备（`2c4e:0103`，`mt76x2u`）。

- **容器自动处理**：`entrypoint.sh` 每 2 秒轮询 `/sys/bus/usb/devices`，发现 `0e8d:2870` 时通过 `/dev/bus/usb` 执行 `usb_modeswitch -K -W -v 0e8d -p 2870`，把设备切到 Wi-Fi 模式（`docker logs wifi-test-tool` 中可见 `[wifi-test-tool] MediaTek ... switching` 日志）。宿主机无需安装 `usb-modeswitch` 或 udev 规则。
- **手动兜底**（例如直接在宿主机测试）：

```bash
sudo usb_modeswitch -K -W -v 0e8d -p 2870   # 或直接 eject /dev/sr0
lsusb | grep 2c4e:0103                       # 应出现 Mercucys INC 802.11ac WLAN
ip -br link | grep wlx                       # 应出现 wlx... 接口
```

## 3. 构建与启动

镜像只依赖 `ubuntu:22.04` 基础镜像；Node.js 20 与 Go 1.22 在构建阶段以下载 tarball 方式安装，不依赖拉取 `node`/`golang` 大镜像。

```bash
cd /home/emba/workspace/WIFI_Test_Tool
docker compose -f deploy/docker/docker-compose.yml build
docker compose -f deploy/docker/docker-compose.yml up -d
```

网络受限时可在 `.env` 或命令行覆盖下载源（国内环境实测可用）：

```bash
WIFI_GO_MIRROR=https://mirrors.aliyun.com/golang \
WIFI_NODE_MIRROR=https://npmmirror.com/mirrors/node \
WIFI_NPM_REGISTRY=https://registry.npmmirror.com \
docker compose -f deploy/docker/docker-compose.yml build
```

构建阶段：

1. `web-builder`：下载 Node 20，`npm install` 并 `vite build` 生成 `web/dist`；
2. `go-builder`：下载 Go 1.22，把前端 dist 内嵌进 Go 二进制；
3. 运行时镜像：安装 `aircrack-ng`、`mdk4`、`hostapd`、`dnsmasq-base`、`iw`、`tcpdump`、`tshark`、`macchanger`、`usb-modeswitch` 等，拷贝二进制、内置字典与 entrypoint。

容器运行参数（已写入 compose）：

- `network_mode: host`：hostapd/dnsmasq/mdk4/aireplay-ng 需要直接操作宿主机网络命名空间的无线接口，钓鱼门户绑定 `192.168.12.1:80`。
- `privileged: true`：NET_ADMIN/NET_RAW、hostapd 控制、rfkill 等。
- `-v /dev/bus/usb:/dev/bus/usb`：`usb_modeswitch` 自动切换 MT7612U 所需（普通 hostapd/抓包走内核 nl80211，不需要 USB 设备节点）。
- `-v wifi-data:/data`：抓包文件、上传字典与合规证据文件（`/data/evidence`）。

## 4. 部署到测试主机 192.168.100.247

```powershell
cd C:\Onedrive\Workspace\addx\sdr\WIFI_tools\WiFi_Test_Tool
$env:WIFI_REMOTE_PASSWORD = '<remote-password>'
$env:WIFI_GO_MIRROR = 'https://mirrors.aliyun.com/golang'
$env:WIFI_NODE_MIRROR = 'https://npmmirror.com/mirrors/node'
$env:WIFI_NPM_REGISTRY = 'https://registry.npmmirror.com'
python scripts\deploy_to_remote.py --host 192.168.100.247 --user emba `
  --remote-dir /home/emba/workspace/WIFI_Test_Tool --up
```

脚本会打包源码（排除 node_modules/.git/大文件）、上传到远端、清理旧的 `web/internal/cmd/scripts/deploy/docs` 后解压，再执行 `docker compose build` 与 `up -d`，并轮询 `/api/v1/health`。密码只从命令行或环境变量读取，不写入仓库。上面的三个 `WIFI_*_MIRROR/REGISTRY` 变量会转发给远端的 `docker compose build`。

也可以 SSH 上远端手工执行：

```bash
cd /home/emba/workspace/WIFI_Test_Tool
docker compose -f deploy/docker/docker-compose.yml up -d --build
```

## 5. 验证

```bash
bash scripts/smoke.sh http://127.0.0.1:18080
```

手工检查：

```bash
# 健康与系统状态
curl -s http://127.0.0.1:18080/api/v1/health
curl -s http://127.0.0.1:18080/api/v1/system | python3 -m json.tool | head -60

# 网卡接口
curl -s http://127.0.0.1:18080/api/v1/interfaces | python3 -m json.tool

# 真实扫描
curl -s -X POST http://127.0.0.1:18080/api/v1/scan \
  -H 'Content-Type: application/json' -d '{"interface":"wlx004bf368a52a"}'
```

```bash
# 合规模板与任务
curl -s http://127.0.0.1:18080/api/v1/compliance/templates | python3 -m json.tool | head -40
curl -s -X POST http://127.0.0.1:18080/api/v1/compliance/assessments \
  -H 'Content-Type: application/json' \
  -d '{"name":"smoke","version":"1.0","dut":{"vendor":"test","model":"dev","mode":"AP"}}'

# PCAP 分析（使用 captures 卷中已有抓包）
curl -s -X POST http://127.0.0.1:18080/api/v1/analysis/pcap \
  -H 'Content-Type: application/json' -d '{"capture":"<capture-name>.pcap"}' | python3 -m json.tool | head -60

# WIDS 短时被动抓包（后台任务；用 /jobs/{id} 查询结果）
curl -s -X POST http://127.0.0.1:18080/api/v1/wids \
  -H 'Content-Type: application/json' -d '{"interface":"wlx004bf368a52a","duration_sec":15,"channel":0}'
```

浏览器访问 `http://192.168.100.247:18080`（桌面端 Chromium/Firefox），依次验证概览、扫描与认证检测（含扫描级发现/WPS 详情）、热点管理、Wi-Fi 钓鱼、DeAuth、握手抓包与破解（含规则扩展）、明文检测、PCAP 流量分析、WIDS 无线入侵检测、端口扫描（含基线/风险发现）、Wi-Fi DoS 测试、安全合规评估（WIFI_COMP_001~010、证据上传、报告与 ZIP 导出）、任务中心、系统与工具链。

## 6. 常用运维

```bash
cd /home/emba/workspace/WIFI_Test_Tool
docker compose -f deploy/docker/docker-compose.yml ps
docker logs -f --tail 200 wifi-test-tool
docker compose -f deploy/docker/docker-compose.yml restart
docker compose -f deploy/docker/docker-compose.yml down        # 保留 wifi-data 卷
docker volume rm wifi_test_tool_wifi-data                      # 清空抓包与上传字典（按需）
```

数据位置：

- 抓包：`/data/captures`（下载/删除通过 API 或卷）
- 上传字典：`/data/wordlists`
- 合规证据：`/data/evidence/<assessment-id>/`（对应 `WIFI_EVIDENCE_DIR`；评估元数据在内存，重启后请重新创建任务并重新挂接证据，或提前导出 ZIP 归档）
- 热点/钓鱼运行时文件：`/run/wifi-test-tool/`（容器内临时目录）

## 7. 故障排查

| 现象 | 排查 |
| --- | --- |
| 系统页没有无线网卡 | `docker logs wifi-test-tool` 查看是否有 `MediaTek 0e8d:2870 ... switching`；`lsusb` 应显示 `2c4e:0103`；确认宿主机 `iw dev` 能看到接口 |
| MT7612U 显示 `0e8d:2870` / 卷标 `MERCURY` | 仍处于虚拟 CD-ROM 模式。容器需运行并挂载 `/dev/bus/usb`；也可手动执行 `usb_modeswitch -K -W -v 0e8d -p 2870` 或 `eject /dev/sr0` |
| 扫描为空或报权限错误 | 容器需 `--privileged` 与 `--net=host`；确认不是选到了上行链路接口；`iw dev <iface> scan` 手动验证 |
| 热点启动失败 | 查看 `/api/v1/ap` 的 `error`/`log_tail`；确认接口未被 NetworkManager 或残留 hostapd 占用；80 端口被占用时钓鱼门户启动会返回 409 |
| DeAuth/注入失败 | 确认网卡驱动支持 monitor 与注入（MT7612U/rtl8814au 实测正常）；检查是否有残留 `wttmon*` 接口：`iw dev` |
| 构建下载超时 | 使用 `WIFI_GO_MIRROR` / `WIFI_NODE_MIRROR` / `WIFI_NPM_REGISTRY` 指向国内镜像 |
| 容器健康检查失败 | `docker logs --tail 100 wifi-test-tool`；确认 `/data` 卷与 `/run/wifi-test-tool` 可写 |
| WIDS/PCAP 分析结果为空或字段缺失 | 确认容器内 `tshark` 可用（`/api/v1/tools`）；WIDS 需临时创建 `wttmonN` monitor 接口并访问无线网卡；检查是否正在热点/钓鱼任务中占用同一接口（409） |
| 合规自动评估报目标 BSSID 未找到 | 确认网卡可扫描到目标 AP，并核对 BSSID；自动评估会实时执行 `iw scan` 后按 BSSID 匹配 |
| 评估重启后丢失 | 评估元数据仅存内存（无数据库设计）；证据文件仍在 `/data/evidence`，重要任务请及时通过「导出证据包 ZIP」归档 |
