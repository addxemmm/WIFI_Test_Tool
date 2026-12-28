# 部署指南

## 1. 宿主机要求

- Linux x86_64（验证环境：Ubuntu 24.04，内核 6.17，Docker 28.x，已配置镜像加速）
- Docker + Docker Compose v2，当前用户在 `docker` 组
- `/dev/kvm` 存在且对容器可访问（`ls -l /dev/kvm`）；BIOS 开启虚拟化
- USB 无线网卡：普通热点/DeAuth/抓包/钓鱼需要宿主机已有驱动并生成 `wl*` 接口（如 `rtw88_8814au` 驱动的 TP-Link Archer T9UH）
- FragAttacks VM：需要旧版 `fragattacks:1.0` 镜像（原工具 `WIFI_tools/Fragattacks/docker_image/fragattacks.tar.gz`），以及 5.8 补丁驱动支持的网卡（MT76x2u / ath9k_htc 等，详见 FRAGATTACKS.md）

> 宿主机内核与驱动**不需要**任何改动。不要安装 5.8 内核，也不要替换 mac80211 模块。

## 2. 准备旧版 FragAttacks 基础镜像

`fragattacks:1.0` 是旧工具遗留的 Ubuntu 20.04 根文件系统，内含 Linux 5.8.0-63 内核、fragattacks 补丁模块、编译好的 hostapd 与 `/root/fragattacks`。构建阶段会以它作为 `fragroot` 生成 VM 磁盘镜像。

```bash
# 方式 A：脚本自动查找 ../Fragattacks/docker_image/fragattacks.tar.gz
scripts/load_legacy_fragattacks.sh

# 方式 B：手动加载
docker load -i /path/to/fragattacks.tar.gz
docker image inspect fragattacks:1.0
```

加载后该镜像本身不会被直接运行，仅作为构建阶段来源；最终运行时镜像不包含这个 683MB 的镜像层，只包含压缩后的 qcow2（约 0.8-1.2 GB，取决于内容）。

## 3. 构建与启动

镜像构建只依赖两个基础镜像：`ubuntu:22.04` 与 legacy `fragattacks:1.0`。Node.js 20 与 Go 1.22 工具链在构建阶段以官方 tarball 形式下载，不依赖拉取 `node`/`golang` 大镜像。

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
3. `vm-builder`：以 `fragattacks:1.0` 为根文件系统注入 `/init` 与 `agent.py`，生成 6G ext4 根盘并压缩成 qcow2；
4. 运行时镜像：安装 `aircrack-ng`、`mdk4`、`hostapd`、`dnsmasq-base`、`iw`、`tcpdump`、`tshark`、`macchanger`、`qemu-system-x86` 等，拷贝二进制、内置字典与 VM 镜像。

等价的手动 `docker run`：

```bash
docker run -d --name wifi-test-tool --restart unless-stopped \
  --privileged --net=host \
  --device /dev/kvm \
  -v /dev/bus/usb:/dev/bus/usb \
  -v wifi-data:/data \
  -e WIFI_LISTEN=0.0.0.0:18080 \
  wifi-test-tool:1.0.0
```

访问：`http://<宿主机IP>:18080`

## 4. 从 Windows 部署

```powershell
cd C:\Onedrive\Workspace\addx\sdr\WIFI_tools\WiFi_Test_Tool
$env:WIFI_REMOTE_PASSWORD = "<password>"
python scripts\deploy_to_remote.py --host 192.168.100.247 --user emba `
  --remote-dir /home/emba/workspace/WIFI_Test_Tool `
  --frag-tar ..\Fragattacks\docker_image\fragattacks.tar.gz --up
```

- 脚本把当前工作区源码打包为 tar.gz（排除 `.git`、`node_modules`、`web/dist`、`deploy/vm` 等）上传并解压到远端目录；
- 若远端没有 `fragattacks:1.0` 且提供了 `--frag-tar`，会 SFTP 上传该 tar.gz 并 `docker load`；
- 执行 `docker compose build`、`up -d`，轮询 `http://127.0.0.1:18080/api/v1/health`；
- 密码仅从 `--password` 或 `WIFI_REMOTE_PASSWORD` 读取。

## 5. 验证清单

```bash
scripts/smoke.sh http://127.0.0.1:18080
```

真实硬件验证（在远端执行，使用 `wlx...` 网卡）：

```bash
# 1. 状态与人接口
curl -s http://127.0.0.1:18080/api/v1/system | python3 -m json.tool | head -80

# 2. 真实扫描（约 5-10 秒）
curl -s -X POST http://127.0.0.1:18080/api/v1/scan \
  -H 'Content-Type: application/json' -d '{"interface":"wlx30b49ec22c32"}' | python3 -m json.tool | head -60

# 3. 端口扫描（本机 18080 端口应开放）
curl -s -X POST http://127.0.0.1:18080/api/v1/portscan \
  -H 'Content-Type: application/json' -d '{"target":"127.0.0.1","preset":"custom","ports":"18080"}' 

# 4. 热点（SSID/密码自定）
curl -s -X POST http://127.0.0.1:18080/api/v1/ap/start \
  -H 'Content-Type: application/json' \
  -d '{"interface":"wlx30b49ec22c32","ssid":"WTT-Test","password":"12345678","band":"2.4","channel":6}'
curl -s http://127.0.0.1:18080/api/v1/ap
curl -s -X POST http://127.0.0.1:18080/api/v1/ap/stop

# 5. 钓鱼门户（开放热点 + 门户 http://192.168.12.1:80）
curl -s -X POST http://127.0.0.1:18080/api/v1/phishing/start \
  -H 'Content-Type: application/json' \
  -d '{"interface":"wlx30b49ec22c32","ssid":"Free_WiFi","band":"2.4","channel":6,"template":"wifi-auth"}'
curl -s http://192.168.12.1/ | head -5
curl -s -X POST -d 'password=test1234' http://192.168.12.1/submit | head -3
curl -s http://127.0.0.1:18080/api/v1/phishing
curl -s -X POST http://127.0.0.1:18080/api/v1/phishing/stop

# 6. FragAttacks VM
curl -s -X POST http://127.0.0.1:18080/api/v1/fragattacks/vm/start
curl -s http://127.0.0.1:18080/api/v1/fragattacks/status
curl -s http://127.0.0.1:18080/api/v1/fragattacks/interfaces
curl -s -X POST http://127.0.0.1:18080/api/v1/fragattacks/vm/stop
```

## 6. 端口与冲突

- `18080/tcp`：Web/API（`WIFI_LISTEN` 可改）
- `192.168.12.1:53/udp,tcp`：dnsmasq 热点 DNS（`bind-interfaces` + 指定 `listen-address`，不会占用 `127.0.0.53:53`，可与 systemd-resolved 共存）
- `192.168.12.1:67/udp`：dnsmasq DHCP
- `192.168.12.1:80/tcp`：钓鱼门户（仅热点运行时绑定；若宿主机已有服务占用 `0.0.0.0:80`，可设 `WIFI_PORTAL_PORT=8080` 并手动访问）
- 若宿主机 `8080` 已被其它服务占用，不要选择 8080 作为 `WIFI_LISTEN`。

## 7. 常见问题

| 现象 | 排查 |
| --- | --- |
| 页面显示后端离线 | `docker logs wifi-test-tool`；确认端口 18080 未被占用 |
| `/api/v1/system` 无线接口为空 | USB 网卡未被宿主机驱动识别（`lsusb`、`ip -br link`、`dmesg`）；确认 container 映射了 `/dev/bus/usb` 且 `--privileged` |
| 启动热点返回 409 “carries the default route” | 选中的是管理上行网卡；选择另一块无线网卡或勾选 force |
| 启动热点失败，日志 `nl80211`/`channel` | 驱动不支持 AP 模式或信道；尝试 2.4GHz 信道 1/6/11；查看响应中的 `log_tail` |
| DeAuth/抓包失败 `create monitor interface` | 驱动不支持新建 monitor VIF，或热点正占用同一 phy；先停止热点 |
| 钓鱼门户 409 port in use | 宿主机 80 端口已被占用；设置 `WIFI_PORTAL_PORT=8080` 或停用占用服务 |
| FragAttacks VM 显示 unavailable | 检查 compose 的 `devices: /dev/kvm`、`ls -l /dev/kvm`、镜像中 `/opt/fragattacks/fragattacks-vm.qcow2` 是否存在（构建时是否加载了 `fragattacks:1.0`） |
| VM 启动失败且 serial 显示 kernel panic | 查看 `/api/v1/fragattacks/status` 的 `serial_tail`；确认构建阶段使用了完整的 legacy 根文件系统 |
| VM 内无无线网卡 | 查看 `/api/v1/fragattacks/status` 的 `usb_devices` 与 `attached_usb`；确认网卡被 5.8 补丁驱动支持（见 FRAGATTACKS.md） |
| 停止 VM 后宿主机网卡消失 | `/sys/bus/usb/drivers/<driver>/bind` 写入失败（sysfs 只读）；确认容器 `privileged: true`，或手动 `echo <busid> > /sys/bus/usb/drivers/<driver>/bind` |
