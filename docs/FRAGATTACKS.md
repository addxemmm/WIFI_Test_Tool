# FragAttacks 隔离验证环境

## 1. 旧方案的问题

原工具要求：

1. 宿主机 Ubuntu 20.04 + 手动切换到 5.8.0-63 内核；
2. 编译并替换宿主机 mac80211/cfg80211 与无线网卡驱动为 `fragattacks-drivers58`；
3. 在特权容器内直接加载这些内核模块（模块加载作用于宿主机内核）；
4. 依赖外部 `docker exec` 驱动 `fragattack.py`。

Docker 容器与宿主机共享内核，**无法在“不修改宿主机内核”的前提下加载自定义内核模块**。因此“在容器里直接跑补丁驱动”不可行。

## 2. 新方案：容器内 QEMU/KVM 虚拟机

把旧版 FragAttacks 环境（Ubuntu 20.04 根文件系统 + Linux 5.8.0-63 通用内核 + `fragattacks-drivers58` 补丁模块 + 编译好的 hostapd + `/root/fragattacks`）整体放入容器内的 QEMU 虚拟机：

- 构建阶段（`deploy/docker/Dockerfile` 的 `vm-builder`）：
  - `FROM fragattacks:1.0 AS fragroot` 拷贝完整根文件系统；
  - 注入最小 init 脚本 `/init`（legacy 根文件系统是容器镜像，没有 systemd 和 iproute2）与 `/opt/fragagent/agent.py`；`/init` 负责挂载 `/proc`、`/sys`、`/dev`，用 net-tools（`ifconfig`/`route`）配置 QEMU user-mode 网络，预加载 5.8 补丁无线驱动并循环拉起 agent，启动过程打印 `[frag-init]` 日志到串口；
  - 从 `linux-firmware` 复制 `mediatek/mt7662*.bin`（MT76x2u 固件）到根文件系统（ath9k_htc 固件 legacy 镜像已自带）；
  - `mkfs.ext4 -d` 生成 6G 根盘并 `qemu-img convert -c` 压缩为 qcow2；
  - 拷贝 `/boot/vmlinuz-5.8.0-63-generic` 与 `initrd.img-5.8.0-63-generic`。
- 运行时（`internal/fragattacks/vm.go`）：
  - 启动 `qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1024 -kernel vmlinuz -initrd initrd -append "root=/dev/vda rw console=ttyS0 net.ifnames=0 init=/init" -drive file=qcow2,if=virtio,snapshot=on -netdev user,hostfwd=tcp:127.0.0.1:19090-:9000 -device virtio-net-pci ...`；
  - 启动前把选中的 USB 无线网卡接口从宿主机驱动解绑（写 `/sys/bus/usb/drivers/<driver>/unbind`，只解绑不替换驱动），以 `-device qemu-xhci -device usb-host,vendorid=...` 直通给 VM；
  - 轮询 `http://127.0.0.1:19090/health`（QEMU 转发到 guest 9000 端口的 `agent.py`）等待就绪；
  - 停止/异常退出时终止 QEMU，并写 `bind` 把 USB 接口交还宿主机驱动；
  - `snapshot=on` 使每次启动的根盘变更在退出时丢弃，保持无状态。

宿主机保持原有 Ubuntu 24.04 内核与驱动；容器内除 QEMU 进程与临时 USB 解绑/恢复外，不加载任何内核模块。

## 3. VM 内 Agent

`deploy/docker/fragagent/agent.py`（Python 3.8 标准库）监听 `0.0.0.0:9000`：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/health` | `{ok,kernel,version,fragattack}` |
| GET | `/interfaces` | 枚举 `/sys/class/net/*/wireless`：`{name,mac,driver}` |
| POST | `/run` | `{interface, mode:"ap"|"sta", command, ssid?, psk?, timeout_sec}` → `{id}` |
| GET | `/jobs/{id}?offset=N` | `{status,exit_code,error,offset,chunk}` |
| POST | `/jobs/{id}/stop` | 杀掉进程组 |

实际命令：

- AP 模式（测试客户端设备）：`python3 fragattack.py <iface> --ap <command>`
  - fragattack 启动 hostapd 热点：默认 `testnetwork` / `abcdefgh`（旧版研究脚本内置），日志出现 `AP-ENABLED` 后等待被测客户端连接。
- STA 模式（测试 AP/热点）：先写 `/root/fragattacks/research/client.conf`（`ctrl_interface=wpaspy_ctrl`、`sae_pwe=2`、`network={ssid,psk}`），然后 `python3 fragattack.py <iface> <command>`。

命令校验：接口名 `[A-Za-z0-9_.-]{1,15}` 且必须在 VM 内无线接口列表中存在；首 token `[A-Za-z][A-Za-z0-9_-]*`，其余 token `[A-Za-z0-9_,.\-]+`，最多 20 个 token；不经过 shell。

## 4. CVE 与命令对照

| CVE | 名称 | 命令 | 建议模式 |
| --- | --- | --- | --- |
| CVE-2020-24588 | A-MSDU 聚合攻击 | `amsdu-inject` | AP / STA |
| CVE-2020-24587 | 混合密钥攻击 | `ping I,F,BE,AE --pn-per-qos` | AP（测试客户端） |
| CVE-2020-24586 | 分片缓存攻击 | `ping I,E,R,AE --full-recon` | AP / STA |
| CVE-2020-26146 | 非连续 PN 攻击 | `ping I,E,E --inc-pn 2` | AP / STA |
| CVE-2020-26147 | 混合明文/加密攻击 | `ping I,E,P` | AP / STA |
| CVE-2022-26140 | 混合明文/加密攻击（Beacon） | `ping I,P` | AP / STA |
| CVE-2020-26143 | 混合明文/加密攻击 | `ping I,P,P` | AP / STA |
| CVE-2020-26145 | 广播分片攻击 | `ping I,D,P --bcast-ra` | AP（主要测试客户端） |
| CVE-2020-26144 | A-MSDU EAPOL 攻击 | `eapol-amsdu I,P` | AP / STA |

判定标准（`ParseVerdict`）：

| 日志特征 | 判定 | code |
| --- | --- | --- |
| `TEST COMPLETED SUCCESSFULLY` | 设备存在漏洞（测试不通过） | `vulnerable` |
| `Test timed out! Retry to be sure...` | 未发现漏洞（测试通过） | `not_vulnerable` |
| `AP-ENABLED` | 测试热点就绪，等待客户端连接 | `ap_ready` |
| `You are not running patched drivers` | 驱动检测告警（结果可能不准确） | `environment_warning` |

## 5. 网卡兼容性（重要）

VM 内核是固定的 Linux 5.8.0-63 + fragattacks 补丁，能驱动的 USB 网卡取决于 5.8 内建/补丁驱动：

- **已验证可用（旧环境）**：MT76x2u（USB ID `2c4e:0103`，日志 `Using interface monwl... (mt76x2u)`）、ath9k_htc（镜像自带固件）。
- **宿主机现有 TP-Link Archer T9UH（`2357:0106`，RTL8814AU）**：mainline `rtw88_8814au` 从 Linux 5.13 左右才加入，5.8 补丁内核不包含该驱动。VM 可以正常启动、agent 可用，但该网卡直通后 VM 内不会出现 `wl*` 接口。要执行真实 FragAttacks 验证，请使用旧环境验证过的 MT76x2u（`2c4e:0103`）或 ath9k_htc 网卡；T9UH 继续用于宿主机侧的热点/扫描/DeAuth/抓包测试。
- 可通过 `WIFI_FRAG_USB_IDS=2c4e:0103` 显式指定直通设备；`WIFI_FRAG_USB_IDS=none` 可禁止直通（仅验证 VM 启动）。
- 启动 VM 时如果日志出现 `usb-host` 相关错误，通常是 USB 设备被占用或 sysfs 只读导致解绑失败，`/api/v1/fragattacks/status` 的 `error` 会包含原因。

## 6. 手动调试 VM

```bash
# 查看 VM 状态与串口日志尾部
curl -s http://127.0.0.1:18080/api/v1/fragattacks/status | python3 -m json.tool

# 容器内手动启动 QEMU（调试用）
docker exec -it wifi-test-tool bash
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1024 \
  -kernel /opt/fragattacks/vmlinuz -initrd /opt/fragattacks/initrd.img \
  -append "root=/dev/vda rw console=ttyS0 net.ifnames=0 init=/init" \
  -drive file=/opt/fragattacks/fragattacks-vm.qcow2,if=virtio,format=qcow2,snapshot=on \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:19090-:9000 -device virtio-net-pci,netdev=n0 \
  -display none -serial stdio
```
