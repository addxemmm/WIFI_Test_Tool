<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'

const data = ref(null)
const loading = ref(true)
const error = ref('')

const availableTools = computed(() => (data.value ? data.value.tools.filter((t) => t.available).length : 0))
const totalTools = computed(() => (data.value ? data.value.tools.length : 0))
const ap = computed(() => (data.value ? data.value.ap : null))
const frag = computed(() => (data.value ? data.value.fragattacks : null))

const quickLinks = [
  { to: '/scan', zh: '扫描附近热点并评估认证/加密', en: 'Scan nearby APs and assess security' },
  { to: '/ap', zh: '启动 WPA2 测试热点', en: 'Start a WPA2 test hotspot' },
  { to: '/phishing', zh: '启动 Evil Twin 钓鱼门户', en: 'Launch an evil-twin captive portal' },
  { to: '/crack', zh: '抓取握手包并离线破解', en: 'Capture a handshake and crack offline' },
  { to: '/dos', zh: 'mdk4 / aireplay DoS 测试', en: 'Run mdk4 / aireplay DoS tests' },
  { to: '/fragattacks', zh: 'FragAttacks CVE 漏洞验证', en: 'Verify FragAttacks CVEs' },
]

function fragStateLabel(st) {
  if (!st) return '—'
  if (st.state === 'running') return L('运行中', 'Running')
  if (st.state === 'starting') return L('启动中', 'Starting')
  if (st.state === 'error') return L('异常', 'Error')
  if (st.state === 'unavailable') return L('不可用', 'Unavailable')
  return L('已停止', 'Stopped')
}

function fragClass(st) {
  if (!st) return 'neutral'
  if (st.state === 'running') return 'success'
  if (st.state === 'error') return 'danger'
  if (st.state === 'starting') return 'info'
  if (st.state === 'unavailable') return 'warning'
  return 'neutral'
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    data.value = await api.system()
  } catch (err) {
    error.value = err.message || String(err)
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">Wi-Fi Security Test Suite</p>
        <h1>{{ L('无线测试与安全验证平台', 'Wi-Fi Testing & Security Lab') }}</h1>
        <p>{{ L('一体化容器内的前置扫描、热点、脆弱性验证与 DoS 测试平台；Go 后端直连系统工具，Vue 控制台无状态运行。', 'A single-container platform for scanning, hotspot management, vulnerability validation and DoS tests. Go drives the system tools directly; the Vue console is stateless.') }}</p>
      </div>
      <div class="page-actions">
        <router-link class="button secondary" to="/jobs">{{ L('任务中心', 'Jobs') }}</router-link>
        <button class="button primary" type="button" :disabled="loading" @click="load">{{ loading ? L('刷新中…', 'Refreshing…') : L('刷新状态', 'Refresh') }}</button>
      </div>
    </header>

    <div v-if="error" class="error-panel mb">
      <strong>{{ L('加载系统状态失败', 'Failed to load system status') }}</strong>
      <p>{{ error }}</p>
      <button class="button secondary small" type="button" @click="load">{{ L('重试', 'Retry') }}</button>
    </div>

    <div v-if="loading && !data" class="card card-pad">
      <div class="state-panel">
        <div>
          <div class="state-symbol">…</div>
          <h3>{{ L('正在读取运行环境', 'Loading runtime information') }}</h3>
          <p>{{ L('探测无线网卡、工具链与 FragAttacks 虚拟机状态…', 'Probing wireless adapters, tools and the FragAttacks VM…') }}</p>
        </div>
      </div>
    </div>

    <template v-if="data">
      <div class="card overview-visual">
        <div class="overview-copy">
          <span class="badge success">{{ L('容器内一体化运行', 'All-in-one container') }}</span>
          <h1>{{ L('一站式 Wi-Fi 安全测试工作台', 'One workbench for Wi-Fi security testing') }}</h1>
          <p>{{ L('无需在容器外逐条 docker exec：扫描、热点、钓鱼、DeAuth、握手抓包与破解、明文检测、端口扫描、DoS 以及 FragAttacks 漏洞验证全部通过 Web 控制台完成。', 'No more docker exec wrappers: scanning, hotspot, phishing, deauth, handshake capture and cracking, plaintext detection, port scan, DoS and FragAttacks verification are all driven from the web console.') }}</p>
          <div class="hero-badges">
            <span class="badge info">v{{ data.version }}</span>
            <span class="badge success">Go + Vue</span>
            <span class="badge">{{ L('无状态 · 无数据库', 'Stateless · No DB') }}</span>
            <span class="badge">{{ L('宿主机内核无需改动', 'No host kernel changes') }}</span>
          </div>
        </div>
        <svg class="hero-art" viewBox="0 0 360 260" role="img" :aria-label="L('无线安全检测示意图', 'Wireless security illustration')">
          <path class="wave" d="M90 110a130 130 0 0 1 180 0" />
          <path class="wave" d="M120 142a88 88 0 0 1 120 0" opacity=".7" />
          <path class="wave" d="M150 172a46 46 0 0 1 60 0" opacity=".5" />
          <path class="shield" d="M180 70l62 22v48c0 42-28 68-62 78-34-10-62-36-62-78V92z" />
          <path class="check" d="M154 148l18 18 36-42" />
          <circle cx="180" cy="128" r="6" fill="currentColor" opacity=".25" />
        </svg>
      </div>

      <div class="metric-grid">
        <div class="card metric">
          <p class="metric-label">{{ L('无线网卡', 'Wireless interfaces') }}</p>
          <span class="metric-value">{{ data.interfaces.length }}</span>
          <small>{{ data.recommended_interface ? L('推荐：', 'Recommended: ') + data.recommended_interface : L('未检测到可用无线网卡', 'No wireless adapter detected') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('工具链可用', 'Tools available') }}</p>
          <span class="metric-value">{{ availableTools }}/{{ totalTools }}</span>
          <small>{{ L('aircrack / mdk4 / hostapd / tshark / QEMU', 'aircrack / mdk4 / hostapd / tshark / QEMU') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('热点状态', 'Hotspot state') }}</p>
          <span class="metric-value">{{ ap && ap.running ? ap.config.ssid : L('未启动', 'Stopped') }}</span>
          <small>{{ ap && ap.running ? `${ap.config.interface} · ${ap.config.band} · ch ${ap.config.channel}` : L('可在“热点管理”中启动', 'Start it from Hotspot') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">FragAttacks VM</p>
          <span class="metric-value">{{ fragStateLabel(frag) }}</span>
          <small>{{ frag && frag.kernel ? 'Linux ' + frag.kernel : (frag && frag.reason ? frag.reason : L('QEMU 隔离内核 5.8 + 补丁驱动', 'QEMU-isolated kernel 5.8 + patched drivers')) }}</small>
        </div>
      </div>

      <div class="grid two mb">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('无线网卡', 'Wireless adapters') }}</h2>
              <p>{{ L('来自 /sys 与 iw dev 的实时探测结果', 'Live view from /sys and iw dev') }}</p>
            </div>
            <span class="badge" :class="data.interfaces.length ? 'success' : 'warning'">{{ data.interfaces.length }} {{ L('个接口', 'ifaces') }}</span>
          </div>
          <div v-if="data.interfaces.length" class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{{ L('接口', 'Interface') }}</th>
                  <th>{{ L('驱动 / USB', 'Driver / USB') }}</th>
                  <th>{{ L('状态', 'State') }}</th>
                  <th>{{ L('信道', 'Channel') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="it in data.interfaces" :key="it.name">
                  <td>
                    <span class="table-primary mono">{{ it.name }}</span>
                    <span class="table-secondary">{{ it.mac }}</span>
                  </td>
                  <td>
                    <span class="table-primary">{{ it.driver || '—' }}</span>
                    <span class="table-secondary">{{ it.usb ? `${it.usb.vid}:${it.usb.pid} ${it.usb.product || ''}` : it.type }}</span>
                  </td>
                  <td>
                    <span class="badge" :class="it.state === 'up' ? 'success' : 'neutral'">{{ it.state || 'unknown' }}</span>
                    <span v-if="it.is_uplink" class="badge info" style="margin-left: 6px">{{ L('上行', 'uplink') }}</span>
                  </td>
                  <td>{{ it.channel ? `${it.channel} (${it.freq_mhz} MHz)` : '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="state-panel">
            <div>
              <div class="state-symbol">!</div>
              <h3>{{ L('未发现无线网卡', 'No wireless adapter found') }}</h3>
              <p>{{ L('请确认 USB 无线网卡已接入并通过 --privileged -v /dev/bus/usb 映射进容器，且宿主机已加载对应驱动。', 'Check that the USB Wi-Fi adapter is attached and mapped into the container (--privileged -v /dev/bus/usb) with a host driver loaded.') }}</p>
            </div>
          </div>
        </div>

        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('快速入口', 'Quick actions') }}</h2>
              <p>{{ L('常用测试流程', 'Common test workflows') }}</p>
            </div>
          </div>
          <div class="quick-links">
            <router-link v-for="link in quickLinks" :key="link.to" class="quick-link" :to="link.to">
              <span>{{ L(link.zh, link.en) }}</span>
            </router-link>
          </div>
        </div>
      </div>

      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('工具链状态', 'Toolchain status') }}</h2>
            <p>{{ L('后端直接调用容器内的工具，不再依赖外部 docker exec', 'The backend invokes in-container tools directly; no external docker exec needed') }}</p>
          </div>
          <router-link class="button secondary small" to="/system">{{ L('详细信息', 'Details') }}</router-link>
        </div>
        <div class="tool-grid">
          <div v-for="tool in data.tools" :key="tool.name" class="tool-card" :class="{ ok: tool.available }">
            <span class="dot"></span>
            <div class="grow">
              <strong>{{ tool.name }}</strong>
              <small>{{ tool.available ? ('v' + (tool.version || '?')) : L('未安装', 'missing') }}</small>
            </div>
          </div>
        </div>
      </div>

      <div class="notice warning">
        <span class="notice-mark">!</span>
        <div>
          <strong>{{ L('仅限授权测试', 'Authorized testing only') }}</strong>
          <p>{{ L('本工具会主动发送 DeAuth、泛洪、钓鱼门户与 FragAttacks 测试帧，仅可在你拥有或已获得书面授权的无线网络与设备上使用。', 'This tool transmits deauth, flood, phishing portal and FragAttacks frames. Use it only on wireless networks and devices you own or are explicitly authorized to test.') }}</p>
        </div>
      </div>
    </template>
  </section>
</template>
