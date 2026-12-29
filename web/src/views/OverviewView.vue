<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { store, refreshLive } from '../store.js'
import AppIcon from '../components/AppIcon.vue'

const data = ref(null)
const loading = ref(true)
const error = ref('')

const availableTools = computed(() => (data.value ? data.value.tools.filter((t) => t.available).length : 0))
const totalTools = computed(() => (data.value ? data.value.tools.length : 0))
const ap = computed(() => store.ap)
const phishing = computed(() => store.phishing)
const apHeadline = computed(() => {
  if (!ap.value.running) return L('未启动', 'Stopped')
  return (ap.value.config && ap.value.config.ssid) || L('运行中', 'Running')
})
const apDetail = computed(() => {
  if (!ap.value.running || !ap.value.config) return L('可在“热点管理”中启动', 'Start it from Hotspot')
  const c = ap.value.config
  return `${c.interface} · ${c.band} · ch ${c.channel}`
})
const phishingHeadline = computed(() => (phishing.value.running ? L('运行中', 'Running') : L('未启动', 'Stopped')))
const phishingDetail = computed(() => {
  if (!phishing.value.running) return L('可在“Wi-Fi 钓鱼测试”中启动', 'Start it from Phishing Test')
  return phishing.value.portal_url || L('门户已就绪', 'Portal ready')
})

const quickLinks = [
  { to: '/scan', icon: 'scan', zh: '扫描附近热点并评估认证/加密', en: 'Scan nearby APs and assess security' },
  { to: '/ap', icon: 'ap', zh: '启动 WPA2 测试热点', en: 'Start a WPA2 test hotspot' },
  { to: '/phishing', icon: 'phishing', zh: '启动 Evil Twin 钓鱼门户', en: 'Launch an evil-twin captive portal' },
  { to: '/crack', icon: 'crack', zh: '抓取握手包并离线破解', en: 'Capture a handshake and crack offline' },
  { to: '/dos', icon: 'dos', zh: 'mdk4 / aireplay DoS 测试', en: 'Run mdk4 / aireplay DoS tests' },
  { to: '/pcap', icon: 'pcap', zh: 'PCAP 流量与明文合规分析', en: 'Analyze PCAP traffic & cleartext' },
  { to: '/wids', icon: 'wids', zh: '无线入侵检测（Evil Twin / 泛洪）', en: 'Run WIDS (evil twin / floods)' },
  { to: '/compliance', icon: 'compliance', zh: 'WIFI_COMP 合规评估与证据导出', en: 'WIFI_COMP compliance & evidence export' },
  { to: '/jobs', icon: 'jobs', zh: '查看后台任务与运行日志', en: 'Inspect background jobs and logs' },
]

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [sys] = await Promise.all([api.system(), refreshLive()])
    data.value = sys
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
    <div v-if="error" class="error-panel mb">
      <strong>{{ L('加载系统状态失败', 'Failed to load system status') }}</strong>
      <p>{{ error }}</p>
      <button class="button secondary small" type="button" @click="load">{{ L('重试', 'Retry') }}</button>
    </div>

    <template v-if="loading && !data">
      <div class="card card-pad mb">
        <div class="skeleton skeleton-line tiny"></div>
        <div class="skeleton skeleton-value"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line short"></div>
        <div class="skeleton skeleton-line tiny"></div>
      </div>
      <div class="metric-grid">
        <div v-for="n in 4" :key="n" class="card metric">
          <div class="skeleton skeleton-line tiny"></div>
          <div class="skeleton skeleton-value"></div>
          <div class="skeleton skeleton-line short"></div>
        </div>
      </div>
      <div class="card card-pad">
        <div class="skeleton skeleton-line short"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
      </div>
    </template>

    <template v-else-if="data">
      <div class="card overview-visual mb">
        <div class="overview-copy">
          <p class="eyebrow">{{ L('Wi-Fi 安全测试套件', 'Wi-Fi Security Test Suite') }}</p>
          <h1>{{ L('一站式 Wi-Fi 安全测试工作台', 'One workbench for Wi-Fi security testing') }}</h1>
          <p>{{ L('无需在容器外逐条 docker exec：热点扫描与认证评估、热点管理、钓鱼测试、DeAuth、握手抓包与破解、明文检测、端口扫描、mdk4 DoS、PCAP 流量分析、WIDS 入侵检测与 WIFI_COMP_001~010 合规评估全部通过 Web 控制台完成。', 'No more docker exec wrappers: scanning/security assessment, hotspot management, phishing, deauth, handshake capture/cracking, plaintext detection, port scanning, mdk4 DoS, PCAP traffic analysis, WIDS and WIFI_COMP_001~010 compliance assessment are all driven from the web console.') }}</p>
          <div class="hero-actions">
            <router-link class="button primary" to="/scan">
              <AppIcon name="scan" :size="15" />{{ L('快速扫描', 'Quick scan') }}
            </router-link>
            <router-link class="button secondary" to="/ap">
              <AppIcon name="ap" :size="15" />{{ L('启动热点', 'Start hotspot') }}
            </router-link>
            <router-link class="button secondary" to="/compliance">
              <AppIcon name="plus" :size="15" />{{ L('新建评估', 'New assessment') }}
            </router-link>
            <button class="button secondary" type="button" :disabled="loading" @click="load">
              <AppIcon name="refresh" :size="15" />{{ loading ? L('刷新中', 'Refreshing') : L('刷新状态', 'Refresh') }}
            </button>
          </div>
          <div class="hero-status">
            <span class="hero-status-item">
              <AppIcon name="wifi" :size="14" />
              <span><strong>{{ data.interfaces.length }}</strong> {{ L('块无线网卡', 'adapters') }}</span>
            </span>
            <span class="hero-status-item">
              <span>{{ L('推荐', 'Recommended') }}</span>
              <strong class="mono">{{ data.recommended_interface || '—' }}</strong>
            </span>
            <span class="hero-status-item">
              <AppIcon name="ap" :size="14" />
              <span>{{ L('热点', 'Hotspot') }}</span>
              <strong>{{ apHeadline }}</strong>
            </span>
            <span class="hero-status-item">
              <AppIcon name="phishing" :size="14" />
              <span>{{ L('钓鱼', 'Phishing') }}</span>
              <strong>{{ phishingHeadline }}</strong>
            </span>
            <span class="hero-status-item">
              <AppIcon name="jobs" :size="14" />
              <span><strong>{{ store.runningJobs.length }}</strong> {{ L('个任务运行中', 'running jobs') }}</span>
            </span>
          </div>
          <div class="hero-badges">
            <span class="badge info">v{{ data.version }}</span>
            <span class="badge success">Go + Vue</span>
            <span class="badge">{{ L('无状态 · 无数据库', 'Stateless · No DB') }}</span>
            <span class="badge">{{ L('通用 Wi-Fi 安全验证', 'General Wi-Fi security testing') }}</span>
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
        <router-link class="card metric metric-link accent-info" to="/system">
          <span class="metric-icon"><AppIcon name="wifi" :size="16" /></span>
          <p class="metric-label">{{ L('无线网卡', 'Wireless interfaces') }}</p>
          <span class="metric-value">{{ data.interfaces.length }}</span>
          <small>{{ data.recommended_interface ? L('推荐：', 'Recommended: ') + data.recommended_interface : L('未检测到可用无线网卡', 'No wireless adapter detected') }}</small>
        </router-link>
        <router-link class="card metric metric-link accent-success" to="/system">
          <span class="metric-icon"><AppIcon name="terminal" :size="16" /></span>
          <p class="metric-label">{{ L('工具链可用', 'Tools available') }}</p>
          <span class="metric-value">{{ availableTools }}/{{ totalTools }}</span>
          <small>{{ L('aircrack / mdk4 / hostapd / tshark / iw', 'aircrack / mdk4 / hostapd / tshark / iw') }}</small>
        </router-link>
        <router-link class="card metric metric-link" :class="ap.running ? 'accent-warning' : 'accent-neutral'" to="/ap">
          <span class="metric-icon"><AppIcon name="ap" :size="16" /></span>
          <p class="metric-label">{{ L('热点状态', 'Hotspot state') }}</p>
          <span class="metric-value">{{ apHeadline }}</span>
          <small>{{ apDetail }}</small>
        </router-link>
        <router-link class="card metric metric-link" :class="phishing.running ? 'accent-danger' : 'accent-neutral'" to="/phishing">
          <span class="metric-icon"><AppIcon name="phishing" :size="16" /></span>
          <p class="metric-label">{{ L('钓鱼门户', 'Phishing portal') }}</p>
          <span class="metric-value">{{ phishingHeadline }}</span>
          <small>{{ phishingDetail }}</small>
        </router-link>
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
                    <span class="table-primary mono iface-name">{{ it.name }}</span>
                    <span class="table-secondary">{{ it.mac }}</span>
                  </td>
                  <td>
                    <span class="table-primary">{{ it.driver || '—' }}</span>
                    <span class="table-secondary">{{ it.usb ? `${it.usb.vid}:${it.usb.pid} ${it.usb.product || ''}` : it.type }}</span>
                  </td>
                  <td>
                    <span class="badge" :class="it.state === 'up' ? 'success' : 'neutral'">{{ it.state || 'unknown' }}</span>
                    <span v-if="it.is_uplink" class="badge info ml">{{ L('上行', 'uplink') }}</span>
                  </td>
                  <td>{{ it.channel ? `${it.channel} (${it.freq_mhz} MHz)` : '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="state-panel bare">
            <div>
              <div class="state-symbol"><AppIcon name="alert" :size="20" /></div>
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
              <span class="row gap-sm">
                <AppIcon :name="link.icon" :size="15" />
                <span>{{ L(link.zh, link.en) }}</span>
              </span>
              <AppIcon class="quick-arrow" name="chevron-right" :size="15" />
            </router-link>
          </div>
        </div>
      </div>

      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('工具链状态', 'Toolchain status') }}</h2>
            <p>{{ L('后端直接调用容器内工具，单进程提供控制台与 API', 'The backend invokes in-container tools directly from a single process') }}</p>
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
        <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
        <div>
          <strong>{{ L('仅限授权测试', 'Authorized testing only') }}</strong>
          <p>{{ L('本工具会主动发送 DeAuth、泛洪与钓鱼门户页面，仅可在你拥有或已获得书面授权的无线网络与设备上使用。', 'This tool transmits deauth and flood frames and hosts phishing portals. Use it only on wireless networks and devices you own or are explicitly authorized to test.') }}</p>
        </div>
      </div>
    </template>
  </section>
</template>
