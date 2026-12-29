<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import { store, copyText, exportCsv, exportJson, setLastScan } from '../store.js'
import { useFocusTrap } from '../focusTrap.js'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import SignalBars from '../components/SignalBars.vue'
import AppIcon from '../components/AppIcon.vue'

const router = useRouter()
const interfaces = ref([])
const iface = ref('')
const scanning = ref(false)
const error = ref('')
const selected = ref(null)
const panelRef = ref(null)
const query = ref('')
const chip = ref('all')
const sortKey = ref('signal')
const sortDir = ref('desc')

const result = computed(() => {
  const s = store.lastScan
  if (!s) return null
  return {
    interface: s.iface,
    networks: s.networks,
    findings: s.findings,
    scanned_at: s.scannedAt,
    duration_ms: s.durationMs,
    summary: s.summary,
  }
})

const stats = computed(() => {
  const s = store.lastScan && store.lastScan.summary
  return s || { total: 0, open: 0, weak: 0, warn: 0, pass: 0, wps: 0, wpa3: 0 }
})

function countBand(prefix) {
  const nets = (store.lastScan && store.lastScan.networks) || []
  return nets.filter((n) => (n.band || '').startsWith(prefix)).length
}

const chips = computed(() => [
  { id: 'all', label: L('全部', 'All'), count: stats.value.total },
  { id: 'fail', label: L('不通过', 'Fail'), count: stats.value.weak },
  { id: 'warn', label: L('警告', 'Warn'), count: stats.value.warn },
  { id: 'pass', label: L('通过', 'Pass'), count: stats.value.pass },
  { id: 'open', label: L('开放', 'Open'), count: stats.value.open },
  { id: 'wps', label: 'WPS', count: stats.value.wps },
  { id: '2.4g', label: '2.4G', count: countBand('2.4') },
  { id: '5g', label: '5G', count: countBand('5') },
])

function matchesChip(net, id) {
  const level = (net.security && net.security.level) || ''
  const protocol = (net.security && net.security.protocol) || ''
  const band = net.band || ''
  if (id === 'all') return true
  if (id === 'fail' || id === 'warn' || id === 'pass') return level === id
  if (id === 'open') return protocol === 'Open'
  if (id === 'wps') return Boolean(net.wps)
  if (id === '2.4g') return band.startsWith('2.4')
  if (id === '5g') return band.startsWith('5')
  return true
}

const levelRank = { fail: 3, warn: 2, pass: 1 }

const filtered = computed(() => {
  const nets = (store.lastScan && store.lastScan.networks) || []
  const q = query.value.trim().toLowerCase()
  const list = nets.filter((n) => {
    if (!matchesChip(n, chip.value)) return false
    if (!q) return true
    const protocol = (n.security && n.security.protocol) || ''
    return (
      (n.ssid || '').toLowerCase().includes(q) ||
      (n.bssid || '').toLowerCase().includes(q) ||
      protocol.toLowerCase().includes(q)
    )
  })
  const dir = sortDir.value === 'asc' ? 1 : -1
  const key = sortKey.value
  const valueOf = (n) => {
    switch (key) {
      case 'signal': return !n.signal_dbm ? -999 : n.signal_dbm
      case 'ssid': return (n.ssid || '').toLowerCase()
      case 'bssid': return n.bssid || ''
      case 'channel': return n.channel || 0
      case 'security': return ((n.security && n.security.protocol) || '').toLowerCase()
      case 'level': return levelRank[(n.security && n.security.level) || ''] || 0
      default: return 0
    }
  }
  return [...list].sort((a, b) => {
    const av = valueOf(a)
    const bv = valueOf(b)
    if (typeof av === 'string' || typeof bv === 'string') return String(av).localeCompare(String(bv)) * dir
    return (av - bv) * dir
  })
})

function sortBy(key) {
  if (sortKey.value === key) {
    sortDir.value = sortDir.value === 'asc' ? 'desc' : 'asc'
    return
  }
  sortKey.value = key
  sortDir.value = key === 'signal' || key === 'level' ? 'desc' : 'asc'
}

function ariaSort(key) {
  if (sortKey.value !== key) return 'none'
  return sortDir.value === 'asc' ? 'ascending' : 'descending'
}

function sortIcon(key) {
  return sortDir.value === 'asc' ? 'chevron-up' : 'chevron-down'
}

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    if (!iface.value) {
      iface.value = (store.lastScan && store.lastScan.iface) || res.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

async function scan() {
  if (!iface.value) {
    error.value = L('请先选择无线网卡', 'Select a wireless interface first')
    return
  }
  scanning.value = true
  error.value = ''
  selected.value = null
  try {
    const res = await api.scan(iface.value)
    setLastScan(res, iface.value)
    toast(L(`扫描完成，发现 ${(res.networks || []).length} 个热点`, `Scan complete: ${(res.networks || []).length} networks`))
  } catch (err) {
    error.value = err.message || String(err)
  } finally {
    scanning.value = false
  }
}

function levelLabel(level) {
  if (level === 'pass') return L('通过', 'Pass')
  if (level === 'warn') return L('警告', 'Warn')
  if (level === 'fail') return L('不通过', 'Fail')
  return level || ''
}
function levelClass(level) {
  if (level === 'pass') return 'success'
  if (level === 'warn') return 'warning'
  if (level === 'fail') return 'danger'
  return 'neutral'
}
function severityLabel(sev) {
  return ({ critical: L('严重', 'Critical'), high: L('高危', 'High'), medium: L('中危', 'Medium'), low: L('低危', 'Low'), info: L('提示', 'Info') })[sev] || sev
}
function sevClass(sev) {
  if (sev === 'critical' || sev === 'high') return 'danger'
  if (sev === 'medium') return 'warning'
  if (sev === 'low' || sev === 'info') return 'info'
  return 'neutral'
}

function dateStamp() {
  return new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')
}

function exportScanCsv() {
  if (!store.lastScan) return
  const headers = ['ssid', 'bssid', 'channel', 'band', 'freq_mhz', 'signal_dbm', 'signal_percent', 'protocol', 'security_level', 'wps', 'generation']
  const rows = filtered.value.map((n) => [
    n.hidden ? '' : n.ssid,
    n.bssid,
    n.channel,
    n.band,
    n.freq_mhz,
    n.signal_dbm,
    n.signal_percent,
    (n.security && n.security.protocol) || '',
    (n.security && n.security.level) || '',
    n.wps ? 'yes' : 'no',
    n.generation || '',
  ])
  exportCsv(`scan-${store.lastScan.iface || 'wifi'}-${dateStamp()}.csv`, headers, rows)
  toast(L(`已导出 ${rows.length} 条记录`, `Exported ${rows.length} rows`), 'info')
}

function exportScanJson() {
  if (!store.lastScan) return
  exportJson(`scan-${store.lastScan.iface || 'wifi'}-${dateStamp()}.json`, {
    interface: store.lastScan.iface,
    scanned_at: store.lastScan.scannedAt,
    duration_ms: store.lastScan.durationMs,
    summary: store.lastScan.summary,
    networks: store.lastScan.networks,
    findings: store.lastScan.findings,
  })
  toast(L('已导出 JSON', 'Exported JSON'), 'info')
}

function q(net) {
  return {
    iface: iface.value || (store.lastScan && store.lastScan.iface) || undefined,
    bssid: net.bssid || undefined,
    ssid: net.ssid || undefined,
    channel: net.channel ? String(net.channel) : undefined,
  }
}
function openDeauth(net) {
  router.push({ path: '/deauth', query: q(net) })
}
function openCrack(net) {
  router.push({ path: '/crack', query: q(net) })
}
function openPhishing(net) {
  const bandText = net.band || ''
  const band = bandText.startsWith('5') ? '5' : bandText.startsWith('2.4') ? '2.4' : undefined
  const query = { ...q(net), band }
  delete query.bssid
  router.push({ path: '/phishing', query })
}
function openDos(net) {
  router.push({ path: '/dos', query: q(net) })
}
function openWids(net) {
  router.push({
    path: '/wids',
    query: {
      iface: iface.value || (store.lastScan && store.lastScan.iface) || undefined,
      channel: net.channel ? String(net.channel) : undefined,
    },
  })
}
function openCompliance(net) {
  router.push({
    path: '/compliance',
    query: {
      case: 'WIFI_COMP_001',
      bssid: net.bssid || undefined,
      iface: iface.value || (store.lastScan && store.lastScan.iface) || undefined,
    },
  })
}

function copyBssid(bssid) {
  copyText(bssid, L('已复制 BSSID', 'BSSID copied'))
}

const channelStats = computed(() => {
  const nets = (store.lastScan && store.lastScan.networks) || []
  const ch24 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
  const build = (band, channels) => channels.map((ch) => {
    let count = 0
    let peak = -999
    for (const n of nets) {
      if (Number(n.channel) !== ch) continue
      const is5 = (n.band || '').startsWith('5')
      if (band === '24' && is5) continue
      if (band === '5' && !is5) continue
      count++
      const s = !n.signal_dbm ? -999 : n.signal_dbm
      if (s > peak) peak = s
    }
    return { ch, count, peak }
  })
  const fiveSet = new Set()
  for (const n of nets) {
    if ((n.band || '').startsWith('5') && n.channel) fiveSet.add(Number(n.channel))
  }
  const ch5 = [...fiveSet].sort((a, b) => a - b)
  const list24 = build('24', ch24)
  const list5 = build('5', ch5)
  return {
    list24,
    list5,
    max24: Math.max(1, ...list24.map((x) => x.count)),
    max5: Math.max(1, ...list5.map((x) => x.count)),
    has5: ch5.length > 0,
  }
})

function barHeight(item, max) {
  return item.count ? Math.max(8, Math.round((item.count / max) * 58)) : 2
}

function barClass(item) {
  if (!item.count) return 'bar-zero'
  if (item.peak <= -80) return 'bar-weak'
  if (item.peak <= -67) return 'bar-mid'
  return 'bar-strong'
}

const drawerOpen = computed(() => Boolean(selected.value))
useFocusTrap(drawerOpen, panelRef)

function onKeydown(e) {
  if (e.key === 'Escape' && selected.value) selected.value = null
}

onMounted(() => {
  loadInterfaces()
  document.addEventListener('keydown', onKeydown)
})
onUnmounted(() => {
  document.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('扫描与认证检测', 'Scan &amp; Authentication Check') }}</p>
        <h1>{{ L('热点扫描与认证检测', 'WLAN Scan &amp; Security') }}</h1>
        <p>{{ L('通过 iw 主动扫描 2.4/5/6 GHz 热点，解析 RSN/WPA 信息元素并自动评估认证与加密强度（WPA2 及以上为通过）。', 'Actively scan 2.4/5/6 GHz networks with iw, parse RSN/WPA information elements and assess authentication and encryption strength (WPA2 or better passes).') }}</p>
      </div>
    </header>

    <div class="card card-pad mb">
      <div class="scan-controls">
        <label class="field">
          <span>{{ L('无线网卡', 'Wireless interface') }}</span>
          <InterfaceSelect v-model="iface" :interfaces="interfaces" />
          <small>{{ L('接口必须处于 managed 模式且未被热点占用', 'The interface must be in managed mode and not used by a hotspot') }}</small>
        </label>
        <div class="field cta-field">
          <span>&nbsp;</span>
          <div class="row">
            <button class="button primary" type="button" :disabled="scanning || !iface" @click="scan">
              <AppIcon :name="scanning ? 'spinner' : 'scan'" :size="15" />
              {{ scanning ? L('扫描中（约 5-10 秒）', 'Scanning (5-10s)') : L('开始扫描', 'Start scan') }}
            </button>
            <button class="button secondary" type="button" :disabled="scanning" @click="loadInterfaces">
              <AppIcon name="refresh" :size="15" />{{ L('刷新网卡', 'Refresh') }}
            </button>
          </div>
        </div>
      </div>
      <div v-if="error" class="error-panel mt">
        <strong>{{ L('扫描失败', 'Scan failed') }}</strong>
        <p>{{ error }}</p>
      </div>
    </div>

    <template v-if="result">
      <div class="metric-grid five compact">
        <div class="card metric">
          <p class="metric-label">{{ L('发现热点', 'Networks') }}</p>
          <span class="metric-value">{{ stats.total }}</span>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('开放网络', 'Open') }}</p>
          <span class="metric-value" :class="{ 'danger-text': stats.open > 0 }">{{ stats.open }}</span>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('不通过（WEP/WPA/开放）', 'Failed (WEP/WPA/Open)') }}</p>
          <span class="metric-value" :class="{ 'danger-text': stats.weak > 0 }">{{ stats.weak }}</span>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('需加固（警告）', 'Warnings') }}</p>
          <span class="metric-value" :class="{ 'warn-text': stats.warn > 0 }">{{ stats.warn }}</span>
        </div>
        <div class="card metric">
          <p class="metric-label">WPA3</p>
          <span class="metric-value success-text">{{ stats.wpa3 }}</span>
        </div>
      </div>

      <div class="card card-pad mb channel-chart">
        <div class="card-head">
          <div>
            <h2>{{ L('信道占用与峰值信号', 'Channel congestion &amp; peak signal') }}</h2>
            <p>{{ L('柱高表示该信道热点数量，颜色表示最强信号强度', 'Bar height shows AP count per channel; color shows peak signal strength') }}</p>
          </div>
        </div>
        <div class="channel-charts">
          <div class="chart-panel">
            <p class="chart-title">2.4 GHz</p>
            <svg class="channel-svg" :viewBox="`0 0 ${channelStats.list24.length * 26 + 8} 108`" role="img" :aria-label="L('2.4 GHz 信道占用', '2.4 GHz channel occupancy')">
              <g v-for="(b, idx) in channelStats.list24" :key="b.ch">
                <rect :x="4 + idx * 26 + 4" :y="72 - barHeight(b, channelStats.max24)" width="18" :height="barHeight(b, channelStats.max24)" rx="3" :class="barClass(b)">
                  <title>{{ L(`信道 ${b.ch}：${b.count} 个热点`, `Channel ${b.ch}: ${b.count} APs`) }}{{ b.count ? L(`，峰值 ${b.peak} dBm`, `, peak ${b.peak} dBm`) : '' }}</title>
                </rect>
                <text :x="4 + idx * 26 + 13" y="86" text-anchor="middle" class="chart-label">{{ b.ch }}</text>
                <text v-if="b.count" :x="4 + idx * 26 + 13" y="100" text-anchor="middle" class="chart-count">{{ b.count }}</text>
              </g>
            </svg>
          </div>
          <div class="chart-panel">
            <p class="chart-title">5 GHz</p>
            <svg v-if="channelStats.has5" class="channel-svg" :viewBox="`0 0 ${channelStats.list5.length * 26 + 8} 108`" role="img" :aria-label="L('5 GHz 信道占用', '5 GHz channel occupancy')">
              <g v-for="(b, idx) in channelStats.list5" :key="b.ch">
                <rect :x="4 + idx * 26 + 4" :y="72 - barHeight(b, channelStats.max5)" width="18" :height="barHeight(b, channelStats.max5)" rx="3" :class="barClass(b)">
                  <title>{{ L(`信道 ${b.ch}：${b.count} 个热点`, `Channel ${b.ch}: ${b.count} APs`) }}{{ b.count ? L(`，峰值 ${b.peak} dBm`, `, peak ${b.peak} dBm`) : '' }}</title>
                </rect>
                <text :x="4 + idx * 26 + 13" y="86" text-anchor="middle" class="chart-label">{{ b.ch }}</text>
                <text v-if="b.count" :x="4 + idx * 26 + 13" y="100" text-anchor="middle" class="chart-count">{{ b.count }}</text>
              </g>
            </svg>
            <p v-else class="muted small chart-empty">{{ L('本次扫描未发现 5 GHz 热点', 'No 5 GHz APs in this scan') }}</p>
          </div>
        </div>
      </div>

      <div v-if="result.findings && result.findings.length" class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('扫描级风险发现', 'Scan-level findings') }}</h2>
            <p>{{ L('基于本次全部热点综合分析的仿冒/弱配置/WPS/PMF/默认 SSID 等风险，并映射到合规用例', 'Cross-AP risks (evil twin, weak config, WPS, PMF, default SSID) mapped to compliance cases') }}</p>
          </div>
          <span class="badge warning">{{ result.findings.length }} {{ L('项', 'items') }}</span>
        </div>
        <div v-for="f in result.findings" :key="f.id" class="finding" :class="f.severity">
          <div class="finding-head">
            <strong>{{ f.title }}</strong>
            <span class="badge" :class="sevClass(f.severity)">{{ severityLabel(f.severity) }}</span>
          </div>
          <p>{{ f.detail }}</p>
          <p v-if="f.recommendation" class="rec">{{ L('建议：', 'Fix: ') }}{{ f.recommendation }}</p>
          <div v-if="f.evidence && f.evidence.length" class="evidence-chips">
            <span v-for="(ev, idx) in f.evidence" :key="idx" class="chip mono">{{ ev }}</span>
          </div>
          <div v-if="f.compliance && f.compliance.length" class="tag-row">
            <router-link
              v-for="c in f.compliance"
              :key="c"
              class="tag tag-link"
              :to="{ path: '/compliance', query: { case: c, iface: result.interface || undefined } }"
            >{{ c }}</router-link>
          </div>
        </div>
      </div>

      <div class="card card-pad">
        <div class="toolbar">
          <div>
            <h2 class="section-title">{{ L('扫描结果', 'Scan results') }}</h2>
            <p class="muted small mt-0">
              {{ result.interface }} · {{ L('耗时', 'duration') }} {{ result.duration_ms }} ms · {{ L('按信号强度排序', 'sorted by signal') }} · {{ L('点击行查看详情与安全评估', 'click a row for details') }}
            </p>
          </div>
          <div class="toolbar-group">
            <div class="search-wrap">
              <AppIcon class="search-icon" name="search" :size="15" />
              <input v-model="query" class="search-input" type="search" :placeholder="L('过滤 SSID / BSSID / 协议', 'Filter SSID / BSSID / protocol')">
            </div>
            <button class="button secondary small" type="button" @click="exportScanCsv">
              <AppIcon name="download" :size="14" />CSV
            </button>
            <button class="button secondary small" type="button" @click="exportScanJson">
              <AppIcon name="download" :size="14" />JSON
            </button>
          </div>
        </div>

        <div class="choice-group mb">
          <button
            v-for="c in chips"
            :key="c.id"
            class="choice"
            :class="{ active: chip === c.id }"
            type="button"
            @click="chip = c.id"
          >
            {{ c.label }}<span class="chip-count">{{ c.count }}</span>
          </button>
        </div>

        <div v-if="filtered.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th class="sortable" :aria-sort="ariaSort('signal')">
                  <button type="button" class="th-sort" @click="sortBy('signal')">{{ L('信号', 'Signal') }}<AppIcon v-if="sortKey === 'signal'" class="sort-ind" :name="sortIcon('signal')" :size="12" /></button>
                </th>
                <th class="sortable" :aria-sort="ariaSort('ssid')">
                  <button type="button" class="th-sort" @click="sortBy('ssid')">SSID<AppIcon v-if="sortKey === 'ssid'" class="sort-ind" :name="sortIcon('ssid')" :size="12" /></button>
                </th>
                <th class="sortable" :aria-sort="ariaSort('bssid')">
                  <button type="button" class="th-sort" @click="sortBy('bssid')">BSSID<AppIcon v-if="sortKey === 'bssid'" class="sort-ind" :name="sortIcon('bssid')" :size="12" /></button>
                </th>
                <th class="sortable" :aria-sort="ariaSort('channel')">
                  <button type="button" class="th-sort" @click="sortBy('channel')">{{ L('频段 / 信道', 'Band / Channel') }}<AppIcon v-if="sortKey === 'channel'" class="sort-ind" :name="sortIcon('channel')" :size="12" /></button>
                </th>
                <th class="sortable" :aria-sort="ariaSort('security')">
                  <button type="button" class="th-sort" @click="sortBy('security')">{{ L('认证与加密', 'Security') }}<AppIcon v-if="sortKey === 'security'" class="sort-ind" :name="sortIcon('security')" :size="12" /></button>
                </th>
                <th class="sortable" :aria-sort="ariaSort('level')">
                  <button type="button" class="th-sort" @click="sortBy('level')">{{ L('评级', 'Result') }}<AppIcon v-if="sortKey === 'level'" class="sort-ind" :name="sortIcon('level')" :size="12" /></button>
                </th>
                <th class="table-actions">{{ L('操作', 'Actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="net in filtered"
                :key="net.bssid"
                class="clickable"
                :class="{ selected: selected && selected.bssid === net.bssid }"
                tabindex="0"
                @click="selected = net"
                @keydown.enter.prevent="selected = net"
                @keydown.space.prevent="selected = net"
              >
                <td><SignalBars :percent="net.signal_percent" :dbm="net.signal_dbm" /></td>
                <td>
                  <span class="table-primary">{{ net.hidden ? L('（隐藏 SSID）', '(hidden SSID)') : net.ssid }}</span>
                  <span class="table-secondary">{{ net.generation }}<template v-if="net.wps"> · WPS</template><template v-if="net.rsn && net.rsn.mfp"> · PMF {{ net.rsn.mfp }}</template></span>
                </td>
                <td>
                  <span class="row gap-sm">
                    <span class="mono">{{ net.bssid }}</span>
                    <button class="icon-button tiny subtle" type="button" :aria-label="L('复制 BSSID', 'Copy BSSID')" :title="L('复制 BSSID', 'Copy BSSID')" @click.stop="copyBssid(net.bssid)">
                      <AppIcon name="copy" :size="12" />
                    </button>
                  </span>
                </td>
                <td>
                  <span class="table-primary">{{ net.channel || '—' }}</span>
                  <span class="table-secondary">{{ net.band }} · {{ net.freq_mhz }} MHz</span>
                </td>
                <td><span class="badge" :class="levelClass(net.security && net.security.level)">{{ (net.security && net.security.protocol) || '—' }}</span></td>
                <td><span class="badge" :class="levelClass(net.security && net.security.level)">{{ levelLabel(net.security && net.security.level) }}</span></td>
                <td class="table-actions">
                  <div class="row-actions">
                    <button class="icon-button tiny" type="button" :title="L('DeAuth 测试', 'DeAuth test')" :aria-label="L('DeAuth 测试', 'DeAuth test')" @click.stop="openDeauth(net)">
                      <AppIcon name="deauth" :size="14" />
                    </button>
                    <button class="icon-button tiny" type="button" :title="L('抓取握手包', 'Capture handshake')" :aria-label="L('抓取握手包', 'Capture handshake')" @click.stop="openCrack(net)">
                      <AppIcon name="crack" :size="14" />
                    </button>
                    <button class="icon-button tiny" type="button" :title="L('钓鱼测试', 'Phishing test')" :aria-label="L('钓鱼测试', 'Phishing test')" @click.stop="openPhishing(net)">
                      <AppIcon name="phishing" :size="14" />
                    </button>
                    <button class="icon-button tiny" type="button" :title="L('DoS 测试', 'DoS test')" :aria-label="L('DoS 测试', 'DoS test')" @click.stop="openDos(net)">
                      <AppIcon name="dos" :size="14" />
                    </button>
                    <button class="icon-button tiny" type="button" :title="L('WIDS 监听', 'WIDS capture')" :aria-label="L('WIDS 监听', 'WIDS capture')" @click.stop="openWids(net)">
                      <AppIcon name="wids" :size="14" />
                    </button>
                    <button class="icon-button tiny" type="button" :title="L('合规评估', 'Compliance')" :aria-label="L('合规评估', 'Compliance')" @click.stop="openCompliance(net)">
                      <AppIcon name="compliance" :size="14" />
                    </button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty">{{ L('没有匹配的热点', 'No matching networks') }}</div>
      </div>
    </template>

    <div v-else-if="!scanning && !error" class="card card-pad">
      <div class="state-panel bare">
        <div>
          <div class="state-symbol"><AppIcon name="scan" :size="20" /></div>
          <h3>{{ L('尚未执行扫描', 'No scan yet') }}</h3>
          <p>{{ L('选择无线网卡后点击“开始扫描”。扫描期间网卡会短暂离开当前连接（请勿选择上行链路网卡）。', 'Pick a wireless interface and click Start scan. The radio leaves its current connection briefly; avoid selecting the uplink interface.') }}</p>
        </div>
      </div>
    </div>

    <Transition name="drawer">
      <div v-if="selected" class="drawer-layer">
        <div class="detail-backdrop" @click="selected = null"></div>
        <aside ref="panelRef" class="detail-panel" role="dialog" aria-modal="true" aria-label="Network details">
          <div class="detail-head">
            <div>
              <span class="badge" :class="levelClass(selected.security && selected.security.level)">{{ levelLabel(selected.security && selected.security.level) }} · {{ (selected.security && selected.security.protocol) || '—' }}</span>
              <h2>{{ selected.hidden ? L('（隐藏 SSID）', '(hidden SSID)') : selected.ssid }}</h2>
              <p class="mono muted small mt-sm row gap-sm">
                <span>{{ selected.bssid }}</span>
                <button class="icon-button tiny subtle" type="button" :aria-label="L('复制 BSSID', 'Copy BSSID')" @click="copyBssid(selected.bssid)">
                  <AppIcon name="copy" :size="12" />
                </button>
              </p>
            </div>
            <button class="icon-button" type="button" :aria-label="L('关闭', 'Close')" @click="selected = null">
              <AppIcon name="close" :size="17" />
            </button>
          </div>

          <div class="detail-sections">
            <div class="detail-section">
              <h3>{{ L('安全评估', 'Security assessment') }}</h3>
              <div class="notice" :class="selected.security && selected.security.level === 'pass' ? 'success' : selected.security && selected.security.level === 'warn' ? 'warning' : 'danger'">
                <span class="notice-mark">
                  <AppIcon :name="selected.security && selected.security.level === 'pass' ? 'check' : 'alert'" :size="14" />
                </span>
                <div>
                  <strong>{{ (selected.security && selected.security.protocol) || '—' }} · {{ levelLabel(selected.security && selected.security.level) }}</strong>
                  <p>{{ selected.security && selected.security.summary }}</p>
                </div>
              </div>
              <div v-if="selected.security && selected.security.findings && selected.security.findings.length" class="mt">
                <div v-for="f in selected.security.findings" :key="f.id" class="finding" :class="f.severity">
                  <div class="finding-head">
                    <strong>{{ f.title }}</strong>
                    <span class="badge" :class="sevClass(f.severity)">{{ severityLabel(f.severity) }}</span>
                  </div>
                  <p>{{ f.detail }}</p>
                  <p v-if="f.recommendation" class="rec">{{ L('建议：', 'Fix: ') }}{{ f.recommendation }}</p>
                </div>
              </div>
              <p v-else class="muted small mt">{{ L('未发现额外风险项。', 'No additional findings.') }}</p>
            </div>

            <div class="detail-section">
              <h3>{{ L('基本信息', 'Basic info') }}</h3>
              <dl class="kv">
                <div class="kv-row"><dt>{{ L('信号强度', 'Signal') }}</dt><dd><SignalBars :percent="selected.signal_percent" :dbm="selected.signal_dbm" /></dd></div>
                <div class="kv-row"><dt>{{ L('频段 / 信道', 'Band / Channel') }}</dt><dd>{{ selected.band }} · {{ selected.channel }} ({{ selected.freq_mhz }} MHz)</dd></div>
                <div class="kv-row"><dt>{{ L('802.11 能力', 'Generation') }}</dt><dd>{{ selected.generation || '—' }}</dd></div>
                <div class="kv-row"><dt>{{ L('能力字段', 'Capability') }}</dt><dd class="mono">{{ selected.capability || '—' }}</dd></div>
                <div class="kv-row"><dt>WPS</dt><dd>{{ selected.wps ? L('已启用', 'Enabled') : L('未发现', 'Not advertised') }}</dd></div>
                <template v-if="selected.wps_info">
                  <div v-if="selected.wps_info.state" class="kv-row"><dt>WPS {{ L('状态', 'State') }}</dt><dd>{{ selected.wps_info.state }}<template v-if="selected.wps_info.locked"> · {{ L('AP 设置已锁定', 'AP setup locked') }}</template></dd></div>
                  <div v-if="selected.wps_info.manufacturer || selected.wps_info.model_name" class="kv-row"><dt>WPS {{ L('设备', 'Device') }}</dt><dd>{{ selected.wps_info.manufacturer }} {{ selected.wps_info.model_name }} {{ selected.wps_info.model_number }}</dd></div>
                  <div v-if="selected.wps_info.config_methods" class="kv-row"><dt>WPS Config Methods</dt><dd class="mono">{{ selected.wps_info.config_methods }}</dd></div>
                </template>
              </dl>
            </div>

            <div v-if="selected.rsn" class="detail-section">
              <h3>{{ L('RSN（WPA2/WPA3）信息元素', 'RSN (WPA2/WPA3) IE') }}</h3>
              <dl class="kv">
                <div class="kv-row"><dt>{{ L('版本', 'Version') }}</dt><dd>{{ selected.rsn.version || '—' }}</dd></div>
                <div class="kv-row"><dt>{{ L('组播加密', 'Group cipher') }}</dt><dd class="mono">{{ selected.rsn.group_cipher || '—' }}</dd></div>
                <div class="kv-row"><dt>{{ L('单播加密', 'Pairwise ciphers') }}</dt><dd class="mono">{{ (selected.rsn.pairwise_ciphers || []).join(', ') || '—' }}</dd></div>
                <div class="kv-row"><dt>{{ L('认证套件', 'Auth suites') }}</dt><dd class="mono">{{ (selected.rsn.auth_suites || []).join(', ') || '—' }}</dd></div>
                <div class="kv-row"><dt>PMF (802.11w)</dt><dd>{{ selected.rsn.mfp || L('未声明', 'Not advertised') }}</dd></div>
              </dl>
            </div>
            <div v-if="selected.wpa" class="detail-section">
              <h3>{{ L('WPA（旧版）信息元素', 'WPA (legacy) IE') }}</h3>
              <dl class="kv">
                <div class="kv-row"><dt>{{ L('组播加密', 'Group cipher') }}</dt><dd class="mono">{{ selected.wpa.group_cipher || '—' }}</dd></div>
                <div class="kv-row"><dt>{{ L('单播加密', 'Pairwise ciphers') }}</dt><dd class="mono">{{ (selected.wpa.pairwise_ciphers || []).join(', ') || '—' }}</dd></div>
                <div class="kv-row"><dt>{{ L('认证套件', 'Auth suites') }}</dt><dd class="mono">{{ (selected.wpa.auth_suites || []).join(', ') || '—' }}</dd></div>
              </dl>
            </div>

            <div class="detail-section">
              <h3>{{ L('后续测试', 'Follow-up tests') }}</h3>
              <div class="row">
                <button class="button primary small" type="button" @click="openDeauth(selected)">
                  <AppIcon name="deauth" :size="14" />{{ L('DeAuth 测试', 'DeAuth test') }}
                </button>
                <button class="button secondary small" type="button" @click="openCrack(selected)">
                  <AppIcon name="crack" :size="14" />{{ L('抓取握手包', 'Capture handshake') }}
                </button>
                <button class="button secondary small" type="button" @click="openPhishing(selected)">
                  <AppIcon name="phishing" :size="14" />{{ L('钓鱼测试', 'Phishing test') }}
                </button>
                <button class="button secondary small" type="button" @click="openDos(selected)">
                  <AppIcon name="dos" :size="14" />{{ L('DoS 测试', 'DoS test') }}
                </button>
                <button class="button secondary small" type="button" @click="openWids(selected)">
                  <AppIcon name="wids" :size="14" />WIDS
                </button>
                <button class="button secondary small" type="button" @click="openCompliance(selected)">
                  <AppIcon name="compliance" :size="14" />{{ L('合规评估', 'Compliance') }}
                </button>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </Transition>
  </section>
</template>
