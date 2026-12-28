<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import SignalBars from '../components/SignalBars.vue'

const router = useRouter()
const interfaces = ref([])
const iface = ref('')
const scanning = ref(false)
const error = ref('')
const result = ref(null)
const selected = ref(null)
const filter = ref('')

const filtered = computed(() => {
  if (!result.value) return []
  const q = filter.value.trim().toLowerCase()
  if (!q) return result.value.networks
  return result.value.networks.filter((n) =>
    (n.ssid || '').toLowerCase().includes(q) ||
    n.bssid.toLowerCase().includes(q) ||
    (n.security.protocol || '').toLowerCase().includes(q),
  )
})

const stats = computed(() => {
  const nets = result.value ? result.value.networks : []
  return {
    total: nets.length,
    open: nets.filter((n) => n.security.protocol === 'Open').length,
    weak: nets.filter((n) => n.security.level === 'fail').length,
    wpa3: nets.filter((n) => (n.security.protocol || '').includes('WPA3')).length,
    warn: nets.filter((n) => n.security.level === 'warn').length,
  }
})

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    if (!iface.value) {
      iface.value = res.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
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
    result.value = await api.scan(iface.value)
  } catch (err) {
    error.value = err.message || String(err)
    result.value = null
  } finally {
    scanning.value = false
  }
}

function levelLabel(level) {
  if (level === 'pass') return L('通过', 'Pass')
  if (level === 'warn') return L('警告', 'Warn')
  if (level === 'fail') return L('不通过', 'Fail')
  return level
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
function openDeauth(net) {
  router.push({ path: '/deauth', query: { iface: iface.value, bssid: net.bssid, ssid: net.ssid, channel: String(net.channel) } })
}
function openCrack(net) {
  router.push({ path: '/crack', query: { iface: iface.value, bssid: net.bssid, ssid: net.ssid, channel: String(net.channel) } })
}

onMounted(loadInterfaces)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">Scan &amp; Authentication Check</p>
        <h1>{{ L('热点扫描与认证机制检测', 'WLAN Scan & Security Assessment') }}</h1>
        <p>{{ L('通过 iw 主动扫描 2.4/5/6 GHz 热点，解析 RSN/WPA 信息元素并自动评估认证与加密强度（WPA2 及以上为通过）。', 'Actively scan 2.4/5/6 GHz networks with iw, parse RSN/WPA information elements and assess authentication and encryption strength (WPA2 or better passes).') }}</p>
      </div>
    </header>

    <div class="card card-pad mb">
      <div class="form-grid" style="align-items: end">
        <label class="field wide">
          <span>{{ L('无线网卡', 'Wireless interface') }}</span>
          <InterfaceSelect v-model="iface" :interfaces="interfaces" />
          <small>{{ L('接口必须处于 managed 模式且未被热点占用', 'The interface must be in managed mode and not used by a hotspot') }}</small>
        </label>
        <div class="field">
          <span>&nbsp;</span>
          <div class="row">
            <button class="button primary grow" type="button" :disabled="scanning || !iface" @click="scan">
              {{ scanning ? L('扫描中…（约 5-10 秒）', 'Scanning… (5-10s)') : L('开始扫描', 'Start scan') }}
            </button>
            <button class="button secondary" type="button" :disabled="scanning" @click="loadInterfaces">{{ L('刷新网卡', 'Refresh') }}</button>
          </div>
        </div>
      </div>
      <div v-if="error" class="error-panel" style="margin-top: 14px">
        <strong>{{ L('扫描失败', 'Scan failed') }}</strong>
        <p>{{ error }}</p>
      </div>
    </div>

    <template v-if="result">
      <div class="metric-grid" style="grid-template-columns: repeat(5, minmax(0, 1fr))">
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('发现热点', 'Networks') }}</p>
          <span class="metric-value" style="font-size: 24px">{{ stats.total }}</span>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('开放网络', 'Open') }}</p>
          <span class="metric-value" style="font-size: 24px" :class="{ 'danger-text': stats.open > 0 }">{{ stats.open }}</span>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('不通过（WEP/WPA/开放）', 'Failed (WEP/WPA/Open)') }}</p>
          <span class="metric-value" style="font-size: 24px" :class="{ 'danger-text': stats.weak > 0 }">{{ stats.weak }}</span>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('需加固（警告）', 'Warnings') }}</p>
          <span class="metric-value" style="font-size: 24px" :class="{ 'warn-text': stats.warn > 0 }">{{ stats.warn }}</span>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">WPA3</p>
          <span class="metric-value success-text" style="font-size: 24px">{{ stats.wpa3 }}</span>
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
            <span v-for="c in f.compliance" :key="c" class="tag">{{ c }}</span>
          </div>
        </div>
      </div>

      <div class="card card-pad">
        <div class="toolbar">
          <div>
            <h2 style="margin: 0; font-size: 16px">{{ L('扫描结果', 'Scan results') }}</h2>
            <p class="muted small" style="margin: 5px 0 0">
              {{ result.interface }} · {{ L('耗时', 'duration') }} {{ result.duration_ms }} ms · {{ L('按信号强度排序', 'sorted by signal') }} · {{ L('点击行查看详情与安全评估', 'click a row for details') }}
            </p>
          </div>
          <div class="search-wrap">
            <input v-model="filter" class="search-input" type="search" :placeholder="L('过滤 SSID / BSSID / 协议', 'Filter SSID / BSSID / protocol')">
          </div>
        </div>

        <div v-if="filtered.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ L('信号', 'Signal') }}</th>
                <th>SSID</th>
                <th>BSSID</th>
                <th>{{ L('频段 / 信道', 'Band / Channel') }}</th>
                <th>{{ L('认证与加密', 'Security') }}</th>
                <th>{{ L('评级', 'Result') }}</th>
                <th class="table-actions">{{ L('操作', 'Actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="net in filtered" :key="net.bssid" class="clickable" :class="{ selected: selected && selected.bssid === net.bssid }" @click="selected = net">
                <td><SignalBars :percent="net.signal_percent" :dbm="net.signal_dbm" /></td>
                <td>
                  <span class="table-primary">{{ net.hidden ? L('（隐藏 SSID）', '(hidden SSID)') : net.ssid }}</span>
                  <span class="table-secondary">{{ net.generation }}<template v-if="net.wps"> · WPS</template><template v-if="net.rsn && net.rsn.mfp"> · PMF {{ net.rsn.mfp }}</template></span>
                </td>
                <td class="mono">{{ net.bssid }}</td>
                <td>
                  <span class="table-primary">{{ net.channel || '—' }}</span>
                  <span class="table-secondary">{{ net.band }} · {{ net.freq_mhz }} MHz</span>
                </td>
                <td>
                  <span class="badge" :class="levelClass(net.security.level)">{{ net.security.protocol }}</span>
                </td>
                <td><span class="badge" :class="levelClass(net.security.level)">{{ levelLabel(net.security.level) }}</span></td>
                <td class="table-actions">
                  <button class="button secondary tiny" type="button" @click.stop="selected = net">{{ L('详情', 'Details') }}</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty">{{ L('没有匹配的热点', 'No matching networks') }}</div>
      </div>
    </template>

    <div v-else-if="!scanning && !error" class="card card-pad">
      <div class="state-panel">
        <div>
          <div class="state-symbol">⌁</div>
          <h3>{{ L('尚未执行扫描', 'No scan yet') }}</h3>
          <p>{{ L('选择无线网卡后点击“开始扫描”。扫描期间网卡会短暂离开当前连接（请勿选择上行链路网卡）。', 'Pick a wireless interface and click Start scan. The radio leaves its current connection briefly; avoid selecting the uplink interface.') }}</p>
        </div>
      </div>
    </div>

    <template v-if="selected">
      <div class="detail-backdrop" @click="selected = null"></div>
      <aside class="detail-panel" aria-label="Network details">
        <div class="detail-head">
          <div>
            <span class="badge" :class="levelClass(selected.security.level)">{{ levelLabel(selected.security.level) }} · {{ selected.security.protocol }}</span>
            <h2>{{ selected.hidden ? L('（隐藏 SSID）', '(hidden SSID)') : selected.ssid }}</h2>
            <p class="mono muted small" style="margin: 5px 0 0">{{ selected.bssid }}</p>
          </div>
          <button class="icon-button" type="button" :aria-label="L('关闭', 'Close')" @click="selected = null">✕</button>
        </div>

        <div class="detail-sections">
          <div class="detail-section">
            <h3>{{ L('安全评估', 'Security assessment') }}</h3>
            <div class="notice" :class="selected.security.level === 'pass' ? 'success' : selected.security.level === 'warn' ? 'warning' : 'danger'">
              <span class="notice-mark">{{ selected.security.level === 'pass' ? '✓' : '!' }}</span>
              <div>
                <strong>{{ selected.security.protocol }} · {{ levelLabel(selected.security.level) }}</strong>
                <p>{{ selected.security.summary }}</p>
              </div>
            </div>
            <div v-if="selected.security.findings && selected.security.findings.length" class="mt">
              <div v-for="f in selected.security.findings" :key="f.id" class="finding" :class="f.severity">
                <div class="finding-head">
                  <strong>{{ f.title }}</strong>
                  <span class="badge" :class="f.severity === 'critical' || f.severity === 'high' ? 'danger' : f.severity === 'medium' ? 'warning' : 'info'">{{ severityLabel(f.severity) }}</span>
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
              <button class="button primary small" type="button" @click="openDeauth(selected)">{{ L('DeAuth 测试', 'DeAuth test') }}</button>
              <button class="button secondary small" type="button" @click="openCrack(selected)">{{ L('抓取握手包', 'Capture handshake') }}</button>
            </div>
          </div>
        </div>
      </aside>
    </template>
  </section>
</template>
