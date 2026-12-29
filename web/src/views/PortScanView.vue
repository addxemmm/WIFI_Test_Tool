<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError, toast } from '../toast.js'
import { exportCsv } from '../store.js'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const apClients = ref([])
const busy = ref(false)
const error = ref('')
const result = ref(null)

const form = reactive({
  target: String(route.query.target || ''),
  preset: 'top20',
  ports: '22,80,443,8000-8010',
  baseline: '',
  timeout_ms: 400,
})

const presets = [
  { id: 'top20', zh: 'Top 20 常用端口', en: 'Top 20 common ports' },
  { id: 'top100', zh: 'Top 100 常用端口', en: 'Top 100 common ports' },
  { id: 'top1000', zh: '1-1024 端口 (1024)', en: 'Ports 1-1024' },
  { id: 'custom', zh: '自定义端口列表', en: 'Custom port list' },
]

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 }
const findingByPort = computed(() => {
  const m = {}
  for (const f of (result.value && result.value.findings) || []) {
    if (!f.port) continue
    const prev = m[f.port]
    if (!prev || (SEVERITY_RANK[f.severity] ?? 0) > (SEVERITY_RANK[prev.severity] ?? 0)) m[f.port] = f
  }
  return m
})
const unexpectedSet = computed(() => new Set(((result.value && result.value.unexpected_ports) || []).map((p) => p.port)))

function parsePortsDetailed(text) {
  const out = new Set()
  const invalid = []
  for (const tok of String(text || '').split(/[,\s;]+/).map((s) => s.trim()).filter(Boolean)) {
    if (tok.includes('-')) {
      const parts = tok.split('-')
      const a = Number(parts[0])
      const b = Number(parts[1])
      if (parts.length === 2 && Number.isInteger(a) && Number.isInteger(b) && a > 0 && b <= 65535 && a <= b) {
        for (let p = a; p <= b; p++) out.add(p)
      } else {
        invalid.push(tok)
      }
    } else {
      const p = Number(tok)
      if (Number.isInteger(p) && p > 0 && p <= 65535) out.add(p)
      else invalid.push(tok)
    }
  }
  return { ports: [...out].sort((a, b) => a - b), invalid }
}

const baselineParse = computed(() => parsePortsDetailed(form.baseline))
function riskLabel(r) {
  return ({ pass: L('通过', 'Pass'), warn: L('需关注', 'Warn'), fail: L('不通过', 'Fail') })[r] || r || '—'
}
function riskClass(r) {
  return r === 'pass' ? 'success' : r === 'warn' ? 'warning' : r === 'fail' ? 'danger' : 'neutral'
}
function sevClass(s) {
  if (s === 'critical' || s === 'high') return 'danger'
  if (s === 'medium') return 'warning'
  return 'info'
}
function severityLabel(s) {
  return ({ critical: L('严重', 'Critical'), high: L('高危', 'High'), medium: L('中危', 'Medium'), low: L('低危', 'Low') })[s] || s
}

async function loadClients() {
  try {
    const ap = await api.apStatus()
    apClients.value = (ap && ap.clients ? ap.clients : []).filter((c) => c.ip)
  } catch (_) { /* hotspot may not be running */ }
}

async function scan() {
  error.value = ''
  if (!form.target.trim()) {
    error.value = L('请输入目标 IP 或主机名', 'Enter a target IP or hostname')
    return
  }
  busy.value = true
  try {
    result.value = await api.portscan({
      target: form.target.trim(),
      preset: form.preset,
      ports: form.preset === 'custom' ? form.ports : '',
      timeout_ms: Number(form.timeout_ms) || 400,
      baseline_ports: baselineParse.value.ports,
    })
  } catch (err) {
    error.value = err.message || String(err)
    result.value = null
    toastError(err)
  } finally {
    busy.value = false
  }
}

function pickClient(c) {
  form.target = c.ip
}

function downloadCsv() {
  if (!result.value) return
  const headers = ['port', 'service', 'latency_ms', 'baseline_status', 'severity', 'finding']
  const rows = result.value.open_ports.map((p) => {
    const f = findingByPort.value[p.port]
    const base = result.value.baseline_provided ? (unexpectedSet.value.has(p.port) ? 'unexpected' : 'baseline') : 'n/a'
    return [p.port, p.service || '', p.latency_ms, base, f ? f.severity : '', f ? f.title : '']
  })
  exportCsv(`portscan-${result.value.resolved}-${result.value.preset}.csv`, headers, rows)
  toast(L('已导出 CSV', 'CSV exported'), 'info')
}

onMounted(loadClients)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('TCP 端口扫描与基线审计', 'TCP Connect Scan &amp; Baseline Audit') }}</p>
        <h1>{{ L('端口开放检测', 'Port Scan') }}</h1>
        <p>{{ L('对车载/终端/AP 接入设备执行并发 TCP 连接扫描，按高风险端口表与供应商合法端口基线识别非预期暴露面（ADB 5555、Telnet 23、SSH 22、FTP 21、数据库端口等）。', 'Concurrent TCP connect scan against in-vehicle/terminal/AP devices. Flags high-risk services (ADB 5555, Telnet 23, SSH 22, FTP 21, DB ports) and ports outside the supplier baseline.') }}</p>
      </div>
    </header>

    <div class="grid two wide-left">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('扫描参数', 'Scan parameters') }}</h2>
            <p>{{ L('纯 Go TCP 拨号扫描，单端口默认 400ms 超时，最多 2048 个端口', 'Pure-Go TCP dial scan: 400ms per port by default, up to 2048 ports') }}</p>
          </div>
        </div>
        <div class="form-grid">
          <label class="field wide">
            <span>{{ L('目标 IP / 主机名', 'Target IP / hostname') }}<i class="req">*</i></span>
            <input v-model="form.target" type="text" class="mono" :placeholder="L('192.168.12.100 或 example.local', '192.168.12.100 or example.local')" @keyup.enter="scan">
            <small>{{ L('若本机热点有客户端连接，可在右侧快速选择客户端 IP', 'If clients are connected to the local hotspot, pick their IP on the right') }}</small>
          </label>
          <label class="field">
            <span>{{ L('端口预设', 'Port preset') }}</span>
            <select v-model="form.preset">
              <option v-for="p in presets" :key="p.id" :value="p.id">{{ L(p.zh, p.en) }}</option>
            </select>
          </label>
          <label class="field">
            <span>{{ L('单端口超时（毫秒）', 'Per-port timeout (ms)') }}</span>
            <input v-model.number="form.timeout_ms" type="number" min="50" max="3000">
          </label>
          <label v-if="form.preset === 'custom'" class="field wide">
            <span>{{ L('自定义端口（逗号分隔，支持范围）', 'Custom ports (comma separated, ranges allowed)') }}<i class="req">*</i></span>
            <input v-model="form.ports" type="text" class="mono" placeholder="22,80,443,8000-8010">
          </label>
          <label class="field full">
            <span>{{ L('合法开放端口基线（可选，逗号/区间）', 'Legal open-port baseline (optional, comma/ranges)') }}</span>
            <input v-model="form.baseline" type="text" class="mono" :class="{ invalid: baselineParse.invalid.length > 0 }" placeholder="443,8080,8000-8010">
            <small v-if="baselineParse.invalid.length" class="field-error">
              <AppIcon name="alert" :size="12" />
              {{ L('已忽略无效端口项：', 'Ignored invalid port tokens: ') }}{{ baselineParse.invalid.join(', ') }}
            </small>
            <small v-else>{{ L('填入供应商声明的合法端口；扫描结果中清单外开放端口将判定为不符合项', 'Enter supplier-declared legal ports; any extra open port is flagged as non-compliant') }}</small>
          </label>
        </div>
        <div v-if="error" class="error-panel mt">
          <strong>{{ L('扫描失败', 'Scan failed') }}</strong>
          <p>{{ error }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="busy" @click="scan">
            <AppIcon :name="busy ? 'spinner' : 'portscan'" :size="15" />
            {{ busy ? L('扫描中...', 'Scanning...') : L('开始扫描', 'Start scan') }}
          </button>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('热点客户端快速选择', 'Hotspot clients') }}</h2>
              <p>{{ L('来自当前 hostapd 关联列表（含 DHCP 租约 IP）', 'From the current hostapd association list with DHCP lease IPs') }}</p>
            </div>
            <button class="button secondary small" type="button" @click="loadClients">
              <AppIcon name="refresh" :size="14" />{{ L('刷新', 'Refresh') }}
            </button>
          </div>
          <ul v-if="apClients.length" class="list-plain">
            <li v-for="c in apClients" :key="c.mac">
              <span><b class="mono">{{ c.ip }}</b> <span class="muted small">· {{ c.mac }}{{ c.hostname ? ' · ' + c.hostname : '' }}</span></span>
              <button class="button ghost tiny" type="button" @click="pickClient(c)">{{ L('选择', 'Use') }}</button>
            </li>
          </ul>
          <div v-else class="empty">{{ L('当前没有带 IP 的热点客户端', 'No hotspot clients with an IP address') }}</div>
        </div>

        <div class="notice info">
          <span class="notice-mark"><AppIcon name="info" :size="14" /></span>
          <div>
            <strong>{{ L('高风险端口参考', 'High-risk port reference') }}</strong>
            <p>{{ L('ADB 5555、Telnet 23、FTP 21、RDP 3389、SMB 445、Docker 2375、TR-069 7547、数据库端口（3306/5432/1433/27017 等）会被标记为高风险；普通开放端口在提供基线后会标记为“清单外”。', 'ADB 5555, Telnet 23, FTP 21, RDP 3389, SMB 445, Docker 2375, TR-069 7547 and DB ports are flagged high-risk; other open ports are marked unexpected when a baseline is provided.') }}</p>
          </div>
        </div>
      </div>
    </div>

    <div v-if="result" class="card card-pad mt">
      <div class="card-head">
        <div>
          <h2>{{ L('扫描结果', 'Scan result') }}</h2>
          <p>
            {{ result.target }}
            <AppIcon name="chevron-right" :size="12" />
            <span class="mono">{{ result.resolved }}</span> ·
            {{ result.preset }} · {{ L('扫描端口', 'ports scanned') }} {{ result.scanned_ports }} · {{ L('耗时', 'duration') }} {{ result.duration_ms }} ms
            <template v-if="result.baseline_provided"> · {{ L('基线', 'baseline') }} {{ (result.baseline_ports || []).length }} {{ L('个', 'ports') }} · {{ L('清单外', 'unexpected') }} {{ (result.unexpected_ports || []).length }}</template>
          </p>
        </div>
        <div class="row">
          <span class="badge" :class="riskClass(result.risk)">{{ riskLabel(result.risk) }}</span>
          <button class="button secondary small" type="button" @click="downloadCsv">
            <AppIcon name="download" :size="14" />{{ L('导出 CSV', 'Export CSV') }}
          </button>
        </div>
      </div>

      <div v-if="result.timed_out" class="notice warning mb">
        <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
        <div>
          <strong>{{ L('扫描超时', 'Scan timed out') }}</strong>
          <p>{{ L('扫描达到 60 秒上限，以下结果可能不完整。可缩小端口范围或提高单端口超时后重试。', 'The scan hit the 60-second deadline; results may be incomplete. Narrow the port range or adjust the timeout and retry.') }}</p>
        </div>
      </div>

      <div v-if="result.findings && result.findings.length" class="mb">
        <div v-for="f in result.findings" :key="f.title + f.port" class="finding" :class="f.severity">
          <div class="finding-head">
            <strong>{{ f.title }}</strong>
            <span class="badge" :class="sevClass(f.severity)">{{ severityLabel(f.severity) }}</span>
          </div>
          <p>{{ f.detail }}</p>
          <p v-if="f.recommendation" class="rec">{{ L('建议：', 'Fix: ') }}{{ f.recommendation }}</p>
        </div>
      </div>
      <div v-else class="notice success mb">
        <span class="notice-mark"><AppIcon name="check" :size="14" /></span>
        <div><strong>{{ L('未发现高风险或清单外端口', 'No high-risk or unexpected ports') }}</strong><p>{{ L('所有开放端口均在基线内或未命中高风险端口表。', 'All open ports are inside the baseline or not in the high-risk table.') }}</p></div>
      </div>

      <div v-if="result.open_ports.length" class="table-wrap">
        <table>
          <thead>
            <tr><th>{{ L('端口', 'Port') }}</th><th>{{ L('服务', 'Service') }}</th><th>{{ L('延迟', 'Latency') }}</th><th>{{ L('基线/风险', 'Baseline / Risk') }}</th><th>{{ L('状态', 'State') }}</th></tr>
          </thead>
          <tbody>
            <tr v-for="p in result.open_ports" :key="p.port">
              <td><b class="mono">{{ p.port }}</b></td>
              <td>{{ p.service || '—' }}</td>
              <td>{{ p.latency_ms }} ms</td>
              <td>
                <template v-if="findingByPort[p.port]">
                  <span class="badge" :class="sevClass(findingByPort[p.port].severity)">{{ severityLabel(findingByPort[p.port].severity) }} · {{ findingByPort[p.port].title }}</span>
                </template>
                <template v-else-if="result.baseline_provided && unexpectedSet.has(p.port)">
                  <span class="badge warning">{{ L('清单外', 'Unexpected') }}</span>
                </template>
                <template v-else><span class="badge success">{{ L('基线内/普通', 'Baseline/OK') }}</span></template>
              </td>
              <td><span class="badge" :class="findingByPort[p.port] && (findingByPort[p.port].severity === 'high' || findingByPort[p.port].severity === 'critical') ? 'danger' : result.baseline_provided && unexpectedSet.has(p.port) ? 'warning' : 'success'">{{ L('开放', 'open') }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty">{{ L('未发现开放端口', 'No open ports found') }}</div>

      <div v-if="result.baseline_provided && result.missing_baseline_ports && result.missing_baseline_ports.length" class="mt">
        <h3 class="section-title">{{ L('基线中未开放的端口', 'Baseline ports not open') }}</h3>
        <div class="tag-row"><span v-for="p in result.missing_baseline_ports" :key="p" class="chip mono">{{ p }}</span></div>
      </div>
    </div>
  </section>
</template>
