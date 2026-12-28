<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'

const captures = ref([])
const selected = ref('')
const busy = ref(false)
const uploading = ref(false)
const error = ref('')
const result = ref(null)
const fileInput = ref(null)

const busyAny = computed(() => busy.value || uploading.value)
const topProtocols = computed(() => (result.value ? (result.value.protocol_stats || []).slice(0, 14) : []))
const wireless = computed(() => (result.value && result.value.wireless) || null)

function severityLabel(sev) {
  return ({ critical: L('严重', 'Critical'), high: L('高危', 'High'), medium: L('中危', 'Medium'), low: L('低危', 'Low'), info: L('提示', 'Info') })[sev] || sev
}
function sevClass(sev) {
  if (sev === 'critical' || sev === 'high') return 'danger'
  if (sev === 'medium') return 'warning'
  if (sev === 'low' || sev === 'info') return 'info'
  return 'neutral'
}
function riskLabel(r) {
  return ({ pass: L('通过', 'Pass'), warn: L('需关注', 'Warn'), fail: L('不通过', 'Fail') })[r] || r || '—'
}
function riskClass(r) {
  return r === 'pass' ? 'success' : r === 'warn' ? 'warning' : r === 'fail' ? 'danger' : 'neutral'
}
function percent(v) {
  return Math.round((v || 0) * 1000) / 10 + '%'
}
function formatBytes(n) {
  if (!n) return '0 B'
  if (n < 1024) return n + ' B'
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'
  return (n / 1048576).toFixed(1) + ' MB'
}
function fmtTime(iso) {
  if (!iso) return '—'
  try { return new Date(iso).toLocaleString() } catch (_) { return iso }
}

async function loadCaptures() {
  try {
    const res = await api.captures()
    captures.value = res.captures || []
    if (!selected.value || !captures.value.some((c) => c.name === selected.value)) {
      selected.value = captures.value.length ? captures.value[0].name : ''
    }
  } catch (err) {
    toastError(err)
  }
}

async function analyze() {
  if (!selected.value) {
    error.value = L('请先选择抓包文件', 'Select a capture first')
    return
  }
  busy.value = true
  error.value = ''
  try {
    result.value = await api.pcapAnalyze({ capture: selected.value })
    toast(L('分析完成', 'Analysis complete'))
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  } finally {
    busy.value = false
  }
}

async function onUpload(e) {
  const file = e.target.files && e.target.files[0]
  if (!file) return
  uploading.value = true
  error.value = ''
  try {
    result.value = await api.uploadPcap(file)
    await loadCaptures()
    selected.value = result.value.capture
    toast(L('上传并分析完成', 'Uploaded and analyzed'))
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  } finally {
    uploading.value = false
    if (fileInput.value) fileInput.value.value = ''
  }
}

function downloadJson() {
  if (!result.value) return
  const blob = new Blob([JSON.stringify(result.value, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `pcap-analysis-${result.value.capture}.json`
  a.click()
  URL.revokeObjectURL(url)
}

onMounted(loadCaptures)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">PCAP / Traffic Compliance</p>
        <h1>{{ L('PCAP 流量合规分析', 'PCAP Traffic Compliance Analysis') }}</h1>
        <p>{{ L('上传或选择已有抓包（.pcap/.pcapng/.cap），被动分析协议分布、明文 HTTP/凭据、遗留明文协议、TLS 版本/密码套件与 802.11 管理帧异常，对应 WIFI_COMP_004 证据。', 'Upload or select a capture (.pcap/.pcapng/.cap) to passively analyze protocols, cleartext HTTP/credentials, legacy protocols, TLS versions/ciphers and 802.11 management anomalies (WIFI_COMP_004 evidence).') }}</p>
      </div>
    </header>

    <div class="card card-pad mb">
      <div class="card-head">
        <div>
          <h2>{{ L('选择抓包或上传新文件', 'Select or upload a capture') }}</h2>
          <p>{{ L('上传文件会保存到 /data/captures（最大 64 MiB）并计算 SHA-256', 'Uploads are stored in /data/captures (max 64 MiB) and hashed with SHA-256') }}</p>
        </div>
      </div>
      <div class="form-grid" style="align-items: end">
        <label class="field">
          <span>{{ L('已有抓包文件', 'Stored capture') }}</span>
          <select v-model="selected" :disabled="busyAny">
            <option v-if="!captures.length" value="" disabled>{{ L('暂无抓包文件', 'No captures yet') }}</option>
            <option v-for="c in captures" :key="c.name" :value="c.name">{{ c.name }} ({{ formatBytes(c.size_bytes) }})</option>
          </select>
        </label>
        <div class="field">
          <span>{{ L('操作', 'Actions') }}</span>
          <div class="row">
            <button class="button primary" type="button" :disabled="busyAny || !selected" @click="analyze">
              {{ busy ? L('分析中…', 'Analyzing…') : L('开始分析', 'Analyze') }}
            </button>
            <button class="button secondary" type="button" :disabled="busyAny" @click="loadCaptures">{{ L('刷新', 'Refresh') }}</button>
            <label class="button secondary" :class="{ disabled: busyAny }" style="cursor: pointer">
              {{ uploading ? L('上传中…', 'Uploading…') : L('上传 PCAP', 'Upload PCAP') }}
              <input ref="fileInput" type="file" accept=".pcap,.pcapng,.cap" style="display: none" :disabled="busyAny" @change="onUpload">
            </label>
          </div>
        </div>
      </div>
      <div v-if="error" class="error-panel" style="margin-top: 14px">
        <strong>{{ L('分析失败', 'Analysis failed') }}</strong>
        <p>{{ error }}</p>
      </div>
    </div>

    <template v-if="result">
      <div class="metric-grid" style="grid-template-columns: repeat(5, minmax(0, 1fr))">
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('合规结论', 'Result') }}</p>
          <span class="metric-value" style="font-size: 22px" :class="result.risk === 'fail' ? 'danger-text' : result.risk === 'warn' ? 'warn-text' : 'success-text'">{{ riskLabel(result.risk) }}</span>
          <small>{{ result.findings.length }} {{ L('项发现', 'findings') }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('帧数', 'Frames') }}</p>
          <span class="metric-value" style="font-size: 22px">{{ result.frame_count }}</span>
          <small>{{ formatBytes(result.size_bytes) }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('明文 HTTP / 凭据', 'HTTP / Credentials') }}</p>
          <span class="metric-value" style="font-size: 22px" :class="{ 'danger-text': result.http_requests.length || result.cleartext_credentials.length }">{{ result.http_requests.length }} / {{ result.cleartext_credentials.length }}</span>
          <small>{{ L('明文协议', 'Legacy') }} {{ result.legacy_protocols.length }} {{ L('类', 'types') }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">TLS</p>
          <span class="metric-value" style="font-size: 22px" :class="result.tls.weak ? 'danger-text' : 'success-text'">{{ result.tls.weak ? L('弱', 'Weak') : (result.tls.handshakes ? 'OK' : '—') }}</span>
          <small>{{ result.tls.handshakes }} {{ L('次握手', 'handshakes') }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('802.11 帧', '802.11 frames') }}</p>
          <span class="metric-value" style="font-size: 22px">{{ wireless ? wireless.stats.frames : '—' }}</span>
          <small>{{ wireless ? `${wireless.stats.unique_aps} APs / ${wireless.stats.unique_clients} clients` : L('非无线抓包', 'No 802.11') }}</small>
        </div>
      </div>

      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('分析发现', 'Findings') }}</h2>
            <p>{{ result.capture }} · SHA-256 <span class="mono">{{ result.sha256.slice(0, 16) }}…</span> · {{ fmtTime(result.analyzed_at) }}</p>
          </div>
          <button class="button secondary small" type="button" @click="downloadJson">{{ L('导出 JSON', 'Export JSON') }}</button>
        </div>
        <div v-if="result.findings.length">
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
        <div v-else class="notice success">
          <span class="notice-mark">✓</span>
          <div><strong>{{ L('未发现明文/弱加密问题', 'No cleartext or weak crypto findings') }}</strong><p>{{ L('抓包中未观察到明文 HTTP/凭据/遗留协议、弱 TLS 或明显 802.11 异常。', 'No cleartext HTTP/credentials/legacy protocols, weak TLS or obvious 802.11 anomalies observed.') }}</p></div>
        </div>
        <div v-if="result.warnings && result.warnings.length" class="warn-list">
          <p v-for="(w, i) in result.warnings" :key="i">⚠ {{ w }}</p>
        </div>
      </div>

      <div class="grid two mb">
        <div class="card card-pad">
          <div class="card-head"><div><h2>{{ L('协议分布', 'Protocol distribution') }}</h2><p>{{ L('按包含该协议 token 的帧数统计', 'By frames containing the protocol token') }}</p></div></div>
          <div v-if="topProtocols.length" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('协议', 'Protocol') }}</th><th>{{ L('帧数', 'Frames') }}</th><th>{{ L('占比', 'Share') }}</th><th>{{ L('字节', 'Bytes') }}</th></tr></thead>
              <tbody>
                <tr v-for="p in topProtocols" :key="p.protocol">
                  <td class="mono">{{ p.protocol }}</td>
                  <td>{{ p.frames }}</td>
                  <td>{{ percent(p.share) }}</td>
                  <td>{{ formatBytes(p.bytes) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('无协议统计', 'No protocol stats') }}</div>
        </div>

        <div class="card card-pad">
          <div class="card-head"><div><h2>TLS</h2><p>{{ L('握手版本与密码套件（TLS 1.2 以下或 RC4/3DES 等弱套件会判定不通过）', 'Handshake versions and cipher suites; SSLv3/TLS1.0/1.1 or RC4/3DES/etc. fail') }}</p></div></div>
          <div v-if="result.tls.handshakes" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('版本', 'Version') }}</th><th>{{ L('次数', 'Count') }}</th><th>{{ L('状态', 'State') }}</th></tr></thead>
              <tbody>
                <tr v-for="v in result.tls.versions" :key="v.version">
                  <td>{{ v.version }}</td><td>{{ v.count }}</td>
                  <td><span class="badge" :class="v.weak ? 'danger' : 'success'">{{ v.weak ? L('弱版本', 'Weak') : L('安全', 'OK') }}</span></td>
                </tr>
              </tbody>
            </table>
            <div v-if="result.tls.cipher_suites.length" class="mt">
              <h3 class="section-title">{{ L('密码套件', 'Cipher suites') }}</h3>
              <div class="tag-row">
                <span v-for="c in result.tls.cipher_suites.slice(0, 20)" :key="c.suite" class="chip mono" :class="{ danger: c.weak }">{{ c.suite }} × {{ c.count }}</span>
              </div>
            </div>
          </div>
          <div v-else class="empty">{{ L('未观察到 TLS 握手', 'No TLS handshake observed') }}</div>
        </div>
      </div>

      <div class="grid two mb">
        <div class="card card-pad">
          <div class="card-head"><div><h2>{{ L('明文 HTTP 请求', 'Cleartext HTTP requests') }}</h2><p>{{ result.http_requests_truncated ? L('已截断至前 200 条', 'Truncated to first 200') : L('来自抓包的明文 HTTP 请求', 'Plaintext HTTP requests in capture') }}</p></div></div>
          <div v-if="result.http_requests.length" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('时间', 'Time') }}</th><th>{{ L('来源', 'Source') }}</th><th>{{ L('方法', 'Method') }}</th><th>Host / URI</th></tr></thead>
              <tbody>
                <tr v-for="(h, i) in result.http_requests.slice(0, 50)" :key="i">
                  <td class="small">{{ h.time }}</td>
                  <td class="mono small">{{ h.src_ip }}</td>
                  <td><span class="badge warning">{{ h.method }}</span></td>
                  <td class="small">{{ h.host }}{{ h.uri }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('未发现明文 HTTP 请求', 'No cleartext HTTP requests') }}</div>
        </div>

        <div class="card card-pad">
          <div class="card-head"><div><h2>{{ L('明文凭据与遗留协议', 'Credentials & legacy protocols') }}</h2><p>{{ L('HTTP Basic、FTP/POP/IMAP PASS 与 Telnet/FTP/SMTP 等', 'HTTP Basic, FTP/POP/IMAP PASS and Telnet/FTP/SMTP etc.') }}</p></div></div>
          <div v-if="result.cleartext_credentials.length" class="table-wrap mb">
            <table>
              <thead><tr><th>{{ L('协议', 'Protocol') }}</th><th>{{ L('来源 → 目标', 'Source → Destination') }}</th><th>{{ L('信息', 'Info') }}</th></tr></thead>
              <tbody>
                <tr v-for="(c, i) in result.cleartext_credentials.slice(0, 30)" :key="i">
                  <td><span class="badge danger">{{ c.protocol }}</span></td>
                  <td class="mono small">{{ c.src_ip }} → {{ c.dst_ip }}</td>
                  <td class="small">{{ c.info }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty mb">{{ L('未发现明文凭据事件', 'No cleartext credential events') }}</div>
          <h3 class="section-title">{{ L('遗留明文协议统计', 'Legacy protocol counts') }}</h3>
          <div v-if="result.legacy_protocols.length" class="tag-row">
            <span v-for="p in result.legacy_protocols" :key="p.protocol" class="chip mono">{{ p.protocol }} × {{ p.count }}</span>
          </div>
          <p v-else class="muted small">{{ L('未发现 FTP/Telnet/POP/IMAP/SMTP 等明文协议流量', 'No FTP/Telnet/POP/IMAP/SMTP cleartext protocol traffic') }}</p>
        </div>
      </div>

      <div v-if="wireless" class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('802.11 无线侧统计', '802.11 wireless observations') }}</h2>
            <p>{{ L('从同一抓包中解析的信标/探测/认证/DeAuth 与 AP/客户端统计', 'Beacons/probes/auth/deauth, AP and client statistics parsed from the same capture') }}</p>
          </div>
          <span class="badge" :class="riskClass(wireless.risk)">{{ riskLabel(wireless.risk) }}</span>
        </div>
        <dl class="summary-list four">
          <div class="summary-item"><dt>AP</dt><dd>{{ wireless.stats.unique_aps }}</dd></div>
          <div class="summary-item"><dt>{{ L('客户端', 'Clients') }}</dt><dd>{{ wireless.stats.unique_clients }}</dd></div>
          <div class="summary-item"><dt>DeAuth / Disassoc</dt><dd>{{ wireless.stats.deauth }} / {{ wireless.stats.disassoc }}</dd></div>
          <div class="summary-item"><dt>Probe / EAPOL</dt><dd>{{ wireless.stats.probe_requests }} / {{ wireless.stats.eapol }}</dd></div>
        </dl>
      </div>
    </template>
  </section>
</template>
