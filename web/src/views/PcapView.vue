<script setup>
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import { copyText, exportJson } from '../store.js'
import FileDropzone from '../components/FileDropzone.vue'
import ConfirmModal from '../components/ConfirmModal.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const router = useRouter()
const captures = ref([])
const selected = ref('')
const busy = ref(false)
const uploading = ref(false)
const error = ref('')
const result = ref(null)
const uploadFile = ref(null)
const deleteOpen = ref(false)
const deleteBusy = ref(false)
const showAllProtocols = ref(false)
const showAllHttp = ref(false)
const showAllCiphers = ref(false)
const showAllCreds = ref(false)

const busyAny = computed(() => busy.value || uploading.value)
const topProtocols = computed(() => {
  const all = result.value ? result.value.protocol_stats || [] : []
  return showAllProtocols.value ? all : all.slice(0, 14)
})
const httpList = computed(() => {
  const all = result.value ? result.value.http_requests || [] : []
  return showAllHttp.value ? all : all.slice(0, 50)
})
const cipherList = computed(() => {
  const all = result.value && result.value.tls ? result.value.tls.cipher_suites || [] : []
  return showAllCiphers.value ? all : all.slice(0, 20)
})
const credList = computed(() => {
  const all = result.value ? result.value.cleartext_credentials || [] : []
  return showAllCreds.value ? all : all.slice(0, 30)
})
const wireless = computed(() => (result.value && result.value.wireless) || null)
const eapolCount = computed(() => (wireless.value && wireless.value.stats && wireless.value.stats.eapol) || 0)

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
function percentWidth(v) {
  const n = Math.max(0, Math.min(100, (v || 0) * 100))
  return `${n}%`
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
    if (selected.value && !captures.value.some((c) => c.name === selected.value)) {
      selected.value = captures.value.length ? captures.value[0].name : ''
    } else if (!selected.value && captures.value.length) {
      selected.value = captures.value[0].name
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
  showAllProtocols.value = false
  showAllHttp.value = false
  showAllCiphers.value = false
  showAllCreds.value = false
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

async function uploadPcap() {
  const file = uploadFile.value
  if (!file) {
    toast(L('请先选择要上传的 PCAP 文件', 'Choose a PCAP file to upload'), 'info')
    return
  }
  uploading.value = true
  error.value = ''
  try {
    result.value = await api.uploadPcap(file)
    await loadCaptures()
    selected.value = result.value.capture
    uploadFile.value = null
    showAllProtocols.value = false
    showAllHttp.value = false
    showAllCiphers.value = false
    showAllCreds.value = false
    toast(L('上传并分析完成', 'Uploaded and analyzed'))
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  } finally {
    uploading.value = false
  }
}

function downloadJson() {
  if (!result.value) return
  exportJson(`pcap-analysis-${result.value.capture}`, result.value)
  toast(L('已导出 JSON', 'JSON exported'), 'info')
}

function copySha() {
  if (!result.value) return
  copyText(result.value.sha256, L('已复制 SHA-256', 'SHA-256 copied'))
}

function askDelete() {
  if (!result.value) return
  deleteOpen.value = true
}

async function confirmDelete() {
  if (!result.value) return
  const name = result.value.capture
  deleteBusy.value = true
  try {
    await api.deleteCapture(name)
    toast(L('已删除抓包文件', 'Capture deleted'), 'info')
    result.value = null
    if (selected.value === name) selected.value = ''
    deleteOpen.value = false
    await loadCaptures()
  } catch (err) {
    toastError(err)
  } finally {
    deleteBusy.value = false
  }
}

function sendToCrack() {
  if (!result.value || eapolCount.value <= 0) return
  router.push({ path: '/crack', query: { capture: result.value.capture } })
}

function openCompliance004() {
  if (!result.value) return
  router.push({ path: '/compliance', query: { case: 'WIFI_COMP_004', capture: result.value.capture } })
}

onMounted(async () => {
  await loadCaptures()
  const queryCapture = route.query.capture ? String(route.query.capture) : ''
  if (queryCapture) {
    selected.value = queryCapture
    await analyze()
  }
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('PCAP 流量合规分析', 'PCAP / Traffic Compliance') }}</p>
        <h1>{{ L('PCAP 流量合规分析', 'PCAP Traffic Analysis') }}</h1>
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
      <div class="form-grid pcap-select-row">
        <label class="field">
          <span>{{ L('已有抓包文件', 'Stored capture') }}</span>
          <select v-model="selected" :disabled="busyAny">
            <option v-if="!captures.length && !selected" value="" disabled>{{ L('暂无抓包文件', 'No captures yet') }}</option>
            <option v-if="selected && !captures.some((c) => c.name === selected)" :value="selected">{{ selected }}</option>
            <option v-for="c in captures" :key="c.name" :value="c.name">{{ c.name }} ({{ formatBytes(c.size_bytes) }})</option>
          </select>
        </label>
        <div class="field cta-field">
          <span>{{ L('操作', 'Actions') }}</span>
          <div class="row">
            <button class="button primary" type="button" :disabled="busyAny || !selected" @click="analyze">
              <AppIcon :name="busy ? 'spinner' : 'pcap'" :size="15" />
              {{ busy ? L('分析中...', 'Analyzing...') : L('开始分析', 'Analyze') }}
            </button>
            <button class="button secondary" type="button" :disabled="busyAny" @click="loadCaptures">
              <AppIcon name="refresh" :size="15" />{{ L('刷新', 'Refresh') }}
            </button>
          </div>
        </div>
      </div>
      <div class="or-divider" role="separator" aria-label="or"><span>{{ L('或上传新的抓包文件', 'or upload a new capture') }}</span></div>
      <div class="upload-zone-centered">
        <FileDropzone
          v-model="uploadFile"
          accept=".pcap,.pcapng,.cap"
          centered
          compact
          :disabled="busyAny"
          :hint="L('支持 .pcap / .pcapng / .cap，最大 64 MiB', 'Accepts .pcap / .pcapng / .cap, max 64 MiB')"
        />
        <div class="row mt-sm center-row">
          <button class="button secondary small" type="button" :disabled="busyAny || !uploadFile" @click="uploadPcap">
            <AppIcon :name="uploading ? 'spinner' : 'upload'" :size="14" />
            {{ uploading ? L('上传并分析中...', 'Uploading...') : L('上传并分析 PCAP', 'Upload & analyze PCAP') }}
          </button>
        </div>
      </div>
      <div v-if="error" class="error-panel mt">
        <strong>{{ L('分析失败', 'Analysis failed') }}</strong>
        <p>{{ error }}</p>
      </div>
    </div>

    <div v-if="!result && !busyAny && !error" class="state-panel compact mb">
      <div>
        <div class="state-symbol"><AppIcon name="pcap" :size="18" /></div>
        <h3>{{ L('尚未分析抓包', 'No capture analyzed yet') }}</h3>
        <p>{{ L('从上方选择已有抓包并点击“开始分析”，或上传新的 .pcap / .pcapng / .cap 文件。分析结果会展示协议分布、明文 HTTP、TLS 与 802.11 统计。', 'Pick a stored capture above and click Analyze, or upload a new .pcap / .pcapng / .cap file. Results show protocol distribution, cleartext HTTP, TLS and 802.11 statistics.') }}</p>
        <button class="button primary small" type="button" :disabled="!selected" @click="analyze">
          <AppIcon name="pcap" :size="14" />{{ L('开始分析选中的抓包', 'Analyze selected capture') }}
        </button>
      </div>
    </div>

    <template v-if="result">
      <div class="metric-grid five compact">
        <div class="card metric">
          <p class="metric-label">{{ L('合规结论', 'Result') }}</p>
          <span class="metric-value" :class="result.risk === 'fail' ? 'danger-text' : result.risk === 'warn' ? 'warn-text' : 'success-text'">{{ riskLabel(result.risk) }}</span>
          <small>{{ result.findings.length }} {{ L('项发现', 'findings') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('帧数', 'Frames') }}</p>
          <span class="metric-value">{{ result.frame_count }}</span>
          <small>{{ formatBytes(result.size_bytes) }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('明文 HTTP / 凭据', 'HTTP / Credentials') }}</p>
          <span class="metric-value" :class="{ 'danger-text': result.http_requests.length || result.cleartext_credentials.length }">{{ result.http_requests.length }}{{ result.http_requests_truncated ? '+' : '' }} / {{ result.cleartext_credentials.length }}{{ result.cleartext_credentials_truncated ? '+' : '' }}</span>
          <small>{{ L('明文协议', 'Legacy') }} {{ result.legacy_protocols.length }} {{ L('类', 'types') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">TLS</p>
          <span class="metric-value" :class="result.tls.weak ? 'danger-text' : 'success-text'">{{ result.tls.weak ? L('弱', 'Weak') : (result.tls.handshakes ? 'OK' : '—') }}</span>
          <small>{{ result.tls.handshakes }} {{ L('次握手', 'handshakes') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('802.11 帧', '802.11 frames') }}</p>
          <span class="metric-value">{{ wireless ? wireless.stats.frames : '—' }}</span>
          <small>{{ wireless ? L(`${wireless.stats.unique_aps} 个 AP / ${wireless.stats.unique_clients} 个客户端`, `${wireless.stats.unique_aps} APs / ${wireless.stats.unique_clients} clients`) : L('非无线抓包', 'No 802.11') }}</small>
        </div>
      </div>

      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('分析发现', 'Findings') }}</h2>
            <p>
              {{ result.capture }} · SHA-256
              <span class="mono" :title="result.sha256">{{ result.sha256.slice(0, 16) }}</span>
              <button class="icon-button tiny subtle" type="button" :aria-label="L('复制 SHA-256', 'Copy SHA-256')" :title="L('复制完整 SHA-256', 'Copy full SHA-256')" @click="copySha">
                <AppIcon name="copy" :size="12" />
              </button>
              · {{ fmtTime(result.analyzed_at) }}
            </p>
          </div>
          <div class="row gap-sm">
            <a class="button secondary small" :href="api.capturesUrl(result.capture)" download>
              <AppIcon name="download" :size="14" />{{ L('下载', 'Download') }}
            </a>
            <button v-if="eapolCount > 0" class="button secondary small" type="button" @click="sendToCrack">
              <AppIcon name="crack" :size="14" />{{ L('发送到破解', 'Send to Crack') }}
            </button>
            <button class="button secondary small" type="button" @click="openCompliance004">
              <AppIcon name="compliance" :size="14" />{{ L('用于 WIFI_COMP_004', 'Use in WIFI_COMP_004') }}
            </button>
            <button class="button secondary small" type="button" @click="downloadJson">
              <AppIcon name="download" :size="14" />{{ L('导出 JSON', 'Export JSON') }}
            </button>
            <button class="button danger small" type="button" @click="askDelete">
              <AppIcon name="trash" :size="14" />{{ L('删除', 'Delete') }}
            </button>
          </div>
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
              <router-link
                v-for="c in f.compliance"
                :key="c"
                class="tag tag-link"
                :to="{ path: '/compliance', query: { case: c, capture: result.capture } }"
              >{{ c }}</router-link>
            </div>
          </div>
        </div>
        <div v-else class="notice success">
          <span class="notice-mark"><AppIcon name="check" :size="14" /></span>
          <div><strong>{{ L('未发现明文/弱加密问题', 'No cleartext or weak crypto findings') }}</strong><p>{{ L('抓包中未观察到明文 HTTP/凭据/遗留协议、弱 TLS 或明显 802.11 异常。', 'No cleartext HTTP/credentials/legacy protocols, weak TLS or obvious 802.11 anomalies observed.') }}</p></div>
        </div>
        <div v-if="result.warnings && result.warnings.length" class="warn-list">
          <p v-for="(w, i) in result.warnings" :key="i">
            <AppIcon name="alert" :size="13" /><span>{{ w }}</span>
          </p>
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
                  <td>
                    <div class="share-cell">
                      <div class="share-track"><div class="share-fill" :style="{ width: percentWidth(p.share) }"></div></div>
                      <span class="share-value mono small">{{ percent(p.share) }}</span>
                    </div>
                  </td>
                  <td>{{ formatBytes(p.bytes) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('无协议统计', 'No protocol stats') }}</div>
          <div v-if="result.protocol_stats && result.protocol_stats.length > 14" class="truncation-note">
            <span>{{ L(`显示 ${topProtocols.length} / ${result.protocol_stats.length} 个协议`, `Showing ${topProtocols.length} of ${result.protocol_stats.length} protocols`) }}</span>
            <button class="button secondary tiny" type="button" @click="showAllProtocols = !showAllProtocols">
              {{ showAllProtocols ? L('收起', 'Collapse') : L('展开全部', 'Show all') }}
            </button>
          </div>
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
              <h3 class="section-title">{{ L('密码套件', 'Cipher suites') }} ({{ result.tls.cipher_suites.length }})</h3>
              <div class="tag-row">
                <span v-for="c in cipherList" :key="c.suite" class="chip mono" :class="{ danger: c.weak }">{{ c.suite }} × {{ c.count }}</span>
              </div>
              <div v-if="result.tls.cipher_suites.length > 20" class="truncation-note">
                <span>{{ L(`显示 ${cipherList.length} / ${result.tls.cipher_suites.length} 个套件`, `Showing ${cipherList.length} of ${result.tls.cipher_suites.length} cipher suites`) }}</span>
                <button class="button secondary tiny" type="button" @click="showAllCiphers = !showAllCiphers">
                  {{ showAllCiphers ? L('收起', 'Collapse') : L('展开全部', 'Show all') }}
                </button>
              </div>
            </div>
          </div>
          <div v-else class="empty">{{ L('未观察到 TLS 握手', 'No TLS handshake observed') }}</div>
        </div>
      </div>

      <div class="grid two mb">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('明文 HTTP 请求', 'Cleartext HTTP requests') }}</h2>
              <p>{{ result.http_requests_truncated ? L('服务端已截断至前 200 条', 'Truncated to first 200 by backend') : L('来自抓包的明文 HTTP 请求', 'Plaintext HTTP requests in capture') }}</p>
            </div>
          </div>
          <div v-if="result.http_requests.length" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('时间', 'Time') }}</th><th>{{ L('来源', 'Source') }}</th><th>{{ L('方法', 'Method') }}</th><th>Host / URI</th></tr></thead>
              <tbody>
                <tr v-for="(h, i) in httpList" :key="i">
                  <td class="small">{{ h.time }}</td>
                  <td class="mono small">{{ h.src_ip }}</td>
                  <td><span class="badge warning">{{ h.method }}</span></td>
                  <td class="small"><span class="url-cell" :title="h.host + h.uri"><span class="url-text">{{ h.host }}{{ h.uri }}</span></span></td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('未发现明文 HTTP 请求', 'No cleartext HTTP requests') }}</div>
          <div v-if="result.http_requests.length > 50" class="truncation-note">
            <span>{{ L(`显示 ${httpList.length} / ${result.http_requests.length} 条`, `Showing ${httpList.length} of ${result.http_requests.length} requests`) }}</span>
            <button class="button secondary tiny" type="button" @click="showAllHttp = !showAllHttp">
              {{ showAllHttp ? L('收起', 'Collapse') : L('展开全部', 'Show all') }}
            </button>
          </div>
        </div>

        <div class="card card-pad">
          <div class="card-head"><div><h2>{{ L('明文凭据与遗留协议', 'Credentials & legacy protocols') }}</h2><p>{{ L('HTTP Basic、FTP/POP/IMAP PASS 与 Telnet/FTP/SMTP 等', 'HTTP Basic, FTP/POP/IMAP PASS and Telnet/FTP/SMTP etc.') }}</p></div></div>
          <div v-if="result.cleartext_credentials.length" class="table-wrap mb">
            <table>
              <thead><tr><th>{{ L('协议', 'Protocol') }}</th><th>{{ L('来源与目标', 'Source / Destination') }}</th><th>{{ L('信息', 'Info') }}</th></tr></thead>
              <tbody>
                <tr v-for="(c, i) in credList" :key="i">
                  <td><span class="badge danger">{{ c.protocol }}</span></td>
                  <td>
                    <span class="flow">
                      <span class="mono small">{{ c.src_ip }}</span>
                      <AppIcon name="chevron-right" :size="12" />
                      <span class="mono small">{{ c.dst_ip }}</span>
                    </span>
                  </td>
                  <td class="small">{{ c.info }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty mb">{{ L('未发现明文凭据事件', 'No cleartext credential events') }}</div>
          <div v-if="result.cleartext_credentials.length > 30" class="truncation-note mb">
            <span>{{ L(`显示 ${credList.length} / ${result.cleartext_credentials.length} 条凭据事件`, `Showing ${credList.length} of ${result.cleartext_credentials.length} credential events`) }}</span>
            <button class="button secondary tiny" type="button" @click="showAllCreds = !showAllCreds">
              {{ showAllCreds ? L('收起', 'Collapse') : L('展开全部', 'Show all') }}
            </button>
          </div>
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

    <ConfirmModal
      :open="deleteOpen"
      :title="L('删除抓包文件？', 'Delete capture file?')"
      :confirm-label="L('删除', 'Delete')"
      danger
      :busy="deleteBusy"
      @confirm="confirmDelete"
      @cancel="deleteOpen = false"
    >
      <p>{{ L(`将永久删除抓包文件「${result ? result.capture : ''}」及其分析结果，不可恢复。`, `This permanently deletes "${result ? result.capture : ''}" and its analysis.`) }}</p>
    </ConfirmModal>
  </section>
</template>
