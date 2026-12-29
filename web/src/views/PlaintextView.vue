<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import { store, copyText, findRunningJobs } from '../store.js'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const router = useRouter()
const interfaces = ref([])
const apInfo = ref(null)
const busy = ref(false)
const error = ref('')
const jobId = ref('')
const initialJob = ref(null)
const currentJob = ref(null)

const form = reactive({
  interface: String(route.query.iface || ''),
  duration_sec: 30,
})

const running = computed(() => currentJob.value && currentJob.value.status === 'running')
const finished = computed(() => currentJob.value && currentJob.value.status !== 'running')
const result = computed(() => (currentJob.value && currentJob.value.result) || null)
const hasPlaintext = computed(() => result.value && result.value.risk === 'fail')

async function loadData() {
  try {
    const [ifaceRes, ap] = await Promise.all([api.interfaces(), api.apStatus()])
    interfaces.value = ifaceRes.interfaces || []
    apInfo.value = ap
    store.interfaces = interfaces.value
    store.recommendedInterface = ifaceRes.recommended || ''
    if (!form.interface) {
      if (ap && ap.running && ap.config) form.interface = ap.config.interface
      else form.interface = ifaceRes.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

async function start() {
  error.value = ''
  if (!form.interface) {
    error.value = L('请选择要抓包的接口', 'Select an interface to capture')
    return
  }
  busy.value = true
  try {
    const job = await api.plaintext({ interface: form.interface, duration_sec: Number(form.duration_sec) || 30 })
    initialJob.value = job
    currentJob.value = job
    jobId.value = job.id
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  } finally {
    busy.value = false
  }
}

function onFinished(job) {
  currentJob.value = job
}

function openPcap() {
  if (!result.value || !result.value.pcap) return
  router.push({ path: '/pcap', query: { capture: result.value.pcap } })
}
function openCompliance004() {
  if (!result.value || !result.value.pcap) return
  router.push({ path: '/compliance', query: { case: 'WIFI_COMP_004', capture: result.value.pcap } })
}

function fullUrl(h) {
  return `${h.host || ''}${h.uri || ''}`
}
function copyUrl(h) {
  copyText(fullUrl(h), L('已复制 URL', 'URL copied'))
}

onMounted(async () => {
  await loadData()
  const jobs = await findRunningJobs('plaintext')
  if (jobs.length) {
    initialJob.value = jobs[0]
    currentJob.value = jobs[0]
    jobId.value = jobs[0].id
  }
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('tcpdump + tshark 抓包分析', 'tcpdump + tshark') }}</p>
        <h1>{{ L('明文传输检测', 'Cleartext Traffic Detection') }}</h1>
        <p>{{ L('在指定接口（如已开启热点的无线网卡或上行接口）上使用 tcpdump 抓包，再用 tshark 提取 HTTP 请求、明文认证信息以及 FTP/Telnet/POP/IMAP/SMTP 等明文协议。发现明文应用层数据即判定不通过。', 'Capture on an interface (e.g. the hotspot Wi-Fi interface or uplink) with tcpdump, then use tshark to extract HTTP requests, cleartext credentials and legacy plaintext protocols (FTP/Telnet/POP/IMAP/SMTP). Any cleartext application traffic fails the test.') }}</p>
      </div>
    </header>

    <div v-if="apInfo && apInfo.running && apInfo.config" class="notice info mb">
      <span class="notice-mark"><AppIcon name="info" :size="14" /></span>
      <div>
        <strong>{{ L('当前热点正在运行', 'Hotspot is running') }}</strong>
        <p>{{ apInfo.config.ssid }} · <span class="mono">{{ apInfo.config.interface }}</span>。{{ L('建议选择该热点接口抓包，让客户端接入并产生报文后开始检测。', 'Capture on that hotspot interface while clients connect and generate traffic.') }}</p>
      </div>
    </div>

    <div class="card card-pad mb">
      <div class="form-grid three plaintext-controls">
        <div class="field">
          <span>{{ L('抓包接口', 'Capture interface') }}<i class="req">*</i></span>
          <InterfaceSelect v-model="form.interface" :interfaces="interfaces" include-uplink />
          <small>{{ L('热点运行时选择热点接口；否则可选择上行接口旁路观察', 'Choose the hotspot interface while running; otherwise the uplink can be observed read-only') }}</small>
        </div>
        <label class="field">
          <span>{{ L('抓包时长（秒）', 'Capture duration (seconds)') }}</span>
          <input v-model.number="form.duration_sec" type="number" min="5" max="600">
          <small>{{ L('范围 5-600 秒', 'Range 5-600 seconds') }}</small>
        </label>
        <div class="field cta-field">
          <span>&nbsp;</span>
          <button class="button primary" type="button" :disabled="busy || running" @click="start">
            <AppIcon :name="running ? 'spinner' : 'plaintext'" :size="15" />
            {{ running ? L('抓包检测中...', 'Capturing...') : L('开始检测', 'Start detection') }}
          </button>
        </div>
      </div>
      <div v-if="error" class="error-panel mt">
        <strong>{{ L('无法开始检测', 'Cannot start detection') }}</strong>
        <p>{{ error }}</p>
      </div>
    </div>

    <div class="grid two wide-left">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('抓包与解析输出', 'Capture &amp; analysis output') }}</h2>
            <p>{{ L('tcpdump 在后台运行，到期后发送 SIGINT 落盘并由 tshark 解析', 'tcpdump runs in the background, then flushes on SIGINT and is analyzed by tshark') }}</p>
          </div>
        </div>
        <JobTerminal
          v-if="jobId"
          :job-id="jobId"
          :initial-job="initialJob"
          @update:job="currentJob = $event"
          @finished="onFinished"
        />
        <div v-else class="empty">{{ L('尚未开始检测', 'No detection run yet') }}</div>

        <div v-if="finished && currentJob && currentJob.error && !result" class="error-panel mt">
          <strong>{{ L('任务失败', 'Job failed') }}</strong>
          <p>{{ currentJob.error }}</p>
        </div>

        <template v-if="finished && result">
          <div class="detail-section mt">
            <h3>{{ L('检测结论', 'Verdict') }}</h3>
            <div class="verdict-card" :class="hasPlaintext ? 'vulnerable' : 'safe'">
              <strong :class="hasPlaintext ? 'danger-text' : 'success-text'">
                {{ hasPlaintext ? L('不通过：发现明文应用层流量', 'FAIL: cleartext application traffic detected') : L('通过：未发现明文应用层流量', 'PASS: no cleartext application traffic found') }}
              </strong>
              <p v-if="result">
                {{ L('HTTP 请求', 'HTTP requests') }} {{ (result.http_requests || []).length }} · {{ L('明文凭证事件', 'Credential events') }} {{ (result.cleartext_credentials || []).length }} · {{ L('遗留明文协议', 'Legacy protocols') }} {{ (result.protocols || []).length }}
              </p>
            </div>
            <div v-if="result.pcap" class="result-actions">
              <a class="button secondary small" :href="api.capturesUrl(result.pcap)" download>
                <AppIcon name="download" :size="14" />{{ L('下载 pcap', 'Download pcap') }}
              </a>
              <button class="button secondary small" type="button" @click="openPcap">
                <AppIcon name="pcap" :size="14" />{{ L('在 PCAP 中深度分析', 'Deep Analyze in PCAP') }}
              </button>
              <button class="button secondary small" type="button" @click="openCompliance004">
                <AppIcon name="compliance" :size="14" />{{ L('用于 WIFI_COMP_004', 'Use in WIFI_COMP_004') }}
              </button>
            </div>
          </div>
        </template>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('结果摘要', 'Summary') }}</h2>
              <p>{{ L('仅统计应用层明确可解析的明文协议', 'Counts only clearly parseable cleartext application protocols') }}</p>
            </div>
          </div>
          <template v-if="result">
            <dl class="summary-list">
              <div class="summary-item"><dt>{{ L('接口', 'Interface') }}</dt><dd class="mono">{{ result.interface }}</dd></div>
              <div class="summary-item"><dt>{{ L('时长', 'Duration') }}</dt><dd>{{ result.duration_sec }} s</dd></div>
              <div class="summary-item"><dt>HTTP {{ L('请求', 'requests') }}</dt><dd>{{ (result.http_requests || []).length }}{{ result.http_requests_truncated ? '+' : '' }}</dd></div>
              <div class="summary-item"><dt>{{ L('明文凭证', 'Credentials') }}</dt><dd :class="{ 'danger-text': (result.cleartext_credentials || []).length > 0 }">{{ (result.cleartext_credentials || []).length }}</dd></div>
            </dl>
            <div v-if="result.pcap" class="mt row gap-sm">
              <span class="chip">pcap: <span class="mono">{{ result.pcap }}</span></span>
              <span v-if="result.pcap_bytes != null" class="chip">{{ (result.pcap_bytes / 1024).toFixed(1) }} KB</span>
            </div>
          </template>
          <div v-else class="empty">{{ L('等待检测结果', 'Waiting for results') }}</div>
        </div>

        <div v-if="result && result.warnings && result.warnings.length" class="notice warning">
          <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
          <div>
            <strong>{{ L('解析提示', 'Analysis warnings') }}</strong>
            <p v-for="(w, i) in result.warnings" :key="i">{{ w }}</p>
          </div>
        </div>
      </div>
    </div>

    <template v-if="result">
      <div v-if="result.cleartext_credentials && result.cleartext_credentials.length" class="card card-pad mb mt">
        <div class="card-head">
          <div>
            <h2>{{ L('明文认证 / 凭据泄露', 'Cleartext credentials') }}</h2>
            <p>{{ L('HTTP Authorization / FTP PASS / POP PASS / IMAP LOGIN 等', 'HTTP Authorization / FTP PASS / POP PASS / IMAP LOGIN etc.') }}</p>
          </div>
          <span class="badge danger">{{ result.cleartext_credentials.length }}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>{{ L('时间', 'Time') }}</th><th>{{ L('来源', 'Source') }}</th><th>{{ L('目的', 'Destination') }}</th><th>{{ L('协议', 'Protocol') }}</th><th>{{ L('内容摘要', 'Info') }}</th></tr>
            </thead>
            <tbody>
              <tr v-for="(c, i) in result.cleartext_credentials" :key="i">
                <td>{{ c.time }}</td>
                <td class="mono">{{ c.src_ip }}</td>
                <td class="mono">{{ c.dst_ip }}</td>
                <td><span class="badge danger">{{ c.protocol || '—' }}</span></td>
                <td class="mono small">{{ c.info }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card card-pad mt">
        <div class="card-head">
          <div>
            <h2>{{ L('HTTP 明文请求', 'Cleartext HTTP requests') }}</h2>
            <p>{{ L('共', 'Total') }} {{ (result.http_requests || []).length }} {{ L('条', 'requests') }}</p>
          </div>
          <span class="badge" :class="(result.http_requests || []).length ? 'danger' : 'success'">{{ (result.http_requests || []).length }}</span>
        </div>
        <div v-if="result.http_requests && result.http_requests.length" class="table-wrap">
          <table>
            <thead>
              <tr><th>{{ L('时间', 'Time') }}</th><th>{{ L('方法', 'Method') }}</th><th>Host</th><th>URI</th><th>{{ L('来源', 'Source') }}</th><th>{{ L('目的', 'Destination') }}</th></tr>
            </thead>
            <tbody>
              <tr v-for="(h, i) in result.http_requests" :key="i">
                <td>{{ h.time }}</td>
                <td><span class="badge warning">{{ h.method }}</span></td>
                <td><span class="url-cell" :title="h.host"><span class="url-text mono small">{{ h.host }}</span></span></td>
                <td>
                  <span class="url-cell" :title="fullUrl(h)">
                    <span class="url-text mono small">{{ h.uri }}</span>
                    <button class="icon-button tiny subtle" type="button" :aria-label="L('复制完整 URL', 'Copy full URL')" :title="L('复制完整 URL', 'Copy full URL')" @click="copyUrl(h)">
                      <AppIcon name="copy" :size="12" />
                    </button>
                  </span>
                </td>
                <td class="mono small">{{ h.src_ip }}{{ h.src_port ? ':' + h.src_port : '' }}</td>
                <td class="mono small">{{ h.dst_ip }}{{ h.dst_port ? ':' + h.dst_port : '' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty">{{ L('未捕获到 HTTP 明文请求', 'No cleartext HTTP requests captured') }}</div>
      </div>

      <div v-if="result.protocols && result.protocols.length" class="card card-pad mt">
        <div class="card-head">
          <div>
            <h2>{{ L('其他明文协议', 'Other cleartext protocols') }}</h2>
            <p>{{ L('FTP / Telnet / POP / IMAP / SMTP 报文统计', 'FTP / Telnet / POP / IMAP / SMTP packet counts') }}</p>
          </div>
        </div>
        <div class="row">
          <span v-for="p in result.protocols" :key="p.protocol" class="badge warning">{{ p.protocol }} · {{ p.count }}</span>
        </div>
      </div>
    </template>
  </section>
</template>
