<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import JobTerminal from '../components/JobTerminal.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const router = useRouter()
const jobs = ref([])
const kinds = ['', 'deauth', 'handshake', 'crack', 'plaintext', 'dos', 'wids']
const kind = ref('')
const loading = ref(true)
const pollError = ref('')
const selectedId = ref('')
const selectedJob = ref(null)
const stoppingId = ref('')
let pollTimer = null
let inFlight = false

const kindLabels = {
  deauth: ['DeAuth 测试', 'DeAuth test'],
  handshake: ['握手抓包', 'Handshake capture'],
  crack: ['密码破解', 'Password crack'],
  plaintext: ['明文检测', 'Plaintext detection'],
  dos: ['DoS 测试', 'DoS test'],
  wids: ['无线入侵检测', 'WIDS'],
}

function kindLabel(k) {
  if (!k) return L('全部', 'All')
  const pair = kindLabels[k]
  return pair ? L(pair[0], pair[1]) : k
}

function jobCapture(job) {
  if (!job || !job.result) return ''
  if (job.kind === 'handshake') return job.result.capture || ''
  if (job.kind === 'plaintext' || job.kind === 'wids') return job.result.pcap || ''
  return job.result.capture || job.result.pcap || ''
}
const selectedCapture = computed(() => jobCapture(selectedJob.value))

async function load(silent = false) {
  if (inFlight) return
  inFlight = true
  try {
    const res = await api.jobs(kind.value)
    jobs.value = res.jobs || []
    pollError.value = ''
    if (selectedId.value) {
      const found = jobs.value.find((j) => j.id === selectedId.value)
      if (found && (!selectedJob.value || selectedJob.value.status !== found.status || selectedJob.value.id !== found.id)) {
        selectedJob.value = found
      } else if (found && !selectedJob.value) {
        selectedJob.value = found
      }
    } else {
      const wanted = route.query.id ? String(route.query.id) : ''
      if (wanted) {
        const found = jobs.value.find((j) => j.id === wanted)
        if (found) select(found)
      } else {
        const runningJob = jobs.value.find((j) => j && j.status === 'running')
        if (runningJob) select(runningJob)
      }
    }
  } catch (err) {
    pollError.value = err.message || String(err)
    if (!silent) toastError(err)
  } finally {
    inFlight = false
    loading.value = false
  }
}

function startPolling() {
  stopPolling()
  pollTimer = setInterval(() => {
    if (typeof document !== 'undefined' && document.hidden) return
    load(true)
  }, 2500)
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer)
    pollTimer = null
  }
}

function onVisibility() {
  if (typeof document !== 'undefined' && document.hidden) return
  load(true)
}

function select(job) {
  selectedId.value = job.id
  selectedJob.value = job
}

async function stopJob(job, ev) {
  if (ev) ev.stopPropagation()
  if (stoppingId.value) return
  stoppingId.value = job.id
  try {
    await api.stopJob(job.id)
    toast(L('已请求停止任务', 'Stop requested'), 'info')
    load(true)
  } catch (err) {
    toastError(err)
  } finally {
    stoppingId.value = ''
  }
}

async function selectByRoute() {
  const wanted = route.query.id ? String(route.query.id) : ''
  if (wanted) {
    const found = jobs.value.find((j) => j.id === wanted)
    if (found) {
      select(found)
      return
    }
    try {
      const job = await api.job(wanted)
      if (job && job.id) select(job)
    } catch (_) { /* job may have expired after restart */ }
    return
  }
  if (selectedId.value) return
  const running = jobs.value.find((j) => j && j.status === 'running')
  if (running) select(running)
}

watch(
  () => route.query.id,
  () => {
    selectByRoute()
  },
)

function onUpdateJob(job) {
  selectedJob.value = job
  const idx = jobs.value.findIndex((j) => j.id === job.id)
  if (idx >= 0) jobs.value[idx] = job
}

function setKind(v) {
  kind.value = v
  load()
}

function statusLabel(s) {
  return ({ succeeded: L('已完成', 'Succeeded'), failed: L('失败', 'Failed'), canceled: L('已停止', 'Canceled'), timeout: L('超时', 'Timeout'), running: L('运行中', 'Running') })[s] || s || ''
}
function statusClass(s) {
  if (s === 'succeeded') return 'success'
  if (s === 'failed') return 'danger'
  if (s === 'canceled' || s === 'timeout') return 'warning'
  return 'info'
}
function fmtTime(iso) {
  if (!iso) return '—'
  return new Date(iso).toLocaleString()
}
function fmtElapsed(ms) {
  const sec = Math.floor((ms || 0) / 1000)
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`
}
function pretty(v) {
  try { return JSON.stringify(v, null, 2) } catch (_) { return String(v) }
}

function openInPcap() {
  if (!selectedCapture.value) return
  router.push({ path: '/pcap', query: { capture: selectedCapture.value } })
}
function sendToCrack() {
  if (!selectedCapture.value) return
  const bssid = selectedJob.value && selectedJob.value.result && selectedJob.value.result.bssid
  router.push({ path: '/crack', query: { capture: selectedCapture.value, bssid: bssid || undefined } })
}
function useCompliance004() {
  if (!selectedCapture.value) return
  router.push({ path: '/compliance', query: { case: 'WIFI_COMP_004', capture: selectedCapture.value } })
}

onMounted(async () => {
  await load()
  await selectByRoute()
  startPolling()
  document.addEventListener('visibilitychange', onVisibility)
})
onUnmounted(() => {
  stopPolling()
  document.removeEventListener('visibilitychange', onVisibility)
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('内存任务管理', 'In-memory Job Manager') }}</p>
        <h1>{{ L('任务中心', 'Job Center') }}</h1>
        <p>{{ L('所有后台测试任务（DeAuth、抓包、破解、明文检测、DoS、WIDS）都保存在后端内存中；容器重启后任务历史清空，任务产生的抓包文件保留在 /data/captures。', 'All background jobs (deauth, capture, crack, plaintext, DoS, WIDS) live in backend memory. Restarting the container clears history; capture files remain in /data/captures.') }}</p>
      </div>
      <div class="page-actions">
        <button class="button secondary" type="button" @click="load()">
          <AppIcon name="refresh" :size="15" />{{ L('刷新', 'Refresh') }}
        </button>
      </div>
    </header>

    <div v-if="pollError" class="notice warning mb">
      <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
      <div class="grow">
        <strong>{{ L('任务列表刷新失败', 'Failed to refresh jobs') }}</strong>
        <p>{{ pollError }}</p>
      </div>
      <button class="button secondary small" type="button" @click="load()">{{ L('重试', 'Retry') }}</button>
    </div>

    <div class="card card-pad mb">
      <div class="toolbar">
        <div class="choice-group">
          <button v-for="k in kinds" :key="k" class="choice" :class="{ active: kind === k }" type="button" @click="setKind(k)">
            {{ kindLabel(k) }}
          </button>
        </div>
        <span class="badge" :class="jobs.length ? 'info' : 'neutral'">{{ jobs.length }} {{ L('个任务', 'jobs') }}</span>
      </div>
      <div v-if="jobs.length" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ L('状态', 'Status') }}</th>
              <th>{{ L('任务', 'Job') }}</th>
              <th>{{ L('类型', 'Kind') }}</th>
              <th>{{ L('开始时间', 'Started') }}</th>
              <th>{{ L('耗时', 'Elapsed') }}</th>
              <th class="table-actions">{{ L('操作', 'Actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="j in jobs"
              :key="j.id"
              class="clickable"
              :class="{ selected: selectedId === j.id }"
              tabindex="0"
              @click="select(j)"
              @keydown.enter.prevent="select(j)"
              @keydown.space.prevent="select(j)"
            >
              <td><span class="status-pill" :class="statusClass(j.status)"><span class="dot" :class="{ pulsing: j.status === 'running' }"></span>{{ statusLabel(j.status) }}</span></td>
              <td>
                <span class="table-primary">{{ j.title }}</span>
                <span class="table-secondary mono">{{ j.id }}</span>
              </td>
              <td><span class="tag">{{ kindLabel(j.kind) }}</span></td>
              <td class="small">{{ fmtTime(j.started_at) }}</td>
              <td>{{ fmtElapsed(j.elapsed_ms) }}</td>
              <td class="table-actions">
                <button v-if="j.status === 'running'" class="button danger tiny" type="button" :disabled="stoppingId === j.id" @click="stopJob(j, $event)">
                  <AppIcon :name="stoppingId === j.id ? 'spinner' : 'stop'" :size="12" />{{ stoppingId === j.id ? L('停止中', 'Stopping') : L('停止', 'Stop') }}
                </button>
                <button v-else class="button secondary tiny" type="button" @click.stop="select(j)">{{ L('查看', 'View') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="state-panel compact bare">
        <div v-if="loading" class="empty">{{ L('加载中...', 'Loading...') }}</div>
        <div v-else>
          <div class="state-symbol"><AppIcon name="jobs" :size="18" /></div>
          <h3>{{ L('暂无后台任务', 'No jobs yet') }}</h3>
          <p>{{ L('从扫描、DeAuth、握手抓包、明文检测、DoS 或 WIDS 发起的测试任务都会出现在这里，并可查看实时日志与结果。', 'Tests started from Scan, DeAuth, Handshake, Plaintext, DoS or WIDS appear here with live logs and results.') }}</p>
          <div class="row gap-sm state-actions">
            <router-link class="button primary small" to="/scan">{{ L('去扫描热点', 'Run a scan') }}</router-link>
            <router-link class="button secondary small" to="/ap">{{ L('热点管理', 'Hotspot') }}</router-link>
          </div>
        </div>
      </div>
    </div>

    <div v-if="selectedId" class="card card-pad">
      <div class="card-head">
        <div>
          <h2>{{ L('任务详情', 'Job details') }}</h2>
          <p class="mono">{{ selectedId }}</p>
        </div>
        <span v-if="selectedJob" class="status-pill" :class="statusClass(selectedJob.status)"><span class="dot" :class="{ pulsing: selectedJob.status === 'running' }"></span>{{ statusLabel(selectedJob.status) }}</span>
      </div>
      <JobTerminal :job-id="selectedId" :initial-job="selectedJob" @update:job="onUpdateJob" @finished="onUpdateJob" />
      <div v-if="selectedJob && selectedJob.error" class="error-panel mt">
        <strong>{{ L('任务错误', 'Job error') }}</strong>
        <p>{{ selectedJob.error }}</p>
      </div>
      <div v-if="selectedJob && selectedJob.result" class="mt">
        <div v-if="selectedCapture" class="result-actions mb-sm">
          <a class="button secondary small" :href="api.capturesUrl(selectedCapture)" download>
            <AppIcon name="download" :size="14" />{{ L('下载 PCAP', 'Download PCAP') }}
          </a>
          <button class="button secondary small" type="button" @click="openInPcap">
            <AppIcon name="pcap" :size="14" />{{ L('在 PCAP 中打开', 'Open in PCAP') }}
          </button>
          <button class="button secondary small" type="button" @click="sendToCrack">
            <AppIcon name="crack" :size="14" />{{ L('发送到破解', 'Send to Crack') }}
          </button>
          <button class="button secondary small" type="button" @click="useCompliance004">
            <AppIcon name="compliance" :size="14" />{{ L('用于 WIFI_COMP_004', 'Use in WIFI_COMP_004') }}
          </button>
        </div>
        <details class="disclosure">
          <summary>
            <AppIcon name="file-text" :size="14" />
            {{ L('原始结果 JSON', 'Raw result JSON') }}
            <AppIcon class="chevron" name="chevron-down" :size="13" />
          </summary>
          <pre class="pre mt-sm">{{ pretty(selectedJob.result) }}</pre>
        </details>
      </div>
    </div>
  </section>
</template>
