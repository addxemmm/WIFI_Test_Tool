<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import JobTerminal from '../components/JobTerminal.vue'

const jobs = ref([])
const kinds = ['', 'deauth', 'handshake', 'crack', 'plaintext', 'dos', 'fragattacks']
const kind = ref('')
const loading = ref(true)
const selectedId = ref('')
const selectedJob = ref(null)
let pollTimer = null

const kindLabels = {
  deauth: ['DeAuth 测试', 'DeAuth test'],
  handshake: ['握手抓包', 'Handshake capture'],
  crack: ['密码破解', 'Password crack'],
  plaintext: ['明文检测', 'Plaintext detection'],
  dos: ['DoS 测试', 'DoS test'],
  fragattacks: ['FragAttacks 验证', 'FragAttacks'],
}

function kindLabel(k) {
  if (!k) return L('全部', 'All')
  const pair = kindLabels[k]
  return pair ? L(pair[0], pair[1]) : k
}

async function load() {
  try {
    const res = await api.jobs(kind.value)
    jobs.value = res.jobs || []
    if (selectedId.value) {
      const found = jobs.value.find((j) => j.id === selectedId.value)
      if (found && !selectedJob.value) selectedJob.value = found
    }
  } catch (err) {
    toastError(err)
  } finally {
    loading.value = false
  }
}

function select(job) {
  selectedId.value = job.id
  selectedJob.value = job
}

async function stopJob(job, ev) {
  if (ev) ev.stopPropagation()
  try {
    await api.stopJob(job.id)
    toast(L('已请求停止任务', 'Stop requested'), 'info')
    load()
  } catch (err) {
    toastError(err)
  }
}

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

onMounted(() => {
  load()
  pollTimer = setInterval(load, 2500)
})
onUnmounted(() => clearInterval(pollTimer))
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">In-memory Job Manager</p>
        <h1>{{ L('任务中心', 'Job Center') }}</h1>
        <p>{{ L('所有后台测试任务（DeAuth、抓包、破解、明文检测、DoS、FragAttacks）都保存在后端内存中；容器重启后任务历史清空，任务产生的抓包文件保留在 /data/captures。', 'All background jobs (deauth, capture, crack, plaintext, DoS, FragAttacks) live in backend memory. Restarting the container clears history; capture files remain in /data/captures.') }}</p>
      </div>
      <div class="page-actions">
        <button class="button secondary" type="button" @click="load">{{ L('刷新', 'Refresh') }}</button>
      </div>
    </header>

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
              @click="select(j)"
            >
              <td><span class="status-pill" :class="statusClass(j.status)"><span class="dot"></span>{{ statusLabel(j.status) }}</span></td>
              <td>
                <span class="table-primary">{{ j.title }}</span>
                <span class="table-secondary mono">{{ j.id }}</span>
              </td>
              <td><span class="tag">{{ kindLabel(j.kind) }}</span></td>
              <td class="small">{{ fmtTime(j.started_at) }}</td>
              <td>{{ fmtElapsed(j.elapsed_ms) }}</td>
              <td class="table-actions">
                <button v-if="j.status === 'running'" class="button danger tiny" type="button" @click="stopJob(j, $event)">{{ L('停止', 'Stop') }}</button>
                <button v-else class="button secondary tiny" type="button" @click.stop="select(j)">{{ L('查看', 'View') }}</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty">{{ loading ? L('加载中…', 'Loading…') : L('暂无任务', 'No jobs yet') }}</div>
    </div>

    <div v-if="selectedId" class="card card-pad">
      <div class="card-head">
        <div>
          <h2>{{ L('任务详情', 'Job details') }}</h2>
          <p class="mono">{{ selectedId }}</p>
        </div>
        <span v-if="selectedJob" class="status-pill" :class="statusClass(selectedJob.status)"><span class="dot"></span>{{ statusLabel(selectedJob.status) }}</span>
      </div>
      <JobTerminal :job-id="selectedId" :initial-job="selectedJob" @update:job="onUpdateJob" @finished="onUpdateJob" />
      <div v-if="selectedJob && selectedJob.error" class="error-panel mt">
        <strong>{{ L('任务错误', 'Job error') }}</strong>
        <p>{{ selectedJob.error }}</p>
      </div>
      <div v-if="selectedJob && selectedJob.result" class="detail-section mt">
        <h3>{{ L('结果数据', 'Result payload') }}</h3>
        <pre class="pre">{{ pretty(selectedJob.result) }}</pre>
      </div>
    </div>
  </section>
</template>
