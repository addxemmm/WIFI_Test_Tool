<script setup>
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError, toast } from '../toast.js'

const props = defineProps({
  jobId: { type: String, default: '' },
  initialJob: { type: Object, default: null },
  title: { type: String, default: '' },
})
const emit = defineEmits(['finished', 'update:job', 'log'])

const job = ref(props.initialJob)
const log = ref('')
const offset = ref(0)
const pollError = ref('')
const logEl = ref(null)
let timer = null
let generation = 0
let active = false

const statusLabel = computed(() => {
  const s = job.value && job.value.status
  switch (s) {
    case 'running': return L('运行中', 'Running')
    case 'succeeded': return L('已完成', 'Succeeded')
    case 'failed': return L('失败', 'Failed')
    case 'canceled': return L('已停止', 'Canceled')
    case 'timeout': return L('已超时', 'Timed out')
    default: return s || ''
  }
})

const statusClass = computed(() => {
  const s = job.value && job.value.status
  if (s === 'succeeded') return 'success'
  if (s === 'failed') return 'danger'
  if (s === 'canceled' || s === 'timeout') return 'warning'
  if (s === 'running') return 'info'
  return 'neutral'
})

const elapsedLabel = computed(() => {
  const ms = job.value ? job.value.elapsed_ms || 0 : 0
  const sec = Math.floor(ms / 1000)
  if (sec < 60) return `${sec}s`
  return `${Math.floor(sec / 60)}m ${sec % 60}s`
})

function stopPolling() {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
  active = false
}

async function poll(gen) {
  if (!active || !props.jobId || gen !== generation) return
  try {
    const res = await api.get(`/jobs/${encodeURIComponent(props.jobId)}/log?offset=${offset.value}`)
    if (gen !== generation) return
    pollError.value = ''
    if (res.chunk) {
      log.value += res.chunk
      offset.value = res.next_offset
      emit('log', res.chunk)
      scrollToBottom()
    }
    job.value = res.job
    emit('update:job', res.job)
    if (res.status !== 'running') {
      stopPolling()
      emit('finished', res.job)
    }
  } catch (err) {
    if (gen !== generation) return
    pollError.value = err.message || String(err)
  }
}

function scrollToBottom() {
  nextTick(() => {
    const el = logEl.value
    if (!el) return
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 90
    if (nearBottom || job.value?.status === 'running') {
      el.scrollTop = el.scrollHeight
    }
  })
}

function start() {
  stopPolling()
  generation += 1
  const gen = generation
  log.value = ''
  offset.value = 0
  pollError.value = ''
  job.value = props.initialJob || null
  if (!props.jobId) return
  active = true
  poll(gen)
  timer = setInterval(() => poll(gen), 700)
}

async function stopJob() {
  try {
    await api.stopJob(props.jobId)
    toast(L('已请求停止任务', 'Stop requested'), 'info')
    poll(generation)
  } catch (err) {
    toastError(err)
  }
}

watch(() => props.jobId, () => start(), { immediate: true })
onUnmounted(() => stopPolling())
</script>

<template>
  <div v-if="jobId" class="job-terminal">
    <div class="job-head">
      <span class="status-pill" :class="statusClass"><span class="dot"></span>{{ statusLabel }}</span>
      <span class="job-title">{{ (job && job.title) || title || L('任务', 'Job') }}</span>
      <span class="job-meta">{{ elapsedLabel }}</span>
      <button v-if="job && job.status === 'running'" class="button small danger" type="button" @click="stopJob">
        {{ L('停止', 'Stop') }}
      </button>
    </div>
    <div v-if="job && job.command" class="job-cmd mono">$ {{ job.command }}</div>
    <pre ref="logEl" class="terminal" :aria-label="L('任务日志', 'Job log')">{{ log || (job && job.status === 'running' ? L('等待输出…', 'Waiting for output…') : L('暂无日志输出', 'No log output')) }}</pre>
    <div v-if="pollError" class="form-error">{{ L('日志轮询失败：', 'Log polling failed: ') }}{{ pollError }}</div>
  </div>
</template>
