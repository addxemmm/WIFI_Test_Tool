<script setup>
import { computed, nextTick, onUnmounted, ref, watch } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError, toast } from '../toast.js'
import { copyText, downloadText } from '../store.js'
import AppIcon from './AppIcon.vue'

const props = defineProps({
  jobId: { type: String, default: '' },
  initialJob: { type: Object, default: null },
  title: { type: String, default: '' },
})
const emit = defineEmits(['finished', 'update:job', 'log'])

const POLL_MS = 700
const POLL_ERROR_MS = 1500

const job = ref(props.initialJob)
const log = ref('')
const logBytes = ref(0)
const offset = ref(0)
const pollError = ref('')
const logEl = ref(null)
const wrap = ref(true)
const autoScroll = ref(true)
const atBottom = ref(true)
const firstCommand = ref('')
const stopping = ref(false)

let timer = null
let generation = 0
let active = false
let inFlightGen = 0
let encoder = null

const running = computed(() => Boolean(job.value && job.value.status === 'running'))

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

const bytesLabel = computed(() => {
  const n = logBytes.value
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(2)} MB`
})

const displayCommand = computed(() => {
  const cmd = job.value && job.value.command
  return cmd || firstCommand.value || ''
})

function byteLength(text) {
  if (!text) return 0
  if (typeof TextEncoder !== 'undefined') {
    if (!encoder) encoder = new TextEncoder()
    return encoder.encode(text).length
  }
  return text.length
}

function stopPolling() {
  active = false
  if (timer) {
    clearTimeout(timer)
    timer = null
  }
}

function schedule(gen, delay) {
  if (!active || gen !== generation) return
  if (timer) clearTimeout(timer)
  timer = setTimeout(() => {
    timer = null
    poll(gen)
  }, delay)
}

async function poll(gen) {
  if (!active || gen !== generation || !props.jobId) return
  if (inFlightGen === gen) return
  inFlightGen = gen
  try {
    const res = await api.get(`/jobs/${encodeURIComponent(props.jobId)}/log?offset=${offset.value}`)
    if (gen !== generation || !active) return
    pollError.value = ''
    if (res && res.chunk) {
      if (!firstCommand.value) {
        const m = res.chunk.match(/^\s*\$\s+(.+)$/m)
        if (m) firstCommand.value = m[1]
      }
      log.value += res.chunk
      logBytes.value += byteLength(res.chunk)
      offset.value = res.next_offset
      emit('log', res.chunk)
      scrollIfFollowing()
    }
    if (res && res.job) {
      job.value = res.job
      emit('update:job', res.job)
    }
    if (!res || res.status !== 'running') {
      stopPolling()
      if (res && res.job) emit('finished', res.job)
      return
    }
    schedule(gen, POLL_MS)
  } catch (err) {
    if (gen !== generation) return
    pollError.value = (err && err.message) || String(err)
    // A missing job will never come back; stop hammering the backend.
    if (err && (err.status === 404 || err.code === 404)) {
      stopPolling()
      return
    }
    schedule(gen, POLL_ERROR_MS)
  } finally {
    if (inFlightGen === gen) inFlightGen = 0
  }
}

function onScroll() {
  const el = logEl.value
  if (!el) return
  atBottom.value = el.scrollHeight - el.scrollTop - el.clientHeight < 48
}

function scrollIfFollowing() {
  if (!autoScroll.value || !atBottom.value) return
  nextTick(() => {
    const el = logEl.value
    if (!el) return
    el.scrollTop = el.scrollHeight
    atBottom.value = true
  })
}

function jumpToBottom() {
  autoScroll.value = true
  nextTick(() => {
    const el = logEl.value
    if (!el) return
    el.scrollTop = el.scrollHeight
    atBottom.value = true
  })
}

function toggleAutoScroll() {
  autoScroll.value = !autoScroll.value
  if (autoScroll.value) jumpToBottom()
}

function copyCommand() {
  copyText(displayCommand.value, L('已复制命令', 'Command copied'))
}

function copyLog() {
  if (!log.value) {
    toast(L('暂无日志可复制', 'No log to copy'), 'info')
    return
  }
  copyText(log.value, L('已复制任务日志', 'Job log copied'))
}

function downloadLog() {
  const kind = (job.value && job.value.kind) || 'job'
  const id = (job.value && job.value.id) || props.jobId || 'log'
  downloadText(`${kind}-${id}.log`, log.value || '', 'text/plain;charset=utf-8')
}

function start() {
  stopPolling()
  generation += 1
  const gen = generation
  inFlightGen = 0
  log.value = ''
  logBytes.value = 0
  offset.value = 0
  pollError.value = ''
  firstCommand.value = ''
  atBottom.value = true
  job.value = props.initialJob || null
  if (!props.jobId) return
  active = true
  poll(gen)
}

async function stopJob() {
  if (stopping.value) return
  stopping.value = true
  try {
    await api.stopJob(props.jobId)
    toast(L('已请求停止任务', 'Stop requested'), 'info')
    poll(generation)
  } catch (err) {
    toastError(err)
  } finally {
    stopping.value = false
  }
}

watch(() => props.jobId, () => start(), { immediate: true })
onUnmounted(() => stopPolling())
</script>

<template>
  <div v-if="jobId" class="job-terminal">
    <div class="job-head">
      <span class="status-pill" :class="statusClass">
        <span class="dot" :class="{ pulsing: running }"></span>{{ statusLabel }}
      </span>
      <span class="job-title">{{ (job && job.title) || title || L('任务', 'Job') }}</span>
      <span class="job-meta">{{ elapsedLabel }}</span>
      <button v-if="running" class="button small danger" type="button" :disabled="stopping" @click="stopJob">
        <AppIcon :name="stopping ? 'spinner' : 'stop'" :size="13" />
        {{ stopping ? L('停止中...', 'Stopping...') : L('停止', 'Stop') }}
      </button>
    </div>

    <div class="console">
      <div class="console-bar">
        <div class="console-cmd mono">
          <span class="console-prompt">$</span>
          <span class="console-cmd-text" :title="displayCommand">{{ displayCommand || L('（暂无命令行）', '(no command)') }}</span>
          <button
            v-if="displayCommand"
            class="console-icon"
            type="button"
            :aria-label="L('复制命令', 'Copy command')"
            :title="L('复制命令', 'Copy command')"
            @click="copyCommand"
          >
            <AppIcon name="copy" :size="14" />
          </button>
        </div>
        <div class="console-tools">
          <span v-if="job && job.truncated" class="console-badge" :title="L('后端日志已达到保留上限，较早内容已截断', 'Backend log hit its retention limit; earlier output was truncated')">{{ L('已截断', 'truncated') }}</span>
          <span class="console-bytes" :title="L('已接收日志字节数', 'Log bytes received')">{{ bytesLabel }}</span>
          <button class="console-tool" :class="{ active: wrap }" type="button" :aria-pressed="wrap" @click="wrap = !wrap">
            <AppIcon name="file-text" :size="14" />{{ L('换行', 'Wrap') }}
          </button>
          <button class="console-tool" :class="{ active: autoScroll }" type="button" :aria-pressed="autoScroll" @click="toggleAutoScroll">
            <AppIcon name="chevron-down" :size="14" />{{ L('自动滚动', 'Auto-scroll') }}
          </button>
          <button class="console-tool" type="button" @click="copyLog">
            <AppIcon name="copy" :size="14" />{{ L('复制日志', 'Copy log') }}
          </button>
          <button class="console-tool" type="button" @click="downloadLog">
            <AppIcon name="download" :size="14" />.log
          </button>
        </div>
      </div>
      <div class="terminal-wrap">
        <pre
          ref="logEl"
          class="terminal"
          :class="{ nowrap: !wrap }"
          tabindex="0"
          :aria-label="L('任务日志', 'Job log')"
          @scroll.passive="onScroll"
        >{{ log || (running ? L('等待输出...', 'Waiting for output...') : L('暂无日志输出', 'No log output')) }}</pre>
        <button v-if="!atBottom" class="jump-bottom" type="button" @click="jumpToBottom">
          <AppIcon name="chevron-down" :size="14" />
          {{ L('跳到最新', 'Jump to bottom') }}
        </button>
      </div>
    </div>

    <div v-if="pollError" class="form-error">
      {{ L('日志轮询失败：', 'Log polling failed: ') }}{{ pollError }}
    </div>
  </div>
</template>
