<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import { store, getRadioConflict, findRunningJobs } from '../store.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'
import TargetApPicker from '../components/TargetApPicker.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const interfaces = ref([])
const busy = ref(false)
const confirmOpen = ref(false)
const error = ref('')
const jobId = ref('')
const initialJob = ref(null)
const currentJob = ref(null)

const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/

function queryNumber(value, fallback) {
  if (value == null || value === '') return fallback
  const n = Number(value)
  return Number.isFinite(n) ? n : fallback
}

const form = reactive({
  interface: String(route.query.iface || ''),
  bssid: String(route.query.bssid || ''),
  ssid: String(route.query.ssid || ''),
  channel: queryNumber(route.query.channel, 0),
  client: '',
  count: 100,
  timeout_sec: 60,
  force: false,
})

const result = computed(() => (currentJob.value && currentJob.value.result) || null)
const finished = computed(() => currentJob.value && currentJob.value.status !== 'running')
const running = computed(() => currentJob.value && currentJob.value.status === 'running')
const conflict = computed(() => getRadioConflict(form.interface))

const bssidError = computed(() => {
  const v = form.bssid.trim()
  if (!v) return ''
  return MAC_RE.test(v) ? '' : L('BSSID 格式应为 aa:bb:cc:dd:ee:ff', 'BSSID must look like aa:bb:cc:dd:ee:ff')
})
const clientError = computed(() => {
  const v = form.client.trim()
  if (!v) return ''
  return MAC_RE.test(v) ? '' : L('客户端 MAC 格式应为 11:22:33:44:55:66', 'Client MAC must look like 11:22:33:44:55:66')
})

const resultStatusClass = computed(() => {
  const s = currentJob.value && currentJob.value.status
  if (s === 'succeeded') return 'success'
  if (s === 'canceled' || s === 'timeout') return 'warning'
  if (s === 'failed') return 'danger'
  return 'info'
})

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    store.interfaces = interfaces.value
    store.recommendedInterface = res.recommended || ''
    if (!form.interface) {
      form.interface = res.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

function onPickAp(net) {
  form.bssid = net.bssid || ''
  form.ssid = net.ssid || ''
  if (net.channel) form.channel = Number(net.channel)
  if (!form.interface && store.lastScan && store.lastScan.iface) form.interface = store.lastScan.iface
}

function askStart() {
  error.value = ''
  if (!form.interface) {
    error.value = L('请选择无线网卡', 'Select a wireless interface')
    return
  }
  if (!form.bssid.trim()) {
    error.value = L('请填写目标 AP 的 BSSID', 'Target AP BSSID is required')
    return
  }
  if (bssidError.value) {
    error.value = bssidError.value
    return
  }
  if (clientError.value) {
    error.value = clientError.value
    return
  }
  if (!form.timeout_sec || form.timeout_sec < 5 || form.timeout_sec > 600) {
    error.value = L('超时必须在 5-600 秒之间', 'Timeout must be between 5 and 600 seconds')
    return
  }
  confirmOpen.value = true
}

async function start() {
  busy.value = true
  error.value = ''
  try {
    const job = await api.deauth({
      interface: form.interface,
      bssid: form.bssid.trim(),
      client: form.client.trim(),
      count: Number(form.count) || 0,
      timeout_sec: Number(form.timeout_sec) || 60,
      channel: Number(form.channel) || 0,
      force: !!form.force,
    })
    initialJob.value = job
    currentJob.value = job
    jobId.value = job.id
    confirmOpen.value = false
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
    confirmOpen.value = false
  } finally {
    busy.value = false
  }
}

function statusLabel(s) {
  if (s === 'succeeded') return L('已完成', 'Succeeded')
  if (s === 'failed') return L('失败', 'Failed')
  if (s === 'canceled') return L('已停止', 'Canceled')
  if (s === 'timeout') return L('超时', 'Timed out')
  return L('运行中', 'Running')
}

onMounted(async () => {
  await loadInterfaces()
  const running = await findRunningJobs('deauth')
  if (running.length) {
    initialJob.value = running[0]
    currentJob.value = running[0]
    jobId.value = running[0].id
  }
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('aireplay-ng DeAuth 注入', 'aireplay-ng -0') }}</p>
        <h1>{{ L('DeAuth 泛洪检测', 'DeAuth Flood Test') }}</h1>
        <p>{{ L('后端自动在所选网卡的同 phy 上创建 monitor 接口，并执行 aireplay-ng DeAuth 注入。观察原先连接在被测热点上的终端是否断开：断开则测试不通过。', 'The backend creates a monitor interface on the same phy and runs aireplay-ng deauthentication. If previously connected clients disconnect, the target fails the test.') }}</p>
      </div>
    </header>

    <div class="notice warning mb">
      <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
      <div>
        <strong>{{ L('仅限授权测试', 'Authorized testing only') }}</strong>
        <p>{{ L('DeAuth 会使无线客户端断网。仅对已授权的测试热点与终端使用；本机热点正在占用该网卡时请先停止热点。', 'Deauth disconnects wireless clients. Only test authorized APs/devices; stop any local hotspot using the same interface first.') }}</p>
      </div>
    </div>

    <div v-if="conflict" class="notice warning mb">
      <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
      <div>
        <strong>{{ L('射频冲突提示', 'Radio conflict') }}</strong>
        <p>{{ conflict.message }}</p>
      </div>
    </div>

    <div class="grid two wide-left">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('测试参数', 'Test parameters') }}</h2>
            <p>{{ L('可从“热点扫描”结果页自动带入 BSSID / 信道', 'BSSID / channel can be filled from the last Scan results') }}</p>
          </div>
        </div>

        <div class="row between mb">
          <TargetApPicker @select="onPickAp" />
          <span v-if="form.ssid" class="chip"><AppIcon name="wifi" :size="13" /><span>{{ L('目标 SSID', 'Target SSID') }}: {{ form.ssid }}</span></span>
        </div>

        <div class="form-grid">
          <div class="field">
            <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
            <InterfaceSelect v-model="form.interface" :interfaces="interfaces" :include-uplink="form.force" />
          </div>
          <div class="field">
            <span>{{ L('目标 AP BSSID', 'Target AP BSSID') }}<i class="req">*</i></span>
            <input v-model="form.bssid" type="text" class="mono" :class="{ invalid: !!bssidError }" placeholder="aa:bb:cc:dd:ee:ff">
            <small v-if="bssidError" class="field-error">{{ bssidError }}</small>
            <small v-else-if="form.ssid">{{ L('目标 SSID', 'Target SSID') }}: {{ form.ssid }}</small>
          </div>
          <div class="field">
            <span>{{ L('目标客户端 MAC（可选）', 'Target client MAC (optional)') }}</span>
            <input v-model="form.client" type="text" class="mono" :class="{ invalid: !!clientError }" placeholder="11:22:33:44:55:66">
            <small v-if="clientError" class="field-error">{{ clientError }}</small>
            <small v-else>{{ L('留空表示向整个 AP 广播 DeAuth', 'Empty broadcasts deauth for the whole AP') }}</small>
          </div>
          <div class="field">
            <span>{{ L('目标信道（可选，0 为不指定）', 'Target channel (optional, 0 = unset)') }}</span>
            <input v-model.number="form.channel" type="number" min="0" max="165">
            <small>{{ L('指定后后端会先切换到该信道再注入', 'The backend tunes to this channel before injecting') }}</small>
          </div>
          <label class="field">
            <span>{{ L('发送次数（0 = 持续）', 'Deauth count (0 = continuous)') }}</span>
            <input v-model.number="form.count" type="number" min="0" max="100000">
            <small>{{ L('0 表示持续泛洪直到超时或手动停止', '0 floods until timeout or manual stop') }}</small>
          </label>
          <label class="field">
            <span>{{ L('超时（秒）', 'Timeout (seconds)') }}</span>
            <input v-model.number="form.timeout_sec" type="number" min="5" max="600">
            <small>{{ L('范围 5-600 秒', 'Range 5-600 seconds') }}</small>
          </label>
          <div class="field full">
            <div class="check-row">
              <label class="check"><input v-model="form.force" type="checkbox"> {{ L('允许占用上行链路（危险）', 'Allow uplink interface (danger)') }}</label>
            </div>
          </div>
        </div>
        <div v-if="error" class="error-panel mt">
          <strong>{{ L('无法启动测试', 'Cannot start test') }}</strong>
          <p>{{ error }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="busy || running" @click="askStart">
            <AppIcon :name="running ? 'spinner' : 'deauth'" :size="15" />{{ running ? L('测试运行中...', 'Test running...') : L('开始 DeAuth 测试', 'Start deauth test') }}
          </button>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('实时输出', 'Live output') }}</h2>
              <p>{{ L('后端通过 monitor 虚拟接口执行 aireplay-ng，结束后自动清理接口', 'Runs aireplay-ng via a temporary monitor interface and cleans it up afterwards') }}</p>
            </div>
          </div>
          <JobTerminal
            v-if="jobId"
            :job-id="jobId"
            :initial-job="initialJob"
            @update:job="currentJob = $event"
          />
          <div v-else class="state-panel compact bare">
            <div>
              <div class="state-symbol"><AppIcon name="deauth" :size="18" /></div>
              <h3>{{ L('尚未开始测试', 'No test started yet') }}</h3>
              <p>{{ L('选择目标 AP 并填写 BSSID 后点击“开始 DeAuth 测试”，实时输出会显示在这里。', 'Pick a target AP and BSSID, then click Start deauth test; live output appears here.') }}</p>
            </div>
          </div>
        </div>

        <div v-if="finished && currentJob && currentJob.error && !result" class="error-panel">
          <strong>{{ L('任务失败', 'Job failed') }}</strong>
          <p>{{ currentJob.error }}</p>
        </div>

        <div v-if="finished && result" class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('测试结果', 'Test result') }}</h2>
              <p>{{ statusLabel(currentJob.status) }}</p>
            </div>
            <span class="status-pill" :class="resultStatusClass"><span class="dot"></span>{{ statusLabel(currentJob.status) }}</span>
          </div>
          <dl class="summary-list">
            <div class="summary-item"><dt>{{ L('目标 BSSID', 'Target BSSID') }}</dt><dd class="mono">{{ result.bssid }}</dd></div>
            <div class="summary-item"><dt>{{ L('客户端', 'Client') }}</dt><dd class="mono">{{ result.client || L('广播', 'broadcast') }}</dd></div>
            <div class="summary-item"><dt>{{ L('Monitor 接口', 'Monitor interface') }}</dt><dd class="mono">{{ result.monitor_interface || '—' }}</dd></div>
            <div class="summary-item"><dt>{{ L('退出码', 'Exit code') }}</dt><dd>{{ result.exit_code ?? '—' }}</dd></div>
          </dl>
          <div v-if="currentJob.error" class="error-panel mt">
            <strong>{{ L('任务失败', 'Job failed') }}</strong>
            <p>{{ currentJob.error }}</p>
          </div>
        </div>

        <div class="notice info">
          <span class="notice-mark"><AppIcon name="info" :size="14" /></span>
          <div>
            <strong>{{ L('驱动要求', 'Driver requirements') }}</strong>
            <p>{{ L('监听与注入依赖网卡驱动的 monitor 模式与帧注入能力；某些驱动可能不支持在已有接口上新建 monitor 接口，日志会给出具体错误。', 'Monitor mode and frame injection depend on the driver. Some drivers cannot create a secondary monitor interface; the log shows the exact error.') }}</p>
          </div>
        </div>
      </div>
    </div>

    <ConfirmModal
      :open="confirmOpen"
      :title="L('确认开始 DeAuth 测试？', 'Start deauth test?')"
      :confirm-label="L('开始测试', 'Start test')"
      danger
      :busy="busy"
      @confirm="start"
      @cancel="confirmOpen = false"
    >
      <p>
        {{ L('将向', 'Will send') }}
        <b>{{ form.count === 0 ? L('持续 DeAuth 泛洪', 'continuous deauth flood') : `${form.count} ${L('个 DeAuth 帧', 'deauth frames')}` }}</b>
        {{ L('发送到目标 AP', 'to target AP') }}
        <b class="mono">{{ form.bssid }}</b><template v-if="form.client">{{ L(`（客户端 ${form.client}）`, ` (client ${form.client})`) }}</template><template v-if="form.ssid"> · <b>{{ form.ssid }}</b></template>{{ L('，最长持续 ', ', for up to ') }}{{ form.timeout_sec }} {{ L('秒。', 'seconds.') }}
      </p>
    </ConfirmModal>
  </section>
</template>
