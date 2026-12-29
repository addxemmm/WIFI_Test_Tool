<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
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
const modes = ref([])
const selectedModeId = ref('deauth_flood')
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
  client: '',
  ssid: String(route.query.ssid || ''),
  pps: 0,
  channel: queryNumber(route.query.channel, 6),
  duration_sec: 60,
  force: false,
})

const mode = computed(() => modes.value.find((m) => m.id === selectedModeId.value) || null)
const running = computed(() => currentJob.value && currentJob.value.status === 'running')
const finished = computed(() => currentJob.value && currentJob.value.status !== 'running')
const result = computed(() => (currentJob.value && currentJob.value.result) || null)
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

watch(selectedModeId, () => {
  const m = mode.value
  if (!m) return
  form.pps = m.default_pps || 0
  error.value = ''
})

async function loadAll() {
  try {
    const [ifaceRes, modeRes] = await Promise.all([api.interfaces(), api.dosModes()])
    interfaces.value = ifaceRes.interfaces || []
    modes.value = modeRes.modes || []
    store.interfaces = interfaces.value
    store.recommendedInterface = ifaceRes.recommended || ''
    if (!form.interface) {
      form.interface = ifaceRes.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
    if (mode.value) form.pps = mode.value.default_pps || 0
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
  const m = mode.value
  if (!m) return
  if (!form.interface) {
    error.value = L('请选择无线网卡', 'Select a wireless interface')
    return
  }
  if (m.requires_bssid && !form.bssid.trim()) {
    error.value = L('该模式需要填写目标 BSSID', 'This mode requires a target BSSID')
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
  if (m.requires_ssid && !form.ssid.trim()) {
    error.value = L('该模式需要填写目标 SSID', 'This mode requires an SSID')
    return
  }
  if (!form.duration_sec || form.duration_sec < 5 || form.duration_sec > 600) {
    error.value = L('持续时间必须在 5-600 秒之间', 'Duration must be between 5 and 600 seconds')
    return
  }
  confirmOpen.value = true
}

async function start() {
  busy.value = true
  error.value = ''
  const m = mode.value
  const payload = {
    mode: selectedModeId.value,
    interface: form.interface,
    duration_sec: Number(form.duration_sec) || 60,
  }
  if (m.accepts_bssid) payload.bssid = form.bssid.trim()
  if (m.accepts_client) payload.client = form.client.trim()
  if (m.accepts_ssid) payload.ssid = form.ssid.trim()
  if (m.accepts_pps) payload.pps = Number(form.pps) || 0
  if (m.accepts_channel) payload.channel = Number(form.channel) || 0
  if (form.force) payload.force = true
  try {
    const job = await api.dos(payload)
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
  return ({ succeeded: L('已完成', 'Succeeded'), failed: L('失败', 'Failed'), canceled: L('已停止', 'Canceled'), timeout: L('超时', 'Timeout'), running: L('运行中', 'Running') })[s] || s || ''
}
function statusClass(s) {
  if (s === 'succeeded') return 'success'
  if (s === 'failed') return 'danger'
  if (s === 'canceled' || s === 'timeout') return 'warning'
  return 'info'
}

onMounted(async () => {
  await loadAll()
  const runningJobs = await findRunningJobs('dos')
  if (runningJobs.length) {
    initialJob.value = runningJobs[0]
    currentJob.value = runningJobs[0]
    jobId.value = runningJobs[0].id
  }
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('mdk4 · IEEE 802.11 DoS', 'mdk4 · IEEE 802.11 DoS') }}</p>
        <h1>{{ L('Wi-Fi DoS 测试', 'Wi-Fi DoS Toolkit') }}</h1>
        <p>{{ L('集成 mdk4 常见拒绝服务测试模式：DeAuth/Disassoc 泛洪、Authentication 泛洪、Beacon 泛洪、Probe 泛洪、EAPOL Start/Logoff、TKIP Michael 计数器措施攻击。每次测试都有明确的时长上限，到期自动停止并清理 monitor 接口。', 'Common mdk4 denial-of-service modes: deauth/disassoc flood, authentication flood, beacon flood, probe flood, EAPOL start/logoff and TKIP Michael countermeasure attacks. Every run is time-bounded and cleans up its monitor interface automatically.') }}</p>
      </div>
    </header>

    <div class="notice warning mb">
      <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
      <div>
        <strong>{{ L('仅限授权的安全测试', 'Authorized testing only') }}</strong>
        <p>{{ L('泛洪测试会干扰周边无线通信，甚至导致 AP/客户端重启或驱动异常。请仅在屏蔽实验室或明确授权的网络中进行，并仅针对目标 BSSID/客户端限定范围。', 'Flood tests disrupt nearby wireless traffic and may crash APs, clients or drivers. Use only in shielded labs or explicitly authorized networks, scoped to the target BSSID/client.') }}</p>
      </div>
    </div>

    <div class="card card-pad mb">
      <div class="card-head">
        <div>
          <h2>{{ L('选择 DoS 模式', 'Select a DoS mode') }}</h2>
          <p>{{ L('每种模式均通过 mdk4 <monitor> <mode> 在后端自动创建的 monitor 接口上运行', 'Each mode runs mdk4 <monitor> <mode> on a temporary monitor interface created by the backend') }}</p>
        </div>
      </div>
      <div class="mode-grid">
        <button
          v-for="m in modes"
          :key="m.id"
          class="mode-card"
          :class="{ active: selectedModeId === m.id }"
          type="button"
          :disabled="running"
          @click="selectedModeId = m.id"
        >
          <strong>{{ m.name }} <code class="tag cli-flag">{{ m.tool }}</code></strong>
          <p>{{ m.description }}</p>
        </button>
      </div>
    </div>

    <div class="grid two wide-left mb">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('测试参数', 'Test parameters') }}</h2>
            <p v-if="mode">{{ mode.tool }} · {{ mode.id }}</p>
          </div>
        </div>

        <div v-if="conflict" class="notice warning mb-sm">
          <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
          <div>
            <strong>{{ L('射频冲突提示', 'Radio conflict') }}</strong>
            <p>{{ conflict.message }}</p>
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
            <small>{{ L('将自动创建 wttmonN 监控接口，结束后删除', 'A temporary wttmonN monitor interface is created and removed afterwards') }}</small>
          </div>

          <div v-if="mode && mode.accepts_bssid" class="field">
            <span>{{ L('目标 BSSID', 'Target BSSID') }}<i v-if="mode.requires_bssid" class="req">*</i></span>
            <input v-model="form.bssid" type="text" class="mono" :class="{ invalid: !!bssidError }" placeholder="aa:bb:cc:dd:ee:ff">
            <small v-if="bssidError" class="field-error">{{ bssidError }}</small>
            <small v-else>{{ mode.requires_bssid ? L('必填', 'Required') : L('留空则作用于范围内全部 AP', 'Empty targets all APs in range') }}</small>
          </div>

          <div v-if="mode && mode.accepts_client" class="field">
            <span>{{ L('目标客户端 MAC（可选）', 'Target client MAC (optional)') }}</span>
            <input v-model="form.client" type="text" class="mono" :class="{ invalid: !!clientError }" placeholder="11:22:33:44:55:66">
            <small v-if="clientError" class="field-error">{{ clientError }}</small>
          </div>

          <div v-if="mode && mode.accepts_ssid" class="field">
            <span>SSID<i v-if="mode.requires_ssid" class="req">*</i></span>
            <input v-model="form.ssid" type="text" maxlength="32" :placeholder="mode.requires_ssid ? 'CorpWiFi' : L('留空使用随机 SSID', 'Empty = random SSIDs')">
          </div>

          <label v-if="mode && mode.accepts_pps" class="field">
            <span>{{ L('速率 PPS（0 使用 mdk4 默认）', 'Rate PPS (0 = mdk4 default)') }}</span>
            <input v-model.number="form.pps" type="number" min="0" max="10000">
            <small v-if="mode.default_pps">{{ L('建议值：', 'Suggested: ') }}{{ mode.default_pps }} pps</small>
          </label>

          <label v-if="mode && mode.accepts_channel" class="field">
            <span>{{ L('目标信道（0 = 不锁定）', 'Target channel (0 = auto)') }}</span>
            <input v-model.number="form.channel" type="number" min="0" max="165">
          </label>

          <label class="field">
            <span>{{ L('持续时间（秒）', 'Duration (seconds)') }}<i class="req">*</i></span>
            <input v-model.number="form.duration_sec" type="number" min="5" max="600">
            <small>{{ L('范围 5-600 秒；到期自动终止（状态记为已完成）', '5-600 seconds; auto-stops at timeout (reported as succeeded)') }}</small>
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
          <button class="button primary" type="button" :disabled="busy || running || !mode" @click="askStart">
            <AppIcon name="dos" :size="15" />
            {{ running ? L('测试运行中...', 'Test running...') : L('开始 DoS 测试', 'Start DoS test') }}
          </button>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('运行输出', 'Live output') }}</h2>
              <p>{{ L('mdk4 实时统计与后端日志', 'mdk4 statistics and backend logs') }}</p>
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
              <div class="state-symbol"><AppIcon name="dos" :size="18" /></div>
              <h3>{{ L('尚未开始测试', 'No test started yet') }}</h3>
              <p>{{ L('选择上方 DoS 模式并点击“开始 DoS 测试”，实时日志与结果会显示在这里。', 'Pick a DoS mode above and click Start DoS test; live logs and results appear here.') }}</p>
            </div>
          </div>
        </div>

        <div v-if="finished && currentJob && currentJob.error && !result" class="error-panel">
          <strong>{{ L('任务错误', 'Job error') }}</strong>
          <p>{{ currentJob.error }}</p>
        </div>

        <div v-if="finished && result" class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('测试结果', 'Test result') }}</h2>
              <p>{{ mode ? mode.name : result.mode }} · {{ statusLabel(currentJob.status) }}</p>
            </div>
            <span class="status-pill" :class="statusClass(currentJob.status)"><span class="dot"></span>{{ statusLabel(currentJob.status) }}</span>
          </div>
          <dl class="summary-list">
            <div class="summary-item"><dt>{{ L('模式', 'Mode') }}</dt><dd>{{ result.mode }}</dd></div>
            <div class="summary-item"><dt>{{ L('Monitor 接口', 'Monitor interface') }}</dt><dd class="mono">{{ result.monitor_interface || '—' }}</dd></div>
            <div class="summary-item"><dt>{{ L('持续时间', 'Duration') }}</dt><dd>{{ result.duration_sec }} s</dd></div>
            <div class="summary-item"><dt>{{ L('退出码', 'Exit code') }}</dt><dd>{{ result.exit_code ?? '—' }}</dd></div>
          </dl>
          <div v-if="currentJob.error" class="error-panel mt">
            <strong>{{ L('任务错误', 'Job error') }}</strong>
            <p>{{ currentJob.error }}</p>
          </div>
        </div>

        <div class="notice info">
          <span class="notice-mark"><AppIcon name="info" :size="14" /></span>
          <div>
            <strong>{{ L('驱动要求', 'Driver requirements') }}</strong>
            <p>{{ L('注入能力依赖网卡驱动与 monitor 模式。若驱动不支持帧注入，mdk4 会报错或无效发送，日志中可见具体原因。也可使用“DeAuth 泛洪检测”页的 aireplay-ng 完成单个 BSSID 的 DeAuth 测试。', 'Injection depends on the driver and monitor mode. If unsupported, mdk4 logs errors or sends nothing useful. The DeAuth page offers an aireplay-ng alternative for a single BSSID.') }}</p>
          </div>
        </div>
      </div>
    </div>

    <ConfirmModal
      :open="confirmOpen"
      :title="L('确认开始 DoS 测试？', 'Start DoS test?')"
      :confirm-label="L('开始测试', 'Start')"
      danger
      :busy="busy"
      @confirm="start"
      @cancel="confirmOpen = false"
    >
      <p v-if="mode">{{ L('将执行', 'This will run') }} <b>{{ mode.name }}</b>（<code>{{ mode.tool }}</code>）{{ L('，持续', 'for') }} <b>{{ form.duration_sec }}</b> {{ L('秒，网卡', 'seconds on interface') }} <b class="mono">{{ form.interface }}</b>。</p>
      <ul>
        <li>{{ L('测试目标仅应为你拥有或明确授权的 AP/客户端。', 'Targets must be APs/clients you own or are explicitly authorized to test.') }}</li>
        <li>{{ L('到期后自动停止；可随时在任务终端中点击“停止”。', 'Stops automatically at timeout; you can stop early from the job terminal.') }}</li>
      </ul>
    </ConfirmModal>
  </section>
</template>
