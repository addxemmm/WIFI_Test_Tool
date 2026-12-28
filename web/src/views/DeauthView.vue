<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'

const route = useRoute()
const interfaces = ref([])
const busy = ref(false)
const confirmOpen = ref(false)
const error = ref('')
const jobId = ref('')
const initialJob = ref(null)
const currentJob = ref(null)

const form = reactive({
  interface: String(route.query.iface || ''),
  bssid: String(route.query.bssid || ''),
  client: '',
  count: 100,
  timeout_sec: 60,
})

const result = computed(() => (currentJob.value && currentJob.value.result) || null)
const finished = computed(() => currentJob.value && currentJob.value.status !== 'running')

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    if (!form.interface) {
      form.interface = res.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

function askStart() {
  error.value = ''
  if (!form.interface || !form.bssid) {
    error.value = L('请填写无线网卡和目标 BSSID', 'Interface and target BSSID are required')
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

onMounted(loadInterfaces)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">aireplay-ng -0</p>
        <h1>{{ L('DeAuth 泛洪攻击检测', 'DeAuth Flood Test') }}</h1>
        <p>{{ L('后端自动在所选网卡的同 phy 上创建 monitor 接口，并执行 aireplay-ng DeAuth 注入。观察原先连接在被测热点上的终端是否断开：断开则测试不通过。', 'The backend creates a monitor interface on the same phy and runs aireplay-ng deauthentication. If previously connected clients disconnect, the target fails the test.') }}</p>
      </div>
    </header>

    <div class="notice warning mb">
      <span class="notice-mark">!</span>
      <div>
        <strong>{{ L('仅限授权测试', 'Authorized testing only') }}</strong>
        <p>{{ L('DeAuth 会使无线客户端断网。仅对已授权的测试热点与终端使用；本机热点正在占用该网卡时请先停止热点。', 'Deauth disconnects wireless clients. Only test authorized APs/devices; stop any local hotspot using the same interface first.') }}</p>
      </div>
    </div>

    <div class="grid two wide-left">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('测试参数', 'Test parameters') }}</h2>
            <p>{{ L('可从“热点扫描”结果页自动带入 BSSID', 'BSSID can be filled from the Scan page') }}</p>
          </div>
        </div>
        <div class="form-grid">
          <label class="field">
            <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
            <InterfaceSelect v-model="form.interface" :interfaces="interfaces" />
          </label>
          <label class="field">
            <span>{{ L('目标 AP BSSID', 'Target AP BSSID') }}<i class="req">*</i></span>
            <input v-model="form.bssid" type="text" class="mono" placeholder="aa:bb:cc:dd:ee:ff">
          </label>
          <label class="field">
            <span>{{ L('目标客户端 MAC（可选）', 'Target client MAC (optional)') }}</span>
            <input v-model="form.client" type="text" class="mono" placeholder="11:22:33:44:55:66">
            <small>{{ L('留空表示向整个 AP 广播 DeAuth', 'Empty broadcasts deauth for the whole AP') }}</small>
          </label>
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
        </div>
        <div v-if="error" class="error-panel" style="margin-top: 14px">
          <strong>{{ L('无法启动测试', 'Cannot start test') }}</strong>
          <p>{{ error }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="busy" @click="askStart">{{ L('开始 DeAuth 测试', 'Start deauth test') }}</button>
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
          <div v-else class="empty">{{ L('尚未开始测试', 'No test started yet') }}</div>
        </div>

        <div v-if="finished && result" class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('测试结果', 'Test result') }}</h2>
              <p>{{ statusLabel(currentJob.status) }}</p>
            </div>
            <span class="status-pill" :class="currentJob.status === 'succeeded' ? 'success' : 'danger'"><span class="dot"></span>{{ statusLabel(currentJob.status) }}</span>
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
          <span class="notice-mark">i</span>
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
      <p>{{ L('将向', 'Will send') }} <b>{{ form.count === 0 ? L('持续 DeAuth 泛洪', 'continuous deauth flood') : `${form.count} ${L('个 DeAuth 帧', 'deauth frames')}` }}</b> {{ L('发送到目标 AP', 'to target AP') }} <b class="mono">{{ form.bssid }}</b>{{ form.client ? ` (client ${form.client})` : '' }}，{{ L('最长持续', 'for up to') }} {{ form.timeout_sec }} {{ L('秒。', 'seconds.') }}</p>
    </ConfirmModal>
  </section>
</template>
