<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'

const route = useRoute()
const interfaces = ref([])
const captures = ref([])
const wordlists = ref([])

const hsForm = reactive({
  interface: String(route.query.iface || ''),
  bssid: String(route.query.bssid || ''),
  channel: Number(route.query.channel) || 6,
  client: '',
  timeout_sec: 120,
  auto_deauth: true,
})

const crackForm = reactive({
  capture: '',
  bssid: String(route.query.bssid || ''),
  wordlist: '',
  timeout_sec: 900,
})
const wordMode = ref('wordlist')
const customWords = ref('')
const expandRules = ref(false)
const uploading = ref(false)
const uploadInput = ref(null)

const hsConfirm = ref(false)
const crackConfirm = ref(false)
const hsBusy = ref(false)
const crackBusy = ref(false)
const hsError = ref('')
const crackError = ref('')

const hsJobId = ref('')
const hsInitialJob = ref(null)
const hsJob = ref(null)
const crackJobId = ref('')
const crackInitialJob = ref(null)
const crackJob = ref(null)
const crackProgress = reactive({ tested: 0, total: 0 })
const crackLogTail = ref('')

const hsRunning = computed(() => hsJob.value && hsJob.value.status === 'running')
const hsResult = computed(() => (hsJob.value && hsJob.value.result) || null)
const hsFinished = computed(() => hsJob.value && hsJob.value.status !== 'running')
const crackRunning = computed(() => crackJob.value && crackJob.value.status === 'running')
const crackResult = computed(() => (crackJob.value && crackJob.value.result) || null)
const crackFinished = computed(() => crackJob.value && crackJob.value.status !== 'running')
const crackPercent = computed(() => {
  const total = crackProgress.total || (crackResult.value && crackResult.value.keys_total) || 0
  const tested = crackProgress.tested || (crackResult.value && crackResult.value.keys_tested) || 0
  if (!total) return 0
  return Math.min(100, Math.round((tested / total) * 100))
})

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    if (!hsForm.interface) {
      hsForm.interface = res.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

async function refreshCaptures() {
  try {
    const res = await api.captures()
    captures.value = res.captures || []
    if (!crackForm.capture && captures.value.length) {
      // Do not auto-select; user may want to capture first.
    }
  } catch (err) {
    toastError(err)
  }
}

async function refreshWordlists() {
  try {
    const res = await api.wordlists()
    wordlists.value = res.wordlists || []
    if (!crackForm.wordlist) {
      const preferred = wordlists.value.find((w) => w.builtin) || wordlists.value[0]
      if (preferred) crackForm.wordlist = preferred.name
    }
  } catch (err) {
    toastError(err)
  }
}

function askHandshake() {
  hsError.value = ''
  if (!hsForm.interface || !hsForm.bssid) {
    hsError.value = L('请填写无线网卡与目标 BSSID', 'Interface and BSSID are required')
    return
  }
  hsConfirm.value = true
}

async function startHandshake() {
  hsBusy.value = true
  hsError.value = ''
  try {
    const job = await api.handshake({
      interface: hsForm.interface,
      bssid: hsForm.bssid.trim(),
      channel: Number(hsForm.channel) || 6,
      client: hsForm.client.trim(),
      timeout_sec: Number(hsForm.timeout_sec) || 120,
      auto_deauth: hsForm.auto_deauth,
    })
    hsInitialJob.value = job
    hsJob.value = job
    hsJobId.value = job.id
    hsConfirm.value = false
  } catch (err) {
    hsError.value = err.message || String(err)
    toastError(err)
    hsConfirm.value = false
  } finally {
    hsBusy.value = false
  }
}

function onHandshakeFinished(job) {
  hsJob.value = job
  refreshCaptures()
  const res = job && job.result
  if (res && res.capture) {
    crackForm.capture = res.capture
    crackForm.bssid = res.bssid || hsForm.bssid.trim()
    if (res.complete) toast(L('已捕获完整 4 次握手包', 'Complete 4-way handshake captured'))
    else toast(L('抓包结束，但未捕获到完整握手包', 'Capture ended without a complete handshake'), 'info')
  }
}

function askCrack() {
  crackError.value = ''
  if (!crackForm.capture || !crackForm.bssid) {
    crackError.value = L('请选择抓包文件并填写目标 BSSID', 'Capture file and BSSID are required')
    return
  }
  if (wordMode.value === 'wordlist' && !crackForm.wordlist) {
    crackError.value = L('请选择字典文件或上传自定义字典', 'Select or upload a wordlist')
    return
  }
  if (wordMode.value === 'custom' && !customWords.value.trim()) {
    crackError.value = L('请填写自定义密码列表（每行一个）', 'Enter custom words (one per line)')
    return
  }
  crackConfirm.value = true
}

async function startCrack() {
  crackBusy.value = true
  crackError.value = ''
  crackProgress.tested = 0
  crackProgress.total = 0
  crackLogTail.value = ''
  try {
    const payload = {
      capture: crackForm.capture,
      bssid: crackForm.bssid.trim(),
      timeout_sec: Number(crackForm.timeout_sec) || 900,
    }
    if (wordMode.value === 'custom') payload.words = customWords.value
    else payload.wordlist = crackForm.wordlist
    payload.expand_rules = expandRules.value
    const job = await api.crack(payload)
    crackInitialJob.value = job
    crackJob.value = job
    crackJobId.value = job.id
    crackConfirm.value = false
  } catch (err) {
    crackError.value = err.message || String(err)
    toastError(err)
    crackConfirm.value = false
  } finally {
    crackBusy.value = false
  }
}

function onCrackLog(chunk) {
  crackLogTail.value = (crackLogTail.value + chunk).slice(-4000)
  const normalized = crackLogTail.value.replace(/\r/g, '\n')
  const matches = [...normalized.matchAll(/(\d+)\/(\d+)\s+keys tested/g)]
  if (matches.length) {
    const last = matches[matches.length - 1]
    crackProgress.tested = Number(last[1])
    crackProgress.total = Number(last[2])
  }
}

function onCrackFinished(job) {
  crackJob.value = job
  const res = job && job.result
  if (res && res.found) toast(L('破解成功：', 'Key found: ') + res.key)
  else if (res && res.key_not_found) toast(L('字典耗尽，未找到密码', 'KEY NOT FOUND'), 'info')
  else if (job && job.status === 'failed') toastError(L('破解失败：', 'Crack failed: ') + (job.error || ''))
}

async function uploadWordlist() {
  const file = uploadInput.value && uploadInput.value.files && uploadInput.value.files[0]
  if (!file) {
    toast(L('请先选择要上传的字典文件', 'Choose a file to upload'), 'info')
    return
  }
  uploading.value = true
  try {
    const wl = await api.uploadWordlist(file)
    toast(L('字典已上传：', 'Wordlist uploaded: ') + wl.name)
    if (uploadInput.value) uploadInput.value.value = ''
    await refreshWordlists()
    crackForm.wordlist = wl.name
    wordMode.value = 'wordlist'
  } catch (err) {
    toastError(err)
  } finally {
    uploading.value = false
  }
}

async function deleteWordlist(wl) {
  try {
    await api.deleteWordlist(wl.name)
    toast(L('已删除字典 ', 'Deleted wordlist ') + wl.name, 'info')
    await refreshWordlists()
    if (crackForm.wordlist === wl.name) {
      const preferred = wordlists.value.find((w) => w.builtin) || wordlists.value[0]
      crackForm.wordlist = preferred ? preferred.name : ''
    }
  } catch (err) {
    toastError(err)
  }
}

async function deleteCapture(name) {
  try {
    await api.deleteCapture(name)
    toast(L('已删除抓包文件', 'Capture deleted'), 'info')
    if (crackForm.capture === name) crackForm.capture = ''
    await refreshCaptures()
  } catch (err) {
    toastError(err)
  }
}

function useCapture(cap) {
  crackForm.capture = cap.name
  if (!crackForm.bssid) crackForm.bssid = hsForm.bssid.trim()
  toast(L('已选择抓包文件：', 'Selected capture: ') + cap.name, 'info')
}

function fmtSize(bytes) {
  if (bytes == null) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}
function fmtTime(iso) {
  if (!iso) return '—'
  return new Date(iso).toLocaleString()
}
function hsStatusLabel(s) {
  return ({ succeeded: L('已完成', 'Succeeded'), failed: L('失败', 'Failed'), canceled: L('已停止', 'Canceled'), timeout: L('超时', 'Timeout'), running: L('运行中', 'Running') })[s] || s || ''
}
function hsStatusClass(s) {
  if (s === 'succeeded') return 'success'
  if (s === 'failed') return 'danger'
  if (s === 'canceled' || s === 'timeout') return 'warning'
  return 'info'
}

onMounted(() => {
  loadInterfaces()
  refreshCaptures()
  refreshWordlists()
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">airodump-ng + aircrack-ng</p>
        <h1>{{ L('握手抓包与密码破解', 'Handshake Capture &amp; Crack') }}</h1>
        <p>{{ L('第一步使用 airodump-ng 捕获 WPA/WPA2 4 次握手（可自动 DeAuth 已关联客户端加速），第二步使用 aircrack-ng 离线字典爆破验证密码强度。', 'Step 1 captures a WPA/WPA2 4-way handshake with airodump-ng (optionally deauthing a client), step 2 runs an offline aircrack-ng dictionary attack to verify password strength.') }}</p>
      </div>
    </header>

    <div class="notice warning mb">
      <span class="notice-mark">!</span>
      <div>
        <strong>{{ L('抓包会独占所选网卡射频', 'Capturing occupies the selected radio') }}</strong>
        <p>{{ L('抓包期间后端会创建 monitor 虚拟接口并自动停止；若本机热点正在使用该网卡请先停止热点。自动 DeAuth 仅应用于已授权测试。', 'A monitor interface is created for the capture and removed afterwards. Stop any hotspot on that interface first. Auto-deauth must only be used against authorized targets.') }}</p>
      </div>
    </div>

    <div class="grid two wide-left mb">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('① 抓取 WPA 握手包', '① Capture WPA handshake') }}</h2>
            <p>{{ L('监听目标 BSSID 所在信道，检测 EAPOL 消息 1-4', 'Listen on the target channel and detect EAPOL messages 1-4') }}</p>
          </div>
        </div>
        <div class="form-grid">
          <label class="field">
            <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
            <InterfaceSelect v-model="hsForm.interface" :interfaces="interfaces" />
          </label>
          <label class="field">
            <span>{{ L('目标 BSSID', 'Target BSSID') }}<i class="req">*</i></span>
            <input v-model="hsForm.bssid" type="text" class="mono" placeholder="aa:bb:cc:dd:ee:ff">
          </label>
          <label class="field">
            <span>{{ L('信道', 'Channel') }}<i class="req">*</i></span>
            <input v-model.number="hsForm.channel" type="number" min="1" max="165">
          </label>
          <label class="field">
            <span>{{ L('目标客户端 MAC（可选）', 'Target client MAC (optional)') }}</span>
            <input v-model="hsForm.client" type="text" class="mono" placeholder="11:22:33:44:55:66">
          </label>
          <label class="field">
            <span>{{ L('抓包时长（秒）', 'Capture timeout (seconds)') }}</span>
            <input v-model.number="hsForm.timeout_sec" type="number" min="10" max="1800">
          </label>
          <div class="field">
            <span>{{ L('自动踢下线', 'Auto deauth') }}</span>
            <div class="check-row">
              <label class="check"><input v-model="hsForm.auto_deauth" type="checkbox"> {{ L('捕获期间自动 DeAuth 客户端以促使重连', 'Deauth associated clients during capture') }}</label>
            </div>
          </div>
        </div>
        <div v-if="hsError" class="error-panel" style="margin-top: 14px">
          <strong>{{ L('无法开始抓包', 'Cannot start capture') }}</strong>
          <p>{{ hsError }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="hsBusy || hsRunning" @click="askHandshake">
            {{ hsRunning ? L('抓包进行中…', 'Capturing…') : L('开始抓包', 'Start capture') }}
          </button>
        </div>

        <div v-if="hsJobId" class="mt">
          <JobTerminal :job-id="hsJobId" :initial-job="hsInitialJob" @update:job="hsJob = $event" @finished="onHandshakeFinished" />
        </div>

        <div v-if="hsFinished" class="mt">
          <div class="notice" :class="hsResult && hsResult.complete ? 'success' : 'info'">
            <span class="notice-mark">{{ hsResult && hsResult.complete ? '✓' : 'i' }}</span>
            <div>
              <strong>{{ hsStatusLabel(hsJob.status) }} · {{ hsResult && hsResult.complete ? L('已捕获完整握手包', 'Complete handshake captured') : L('未捕获完整握手包', 'No complete handshake') }}</strong>
              <p v-if="hsResult">
                {{ L('抓包文件：', 'Capture: ') }}<span class="mono">{{ hsResult.capture || '—' }}</span>
                · {{ L('EAPOL 消息：', 'EAPOL messages: ') }}<span class="mono">{{ (hsResult.handshake_messages || []).join(', ') || '—' }}</span>
                · {{ L('耗时：', 'Elapsed: ') }}{{ hsResult.elapsed_sec ?? '—' }}s
              </p>
              <p v-if="hsJob.error">{{ hsJob.error }}</p>
            </div>
          </div>
        </div>
      </div>

      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('② 离线密码破解', '② Offline dictionary attack') }}</h2>
            <p>{{ L('aircrack-ng 在 CPU 上逐条验证字典密码', 'aircrack-ng tests each dictionary candidate on the CPU') }}</p>
          </div>
        </div>
        <div class="form-grid">
          <label class="field wide">
            <span>{{ L('抓包文件', 'Capture file') }}<i class="req">*</i></span>
            <select v-model="crackForm.capture">
              <option value="">{{ L('请选择 .cap / .pcap 文件', 'Select a .cap / .pcap file') }}</option>
              <option v-for="cap in captures" :key="cap.name" :value="cap.name">{{ cap.name }} ({{ fmtSize(cap.size_bytes) }})</option>
            </select>
            <small v-if="!captures.length">{{ L('暂无抓包文件，请先在上方抓取握手包', 'No capture files yet — capture a handshake first') }}</small>
          </label>
          <label class="field">
            <span>{{ L('目标 BSSID', 'Target BSSID') }}<i class="req">*</i></span>
            <input v-model="crackForm.bssid" type="text" class="mono" placeholder="aa:bb:cc:dd:ee:ff">
          </label>
          <label class="field">
            <span>{{ L('超时（秒）', 'Timeout (seconds)') }}</span>
            <input v-model.number="crackForm.timeout_sec" type="number" min="10" max="7200">
          </label>
          <div class="field wide">
            <span>{{ L('字典来源', 'Wordlist source') }}</span>
            <div class="choice-group">
              <button class="choice" :class="{ active: wordMode === 'wordlist' }" type="button" @click="wordMode = 'wordlist'">{{ L('字典文件', 'Wordlist file') }}</button>
              <button class="choice" :class="{ active: wordMode === 'custom' }" type="button" @click="wordMode = 'custom'">{{ L('自定义密码', 'Custom words') }}</button>
            </div>
          </div>
          <template v-if="wordMode === 'wordlist'">
            <label class="field wide">
              <span>{{ L('选择字典', 'Select wordlist') }}</span>
              <select v-model="crackForm.wordlist">
                <option value="">{{ L('请选择字典', 'Select a wordlist') }}</option>
                <option v-for="wl in wordlists" :key="wl.name" :value="wl.name">{{ wl.name }} · {{ fmtSize(wl.size_bytes) }}{{ wl.builtin ? ' · ' + L('内置', 'builtin') : '' }}</option>
              </select>
              <small>{{ L('内置字典位于镜像中，上传的字典保存在 /data/wordlists', 'The built-in list ships with the image; uploads live in /data/wordlists') }}</small>
            </label>
          </template>
          <label v-else class="field wide">
            <span>{{ L('自定义密码列表（每行一个）', 'Custom word list (one per line)') }}</span>
            <textarea v-model="customWords" placeholder="12345678&#10;password&#10;admin12345"></textarea>
            <small>{{ L('自定义内容仅写入临时文件，任务结束后自动删除', 'Custom words are written to a temporary file and removed after the job') }}</small>
          </label>
          <div class="field full">
            <span>{{ L('规则扩展弱口令', 'Rule-expanded weak passwords') }}</span>
            <label class="check">
              <input v-model="expandRules" type="checkbox">
              {{ L('启用规则扩展（大小写 / leet / 0-999 数字后缀 / 1990-2026 年份 / 常见特殊后缀）', 'Enable rule expansion (case / leet / 0-999 suffixes / years 1990-2026 / common special suffixes)') }}
            </label>
            <small>{{ L('对内置 370 词字典约生成 150 万条候选，覆盖合规要求的“不少于 100 万弱密码”验证；生成需数秒，候选上限 300 万条。', 'With the 370-word built-in list this yields ~1.5M candidates (covering the 1M weak-password requirement); generation takes a few seconds, capped at 3M.') }}</small>
          </div>
        </div>
        <div v-if="crackError" class="error-panel" style="margin-top: 14px">
          <strong>{{ L('无法开始破解', 'Cannot start crack') }}</strong>
          <p>{{ crackError }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="crackBusy || crackRunning" @click="askCrack">
            {{ crackRunning ? L('破解进行中…', 'Cracking…') : L('开始破解', 'Start crack') }}
          </button>
        </div>

        <div v-if="crackJobId" class="mt">
          <div v-if="crackRunning || crackProgress.total" class="mb">
            <div class="row between small muted" style="margin-bottom: 6px">
              <span>{{ L('字典进度', 'Dictionary progress') }}</span>
              <span class="mono">{{ crackProgress.tested.toLocaleString() }} / {{ crackProgress.total.toLocaleString() }} ({{ crackPercent }}%)</span>
            </div>
            <div class="progress"><div class="progress-bar" :style="{ width: crackPercent + '%' }"></div></div>
          </div>
          <JobTerminal
            :job-id="crackJobId"
            :initial-job="crackInitialJob"
            @update:job="crackJob = $event"
            @log="onCrackLog"
            @finished="onCrackFinished"
          />
        </div>

        <div v-if="crackFinished && crackResult" class="mt">
          <div v-if="crackResult.found" class="key-found">
            <span>{{ L('KEY FOUND · 密码破解成功（测试不通过）', 'KEY FOUND · Password recovered') }}</span>
            <strong>{{ crackResult.key }}</strong>
            <p class="small muted" style="margin: 8px 0 0">{{ L('BSSID', 'BSSID') }} <span class="mono">{{ crackResult.bssid }}</span> · {{ L('字典', 'wordlist') }} {{ crackResult.wordlist }} · {{ crackResult.keys_tested }} / {{ crackResult.keys_total }}<template v-if="crackResult.expand_rules"> · {{ L('规则扩展', 'expanded') }} {{ (crackResult.expanded_candidates || 0).toLocaleString() }}</template></p>
          </div>
          <div v-else-if="crackResult.key_not_found" class="notice success">
            <span class="notice-mark">✓</span>
            <div>
              <strong>{{ L('KEY NOT FOUND · 字典耗尽未破解出密码', 'KEY NOT FOUND · No password in dictionary') }}</strong>
              <p>{{ L('已测试', 'Tested') }} {{ crackResult.keys_tested }} / {{ crackResult.keys_total }} {{ L('条候选密码。', 'candidates.') }}<template v-if="crackResult.expand_rules"> · {{ L('规则扩展', 'expanded') }} {{ (crackResult.expanded_candidates || 0).toLocaleString() }}</template></p>
            </div>
          </div>
          <div v-else-if="crackJob.error" class="error-panel">
            <strong>{{ L('破解失败', 'Crack failed') }}</strong>
            <p>{{ crackJob.error }}</p>
          </div>
        </div>
      </div>
    </div>

    <div class="grid two wide-left">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('抓包文件', 'Capture files') }}</h2>
            <p>{{ L('保存在 /data/captures，可下载后在外部工具中分析', 'Stored in /data/captures; download for external analysis') }}</p>
          </div>
          <button class="button secondary small" type="button" @click="refreshCaptures">{{ L('刷新', 'Refresh') }}</button>
        </div>
        <div v-if="captures.length" class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{{ L('文件', 'File') }}</th>
                <th>{{ L('大小', 'Size') }}</th>
                <th>{{ L('修改时间', 'Modified') }}</th>
                <th class="table-actions">{{ L('操作', 'Actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="cap in captures" :key="cap.name">
                <td class="mono">{{ cap.name }}</td>
                <td>{{ fmtSize(cap.size_bytes) }}</td>
                <td>{{ fmtTime(cap.modified) }}</td>
                <td class="table-actions">
                  <button class="button secondary tiny" type="button" @click="useCapture(cap)">{{ L('用于破解', 'Use') }}</button>
                  <a class="button ghost tiny" :href="api.capturesUrl(cap.name)" download>{{ L('下载', 'Download') }}</a>
                  <button class="button danger tiny" type="button" @click="deleteCapture(cap.name)">{{ L('删除', 'Delete') }}</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty">{{ L('暂无抓包文件', 'No capture files') }}</div>
      </div>

      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('字典管理', 'Wordlists') }}</h2>
            <p>{{ L('上传自定义字典（最大 64 MiB），保存于 /data/wordlists', 'Upload custom wordlists (max 64 MiB) to /data/wordlists') }}</p>
          </div>
        </div>
        <div class="upload-row mb">
          <input ref="uploadInput" type="file" accept=".txt,.lst,.dic,.list,text/plain">
          <button class="button secondary small" type="button" :disabled="uploading" @click="uploadWordlist">
            {{ uploading ? L('上传中…', 'Uploading…') : L('上传字典', 'Upload') }}
          </button>
        </div>
        <ul v-if="wordlists.length" class="list-plain">
          <li v-for="wl in wordlists" :key="wl.name">
            <span>
              <b class="mono">{{ wl.name }}</b>
              <span class="muted small"> · {{ fmtSize(wl.size_bytes) }}</span>
              <span class="tag" style="margin-left: 6px">{{ wl.builtin ? L('内置', 'builtin') : L('已上传', 'uploaded') }}</span>
            </span>
            <button v-if="!wl.builtin" class="button danger tiny" type="button" @click="deleteWordlist(wl)">{{ L('删除', 'Delete') }}</button>
          </li>
        </ul>
        <div v-else class="empty">{{ L('暂无字典', 'No wordlists') }}</div>
      </div>
    </div>

    <ConfirmModal
      :open="hsConfirm"
      :title="L('确认开始抓包？', 'Start handshake capture?')"
      :confirm-label="L('开始抓包', 'Start')"
      :busy="hsBusy"
      @confirm="startHandshake"
      @cancel="hsConfirm = false"
    >
      <p>{{ L('将在', 'Will capture on interface') }} <b class="mono">{{ hsForm.interface }}</b> {{ L('上监听 BSSID', 'against BSSID') }} <b class="mono">{{ hsForm.bssid }}</b> {{ L('（信道', '(channel') }} {{ hsForm.channel }}），{{ L('最长', 'up to') }} {{ hsForm.timeout_sec }} {{ L('秒', 'seconds') }}{{ hsForm.auto_deauth ? L('，并自动 DeAuth 已关联客户端。', ', auto-deauthing associated clients.') : '。' }}</p>
    </ConfirmModal>

    <ConfirmModal
      :open="crackConfirm"
      :title="L('确认开始离线破解？', 'Start offline crack?')"
      :confirm-label="L('开始破解', 'Start crack')"
      :busy="crackBusy"
      @confirm="startCrack"
      @cancel="crackConfirm = false"
    >
      <p>{{ L('将使用 aircrack-ng 对', 'aircrack-ng will test') }} <b class="mono">{{ crackForm.capture }}</b> {{ L('中的 WPA 握手（BSSID', 'handshake for BSSID') }} <b class="mono">{{ crackForm.bssid }}</b>）{{ L('进行字典破解，来源：', '; wordlist source:') }} <b>{{ wordMode === 'custom' ? L('自定义密码', 'custom words') : crackForm.wordlist }}</b><template v-if="expandRules"> + {{ L('规则扩展（约百万级候选）', 'rule expansion (~1M+ candidates)') }}</template>。</p>
    </ConfirmModal>
  </section>
</template>
