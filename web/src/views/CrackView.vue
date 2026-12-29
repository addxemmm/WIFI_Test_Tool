<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import { store, copyText, getRadioConflict, findRunningJobs } from '../store.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'
import TargetApPicker from '../components/TargetApPicker.vue'
import FileDropzone from '../components/FileDropzone.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const interfaces = ref([])
const captures = ref([])
const wordlists = ref([])

const hsForm = reactive({
  interface: String(route.query.iface || ''),
  bssid: String(route.query.bssid || ''),
  ssid: String(route.query.ssid || ''),
  channel: Number(route.query.channel) || 6,
  client: '',
  timeout_sec: 120,
  auto_deauth: true,
  force: false,
})

const crackForm = reactive({
  capture: String(route.query.capture || ''),
  bssid: String(route.query.bssid || ''),
  wordlist: '',
  timeout_sec: 900,
})
const wordMode = ref('wordlist')
const customWords = ref('')
const expandRules = ref(false)
const uploading = ref(false)
const wordlistFile = ref(null)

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

const deleteTarget = ref(null)
const deleteBusy = ref(false)

const MAC_RE = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/

const hsBssidError = computed(() => {
  const v = hsForm.bssid.trim()
  if (!v) return ''
  return MAC_RE.test(v) ? '' : L('BSSID 格式应为 aa:bb:cc:dd:ee:ff', 'BSSID must look like aa:bb:cc:dd:ee:ff')
})
const hsClientError = computed(() => {
  const v = hsForm.client.trim()
  if (!v) return ''
  return MAC_RE.test(v) ? '' : L('客户端 MAC 格式应为 11:22:33:44:55:66', 'Client MAC must look like 11:22:33:44:55:66')
})
const crackBssidError = computed(() => {
  const v = crackForm.bssid.trim()
  if (!v) return ''
  return MAC_RE.test(v) ? '' : L('BSSID 格式应为 aa:bb:cc:dd:ee:ff', 'BSSID must look like aa:bb:cc:dd:ee:ff')
})
const hsConflict = computed(() => getRadioConflict(hsForm.interface))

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

const deleteOpen = computed(() => Boolean(deleteTarget.value))
const deleteTitle = computed(() => {
  if (!deleteTarget.value) return ''
  return deleteTarget.value.type === 'capture'
    ? L('删除抓包文件？', 'Delete capture file?')
    : L('删除字典文件？', 'Delete wordlist?')
})
const deleteMessage = computed(() => {
  if (!deleteTarget.value) return ''
  const name = deleteTarget.value.name
  if (deleteTarget.value.type === 'capture') {
    return L(`将永久删除抓包文件「${name}」，不可恢复。`, `This permanently deletes capture "${name}".`)
  }
  return L(`将永久删除字典文件「${name}」，不可恢复。`, `This permanently deletes wordlist "${name}".`)
})

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    store.interfaces = interfaces.value
    store.recommendedInterface = res.recommended || ''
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

function onPickAp(net) {
  hsForm.bssid = net.bssid || ''
  hsForm.ssid = net.ssid || ''
  if (net.channel && Number(net.channel) >= 1 && Number(net.channel) <= 165) {
    hsForm.channel = Number(net.channel)
  }
  if (!hsForm.interface && store.lastScan && store.lastScan.iface) hsForm.interface = store.lastScan.iface
}

function askHandshake() {
  hsError.value = ''
  if (!hsForm.interface || !hsForm.bssid.trim()) {
    hsError.value = L('请填写无线网卡与目标 BSSID', 'Interface and BSSID are required')
    return
  }
  if (hsBssidError.value) {
    hsError.value = hsBssidError.value
    return
  }
  if (hsClientError.value) {
    hsError.value = hsClientError.value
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
      force: !!hsForm.force,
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

function bssidFromCapture(name) {
  const m = /^hs-([0-9a-fA-F]{12})-/i.exec(name || '')
  if (!m) return ''
  const hex = m[1].toLowerCase()
  const parts = hex.match(/.{2}/g)
  return parts ? parts.join(':') : ''
}

function onHandshakeFinished(job) {
  hsJob.value = job
  refreshCaptures()
  const res = job && job.result
  if (res && res.capture) {
    crackForm.capture = res.capture
    crackForm.bssid = res.bssid || bssidFromCapture(res.capture) || hsForm.bssid.trim()
    if (res.complete) toast(L('已捕获完整 4 次握手包', 'Complete 4-way handshake captured'))
    else toast(L('抓包结束，但未捕获到完整握手包', 'Capture ended without a complete handshake'), 'info')
  }
}

function askCrack() {
  crackError.value = ''
  if (!crackForm.capture || !crackForm.bssid.trim()) {
    crackError.value = L('请选择抓包文件并填写目标 BSSID', 'Capture file and BSSID are required')
    return
  }
  if (crackBssidError.value) {
    crackError.value = crackBssidError.value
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
  const file = wordlistFile.value
  if (!file) {
    toast(L('请先选择要上传的字典文件', 'Choose a file to upload'), 'info')
    return
  }
  uploading.value = true
  try {
    const wl = await api.uploadWordlist(file)
    toast(L('字典已上传：', 'Wordlist uploaded: ') + wl.name)
    await refreshWordlists()
    crackForm.wordlist = wl.name
    wordMode.value = 'wordlist'
    wordlistFile.value = null
  } catch (err) {
    toastError(err)
  } finally {
    uploading.value = false
  }
}

function askDeleteCapture(cap) {
  deleteTarget.value = { type: 'capture', name: cap.name }
}
function askDeleteWordlist(wl) {
  deleteTarget.value = { type: 'wordlist', name: wl.name }
}

async function confirmDelete() {
  const target = deleteTarget.value
  if (!target) return
  deleteBusy.value = true
  try {
    if (target.type === 'capture') {
      await api.deleteCapture(target.name)
      captures.value = captures.value.filter((c) => c.name !== target.name)
      if (crackForm.capture === target.name) crackForm.capture = ''
      toast(L('已删除抓包文件', 'Capture deleted'), 'info')
    } else {
      await api.deleteWordlist(target.name)
      wordlists.value = wordlists.value.filter((w) => w.name !== target.name)
      if (crackForm.wordlist === target.name) {
        const preferred = wordlists.value.find((w) => w.builtin) || wordlists.value[0]
        crackForm.wordlist = preferred ? preferred.name : ''
      }
      toast(L('已删除字典文件', 'Wordlist deleted'), 'info')
    }
    deleteTarget.value = null
  } catch (err) {
    toastError(err)
  } finally {
    deleteBusy.value = false
  }
}

function useCapture(cap) {
  crackForm.capture = cap.name
  const extracted = bssidFromCapture(cap.name)
  if (extracted) crackForm.bssid = extracted
  else if (hsForm.bssid.trim()) crackForm.bssid = hsForm.bssid.trim()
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

onMounted(async () => {
  await Promise.all([loadInterfaces(), refreshCaptures(), refreshWordlists()])
  const [hsJobs, crackJobs] = await Promise.all([findRunningJobs('handshake'), findRunningJobs('crack')])
  if (hsJobs.length) {
    hsInitialJob.value = hsJobs[0]
    hsJob.value = hsJobs[0]
    hsJobId.value = hsJobs[0].id
  }
  if (crackJobs.length) {
    crackInitialJob.value = crackJobs[0]
    crackJob.value = crackJobs[0]
    crackJobId.value = crackJobs[0].id
  }
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('airodump-ng + aircrack-ng', 'airodump-ng + aircrack-ng') }}</p>
        <h1>{{ L('握手抓包与密码破解', 'Handshake &amp; Crack') }}</h1>
        <p>{{ L('第一步使用 airodump-ng 捕获 WPA/WPA2 4 次握手（可自动 DeAuth 已关联客户端加速），第二步使用 aircrack-ng 离线字典爆破验证密码强度。', 'Step 1 captures a WPA/WPA2 4-way handshake with airodump-ng (optionally deauthing a client), step 2 runs an offline aircrack-ng dictionary attack to verify password strength.') }}</p>
      </div>
    </header>

    <div class="notice warning mb">
      <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
      <div>
        <strong>{{ L('抓包会独占所选网卡射频', 'Capturing occupies the selected radio') }}</strong>
        <p>{{ L('抓包期间后端会创建 monitor 虚拟接口并自动停止；若本机热点正在使用该网卡请先停止热点。自动 DeAuth 仅应用于已授权测试。', 'A monitor interface is created for the capture and removed afterwards. Stop any hotspot on that interface first. Auto-deauth must only be used against authorized targets.') }}</p>
      </div>
    </div>

    <div class="grid two wide-left mb">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2 class="row gap-sm"><span class="step-badge">1</span><span>{{ L('抓取 WPA 握手包', 'Capture WPA handshake') }}</span></h2>
            <p>{{ L('监听目标 BSSID 所在信道，检测 EAPOL 消息 1-4', 'Listen on the target channel and detect EAPOL messages 1-4') }}</p>
          </div>
        </div>

        <div v-if="hsConflict" class="notice warning mb-sm">
          <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
          <div>
            <strong>{{ L('射频冲突提示', 'Radio conflict') }}</strong>
            <p>{{ hsConflict.message }}</p>
          </div>
        </div>

        <div class="row between mb">
          <TargetApPicker @select="onPickAp" />
          <span v-if="hsForm.ssid" class="chip"><AppIcon name="wifi" :size="13" /><span>{{ L('目标 SSID', 'Target SSID') }}: {{ hsForm.ssid }}</span></span>
        </div>

        <div class="form-grid">
          <div class="field">
            <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
            <InterfaceSelect v-model="hsForm.interface" :interfaces="interfaces" :include-uplink="hsForm.force" />
          </div>
          <div class="field">
            <span>{{ L('目标 BSSID', 'Target BSSID') }}<i class="req">*</i></span>
            <input v-model="hsForm.bssid" type="text" class="mono" :class="{ invalid: !!hsBssidError }" placeholder="aa:bb:cc:dd:ee:ff">
            <small v-if="hsBssidError" class="field-error">{{ hsBssidError }}</small>
          </div>
          <label class="field">
            <span>{{ L('信道', 'Channel') }}<i class="req">*</i></span>
            <input v-model.number="hsForm.channel" type="number" min="1" max="165">
          </label>
          <div class="field">
            <span>{{ L('目标客户端 MAC（可选）', 'Target client MAC (optional)') }}</span>
            <input v-model="hsForm.client" type="text" class="mono" :class="{ invalid: !!hsClientError }" placeholder="11:22:33:44:55:66">
            <small v-if="hsClientError" class="field-error">{{ hsClientError }}</small>
          </div>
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
          <div class="field full">
            <div class="check-row">
              <label class="check"><input v-model="hsForm.force" type="checkbox"> {{ L('允许占用上行链路（危险）', 'Allow uplink interface (danger)') }}</label>
            </div>
          </div>
        </div>
        <div v-if="hsError" class="error-panel mt">
          <strong>{{ L('无法开始抓包', 'Cannot start capture') }}</strong>
          <p>{{ hsError }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="hsBusy || hsRunning" @click="askHandshake">
            <AppIcon name="crack" :size="15" />
            {{ hsRunning ? L('抓包进行中...', 'Capturing...') : L('开始抓包', 'Start capture') }}
          </button>
        </div>

        <div v-if="hsJobId" class="mt">
          <JobTerminal :job-id="hsJobId" :initial-job="hsInitialJob" @update:job="hsJob = $event" @finished="onHandshakeFinished" />
        </div>

        <div v-if="hsFinished" class="mt">
          <div v-if="hsJob && hsJob.error && !hsResult" class="error-panel">
            <strong>{{ L('抓包失败', 'Capture failed') }}</strong>
            <p>{{ hsJob.error }}</p>
          </div>
          <div v-else class="notice" :class="hsResult && hsResult.complete ? 'success' : 'info'">
            <span class="notice-mark">
              <AppIcon :name="hsResult && hsResult.complete ? 'check' : 'info'" :size="14" />
            </span>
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
            <h2 class="row gap-sm"><span class="step-badge">2</span><span>{{ L('离线密码破解', 'Offline dictionary attack') }}</span></h2>
            <p>{{ L('aircrack-ng 在 CPU 上逐条验证字典密码', 'aircrack-ng tests each dictionary candidate on the CPU') }}</p>
          </div>
        </div>
        <div class="form-grid">
          <label class="field wide">
            <span>{{ L('抓包文件', 'Capture file') }}<i class="req">*</i></span>
            <select v-model="crackForm.capture">
              <option value="">{{ L('请选择 .cap / .pcap 文件', 'Select a .cap / .pcap file') }}</option>
              <option v-if="crackForm.capture && !captures.some((c) => c.name === crackForm.capture)" :value="crackForm.capture">{{ crackForm.capture }}</option>
              <option v-for="cap in captures" :key="cap.name" :value="cap.name">{{ cap.name }} ({{ fmtSize(cap.size_bytes) }})</option>
            </select>
            <small v-if="!captures.length">{{ L('暂无抓包文件，请先在上方抓取握手包', 'No capture files yet — capture a handshake first') }}</small>
          </label>
          <div class="field">
            <span>{{ L('目标 BSSID', 'Target BSSID') }}<i class="req">*</i></span>
            <input v-model="crackForm.bssid" type="text" class="mono" :class="{ invalid: !!crackBssidError }" placeholder="aa:bb:cc:dd:ee:ff">
            <small v-if="crackBssidError" class="field-error">{{ crackBssidError }}</small>
          </div>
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
        <div v-if="crackError" class="error-panel mt">
          <strong>{{ L('无法开始破解', 'Cannot start crack') }}</strong>
          <p>{{ crackError }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="crackBusy || crackRunning" @click="askCrack">
            <AppIcon name="key" :size="15" />
            {{ crackRunning ? L('破解进行中...', 'Cracking...') : L('开始破解', 'Start crack') }}
          </button>
        </div>

        <div v-if="crackJobId" class="mt">
          <div v-if="crackRunning || crackProgress.total" class="mb">
            <div class="progress-label">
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

        <div v-if="crackFinished && crackJob && crackJob.error && !crackResult" class="error-panel mt">
          <strong>{{ L('破解失败', 'Crack failed') }}</strong>
          <p>{{ crackJob.error }}</p>
        </div>

        <div v-if="crackFinished && crackResult" class="mt">
          <div v-if="crackResult.found" class="key-found">
            <div class="key-found-head">
              <span>{{ L('KEY FOUND · 密码破解成功（测试不通过）', 'KEY FOUND · Password recovered') }}</span>
              <button class="button secondary small" type="button" @click="copyText(crackResult.key, L('已复制密码', 'Password copied'))">
                <AppIcon name="copy" :size="13" />{{ L('复制密码', 'Copy') }}
              </button>
            </div>
            <strong>{{ crackResult.key }}</strong>
            <p class="small muted mt-sm">
              BSSID <span class="mono">{{ crackResult.bssid }}</span> · {{ L('字典', 'wordlist') }} {{ crackResult.wordlist }}<template v-if="crackResult.expand_rules"> · {{ L('规则扩展', 'expanded') }} {{ (crackResult.expanded_candidates || 0).toLocaleString() }}</template>
            </p>
          </div>
          <div v-else-if="crackResult.key_not_found" class="notice success">
            <span class="notice-mark"><AppIcon name="check" :size="14" /></span>
            <div>
              <strong>{{ L('KEY NOT FOUND · 字典耗尽未破解出密码', 'KEY NOT FOUND · No password in dictionary') }}</strong>
              <p>{{ L('字典中未包含该 Wi-Fi 密码。', 'The wordlist did not contain this Wi-Fi password.') }}<template v-if="crackResult.expand_rules"> {{ L('规则扩展', 'Expanded') }} {{ (crackResult.expanded_candidates || 0).toLocaleString() }}.</template></p>
            </div>
          </div>
          <div v-else-if="crackJob.error" class="error-panel">
            <strong>{{ L('破解失败', 'Crack failed') }}</strong>
            <p>{{ crackJob.error }}</p>
          </div>
          <p class="muted small mt-sm">
            {{ L('已测试密钥', 'Keys tested') }}:
            <span class="mono">{{ (crackResult.keys_tested ?? 0).toLocaleString() }} / {{ (crackResult.keys_total ?? 0).toLocaleString() }}</span>
          </p>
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
          <button class="button secondary small" type="button" @click="refreshCaptures">
            <AppIcon name="refresh" :size="14" />{{ L('刷新', 'Refresh') }}
          </button>
        </div>
        <div v-if="captures.length" class="table-wrap">
          <table class="capture-table">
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
                  <router-link class="button ghost tiny" :to="{ path: '/pcap', query: { capture: cap.name } }">
                    <AppIcon name="pcap" :size="13" />{{ L('PCAP 分析', 'Analyze in PCAP') }}
                  </router-link>
                  <a class="button ghost tiny" :href="api.capturesUrl(cap.name)" download>
                    <AppIcon name="download" :size="13" />{{ L('下载', 'Download') }}
                  </a>
                  <button class="button danger tiny" type="button" @click="askDeleteCapture(cap)">
                    <AppIcon name="trash" :size="13" />{{ L('删除', 'Delete') }}
                  </button>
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
        <div class="mb">
          <FileDropzone
            v-model="wordlistFile"
            accept=".txt,.lst,.dic,.list,text/plain"
            :disabled="uploading"
            :hint="L('支持 .txt / .lst / .dic / .list，最大 64 MiB', 'Accepts .txt / .lst / .dic / .list, max 64 MiB')"
          />
          <div class="row mt-sm">
            <button class="button secondary small" type="button" :disabled="uploading || !wordlistFile" @click="uploadWordlist">
              <AppIcon :name="uploading ? 'spinner' : 'upload'" :size="14" />
              {{ uploading ? L('上传中...', 'Uploading...') : L('上传字典', 'Upload wordlist') }}
            </button>
          </div>
        </div>
        <ul v-if="wordlists.length" class="list-plain">
          <li v-for="wl in wordlists" :key="wl.name">
            <span>
              <b class="mono">{{ wl.name }}</b>
              <span class="muted small"> · {{ fmtSize(wl.size_bytes) }}</span>
              <span class="tag ml">{{ wl.builtin ? L('内置', 'builtin') : L('已上传', 'uploaded') }}</span>
            </span>
            <button v-if="!wl.builtin" class="button danger tiny" type="button" @click="askDeleteWordlist(wl)">
              <AppIcon name="trash" :size="13" />{{ L('删除', 'Delete') }}
            </button>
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

    <ConfirmModal
      :open="deleteOpen"
      :title="deleteTitle"
      :confirm-label="L('删除', 'Delete')"
      danger
      :busy="deleteBusy"
      @confirm="confirmDelete"
      @cancel="deleteTarget = null"
    >
      <p>{{ deleteMessage }}</p>
    </ConfirmModal>
  </section>
</template>
