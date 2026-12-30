<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { L, locale } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'

const assessments = ref([])
const current = ref(null)
const selectedId = ref('')
const selectedCaseId = ref('WIFI_COMP_001')
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const interfaces = ref([])
const captures = ref([])

const showCreate = ref(false)
const showEditMeta = ref(false)
const createForm = reactive({
  name: '', version: '1.0', notes: '',
  dut: { vendor: '', model: '', vin: '', serial: '', firmware: '', mode: 'AP', tester: '', location: '' },
})
const metaForm = reactive({ name: '', version: '', notes: '', dut: {} })
const createError = ref('')

const caseForm = reactive({ status: 'pending', risk: '', summary: '', remediation: '', notes: '' })
const checklistState = reactive({})
const autoForm = reactive({
  interface: '', bssid: '', capture: '', target: '', preset: 'top20', ports: '',
  baseline: '', kernel: '', hostapd: '', wpa_supplicant: '', firmware: '', vendor_proof: false,
})
const autoLoading = ref(false)
const autoError = ref('')
const savingCase = ref(false)

const evidenceFile = ref(null)
const evidenceInput = ref(null)
const uploadingEvidence = ref(false)
const confirmState = reactive({ open: false, title: '', message: '', action: null })

const selectedCase = computed(() => {
  if (!current.value) return null
  return current.value.cases.find((c) => c.id === selectedCaseId.value) || current.value.cases[0] || null
})
const counts = computed(() => {
  const c = { total: 0, pass: 0, fail: 0, na: 0, pending: 0 }
  if (!current.value) return c
  for (const item of current.value.cases) {
    c.total++
    if (item.status === 'pass') c.pass++
    else if (item.status === 'fail') c.fail++
    else if (item.status === 'na') c.na++
    else c.pending++
  }
  return c
})
const modeOptions = [
  { value: 'AP', label: 'AP' },
  { value: 'STA', label: 'STA' },
  { value: 'dual', label: L('双模 AP+STA', 'Dual AP+STA') },
]
const portPresets = [
  { id: 'top20', zh: 'Top 20 常用端口', en: 'Top 20 common ports' },
  { id: 'top100', zh: 'Top 100 常用端口', en: 'Top 100 common ports' },
  { id: 'top1000', zh: '1-1024 端口', en: 'Ports 1-1024' },
  { id: 'custom', zh: '自定义端口', en: 'Custom ports' },
]

function caseName(c) {
  return locale.value === 'en' && c.nameEn ? c.nameEn : c.name
}
function casePurpose(c) {
  return locale.value === 'en' && c.purposeEn ? c.purposeEn : c.purpose
}
function checklistText(it) {
  return locale.value === 'en' && it.textEn ? it.textEn : it.text
}
function statusLabel(s) {
  return ({ pass: L('通过', 'Pass'), fail: L('不通过', 'Fail'), na: L('不适用', 'N/A'), pending: L('待验证', 'Pending'), completed: L('已完成', 'Completed'), in_progress: L('进行中', 'In progress') })[s] || s
}
function statusClass(s) {
  return s === 'pass' ? 'success' : s === 'fail' ? 'danger' : s === 'na' ? 'neutral' : s === 'completed' ? 'success' : 'warning'
}
function riskLabel(r) {
  return ({ critical: L('严重', 'Critical'), high: L('高危', 'High'), medium: L('中危', 'Medium'), low: L('低危', 'Low'), info: L('提示', 'Info') })[r] || r || '—'
}
function riskClass(r) {
  if (r === 'critical' || r === 'high') return 'danger'
  if (r === 'medium') return 'warning'
  if (r === 'low' || r === 'info') return 'info'
  return 'neutral'
}
function detailClass(s) {
  if (s === 'pass') return 'success'
  if (s === 'fail') return 'danger'
  if (s === 'warn') return 'warning'
  return 'info'
}
function detailLabel(s) {
  return ({ pass: L('通过', 'Pass'), fail: L('不通过', 'Fail'), warn: L('需确认', 'Review'), unknown: L('未知', 'Unknown'), info: '—' })[s] || s || '—'
}
function formatSize(n) {
  if (!n) return '0 B'
  if (n < 1024) return n + ' B'
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'
  return (n / 1048576).toFixed(1) + ' MB'
}
function parsePorts(text) {
  const out = new Set()
  const tokens = String(text || '').split(/[,\s;]+/).map((s) => s.trim()).filter(Boolean)
  for (const tok of tokens) {
    if (tok.includes('-')) {
      const [a, b] = tok.split('-').map((s) => Number(s))
      if (Number.isInteger(a) && Number.isInteger(b) && a > 0 && b <= 65535 && a <= b) {
        for (let p = a; p <= b; p++) out.add(p)
      }
    } else {
      const p = Number(tok)
      if (Number.isInteger(p) && p > 0 && p <= 65535) out.add(p)
    }
  }
  return [...out].sort((x, y) => x - y)
}

async function loadRefs() {
  try {
    const [ifRes, capRes] = await Promise.all([api.interfaces(), api.captures()])
    interfaces.value = ifRes.interfaces || []
    if (!autoForm.interface) autoForm.interface = ifRes.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    captures.value = capRes.captures || []
    if (!autoForm.capture && captures.value.length) autoForm.capture = captures.value[0].name
  } catch (_) { /* optional */ }
}

async function loadList(selectId = '') {
  try {
    const res = await api.complianceList()
    assessments.value = res.assessments || []
    if (selectId) {
      selectedId.value = selectId
      await loadAssessment(selectId)
    } else if (selectedId.value && assessments.value.some((a) => a.id === selectedId.value)) {
      await loadAssessment(selectedId.value)
    } else if (assessments.value.length) {
      selectedId.value = assessments.value[0].id
      await loadAssessment(selectedId.value)
    } else {
      selectedId.value = ''
      current.value = null
    }
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  }
}

async function loadAssessment(id, syncForm = true) {
  if (!id) { current.value = null; return }
  try {
    current.value = await api.complianceGet(id)
    if (!current.value.cases.some((c) => c.id === selectedCaseId.value)) {
      selectedCaseId.value = (current.value.cases[0] || {}).id || 'WIFI_COMP_001'
    }
    if (syncForm) syncCaseForm()
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  }
}

function ensureAutoDefaults() {
  if (!autoForm.interface) autoForm.interface = (interfaces.value.find((i) => !i.is_uplink) || interfaces.value[0] || {}).name || ''
  if (!autoForm.capture && captures.value.length) autoForm.capture = captures.value[0].name
}

function syncCaseForm() {
  const c = selectedCase.value
  if (!c) return
  caseForm.status = c.status
  caseForm.risk = c.risk || c.risk_default
  caseForm.summary = c.summary || ''
  caseForm.remediation = c.remediation || ''
  caseForm.notes = c.notes || ''
  for (const k of Object.keys(checklistState)) delete checklistState[k]
  for (const it of c.checklist || []) checklistState[it.id] = !!it.checked
  autoError.value = ''
  ensureAutoDefaults()
}

function selectAssessment(id) {
  selectedId.value = id
  loadAssessment(id)
}

function selectCase(id) {
  selectedCaseId.value = id
  syncCaseForm()
}

async function createAssessment() {
  createError.value = ''
  if (!createForm.name.trim()) {
    createError.value = L('请输入评估任务名称', 'Assessment name is required')
    return
  }
  busy.value = true
  try {
    const created = await api.complianceCreate({
      name: createForm.name.trim(),
      version: createForm.version.trim(),
      notes: createForm.notes,
      dut: { ...createForm.dut },
    })
    showCreate.value = false
    createForm.name = ''
    createForm.notes = ''
    toast(L('评估任务已创建', 'Assessment created'))
    await loadList(created.id)
  } catch (err) {
    createError.value = err.message || String(err)
    toastError(err)
  } finally {
    busy.value = false
  }
}

function openEditMeta() {
  if (!current.value) return
  metaForm.name = current.value.name
  metaForm.version = current.value.version || ''
  metaForm.notes = current.value.notes || ''
  metaForm.dut = { ...current.value.dut }
  showEditMeta.value = true
}

async function saveMeta() {
  if (!current.value) return
  busy.value = true
  try {
    const updated = await api.complianceUpdate(current.value.id, {
      name: metaForm.name.trim(), version: metaForm.version, notes: metaForm.notes, dut: { ...metaForm.dut },
    })
    current.value = updated
    showEditMeta.value = false
    toast(L('评估信息已保存', 'Metadata saved'))
    await loadList(current.value.id)
  } catch (err) {
    toastError(err)
  } finally {
    busy.value = false
  }
}

async function saveCase() {
  const c = selectedCase.value
  if (!c || !current.value) return
  savingCase.value = true
  try {
    const checklist = (c.checklist || []).map((it) => ({ id: it.id, checked: !!checklistState[it.id] }))
    const updated = await api.complianceUpdateCase(current.value.id, c.id, {
      status: caseForm.status, risk: caseForm.risk, summary: caseForm.summary,
      remediation: caseForm.remediation, notes: caseForm.notes, checklist,
    })
    current.value = updated
    toast(L('用例已保存', 'Case saved'))
    await loadList(current.value.id)
  } catch (err) {
    toastError(err)
  } finally {
    savingCase.value = false
  }
}

async function runAuto() {
  const c = selectedCase.value
  if (!c || !current.value) return
  autoError.value = ''
  let payload = {}
  if (c.auto_kind === 'scan') {
    if (!autoForm.interface || !autoForm.bssid.trim()) {
      autoError.value = L('请选择网卡并填写目标 BSSID', 'Interface and target BSSID are required')
      return
    }
    payload = { interface: autoForm.interface, bssid: autoForm.bssid.trim() }
  } else if (c.auto_kind === 'pcap') {
    if (!autoForm.capture) {
      autoError.value = L('请选择抓包文件', 'Select a capture')
      return
    }
    payload = { capture: autoForm.capture }
  } else if (c.auto_kind === 'ports') {
    if (!autoForm.target.trim()) {
      autoError.value = L('请输入目标 IP / 主机名', 'Target IP/hostname is required')
      return
    }
    payload = {
      target: autoForm.target.trim(), preset: autoForm.preset,
      ports: autoForm.preset === 'custom' ? autoForm.ports : '',
      baseline_ports: parsePorts(autoForm.baseline),
    }
  } else if (c.auto_kind === 'sbom') {
    payload = {
      kernel: autoForm.kernel.trim(), hostapd: autoForm.hostapd.trim(),
      wpa_supplicant: autoForm.wpa_supplicant.trim(), firmware: autoForm.firmware.trim(),
      vendor_proof: !!autoForm.vendor_proof,
    }
  }
  autoLoading.value = true
  try {
    const updated = await api.complianceAuto(current.value.id, c.id, payload)
    current.value = updated
    toast(L('自动评估完成', 'Automated evaluation complete'))
    await loadList(current.value.id)
  } catch (err) {
    autoError.value = err.message || String(err)
    toastError(err)
  } finally {
    autoLoading.value = false
  }
}

function onEvidencePick(e) {
  evidenceFile.value = (e.target.files && e.target.files[0]) || null
}

async function uploadEvidence() {
  const c = selectedCase.value
  if (!c || !current.value || !evidenceFile.value) return
  uploadingEvidence.value = true
  try {
    const res = await api.complianceUploadEvidence(current.value.id, c.id, evidenceFile.value)
    current.value = res.assessment
    evidenceFile.value = null
    if (evidenceInput.value) evidenceInput.value.value = ''
    toast(L('证据已上传', 'Evidence uploaded'))
    await loadList(current.value.id)
  } catch (err) {
    toastError(err)
  } finally {
    uploadingEvidence.value = false
  }
}

function askDeleteAssessment() {
  if (!current.value) return
  Object.assign(confirmState, {
    open: true,
    title: L('删除评估任务？', 'Delete assessment?'),
    message: L(`将删除评估「${current.value.name}」及其全部证据文件，且不可恢复。`, `This deletes "${current.value.name}" and all evidence files permanently.`),
    action: async () => {
      await api.complianceDelete(current.value.id)
      toast(L('评估任务已删除', 'Assessment deleted'), 'info')
      selectedId.value = ''
      current.value = null
      await loadList()
    },
  })
}

function askDeleteEvidence(ev) {
  Object.assign(confirmState, {
    open: true,
    title: L('删除证据文件？', 'Delete evidence file?'),
    message: L(`将删除证据「${ev.filename}」，不可恢复。`, `This deletes evidence "${ev.filename}" permanently.`),
    action: async () => {
      const res = await api.complianceDeleteEvidence(current.value.id, ev.id)
      current.value = res.assessment
      toast(L('证据已删除', 'Evidence deleted'), 'info')
      await loadList(current.value.id)
    },
  })
}

async function runConfirm() {
  if (!confirmState.action) return
  busy.value = true
  try {
    await confirmState.action()
    confirmState.open = false
  } catch (err) {
    toastError(err)
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  loading.value = true
  await Promise.all([loadRefs(), loadList()])
  loading.value = false
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">WIFI_COMP_001 ~ 010 Compliance</p>
        <h1>{{ L('Wi-Fi 安全合规评估', 'Wi-Fi Security Compliance Assessment') }}</h1>
        <p>{{ L('依据《车端 Wi-Fi 安全合规检测方案 v2.0》（GB 44495-2024）组织 10 个标准化用例：自动采集扫描/PCAP/端口基线/SBOM-CVE 证据，配合人工核查清单、证据附件与 Markdown/ZIP 报告导出。', 'Organize the 10 WIFI_COMP cases per GB 44495-2024 / v2.0: automated scan/PCAP/port-baseline/SBOM-CVE evidence, manual checklists, evidence attachments and Markdown/ZIP report export.') }}</p>
      </div>
      <div class="page-actions">
        <button class="button primary" type="button" @click="showCreate = !showCreate">{{ L('新建评估', 'New assessment') }}</button>
        <button class="button secondary" type="button" :disabled="loading" @click="loadList()">{{ L('刷新', 'Refresh') }}</button>
      </div>
    </header>

    <div v-if="error" class="error-panel mb">
      <strong>{{ L('加载失败', 'Load failed') }}</strong>
      <p>{{ error }}</p>
    </div>

    <div v-if="showCreate" class="card card-pad mb">
      <div class="card-head">
        <div>
          <h2>{{ L('新建合规评估任务', 'Create compliance assessment') }}</h2>
          <p>{{ L('填写被测对象信息，创建后将生成 WIFI_COMP_001 ~ WIFI_COMP_010 全部用例', 'Fill in the DUT metadata; all 10 WIFI_COMP cases will be generated') }}</p>
        </div>
      </div>
      <div class="form-grid three">
        <label class="field wide">
          <span>{{ L('评估任务名称', 'Assessment name') }}<i class="req">*</i></span>
          <input v-model="createForm.name" type="text" placeholder="e.g. IVI-2026-Q4">
        </label>
        <label class="field">
          <span>{{ L('评估版本/样机阶段', 'Version / stage') }}</span>
          <input v-model="createForm.version" type="text" placeholder="1.0 / EVT">
        </label>
        <label class="field">
          <span>{{ L('厂商', 'Vendor') }}</span>
          <input v-model="createForm.dut.vendor" type="text">
        </label>
        <label class="field">
          <span>{{ L('型号', 'Model') }}</span>
          <input v-model="createForm.dut.model" type="text">
        </label>
        <label class="field">
          <span>VIN</span>
          <input v-model="createForm.dut.vin" type="text" class="mono">
        </label>
        <label class="field">
          <span>SN</span>
          <input v-model="createForm.dut.serial" type="text" class="mono">
        </label>
        <label class="field">
          <span>{{ L('软件/固件版本', 'Firmware version') }}</span>
          <input v-model="createForm.dut.firmware" type="text">
        </label>
        <label class="field">
          <span>{{ L('评估模式', 'Mode') }}</span>
          <select v-model="createForm.dut.mode">
            <option v-for="m in modeOptions" :key="m.value" :value="m.value">{{ m.label }}</option>
          </select>
        </label>
        <label class="field">
          <span>{{ L('测试人员', 'Tester') }}</span>
          <input v-model="createForm.dut.tester" type="text">
        </label>
        <label class="field">
          <span>{{ L('测试地点', 'Location') }}</span>
          <input v-model="createForm.dut.location" type="text" placeholder="屏蔽室 / 隔离网段">
        </label>
        <label class="field full">
          <span>{{ L('备注/范围说明', 'Notes / scope') }}</span>
          <input v-model="createForm.notes" type="text">
        </label>
      </div>
      <div v-if="createError" class="form-error">{{ createError }}</div>
      <div class="form-actions">
        <button class="button secondary" type="button" @click="showCreate = false">{{ L('取消', 'Cancel') }}</button>
        <button class="button primary" type="button" :disabled="busy" @click="createAssessment">{{ busy ? L('创建中…', 'Creating…') : L('创建评估', 'Create') }}</button>
      </div>
    </div>

    <div v-if="!assessments.length && !loading && !showCreate" class="card card-pad">
      <div class="state-panel">
        <div>
          <div class="state-symbol">◈</div>
          <h3>{{ L('尚未创建评估任务', 'No assessments yet') }}</h3>
          <p>{{ L('点击右上角“新建评估”创建任务包；评估数据保存在内存中，证据文件保存在 /data/evidence，可随时导出 ZIP 归档。', 'Click New assessment to create a package. Assessments live in memory; evidence files are stored in /data/evidence and can be exported as a ZIP archive.') }}</p>
        </div>
      </div>
    </div>

    <template v-if="current">
      <div class="card card-pad mb">
        <div class="compliance-topline">
          <div>
            <div class="row" style="align-items: center; gap: 10px; flex-wrap: wrap">
              <select class="inline-select" :value="selectedId" @change="selectAssessment($event.target.value)">
                <option v-for="a in assessments" :key="a.id" :value="a.id">{{ a.name }} · {{ a.id }}</option>
              </select>
              <span class="badge" :class="statusClass(current.status)">{{ statusLabel(current.status) }}</span>
              <span v-if="current.dut.mode" class="tag">{{ current.dut.mode }}</span>
              <span v-if="current.version" class="tag">v{{ current.version }}</span>
            </div>
            <p class="muted small" style="margin: 8px 0 0">
              {{ current.dut.vendor || '—' }} · {{ current.dut.model || '—' }} · FW {{ current.dut.firmware || '—' }} · {{ L('创建', 'created') }} {{ new Date(current.created_at).toLocaleString() }}
            </p>
          </div>
          <div class="page-actions">
            <button class="button secondary small" type="button" @click="openEditMeta">{{ L('编辑信息', 'Edit info') }}</button>
            <a class="button secondary small" :href="api.complianceReportUrl(current.id)" target="_blank" rel="noopener">{{ L('查看报告', 'Report MD') }}</a>
            <a class="button secondary small" :href="api.complianceExportUrl(current.id)">{{ L('导出证据包 ZIP', 'Export ZIP') }}</a>
            <button class="button danger small" type="button" @click="askDeleteAssessment">{{ L('删除', 'Delete') }}</button>
          </div>
        </div>

        <div class="metric-grid" style="grid-template-columns: repeat(5, minmax(0, 1fr)); margin-bottom: 0">
          <div class="card metric" style="min-height: 84px">
            <p class="metric-label">{{ L('通过', 'Pass') }}</p>
            <span class="metric-value success-text" style="font-size: 22px">{{ counts.pass }}</span>
          </div>
          <div class="card metric" style="min-height: 84px">
            <p class="metric-label">{{ L('不通过', 'Fail') }}</p>
            <span class="metric-value danger-text" style="font-size: 22px">{{ counts.fail }}</span>
          </div>
          <div class="card metric" style="min-height: 84px">
            <p class="metric-label">{{ L('待验证', 'Pending') }}</p>
            <span class="metric-value" style="font-size: 22px">{{ counts.pending }}</span>
          </div>
          <div class="card metric" style="min-height: 84px">
            <p class="metric-label">{{ L('不适用', 'N/A') }}</p>
            <span class="metric-value" style="font-size: 22px">{{ counts.na }}</span>
          </div>
          <div class="card metric" style="min-height: 84px">
            <p class="metric-label">{{ L('用例总数', 'Total cases') }}</p>
            <span class="metric-value" style="font-size: 22px">{{ counts.total }}</span>
          </div>
        </div>
      </div>

      <div v-if="showEditMeta" class="card card-pad mb">
        <div class="card-head"><div><h2>{{ L('编辑评估信息', 'Edit assessment metadata') }}</h2></div></div>
        <div class="form-grid three">
          <label class="field wide"><span>{{ L('评估任务名称', 'Name') }}<i class="req">*</i></span><input v-model="metaForm.name" type="text"></label>
          <label class="field"><span>{{ L('版本', 'Version') }}</span><input v-model="metaForm.version" type="text"></label>
          <label class="field"><span>{{ L('厂商', 'Vendor') }}</span><input v-model="metaForm.dut.vendor" type="text"></label>
          <label class="field"><span>{{ L('型号', 'Model') }}</span><input v-model="metaForm.dut.model" type="text"></label>
          <label class="field"><span>VIN</span><input v-model="metaForm.dut.vin" type="text" class="mono"></label>
          <label class="field"><span>SN</span><input v-model="metaForm.dut.serial" type="text" class="mono"></label>
          <label class="field"><span>{{ L('固件版本', 'Firmware') }}</span><input v-model="metaForm.dut.firmware" type="text"></label>
          <label class="field"><span>{{ L('评估模式', 'Mode') }}</span><select v-model="metaForm.dut.mode"><option v-for="m in modeOptions" :key="m.value" :value="m.value">{{ m.label }}</option></select></label>
          <label class="field"><span>{{ L('测试人员', 'Tester') }}</span><input v-model="metaForm.dut.tester" type="text"></label>
          <label class="field"><span>{{ L('测试地点', 'Location') }}</span><input v-model="metaForm.dut.location" type="text"></label>
          <label class="field full"><span>{{ L('备注/局限性说明', 'Notes / limitations') }}</span><input v-model="metaForm.notes" type="text"></label>
        </div>
        <div class="form-actions">
          <button class="button secondary" type="button" @click="showEditMeta = false">{{ L('取消', 'Cancel') }}</button>
          <button class="button primary" type="button" :disabled="busy" @click="saveMeta">{{ L('保存', 'Save') }}</button>
        </div>
      </div>

      <div class="compliance-layout">
        <div class="card card-pad compliance-cases">
          <div class="card-head" style="margin-bottom: 10px">
            <div><h2>{{ L('测试用例（10）', 'Test cases (10)') }}</h2><p>{{ L('点击切换用例', 'Click a case to edit') }}</p></div>
          </div>
          <button
            v-for="c in current.cases" :key="c.id" type="button" class="compliance-case-item"
            :class="{ active: selectedCase && selectedCase.id === c.id }" @click="selectCase(c.id)"
          >
            <div class="compliance-case-top">
              <span class="mono compliance-case-id">{{ c.id }}</span>
              <span class="badge" :class="statusClass(c.status)">{{ statusLabel(c.status) }}</span>
            </div>
            <div class="compliance-case-name">{{ caseName(c) }}</div>
            <div class="compliance-case-meta">
              <span class="badge" :class="riskClass(c.risk)">{{ riskLabel(c.risk) }}</span>
              <span v-if="c.auto_kind" class="tag">{{ c.auto_kind }}</span>
              <span class="muted small">{{ (c.evidence || []).length }} {{ L('证据', 'evidence') }}</span>
            </div>
          </button>
        </div>

        <div v-if="selectedCase" class="stack">
          <div class="card card-pad">
            <div class="card-head">
              <div>
                <p class="eyebrow" style="margin-bottom: 4px">{{ selectedCase.id }} · {{ selectedCase.standard }} · {{ (selectedCase.modes || []).join(' / ') }}</p>
                <h2 style="font-size: 19px">{{ caseName(selectedCase) }}</h2>
                <p style="margin-top: 8px">{{ casePurpose(selectedCase) }}</p>
              </div>
              <span class="badge" :class="statusClass(selectedCase.status)">{{ statusLabel(selectedCase.status) }}</span>
            </div>

            <div v-if="selectedCase.auto_kind" class="auto-panel">
              <h3 class="section-title">{{ L('自动评估 / 证据采集', 'Automated evaluation / evidence') }}</h3>
              <div v-if="selectedCase.auto_kind === 'scan'" class="form-grid">
                <label class="field">
                  <span>{{ L('无线网卡', 'Wireless interface') }}</span>
                  <InterfaceSelect v-model="autoForm.interface" :interfaces="interfaces" />
                </label>
                <label class="field">
                  <span>{{ L('目标 BSSID', 'Target BSSID') }}<i class="req">*</i></span>
                  <input v-model="autoForm.bssid" type="text" class="mono" placeholder="aa:bb:cc:dd:ee:ff">
                  <small>{{ L('将执行一次 iw scan 并按 BSSID 匹配目标热点', 'Runs an iw scan and matches the target by BSSID') }}</small>
                </label>
              </div>
              <div v-else-if="selectedCase.auto_kind === 'pcap'" class="form-grid">
                <label class="field wide">
                  <span>{{ L('抓包文件（来自 /data/captures）', 'Capture file from /data/captures') }}</span>
                  <div class="row">
                    <select v-model="autoForm.capture" style="flex: 1">
                      <option v-if="!captures.length" value="" disabled>{{ L('暂无抓包文件，请先到 PCAP 分析页上传', 'No captures; upload one in PCAP Analysis') }}</option>
                      <option v-for="cap in captures" :key="cap.name" :value="cap.name">{{ cap.name }}</option>
                    </select>
                    <button class="button secondary small" type="button" @click="loadRefs()">{{ L('刷新', 'Refresh') }}</button>
                  </div>
                  <small>{{ L('可先在「PCAP 流量分析」页上传并分析抓包，或使用明文检测/握手抓包生成的 pcap', 'Upload/analyze via PCAP Traffic Analysis or use captures from plaintext/handshake jobs') }}</small>
                </label>
              </div>
              <div v-else-if="selectedCase.auto_kind === 'ports'" class="form-grid three">
                <label class="field">
                  <span>{{ L('目标 IP / 主机名', 'Target IP / hostname') }}<i class="req">*</i></span>
                  <input v-model="autoForm.target" type="text" class="mono" placeholder="192.168.12.100">
                </label>
                <label class="field">
                  <span>{{ L('端口预设', 'Port preset') }}</span>
                  <select v-model="autoForm.preset">
                    <option v-for="p in portPresets" :key="p.id" :value="p.id">{{ L(p.zh, p.en) }}</option>
                  </select>
                </label>
                <label v-if="autoForm.preset === 'custom'" class="field">
                  <span>{{ L('自定义端口', 'Custom ports') }}</span>
                  <input v-model="autoForm.ports" type="text" class="mono" placeholder="22,80,8000-8010">
                </label>
                <label class="field wide">
                  <span>{{ L('合法端口基线（可选，逗号/区间）', 'Legal port baseline (optional, comma/ranges)') }}</span>
                  <input v-model="autoForm.baseline" type="text" class="mono" placeholder="22,443,8080">
                  <small>{{ L('提供后将把清单外开放端口判定为不符合项', 'When provided, ports outside this baseline are flagged as non-compliant') }}</small>
                </label>
              </div>
              <div v-else-if="selectedCase.auto_kind === 'sbom'" class="form-grid three">
                <label class="field"><span>{{ L('内核版本', 'Kernel version') }}</span><input v-model="autoForm.kernel" type="text" class="mono" placeholder="6.17.0-29-generic"></label>
                <label class="field"><span>hostapd</span><input v-model="autoForm.hostapd" type="text" class="mono" placeholder="2.10"></label>
                <label class="field"><span>wpa_supplicant</span><input v-model="autoForm.wpa_supplicant" type="text" class="mono" placeholder="2.10"></label>
                <label class="field"><span>{{ L('芯片/固件版本', 'Chip/firmware') }}</span><input v-model="autoForm.firmware" type="text" placeholder="MT7662 v1.0"></label>
                <label class="field wide">
                  <span>{{ L('厂商补丁/豁免证明', 'Vendor patch/waiver proof') }}</span>
                  <label class="check"><input v-model="autoForm.vendor_proof" type="checkbox"> {{ L('已提供补丁 Commit / 原厂安全声明 / 芯片原厂证明', 'Patch commit / vendor advisory / chipset proof provided') }}</label>
                </label>
              </div>
              <div class="row" style="margin-top: 12px; align-items: center">
                <button class="button primary" type="button" :disabled="autoLoading" @click="runAuto">
                  {{ autoLoading ? L('执行中…（扫描/扫描端口可能需数秒）', 'Running…') : L('执行自动评估并记录证据', 'Run automated evaluation') }}
                </button>
                <span class="muted small">{{ L('结果会自动写入用例状态、发现与证据（auto-*.json）', 'Results update case status, findings and auto-*.json evidence') }}</span>
              </div>
              <div v-if="autoError" class="form-error">{{ autoError }}</div>

              <div v-if="selectedCase.auto_result" class="auto-result">
                <div class="auto-result-head">
                  <div>
                    <strong>{{ selectedCase.auto_result.summary }}</strong>
                    <p class="muted small" style="margin: 5px 0 0">{{ L('检查时间', 'Checked') }} {{ new Date(selectedCase.auto_result.checked_at).toLocaleString() }} · {{ L('建议结论', 'Suggested') }}：{{ statusLabel(selectedCase.auto_result.suggested_status) }} / {{ riskLabel(selectedCase.auto_result.suggested_risk) }}</p>
                  </div>
                  <span class="badge" :class="statusClass(selectedCase.auto_result.suggested_status)">{{ statusLabel(selectedCase.auto_result.suggested_status) }}</span>
                </div>
                <div v-if="(selectedCase.auto_result.details || []).length" class="table-wrap mt">
                  <table>
                    <thead><tr><th>{{ L('项目', 'Item') }}</th><th>{{ L('值', 'Value') }}</th><th>{{ L('判定', 'Status') }}</th><th>{{ L('说明', 'Detail') }}</th></tr></thead>
                    <tbody>
                      <tr v-for="(d, i) in selectedCase.auto_result.details" :key="i">
                        <td class="small"><b>{{ d.label }}</b></td>
                        <td class="small mono" style="word-break: break-all">{{ d.value }}</td>
                        <td><span class="badge" :class="detailClass(d.status)">{{ detailLabel(d.status) }}</span></td>
                        <td class="small muted">{{ d.detail || '—' }}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <div v-if="(selectedCase.findings || []).length" class="mt">
              <h3 class="section-title">{{ L('发现与整改', 'Findings & remediation') }}</h3>
              <div v-for="(f, i) in selectedCase.findings" :key="i" class="finding" :class="f.severity">
                <div class="finding-head">
                  <strong>{{ f.title }}</strong>
                  <span class="badge" :class="riskClass(f.severity)">{{ riskLabel(f.severity) }}</span>
                </div>
                <p>{{ f.detail }}</p>
                <p v-if="f.remediation" class="rec">{{ L('整改：', 'Fix: ') }}{{ f.remediation }}</p>
              </div>
            </div>

            <div class="mt">
              <h3 class="section-title">{{ L('人工核查清单与结论', 'Manual checklist & conclusion') }}</h3>
              <div v-if="(selectedCase.checklist || []).length" class="checklist">
                <label v-for="it in selectedCase.checklist" :key="it.id" class="check checklist-item">
                  <input v-model="checklistState[it.id]" type="checkbox">
                  <span>{{ checklistText(it) }}</span>
                </label>
              </div>
              <div class="form-grid three mt">
                <label class="field">
                  <span>{{ L('结论', 'Conclusion') }}</span>
                  <select v-model="caseForm.status">
                    <option value="pending">{{ statusLabel('pending') }}</option>
                    <option value="pass">{{ statusLabel('pass') }}</option>
                    <option value="fail">{{ statusLabel('fail') }}</option>
                    <option value="na">{{ statusLabel('na') }}</option>
                  </select>
                </label>
                <label class="field">
                  <span>{{ L('风险等级', 'Risk level') }}</span>
                  <select v-model="caseForm.risk">
                    <option value="critical">{{ riskLabel('critical') }}</option>
                    <option value="high">{{ riskLabel('high') }}</option>
                    <option value="medium">{{ riskLabel('medium') }}</option>
                    <option value="low">{{ riskLabel('low') }}</option>
                    <option value="info">{{ riskLabel('info') }}</option>
                  </select>
                </label>
                <label class="field">
                  <span>{{ L('人工备注', 'Notes') }}</span>
                  <input v-model="caseForm.notes" type="text" placeholder="灰盒导出/访谈记录等">
                </label>
                <label class="field full">
                  <span>{{ L('结论摘要', 'Summary') }}</span>
                  <input v-model="caseForm.summary" type="text">
                </label>
                <label class="field full">
                  <span>{{ L('整改建议', 'Remediation') }}</span>
                  <textarea v-model="caseForm.remediation" placeholder="整改措施、优先级 P0/P1/P2、复测要求" style="min-height: 76px"></textarea>
                </label>
              </div>
              <div class="form-actions" style="margin-top: 12px; padding-top: 12px">
                <button class="button primary" type="button" :disabled="savingCase" @click="saveCase">{{ savingCase ? L('保存中…', 'Saving…') : L('保存用例', 'Save case') }}</button>
              </div>
            </div>
          </div>

          <div class="card card-pad">
            <div class="card-head">
              <div>
                <h2>{{ L('证据文件', 'Evidence files') }}</h2>
                <p>{{ L('人工上传或自动生成的证据；随评估导出 ZIP 并附带 SHA-256', 'Uploaded/auto-generated evidence included in the ZIP archive with SHA-256') }}</p>
              </div>
              <span class="badge">{{ (selectedCase.evidence || []).length }}</span>
            </div>
            <div v-if="(selectedCase.evidence || []).length" class="table-wrap mb">
              <table>
                <thead><tr><th>{{ L('文件', 'File') }}</th><th>{{ L('大小', 'Size') }}</th><th>SHA-256</th><th>{{ L('来源', 'Source') }}</th><th>{{ L('操作', 'Actions') }}</th></tr></thead>
                <tbody>
                  <tr v-for="ev in selectedCase.evidence" :key="ev.id">
                    <td><span class="table-primary">{{ ev.filename }}</span><span class="table-secondary">{{ new Date(ev.uploaded_at).toLocaleString() }}</span></td>
                    <td class="small">{{ formatSize(ev.size_bytes) }}</td>
                    <td class="mono small">{{ ev.sha256.slice(0, 16) }}…</td>
                    <td><span class="badge" :class="ev.auto ? 'info' : 'neutral'">{{ ev.auto ? L('自动', 'Auto') : L('上传', 'Upload') }}</span></td>
                    <td class="table-actions">
                      <a class="button ghost tiny" :href="api.complianceEvidenceUrl(current.id, ev.id)" target="_blank" rel="noopener">{{ L('下载', 'Get') }}</a>
                      <button class="button danger tiny" type="button" @click="askDeleteEvidence(ev)">{{ L('删除', 'Delete') }}</button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="row" style="align-items: center; gap: 10px; flex-wrap: wrap">
              <input ref="evidenceInput" type="file" @change="onEvidencePick">
              <button class="button secondary" type="button" :disabled="!evidenceFile || uploadingEvidence" @click="uploadEvidence">
                {{ uploadingEvidence ? L('上传中…', 'Uploading…') : L('上传证据到当前用例', 'Upload evidence to this case') }}
              </button>
              <span class="muted small">{{ L('支持任意文件（最大 32 MiB），文件名与 SHA-256 自动记录', 'Any file up to 32 MiB; name and SHA-256 are recorded') }}</span>
            </div>
          </div>
        </div>
      </div>
    </template>

    <ConfirmModal
      :open="confirmState.open"
      :title="confirmState.title"
      :confirm-label="L('确认删除', 'Delete')"
      :busy="busy"
      @confirm="runConfirm"
      @cancel="confirmState.open = false"
    >
      <p>{{ confirmState.message }}</p>
    </ConfirmModal>
  </section>
</template>
