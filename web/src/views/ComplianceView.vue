<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api.js'
import { L, locale } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import { store, copyText, downloadText } from '../store.js'
import { useFocusTrap } from '../focusTrap.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import TargetApPicker from '../components/TargetApPicker.vue'
import FileDropzone from '../components/FileDropzone.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()

const assessments = ref([])
const current = ref(null)
const selectedId = ref('')
const selectedCaseId = ref(String(route.query.case || 'WIFI_COMP_001'))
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
  interface: String(route.query.iface || ''),
  bssid: String(route.query.bssid || ''),
  capture: String(route.query.capture || ''),
  target: String(route.query.target || ''),
  preset: 'top20', ports: '', baseline: '', kernel: '', hostapd: '', wpa_supplicant: '', firmware: '', vendor_proof: false,
})
const autoLoading = ref(false)
const autoError = ref('')
const savingCase = ref(false)

const evidenceFile = ref(null)
const uploadingEvidence = ref(false)
const clearFindings = ref(false)

const batchRunning = ref(false)
const batchState = reactive({ total: 0, done: 0, current: '', results: [] })
const BATCH_CASE_IDS = ['WIFI_COMP_001', 'WIFI_COMP_003', 'WIFI_COMP_004', 'WIFI_COMP_007', 'WIFI_COMP_010']

const confirmState = reactive({
  open: false, title: '', message: '', action: null, danger: true, confirmLabel: '', cancelLabel: '', onCancel: null,
})

const reportOpen = ref(false)
const reportModalRef = ref(null)
const reportLoading = ref(false)
const reportError = ref('')
const reportHtml = ref('')
const reportMarkdown = ref('')
const reportName = ref('')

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
const completedCount = computed(() => counts.value.pass + counts.value.fail + counts.value.na)
const completionPercent = computed(() => (counts.value.total ? Math.round((completedCount.value / counts.value.total) * 100) : 0))
const modeOptions = computed(() => [
  { value: 'AP', label: 'AP' },
  { value: 'STA', label: 'STA' },
  { value: 'dual', label: L('双模 AP+STA', 'Dual AP+STA') },
])
const portPresets = [
  { id: 'top20', zh: 'Top 20 常用端口', en: 'Top 20 common ports' },
  { id: 'top100', zh: 'Top 100 常用端口', en: 'Top 100 common ports' },
  { id: 'top1000', zh: '1-1024 端口', en: 'Ports 1-1024' },
  { id: 'custom', zh: '自定义端口', en: 'Custom ports' },
]

const isDirty = computed(() => {
  const c = selectedCase.value
  if (!c) return false
  if (caseForm.status !== c.status) return true
  if ((caseForm.risk || '') !== (c.risk || c.risk_default || '')) return true
  if ((caseForm.summary || '') !== (c.summary || '')) return true
  if ((caseForm.remediation || '') !== (c.remediation || '')) return true
  if ((caseForm.notes || '') !== (c.notes || '')) return true
  for (const it of c.checklist || []) {
    if (!!checklistState[it.id] !== !!it.checked) return true
  }
  return false
})

function caseName(c) {
  return locale.value === 'en' && c.name_en ? c.name_en : c.name
}
function casePurpose(c) {
  return locale.value === 'en' && c.purpose_en ? c.purpose_en : c.purpose
}
function checklistText(it) {
  return locale.value === 'en' && it.text_en ? it.text_en : it.text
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
function parsePortsDetailed(text) {
  const out = new Set()
  const invalid = []
  const tokens = String(text || '').split(/[,\s;]+/).map((s) => s.trim()).filter(Boolean)
  for (const tok of tokens) {
    if (tok.includes('-')) {
      const parts = tok.split('-')
      const a = Number(parts[0])
      const b = Number(parts[1])
      if (parts.length === 2 && Number.isInteger(a) && Number.isInteger(b) && a > 0 && b <= 65535 && a <= b) {
        for (let p = a; p <= b; p++) out.add(p)
      } else {
        invalid.push(tok)
      }
    } else {
      const p = Number(tok)
      if (Number.isInteger(p) && p > 0 && p <= 65535) out.add(p)
      else invalid.push(tok)
    }
  }
  return { ports: [...out].sort((x, y) => x - y), invalid }
}

const baselineParse = computed(() => parsePortsDetailed(autoForm.baseline))
const batchCandidates = computed(() => {
  if (!current.value) return []
  return current.value.cases.filter((c) => BATCH_CASE_IDS.includes(c.id) && c.auto_kind)
})

useFocusTrap(reportOpen, reportModalRef)

/* ------------------------------------------------------------------ */
/* Markdown preview (safe: every raw text chunk is HTML-escaped)       */
/* ------------------------------------------------------------------ */

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function renderInline(raw) {
  const codeSpans = []
  let s = escapeHtml(raw)
  s = s.replace(/`([^`]+)`/g, (_, code) => {
    const idx = codeSpans.push(`<code>${code}</code>`) - 1
    return `\u0000CODE${idx}\u0000`
  })
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+|\/[^\s)]*)\)/g, (_, text, url) => `<a href="${url}" target="_blank" rel="noopener noreferrer">${text}</a>`)
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>')
  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_, i) => codeSpans[Number(i)])
  return s
}

function renderMarkdown(md) {
  const lines = String(md == null ? '' : md).replace(/\r\n?/g, '\n').split('\n')
  const out = []
  const tableSep = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$/
  let i = 0
  const startsBlock = (line, next) => (
    /^#{1,6}\s+/.test(line) ||
    /^```/.test(line.trimStart()) ||
    /^\s*[-*+]\s+/.test(line) ||
    /^\s*\d+[.)]\s+/.test(line) ||
    /^\s*>\s?/.test(line) ||
    (line.includes('|') && next !== undefined && tableSep.test(next))
  )
  while (i < lines.length) {
    const line = lines[i]
    if (/^```/.test(line.trimStart())) {
      const buf = []
      i++
      while (i < lines.length && !/^```/.test(lines[i].trimStart())) {
        buf.push(lines[i])
        i++
      }
      i++
      out.push(`<pre><code>${escapeHtml(buf.join('\n'))}</code></pre>`)
      continue
    }
    if (!line.trim()) { i++; continue }
    const h = /^(#{1,6})\s+(.*)$/.exec(line)
    if (h) {
      const level = h[1].length
      out.push(`<h${level}>${renderInline(h[2].trim())}</h${level}>`)
      i++
      continue
    }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      out.push('<hr>')
      i++
      continue
    }
    if (line.includes('|') && i + 1 < lines.length && tableSep.test(lines[i + 1])) {
      const splitRow = (row) => row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim())
      const headers = splitRow(line)
      i += 2
      const rows = []
      while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
        rows.push(splitRow(lines[i]))
        i++
      }
      let html = '<table><thead><tr>' + headers.map((c) => `<th>${renderInline(c)}</th>`).join('') + '</tr></thead><tbody>'
      for (const r of rows) {
        html += '<tr>' + r.map((c) => `<td>${renderInline(c)}</td>`).join('') + '</tr>'
      }
      html += '</tbody></table>'
      out.push(html)
      continue
    }
    if (/^\s*>\s?/.test(line)) {
      const buf = []
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ''))
        i++
      }
      out.push(`<blockquote>${buf.map((l) => renderInline(l)).join('<br>')}</blockquote>`)
      continue
    }
    if (/^\s*[-*+]\s+/.test(line)) {
      const items = []
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, ''))
        i++
      }
      out.push('<ul>' + items.map((it) => `<li>${renderInline(it)}</li>`).join('') + '</ul>')
      continue
    }
    if (/^\s*\d+[.)]\s+/.test(line)) {
      const items = []
      while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+[.)]\s+/, ''))
        i++
      }
      out.push('<ol>' + items.map((it) => `<li>${renderInline(it)}</li>`).join('') + '</ol>')
      continue
    }
    const buf = [line]
    i++
    while (i < lines.length && lines[i].trim() && !startsBlock(lines[i], lines[i + 1])) {
      buf.push(lines[i])
      i++
    }
    out.push(`<p>${buf.map((l) => renderInline(l)).join('<br>')}</p>`)
  }
  return out.join('\n')
}

/* ------------------------------------------------------------------ */
/* Data loading                                                        */
/* ------------------------------------------------------------------ */

async function loadRefs() {
  try {
    const [ifRes, capRes] = await Promise.all([api.interfaces(), api.captures()])
    interfaces.value = ifRes.interfaces || []
    store.interfaces = interfaces.value
    store.recommendedInterface = ifRes.recommended || ''
    if (!autoForm.interface) autoForm.interface = ifRes.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    captures.value = capRes.captures || []
    if (!autoForm.capture && captures.value.length) autoForm.capture = captures.value[0].name
  } catch (_) { /* optional */ }
}

function syncCaseForm() {
  const c = selectedCase.value
  if (!c) return
  caseForm.status = c.status
  caseForm.risk = c.risk || c.risk_default || ''
  caseForm.summary = c.summary || ''
  caseForm.remediation = c.remediation || ''
  caseForm.notes = c.notes || ''
  clearFindings.value = false
  for (const k of Object.keys(checklistState)) delete checklistState[k]
  for (const it of c.checklist || []) checklistState[it.id] = !!it.checked
  autoError.value = ''
  ensureAutoDefaults()
}

function ensureAutoDefaults() {
  if (!autoForm.interface) autoForm.interface = (interfaces.value.find((i) => !i.is_uplink) || interfaces.value[0] || {}).name || ''
  if (!autoForm.capture && captures.value.length) autoForm.capture = captures.value[0].name
}

function applyAssessment(updated, resyncCase = true) {
  if (!updated) return
  current.value = updated
  if (!updated.cases || !updated.cases.some((c) => c.id === selectedCaseId.value)) {
    selectedCaseId.value = (updated.cases && updated.cases[0] && updated.cases[0].id) || 'WIFI_COMP_001'
    resyncCase = true
  }
  if (resyncCase) syncCaseForm()
  const idx = assessments.value.findIndex((a) => a.id === updated.id)
  if (idx >= 0) {
    assessments.value[idx] = {
      ...assessments.value[idx],
      name: updated.name,
      version: updated.version,
      status: updated.status,
      updated_at: updated.updated_at,
    }
  }
}

async function refreshList() {
  const res = await api.complianceList()
  assessments.value = res.assessments || []
}

async function loadList(selectId = '') {
  try {
    const res = await api.complianceList()
    assessments.value = res.assessments || []
    const target = selectId || (
      selectedId.value && assessments.value.some((a) => a.id === selectedId.value)
        ? selectedId.value
        : (assessments.value[0] || {}).id || ''
    )
    if (target) {
      selectedId.value = target
      await loadAssessment(target)
    } else {
      selectedId.value = ''
      current.value = null
    }
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  }
}

async function loadAssessment(id) {
  if (!id) { current.value = null; return }
  try {
    const data = await api.complianceGet(id)
    current.value = data
    if (!data.cases.some((c) => c.id === selectedCaseId.value)) {
      selectedCaseId.value = (data.cases[0] || {}).id || 'WIFI_COMP_001'
    }
    syncCaseForm()
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  }
}

/* ------------------------------------------------------------------ */
/* Dirty-state guard & confirmation                                    */
/* ------------------------------------------------------------------ */

function guardDirty(action, onCancel) {
  if (!isDirty.value) {
    action()
    return
  }
  Object.assign(confirmState, {
    open: true,
    danger: true,
    title: L('放弃未保存的更改？', 'Discard unsaved changes?'),
    message: L('当前用例有未保存的修改。继续操作将丢弃这些修改。', 'The current case has unsaved changes. Continuing will discard them.'),
    confirmLabel: L('放弃更改', 'Discard'),
    cancelLabel: L('取消', 'Cancel'),
    onCancel: onCancel || null,
    action: () => { action() },
  })
}

function cancelConfirm() {
  confirmState.open = false
  confirmState.action = null
  const cb = confirmState.onCancel
  confirmState.onCancel = null
  if (cb) cb()
}

function selectCase(id) {
  if (id === selectedCaseId.value) return
  guardDirty(() => {
    selectedCaseId.value = id
    syncCaseForm()
  })
}

function onSelectAssessment(e) {
  const id = e.target.value
  if (!id || id === selectedId.value) return
  const previous = selectedId.value
  guardDirty(
    () => {
      selectedId.value = id
      selectedCaseId.value = ''
      current.value = null
      loadAssessment(id)
    },
    () => { e.target.value = previous },
  )
}

function refreshCurrent() {
  guardDirty(() => { loadList(selectedId.value) })
}

/* ------------------------------------------------------------------ */
/* Mutations — local state updated from response payloads              */
/* ------------------------------------------------------------------ */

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
    await refreshList()
    selectedId.value = created.id
    selectedCaseId.value = (created.cases[0] || {}).id || 'WIFI_COMP_001'
    applyAssessment(created)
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
    applyAssessment(updated, false)
    showEditMeta.value = false
    toast(L('评估信息已保存', 'Metadata saved'))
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
      clear_findings: !!clearFindings.value,
    })
    applyAssessment(updated)
    toast(L('用例已保存', 'Case saved'))
  } catch (err) {
    toastError(err)
  } finally {
    savingCase.value = false
  }
}

function buildAutoPayload(c) {
  if (c.auto_kind === 'scan') {
    if (!autoForm.interface || !autoForm.bssid.trim()) {
      return { skip: L('未配置网卡 / BSSID', 'Interface / BSSID not configured') }
    }
    return { payload: { interface: autoForm.interface, bssid: autoForm.bssid.trim() } }
  }
  if (c.auto_kind === 'pcap') {
    if (!autoForm.capture) return { skip: L('未选择抓包文件', 'No capture selected') }
    return { payload: { capture: autoForm.capture } }
  }
  if (c.auto_kind === 'ports') {
    if (!autoForm.target.trim()) return { skip: L('未填写目标 IP', 'Target IP not configured') }
    return {
      payload: {
        target: autoForm.target.trim(),
        preset: autoForm.preset,
        ports: autoForm.preset === 'custom' ? autoForm.ports : '',
        baseline_ports: baselineParse.value.ports,
      },
    }
  }
  if (c.auto_kind === 'sbom') {
    return {
      payload: {
        kernel: autoForm.kernel.trim(),
        hostapd: autoForm.hostapd.trim(),
        wpa_supplicant: autoForm.wpa_supplicant.trim(),
        firmware: autoForm.firmware.trim(),
        vendor_proof: !!autoForm.vendor_proof,
      },
    }
  }
  return { skip: '' }
}

async function executeAuto() {
  const c = selectedCase.value
  if (!c || !current.value) return
  autoError.value = ''
  const cfg = buildAutoPayload(c)
  if (cfg.skip) {
    autoError.value = cfg.skip
    return
  }
  autoLoading.value = true
  try {
    const updated = await api.complianceAuto(current.value.id, c.id, cfg.payload)
    applyAssessment(updated)
    toast(L('自动评估完成', 'Automated evaluation complete'))
  } catch (err) {
    autoError.value = err.message || String(err)
    toastError(err)
  } finally {
    autoLoading.value = false
  }
}

function runAuto() {
  guardDirty(() => executeAuto())
}

async function executeBatch() {
  if (!current.value || batchRunning.value) return
  const list = batchCandidates.value
  if (!list.length) return
  batchRunning.value = true
  batchState.total = list.length
  batchState.done = 0
  batchState.current = ''
  batchState.results = list.map((c) => ({ id: c.id, name: caseName(c), status: 'pending', detail: '' }))
  let last = null
  try {
    for (let i = 0; i < list.length; i++) {
      const c = list[i]
      const entry = batchState.results[i]
      const cfg = buildAutoPayload(c)
      if (cfg.skip) {
        entry.status = 'skipped'
        entry.detail = cfg.skip
        batchState.done++
        continue
      }
      entry.status = 'running'
      batchState.current = `${c.id} · ${caseName(c)}`
      try {
        const updated = await api.complianceAuto(current.value.id, c.id, cfg.payload)
        last = updated
        entry.status = 'done'
        const u = updated && updated.cases ? updated.cases.find((x) => x.id === c.id) : null
        entry.detail = u ? `${statusLabel(u.status)} · ${riskLabel(u.risk)}` : L('已完成', 'Completed')
      } catch (err) {
        entry.status = 'error'
        entry.detail = err.message || String(err)
      }
      batchState.done = i + 1
    }
    batchState.current = ''
    if (last) applyAssessment(last, true)
    const ok = batchState.results.filter((r) => r.status === 'done').length
    toast(L(`批量自动评估完成：${ok} 项已执行`, `Batch auto-checks done: ${ok} run`))
  } finally {
    batchRunning.value = false
  }
}

function runBatch() {
  guardDirty(() => executeBatch())
}

function onPickAutoAp(net) {
  autoForm.bssid = net.bssid || ''
  if (!autoForm.interface && store.lastScan && store.lastScan.iface) autoForm.interface = store.lastScan.iface
}

async function uploadEvidence() {
  const c = selectedCase.value
  if (!c || !current.value || !evidenceFile.value) return
  uploadingEvidence.value = true
  try {
    const res = await api.complianceUploadEvidence(current.value.id, c.id, evidenceFile.value)
    applyAssessment(res.assessment, false)
    evidenceFile.value = null
    toast(L('证据已上传', 'Evidence uploaded'))
  } catch (err) {
    toastError(err)
  } finally {
    uploadingEvidence.value = false
  }
}

function askDeleteAssessment() {
  if (!current.value) return
  const id = current.value.id
  const name = current.value.name
  Object.assign(confirmState, {
    open: true,
    danger: true,
    confirmLabel: L('删除', 'Delete'),
    cancelLabel: L('取消', 'Cancel'),
    onCancel: null,
    title: L('删除评估任务？', 'Delete assessment?'),
    message: L(`将删除评估「${name}」及其全部证据文件，且不可恢复。`, `This deletes "${name}" and all evidence files permanently.`),
    action: async () => {
      await api.complianceDelete(id)
      toast(L('评估任务已删除', 'Assessment deleted'), 'info')
      selectedId.value = ''
      current.value = null
      await refreshList()
      if (assessments.value.length) {
        selectedId.value = assessments.value[0].id
        await loadAssessment(selectedId.value)
      }
    },
  })
}

function askDeleteEvidence(ev) {
  const id = current.value.id
  Object.assign(confirmState, {
    open: true,
    danger: true,
    confirmLabel: L('删除', 'Delete'),
    cancelLabel: L('取消', 'Cancel'),
    onCancel: null,
    title: L('删除证据文件？', 'Delete evidence file?'),
    message: L(`将删除证据「${ev.filename}」，不可恢复。`, `This deletes evidence "${ev.filename}" permanently.`),
    action: async () => {
      const res = await api.complianceDeleteEvidence(id, ev.id)
      applyAssessment(res.assessment, false)
      toast(L('证据已删除', 'Evidence deleted'), 'info')
    },
  })
}

async function runConfirm() {
  if (!confirmState.action) return
  busy.value = true
  try {
    await confirmState.action()
    confirmState.open = false
    confirmState.action = null
    confirmState.onCancel = null
  } catch (err) {
    toastError(err)
  } finally {
    busy.value = false
  }
}

/* ------------------------------------------------------------------ */
/* Report preview                                                      */
/* ------------------------------------------------------------------ */

async function openReport() {
  if (!current.value) return
  const id = current.value.id
  reportOpen.value = true
  reportLoading.value = true
  reportError.value = ''
  reportHtml.value = ''
  reportMarkdown.value = ''
  reportName.value = `WIFI-Compliance-Report-${id}.md`
  try {
    const md = await api.get(`/compliance/assessments/${encodeURIComponent(id)}/report`)
    reportMarkdown.value = typeof md === 'string' ? md : JSON.stringify(md, null, 2)
    reportHtml.value = renderMarkdown(reportMarkdown.value)
  } catch (err) {
    reportError.value = err.message || String(err)
  } finally {
    reportLoading.value = false
  }
}

function closeReport() {
  reportOpen.value = false
}

function downloadReport() {
  if (!reportMarkdown.value) {
    toast(L('报告尚未加载完成', 'Report is not loaded yet'), 'info')
    return
  }
  downloadText(reportName.value || 'compliance-report.md', reportMarkdown.value, 'text/markdown;charset=utf-8')
  toast(L('报告已下载', 'Report downloaded'), 'info')
}

function onKeydown(e) {
  if (e.key === 'Escape' && reportOpen.value) {
    reportOpen.value = false
  }
}

onMounted(async () => {
  loading.value = true
  document.addEventListener('keydown', onKeydown)
  await Promise.all([loadRefs(), loadList()])
  loading.value = false
})
onUnmounted(() => {
  document.removeEventListener('keydown', onKeydown)
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('WIFI_COMP_001 ~ 010 合规评估', 'WIFI_COMP_001 ~ 010 Compliance') }}</p>
        <h1>{{ L('Wi-Fi 安全合规评估', 'Wi-Fi Security Compliance Assessment') }}</h1>
        <p>{{ L('依据《车端 Wi-Fi 安全合规检测方案 v2.0》（GB 44495-2024）组织 10 个标准化用例：自动采集扫描/PCAP/端口基线/SBOM-CVE 证据，配合人工核查清单、证据附件与 Markdown/ZIP 报告导出。', 'Organize the WIFI_COMP cases per GB 44495-2024 / v2.0: automated scan/PCAP/port-baseline/SBOM-CVE evidence, manual checklists, evidence attachments and Markdown/ZIP report export.') }}</p>
      </div>
      <div class="page-actions">
        <button class="button primary" type="button" @click="showCreate = !showCreate">
          <AppIcon name="plus" :size="15" />{{ L('新建评估', 'New assessment') }}
        </button>
        <button class="button secondary" type="button" :disabled="loading" @click="refreshCurrent">
          <AppIcon name="refresh" :size="15" />{{ L('刷新', 'Refresh') }}
        </button>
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
          <p>{{ L('填写被测对象信息，创建后将生成 WIFI_COMP_001 ~ WIFI_COMP_010 全部用例', 'Fill in the DUT metadata; all WIFI_COMP cases will be generated') }}</p>
        </div>
      </div>
      <div class="form-grid three">
        <label class="field wide">
          <span>{{ L('评估任务名称', 'Assessment name') }}<i class="req">*</i></span>
          <input v-model="createForm.name" type="text" placeholder="IVI-2026-Q4">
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
          <input v-model="createForm.dut.location" type="text" :placeholder="L('屏蔽室 / 隔离网段', 'Shielded room / isolated subnet')">
        </label>
        <label class="field full">
          <span>{{ L('备注/范围说明', 'Notes / scope') }}</span>
          <input v-model="createForm.notes" type="text">
        </label>
      </div>
      <div v-if="createError" class="form-error">{{ createError }}</div>
      <div class="form-actions">
        <button class="button secondary" type="button" @click="showCreate = false">{{ L('取消', 'Cancel') }}</button>
        <button class="button primary" type="button" :disabled="busy" @click="createAssessment">
          <AppIcon name="save" :size="14" />{{ busy ? L('创建中...', 'Creating...') : L('创建评估', 'Create') }}
        </button>
      </div>
    </div>

    <template v-if="loading">
      <div class="card card-pad mb">
        <div class="skeleton skeleton-line short"></div>
        <div class="metric-grid five compact mt">
          <div v-for="n in 5" :key="n" class="card metric">
            <div class="skeleton skeleton-line tiny"></div>
            <div class="skeleton skeleton-value"></div>
          </div>
        </div>
        <div class="skeleton skeleton-line"></div>
      </div>
      <div class="compliance-layout">
        <div class="card card-pad">
          <div class="skeleton skeleton-line short"></div>
          <div v-for="n in 4" :key="n" class="skeleton skeleton-line"></div>
        </div>
        <div class="card card-pad">
          <div class="skeleton skeleton-line short"></div>
          <div class="skeleton skeleton-value"></div>
          <div class="skeleton skeleton-line"></div>
          <div class="skeleton skeleton-line short"></div>
        </div>
      </div>
    </template>

    <div v-if="!assessments.length && !loading && !showCreate" class="state-panel">
      <div>
        <div class="state-symbol"><AppIcon name="compliance" :size="20" /></div>
        <h3>{{ L('尚未创建评估任务', 'No assessments yet') }}</h3>
        <p>{{ L('点击下方按钮创建任务包；评估数据持久化保存在 /data/evidence/[id]/assessment.json，证据文件保存在 /data/evidence，可随时导出 ZIP 归档。', 'Create a package below. Assessments persist to /data/evidence/[id]/assessment.json; evidence files live in /data/evidence and can be exported as a ZIP archive.') }}</p>
        <button class="button primary small" type="button" @click="showCreate = true">
          <AppIcon name="plus" :size="14" />{{ L('新建评估', 'New assessment') }}
        </button>
      </div>
    </div>

    <template v-if="current">
      <div class="card card-pad mb">
        <div class="compliance-topline">
          <div>
            <div class="row gap-sm">
              <select class="inline-select" :value="selectedId" :aria-label="L('选择评估任务', 'Select assessment')" @change="onSelectAssessment">
                <option v-for="a in assessments" :key="a.id" :value="a.id">{{ a.name }} · {{ a.id }}</option>
              </select>
              <span class="badge" :class="statusClass(current.status)">{{ statusLabel(current.status) }}</span>
              <span v-if="current.dut.mode" class="tag">{{ current.dut.mode }}</span>
              <span v-if="current.version" class="tag">v{{ current.version }}</span>
            </div>
            <p class="muted small mt-sm">
              {{ current.dut.vendor || '—' }} · {{ current.dut.model || '—' }} · FW {{ current.dut.firmware || '—' }} · {{ L('创建', 'created') }} {{ new Date(current.created_at).toLocaleString() }}
            </p>
          </div>
          <div class="page-actions">
            <button class="button secondary small" type="button" @click="openEditMeta">
              <AppIcon name="save" :size="14" />{{ L('编辑信息', 'Edit info') }}
            </button>
            <button class="button secondary small" type="button" @click="openReport">
              <AppIcon name="file-text" :size="14" />{{ L('预览报告', 'Preview report') }}
            </button>
            <a class="button secondary small" :href="api.complianceExportUrl(current.id)">
              <AppIcon name="download" :size="14" />{{ L('导出证据包 ZIP', 'Export ZIP') }}
            </a>
            <button class="button danger small" type="button" @click="askDeleteAssessment">
              <AppIcon name="trash" :size="14" />{{ L('删除', 'Delete') }}
            </button>
          </div>
        </div>

        <div class="metric-grid five compact">
          <div class="card metric">
            <p class="metric-label">{{ L('通过', 'Pass') }}</p>
            <span class="metric-value success-text">{{ counts.pass }}</span>
          </div>
          <div class="card metric">
            <p class="metric-label">{{ L('不通过', 'Fail') }}</p>
            <span class="metric-value danger-text">{{ counts.fail }}</span>
          </div>
          <div class="card metric">
            <p class="metric-label">{{ L('待验证', 'Pending') }}</p>
            <span class="metric-value">{{ counts.pending }}</span>
          </div>
          <div class="card metric">
            <p class="metric-label">{{ L('不适用', 'N/A') }}</p>
            <span class="metric-value">{{ counts.na }}</span>
          </div>
          <div class="card metric">
            <p class="metric-label">{{ L('用例总数', 'Total cases') }}</p>
            <span class="metric-value">{{ counts.total }}</span>
          </div>
        </div>
        <div class="completion-bar">
          <div class="progress-label">
            <span>{{ L('整体完成度', 'Overall completion') }}</span>
            <span class="mono">{{ completedCount }} / {{ counts.total }} ({{ completionPercent }}%)</span>
          </div>
          <div class="progress"><div class="progress-bar" :style="{ width: completionPercent + '%' }"></div></div>
        </div>
        <div class="batch-bar">
          <div class="grow">
            <strong>{{ L('一键批量自动评估', 'Run all applicable auto-checks') }}</strong>
            <p class="muted small mt-0">{{ L('依次执行 WIFI_COMP_001 / 003 / 004 / 007 / 010 中已配置输入的自动评估，并逐项写入证据。', 'Sequentially runs configured auto-checks for WIFI_COMP_001 / 003 / 004 / 007 / 010 and records evidence per case.') }}</p>
          </div>
          <button class="button secondary small" type="button" :disabled="batchRunning || !batchCandidates.length" @click="runBatch">
            <AppIcon :name="batchRunning ? 'spinner' : 'play'" :size="14" />
            {{ batchRunning ? L(`运行中 ${batchState.done}/${batchState.total}`, `Running ${batchState.done}/${batchState.total}`) : L('一键批量自动评估', 'Run all applicable auto-checks') }}
          </button>
        </div>
        <div v-if="batchState.results.length" class="mt-sm">
          <p v-if="batchState.current" class="muted small mt-0">{{ L('当前：', 'Current: ') }}{{ batchState.current }}</p>
          <div class="tag-row">
            <span
              v-for="r in batchState.results"
              :key="r.id"
              class="chip"
              :class="r.status === 'done' ? 'success' : r.status === 'error' ? 'danger' : r.status === 'skipped' ? 'warning' : r.status === 'running' ? 'info' : ''"
              :title="r.detail"
            >{{ r.id }} · {{ r.detail || (r.status === 'running' ? L('运行中', 'Running') : L('等待', 'Pending')) }}</span>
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
          <button class="button primary" type="button" :disabled="busy" @click="saveMeta">
            <AppIcon name="save" :size="14" />{{ L('保存', 'Save') }}
          </button>
        </div>
      </div>

      <div class="compliance-layout">
        <div class="card card-pad compliance-cases">
          <div class="card-head mb-sm">
            <div>
              <h2>{{ L(`测试用例（${current.cases.length}）`, `Test cases (${current.cases.length})`) }}</h2>
              <p>{{ L('点击切换用例', 'Click a case to edit') }}</p>
            </div>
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
                <p class="eyebrow mb-sm">{{ selectedCase.id }} · {{ selectedCase.standard }} · {{ (selectedCase.modes || []).join(' / ') }}</p>
                <h2 class="case-title">{{ caseName(selectedCase) }}</h2>
                <p class="mt-sm">{{ casePurpose(selectedCase) }}</p>
              </div>
              <div class="row gap-sm">
                <span v-if="isDirty" class="badge warning">{{ L('未保存', 'Unsaved') }}</span>
                <span class="badge" :class="statusClass(selectedCase.status)">{{ statusLabel(selectedCase.status) }}</span>
              </div>
            </div>

            <div v-if="selectedCase.auto_kind" class="auto-panel">
              <h3 class="section-title">{{ L('自动评估 / 证据采集', 'Automated evaluation / evidence') }}</h3>

              <div v-if="selectedCase.auto_kind === 'scan'" class="form-grid">
                <div class="field full">
                  <span>{{ L('从最近扫描选择目标 AP（可选）', 'Pick target AP from last scan (optional)') }}</span>
                  <TargetApPicker @select="onPickAutoAp" />
                </div>
                <div class="field">
                  <span>{{ L('无线网卡', 'Wireless interface') }}</span>
                  <InterfaceSelect v-model="autoForm.interface" :interfaces="interfaces" />
                </div>
                <div class="field">
                  <span>{{ L('目标 BSSID', 'Target BSSID') }}<i class="req">*</i></span>
                  <input v-model="autoForm.bssid" type="text" class="mono" placeholder="aa:bb:cc:dd:ee:ff">
                  <small>{{ L('将执行一次 iw scan 并按 BSSID 匹配目标热点', 'Runs an iw scan and matches the target by BSSID') }}</small>
                </div>
              </div>

              <div v-else-if="selectedCase.auto_kind === 'pcap'" class="form-grid">
                <div class="field wide">
                  <span>{{ L('抓包文件（来自 /data/captures）', 'Capture file from /data/captures') }}</span>
                  <div class="row">
                    <select v-model="autoForm.capture" class="grow">
                      <option v-if="!captures.length && !autoForm.capture" value="" disabled>{{ L('暂无抓包文件，请先到 PCAP 分析页上传', 'No captures; upload one in PCAP Analysis') }}</option>
                      <option v-if="autoForm.capture && !captures.some((c) => c.name === autoForm.capture)" :value="autoForm.capture">{{ autoForm.capture }}</option>
                      <option v-for="cap in captures" :key="cap.name" :value="cap.name">{{ cap.name }}</option>
                    </select>
                    <button class="button secondary small" type="button" @click="loadRefs()">
                      <AppIcon name="refresh" :size="14" />{{ L('刷新', 'Refresh') }}
                    </button>
                  </div>
                  <small>{{ L('可先在「PCAP 流量分析」页上传并分析抓包，或使用明文检测/握手抓包生成的 pcap', 'Upload/analyze via PCAP Traffic Analysis or use captures from plaintext/handshake jobs') }}</small>
                </div>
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
                  <input v-model="autoForm.baseline" type="text" class="mono" :class="{ invalid: baselineParse.invalid.length > 0 }" placeholder="22,443,8080">
                  <small v-if="baselineParse.invalid.length" class="field-error">
                    <AppIcon name="alert" :size="12" />
                    {{ L('已忽略无效端口项：', 'Ignored invalid port tokens: ') }}{{ baselineParse.invalid.join(', ') }}
                  </small>
                  <small v-else>{{ L('提供后将把清单外开放端口判定为不符合项', 'When provided, ports outside this baseline are flagged as non-compliant') }}</small>
                </label>
              </div>

              <div v-else-if="selectedCase.auto_kind === 'sbom'" class="form-grid three">
                <label class="field"><span>{{ L('内核版本', 'Kernel version') }}</span><input v-model="autoForm.kernel" type="text" class="mono" placeholder="6.17.0-29-generic"></label>
                <label class="field"><span>hostapd</span><input v-model="autoForm.hostapd" type="text" class="mono" placeholder="2.10"></label>
                <label class="field"><span>wpa_supplicant</span><input v-model="autoForm.wpa_supplicant" type="text" class="mono" placeholder="2.10"></label>
                <label class="field"><span>{{ L('芯片/固件版本', 'Chip/firmware') }}</span><input v-model="autoForm.firmware" type="text" placeholder="MT7662 v1.0"></label>
                <div class="field wide">
                  <span>{{ L('厂商补丁/豁免证明', 'Vendor patch/waiver proof') }}</span>
                  <label class="check"><input v-model="autoForm.vendor_proof" type="checkbox"> {{ L('已提供补丁 Commit / 原厂安全声明 / 芯片原厂证明', 'Patch commit / vendor advisory / chipset proof provided') }}</label>
                </div>
              </div>

              <div class="row mt">
                <button class="button primary" type="button" :disabled="autoLoading" @click="runAuto">
                  <AppIcon :name="autoLoading ? 'spinner' : 'play'" :size="14" />
                  {{ autoLoading ? L('执行中（扫描/端口扫描可能需数秒）', 'Running...') : L('执行自动评估并记录证据', 'Run automated evaluation') }}
                </button>
                <span class="muted small">{{ L('结果会自动写入用例状态、发现与证据（auto-*.json）', 'Results update case status, findings and auto-*.json evidence') }}</span>
              </div>
              <div v-if="autoError" class="form-error">{{ autoError }}</div>

              <div v-if="selectedCase.auto_result" class="auto-result">
                <div class="auto-result-head">
                  <div>
                    <strong>{{ selectedCase.auto_result.summary }}</strong>
                    <p class="muted small mt-sm">{{ L('检查时间', 'Checked') }} {{ new Date(selectedCase.auto_result.checked_at).toLocaleString() }} · {{ L('建议结论', 'Suggested') }}: {{ statusLabel(selectedCase.auto_result.suggested_status) }} / {{ riskLabel(selectedCase.auto_result.suggested_risk) }}</p>
                  </div>
                  <span class="badge" :class="statusClass(selectedCase.auto_result.suggested_status)">{{ statusLabel(selectedCase.auto_result.suggested_status) }}</span>
                </div>
                <div v-if="(selectedCase.auto_result.details || []).length" class="table-wrap mt">
                  <table>
                    <thead><tr><th>{{ L('项目', 'Item') }}</th><th>{{ L('值', 'Value') }}</th><th>{{ L('判定', 'Status') }}</th><th>{{ L('说明', 'Detail') }}</th></tr></thead>
                    <tbody>
                      <tr v-for="(d, i) in selectedCase.auto_result.details" :key="i">
                        <td class="small"><b>{{ d.label }}</b></td>
                        <td class="small mono break-all">{{ d.value }}</td>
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
                  <input v-model="caseForm.notes" type="text" :placeholder="L('灰盒导出 / 访谈记录等', 'Grey-box exports / interview notes')">
                </label>
                <label class="field full">
                  <span>{{ L('结论摘要', 'Summary') }}</span>
                  <input v-model="caseForm.summary" type="text">
                </label>
                <label class="field full">
                  <span>{{ L('整改建议', 'Remediation') }}</span>
                  <textarea v-model="caseForm.remediation" class="short-textarea" :placeholder="L('整改措施、优先级 P0/P1/P2、复测要求', 'Remediation, priority P0/P1/P2, retest requirements')"></textarea>
                </label>
              </div>
              <div class="check-row mt-sm">
                <label class="check">
                  <input v-model="clearFindings" type="checkbox">
                  {{ L('保存时清除自动发现（以手动结论为准）', 'Clear auto-discovered findings when saving manual override') }}
                </label>
              </div>
              <div class="form-actions form-actions-tight">
                <button class="button primary" type="button" :disabled="savingCase" @click="saveCase">
                  <AppIcon :name="savingCase ? 'spinner' : 'save'" :size="14" />
                  {{ savingCase ? L('保存中...', 'Saving...') : L('保存用例', 'Save case') }}
                </button>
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
                    <td>
                      <span class="row gap-sm">
                        <span class="mono small" :title="ev.sha256">{{ (ev.sha256 || '').slice(0, 16) }}</span>
                        <button class="icon-button tiny subtle" type="button" :aria-label="L('复制 SHA-256', 'Copy SHA-256')" :title="L('复制完整 SHA-256', 'Copy full SHA-256')" @click="copyText(ev.sha256, L('已复制 SHA-256', 'SHA-256 copied'))">
                          <AppIcon name="copy" :size="12" />
                        </button>
                      </span>
                    </td>
                    <td><span class="badge" :class="ev.auto ? 'info' : 'neutral'">{{ ev.auto ? L('自动', 'Auto') : L('上传', 'Upload') }}</span></td>
                    <td class="table-actions">
                      <a class="button ghost tiny" :href="api.complianceEvidenceUrl(current.id, ev.id)" target="_blank" rel="noopener">
                        <AppIcon name="download" :size="13" />{{ L('下载', 'Get') }}
                      </a>
                      <button class="button danger tiny" type="button" @click="askDeleteEvidence(ev)">
                        <AppIcon name="trash" :size="13" />{{ L('删除', 'Delete') }}
                      </button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <FileDropzone
              v-model="evidenceFile"
              :disabled="uploadingEvidence"
              :hint="L('支持任意文件（最大 32 MiB），文件名与 SHA-256 自动记录', 'Any file up to 32 MiB; name and SHA-256 are recorded')"
            />
            <div class="row mt-sm">
              <button class="button secondary" type="button" :disabled="!evidenceFile || uploadingEvidence" @click="uploadEvidence">
                <AppIcon :name="uploadingEvidence ? 'spinner' : 'upload'" :size="14" />
                {{ uploadingEvidence ? L('上传中...', 'Uploading...') : L('上传证据到当前用例', 'Upload evidence to this case') }}
              </button>
            </div>
          </div>
        </div>
      </div>
    </template>

    <ConfirmModal
      :open="confirmState.open"
      :title="confirmState.title"
      :confirm-label="confirmState.confirmLabel || L('确认', 'Confirm')"
      :cancel-label="confirmState.cancelLabel || L('取消', 'Cancel')"
      :danger="confirmState.danger"
      :busy="busy"
      @confirm="runConfirm"
      @cancel="cancelConfirm"
    >
      <p>{{ confirmState.message }}</p>
    </ConfirmModal>

    <Transition name="modal">
      <div v-if="reportOpen" class="modal-backdrop" @click.self="closeReport">
        <div ref="reportModalRef" class="modal card modal-wide" role="dialog" aria-modal="true" aria-labelledby="report-preview-title" tabindex="-1">
          <div class="modal-head">
            <div class="dialog-icon"><AppIcon name="file-text" :size="20" /></div>
            <div class="grow">
              <h2 id="report-preview-title">{{ L('合规报告预览', 'Compliance report preview') }}</h2>
              <p class="muted small mt-sm">{{ reportName }}</p>
            </div>
            <button class="icon-button" type="button" :aria-label="L('关闭', 'Close')" @click="closeReport">
              <AppIcon name="close" :size="17" />
            </button>
          </div>
          <div class="modal-body">
            <div v-if="reportLoading" class="row">
              <AppIcon name="spinner" :size="16" />
              <span>{{ L('正在生成报告...', 'Rendering report...') }}</span>
            </div>
            <div v-else-if="reportError" class="error-panel">
              <strong>{{ L('报告加载失败', 'Failed to load report') }}</strong>
              <p>{{ reportError }}</p>
            </div>
            <div v-else class="md-body" v-html="reportHtml"></div>
          </div>
          <div class="modal-actions">
            <button class="button secondary" type="button" :disabled="reportLoading || !!reportError" @click="downloadReport">
              <AppIcon name="download" :size="14" />{{ L('下载 .md', 'Download .md') }}
            </button>
            <button class="button primary" type="button" @click="closeReport">{{ L('关闭', 'Close') }}</button>
          </div>
        </div>
      </div>
    </Transition>
  </section>
</template>
