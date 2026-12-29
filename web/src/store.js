import { reactive } from 'vue'
import { api } from './api.js'
import { L } from './i18n.js'
import { toast } from './toast.js'

const POLL_LIVE_MS = 3000
const POLL_HEALTH_MS = 15000
const POLL_INTERFACES_MS = 30000
const MONITOR_JOB_KINDS = new Set(['deauth', 'handshake', 'dos', 'wids'])

function storedSidebarCollapsed() {
  try {
    return typeof localStorage !== 'undefined' && localStorage.getItem('wtt-sidebar') === '1'
  } catch (_) {
    return false
  }
}

export const store = reactive({
  connState: 'connecting',
  version: '',
  interfaces: [],
  recommendedInterface: '',
  ap: { running: false, state: 'stopped', clients: [] },
  phishing: { running: false, state: 'stopped', clients: [], submissions: [] },
  runningJobs: [],
  lastScan: null,
  sidebarCollapsed: storedSidebarCollapsed(),
  mobileMenuOpen: false,
})

export function toggleSidebar() {
  store.sidebarCollapsed = !store.sidebarCollapsed
  try {
    localStorage.setItem('wtt-sidebar', store.sidebarCollapsed ? '1' : '0')
  } catch (_) { /* storage may be unavailable */ }
}

/* ------------------------------------------------------------------ */
/* Polling                                                             */
/* ------------------------------------------------------------------ */

let liveTimer = null
let healthTimer = null
let ifaceTimer = null
let polling = false
let visibilityBound = false

let healthInFlight = false
let liveInFlight = false
let ifaceInFlight = false

function normalizeAp(value) {
  if (!value || typeof value !== 'object') return { running: false, state: 'stopped', clients: [] }
  return { ...value, clients: Array.isArray(value.clients) ? value.clients : [] }
}

function normalizePhishing(value) {
  if (!value || typeof value !== 'object') {
    return { running: false, state: 'stopped', clients: [], submissions: [] }
  }
  return {
    ...value,
    clients: Array.isArray(value.clients) ? value.clients : [],
    submissions: Array.isArray(value.submissions) ? value.submissions : [],
  }
}

export async function refreshHealth() {
  if (healthInFlight) return
  healthInFlight = true
  try {
    const res = await api.health()
    store.connState = 'online'
    if (res && res.version) store.version = res.version
  } catch (_) {
    store.connState = 'offline'
  } finally {
    healthInFlight = false
  }
}

export async function refreshLive() {
  if (liveInFlight) return
  liveInFlight = true
  try {
    const [apRes, phishRes, jobsRes] = await Promise.allSettled([
      api.apStatus(),
      api.phishingStatus(),
      api.jobs(),
    ])
    if (apRes.status === 'fulfilled') store.ap = normalizeAp(apRes.value)
    if (phishRes.status === 'fulfilled') store.phishing = normalizePhishing(phishRes.value)
    if (jobsRes.status === 'fulfilled') {
      const list = (jobsRes.value && jobsRes.value.jobs) || []
      store.runningJobs = list.filter((j) => j && j.status === 'running')
    }
  } finally {
    liveInFlight = false
  }
}

export async function refreshInterfaces() {
  if (ifaceInFlight) return
  ifaceInFlight = true
  try {
    const res = await api.interfaces()
    store.interfaces = (res && res.interfaces) || []
    store.recommendedInterface = (res && res.recommended) || ''
  } catch (_) {
    // Keep the last known interface list; health polling tracks connectivity.
  } finally {
    ifaceInFlight = false
  }
}

function onVisibilityChange() {
  if (typeof document !== 'undefined' && document.hidden) return
  refreshHealth()
  refreshLive()
  refreshInterfaces()
}

export function startStorePolling() {
  if (polling || typeof window === 'undefined') return
  polling = true
  if (!visibilityBound && typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibilityChange)
    visibilityBound = true
  }
  refreshHealth()
  refreshLive()
  refreshInterfaces()
  liveTimer = setInterval(() => {
    if (!document.hidden) refreshLive()
  }, POLL_LIVE_MS)
  healthTimer = setInterval(() => {
    if (!document.hidden) refreshHealth()
  }, POLL_HEALTH_MS)
  ifaceTimer = setInterval(() => {
    if (!document.hidden) refreshInterfaces()
  }, POLL_INTERFACES_MS)
}

export function stopStorePolling() {
  polling = false
  if (liveTimer) { clearInterval(liveTimer); liveTimer = null }
  if (healthTimer) { clearInterval(healthTimer); healthTimer = null }
  if (ifaceTimer) { clearInterval(ifaceTimer); ifaceTimer = null }
  if (visibilityBound && typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', onVisibilityChange)
    visibilityBound = false
  }
}

export async function findRunningJobs(kind) {
  try {
    const res = await api.jobs(kind)
    const list = (res && res.jobs) || []
    return list.filter((j) => j && j.status === 'running')
  } catch (_) {
    return []
  }
}

/* ------------------------------------------------------------------ */
/* Radio conflict detection                                            */
/* ------------------------------------------------------------------ */

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function jobInterface(job) {
  if (!job) return ''
  if (typeof job.interface === 'string' && job.interface) return job.interface
  const text = `${job.title || ''} ${job.command || ''}`
  if (!text.trim()) return ''
  for (const it of store.interfaces) {
    if (!it || !it.name) continue
    const re = new RegExp(`(^|[^A-Za-z0-9_-])${escapeRegExp(it.name)}([^A-Za-z0-9_-]|$)`)
    if (re.test(text)) return it.name
  }
  return ''
}

export function getInterfaceUsage(iface) {
  if (!iface) return null
  // Phishing must be checked before AP: an active phishing hotspot owns the radio.
  if (store.phishing && store.phishing.running && store.phishing.config && store.phishing.config.interface === iface) {
    return { type: 'phishing', label: L('钓鱼热点占用', 'Phishing AP'), detail: store.phishing.config.ssid || '' }
  }
  if (store.ap && store.ap.running && store.ap.config && store.ap.config.interface === iface) {
    return { type: 'ap', label: L('热点占用', 'AP in use'), detail: store.ap.config.ssid || '' }
  }
  const info = (store.interfaces || []).find((it) => it && it.name === iface)
  if (info && info.busy_by) {
    const b = info.busy_by
    const detail = typeof b === 'string' ? b : (b.label || b.kind || b.type || b.reason || JSON.stringify(b))
    return { type: 'phy', label: L('物理射频占用', 'Radio busy'), detail: detail || '' }
  }
  for (const job of store.runningJobs) {
    if (!MONITOR_JOB_KINDS.has(job.kind)) continue
    const ji = jobInterface(job)
    // Handshake titles do not embed the interface; treat them as occupying the radio.
    if (ji === iface || (!ji && job.kind === 'handshake')) {
      return { type: 'job', label: L('监听任务占用', 'Monitor job'), detail: job.kind, jobId: job.id }
    }
  }
  return null
}

export function getRadioConflict(iface) {
  const usage = getInterfaceUsage(iface)
  if (!usage) return null
  let message = ''
  if (usage.type === 'ap') {
    message = L('该网卡正被本机热点占用，请先停止热点后再进行监听类测试。', 'This interface is currently used by the local hotspot; stop the hotspot before monitor-mode tests.')
  } else if (usage.type === 'phishing') {
    message = L('该网卡正被钓鱼热点占用，请先停止钓鱼热点。', 'This interface is currently used by the phishing hotspot; stop it first.')
  } else if (usage.type === 'phy') {
    message = L(
      `该网卡或其共享物理射频正被占用（${usage.detail}），请更换网卡或先释放占用。`,
      `This interface or its shared radio is busy (${usage.detail}); pick another adapter or release it first.`,
    )
  } else {
    message = L(
      `该网卡可能正被运行中的监听任务（${usage.detail}）占用，请等待任务结束或更换网卡。`,
      `This interface may be busy with a running monitor job (${usage.detail}); wait for it to finish or pick another interface.`,
    )
  }
  return { ...usage, message }
}

/* ------------------------------------------------------------------ */
/* Last scan cache                                                     */
/* ------------------------------------------------------------------ */

export function setLastScan(result, iface) {
  if (!result) return
  const networks = Array.isArray(result.networks) ? result.networks : []
  const findings = Array.isArray(result.findings) ? result.findings : []
  const protocolOf = (n) => (n && n.security && n.security.protocol) || ''
  const levelOf = (n) => (n && n.security && n.security.level) || ''
  const summary = {
    total: networks.length,
    open: networks.filter((n) => protocolOf(n) === 'Open').length,
    weak: networks.filter((n) => levelOf(n) === 'fail').length,
    warn: networks.filter((n) => levelOf(n) === 'warn').length,
    pass: networks.filter((n) => levelOf(n) === 'pass').length,
    wps: networks.filter((n) => n && n.wps).length,
    wpa3: networks.filter((n) => protocolOf(n).includes('WPA3')).length,
  }
  store.lastScan = {
    iface: iface || result.interface || '',
    networks,
    findings,
    summary,
    scannedAt: result.scanned_at || new Date().toISOString(),
    durationMs: result.duration_ms || 0,
  }
}

/* ------------------------------------------------------------------ */
/* Clipboard & downloads                                               */
/* ------------------------------------------------------------------ */

export async function copyText(text, okMessage) {
  if (text == null || text === '') return false
  const value = String(text)
  let ok = false
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(value)
      ok = true
    }
  } catch (_) {
    ok = false
  }
  if (!ok && typeof document !== 'undefined') {
    try {
      const ta = document.createElement('textarea')
      ta.value = value
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.top = '-1000px'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      ok = document.execCommand('copy')
      document.body.removeChild(ta)
    } catch (_) {
      ok = false
    }
  }
  if (ok) toast(okMessage || L('已复制到剪贴板', 'Copied to clipboard'), 'info')
  else toast(L('复制失败，请手动选择文本', 'Copy failed; select the text manually'), 'error')
  return ok
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.style.display = 'none'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function downloadText(filename, text, mime = 'text/plain;charset=utf-8') {
  triggerDownload(new Blob([text == null ? '' : text], { type: mime }), filename)
}

export function exportJson(filename, data) {
  const name = filename.endsWith('.json') ? filename : `${filename}.json`
  triggerDownload(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }), name)
}

export function exportCsv(filename, headers, rows) {
  const esc = (v) => `"${String(v == null ? '' : v).replaceAll('"', '""')}"`
  const lines = [headers, ...runRows(rows)].map((r) => r.map(esc).join(','))
  const name = filename.endsWith('.csv') ? filename : `${filename}.csv`
  triggerDownload(new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' }), name)
}

function runRows(rows) {
  return Array.isArray(rows) ? rows : []
}
