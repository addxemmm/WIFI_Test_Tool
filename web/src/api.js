import { L } from './i18n.js'

const BASE = '/api/v1'

export class ApiError extends Error {
  constructor(message, status = 0, code = 0, body = null) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.body = body
  }
}

async function request(path, options = {}) {
  const { method = 'GET', body } = options
  const init = { method, headers: {} }
  if (body instanceof FormData) {
    init.body = body
  } else if (body !== undefined) {
    init.headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  let resp
  try {
    resp = await fetch(BASE + path, init)
  } catch (err) {
    throw new ApiError(L('无法连接后端服务，请确认容器正在运行', 'Cannot reach the backend service'), 0, 0)
  }
  const contentType = resp.headers.get('content-type') || ''
  let data = null
  if (resp.status !== 204) {
    try {
      data = contentType.includes('application/json') ? await resp.json() : await resp.text()
    } catch (_) {
      data = null
    }
  }
  if (!resp.ok) {
    const message = (data && data.message) || (typeof data === 'string' && data) || resp.statusText || 'Request failed'
    throw new ApiError(message, resp.status, data && data.code, data)
  }
  return data
}

export const api = {
  get: (path) => request(path),
  post: (path, body = {}) => request(path, { method: 'POST', body }),
  del: (path) => request(path, { method: 'DELETE' }),

  system: () => request('/system'),
  interfaces: () => request('/interfaces'),
  tools: () => request('/tools'),
  scan: (iface) => request('/scan', { method: 'POST', body: { interface: iface } }),

  apStatus: () => request('/ap'),
  apStart: (cfg) => request('/ap/start', { method: 'POST', body: cfg }),
  apStop: () => request('/ap/stop', { method: 'POST', body: {} }),

  phishingStatus: () => request('/phishing'),
  phishingTemplates: () => request('/phishing/templates'),
  phishingStart: (cfg) => request('/phishing/start', { method: 'POST', body: cfg }),
  phishingStop: () => request('/phishing/stop', { method: 'POST', body: {} }),

  deauth: (cfg) => request('/deauth', { method: 'POST', body: cfg }),
  handshake: (cfg) => request('/capture/handshake', { method: 'POST', body: cfg }),
  captures: () => request('/captures'),
  deleteCapture: (name) => request(`/captures/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  capturesUrl: (name) => `${BASE}/captures/${encodeURIComponent(name)}`,

  wordlists: () => request('/wordlists'),
  uploadWordlist: (file) => {
    const form = new FormData()
    form.append('file', file, file.name)
    return request('/wordlists', { method: 'POST', body: form })
  },
  deleteWordlist: (name) => request(`/wordlists/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  crack: (cfg) => request('/crack', { method: 'POST', body: cfg }),

  plaintext: (cfg) => request('/plaintext', { method: 'POST', body: cfg }),
  portscan: (cfg) => request('/portscan', { method: 'POST', body: cfg }),

  dosModes: () => request('/dos/modes'),
  dos: (cfg) => request('/dos', { method: 'POST', body: cfg }),

  wids: (cfg) => request('/wids', { method: 'POST', body: cfg }),
  pcapAnalyze: (cfg) => request('/analysis/pcap', { method: 'POST', body: cfg }),
  uploadPcap: (file) => {
    const form = new FormData()
    form.append('file', file, file.name)
    return request('/analysis/pcap/upload', { method: 'POST', body: form })
  },

  jobs: (kind = '') => request(kind ? `/jobs?kind=${encodeURIComponent(kind)}` : '/jobs'),
  job: (id) => request(`/jobs/${encodeURIComponent(id)}`),
  stopJob: (id) => request(`/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  complianceTemplates: () => request('/compliance/templates'),
  complianceList: () => request('/compliance/assessments'),
  complianceCreate: (cfg) => request('/compliance/assessments', { method: 'POST', body: cfg }),
  complianceGet: (id) => request(`/compliance/assessments/${encodeURIComponent(id)}`),
  complianceUpdate: (id, cfg) => request(`/compliance/assessments/${encodeURIComponent(id)}`, { method: 'PUT', body: cfg }),
  complianceDelete: (id) => request(`/compliance/assessments/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  complianceUpdateCase: (id, caseId, cfg) => request(`/compliance/assessments/${encodeURIComponent(id)}/cases/${encodeURIComponent(caseId)}`, { method: 'PUT', body: cfg }),
  complianceAuto: (id, caseId, cfg) => request(`/compliance/assessments/${encodeURIComponent(id)}/auto/${encodeURIComponent(caseId)}`, { method: 'POST', body: cfg }),
  complianceUploadEvidence: (id, caseId, file) => {
    const form = new FormData()
    form.append('file', file, file.name)
    return request(`/compliance/assessments/${encodeURIComponent(id)}/evidence?case_id=${encodeURIComponent(caseId)}`, { method: 'POST', body: form })
  },
  complianceDeleteEvidence: (id, evId) => request(`/compliance/assessments/${encodeURIComponent(id)}/evidence/${encodeURIComponent(evId)}`, { method: 'DELETE' }),
  complianceEvidenceUrl: (id, evId) => `${BASE}/compliance/assessments/${encodeURIComponent(id)}/evidence/${encodeURIComponent(evId)}`,
  complianceReportUrl: (id) => `${BASE}/compliance/assessments/${encodeURIComponent(id)}/report`,
  complianceExportUrl: (id) => `${BASE}/compliance/assessments/${encodeURIComponent(id)}/export`,

  health: () => request('/health'),
}
