<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import { store, getRadioConflict, findRunningJobs } from '../store.js'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'
import AppIcon from '../components/AppIcon.vue'

const route = useRoute()
const router = useRouter()
const interfaces = ref([])
const busy = ref(false)
const error = ref('')
const jobId = ref('')
const initialJob = ref(null)
const currentJob = ref(null)
const showAllAps = ref(false)
const showAllClients = ref(false)

const form = reactive({
  interface: String(route.query.iface || ''),
  duration_sec: 20,
  channel: Number(route.query.channel) || 0,
  force: false,
})

const result = computed(() => {
  const r = currentJob.value && currentJob.value.result
  return r && r.stats ? r : null
})
const running = computed(() => currentJob.value && currentJob.value.status === 'running')
const jobError = computed(() => currentJob.value && currentJob.value.status !== 'running' && currentJob.value.error)
const conflict = computed(() => getRadioConflict(form.interface))
const eapolCount = computed(() => (result.value && result.value.stats.eapol) || 0)
const apList = computed(() => {
  const all = (result.value && result.value.aps) || []
  return showAllAps.value ? all : all.slice(0, 60)
})
const clientList = computed(() => {
  const all = (result.value && result.value.clients) || []
  return showAllClients.value ? all : all.slice(0, 50)
})

function severityLabel(sev) {
  return ({ critical: L('严重', 'Critical'), high: L('高危', 'High'), medium: L('中危', 'Medium'), low: L('低危', 'Low'), info: L('提示', 'Info') })[sev] || sev
}
function sevClass(sev) {
  if (sev === 'critical' || sev === 'high') return 'danger'
  if (sev === 'medium') return 'warning'
  if (sev === 'low' || sev === 'info') return 'info'
  return 'neutral'
}
function riskLabel(r) {
  return ({ pass: L('通过', 'Pass'), warn: L('需关注', 'Warn'), fail: L('不通过', 'Fail') })[r] || r || '—'
}
function riskClass(r) {
  return r === 'pass' ? 'success' : r === 'warn' ? 'warning' : r === 'fail' ? 'danger' : 'neutral'
}
function apSecClass(sec) {
  const s = String(sec || '').toUpperCase()
  if (!s) return 'neutral'
  if (s.includes('WPA3')) return 'success'
  if (s.includes('WPA2')) return 'info'
  return 'danger'
}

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

async function start() {
  error.value = ''
  if (!form.interface) {
    error.value = L('请选择无线网卡', 'Select a wireless interface')
    return
  }
  busy.value = true
  try {
    const job = await api.wids({
      interface: form.interface,
      duration_sec: Number(form.duration_sec) || 20,
      channel: Number(form.channel) || 0,
      force: !!form.force,
    })
    initialJob.value = job
    currentJob.value = job
    jobId.value = job.id
    showAllAps.value = false
    showAllClients.value = false
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  } finally {
    busy.value = false
  }
}

function onJobUpdate(job) {
  currentJob.value = job
}

function openPcap() {
  if (!result.value || !result.value.pcap) return
  router.push({ path: '/pcap', query: { capture: result.value.pcap } })
}
function openCompliance004() {
  if (!result.value || !result.value.pcap) return
  router.push({ path: '/compliance', query: { case: 'WIFI_COMP_004', capture: result.value.pcap } })
}
function openCrackFromResult() {
  router.push({
    path: '/crack',
    query: { iface: form.interface || undefined, capture: (result.value && result.value.pcap) || undefined },
  })
}
function apChannel(ap) {
  return ap.channels && ap.channels.length ? String(ap.channels[0]) : undefined
}
function apQuery(ap) {
  return {
    iface: form.interface || undefined,
    bssid: ap.bssid,
    ssid: ap.ssid || undefined,
    channel: apChannel(ap),
  }
}
function openDeauth(ap) {
  router.push({ path: '/deauth', query: apQuery(ap) })
}
function openHandshake(ap) {
  router.push({ path: '/crack', query: apQuery(ap) })
}
function openDos(ap) {
  router.push({ path: '/dos', query: apQuery(ap) })
}

onMounted(async () => {
  await loadInterfaces()
  const runningJobs = await findRunningJobs('wids')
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
        <p class="eyebrow">{{ L('无线入侵检测系统', 'Wireless Intrusion Detection') }}</p>
        <h1>{{ L('无线入侵检测 (WIDS)', 'Wireless Intrusion Detection (WIDS)') }}</h1>
        <p>{{ L('在临时 monitor 接口上被动抓包并分析 802.11 管理帧：DeAuth/Disassoc/Auth/Beacon 泛洪、同名 SSID 安全配置不一致（Evil Twin）、定向 Probe 泄露首选网络列表等。抓包文件自动保留到 /data/captures。', 'Passively capture on a temporary monitor interface and analyze 802.11 management frames: DeAuth/Disassoc/Auth/Beacon floods, SSID security mismatches (evil twin), directed probes leaking PNL, etc. Captures stay in /data/captures.') }}</p>
      </div>
    </header>

    <div class="card card-pad mb">
      <div v-if="conflict" class="notice warning mb">
        <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
        <div>
          <strong>{{ L('射频冲突提示', 'Radio conflict') }}</strong>
          <p>{{ conflict.message }}</p>
        </div>
      </div>
      <div class="form-grid three">
        <div class="field">
          <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
          <InterfaceSelect v-model="form.interface" :interfaces="interfaces" :include-uplink="form.force" />
          <small>{{ L('将在同 phy 上创建 wttmonN，抓包完成后自动删除', 'A temporary wttmonN is created on the same phy and removed after capture') }}</small>
        </div>
        <label class="field">
          <span>{{ L('监听时长（秒，5-120）', 'Duration (sec, 5-120)') }}</span>
          <input v-model.number="form.duration_sec" type="number" min="5" max="120" :disabled="running">
        </label>
        <label class="field">
          <span>{{ L('信道（0=全信道）', 'Channel (0=all)') }}</span>
          <input v-model.number="form.channel" type="number" min="0" max="165" :disabled="running">
          <small>{{ L('指定信道可提高目标信道捕获率；0 表示不锁定信道', 'Pin a channel for better capture ratio; 0 keeps hopping/serving current channel') }}</small>
        </label>
      </div>
      <div class="check-row mt">
        <label class="check"><input v-model="form.force" type="checkbox" :disabled="running"> {{ L('允许占用上行链路（危险）', 'Allow uplink interface (danger)') }}</label>
      </div>
      <div v-if="error" class="error-panel mt">
        <strong>{{ L('启动失败', 'Start failed') }}</strong>
        <p>{{ error }}</p>
      </div>
      <div class="form-actions">
        <button class="button primary" type="button" :disabled="busy || running || !form.interface" @click="start">
          <AppIcon :name="running ? 'spinner' : 'wids'" :size="15" />
          {{ running ? L('抓包分析中...', 'Capturing...') : (busy ? L('启动中...', 'Starting...') : L('开始监听分析', 'Start WIDS capture')) }}
        </button>
      </div>
      <JobTerminal v-if="jobId" class="mt" :job-id="jobId" :initial-job="initialJob" @update:job="onJobUpdate" />
    </div>

    <div v-if="jobError && !result" class="error-panel mb">
      <strong>{{ L('WIDS 监听失败', 'WIDS capture failed') }}</strong>
      <p>{{ jobError }}</p>
    </div>

    <template v-if="result">
      <div class="metric-grid five compact">
        <div class="card metric">
          <p class="metric-label">{{ L('检测结论', 'Verdict') }}</p>
          <span class="metric-value" :class="result.risk === 'fail' ? 'danger-text' : result.risk === 'warn' ? 'warn-text' : 'success-text'">{{ riskLabel(result.risk) }}</span>
          <small>{{ result.findings.length }} {{ L('项发现', 'findings') }} · {{ result.pcap }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('AP / 客户端', 'APs / Clients') }}</p>
          <span class="metric-value">{{ result.stats.unique_aps }} / {{ result.stats.unique_clients }}</span>
          <small>{{ L('信标', 'Beacons') }} {{ result.stats.beacons }} · Probe {{ result.stats.probe_requests }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">DeAuth / Disassoc</p>
          <span class="metric-value" :class="{ 'danger-text': result.stats.deauth >= 20 || result.stats.disassoc >= 20 }">{{ result.stats.deauth }} / {{ result.stats.disassoc }}</span>
          <small>{{ L('管理帧保护 (PMF) 可缓解', 'Mitigated by PMF') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">Auth / EAPOL</p>
          <span class="metric-value">{{ result.stats.auth }} / {{ result.stats.eapol }}</span>
          <small>{{ L('认证泛洪 / 握手帧', 'Auth flood / handshake frames') }}</small>
        </div>
        <div class="card metric">
          <p class="metric-label">{{ L('客户端隐私', 'Client privacy') }}</p>
          <span class="metric-value">{{ result.stats.directed_probes }} / {{ result.stats.random_mac_clients }}</span>
          <small>{{ L('定向探测 / 随机 MAC 客户端', 'directed probes / random MAC clients') }}</small>
        </div>
      </div>

      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('检测发现', 'Findings') }}</h2>
            <p>{{ result.interface }} · {{ result.duration_sec }}s · {{ L('抓包文件', 'capture') }} <span class="mono">{{ result.pcap }}</span></p>
          </div>
          <span class="badge" :class="riskClass(result.risk)">{{ riskLabel(result.risk) }}</span>
        </div>

        <div v-if="result.pcap" class="result-actions">
          <a class="button secondary small" :href="api.capturesUrl(result.pcap)" download>
            <AppIcon name="download" :size="14" />{{ L('下载 PCAP', 'Download PCAP') }}
          </a>
          <button class="button secondary small" type="button" @click="openPcap">
            <AppIcon name="pcap" :size="14" />{{ L('PCAP 分析', 'Analyze in PCAP') }}
          </button>
          <button v-if="eapolCount > 0" class="button secondary small" type="button" @click="openCrackFromResult">
            <AppIcon name="crack" :size="14" />{{ L('破解握手', 'Crack handshake') }}
          </button>
          <button class="button secondary small" type="button" @click="openCompliance004">
            <AppIcon name="compliance" :size="14" />{{ L('用于 WIFI_COMP_004', 'Use in WIFI_COMP_004') }}
          </button>
        </div>

        <div v-if="result.findings.length" class="mt">
          <div v-for="f in result.findings" :key="f.id" class="finding" :class="f.severity">
            <div class="finding-head">
              <strong>{{ f.title }}</strong>
              <span class="badge" :class="sevClass(f.severity)">{{ severityLabel(f.severity) }}</span>
            </div>
            <p>{{ f.detail }}</p>
            <p v-if="f.recommendation" class="rec">{{ L('建议：', 'Fix: ') }}{{ f.recommendation }}</p>
            <div v-if="f.evidence && f.evidence.length" class="evidence-chips">
              <span v-for="(ev, idx) in f.evidence" :key="idx" class="chip mono">{{ ev }}</span>
            </div>
            <div v-if="f.compliance && f.compliance.length" class="tag-row">
              <router-link
                v-for="c in f.compliance"
                :key="c"
                class="tag tag-link"
                :to="{ path: '/compliance', query: { case: c, capture: result.pcap || undefined } }"
              >{{ c }}</router-link>
            </div>
          </div>
        </div>
        <div v-else class="notice success mt">
          <span class="notice-mark"><AppIcon name="check" :size="14" /></span>
          <div><strong>{{ L('未发现明显无线入侵/异常帧', 'No obvious WIDS anomalies') }}</strong><p>{{ L('捕获窗口内未触发 DeAuth/Auth/Beacon 泛洪或同名 SSID 安全配置不一致等规则。', 'No DeAuth/Auth/Beacon flood or SSID security mismatch threshold was triggered in this capture window.') }}</p></div>
        </div>
      </div>

      <div class="grid two mb">
        <div class="card card-pad">
          <div class="card-head">
            <div><h2>{{ L('AP 清单', 'Observed APs') }}</h2><p>{{ L('来自 Beacon / Probe Response 的被动观测', 'Passively observed from beacons / probe responses') }}</p></div>
            <span class="badge">{{ result.aps.length }}</span>
          </div>
          <div v-if="result.aps.length" class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>SSID</th>
                  <th>BSSID</th>
                  <th>{{ L('信道', 'Channel') }}</th>
                  <th>{{ L('安全', 'Security') }}</th>
                  <th>PMF</th>
                  <th>{{ L('信标', 'Beacons') }}</th>
                  <th class="table-actions">{{ L('操作', 'Actions') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="ap in apList" :key="ap.bssid">
                  <td>{{ ap.ssid || L('（隐藏/未解析）', '(hidden/unknown)') }}</td>
                  <td class="mono small">{{ ap.bssid }}</td>
                  <td>{{ (ap.channels || []).join(', ') || '—' }}</td>
                  <td><span class="badge" :class="apSecClass(ap.security)">{{ ap.security }}</span></td>
                  <td class="small">{{ ap.pmf || '—' }}</td>
                  <td>{{ ap.beacons }}</td>
                  <td class="table-actions">
                    <div class="row-actions">
                      <button class="icon-button tiny" type="button" :title="L('DeAuth 测试', 'DeAuth test')" :aria-label="L('DeAuth 测试', 'DeAuth test')" @click="openDeauth(ap)">
                        <AppIcon name="deauth" :size="14" />
                      </button>
                      <button class="icon-button tiny" type="button" :title="L('抓取握手包', 'Capture handshake')" :aria-label="L('抓取握手包', 'Capture handshake')" @click="openHandshake(ap)">
                        <AppIcon name="crack" :size="14" />
                      </button>
                      <button class="icon-button tiny" type="button" :title="L('DoS 测试', 'DoS test')" :aria-label="L('DoS 测试', 'DoS test')" @click="openDos(ap)">
                        <AppIcon name="dos" :size="14" />
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('未捕获到 AP 信标', 'No AP beacons captured') }}</div>
          <div v-if="result.aps.length > 60" class="truncation-note">
            <span>{{ L(`显示 ${apList.length} / ${result.aps.length} 个 AP`, `Showing ${apList.length} of ${result.aps.length} APs`) }}</span>
            <button class="button secondary tiny" type="button" @click="showAllAps = !showAllAps">
              {{ showAllAps ? L('收起', 'Collapse') : L('展开全部', 'Show all') }}
            </button>
          </div>
        </div>

        <div class="stack">
          <div class="card card-pad">
            <div class="card-head"><div><h2>{{ L('DeAuth 发送者 Top', 'Top DeAuth senders') }}</h2><p>{{ L('按发送源 MAC 统计', 'Grouped by transmitter MAC') }}</p></div></div>
            <div v-if="result.deauth_senders.length" class="table-wrap">
              <table><thead><tr><th>MAC</th><th>{{ L('帧数', 'Frames') }}</th></tr></thead>
                <tbody><tr v-for="s in result.deauth_senders" :key="s.mac"><td class="mono small">{{ s.mac }}</td><td>{{ s.count }}</td></tr></tbody>
              </table>
            </div>
            <div v-else class="empty">{{ L('无 DeAuth 帧', 'No DeAuth frames') }}</div>
            <div v-if="result.reason_codes && Object.keys(result.reason_codes).length" class="mt">
              <h3 class="section-title">{{ L('Reason Code 统计', 'Reason codes') }}</h3>
              <div class="tag-row">
                <span v-for="(cnt, code) in result.reason_codes" :key="code" class="chip mono">{{ L('原因码', 'reason') }} {{ code }} × {{ cnt }}</span>
              </div>
            </div>
            <div v-if="result.disassoc_senders && result.disassoc_senders.length" class="mt">
              <h3 class="section-title">{{ L('Disassoc 发送者 Top', 'Top Disassoc senders') }}</h3>
              <div class="table-wrap">
                <table>
                  <thead><tr><th>MAC</th><th>{{ L('帧数', 'Frames') }}</th></tr></thead>
                  <tbody><tr v-for="s in result.disassoc_senders" :key="s.mac"><td class="mono small">{{ s.mac }}</td><td>{{ s.count }}</td></tr></tbody>
                </table>
              </div>
            </div>
          </div>

          <div v-if="result.warnings && result.warnings.length" class="notice warning">
            <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
            <div>
              <strong>{{ L('解析提示', 'Analysis warnings') }}</strong>
              <p v-for="(w, i) in result.warnings" :key="i">{{ w }}</p>
            </div>
          </div>

          <div class="card card-pad">
            <div class="card-head"><div><h2>{{ L('Probe 客户端', 'Probe clients') }}</h2><p>{{ L('定向 Probe 会暴露首选网络列表 (PNL)', 'Directed probes leak preferred network lists (PNL)') }}</p></div><span class="badge">{{ result.stats.unique_clients }}</span></div>
            <div v-if="result.clients.length" class="table-wrap">
              <table>
                <thead><tr><th>MAC</th><th>{{ L('Probe', 'Probes') }}</th><th>{{ L('随机 MAC', 'Random') }}</th><th>{{ L('定向探测 SSID', 'Directed SSIDs') }}</th></tr></thead>
                <tbody>
                  <tr v-for="c in clientList" :key="c.mac">
                    <td class="mono small">{{ c.mac }}</td>
                    <td>{{ c.packets }}</td>
                    <td><span class="badge" :class="c.random_mac ? 'info' : 'neutral'">{{ c.random_mac ? L('是', 'Yes') : L('否', 'No') }}</span></td>
                    <td class="small">{{ (c.directed_ssids || []).join(', ') || '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div v-else class="empty">{{ L('未捕获 Probe Request', 'No probe requests captured') }}</div>
            <div v-if="result.clients.length > 50" class="truncation-note">
              <span>{{ L(`显示 ${clientList.length} / ${result.clients.length} 个客户端`, `Showing ${clientList.length} of ${result.clients.length} clients`) }}</span>
              <button class="button secondary tiny" type="button" @click="showAllClients = !showAllClients">
                {{ showAllClients ? L('收起', 'Collapse') : L('展开全部', 'Show all') }}
              </button>
            </div>
          </div>
        </div>
      </div>
    </template>

    <div v-else-if="!jobId && !jobError" class="state-panel compact">
      <div>
        <div class="state-symbol"><AppIcon name="wids" :size="18" /></div>
        <h3>{{ L('尚未进行 WIDS 监听', 'No WIDS capture yet') }}</h3>
        <p>{{ L('选择无线网卡与监听时长后开始被动抓包，检测 DeAuth/Disassoc/Auth/Beacon 泛洪与同名 SSID 安全配置不一致。', 'Pick an interface and duration, then start passive capture to detect DeAuth/Disassoc/Auth/Beacon floods and SSID security mismatches.') }}</p>
        <button class="button primary small" type="button" :disabled="busy || running || !form.interface" @click="start">
          <AppIcon name="wids" :size="14" />{{ L('开始监听分析', 'Start WIDS capture') }}
        </button>
      </div>
    </div>
  </section>
</template>
