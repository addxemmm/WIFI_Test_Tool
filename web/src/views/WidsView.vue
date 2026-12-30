<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import JobTerminal from '../components/JobTerminal.vue'

const interfaces = ref([])
const busy = ref(false)
const error = ref('')
const jobId = ref('')
const initialJob = ref(null)
const currentJob = ref(null)

const form = reactive({
  interface: '',
  duration_sec: 20,
  channel: 0,
})

const result = computed(() => {
  const r = currentJob.value && currentJob.value.result
  return r && r.stats ? r : null
})
const running = computed(() => currentJob.value && currentJob.value.status === 'running')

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
    })
    initialJob.value = job
    currentJob.value = job
    jobId.value = job.id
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

onMounted(loadInterfaces)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">Wireless Intrusion Detection</p>
        <h1>{{ L('无线入侵检测 (WIDS)', 'Wireless Intrusion Detection (WIDS)') }}</h1>
        <p>{{ L('在临时 monitor 接口上被动抓包并分析 802.11 管理帧：DeAuth/Disassoc/Auth/Beacon 泛洪、同名 SSID 安全配置不一致（Evil Twin）、定向 Probe 泄露首选网络列表等。抓包文件自动保留到 /data/captures。', 'Passively capture on a temporary monitor interface and analyze 802.11 management frames: DeAuth/Disassoc/Auth/Beacon floods, SSID security mismatches (evil twin), directed probes leaking PNL, etc. Captures stay in /data/captures.') }}</p>
      </div>
    </header>

    <div class="card card-pad mb">
      <div class="form-grid three" style="align-items: end">
        <label class="field">
          <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
          <InterfaceSelect v-model="form.interface" :interfaces="interfaces" />
          <small>{{ L('将在同 phy 上创建 wttmonN，抓包完成后自动删除', 'A temporary wttmonN is created on the same phy and removed after capture') }}</small>
        </label>
        <label class="field">
          <span>{{ L('监听时长（秒，5-120）', 'Duration (sec, 5-120)') }}</span>
          <input v-model.number="form.duration_sec" type="number" min="5" max="120" :disabled="running">
        </label>
        <label class="field">
          <span>{{ L('信道（0=全信道）', 'Channel (0=all)') }}</span>
          <input v-model.number="form.channel" type="number" min="0" max="177" :disabled="running">
          <small>{{ L('指定信道可提高目标信道捕获率；0 表示不锁定信道', 'Pin a channel for better capture ratio; 0 keeps hopping/serving current channel') }}</small>
        </label>
      </div>
      <div v-if="error" class="error-panel" style="margin-top: 14px">
        <strong>{{ L('启动失败', 'Start failed') }}</strong>
        <p>{{ error }}</p>
      </div>
      <div class="form-actions">
        <button class="button primary" type="button" :disabled="busy || running || !form.interface" @click="start">
          {{ running ? L('抓包分析中…', 'Capturing…') : (busy ? L('启动中…', 'Starting…') : L('开始监听分析', 'Start WIDS capture')) }}
        </button>
      </div>
      <JobTerminal v-if="jobId" class="mt" :job-id="jobId" :initial-job="initialJob" @update:job="onJobUpdate" />
    </div>

    <template v-if="result">
      <div class="metric-grid" style="grid-template-columns: repeat(5, minmax(0, 1fr))">
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('检测结论', 'Verdict') }}</p>
          <span class="metric-value" style="font-size: 22px" :class="result.risk === 'fail' ? 'danger-text' : result.risk === 'warn' ? 'warn-text' : 'success-text'">{{ riskLabel(result.risk) }}</span>
          <small>{{ result.findings.length }} {{ L('项发现', 'findings') }} · {{ result.pcap }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('AP / 客户端', 'APs / Clients') }}</p>
          <span class="metric-value" style="font-size: 22px">{{ result.stats.unique_aps }} / {{ result.stats.unique_clients }}</span>
          <small>{{ L('信标', 'Beacons') }} {{ result.stats.beacons }} · Probe {{ result.stats.probe_requests }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">DeAuth / Disassoc</p>
          <span class="metric-value" style="font-size: 22px" :class="{ 'danger-text': result.stats.deauth >= 20 || result.stats.disassoc >= 20 }">{{ result.stats.deauth }} / {{ result.stats.disassoc }}</span>
          <small>{{ L('管理帧保护 (PMF) 可缓解', 'Mitigated by PMF') }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">Auth / EAPOL</p>
          <span class="metric-value" style="font-size: 22px">{{ result.stats.auth }} / {{ result.stats.eapol }}</span>
          <small>{{ L('认证泛洪 / 握手帧', 'Auth flood / handshake frames') }}</small>
        </div>
        <div class="card metric" style="min-height: 96px">
          <p class="metric-label">{{ L('客户端隐私', 'Client privacy') }}</p>
          <span class="metric-value" style="font-size: 22px">{{ result.stats.directed_probes }} / {{ result.stats.random_mac_clients }}</span>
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
        <div v-if="result.findings.length">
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
              <span v-for="c in f.compliance" :key="c" class="tag">{{ c }}</span>
            </div>
          </div>
        </div>
        <div v-else class="notice success">
          <span class="notice-mark">✓</span>
          <div><strong>{{ L('未发现明显无线入侵/异常帧', 'No obvious WIDS anomalies') }}</strong><p>{{ L('捕获窗口内未触发 DeAuth/Auth/Beacon 泛洪或同名 SSID 安全配置不一致等规则。', 'No DeAuth/Auth/Beacon flood or SSID security mismatch threshold was triggered in this capture window.') }}</p></div>
        </div>
      </div>

      <div class="grid two mb">
        <div class="card card-pad">
          <div class="card-head"><div><h2>{{ L('AP 清单', 'Observed APs') }}</h2><p>{{ L('来自 Beacon / Probe Response 的被动观测', 'Passively observed from beacons / probe responses') }}</p></div><span class="badge">{{ result.aps.length }}</span></div>
          <div v-if="result.aps.length" class="table-wrap">
            <table>
              <thead><tr><th>SSID</th><th>BSSID</th><th>{{ L('信道', 'Channel') }}</th><th>{{ L('安全', 'Security') }}</th><th>PMF</th><th>{{ L('信标', 'Beacons') }}</th></tr></thead>
              <tbody>
                <tr v-for="ap in result.aps.slice(0, 60)" :key="ap.bssid">
                  <td>{{ ap.ssid || L('（隐藏/未解析）', '(hidden/unknown)') }}</td>
                  <td class="mono small">{{ ap.bssid }}</td>
                  <td>{{ (ap.channels || []).join(', ') || '—' }}</td>
                  <td><span class="badge" :class="ap.security === 'Open' ? 'danger' : ap.security.includes('WPA3') ? 'success' : 'warning'">{{ ap.security }}</span></td>
                  <td class="small">{{ ap.pmf || '—' }}</td>
                  <td>{{ ap.beacons }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('未捕获到 AP 信标', 'No AP beacons captured') }}</div>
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
              <div class="tag-row"><span v-for="(cnt, code) in result.reason_codes" :key="code" class="chip mono">reason {{ code }} × {{ cnt }}</span></div>
            </div>
          </div>

          <div class="card card-pad">
            <div class="card-head"><div><h2>{{ L('Probe 客户端', 'Probe clients') }}</h2><p>{{ L('定向 Probe 会暴露首选网络列表 (PNL)', 'Directed probes leak preferred network lists (PNL)') }}</p></div><span class="badge">{{ result.stats.unique_clients }}</span></div>
            <div v-if="result.clients.length" class="table-wrap">
              <table>
                <thead><tr><th>MAC</th><th>{{ L('Probe', 'Probes') }}</th><th>{{ L('随机 MAC', 'Random') }}</th><th>{{ L('定向探测 SSID', 'Directed SSIDs') }}</th></tr></thead>
                <tbody>
                  <tr v-for="c in result.clients.slice(0, 50)" :key="c.mac">
                    <td class="mono small">{{ c.mac }}</td>
                    <td>{{ c.packets }}</td>
                    <td><span class="badge" :class="c.random_mac ? 'info' : 'neutral'">{{ c.random_mac ? 'Yes' : 'No' }}</span></td>
                    <td class="small">{{ (c.directed_ssids || []).join(', ') || '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div v-else class="empty">{{ L('未捕获 Probe Request', 'No probe requests captured') }}</div>
          </div>
        </div>
      </div>
    </template>
  </section>
</template>
