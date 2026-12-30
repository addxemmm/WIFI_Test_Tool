<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'

const interfaces = ref([])
const status = ref({ running: false, state: 'stopped', clients: [] })
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const logTail = ref('')
const confirmOpen = ref(false)
let pollTimer = null

const form = reactive({
  interface: '',
  ssid: 'WiFi-Test-AP',
  password: '12345678',
  band: '2.4',
  channel: 6,
  hidden: false,
  isolate: false,
  share_interface: '',
  force: false,
})

const running = computed(() => Boolean(status.value && status.value.running))
const clients = computed(() => (status.value && status.value.clients) || [])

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

async function refreshStatus() {
  try {
    status.value = await api.apStatus()
  } catch (err) {
    // keep last status; the shell already reports backend reachability
  } finally {
    loading.value = false
  }
}

function askStart() {
  error.value = ''
  logTail.value = ''
  if (!form.interface) {
    error.value = L('请选择无线网卡', 'Select a wireless interface')
    return
  }
  confirmOpen.value = true
}

async function startAP() {
  busy.value = true
  error.value = ''
  logTail.value = ''
  try {
    const payload = { ...form, channel: Number(form.channel) || 0 }
    status.value = await api.apStart(payload)
    toast(L('热点已启动', 'Hotspot started'))
    confirmOpen.value = false
  } catch (err) {
    error.value = err.message || String(err)
    const st = err.body && err.body.status
    if (st && st.log_tail) logTail.value = st.log_tail
    toastError(err)
    confirmOpen.value = false
    refreshStatus()
  } finally {
    busy.value = false
  }
}

async function stopAP() {
  busy.value = true
  try {
    status.value = await api.apStop()
    toast(L('热点已停止', 'Hotspot stopped'), 'info')
  } catch (err) {
    toastError(err)
  } finally {
    busy.value = false
  }
}

function stateLabel(st) {
  if (st.running) return L('运行中', 'Running')
  if (st.state === 'error') return L('异常', 'Error')
  return L('已停止', 'Stopped')
}
function stateClass(st) {
  if (st.running) return 'success'
  if (st.state === 'error') return 'danger'
  return 'neutral'
}
function sinceLabel(iso) {
  if (!iso) return '—'
  const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000))
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`
  return `${Math.floor(sec / 3600)}h ${Math.floor((sec % 3600) / 60)}m`
}

onMounted(() => {
  loadInterfaces()
  refreshStatus()
  pollTimer = setInterval(refreshStatus, 3000)
})
onUnmounted(() => clearInterval(pollTimer))
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">Hostapd + dnsmasq</p>
        <h1>{{ L('Wi-Fi 热点管理', 'Hotspot Management') }}</h1>
        <p>{{ L('直接在容器内拉起 hostapd 热点与 dnsmasq DHCP/DNS 服务，支持 WPA2-PSK 或开放网络、客户端列表查看与可选 NAT 共享上网。', 'Start a hostapd access point plus dnsmasq DHCP/DNS directly in the container, with WPA2-PSK or open mode, client listing and optional NAT sharing.') }}</p>
      </div>
      <div class="page-actions">
        <span class="status-pill" :class="stateClass(status)"><span class="dot"></span>{{ stateLabel(status) }}</span>
      </div>
    </header>

    <div class="grid two wide-left mb">
      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('热点配置', 'Hotspot configuration') }}</h2>
              <p>{{ L('默认网段 192.168.12.0/24，网关/DNS 192.168.12.1', 'Default subnet 192.168.12.0/24, gateway/DNS 192.168.12.1') }}</p>
            </div>
          </div>
          <div class="form-grid">
            <label class="field wide">
              <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
              <InterfaceSelect v-model="form.interface" :interfaces="interfaces" include-uplink :disabled="running" />
              <small>{{ L('默认不选择上行链路网卡；若强制使用需勾选下方“允许占用上行链路”', 'The uplink interface is marked; tick the force option below to override') }}</small>
            </label>
            <label class="field">
              <span>SSID<i class="req">*</i></span>
              <input v-model="form.ssid" type="text" maxlength="32" :disabled="running" placeholder="WiFi-Test-AP">
            </label>
            <label class="field">
              <span>{{ L('密码（留空为开放网络）', 'Password (empty = open)') }}</span>
              <input v-model="form.password" type="text" maxlength="63" :disabled="running" placeholder="8-63 characters" autocomplete="off">
            </label>
            <label class="field">
              <span>{{ L('频段', 'Band') }}</span>
              <select v-model="form.band" :disabled="running">
                <option value="2.4">2.4 GHz</option>
                <option value="5">5 GHz</option>
                <option value="auto">{{ L('自动', 'Auto') }}</option>
              </select>
            </label>
            <label class="field">
              <span>{{ L('信道（0 为自动）', 'Channel (0 = auto)') }}</span>
              <input v-model.number="form.channel" type="number" min="0" max="165" :disabled="running">
            </label>
            <label class="field wide">
              <span>{{ L('NAT 上行接口（可选）', 'NAT uplink interface (optional)') }}</span>
              <input v-model="form.share_interface" type="text" :disabled="running" placeholder="例如 enp2s0 / wlp3s0，留空不启用 NAT">
              <small>{{ L('填写后为热点客户端启用 iptables MASQUERADE，转发到该接口上网', 'Enables iptables MASQUERADE toward this interface for hotspot clients') }}</small>
            </label>
            <div class="field full">
              <div class="check-row">
                <label class="check"><input v-model="form.hidden" type="checkbox" :disabled="running"> {{ L('隐藏 SSID', 'Hidden SSID') }}</label>
                <label class="check"><input v-model="form.isolate" type="checkbox" :disabled="running"> {{ L('客户端隔离 (ap_isolate)', 'Client isolation') }}</label>
                <label class="check"><input v-model="form.force" type="checkbox" :disabled="running"> {{ L('允许占用上行链路（危险）', 'Allow uplink interface (danger)') }}</label>
              </div>
            </div>
          </div>

          <div v-if="error" class="error-panel" style="margin-top: 14px">
            <strong>{{ L('热点启动失败', 'Hotspot start failed') }}</strong>
            <p>{{ error }}</p>
            <pre v-if="logTail" class="pre" style="margin-top: 8px">{{ logTail }}</pre>
          </div>

          <div class="form-actions">
            <button v-if="running" class="button danger" type="button" :disabled="busy" @click="stopAP">{{ L('停止热点', 'Stop hotspot') }}</button>
            <button v-else class="button primary" type="button" :disabled="busy || loading" @click="askStart">{{ L('启动热点', 'Start hotspot') }}</button>
          </div>
        </div>

        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('已连接客户端', 'Connected clients') }}</h2>
              <p>{{ L('来自 hostapd_cli all_sta 与 dnsmasq 租约', 'From hostapd_cli all_sta and dnsmasq leases') }}</p>
            </div>
            <span class="badge" :class="clients.length ? 'success' : 'neutral'">{{ clients.length }} {{ L('台设备', 'clients') }}</span>
          </div>
          <div v-if="clients.length" class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>MAC</th>
                  <th>IP</th>
                  <th>{{ L('主机名', 'Hostname') }}</th>
                  <th>{{ L('信号', 'Signal') }}</th>
                  <th>{{ L('连接时长', 'Connected') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="c in clients" :key="c.mac">
                  <td class="mono">{{ c.mac }}</td>
                  <td class="mono">{{ c.ip || '—' }}</td>
                  <td>{{ c.hostname || '—' }}</td>
                  <td>{{ c.signal ? c.signal + ' dBm' : '—' }}</td>
                  <td>{{ c.connected_seconds != null ? c.connected_seconds + ' s' : '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ running ? L('暂无客户端连接', 'No clients connected') : L('热点未运行', 'Hotspot is not running') }}</div>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('运行状态', 'Runtime status') }}</h2>
              <p>{{ L('每 3 秒自动刷新', 'Auto-refreshed every 3 seconds') }}</p>
            </div>
            <span class="status-pill" :class="stateClass(status)"><span class="dot"></span>{{ stateLabel(status) }}</span>
          </div>
          <template v-if="status.config">
            <dl class="summary-list">
              <div class="summary-item"><dt>SSID</dt><dd>{{ status.config.ssid }}</dd></div>
              <div class="summary-item"><dt>BSSID</dt><dd class="mono">{{ status.bssid || '—' }}</dd></div>
              <div class="summary-item"><dt>{{ L('接口', 'Interface') }}</dt><dd class="mono">{{ status.config.interface }}</dd></div>
              <div class="summary-item"><dt>{{ L('频段 / 信道', 'Band / Channel') }}</dt><dd>{{ status.config.band }} · ch {{ status.config.channel }}</dd></div>
              <div class="summary-item"><dt>{{ L('加密', 'Security') }}</dt><dd>{{ status.config.has_password ? 'WPA2-PSK (CCMP)' : L('开放网络', 'Open') }}</dd></div>
              <div class="summary-item"><dt>{{ L('运行时长', 'Uptime') }}</dt><dd>{{ running ? sinceLabel(status.since) : '—' }}</dd></div>
            </dl>
            <div v-if="status.warnings && status.warnings.length" class="notice warning mt">
              <span class="notice-mark">!</span>
              <div>
                <strong>{{ L('运行提示', 'Runtime warnings') }}</strong>
                <p v-for="(w, i) in status.warnings" :key="i">{{ w }}</p>
              </div>
            </div>
            <div v-if="status.error" class="error-panel mt">
              <strong>{{ L('热点异常退出', 'Hotspot exited with an error') }}</strong>
              <p>{{ status.error }}</p>
              <pre v-if="status.log_tail" class="pre" style="margin-top: 8px">{{ status.log_tail }}</pre>
            </div>
          </template>
          <div v-else class="state-panel">
            <div>
              <div class="state-symbol">◌</div>
              <h3>{{ L('热点未启动', 'Hotspot is not running') }}</h3>
              <p>{{ L('在左侧填写配置并启动热点。启动后客户端连接即可在下方看到。', 'Configure the hotspot on the left and start it. Connected clients will appear here.') }}</p>
            </div>
          </div>
        </div>

        <div class="notice info">
          <span class="notice-mark">i</span>
          <div>
            <strong>{{ L('驱动与射频说明', 'Driver & radio notes') }}</strong>
            <p>{{ L('热点会接管所选无线网卡的射频；同一时间只能运行一个热点（含钓鱼热点）。如需进行监听/注入类测试，请先停止热点。', 'The hotspot takes over the selected radio. Only one hotspot (including phishing) can run at a time; stop it before monitor-mode tests.') }}</p>
          </div>
        </div>
      </div>
    </div>

    <ConfirmModal
      :open="confirmOpen"
      :title="L('确认启动热点？', 'Start hotspot?')"
      :confirm-label="L('启动热点', 'Start hotspot')"
      :busy="busy"
      @confirm="startAP"
      @cancel="confirmOpen = false"
    >
      <p>{{ L('将在网卡', 'Starting WPA2/open hotspot on') }} <b class="mono">{{ form.interface }}</b> {{ L('上启动 SSID 为', 'with SSID') }} <b>{{ form.ssid }}</b> {{ L('的热点，网段 192.168.12.0/24。', 'on subnet 192.168.12.0/24.') }}</p>
      <ul>
        <li>{{ L('频段', 'Band') }}: {{ form.band }} · {{ L('信道', 'Channel') }}: {{ form.channel || L('自动', 'auto') }}</li>
        <li>{{ L('加密', 'Security') }}: {{ form.password ? 'WPA2-PSK (CCMP)' : L('开放网络（无密码）', 'Open (no password)') }}</li>
        <li v-if="form.share_interface">{{ L('NAT 上行', 'NAT uplink') }}: <span class="mono">{{ form.share_interface }}</span></li>
      </ul>
    </ConfirmModal>
  </section>
</template>
