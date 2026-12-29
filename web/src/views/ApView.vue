<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import { store, refreshLive } from '../store.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import AppIcon from '../components/AppIcon.vue'

const router = useRouter()
const interfaces = ref([])
const loading = ref(true)
const busy = ref(false)
const error = ref('')
const confirmOpen = ref(false)
const passwordVisible = ref(false)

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

const CH24 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
const CH5 = [36, 40, 44, 48, 149, 153, 157, 161, 165]

const channelOptions = computed(() => {
  if (form.band === '5') return [0, ...CH5]
  if (form.band === '2.4') return [0, ...CH24]
  return [0, ...CH24, ...CH5]
})

const status = computed(() => store.ap)
const running = computed(() => Boolean(status.value && status.value.running))
const clients = computed(() => (status.value && status.value.clients) || [])
const config = computed(() => (status.value && status.value.config) || null)

const passwordError = computed(() => {
  const p = form.password || ''
  if (!p) return ''
  for (let i = 0; i < p.length; i++) {
    const code = p.charCodeAt(i)
    if (code < 0x20 || code > 0x7e) {
      return L('WPA2 密码只能包含可打印 ASCII 字符（0x20-0x7e）', 'WPA2 passphrase may only contain printable ASCII characters (0x20-0x7e)')
    }
  }
  if (p.length < 8 || p.length > 63) {
    return L('WPA2 密码长度必须为 8-63 个 ASCII 字符（留空则为开放网络）', 'WPA2 passphrase must be 8-63 printable ASCII characters (leave empty for an open network)')
  }
  return ''
})

const shareCandidates = computed(() => {
  const names = new Set()
  for (const it of store.interfaces) if (it && it.name) names.add(it.name)
  for (const it of interfaces.value) if (it && it.name) names.add(it.name)
  return [...names]
})

let lastConfigKey = ''

function syncFromConfig() {
  const c = config.value
  if (!running.value || !c) {
    lastConfigKey = ''
    return
  }
  const key = `${c.interface}|${c.ssid}|${c.band}|${c.channel}|${c.hidden}|${c.isolate}|${c.share_interface || ''}`
  if (key === lastConfigKey) return
  lastConfigKey = key
  form.interface = c.interface || form.interface
  form.ssid = c.ssid || form.ssid
  form.band = c.band || form.band
  form.channel = Number(c.channel) || 0
  form.hidden = !!c.hidden
  form.isolate = !!c.isolate
  form.share_interface = c.share_interface || ''
}

watch([running, config], syncFromConfig, { immediate: true })

watch(
  () => form.band,
  () => {
    if (running.value) return
    if (!channelOptions.value.includes(Number(form.channel))) {
      form.channel = form.band === '5' ? 36 : 6
    }
  },
)

async function loadInterfaces() {
  try {
    const res = await api.interfaces()
    interfaces.value = res.interfaces || []
    store.interfaces = interfaces.value
    store.recommendedInterface = res.recommended || ''
    if (!form.interface && !running.value) {
      form.interface = res.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

function askStart() {
  error.value = ''
  if (!form.interface) {
    error.value = L('请选择无线网卡', 'Select a wireless interface')
    return
  }
  if (!form.ssid.trim()) {
    error.value = L('请填写 SSID', 'SSID is required')
    return
  }
  if (passwordError.value) {
    error.value = passwordError.value
    return
  }
  confirmOpen.value = true
}

async function startAP() {
  busy.value = true
  error.value = ''
  try {
    const payload = {
      ...form,
      ssid: form.ssid.trim(),
      password: form.password || '',
      channel: Number(form.channel) || 0,
    }
    store.ap = await api.apStart(payload)
    toast(L('热点已启动', 'Hotspot started'))
    confirmOpen.value = false
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
    confirmOpen.value = false
    refreshLive()
  } finally {
    busy.value = false
  }
}

async function stopAP() {
  busy.value = true
  try {
    store.ap = await api.apStop()
    toast(L('热点已停止', 'Hotspot stopped'), 'info')
  } catch (err) {
    toastError(err)
  } finally {
    busy.value = false
  }
}

function generatePassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*'
  const len = 16
  let out = ''
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    const arr = new Uint32Array(len)
    crypto.getRandomValues(arr)
    for (let i = 0; i < len; i++) out += chars[arr[i] % chars.length]
  } else {
    for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)]
  }
  form.password = out
  passwordVisible.value = true
  toast(L('已生成随机密码', 'Random password generated'), 'info')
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

function activeIface() {
  return (config.value && config.value.interface) || form.interface
}
function openPortScan(c) {
  if (!c.ip) return
  router.push({ path: '/portscan', query: { target: c.ip } })
}
function openPlaintext() {
  router.push({ path: '/plaintext', query: { iface: activeIface() || undefined } })
}
function openCompliance007(c) {
  router.push({ path: '/compliance', query: { case: 'WIFI_COMP_007', target: c.ip || undefined } })
}

onMounted(async () => {
  await Promise.all([loadInterfaces(), refreshLive()])
  loading.value = false
})
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('Hostapd + dnsmasq 热点', 'Hostapd + dnsmasq') }}</p>
        <h1>{{ L('Wi-Fi 热点管理', 'Hotspot Management') }}</h1>
        <p>{{ L('直接在容器内拉起 hostapd 热点与 dnsmasq DHCP/DNS 服务，支持 WPA2-PSK 或开放网络、客户端列表查看与可选 NAT 共享上网。', 'Start a hostapd access point plus dnsmasq DHCP/DNS directly in the container, with WPA2-PSK or open mode, client listing and optional NAT sharing.') }}</p>
      </div>
      <div class="page-actions">
        <span class="status-pill" :class="stateClass(status)"><span class="dot" :class="{ pulsing: running }"></span>{{ stateLabel(status) }}</span>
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
            <div class="field wide">
              <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
              <InterfaceSelect v-model="form.interface" :interfaces="interfaces" include-uplink :disabled="running" />
              <small>{{ L('默认不选择上行链路网卡；若强制使用需勾选下方“允许占用上行链路”', 'The uplink interface is marked; tick the force option below to override') }}</small>
            </div>
            <label class="field">
              <span>SSID<i class="req">*</i></span>
              <input v-model="form.ssid" type="text" maxlength="32" :disabled="running" placeholder="WiFi-Test-AP">
            </label>
            <div class="field">
              <span>{{ L('密码（留空为开放网络）', 'Password (empty = open)') }}</span>
              <div class="input-with-action">
                <input
                  v-model="form.password"
                  :type="passwordVisible ? 'text' : 'password'"
                  maxlength="63"
                  :disabled="running"
                  :placeholder="L('8-63 个字符', '8-63 characters')"
                  autocomplete="new-password"
                  :class="{ invalid: !!passwordError }"
                >
                <button
                  class="icon-button"
                  type="button"
                  :disabled="running"
                  :aria-label="passwordVisible ? L('隐藏密码', 'Hide password') : L('显示密码', 'Show password')"
                  :title="passwordVisible ? L('隐藏密码', 'Hide password') : L('显示密码', 'Show password')"
                  @click="passwordVisible = !passwordVisible"
                >
                  <AppIcon :name="passwordVisible ? 'eye-off' : 'eye'" :size="17" />
                </button>
                <button
                  class="icon-button"
                  type="button"
                  :disabled="running"
                  :aria-label="L('生成随机密码', 'Generate random password')"
                  :title="L('生成随机密码', 'Generate random password')"
                  @click="generatePassword"
                >
                  <AppIcon name="key" :size="17" />
                </button>
              </div>
              <small v-if="passwordError" class="field-error">{{ passwordError }}</small>
              <small v-else>{{ L('WPA2-PSK 密钥 8-63 个字符；留空则启动开放网络', 'WPA2-PSK passphrase: 8-63 characters; empty starts an open network') }}</small>
            </div>
            <label class="field">
              <span>{{ L('频段', 'Band') }}</span>
              <select v-model="form.band" :disabled="running">
                <option value="2.4">2.4 GHz</option>
                <option value="5">5 GHz</option>
                <option value="auto">{{ L('自动', 'Auto') }}</option>
              </select>
            </label>
            <label class="field">
              <span>{{ L('信道', 'Channel') }}</span>
              <select v-model.number="form.channel" :disabled="running">
                <option v-for="ch in channelOptions" :key="ch" :value="ch">{{ ch === 0 ? L('自动', 'Auto') : ch }}</option>
              </select>
              <small>{{ form.band === '5' ? L('5 GHz 可用信道', '5 GHz channels') : form.band === '2.4' ? L('2.4 GHz 可用信道（推荐 1/6/11）', '2.4 GHz channels (prefer 1/6/11)') : L('自动频段常用信道', 'Common 2.4 / 5 GHz channels') }}</small>
            </label>
            <label class="field wide">
              <span>{{ L('NAT 上行接口（可选）', 'NAT uplink interface (optional)') }}</span>
              <input
                v-model="form.share_interface"
                type="text"
                list="ap-share-ifaces"
                :disabled="running"
                :placeholder="L('例如 enp2s0 / wlp3s0，留空不启用 NAT', 'e.g. enp2s0 / wlp3s0; leave empty to disable NAT')"
              >
              <datalist id="ap-share-ifaces">
                <option v-for="name in shareCandidates" :key="name" :value="name"></option>
              </datalist>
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

          <div v-if="error" class="error-panel mt">
            <strong>{{ L('热点启动失败', 'Hotspot start failed') }}</strong>
            <p>{{ error }}</p>
          </div>

          <div v-if="store.phishing.running" class="notice warning mt">
            <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
            <div class="grow">
              <strong>{{ L('钓鱼热点正在占用无线射频', 'Phishing hotspot owns the radio') }}</strong>
              <p>{{ L('同一张网卡不能同时运行普通热点与钓鱼热点。请先到钓鱼测试页停止钓鱼热点，再启动本机热点。', 'A single adapter cannot run both the hotspot and the phishing hotspot. Stop the phishing hotspot first, then start this hotspot.') }}</p>
            </div>
            <router-link class="button secondary tiny" to="/phishing">{{ L('前往钓鱼测试', 'Open Phishing Test') }}</router-link>
          </div>

          <div class="form-actions">
            <button v-if="running && !store.phishing.running" class="button danger" type="button" :disabled="busy" @click="stopAP">
              <AppIcon name="stop" :size="14" />{{ L('停止热点', 'Stop hotspot') }}
            </button>
            <button v-else-if="!running" class="button primary" type="button" :disabled="busy || loading || !!passwordError || (store.phishing && store.phishing.running)" @click="askStart">
              <AppIcon name="play" :size="14" />{{ L('启动热点', 'Start hotspot') }}
            </button>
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
                  <th class="table-actions">{{ L('操作', 'Actions') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="c in clients" :key="c.mac">
                  <td class="mono">{{ c.mac }}</td>
                  <td class="mono">{{ c.ip || '—' }}</td>
                  <td>{{ c.hostname || '—' }}</td>
                  <td>{{ c.signal ? c.signal + ' dBm' : '—' }}</td>
                  <td>{{ c.connected_seconds != null ? c.connected_seconds + ' s' : '—' }}</td>
                  <td class="table-actions">
                    <button class="button secondary tiny" type="button" :disabled="!c.ip" :title="L('端口扫描该客户端', 'Port scan this client')" @click="openPortScan(c)">{{ L('端口扫描', 'PortScan') }}</button>
                    <button class="button secondary tiny" type="button" @click="openPlaintext">{{ L('明文检测', 'Plaintext') }}</button>
                    <button class="button secondary tiny" type="button" :disabled="!c.ip" @click="openCompliance007(c)">{{ L('合规 007', 'Compliance 007') }}</button>
                  </td>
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
              <p>{{ L('实时刷新（页面可见时每 3 秒）', 'Live (every 3 seconds while visible)') }}</p>
            </div>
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
              <span class="notice-mark"><AppIcon name="alert" :size="14" /></span>
              <div>
                <strong>{{ L('运行提示', 'Runtime warnings') }}</strong>
                <p v-for="(w, i) in status.warnings" :key="i">{{ w }}</p>
              </div>
            </div>
            <div v-if="status.error" class="error-panel mt">
              <strong>{{ L('热点异常退出', 'Hotspot exited with an error') }}</strong>
              <p>{{ status.error }}</p>
              <pre v-if="status.log_tail" class="pre mt-sm">{{ status.log_tail }}</pre>
            </div>
          </template>
          <div v-else class="state-panel bare">
            <div>
              <div class="state-symbol"><AppIcon name="ap" :size="20" /></div>
              <h3>{{ L('热点未启动', 'Hotspot is not running') }}</h3>
              <p>{{ L('在左侧填写配置并启动热点。启动后已连接客户端会显示在左侧“已连接客户端”卡片中。', 'Configure the hotspot on the left and start it. Connected clients appear in the "Connected clients" card on the left.') }}</p>
            </div>
          </div>
        </div>

        <div class="notice info">
          <span class="notice-mark"><AppIcon name="info" :size="14" /></span>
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
