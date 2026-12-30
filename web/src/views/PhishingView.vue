<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toast, toastError } from '../toast.js'
import ConfirmModal from '../components/ConfirmModal.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'

const interfaces = ref([])
const templates = ref([])
const status = ref({ running: false, state: 'stopped', clients: [], submissions: [], config: null })
const busy = ref(false)
const error = ref('')
const confirmOpen = ref(false)
let pollTimer = null

const form = reactive({
  template: 'wifi-auth',
  interface: '',
  ssid: 'Free_WiFi',
  band: '2.4',
  channel: 6,
  title: '',
  force: false,
})

const running = computed(() => Boolean(status.value && status.value.running))
const clients = computed(() => (status.value && status.value.clients) || [])
const submissions = computed(() => (status.value && status.value.submissions) || [])
const selectedTemplate = computed(() => templates.value.find((t) => t.id === form.template) || null)
const previewUrl = computed(() => `/api/v1/phishing/preview/${form.template}`)

async function loadAll() {
  try {
    const [ifaceRes, tplRes, st] = await Promise.all([api.interfaces(), api.phishingTemplates(), api.phishingStatus()])
    interfaces.value = ifaceRes.interfaces || []
    templates.value = tplRes.templates || []
    status.value = st
    if (!form.interface) {
      form.interface = ifaceRes.recommended || (interfaces.value.find((i) => !i.is_uplink) || {}).name || ''
    }
  } catch (err) {
    toastError(err)
  }
}

async function refreshStatus() {
  try {
    status.value = await api.phishingStatus()
  } catch (_) { /* ignore transient poll errors */ }
}

function askStart() {
  error.value = ''
  if (!form.interface) {
    error.value = L('请选择无线网卡', 'Select a wireless interface')
    return
  }
  confirmOpen.value = true
}

async function startPortal() {
  busy.value = true
  error.value = ''
  try {
    status.value = await api.phishingStart({
      interface: form.interface,
      ssid: form.ssid,
      band: form.band,
      channel: Number(form.channel) || 0,
      template: form.template,
      title: form.title,
      force: form.force,
    })
    toast(L('钓鱼热点与门户已启动', 'Phishing hotspot and portal started'))
    confirmOpen.value = false
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
    confirmOpen.value = false
    refreshStatus()
  } finally {
    busy.value = false
  }
}

async function stopPortal() {
  busy.value = true
  try {
    status.value = await api.phishingStop()
    toast(L('钓鱼热点已停止', 'Phishing hotspot stopped'), 'info')
  } catch (err) {
    toastError(err)
  } finally {
    busy.value = false
  }
}

function fmtTime(iso) {
  if (!iso) return '—'
  return new Date(iso).toLocaleTimeString()
}

watch(() => form.template, () => {
  const tpl = selectedTemplate.value
  if (tpl && !form.title) {
    // title is optional; the portal uses template name when empty
  }
})

onMounted(() => {
  loadAll()
  pollTimer = setInterval(refreshStatus, 2500)
})
onUnmounted(() => clearInterval(pollTimer))
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">Evil Twin &amp; Captive Portal</p>
        <h1>{{ L('Wi-Fi 钓鱼攻击测试', 'Wi-Fi Phishing Test') }}</h1>
        <p>{{ L('启动一个与目标同名的开放热点，并通过 dnsmasq 通配解析将所有 HTTP 请求劫持到内置门户。门户提交的账号信息仅保存在内存中，用于验证被测设备/人员是否会打开钓鱼页面。', 'Start an open hotspot cloning the target SSID and hijack all HTTP traffic via dnsmasq wildcard DNS to a built-in captive portal. Submitted credentials stay in memory only, proving whether the target opens the phishing page.') }}</p>
      </div>
      <div class="page-actions">
        <span class="status-pill" :class="running ? 'success' : (status.state === 'error' ? 'danger' : 'neutral')"><span class="dot"></span>{{ running ? L('运行中', 'Running') : L('已停止', 'Stopped') }}</span>
      </div>
    </header>

    <div class="notice warning mb">
      <span class="notice-mark">!</span>
      <div>
        <strong>{{ L('仅用于授权的安全测试', 'For authorized security testing only') }}</strong>
        <p>{{ L('钓鱼门户会记录目标提交的表单内容。请确保你对被测设备与人员拥有测试授权，测试结束后立即停止热点。', 'The portal records submitted form data. Ensure you have written authorization for the target devices and people, and stop the hotspot right after testing.') }}</p>
      </div>
    </div>

    <div class="grid two wide-left mb">
      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('门户配置', 'Portal configuration') }}</h2>
              <p>{{ L('选择钓鱼页面模板并配置模拟热点', 'Pick a portal template and configure the cloned hotspot') }}</p>
            </div>
          </div>

          <div class="field mb">
            <span>{{ L('门户模板', 'Portal template') }}</span>
            <div class="choice-card-grid">
              <button
                v-for="tpl in templates"
                :key="tpl.id"
                class="choice-card"
                :class="{ active: form.template === tpl.id }"
                type="button"
                :disabled="running"
                @click="form.template = tpl.id"
              >
                <strong>{{ tpl.name }}</strong>
                <span>{{ tpl.description }}</span>
                <code>{{ tpl.field }}</code>
              </button>
            </div>
          </div>

          <div class="form-grid">
            <label class="field wide">
              <span>{{ L('无线网卡', 'Wireless interface') }}<i class="req">*</i></span>
              <InterfaceSelect v-model="form.interface" :interfaces="interfaces" include-uplink :disabled="running" />
            </label>
            <label class="field">
              <span>{{ L('钓鱼 SSID', 'SSID to clone') }}<i class="req">*</i></span>
              <input v-model="form.ssid" type="text" maxlength="32" :disabled="running" placeholder="Free_WiFi">
            </label>
            <label class="field">
              <span>{{ L('页面标题（可选）', 'Custom title (optional)') }}</span>
              <input v-model="form.title" type="text" maxlength="80" :disabled="running" :placeholder="selectedTemplate ? selectedTemplate.name : ''">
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
            <div class="field full">
              <div class="check-row">
                <label class="check"><input v-model="form.force" type="checkbox" :disabled="running"> {{ L('允许占用上行链路（危险）', 'Allow uplink interface (danger)') }}</label>
              </div>
            </div>
          </div>

          <div v-if="error" class="error-panel" style="margin-top: 14px">
            <strong>{{ L('门户启动失败', 'Portal start failed') }}</strong>
            <p>{{ error }}</p>
          </div>

          <div class="form-actions">
            <button v-if="running" class="button danger" type="button" :disabled="busy" @click="stopPortal">{{ L('停止钓鱼热点', 'Stop phishing hotspot') }}</button>
            <button v-else class="button primary" type="button" :disabled="busy" @click="askStart">{{ L('启动钓鱼热点', 'Start phishing hotspot') }}</button>
          </div>
        </div>

        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('捕获到的提交', 'Captured submissions') }}</h2>
              <p>{{ L('来自连接设备的门户表单 POST，仅保存在内存中', 'Portal form POSTs from connected devices; kept in memory only') }}</p>
            </div>
            <span class="badge" :class="submissions.length ? 'danger' : 'neutral'">{{ submissions.length }} {{ L('条', 'entries') }}</span>
          </div>
          <div v-if="submissions.length" class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>{{ L('时间', 'Time') }}</th>
                  <th>IP</th>
                  <th>{{ L('提交内容', 'Fields') }}</th>
                  <th>User-Agent</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="s in submissions" :key="s.id">
                  <td>{{ s.id }}</td>
                  <td>{{ fmtTime(s.time) }}</td>
                  <td class="mono">{{ s.client_ip }}</td>
                  <td>
                    <div class="submission-fields">
                      <code v-for="(v, k) in s.fields" :key="k">{{ k }}={{ v }}</code>
                    </div>
                  </td>
                  <td class="small muted" style="max-width: 220px; overflow-wrap: anywhere">{{ s.user_agent }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('暂无表单提交', 'No submissions yet') }}</div>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('门户页面预览', 'Portal preview') }}</h2>
              <p>{{ L('模板：', 'Template: ') }}{{ selectedTemplate ? selectedTemplate.name : form.template }}</p>
            </div>
            <a v-if="running && status.portal_url" class="button ghost small" :href="status.portal_url" target="_blank" rel="noopener">{{ L('打开门户', 'Open portal') }}</a>
          </div>
          <iframe class="portal-preview" :src="previewUrl" :title="L('门户页面预览', 'Portal preview')" sandbox=""></iframe>
          <p class="iframe-hint">{{ L('预览为静态渲染；实际运行时 DHCP 客户端访问任意 HTTP 地址都会跳转到该页面。', 'Static preview. At runtime, DHCP clients resolving any HTTP host are redirected to this page.') }}</p>
        </div>

        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('运行状态', 'Runtime status') }}</h2>
              <p>{{ running && status.portal_url ? 'Portal: ' + status.portal_url : L('未运行', 'Not running') }}</p>
            </div>
            <span class="status-pill" :class="running ? 'success' : 'neutral'"><span class="dot"></span>{{ running ? L('运行中', 'Running') : L('已停止', 'Stopped') }}</span>
          </div>
          <template v-if="status.config">
            <dl class="summary-list">
              <div class="summary-item"><dt>SSID</dt><dd>{{ status.config.ssid }}</dd></div>
              <div class="summary-item"><dt>{{ L('接口', 'Interface') }}</dt><dd class="mono">{{ status.config.interface }}</dd></div>
              <div class="summary-item"><dt>{{ L('频段 / 信道', 'Band / Channel') }}</dt><dd>{{ status.config.band }} · ch {{ status.config.channel }}</dd></div>
              <div class="summary-item"><dt>{{ L('加密', 'Security') }}</dt><dd>{{ L('开放（强制门户）', 'Open (captive)') }}</dd></div>
            </dl>
          </template>
          <div v-if="status.error" class="error-panel mt">
            <strong>{{ L('门户异常', 'Portal error') }}</strong>
            <p>{{ status.error }}</p>
          </div>
          <div class="mt">
            <h3 class="section-title">{{ L('已连接设备', 'Connected devices') }} ({{ clients.length }})</h3>
            <ul v-if="clients.length" class="list-plain">
              <li v-for="c in clients" :key="c.mac">
                <span class="mono">{{ c.mac }}</span>
                <span class="muted small">{{ c.ip || L('无 IP', 'no IP') }}{{ c.signal ? ` · ${c.signal} dBm` : '' }}</span>
              </li>
            </ul>
            <div v-else class="empty">{{ running ? L('等待设备连接…', 'Waiting for devices…') : L('—', '—') }}</div>
          </div>
        </div>

        <div class="notice info">
          <span class="notice-mark">i</span>
          <div>
            <strong>{{ L('测试判定', 'Verification criteria') }}</strong>
            <p>{{ L('被测终端连接热点后自动弹出认证页面，或访问任意 HTTP 站点跳转到钓鱼页，即证明设备/用户易受钓鱼影响（测试不通过）。', 'If the target pops up the captive portal or any HTTP request lands on the phishing page, the device/user is susceptible to phishing (test fails).') }}</p>
          </div>
        </div>
      </div>
    </div>

    <ConfirmModal
      :open="confirmOpen"
      :title="L('确认启动钓鱼热点？', 'Start phishing hotspot?')"
      :confirm-label="L('启动', 'Start')"
      danger
      :busy="busy"
      @confirm="startPortal"
      @cancel="confirmOpen = false"
    >
      <p>{{ L('将在网卡', 'This starts an open evil-twin hotspot on') }} <b class="mono">{{ form.interface }}</b> {{ L('上广播 SSID', 'with SSID') }} <b>{{ form.ssid }}</b>，{{ L('并劫持 HTTP 到内置门户。', 'and hijacks HTTP to the built-in portal.') }}</p>
      <ul>
        <li>{{ L('模板', 'Template') }}: {{ selectedTemplate ? selectedTemplate.name : form.template }}</li>
        <li>{{ L('门户地址', 'Portal URL') }}: http://192.168.12.1/</li>
        <li>{{ L('提交内容仅记录在内存中，停止后仍可查看直到下次启动', 'Submissions are kept in memory for review until the next start') }}</li>
      </ul>
    </ConfirmModal>
  </section>
</template>
