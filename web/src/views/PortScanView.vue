<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'

const apClients = ref([])
const busy = ref(false)
const error = ref('')
const result = ref(null)

const form = reactive({
  target: '',
  preset: 'top100',
  ports: '22,80,443,8000-8010',
  timeout_ms: 400,
})

const presets = [
  { id: 'top20', zh: 'Top 20 常用端口', en: 'Top 20 common ports' },
  { id: 'top100', zh: 'Top 100 常用端口', en: 'Top 100 common ports' },
  { id: 'top1000', zh: '1-1024 端口 (1024)', en: 'Ports 1-1024' },
  { id: 'custom', zh: '自定义端口列表', en: 'Custom port list' },
]

const scanTargets = computed(() => {
  const list = []
  if (result.value) list.push({ label: result.value.resolved, value: result.value.resolved })
  return list
})

async function loadClients() {
  try {
    const ap = await api.apStatus()
    apClients.value = (ap && ap.clients ? ap.clients : []).filter((c) => c.ip)
  } catch (_) { /* hotspot may not be running */ }
}

async function scan() {
  error.value = ''
  if (!form.target.trim()) {
    error.value = L('请输入目标 IP 或主机名', 'Enter a target IP or hostname')
    return
  }
  busy.value = true
  try {
    result.value = await api.portscan({
      target: form.target.trim(),
      preset: form.preset,
      ports: form.preset === 'custom' ? form.ports : '',
      timeout_ms: Number(form.timeout_ms) || 400,
    })
  } catch (err) {
    error.value = err.message || String(err)
    result.value = null
    toastError(err)
  } finally {
    busy.value = false
  }
}

function pickClient(c) {
  form.target = c.ip
}

onMounted(loadClients)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">TCP Connect Scan</p>
        <h1>{{ L('接入设备端口开放检测', 'Host Port Scan') }}</h1>
        <p>{{ L('对车载/终端/AP 接入设备执行并发 TCP 连接扫描，识别对外开放的非必要端口（如 22/23/80/445/3306/8080 等）。发现多余开放端口即测试不通过。', 'Concurrent TCP connect scan against in-vehicle/terminal/AP devices to find unnecessary listening ports (22/23/80/445/3306/8080 etc.). Any unexpected open port fails the test.') }}</p>
      </div>
    </header>

    <div class="grid two wide-left">
      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('扫描参数', 'Scan parameters') }}</h2>
            <p>{{ L('纯 Go TCP 拨号扫描，单端口默认 400ms 超时，最多 2048 个端口', 'Pure-Go TCP dial scan: 400ms per port by default, up to 2048 ports') }}</p>
          </div>
        </div>
        <div class="form-grid">
          <label class="field wide">
            <span>{{ L('目标 IP / 主机名', 'Target IP / hostname') }}<i class="req">*</i></span>
            <input v-model="form.target" type="text" class="mono" placeholder="192.168.12.100 或 example.local" @keyup.enter="scan">
            <small>{{ L('若本机热点有客户端连接，可在右侧快速选择客户端 IP', 'If clients are connected to the local hotspot, pick their IP on the right') }}</small>
          </label>
          <label class="field">
            <span>{{ L('端口预设', 'Port preset') }}</span>
            <select v-model="form.preset">
              <option v-for="p in presets" :key="p.id" :value="p.id">{{ L(p.zh, p.en) }}</option>
            </select>
          </label>
          <label class="field">
            <span>{{ L('单端口超时（毫秒）', 'Per-port timeout (ms)') }}</span>
            <input v-model.number="form.timeout_ms" type="number" min="50" max="3000">
          </label>
          <label v-if="form.preset === 'custom'" class="field wide">
            <span>{{ L('自定义端口（逗号分隔，支持范围）', 'Custom ports (comma separated, ranges allowed)') }}<i class="req">*</i></span>
            <input v-model="form.ports" type="text" class="mono" placeholder="22,80,443,8000-8010">
          </label>
        </div>
        <div v-if="error" class="error-panel" style="margin-top: 14px">
          <strong>{{ L('扫描失败', 'Scan failed') }}</strong>
          <p>{{ error }}</p>
        </div>
        <div class="form-actions">
          <button class="button primary" type="button" :disabled="busy" @click="scan">
            {{ busy ? L('扫描中…', 'Scanning…') : L('开始扫描', 'Start scan') }}
          </button>
        </div>
      </div>

      <div class="stack">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('热点客户端快速选择', 'Hotspot clients') }}</h2>
              <p>{{ L('来自当前 hostapd 关联列表（含 DHCP 租约 IP）', 'From the current hostapd association list with DHCP lease IPs') }}</p>
            </div>
            <button class="button secondary small" type="button" @click="loadClients">{{ L('刷新', 'Refresh') }}</button>
          </div>
          <ul v-if="apClients.length" class="list-plain">
            <li v-for="c in apClients" :key="c.mac">
              <span><b class="mono">{{ c.ip }}</b> <span class="muted small">· {{ c.mac }}{{ c.hostname ? ' · ' + c.hostname : '' }}</span></span>
              <button class="button ghost tiny" type="button" @click="pickClient(c)">{{ L('选择', 'Use') }}</button>
            </li>
          </ul>
          <div v-else class="empty">{{ L('当前没有带 IP 的热点客户端', 'No hotspot clients with an IP address') }}</div>
        </div>

        <div class="notice info">
          <span class="notice-mark">i</span>
          <div>
            <strong>{{ L('判定参考', 'Assessment notes') }}</strong>
            <p>{{ L('将扫描结果与设备业务端口白名单对比：出现未授权或非必要端口（如 Telnet 23、SMB 445、数据库端口等）则判定不通过。', 'Compare open ports against the device service whitelist. Unauthorized or unnecessary ports (Telnet 23, SMB 445, database ports, etc.) fail the test.') }}</p>
          </div>
        </div>
      </div>
    </div>

    <div v-if="result" class="card card-pad mt">
      <div class="card-head">
        <div>
          <h2>{{ L('扫描结果', 'Scan result') }}</h2>
          <p>
            {{ result.target }} → <span class="mono">{{ result.resolved }}</span> ·
            {{ result.preset }} · {{ L('扫描端口', 'ports scanned') }} {{ result.scanned_ports }} · {{ L('耗时', 'duration') }} {{ result.duration_ms }} ms
          </p>
        </div>
        <span class="badge" :class="result.open_ports.length ? 'warning' : 'success'">{{ result.open_ports.length }} {{ L('个开放端口', 'open') }}</span>
      </div>
      <div v-if="result.open_ports.length" class="table-wrap">
        <table>
          <thead>
            <tr><th>{{ L('端口', 'Port') }}</th><th>{{ L('服务', 'Service') }}</th><th>{{ L('延迟', 'Latency') }}</th><th>{{ L('状态', 'State') }}</th></tr>
          </thead>
          <tbody>
            <tr v-for="p in result.open_ports" :key="p.port">
              <td><b class="mono">{{ p.port }}</b></td>
              <td>{{ p.service || '—' }}</td>
              <td>{{ p.latency_ms }} ms</td>
              <td><span class="badge warning">{{ L('开放', 'open') }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty">{{ L('未发现开放端口', 'No open ports found') }}</div>
    </div>
    <div v-else-if="scanTargets.length" class="mt"></div>
  </section>
</template>
