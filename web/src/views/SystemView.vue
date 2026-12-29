<script setup>
import { computed, onMounted, ref } from 'vue'
import { api } from '../api.js'
import { L } from '../i18n.js'
import { toastError } from '../toast.js'
import AppIcon from '../components/AppIcon.vue'

const data = ref(null)
const loading = ref(true)
const error = ref('')

const toolsByCategory = computed(() => {
  if (!data.value) return []
  const order = ['core', 'attack', 'analysis', 'dos']
  const labels = {
    core: ['基础组件', 'Core'],
    attack: ['攻击测试', 'Attack'],
    analysis: ['流量分析', 'Analysis'],
    dos: ['DoS 测试', 'DoS'],
  }
  const map = new Map()
  for (const tool of data.value.tools) {
    const cat = tool.category || 'other'
    if (!map.has(cat)) map.set(cat, { id: cat, label: labels[cat] || [cat, cat], tools: [] })
    map.get(cat).tools.push(tool)
  }
  return [...map.values()].sort((a, b) => {
    const ia = order.indexOf(a.id)
    const ib = order.indexOf(b.id)
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib)
  })
})

async function load() {
  loading.value = true
  error.value = ''
  try {
    data.value = await api.system()
  } catch (err) {
    error.value = err.message || String(err)
    toastError(err)
  } finally {
    loading.value = false
  }
}

function fmtUptime(sec) {
  if (!sec) return '—'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (d) return `${d}d ${h}h ${m}m`
  if (h) return `${h}h ${m}m`
  return `${m}m`
}

onMounted(load)
</script>

<template>
  <section>
    <header class="page-header">
      <div>
        <p class="eyebrow">{{ L('运行环境与工具链', 'Runtime &amp; Toolchain') }}</p>
        <h1>{{ L('系统与工具链', 'System &amp; Toolchain') }}</h1>
        <p>{{ L('容器运行环境、无线接口、USB 网卡与外部工具版本一览。后端直接以子进程方式调用容器内工具，无需任何外部 docker exec。', 'Runtime environment, wireless interfaces, USB adapters and external tool versions. The backend spawns in-container tools directly without any external docker exec.') }}</p>
      </div>
      <div class="page-actions">
        <button class="button primary" type="button" :disabled="loading" @click="load">
          <AppIcon :name="loading ? 'spinner' : 'refresh'" :size="15" />
          {{ loading ? L('加载中...', 'Loading...') : L('刷新', 'Refresh') }}
        </button>
      </div>
    </header>

    <div v-if="error" class="error-panel mb">
      <strong>{{ L('加载失败', 'Load failed') }}</strong>
      <p>{{ error }}</p>
    </div>

    <template v-if="loading && !data">
      <div class="card card-pad mb">
        <div class="skeleton skeleton-line tiny"></div>
        <div class="summary-list four mt-sm">
          <div v-for="n in 8" :key="n" class="summary-item">
            <div class="skeleton skeleton-line tiny"></div>
            <div class="skeleton skeleton-line short"></div>
          </div>
        </div>
      </div>
      <div class="card card-pad mb">
        <div class="skeleton skeleton-line short"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line short"></div>
      </div>
      <div class="grid equal mb">
        <div class="card card-pad">
          <div class="skeleton skeleton-line short"></div>
          <div class="skeleton skeleton-line"></div>
          <div class="skeleton skeleton-line"></div>
        </div>
        <div class="card card-pad">
          <div class="skeleton skeleton-line short"></div>
          <div class="skeleton skeleton-line"></div>
          <div class="skeleton skeleton-line"></div>
        </div>
      </div>
      <div class="card card-pad">
        <div class="skeleton skeleton-line short"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line short"></div>
      </div>
    </template>

    <template v-else-if="data">
      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('运行环境', 'Runtime environment') }}</h2>
            <p>WiFi Test Tool v{{ data.version }}</p>
          </div>
          <span class="badge" :class="data.host.in_container ? 'info' : 'neutral'">{{ data.host.in_container ? L('容器环境', 'Container') : L('主机直接运行', 'Host process') }}</span>
        </div>
        <dl class="summary-list four">
          <div class="summary-item"><dt>{{ L('主机名', 'Hostname') }}</dt><dd class="mono">{{ data.host.hostname }}</dd></div>
          <div class="summary-item"><dt>{{ L('操作系统', 'OS') }}</dt><dd>{{ data.host.os }}</dd></div>
          <div class="summary-item"><dt>{{ L('内核', 'Kernel') }}</dt><dd class="mono">{{ data.host.kernel }}</dd></div>
          <div class="summary-item"><dt>{{ L('架构 / CPU', 'Arch / CPU') }}</dt><dd>{{ data.host.arch }} · {{ data.host.cpus }} cores</dd></div>
          <div class="summary-item"><dt>{{ L('内存', 'Memory') }}</dt><dd>{{ data.host.memory_mb ? data.host.memory_mb + ' MB' : '—' }}</dd></div>
          <div class="summary-item"><dt>{{ L('运行时长', 'Uptime') }}</dt><dd>{{ fmtUptime(data.host.uptime_sec) }}</dd></div>
          <div class="summary-item"><dt>Go</dt><dd class="mono">{{ data.host.go_version }}</dd></div>
          <div class="summary-item"><dt>{{ L('平台版本', 'Platform version') }}</dt><dd class="mono">v{{ data.version }}</dd></div>
        </dl>
      </div>

      <div class="card card-pad mb">
        <div class="card-head">
          <div>
            <h2>{{ L('无线网卡', 'Wireless interfaces') }}</h2>
            <p>{{ L('推荐接口：', 'Recommended: ') }}{{ data.recommended_interface || '—' }}</p>
          </div>
          <span class="badge" :class="data.interfaces.length ? 'success' : 'warning'">{{ data.interfaces.length }} {{ L('个接口', 'interfaces') }}</span>
        </div>
        <div v-if="data.interfaces.length" class="table-wrap">
          <table class="iface-table">
            <thead>
              <tr>
                <th>{{ L('接口', 'Interface') }}</th>
                <th>MAC</th>
                <th>{{ L('驱动', 'Driver') }}</th>
                <th>USB</th>
                <th>{{ L('类型 / 状态', 'Type / State') }}</th>
                <th>IPv4</th>
                <th>{{ L('信道', 'Channel') }}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="it in data.interfaces" :key="it.name">
                <td><span class="table-primary mono">{{ it.name }}</span><span class="table-secondary">{{ it.phy }}</span></td>
                <td class="mono small">{{ it.mac }}</td>
                <td class="mono small">{{ it.driver || '—' }}</td>
                <td class="mono small">{{ it.usb ? `${it.usb.vid}:${it.usb.pid}` : '—' }}</td>
                <td>
                  <span class="badge" :class="it.state === 'up' ? 'success' : 'neutral'">{{ it.state || 'unknown' }}</span>
                  <span class="table-secondary">{{ it.type }}</span>
                </td>
                <td class="mono small">{{ (it.ipv4 || []).join(', ') || '—' }}</td>
                <td>{{ it.channel ? `${it.channel} · ${it.band}` : '—' }}</td>
                <td><span v-if="it.is_uplink" class="badge info">{{ L('上行', 'uplink') }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty">{{ L('未检测到无线网卡', 'No wireless interface detected') }}</div>
      </div>

      <div class="grid equal mb">
        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('USB 无线网卡', 'USB Wi-Fi adapters') }}</h2>
              <p>{{ L('来自 /sys/bus/usb/devices 的无线接口设备', 'Wireless devices discovered in /sys/bus/usb/devices') }}</p>
            </div>
          </div>
          <div v-if="data.usb_adapters && data.usb_adapters.length" class="table-wrap">
            <table>
              <thead><tr><th>{{ L('设备', 'Device') }}</th><th>ID</th><th>{{ L('驱动', 'Driver') }}</th><th>{{ L('接口', 'Interfaces') }}</th></tr></thead>
              <tbody>
                <tr v-for="a in data.usb_adapters" :key="a.bus_path + a.vid + a.pid">
                  <td><span class="table-primary">{{ a.product || 'USB Wi-Fi' }}</span><span class="table-secondary">{{ a.bus_path }}</span></td>
                  <td class="mono">{{ a.vid }}:{{ a.pid }}</td>
                  <td class="mono small">{{ a.driver || '—' }}</td>
                  <td class="mono small">{{ (a.interfaces || []).join(', ') || '—' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="empty">{{ L('未发现 USB 无线网卡', 'No USB Wi-Fi adapter') }}</div>
        </div>

        <div class="card card-pad">
          <div class="card-head">
            <div>
              <h2>{{ L('运行模式与存储', 'Runtime mode & storage') }}</h2>
              <p>{{ L('普通 Docker 容器，无数据库与无状态设计', 'Plain Docker container, stateless without a database') }}</p>
            </div>
            <span class="badge success">{{ L('无状态', 'Stateless') }}</span>
          </div>
          <dl class="summary-list">
            <div class="summary-item"><dt>{{ L('运行方式', 'Runtime') }}</dt><dd>{{ L('单容器 · 共享宿主机内核', 'Single container · stock host kernel') }}</dd></div>
            <div class="summary-item"><dt>{{ L('状态存储', 'State') }}</dt><dd>{{ L('内存（任务、热点、门户提交）', 'Memory (jobs, hotspot, portal)') }}</dd></div>
            <div class="summary-item"><dt>{{ L('持久化', 'Persistence') }}</dt><dd class="mono">/data (captures, wordlists, evidence)</dd></div>
            <div class="summary-item"><dt>{{ L('工具调用', 'Tool execution') }}</dt><dd>{{ L('Go 子进程直连（无 docker exec）', 'Direct subprocesses from Go') }}</dd></div>
          </dl>
        </div>
      </div>

      <div class="card card-pad">
        <div class="card-head">
          <div>
            <h2>{{ L('工具链', 'Toolchain') }}</h2>
            <p>{{ L('后端直接调用的外部二进制与版本', 'External binaries invoked directly by the backend') }}</p>
          </div>
        </div>
        <div v-for="cat in toolsByCategory" :key="cat.id" class="mb">
          <h3 class="section-title">
            {{ L(cat.label[0], cat.label[1]) }}
            <span class="tag ml">{{ cat.id }}</span>
          </h3>
          <div class="table-wrap">
            <table class="tools-table">
              <thead>
                <tr><th>{{ L('工具', 'Tool') }}</th><th>{{ L('状态', 'Status') }}</th><th>{{ L('版本', 'Version') }}</th><th>{{ L('路径', 'Path') }}</th><th>{{ L('用途', 'Purpose') }}</th></tr>
              </thead>
              <tbody>
                <tr v-for="tool in cat.tools" :key="tool.name">
                  <td><span class="table-primary mono">{{ tool.name }}</span></td>
                  <td><span class="badge" :class="tool.available ? 'success' : 'danger'">{{ tool.available ? L('可用', 'available') : L('缺失', 'missing') }}</span></td>
                  <td class="mono small">{{ tool.version || '—' }}</td>
                  <td class="mono small">{{ tool.path || '—' }}</td>
                  <td class="small muted">{{ tool.description }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </template>
  </section>
</template>
