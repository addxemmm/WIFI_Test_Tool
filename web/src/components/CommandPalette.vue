<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { routes } from '../router.js'
import { L, tr, toggleLocale, toggleTheme } from '../i18n.js'
import { store, refreshLive } from '../store.js'
import { api } from '../api.js'
import { toast, toastError } from '../toast.js'
import { useFocusTrap } from '../focusTrap.js'
import AppIcon from './AppIcon.vue'

const props = defineProps({
  open: { type: Boolean, default: false },
})
const emit = defineEmits(['update:open'])

const router = useRouter()
const inputEl = ref(null)
const rootEl = ref(null)
const paletteEl = ref(null)
const query = ref('')
const activeIndex = ref(0)
const pendingAp = ref(null)

useFocusTrap(computed(() => props.open), paletteEl, { initialFocus: () => inputEl.value })

const scanNetworks = computed(() => {
  const list = (store.lastScan && store.lastScan.networks) || []
  return [...list].sort((a, b) => (b.signal_dbm || -999) - (a.signal_dbm || -999)).slice(0, 40)
})

function apQuery(net, extra = {}) {
  return {
    iface: (store.lastScan && store.lastScan.iface) || undefined,
    bssid: net.bssid || undefined,
    ssid: net.ssid || undefined,
    channel: net.channel ? String(net.channel) : undefined,
    ...extra,
  }
}

function close() {
  emit('update:open', false)
}

async function run(fn) {
  close()
  try {
    await fn()
  } catch (err) {
    toastError(err)
  }
}

const actions = computed(() => {
  const list = []
  // Pending AP target selection submenu
  if (pendingAp.value) {
    const net = pendingAp.value
    const label = net.ssid || L('（隐藏 SSID）', '(hidden SSID)')
    list.push(
      {
        id: 'ap-deauth',
        group: label,
        title: L('DeAuth 泛洪测试', 'DeAuth flood test'),
        subtitle: L('跳转到 DeAuth 测试并带入 BSSID / 信道', 'Open DeAuth test with BSSID / channel'),
        icon: 'deauth',
        run: () => router.push({ path: '/deauth', query: apQuery(net) }),
      },
      {
        id: 'ap-crack',
        group: label,
        title: L('抓取握手包', 'Capture handshake'),
        subtitle: L('跳转到握手抓包并带入 BSSID / 信道', 'Open handshake capture with BSSID / channel'),
        icon: 'crack',
        run: () => router.push({ path: '/crack', query: apQuery(net) }),
      },
      {
        id: 'ap-dos',
        group: label,
        title: L('Wi-Fi DoS 测试', 'DoS test'),
        subtitle: L('跳转到 DoS 测试并带入 BSSID / 信道', 'Open DoS toolkit with BSSID / channel'),
        icon: 'dos',
        run: () => router.push({ path: '/dos', query: apQuery(net) }),
      },
    )
    return list
  }

  for (const item of routes) {
    if (!item.meta || !item.meta.nav) continue
    list.push({
      id: `nav:${item.name}`,
      group: L('跳转模块', 'Jump to module'),
      title: tr(item.meta.title),
      subtitle: item.meta.group ? tr(item.meta.group) : '',
      icon: item.meta.icon,
      keywords: `${item.name} ${item.path}`,
      run: () => router.push(item.path),
    })
  }

  if (store.lastScan && scanNetworks.value.length) {
    for (const net of scanNetworks.value) {
      list.push({
        id: `ap:${net.bssid}`,
        group: L('从最近扫描选择目标 AP', 'Cached scan APs'),
        title: net.ssid || L('（隐藏 SSID）', '(hidden SSID)'),
        subtitle: `${net.bssid} · ${L('信道', 'ch')} ${net.channel || '—'} · ${(net.security && net.security.protocol) || '—'}`,
        icon: 'wifi',
        keywords: `${net.ssid || ''} ${net.bssid} ${net.channel || ''}`,
        run: () => {
          pendingAp.value = net
          query.value = ''
          activeIndex.value = 0
          emit('update:open', true)
        },
      })
    }
  }

  list.push(
    {
      id: 'toggle-theme',
      group: L('界面与系统', 'Theme & system'),
      title: L('切换明暗主题', 'Toggle light / dark theme'),
      subtitle: L('在浅色与深色控制台之间切换', 'Switch between light and dark console'),
      icon: 'moon',
      keywords: 'theme dark light 主题 深色 浅色',
      run: () => toggleTheme(),
    },
    {
      id: 'toggle-locale',
      group: L('界面与系统', 'Theme & system'),
      title: L('切换语言（中文 / English）', 'Switch language (中文 / English)'),
      subtitle: L('在中文与英文界面间切换', 'Toggle Chinese / English UI'),
      icon: 'globe',
      keywords: 'language locale 语言 中文 english',
      run: () => toggleLocale(),
    },
  )

  if (store.ap.running) {
    list.push({
      id: 'stop-ap',
      group: L('停止运行中的服务', 'Stop running services'),
      title: L('停止本机热点', 'Stop local hotspot'),
      subtitle: (store.ap.config && store.ap.config.ssid) || L('hostapd 热点', 'hostapd hotspot'),
      icon: 'ap',
      keywords: 'stop ap hotspot 停止 热点',
      run: async () => {
        await api.apStop()
        await refreshLive()
        toast(L('热点已停止', 'Hotspot stopped'), 'info')
      },
    })
  }
  if (store.phishing.running) {
    list.push({
      id: 'stop-phishing',
      group: L('停止运行中的服务', 'Stop running services'),
      title: L('停止钓鱼热点', 'Stop phishing hotspot'),
      subtitle: (store.phishing.config && store.phishing.config.ssid) || L('钓鱼门户', 'phishing portal'),
      icon: 'phishing',
      keywords: 'stop phishing 停止 钓鱼',
      run: async () => {
        await api.phishingStop()
        await refreshLive()
        toast(L('钓鱼热点已停止', 'Phishing hotspot stopped'), 'info')
      },
    })
  }
  if (store.runningJobs.length) {
    list.push({
      id: 'stop-jobs',
      group: L('停止运行中的服务', 'Stop running services'),
      title: L(`停止全部运行中的任务（${store.runningJobs.length}）`, `Stop all running jobs (${store.runningJobs.length})`),
      subtitle: store.runningJobs.map((j) => j.title || j.id).join(' · '),
      icon: 'stop',
      keywords: 'stop jobs 停止 任务',
      run: async () => {
        const jobs = [...store.runningJobs]
        await Promise.allSettled(jobs.map((j) => api.stopJob(j.id)))
        await refreshLive()
        toast(L('已请求停止所有运行中的任务', 'Stop requested for all running jobs'), 'info')
      },
    })
  }

  return list
})

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return actions.value
  return actions.value.filter((a) => {
    const hay = `${a.title || ''} ${a.subtitle || ''} ${a.group || ''} ${a.keywords || ''}`.toLowerCase()
    return q.split(/\s+/).every((part) => hay.includes(part))
  })
})

const groups = computed(() => {
  const map = new Map()
  for (const a of filtered.value) {
    const key = a.group || ''
    if (!map.has(key)) map.set(key, [])
    map.get(key).push(a)
  }
  const out = []
  let idx = 0
  for (const [label, items] of map) {
    out.push({ label, items: items.map((it) => ({ ...it, index: idx++ })) })
  }
  return out
})

function move(delta) {
  const n = filtered.value.length
  if (!n) return
  activeIndex.value = (activeIndex.value + delta + n) % n
  nextTick(() => {
    const el = rootEl.value && rootEl.value.querySelector('.palette-item.active')
    if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'nearest' })
  })
}

function choose(action) {
  if (!action) return
  if (!action.id.startsWith('ap:')) {
    run(action.run)
    return
  }
  action.run()
}

function onInputKeydown(e) {
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    move(1)
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    move(-1)
  } else if (e.key === 'Enter') {
    e.preventDefault()
    choose(filtered.value[activeIndex.value])
  } else if (e.key === 'Escape') {
    e.preventDefault()
    if (pendingAp.value) {
      pendingAp.value = null
      activeIndex.value = 0
    } else {
      close()
    }
  } else if (e.key === 'Backspace' && pendingAp.value && !query.value) {
    pendingAp.value = null
    activeIndex.value = 0
  }
}

function onGlobalKeydown(e) {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    emit('update:open', !props.open)
    return
  }
  if (e.key === 'Escape' && props.open && document.activeElement !== inputEl.value) {
    close()
  }
}

watch(query, () => { activeIndex.value = 0 })
watch(
  () => props.open,
  (open) => {
    if (open) {
      query.value = ''
      activeIndex.value = 0
      pendingAp.value = null
      nextTick(() => {
        if (inputEl.value) inputEl.value.focus()
      })
    }
  },
)

onMounted(() => {
  document.addEventListener('keydown', onGlobalKeydown)
})
onUnmounted(() => {
  document.removeEventListener('keydown', onGlobalKeydown)
})
</script>

<template>
  <Transition name="modal">
    <div v-if="open" class="modal-backdrop palette-backdrop" @click.self="close">
      <div ref="paletteEl" class="command-palette card" role="dialog" aria-modal="true" aria-label="Command palette">
        <div class="palette-search">
          <AppIcon name="search" :size="17" />
          <input
            ref="inputEl"
            v-model="query"
            type="text"
            :placeholder="pendingAp ? L('选择目标模块（DeAuth / 握手脚本 / DoS）...', 'Choose a target module (DeAuth / Handshake / DoS)...') : L('搜索模块、扫描热点或操作...', 'Search modules, cached APs or actions...')"
            :aria-label="L('命令面板搜索', 'Command palette search')"
            @keydown="onInputKeydown"
          >
          <button v-if="pendingAp" class="button secondary tiny" type="button" @click="pendingAp = null">
            <AppIcon name="chevron-left" :size="12" />{{ L('返回', 'Back') }}
          </button>
          <kbd>Ctrl K</kbd>
        </div>
        <div ref="rootEl" class="palette-body">
          <template v-if="groups.length">
            <div v-for="g in groups" :key="g.label" class="palette-group">
              <p class="palette-group-label">{{ g.label }}</p>
              <button
                v-for="a in g.items"
                :key="a.id"
                type="button"
                class="palette-item"
                :class="{ active: activeIndex === a.index }"
                @mousemove="activeIndex = a.index"
                @click="choose(a)"
              >
                <span class="palette-icon"><AppIcon :name="a.icon || 'search'" :size="16" /></span>
                <span class="palette-text">
                  <strong>{{ a.title }}</strong>
                  <small v-if="a.subtitle">{{ a.subtitle }}</small>
                </span>
                <AppIcon v-if="!a.id.startsWith('ap:') || pendingAp" name="chevron-right" :size="14" />
              </button>
            </div>
          </template>
          <div v-else class="empty">
            {{ L('没有匹配的模块或操作', 'No matching module or action') }}
          </div>
        </div>
        <div class="palette-foot">
          <span><kbd>↑</kbd><kbd>↓</kbd>{{ L('选择', 'Navigate') }}</span>
          <span><kbd>Enter</kbd>{{ L('执行', 'Run') }}</span>
          <span><kbd>Esc</kbd>{{ L('关闭', 'Close') }}</span>
        </div>
      </div>
    </div>
  </Transition>
</template>
