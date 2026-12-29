<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { store } from '../store.js'
import { L } from '../i18n.js'
import AppIcon from './AppIcon.vue'
import SignalBars from './SignalBars.vue'

const props = defineProps({
  label: { type: String, default: '' },
  compact: { type: Boolean, default: false },
})
const emit = defineEmits(['select'])

const root = ref(null)
const triggerEl = ref(null)
const searchInput = ref(null)
const open = ref(false)
const query = ref('')
const activeIndex = ref(0)

const networks = computed(() => (store.lastScan && store.lastScan.networks) || [])
const scanIface = computed(() => (store.lastScan && store.lastScan.iface) || '')
const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  const list = networks.value
  if (!q) return list
  return list.filter((n) => {
    const sec = (n.security && n.security.protocol) || ''
    return (
      (n.ssid || '').toLowerCase().includes(q) ||
      (n.bssid || '').toLowerCase().includes(q) ||
      sec.toLowerCase().includes(q) ||
      String(n.channel || '').includes(q) ||
      (n.band || '').toLowerCase().includes(q)
    )
  })
})

watch(filtered, () => {
  if (activeIndex.value >= filtered.value.length) activeIndex.value = 0
})

function openList() {
  if (!networks.value.length) return
  open.value = true
  query.value = ''
  activeIndex.value = 0
  nextTick(() => {
    if (searchInput.value) searchInput.value.focus()
  })
}

function closeList(returnFocus = false) {
  if (!open.value) return
  open.value = false
  query.value = ''
  if (returnFocus) {
    nextTick(() => {
      if (triggerEl.value) triggerEl.value.focus()
    })
  }
}

function toggle() {
  if (open.value) closeList(false)
  else openList()
}

function move(delta) {
  const n = filtered.value.length
  if (!n) return
  activeIndex.value = (activeIndex.value + delta + n) % n
  nextTick(() => {
    const items = root.value ? root.value.querySelectorAll('.ap-picker-item') : []
    const el = items[activeIndex.value]
    if (el && typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'nearest' })
  })
}

function choose(net) {
  if (!net) return
  emit('select', net)
  open.value = false
  query.value = ''
}

function onSearchKeydown(e) {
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
    e.stopPropagation()
    closeList(true)
  }
}

function secClass(level) {
  if (level === 'pass') return 'success'
  if (level === 'warn') return 'warning'
  if (level === 'fail') return 'danger'
  return 'neutral'
}

function onDocClick(e) {
  if (!open.value) return
  if (root.value && !root.value.contains(e.target)) closeList(false)
}

function onKey(e) {
  if (e.key === 'Escape' && open.value) {
    e.stopPropagation()
    closeList(true)
  }
}

onMounted(() => {
  document.addEventListener('click', onDocClick)
  document.addEventListener('keydown', onKey)
})
onUnmounted(() => {
  document.removeEventListener('click', onDocClick)
  document.removeEventListener('keydown', onKey)
})
</script>

<template>
  <div ref="root" class="ap-picker" :class="{ compact }">
    <button
      ref="triggerEl"
      type="button"
      class="ap-picker-trigger"
      :aria-expanded="open"
      aria-haspopup="listbox"
      :disabled="!networks.length"
      @click="toggle"
      @keydown.down.prevent="openList"
    >
      <AppIcon name="target" :size="15" />
      <span class="ap-picker-trigger-label">{{ label || L('从最近扫描选择目标 AP', 'Pick target AP from last scan') }}</span>
      <AppIcon name="chevron-down" :size="14" />
    </button>
    <p v-if="!networks.length" class="ap-picker-hint">
      {{ L('尚无缓存的扫描结果', 'No cached scan yet') }} ·
      <router-link to="/scan">{{ L('先去扫描热点', 'Run a scan first') }}</router-link>
    </p>
    <Transition name="pop">
      <div v-if="open" class="ap-picker-pop" role="listbox" :aria-label="L('选择目标 AP', 'Select target AP')">
        <div class="ap-picker-search">
          <AppIcon name="search" :size="15" />
          <input
            ref="searchInput"
            v-model="query"
            type="search"
            :placeholder="L('搜索 SSID / BSSID / 信道 / 加密', 'Search SSID / BSSID / channel / security')"
            @keydown="onSearchKeydown"
          >
        </div>
        <p v-if="scanIface" class="ap-picker-source">
          {{ L('来自最近扫描', 'From last scan') }} · <span class="mono">{{ scanIface }}</span> · {{ networks.length }} AP
        </p>
        <div class="ap-picker-list">
          <button
            v-for="(net, idx) in filtered"
            :key="net.bssid"
            type="button"
            class="ap-picker-item"
            :class="{ active: idx === activeIndex }"
            role="option"
            :aria-selected="idx === activeIndex"
            tabindex="-1"
            @mouseenter="activeIndex = idx"
            @click="choose(net)"
          >
            <span class="ap-picker-row">
              <strong class="ap-picker-ssid">{{ net.ssid || L('（隐藏 SSID）', '(hidden SSID)') }}</strong>
              <SignalBars :percent="net.signal_percent" :dbm="net.signal_dbm" />
            </span>
            <span class="ap-picker-meta">
              <span class="mono">{{ net.bssid }}</span>
              <span class="badge" :class="secClass(net.security && net.security.level)">{{ (net.security && net.security.protocol) || '—' }}</span>
            </span>
            <span class="ap-picker-sub">
              <span>{{ L('信道', 'Ch') }} {{ net.channel || '—' }}</span>
              <span>·</span>
              <span>{{ net.band || '—' }}</span>
              <span v-if="net.wps" class="tag">WPS</span>
              <span v-if="net.hidden" class="tag">{{ L('隐藏', 'hidden') }}</span>
            </span>
          </button>
          <div v-if="!filtered.length" class="empty">{{ L('没有匹配的 AP', 'No matching APs') }}</div>
        </div>
      </div>
    </Transition>
  </div>
</template>
