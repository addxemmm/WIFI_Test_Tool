<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { routes } from './router.js'
import { L, tr, locale, toggleLocale, theme, toggleTheme } from './i18n.js'
import { toasts, dismissToast } from './toast.js'
import { api } from './api.js'

const route = useRoute()
const connState = ref('connecting')
const version = ref('')
let healthTimer = null

const navItems = routes.filter((r) => r.meta && r.meta.nav)
const navGroups = computed(() => {
  const groups = []
  for (const item of navItems) {
    const key = item.meta.group ? item.meta.group[0] : ''
    let group = groups.find((g) => g.key === key)
    if (!group) {
      group = { key, label: item.meta.group || ['', ''], items: [] }
      groups.push(group)
    }
    group.items.push(item)
  }
  return groups
})

const pageTitle = computed(() => (route.meta && route.meta.title ? tr(route.meta.title) : ''))

async function ping() {
  try {
    const res = await api.health()
    connState.value = 'online'
    if (res && res.version) version.value = res.version
  } catch (_) {
    connState.value = 'offline'
  }
}

onMounted(() => {
  ping()
  healthTimer = setInterval(ping, 15000)
})
onUnmounted(() => clearInterval(healthTimer))
</script>

<template>
  <div class="shell">
    <aside class="sidebar" aria-label="Primary navigation">
      <router-link class="brand" to="/" :aria-label="L('WiFi Test Tool 首页', 'WiFi Test Tool home')">
        <svg class="brand-mark" viewBox="0 0 42 42" aria-hidden="true">
          <rect x="4" y="4" width="34" height="34" rx="10" fill="none" stroke="currentColor" stroke-width="2" />
          <path d="M11 19a14 14 0 0 1 20 0M14.5 23.5a9 9 0 0 1 13 0M18 28a4 4 0 0 1 6 0" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" />
          <circle cx="21" cy="32" r="1.8" fill="currentColor" />
        </svg>
        <span>
          <strong>WiFi Test Tool</strong>
          <small>{{ L('无线安全测试平台', 'Wi-Fi Security Lab') }}</small>
        </span>
      </router-link>

      <nav class="nav">
        <template v-for="group in navGroups" :key="group.key">
          <p class="nav-group-label">{{ tr(group.label) }}</p>
          <router-link
            v-for="item in group.items"
            :key="item.name"
            :to="item.path"
            class="nav-link"
            active-class="active"
            :aria-current="route.name === item.name ? 'page' : undefined"
          >
            <svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true"><path :d="item.meta.icon" /></svg>
            <span>{{ tr(item.meta.title) }}</span>
          </router-link>
        </template>
      </nav>

      <div class="sidebar-foot">
        <div class="connection-state" :class="connState" role="status">
          <span class="state-dot" aria-hidden="true"></span>
          <span v-if="connState === 'online'">{{ L('后端服务在线', 'Backend online') }}</span>
          <span v-else-if="connState === 'offline'">{{ L('后端服务离线', 'Backend offline') }}</span>
          <span v-else>{{ L('正在连接', 'Connecting') }}</span>
        </div>
        <p>v{{ version || '1.0.0' }} · {{ L('无状态容器控制台', 'Stateless container console') }}</p>
      </div>
    </aside>

    <div class="workspace">
      <header class="topbar">
        <div class="topbar-leading">
          <div class="crumb">
            <span>{{ L('控制台', 'Console') }}</span><b>/</b><strong>{{ pageTitle }}</strong>
          </div>
        </div>
        <div class="topbar-actions">
          <button class="text-button compact" type="button" :aria-label="L('切换语言', 'Switch language')" @click="toggleLocale">
            {{ locale === 'zh' ? 'EN' : '中文' }}
          </button>
          <button class="icon-button" type="button" :aria-label="L('切换主题', 'Toggle theme')" @click="toggleTheme">
            <svg v-if="theme === 'light'" viewBox="0 0 24 24" aria-hidden="true">
              <path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5Z" />
            </svg>
            <svg v-else viewBox="0 0 24 24" aria-hidden="true">
              <path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.64 5.64l1.42 1.42M16.94 16.94l1.42 1.42M18.36 5.64l-1.42 1.42M7.06 16.94l-1.42 1.42" />
              <circle cx="12" cy="12" r="4" />
            </svg>
          </button>
        </div>
      </header>

      <main class="main" id="app">
        <router-view />
      </main>
    </div>

    <div class="toast-region" aria-live="polite" aria-atomic="true">
      <div v-for="item in toasts" :key="item.id" class="toast" :class="item.type" @click="dismissToast(item.id)">
        {{ item.message }}
      </div>
    </div>
  </div>
</template>
