<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { routes } from './router.js'
import { L, tr, locale, toggleLocale, theme, toggleTheme } from './i18n.js'
import { toasts, dismissToast } from './toast.js'
import { store, startStorePolling, stopStorePolling, toggleSidebar } from './store.js'
import AppIcon from './components/AppIcon.vue'
import CommandPalette from './components/CommandPalette.vue'

const route = useRoute()
const paletteOpen = ref(false)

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

const apLabel = computed(() => {
  if (store.phishing.running) return L('热点被钓鱼占用', 'AP busy (phishing)')
  if (!store.ap.running) return L('热点未启动', 'Hotspot off')
  return (store.ap.config && store.ap.config.ssid) || L('热点运行中', 'Hotspot on')
})

const apActive = computed(() => store.ap.running && !store.phishing.running)

function onGlobalKeydown(e) {
  if (e.key === 'Escape' && store.mobileMenuOpen) {
    store.mobileMenuOpen = false
  }
}

onMounted(() => {
  startStorePolling()
  document.addEventListener('keydown', onGlobalKeydown)
})
onUnmounted(() => {
  stopStorePolling()
  document.removeEventListener('keydown', onGlobalKeydown)
})

watch(
  () => route.fullPath,
  () => {
    store.mobileMenuOpen = false
  },
)
</script>

<template>
  <div class="shell" :class="{ 'sidebar-collapsed': store.sidebarCollapsed }">
    <a class="skip-link" href="#main-content">{{ L('跳到主要内容', 'Skip to main content') }}</a>
    <Transition name="fade">
      <div v-if="store.mobileMenuOpen" class="sidebar-backdrop" @click="store.mobileMenuOpen = false"></div>
    </Transition>

    <aside class="sidebar" :class="{ open: store.mobileMenuOpen }" aria-label="Primary navigation">
      <router-link class="brand" to="/" :aria-label="L('WiFi Test Tool 首页', 'WiFi Test Tool home')">
        <span class="brand-mark"><AppIcon name="wifi" :size="24" /></span>
        <span class="brand-text">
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
            :title="tr(item.meta.title)"
            @click="store.mobileMenuOpen = false"
          >
            <AppIcon class="nav-icon" :name="item.meta.icon" :size="18" />
            <span class="nav-label">{{ tr(item.meta.title) }}</span>
            <span
              v-if="item.name === 'ap' && apActive"
              class="nav-live-dot"
              :title="L('热点运行中', 'Hotspot running')"
            ></span>
            <span
              v-if="item.name === 'phishing' && store.phishing.running"
              class="nav-live-dot"
              :title="L('钓鱼热点运行中', 'Phishing hotspot running')"
            ></span>
            <span
              v-if="item.name === 'jobs' && store.runningJobs.length"
              class="nav-count"
              :title="L('运行中的任务数', 'Running jobs')"
            >{{ store.runningJobs.length }}</span>
          </router-link>
        </template>
      </nav>

      <div class="sidebar-foot">
        <div class="connection-state" :class="store.connState" role="status">
          <span class="state-dot" :class="{ pulsing: store.connState === 'online' }" aria-hidden="true"></span>
          <span class="connection-label">
            <span v-if="store.connState === 'online'">{{ L('后端服务在线', 'Backend online') }}</span>
            <span v-else-if="store.connState === 'offline'">{{ L('后端服务离线', 'Backend offline') }}</span>
            <span v-else>{{ L('正在连接', 'Connecting') }}</span>
          </span>
        </div>
        <p>v{{ store.version || '1.0.0' }} · {{ L('无状态容器控制台', 'Stateless container console') }}</p>
      </div>
    </aside>

    <div class="workspace">
      <header class="topbar">
        <div class="topbar-leading">
          <button
            class="icon-button desktop-only"
            type="button"
            :aria-label="store.sidebarCollapsed ? L('展开侧边栏', 'Expand sidebar') : L('收起侧边栏', 'Collapse sidebar')"
            :title="store.sidebarCollapsed ? L('展开侧边栏', 'Expand sidebar') : L('收起侧边栏', 'Collapse sidebar')"
            :aria-pressed="store.sidebarCollapsed"
            @click="toggleSidebar"
          >
            <AppIcon name="panel" :size="18" />
          </button>
          <button
            class="icon-button mobile-only"
            type="button"
            :aria-label="L('打开导航', 'Open navigation')"
            :aria-expanded="store.mobileMenuOpen"
            @click="store.mobileMenuOpen = !store.mobileMenuOpen"
          >
            <AppIcon name="menu" :size="18" />
          </button>
          <div class="crumb">
            <span class="crumb-root">{{ L('控制台', 'Console') }}</span>
            <AppIcon class="crumb-sep" name="chevron-right" :size="12" />
            <strong>{{ pageTitle }}</strong>
          </div>
        </div>

        <div class="topbar-actions">
          <div class="live-pills">
            <router-link
              class="live-pill"
              :class="{ active: apActive }"
              to="/ap"
              :title="L('热点管理', 'Hotspot management') + ' · ' + apLabel"
            >
              <span class="live-dot" :class="{ pulsing: apActive }"></span>
              <AppIcon name="ap" :size="14" />
              <span class="live-pill-label">{{ apLabel }}</span>
            </router-link>
            <router-link
              class="live-pill"
              :class="{ active: store.phishing.running }"
              to="/phishing"
              :title="L('Wi-Fi 钓鱼测试', 'Phishing test')"
            >
              <span class="live-dot" :class="{ pulsing: store.phishing.running }"></span>
              <AppIcon name="phishing" :size="14" />
              <span class="live-pill-label">
                {{ store.phishing.running ? L('钓鱼运行中', 'Phishing on') : L('钓鱼未启动', 'Phishing off') }}
              </span>
            </router-link>
            <router-link
              class="live-pill"
              :class="{ active: store.runningJobs.length > 0 }"
              to="/jobs"
              :title="L('任务中心', 'Job center')"
            >
              <span class="live-dot" :class="{ pulsing: store.runningJobs.length > 0 }"></span>
              <AppIcon name="jobs" :size="14" />
              <span class="live-pill-label">{{ store.runningJobs.length }} {{ L('任务运行中', 'running') }}</span>
            </router-link>
          </div>
          <button
            class="icon-button palette-trigger"
            type="button"
            :aria-label="L('打开命令面板 (Ctrl+K)', 'Open command palette (Ctrl+K)')"
            :title="L('命令面板 (Ctrl+K)', 'Command palette (Ctrl+K)')"
            @click="paletteOpen = true"
          >
            <AppIcon name="search" :size="17" />
          </button>
          <button
            class="text-button compact"
            type="button"
            :aria-label="L('切换语言', 'Switch language')"
            :title="L('切换语言', 'Switch language')"
            @click="toggleLocale"
          >
            <AppIcon name="globe" :size="15" />
            <span>{{ locale === 'zh' ? 'EN' : '中文' }}</span>
          </button>
          <button
            class="icon-button"
            type="button"
            :aria-label="L('切换主题', 'Toggle theme')"
            :title="L('切换主题', 'Toggle theme')"
            @click="toggleTheme"
          >
            <AppIcon :name="theme === 'light' ? 'moon' : 'sun'" :size="18" />
          </button>
        </div>
      </header>

      <main class="main" id="main-content" tabindex="-1">
        <router-view />
      </main>
    </div>

    <CommandPalette v-model:open="paletteOpen" />

    <div class="toast-region" aria-live="polite" aria-atomic="false">
      <div
        v-for="item in toasts"
        :key="item.id"
        class="toast"
        :class="item.type"
        :role="item.type === 'error' ? 'alert' : 'status'"
        tabindex="0"
        :aria-label="item.message"
        @click="dismissToast(item.id)"
        @keydown.enter.prevent="dismissToast(item.id)"
        @keydown.space.prevent="dismissToast(item.id)"
        @keydown.esc.prevent="dismissToast(item.id)"
      >
        <AppIcon :name="item.type === 'error' ? 'alert' : item.type === 'info' ? 'info' : 'check'" :size="16" />
        <span class="toast-text">{{ item.message }}</span>
        <button
          class="toast-close"
          type="button"
          :aria-label="L('关闭通知', 'Dismiss notification')"
          @click.stop="dismissToast(item.id)"
        >
          <AppIcon name="close" :size="13" />
        </button>
      </div>
    </div>
  </div>
</template>
