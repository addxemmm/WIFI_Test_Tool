import { ref, watch } from 'vue'

const stored = typeof localStorage !== 'undefined' ? localStorage.getItem('wtt-locale') : null
export const locale = ref(stored === 'en' ? 'en' : 'zh')

watch(locale, (value) => {
  try {
    localStorage.setItem('wtt-locale', value)
  } catch (_) { /* storage may be unavailable */ }
  document.documentElement.lang = value === 'en' ? 'en' : 'zh-CN'
})

// L(zh, en) returns the string for the active locale.
export function L(zh, en) {
  return locale.value === 'en' ? en : zh
}

// tr(pair) resolves a [zh, en] route title pair.
export function tr(pair) {
  return locale.value === 'en' ? pair[1] : pair[0]
}

export function toggleLocale() {
  locale.value = locale.value === 'zh' ? 'en' : 'zh'
}

// Theme handling shared by the shell.
const storedTheme = typeof localStorage !== 'undefined' ? localStorage.getItem('wtt-theme') : null
export const theme = ref(storedTheme === 'dark' ? 'dark' : 'light')
applyTheme(theme.value)
watch(theme, (value) => {
  applyTheme(value)
  try {
    localStorage.setItem('wtt-theme', value)
  } catch (_) { /* ignore */ }
})
function applyTheme(value) {
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = value
  }
}
export function toggleTheme() {
  theme.value = theme.value === 'dark' ? 'light' : 'dark'
}
