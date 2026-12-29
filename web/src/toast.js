import { ref } from 'vue'

const MAX_TOASTS = 4
const DEDUPE_WINDOW_MS = 2500
const TOAST_TTL_MS = 4500

export const toasts = ref([])
let nextId = 1
const recent = new Map()

export function toast(message, type = 'success') {
  const key = `${type}:${message}`
  const now = Date.now()
  const last = recent.get(key)
  if (last && now - last < DEDUPE_WINDOW_MS) return null
  recent.set(key, now)
  for (const [k, t] of recent) {
    if (now - t >= DEDUPE_WINDOW_MS) recent.delete(k)
  }

  const id = nextId++
  toasts.value.push({ id, message, type })
  if (toasts.value.length > MAX_TOASTS) {
    toasts.value = toasts.value.slice(-MAX_TOASTS)
  }
  setTimeout(() => dismissToast(id), TOAST_TTL_MS)
  return id
}

export function toastError(err) {
  const message = err && err.message ? err.message : String(err)
  return toast(message, 'error')
}

export function dismissToast(id) {
  toasts.value = toasts.value.filter((t) => t.id !== id)
}
