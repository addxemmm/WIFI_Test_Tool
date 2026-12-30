import { ref } from 'vue'

export const toasts = ref([])
let nextId = 1

export function toast(message, type = 'success') {
  const id = nextId++
  toasts.value.push({ id, message, type })
  setTimeout(() => dismissToast(id), 4500)
  return id
}

export function toastError(err) {
  const message = err && err.message ? err.message : String(err)
  return toast(message, 'error')
}

export function dismissToast(id) {
  toasts.value = toasts.value.filter((t) => t.id !== id)
}
