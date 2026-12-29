<script setup>
import { nextTick, onUnmounted, ref, watch } from 'vue'
import { L } from '../i18n.js'
import AppIcon from './AppIcon.vue'

const props = defineProps({
  open: { type: Boolean, default: false },
  title: { type: String, default: '' },
  confirmLabel: { type: String, default: '' },
  cancelLabel: { type: String, default: '' },
  danger: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
})
const emit = defineEmits(['confirm', 'cancel'])

const dialogEl = ref(null)
const cancelBtn = ref(null)
const confirmBtn = ref(null)
const titleId = `confirm-title-${Math.random().toString(36).slice(2, 8)}`
const descId = `confirm-desc-${Math.random().toString(36).slice(2, 8)}`
let previouslyFocused = null
let bodyOverflow = ''

function cancel() {
  if (props.busy) return
  emit('cancel')
}

function focusables() {
  const root = dialogEl.value
  if (!root) return []
  return [...root.querySelectorAll('button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])')]
}

function onKeydown(e) {
  if (!props.open) return
  if (e.key === 'Escape') {
    e.preventDefault()
    cancel()
    return
  }
  if (e.key === 'Tab') {
    const list = focusables()
    if (!list.length) {
      e.preventDefault()
      dialogEl.value && dialogEl.value.focus()
      return
    }
    const first = list[0]
    const last = list[list.length - 1]
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault()
      first.focus()
    }
  }
}

function bind() {
  document.addEventListener('keydown', onKeydown)
  if (typeof document !== 'undefined' && document.body) {
    bodyOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
  }
}

function unbind() {
  document.removeEventListener('keydown', onKeydown)
  if (typeof document !== 'undefined' && document.body) {
    document.body.style.overflow = bodyOverflow || ''
    bodyOverflow = ''
  }
}

watch(
  () => props.open,
  (open) => {
    if (typeof document === 'undefined') return
    if (open) {
      previouslyFocused = document.activeElement
      bind()
      nextTick(() => {
        // Safe default: cancel for danger confirmations, confirm otherwise.
        const target = props.danger ? cancelBtn.value : (confirmBtn.value || cancelBtn.value)
        if (target && typeof target.focus === 'function') target.focus()
        else if (dialogEl.value) dialogEl.value.focus()
      })
    } else {
      unbind()
      if (previouslyFocused && typeof previouslyFocused.focus === 'function') {
        previouslyFocused.focus()
      }
      previouslyFocused = null
    }
  },
  { immediate: true },
)

onUnmounted(unbind)
</script>

<template>
  <Transition name="modal">
    <div v-if="open" class="modal-backdrop" @click.self="cancel">
      <div
        ref="dialogEl"
        class="modal card"
        role="dialog"
        aria-modal="true"
        :aria-labelledby="titleId"
        :aria-describedby="descId"
        tabindex="-1"
      >
        <div class="modal-head">
          <div class="dialog-icon" :class="{ danger }" aria-hidden="true">
            <AppIcon :name="danger ? 'alert' : 'shield'" :size="20" />
          </div>
          <div>
            <h2 :id="titleId">{{ title }}</h2>
          </div>
        </div>
        <div class="modal-body" :id="descId">
          <slot />
        </div>
        <div class="modal-actions">
          <button ref="cancelBtn" class="button secondary" type="button" :disabled="busy" @click="cancel">
            {{ cancelLabel || L('取消', 'Cancel') }}
          </button>
          <button ref="confirmBtn" class="button" :class="danger ? 'danger' : 'primary'" type="button" :disabled="busy" @click="emit('confirm')">
            <AppIcon v-if="busy" name="spinner" :size="14" />
            {{ busy ? L('处理中...', 'Working...') : (confirmLabel || L('确认', 'Confirm')) }}
          </button>
        </div>
      </div>
    </div>
  </Transition>
</template>
