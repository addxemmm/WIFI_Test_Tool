<script setup>
import { computed, ref } from 'vue'
import { L } from '../i18n.js'
import AppIcon from './AppIcon.vue'

const props = defineProps({
  modelValue: { type: [File, Object], default: null },
  accept: { type: String, default: '' },
  hint: { type: String, default: '' },
  disabled: { type: Boolean, default: false },
  compact: { type: Boolean, default: false },
  centered: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue', 'change'])

const inputEl = ref(null)
const dragging = ref(false)
const rejectError = ref('')

const acceptTokens = computed(() =>
  props.accept
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
)

const file = computed(() => props.modelValue || null)

function fmtSize(bytes) {
  if (bytes == null) return ''
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}

function matchesAccept(f) {
  if (!acceptTokens.value.length) return true
  const name = (f.name || '').toLowerCase()
  const type = (f.type || '').toLowerCase()
  return acceptTokens.value.some((tok) => {
    if (tok.startsWith('.')) return name.endsWith(tok)
    if (tok.endsWith('/*')) return type.startsWith(tok.slice(0, -1))
    return type === tok
  })
}

function setFile(f) {
  rejectError.value = ''
  if (!f) {
    emit('update:modelValue', null)
    emit('change', null)
    return
  }
  if (!matchesAccept(f)) {
    rejectError.value = L(`不支持的文件类型，需要：${props.accept}`, `Unsupported file type; expected: ${props.accept}`)
    return
  }
  emit('update:modelValue', f)
  emit('change', f)
}

function openPicker() {
  if (!props.disabled && inputEl.value) inputEl.value.click()
}

function onInput(e) {
  const f = e.target.files && e.target.files[0]
  if (f) setFile(f)
  e.target.value = ''
}

function onDragOver(e) {
  if (props.disabled) return
  e.preventDefault()
  dragging.value = true
}

function onDragLeave(e) {
  if (e.currentTarget && e.relatedTarget && e.currentTarget.contains(e.relatedTarget)) return
  dragging.value = false
}

function onDrop(e) {
  e.preventDefault()
  dragging.value = false
  if (props.disabled) return
  const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]
  if (f) setFile(f)
}

function clear() {
  setFile(null)
  if (inputEl.value) inputEl.value.value = ''
}
</script>

<template>
  <div class="dropzone-wrap" :class="{ centered }">
    <div
      class="dropzone"
      :class="{ dragging, 'has-file': !!file, disabled, compact, centered }"
      @dragover="onDragOver"
      @dragenter="onDragOver"
      @dragleave="onDragLeave"
      @drop="onDrop"
    >
      <input
        ref="inputEl"
        class="dropzone-input"
        type="file"
        :accept="accept || undefined"
        :disabled="disabled"
        tabindex="-1"
        @click.stop
        @change="onInput"
      >
      <button
        type="button"
        class="dropzone-main"
        :disabled="disabled"
        :aria-label="file ? L(`更换文件（当前 ${file.name}）`, `Change file (current: ${file.name})`) : L('选择文件', 'Choose a file')"
        @click="openPicker"
      >
        <span class="dropzone-icon"><AppIcon :name="file ? 'file-text' : 'upload'" :size="20" /></span>
        <span class="dropzone-info">
          <template v-if="file">
            <strong class="dropzone-name">{{ file.name }}</strong>
            <small>{{ fmtSize(file.size) }}</small>
          </template>
          <template v-else>
            <strong>{{ L('拖拽文件到此处，或点击选择', 'Drop a file here or click to browse') }}</strong>
            <small>{{ hint || (accept ? L(`支持格式：${accept}`, `Accepted: ${accept}`) : L('支持任意文件', 'Any file type')) }}</small>
          </template>
        </span>
      </button>
      <button
        v-if="file"
        class="icon-button tiny dropzone-clear"
        type="button"
        :aria-label="L('清除已选文件', 'Clear selected file')"
        :disabled="disabled"
        @click="clear"
      >
        <AppIcon name="close" :size="14" />
      </button>
    </div>
    <p v-if="rejectError" class="field-error">{{ rejectError }}</p>
  </div>
</template>
