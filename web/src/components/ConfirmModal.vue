<script setup>
import { L } from '../i18n.js'

defineProps({
  open: { type: Boolean, default: false },
  title: { type: String, default: '' },
  confirmLabel: { type: String, default: '' },
  cancelLabel: { type: String, default: '' },
  danger: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
})
const emit = defineEmits(['confirm', 'cancel'])
</script>

<template>
  <div v-if="open" class="modal-backdrop" @click.self="emit('cancel')">
    <div class="modal card" role="dialog" aria-modal="true">
      <div class="modal-head">
        <div class="dialog-icon" :class="{ danger }" aria-hidden="true">{{ danger ? '!' : '?' }}</div>
        <div>
          <h2>{{ title }}</h2>
        </div>
      </div>
      <div class="modal-body">
        <slot />
      </div>
      <div class="modal-actions">
        <button class="button secondary" type="button" :disabled="busy" @click="emit('cancel')">
          {{ cancelLabel || L('取消', 'Cancel') }}
        </button>
        <button class="button" :class="danger ? 'danger' : 'primary'" type="button" :disabled="busy" @click="emit('confirm')">
          {{ busy ? L('处理中…', 'Working…') : (confirmLabel || L('确认', 'Confirm')) }}
        </button>
      </div>
    </div>
  </div>
</template>
