<script setup>
import { L } from '../i18n.js'

const props = defineProps({
  modelValue: { type: String, default: '' },
  interfaces: { type: Array, default: () => [] },
  includeUplink: { type: Boolean, default: false },
  allowEmpty: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])
</script>

<template>
  <select :value="modelValue" @change="emit('update:modelValue', $event.target.value)">
    <option v-if="allowEmpty" value="">{{ L('请选择无线网卡', 'Select wireless interface') }}</option>
    <option
      v-for="it in interfaces"
      :key="it.name"
      :value="it.name"
      :disabled="!includeUplink && it.is_uplink"
    >
      {{ it.name }}{{ it.driver ? ` · ${it.driver}` : '' }}{{ it.usb ? ` [${it.usb.vid}:${it.usb.pid}]` : '' }}{{ it.is_uplink ? L(' (当前上行链路)', ' (uplink)') : '' }}
    </option>
    <option v-if="!interfaces.length" value="" disabled>{{ L('未检测到无线网卡', 'No wireless interface detected') }}</option>
  </select>
</template>
