<script setup>
import { computed, ref, watch } from 'vue'
import { store, getInterfaceUsage } from '../store.js'
import { L } from '../i18n.js'
import AppIcon from './AppIcon.vue'

const props = defineProps({
  modelValue: { type: String, default: '' },
  interfaces: { type: Array, default: null },
  includeUplink: { type: Boolean, default: false },
  allowEmpty: { type: Boolean, default: false },
  disabled: { type: Boolean, default: false },
})
const emit = defineEmits(['update:modelValue'])

const list = computed(() => (props.interfaces === null ? store.interfaces : props.interfaces) || [])
const selectable = computed(() => list.value.filter((it) => props.includeUplink || !it.is_uplink))
const selected = computed(() => list.value.find((it) => it.name === props.modelValue) || null)
const usage = computed(() => (selected.value ? getInterfaceUsage(selected.value.name) : null))
const uplinkOnly = computed(() => list.value.length > 0 && selectable.value.length === 0 && !props.includeUplink)
const clearedUplink = ref(false)

// When the uplink override is turned off while an uplink adapter is selected,
// clear the selection instead of leaving an invisible value behind.
watch(
  () => [props.includeUplink, props.modelValue, list.value],
  ([include, value]) => {
    if (!include && value) {
      const it = list.value.find((x) => x.name === value)
      if (it && it.is_uplink) {
        emit('update:modelValue', '')
        clearedUplink.value = true
        return
      }
    }
    if (include || value) clearedUplink.value = false
  },
)

function optionLabel(it) {
  const parts = [it.name]
  if (it.driver) parts.push(it.driver)
  else if (it.type) parts.push(it.type)
  if (it.state) parts.push(`[${it.state}]`)
  if (it.usb) parts.push(`${it.usb.vid}:${it.usb.pid}`)
  const busy = getInterfaceUsage(it.name)
  if (busy) parts.push(`· ${busy.label}`)
  if (it.is_uplink) parts.push(L('(当前上行链路)', '(uplink)'))
  return parts.join(' ')
}

function onChange(e) {
  emit('update:modelValue', e.target.value)
}
</script>

<template>
  <div class="iface-select">
    <select :value="modelValue" :disabled="disabled || !selectable.length" @change="onChange">
      <option v-if="allowEmpty" value="">{{ L('请选择无线网卡', 'Select wireless interface') }}</option>
      <option v-for="it in selectable" :key="it.name" :value="it.name">{{ optionLabel(it) }}</option>
      <option v-if="!list.length" value="" disabled>{{ L('未检测到无线网卡', 'No wireless interface detected') }}</option>
      <option v-else-if="!selectable.length && !includeUplink" value="" disabled>{{ L('仅检测到上行链路网卡', 'Only uplink interfaces detected') }}</option>
    </select>
    <p v-if="!list.length" class="field-hint warn">
      <AppIcon name="alert" :size="13" />
      {{ L('未检测到无线网卡，请确认 USB 网卡已接入容器。', 'No wireless interface detected; check that the USB adapter is attached to the container.') }}
    </p>
    <p v-else-if="uplinkOnly" class="field-hint warn">
      <AppIcon name="alert" :size="13" />
      {{ L('仅发现当前上行链路网卡；如需强制使用请勾选“允许占用上行链路”，或接入独立 USB 无线网卡。', 'Only the uplink adapter was found; enable the uplink override or attach a dedicated USB Wi-Fi adapter.') }}
    </p>
    <p v-else-if="clearedUplink" class="field-hint warn">
      <AppIcon name="alert" :size="13" />
      {{ L('已取消占用上行链路，请重新选择无线网卡或重新勾选允许占用上行链路。', 'Uplink override disabled; pick another adapter or re-enable the uplink override.') }}
    </p>
    <div v-else-if="selected" class="iface-meta">
      <span class="badge" :class="selected.state === 'up' ? 'success' : 'neutral'">{{ selected.state || 'unknown' }}</span>
      <span class="chip">{{ selected.type || 'wifi' }}<template v-if="selected.channel"> · {{ L('信道', 'ch') }} {{ selected.channel }}</template><template v-if="selected.band"> · {{ selected.band }}</template></span>
      <span v-if="usage" class="badge" :class="usage.type === 'job' ? 'warning' : 'danger'">{{ usage.label }}</span>
    </div>
  </div>
</template>
