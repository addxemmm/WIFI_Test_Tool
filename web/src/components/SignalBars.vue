<script setup>
import { computed } from 'vue'

const props = defineProps({
  percent: { type: Number, default: 0 },
  dbm: { type: Number, default: 0 },
})
const missing = computed(() => !props.dbm && !props.percent)
const tone = computed(() => (props.dbm <= -80 ? 'bad' : props.dbm <= -67 ? 'weak' : ''))
const onCount = computed(() => {
  if (missing.value) return 0
  const p = props.percent || 0
  if (p >= 80) return 4
  if (p >= 60) return 3
  if (p >= 40) return 2
  if (p > 0) return 1
  return 0
})
</script>

<template>
  <span class="signal" :class="{ missing }">
    <span class="signal-bars" :class="tone" aria-hidden="true">
      <i v-for="n in 4" :key="n" :class="{ on: n <= onCount }"></i>
    </span>
    <small v-if="missing" class="muted">—</small>
    <small v-else>{{ dbm }} dBm</small>
  </span>
</template>
