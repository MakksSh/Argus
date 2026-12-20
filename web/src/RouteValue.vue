<script setup lang="ts">
import { endpoint } from './model.ts';
import type { Connection, Node } from './model.ts';
defineProps<{ route?: Connection; node?: Node }>();
</script>
<template>
  <div v-if="route" class="route-value">
    <strong>{{ node?.name || route.node }}</strong>
    <small v-if="node?.missing" class="warning-text">Нет в каталоге</small>
    <code>{{ endpoint(route) }}</code>
    <small>UDP relay: <code>{{ route.relay || '—' }}</code></small>
  </div>
  <span v-else class="muted">—</span>
</template>
