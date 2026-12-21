<script setup lang="ts">
defineProps<{ name: string }>();
</script>
<template>
  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><use :href="`/assets/icons.svg#${name}`"/></svg>
</template>
