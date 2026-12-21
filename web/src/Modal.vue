<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';
import Icon from './Icon.vue';
defineProps<{ title: string; caption: string; locked: boolean }>();
const emit = defineEmits<{ dismiss: [] }>();
const dialog = ref<HTMLDialogElement>();
onMounted(() => dialog.value?.showModal());
onBeforeUnmount(() => dialog.value?.close());
</script>
<template>
  <dialog ref="dialog" class="modal" aria-labelledby="modal-title" aria-describedby="modal-caption" @cancel.prevent="!locked && emit('dismiss')">
    <header class="modal-head"><div><h2 id="modal-title">{{ title }}</h2><p id="modal-caption">{{ caption }}</p></div><button class="button square" type="button" aria-label="Закрыть окно" :disabled="locked" @click="emit('dismiss')"><Icon name="close"/></button></header>
    <slot/>
  </dialog>
</template>
