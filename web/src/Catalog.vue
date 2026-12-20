<script setup lang="ts">
import { computed, ref } from 'vue';
import type { Node, Source } from './model.ts';
import Icon from './Icon.vue';
const props = defineProps<{ nodes: Node[]; sources: Source[]; locked: boolean }>();
const emit = defineEmits<{ select: [id: string] }>();
const query = ref(''), protocol = ref(''), network = ref(''), source = ref('');
const uniq = (items: string[]) => [...new Set(items.filter(Boolean))].sort();
const protocols = computed(() => uniq(props.nodes.map(node => node.protocol)));
const networks = computed(() => uniq(props.nodes.map(node => node.network)));
const sourceIds = computed(() => uniq([...props.sources.map(item => item.id), ...props.nodes.flatMap(node => node.sources ?? [])]));
const filtered = computed(() => {
  const term = query.value.trim().toLocaleLowerCase('ru');
  return props.nodes.filter(node =>
    (!term || `${node.name} ${node.id}`.toLocaleLowerCase('ru').includes(term)) &&
    (!protocol.value || node.protocol === protocol.value) &&
    (!network.value || node.network === network.value) &&
    (!source.value || node.sources?.includes(source.value)));
});
function reset() { query.value = protocol.value = network.value = source.value = ''; }
</script>

<template>
  <section class="panel" aria-labelledby="catalog-heading">
    <div class="panel-head"><div><h2 id="catalog-heading">Каталог узлов</h2><p>Выбор сервера сохраняется в подключении и не переключает трафик.</p></div><span class="tag">{{ filtered.length }} / {{ nodes.length }}</span></div>
    <div class="filters">
      <label class="search"><span>Поиск</span><span class="search-field"><Icon name="search"/><input v-model="query" type="search" placeholder="Название или ID"></span></label>
      <label>Подписка<select v-model="source"><option value="">Все подписки</option><option v-for="id in sourceIds" :key="id">{{ id }}</option></select></label>
      <label>Протокол<select v-model="protocol"><option value="">Все протоколы</option><option v-for="value in protocols" :key="value">{{ value }}</option></select></label>
      <label>Транспорт<select v-model="network"><option value="">Все транспорты</option><option v-for="value in networks" :key="value">{{ value }}</option></select></label>
    </div>
    <div v-if="filtered.length" class="table-wrap">
      <table class="data-table catalog-table">
        <thead><tr><th scope="col">Сервер</th><th scope="col">Протокол / транспорт</th><th scope="col">Подписка</th><th scope="col"><span class="sr-only">Действия</span></th></tr></thead>
        <tbody><tr v-for="node in filtered" :key="node.id">
          <td><div class="identity"><span class="tile"><Icon name="server"/></span><div><strong>{{ node.name || node.id }}</strong><small v-if="node.missing" class="warning-text">Нет в каталоге</small></div></div></td>
          <td class="labelled"><span class="cell-label" aria-hidden="true">Протокол / транспорт</span><div class="tags"><span v-if="node.protocol" class="tag upper">{{ node.protocol }}</span><span v-if="node.network" class="tag">{{ node.network }}</span><span v-if="node.security" class="tag">{{ node.security }}</span><span v-if="!node.protocol && !node.network && !node.security">—</span></div></td>
          <td class="labelled muted"><span class="cell-label" aria-hidden="true">Подписка</span><span>{{ node.sources?.join(', ') || '—' }}</span></td>
          <td class="table-actions"><button class="button small" type="button" :disabled="node.missing || locked" @click="emit('select', node.id)">Выбрать<Icon name="chevron"/></button></td>
        </tr></tbody>
      </table>
    </div>
    <div v-else class="empty"><span class="tile"><Icon name="search"/></span><strong>{{ nodes.length ? 'Ничего не найдено' : 'Каталог пуст' }}</strong><p>{{ nodes.length ? 'Измените запрос или сбросьте фильтры.' : 'Добавьте подписку, чтобы получить список серверов.' }}</p><button v-if="nodes.length" class="button" type="button" @click="reset">Сбросить фильтры</button></div>
  </section>
</template>
