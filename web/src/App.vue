<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { ApiError, getStatus, login, mutate, safeMessage } from './api.ts';
import type { Mutation, RuntimeAction } from './api.ts';
import { compareConnections, defaultUserAgent, maxUserAgentLength, portConflict, validName, validUserAgent } from './model.ts';
import type { Connection, Guard, Node, Source, Status } from './model.ts';
import Catalog from './Catalog.vue';
import Icon from './Icon.vue';
import Modal from './Modal.vue';
import RouteValue from './RouteValue.vue';

const pages = {
  overview: { label: 'Обзор', icon: 'grid', subtitle: 'Состояние ядра и именованные SOCKS5-подключения.' },
  servers: { label: 'Серверы', icon: 'server', subtitle: 'Найдите узел и назначьте его нужному подключению.' },
  sources: { label: 'Подписки', icon: 'source', subtitle: 'Источники каталога и результаты импорта.' },
  settings: { label: 'Настройки', icon: 'settings', subtitle: 'Адреса SOCKS5 и управление процессом Xray.' },
} as const;
const navigation = Object.keys(pages) as (keyof typeof pages)[];
const page = ref<keyof typeof pages>('overview');
const status = ref<Status>();
const unauthorized = ref(false), busy = ref(false), stale = ref(false);
const error = ref(''), notice = ref('');
const password = ref<HTMLInputElement>();
const sourceUrl = ref<HTMLInputElement>(), sourceFile = ref<HTMLInputElement>();
const formError = ref('');
const rows = computed(() => compareConnections(status.value?.desired ?? [], status.value?.confirmed ?? []));
const pending = computed(() => rows.value.filter(row => row.change !== 'same'));
const nodes = computed(() => new Map(status.value?.nodes.map(node => [node.id, node])));
const availableNodes = computed(() => status.value?.nodes.filter(node => !node.missing) ?? []);
const changeLabel = { added: 'Новое', changed: 'Изменено', removed: 'Удаляется', same: 'Без изменений' } as const;
const stateInfo = computed(() => {
  switch (status.value?.state) {
    case 'running': return { label: 'Работает', tone: 'good', detail: 'Подтверждённая конфигурация запущена' };
    case 'stopped': return { label: 'Остановлен', tone: 'neutral', detail: 'Xray не обслуживает подключения' };
    case 'recovery-required': return { label: 'Нужно восстановление', tone: 'warn', detail: 'Проверьте ошибку перед запуском' };
    default: return { label: 'Недоступен', tone: 'warn', detail: 'Argus не видит работающий процесс Xray' };
  }
});
const runtime: Record<RuntimeAction, { label: string; caption: string; success: string }> = {
  apply: { label: 'Применить изменения', caption: 'Argus проверит все желаемые подключения. Переключение может кратковременно прервать трафик на всех портах.', success: 'Конфигурация применена.' },
  rollback: { label: 'Откатить конфигурацию', caption: 'Будет восстановлена предыдущая подтверждённая конфигурация целиком. Желаемые настройки не изменятся. Возможен кратковременный разрыв трафика.', success: 'Выполнен откат к предыдущей конфигурации.' },
  test: { label: 'Проверить подключения', caption: 'Argus запустит проверки подтверждённых подключений.', success: 'Проверка завершена.' },
  start: { label: 'Запустить Xray', caption: 'Запуск использует подтверждённую конфигурацию, а не желаемую.', success: 'Запрос на запуск выполнен.' },
  stop: { label: 'Остановить Xray', caption: 'Все SOCKS5-подключения перестанут обслуживать трафик до запуска Xray.', success: 'Запрос на остановку выполнен.' },
  restart: { label: 'Перезапустить Xray', caption: 'Перезапуск использует подтверждённую конфигурацию и прервёт текущие соединения.', success: 'Запрос на перезапуск выполнен.' },
};

type Editor =
  | { kind: 'route'; guard: Guard; draft: Connection; edit: boolean; preset: string; target: string }
  | { kind: 'source'; guard: Guard; id: string; edit: boolean; remote: boolean; hasSavedURL: boolean; userAgent: string }
  | { kind: 'confirm'; guard: Guard; title: string; caption: string; command: Mutation; success: string; danger: boolean };
const editor = ref<Editor>();
const blocked = computed(() => busy.value || stale.value);
const conflict = computed(() => editor.value?.kind === 'route' ? portConflict(editor.value.draft, status.value?.desired ?? []) : undefined);
const fallbackError = 'Не удалось выполнить операцию.';
const messageOf = (cause: unknown) => cause instanceof ApiError ? cause.message : fallbackError;
const nodeFor = (route?: Connection): Node | undefined => route ? nodes.value.get(route.node) : undefined;
const guardOf = (data: Status): Guard => ({ revision: data.revision, generation: data.generation });

function clearSession() {
  status.value = undefined;
  unauthorized.value = true;
  stale.value = false;
  page.value = 'overview';
  closeEditor();
}
async function reload(): Promise<boolean> {
  try {
    status.value = await getStatus();
    unauthorized.value = stale.value = false;
    return true;
  } catch (cause) {
    if (cause instanceof ApiError && cause.status === 401) {
      if (status.value) error.value ||= 'Сеанс завершён. Войдите снова.';
      clearSession();
    } else {
      stale.value = true;
      error.value = error.value ? `${error.value} Не удалось обновить состояние.` : messageOf(cause);
    }
    return false;
  }
}
async function refresh() {
  if (busy.value) return;
  busy.value = true;
  error.value = notice.value = '';
  try { await reload(); } finally { busy.value = false; }
}
onMounted(refresh);

async function signIn() {
  if (busy.value || !password.value?.value) return;
  const secret = password.value.value;
  password.value.value = '';
  busy.value = true;
  error.value = notice.value = '';
  try { await login(secret); await reload(); }
  catch (cause) { error.value = messageOf(cause); }
  finally { busy.value = false; }
}

async function run(command: Mutation, success = '', guard?: Guard) {
  const current = status.value;
  if (!current || blocked.value) return;
  busy.value = true;
  error.value = notice.value = '';
  closeEditor();
  try {
    await mutate(guard ?? guardOf(current), current.csrf, command);
    if (command.kind === 'logout') clearSession();
    if (await reload()) {
      if (command.kind === 'logout') error.value = 'Сеанс не завершён. Повторите выход.';
      else notice.value = success;
    }
  } catch (cause) {
    if (cause instanceof ApiError && cause.status === 401) {
      clearSession();
      error.value = 'Сеанс завершён. Войдите снова.';
    } else {
      error.value = messageOf(cause);
      await reload();
    }
  } finally { busy.value = false; }
}
function closeEditor() { editor.value = undefined; formError.value = ''; }
function openRoute(route?: Connection, preset = '') {
  if (!status.value || blocked.value) return;
  const first = status.value.desired.length === 0;
  editor.value = { kind: 'route', edit: !!route, guard: guardOf(status.value), preset, target: '', draft: route ? { ...route } :
    { name: first ? 'default' : '', node: preset, listen: '127.0.0.1', port: 2081, relay: '127.0.0.1' } };
}
function selectRoute(event: Event) {
  if (editor.value?.kind !== 'route') return;
  const { preset } = editor.value;
  const route = status.value?.desired.find(item => item.name === (event.target as HTMLSelectElement).value);
  openRoute(route, preset);
  if (editor.value.kind === 'route' && route) {
    editor.value.draft.node = preset;
    editor.value.target = route.name;
  }
}
function saveRoute() {
  const form = editor.value;
  if (form?.kind !== 'route') return;
  const { draft, edit, guard } = form;
  if (!validName(draft.name) || !draft.listen || !draft.relay || !draft.node || !Number.isInteger(draft.port) || draft.port < 1 || draft.port > 65535) {
    formError.value = 'Проверьте имя, сервер, адреса и порт от 1 до 65535.';
    return;
  }
  if (!edit && status.value?.desired.some(route => route.name === draft.name)) {
    formError.value = 'Подключение с таким именем уже существует.'; return;
  }
  if (conflict.value) { formError.value = 'Выберите свободный адрес или порт.'; return; }
  void run({ kind: 'saveRoute', route: { ...draft } }, 'Подключение сохранено. Работающий трафик не изменился.', guard);
}
function openSource(source?: Source) {
  if (!status.value || blocked.value) return;
  editor.value = { kind: 'source', guard: guardOf(status.value), id: source?.id ?? '', edit: !!source,
    remote: source?.remote ?? true, hasSavedURL: source?.remote ?? false, userAgent: source?.userAgent ?? defaultUserAgent };
}
async function saveSource() {
  const form = editor.value;
  if (form?.kind !== 'source' || blocked.value) return;
  const { id, guard, edit, remote, hasSavedURL, userAgent } = form;
  if (!validName(id)) { formError.value = 'Проверьте идентификатор.'; return; }
  if (!edit && status.value?.subscriptions.some(item => item.id === id)) { formError.value = 'Подписка с таким идентификатором уже существует.'; return; }
  if (remote) {
    if (!validUserAgent(userAgent)) {
      formError.value = `User-Agent: до ${maxUserAgentLength} печатных символов ASCII.`;
      return;
    }
    const field = sourceUrl.value;
    const url = field?.value.trim() ?? '';
    if (field) field.value = '';
    if (!url && hasSavedURL) {
      void run({ kind: 'saveSource', id, input: { userAgent } }, 'User-Agent сохранён для следующего обновления.', guard);
      return;
    }
    if (!url.startsWith('https://')) { formError.value = 'Укажите адрес подписки, начинающийся с https://.'; return; }
    void run({ kind: 'saveSource', id, input: { url, userAgent } }, 'Подписка сохранена. Проверьте результат импорта.', guard);
    return;
  }
  const field = sourceFile.value;
  const file = field?.files?.[0];
  if (field) field.value = '';
  if (!file || file.size === 0 || file.size > 4 * 1024 * 1024) { formError.value = 'Выберите непустой текстовый файл не больше 4 МиБ.'; return; }
  busy.value = true;
  let text: string;
  try { text = await file.text(); }
  catch { formError.value = 'Не удалось прочитать файл.'; return; }
  finally { busy.value = false; }
  void run({ kind: 'saveSource', id, input: { text } }, 'Файл импортирован. Проверьте результат импорта.', guard);
}
function confirm(command: Mutation, title: string, caption: string, success: string, danger = false) {
  if (!status.value || blocked.value) return;
  editor.value = { kind: 'confirm', guard: guardOf(status.value), title, caption, command, success, danger };
}
function runtimeAction(action: RuntimeAction) {
  const { label, caption, success } = runtime[action];
  if (action === 'test' || action === 'start') { void run({ kind: 'runtime', action }, success); return; }
  confirm({ kind: 'runtime', action }, label, caption, success, action === 'rollback' || action === 'stop');
}
function applyConfirmation() {
  const form = editor.value;
  if (form?.kind === 'confirm') void run(form.command, form.success, form.guard);
}
function removeRoute(id: string) {
  confirm({ kind: 'deleteRoute', id }, `Удалить подключение «${id}»?`, status.value?.state === 'stopped' ? 'Подключение исчезнет из настроек. Последняя подтверждённая конфигурация сохранится для запуска. Создайте новое подключение и нажмите «Применить».' : 'Подключение исчезнет из желаемых настроек. Работающий порт не изменится до применения.', 'Подключение удалено из желаемых настроек.', true);
}
function removeSource(id: string) {
  confirm({ kind: 'deleteSource', id }, `Удалить подписку «${id}»?`, 'Argus проверит, используется ли источник. Действующая конфигурация Xray не переключится.', 'Подписка удалена.', true);
}
const outcomes: Record<string,string> = {confirmed:'Конфигурация подтверждена', interrupted:'Восстановление после прерывания', rejected:'Изменение отклонено',restore_failed:'Ошибка восстановления', partial:'Частичный импорт', migrated:'Перенесено',ok:'Импорт завершён',failed:'Ошибка импорта'};
function dateLabel(value: string) {
  if (Object.hasOwn(outcomes, value)) return outcomes[value];
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? safeMessage(value) : new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}
</script>

<template>
  <div v-if="!status" class="entry">
    <div class="entry-card">
      <div class="brand entry-brand"><img src="/assets/argus.svg" width="48" height="48" alt=""><div><b>Argus</b><span>ПАНЕЛЬ УПРАВЛЕНИЯ</span></div></div>
      <h1>{{ unauthorized ? 'Вход в Argus' : 'Панель Argus' }}</h1>
      <p>{{ unauthorized ? 'Введите пароль администратора для управления подключениями.' : 'Управление именованными SOCKS5-подключениями.' }}</p>
      <p v-if="error" class="banner error" role="alert"><Icon name="alert"/>{{ error }}</p>
      <form v-if="unauthorized" class="entry-form" @submit.prevent="signIn">
        <label>Пароль<input ref="password" type="password" autocomplete="current-password" required :disabled="busy"></label>
        <button class="button primary" type="submit" :disabled="busy">{{ busy ? 'Вход…' : 'Войти' }}<Icon name="arrow"/></button>
      </form>
      <p v-else-if="busy || !error" class="loading" role="status">Проверяем состояние…</p>
      <button v-else class="button" type="button" @click="refresh"><Icon name="refresh"/>Повторить запрос</button>
    </div>
  </div>

  <div v-else class="shell">
    <aside class="sidebar">
      <div class="brand"><img src="/assets/argus.svg" width="44" height="44" alt=""><div><b>Argus</b><span>МЕНЕДЖЕР ПОДКЛЮЧЕНИЙ</span></div></div>
      <nav aria-label="Разделы панели"><p class="nav-caption">УПРАВЛЕНИЕ</p>
        <button v-for="key in navigation" :key="key" type="button" :class="['nav-item', { active: page === key }]" :aria-current="page === key ? 'page' : undefined" @click="page = key"><Icon :name="pages[key].icon"/>{{ pages[key].label }}</button>
      </nav>
      <footer class="side-footer">
        <div class="instance"><span class="tile"><Icon name="shield"/></span><div><strong>Argus {{ status.argusVersion }}</strong><small :title="status.commit">Канал: {{ status.channel }}</small></div></div>
        <button class="nav-item logout" type="button" :disabled="blocked" @click="run({ kind: 'logout' })"><Icon name="logout"/>Выйти</button>
      </footer>
    </aside>

    <main class="workspace" :aria-busy="busy">
      <div class="topbar"><div><span class="top-brand">Argus</span><Icon name="chevron"/><span>{{ pages[page].label }}</span></div><span :class="['health', stale ? 'warn' : 'good']"><i></i>{{ stale ? 'Данные устарели' : 'Argus доступен' }}</span></div>
      <div class="content">
        <header class="page-head"><div><h1>{{ pages[page].label }}</h1><p>{{ pages[page].subtitle }}</p></div><button class="button refresh" type="button" :disabled="busy" @click="refresh"><Icon name="refresh"/>{{ busy ? 'Подождите…' : 'Обновить статус' }}</button></header>
        <p v-if="error" class="banner error" role="alert"><Icon name="alert"/>{{ error }}<button class="plain" type="button" aria-label="Скрыть ошибку" @click="error = ''"><Icon name="close"/></button></p>
        <p v-if="notice" class="banner success" role="status"><Icon name="check"/>{{ notice }}<button class="plain" type="button" aria-label="Скрыть сообщение" @click="notice = ''"><Icon name="close"/></button></p>
        <p v-if="stale" class="banner warning" role="status"><Icon name="alert"/>Показаны последние известные данные. Обновите статус перед изменениями.</p>
        <p v-if="status.error && (page === 'overview' || page === 'settings') && safeMessage(status.error) !== error" class="banner warning"><Icon name="alert"/>{{ safeMessage(status.error) }}</p>

        <template v-if="page === 'overview'">
          <section class="hero" aria-labelledby="hero-heading">
            <div class="hero-inner"><div class="hero-title"><span class="tile"><Icon name="activity"/></span><span class="eyebrow">СОСТОЯНИЕ ЯДРА</span><span :class="['health', stateInfo.tone]"><i></i>{{ stateInfo.label }}</span></div><h2 id="hero-heading">Xray</h2><p>{{ stateInfo.detail }}</p><div class="hero-meta"><span>Версия <code>{{ status.version || '—' }}</code></span><span>PID <code>{{ status.pid > 0 ? status.pid : '—' }}</code></span></div></div>
          </section>
          <div class="metrics" aria-label="Сводка">
            <article class="metric"><span class="tile"><Icon name="link"/></span><div><p>Подтверждено</p><strong>{{ status.confirmed.length }}</strong></div></article>
            <article class="metric"><span class="tile"><Icon name="server"/></span><div><p>Серверов в каталоге</p><strong>{{ availableNodes.length }}</strong></div></article>
            <article class="metric"><span class="tile"><Icon name="activity"/></span><div><p>Ожидают применения</p><strong :class="{ 'warning-text': pending.length }">{{ pending.length }}</strong></div></article>
          </div>
          <section class="panel" aria-labelledby="connections-heading">
            <div class="panel-head"><div><h2 id="connections-heading">Подключения</h2><p>Текущая конфигурация и желаемые настройки для каждого порта.</p></div><button class="button" type="button" :disabled="blocked || !availableNodes.length" @click="openRoute()"><Icon name="plus"/>Добавить</button></div>
            <div v-if="rows.length" class="table-wrap"><table class="data-table routes-table"><thead><tr><th scope="col">Подключение</th><th scope="col">Подтверждено</th><th scope="col">Желаемое</th><th scope="col"><span class="sr-only">Действия</span></th></tr></thead><tbody>
              <tr v-for="row in rows" :key="row.name"><td><div class="identity"><span class="tile"><Icon name="link"/></span><div><strong class="mono">{{ row.name }}</strong><small v-if="row.change !== 'same'" class="warning-text">{{ changeLabel[row.change] }}</small></div></div></td><td class="labelled"><span class="cell-label" aria-hidden="true">Подтверждено</span><RouteValue :route="row.confirmed" :node="nodeFor(row.confirmed)"/></td><td class="labelled"><span class="cell-label" aria-hidden="true">Желаемое</span><RouteValue :route="row.desired" :node="nodeFor(row.desired)"/></td><td class="table-actions"><button class="button small" type="button" :disabled="blocked" @click="openRoute(row.desired ?? row.confirmed)"><Icon name="edit"/>{{ row.desired ? 'Изменить' : 'Вернуть' }}</button></td></tr>
            </tbody></table></div>
            <div v-else class="empty"><span class="tile"><Icon name="link"/></span><strong>Подключений пока нет</strong><p>{{ availableNodes.length ? 'Добавьте именованное подключение и сохраните настройки.' : 'Добавьте подписку, чтобы выбрать сервер для первого подключения.' }}</p><button v-if="!availableNodes.length" class="button" type="button" @click="page = 'sources'">К подпискам<Icon name="arrow"/></button></div>
            <div class="panel-foot"><div><strong>{{ pending.length ? 'Есть изменения для применения' : 'Нет ожидающих изменений' }}</strong><small>Сохранение настроек не меняет трафик. Применение и откат затрагивают все порты.</small></div><div class="actions"><button class="button" type="button" :disabled="blocked || !status.previous" @click="runtimeAction('rollback')"><Icon name="rollback"/>Откатить</button><button class="button primary" type="button" :disabled="blocked || !pending.length || !status.desired.length" @click="runtimeAction('apply')">Применить<Icon name="arrow"/></button></div></div>
          </section>
          <section class="panel check-panel" aria-labelledby="check-heading"><div class="panel-head"><div><h2 id="check-heading">Последняя проверка</h2><p>{{ safeMessage(status.check || '') || 'Нет данных о проверке.' }}</p></div><button class="button" type="button" :disabled="blocked || status.state !== 'running'" @click="runtimeAction('test')"><Icon name="activity"/>Проверить подключения</button></div><div class="check-meta">Результат изменения <time>{{ dateLabel(status.lastChange) }}</time></div></section>
        </template>

        <Catalog v-else-if="page === 'servers'" :nodes="status.nodes" :sources="status.subscriptions" :locked="blocked" @select="id => openRoute(undefined, id)"/>

        <section v-else-if="page === 'sources'" class="panel" aria-labelledby="sources-heading">
          <div class="panel-head"><div><h2 id="sources-heading">Источники каталога</h2><p>Локальные файлы и HTTPS-подписки. Сохранённые URL не отображаются.</p></div><button class="button primary" type="button" :disabled="blocked" @click="openSource()"><Icon name="plus"/>Добавить подписку</button></div>
          <div v-if="status.subscriptions.length" class="source-list"><article v-for="source in status.subscriptions" :key="source.id" class="source-item"><div class="identity"><span class="tile"><Icon :name="source.remote ? 'source' : 'file'"/></span><div><h3>{{ source.id }}</h3><small>{{ source.remote ? 'HTTPS-подписка' : 'Локальный файл' }}</small></div></div><div class="source-result"><span class="muted">Обновлено: {{ dateLabel(source.updated) }}</span><div class="tags"><span class="tag good">Принято: {{ source.accepted }}</span><span class="tag">Пропущено: {{ source.skipped }}</span><span :class="['tag', { warn: source.rejected > 0 }]">Отклонено: {{ source.rejected }}</span></div><small v-if="source.result">{{ dateLabel(source.result) }}</small></div><div class="actions"><button v-if="source.remote" type="button" class="button small" :disabled="blocked" @click="run({ kind: 'refreshSource', id: source.id }, 'Подписка обновлена. Проверьте результат импорта.')"><Icon name="refresh"/>Обновить</button><button type="button" class="button square small" :aria-label="`Изменить подписку ${source.id}`" title="Изменить подписку" :disabled="blocked" @click="openSource(source)"><Icon name="edit"/></button><button type="button" class="button square small" :aria-label="`Удалить подписку ${source.id}`" title="Удалить подписку" :disabled="blocked" @click="removeSource(source.id)"><Icon name="trash"/></button></div></article></div>
          <div v-else class="empty"><span class="tile"><Icon name="source"/></span><strong>Нет подписок</strong><p>Добавьте HTTPS-подписку или импортируйте локальный текстовый файл.</p></div>
        </section>

        <template v-else>
          <section class="panel" aria-labelledby="runtime-heading"><div class="panel-head"><div><h2 id="runtime-heading">Ядро Xray</h2><p>Один процесс обслуживает все подключения Argus.</p></div><span :class="['health', stateInfo.tone]"><i></i>{{ stateInfo.label }}</span></div><dl class="settings-list"><div><dt>Argus</dt><dd><code>{{ status.argusVersion }} · {{ status.channel }}</code></dd></div><div><dt>Xray</dt><dd><code>{{ status.version || '—' }}</code></dd></div><div><dt>Путь к бинарному файлу</dt><dd><code>{{ status.binary || '—' }}</code></dd></div><div><dt>PID</dt><dd><code>{{ status.pid > 0 ? status.pid : '—' }}</code></dd></div><div><dt>Ревизия настроек / поколение Xray</dt><dd><code>{{ status.revision }} / {{ status.generation }}</code></dd></div></dl><div class="panel-foot"><div><strong>Управление процессом</strong><small>Запуск и перезапуск используют подтверждённую конфигурацию.</small></div><div class="actions"><button class="button" type="button" :disabled="blocked || status.state === 'running' || !status.confirmed.length" @click="runtimeAction('start')"><Icon name="play"/>Запустить</button><button class="button" type="button" :disabled="blocked || status.state === 'stopped' || status.state === 'unavailable'" @click="runtimeAction('stop')"><Icon name="stop"/>Остановить</button><button class="button" type="button" :disabled="blocked || !status.confirmed.length" @click="runtimeAction('restart')"><Icon name="refresh"/>Перезапустить</button></div></div></section>
          <section class="panel" aria-labelledby="endpoints-heading"><div class="panel-head"><div><h2 id="endpoints-heading">Адреса и порты</h2><p>UDP relay задаётся отдельно от адреса прослушивания.</p></div><button class="button" type="button" :disabled="blocked || !availableNodes.length" @click="openRoute()"><Icon name="plus"/>Добавить</button></div><div v-if="status.desired.length" class="settings-routes"><article v-for="route in status.desired" :key="route.name" class="setting-route"><strong class="mono">{{ route.name }}</strong><RouteValue :route="route" :node="nodeFor(route)"/><div class="actions"><button type="button" class="button small" :disabled="blocked" @click="openRoute(route)"><Icon name="edit"/>Изменить</button><button type="button" class="button square small" :aria-label="`Удалить подключение ${route.name}`"  :title="status.desired.length === 1 && status.confirmed.length && status.state !== 'stopped' ? 'Нельзя применить пустую конфигурацию. Чтобы отключить трафик, остановите Xray.' : 'Удалить подключение'" :disabled="blocked || (status.desired.length === 1 && !!status.confirmed.length && status.state !== 'stopped')" @click="removeRoute(route.name)"><Icon name="trash"/></button></div></article></div><div v-else class="empty"><span class="tile"><Icon name="link"/></span><strong>Нет желаемых подключений</strong><p>{{ availableNodes.length ? 'Добавьте подключение, чтобы настроить SOCKS5-вход.' : 'Сначала добавьте подписку с серверами.' }}</p></div></section>
        </template>
      </div>
    </main>

    <Modal v-if="editor?.kind === 'route'" :title="editor.preset ? 'Назначить сервер' : editor.edit ? 'Изменить подключение' : 'Добавить подключение'" caption="Настройки сохраняются отдельно. Для переключения трафика примените их на обзоре." :locked="busy" @dismiss="closeEditor">
      <form class="modal-form" @submit.prevent="saveRoute">
        <label v-if="editor.preset">Куда назначить<select :value="editor.target" @change="selectRoute"><option value="">Новое подключение</option><option v-for="route in status.desired" :key="route.name" :value="route.name">{{ route.name }}</option></select></label>
        <label>Имя подключения<input v-model="editor.draft.name" :readonly="editor.edit" required maxlength="48" pattern="[A-Za-z0-9_\-]{1,48}" spellcheck="false" autocomplete="off"></label>
        <p v-if="!editor.edit" class="field-note">До 48 символов: латинские буквы, цифры, дефис и подчёркивание.</p>
        <label>Сервер<select v-model="editor.draft.node" required><option disabled value="">Выберите сервер</option><option v-if="editor.draft.node && !nodes.has(editor.draft.node)" :value="editor.draft.node">Недоступен · {{ editor.draft.node }}</option><option v-for="node in status.nodes" :key="node.id" :value="node.id" :disabled="node.missing && node.id !== editor.draft.node">{{ node.name || node.id }}{{ node.missing ? ' · нет в каталоге' : '' }}</option></select></label>
        <div class="field-pair"><label>Адрес SOCKS5<input v-model.trim="editor.draft.listen" required spellcheck="false"></label><label>Порт<input v-model.number="editor.draft.port" type="number" min="1" max="65535" step="1" required></label></div>
        <label>Адрес UDP relay<input v-model.trim="editor.draft.relay" required spellcheck="false"></label>
        <p v-if="conflict" class="banner warning"><Icon name="alert"/>Адрес и порт пересекаются с подключением «{{ conflict }}».</p>
        <p v-if="editor.draft.listen && editor.draft.listen !== '127.0.0.1' && editor.draft.listen !== '::1'" class="field-note warning-text">SOCKS5 без аутентификации. Открывайте доступ только доверенным клиентам.</p>
        <p v-if="formError" class="banner error" role="alert"><Icon name="alert"/>{{ formError }}</p>
        <div class="modal-actions"><button class="button" type="button" @click="closeEditor">Отмена</button><button class="button primary" type="submit" :disabled="busy || !!conflict">Сохранить</button></div>
      </form>
    </Modal>

    <Modal v-else-if="editor?.kind === 'source'" :title="editor.edit ? 'Изменить подписку' : 'Добавить подписку'" caption="Адрес подписки скрыт и не подставляется при редактировании." :locked="busy" @dismiss="closeEditor">
      <form class="modal-form" @submit.prevent="saveSource">
        <label>Идентификатор<input v-model="editor.id" :readonly="editor.edit" :disabled="busy" required maxlength="48" pattern="[A-Za-z0-9_\-]{1,48}" autocomplete="off" spellcheck="false"></label>
        <p v-if="!editor.edit" class="field-note">До 48 символов: латинские буквы, цифры, дефис и подчёркивание.</p>
        <label>Тип источника<select v-model="editor.remote" :disabled="busy"><option :value="true">HTTPS-подписка</option><option :value="false">Локальный файл</option></select></label>
        <template v-if="editor.remote">
          <label>{{ editor.hasSavedURL ? 'Новый URL подписки (необязательно)' : 'URL подписки' }}<input ref="sourceUrl" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" :required="!editor.hasSavedURL" :disabled="busy"></label>
          <p v-if="editor.hasSavedURL" class="field-note">Оставьте URL пустым, чтобы сохранить текущий адрес.</p>
          <label>User-Agent<input v-model="editor.userAgent" type="text" :placeholder="defaultUserAgent" autocomplete="off" autocapitalize="none" spellcheck="false" :disabled="busy"></label>
          <p class="field-note">До {{ maxUserAgentLength }} печатных символов ASCII. Пустое поле — {{ defaultUserAgent }}.</p>
        </template>
        <label v-else>Текстовый файл<input ref="sourceFile" type="file" required :disabled="busy"></label>
        <p v-if="formError" class="banner error" role="alert"><Icon name="alert"/>{{ formError }}</p>
        <div class="modal-actions"><button class="button" type="button" :disabled="busy" @click="closeEditor">Отмена</button><button class="button primary" type="submit" :disabled="busy">{{ busy ? 'Чтение…' : editor.remote ? 'Сохранить' : 'Импортировать' }}</button></div>
      </form>
    </Modal>

    <Modal v-else-if="editor?.kind === 'confirm'" :title="editor.title" :caption="editor.caption" :locked="busy" @dismiss="closeEditor">
      <div v-if="editor.command.kind === 'runtime' && editor.command.action === 'apply'" class="confirm-preview"><div v-for="row in pending" :key="row.name" class="preview-row"><div><strong class="mono">{{ row.name }}</strong><small class="warning-text">{{ changeLabel[row.change] }}</small></div><div><span class="eyebrow">БЫЛО</span><RouteValue :route="row.confirmed" :node="nodeFor(row.confirmed)"/></div><div><span class="eyebrow">БУДЕТ</span><RouteValue :route="row.desired" :node="nodeFor(row.desired)"/></div></div></div>
      <div class="modal-actions confirm-actions"><button class="button" type="button" autofocus @click="closeEditor">Отмена</button><button :class="['button', editor.danger ? 'danger' : 'primary']" type="button" :disabled="busy" @click="applyConfirmation">Подтвердить</button></div>
    </Modal>
  </div>
</template>
