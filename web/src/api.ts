import { validName } from './model.ts';
import type { Connection, Guard, Status } from './model.ts';

export type RuntimeAction = 'apply' | 'rollback' | 'test' | 'start' | 'stop' | 'restart';
type SourceInput =
  | { text: string; url?: never; userAgent?: never }
  | { text?: never; url: string; userAgent?: string }
  | { text?: never; url?: never; userAgent: string };
export type Mutation =
  | { kind: 'runtime'; action: RuntimeAction }
  | { kind: 'saveRoute'; route: Connection }
  | { kind: 'deleteRoute'; id: string }
  | { kind: 'saveSource'; id: string; input: SourceInput }
  | { kind: 'refreshSource' | 'deleteSource'; id: string }
  | { kind: 'logout' };
export interface RequestPlan { url: string; init: RequestInit }

export function mutationRequest(guard: Guard, csrf: string, command: Mutation): RequestPlan {
  const segment = (name: string) => {
    if (!validName(name)) throw new ApiError(400, 'Недопустимый идентификатор.');
    return name;
  };
  let path: string, method = 'POST', payload: object = {};
  switch (command.kind) {
    case 'runtime': path = `/runtime/${command.action}`; break;
    case 'logout': path = '/logout'; break;
    case 'saveRoute': {
      const { name, node, listen, relay, port } = command.route;
      path = `/routes/${segment(name)}`; method = 'PUT'; payload = { name, node, listen, relay, port };
      break;
    }
    case 'deleteRoute': path = `/routes/${segment(command.id)}`; method = 'DELETE'; break;
    case 'saveSource':
      path = `/subscriptions/${segment(command.id)}`; method = 'PUT';
      payload = command.input.text !== undefined ? { text: command.input.text } :
        { url: command.input.url, userAgent: command.input.userAgent };
      break;
    case 'refreshSource': path = `/subscriptions/${segment(command.id)}/refresh`; break;
    case 'deleteSource': path = `/subscriptions/${segment(command.id)}`; method = 'DELETE'; break;
  }
  return { url: `/api/v1${path}`, init: { method, headers: {
    'Content-Type': 'application/json', 'X-CSRF-Token': csrf,
  }, body: JSON.stringify({ ...payload, revision: guard.revision, generation: guard.generation }) } };
}
export function safeMessage(message: string, sensitive = ''): string {
  const clean = sensitive ? message.replaceAll(sensitive, '[скрыто]') : message;
  return clean.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s<>"']+/gi, '[скрыто]').trim();
}

export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}

const sessionOptions = { cache: 'no-store', credentials: 'same-origin', redirect: 'error' } as const;

async function send(path: string, options: RequestInit, secret = ''): Promise<Response> {
  let response: Response;
  try { response = await fetch(path, { ...options, ...sessionOptions }); }
  catch { throw new ApiError(0, 'Нет связи с Argus. Проверьте подключение и обновите состояние.'); }
  if (!response.ok) {
    const body: unknown = await response.json().catch(() => null);
    const message = body && typeof body === 'object' && 'error' in body && typeof body.error === 'string'
      ? safeMessage(body.error, secret) : '';
    throw new ApiError(response.status, message || 'Argus не смог выполнить запрос.');
  }
  return response;
}

export async function getStatus(): Promise<Status> {
  const response = await send('/api/v1/status', {});
  const data = await response.json().catch(() => null) as Status | null;
  if (!data || typeof data.csrf !== 'string' || !Number.isSafeInteger(data.revision) ||
    !Number.isSafeInteger(data.generation) || typeof data.state !== 'string') {
    throw new ApiError(response.status, 'Argus вернул неполные данные о состоянии.');
  }
  return { ...data, desired: data.desired ?? [], confirmed: data.confirmed ?? [],
    nodes: data.nodes ?? [], subscriptions: data.subscriptions ?? [] };
}

export async function login(password: string): Promise<void> {
  await send('/api/v1/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }) }, password);
}

export async function mutate(guard: Guard, csrf: string, command: Mutation): Promise<void> {
  const { url, init } = mutationRequest(guard, csrf, command);
  await send(url, init, command.kind === 'saveSource' ? command.input.url ?? command.input.text ?? '' : '');
}
