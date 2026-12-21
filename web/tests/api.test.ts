import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mutationRequest, safeMessage } from '../src/api.ts';

const guard = { revision: 3, generation: 7 };
const csrf = 'session-token';
const route = { name: 'default', node: 'first', listen: '127.0.0.1', port: 2081, relay: '127.0.0.1' };

test('route wire format is flat, guarded and same-origin', () => {
  const { url, init } = mutationRequest(guard, csrf, { kind: 'saveRoute', route });
  assert.equal(url, '/api/v1/routes/default');
  assert.equal(init.method, 'PUT');
  assert.equal(new Headers(init.headers).get('X-CSRF-Token'), csrf);
  assert.deepEqual(JSON.parse(String(init.body)), { ...route, ...guard });
  const extendedRoute = { ...route, unexpected: 'do not echo' };
  const { init: extended } = mutationRequest(guard, csrf, { kind: 'saveRoute', route: extendedRoute });
  assert.deepEqual(JSON.parse(String(extended.body)), { ...route, ...guard });
  assert.throws(() => mutationRequest(guard, csrf, { kind: 'deleteRoute', id: '../bad' }));
});

test('subscription secrets only appear in the request body', () => {
  const secret = 'https://example.invalid/path?secret=hidden';
  const { url, init } = mutationRequest(guard, csrf, { kind: 'saveSource', id: 'one', input: { url: secret } });
  assert.equal(url, '/api/v1/subscriptions/one');
  assert.equal(init.method, 'PUT');
  assert.deepEqual(JSON.parse(String(init.body)), { url: secret, ...guard });
  assert.equal(safeMessage(`Ошибка ${secret}`, secret), 'Ошибка [скрыто]');
  assert.equal(safeMessage(`Ошибка ${secret}`), 'Ошибка [скрыто]');
  assert.equal(safeMessage('Ревизия устарела'), 'Ревизия устарела');
});

test('HTTPS source can be created with a User-Agent and edited without resending the URL', () => {
  const secret = 'https://example.invalid/path?secret=hidden';
  const command = { kind: 'saveSource', id: 'one' } as const;
  const cases = [
    [{ url: secret, userAgent: 'Client/7' }, { url: secret, userAgent: 'Client/7' }],
    [{ userAgent: 'Other/8' }, { userAgent: 'Other/8' }],
    [{ userAgent: '' }, { userAgent: '' }],
    [{ text: 'file contents' }, { text: 'file contents' }],
  ] as const;
  for (const [input, expected] of cases) {
    const { url, init } = mutationRequest(guard, csrf, { ...command, input });
    assert.equal(url, '/api/v1/subscriptions/one');
    assert.equal(init.method, 'PUT');
    assert.deepEqual(JSON.parse(String(init.body)), { ...expected, ...guard });
  }
});

test('runtime, logout and deletions all carry both counters', () => {
  for (const [command, path, method] of [
    [{ kind: 'runtime', action: 'rollback' }, '/api/v1/runtime/rollback', 'POST'],
    [{ kind: 'refreshSource', id: 'one' }, '/api/v1/subscriptions/one/refresh', 'POST'],
    [{ kind: 'deleteSource', id: 'one' }, '/api/v1/subscriptions/one', 'DELETE'],
    [{ kind: 'deleteRoute', id: 'default' }, '/api/v1/routes/default', 'DELETE'],
    [{ kind: 'logout' }, '/api/v1/logout', 'POST'],
  ] as const) {
    const { url, init } = mutationRequest(guard, csrf, command);
    assert.equal(url, path);
    assert.equal(init.method, method);
    assert.deepEqual(JSON.parse(String(init.body)), guard);
  }
});

import { defaultUserAgent } from '../src/model.ts';
test('default provider identification', () => { assert.equal(defaultUserAgent, 'Argus/XrayManager/github.com/MakksSh/Argus'); });
