import assert from 'node:assert/strict';
import { test } from 'node:test';
import { compareConnections, validName, endpoint, portConflict } from '../src/model.ts';

const route = { name: 'default', node: 'first', listen: '127.0.0.1', port: 2081, relay: '127.0.0.1' };

test('preview detects additions, removals and a port-only change by name', () => {
  const keep = { ...route, name: 'keep' };
  const remove = { ...route, name: 'remove' };
  const add = { ...route, name: 'add' };
  const moved = { ...route, port: 2082 };
  const rows = compareConnections([keep, moved, add], [route, remove, keep]);
  assert.deepEqual(rows.map(({ name, change }) => [name, change]), [
    ['add', 'added'], ['default', 'changed'], ['keep', 'same'], ['remove', 'removed'],
  ]);
  assert.equal(rows[1]?.confirmed?.port, 2081);
  assert.equal(rows[1]?.desired?.port, 2082);
  assert.equal(compareConnections([{ ...route, relay: '127.0.0.2' }], [route])[0]?.change, 'changed');
});

test('identifiers are validated without trimming and IPv6 endpoints are unambiguous', () => {
  for (const name of ['default', 'A_Z-09', 'x'.repeat(48)]) assert.equal(validName(name), true);
  for (const name of ['', 'a/b', 'a ', 'a\n', 'x'.repeat(49), 'сервер']) assert.equal(validName(name), false);
  assert.equal(endpoint({ ...route, listen: '::1' }), '[::1]:2081');
});

test('warns for exact duplicate listeners but not self or independent addresses', () => {
  assert.equal(portConflict(route, [route]), undefined);
  assert.equal(portConflict(route, [{ ...route, name: 'other' }]), 'other');
  assert.equal(portConflict(route, [{ ...route, name: 'other', listen: '127.0.0.2' }]), undefined);
});
