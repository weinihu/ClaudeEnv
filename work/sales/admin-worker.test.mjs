import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

test('desktop worker issues, lists and revokes, and starts and stops its loopback service', async (t) => {
  const script = fileURLToPath(new URL('./admin-worker.mjs', import.meta.url));
  const child = spawn(process.execPath, [script, ':memory:'], { stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const closed = new Promise((resolve) => child.on('close', resolve));
  t.after(() => child.kill());
  const call = async (action, args = {}) => {
    child.stdin.write(JSON.stringify({ action, ...args }) + '\n');
    const reply = await lines.next();
    assert.equal(reply.done, false);
    return JSON.parse(reply.value);
  };
  assert.deepEqual((await call('list')).cards, []);
  const issued = await call('issue', { note: 'Order 101' });
  assert.match(issued.card, /^[2-9A-HJ-NP-Z]{16}$/);
  assert.match(issued.id, /^[a-f0-9]{16}$/);
  assert.equal((await call('list')).cards[0].id, issued.id);
  assert.equal((await call('list')).cards[0].secret, null);
  assert.equal((await call('recover', { id: 'invalid', card: issued.card, secret: 'fixture' })).changed, false);
  assert.equal((await call('recover', { id: issued.id, card: issued.card, secret: 'fixture' })).changed, true);
  const started = await call('start', { port: 0 });
  assert.ok(started.port > 0);
  const origin = 'http://127.0.0.1:' + started.port;
  assert.equal((await fetch(origin + '/admin')).status, 404);
  assert.equal((await call('reset', { id: issued.id })).ok, false);
  assert.equal((await call('revoke', { id: issued.id })).changed, true);
  assert.ok((await call('list')).cards[0].revoked > 0);
  await call('stop');
  await assert.rejects(fetch(origin + '/admin'));
  child.stdin.end();
  assert.equal(await closed, 0);
});
