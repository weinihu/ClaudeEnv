import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { test } from 'node:test';
import { createServer, openStore } from './license.mjs';

const hash = value => createHash('sha256').update(value).digest('hex');
const shortCard = '3FJ8H7MXK4NZQ2DV';

test('short cards keep their first activation, expose a client ID, and record signed proxy history', async t => {
  const store = openStore(':memory:');
  const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    store.db.close();
  });
  const { id } = store.createCard(shortCard, 'sealed-short');
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { n, e } = publicKey.export({ format: 'jwk' });
  async function post(action, credential, endpoint, alter) {
    const time = Math.floor(Date.now() / 1000);
    const nonce = randomBytes(18).toString('base64url');
    const proxy = endpoint ? { scheme: endpoint[0], host: endpoint[1], port: endpoint[2] } : undefined;
    const suffix = endpoint ? '\n' + hash(JSON.stringify(endpoint)) : '';
    const proof = ['NS1', action, time, nonce, hash(credential)].join('\n') + suffix;
    const signature = sign('sha256', Buffer.from(proof), privateKey).toString('base64url');
    if (alter) proxy.host = '203.0.113.99';
    const response = await fetch(`http://127.0.0.1:${server.address().port}/v1/${action}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ credential, n, e, time, nonce, signature, proxy }),
    });
    return [response.status, await response.json()];
  }
  const [activated, first] = await post('activate', shortCard);
  assert.equal(activated, 200);
  assert.equal(first.clientId, hash(publicKey.export({ format: 'der', type: 'spki' })).slice(0, 32).toUpperCase());
  const row = () => store.manageCards().find(card => card.id === id);
  assert.ok(Number.isInteger(row().activated));
  const timestamp = row().activated;
  const [, second] = await post('activate', shortCard);
  assert.equal(row().activated, timestamp);
  assert.equal(second.clientId, first.clientId);
  assert.equal(row().clientId, first.clientId);
  assert.equal((await post('check', second.token))[1].clientId, first.clientId);
  const older = ['socks5', '203.0.113.10', 1080];
  const newer = ['http', 'proxy.example.test', 8080];
  assert.equal((await post('proxy', second.token, older))[0], 200);
  assert.equal((await post('proxy', second.token, newer, true))[0], 403);
  assert.equal((await post('proxy', second.token, newer))[0], 200);
  assert.equal((await post('proxy', second.token, newer))[0], 200);
  assert.deepEqual(row().proxies.map(proxy => proxy.endpoint), ['http://proxy.example.test:8080', 'socks5://203.0.113.10:1080']);
  assert.equal(store.replaceCard(id, shortCard, 'KPSM432VJ28WCX6G', 'sealed-next'), true);
  assert.deepEqual(row().proxies, []);
  assert.equal(row().activated, null);
  assert.equal(row().clientId, null);
  assert.equal((await post('proxy', second.token, older))[0], 403);
});

test('an already bound legacy row keeps an unknown initial activation time', () => {
  const store = openStore(':memory:');
  try {
    const { id, card } = store.issue();
    const oldDevice = 'a'.repeat(64);
    store.db.prepare('UPDATE cards SET device=? WHERE id=?').run(oldDevice, id);
    const result = store.authorize('activate', card, oldDevice, 'old-client', Math.floor(Date.now() / 1000));
    assert.ok(result.token);
    const row = store.manageCards()[0];
    assert.equal(row.activated, null);
    assert.equal(row.clientId, oldDevice.slice(0, 32).toUpperCase());
  } finally { store.db.close(); }
});
