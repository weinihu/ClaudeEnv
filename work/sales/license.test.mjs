import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openStore, createServer } from './license.mjs';

function device() {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { n, e } = publicKey.export({ format: 'jwk' });
  return (action, credential, time = Math.floor(Date.now() / 1000)) => {
    const nonce = randomBytes(18).toString('base64url');
    const hash = createHash('sha256').update(credential).digest('hex');
    const signature = sign('sha256', Buffer.from(`NS1\n${action}\n${time}\n${nonce}\n${hash}`), privateKey);
    return { credential, n, e, time, nonce, signature: signature.toString('base64url') };
  };
}

test('activation, replay, permanent device binding, and revocation over HTTP', async (t) => {
  const store = openStore(':memory:');
  const server = createServer(store);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    store.db.close();
  });
  const post = async (action, proof) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}/v1/${action}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(proof),
    });
    return [response.status, await response.json()];
  };
  const a = device();
  const b = device();
  const card = 'NS-' + 'A'.repeat(48);
  const { id } = store.createCard(card, 'legacy-format-fixture');
  const activation = a('activate', card);
  const [activated, first] = await post('activate', activation);
  assert.equal(activated, 200);
  assert.equal((await post('activate', activation))[1].error, 'replayed');
  assert.equal((await post('activate', b('activate', card)))[1].error, 'bound');
  assert.equal((await post('check', b('check', first.token)))[1].error, 'invalid');
  assert.equal((await post('check', a('check', first.token, 1)))[1].error, 'clock');
  const response = await post('check', a('check', first.token));
  assert.equal(response[0], 200);
  assert.ok(response[1].policy.domains.includes('claude.ai'));
  assert.ok(response[1].policy.domains.includes('2026.ip138.com'));
  assert.ok(response[1].policy.domains.includes('ip.net.coffee'));
  assert.ok(response[1].policy.cidrs.includes('1.1.1.1/32'));
  const [, renewal] = await post('activate', a('activate', card));
  assert.notEqual(renewal.token, first.token);
  assert.equal((await post('check', a('check', first.token)))[0], 403);
  assert.throws(() => store.db.prepare('UPDATE cards SET device=NULL WHERE id=?').run(id), /CARD_DEVICE_LOCKED/);
  assert.equal((await post('check', a('check', renewal.token)))[0], 200);
  assert.equal((await post('activate', b('activate', card)))[1].error, 'bound');
  assert.equal(store.revoke(id), true);
  assert.equal((await post('check', a('check', renewal.token)))[1].error, 'revoked');
  assert.equal((await post('activate', a('activate', card)))[1].error, 'revoked');
  const forged = b('activate', card);
  forged.credential += 'A';
  assert.equal((await post('activate', forged))[0], 400);
});
