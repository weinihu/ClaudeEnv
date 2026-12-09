import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { openStore } from './license.mjs';

const first = 'NS-' + 'A'.repeat(48);
const second = 'NS-' + 'B'.repeat(48);

test('recover a legacy card, edit by selection, and delete without recycling credentials', () => {
  const store = openStore(':memory:');
  try {
    const legacy = store.issue('legacy');
    const time = Math.floor(Date.now() / 1000);
    const legacyToken = store.authorize('activate', legacy.card, 'legacy-device', 'legacy-nonce', time).token;
    assert.equal(store.manageCards()[0].secret, null);
    assert.equal(store.recover(legacy.card, 'sealed-legacy'), true);
    assert.equal(store.manageCards()[0].secret, 'sealed-legacy');
    assert.ok(store.authorize('check', legacyToken, 'legacy-device', 'legacy-next', time).policy);
    const created = store.createCard(first, 'sealed-first');
    assert.throws(() => store.createCard(first, 'sealed-duplicate'), { code: 'DUPLICATE_CARD' });
    const active = store.authorize('activate', first, 'device-a', 'n1', time);
    assert.ok(active.token);
    assert.equal(store.replaceCard(created.id, first, second, 'sealed-second'), true);
    assert.equal(store.replaceCard(created.id, first, legacy.card, 'sealed-other'), false);
    assert.equal(store.revoke(created.id, first), false);
    assert.throws(() => store.replaceCard(created.id, second, legacy.card, 'sealed-other'), { code: 'DUPLICATE_CARD' });
    assert.equal(store.authorize('check', active.token, 'device-a', 'n2', time).error, 'invalid');
    assert.throws(() => store.createCard(first, 'sealed-old'), { code: 'DUPLICATE_CARD' });
    assert.equal(store.manageCards().find(card => card.id === created.id).bound, 0);
    assert.equal(store.deleteCard(created.id, second), true);
    assert.equal(store.manageCards().length, 1);
    assert.throws(() => store.createCard(second, 'sealed-old'), { code: 'DUPLICATE_CARD' });
    assert.equal(store.db.prepare('SELECT card FROM cards WHERE id=?').get(legacy.id).card,
      createHash('sha256').update(legacy.card).digest('hex'));
  } finally { store.db.close(); }
});

test('distinguishes hash-only rows and reissues a single legacy activation', () => {
  const store = openStore(':memory:');
  try {
    const missing = store.issue();
    const other = store.issue();
    const time = Math.floor(Date.now() / 1000);
    const active = store.authorize('activate', missing.card, 'device-a', 'old-activation', time);
    assert.ok(active.token);
    const select = (id) => store.manageCards().find(card => card.id === id);
    const row = select(missing.id);
    assert.match(row.reference, /^[a-f0-9]{10}$/);
    assert.notEqual(row.reference, select(other.id).reference);
    assert.equal(store.replaceCard(missing.id, null, first, 'sealed-first', row.reference), true);
    assert.equal(select(missing.id).secret, 'sealed-first');
    assert.equal(select(missing.id).bound, 0);
    assert.equal(store.replaceCard(missing.id, null, second, 'sealed-second', row.reference), false);
    assert.equal(store.authorize('check', active.token, 'device-a', 'old-check', time).error, 'invalid');
    assert.equal(store.authorize('activate', missing.card, 'device-a', 'old-retry', time).error, 'invalid');
    assert.ok(store.authorize('activate', first, 'device-b', 'new-card', time).token);
    assert.equal(store.authorize('activate', first, 'device-a', 'other-device', time).error, 'bound');
    assert.equal(select(other.id).secret, null);
  } finally { store.db.close(); }
});
