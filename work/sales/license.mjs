import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer as httpServer } from 'node:http';
import { isIP } from 'node:net';
import { DatabaseSync } from 'node:sqlite';

const policy = JSON.parse(readFileSync(new URL('./policy.json', import.meta.url), 'utf8'));
const hash = (value) => createHash('sha256').update(value).digest('hex');
const random = () => randomBytes(24).toString('hex').toUpperCase();
const now = () => Math.floor(Date.now() / 1000);
const windowSeconds = 300;
const alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const cardFormat = /^(?:[2-9A-HJ-NP-Z]{16}|NS-[A-F0-9]{48})$/;
const clientId = device => device?.slice(0, 32).toUpperCase() ?? null;

export function openStore(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS cards (
      id TEXT PRIMARY KEY, card TEXT NOT NULL UNIQUE, note TEXT NOT NULL,
      created INTEGER NOT NULL, device TEXT, token TEXT UNIQUE, revoked INTEGER
    );
    CREATE TABLE IF NOT EXISTS requests (
      device TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL,
      PRIMARY KEY (device, nonce)
    );
    CREATE INDEX IF NOT EXISTS request_expiry ON requests(expires);
    CREATE TABLE IF NOT EXISTS card_secrets (id TEXT PRIMARY KEY, secret TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS retired_cards (card TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS card_activations (id TEXT PRIMARY KEY, activated INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS card_proxies (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, endpoint TEXT NOT NULL, seen INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS card_proxy_history ON card_proxies(id, seq DESC);
    CREATE TRIGGER IF NOT EXISTS lock_card_device BEFORE UPDATE OF device ON cards
    WHEN OLD.card = NEW.card AND OLD.device IS NOT NULL AND NEW.device IS NOT OLD.device
    BEGIN
      SELECT RAISE(ABORT, 'CARD_DEVICE_LOCKED');
    END;
  `);
  const issue = db.prepare('INSERT INTO cards (id, card, note, created) VALUES (?,?,?,?)');
  const revoke = db.prepare('UPDATE cards SET revoked=? WHERE id=? AND revoked IS NULL');
  const list = db.prepare('SELECT id, note, created, device IS NOT NULL AS bound, revoked FROM cards ORDER BY created DESC');
  const findCard = db.prepare('SELECT id, device, revoked FROM cards WHERE card=?');
  const findToken = db.prepare('SELECT id, device, revoked FROM cards WHERE token=?');
  const bind = db.prepare('UPDATE cards SET device=?, token=? WHERE id=?');
  const expire = db.prepare('DELETE FROM requests WHERE expires < ?');
  const remember = db.prepare('INSERT OR IGNORE INTO requests VALUES (?,?,?)');
  const retired = db.prepare('SELECT 1 FROM retired_cards WHERE card=?');
  const retire = db.prepare('INSERT INTO retired_cards VALUES (?)');
  const saveSecret = db.prepare('INSERT OR REPLACE INTO card_secrets VALUES (?,?)');
  const removeSecret = db.prepare('DELETE FROM card_secrets WHERE id=?');
  const replace = db.prepare('UPDATE cards SET card=?, device=NULL, token=NULL WHERE id=? AND card=? AND revoked IS NULL');
  const findById = db.prepare('SELECT card, revoked FROM cards WHERE id=?');
  const remove = db.prepare('DELETE FROM cards WHERE id=? AND card=?');
  const selectedDigest = (id, value, reference) => {
    const current = findById.get(id);
    if (!current) return null;
    return (value == null ? current.card.slice(-10) === reference : current.card === validate(value)) ? current.card : null;
  };
  const manage = db.prepare(`SELECT cards.id, cards.created, device IS NOT NULL AS bound, revoked, secret, substr(card, -10) AS reference
    , upper(substr(device, 1, 32)) AS clientId, activated
    FROM cards LEFT JOIN card_secrets USING (id) LEFT JOIN card_activations USING (id)
    ORDER BY created DESC, cards.rowid DESC`);
  const saveActivation = db.prepare('INSERT OR IGNORE INTO card_activations VALUES (?,?)');
  const removeActivation = db.prepare('DELETE FROM card_activations WHERE id=?');
  const removeProxies = db.prepare('DELETE FROM card_proxies WHERE id=?');
  const addProxy = db.prepare('INSERT INTO card_proxies(id, endpoint, seen) VALUES (?,?,?)');
  const lastProxy = db.prepare('SELECT endpoint FROM card_proxies WHERE id=? ORDER BY seq DESC LIMIT 1');
  const proxyRows = db.prepare('SELECT endpoint, seen FROM card_proxies WHERE id=? ORDER BY seq DESC');
  const transaction = (action) => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = action();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  };
  const validate = (value) => {
    if (typeof value !== 'string' || !cardFormat.test(value))
      throw Object.assign(new Error('Invalid card'), { code: 'CARD_FORMAT' });
    return hash(value);
  };
  const available = (digest) => {
    if (findCard.get(digest) || retired.get(digest))
      throw Object.assign(new Error('Card already used'), { code: 'DUPLICATE_CARD' });
  };
  const create = (card, note, secret) => transaction(() => {
    const digest = validate(card);
    available(digest);
    const id = randomBytes(8).toString('hex');
    issue.run(id, digest, note, now());
    if (secret != null) saveSecret.run(id, secret);
    return { id, card };
  });
  return {
    db,
    issue: (note = '') => create(Array.from(randomBytes(16), byte => alphabet[byte & 31]).join(''), String(note).slice(0, 160), null),
    createCard: (card, secret) => create(card, '', secret),
    manageCards: () => manage.all().map(row => ({ ...row, proxies: proxyRows.all(row.id) })),
    recover: (card, secret, id) => transaction(() => {
      const match = findCard.get(validate(card));
      if (!match || (id !== undefined && match.id !== id)) return false;
      saveSecret.run(match.id, secret);
      return true;
    }),
    replaceCard: (id, oldCard, newCard, secret, reference) => transaction(() => {
      const current = findById.get(id);
      if (!current || current.revoked != null) return false;
      const oldDigest = selectedDigest(id, oldCard, reference);
      if (!oldDigest) return false;
      const newDigest = validate(newCard);
      available(newDigest);
      if (!replace.run(newDigest, id, oldDigest).changes) return false;
      retire.run(oldDigest);
      saveSecret.run(id, secret);
      removeActivation.run(id);
      removeProxies.run(id);
      return true;
    }),
    deleteCard: (id, card, reference) => transaction(() => {
      const digest = selectedDigest(id, card, reference);
      if (!digest) return false;
      if (!remove.run(id, digest).changes) return false;
      retire.run(digest);
      removeSecret.run(id);
      removeActivation.run(id);
      removeProxies.run(id);
      return true;
    }),
    revoke: (id, value, reference) => transaction(() =>
      (value === undefined || selectedDigest(id, value, reference) !== null) && revoke.run(now(), id).changes === 1),
    list: () => list.all(),
    authorize: (action, credential, device, nonce, time, endpoint) => transaction(() => {
      const card = (action === 'activate' ? findCard : findToken).get(hash(credential));
      const wrongDevice = card && card.device && card.device !== device;
      if (card && wrongDevice && action === 'activate' && !card.revoked) return { error: 'bound' };
      if (!card || wrongDevice) return { error: 'invalid' };
      if (card.revoked) return { error: 'revoked' };
      expire.run(now());
      if (remember.run(device, nonce, time + windowSeconds).changes === 0) return { error: 'replayed' };
      if (action === 'check') return { policy, clientId: clientId(device) };
      if (action === 'proxy') {
        if (lastProxy.get(card.id)?.endpoint !== endpoint) addProxy.run(card.id, endpoint, now());
        return { saved: true };
      }
      const token = random();
      bind.run(device, hash(token), card.id);
      if (card.device == null) saveActivation.run(card.id, now());
      return { token, clientId: clientId(device) };
    }),
  };
}

function proxyEndpoint(proxy) {
  if (!proxy || !['http', 'socks5'].includes(proxy.scheme) || typeof proxy.host !== 'string' ||
      proxy.host.length > 253 || !Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) return null;
  const host = proxy.host;
  if (!isIP(host) && !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/i.test(host)) return null;
  if (Object.keys(proxy).some(key => !['scheme', 'host', 'port'].includes(key))) return null;
  return `${proxy.scheme}://${isIP(host) === 6 ? '[' + host.toLowerCase() + ']' : host.toLowerCase()}:${proxy.port}`;
}

function verifyProof(action, proof, store) {
  const { credential, n, e, time, nonce, signature } = proof ?? {};
  const credentialPattern = action === 'activate' ? cardFormat : /^[A-F0-9]{48}$/;
  const matches = (value, pattern) => typeof value === 'string' && pattern.test(value);
  if (!matches(credential, credentialPattern) || !matches(n, /^[\w-]{342}$/) || e !== 'AQAB' ||
      !matches(nonce, /^[\w-]{24}$/) || !matches(signature, /^[\w-]{342}$/) || !Number.isSafeInteger(time))
    return [400, { error: 'request' }];
  if (Math.abs(now() - time) > windowSeconds) return [400, { error: 'clock' }];
  const endpoint = action === 'proxy' ? proxyEndpoint(proof.proxy) : null;
  if (action === 'proxy' && !endpoint) return [400, { error: 'request' }];
  let key;
  try {
    key = createPublicKey({ key: { kty: 'RSA', n, e }, format: 'jwk' });
    const suffix = endpoint ? '\n' + hash(JSON.stringify([proof.proxy.scheme, proof.proxy.host, proof.proxy.port])) : '';
    const message = Buffer.from(`NS1\n${action}\n${time}\n${nonce}\n${hash(credential)}${suffix}`);
    if (key.asymmetricKeyDetails.modulusLength !== 2048 ||
        !verify('sha256', message, key, Buffer.from(signature, 'base64url')))
      return [403, { error: 'proof' }];
  } catch {
    return [400, { error: 'request' }];
  }
  const device = hash(key.export({ type: 'spki', format: 'der' }));
  const result = store.authorize(action, credential, device, nonce, time, endpoint);
  return [result.error ? 403 : 200, result];
}

export function createServer(store) {
  let bucketTime = now();
  let requests = 0;
  return httpServer({ requestTimeout: 10000, headersTimeout: 5000, maxHeaderSize: 4096 }, async (req, res) => {
    const send = (status, value) => {
      res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(value));
    };
    const action = req.url === '/v1/activate' ? 'activate' : req.url === '/v1/check' ? 'check' : req.url === '/v1/proxy' ? 'proxy' : null;
    if (req.method !== 'POST' || !action) return send(404, { error: 'route' });
    const time = now();
    if (time > bucketTime) { bucketTime = time; requests = 0; }
    if (++requests > 80) return send(429, { error: 'busy' });
    let body = '';
    req.setEncoding('utf8');
    try {
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 2048) return send(413, { error: 'request' });
      }
      let proof;
      try { proof = JSON.parse(body); } catch { return send(400, { error: 'request' }); }
      send(...verifyProof(action, proof, store));
    } catch (error) {
      console.error('License request failed:', error.code ?? error.name);
      if (!res.destroyed && !res.headersSent) send(500, { error: 'server' });
    }
  });
}
