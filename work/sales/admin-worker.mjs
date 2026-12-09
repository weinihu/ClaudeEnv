import { createInterface } from 'node:readline';
import { openStore, createServer } from './license.mjs';

const store = openStore(process.argv[2]);
let server;

async function stop() {
  if (!server) return;
  const active = server;
  await new Promise((resolve, reject) => {
    active.close((error) => error ? reject(error) : resolve());
    active.closeAllConnections();
  });
  server = undefined;
}

async function run({ action, id, note, port, card, oldCard, secret, reference }) {
  switch (action) {
    case 'list': return { cards: store.manageCards() };
    case 'issue': return store.issue(note);
    case 'create': return store.createCard(card, secret);
    case 'recover': return { changed: store.recover(card, secret, id) };
    case 'replace': return { changed: store.replaceCard(id, oldCard, card, secret, reference) };
    case 'delete': return { changed: store.deleteCard(id, card, reference) };
    case 'revoke': return { changed: store.revoke(id, card, reference) };
    case 'start': {
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid port');
      if (server) return { port: server.address().port };
      const candidate = createServer(store);
      await new Promise((resolve, reject) => {
        candidate.once('error', reject);
        candidate.listen(port, '127.0.0.1', resolve);
      });
      server = candidate;
      return { port: server.address().port };
    }
    case 'stop': await stop(); return {};
    default: throw new Error('Unknown operation');
  }
}

try {
  for await (const line of createInterface({ input: process.stdin })) {
    try {
      const jsonLine = line.charCodeAt(0) === 0xfeff ? line.slice(1) : line;
      const result = await run(JSON.parse(jsonLine));
      process.stdout.write(JSON.stringify({ ok: true, ...result }) + '\n');
    } catch (error) {
      const reply = { ok: false, code: error.code ?? 'FAILED' };
      if (process.env.CLAUDEENV_ADMIN_DIAGNOSTICS === '1') reply.message = error.message;
      process.stdout.write(JSON.stringify(reply) + '\n');
    }
  }
} finally {
  await stop();
  store.db.close();
}
