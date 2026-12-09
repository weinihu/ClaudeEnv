import {spawn, spawnSync} from 'node:child_process';
import {createInterface} from 'node:readline';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

const folder = fileURLToPath(new URL('.', import.meta.url));
const database = join(folder, 'activation-' + randomUUID() + '.sqlite');
const child = spawn(process.execPath, [join(folder, 'admin-worker.mjs'), database], {
  stdio: ['pipe', 'pipe', 'inherit'],
});
const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
const closed = new Promise(resolve => child.on('close', resolve));

async function call(action, args = {}) {
  child.stdin.write(JSON.stringify({action, ...args}) + '\n');
  const reply = JSON.parse((await lines.next()).value);
  if (!reply.ok) throw new Error(reply.code);
  return reply;
}

try {
  await call('start', {port: Number(process.argv[2] ?? 9356)});
  const issued = await call('issue', {note: 'Client activation UI integration'});
  const client = spawn(join(folder, process.argv[3] ?? 'client-activation-tests.exe'),
    [join(folder, 'policy.json'), 'activate-ui', folder], {stdio: ['pipe', 'pipe', 'pipe']});
  const output = {stdout: '', stderr: ''};
  client.stdout.setEncoding('utf8').on('data', chunk => { output.stdout += chunk; process.stdout.write(chunk); });
  client.stderr.setEncoding('utf8').on('data', chunk => { output.stderr += chunk; process.stderr.write(chunk); });
  client.stdin.write(issued.card + '\r\n');
  const exit = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      client.kill();
      reject(new Error('Client activation UI timed out'));
    }, 40000);
    client.once('error', error => { clearTimeout(timer); reject(error); });
    client.once('close', (code, signal) => { clearTimeout(timer); resolve({code, signal}); });
  });

  try {
    let activated = false;
    const activationDeadline = Date.now() + 25000;
    while (!activated && Date.now() < activationDeadline) {
      const card = (await call('list')).cards.find(row => row.id === issued.id);
      activated = card?.bound === 1 && Number.isInteger(card.activated);
      if (!activated) await delay(200);
    }
    if (!activated) throw new Error('The UI did not activate the server-issued card');
  } catch (error) {
    client.kill();
    await exit.catch(() => {});
    throw error;
  }

  client.stdin.end();
  const result = await exit;
  if (result.code !== 0) throw new Error('Client activation UI failed with exit code ' + result.code);
  const card = (await call('list')).cards.find(row => row.id === issued.id);
  if (card?.bound !== 1) throw new Error('Server did not bind the card');
  if (!Number.isInteger(card.activated)) throw new Error('First activation was not recorded');
  if (!output.stdout.includes('Fixture client ID: ' + card.clientId)) throw new Error('Displayed client ID does not match the database');
  if (card.proxies.map(proxy => proxy.endpoint).join(',') !==
      'http://203.0.113.18:8080,socks5://203.0.113.17:1080') throw new Error('Proxy history did not match sanitized endpoints');
  await call('revoke', {id: issued.id});
  await call('stop');
  console.log('A server-generated card activated the client and was bound in SQLite.');
} finally {
  child.stdin.end();
  await closed;
}
