import { openStore, createServer } from './license.mjs';

const [command, database, ...args] = process.argv.slice(2);
const commands = ['serve', 'issue', 'list', 'revoke'];
if (!database || !commands.includes(command)) {
  console.error('node manage.mjs serve|issue|list|revoke DATABASE [PORT|NOTE|CARD_ID]');
  process.exit(2);
}
const store = openStore(database);
if (command === 'serve') {
  const port = Number(args[0] ?? 9356);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid port');
  const server = createServer(store);
  server.listen(port, '127.0.0.1', () => console.log(`License API listening at http://127.0.0.1:${port}`));
  for (const signal of ['SIGINT', 'SIGTERM'])
    process.on(signal, () => server.close(() => store.db.close()));
} else {
  if (command === 'issue') {
    const { id, card } = store.issue(args.join(' '));
    console.log(`ID: ${id}\nCARD: ${card}`);
  } else if (command === 'list') {
    console.table(store.list().map(({ id, note, created, bound, revoked }) => ({
      id, note, created: new Date(created * 1000).toISOString(),
      state: revoked ? 'revoked' : bound ? 'bound' : 'unused',
    })));
  } else if (!args[0] || !store[command](args[0])) {
    console.error('Card not found or current state does not allow this operation.');
    process.exitCode = 1;
  } else console.log(`${command}: ${args[0]}`);
  store.db.close();
}
