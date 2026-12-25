/** Start the messenger: `npm start`. */
import { mkdirSync } from 'node:fs';
import { createMessengerServer } from './server.ts';
import { Store } from './store.ts';

const port = Number(process.env.PORT ?? 3000);
// Only this computer can connect unless HOST is set.
const host = process.env.HOST ?? '127.0.0.1';

mkdirSync('data', { recursive: true });
const server = createMessengerServer({ store: new Store('data/server.sqlite'), webRoot: 'dist' });
server.http.listen(port, host, () => {
  console.log(`Messenger running at http://${host === '127.0.0.1' ? 'localhost' : host}:${port}`);
});
