import type { AddressInfo } from 'node:net';
import { Account, createAccount, type ChatMessage, type SessionCipher } from '../src/client/account.ts';
import { Messenger, type MessengerOptions } from '../src/client/messenger.ts';
import { createMessengerServer, type ServerOptions } from '../src/server/server.ts';
import { Store } from '../src/server/store.ts';

/** Start a real server on a free port, with a database in memory. */
export async function startServer(options: Partial<ServerOptions> = {}) {
  const store = options.store ?? new Store(':memory:');
  const server = createMessengerServer({ ...options, store });
  await new Promise<void>((done) => server.http.listen(0, '127.0.0.1', done));
  const { port } = server.http.address() as AddressInfo;
  return { server, store, url: `ws://127.0.0.1:${port}/ws`, port };
}

export async function until(condition: () => boolean, what = 'condition'): Promise<void> {
  const deadline = Date.now() + 5000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((done) => setTimeout(done, 5));
  }
}

export async function join(
  url: string,
  username: string,
  options: Partial<MessengerOptions> & { cipher?: SessionCipher } = {},
): Promise<Messenger> {
  const { cipher, ...rest } = options;
  const account = options.account ?? new Account(createAccount(username), cipher);
  const messenger = new Messenger({ ...rest, account, url });
  messenger.connect();
  await until(() => messenger.status === 'online' || messenger.status === 'refused', 'login');
  return messenger;
}

export function texts(messenger: Messenger, contact: string, from?: ChatMessage['from']): string[] {
  const messages = messenger.account.state.contacts.get(contact)?.messages ?? [];
  return messages.filter((item) => !from || item.from === from).map((item) => item.text);
}
