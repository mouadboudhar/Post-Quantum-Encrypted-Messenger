/** A deliberately compromised server. Keeps everything in memory. */
import type { WebSocket } from 'ws';
import { doubleRatchet, type Session } from '../client/account.ts';
import type { PrekeyBundle } from '../protocol/prekeys.ts';
import { createMessengerServer, type MessengerServer } from '../server/server.ts';
import { Store } from '../server/store.ts';
import { decodeJson, encodeJson } from '../shared/json.ts';
import type { Envelope } from '../shared/wire.ts';
import { Attacker, type AttackerSnapshot } from './attacker.ts';
import { staticCipher } from './static-cipher.ts';

export type LabCommand =
  | { type: 'reset'; ratchet: boolean; impersonate: boolean }
  | { type: 'steal'; owner: string; contact: string; sessions: Session[] }
  | { type: 'modifyNext' }
  | { type: 'replay' };

export type LabMessage =
  | { type: 'ready' }
  | { type: 'state'; snapshot: AttackerSnapshot }
  | { type: 'closed' };

export function createLabServer(webRoot?: string): MessengerServer {
  const store = new Store(':memory:');
  let page: WebSocket | null = null;
  const send = (message: LabMessage) => page?.send(encodeJson(message));
  const showState = () => send({ type: 'state', snapshot: attacker.snapshot() });

  const access = {
    takeBundle: (username: string) => store.takeBundle(username),
    deliver: (from: string, to: string, envelope: Envelope) =>
      void server.deliver(from, to, envelope),
  };
  let attacker = new Attacker(access, doubleRatchet);

  const server = createMessengerServer({
    store,
    webRoot,
    indexPage: 'lab.html',
    interceptor: {
      bundle: (owner: string, requester: string): PrekeyBundle | null =>
        attacker.bundle(owner, requester),
      envelope(from, to, envelope) {
        const envelopes = attacker.envelope(from, to, envelope);
        showState();
        return envelopes;
      },
    },
    labConnection(socket) {
      if (page) {
        send({ type: 'closed' });
        page.close();
      }
      page = socket;
      socket.on('close', () => {
        if (page === socket) page = null;
      });
      socket.on('message', (data) => {
        try {
          run(decodeJson(String(data)) as LabCommand);
        } catch (error) {
          console.error('Invalid lab command', error);
        }
      });
    },
  });

  function run(command: LabCommand): void {
    switch (command.type) {
      case 'reset':
        server.disconnectAll();
        store.clear();
        attacker = new Attacker(
          access,
          command.ratchet ? doubleRatchet : staticCipher,
          command.impersonate,
        );
        send({ type: 'ready' });
        break;
      case 'steal':
        attacker.stealKeys(command.owner, command.contact, command.sessions);
        break;
      case 'modifyNext':
        attacker.modifyNextMessage();
        break;
      case 'replay':
        attacker.replayLast();
        break;
    }
    showState();
  }

  return server;
}
