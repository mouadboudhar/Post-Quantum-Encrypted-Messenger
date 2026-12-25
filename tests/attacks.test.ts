/** The attacks shown in the lab, run through a real compromised server. */
import { afterEach, describe, expect, it } from 'vitest';
import { doubleRatchet, type SessionCipher } from '../src/client/account.ts';
import type { Messenger } from '../src/client/messenger.ts';
import { Attacker } from '../src/lab/attacker.ts';
import { staticCipher } from '../src/lab/static-cipher.ts';
import type { MessengerServer } from '../src/server/server.ts';
import { Store } from '../src/server/store.ts';
import { join, startServer, texts, until } from './helpers.ts';

const cleanup: (() => unknown)[] = [];
afterEach(async () => {
  for (const task of cleanup.splice(0).reverse()) await task();
});

async function lab(cipher: SessionCipher = doubleRatchet, impersonate = false) {
  const store = new Store(':memory:');
  let server: MessengerServer;
  const attacker = new Attacker(
    {
      takeBundle: (name) => store.takeBundle(name),
      deliver: (from, to, envelope) => void server.deliver(from, to, envelope),
    },
    cipher,
    impersonate,
  );
  const started = await startServer({ store, interceptor: attacker });
  server = started.server;
  const rejected: string[] = [];
  const onRejected = (_from: string, reason: string) => void rejected.push(reason);
  const alice = await join(started.url, 'alice', { cipher, onRejected });
  const bob = await join(started.url, 'bob', { cipher, onRejected });
  cleanup.push(() => server.close(), () => alice.close(), () => bob.close());

  /** Send a message, wait until it arrives, and return what the attacker read. */
  const say = async (from: Messenger, to: Messenger, text: string) => {
    const name = from.account.state.username;
    const before = texts(to, name, 'them').length;
    await from.send(to.account.state.username, text);
    await until(() => texts(to, name, 'them').length > before, text);
    expect(texts(to, name, 'them').at(-1)).toBe(text);
    return attacker.snapshot().messages.at(-1)!.text;
  };
  const stealFromAlice = () =>
    attacker.stealKeys(
      'alice',
      'bob',
      structuredClone(alice.account.state.contacts.get('bob')!.sessions),
    );
  return { alice, bob, attacker, rejected, say, stealFromAlice };
}

describe('stealing keys', () => {
  it('Double Ratchet: past messages stay secret and the conversation heals', async () => {
    const { alice, bob, attacker, say, stealFromAlice } = await lab();
    expect(await say(alice, bob, 'past 1')).toBeNull();
    expect(await say(bob, alice, 'past 2')).toBeNull();
    expect(await say(alice, bob, 'past 3')).toBeNull();

    stealFromAlice();
    expect(attacker.snapshot().theft).toMatchObject({ pastTotal: 3, pastRead: 0 });

    // The stolen keys work until Alice uses a new ratchet key.
    expect(await say(alice, bob, 'exposed 1')).toBe('exposed 1');
    expect(await say(bob, alice, 'exposed 2')).toBe('exposed 2');
    // From here on, the attacker is locked out.
    expect(await say(alice, bob, 'healed 1')).toBeNull();
    expect(await say(bob, alice, 'healed 2')).toBeNull();
    expect(await say(alice, bob, 'healed 3')).toBeNull();
    expect(attacker.snapshot().theft).toMatchObject({ newRead: 2, newUnreadable: 3 });
  });

  it('single key: everything is exposed, past and future', async () => {
    const { alice, bob, attacker, say, stealFromAlice } = await lab(staticCipher);
    expect(await say(alice, bob, 'past 1')).toBeNull();
    expect(await say(bob, alice, 'past 2')).toBeNull();

    stealFromAlice();
    expect(attacker.snapshot().messages.map(({ text }) => text)).toEqual(['past 1', 'past 2']);
    for (let i = 0; i < 3; i++) {
      expect(await say(alice, bob, `new a${i}`)).toBe(`new a${i}`);
      expect(await say(bob, alice, `new b${i}`)).toBe(`new b${i}`);
    }
  });
});

describe('interfering with messages', () => {
  it('a modified message is rejected and the conversation continues', async () => {
    const { alice, bob, attacker, rejected, say } = await lab();
    await say(alice, bob, 'hello');
    attacker.modifyNextMessage();
    await alice.send('bob', 'pay 10');
    await until(() => rejected.length === 1);
    expect(texts(bob, 'alice', 'them')).toEqual(['hello']);
    expect(texts(bob, 'alice', 'notice')).toHaveLength(1);
    await say(alice, bob, 'still works');
  });

  it('a replayed message is rejected, but a single-key design accepts it', async () => {
    const secure = await lab();
    await secure.say(secure.alice, secure.bob, 'pay 10');
    secure.attacker.replayLast();
    await until(() => secure.rejected.length === 1);
    expect(secure.rejected).toEqual(['Message was already received']);
    expect(texts(secure.bob, 'alice')).toEqual(['pay 10']);

    const weak = await lab(staticCipher);
    await weak.say(weak.alice, weak.bob, 'pay 10');
    weak.attacker.replayLast();
    await until(() => texts(weak.bob, 'alice').length === 2);
    expect(texts(weak.bob, 'alice')).toEqual(['pay 10', 'pay 10']);
  });
});

describe('impersonation by the server', () => {
  it('reads everything, but the safety numbers no longer match', async () => {
    const { alice, bob, say } = await lab(doubleRatchet, true);
    expect(await say(alice, bob, 'secret 1')).toBe('secret 1');
    expect(await say(bob, alice, 'secret 2')).toBe('secret 2');
    expect(await say(alice, bob, 'secret 3')).toBe('secret 3');
    expect(alice.account.safetyNumber('bob')).not.toBe(bob.account.safetyNumber('alice'));
  });

  it('without impersonation, the safety numbers match', async () => {
    const { alice, bob, say } = await lab();
    expect(await say(alice, bob, 'secret')).toBeNull();
    expect(alice.account.safetyNumber('bob')).toBe(bob.account.safetyNumber('alice'));
  });
});
