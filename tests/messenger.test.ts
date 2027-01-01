import { afterEach, describe, expect, it } from 'vitest';
import { Account, createAccount, IdentityChangedError, pad, unpad } from '../src/client/account.ts';
import type { Messenger } from '../src/client/messenger.ts';
import { Vault, type VaultContent, type VaultStorage } from '../src/client/vault.ts';
import { decodeJson, encodeJson } from '../src/shared/json.ts';
import type { MessengerServer } from '../src/server/server.ts';
import { join, startServer, texts, until } from './helpers.ts';

const cleanup: (() => unknown)[] = [];
afterEach(async () => {
  for (const task of cleanup.splice(0).reverse()) await task();
});

async function server() {
  const started = await startServer();
  cleanup.push(() => (started.server as MessengerServer).close());
  return started;
}

async function user(url: string, name: string, options = {}): Promise<Messenger> {
  const messenger = await join(url, name, options);
  cleanup.push(() => messenger.close());
  return messenger;
}

function memoryStorage(): VaultStorage & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => void data.set(key, value),
    removeItem: (key) => void data.delete(key),
  };
}

describe('chatting through the server', () => {
  it('delivers messages both ways and shows both users the same safety number', async () => {
    const { url, store } = await server();
    const alice = await user(url, 'alice');
    const bob = await user(url, 'bob');
    await alice.send('bob', 'Salut Bob 👋');
    await until(() => texts(bob, 'alice').length === 1);
    await bob.send('alice', 'Salut Alice');
    await until(() => texts(alice, 'bob').length === 2);

    expect(texts(bob, 'alice')).toEqual(['Salut Bob 👋', 'Salut Alice']);
    expect(texts(alice, 'bob')).toEqual(['Salut Bob 👋', 'Salut Alice']);
    expect(alice.account.safetyNumber('bob')).toBe(bob.account.safetyNumber('alice'));
    await until(() => !store.waitingMessages('bob').length && !store.waitingMessages('alice').length);
  });

  it('delivers messages sent while the recipient was offline', async () => {
    const { url } = await server();
    const alice = await user(url, 'alice');
    let bob = await user(url, 'bob');
    bob.close();
    await until(() => bob.status === 'offline');
    for (const text of ['one', 'two', 'three']) await alice.send('bob', text);

    bob = await user(url, 'bob', { account: bob.account });
    await until(() => texts(bob, 'alice').length === 3);
    expect(texts(bob, 'alice')).toEqual(['one', 'two', 'three']);
  });

  it('works when both users write first at the same time', async () => {
    const { url } = await server();
    const alice = await user(url, 'alice');
    const bob = await user(url, 'bob');
    await Promise.all([alice.send('bob', 'a1'), bob.send('alice', 'b1')]);
    await until(() => texts(alice, 'bob').length === 2 && texts(bob, 'alice').length === 2);
    for (let i = 0; i < 3; i++) {
      await Promise.all([alice.send('bob', `a${i}`), bob.send('alice', `b${i}`)]);
    }
    await until(() => texts(alice, 'bob').length === 8 && texts(bob, 'alice').length === 8);
    expect([...texts(alice, 'bob', 'notice'), ...texts(bob, 'alice', 'notice')]).toEqual([]);
  });

  it('sends unconfirmed messages again after reconnecting, without duplicates', async () => {
    const { url } = await server();
    const bob = await user(url, 'bob');
    let alice = await user(url, 'alice');
    await alice.send('bob', 'first');
    await until(() => texts(bob, 'alice').length === 1);
    alice.close();
    await until(() => alice.status === 'offline');
    await alice.send('bob', 'written offline');
    expect(alice.outbox).toHaveLength(1);

    const outbox = [...alice.outbox, ...alice.outbox]; // As if a confirmation was lost.
    alice = await user(url, 'alice', { account: alice.account, outbox });
    await until(() => alice.outbox.length === 0);
    await alice.send('bob', 'last');
    await until(() => texts(bob, 'alice').includes('last'));
    expect(texts(bob, 'alice')).toEqual(['first', 'written offline', 'last']);
  });

  it('keeps working once all one-time prekeys are used, and publishes more', async () => {
    const { url, store } = await server();
    const bob = await user(url, 'bob');
    await until(() => store.countOneTimePrekeys('bob') === 10);
    while (store.takeBundle('bob')!.oneTimePrekey);
    const alice = await user(url, 'alice');
    await alice.send('bob', 'hi');
    await until(() => texts(bob, 'alice').length === 1);

    bob.close();
    await until(() => bob.status === 'offline');
    await user(url, 'bob', { account: bob.account });
    await until(() => store.countOneTimePrekeys('bob') === 10);
  });

  it('publishes new prekeys when the old ones have expired', async () => {
    const { url, store } = await server();
    const bob = await user(url, 'bob');
    await until(() => store.hasBundle('bob'));
    bob.close();
    await until(() => bob.status === 'offline');
    bob.account.state.prekeys.createdAt = 0;
    await user(url, 'bob', { account: bob.account });
    await until(() => store.takeBundle('bob')!.signedPrekey.id === 2);
    const alice = await user(url, 'alice');
    await alice.send('bob', 'hi');
    await until(() => texts(bob, 'alice').length === 1);
  });

  it('reports unknown users', async () => {
    const { url } = await server();
    const alice = await user(url, 'alice');
    await expect(alice.send('nobody', 'hi')).rejects.toThrow('No user is called nobody');
  });
});

describe('what the server can and cannot do', () => {
  it('never receives readable text or secret keys', async () => {
    const { url, store } = await server();
    const alice = await user(url, 'alice');
    const bob = await user(url, 'bob');
    bob.close();
    await until(() => bob.status === 'offline');
    await alice.send('bob', 'the secret plan');
    await until(() => store.waitingMessages('bob').length === 1);

    const seen = encodeJson([store.waitingMessages('bob'), store.takeBundle('bob')]);
    expect(seen).not.toContain('secret plan');
    expect(seen).not.toContain(btoa('the secret plan').slice(0, 16));
    const { identity, prekeys } = bob.account.state;
    for (const pair of [identity.dh, identity.signing, prekeys.signedPrekey, prekeys.kemPrekey]) {
      expect(seen).not.toContain(encodeJson(pair.secretKey));
      expect(seen).toContain(encodeJson(pair.publicKey)); // The search itself works.
    }
  });

  it('refuses a username that belongs to another key', async () => {
    const { url } = await server();
    await user(url, 'alice');
    const thief = await user(url, 'alice');
    expect(thief.status).toBe('refused');
    expect(thief.refusal).toBe('This username is already taken');
  });

  it('refuses requests before login, forged logins and foreign websites', async () => {
    const { url } = await server();
    const reply = (send: string, headers?: Record<string, string>) =>
      new Promise<string>((done) => {
        const socket = new WebSocket(url, headers ? ({ headers } as never) : undefined);
        socket.onerror = () => done('blocked');
        socket.onmessage = ({ data }) => {
          const message = decodeJson(data) as { type: string; reason: string };
          if (message.type === 'challenge') socket.send(send);
          else done(message.reason ?? message.type);
        };
      });
    const alice = createAccount('alice');
    const forged = {
      type: 'login',
      username: 'alice',
      signingKey: alice.identity.signing.publicKey,
      signature: new Uint8Array(64),
    };
    expect(await reply(encodeJson({ type: 'getBundle', username: 'bob' }))).toBe('Log in first');
    expect(await reply(encodeJson(forged))).toBe('Login failed');
    expect(await reply('not json')).toBe('Invalid request');
    expect(await reply('', { Origin: 'https://evil.example' })).toBe('blocked');
  });

  it('is caught if it changes the keys of a known contact', async () => {
    const alice = new Account(createAccount('alice'));
    const bob = new Account(createAccount('bob'));
    const fake = new Account(createAccount('bob'));
    alice.startSession('bob', bob.publication().bundle);
    alice.state.contacts.get('bob')!.verified = true;
    expect(() => alice.startSession('bob', fake.publication().bundle)).toThrow(IdentityChangedError);

    // The same applies to a fake "Bob" who writes first.
    fake.startSession('alice', alice.publication().bundle);
    const envelope = fake.encrypt('alice', 'it is me, Bob');
    expect(() => alice.decrypt('bob', envelope)).toThrow(IdentityChangedError);

    alice.acceptNewIdentity('bob');
    expect(alice.state.contacts.get('bob')!.verified).toBe(false);
    expect(alice.decrypt('bob', envelope)).toBe('it is me, Bob');
  });
});

describe('local storage', () => {
  it('prevents a replaced window from overwriting the active window’s vault', async () => {
    const { url } = await server();
    const storage = memoryStorage();
    const bob = await user(url, 'bob');
    const openWindow = (vault: Vault, content: VaultContent) => {
      vault.save(content);
      return user(url, 'alice', {
        account: new Account(content.account),
        outbox: content.outbox,
        save: () => vault.save(content),
      });
    };

    const first = await openWindow(Vault.create(storage, 'alice', 'correct horse'), {
      account: createAccount('alice'),
      outbox: [],
    });
    await first.send('bob', 'before');
    await until(() => first.outbox.length === 0 && texts(bob, 'alice').length === 1);

    const { vault, content } = Vault.open(storage, 'alice', 'correct horse');
    const second = await openWindow(vault, content);
    await until(() => first.status === 'refused');
    await second.send('bob', 'after');
    await until(() => second.outbox.length === 0 && texts(bob, 'alice').length === 2);

    const saved = new Map(storage.data);
    await expect(first.send('bob', 'stale')).rejects.toThrow('another window');
    await expect(first.openConversation('bob')).rejects.toThrow('another window');
    expect(() => first.connect()).toThrow('another window');
    expect(() => first.setVerified('bob', true)).toThrow('another window');
    expect(() => first.acceptNewIdentity('bob')).toThrow('another window');
    expect(first.outbox).toHaveLength(0);
    expect(texts(first, 'bob')).toEqual(['before']);
    expect(storage.data).toEqual(saved);
    expect(Vault.open(storage, 'alice', 'correct horse').content).toEqual(content);
    expect(texts(bob, 'alice')).toEqual(['before', 'after']);
  });

  it('rejects stale vault writes even when an offline window missed the refusal', () => {
    const storage = memoryStorage();
    const first = Vault.create(storage, 'alice', 'correct horse');
    const original = { account: createAccount('alice'), outbox: [] };
    first.save(original);
    const { vault, content } = Vault.open(storage, 'alice', 'correct horse');
    vault.save(content); // Unlocking in another window reseals even unchanged content.

    const saved = new Map(storage.data);
    expect(vault.isCurrent()).toBe(true);
    expect(first.isCurrent()).toBe(false);
    expect(() => first.save(original)).toThrow('another window');
    expect(storage.data).toEqual(saved);
  });

  it('restores the account, and needs the right password', () => {
    const storage = memoryStorage();
    const alice = new Account(createAccount('alice'));
    const bob = new Account(createAccount('bob'));
    alice.startSession('bob', bob.publication().bundle);
    bob.decrypt('alice', alice.encrypt('bob', 'before'));
    Vault.create(storage, 'alice', 'correct horse').save({ account: alice.state, outbox: [] });

    expect([...storage.data.values()].join()).not.toContain('identity');
    expect(() => Vault.open(storage, 'alice', 'wrong')).toThrow('Wrong password');
    const { content } = Vault.open(storage, 'alice', 'correct horse');
    expect(content.account).toEqual(alice.state);
    const restored = new Account(content.account);
    expect(bob.decrypt('alice', restored.encrypt('bob', 'after'))).toBe('after');
  });
});

describe('padding', () => {
  it('hides the exact length and always reverses', () => {
    for (const length of [0, 1, 158, 159, 160, 161, 1000]) {
      const bytes = new Uint8Array(length).fill(0x80);
      expect(pad(bytes).length % 160).toBe(0);
      expect(unpad(pad(bytes))).toEqual(bytes);
    }
    expect(pad(new Uint8Array(3)).length).toBe(pad(new Uint8Array(90)).length);
  });
});
