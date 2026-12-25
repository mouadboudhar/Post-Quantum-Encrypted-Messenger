import { describe, expect, it } from 'vitest';
import { initiateHandshake, respondToHandshake } from '../src/protocol/handshake.ts';
import { generateIdentity } from '../src/protocol/identity.ts';
import { createBundle, generatePrekeys } from '../src/protocol/prekeys.ts';
import {
  DuplicateMessageError,
  MAX_SKIP,
  MAX_STORED_KEYS,
  ratchetDecrypt,
  ratchetEncrypt,
  startAsInitiator,
  startAsResponder,
  type RatchetMessage,
  type RatchetState,
} from '../src/protocol/ratchet.ts';

const encode = (text: string) => new TextEncoder().encode(text);
const send = (state: RatchetState, text: string) => ratchetEncrypt(state, encode(text));
const read = (state: RatchetState, message: RatchetMessage) =>
  new TextDecoder().decode(ratchetDecrypt(state, message));

function conversation() {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const prekeys = generatePrekeys(1);
  const bundle = createBundle(bob, prekeys, 1);
  const started = initiateHandshake(alice, bundle);
  return {
    alice: startAsInitiator(started, bundle.signedPrekey.publicKey),
    bob: startAsResponder(respondToHandshake(bob, prekeys, started.message), prekeys.signedPrekey),
  };
}

describe('Double Ratchet', () => {
  it('carries a conversation in both directions', () => {
    const { alice, bob } = conversation();
    for (let round = 0; round < 5; round++) {
      expect(read(bob, send(alice, `question ${round}`))).toBe(`question ${round}`);
      expect(read(bob, send(alice, `and ${round}`))).toBe(`and ${round}`);
      expect(read(alice, send(bob, `answer ${round}`))).toBe(`answer ${round}`);
    }
  });

  it('encrypts the same text differently every time', () => {
    const { alice } = conversation();
    expect(send(alice, 'hello').ciphertext).not.toEqual(send(alice, 'hello').ciphertext);
  });

  it('does not let Bob send before he has received', () => {
    expect(() => send(conversation().bob, 'hi')).toThrow('Cannot send before receiving');
  });

  it('reads late, lost and reordered messages, across ratchet turns', () => {
    const { alice, bob } = conversation();
    const [a0, a1, a2] = [send(alice, 'a0'), send(alice, 'a1'), send(alice, 'a2')];
    expect(read(bob, a1)).toBe('a1');
    expect(read(alice, send(bob, 'b0'))).toBe('b0');
    const a3 = send(alice, 'a3'); // Sent with a new ratchet key.
    const a4 = send(alice, 'a4');
    expect(read(bob, a4)).toBe('a4');
    expect(read(bob, a2)).toBe('a2');
    expect(read(bob, a0)).toBe('a0');
    expect(read(bob, a3)).toBe('a3');
    expect(bob.skipped.size).toBe(0);
  });

  it('survives a long random conversation with reordering', () => {
    // Fixed seed, so a failure can be reproduced.
    let seed = 12345;
    const random = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
    const { alice, bob } = conversation();
    const toBob: [string, RatchetMessage][] = [];
    const toAlice: [string, RatchetMessage][] = [];
    expect(read(bob, send(alice, 'start'))).toBe('start');

    let delivered = 0;
    const deliver = (queue: [string, RatchetMessage][], state: RatchetState) => {
      if (!queue.length) return;
      const [[text, message]] = queue.splice(random(queue.length), 1) as [[string, RatchetMessage]];
      expect(read(state, message)).toBe(text);
      delivered++;
    };
    for (let i = 0; i < 400; i++) {
      const action = random(4);
      if (action === 0) toBob.push([`a${i}`, send(alice, `a${i}`)]);
      else if (action === 1) toAlice.push([`b${i}`, send(bob, `b${i}`)]);
      else if (action === 2) deliver(toBob, bob);
      else deliver(toAlice, alice);
    }
    while (toBob.length) deliver(toBob, bob);
    while (toAlice.length) deliver(toAlice, alice);
    expect(delivered).toBeGreaterThan(150);
  });
});

describe('attacks on messages', () => {
  it('rejects every kind of tampering and keeps the conversation working', () => {
    const { alice, bob } = conversation();
    const message = send(alice, 'pay 10');
    const flipped = Uint8Array.from(message.ciphertext);
    flipped[0]! ^= 1;
    const otherKey = send(conversation().alice, 'x').ratchetKey;

    const changes: Partial<RatchetMessage>[] = [
      { ciphertext: flipped },
      { ciphertext: message.ciphertext.slice(1) },
      { ratchetKey: otherKey },
      { ratchetKey: new Uint8Array(32) },
      { count: 1 },
      { count: -1 },
      { count: 1.5 },
      { previousCount: 1 },
    ];
    for (const change of changes) {
      const before = structuredClone(bob);
      expect(() => ratchetDecrypt(bob, { ...message, ...change }), JSON.stringify(change)).toThrow();
      expect(bob).toEqual(before);
    }
    expect(read(bob, message)).toBe('pay 10');
  });

  it('rejects replays from the current chain, an old chain and skipped keys', () => {
    const { alice, bob } = conversation();
    const skipped = send(alice, 'skipped');
    const first = send(alice, 'first');
    read(bob, first);
    expect(() => read(bob, first)).toThrow(DuplicateMessageError);
    read(bob, skipped);
    expect(() => read(bob, skipped)).toThrow();
    read(alice, send(bob, 'reply'));
    read(bob, send(alice, 'new chain'));
    expect(() => read(bob, first)).toThrow();
  });

  it('rejects a message from another conversation', () => {
    expect(() => read(conversation().bob, send(conversation().alice, 'hi'))).toThrow();
  });

  it('limits the work and memory that skipped messages can cost', () => {
    const { alice, bob } = conversation();
    const message = send(alice, 'hi');
    read(bob, message);
    expect(() => ratchetDecrypt(bob, { ...message, count: 0xffffffff })).toThrow('Too many skipped');

    for (let batch = 0; batch < 3; batch++) {
      for (let i = 0; i < MAX_SKIP; i++) send(alice, 'lost');
      expect(read(bob, send(alice, 'kept'))).toBe('kept');
    }
    expect(bob.skipped.size).toBe(MAX_STORED_KEYS);
  });
});
