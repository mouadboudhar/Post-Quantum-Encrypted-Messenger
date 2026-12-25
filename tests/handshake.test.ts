import { createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import {
  consumeOneTimePrekey,
  initiateHandshake,
  respondToHandshake,
  type HandshakeMessage,
} from '../src/protocol/handshake.ts';
import { generateIdentity, publicIdentity, safetyNumber } from '../src/protocol/identity.ts';
import {
  createBundle,
  generatePrekeys,
  ROTATION_PERIOD_MS,
  rotatePrekeys,
  signIdentity,
} from '../src/protocol/prekeys.ts';

/** Return a copy with one bit changed. */
function flipBit(bytes: Uint8Array, index = 0): Uint8Array {
  const copy = Uint8Array.from(bytes);
  copy[index]! ^= 1;
  return copy;
}

function setup(oneTimePrekeyId?: number) {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const prekeys = generatePrekeys(2);
  const bundle = createBundle(bob, prekeys, oneTimePrekeyId);
  return { alice, bob, prekeys, bundle, started: initiateHandshake(alice, bundle) };
}

// X25519 and HKDF from Node (OpenSSL), independent of the library the app uses.
function opensslX25519(secretKey: Uint8Array, publicKey: Uint8Array): Buffer {
  const der = (prefix: string, key: Uint8Array) => Buffer.concat([Buffer.from(prefix, 'hex'), key]);
  return diffieHellman({
    privateKey: createPrivateKey({
      key: der('302e020100300506032b656e04220420', secretKey),
      format: 'der',
      type: 'pkcs8',
    }),
    publicKey: createPublicKey({
      key: der('302a300506032b656e032100', publicKey),
      format: 'der',
      type: 'spki',
    }),
  });
}

/** Recompute the key from the protocol description, as an attacker would. */
function recomputeKey(dh: Uint8Array[], kemSecret: Uint8Array, transcriptHash: Uint8Array) {
  const info = Buffer.concat([Buffer.from('PQEM-v1/handshake-key\0'), transcriptHash]);
  const input = Buffer.concat([...dh, kemSecret]);
  return new Uint8Array(hkdfSync('sha256', input, new Uint8Array(32), info, 32));
}

describe('handshake', () => {
  it('gives Alice and Bob the same key with a one-time prekey', () => {
    const { bob, prekeys, started } = setup(1);
    const received = respondToHandshake(bob, prekeys, started.message);
    expect(received.sharedKey).toEqual(started.sharedKey);
    expect(received.transcriptHash).toEqual(started.transcriptHash);
    expect(started.sharedKey).toHaveLength(32);
  });

  it('still works when one-time prekeys have run out', () => {
    const { bob, prekeys, started } = setup();
    expect(started.message.oneTimePrekeyId).toBeUndefined();
    expect(respondToHandshake(bob, prekeys, started.message).sharedKey).toEqual(started.sharedKey);
  });

  it('gives a new key every time', () => {
    const { alice, bundle, started } = setup(1);
    expect(initiateHandshake(alice, bundle).sharedKey).not.toEqual(started.sharedKey);
  });
});

describe('prekey rotation', () => {
  it('replaces the reusable prekeys only when they are old enough', () => {
    const prekeys = generatePrekeys(0, 0);
    expect(rotatePrekeys(prekeys, ROTATION_PERIOD_MS - 1)).toBe(false);
    expect(prekeys.signedPrekey.id).toBe(1);
    expect(rotatePrekeys(prekeys, ROTATION_PERIOD_MS)).toBe(true);
    expect(prekeys).toMatchObject({ signedPrekey: { id: 2 }, kemPrekey: { id: 2 } });
  });

  it('accepts a late message for one period, then deletes the keys that open it', () => {
    const { bob, prekeys, started } = setup(1);
    const old = [prekeys.signedPrekey.secretKey, prekeys.kemPrekey.secretKey];
    const start = prekeys.createdAt;
    rotatePrekeys(prekeys, start + ROTATION_PERIOD_MS);
    expect(respondToHandshake(bob, prekeys, started.message).sharedKey).toEqual(started.sharedKey);

    rotatePrekeys(prekeys, start + 2 * ROTATION_PERIOD_MS);
    expect(() => respondToHandshake(bob, prekeys, started.message)).toThrow('expired prekeys');
    for (const key of old) expect(key.every((byte) => byte === 0)).toBe(true);
  });
});

describe('attacks on the handshake', () => {
  it('stays secret unless both X25519 and ML-KEM are broken', () => {
    const { alice, bob, prekeys, started } = setup(1);
    const { message, sharedKey, transcriptHash } = started;

    // The attacker has broken X25519, so knows all of Bob's X25519 secrets.
    const spk = prekeys.signedPrekey.secretKey;
    const dh = [
      opensslX25519(spk, alice.dh.publicKey),
      opensslX25519(bob.dh.secretKey, message.ephemeralKey),
      opensslX25519(spk, message.ephemeralKey),
      opensslX25519(prekeys.oneTimePrekeys.get(1)!.secretKey, message.ephemeralKey),
    ];
    const kemSecret = ml_kem768.decapsulate(message.kemCiphertext, prekeys.kemPrekey.secretKey);
    const unknown32 = new Uint8Array(32);
    const unknownDh = dh.map(() => unknown32);

    expect(recomputeKey(dh, unknown32, transcriptHash)).not.toEqual(sharedKey);
    expect(recomputeKey(unknownDh, kemSecret, transcriptHash)).not.toEqual(sharedKey);
    // With both, the key is recovered. This shows the calculation above is the
    // real one, and that only the missing secret stopped the attacker.
    expect(recomputeKey(dh, kemSecret, transcriptHash)).toEqual(sharedKey);
  });

  it('refuses to start from a bundle with a forged prekey', () => {
    const { alice, bundle } = setup();
    const forged = createBundle(generateIdentity(), generatePrekeys(0));
    expect(() => initiateHandshake(alice, { ...bundle, kemPrekey: forged.kemPrekey })).toThrow(
      'Invalid ML-KEM prekey signature',
    );
  });

  it('never agrees on a key when the message was changed', () => {
    const { bob, prekeys, started } = setup(1);
    const { message, sharedKey } = started;
    const mallory = generateIdentity();

    const differentKey: Record<string, Partial<HandshakeMessage>> = {
      'ephemeral key': { ephemeralKey: mallory.dh.publicKey },
      'ML-KEM ciphertext': { kemCiphertext: flipBit(message.kemCiphertext) },
      'sender identity': {
        identity: publicIdentity(mallory),
        identitySignature: signIdentity(mallory),
      },
      'one-time prekey id': { oneTimePrekeyId: 2 },
      'one-time prekey removed': { oneTimePrekeyId: undefined },
    };
    for (const [name, change] of Object.entries(differentKey)) {
      const result = respondToHandshake(bob, prekeys, { ...message, ...change });
      expect(result.sharedKey, name).not.toEqual(sharedKey);
    }

    const rejected: Record<string, Partial<HandshakeMessage>> = {
      'stolen DH identity key': {
        identity: { signingKey: mallory.signing.publicKey, dhKey: message.identity.dhKey },
      },
      'low-order ephemeral key': { ephemeralKey: new Uint8Array(32) },
      'short ciphertext': { kemCiphertext: message.kemCiphertext.slice(1) },
      'unknown signed prekey': { signedPrekeyId: 99 },
      'unknown ML-KEM prekey': { kemPrekeyId: 99 },
    };
    for (const [name, change] of Object.entries(rejected)) {
      expect(() => respondToHandshake(bob, prekeys, { ...message, ...change }), name).toThrow();
    }
  });

  it('rejects a replayed handshake once its one-time prekey is used', () => {
    const { bob, prekeys, started } = setup(1);
    respondToHandshake(bob, prekeys, started.message);
    consumeOneTimePrekey(prekeys, started.message);
    expect(() => respondToHandshake(bob, prekeys, started.message)).toThrow('already used');
  });

  it('is only detected by the safety number when the server replaces every key', () => {
    const { alice, bob } = setup();
    const mallory = generateIdentity();
    const malloryPrekeys = generatePrekeys(0);

    // Alice asks for Bob's bundle and the server sends its own, validly signed.
    const attacked = initiateHandshake(alice, createBundle(mallory, malloryPrekeys));
    const stolen = respondToHandshake(mallory, malloryPrekeys, attacked.message);
    expect(stolen.sharedKey).toEqual(attacked.sharedKey);

    const aliceSees = safetyNumber(publicIdentity(alice), publicIdentity(mallory));
    const bobSees = safetyNumber(publicIdentity(bob), publicIdentity(alice));
    expect(aliceSees).not.toBe(bobSees);
  });
});
