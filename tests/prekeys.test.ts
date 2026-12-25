import { describe, expect, it } from 'vitest';
import { generateIdentity, publicIdentity, safetyNumber } from '../src/protocol/identity.js';
import { createBundle, generatePrekeys, verifyBundle } from '../src/protocol/prekeys.js';

/** Return a copy with one bit changed. */
function flipBit(bytes: Uint8Array, index = 0): Uint8Array {
  const copy = Uint8Array.from(bytes);
  copy[index]! ^= 1;
  return copy;
}

describe('prekey bundle', () => {
  const bob = generateIdentity();
  const prekeys = generatePrekeys(2);
  const bundle = createBundle(bob, prekeys, 1);
  const mallory = generateIdentity();
  const malloryBundle = createBundle(mallory, generatePrekeys(1), 1);

  it('accepts a genuine bundle, with or without a one-time prekey', () => {
    expect(() => verifyBundle(bundle)).not.toThrow();
    expect(() => verifyBundle(createBundle(bob, prekeys))).not.toThrow();
  });

  it('rejects any signed key replaced by an attacker', () => {
    const swappedDh = {
      ...bundle,
      identity: { ...bundle.identity, dhKey: mallory.dh.publicKey },
    };
    expect(() => verifyBundle(swappedDh)).toThrow('Invalid identity signature');

    expect(() => verifyBundle({ ...bundle, signedPrekey: malloryBundle.signedPrekey })).toThrow(
      'Invalid signed prekey signature',
    );
    expect(() => verifyBundle({ ...bundle, kemPrekey: malloryBundle.kemPrekey })).toThrow(
      'Invalid ML-KEM prekey signature',
    );
  });

  it('rejects a changed key, id or signature', () => {
    const { kemPrekey, signedPrekey } = bundle;
    const kem = (change: Partial<typeof kemPrekey>) => ({
      ...bundle,
      kemPrekey: { ...kemPrekey, ...change },
    });
    expect(() => verifyBundle(kem({ publicKey: flipBit(kemPrekey.publicKey, 500) }))).toThrow();
    expect(() => verifyBundle(kem({ id: kemPrekey.id + 1 }))).toThrow();
    expect(() => verifyBundle(kem({ signature: flipBit(kemPrekey.signature) }))).toThrow();
    // A signature made for one key type is not valid for the other.
    expect(() => verifyBundle(kem({ signature: signedPrekey.signature }))).toThrow();
  });

  it('rejects keys of the wrong length', () => {
    const short = { ...bundle.kemPrekey, publicKey: bundle.kemPrekey.publicKey.slice(1) };
    expect(() => verifyBundle({ ...bundle, kemPrekey: short })).toThrow('Invalid ML-KEM prekey');
  });
});

describe('safety number', () => {
  const alice = publicIdentity(generateIdentity());
  const bob = publicIdentity(generateIdentity());
  const mallory = publicIdentity(generateIdentity());

  it('is the same 60 digits for both users', () => {
    expect(safetyNumber(alice, bob)).toBe(safetyNumber(bob, alice));
    expect(safetyNumber(alice, bob)).toMatch(/^(\d{5} ){11}\d{5}$/);
  });

  it('changes when either identity key is replaced', () => {
    const genuine = safetyNumber(alice, bob);
    expect(safetyNumber(alice, { ...bob, dhKey: mallory.dhKey })).not.toBe(genuine);
    expect(safetyNumber(alice, { ...bob, signingKey: mallory.signingKey })).not.toBe(genuine);
  });
});
