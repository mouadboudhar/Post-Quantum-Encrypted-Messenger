import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { concatBytes, label, requireLength, u32 } from './bytes.ts';
import { publicIdentity, type Identity, type KeyPair, type PublicIdentity } from './identity.ts';

export const X25519_KEY_BYTES = 32;
export const KEM_PUBLIC_KEY_BYTES = 1184;

/**
 * Prekeys are published in advance so that someone can start a conversation
 * while their owner is offline.
 */
export interface PrekeyPair extends KeyPair {
  id: number;
}

/** Secret half of the prekeys, kept on the owner's device. */
export interface PrekeyStore {
  /** X25519 prekey, reused until it is rotated. */
  signedPrekey: PrekeyPair;
  /** ML-KEM-768 prekey, reused until it is rotated. */
  kemPrekey: PrekeyPair;
  /** X25519 prekeys that are each used once and then deleted. */
  oneTimePrekeys: Map<number, PrekeyPair>;
  /** Ids are never reused, even after a prekey is deleted. */
  nextOneTimeId: number;
}

export interface SignedPublicPrekey {
  id: number;
  publicKey: Uint8Array;
  signature: Uint8Array;
}

/** What the server gives to someone who wants to contact this user. */
export interface PrekeyBundle {
  identity: PublicIdentity;
  /** Proves that the owner of the signing key also chose the DH identity key. */
  identitySignature: Uint8Array;
  signedPrekey: SignedPublicPrekey;
  kemPrekey: SignedPublicPrekey;
  /** Missing when the server has run out of them. */
  oneTimePrekey?: { id: number; publicKey: Uint8Array };
}

export function generatePrekeys(oneTimeCount = 10): PrekeyStore {
  const store: PrekeyStore = {
    signedPrekey: { id: 1, ...x25519.keygen() },
    kemPrekey: { id: 1, ...ml_kem768.keygen() },
    oneTimePrekeys: new Map(),
    nextOneTimeId: 1,
  };
  addOneTimePrekeys(store, oneTimeCount);
  return store;
}

/** Add one-time prekeys to the store and return the new ones. */
export function addOneTimePrekeys(store: PrekeyStore, count: number): PrekeyPair[] {
  const added = Array.from({ length: count }, () => ({
    id: store.nextOneTimeId++,
    ...x25519.keygen(),
  }));
  for (const prekey of added) store.oneTimePrekeys.set(prekey.id, prekey);
  return added;
}

// The label states the key type, so an X25519 key can't be passed off as an
// ML-KEM key or the reverse.
const identityMessage = (dhKey: Uint8Array) => concatBytes(label('sign/identity-dh'), dhKey);
const signedPrekeyMessage = (id: number, key: Uint8Array) =>
  concatBytes(label('sign/x25519-prekey'), u32(id), key);
const kemPrekeyMessage = (id: number, key: Uint8Array) =>
  concatBytes(label('sign/ml-kem-768-prekey'), u32(id), key);

/** Sign the user's DH identity key, tying it to their signing key. */
export function signIdentity(identity: Identity): Uint8Array {
  return ed25519.sign(identityMessage(identity.dh.publicKey), identity.signing.secretKey);
}

function requireSignature(
  signature: Uint8Array,
  message: Uint8Array,
  signingKey: Uint8Array,
  name: string,
): void {
  requireLength(signature, 64, `${name} signature`);
  if (!ed25519.verify(signature, message, signingKey, { zip215: false })) {
    throw new Error(`Invalid ${name} signature`);
  }
}

/** Throw unless the signing key vouches for the DH identity key. */
export function verifyIdentity(identity: PublicIdentity, signature: Uint8Array): void {
  requireLength(identity.signingKey, 32, 'identity signing key');
  requireLength(identity.dhKey, X25519_KEY_BYTES, 'identity DH key');
  requireSignature(signature, identityMessage(identity.dhKey), identity.signingKey, 'identity');
}

export function createBundle(
  identity: Identity,
  prekeys: PrekeyStore,
  oneTimePrekeyId?: number,
): PrekeyBundle {
  const { signedPrekey, kemPrekey } = prekeys;
  const sign = (message: Uint8Array) => ed25519.sign(message, identity.signing.secretKey);

  const bundle: PrekeyBundle = {
    identity: publicIdentity(identity),
    identitySignature: signIdentity(identity),
    signedPrekey: {
      id: signedPrekey.id,
      publicKey: signedPrekey.publicKey,
      signature: sign(signedPrekeyMessage(signedPrekey.id, signedPrekey.publicKey)),
    },
    kemPrekey: {
      id: kemPrekey.id,
      publicKey: kemPrekey.publicKey,
      signature: sign(kemPrekeyMessage(kemPrekey.id, kemPrekey.publicKey)),
    },
  };

  if (oneTimePrekeyId !== undefined) {
    const oneTime = prekeys.oneTimePrekeys.get(oneTimePrekeyId);
    if (!oneTime) throw new Error(`Unknown one-time prekey: ${oneTimePrekeyId}`);
    bundle.oneTimePrekey = { id: oneTime.id, publicKey: oneTime.publicKey };
  }
  return bundle;
}

/**
 * Throw unless every signature in the bundle is valid.
 *
 * This proves that the keys belong together, not who owns them: a malicious
 * server can still send a complete bundle of its own. Only comparing safety
 * numbers detects that.
 */
export function verifyBundle(bundle: PrekeyBundle): void {
  const { identity, signedPrekey, kemPrekey, oneTimePrekey } = bundle;
  requireLength(signedPrekey.publicKey, X25519_KEY_BYTES, 'signed prekey');
  requireLength(kemPrekey.publicKey, KEM_PUBLIC_KEY_BYTES, 'ML-KEM prekey');
  if (oneTimePrekey) requireLength(oneTimePrekey.publicKey, X25519_KEY_BYTES, 'one-time prekey');

  verifyIdentity(identity, bundle.identitySignature);
  requireSignature(
    signedPrekey.signature,
    signedPrekeyMessage(signedPrekey.id, signedPrekey.publicKey),
    identity.signingKey,
    'signed prekey',
  );
  requireSignature(
    kemPrekey.signature,
    kemPrekeyMessage(kemPrekey.id, kemPrekey.publicKey),
    identity.signingKey,
    'ML-KEM prekey',
  );
}
