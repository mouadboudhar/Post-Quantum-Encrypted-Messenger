import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { concatBytes, label, requireLength } from './bytes.ts';

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/** The long-term public keys that represent a user. */
export interface PublicIdentity {
  /** Ed25519 key that signs the user's other keys. */
  signingKey: Uint8Array;
  /** X25519 key used in the key exchange. */
  dhKey: Uint8Array;
}

/** A user's long-term key pairs. The secret keys never leave the device. */
export interface Identity {
  signing: KeyPair;
  dh: KeyPair;
}

export function generateIdentity(): Identity {
  return { signing: ed25519.keygen(), dh: x25519.keygen() };
}

export function publicIdentity(identity: Identity): PublicIdentity {
  return { signingKey: identity.signing.publicKey, dhKey: identity.dh.publicKey };
}

export function encodeIdentity(identity: PublicIdentity): Uint8Array {
  requireLength(identity.signingKey, 32, 'identity signing key');
  requireLength(identity.dhKey, 32, 'identity DH key');
  return concatBytes(identity.signingKey, identity.dhKey);
}

const FINGERPRINT_ROUNDS = 5200;

/** 30 digits that summarise one user's identity keys. */
function fingerprint(identity: PublicIdentity): string {
  const keys = encodeIdentity(identity);
  let hash = sha512(concatBytes(label('fingerprint'), keys));
  // Repeating the hash makes it costlier to search for keys whose
  // fingerprint looks similar to someone else's.
  for (let i = 1; i < FINGERPRINT_ROUNDS; i++) hash = sha512(concatBytes(hash, keys));

  let digits = '';
  for (let group = 0; group < 6; group++) {
    let value = 0;
    for (const byte of hash.subarray(group * 5, group * 5 + 5)) value = value * 256 + byte;
    digits += String(value % 100_000).padStart(5, '0');
  }
  return digits;
}

/**
 * The 60-digit number both users compare in person or by phone. It is the only
 * check that detects a server handing out its own identity keys.
 */
export function safetyNumber(a: PublicIdentity, b: PublicIdentity): string {
  // Sorting gives both users the same number.
  const digits = [fingerprint(a), fingerprint(b)].sort().join('');
  return digits.match(/.{5}/g)!.join(' ');
}
