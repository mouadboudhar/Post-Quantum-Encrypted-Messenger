/**
 * Login to the server. The user signs a random challenge, so there is no
 * password to steal and an old login can't be replayed.
 */
import { ed25519 } from '@noble/curves/ed25519.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { concatBytes, label, requireLength } from './bytes.ts';
import type { Identity } from './identity.ts';

export const NONCE_BYTES = 32;

function loginMessage(nonce: Uint8Array, username: string): Uint8Array {
  requireLength(nonce, NONCE_BYTES, 'login challenge');
  return concatBytes(label('sign/login'), nonce, utf8ToBytes(username));
}

export function signLogin(identity: Identity, nonce: Uint8Array, username: string): Uint8Array {
  return ed25519.sign(loginMessage(nonce, username), identity.signing.secretKey);
}

export function verifyLogin(
  signingKey: Uint8Array,
  signature: Uint8Array,
  nonce: Uint8Array,
  username: string,
): boolean {
  requireLength(signingKey, 32, 'signing key');
  requireLength(signature, 64, 'login signature');
  return ed25519.verify(signature, loginMessage(nonce, username), signingKey, { zip215: false });
}
