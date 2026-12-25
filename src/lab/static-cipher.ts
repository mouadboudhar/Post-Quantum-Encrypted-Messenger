/**
 * INSECURE ON PURPOSE. Used only by the attack lab for comparison.
 *
 * Encrypts a whole conversation with one key, as a simple design would. Each
 * message is still encrypted correctly, but one stolen key opens all of them.
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import type { SessionCipher } from '../client/account.ts';
import { concatBytes, label } from '../protocol/bytes.ts';
import type { HandshakeResult } from '../protocol/handshake.ts';
import type { RatchetState } from '../protocol/ratchet.ts';

const NONCE_BYTES = 24;

function start(handshake: HandshakeResult): RatchetState {
  const unused = new Uint8Array(32);
  return {
    associatedData: handshake.transcriptHash,
    rootKey: hkdf(sha256, handshake.sharedKey, unused, label('lab/static-key'), 32),
    dhSelf: { publicKey: unused, secretKey: unused },
    dhRemote: null,
    sendChain: null,
    receiveChain: null,
    sent: 0,
    received: 0,
    previousSent: 0,
    skipped: new Map(),
  };
}

export const staticCipher: SessionCipher = {
  startAsInitiator: start,
  startAsResponder: start,
  encrypt(state, plaintext) {
    const nonce = randomBytes(NONCE_BYTES);
    const encrypted = xchacha20poly1305(state.rootKey, nonce, state.associatedData).encrypt(plaintext);
    return {
      ratchetKey: state.dhSelf.publicKey,
      previousCount: 0,
      count: state.sent++,
      ciphertext: concatBytes(nonce, encrypted),
    };
  },
  decrypt(state, { ciphertext }) {
    const nonce = ciphertext.subarray(0, NONCE_BYTES);
    return xchacha20poly1305(state.rootKey, nonce, state.associatedData).decrypt(
      ciphertext.subarray(NONCE_BYTES),
    );
  },
};
