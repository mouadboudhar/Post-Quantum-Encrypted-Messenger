/**
 * Double Ratchet, following Signal's specification.
 *
 * Two mechanisms change the keys:
 * - The chain ratchet hashes the chain key forward for every message. Hashing
 *   can't be reversed, so a stolen key doesn't reveal earlier messages.
 * - The DH ratchet mixes in a fresh X25519 secret whenever the conversation
 *   changes direction, so an attacker who stole the keys is locked out again.
 */
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { concatBytes, label, requireLength, u32 } from './bytes.ts';
import type { HandshakeResult } from './handshake.ts';
import type { KeyPair } from './identity.ts';

/** Most messages that one chain may skip. Limits the work a fake header causes. */
export const MAX_SKIP = 1000;
/** Most keys kept for messages that haven't arrived yet. */
export const MAX_STORED_KEYS = 2000;

export interface RatchetState {
  /** Transcript hash of the handshake, authenticated with every message. */
  associatedData: Uint8Array;
  rootKey: Uint8Array;
  dhSelf: KeyPair;
  dhRemote: Uint8Array | null;
  sendChain: Uint8Array | null;
  receiveChain: Uint8Array | null;
  /** Messages sent and received in the current chains. */
  sent: number;
  received: number;
  /** Messages sent in the previous sending chain. */
  previousSent: number;
  /** Keys of messages that were skipped, by ratchet key and position. */
  skipped: Map<string, Uint8Array>;
}

export interface RatchetMessage {
  /** Sender's current X25519 ratchet key. */
  ratchetKey: Uint8Array;
  /** Length of the sender's previous chain. */
  previousCount: number;
  /** Position of this message in the current chain. */
  count: number;
  ciphertext: Uint8Array;
}

/** Thrown when a message's key was already used and deleted. */
export class DuplicateMessageError extends Error {
  override name = 'DuplicateMessageError';
  constructor() {
    super('Message was already received');
  }
}

/** Mix a new DH secret into the root key, which also starts a new chain. */
function advanceRoot(rootKey: Uint8Array, dhSecret: Uint8Array) {
  const output = hkdf(sha256, dhSecret, rootKey, label('ratchet-root'), 64);
  return { rootKey: output.slice(0, 32), chainKey: output.slice(32) };
}

/** Get one message key and the next chain key. */
function advanceChain(chainKey: Uint8Array) {
  return {
    messageKey: hmac(sha256, chainKey, Uint8Array.of(1)),
    chainKey: hmac(sha256, chainKey, Uint8Array.of(2)),
  };
}

function cipher(messageKey: Uint8Array, state: RatchetState, header: Omit<RatchetMessage, 'ciphertext'>) {
  // Each message key is used once, so a nonce derived from it never repeats.
  const output = hkdf(sha256, messageKey, new Uint8Array(32), label('message-key'), 44);
  const authenticated = concatBytes(
    label('message'),
    state.associatedData,
    header.ratchetKey,
    u32(header.previousCount),
    u32(header.count),
  );
  return chacha20poly1305(output.subarray(0, 32), output.subarray(32), authenticated);
}

/** Alice knows Bob's signed prekey, so she can start sending immediately. */
export function startAsInitiator(handshake: HandshakeResult, bobSignedPrekey: Uint8Array): RatchetState {
  const dhSelf = x25519.keygen();
  const dhSecret = x25519.getSharedSecret(dhSelf.secretKey, bobSignedPrekey);
  const { rootKey, chainKey } = advanceRoot(handshake.sharedKey, dhSecret);
  return {
    associatedData: handshake.transcriptHash,
    rootKey,
    dhSelf,
    dhRemote: Uint8Array.from(bobSignedPrekey),
    sendChain: chainKey,
    receiveChain: null,
    sent: 0,
    received: 0,
    previousSent: 0,
    skipped: new Map(),
  };
}

/** Bob's first ratchet key is his signed prekey. He can send once he has received. */
export function startAsResponder(handshake: HandshakeResult, signedPrekey: KeyPair): RatchetState {
  return {
    associatedData: handshake.transcriptHash,
    rootKey: handshake.sharedKey,
    dhSelf: {
      publicKey: Uint8Array.from(signedPrekey.publicKey),
      secretKey: Uint8Array.from(signedPrekey.secretKey),
    },
    dhRemote: null,
    sendChain: null,
    receiveChain: null,
    sent: 0,
    received: 0,
    previousSent: 0,
    skipped: new Map(),
  };
}

export function ratchetEncrypt(state: RatchetState, plaintext: Uint8Array): RatchetMessage {
  if (!state.sendChain) throw new Error('Cannot send before receiving a first message');
  const { messageKey, chainKey } = advanceChain(state.sendChain);
  const header = {
    ratchetKey: state.dhSelf.publicKey,
    previousCount: state.previousSent,
    count: state.sent,
  };
  const ciphertext = cipher(messageKey, state, header).encrypt(plaintext);
  state.sendChain = chainKey;
  state.sent += 1;
  return { ...header, ciphertext };
}

/** Decrypt a message. If it is not genuine, throw and leave the state unchanged. */
export function ratchetDecrypt(state: RatchetState, message: RatchetMessage): Uint8Array {
  requireLength(message.ratchetKey, 32, 'ratchet key');
  const { count, previousCount } = message;
  u32(count); // Both throw unless they are valid counters.
  u32(previousCount);

  // Work on a copy, so that a fake message can't damage the conversation.
  // Key arrays are never modified in place, so sharing them is safe.
  const next: RatchetState = { ...state, skipped: new Map(state.skipped) };

  const skippedId = keyId(message.ratchetKey, count);
  let messageKey = next.skipped.get(skippedId);
  if (messageKey) {
    next.skipped.delete(skippedId);
  } else {
    if (!next.dhRemote || !sameBytes(next.dhRemote, message.ratchetKey)) {
      storeSkippedKeys(next, previousCount);
      turnDhRatchet(next, message.ratchetKey);
    }
    if (count < next.received) throw new DuplicateMessageError();
    storeSkippedKeys(next, count);
    const step = advanceChain(next.receiveChain!);
    messageKey = step.messageKey;
    next.receiveChain = step.chainKey;
    next.received += 1;
  }

  const plaintext = cipher(messageKey, state, message).decrypt(message.ciphertext);
  Object.assign(state, next);
  return plaintext;
}

/** The other side sent a new ratchet key: replace both chains and our own key. */
function turnDhRatchet(state: RatchetState, remoteKey: Uint8Array): void {
  const receiving = advanceRoot(
    state.rootKey,
    x25519.getSharedSecret(state.dhSelf.secretKey, remoteKey),
  );
  const dhSelf = x25519.keygen();
  const sending = advanceRoot(
    receiving.rootKey,
    x25519.getSharedSecret(dhSelf.secretKey, remoteKey),
  );
  state.dhRemote = Uint8Array.from(remoteKey);
  state.dhSelf = dhSelf;
  state.rootKey = sending.rootKey;
  state.receiveChain = receiving.chainKey;
  state.sendChain = sending.chainKey;
  state.previousSent = state.sent;
  state.sent = 0;
  state.received = 0;
}

/** Keep the keys of messages that are still on their way, up to `until`. */
function storeSkippedKeys(state: RatchetState, until: number): void {
  if (!state.receiveChain || !state.dhRemote) return;
  if (until - state.received > MAX_SKIP) throw new Error('Too many skipped messages');
  while (state.received < until) {
    const { messageKey, chainKey } = advanceChain(state.receiveChain);
    state.skipped.set(keyId(state.dhRemote, state.received), messageKey);
    state.receiveChain = chainKey;
    state.received += 1;
  }
  // Forget the oldest keys first.
  for (const id of state.skipped.keys()) {
    if (state.skipped.size <= MAX_STORED_KEYS) break;
    state.skipped.delete(id);
  }
}

const keyId = (ratchetKey: Uint8Array, count: number) => `${bytesToHex(ratchetKey)}:${count}`;

/** For public values only: this is not a constant-time comparison. */
export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
