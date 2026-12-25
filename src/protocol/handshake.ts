/**
 * Hybrid post-quantum key exchange, inspired by Signal's PQXDH.
 *
 * Alice combines up to four X25519 secrets with one ML-KEM-768 secret. An
 * attacker needs all of them, so breaking only X25519 (with a quantum computer)
 * or only ML-KEM (with a new attack) is not enough to recover the shared key.
 */
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { concatBytes, label, requireLength, u32 } from './bytes.ts';
import { encodeIdentity, publicIdentity, type Identity, type PublicIdentity } from './identity.ts';
import {
  signIdentity,
  verifyBundle,
  verifyIdentity,
  X25519_KEY_BYTES,
  type PrekeyBundle,
  type PrekeyStore,
  type ReusablePrekeys,
} from './prekeys.ts';

export const KEM_CIPHERTEXT_BYTES = 1088;

/** Sent by Alice with her first encrypted message. It contains no secrets. */
export interface HandshakeMessage {
  identity: PublicIdentity;
  identitySignature: Uint8Array;
  ephemeralKey: Uint8Array;
  kemCiphertext: Uint8Array;
  signedPrekeyId: number;
  kemPrekeyId: number;
  oneTimePrekeyId?: number;
}

export interface HandshakeResult {
  /** 32-byte secret that starts the Double Ratchet. */
  sharedKey: Uint8Array;
  /** Hash of every public value used. Authenticate it with each message. */
  transcriptHash: Uint8Array;
}

/** The public values that both sides must agree on. */
interface Transcript {
  initiator: PublicIdentity;
  responder: PublicIdentity;
  signedPrekey: { id: number; publicKey: Uint8Array };
  kemPrekey: { id: number; publicKey: Uint8Array };
  oneTimePrekey?: { id: number; publicKey: Uint8Array };
  ephemeralKey: Uint8Array;
  kemCiphertext: Uint8Array;
}

function hashTranscript(t: Transcript): Uint8Array {
  // Every field has a fixed length, so two different transcripts can't produce
  // the same bytes.
  return sha256(
    concatBytes(
      label('transcript'),
      encodeIdentity(t.initiator),
      encodeIdentity(t.responder),
      u32(t.signedPrekey.id),
      t.signedPrekey.publicKey,
      u32(t.kemPrekey.id),
      t.kemPrekey.publicKey,
      t.oneTimePrekey
        ? concatBytes(Uint8Array.of(1), u32(t.oneTimePrekey.id), t.oneTimePrekey.publicKey)
        : Uint8Array.of(0),
      t.ephemeralKey,
      t.kemCiphertext,
    ),
  );
}

/**
 * Mix the secrets into one key. Including the transcript means that changing
 * any public value, such as the ML-KEM key, gives an unrelated shared key.
 */
function deriveKey(
  dhSecrets: Uint8Array[],
  kemSecret: Uint8Array,
  transcript: Transcript,
): HandshakeResult {
  const transcriptHash = hashTranscript(transcript);
  const input = concatBytes(...dhSecrets, kemSecret);
  const info = concatBytes(label('handshake-key'), transcriptHash);
  const sharedKey = hkdf(sha256, input, new Uint8Array(32), info, 32);

  // Best effort only: JavaScript can't guarantee that no other copy remains.
  for (const secret of [...dhSecrets, kemSecret, input]) secret.fill(0);
  return { sharedKey, transcriptHash };
}

/** Alice's side: start a conversation from Bob's published bundle. */
export function initiateHandshake(
  alice: Identity,
  bundle: PrekeyBundle,
): HandshakeResult & { message: HandshakeMessage } {
  verifyBundle(bundle);
  const { identity: bob, signedPrekey, kemPrekey, oneTimePrekey } = bundle;

  const ephemeral = x25519.keygen();
  const dhSecrets = [
    // Alice's identity key: only Alice (or Bob) can compute this one.
    x25519.getSharedSecret(alice.dh.secretKey, signedPrekey.publicKey),
    // Bob's identity key: only Bob (or Alice) can compute this one.
    x25519.getSharedSecret(ephemeral.secretKey, bob.dhKey),
    // Short-lived keys: these protect past sessions if identity keys leak.
    x25519.getSharedSecret(ephemeral.secretKey, signedPrekey.publicKey),
  ];
  if (oneTimePrekey) {
    dhSecrets.push(x25519.getSharedSecret(ephemeral.secretKey, oneTimePrekey.publicKey));
  }
  ephemeral.secretKey.fill(0);
  const kem = ml_kem768.encapsulate(kemPrekey.publicKey);

  const result = deriveKey(dhSecrets, kem.sharedSecret, {
    initiator: publicIdentity(alice),
    responder: bob,
    signedPrekey,
    kemPrekey,
    oneTimePrekey,
    ephemeralKey: ephemeral.publicKey,
    kemCiphertext: kem.cipherText,
  });

  const message: HandshakeMessage = {
    identity: publicIdentity(alice),
    identitySignature: signIdentity(alice),
    ephemeralKey: ephemeral.publicKey,
    kemCiphertext: kem.cipherText,
    signedPrekeyId: signedPrekey.id,
    kemPrekeyId: kemPrekey.id,
  };
  if (oneTimePrekey) message.oneTimePrekeyId = oneTimePrekey.id;
  return { ...result, message };
}

/**
 * Bob's side: compute the same key from Alice's message.
 *
 * A tampered message usually gives a different key rather than an error, so the
 * handshake is confirmed only when the first encrypted message decrypts. The
 * caller must then call `consumeOneTimePrekey`. Deleting it any earlier would
 * let anyone use up Bob's prekeys with fake messages.
 */
export function respondToHandshake(
  bob: Identity,
  prekeys: PrekeyStore,
  message: HandshakeMessage,
): HandshakeResult {
  verifyIdentity(message.identity, message.identitySignature);
  requireLength(message.ephemeralKey, X25519_KEY_BYTES, 'ephemeral key');
  requireLength(message.kemCiphertext, KEM_CIPHERTEXT_BYTES, 'ML-KEM ciphertext');

  const { signedPrekey, kemPrekey } = findReusablePrekeys(prekeys, message);
  const oneTimePrekey =
    message.oneTimePrekeyId === undefined
      ? undefined
      : prekeys.oneTimePrekeys.get(message.oneTimePrekeyId);
  if (message.oneTimePrekeyId !== undefined && !oneTimePrekey) {
    throw new Error('Unknown or already used one-time prekey');
  }

  const dhSecrets = [
    x25519.getSharedSecret(signedPrekey.secretKey, message.identity.dhKey),
    x25519.getSharedSecret(bob.dh.secretKey, message.ephemeralKey),
    x25519.getSharedSecret(signedPrekey.secretKey, message.ephemeralKey),
  ];
  if (oneTimePrekey) {
    dhSecrets.push(x25519.getSharedSecret(oneTimePrekey.secretKey, message.ephemeralKey));
  }

  return deriveKey(dhSecrets, ml_kem768.decapsulate(message.kemCiphertext, kemPrekey.secretKey), {
    initiator: message.identity,
    responder: publicIdentity(bob),
    signedPrekey,
    kemPrekey,
    oneTimePrekey,
    ephemeralKey: message.ephemeralKey,
    kemCiphertext: message.kemCiphertext,
  });
}

/** Find the prekeys that a message was made for, current or previous. */
export function findReusablePrekeys(
  prekeys: PrekeyStore,
  message: HandshakeMessage,
): ReusablePrekeys {
  for (const candidate of [prekeys, prekeys.previous]) {
    if (
      candidate?.signedPrekey.id === message.signedPrekeyId &&
      candidate.kemPrekey.id === message.kemPrekeyId
    ) {
      return candidate;
    }
  }
  throw new Error('Unknown or expired prekeys');
}

/** Delete a one-time prekey, so the same handshake can't be replayed. */
export function consumeOneTimePrekey(prekeys: PrekeyStore, message: HandshakeMessage): void {
  if (message.oneTimePrekeyId === undefined) return;
  prekeys.oneTimePrekeys.get(message.oneTimePrekeyId)?.secretKey.fill(0);
  prekeys.oneTimePrekeys.delete(message.oneTimePrekeyId);
}
