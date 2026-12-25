/** Messages exchanged between the clients and the server. */
import type { HandshakeMessage } from '../protocol/handshake.ts';
import type { PrekeyBundle } from '../protocol/prekeys.ts';
import type { RatchetMessage } from '../protocol/ratchet.ts';

/** An encrypted chat message, as the server sees it. */
export interface Envelope {
  /** Both sides derive this id from the handshake. */
  sessionId: string;
  /** Included until the other side has replied. */
  handshake?: HandshakeMessage;
  message: RatchetMessage;
}

export interface PublicOneTimePrekey {
  id: number;
  publicKey: Uint8Array;
}

export type ClientMessage =
  | { type: 'login'; username: string; signingKey: Uint8Array; signature: Uint8Array }
  | { type: 'publish'; bundle: PrekeyBundle; oneTimePrekeys: PublicOneTimePrekey[] }
  | { type: 'getBundle'; username: string }
  | { type: 'send'; id: string; to: string; envelope: Envelope }
  | { type: 'ack'; id: number };

export type ServerMessage =
  | { type: 'challenge'; nonce: Uint8Array }
  | { type: 'ready'; hasBundle: boolean; oneTimePrekeys: number }
  | { type: 'refused'; reason: string }
  | { type: 'bundle'; username: string; bundle: PrekeyBundle | null }
  | { type: 'accepted'; id: string }
  | { type: 'undeliverable'; id: string; reason: string }
  | { type: 'message'; id: number; from: string; envelope: Envelope };

export const USERNAME_PATTERN = /^[a-z0-9_-]{2,20}$/;
export const MAX_TEXT_LENGTH = 4000;
