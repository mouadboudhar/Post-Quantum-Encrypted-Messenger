/**
 * A user's keys, contacts and encrypted sessions. Nothing here touches the
 * network, so everything the server sees goes through `Envelope`.
 */
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  consumeOneTimePrekey,
  findReusablePrekeys,
  initiateHandshake,
  respondToHandshake,
  type HandshakeMessage,
  type HandshakeResult,
} from '../protocol/handshake.ts';
import {
  generateIdentity,
  publicIdentity,
  safetyNumber,
  type Identity,
  type KeyPair,
  type PublicIdentity,
} from '../protocol/identity.ts';
import {
  addOneTimePrekeys,
  createBundle,
  generatePrekeys,
  rotatePrekeys,
  type PrekeyBundle,
  type PrekeyStore,
} from '../protocol/prekeys.ts';
import {
  ratchetDecrypt,
  ratchetEncrypt,
  sameBytes,
  startAsInitiator,
  startAsResponder,
  type RatchetMessage,
  type RatchetState,
} from '../protocol/ratchet.ts';
import type { Envelope, PublicOneTimePrekey } from '../shared/wire.ts';

export interface Session {
  id: string;
  ratchet: RatchetState;
  /** Set while the other side may not have received our handshake yet. */
  handshake?: HandshakeMessage;
}

export interface ChatMessage {
  id: string;
  from: 'me' | 'them' | 'notice';
  text: string;
  time: number;
  status?: 'sending' | 'sent' | 'failed';
  /** Local only. Existing history without this flag is already read. */
  unread?: boolean;
}

export interface Contact {
  identity: PublicIdentity;
  /** The user compared safety numbers with this contact. */
  verified: boolean;
  /** Different keys that were received and not accepted yet. */
  newIdentity?: PublicIdentity;
  /** Most recently used first. */
  sessions: Session[];
  messages: ChatMessage[];
}

export interface AccountState {
  username: string;
  identity: Identity;
  prekeys: PrekeyStore;
  contacts: Map<string, Contact>;
}

/** How messages are encrypted after the handshake. */
export interface SessionCipher {
  startAsInitiator(handshake: HandshakeResult, bobSignedPrekey: Uint8Array): RatchetState;
  startAsResponder(handshake: HandshakeResult, signedPrekey: KeyPair): RatchetState;
  encrypt(state: RatchetState, plaintext: Uint8Array): RatchetMessage;
  decrypt(state: RatchetState, message: RatchetMessage): Uint8Array;
}

export const doubleRatchet: SessionCipher = {
  startAsInitiator,
  startAsResponder,
  encrypt: ratchetEncrypt,
  decrypt: ratchetDecrypt,
};

export class IdentityChangedError extends Error {
  override name = 'IdentityChangedError';
  constructor(contact: string) {
    super(`The security keys of ${contact} have changed`);
  }
}

/** Two people can contact each other at the same time, creating two sessions. */
const MAX_SESSIONS = 5;
const PADDING_BLOCK = 160;

export function createAccount(username: string): AccountState {
  return {
    username,
    identity: generateIdentity(),
    prekeys: generatePrekeys(),
    contacts: new Map(),
  };
}

export class Account {
  readonly state: AccountState;
  private readonly cipher: SessionCipher;

  constructor(state: AccountState, cipher: SessionCipher = doubleRatchet) {
    this.state = state;
    this.cipher = cipher;
  }

  /** Everything the server needs to let others contact this user. */
  publication(): { bundle: PrekeyBundle; oneTimePrekeys: PublicOneTimePrekey[] } {
    const { identity, prekeys } = this.state;
    return {
      bundle: createBundle(identity, prekeys),
      oneTimePrekeys: [...prekeys.oneTimePrekeys.values()].map(publicPart),
    };
  }

  addOneTimePrekeys(count: number): PublicOneTimePrekey[] {
    return addOneTimePrekeys(this.state.prekeys, count).map(publicPart);
  }

  /** Returns whether new prekeys must be published. */
  rotatePrekeys(now?: number): boolean {
    return rotatePrekeys(this.state.prekeys, now);
  }

  hasSession(name: string): boolean {
    return (this.state.contacts.get(name)?.sessions.length ?? 0) > 0;
  }

  /** Start a conversation from the bundle that the server returned. */
  startSession(name: string, bundle: PrekeyBundle): void {
    const { message, ...handshake } = initiateHandshake(this.state.identity, bundle);
    const contact = this.requireSameIdentity(name, bundle.identity);
    addSession(contact, {
      id: sessionId(handshake),
      ratchet: this.cipher.startAsInitiator(handshake, bundle.signedPrekey.publicKey),
      handshake: message,
    });
  }

  encrypt(name: string, text: string): Envelope {
    const session = this.state.contacts.get(name)?.sessions[0];
    if (!session) throw new Error(`No session with ${name}`);
    const envelope: Envelope = {
      sessionId: session.id,
      message: this.cipher.encrypt(session.ratchet, pad(new TextEncoder().encode(text))),
    };
    if (session.handshake) envelope.handshake = session.handshake;
    return envelope;
  }

  /** Decrypt a message, starting a session if it contains a new handshake. */
  decrypt(name: string, envelope: Envelope): string {
    const contact = this.state.contacts.get(name);
    let session = contact?.sessions.find(({ id }) => id === envelope.sessionId);
    if (session) {
      const text = this.open(session, envelope);
      delete session.handshake; // The other side has clearly received it.
      addSession(contact!, session);
      return text;
    }

    if (!envelope.handshake) throw new Error('Message from an unknown session');
    const { identity, prekeys } = this.state;
    const handshake = respondToHandshake(identity, prekeys, envelope.handshake);
    session = {
      id: sessionId(handshake),
      ratchet: this.cipher.startAsResponder(
        handshake,
        findReusablePrekeys(prekeys, envelope.handshake).signedPrekey,
      ),
    };
    if (session.id !== envelope.sessionId) throw new Error('Handshake was modified');
    const text = this.open(session, envelope);

    // The message is genuine. Only now is it safe to change anything.
    const sender = this.requireSameIdentity(name, envelope.handshake.identity);
    consumeOneTimePrekey(prekeys, envelope.handshake);
    addSession(sender, session);
    return text;
  }

  safetyNumber(name: string): string {
    const contact = this.state.contacts.get(name);
    if (!contact) throw new Error(`Unknown contact: ${name}`);
    return safetyNumber(publicIdentity(this.state.identity), contact.identity);
  }

  /** Trust a contact's new keys. The old sessions belonged to the old keys. */
  acceptNewIdentity(name: string): void {
    const contact = this.state.contacts.get(name);
    if (!contact?.newIdentity) return;
    contact.identity = contact.newIdentity;
    delete contact.newIdentity;
    contact.verified = false;
    contact.sessions = [];
  }

  private open(session: Session, envelope: Envelope): string {
    const plaintext = unpad(this.cipher.decrypt(session.ratchet, envelope.message));
    return new TextDecoder().decode(plaintext);
  }

  /**
   * Remember the keys seen at first contact, and refuse any others until the
   * user accepts them. Replaced keys can mean a new device, or an attack.
   */
  private requireSameIdentity(name: string, identity: PublicIdentity): Contact {
    let contact = this.state.contacts.get(name);
    if (!contact) {
      contact = { identity, verified: false, sessions: [], messages: [] };
      this.state.contacts.set(name, contact);
    } else if (
      !sameBytes(contact.identity.signingKey, identity.signingKey) ||
      !sameBytes(contact.identity.dhKey, identity.dhKey)
    ) {
      contact.newIdentity = identity;
      throw new IdentityChangedError(name);
    }
    return contact;
  }
}

const sessionId = (handshake: HandshakeResult) =>
  bytesToHex(handshake.transcriptHash.subarray(0, 16));

const publicPart = ({ id, publicKey }: { id: number; publicKey: Uint8Array }) => ({ id, publicKey });

/** Put a session first, so that it is the one used to reply. */
function addSession(contact: Contact, session: Session): void {
  contact.sessions = [session, ...contact.sessions.filter(({ id }) => id !== session.id)].slice(
    0,
    MAX_SESSIONS,
  );
}

/** Fill the message up to a full block, so its exact length stays hidden. */
export function pad(bytes: Uint8Array): Uint8Array {
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / PADDING_BLOCK) * PADDING_BLOCK);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  return padded;
}

/** Runs after authentication, so it gives an attacker nothing to test against. */
export function unpad(bytes: Uint8Array): Uint8Array {
  const end = bytes.lastIndexOf(0x80);
  if (end === -1 || bytes.subarray(end + 1).some((byte) => byte !== 0)) {
    throw new Error('Invalid padding');
  }
  return bytes.subarray(0, end);
}
