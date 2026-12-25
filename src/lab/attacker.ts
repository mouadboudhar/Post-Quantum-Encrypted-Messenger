/**
 * An attacker who controls the server. The attacks run against the real
 * protocol code: nothing here has special access to it.
 */
import { bytesToHex } from '@noble/hashes/utils.js';
import { Account, createAccount, unpad, type Session, type SessionCipher } from '../client/account.ts';
import type { PrekeyBundle } from '../protocol/prekeys.ts';
import type { RatchetMessage, RatchetState } from '../protocol/ratchet.ts';
import type { Interceptor } from '../server/server.ts';
import type { Envelope } from '../shared/wire.ts';

/** One line of the traffic that the attacker sees. */
export interface ObservedMessage {
  id: number;
  from: string;
  to: string;
  size: number;
  preview: string;
  /** Readable text, if the attacker managed to decrypt the message. */
  text: string | null;
  action?: 'modified' | 'replayed' | 'intercepted';
}

export interface AttackerSnapshot {
  messages: ObservedMessage[];
  /** What happened after stealing keys. */
  theft: null | {
    owner: string;
    pastTotal: number;
    pastRead: number;
    newRead: number;
    newUnreadable: number;
  };
  modifyNext: boolean;
  impersonating: boolean;
}

/** What the attacker needs from the server it controls. */
export interface ServerAccess {
  takeBundle(username: string): PrekeyBundle | null;
  deliver(from: string, to: string, envelope: Envelope): void;
}

/** A copy of one session's keys, taken from a victim's device. */
class StolenSession {
  private readonly receiving: RatchetState;
  private readonly sending: RatchetState;
  private readonly cipher: SessionCipher;

  constructor(stolen: RatchetState, cipher: SessionCipher) {
    this.cipher = cipher;
    // Messages sent to the victim can be decrypted just as the victim does.
    this.receiving = structuredClone(stolen);
    // The victim's sending chain is what a recipient would use to receive.
    this.sending = {
      ...structuredClone(stolen),
      dhRemote: stolen.dhSelf.publicKey,
      receiveChain: stolen.sendChain,
      received: stolen.sent,
      skipped: new Map(),
    };
  }

  /** Follow the conversation for as long as the stolen keys allow it. */
  read(message: RatchetMessage, sentByVictim: boolean): string | null {
    try {
      const state = sentByVictim ? this.sending : this.receiving;
      return new TextDecoder().decode(unpad(this.cipher.decrypt(state, message)));
    } catch {
      return null;
    }
  }
}

interface Theft {
  owner: string;
  contact: string;
  sessions: Map<string, StolenSession>;
  result: NonNullable<AttackerSnapshot['theft']>;
}

export class Attacker implements Interceptor {
  private readonly server: ServerAccess;
  private readonly cipher: SessionCipher;
  private readonly impersonating: boolean;
  private readonly recorded: { view: ObservedMessage; envelope: Envelope }[] = [];
  /** Fake accounts, by victim and by the person the attacker pretends to be. */
  private readonly personas = new Map<string, Account>();
  private theft: Theft | null = null;
  private modifyNext = false;

  constructor(server: ServerAccess, cipher: SessionCipher, impersonating = false) {
    this.server = server;
    this.cipher = cipher;
    this.impersonating = impersonating;
  }

  snapshot(): AttackerSnapshot {
    return {
      messages: this.recorded.map(({ view }) => view),
      theft: this.theft?.result ?? null,
      modifyNext: this.modifyNext,
      impersonating: this.impersonating,
    };
  }

  /** Someone asks for a user's keys. */
  bundle(owner: string, requester: string): PrekeyBundle | null {
    if (!this.impersonating) return this.server.takeBundle(owner);
    return this.persona(requester, owner).publication().bundle;
  }

  /** Someone sends a message. */
  envelope(from: string, to: string, envelope: Envelope): Envelope[] {
    const view = this.record(from, to, envelope);

    if (this.impersonating) {
      try {
        const forwarded = this.relay(from, to, envelope);
        view.text = forwarded.text;
        view.action = 'intercepted';
        return [forwarded.envelope];
      } catch {
        return [envelope];
      }
    }

    view.text = this.readWithStolenKeys(from, to, envelope);
    if (this.modifyNext) {
      this.modifyNext = false;
      view.action = 'modified';
      const modified = structuredClone(envelope);
      modified.message.ciphertext[0]! ^= 1;
      return [modified];
    }
    return [envelope];
  }

  modifyNextMessage(): void {
    this.modifyNext = true;
  }

  /** Deliver the last message a second time. */
  replayLast(): void {
    const last = this.recorded.at(-1);
    if (!last) return;
    const { from, to } = last.view;
    const view = this.record(from, to, last.envelope);
    view.text = last.view.text;
    view.action = 'replayed';
    this.server.deliver(from, to, last.envelope);
  }

  /** Copy the session keys from a victim's device, then try them on everything. */
  stealKeys(owner: string, contact: string, sessions: Session[]): void {
    const copy = () =>
      new Map(sessions.map(({ id, ratchet }) => [id, new StolenSession(ratchet, this.cipher)]));
    const past = this.recorded.filter(({ view }) => isBetween(view, owner, contact));
    for (const { view, envelope } of past) {
      const text = copy().get(envelope.sessionId)?.read(envelope.message, view.from === owner);
      view.text ??= text ?? null;
    }
    this.theft = {
      owner,
      contact,
      sessions: copy(),
      result: {
        owner,
        pastTotal: past.length,
        pastRead: past.filter(({ view }) => view.text !== null).length,
        newRead: 0,
        newUnreadable: 0,
      },
    };
  }

  private readWithStolenKeys(from: string, to: string, envelope: Envelope): string | null {
    const { theft } = this;
    if (!theft || !isBetween({ from, to }, theft.owner, theft.contact)) return null;
    const session = theft.sessions.get(envelope.sessionId);
    const text = session?.read(envelope.message, from === theft.owner) ?? null;
    if (text === null) theft.result.newUnreadable++;
    else theft.result.newRead++;
    return text;
  }

  /** Decrypt with one fake identity, then encrypt again with the other. */
  private relay(from: string, to: string, envelope: Envelope) {
    const text = this.persona(from, to).decrypt(from, envelope);
    const sender = this.persona(to, from);
    if (!sender.hasSession(to)) sender.startSession(to, this.server.takeBundle(to)!);
    return { text, envelope: sender.encrypt(to, text) };
  }

  private persona(victim: string, pretendingToBe: string): Account {
    const key = `${victim}/${pretendingToBe}`;
    let account = this.personas.get(key);
    if (!account) {
      account = new Account(createAccount(pretendingToBe), this.cipher);
      this.personas.set(key, account);
    }
    return account;
  }

  private record(from: string, to: string, envelope: Envelope): ObservedMessage {
    const { ciphertext } = envelope.message;
    const view: ObservedMessage = {
      id: this.recorded.length + 1,
      from,
      to,
      size: ciphertext.length,
      preview: bytesToHex(ciphertext.subarray(0, 24)),
      text: null,
    };
    this.recorded.push({ view, envelope: structuredClone(envelope) });
    return view;
  }
}

const isBetween = ({ from, to }: { from: string; to: string }, a: string, b: string) =>
  (from === a && to === b) || (from === b && to === a);
