/** Connects an account to the server: login, sending, receiving, reconnecting. */
import { signLogin } from '../protocol/login.ts';
import { DuplicateMessageError } from '../protocol/ratchet.ts';
import type { PrekeyBundle } from '../protocol/prekeys.ts';
import { decodeJson, encodeJson } from '../shared/json.ts';
import {
  MAX_TEXT_LENGTH,
  USERNAME_PATTERN,
  type ClientMessage,
  type Envelope,
  type ServerMessage,
} from '../shared/wire.ts';
import { IdentityChangedError, type Account, type ChatMessage } from './account.ts';

/** An encrypted message the server hasn't confirmed yet. */
export interface OutgoingMessage {
  id: string;
  to: string;
  envelope: Envelope;
}

export type ConnectionStatus = 'offline' | 'connecting' | 'online' | 'refused';

export interface MessengerOptions {
  account: Account;
  outbox?: OutgoingMessage[];
  url: string;
  trackUnread?: boolean;
  /** Called after every change to the keys or messages. Must finish before returning. */
  save?: () => void;
  onChange?: () => void;
  onRejected?: (from: string, reason: string) => void;
}

interface BundleRequest {
  promise: Promise<PrekeyBundle | null>;
  resolve: (bundle: PrekeyBundle | null) => void;
  reject: (error: Error) => void;
}

const MIN_ONE_TIME_PREKEYS = 5;
const NEW_ONE_TIME_PREKEYS = 10;
const RECONNECT_DELAY_MS = 2000;

export class Messenger {
  readonly account: Account;
  readonly outbox: OutgoingMessage[];
  status: ConnectionStatus = 'offline';
  /** Why this client can no longer use the account. */
  refusal = '';

  private readonly options: MessengerOptions;
  private readonly bundleRequests = new Map<string, BundleRequest>();
  private socket: WebSocket | null = null;
  private closed = false;

  constructor(options: MessengerOptions) {
    this.options = options;
    this.account = options.account;
    this.outbox = options.outbox ?? [];
  }

  connect(): void {
    this.requireActive();
    this.closed = false;
    this.setStatus('connecting');
    const socket = new WebSocket(this.options.url);
    this.socket = socket;
    socket.addEventListener('message', (event) => {
      if (this.socket !== socket || this.status === 'refused') return;
      try {
        this.receive(decodeJson(String(event.data)) as ServerMessage);
      } catch (error) {
        console.error('Ignored an invalid server message', error);
      }
    });
    socket.addEventListener('close', () => {
      if (this.socket !== socket) return;
      this.socket = null;
      for (const request of this.bundleRequests.values()) {
        request.reject(new Error('Connection lost'));
      }
      this.bundleRequests.clear();
      if (this.status === 'refused') return;
      this.setStatus('offline');
      if (!this.closed) setTimeout(() => !this.closed && this.connect(), RECONNECT_DELAY_MS);
    });
  }

  close(): void {
    this.closed = true;
    this.socket?.close();
  }

  refuse(reason: string): void {
    this.close();
    this.refusal = reason;
    this.setStatus('refused');
  }

  // Offline clients can queue messages. A replaced client must never save its
  // old copy of the account, even if it still has a session with the contact.
  private requireActive(): void {
    if (this.status === 'refused') throw new Error(this.refusal);
  }

  /** Encrypt and send a message, contacting the person first if needed. */
  async send(to: string, text: string): Promise<void> {
    if (!text.trim()) return;
    if (text.length > MAX_TEXT_LENGTH) throw new Error('This message is too long');
    await this.openConversation(to);
    this.requireActive();
    const id = crypto.randomUUID();
    const envelope = this.account.encrypt(to, text);
    this.addToHistory(to, { id, from: 'me', text, time: Date.now(), status: 'sending' });
    this.outbox.push({ id, to, envelope });
    // Save before sending. Otherwise a crash could restore the old state and
    // encrypt a second message with the same key.
    this.changed();
    this.transmit({ type: 'send', id, to, envelope });
  }

  /** Get a contact's keys and create a session, if there isn't one already. */
  async openConversation(name: string): Promise<void> {
    this.requireActive();
    if (this.account.hasSession(name)) return;
    if (!USERNAME_PATTERN.test(name)) throw new Error('This is not a valid username');
    if (name === this.account.state.username) throw new Error('You can’t message yourself');
    const bundle = await this.requestBundle(name);
    this.requireActive();
    if (!bundle) throw new Error(`No user is called ${name}`);
    if (this.account.hasSession(name)) return; // Created while we were waiting.
    try {
      this.account.startSession(name, bundle);
    } finally {
      this.changed(); // Also shows the warning when the keys have changed.
    }
  }

  acceptNewIdentity(name: string): void {
    this.requireActive();
    this.account.acceptNewIdentity(name);
    this.changed();
  }

  setVerified(name: string, verified: boolean): void {
    this.requireActive();
    const contact = this.account.state.contacts.get(name);
    if (contact) contact.verified = verified;
    this.changed();
  }

  markRead(name: string): void {
    this.requireActive();
    const contact = this.account.state.contacts.get(name);
    if (!contact?.messages.some((message) => message.unread)) return;
    for (const message of contact.messages) {
      if (message.unread) delete message.unread;
    }
    this.changed();
  }

  private requestBundle(username: string): Promise<PrekeyBundle | null> {
    const pending = this.bundleRequests.get(username);
    if (pending) return pending.promise;
    if (this.status !== 'online') return Promise.reject(new Error('You are offline'));
    const { promise, resolve, reject } = promiseWithResolvers<PrekeyBundle | null>();
    this.bundleRequests.set(username, { promise, resolve, reject });
    this.transmit({ type: 'getBundle', username });
    return promise;
  }

  private receive(message: ServerMessage): void {
    const { state } = this.account;
    switch (message.type) {
      case 'challenge':
        this.transmit({
          type: 'login',
          username: state.username,
          signingKey: state.identity.signing.publicKey,
          signature: signLogin(state.identity, message.nonce, state.username),
        });
        break;

      case 'ready': {
        const rotated = this.account.rotatePrekeys();
        if (rotated) this.changed();
        if (!message.hasBundle) {
          this.transmit({ type: 'publish', ...this.account.publication() });
        } else if (rotated || message.oneTimePrekeys < MIN_ONE_TIME_PREKEYS) {
          this.publishMorePrekeys();
        }
        this.setStatus('online');
        // The recipient ignores any message that arrives twice.
        for (const outgoing of this.outbox) this.transmit({ type: 'send', ...outgoing });
        break;
      }

      case 'refused':
        this.refuse(message.reason);
        break;

      case 'bundle':
        this.bundleRequests.get(message.username)?.resolve(message.bundle);
        this.bundleRequests.delete(message.username);
        break;

      case 'accepted':
        this.finishSending(message.id, 'sent');
        break;

      case 'undeliverable':
        this.finishSending(message.id, 'failed');
        break;

      case 'message':
        this.receiveChat(message.from, message.envelope);
        // Acknowledge only once saved, so a crash can't lose the message.
        this.transmit({ type: 'ack', id: message.id });
        break;
    }
  }

  private receiveChat(from: string, envelope: Envelope): void {
    try {
      const text = this.account.decrypt(from, envelope);
      this.addToHistory(from, {
        id: crypto.randomUUID(),
        from: 'them',
        text,
        time: Date.now(),
        unread: this.options.trackUnread,
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      // A repeated message was already shown, so only an attack test needs to know.
      if (!(error instanceof DuplicateMessageError)) {
        const text =
          error instanceof IdentityChangedError
            ? 'A message was blocked because this contact’s security keys changed.'
            : 'A message was rejected because it could not be authenticated.';
        this.addToHistory(from, { id: crypto.randomUUID(), from: 'notice', text, time: Date.now() });
      }
      this.options.onRejected?.(from, reason);
    }
    this.changed();
    if (this.account.state.prekeys.oneTimePrekeys.size < MIN_ONE_TIME_PREKEYS) {
      this.publishMorePrekeys();
    }
  }

  private publishMorePrekeys(): void {
    const oneTimePrekeys = this.account.addOneTimePrekeys(NEW_ONE_TIME_PREKEYS);
    this.changed();
    this.transmit({ type: 'publish', bundle: this.account.publication().bundle, oneTimePrekeys });
  }

  private finishSending(id: string, status: 'sent' | 'failed'): void {
    const index = this.outbox.findIndex((outgoing) => outgoing.id === id);
    if (index === -1) return;
    const [{ to }] = this.outbox.splice(index, 1) as [OutgoingMessage];
    const sent = this.account.state.contacts.get(to)?.messages.find((item) => item.id === id);
    if (sent) sent.status = status;
    this.changed();
  }

  /** Messages for unknown contacts are dropped: a stranger can't create one with junk. */
  private addToHistory(name: string, message: ChatMessage): void {
    this.account.state.contacts.get(name)?.messages.push(message);
  }

  private transmit(message: ClientMessage): void {
    if (this.socket?.readyState === WebSocket.OPEN) this.socket.send(encodeJson(message));
  }

  private setStatus(status: ConnectionStatus): void {
    this.status = status;
    this.options.onChange?.();
  }

  private changed(): void {
    this.options.save?.();
    this.options.onChange?.();
  }
}

function promiseWithResolvers<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
