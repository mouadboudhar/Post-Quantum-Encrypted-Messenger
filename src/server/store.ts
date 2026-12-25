/** Everything the server knows: public keys and encrypted messages in transit. */
import { DatabaseSync } from 'node:sqlite';
import type { PrekeyBundle } from '../protocol/prekeys.ts';
import { decodeJson, encodeJson } from '../shared/json.ts';
import type { Envelope, PublicOneTimePrekey } from '../shared/wire.ts';

export interface StoredMessage {
  id: number;
  sender: string;
  envelope: Envelope;
}

const MAX_WAITING_MESSAGES = 1000;
const MAX_ONE_TIME_PREKEYS = 100;

export class Store {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        signing_key BLOB NOT NULL,
        bundle TEXT
      ) STRICT;
      CREATE TABLE IF NOT EXISTS one_time_prekeys (
        username TEXT NOT NULL,
        id INTEGER NOT NULL,
        public_key BLOB NOT NULL,
        PRIMARY KEY (username, id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS mailbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recipient TEXT NOT NULL,
        sender TEXT NOT NULL,
        envelope TEXT NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS mailbox_recipient ON mailbox (recipient, id);
    `);
  }

  /** The first key to use a name owns it. Returns the owner's key. */
  claimUsername(username: string, signingKey: Uint8Array): Uint8Array {
    this.db
      .prepare('INSERT OR IGNORE INTO users (username, signing_key) VALUES (?, ?)')
      .run(username, signingKey);
    const row = this.db.prepare('SELECT signing_key FROM users WHERE username = ?').get(username);
    return row!.signing_key as Uint8Array;
  }

  saveBundle(username: string, bundle: PrekeyBundle): void {
    this.db
      .prepare('UPDATE users SET bundle = ? WHERE username = ?')
      .run(encodeJson(bundle), username);
  }

  hasBundle(username: string): boolean {
    const row = this.db.prepare('SELECT bundle FROM users WHERE username = ?').get(username);
    return typeof row?.bundle === 'string';
  }

  addOneTimePrekeys(username: string, prekeys: PublicOneTimePrekey[]): void {
    const insert = this.db.prepare('INSERT OR IGNORE INTO one_time_prekeys VALUES (?, ?, ?)');
    const room = MAX_ONE_TIME_PREKEYS - this.countOneTimePrekeys(username);
    for (const { id, publicKey } of prekeys.slice(0, Math.max(0, room))) {
      insert.run(username, id, publicKey);
    }
  }

  countOneTimePrekeys(username: string): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS total FROM one_time_prekeys WHERE username = ?')
      .get(username);
    return row!.total as number;
  }

  /** Return a user's bundle with a one-time prekey, which is then deleted. */
  takeBundle(username: string): PrekeyBundle | null {
    const user = this.db.prepare('SELECT bundle FROM users WHERE username = ?').get(username);
    if (typeof user?.bundle !== 'string') return null;
    const bundle = decodeJson(user.bundle) as PrekeyBundle;
    const prekey = this.db
      .prepare(
        `DELETE FROM one_time_prekeys WHERE username = ?1 AND id =
           (SELECT MIN(id) FROM one_time_prekeys WHERE username = ?1)
         RETURNING id, public_key`,
      )
      .get(username);
    if (prekey) {
      bundle.oneTimePrekey = {
        id: prekey.id as number,
        publicKey: new Uint8Array(prekey.public_key as Uint8Array),
      };
    }
    return bundle;
  }

  /** Keep a message until its recipient confirms it. Null if the mailbox is full. */
  addMessage(recipient: string, sender: string, envelope: Envelope): StoredMessage | null {
    const { total } = this.db
      .prepare('SELECT COUNT(*) AS total FROM mailbox WHERE recipient = ?')
      .get(recipient) as { total: number };
    if (total >= MAX_WAITING_MESSAGES) return null;
    const { lastInsertRowid } = this.db
      .prepare('INSERT INTO mailbox (recipient, sender, envelope) VALUES (?, ?, ?)')
      .run(recipient, sender, encodeJson(envelope));
    return { id: Number(lastInsertRowid), sender, envelope };
  }

  waitingMessages(recipient: string): StoredMessage[] {
    return this.db
      .prepare('SELECT id, sender, envelope FROM mailbox WHERE recipient = ? ORDER BY id')
      .all(recipient)
      .map((row) => ({
        id: row.id as number,
        sender: row.sender as string,
        envelope: decodeJson(row.envelope as string) as Envelope,
      }));
  }

  /** The recipient is checked, so nobody can delete someone else's messages. */
  deleteMessage(recipient: string, id: number): void {
    this.db.prepare('DELETE FROM mailbox WHERE id = ? AND recipient = ?').run(id, recipient);
  }

  clear(): void {
    this.db.exec('DELETE FROM users; DELETE FROM one_time_prekeys; DELETE FROM mailbox;');
  }

  close(): void {
    this.db.close();
  }
}
