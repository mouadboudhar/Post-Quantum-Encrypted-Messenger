/**
 * Stores the account on the device, encrypted with a key made from the user's
 * password. The password never leaves the device and can't be recovered.
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { concatBytes, label } from '../protocol/bytes.ts';
import { decodeJson, encodeJson } from '../shared/json.ts';
import type { AccountState } from './account.ts';
import type { OutgoingMessage } from './messenger.ts';

export interface VaultContent {
  account: AccountState;
  outbox: OutgoingMessage[];
}

interface SealedVault {
  salt: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

/** The part of `localStorage` that the vault needs. */
export type VaultStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/** scrypt is deliberately slow and memory-hungry, which makes guessing costly. */
const SCRYPT = { N: 2 ** 16, r: 8, p: 1, dkLen: 32 };

const storageKey = (username: string) => `pqem:${username}`;

export class Vault {
  private readonly storage: VaultStorage;
  private readonly username: string;
  private readonly salt: Uint8Array;
  private readonly key: Uint8Array;
  private lastStored: string | null = null;

  private constructor(storage: VaultStorage, username: string, password: string, salt: Uint8Array) {
    this.storage = storage;
    this.username = username;
    this.salt = salt;
    this.key = scrypt(password.normalize('NFKC'), salt, SCRYPT);
  }

  static exists(storage: VaultStorage, username: string): boolean {
    return storage.getItem(storageKey(username)) !== null;
  }

  static remove(storage: VaultStorage, username: string): void {
    storage.removeItem(storageKey(username));
  }

  static create(storage: VaultStorage, username: string, password: string): Vault {
    if (Vault.exists(storage, username)) throw new Error('This account already exists');
    return new Vault(storage, username, password, randomBytes(16));
  }

  static open(
    storage: VaultStorage,
    username: string,
    password: string,
  ): { vault: Vault; content: VaultContent } {
    const stored = storage.getItem(storageKey(username));
    if (!stored) throw new Error('This account is not on this device');
    const sealed = decodeJson(stored) as SealedVault;
    const vault = new Vault(storage, username, password, sealed.salt);
    let plaintext: Uint8Array;
    try {
      plaintext = vault.cipher(sealed.nonce).decrypt(sealed.ciphertext);
    } catch {
      throw new Error('Wrong password');
    }
    vault.lastStored = stored;
    return { vault, content: decodeJson(new TextDecoder().decode(plaintext)) as VaultContent };
  }

  /** Another window may have saved while this one was disconnected. */
  isCurrent(): boolean {
    return this.storage.getItem(storageKey(this.username)) === this.lastStored;
  }

  save(content: VaultContent): void {
    // 24 random bytes are enough to never repeat a nonce in practice.
    const nonce = randomBytes(24);
    const ciphertext = this.cipher(nonce).encrypt(new TextEncoder().encode(encodeJson(content)));
    const sealed: SealedVault = { salt: this.salt, nonce, ciphertext };
    const next = encodeJson(sealed);
    if (!this.isCurrent()) throw new Error('This account changed in another window');
    this.storage.setItem(storageKey(this.username), next);
    this.lastStored = next;
  }

  private cipher(nonce: Uint8Array) {
    const context = concatBytes(label('vault'), new TextEncoder().encode(this.username));
    return xchacha20poly1305(this.key, nonce, context);
  }
}
