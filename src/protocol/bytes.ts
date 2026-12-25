import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export { concatBytes };

/**
 * Every hash, signature and key derivation starts with its own label, so a
 * value made for one purpose can never be accepted for another.
 */
export function label(purpose: string): Uint8Array {
  // The trailing zero byte stops one label from being a prefix of another.
  return utf8ToBytes(`PQEM-v1/${purpose}\0`);
}

/** Encode a key id as 4 big-endian bytes. */
export function u32(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`Not a 32-bit unsigned integer: ${value}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

/**
 * Check a public value's length before using it. Fixed lengths also make the
 * concatenations we hash and sign unambiguous.
 */
export function requireLength(bytes: Uint8Array, length: number, name: string): void {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new Error(`Invalid ${name}: expected ${length} bytes`);
  }
}
