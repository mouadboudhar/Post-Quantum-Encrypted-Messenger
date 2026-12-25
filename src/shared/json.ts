/** JSON that also carries byte arrays and maps, for the network and for storage. */

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

export function encodeJson(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) => {
    if (item instanceof Uint8Array) return { $bytes: toBase64(item) };
    if (item instanceof Map) return { $map: [...item] };
    return item;
  });
}

/** The result comes from outside, so callers must check it before trusting it. */
export function decodeJson(text: string): unknown {
  return JSON.parse(text, (_key, item: unknown) => {
    if (item && typeof item === 'object') {
      if ('$bytes' in item && typeof item.$bytes === 'string') return fromBase64(item.$bytes);
      if ('$map' in item && Array.isArray(item.$map)) return new Map(item.$map);
    }
    return item;
  });
}
