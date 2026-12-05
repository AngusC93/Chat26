/** Byte helpers. Everything here is constant-time where it compares secrets. */

export type Bytes = Uint8Array;

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** Equal in time independent of where they differ (MACs, keys). */
export function equal(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export function random(n: number): Bytes {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function toB64(b: Bytes): string {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromB64(s: string): Bytes {
  const bin = atob(s.replace(/\s+/g, ''));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function toHex(b: Bytes): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function fromHex(h: string): Bytes {
  const s = h.replace(/\s+/g, '');
  if (s.length % 2) throw new Error('odd hex');
  return Uint8Array.from({ length: s.length / 2 }, (_, i) =>
    parseInt(s.slice(i * 2, i * 2 + 2), 16),
  );
}

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);

/** For WebCrypto, which wants an ArrayBuffer-backed view. */
export const buf = (b: Bytes): BufferSource => b as unknown as BufferSource;
