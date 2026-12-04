/**
 * SCRAM client (RFC 5802, RFC 7677) on WebCrypto, without channel binding
 * (browsers expose no TLS exporter), so the GS2 header is "n,,".
 *
 * Usage: start() gives the client-first message; answer(serverFirst) gives
 * the client-final; verify(serverFinal) checks the server's signature, so a
 * server that does not know the password is caught.
 */
export type ScramHash = 'SHA-1' | 'SHA-256' | 'SHA-512';

export const SCRAM_MECHANISMS: Record<string, ScramHash> = {
  'SCRAM-SHA-512': 'SHA-512',
  'SCRAM-SHA-256': 'SHA-256',
  'SCRAM-SHA-1': 'SHA-1',
};

/** The lowest iteration count accepted (RFC 7677 recommends 4096). */
export const MIN_ITERATIONS = 4096;

const enc = new TextEncoder();

export class ScramClient {
  private clientFirstBare = '';
  private serverSignature?: Uint8Array;

  constructor(
    private readonly hash: ScramHash,
    private readonly username: string,
    private readonly password: string,
    private readonly nonce: string = randomNonce(),
  ) {}

  /** The client-first message. */
  start(): string {
    this.clientFirstBare = `n=${saslName(this.username)},r=${this.nonce}`;
    return `n,,${this.clientFirstBare}`;
  }

  /** The client-final message for the server-first message. */
  async answer(serverFirst: string): Promise<string> {
    const attrs = parseAttrs(serverFirst);
    const nonce = attrs.get('r');
    const salt = attrs.get('s');
    const iterations = Number(attrs.get('i'));
    if (attrs.has('m')) throw new Error('scram: unsupported mandatory extension');
    if (!nonce || !nonce.startsWith(this.nonce) || nonce === this.nonce)
      throw new Error('scram: bad server nonce');
    if (!salt) throw new Error('scram: no salt');
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS)
      throw new Error('scram: too few iterations');

    const salted = await pbkdf2(
      this.hash,
      this.password.normalize('NFKC'),
      fromBase64(salt),
      iterations,
    );
    const clientKey = await hmac(this.hash, salted, enc.encode('Client Key'));
    const storedKey = new Uint8Array(
      await crypto.subtle.digest(this.hash, clientKey as BufferSource),
    );
    const withoutProof = `c=${toBase64(enc.encode('n,,'))},r=${nonce}`;
    const authMessage = enc.encode(`${this.clientFirstBare},${serverFirst},${withoutProof}`);
    const clientSignature = await hmac(this.hash, storedKey, authMessage);
    const proof = clientKey.map((b, i) => b ^ clientSignature[i]!);
    const serverKey = await hmac(this.hash, salted, enc.encode('Server Key'));
    this.serverSignature = await hmac(this.hash, serverKey, authMessage);
    return `${withoutProof},p=${toBase64(proof)}`;
  }

  /** Throws unless serverFinal carries the expected server signature. */
  verify(serverFinal: string): void {
    const attrs = parseAttrs(serverFinal);
    if (attrs.has('e')) throw new Error(`scram: server error ${attrs.get('e')}`);
    const v = attrs.get('v');
    if (!this.serverSignature || !v || toBase64(this.serverSignature) !== v) {
      throw new Error('scram: server signature mismatch');
    }
  }
}

function saslName(s: string): string {
  return s.replace(/=/g, '=3D').replace(/,/g, '=2C');
}

function parseAttrs(msg: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const part of msg.split(',')) {
    const eq = part.indexOf('=');
    if (eq === 1) m.set(part[0]!, part.slice(2));
  }
  return m;
}

async function pbkdf2(
  hash: ScramHash,
  password: string,
  salt: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash, salt: salt as BufferSource, iterations },
    key,
    hashBits(hash),
  );
  return new Uint8Array(bits);
}

async function hmac(hash: ScramHash, key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey(
    'raw',
    key as BufferSource,
    { name: 'HMAC', hash },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data as BufferSource));
}

function hashBits(h: ScramHash): number {
  return h === 'SHA-1' ? 160 : h === 'SHA-256' ? 256 : 512;
}

export function randomNonce(): string {
  return toBase64(crypto.getRandomValues(new Uint8Array(18))).replace(/[+/=]/g, '');
}

export function toBase64(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
