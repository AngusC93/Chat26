/**
 * Curve25519 keys as libsignal uses them, and XEdDSA signatures (Signal's
 * XEdDSA spec) made and checked with those Montgomery keys.
 */
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { Bytes, concat, random } from './bytes';

export interface KeyPair {
  /** 32-byte Montgomery u-coordinate. */
  pub: Bytes;
  /** 32-byte clamped scalar. */
  priv: Bytes;
}

/** libsignal's key type byte for Curve25519 ("DJB") public keys. */
const DJB = 0x05;

export function clamp(k: Bytes): Bytes {
  const c = Uint8Array.from(k);
  c[0]! &= 248;
  c[31]! &= 127;
  c[31]! |= 64;
  return c;
}

export function generateKeyPair(): KeyPair {
  const priv = clamp(random(32));
  return { priv, pub: x25519.getPublicKey(priv) };
}

export function keyPairFromPrivate(priv: Bytes): KeyPair {
  const p = clamp(priv);
  return { priv: p, pub: x25519.getPublicKey(p) };
}

/** The 33-byte serialised public key (type byte + key). */
export function serializePub(pub: Bytes): Bytes {
  return concat(Uint8Array.of(DJB), pub);
}

/** Reads a serialised public key (33 bytes; 32 accepted from lenient peers). */
export function parsePub(b: Bytes): Bytes {
  if (b.length === 33 && b[0] === DJB) return b.slice(1);
  if (b.length === 32) return b.slice();
  throw new Error('omemo: bad public key');
}

/** X25519. Low-order points (an all-zero result) are refused. */
export function dh(priv: Bytes, pub: Bytes): Bytes {
  return x25519.getSharedSecret(priv, pub);
}

const Point = ed25519.Point;
const q = Point.Fn.ORDER;
const p = Point.Fp.ORDER;

function le(b: Bytes): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!);
  return n;
}

function toLE(n: bigint, len = 32): Bytes {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function modPow(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n;
  b %= m;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const HASH1_PREFIX = (() => {
  const b = new Uint8Array(32).fill(0xff);
  b[0] = 0xfe;
  return b;
})();

/** XEdDSA signature (64 bytes) of msg with a Curve25519 private key. */
export function xeddsaSign(priv: Bytes, msg: Bytes, nonce: Bytes = random(64)): Bytes {
  const k = le(clamp(priv)) % q;
  const E = Point.BASE.multiply(k).toBytes();
  // The Edwards key with sign bit 0: negate the scalar if E's was 1.
  const a = E[31]! & 0x80 ? (q - k) % q : k;
  const A = Uint8Array.from(E);
  A[31]! &= 0x7f;
  // r is never 0 in practice (probability 2^-252); keep the maths total anyway.
  const r = le(sha512(concat(HASH1_PREFIX, toLE(a), msg, nonce))) % q || 1n;
  const R = Point.BASE.multiply(r).toBytes();
  const h = le(sha512(concat(R, A, msg))) % q;
  const s = (r + h * a) % q;
  return concat(R, toLE(s));
}

/** Checks an XEdDSA signature against a Curve25519 public key. */
export function xeddsaVerify(pub: Bytes, msg: Bytes, sig: Bytes): boolean {
  if (pub.length !== 32 || sig.length !== 64) return false;
  const u = le(pub);
  if (u >= p || u === p - 1n) return false;
  // Birational map to Edwards: y = (u - 1) / (u + 1).
  const y = (((u - 1n + p) % p) * modPow(u + 1n, p - 2n, p)) % p;
  const A = toLE(y);
  // libsignal's older signer kept the sign bit in the signature's last byte.
  A[31]! |= sig[63]! & 0x80;
  const s = Uint8Array.from(sig);
  s[63]! &= 0x7f;
  try {
    return ed25519.verify(s, msg, A, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * OMEMO 2 publishes identity keys in Ed25519 form: the Edwards point for a
 * Montgomery u-coordinate, with sign bit 0 (as XEdDSA signs).
 */
export function edFromMont(pub: Bytes): Bytes {
  const u = le(pub);
  if (pub.length !== 32 || u >= p || u === p - 1n) throw new Error('omemo: bad public key');
  return toLE((((u - 1n + p) % p) * modPow(u + 1n, p - 2n, p)) % p);
}

/** The Montgomery u-coordinate of an Ed25519 public key (RFC 7748 §4.1). */
export function montFromEd(pub: Bytes): Bytes {
  if (pub.length !== 32) throw new Error('omemo: bad public key');
  const y = le(pub) & ((1n << 255n) - 1n);
  if (y >= p || y === 1n) throw new Error('omemo: bad public key');
  return toLE((((1n + y) % p) * modPow((1n - y + p) % p, p - 2n, p)) % p);
}

/** A plain Ed25519 signature check (OMEMO 2 bundles). */
export function ed25519Verify(pub: Bytes, msg: Bytes, sig: Bytes): boolean {
  try {
    return ed25519.verify(sig, msg, pub, { zip215: false });
  } catch {
    return false;
  }
}
