/** The key derivations and symmetric primitives of the libsignal ratchet. */
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { Bytes, buf, utf8 } from './bytes';

const ZERO32 = new Uint8Array(32);

export const hmacSha256 = (key: Bytes, data: Bytes): Bytes => hmac(sha256, key, data);

/** X3DH master secret → [rootKey, chainKey]. */
export function deriveInitial(master: Bytes): [Bytes, Bytes] {
  const out = hkdf(sha256, master, ZERO32, utf8('WhisperText'), 64);
  return [out.slice(0, 32), out.slice(32)];
}

/** Root ratchet step: (rootKey, DH output) → [newRootKey, chainKey]. */
export function deriveRoot(rootKey: Bytes, dhOut: Bytes): [Bytes, Bytes] {
  const out = hkdf(sha256, dhOut, rootKey, utf8('WhisperRatchet'), 64);
  return [out.slice(0, 32), out.slice(32)];
}

/** Chain step: chainKey → [messageKeySeed, nextChainKey]. */
export function stepChain(chainKey: Bytes): [Bytes, Bytes] {
  return [hmacSha256(chainKey, Uint8Array.of(1)), hmacSha256(chainKey, Uint8Array.of(2))];
}

export interface MessageKeys {
  cipher: Bytes;
  mac: Bytes;
  iv: Bytes;
}

export function messageKeys(seed: Bytes): MessageKeys {
  const out = hkdf(sha256, seed, ZERO32, utf8('WhisperMessageKeys'), 80);
  return { cipher: out.slice(0, 32), mac: out.slice(32, 64), iv: out.slice(64, 80) };
}

async function cbcKey(key: Bytes, use: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', buf(key), 'AES-CBC', false, [use]);
}

/** AES-256-CBC with PKCS#7 padding. */
export async function cbcEncrypt(key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  const k = await cbcKey(key, 'encrypt');
  return new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-CBC', iv: buf(iv) }, k, buf(data)),
  );
}

export async function cbcDecrypt(key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  const k = await cbcKey(key, 'decrypt');
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-CBC', iv: buf(iv) }, k, buf(data)),
  );
}

/** AES-GCM with a 128-bit tag; returns ciphertext || tag. */
export async function gcmEncrypt(key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  const k = await crypto.subtle.importKey('raw', buf(key), 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: buf(iv) }, k, buf(data)),
  );
}

/** AES-GCM decryption of ciphertext || tag; throws if the tag is wrong. */
export async function gcmDecrypt(key: Bytes, iv: Bytes, data: Bytes): Promise<Bytes> {
  const k = await crypto.subtle.importKey('raw', buf(key), 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf(iv) }, k, buf(data)),
  );
}
