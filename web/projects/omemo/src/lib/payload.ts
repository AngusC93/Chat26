/**
 * The OMEMO 0.3 message payload: AES-128-GCM under a fresh key, whose key and
 * tag (32 bytes) are what each recipient device's ratchet session carries.
 */
import { Bytes, concat, random } from './bytes';
import { gcmDecrypt, gcmEncrypt } from './kdf';

export interface Payload {
  /** Ciphertext without the tag; absent for a key-transport message. */
  payload?: Bytes;
  iv: Bytes;
  /** key(16) || tag(16): encrypt this for every recipient device. */
  keyMaterial: Bytes;
}

export async function encryptPayload(plaintext: Bytes): Promise<Payload> {
  const key = random(16);
  const iv = random(12);
  const sealed = await gcmEncrypt(key, iv, plaintext);
  const tag = sealed.slice(sealed.length - 16);
  return { payload: sealed.slice(0, sealed.length - 16), iv, keyMaterial: concat(key, tag) };
}

/** Key material for a key-transport element (no payload): 32 random bytes. */
export function keyTransport(): Payload {
  return { iv: random(12), keyMaterial: random(32) };
}

export async function decryptPayload(
  keyMaterial: Bytes,
  iv: Bytes,
  payload: Bytes,
): Promise<Bytes> {
  let key: Bytes;
  let sealed: Bytes;
  if (keyMaterial.length >= 32) {
    key = keyMaterial.subarray(0, 16);
    sealed = concat(payload, keyMaterial.subarray(16, 32));
  } else if (keyMaterial.length === 16) {
    // Some early clients put the tag at the end of the payload instead.
    key = keyMaterial;
    sealed = payload;
  } else throw new Error('omemo: bad key material');
  try {
    return await gcmDecrypt(key, iv, sealed);
  } catch {
    throw new Error('omemo: payload does not decrypt');
  }
}
