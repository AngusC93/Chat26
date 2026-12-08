/**
 * Encrypted file sharing as OMEMO clients do it (the "aesgcm://" scheme
 * Conversations introduced): the file is AES-256-GCM encrypted, uploaded as
 * is, and shared, inside an OMEMO message, as aesgcm://host/path#<iv><key>
 * in hex. The upload server only ever sees ciphertext.
 */
import { Bytes, fromHex, random, toHex } from './bytes';
import { gcmDecrypt, gcmEncrypt } from './kdf';

const LINK = /^aesgcm:\/\/([^\s#]+)#([0-9a-f]{88}|[0-9a-f]{96})$/i;

export async function encryptFile(plain: Bytes): Promise<{ ciphertext: Bytes; fragment: string }> {
  const iv = random(12);
  const key = random(32);
  return { ciphertext: await gcmEncrypt(key, iv, plain), fragment: toHex(iv) + toHex(key) };
}

/** The link to share for an uploaded encrypted file. */
export function aesgcmLink(httpsUrl: string, fragment: string): string {
  const hash = httpsUrl.indexOf('#');
  const base = hash < 0 ? httpsUrl : httpsUrl.slice(0, hash);
  return base.replace(/^https:\/\//, 'aesgcm://') + '#' + fragment;
}

/** Whether a message body is (only) an encrypted-file link. */
export function isAesgcmLink(s: string): boolean {
  return LINK.test(s.trim());
}

/** The https URL the ciphertext is fetched from. */
export function aesgcmSource(link: string): string {
  const m = LINK.exec(link.trim());
  if (!m) throw new Error('omemo: not an aesgcm link');
  return `https://${m[1]}`;
}

export async function decryptFile(ciphertext: Bytes, link: string): Promise<Bytes> {
  const m = LINK.exec(link.trim());
  if (!m) throw new Error('omemo: not an aesgcm link');
  const f = fromHex(m[2]!);
  // 12-byte IVs now; some older clients used 16.
  const ivLen = f.length - 32;
  try {
    return await gcmDecrypt(f.subarray(ivLen), f.subarray(0, ivLen), ciphertext);
  } catch {
    throw new Error('The file arrived damaged or was changed.');
  }
}

/**
 * Fetches and decrypts a shared encrypted file. resolve turns the https
 * source into the URL to fetch (a download ticket for a marked file).
 */
export async function fetchEncryptedFile(
  link: string,
  signal?: AbortSignal,
  resolve: (url: string) => Promise<string> = async (u) => u,
): Promise<Bytes> {
  const r = await fetch(await resolve(aesgcmSource(link)), { signal, credentials: 'omit' });
  if (!r.ok) throw new Error(`The file could not be fetched (${r.status}).`);
  return decryptFile(new Uint8Array(await r.arrayBuffer()), link);
}
