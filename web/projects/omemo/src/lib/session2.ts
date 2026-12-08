/**
 * OMEMO 2 (XEP-0384 0.8+, urn:xmpp:omemo:2) sessions: the same double
 * ratchet as libsignal with OMEMO's own KDF labels, AES-256-CBC with a
 * 16-byte HMAC over Encode(IK_A) || Encode(IK_B) || OMEMOMessage, and the
 * OMEMOMessage / OMEMOAuthenticatedMessage / OMEMOKeyExchange formats.
 *
 * Identity keys stay Curve25519 internally (XEdDSA signs with them); the
 * wire carries their Ed25519 form.
 */
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { Bytes, concat, equal, utf8 } from './bytes';
import { cbcDecrypt, cbcEncrypt, hmacSha256, stepChain } from './kdf';
import {
  KeyPair,
  dh,
  ed25519Verify,
  edFromMont,
  generateKeyPair,
  montFromEd,
  xeddsaSign,
} from './keys';
import { decode, encode, getBytes, getUint } from './protobuf';
import {
  Decrypted,
  LocalIdentity,
  PreKeySource,
  RatchetHeader,
  SessionError,
  SessionRecord,
  SessionState,
  clone,
  promote,
  takeMessageKey,
} from './session';

const ZERO32 = new Uint8Array(32);
const MAC_LEN = 16;
const MAX_ARCHIVED = 40;

export const NS_OMEMO2 = 'urn:xmpp:omemo:2';

export function rootStep2(rootKey: Bytes, dhOut: Bytes): [Bytes, Bytes] {
  const out = hkdf(sha256, dhOut, rootKey, utf8('OMEMO Root Chain'), 64);
  return [out.slice(0, 32), out.slice(32)];
}

function keys80(ikm: Bytes, info: string): { cipher: Bytes; mac: Bytes; iv: Bytes } {
  const out = hkdf(sha256, ikm, ZERO32, utf8(info), 80);
  return { cipher: out.slice(0, 32), mac: out.slice(32, 64), iv: out.slice(64, 80) };
}

function x3dh(parts: Bytes[]): Bytes {
  return hkdf(
    sha256,
    concat(new Uint8Array(32).fill(0xff), ...parts),
    ZERO32,
    utf8('OMEMO X3DH'),
    32,
  );
}

/** A peer device's OMEMO 2 bundle, keys as published. */
export interface Bundle2 {
  /** Ed25519 identity key. */
  ik: Bytes;
  spk: { id: number; pub: Bytes; signature: Bytes };
  preKey: { id: number; pub: Bytes };
}

/** Our identity key as OMEMO 2 publishes it. */
export const identity2 = (local: LocalIdentity): Bytes => edFromMont(local.identity.pub);

/** The signature over a signed prekey for an OMEMO 2 bundle. */
export const signPreKey2 = (local: LocalIdentity, spkPub: Bytes): Bytes =>
  xeddsaSign(local.identity.priv, spkPub);

/** Alice: starts a session from an OMEMO 2 bundle. */
export function initiate2(
  local: LocalIdentity,
  b: Bundle2,
  ephemeral = generateKeyPair(),
): SessionState {
  if (!ed25519Verify(b.ik, b.spk.pub, b.spk.signature))
    throw new SessionError('signed prekey signature does not verify', 'bad-signature');
  let theirIK: Bytes;
  try {
    theirIK = montFromEd(b.ik);
  } catch {
    throw new SessionError('bad identity key', 'bad-message');
  }
  const root = x3dh([
    dh(local.identity.priv, b.spk.pub),
    dh(ephemeral.priv, theirIK),
    dh(ephemeral.priv, b.spk.pub),
    dh(ephemeral.priv, b.preKey.pub),
  ]);
  const ourRatchet = generateKeyPair();
  const [rootKey, chainKey] = rootStep2(root, dh(ourRatchet.priv, b.spk.pub));
  return {
    remoteIdentity: theirIK,
    localIdentity: local.identity.pub.slice(),
    remoteRegistrationId: 0,
    baseKey: ephemeral.pub,
    rootKey,
    ourRatchet,
    theirRatchet: b.spk.pub.slice(),
    sending: { key: chainKey, index: 0 },
    previousCounter: 0,
    previousCount: 0,
    receiving: [],
    skipped: [],
    pending: { preKeyId: b.preKey.id, signedPreKeyId: b.spk.id, baseKey: ephemeral.pub },
    ad: concat(identity2(local), b.ik),
  };
}

/* ---------------- wire formats ---------------- */

interface Message2 extends RatchetHeader {
  /** The OMEMOMessage bytes the MAC covers. */
  message: Bytes;
  ciphertext: Bytes;
  mac: Bytes;
}

function bad(e: unknown): never {
  throw new SessionError(String((e as Error).message ?? e), 'bad-message');
}

function parseAuthenticated(b: Bytes): Message2 {
  let outer, inner;
  try {
    outer = decode(b);
  } catch (e) {
    bad(e);
  }
  const mac = getBytes(outer, 1);
  const message = getBytes(outer, 2);
  if (!mac || !message) throw new SessionError('incomplete message', 'bad-message');
  try {
    inner = decode(message);
  } catch (e) {
    bad(e);
  }
  const n = getUint(inner, 1);
  const pn = getUint(inner, 2);
  const ratchet = getBytes(inner, 3);
  const ciphertext = getBytes(inner, 4);
  if (n === undefined || pn === undefined || ratchet?.length !== 32 || !ciphertext)
    throw new SessionError('incomplete message', 'bad-message');
  return { ratchet, counter: n, previousCounter: pn - 1, message, ciphertext, mac };
}

interface KeyExchange2 {
  pkId: number;
  spkId: number;
  ik: Bytes;
  ek: Bytes;
  message: Bytes;
}

function parseKeyExchange(b: Bytes): KeyExchange2 {
  let m;
  try {
    m = decode(b);
  } catch (e) {
    bad(e);
  }
  const pkId = getUint(m, 1);
  const spkId = getUint(m, 2);
  const ik = getBytes(m, 3);
  const ek = getBytes(m, 4);
  const message = getBytes(m, 5);
  if (
    pkId === undefined ||
    spkId === undefined ||
    ik?.length !== 32 ||
    ek?.length !== 32 ||
    !message
  )
    throw new SessionError('incomplete key exchange', 'bad-message');
  return { pkId, spkId, ik, ek, message };
}

/* ---------------- encrypt / decrypt ---------------- */

export interface Encrypted2 {
  /** kex='true': an OMEMOKeyExchange. */
  kex: boolean;
  body: Bytes;
}

/** Encrypts key material (48 bytes, or 32 zero bytes) with the current session. */
export async function encrypt2(
  record: SessionRecord,
  local: LocalIdentity,
  plaintext: Bytes,
): Promise<{ record: SessionRecord; message: Encrypted2 }> {
  if (!record.sessions[0]?.ad) throw new SessionError('no session', 'no-session');
  const rec = clone(record);
  const s = rec.sessions[0]!;
  if (!s.sending) throw new SessionError('session cannot send yet', 'no-session');
  const [seed, next] = stepChain(s.sending.key);
  const n = s.sending.index;
  s.sending = { key: next, index: n + 1 };
  const k = keys80(seed, 'OMEMO Message Key Material');
  const ciphertext = await cbcEncrypt(k.cipher, k.iv, plaintext);
  const message = encode([
    [1, n],
    [2, s.previousCount ?? 0],
    [3, s.ourRatchet.pub],
    [4, ciphertext],
  ]);
  const mac = hmacSha256(k.mac, concat(s.ad!, message)).slice(0, MAC_LEN);
  const auth = encode([
    [1, mac],
    [2, message],
  ]);
  if (!s.pending) return { record: rec, message: { kex: false, body: auth } };
  const body = encode([
    [1, s.pending.preKeyId ?? 0],
    [2, s.pending.signedPreKeyId],
    [3, identity2(local)],
    [4, s.pending.baseKey],
    [5, auth],
  ]);
  return { record: rec, message: { kex: true, body } };
}

async function decryptWith(
  state: SessionState,
  msg: Message2,
): Promise<{ state: SessionState; plaintext: Bytes }> {
  if (!state.ad) throw new SessionError('not an OMEMO 2 session', 'no-session');
  const s = clone(state);
  const seed = takeMessageKey(s, msg, rootStep2);
  const k = keys80(seed, 'OMEMO Message Key Material');
  if (!equal(hmacSha256(k.mac, concat(s.ad!, msg.message)).slice(0, MAC_LEN), msg.mac))
    throw new SessionError('bad MAC', 'bad-mac');
  let plaintext: Bytes;
  try {
    plaintext = await cbcDecrypt(k.cipher, k.iv, msg.ciphertext);
  } catch {
    throw new SessionError('cannot decrypt', 'bad-message');
  }
  delete s.pending;
  return { state: s, plaintext };
}

/** Decrypts an OMEMOAuthenticatedMessage (kex='false'). */
export async function decryptMessage2(record: SessionRecord, body: Bytes): Promise<Decrypted> {
  const msg = parseAuthenticated(body);
  let firstError: unknown = new SessionError('no session', 'no-session');
  for (let i = 0; i < record.sessions.length; i++) {
    try {
      const s = await decryptWith(record.sessions[i]!, msg);
      return {
        record: promote(record, i, s),
        plaintext: s.plaintext,
        identityKey: s.state.remoteIdentity,
      };
    } catch (e) {
      if (e instanceof SessionError && (e.code === 'duplicate' || e.code === 'too-far')) throw e;
      if (i === 0) firstError = e;
    }
  }
  throw firstError;
}

/** Decrypts an OMEMOKeyExchange (kex='true'), starting a session unless one with its ek exists. */
export async function decryptKeyExchange2(
  record: SessionRecord,
  local: LocalIdentity,
  keys: PreKeySource,
  body: Bytes,
): Promise<Decrypted> {
  const kx = parseKeyExchange(body);
  const msg = parseAuthenticated(kx.message);
  const existing = record.sessions.findIndex((s) => s.ad && equal(s.baseKey, kx.ek));
  if (existing >= 0) {
    const s = await decryptWith(record.sessions[existing]!, msg);
    return {
      record: promote(record, existing, s),
      plaintext: s.plaintext,
      identityKey: s.state.remoteIdentity,
    };
  }
  const spk = await keys.signedPreKey(kx.spkId);
  if (!spk) throw new SessionError(`unknown signed prekey ${kx.spkId}`, 'unknown-prekey');
  const opk: KeyPair | undefined = await keys.preKey(kx.pkId);
  if (!opk) throw new SessionError(`unknown prekey ${kx.pkId}`, 'unknown-prekey');
  let theirIK: Bytes;
  try {
    theirIK = montFromEd(kx.ik);
  } catch {
    throw new SessionError('bad identity key', 'bad-message');
  }
  const rootKey = x3dh([
    dh(spk.priv, theirIK),
    dh(local.identity.priv, kx.ek),
    dh(spk.priv, kx.ek),
    dh(opk.priv, kx.ek),
  ]);
  const fresh: SessionState = {
    remoteIdentity: theirIK,
    localIdentity: local.identity.pub.slice(),
    remoteRegistrationId: 0,
    baseKey: kx.ek.slice(),
    rootKey,
    ourRatchet: clone(spk),
    theirRatchet: kx.ek.slice(),
    previousCounter: 0,
    previousCount: 0,
    receiving: [],
    skipped: [],
    ad: concat(kx.ik, identity2(local)),
  };
  const s = await decryptWith(fresh, msg);
  return {
    record: { sessions: [s.state, ...record.sessions].slice(0, MAX_ARCHIVED + 1) },
    plaintext: s.plaintext,
    usedPreKeyId: kx.pkId,
    identityKey: s.state.remoteIdentity,
  };
}

/* ---------------- payload ---------------- */

export interface Payload2 {
  /** Absent for an empty (session management) message. */
  payload?: Bytes;
  /** key(32) || hmac(16), or 32 zero bytes: encrypt this for every device. */
  keyMaterial: Bytes;
}

export async function encryptPayload2(plaintext: Bytes): Promise<Payload2> {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const k = keys80(key, 'OMEMO Payload');
  const payload = await cbcEncrypt(k.cipher, k.iv, plaintext);
  const tag = hmacSha256(k.mac, payload).slice(0, MAC_LEN);
  return { payload, keyMaterial: concat(key, tag) };
}

export const emptyPayload2 = (): Payload2 => ({ keyMaterial: new Uint8Array(32) });

export async function decryptPayload2(keyMaterial: Bytes, payload: Bytes): Promise<Bytes> {
  if (keyMaterial.length !== 48) throw new Error('omemo: bad key material');
  const k = keys80(keyMaterial.subarray(0, 32), 'OMEMO Payload');
  if (!equal(hmacSha256(k.mac, payload).slice(0, MAC_LEN), keyMaterial.subarray(32)))
    throw new Error('omemo: payload does not authenticate');
  try {
    return await cbcDecrypt(k.cipher, k.iv, payload);
  } catch {
    throw new Error('omemo: payload does not decrypt');
  }
}
