/**
 * libsignal sessions: X3DH to start one, the double ratchet to use it, and
 * the WhisperMessage / PreKeyWhisperMessage wire formats (protocol version 3).
 *
 * State is plain data (Uint8Arrays, numbers, arrays) so it can be put in
 * IndexedDB as is. Every operation works on a copy and hands back the new
 * state only when it succeeds: a forged or garbled message leaves the stored
 * session untouched.
 */
import { Bytes, concat, equal } from './bytes';
import {
  cbcDecrypt,
  cbcEncrypt,
  deriveInitial,
  deriveRoot,
  hmacSha256,
  messageKeys,
  stepChain,
} from './kdf';
import { KeyPair, dh, generateKeyPair, parsePub, serializePub, xeddsaVerify } from './keys';
import { decode, encode, getBytes, getUint } from './protobuf';

const VERSION = 0x33;
const MAC_LEN = 8;
/** Most message keys one message may make us skip (libsignal's limit). */
export const MAX_SKIP = 2000;
/** Most skipped message keys kept per session; the oldest go first. */
export const MAX_STORED_SKIPPED = 2000;
/** Receiving chains kept for late messages from earlier ratchet steps. */
const MAX_RECEIVING_CHAINS = 5;
/** Earlier sessions kept per device for messages still in flight. */
const MAX_ARCHIVED = 40;

export interface Chain {
  /** The remote ratchet public key this chain belongs to (32 bytes). */
  ratchet: Bytes;
  key: Bytes;
  /** Index of the next message key this chain gives. */
  index: number;
}

export interface SkippedKey {
  ratchet: Bytes;
  index: number;
  seed: Bytes;
}

export interface SessionState {
  remoteIdentity: Bytes;
  localIdentity: Bytes;
  remoteRegistrationId: number;
  /** Alice's X3DH ephemeral key: identifies the session for prekey messages. */
  baseKey: Bytes;
  rootKey: Bytes;
  ourRatchet: KeyPair;
  /** The remote ratchet key our current sending chain was made with. */
  theirRatchet: Bytes;
  sending?: { key: Bytes; index: number };
  previousCounter: number;
  receiving: Chain[];
  skipped: SkippedKey[];
  /** Set until the peer answers: our messages go out as PreKeyWhisperMessages. */
  pending?: { preKeyId?: number; signedPreKeyId: number; baseKey: Bytes };
  /** OMEMO 2: messages in the previous sending chain (its pn). */
  previousCount?: number;
  /** OMEMO 2: the associated data, Encode(IK_A) || Encode(IK_B). */
  ad?: Bytes;
}

/** The ratchet's message header, as both wire formats carry it. */
export interface RatchetHeader {
  ratchet: Bytes;
  counter: number;
  /** Index of the last message on the sender's previous chain (pn - 1). */
  previousCounter: number;
}

/** All sessions with one remote device; [0] is the current one. */
export interface SessionRecord {
  sessions: SessionState[];
}

export interface PreKeyBundle {
  /** 32-byte identity public key. */
  identityKey: Bytes;
  signedPreKey: { id: number; pub: Bytes; signature: Bytes };
  preKey?: { id: number; pub: Bytes };
  registrationId: number;
}

export interface LocalIdentity {
  identity: KeyPair;
  registrationId: number;
}

/** What a PreKeyWhisperMessage needs from local key storage. */
export interface PreKeySource {
  signedPreKey(id: number): Promise<KeyPair | undefined>;
  preKey(id: number): Promise<KeyPair | undefined>;
}

export class SessionError extends Error {
  constructor(
    message: string,
    readonly code:
      | 'bad-signature'
      | 'bad-mac'
      | 'bad-message'
      | 'no-session'
      | 'duplicate'
      | 'too-far'
      | 'unknown-prekey'
      | 'untrusted',
  ) {
    super(`omemo: ${message}`);
    this.name = 'SessionError';
  }
}

export const clone = <T>(x: T): T => structuredClone(x);

/* ---------------- X3DH ---------------- */

/** Alice: starts a session from the peer's published bundle. */
export function initiate(
  local: LocalIdentity,
  bundle: PreKeyBundle,
  ephemeral = generateKeyPair(),
): SessionState {
  const spk = bundle.signedPreKey;
  if (!xeddsaVerify(bundle.identityKey, serializePub(spk.pub), spk.signature))
    throw new SessionError('signed prekey signature does not verify', 'bad-signature');
  const parts = [
    new Uint8Array(32).fill(0xff),
    dh(local.identity.priv, spk.pub),
    dh(ephemeral.priv, bundle.identityKey),
    dh(ephemeral.priv, spk.pub),
  ];
  if (bundle.preKey) parts.push(dh(ephemeral.priv, bundle.preKey.pub));
  const [root] = deriveInitial(concat(...parts));
  const ourRatchet = generateKeyPair();
  const [rootKey, chainKey] = deriveRoot(root, dh(ourRatchet.priv, spk.pub));
  return {
    remoteIdentity: bundle.identityKey.slice(),
    localIdentity: local.identity.pub.slice(),
    remoteRegistrationId: bundle.registrationId,
    baseKey: ephemeral.pub,
    rootKey,
    ourRatchet,
    theirRatchet: spk.pub.slice(),
    sending: { key: chainKey, index: 0 },
    previousCounter: 0,
    receiving: [],
    skipped: [],
    pending: { preKeyId: bundle.preKey?.id, signedPreKeyId: spk.id, baseKey: ephemeral.pub },
  };
}

/** Bob: the session a PreKeyWhisperMessage starts. */
function respond(
  local: LocalIdentity,
  signedPreKey: KeyPair,
  preKey: KeyPair | undefined,
  theirIdentity: Bytes,
  baseKey: Bytes,
  registrationId: number,
): SessionState {
  const parts = [
    new Uint8Array(32).fill(0xff),
    dh(signedPreKey.priv, theirIdentity),
    dh(local.identity.priv, baseKey),
    dh(signedPreKey.priv, baseKey),
  ];
  if (preKey) parts.push(dh(preKey.priv, baseKey));
  const [rootKey] = deriveInitial(concat(...parts));
  return {
    remoteIdentity: theirIdentity.slice(),
    localIdentity: local.identity.pub.slice(),
    remoteRegistrationId: registrationId,
    baseKey: baseKey.slice(),
    rootKey,
    // Bob's first ratchet key is his signed prekey; the first message from
    // Alice steps the ratchet before he can send.
    ourRatchet: clone(signedPreKey),
    theirRatchet: baseKey.slice(),
    previousCounter: 0,
    receiving: [],
    skipped: [],
  };
}

/* ---------------- wire formats ---------------- */

interface WhisperMessage {
  ratchet: Bytes;
  counter: number;
  previousCounter: number;
  ciphertext: Bytes;
  /** Version byte + protobuf: what the MAC covers. */
  signed: Bytes;
  mac: Bytes;
}

function parseWhisper(b: Bytes): WhisperMessage {
  if (b.length < 1 + MAC_LEN) throw new SessionError('message too short', 'bad-message');
  checkVersion(b[0]!);
  const signed = b.subarray(0, b.length - MAC_LEN);
  let m;
  try {
    m = decode(signed.subarray(1));
  } catch (e) {
    throw new SessionError(String((e as Error).message), 'bad-message');
  }
  const ratchet = getBytes(m, 1);
  const counter = getUint(m, 2);
  const ciphertext = getBytes(m, 4);
  if (!ratchet || counter === undefined || !ciphertext)
    throw new SessionError('incomplete message', 'bad-message');
  return {
    ratchet: pub(ratchet),
    counter,
    previousCounter: getUint(m, 3) ?? 0,
    ciphertext,
    signed: signed.slice(),
    mac: b.slice(b.length - MAC_LEN),
  };
}

interface PreKeyMessage {
  registrationId: number;
  preKeyId?: number;
  signedPreKeyId: number;
  baseKey: Bytes;
  identityKey: Bytes;
  message: Bytes;
}

function parsePreKey(b: Bytes): PreKeyMessage {
  if (b.length < 2) throw new SessionError('message too short', 'bad-message');
  checkVersion(b[0]!);
  let m;
  try {
    m = decode(b.subarray(1));
  } catch (e) {
    throw new SessionError(String((e as Error).message), 'bad-message');
  }
  const signedPreKeyId = getUint(m, 6);
  const baseKey = getBytes(m, 2);
  const identityKey = getBytes(m, 3);
  const message = getBytes(m, 4);
  if (signedPreKeyId === undefined || !baseKey || !identityKey || !message)
    throw new SessionError('incomplete prekey message', 'bad-message');
  return {
    registrationId: getUint(m, 5) ?? 0,
    preKeyId: getUint(m, 1),
    signedPreKeyId,
    baseKey: pub(baseKey),
    identityKey: pub(identityKey),
    message,
  };
}

function pub(b: Bytes): Bytes {
  try {
    return parsePub(b);
  } catch {
    throw new SessionError('bad public key', 'bad-message');
  }
}

function checkVersion(v: number): void {
  // High nibble: the sender's current version; low: the oldest it accepts.
  if (v >> 4 < 3 || (v & 0xf) > 3)
    throw new SessionError(`unsupported version ${v.toString(16)}`, 'bad-message');
}

function mac(
  keys: { mac: Bytes },
  senderIdentity: Bytes,
  receiverIdentity: Bytes,
  signed: Bytes,
): Bytes {
  return hmacSha256(
    keys.mac,
    concat(serializePub(senderIdentity), serializePub(receiverIdentity), signed),
  ).slice(0, MAC_LEN);
}

/* ---------------- encrypt ---------------- */

export interface Encrypted {
  /** true for a PreKeyWhisperMessage (OMEMO's prekey='true'). */
  preKey: boolean;
  body: Bytes;
}

/** Encrypts with the current session; returns the new record and the message. */
export async function encrypt(
  record: SessionRecord,
  local: LocalIdentity,
  plaintext: Bytes,
): Promise<{ record: SessionRecord; message: Encrypted }> {
  if (!record.sessions[0]) throw new SessionError('no session', 'no-session');
  const rec = clone(record);
  const s = rec.sessions[0]!;
  if (!s.sending) throw new SessionError('session cannot send yet', 'no-session');
  const [seed, next] = stepChain(s.sending.key);
  const counter = s.sending.index;
  s.sending = { key: next, index: counter + 1 };
  const keys = messageKeys(seed);
  const ciphertext = await cbcEncrypt(keys.cipher, keys.iv, plaintext);
  const signed = concat(
    Uint8Array.of(VERSION),
    encode([
      [1, serializePub(s.ourRatchet.pub)],
      [2, counter],
      [3, s.previousCounter],
      [4, ciphertext],
    ]),
  );
  const whisper = concat(signed, mac(keys, local.identity.pub, s.remoteIdentity, signed));
  if (!s.pending) return { record: rec, message: { preKey: false, body: whisper } };
  const body = concat(
    Uint8Array.of(VERSION),
    encode([
      [5, local.registrationId],
      [1, s.pending.preKeyId],
      [6, s.pending.signedPreKeyId],
      [2, serializePub(s.pending.baseKey)],
      [3, serializePub(local.identity.pub)],
      [4, whisper],
    ]),
  );
  return { record: rec, message: { preKey: true, body } };
}

/* ---------------- decrypt ---------------- */

export interface Decrypted {
  record: SessionRecord;
  plaintext: Bytes;
  /** The one-time prekey this message used up: remove it and publish a new one. */
  usedPreKeyId?: number;
  /** The sender's identity key (32 bytes): check trust before showing the message. */
  identityKey: Bytes;
}

/** Decrypts a WhisperMessage with any of the sessions in the record. */
export async function decryptMessage(
  record: SessionRecord,
  local: LocalIdentity,
  body: Bytes,
): Promise<Decrypted> {
  const msg = parseWhisper(body);
  let firstError: unknown = new SessionError('no session', 'no-session');
  for (let i = 0; i < record.sessions.length; i++) {
    try {
      const s = await decryptWith(record.sessions[i]!, local, msg);
      return {
        record: promote(record, i, s),
        plaintext: s.plaintext,
        identityKey: s.state.remoteIdentity,
      };
    } catch (e) {
      // A replayed message or one too far ahead is about this session, and
      // must not be retried on older ones.
      if (e instanceof SessionError && (e.code === 'duplicate' || e.code === 'too-far')) throw e;
      if (i === 0) firstError = e;
    }
  }
  throw firstError;
}

/**
 * Decrypts a PreKeyWhisperMessage, starting a session from it unless one with
 * the same base key exists. Trust is the caller's: check identityKey.
 */
export async function decryptPreKeyMessage(
  record: SessionRecord,
  local: LocalIdentity,
  keys: PreKeySource,
  body: Bytes,
): Promise<Decrypted> {
  const pk = parsePreKey(body);
  const msg = parseWhisper(pk.message);
  const existing = record.sessions.findIndex((s) => equal(s.baseKey, pk.baseKey));
  if (existing >= 0) {
    const s = await decryptWith(record.sessions[existing]!, local, msg);
    return {
      record: promote(record, existing, s),
      plaintext: s.plaintext,
      identityKey: s.state.remoteIdentity,
    };
  }
  const spk = await keys.signedPreKey(pk.signedPreKeyId);
  if (!spk) throw new SessionError(`unknown signed prekey ${pk.signedPreKeyId}`, 'unknown-prekey');
  let opk: KeyPair | undefined;
  // Some encoders write 0 for "no one-time prekey"; ours start at 1.
  if (pk.preKeyId === 0 && !(await keys.preKey(0))) pk.preKeyId = undefined;
  if (pk.preKeyId !== undefined) {
    opk = await keys.preKey(pk.preKeyId);
    // Without the one-time key the shared secret would be wrong anyway; it
    // was used or replaced, so the message is a replay or very late.
    if (!opk) throw new SessionError(`unknown prekey ${pk.preKeyId}`, 'unknown-prekey');
  }
  const fresh = respond(local, spk, opk, pk.identityKey, pk.baseKey, pk.registrationId);
  const s = await decryptWith(fresh, local, msg);
  const sessions = [s.state, ...record.sessions].slice(0, MAX_ARCHIVED + 1);
  return {
    record: { sessions },
    plaintext: s.plaintext,
    usedPreKeyId: pk.preKeyId,
    identityKey: s.state.remoteIdentity,
  };
}

export function promote(
  record: SessionRecord,
  i: number,
  s: { state: SessionState },
): SessionRecord {
  const sessions = record.sessions.slice();
  sessions.splice(i, 1);
  return { sessions: [s.state, ...sessions] };
}

async function decryptWith(
  state: SessionState,
  local: LocalIdentity,
  msg: WhisperMessage,
): Promise<{ state: SessionState; plaintext: Bytes }> {
  const s = clone(state);
  const seed = takeMessageKey(s, msg);
  const keys = messageKeys(seed);
  if (!equal(mac(keys, s.remoteIdentity, local.identity.pub, msg.signed), msg.mac))
    throw new SessionError('bad MAC', 'bad-mac');
  let plaintext: Bytes;
  try {
    plaintext = await cbcDecrypt(keys.cipher, keys.iv, msg.ciphertext);
  } catch {
    throw new SessionError('cannot decrypt', 'bad-message');
  }
  // The peer has our ratchet key, so they have a session: stop sending prekey messages.
  delete s.pending;
  return { state: s, plaintext };
}

/** Finds or derives the message key for msg, updating s's chains. */
export function takeMessageKey(
  s: SessionState,
  msg: RatchetHeader,
  root: (rootKey: Bytes, dhOut: Bytes) => [Bytes, Bytes] = deriveRoot,
): Bytes {
  const skippedAt = s.skipped.findIndex(
    (k) => k.index === msg.counter && equal(k.ratchet, msg.ratchet),
  );
  if (skippedAt >= 0) {
    const [k] = s.skipped.splice(skippedAt, 1);
    return k!.seed;
  }
  let chain = s.receiving.find((c) => equal(c.ratchet, msg.ratchet));
  if (!chain) {
    // A new ratchet key from the peer: finish the old chain, then step.
    const old = s.receiving.find((c) => equal(c.ratchet, s.theirRatchet));
    // previousCounter is the index of the last message on the old chain.
    if (old) skipTo(s, old, msg.previousCounter + 1);
    const [root1, recvKey] = root(s.rootKey, dh(s.ourRatchet.priv, msg.ratchet));
    chain = { ratchet: msg.ratchet.slice(), key: recvKey, index: 0 };
    s.previousCounter = s.sending ? Math.max(s.sending.index - 1, 0) : 0;
    s.previousCount = s.sending?.index ?? 0;
    s.ourRatchet = generateKeyPair();
    const [root2, sendKey] = root(root1, dh(s.ourRatchet.priv, msg.ratchet));
    s.rootKey = root2;
    s.sending = { key: sendKey, index: 0 };
    s.theirRatchet = msg.ratchet.slice();
    s.receiving = [chain, ...s.receiving].slice(0, MAX_RECEIVING_CHAINS);
  }
  if (msg.counter < chain.index) throw new SessionError('message key already used', 'duplicate');
  skipTo(s, chain, msg.counter);
  const [seed, next] = stepChain(chain.key);
  chain.key = next;
  chain.index++;
  return seed;
}

/** Advances chain to index `to`, keeping the keys passed over. */
function skipTo(s: SessionState, chain: Chain, to: number): void {
  if (to - chain.index > MAX_SKIP) throw new SessionError('message too far ahead', 'too-far');
  while (chain.index < to) {
    const [seed, next] = stepChain(chain.key);
    s.skipped.push({ ratchet: chain.ratchet, index: chain.index, seed });
    chain.key = next;
    chain.index++;
  }
  if (s.skipped.length > MAX_STORED_SKIPPED)
    s.skipped.splice(0, s.skipped.length - MAX_STORED_SKIPPED);
}
