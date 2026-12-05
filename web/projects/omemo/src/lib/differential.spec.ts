// Differential tests against the GPL libsignal TypeScript port. The port is a
// devDependency used only here; it is never imported by library code.
import {
  KeyHelper,
  SessionBuilder,
  SessionCipher,
  SignalProtocolAddress,
  type KeyPairType,
  type StorageType,
} from '@privacyresearch/libsignal-protocol-typescript';
import { describe, expect, it } from 'vitest';
import { Bytes, utf8 } from './bytes';
import { KeyPair, generateKeyPair, parsePub, serializePub, xeddsaSign } from './keys';
import {
  LocalIdentity,
  SessionError,
  SessionRecord,
  decryptMessage,
  decryptPreKeyMessage,
  encrypt,
  initiate,
} from './session';

const ab = (b: Bytes): ArrayBuffer => b.slice().buffer as ArrayBuffer;
const u8 = (b: ArrayBuffer): Bytes => new Uint8Array(b);
const bin = (b: Bytes): string => String.fromCharCode(...b);
const unbin = (s: string): Bytes => Uint8Array.from(s, (c) => c.charCodeAt(0));
const text = (b: ArrayBuffer | Bytes) => new TextDecoder().decode(b);

/** The port's side: its in-memory storage and a cipher towards us. */
class Theirs {
  identity!: KeyPairType;
  readonly registrationId = KeyHelper.generateRegistrationId();
  private readonly kv = new Map<string, unknown>();
  readonly store: StorageType = {
    getIdentityKeyPair: async () => this.identity,
    getLocalRegistrationId: async () => this.registrationId,
    isTrustedIdentity: async () => true,
    saveIdentity: async () => true,
    loadPreKey: async (id) => this.kv.get(`pk${id}`) as KeyPairType | undefined,
    storePreKey: async (id, kp) => void this.kv.set(`pk${id}`, kp),
    removePreKey: async (id) => void this.kv.delete(`pk${id}`),
    loadSignedPreKey: async (id) => this.kv.get(`spk${id}`) as KeyPairType | undefined,
    storeSignedPreKey: async (id, kp) => void this.kv.set(`spk${id}`, kp),
    removeSignedPreKey: async (id) => void this.kv.delete(`spk${id}`),
    loadSession: async (a) => this.kv.get(`s${a}`) as string | undefined,
    storeSession: async (a, r) => void this.kv.set(`s${a}`, r),
  };
  readonly peer = new SignalProtocolAddress('ours', 1);
  cipher = new SessionCipher(this.store, this.peer);

  static async create(): Promise<Theirs> {
    const t = new Theirs();
    t.identity = await KeyHelper.generateIdentityKeyPair();
    return t;
  }

  /** Publishes a bundle as our library reads it. */
  async bundle(withPreKey = true) {
    const spk = await KeyHelper.generateSignedPreKey(this.identity, 7);
    await this.store.storeSignedPreKey(7, spk.keyPair);
    const pk = await KeyHelper.generatePreKey(42);
    await this.store.storePreKey(42, pk.keyPair);
    return {
      identityKey: parsePub(u8(this.identity.pubKey)),
      signedPreKey: { id: 7, pub: parsePub(u8(spk.keyPair.pubKey)), signature: u8(spk.signature) },
      preKey: withPreKey ? { id: 42, pub: parsePub(u8(pk.keyPair.pubKey)) } : undefined,
      registrationId: this.registrationId,
    };
  }

  async encrypt(s: string): Promise<{ preKey: boolean; body: Bytes }> {
    const m = await this.cipher.encrypt(ab(utf8(s)));
    return { preKey: m.type === 3, body: unbin(m.body!) };
  }

  async decrypt(m: { preKey: boolean; body: Bytes }): Promise<string> {
    const p = m.preKey
      ? await this.cipher.decryptPreKeyWhisperMessage(bin(m.body), 'binary')
      : await this.cipher.decryptWhisperMessage(bin(m.body), 'binary');
    return text(p);
  }
}

/** Our side, holding its record and prekeys the way the store will. */
class Ours {
  readonly local: LocalIdentity = { identity: generateKeyPair(), registrationId: 1 };
  record: SessionRecord = { sessions: [] };
  readonly signed = new Map<number, KeyPair>();
  readonly preKeys = new Map<number, KeyPair>();
  used: number[] = [];

  ownBundle(withPreKey = true) {
    const spk = generateKeyPair();
    this.signed.set(3, spk);
    const pk = generateKeyPair();
    if (withPreKey) this.preKeys.set(9, pk);
    return {
      identityKey: ab(serializePub(this.local.identity.pub)),
      registrationId: this.local.registrationId,
      signedPreKey: {
        keyId: 3,
        publicKey: ab(serializePub(spk.pub)),
        signature: ab(xeddsaSign(this.local.identity.priv, serializePub(spk.pub))),
      },
      preKey: withPreKey ? { keyId: 9, publicKey: ab(serializePub(pk.pub)) } : undefined,
    };
  }

  async encrypt(s: string) {
    const r = await encrypt(this.record, this.local, utf8(s));
    this.record = r.record;
    return r.message;
  }

  async decrypt(m: { preKey: boolean; body: Bytes }): Promise<string> {
    const r = m.preKey
      ? await decryptPreKeyMessage(
          this.record,
          this.local,
          {
            signedPreKey: async (id) => this.signed.get(id),
            preKey: async (id) => this.preKeys.get(id),
          },
          m.body,
        )
      : await decryptMessage(this.record, this.local, m.body);
    this.record = r.record;
    if (r.usedPreKeyId !== undefined) {
      this.used.push(r.usedPreKeyId);
      this.preKeys.delete(r.usedPreKeyId);
    }
    return text(r.plaintext);
  }
}

function shuffle<T>(xs: T[]): T[] {
  const a = xs.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j]!, a[i]!];
  }
  return a;
}

/** Alternating batches with shuffled delivery and some held back a round. */
async function converse(a: Ours | Theirs, b: Ours | Theirs, rounds: number) {
  let held: { m: { preKey: boolean; body: Bytes }; s: string; to: Ours | Theirs }[] = [];
  for (let r = 0; r < rounds; r++) {
    const [from, to] = r % 2 ? [b, a] : [a, b];
    const batch = [];
    for (let i = 0; i < 1 + (r % 4); i++) {
      const s = `round ${r} msg ${i}`;
      batch.push({ m: await from.encrypt(s), s, to });
    }
    const late = r > 1 && batch.length > 1 ? batch.splice(0, 1) : [];
    for (const x of shuffle([...batch, ...held.filter((h) => h.to === to)]))
      expect(await to.decrypt(x.m)).toBe(x.s);
    held = [...held.filter((h) => h.to !== to), ...late];
  }
  for (const x of held) expect(await x.to.decrypt(x.m)).toBe(x.s);
}

describe('differential: libsignal TypeScript port', () => {
  for (const withPreKey of [true, false]) {
    it(`we initiate (${withPreKey ? 'with' : 'without'} one-time prekey)`, async () => {
      const us = new Ours();
      const them = await Theirs.create();
      us.record = { sessions: [initiate(us.local, await them.bundle(withPreKey))] };
      const first = await us.encrypt('hello');
      expect(first.preKey).toBe(true);
      expect(await them.decrypt(first)).toBe('hello');
      const again = await us.encrypt('still prekey');
      expect(again.preKey).toBe(true);
      expect(await them.decrypt(again)).toBe('still prekey');
      const reply = await them.encrypt('hi back');
      expect(reply.preKey).toBe(false);
      expect(await us.decrypt(reply)).toBe('hi back');
      expect((await us.encrypt('now plain')).preKey).toBe(false);
      await converse(us, them, 12);
    });

    it(`they initiate (${withPreKey ? 'with' : 'without'} one-time prekey)`, async () => {
      const us = new Ours();
      const them = await Theirs.create();
      await new SessionBuilder(them.store, them.peer).processPreKey(us.ownBundle(withPreKey));
      const m1 = await them.encrypt('hello');
      const m2 = await them.encrypt('second');
      expect(m1.preKey && m2.preKey).toBe(true);
      // Out of order: the second prekey message arrives first.
      expect(await us.decrypt(m2)).toBe('second');
      expect(await us.decrypt(m1)).toBe('hello');
      expect(us.used).toEqual(withPreKey ? [9] : []);
      expect(us.record.sessions).toHaveLength(1);
      await converse(us, them, 12);
    });
  }

  it('our signature verifies there, and theirs here', async () => {
    const us = new Ours();
    const them = await Theirs.create();
    const b = us.ownBundle();
    await expect(new SessionBuilder(them.store, them.peer).processPreKey(b)).resolves.toBeDefined();
    const bad = {
      ...b,
      signedPreKey: { ...b.signedPreKey, signature: ab(new Uint8Array(64).fill(1)) },
    };
    await expect(new SessionBuilder(them.store, them.peer).processPreKey(bad)).rejects.toThrow();
    const tb = await them.bundle();
    expect(() => initiate(us.local, tb)).not.toThrow();
    const forged = {
      ...tb,
      signedPreKey: {
        ...tb.signedPreKey,
        signature: tb.signedPreKey.signature.map((x, i) => (i ? x : x ^ 1)),
      },
    };
    expect(() => initiate(us.local, forged)).toThrow(SessionError);
  });
});

describe('session safety', () => {
  async function pair() {
    const us = new Ours();
    const them = await Theirs.create();
    us.record = { sessions: [initiate(us.local, await them.bundle())] };
    expect(await them.decrypt(await us.encrypt('x'))).toBe('x');
    expect(await us.decrypt(await them.encrypt('y'))).toBe('y');
    return { us, them };
  }

  it('refuses a replay without changing the session', async () => {
    const { us, them } = await pair();
    const m = await them.encrypt('once');
    expect(await us.decrypt(m)).toBe('once');
    const before = us.record;
    await expect(us.decrypt(m)).rejects.toMatchObject({ code: 'duplicate' });
    expect(us.record).toBe(before);
  });

  it('refuses a tampered message and keeps working', async () => {
    const { us, them } = await pair();
    const m = await them.encrypt('real');
    for (const i of [3, m.body.length - 12, m.body.length - 1]) {
      const bad = { ...m, body: m.body.slice() };
      bad.body[i]! ^= 0x40;
      await expect(us.decrypt(bad)).rejects.toThrow();
    }
    expect(await us.decrypt(m)).toBe('real');
  });

  it('refuses a message too far ahead', async () => {
    const { us, them } = await pair();
    const ms = [];
    for (let i = 0; i < 2003; i++) ms.push(await them.encrypt(`m${i}`));
    await expect(us.decrypt(ms[2002]!)).rejects.toMatchObject({ code: 'too-far' });
    expect(await us.decrypt(ms[1999]!)).toBe('m1999');
    expect(await us.decrypt(ms[0]!)).toBe('m0');
    expect(await us.decrypt(ms[2002]!)).toBe('m2002');
  });

  it('refuses a prekey message for an unknown one-time key', async () => {
    const us = new Ours();
    const them = await Theirs.create();
    await new SessionBuilder(them.store, them.peer).processPreKey(us.ownBundle());
    us.preKeys.clear();
    await expect(us.decrypt(await them.encrypt('late'))).rejects.toMatchObject({
      code: 'unknown-prekey',
    });
    expect(us.record.sessions).toHaveLength(0);
  });
});
