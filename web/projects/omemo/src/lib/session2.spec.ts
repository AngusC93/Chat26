import { describe, expect, it } from 'vitest';
import { utf8 } from './bytes';
import { generateKeyPair } from './keys';
import { LocalIdentity, SessionRecord } from './session';
import {
  decryptKeyExchange2,
  decryptMessage2,
  decryptPayload2,
  encrypt2,
  encryptPayload2,
  identity2,
  initiate2,
  signPreKey2,
} from './session2';

function party(): {
  id: LocalIdentity;
  spk: ReturnType<typeof generateKeyPair>;
  pk: ReturnType<typeof generateKeyPair>;
} {
  return {
    id: { identity: generateKeyPair(), registrationId: 0 },
    spk: generateKeyPair(),
    pk: generateKeyPair(),
  };
}

describe('OMEMO 2 sessions', () => {
  it('runs a conversation both ways, out of order', async () => {
    const a = party();
    const b = party();
    const src = {
      signedPreKey: async (id: number) => (id === 7 ? b.spk : undefined),
      preKey: async (id: number) => (id === 3 ? b.pk : undefined),
    };
    let ra: SessionRecord = {
      sessions: [
        initiate2(a.id, {
          ik: identity2(b.id),
          spk: { id: 7, pub: b.spk.pub, signature: signPreKey2(b.id, b.spk.pub) },
          preKey: { id: 3, pub: b.pk.pub },
        }),
      ],
    };
    let rb: SessionRecord = { sessions: [] };

    const m1 = await encrypt2(ra, a.id, utf8('one'));
    ra = m1.record;
    const m2 = await encrypt2(ra, a.id, utf8('two'));
    ra = m2.record;
    expect(m1.message.kex && m2.message.kex).toBe(true);

    // Second arrives first: both carry the key exchange.
    let d = await decryptKeyExchange2(rb, b.id, src, m2.message.body);
    rb = d.record;
    expect(new TextDecoder().decode(d.plaintext)).toBe('two');
    expect(d.usedPreKeyId).toBe(3);
    d = await decryptKeyExchange2(rb, b.id, src, m1.message.body);
    rb = d.record;
    expect(new TextDecoder().decode(d.plaintext)).toBe('one');

    const r1 = await encrypt2(rb, b.id, utf8('reply'));
    rb = r1.record;
    expect(r1.message.kex).toBe(false);
    d = await decryptMessage2(ra, r1.message.body);
    ra = d.record;
    expect(new TextDecoder().decode(d.plaintext)).toBe('reply');

    const m3 = await encrypt2(ra, a.id, utf8('three'));
    expect(m3.message.kex).toBe(false);
    d = await decryptMessage2(rb, m3.message.body);
    expect(new TextDecoder().decode(d.plaintext)).toBe('three');
    await expect(decryptMessage2(d.record, m3.message.body)).rejects.toThrow();
  });

  it('refuses a bundle whose signature does not verify', () => {
    const a = party();
    const b = party();
    expect(() =>
      initiate2(a.id, {
        ik: identity2(b.id),
        spk: { id: 1, pub: b.spk.pub, signature: signPreKey2(a.id, b.spk.pub) },
        preKey: { id: 1, pub: b.pk.pub },
      }),
    ).toThrow(/signature/);
  });

  it('authenticates the payload', async () => {
    const p = await encryptPayload2(utf8('<envelope/>'));
    expect(new TextDecoder().decode(await decryptPayload2(p.keyMaterial, p.payload!))).toBe(
      '<envelope/>',
    );
    p.payload![0]! ^= 1;
    await expect(decryptPayload2(p.keyMaterial, p.payload!)).rejects.toThrow(/authenticate/);
  });
});
