// Published test vectors for the primitives, and XEdDSA checked against them.
import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import { fromHex, toHex, utf8 } from './bytes';
import { dh, generateKeyPair, keyPairFromPrivate, xeddsaSign, xeddsaVerify } from './keys';
import { decode, encode } from './protobuf';

describe('X25519 (RFC 7748 §6.1)', () => {
  const a = keyPairFromPrivate(
    fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'),
  );
  const b = keyPairFromPrivate(
    fromHex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'),
  );
  it('derives the public keys', () => {
    expect(toHex(a.pub)).toBe('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
    expect(toHex(b.pub)).toBe('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
  });
  it('agrees on the shared secret', () => {
    const k = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
    expect(toHex(dh(a.priv, b.pub))).toBe(k);
    expect(toHex(dh(b.priv, a.pub))).toBe(k);
  });
  it('refuses a low-order point', () => {
    expect(() => dh(a.priv, new Uint8Array(32))).toThrow();
  });
});

describe('HKDF-SHA256 (RFC 5869 A.1)', () => {
  it('matches', () => {
    const okm = hkdf(
      sha256,
      fromHex('0b'.repeat(22)),
      fromHex('000102030405060708090a0b0c'),
      fromHex('f0f1f2f3f4f5f6f7f8f9'),
      42,
    );
    expect(toHex(okm)).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    );
  });
});

// RFC 8032 §7.1 tests 1–3. Their public keys have sign bit 0, so the XEdDSA
// verifier must accept the Ed25519 signatures given the Montgomery form.
const rfc8032 = [
  {
    sk: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    pk: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    msg: '',
    sig: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
  },
  {
    sk: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    pk: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    msg: '72',
    sig: '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
  },
  {
    sk: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    pk: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    msg: 'af82',
    sig: '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
  },
];

describe('Ed25519 (RFC 8032 §7.1) and XEdDSA', () => {
  for (const [i, v] of rfc8032.entries()) {
    it(`vector ${i + 1}`, () => {
      expect(toHex(ed25519.getPublicKey(fromHex(v.sk)))).toBe(v.pk);
      expect(toHex(ed25519.sign(fromHex(v.msg), fromHex(v.sk)))).toBe(v.sig);
      const u = ed25519.utils.toMontgomery(fromHex(v.pk));
      expect(xeddsaVerify(u, fromHex(v.msg), fromHex(v.sig))).toBe(true);
      expect(xeddsaVerify(u, utf8('other'), fromHex(v.sig))).toBe(false);
    });
  }

  it('signs and verifies with Curve25519 keys', () => {
    for (let i = 0; i < 20; i++) {
      const k = generateKeyPair();
      const msg = utf8(`message ${i}`);
      const sig = xeddsaSign(k.priv, msg);
      expect(xeddsaVerify(k.pub, msg, sig)).toBe(true);
      expect(xeddsaVerify(k.pub, utf8('tampered'), sig)).toBe(false);
      expect(xeddsaVerify(generateKeyPair().pub, msg, sig)).toBe(false);
      const bad = sig.slice();
      bad[10]! ^= 1;
      expect(xeddsaVerify(k.pub, msg, bad)).toBe(false);
    }
  });

  it('is an Ed25519 signature under the derived Edwards key', () => {
    // XEdDSA's A is the Edwards point of the clamped scalar with sign bit 0.
    const k = generateKeyPair();
    const msg = utf8('x');
    const sig = xeddsaSign(k.priv, msg, new Uint8Array(64));
    const A = ed25519.Point.BASE.multiply(
      BigInt('0x' + toHex(k.priv.slice().reverse())) % ed25519.Point.Fn.ORDER,
    ).toBytes();
    A[31]! &= 0x7f;
    expect(ed25519.verify(sig, msg, A)).toBe(true);
  });
});

describe('protobuf', () => {
  it('round-trips varints and bytes', () => {
    const b = encode([
      [1, Uint8Array.of(5, 6)],
      [2, 0],
      [3, 300],
      [4, 0xffffffff],
      [5, undefined],
    ]);
    const m = decode(b);
    expect(m.get(1)).toEqual(Uint8Array.of(5, 6));
    expect(m.get(2)).toBe(0);
    expect(m.get(3)).toBe(300);
    expect(m.get(4)).toBe(0xffffffff);
    expect(m.has(5)).toBe(false);
    expect(toHex(encode([[3, 300]]))).toBe('18ac02');
  });
  it('rejects truncated and unknown input', () => {
    expect(() => decode(Uint8Array.of(0x0a, 5, 1))).toThrow();
    expect(() => decode(Uint8Array.of(0x0d, 0, 0, 0, 0))).toThrow(); // fixed32
    expect(() => decode(Uint8Array.of(0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01))).toThrow();
  });
});
