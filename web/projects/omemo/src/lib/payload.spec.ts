import { describe, expect, it } from 'vitest';
import { utf8 } from './bytes';
import { gcmEncrypt } from './kdf';
import { decryptPayload, encryptPayload, keyTransport } from './payload';

describe('OMEMO 0.3 payload', () => {
  it('round-trips with key || tag as key material', async () => {
    const p = await encryptPayload(utf8('hello ✓'));
    expect(p.iv).toHaveLength(12);
    expect(p.keyMaterial).toHaveLength(32);
    expect(p.payload).toHaveLength(utf8('hello ✓').length);
    expect(new TextDecoder().decode(await decryptPayload(p.keyMaterial, p.iv, p.payload!))).toBe(
      'hello ✓',
    );
  });

  it('refuses a tampered payload or tag', async () => {
    const p = await encryptPayload(utf8('x'));
    const bad = p.payload!.slice();
    bad[0]! ^= 1;
    await expect(decryptPayload(p.keyMaterial, p.iv, bad)).rejects.toThrow('does not decrypt');
    const km = p.keyMaterial.slice();
    km[31]! ^= 1;
    await expect(decryptPayload(km, p.iv, p.payload!)).rejects.toThrow('does not decrypt');
  });

  it('accepts the legacy form with the tag after the payload', async () => {
    const key = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(16));
    const sealed = await gcmEncrypt(key, iv, utf8('old'));
    expect(new TextDecoder().decode(await decryptPayload(key, iv, sealed))).toBe('old');
  });

  it('makes key-transport material', () => {
    const k = keyTransport();
    expect(k.keyMaterial).toHaveLength(32);
    expect(k.payload).toBeUndefined();
  });
});

describe('aesgcm files', async () => {
  const { aesgcmLink, aesgcmSource, decryptFile, encryptFile, isAesgcmLink } =
    await import('./aesgcm');
  it('round-trips through a link', async () => {
    const plain = utf8('file contents');
    const { ciphertext, fragment } = await encryptFile(plain);
    expect(ciphertext.length).toBe(plain.length + 16);
    const link = aesgcmLink('https://up.example.com/x/y/photo.jpg', fragment);
    expect(link).toMatch(/^aesgcm:\/\/up\.example\.com\/x\/y\/photo\.jpg#[0-9a-f]{88}$/);
    expect(isAesgcmLink(link)).toBe(true);
    expect(isAesgcmLink(`look ${link}`)).toBe(false);
    expect(aesgcmSource(link)).toBe('https://up.example.com/x/y/photo.jpg');
    expect(new TextDecoder().decode(await decryptFile(ciphertext, link))).toBe('file contents');
    const bad = ciphertext.slice();
    bad[0]! ^= 1;
    await expect(decryptFile(bad, link)).rejects.toThrow('damaged');
  });
});
