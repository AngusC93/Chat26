import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { IdbSecretStore } from './secrets';

/** A one-database, one-store IndexedDB stand-in: enough for IdbSecretStore. */
function fakeIndexedDB(data: Map<string, unknown>) {
  const request = <T>(f: () => T) => {
    const r: { result?: T; error?: unknown; onsuccess?: () => void; onerror?: () => void } = {};
    queueMicrotask(() => {
      try {
        r.result = f();
        r.onsuccess?.();
      } catch (e) {
        r.error = e;
        r.onerror?.();
      }
    });
    return r;
  };
  const store = {
    get: (k: string) => request(() => data.get(k)),
    put: (v: unknown, k: string) => request(() => void data.set(k, v)),
    add: (v: unknown, k: string) =>
      request(() => {
        if (data.has(k)) throw new Error('ConstraintError');
        data.set(k, v);
      }),
    delete: (k: string) => request(() => void data.delete(k)),
  };
  const db = { transaction: () => ({ objectStore: () => store }) };
  return { open: () => request(() => db) };
}

describe('IdbSecretStore', () => {
  let data: Map<string, unknown>;
  beforeEach(() => {
    data = new Map();
    (globalThis as { indexedDB?: unknown }).indexedDB = fakeIndexedDB(data);
  });
  afterEach(() => delete (globalThis as { indexedDB?: unknown }).indexedDB);

  it('stores values sealed, never in the clear', async () => {
    const s = new IdbSecretStore();
    await s.set('fast:alice@example.com', 'token-secret');
    expect(await s.get('fast:alice@example.com')).toBe('token-secret');
    const raw = data.get('fast:alice@example.com');
    expect(typeof raw).toBe('object');
    expect(JSON.stringify(raw)).not.toContain('token-secret');
    expect(await new IdbSecretStore().get('fast:alice@example.com')).toBe('token-secret');
  });

  it('binds each value to its name', async () => {
    const s = new IdbSecretStore();
    await s.set('a', 'one');
    await s.set('b', 'two');
    data.set('b', data.get('a'));
    await expect(s.get('b')).rejects.toThrow();
  });

  it('re-seals values written unsealed by earlier versions', async () => {
    data.set('pw:bob@other.example', 'old-password');
    const s = new IdbSecretStore();
    expect(await s.get('pw:bob@other.example')).toBe('old-password');
    expect(typeof data.get('pw:bob@other.example')).toBe('object');
    expect(await s.get('pw:bob@other.example')).toBe('old-password');
  });

  it('deletes, and keeps the wrapping key out of reach', async () => {
    const s = new IdbSecretStore();
    await s.set('x', 'v');
    await s.set('x', undefined);
    expect(await s.get('x')).toBeUndefined();
    expect(await s.get('\u0000wrap-key')).toBeUndefined();
    await expect(s.set('\u0000wrap-key', 'v')).rejects.toThrow();
  });
});
