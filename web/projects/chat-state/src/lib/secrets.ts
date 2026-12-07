import type { SecretStore } from '@xmppd/xmpp';

interface Sealed {
  iv: Uint8Array;
  ct: ArrayBuffer;
}

/** Reserved record name for the wrapping key; not a valid secret name. */
const WRAP_KEY = '\u0000wrap-key';

/**
 * Per-device secrets (FAST tokens, secondary-account passwords) in
 * IndexedDB. They never sync: each browser signs in for itself.
 *
 * Every value is sealed (AES-256-GCM, the record name as associated data)
 * under a key WebCrypto created non-extractable and stored in the same
 * database, as the OMEMO store does: a copy of the database alone does not
 * give the secrets away. Values written unsealed by earlier versions are
 * read once and re-sealed.
 */
export class IdbSecretStore implements SecretStore {
  private db?: Promise<IDBDatabase>;
  private key?: Promise<CryptoKey>;

  constructor(private readonly name = 'xmppd-chat') {}

  private open(): Promise<IDBDatabase> {
    return (this.db ??= new Promise((resolve, reject) => {
      const r = indexedDB.open(this.name, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('secrets');
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    }));
  }

  private async tx<T>(
    mode: IDBTransactionMode,
    f: (s: IDBObjectStore) => IDBRequest,
  ): Promise<T> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const req = f(db.transaction('secrets', mode).objectStore('secrets'));
      req.onsuccess = () => resolve(req.result as T);
      req.onerror = () => reject(req.error);
    });
  }

  private wrapKey(): Promise<CryptoKey> {
    return (this.key ??= (async () => {
      const k = await this.tx<CryptoKey | undefined>('readonly', (s) => s.get(WRAP_KEY));
      if (k) return k;
      const fresh = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
        'encrypt',
        'decrypt',
      ]);
      // add, not put: if another tab won the race, use its key.
      try {
        await this.tx('readwrite', (s) => s.add(fresh, WRAP_KEY));
        return fresh;
      } catch {
        return (await this.tx<CryptoKey>('readonly', (s) => s.get(WRAP_KEY)))!;
      }
    })());
  }

  async get(k: string): Promise<string | undefined> {
    if (k === WRAP_KEY) return undefined;
    const v = await this.tx<Sealed | string | undefined>('readonly', (s) => s.get(k));
    if (v === undefined || v === null) return undefined;
    if (typeof v === 'string') {
      // Written unsealed by an earlier version: seal it now.
      await this.set(k, v);
      return v;
    }
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: v.iv as BufferSource, additionalData: new TextEncoder().encode(k) },
      await this.wrapKey(),
      v.ct,
    );
    return new TextDecoder().decode(plain);
  }

  async set(k: string, v: string | undefined): Promise<void> {
    if (k === WRAP_KEY) throw new Error('reserved secret name');
    if (v === undefined) {
      await this.tx('readwrite', (s) => s.delete(k));
      return;
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(k) },
      await this.wrapKey(),
      new TextEncoder().encode(v),
    );
    await this.tx('readwrite', (s) => s.put({ iv, ct } satisfies Sealed, k));
  }
}
