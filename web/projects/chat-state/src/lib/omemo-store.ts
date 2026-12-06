/**
 * Storage for OMEMO: this device's keys, sessions, trust decisions and the
 * plaintext of messages it decrypted (so history stays readable after the
 * ratchet has moved on). Each browser is its own OMEMO device; nothing here
 * syncs.
 */

export interface OmemoStore {
  get<T>(key: string): Promise<T | undefined>;
  /** Stores a value; undefined deletes the key. */
  set(key: string, value: unknown): Promise<void>;
  /** Deletes everything this store holds. */
  clear(): Promise<void>;
}

/** For tests and for browsers without IndexedDB (keys last as long as the page). */
export class MemoryOmemoStore implements OmemoStore {
  private readonly m = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    const v = this.m.get(key);
    return v === undefined ? undefined : (structuredClone(v) as T);
  }
  async clear(): Promise<void> {
    this.m.clear();
  }
  async set(key: string, value: unknown): Promise<void> {
    if (value === undefined) this.m.delete(key);
    else this.m.set(key, structuredClone(value));
  }
}

/** JSON with Uint8Arrays kept as {$b: base64}. */
function encode(v: unknown): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify(v, (_k, x) => {
      if (x instanceof Uint8Array) {
        let s = '';
        for (let i = 0; i < x.length; i += 0x8000)
          s += String.fromCharCode(...x.subarray(i, i + 0x8000));
        return { $b: btoa(s) };
      }
      return x;
    }),
  );
}

function decode<T>(b: Uint8Array): T {
  return JSON.parse(new TextDecoder().decode(b), (_k, x) =>
    x && typeof x === 'object' && typeof x.$b === 'string' && Object.keys(x).length === 1
      ? Uint8Array.from(atob(x.$b), (c) => c.charCodeAt(0))
      : x,
  ) as T;
}

interface Sealed {
  iv: Uint8Array;
  ct: ArrayBuffer;
}

/**
 * IndexedDB, with every value sealed (AES-256-GCM) under a key that WebCrypto
 * created non-extractable: script on this origin can use it but never read
 * it, so a copy of the database alone does not give away private keys.
 * The key (a CryptoKey) is stored in the same database.
 */
export class IdbOmemoStore implements OmemoStore {
  private db?: Promise<IDBDatabase>;
  private key?: Promise<CryptoKey>;

  constructor(
    /** Prefix that separates accounts, e.g. the bare address. */
    private readonly prefix: string,
    private readonly name = 'xmppd-omemo',
  ) {}

  private open(): Promise<IDBDatabase> {
    return (this.db ??= new Promise((resolve, reject) => {
      const r = indexedDB.open(this.name, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    }));
  }

  private async req<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest): Promise<T> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const r = f(db.transaction('kv', mode).objectStore('kv'));
      r.onsuccess = () => resolve(r.result as T);
      r.onerror = () => reject(r.error);
    });
  }

  private wrapKey(): Promise<CryptoKey> {
    return (this.key ??= (async () => {
      const k = await this.req<CryptoKey | undefined>('readonly', (s) => s.get('wrap-key'));
      if (k) return k;
      const fresh = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
        'encrypt',
        'decrypt',
      ]);
      // add, not put: if another tab won the race, use its key.
      try {
        await this.req('readwrite', (s) => s.add(fresh, 'wrap-key'));
        return fresh;
      } catch {
        return (await this.req<CryptoKey>('readonly', (s) => s.get('wrap-key')))!;
      }
    })());
  }

  /** Deletes this account's values (the wrapping key is shared and stays). */
  async clear(): Promise<void> {
    const from = `${this.prefix}/`;
    await this.req('readwrite', (s) => s.delete(IDBKeyRange.bound(from, `${from}\uffff`)));
  }

  async get<T>(key: string): Promise<T | undefined> {
    const id = `${this.prefix}/${key}`;
    const v = await this.req<Sealed | undefined>('readonly', (s) => s.get(id));
    if (!v) return undefined;
    const k = await this.wrapKey();
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: v.iv as BufferSource, additionalData: new TextEncoder().encode(id) },
      k,
      v.ct,
    );
    return decode<T>(new Uint8Array(plain));
  }

  async set(key: string, value: unknown): Promise<void> {
    const id = `${this.prefix}/${key}`;
    if (value === undefined) {
      await this.req('readwrite', (s) => s.delete(id));
      return;
    }
    const k = await this.wrapKey();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    // The key name is bound in, so sealed values cannot be swapped between keys.
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(id) },
      k,
      encode(value) as BufferSource,
    );
    await this.req('readwrite', (s) => s.put({ iv, ct } satisfies Sealed, id));
  }
}

export const _forTests = { encode, decode };
