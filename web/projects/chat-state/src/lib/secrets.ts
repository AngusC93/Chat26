import type { SecretStore } from '@xmppd/xmpp';

/**
 * Per-device secrets (FAST tokens, secondary-account passwords) in
 * IndexedDB. They never sync: each browser signs in for itself.
 */
export class IdbSecretStore implements SecretStore {
  private db?: Promise<IDBDatabase>;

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
    f: (s: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> {
    const db = await this.open();
    return new Promise((resolve, reject) => {
      const req = f(db.transaction('secrets', mode).objectStore('secrets'));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async get(k: string): Promise<string | undefined> {
    return ((await this.tx('readonly', (s) => s.get(k))) as string | undefined) ?? undefined;
  }

  async set(k: string, v: string | undefined): Promise<void> {
    await this.tx<unknown>('readwrite', (s) =>
      v === undefined ? (s.delete(k) as IDBRequest<unknown>) : (s.put(v, k) as IDBRequest<unknown>),
    );
  }
}
