/**
 * One account's OMEMO device: its keys and bundle, the device lists of the
 * people it writes to, sessions with their devices, trust decisions, and
 * encrypting and decrypting message bodies.
 *
 * Trust is "blind trust before verification" (as in Conversations and Dino):
 * a contact's new keys are used at once, until one of that contact's keys is
 * verified; after that, new keys wait for a decision.
 */
import {
  Bytes,
  KeyPair,
  LocalIdentity,
  SessionError,
  SessionRecord,
  decryptMessage,
  decryptPayload,
  decryptPreKeyMessage,
  decryptKeyExchange2,
  decryptMessage2,
  decryptPayload2,
  emptyPayload2,
  encrypt2,
  encryptPayload2,
  identity2,
  initiate2,
  montFromEd,
  signPreKey2,
  encrypt as ratchetEncrypt,
  encryptPayload,
  equal,
  generateKeyPair,
  initiate,
  keyTransport,
  parsePub,
  serializePub,
  toHex,
  xeddsaSign,
} from '@xmppd/omemo';
import {
  Connection,
  EncryptedElement,
  EncryptedKey,
  StanzaError,
  bare,
  deleteBundle,
  deleteBundle2,
  fetchBundle,
  fetchBundle2,
  fetchDevices,
  fetchDevices2,
  openSceEnvelope,
  publishBundle2,
  publishDevices2,
  sceEnvelope,
  keyTransportMessage,
  ownBundleNodes,
  publishBundle,
  publishDevices,
} from '@xmppd/xmpp';
import type { OmemoStore } from './omemo-store';
import { State } from './store';

export type Trust = 'blind' | 'verified' | 'undecided' | 'distrusted';

export interface DeviceInfo {
  jid: string;
  device: number;
  /** Hex of the 32-byte identity key, as other clients show it. */
  fingerprint: string;
  trust: Trust;
  /** Still in the contact's published device list. */
  active: boolean;
}

/** How a decrypted message's sender is trusted (for the UI's lock). */
export type MessageTrust = 'verified' | 'blind' | 'untrusted';

export class OmemoError extends Error {
  constructor(
    message: string,
    readonly code: 'no-devices' | 'no-trusted-devices' | 'not-for-us' | 'undecided' | 'failed',
    /** For 'undecided': the keys waiting for a decision. */
    readonly devices: DeviceInfo[] = [],
  ) {
    super(message);
    this.name = 'OmemoError';
  }
}

interface OwnDevice {
  id: number;
  identity: KeyPair;
  signedPreKey: { id: number; pair: KeyPair; signature: Bytes; created: number };
  /** The one before, kept for prekey messages already on their way. */
  previousSignedPreKey?: { id: number; pair: KeyPair };
  nextPreKeyId: number;
}

/** A known device's identity key and trust. */
interface KnownDevice {
  identity: Bytes;
  trust: Trust;
}

const PREKEYS = 100;
const SPK_ROTATE_MS = 7 * 24 * 3600_000;
/** Devices retired at once when the account has no PEP node left for us. */
const RETIRE = 10;

const outOfNodes = (e: unknown) =>
  e instanceof StanzaError && e.condition === 'resource-constraint';
/** Device lists are refreshed from the server at most this often (PEP pushes changes anyway). */
const DEVICES_TTL_MS = 10 * 60_000;

export const fingerprintOf = (identity: Bytes) => toHex(identity);

/** Groups a fingerprint in blocks of eight for reading aloud. */
export function formatFingerprint(fp: string): string {
  return fp.match(/.{1,8}/g)?.join(' ') ?? fp;
}

export class Omemo {
  /** This device's id and fingerprint, once started. */
  readonly own = new State<{ device: number; fingerprint: string } | undefined>(undefined);
  /** Bumps when device lists or trust change (UI refresh). */
  readonly changed = new State(0);
  private device?: OwnDevice;
  private preKeys = new Map<number, KeyPair>();
  private devices = new Map<string, { ids: number[]; fetched: number }>();
  /** The same, for OMEMO 2 device lists. */
  private devices2 = new Map<string, { ids: number[]; fetched: number }>();
  private queue: Promise<unknown> = Promise.resolve();
  private bundleDirty = false;

  constructor(
    readonly account: string,
    private readonly store: OmemoStore,
  ) {}

  /** Runs f after everything queued before it: one state change at a time. */
  private serial<T>(f: () => Promise<T>): Promise<T> {
    const r = this.queue.then(f, f);
    this.queue = r.catch(() => undefined);
    return r;
  }

  private get local(): LocalIdentity {
    return { identity: this.device!.identity, registrationId: this.device!.id };
  }

  /** Loads or creates this device, publishes its bundle and joins the device list. */
  start(c: Connection): Promise<void> {
    return this.serial(async () => {
      let d = await this.store.get<OwnDevice>('device');
      const pks = await this.store.get<Record<number, KeyPair>>('prekeys');
      if (!d) {
        const identity = generateKeyPair();
        d = {
          // Device ids are 31-bit, never 0.
          id: 1 + randomBelow(2 ** 31 - 1),
          identity,
          signedPreKey: this.makeSignedPreKey(identity, 1),
          nextPreKeyId: 1,
        };
        this.device = d;
        this.preKeys = new Map();
      } else {
        this.device = d;
        this.preKeys = new Map(Object.entries(pks ?? {}).map(([k, v]) => [Number(k), v]));
      }
      if (Date.now() - d.signedPreKey.created > SPK_ROTATE_MS) {
        d.previousSignedPreKey = { id: d.signedPreKey.id, pair: d.signedPreKey.pair };
        d.signedPreKey = this.makeSignedPreKey(d.identity, d.signedPreKey.id + 1);
      }
      this.fillPreKeys();
      await this.saveDevice();
      this.own.set({ device: d.id, fingerprint: fingerprintOf(d.identity.pub) });
      try {
        await this.publishBundle(c);
      } catch (e) {
        // Out of PEP nodes: bundles of devices gone from our list take them up.
        if (!outOfNodes(e)) throw e;
        await this.pruneBundles(c, d.id);
        try {
          await this.publishBundle(c);
        } catch (e) {
          // Every node is a listed device's. Retire the earliest listed: one
          // still in use puts itself back the next time it runs (onDevices,
          // start), so only devices that will never run again stay gone.
          if (!outOfNodes(e)) throw e;
          const listed = (await fetchDevices(c, this.account)).filter((id) => id !== d.id);
          await this.removeDevices(c, listed.slice(0, RETIRE));
          await this.publishBundle(c);
        }
      }
      const mine = await fetchDevices(c, this.account).catch((): number[] => []);
      this.devices.set(this.account, { ids: mine, fetched: Date.now() });
      if (!mine.includes(d.id)) await publishDevices(c, [...mine, d.id]);
      // OMEMO 2 alongside: the same keys, its own bundle and device list.
      try {
        await this.publishBundle2(c);
        const mine2 = await fetchDevices2(c, this.account).catch((): number[] => []);
        this.devices2.set(this.account, { ids: mine2, fetched: Date.now() });
        if (!mine2.includes(d.id)) await publishDevices2(c, [...mine2, d.id]);
      } catch {
        // 0.3 still works; OMEMO 2 is tried again next start.
      }
    });
  }

  private async publishBundle2(c: Connection): Promise<void> {
    const d = this.device!;
    await publishBundle2(c, d.id, {
      ik: identity2(this.local),
      spk: {
        id: d.signedPreKey.id,
        pub: d.signedPreKey.pair.pub,
        signature: signPreKey2(this.local, d.signedPreKey.pair.pub),
      },
      preKeys: [...this.preKeys].map(([id, k]) => ({ id, pub: k.pub })),
    });
  }

  /**
   * Deletes our bundle nodes whose device is no longer in our device list
   * (removed by us or another client). Each device has a node of its own, so
   * without this an account eventually runs out of PEP nodes. Only on that
   * failure: a device that is just starting publishes its bundle before it
   * adds itself to the list, and a sweep at any other time could catch it.
   */
  private async pruneBundles(c: Connection, own: number): Promise<void> {
    const listed = new Set(await fetchDevices(c, this.account));
    for (const id of await ownBundleNodes(c))
      if (id !== own && !listed.has(id)) await deleteBundle(c, id).catch(() => undefined);
  }

  private makeSignedPreKey(identity: KeyPair, id: number): OwnDevice['signedPreKey'] {
    const pair = generateKeyPair();
    return {
      id,
      pair,
      signature: xeddsaSign(identity.priv, serializePub(pair.pub)),
      created: Date.now(),
    };
  }

  private fillPreKeys(): void {
    const d = this.device!;
    while (this.preKeys.size < PREKEYS) {
      this.preKeys.set(d.nextPreKeyId, generateKeyPair());
      d.nextPreKeyId = (d.nextPreKeyId % 0xfffffff) + 1;
      this.bundleDirty = true;
    }
  }

  private async saveDevice(): Promise<void> {
    await this.store.set('device', this.device);
    await this.store.set('prekeys', Object.fromEntries(this.preKeys));
  }

  private async publishBundle(c: Connection): Promise<void> {
    const d = this.device!;
    await publishBundle(c, d.id, {
      identityKey: serializePub(d.identity.pub),
      signedPreKey: {
        id: d.signedPreKey.id,
        pub: serializePub(d.signedPreKey.pair.pub),
        signature: d.signedPreKey.signature,
      },
      preKeys: [...this.preKeys].map(([id, k]) => ({ id, pub: serializePub(k.pub) })),
    });
    this.bundleDirty = false;
  }

  /**
   * This device leaves the account: off the device list, its bundle deleted,
   * and every key, session, trust decision and kept message forgotten.
   * With no connection only the local part happens.
   */
  forget(c?: Connection): Promise<void> {
    return this.serial(async () => {
      const d = this.device;
      // Cleared first, so the list we publish without us is not "repaired".
      this.device = undefined;
      this.preKeys = new Map();
      if (c && d) {
        try {
          const mine = await fetchDevices(c, this.account);
          if (mine.includes(d.id))
            await publishDevices(
              c,
              mine.filter((id) => id !== d.id),
            );
          await deleteBundle(c, d.id);
          const mine2 = await fetchDevices2(c, this.account);
          if (mine2.includes(d.id))
            await publishDevices2(
              c,
              mine2.filter((id) => id !== d.id),
            );
          await deleteBundle2(c, d.id).catch(() => undefined);
        } catch {
          // Offline or refused: other devices just keep a stale entry.
        }
      }
      await this.store.clear();
      this.own.set(undefined);
    });
  }

  /**
   * Takes other devices of ours off the device list and deletes their
   * bundles. A device still in use puts itself back the next time it sees
   * the list, as OMEMO clients do.
   */
  async removeDevices(c: Connection, ids: number[]): Promise<void> {
    const own = this.device?.id;
    const drop = new Set(ids.filter((id) => id !== own));
    // Bundles first: once the list goes out, a device still in use republishes
    // its bundle, and deleting after that would undo it.
    for (const id of drop) await deleteBundle(c, id).catch(() => undefined);
    const keep = (await fetchDevices(c, this.account)).filter((id) => !drop.has(id));
    await publishDevices(c, keep);
    this.devices.set(this.account, { ids: keep, fetched: Date.now() });
    for (const id of drop) await deleteBundle2(c, id).catch(() => undefined);
    const keep2 = (await fetchDevices2(c, this.account).catch((): number[] => [])).filter(
      (id) => !drop.has(id),
    );
    await publishDevices2(c, keep2).catch(() => undefined);
    this.devices2.set(this.account, { ids: keep2, fetched: Date.now() });
    this.changed.update((n) => n + 1);
  }

  /** A device list pushed to us. Our own list must keep listing us. */
  onDevices(c: Connection, jid: string, ids: number[], version?: 2): void {
    const d = this.device;
    if (version === 2) {
      this.devices2.set(jid, { ids, fetched: Date.now() });
      this.changed.update((n) => n + 1);
      if (d && jid === this.account && !ids.includes(d.id))
        void this.publishBundle2(c)
          .then(() => publishDevices2(c, [...ids, d.id]))
          .catch(() => undefined);
      return;
    }
    this.devices.set(jid, { ids, fetched: Date.now() });
    this.changed.update((n) => n + 1);
    // Removed by another device of ours while still in use: back on the list,
    // with our bundle, which the removal deleted.
    if (d && jid === this.account && !ids.includes(d.id))
      void this.publishBundle(c)
        .then(() => publishDevices(c, [...ids, d.id]))
        .catch(() => undefined);
  }

  private async deviceIds(c: Connection, jid: string): Promise<number[]> {
    const cached = this.devices.get(jid);
    if (cached && Date.now() - cached.fetched < DEVICES_TTL_MS) return cached.ids;
    const ids = await fetchDevices(c, jid).catch(() => cached?.ids ?? []);
    this.devices.set(jid, { ids, fetched: Date.now() });
    return ids;
  }

  private async deviceIds2(c: Connection, jid: string): Promise<number[]> {
    const cached = this.devices2.get(jid);
    if (cached && Date.now() - cached.fetched < DEVICES_TTL_MS) return cached.ids;
    const ids = await fetchDevices2(c, jid).catch(() => cached?.ids ?? []);
    this.devices2.set(jid, { ids, fetched: Date.now() });
    return ids;
  }

  /** Whether jid has published any OMEMO device (so encryption is possible). */
  async available(c: Connection, jid: string): Promise<boolean> {
    const j = bare(jid);
    return (await this.deviceIds(c, j)).length > 0 || (await this.deviceIds2(c, j)).length > 0;
  }

  /* ---------- trust ---------- */

  private async known(jid: string): Promise<Record<number, KnownDevice>> {
    return (await this.store.get<Record<number, KnownDevice>>(`known/${jid}`)) ?? {};
  }

  /** Records a device's identity key, deciding its trust if it is new. */
  private async learn(jid: string, device: number, identity: Bytes): Promise<Trust> {
    const all = await this.known(jid);
    const prev = all[device];
    if (prev && equal(prev.identity, identity)) return prev.trust;
    // The same key on another device id keeps its decision.
    const same = Object.values(all).find((k) => equal(k.identity, identity));
    const anyVerified = Object.values(all).some((k) => k.trust === 'verified');
    const trust: Trust = same?.trust ?? (anyVerified ? 'undecided' : 'blind');
    all[device] = { identity, trust };
    await this.store.set(`known/${jid}`, all);
    this.changed.update((n) => n + 1);
    return trust;
  }

  /** Every device we know for jid, with fingerprints and trust (ours too, for our own address). */
  async deviceInfo(c: Connection | undefined, jid: string): Promise<DeviceInfo[]> {
    const j = bare(jid);
    const active = c ? await this.deviceIds(c, j) : (this.devices.get(j)?.ids ?? []);
    if (c) {
      // Learn keys for listed devices we have not talked to yet, so they can be verified up front.
      for (const id of active) {
        if (j === this.account && id === this.device?.id) continue;
        if ((await this.known(j))[id]) continue;
        const b = await fetchBundle(c, j, id).catch(() => undefined);
        if (b) await this.learn(j, id, parsePub(b.identityKey));
      }
    }
    const all = await this.known(j);
    return Object.entries(all)
      .map(([id, k]) => ({
        jid: j,
        device: Number(id),
        fingerprint: fingerprintOf(k.identity),
        trust: k.trust,
        active: active.includes(Number(id)),
      }))
      .sort((a, b) => Number(b.active) - Number(a.active) || a.device - b.device);
  }

  /** Sets a key's trust (by fingerprint, so every device id using it follows). */
  setTrust(jid: string, fingerprint: string, trust: Trust): Promise<void> {
    return this.serial(async () => {
      const j = bare(jid);
      const all = await this.known(j);
      for (const k of Object.values(all))
        if (fingerprintOf(k.identity) === fingerprint) k.trust = trust;
      // The first verification ends blind trust for this contact's future keys.
      await this.store.set(`known/${j}`, all);
      this.changed.update((n) => n + 1);
    });
  }

  /* ---------- encrypt ---------- */

  /**
   * Encrypts body for every trusted device of the recipients and of our own
   * account (other than this one). Undefined body makes a key-transport element.
   */
  encrypt(
    c: Connection,
    recipients: string[],
    body: string | undefined,
    room?: string,
  ): Promise<EncryptedElement> {
    return this.serial(async () => {
      const d = this.device;
      if (!d) throw new OmemoError('OMEMO is not ready yet.', 'failed');
      const peers2 = [...new Set(recipients.map(bare))].filter((j) => j !== this.account);
      // OMEMO 2 when every recipient has it; otherwise 0.3, which all our devices read.
      let v2 = peers2.length > 0;
      for (const j of peers2) if (v2 && (await this.deviceIds2(c, j)).length === 0) v2 = false;
      if (v2) return this.encrypt2(c, peers2, body, room);
      const p =
        body === undefined ? keyTransport() : await encryptPayload(new TextEncoder().encode(body));
      const keys: EncryptedKey[] = [];
      const peers = [...new Set(recipients.map(bare))].filter((j) => j !== this.account);
      const undecided: DeviceInfo[] = [];
      for (const jid of [...peers, this.account]) {
        const ids = (await this.deviceIds(c, jid)).filter(
          (id) => !(jid === this.account && id === d.id),
        );
        if (jid !== this.account && ids.length === 0)
          throw new OmemoError(`${jid} has no OMEMO devices.`, 'no-devices');
        let usable = 0;
        for (const id of ids) {
          const k = await this.keyFor(c, jid, id, p.keyMaterial, undecided).catch(() => undefined);
          if (k) {
            keys.push(k);
            usable++;
          }
        }
        if (jid !== this.account && usable === 0 && !undecided.some((u) => u.jid === jid))
          throw new OmemoError(
            `None of ${jid}’s devices can be encrypted to.`,
            'no-trusted-devices',
          );
      }
      if (undecided.length)
        throw new OmemoError('New keys need a decision before sending.', 'undecided', undecided);
      return { sid: d.id, iv: p.iv, keys, payload: p.payload };
    });
  }

  private async encrypt2(
    c: Connection,
    peers: string[],
    body: string | undefined,
    room?: string,
  ): Promise<EncryptedElement> {
    const d = this.device!;
    const p =
      body === undefined
        ? emptyPayload2()
        : await encryptPayload2(new TextEncoder().encode(sceEnvelope(body, this.account, room)));
    const keys: EncryptedKey[] = [];
    const undecided: DeviceInfo[] = [];
    for (const jid of [...peers, this.account]) {
      const ids = (await this.deviceIds2(c, jid)).filter(
        (id) => !(jid === this.account && id === d.id),
      );
      let usable = 0;
      for (const id of ids) {
        const k = await this.keyFor2(c, jid, id, p.keyMaterial, undecided).catch(() => undefined);
        if (k) {
          keys.push(k);
          usable++;
        }
      }
      if (jid !== this.account && usable === 0 && !undecided.some((u) => u.jid === jid))
        throw new OmemoError(`None of ${jid}’s devices can be encrypted to.`, 'no-trusted-devices');
    }
    if (undecided.length)
      throw new OmemoError('New keys need a decision before sending.', 'undecided', undecided);
    return { version: 2, sid: d.id, iv: new Uint8Array(0), keys, payload: p.payload };
  }

  /** Trust check shared by both versions; false when the device must be skipped. */
  private async usable(
    jid: string,
    device: number,
    identity: Bytes,
    undecided: DeviceInfo[],
  ): Promise<boolean> {
    const trust = await this.learn(jid, device, identity);
    if (trust === 'distrusted') return false;
    if (trust === 'undecided') {
      undecided.push({ jid, device, fingerprint: fingerprintOf(identity), trust, active: true });
      return false;
    }
    return true;
  }

  private async keyFor2(
    c: Connection,
    jid: string,
    device: number,
    keyMaterial: Bytes,
    undecided: DeviceInfo[],
  ): Promise<EncryptedKey | undefined> {
    const path = `session2/${jid}/${device}`;
    let record = (await this.store.get<SessionRecord>(path)) ?? { sessions: [] };
    if (!record.sessions[0]) {
      const b = await fetchBundle2(c, jid, device);
      if (!b || b.preKeys.length === 0) return undefined;
      if (!(await this.usable(jid, device, montFromEd(b.ik), undecided))) return undefined;
      const pk = b.preKeys[randomBelow(b.preKeys.length)]!;
      record = { sessions: [initiate2(this.local, { ik: b.ik, spk: b.spk, preKey: pk })] };
    } else if (!(await this.usable(jid, device, record.sessions[0].remoteIdentity, undecided)))
      return undefined;
    const r = await encrypt2(record, this.local, keyMaterial);
    await this.store.set(path, r.record);
    return { rid: device, jid, preKey: r.message.kex, data: r.message.body };
  }

  /** The <key/> for one device, starting a session from its bundle when needed. */
  private async keyFor(
    c: Connection,
    jid: string,
    device: number,
    keyMaterial: Bytes,
    undecided: DeviceInfo[],
  ): Promise<EncryptedKey | undefined> {
    const path = `session/${jid}/${device}`;
    let record = (await this.store.get<SessionRecord>(path)) ?? { sessions: [] };
    if (!record.sessions[0]) {
      const b = await fetchBundle(c, jid, device);
      if (!b || b.preKeys.length === 0) return undefined;
      const identityKey = parsePub(b.identityKey);
      const trust = await this.learn(jid, device, identityKey);
      if (trust === 'distrusted') return undefined;
      if (trust === 'undecided') {
        undecided.push({
          jid,
          device,
          fingerprint: fingerprintOf(identityKey),
          trust,
          active: true,
        });
        return undefined;
      }
      const pk = b.preKeys[randomBelow(b.preKeys.length)]!;
      record = {
        sessions: [
          initiate(this.local, {
            identityKey,
            signedPreKey: {
              id: b.signedPreKey.id,
              pub: parsePub(b.signedPreKey.pub),
              signature: b.signedPreKey.signature,
            },
            preKey: { id: pk.id, pub: parsePub(pk.pub) },
            registrationId: device,
          }),
        ],
      };
    } else {
      const trust = (await this.known(jid))[device]?.trust;
      if (trust === 'distrusted') return undefined;
      if (trust === 'undecided') {
        undecided.push({
          jid,
          device,
          fingerprint: fingerprintOf(record.sessions[0].remoteIdentity),
          trust,
          active: true,
        });
        return undefined;
      }
    }
    const r = await ratchetEncrypt(record, this.local, keyMaterial);
    await this.store.set(path, r.record);
    return { rid: device, preKey: r.message.preKey, data: r.message.body };
  }

  /* ---------- decrypt ---------- */

  /**
   * Decrypts an incoming element from `from` (a bare address; for group chat
   * the occupant's real address). Returns undefined for key-transport
   * elements. Plaintext is remembered under `cacheKey`, so the message can be
   * shown again from the archive after its key is gone.
   */
  decrypt(
    c: Connection,
    from: string,
    el: EncryptedElement,
    cacheKey?: string,
    room?: string,
  ): Promise<{ body?: string; trust: MessageTrust }> {
    return this.serial(async () => {
      const d = this.device;
      if (!d) throw new OmemoError('OMEMO is not ready yet.', 'failed');
      const jid = bare(from);
      if (cacheKey) {
        const hit = await this.store.get<{ body?: string; trust: MessageTrust }>(`msg/${cacheKey}`);
        if (hit) return hit;
      }
      const v2 = el.version === 2;
      const key = el.keys.find((k) => k.rid === d.id && (!v2 || k.jid === this.account));
      if (!key) throw new OmemoError('Not encrypted for this device.', 'not-for-us');
      const path = `${v2 ? 'session2' : 'session'}/${jid}/${el.sid}`;
      const record = (await this.store.get<SessionRecord>(path)) ?? { sessions: [] };
      const keySource = {
        signedPreKey: async (id: number) =>
          id === d.signedPreKey.id
            ? d.signedPreKey.pair
            : id === d.previousSignedPreKey?.id
              ? d.previousSignedPreKey.pair
              : undefined,
        preKey: async (id: number) => this.preKeys.get(id),
      };
      let r;
      try {
        r = v2
          ? key.preKey
            ? await decryptKeyExchange2(record, this.local, keySource, key.data)
            : await decryptMessage2(record, key.data)
          : key.preKey
            ? await decryptPreKeyMessage(
                record,
                this.local,
                {
                  signedPreKey: async (id) =>
                    id === d.signedPreKey.id
                      ? d.signedPreKey.pair
                      : id === d.previousSignedPreKey?.id
                        ? d.previousSignedPreKey.pair
                        : undefined,
                  preKey: async (id) => this.preKeys.get(id),
                },
                key.data,
              )
            : await decryptMessage(record, this.local, key.data);
      } catch (e) {
        throw new OmemoError(
          e instanceof SessionError ? e.message : 'The message could not be decrypted.',
          'failed',
        );
      }
      const known = await this.learn(jid, el.sid, r.identityKey);
      await this.store.set(path, r.record);
      if (r.usedPreKeyId !== undefined) {
        this.preKeys.delete(r.usedPreKeyId);
        this.fillPreKeys();
        await this.saveDevice();
        void this.serial(async () => {
          if (!this.bundleDirty) return;
          await this.publishBundle(c);
          await this.publishBundle2(c).catch(() => undefined);
        }).catch(() => undefined);
        // Answer at once, so their next messages stop carrying our prekey.
        if (jid !== this.account || el.sid !== d.id)
          void this.sendKeyTransport(c, jid, el.sid, v2).catch(() => undefined);
      }
      const trust: MessageTrust =
        known === 'verified' ? 'verified' : known === 'blind' ? 'blind' : 'untrusted';
      const out: { body?: string; trust: MessageTrust } = { trust };
      if (el.payload && v2) {
        try {
          const env = new TextDecoder().decode(await decryptPayload2(r.plaintext, el.payload));
          out.body = openSceEnvelope(env, jid, room);
        } catch {
          throw new OmemoError('The message was damaged.', 'failed');
        }
      } else if (el.payload) {
        try {
          out.body = new TextDecoder().decode(await decryptPayload(r.plaintext, el.iv, el.payload));
        } catch {
          throw new OmemoError('The message was damaged.', 'failed');
        }
      }
      if (cacheKey && out.body !== undefined) await this.store.set(`msg/${cacheKey}`, out);
      return out;
    });
  }

  /** An empty OMEMO message to one device, completing the session on its side. */
  private sendKeyTransport(c: Connection, jid: string, device: number, v2 = false): Promise<void> {
    return this.serial(async () => {
      if (v2) {
        const k = await this.keyFor2(c, jid, device, emptyPayload2().keyMaterial, []);
        if (k)
          c.send(
            keyTransportMessage(jid, {
              version: 2,
              sid: this.device!.id,
              iv: new Uint8Array(0),
              keys: [k],
            }),
          );
        return;
      }
      const p = keyTransport();
      const k = await this.keyFor(c, jid, device, p.keyMaterial, []);
      if (!k) return;
      c.send(keyTransportMessage(jid, { sid: this.device!.id, iv: p.iv, keys: [k] }));
    });
  }

  /** Remembers the plaintext of a message we sent, for when the archive returns it. */
  remember(cacheKey: string, body: string): Promise<void> {
    return this.store.set(`msg/${cacheKey}`, { body, trust: 'verified' satisfies MessageTrust });
  }

  /** A previously decrypted or sent message's text. */
  recall(cacheKey: string): Promise<{ body?: string; trust: MessageTrust } | undefined> {
    return this.store.get(`msg/${cacheKey}`);
  }

  /** Per-conversation choice; undefined means "decide from the peer's devices". */
  async preference(peer: string): Promise<boolean | undefined> {
    return this.store.get<boolean>(`pref/${bare(peer)}`);
  }

  setPreference(peer: string, on: boolean): Promise<void> {
    return this.store.set(`pref/${bare(peer)}`, on);
  }
}

/** A uniform random integer in [0, n), 0 < n <= 2^32, without modulo bias. */
export function randomBelow(n: number): number {
  const limit = 2 ** 32 - (2 ** 32 % n);
  const buf = new Uint32Array(1);
  for (;;) {
    const v = crypto.getRandomValues(buf)[0]!;
    if (v < limit) return v % n;
  }
}
