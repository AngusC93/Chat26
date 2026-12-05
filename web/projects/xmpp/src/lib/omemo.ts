/**
 * OMEMO 0.3 on the wire (XEP-0384 v0.3, namespace eu.siacs.conversations.axolotl):
 * the device list and bundles in PEP, and the <encrypted/> message element.
 * Bytes in, bytes out: the cryptography is @xmppd/omemo's.
 */
import { NS, StanzaError } from './connection';
import type { Connection } from './connection';
import { NS_IM } from './features';
import { NS_MSG } from './im';
import { bare } from './jid';
import { fromBase64, toBase64 } from './scram';
import { XmlElement, x } from './xml';

const AXOLOTL = 'eu.siacs.conversations.axolotl';
const PUBSUB = 'http://jabber.org/protocol/pubsub';
const PUBSUB_EVENT = 'http://jabber.org/protocol/pubsub#event';
const PUBSUB_OWNER = 'http://jabber.org/protocol/pubsub#owner';
const DISCO_ITEMS = 'http://jabber.org/protocol/disco#items';

export const NS_OMEMO = {
  axolotl: AXOLOTL,
  devices: `${AXOLOTL}.devicelist`,
  bundles: `${AXOLOTL}.bundles`,
  eme: 'urn:xmpp:eme:0',
};

/** For the caps features: device list changes of contacts reach us. */
export const OMEMO_FEATURES = [`${NS_OMEMO.devices}+notify`];

/** What clients without OMEMO show instead of the message. */
export const OMEMO_FALLBACK =
  'I sent you an OMEMO encrypted message but your client doesn’t seem to support that.';

export interface WireBundle {
  /** Serialised identity public key (33 bytes, type byte first). */
  identityKey: Uint8Array;
  signedPreKey: { id: number; pub: Uint8Array; signature: Uint8Array };
  preKeys: { id: number; pub: Uint8Array }[];
}

export interface EncryptedKey {
  rid: number;
  preKey: boolean;
  data: Uint8Array;
}

export interface EncryptedElement {
  sid: number;
  iv: Uint8Array;
  keys: EncryptedKey[];
  /** Absent in key-transport elements. */
  payload?: Uint8Array;
}

const validId = (n: number) => Number.isInteger(n) && n > 0 && n < 2 ** 31;

function form(fields: Record<string, string>, type: string): XmlElement {
  return x(
    'x',
    NS_IM.data,
    { type: 'submit' },
    x('field', NS_IM.data, { var: 'FORM_TYPE', type: 'hidden' }, x('value', NS_IM.data, {}, type)),
    ...Object.entries(fields).map(([k, v]) =>
      x('field', NS_IM.data, { var: k }, x('value', NS_IM.data, {}, v)),
    ),
  );
}

const OPEN = { 'pubsub#access_model': 'open', 'pubsub#max_items': '1' };

/**
 * Publishes one item to a node of ours with access model open. A node that
 * exists with other options is reconfigured first (XEP-0384 §5.3.1).
 */
async function publishOpen(c: Connection, node: string, payload: XmlElement): Promise<void> {
  const publish = () =>
    c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set' },
        x(
          'pubsub',
          PUBSUB,
          {},
          x('publish', PUBSUB, { node }, x('item', PUBSUB, { id: 'current' }, payload)),
          x('publish-options', PUBSUB, {}, form(OPEN, `${PUBSUB}#publish-options`)),
        ),
      ),
    );
  try {
    await publish();
  } catch (e) {
    if (!(e instanceof StanzaError) || e.condition !== 'conflict') throw e;
    await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set' },
        x(
          'pubsub',
          PUBSUB_OWNER,
          {},
          x('configure', PUBSUB_OWNER, { node }, form(OPEN, `${PUBSUB}#node_config`)),
        ),
      ),
    );
    await publish();
  }
}

async function fetchItem(
  c: Connection,
  jid: string,
  node: string,
): Promise<XmlElement | undefined> {
  try {
    const r = await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'get', to: jid },
        x('pubsub', PUBSUB, {}, x('items', PUBSUB, { node, max_items: 1 })),
      ),
    );
    const items = r.child('pubsub', PUBSUB)?.child('items', PUBSUB)?.elements() ?? [];
    return items[items.length - 1]?.elements()[0];
  } catch (e) {
    if (e instanceof StanzaError && e.condition === 'item-not-found') return undefined;
    throw e;
  }
}

function parseDeviceList(list: XmlElement | undefined): number[] {
  if (list?.name !== 'list' || list.ns !== AXOLOTL) return [];
  const ids = list
    .elements()
    .filter((e) => e.name === 'device')
    .map((e) => Number(e.attr('id')))
    .filter(validId);
  return [...new Set(ids)];
}

/** Someone's OMEMO devices (empty when they have none or hide them). */
export async function fetchDevices(c: Connection, jid: string): Promise<number[]> {
  return parseDeviceList(await fetchItem(c, bare(jid), NS_OMEMO.devices));
}

export async function publishDevices(c: Connection, ids: number[]): Promise<void> {
  await publishOpen(
    c,
    NS_OMEMO.devices,
    x('list', AXOLOTL, {}, ...[...new Set(ids)].map((id) => x('device', AXOLOTL, { id }))),
  );
}

/** A device list change pushed to us (needs OMEMO_FEATURES in caps). */
export function parseDevicesEvent(m: XmlElement): { jid: string; devices: number[] } | undefined {
  if (m.name !== 'message') return undefined;
  const items = m.child('event', PUBSUB_EVENT)?.child('items', PUBSUB_EVENT);
  if (items?.attr('node') !== NS_OMEMO.devices) return undefined;
  const item = items
    .elements()
    .filter((e) => e.name === 'item')
    .pop();
  return { jid: bare(m.attr('from') ?? ''), devices: parseDeviceList(item?.elements()[0]) };
}

export async function publishBundle(c: Connection, deviceId: number, b: WireBundle): Promise<void> {
  const e = (name: string, attrs: Record<string, string | number>, bytes: Uint8Array) =>
    x(name, AXOLOTL, attrs, toBase64(bytes));
  await publishOpen(
    c,
    `${NS_OMEMO.bundles}:${deviceId}`,
    x(
      'bundle',
      AXOLOTL,
      {},
      e('signedPreKeyPublic', { signedPreKeyId: b.signedPreKey.id }, b.signedPreKey.pub),
      e('signedPreKeySignature', {}, b.signedPreKey.signature),
      e('identityKey', {}, b.identityKey),
      x(
        'prekeys',
        AXOLOTL,
        {},
        ...b.preKeys.map((k) => e('preKeyPublic', { preKeyId: k.id }, k.pub)),
      ),
    ),
  );
}

/** The device ids of the bundle nodes we own (disco#items on our bare JID). */
export async function ownBundleNodes(c: Connection): Promise<number[]> {
  const r = await c.iq(
    x('iq', NS.client, { type: 'get', to: bare(c.address) }, x('query', DISCO_ITEMS)),
  );
  const prefix = `${NS_OMEMO.bundles}:`;
  return (r.child('query', DISCO_ITEMS)?.elements() ?? [])
    .map((e) => e.attr('node') ?? '')
    .filter((n) => n.startsWith(prefix))
    .map((n) => Number(n.slice(prefix.length)))
    .filter(validId);
}

/** Deletes one of our bundle nodes. */
export async function deleteBundle(c: Connection, deviceId: number): Promise<void> {
  await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x(
        'pubsub',
        PUBSUB_OWNER,
        {},
        x('delete', PUBSUB_OWNER, { node: `${NS_OMEMO.bundles}:${deviceId}` }),
      ),
    ),
  );
}

function b64(e: XmlElement | undefined): Uint8Array | undefined {
  if (!e) return undefined;
  try {
    return fromBase64(e.text().replace(/\s+/g, ''));
  } catch {
    return undefined;
  }
}

/** One device's bundle; undefined when it is missing or malformed. */
export async function fetchBundle(
  c: Connection,
  jid: string,
  deviceId: number,
): Promise<WireBundle | undefined> {
  const b = await fetchItem(c, bare(jid), `${NS_OMEMO.bundles}:${deviceId}`);
  if (b?.name !== 'bundle' || b.ns !== AXOLOTL) return undefined;
  const spkEl = b.child('signedPreKeyPublic', AXOLOTL);
  const spk = b64(spkEl);
  const sig = b64(b.child('signedPreKeySignature', AXOLOTL));
  const ik = b64(b.child('identityKey', AXOLOTL));
  const spkId = Number(spkEl?.attr('signedPreKeyId') ?? 0);
  if (!spk || !sig || !ik || !Number.isInteger(spkId) || spkId < 0) return undefined;
  const preKeys: WireBundle['preKeys'] = [];
  for (const k of b.child('prekeys', AXOLOTL)?.elements() ?? []) {
    const id = Number(k.attr('preKeyId'));
    const pub = b64(k);
    if (k.name === 'preKeyPublic' && Number.isInteger(id) && id >= 0 && pub)
      preKeys.push({ id, pub });
  }
  return { identityKey: ik, signedPreKey: { id: spkId, pub: spk, signature: sig }, preKeys };
}

/** Reads the <encrypted/> element of a message, if it has a well-formed one. */
export function parseEncrypted(m: XmlElement): EncryptedElement | undefined {
  const enc = m.child('encrypted', AXOLOTL);
  const header = enc?.child('header', AXOLOTL);
  if (!enc || !header) return undefined;
  const sid = Number(header.attr('sid'));
  const iv = b64(header.child('iv', AXOLOTL));
  if (!validId(sid) || !iv) return undefined;
  const keys: EncryptedKey[] = [];
  for (const k of header.elements()) {
    if (k.name !== 'key') continue;
    const rid = Number(k.attr('rid'));
    const data = b64(k);
    if (validId(rid) && data)
      keys.push({ rid, data, preKey: k.attr('prekey') === 'true' || k.attr('prekey') === '1' });
  }
  const payloadEl = enc.child('payload', AXOLOTL);
  return { sid, iv, keys, payload: payloadEl ? b64(payloadEl) : undefined };
}

/** The <encrypted/> element itself. */
export function encryptedElement(e: EncryptedElement): XmlElement {
  return x(
    'encrypted',
    AXOLOTL,
    {},
    x(
      'header',
      AXOLOTL,
      { sid: e.sid },
      ...e.keys.map((k) =>
        x('key', AXOLOTL, { rid: k.rid, prekey: k.preKey ? 'true' : undefined }, toBase64(k.data)),
      ),
      x('iv', AXOLOTL, {}, toBase64(e.iv)),
    ),
    e.payload && x('payload', AXOLOTL, {}, toBase64(e.payload)),
  );
}

/**
 * An encrypted chat message: the element, a fallback body for clients
 * without OMEMO, the EME hint (XEP-0380) and a store hint so archives keep it.
 */
export function encryptedMessage(
  to: string,
  e: EncryptedElement,
  opts: { id?: string; type?: 'chat' | 'groupchat'; replaces?: string } = {},
): XmlElement {
  const id = opts.id ?? crypto.randomUUID();
  const type = opts.type ?? 'chat';
  return x(
    'message',
    NS.client,
    { to, type, id },
    encryptedElement(e),
    x('encryption', NS_OMEMO.eme, { namespace: AXOLOTL, name: 'OMEMO' }),
    x('body', NS.client, {}, OMEMO_FALLBACK),
    x('store', NS_MSG.hints),
    x('origin-id', NS_MSG.sid, { id }),
    type === 'chat' && x('request', NS_MSG.receipts),
    type === 'chat' && x('active', NS_MSG.chatStates),
    opts.replaces && x('replace', NS_MSG.correct, { id: opts.replaces }),
  );
}

/** A key-transport message: keys only, to set up or repair sessions. */
export function keyTransportMessage(to: string, e: EncryptedElement): XmlElement {
  return x(
    'message',
    NS.client,
    { to, type: 'chat' },
    encryptedElement({ ...e, payload: undefined }),
    x('store', NS_MSG.hints),
  );
}
