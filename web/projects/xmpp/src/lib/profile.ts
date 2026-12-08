/**
 * Profiles and avatars: vCard (XEP-0054), avatars in PEP (XEP-0084), and
 * the vCard photo hash in presence (XEP-0153), which Chat26 keeps in step
 * with PEP (XEP-0398). Avatars are fetched by hash and cached, so each
 * picture is loaded once.
 */
import { Connection, NS } from './connection';
import { NS_IM } from './features';
import { bare } from './jid';
import { x, XmlElement } from './xml';

export const NS_PROFILE = {
  vcard: 'vcard-temp',
  vcardUpdate: 'vcard-temp:x:update',
  avatarData: 'urn:xmpp:avatar:data',
  avatarMeta: 'urn:xmpp:avatar:metadata',
  pubsub: 'http://jabber.org/protocol/pubsub',
};

export interface Profile {
  fullName?: string;
  nickname?: string;
  email?: string;
  org?: string;
  title?: string;
  /** data: URL of the vCard photo. */
  photo?: string;
}

const text = (e: XmlElement | undefined, ...path: string[]): string | undefined => {
  let cur = e;
  for (const p of path) cur = cur?.child(p, NS_PROFILE.vcard);
  return cur?.text().trim() || undefined;
};

/** A contact's (or with no jid, our own) vCard. */
export async function fetchProfile(c: Connection, jid?: string): Promise<Profile> {
  const r = await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'get', to: jid ? bare(jid) : undefined },
      x('vCard', NS_PROFILE.vcard),
    ),
  );
  const v = r.child('vCard', NS_PROFILE.vcard);
  const type = text(v, 'PHOTO', 'TYPE') ?? 'image/png';
  const bin = text(v, 'PHOTO', 'BINVAL')?.replace(/\s+/g, '');
  return {
    fullName: text(v, 'FN'),
    nickname: text(v, 'NICKNAME'),
    email: text(v, 'EMAIL', 'USERID'),
    org: text(v, 'ORG', 'ORGNAME'),
    title: text(v, 'TITLE'),
    // Only image types: a data: URL is rendered as an <img>.
    photo:
      bin && /^image\/(png|jpeg|gif|webp)$/.test(type) ? `data:${type};base64,${bin}` : undefined,
  };
}

/** The avatar hash a presence announces (XEP-0153); '' means "no avatar". */
export function presenceAvatarHash(p: XmlElement): string | undefined {
  const photo = p.child('x', NS_PROFILE.vcardUpdate)?.child('photo', NS_PROFILE.vcardUpdate);
  return photo ? photo.text().trim().toLowerCase() : undefined;
}

const avatarCache = new Map<string, Promise<string | undefined>>();

/**
 * The avatar with this SHA-1 hash as a data: URL: from PEP (XEP-0084)
 * first, then from the vCard. The bytes must match the hash.
 */
export function fetchAvatar(c: Connection, jid: string, hash: string): Promise<string | undefined> {
  let p = avatarCache.get(hash);
  if (!p) {
    p = loadAvatar(c, bare(jid), hash).catch(() => undefined);
    avatarCache.set(hash, p);
  }
  return p;
}

async function sha1Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-1', bytes as BufferSource));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

function b64ToBytes(b64: string): Uint8Array {
  const s = atob(b64.replace(/\s+/g, ''));
  return Uint8Array.from(s, (ch) => ch.charCodeAt(0));
}

async function loadAvatar(c: Connection, jid: string, hash: string): Promise<string | undefined> {
  let b64: string | undefined;
  try {
    const r = await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'get', to: jid },
        x(
          'pubsub',
          NS_PROFILE.pubsub,
          {},
          x(
            'items',
            NS_PROFILE.pubsub,
            { node: NS_PROFILE.avatarData },
            x('item', NS_PROFILE.pubsub, { id: hash }),
          ),
        ),
      ),
    );
    b64 = r
      .child('pubsub', NS_PROFILE.pubsub)
      ?.child('items', NS_PROFILE.pubsub)
      ?.child('item', NS_PROFILE.pubsub)
      ?.child('data', NS_PROFILE.avatarData)
      ?.text();
  } catch {
    /* try the vCard */
  }
  if (!b64) {
    const p = await fetchProfile(c, jid);
    if (!p.photo) return undefined;
    b64 = /^data:[^;]+;base64,(.*)$/.exec(p.photo)?.[1];
  }
  if (!b64) return undefined;
  const bytes = b64ToBytes(b64);
  if ((await sha1Hex(bytes)) !== hash) return undefined;
  const sniffed = sniffImage(bytes);
  return sniffed ? `data:${sniffed};base64,${b64.replace(/\s+/g, '')}` : undefined;
}

/** The image type from the file's first bytes; undefined for anything else. */
export function sniffImage(b: Uint8Array): string | undefined {
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'image/png';
  if (b[0] === 0xff && b[1] === 0xd8) return 'image/jpeg';
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return 'image/gif';
  if (b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'image/webp';
  return undefined;
}

/** Publishes our avatar (XEP-0084): the data, then the metadata that announces it. */
export async function publishAvatar(
  c: Connection,
  image: { bytes: Uint8Array; type: string; width: number; height: number },
): Promise<string> {
  const id = await sha1Hex(image.bytes);
  let s = '';
  for (const b of image.bytes) s += String.fromCharCode(b);
  const b64 = btoa(s);
  const options = x(
    'publish-options',
    NS_PROFILE.pubsub,
    {},
    x(
      'x',
      NS_IM.data,
      { type: 'submit' },
      x(
        'field',
        NS_IM.data,
        { var: 'FORM_TYPE', type: 'hidden' },
        x('value', NS_IM.data, {}, 'http://jabber.org/protocol/pubsub#publish-options'),
      ),
      x(
        'field',
        NS_IM.data,
        { var: 'pubsub#access_model' },
        x('value', NS_IM.data, {}, 'presence'),
      ),
    ),
  );
  const publish = (node: string, payload: XmlElement) =>
    c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set' },
        x(
          'pubsub',
          NS_PROFILE.pubsub,
          {},
          x('publish', NS_PROFILE.pubsub, { node }, x('item', NS_PROFILE.pubsub, { id }, payload)),
          options,
        ),
      ),
    );
  await publish(NS_PROFILE.avatarData, x('data', NS_PROFILE.avatarData, {}, b64));
  await publish(
    NS_PROFILE.avatarMeta,
    x(
      'metadata',
      NS_PROFILE.avatarMeta,
      {},
      x('info', NS_PROFILE.avatarMeta, {
        id,
        bytes: image.bytes.length,
        type: image.type,
        width: image.width,
        height: image.height,
      }),
    ),
  );
  avatarCache.set(id, Promise.resolve(`data:${image.type};base64,${b64}`));
  return id;
}

/** Avatar changes announced through PEP (needs 'urn:xmpp:avatar:metadata+notify'). */
export function parseAvatarEvent(m: XmlElement): { jid: string; hash: string } | undefined {
  const items = m
    .child('event', 'http://jabber.org/protocol/pubsub#event')
    ?.child('items', 'http://jabber.org/protocol/pubsub#event');
  if (m.name !== 'message' || items?.attr('node') !== NS_PROFILE.avatarMeta || !m.attr('from'))
    return undefined;
  const item = items.child('item', 'http://jabber.org/protocol/pubsub#event');
  const meta = item?.child('metadata', NS_PROFILE.avatarMeta);
  if (!meta) return undefined;
  const info = meta.child('info', NS_PROFILE.avatarMeta);
  return { jid: bare(m.attr('from')!), hash: (info?.attr('id') ?? '').toLowerCase() };
}
