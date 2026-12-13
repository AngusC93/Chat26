import { Connection, NS } from './connection';
import { XmlElement, x } from './xml';

/**
 * IM features on top of a Connection: entity capabilities (XEP-0115),
 * message archive (XEP-0313), group chat (XEP-0045 with XEP-0410 self-ping)
 * and carbons (XEP-0280).
 */

export const NS_IM = {
  mam: 'urn:xmpp:mam:2',
  /** Older archive versions (XEP-0313 0.5 and 0.3), e.g. Isode M-Link. */
  mam1: 'urn:xmpp:mam:1',
  mam0: 'urn:xmpp:mam:0',
  rsm: 'http://jabber.org/protocol/rsm',
  forward: 'urn:xmpp:forward:0',
  delay: 'urn:xmpp:delay',
  data: 'jabber:x:data',
  muc: 'http://jabber.org/protocol/muc',
  mucUser: 'http://jabber.org/protocol/muc#user',
  mucOwner: 'http://jabber.org/protocol/muc#owner',
  ping: 'urn:xmpp:ping',
  carbons: 'urn:xmpp:carbons:2',
} as const;

// --- entity capabilities (XEP-0115 §5.1) ---

export async function capsVer(c: Connection): Promise<string> {
  let s = `client/web//${'Chat26 web client'}<`;
  for (const f of c.discoFeatures()) s += `${f}<`;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(s)));
  return btoa(String.fromCharCode(...digest));
}

/** Available presence with caps, so the server knows which PEP nodes we follow. */
export async function capsPresence(
  c: Connection,
  extra: Record<string, string> = {},
): Promise<XmlElement> {
  return x(
    'presence',
    NS.client,
    extra,
    x('c', NS.caps, { hash: 'sha-1', node: 'https://xmppd.example/web', ver: await capsVer(c) }),
  );
}

// --- message archive (XEP-0313) ---

export interface ArchivedMessage {
  /** The archive's id, for paging. */
  id: string;
  stamp?: string;
  message: XmlElement;
}

export interface ArchivePage {
  messages: ArchivedMessage[];
  complete: boolean;
  /** Pass as before to get the page before this one. */
  first?: string;
}

const MAM_VERSIONS = [NS_IM.mam, NS_IM.mam1, NS_IM.mam0];

/** The newest archive version among disco#info features, if any. */
export function mamNamespace(features: string[]): string | undefined {
  return MAM_VERSIONS.find((ns) => features.includes(ns));
}

const archiveVersions = new WeakMap<Connection, Map<string, string>>();

/**
 * The archive version to use for archive (a room, or the account's own bare
 * JID), from its disco#info. Defaults to mam:2 when disco says nothing
 * useful, so an archive that does not advertise itself is still tried.
 */
export async function archiveNamespace(c: Connection, archive: string): Promise<string> {
  let known = archiveVersions.get(c);
  if (!known) archiveVersions.set(c, (known = new Map()));
  const hit = known.get(archive);
  if (hit) return hit;
  let ns: string = NS_IM.mam;
  try {
    const r = await c.iq(x('iq', NS.client, { type: 'get', to: archive }, x('query', NS.disco)));
    const features =
      r
        .child('query', NS.disco)
        ?.elements()
        .filter((e) => e.name === 'feature')
        .map((e) => e.attr('var') ?? '') ?? [];
    ns = mamNamespace(features) ?? NS_IM.mam;
    known.set(archive, ns);
  } catch {
    /* not cached: ask again next time */
  }
  return ns;
}

/** Records an archive's version from features already fetched (e.g. when joining a room). */
export function rememberArchive(c: Connection, archive: string, features: string[]): void {
  const ns = mamNamespace(features);
  if (!ns) return;
  let known = archiveVersions.get(c);
  if (!known) archiveVersions.set(c, (known = new Map()));
  known.set(archive, ns);
}

/**
 * Fetches a page of the archive, newest last. With no `before`, the latest
 * page. `archive` is a room's address for group chat history.
 *
 * Speaks mam:2, or mam:1 and mam:0 for servers that only have those. Before
 * mam:2 the closing <fin/> came in a separate message rather than in the
 * iq result, so both are accepted.
 */
export async function queryArchive(
  c: Connection,
  opts: { with?: string; before?: string; max?: number; archive?: string } = {},
): Promise<ArchivePage> {
  const owner = opts.archive ?? c.address.split('/')[0];
  const ns = await archiveNamespace(c, owner);
  const queryid = `q${Math.random().toString(36).slice(2)}`;
  const got: ArchivedMessage[] = [];
  let finMessage: XmlElement | undefined;
  let finArrived: (() => void) | undefined;
  const off = c.on('stanza', (s) => {
    if (s.name !== 'message') return;
    // Only the archive we asked may answer; anyone else could inject history.
    const from = s.attr('from');
    if (from && from !== owner) return;
    const fin = s.child('fin', ns);
    if (fin && fin.attr('queryid') === queryid) {
      finMessage = fin;
      finArrived?.();
      return;
    }
    const r = s.child('result', ns);
    if (!r || r.attr('queryid') !== queryid) return;
    const fwd = r.child('forwarded', NS_IM.forward);
    const msg = fwd?.child('message', NS.client);
    if (msg)
      got.push({
        id: r.attr('id')!,
        stamp: fwd?.child('delay', NS_IM.delay)?.attr('stamp'),
        message: msg,
      });
  });
  const field = (v: string, val: string, type?: string) =>
    x('field', NS_IM.data, { var: v, type }, x('value', NS_IM.data, {}, val));
  try {
    const res = await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set', to: opts.archive },
        x(
          'query',
          ns,
          { queryid },
          x(
            'x',
            NS_IM.data,
            { type: 'submit' },
            field('FORM_TYPE', ns, 'hidden'),
            opts.with && field('with', opts.with),
          ),
          x(
            'set',
            NS_IM.rsm,
            {},
            x('max', NS_IM.rsm, {}, String(opts.max ?? 50)),
            x('before', NS_IM.rsm, {}, opts.before ?? ''),
          ),
        ),
      ),
    );
    let f = res.child('fin', ns);
    if (!f && ns !== NS_IM.mam) {
      // Older versions: the fin message follows the (empty) iq result.
      if (!finMessage)
        await new Promise<void>((resolve) => {
          finArrived = resolve;
          setTimeout(resolve, 10_000);
        });
      f = finMessage;
    }
    return {
      messages: got,
      complete: f?.attr('complete') === 'true',
      first: f?.child('set', NS_IM.rsm)?.child('first', NS_IM.rsm)?.text(),
    };
  } finally {
    off();
  }
}

// --- group chat (XEP-0045) ---

export interface JoinedRoom {
  room: string;
  nick: string;
  /** The room was just created (and configured as an instant room). */
  created: boolean;
}

/** Joins room as nick; creates an instant room if it did not exist. */
export async function joinRoom(
  c: Connection,
  room: string,
  nick: string,
  history = 0,
): Promise<JoinedRoom> {
  const full = `${room}/${nick}`;
  const self = new Promise<XmlElement>((resolve, reject) => {
    const off = c.on('stanza', (s) => {
      if (s.name !== 'presence' || s.attr('from') !== full) return;
      off();
      if (s.attr('type') === 'error')
        reject(new Error(`cannot join ${room}: ${s.child('error')?.elements()[0]?.name}`));
      else resolve(s);
    });
    setTimeout(() => {
      off();
      reject(new Error(`no answer joining ${room}`));
    }, 15000);
  });
  c.send(
    x(
      'presence',
      NS.client,
      { to: full },
      x('x', NS_IM.muc, {}, x('history', NS_IM.muc, { maxstanzas: history })),
    ),
  );
  const p = await self;
  const codes = (p.child('x', NS_IM.mucUser)?.elements() ?? [])
    .filter((e) => e.name === 'status')
    .map((e) => e.attr('code'));
  const created = codes.includes('201');
  if (created) {
    await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set', to: room },
        x('query', NS_IM.mucOwner, {}, x('x', NS_IM.data, { type: 'submit' })),
      ),
    );
  }
  return { room, nick, created };
}

export function sendGroupMessage(c: Connection, room: string, body: string): void {
  c.send(x('message', NS.client, { to: room, type: 'groupchat' }, x('body', NS.client, {}, body)));
}

export function leaveRoom(c: Connection, room: string, nick: string): void {
  c.send(x('presence', NS.client, { to: `${room}/${nick}`, type: 'unavailable' }));
}

/**
 * XEP-0410: whether we are still an occupant. Rejoin when it says false
 * (e.g. after the room's service restarted).
 */
export async function stillJoined(c: Connection, room: string, nick: string): Promise<boolean> {
  try {
    await c.iq(x('iq', NS.client, { type: 'get', to: `${room}/${nick}` }, x('ping', NS_IM.ping)));
    return true;
  } catch (e) {
    const cond = (e as { condition?: string }).condition;
    // These mean the ping reached our occupant but the client could not answer: still joined.
    return cond === 'service-unavailable' || cond === 'feature-not-implemented';
  }
}

// --- carbons (XEP-0280) ---

/**
 * For a carbon copy, the forwarded message and its direction; otherwise
 * undefined. Only carbons from our own bare address count: anyone else could
 * forge "sent" messages in our name.
 */
export function unwrapCarbon(
  c: Connection,
  s: XmlElement,
): { direction: 'sent' | 'received'; message: XmlElement } | undefined {
  const own = c.address.split('/')[0];
  if (s.attr('from') !== own) return undefined;
  for (const direction of ['sent', 'received'] as const) {
    const m = s
      .child(direction, NS_IM.carbons)
      ?.child('forwarded', NS_IM.forward)
      ?.child('message', NS.client);
    if (m) return { direction, message: m };
  }
  return undefined;
}
