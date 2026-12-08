/**
 * Group chat details beyond joining (features.ts): occupants (XEP-0045 with
 * occupant ids, XEP-0421), room subjects, invitations (XEP-0249 direct and
 * XEP-0045 mediated), and bookmarks (XEP-0402, or XEP-0048 over XEP-0049
 * private storage on servers without the #compat bridge).
 */
import { Connection, NS, StanzaError } from './connection';
import { NS_IM } from './features';
import { bare, tryParseJid } from './jid';
import { x, XmlElement } from './xml';

export const NS_GROUP = {
  occupantId: 'urn:xmpp:occupant-id:0',
  directInvite: 'jabber:x:conference',
  bookmarks: 'urn:xmpp:bookmarks:1',
  bookmarksCompat: 'urn:xmpp:bookmarks:1#compat',
  privateStorage: 'jabber:iq:private',
  legacyBookmarks: 'storage:bookmarks',
  pubsub: 'http://jabber.org/protocol/pubsub',
  pubsubEvent: 'http://jabber.org/protocol/pubsub#event',
  disco: 'http://jabber.org/protocol/disco#info',
};

// --- occupants ---

export interface Occupant {
  nick: string;
  role: 'moderator' | 'participant' | 'visitor' | 'none';
  affiliation: 'owner' | 'admin' | 'member' | 'outcast' | 'none';
  /** The occupant's real address, when the room shows it (non-anonymous). */
  jid?: string;
  /** Stable across nick changes (XEP-0421), set by the room. */
  occupantId?: string;
  show?: string;
}

export type OccupantEvent =
  | { kind: 'present'; room: string; occupant: Occupant; self: boolean }
  | {
      kind: 'left';
      room: string;
      nick: string;
      self: boolean;
      kicked?: boolean;
      banned?: boolean;
      newNick?: string;
    }
  | { kind: 'error'; room: string; condition: string };

/** Interprets presence from a room occupant (anything carrying muc#user). */
export function parseOccupantPresence(p: XmlElement): OccupantEvent | undefined {
  const from = p.attr('from');
  const j = from ? tryParseJid(from) : undefined;
  if (p.name !== 'presence' || !j || !j.resource) return undefined;
  const room = bare(from!);
  if (p.attr('type') === 'error') {
    return { kind: 'error', room, condition: p.child('error')?.elements()[0]?.name ?? 'error' };
  }
  const mu = p.child('x', NS_IM.mucUser);
  if (!mu) return undefined;
  const item = mu.child('item', NS_IM.mucUser);
  const codes = mu
    .elements()
    .filter((e) => e.name === 'status')
    .map((e) => e.attr('code'));
  const self = codes.includes('110');
  if (p.attr('type') === 'unavailable') {
    return {
      kind: 'left',
      room,
      nick: j.resource,
      self,
      kicked: codes.includes('307'),
      banned: codes.includes('301'),
      newNick: codes.includes('303') ? item?.attr('nick') : undefined,
    };
  }
  return {
    kind: 'present',
    room,
    self,
    occupant: {
      nick: j.resource,
      role: (item?.attr('role') as Occupant['role']) ?? 'participant',
      affiliation: (item?.attr('affiliation') as Occupant['affiliation']) ?? 'none',
      jid: item?.attr('jid') ? bare(item.attr('jid')!) : undefined,
      occupantId: p.child('occupant-id', NS_GROUP.occupantId)?.attr('id'),
      show: p.child('show')?.text(),
    },
  };
}

/** A room's subject change (a groupchat message with <subject> and no body). */
export function parseSubject(m: XmlElement): { room: string; subject: string } | undefined {
  if (m.name !== 'message' || m.attr('type') !== 'groupchat' || m.child('body')) return undefined;
  const s = m.child('subject');
  const from = m.attr('from');
  return s && from ? { room: bare(from), subject: s.text() } : undefined;
}

// --- invitations ---

export interface Invitation {
  room: string;
  from: string;
  reason?: string;
  password?: string;
}

/** A direct (XEP-0249) or mediated (XEP-0045 §7.8.2) invitation, if m is one. */
export function parseInvitation(m: XmlElement): Invitation | undefined {
  if (m.name !== 'message' || m.attr('type') === 'error' || m.attr('type') === 'groupchat')
    return undefined;
  const from = m.attr('from');
  if (!from) return undefined;
  const direct = m.child('x', NS_GROUP.directInvite);
  if (direct?.attr('jid') && tryParseJid(direct.attr('jid')!)) {
    return {
      room: bare(direct.attr('jid')!),
      from: bare(from),
      reason: direct.attr('reason') || undefined,
      password: direct.attr('password') || undefined,
    };
  }
  const inv = m.child('x', NS_IM.mucUser)?.child('invite', NS_IM.mucUser);
  if (inv?.attr('from')) {
    return {
      room: bare(from),
      from: bare(inv.attr('from')!),
      reason: inv.child('reason', NS_IM.mucUser)?.text() || undefined,
      password: m.child('x', NS_IM.mucUser)?.child('password', NS_IM.mucUser)?.text() || undefined,
    };
  }
  return undefined;
}

/** Invites contact to room (XEP-0249). */
export function invite(c: Connection, room: string, contact: string, reason?: string): void {
  c.send(
    x(
      'message',
      NS.client,
      { to: bare(contact) },
      x('x', NS_GROUP.directInvite, { jid: room, reason }),
    ),
  );
}

// --- bookmarks ---

export interface Bookmark {
  room: string;
  name?: string;
  nick?: string;
  autojoin: boolean;
  password?: string;
}

/** Which bookmark storage the account uses: PEP (XEP-0402) or private XML (XEP-0049). */
export async function bookmarkStore(c: Connection): Promise<'pep' | 'private'> {
  try {
    const r = await c.iq(
      x('iq', NS.client, { type: 'get', to: bare(c.address) }, x('query', NS_GROUP.disco)),
    );
    const feats = r
      .child('query', NS_GROUP.disco)
      ?.elements()
      .map((f) => f.attr('var'));
    return feats?.includes(NS_GROUP.bookmarksCompat) ? 'pep' : 'private';
  } catch {
    return 'private';
  }
}

function parseConference(room: string, conf: XmlElement): Bookmark {
  return {
    room: bare(room),
    name: conf.attr('name') || undefined,
    autojoin: conf.attr('autojoin') === 'true' || conf.attr('autojoin') === '1',
    nick: conf.child('nick')?.text() || undefined,
    password: conf.child('password')?.text() || undefined,
  };
}

export async function fetchBookmarks(c: Connection, store: 'pep' | 'private'): Promise<Bookmark[]> {
  try {
    if (store === 'pep') {
      const r = await c.iq(
        x(
          'iq',
          NS.client,
          { type: 'get' },
          x(
            'pubsub',
            NS_GROUP.pubsub,
            {},
            x('items', NS_GROUP.pubsub, { node: NS_GROUP.bookmarks }),
          ),
        ),
      );
      return (r.child('pubsub', NS_GROUP.pubsub)?.child('items', NS_GROUP.pubsub)?.elements() ?? [])
        .map((i) => {
          const conf = i.child('conference', NS_GROUP.bookmarks);
          return i.attr('id') && conf && tryParseJid(i.attr('id')!)
            ? parseConference(i.attr('id')!, conf)
            : undefined;
        })
        .filter((b): b is Bookmark => !!b);
    }
    const r = await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'get' },
        x('query', NS_GROUP.privateStorage, {}, x('storage', NS_GROUP.legacyBookmarks)),
      ),
    );
    return (
      r
        .child('query', NS_GROUP.privateStorage)
        ?.child('storage', NS_GROUP.legacyBookmarks)
        ?.elements()
        .filter((e) => e.name === 'conference' && e.attr('jid') && tryParseJid(e.attr('jid')!))
        .map((e) => parseConference(e.attr('jid')!, e)) ?? []
    );
  } catch (e) {
    // No bookmarks stored yet.
    if ((e as { condition?: string }).condition === 'item-not-found') return [];
    throw e;
  }
}

function conference(b: Bookmark, ns: string, withJid: boolean): XmlElement {
  return x(
    'conference',
    ns,
    { jid: withJid ? b.room : undefined, name: b.name, autojoin: b.autojoin ? 'true' : 'false' },
    b.nick && x('nick', ns, {}, b.nick),
    b.password && x('password', ns, {}, b.password),
  );
}

const field = (v: string, val: string, type?: string) =>
  x('field', NS_IM.data, { var: v, type }, x('value', NS_IM.data, {}, val));

/**
 * Saves (or, with remove, deletes) one bookmark. With private storage the
 * whole list is rewritten, so pass the current list as all.
 */
export async function saveBookmark(
  c: Connection,
  store: 'pep' | 'private',
  b: Bookmark,
  all: Bookmark[],
  remove = false,
): Promise<void> {
  if (store === 'pep') {
    const op = remove
      ? x(
          'retract',
          NS_GROUP.pubsub,
          { node: NS_GROUP.bookmarks, notify: 'true' },
          x('item', NS_GROUP.pubsub, { id: b.room }),
        )
      : x(
          'publish',
          NS_GROUP.pubsub,
          { node: NS_GROUP.bookmarks },
          x('item', NS_GROUP.pubsub, { id: b.room }, conference(b, NS_GROUP.bookmarks, false)),
        );
    // XEP-0402's node settings, as publish options and, to repair a node made
    // with others (XEP-0060 §7.1.5), as its configuration.
    const settings = (formType: string) =>
      x(
        'x',
        NS_IM.data,
        { type: 'submit' },
        field('FORM_TYPE', formType, 'hidden'),
        field('pubsub#persist_items', 'true'),
        field('pubsub#max_items', 'max'),
        field('pubsub#send_last_published_item', 'never'),
        field('pubsub#access_model', 'whitelist'),
      );
    const send = () =>
      c.iq(
        x(
          'iq',
          NS.client,
          { type: 'set' },
          x(
            'pubsub',
            NS_GROUP.pubsub,
            {},
            op,
            !remove &&
              x(
                'publish-options',
                NS_GROUP.pubsub,
                {},
                settings('http://jabber.org/protocol/pubsub#publish-options'),
              ),
          ),
        ),
      );
    try {
      await send();
    } catch (e) {
      if (remove || !(e instanceof StanzaError) || e.condition !== 'conflict') throw e;
      await c.iq(
        x(
          'iq',
          NS.client,
          { type: 'set' },
          x(
            'pubsub',
            'http://jabber.org/protocol/pubsub#owner',
            {},
            x(
              'configure',
              'http://jabber.org/protocol/pubsub#owner',
              { node: NS_GROUP.bookmarks },
              settings('http://jabber.org/protocol/pubsub#node_config'),
            ),
          ),
        ),
      );
      await send();
    }
    return;
  }
  const list = all.filter((x) => x.room !== b.room);
  if (!remove) list.push(b);
  await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x(
        'query',
        NS_GROUP.privateStorage,
        {},
        x(
          'storage',
          NS_GROUP.legacyBookmarks,
          {},
          ...list.map((l) => conference(l, NS_GROUP.legacyBookmarks, true)),
        ),
      ),
    ),
  );
}

/**
 * Bookmark changes from the account's other clients (XEP-0402 notifications;
 * needs 'urn:xmpp:bookmarks:1+notify' in the caps features).
 */
export function watchBookmarks(
  c: Connection,
  on: (change: { set?: Bookmark; removed?: string }) => void,
): () => void {
  return c.on('stanza', (m) => {
    if (m.name !== 'message') return;
    if (m.attr('from') && m.attr('from') !== bare(c.address)) return;
    const items = m.child('event', NS_GROUP.pubsubEvent)?.child('items', NS_GROUP.pubsubEvent);
    if (items?.attr('node') !== NS_GROUP.bookmarks) return;
    for (const e of items.elements()) {
      const id = e.attr('id');
      if (!id || !tryParseJid(id)) continue;
      if (e.name === 'retract') on({ removed: bare(id) });
      const conf = e.name === 'item' ? e.child('conference', NS_GROUP.bookmarks) : undefined;
      if (conf) on({ set: parseConference(id, conf) });
    }
  });
}

/** A room's disco#info features (e.g. muc_membersonly, muc_nonanonymous). */
export async function roomFeatures(c: Connection, room: string): Promise<string[]> {
  const r = await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'get', to: bare(room) },
      x('query', 'http://jabber.org/protocol/disco#info'),
    ),
  );
  return (
    r
      .child('query', 'http://jabber.org/protocol/disco#info')
      ?.elements()
      .filter((e) => e.name === 'feature')
      .map((e) => e.attr('var') ?? '') ?? []
  );
}

/** OMEMO in group chat is only for rooms where everyone's real address is known to all. */
export function roomAllowsOmemo(features: string[]): boolean {
  return features.includes('muc_membersonly') && features.includes('muc_nonanonymous');
}

/**
 * The real addresses of a room's members, admins and owners, as far as we
 * may see them (members-only rooms usually let members read the list).
 */
export async function roomMembers(c: Connection, room: string): Promise<string[]> {
  const out = new Set<string>();
  for (const affiliation of ['member', 'admin', 'owner']) {
    try {
      const r = await c.iq(
        x(
          'iq',
          NS.client,
          { type: 'get', to: bare(room) },
          x(
            'query',
            'http://jabber.org/protocol/muc#admin',
            {},
            x('item', 'http://jabber.org/protocol/muc#admin', { affiliation }),
          ),
        ),
      );
      for (const it of r.child('query', 'http://jabber.org/protocol/muc#admin')?.elements() ?? []) {
        const j = it.attr('jid');
        if (j && tryParseJid(j)) out.add(bare(j));
      }
    } catch {
      // Not allowed to see this list: occupants will have to do.
    }
  }
  return [...out];
}
