/**
 * Instant messaging (RFC 6121 and the XEPs a chat UI needs on every message):
 * roster, presence, and parsing and building chat messages with receipts
 * (XEP-0184), chat states (XEP-0085), corrections (XEP-0308), stanza IDs
 * (XEP-0359), delayed delivery (XEP-0203) and /me (XEP-0245).
 */
import { Connection, IqRefusal, NS } from './connection';
import { NS_IM, unwrapCarbon } from './features';
import { bare, tryParseJid } from './jid';
import { x, XmlElement } from './xml';
import { EncryptedElement, parseEncrypted } from './omemo';

export const NS_MSG = {
  roster: 'jabber:iq:roster',
  receipts: 'urn:xmpp:receipts',
  chatStates: 'http://jabber.org/protocol/chatstates',
  correct: 'urn:xmpp:message-correct:0',
  sid: 'urn:xmpp:sid:0',
  hints: 'urn:xmpp:hints',
};

// --- roster ---

export type Subscription = 'none' | 'to' | 'from' | 'both';

export interface RosterItem {
  jid: string;
  name?: string;
  subscription: Subscription;
  /** We asked to see their presence and they have not answered. */
  pending: boolean;
  groups: string[];
}

function parseItem(i: XmlElement): RosterItem | { jid: string; removed: true } | undefined {
  const jid = i.attr('jid');
  if (!jid || !tryParseJid(jid)) return undefined;
  if (i.attr('subscription') === 'remove') return { jid, removed: true };
  return {
    jid: bare(jid),
    name: i.attr('name') || undefined,
    subscription: (i.attr('subscription') as Subscription) ?? 'none',
    pending: i.attr('ask') === 'subscribe',
    groups: i
      .elements()
      .filter((g) => g.name === 'group')
      .map((g) => g.text()),
  };
}

export async function fetchRoster(c: Connection): Promise<RosterItem[]> {
  return (await fetchRosterSince(c)).items!;
}

/**
 * Roster versioning (RFC 6121 §2.6): with the version we last saw, the
 * server answers with nothing (items undefined) when the roster is
 * unchanged, and pushes only what changed.
 */
export async function fetchRosterSince(
  c: Connection,
  ver?: string,
): Promise<{ items?: RosterItem[]; ver?: string }> {
  const versioned = !!c.features?.child('ver', 'urn:xmpp:features:rosterver');
  const r = await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'get' },
      x('query', NS_MSG.roster, { ver: versioned ? (ver ?? '') : undefined }),
    ),
  );
  const q = r.child('query', NS_MSG.roster);
  if (!q) return { ver };
  return {
    ver: q.attr('ver'),
    items: q
      .elements()
      .map(parseItem)
      .filter((i): i is RosterItem => !!i && !('removed' in i)),
  };
}

/**
 * Calls onPush for each roster change the server pushes. Pushes from
 * anyone but our own account are refused (RFC 6121 §2.1.6).
 */
export function watchRoster(
  c: Connection,
  onPush: (change: RosterItem | { jid: string; removed: true }, ver?: string) => void,
): () => void {
  return c.handleIq('query', NS_MSG.roster, (iq) => {
    const from = iq.attr('from');
    if (from && from !== bare(c.address)) throw new IqRefusal('forbidden');
    const q = iq.child('query', NS_MSG.roster)!;
    for (const i of q.elements()) {
      const p = parseItem(i);
      if (p) onPush(p, q.attr('ver'));
    }
    return undefined;
  });
}

/** Adds or renames a contact and asks to see their presence. */
export async function addContact(c: Connection, jid: string, name?: string): Promise<void> {
  await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x('query', NS_MSG.roster, {}, x('item', NS_MSG.roster, { jid: bare(jid), name })),
    ),
  );
  c.send(x('presence', NS.client, { to: bare(jid), type: 'subscribe' }));
}

export async function removeContact(c: Connection, jid: string): Promise<void> {
  await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x(
        'query',
        NS_MSG.roster,
        {},
        x('item', NS_MSG.roster, { jid: bare(jid), subscription: 'remove' }),
      ),
    ),
  );
}

/** Answers a subscription request: let them see our presence, or not. */
export function answerSubscription(c: Connection, jid: string, allow: boolean): void {
  c.send(x('presence', NS.client, { to: bare(jid), type: allow ? 'subscribed' : 'unsubscribed' }));
}

// --- presence ---

export type Show = 'online' | 'away' | 'chat' | 'dnd' | 'xa' | 'offline';

export interface PresenceInfo {
  /** Full address of the sending resource. */
  from: string;
  show: Show;
  status?: string;
  priority: number;
}

export type PresenceEvent =
  | { kind: 'presence'; info: PresenceInfo }
  | { kind: 'subscribe'; from: string }
  | { kind: 'subscribed' | 'unsubscribed'; from: string };

/** Interprets a presence stanza from a contact (not MUC presence). */
export function parsePresence(p: XmlElement): PresenceEvent | undefined {
  if (p.name !== 'presence' || p.child('x', NS_IM.mucUser)) return undefined;
  const from = p.attr('from');
  if (!from || !tryParseJid(from)) return undefined;
  const type = p.attr('type');
  if (type === 'subscribe' || type === 'subscribed' || type === 'unsubscribed')
    return { kind: type, from: bare(from) };
  if (type && type !== 'unavailable') return undefined;
  const showText = p.child('show')?.text();
  const show: Show =
    type === 'unavailable'
      ? 'offline'
      : showText === 'away' || showText === 'chat' || showText === 'dnd' || showText === 'xa'
        ? showText
        : 'online';
  return {
    kind: 'presence',
    info: {
      from,
      show,
      status: p.child('status')?.text() || undefined,
      priority: Number(p.child('priority')?.text() ?? 0) || 0,
    },
  };
}

/** Tracks each contact's resources and their best presence. */
export class PresenceMap {
  private byBare = new Map<string, Map<string, PresenceInfo>>();

  update(info: PresenceInfo): void {
    const b = bare(info.from);
    let m = this.byBare.get(b);
    if (info.show === 'offline') {
      m?.delete(info.from);
      if (m?.size === 0) this.byBare.delete(b);
      return;
    }
    if (!m) this.byBare.set(b, (m = new Map()));
    m.set(info.from, info);
  }

  /** The most available resource: highest priority, then most available show. */
  best(jid: string): PresenceInfo | undefined {
    return this.all(jid)[0];
  }

  /** Every resource, the most available first. */
  all(jid: string): PresenceInfo[] {
    const rank: Record<Show, number> = { chat: 5, online: 4, away: 3, xa: 2, dnd: 1, offline: 0 };
    return [...(this.byBare.get(jid)?.values() ?? [])].sort(
      (a, b) => b.priority - a.priority || rank[b.show] - rank[a.show],
    );
  }

  /** Everyone went offline, e.g. when our own connection dropped. */
  clear(): void {
    this.byBare.clear();
  }
}

export function sendPresence(
  c: Connection,
  show: Exclude<Show, 'offline'> = 'online',
  status?: string,
  extra?: XmlElement,
): void {
  c.send(
    x(
      'presence',
      NS.client,
      {},
      show !== 'online' && x('show', NS.client, {}, show),
      status && x('status', NS.client, {}, status),
      extra,
    ),
  );
}

// --- messages ---

export type ChatState = 'active' | 'composing' | 'paused' | 'inactive' | 'gone';

export interface ChatMessage {
  /** The conversation partner's bare address (the room for group chat). */
  peer: string;
  /** Who wrote it: a bare address, or the occupant's full room address. */
  from: string;
  outgoing: boolean;
  type: 'chat' | 'normal' | 'groupchat';
  /** The sender's id (also the origin-id we set when sending). */
  id?: string;
  /** The archive's id for this message, when our server assigned one. */
  stanzaId?: string;
  body?: string;
  /** Sent with /me (XEP-0245). */
  me: boolean;
  /** When it was sent, for delayed or archived messages; otherwise now. */
  time: Date;
  /** It corrects the earlier message with this id. */
  replaces?: string;
  /** The sender asked for a delivery receipt. */
  wantsReceipt: boolean;
  /** It is a receipt for the message with this id. */
  receiptFor?: string;
  chatState?: ChatState;
  /** It came to us as a carbon copy of another of our sessions. */
  carbon: boolean;
  /** An attached file's URL (XEP-0066), when the body is just that link. */
  file?: string;
  /** The room's stable id for the sender (XEP-0421). */
  occupantId?: string;
  /** OMEMO-encrypted: body is the fallback text until it is decrypted. */
  encrypted?: EncryptedElement;
  /** Set once an encrypted message was decrypted (or could not be). */
  encryption?: 'verified' | 'blind' | 'untrusted' | 'failed';
  /** Its protective marking (XEP-0258), as the server set it. */
  label?: SecurityLabel;
}

// --- security labels (XEP-0258) ---

export const NS_LABEL = {
  label: 'urn:xmpp:sec-label:0',
  catalog: 'urn:xmpp:sec-label:catalog:2',
  pspf: 'urn:xmppd:pspf:0',
};

/** A protective marking from the server's catalogue. */
export interface SecurityLabel {
  id: string;
  marking: string;
  fg?: string;
  bg?: string;
}

export interface LabelCatalogue {
  labels: SecurityLabel[];
  /** The id the server gives unmarked messages. */
  defaultId?: string;
}

const COLOUR = /^#[0-9a-fA-F]{6}$/;

/** Reads a securitylabel element; colours that are not #rrggbb are dropped. */
export function parseLabel(sl: XmlElement | undefined): SecurityLabel | undefined {
  if (!sl) return undefined;
  const id = sl.child('label', NS_LABEL.label)?.child('pspf', NS_LABEL.pspf)?.attr('id');
  const dm = sl.child('displaymarking', NS_LABEL.label);
  if (!id || !dm) return undefined;
  const fg = dm.attr('fgcolor');
  const bg = dm.attr('bgcolor');
  return {
    id,
    marking: dm.text(),
    fg: fg && COLOUR.test(fg) ? fg : undefined,
    bg: bg && COLOUR.test(bg) ? bg : undefined,
  };
}

/** The element that asks for marking id (the server fills in the rest). */
export function labelElement(l: SecurityLabel): XmlElement {
  return x(
    'securitylabel',
    NS_LABEL.label,
    {},
    x('displaymarking', NS_LABEL.label, {}, l.marking),
    x('label', NS_LABEL.label, {}, x('pspf', NS_LABEL.pspf, { id: l.id })),
  );
}

/** The markings this user may use; empty when the server has none. */
export async function fetchLabelCatalogue(c: Connection, domain: string): Promise<LabelCatalogue> {
  try {
    const r = await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'get', to: domain },
        x('catalog', NS_LABEL.catalog, { to: domain }),
      ),
    );
    const cat = r.child('catalog', NS_LABEL.catalog);
    const out: LabelCatalogue = { labels: [] };
    for (const item of cat?.elements().filter((e) => e.name === 'item') ?? []) {
      const l = parseLabel(item.child('securitylabel', NS_LABEL.label));
      if (!l) continue;
      out.labels.push(l);
      if (item.attr('default') === 'true') out.defaultId = l.id;
    }
    return out;
  } catch (e) {
    if (e instanceof IqRefusal) return { labels: [] };
    throw e;
  }
}

const STATES: ChatState[] = ['active', 'composing', 'paused', 'inactive', 'gone'];

/**
 * Interprets a message stanza (or a carbon of one, or an archived one with
 * its delay stamp) from c's point of view. Returns undefined for messages
 * that are not chat: errors, headlines, PubSub events.
 */
export function parseMessage(
  c: Connection,
  stanza: XmlElement,
  archived?: { stamp?: string; id?: string },
): ChatMessage | undefined {
  if (stanza.name !== 'message') return undefined;
  let m = stanza;
  let carbon = false;
  const cc = archived ? undefined : unwrapCarbon(c, stanza);
  if (cc) {
    m = cc.message;
    carbon = true;
  }
  const type = (m.attr('type') ?? 'normal') as ChatMessage['type'] | 'error' | 'headline';
  if (type === 'error' || type === 'headline') return undefined;
  const own = bare(c.address);
  const from = m.attr('from') ?? own;
  const to = m.attr('to') ?? own;
  const outgoing = bare(from) === own && type !== 'groupchat';
  const peer = type === 'groupchat' ? bare(from) : bare(outgoing ? to : from);
  const body = m.child('body')?.text();
  const state = m.elements().find((e) => e.ns === NS_MSG.chatStates)?.name as ChatState | undefined;
  const receipt = m.child('received', NS_MSG.receipts)?.attr('id');
  const encrypted = parseEncrypted(m);
  if (body === undefined && !receipt && !state && !encrypted) return undefined;
  // Our server's archive id; ids from anyone else are not trusted.
  const archiveBy = type === 'groupchat' ? peer : own;
  const stanzaId =
    archived?.id ??
    m
      .elements()
      .find((e) => e.name === 'stanza-id' && e.ns === NS_MSG.sid && e.attr('by') === archiveBy)
      ?.attr('id');
  const stamp = archived?.stamp ?? m.child('delay', NS_IM.delay)?.attr('stamp');
  const me = body?.startsWith('/me ') ?? false;
  const oob = m.child('x', 'jabber:x:oob')?.child('url', 'jabber:x:oob')?.text().trim();
  return {
    peer,
    from: type === 'groupchat' ? from : bare(from),
    outgoing,
    type: type === 'groupchat' ? 'groupchat' : type === 'chat' ? 'chat' : 'normal',
    id: m.child('origin-id', NS_MSG.sid)?.attr('id') ?? m.attr('id'),
    stanzaId,
    body,
    me,
    time: stamp ? new Date(stamp) : new Date(),
    replaces: m.child('replace', NS_MSG.correct)?.attr('id'),
    wantsReceipt: !!m.child('request', NS_MSG.receipts),
    receiptFor: receipt,
    chatState: state && STATES.includes(state) ? state : undefined,
    carbon,
    file: oob && oob === body?.trim() && /^https:\/\//.test(oob) ? oob : undefined,
    occupantId:
      type === 'groupchat'
        ? m.child('occupant-id', 'urn:xmpp:occupant-id:0')?.attr('id')
        : undefined,
    encrypted,
    label: parseLabel(m.child('securitylabel', NS_LABEL.label)),
  };
}

/** Builds an outgoing chat message with an origin-id, receipt request and active state. */
export function chatMessage(
  to: string,
  body: string,
  opts: { id?: string; replaces?: string; type?: 'chat' | 'groupchat'; label?: SecurityLabel } = {},
): XmlElement {
  const id = opts.id ?? crypto.randomUUID();
  const type = opts.type ?? 'chat';
  return x(
    'message',
    NS.client,
    { to, type, id },
    x('body', NS.client, {}, body),
    x('origin-id', NS_MSG.sid, { id }),
    type === 'chat' && x('request', NS_MSG.receipts),
    type === 'chat' && x('active', NS_MSG.chatStates),
    opts.replaces && x('replace', NS_MSG.correct, { id: opts.replaces }),
    opts.label && labelElement(opts.label),
  );
}

/** A delivery receipt for a message that asked for one (not for group chat). */
export function receipt(to: string, id: string): XmlElement {
  return x(
    'message',
    NS.client,
    { to, type: 'chat' },
    x('received', NS_MSG.receipts, { id }),
    x('store', NS_MSG.hints),
  );
}

/** A standalone chat state notification (typing, paused, ...). */
export function chatStateMessage(to: string, state: ChatState): XmlElement {
  return x(
    'message',
    NS.client,
    { to, type: 'chat' },
    x(state, NS_MSG.chatStates),
    x('no-store', NS_MSG.hints),
  );
}
