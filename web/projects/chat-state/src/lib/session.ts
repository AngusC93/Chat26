import {
  AccountState,
  addContact,
  block,
  fetchAvatar,
  fetchBlocklist,
  fetchLabelCatalogue,
  LabelCatalogue,
  fetchProfile,
  FileTransfers,
  fetchRosterSince,
  parseAvatarEvent,
  presenceAvatarHash,
  Profile,
  unblock,
  watchBlocklist,
  Bookmark,
  bookmarkStore,
  fetchBookmarks,
  findUploadService,
  downloadTicket,
  isServerFile,
  Invitation,
  invite,
  Occupant,
  parseInvitation,
  parseOccupantPresence,
  parseSubject,
  saveBookmark,
  UploadService,
  watchBookmarks,
  answerSubscription,
  bare,
  capsPresence,
  Connection,
  joinRoom,
  leaveRoom,
  parseMessage,
  parsePresence,
  PresenceInfo,
  PresenceMap,
  receipt,
  removeContact,
  RosterItem,
  stillJoined,
  watchRoster,
  XmlElement,
  ChatMessage,
  parseDevicesEvent,
  roomAllowsOmemo,
  roomFeatures,
  mamNamespace,
  rememberArchive,
  NS_IM,
  roomMembers,
} from '@xmppd/xmpp';
import { Conversation, ConversationCrypto } from './conversation';
import { isAesgcmLink } from '@xmppd/omemo';
import { Omemo, OmemoError } from './omemo';
import { MemoryOmemoStore, OmemoStore } from './omemo-store';
import { State } from './store';

export interface Contact extends RosterItem {
  presence?: PresenceInfo;
}

export interface Room {
  jid: string;
  nick: string;
  joined: boolean;
  /** The bookmark's name for the room. */
  name?: string;
  subject?: string;
  occupants: Occupant[];
  /** Why we are not in the room any more (kicked, banned, join refused). */
  problem?: string;
  /** Members-only and non-anonymous: OMEMO can be used. */
  omemo?: boolean;
}

/** Messages of room history to ask for on joining a room that has no archive. */
const ROOM_JOIN_HISTORY = 50;

/**
 * Everything the UI shows for one account: contacts, presence, pending
 * subscription requests, rooms and conversations. It re-attaches to each new
 * connection the account manager makes (after reconnects).
 */
/**
 * Whether an account's error means the server ended this device's session
 * for good (account removed or disabled, sign-in token revoked): the UI
 * should sign out rather than wait for a reconnect.
 */
export function sessionEnded(error: string | undefined): boolean {
  return (
    !!error && /not-authorized|credentials-expired|account-disabled|needs-password/.test(error)
  );
}

export class AccountSession {
  readonly status = new State<AccountState['status']>('connecting');
  readonly error = new State<string | undefined>(undefined);
  readonly contacts = new State<Contact[]>([]);
  /** Addresses asking to see our presence. */
  readonly requests = new State<string[]>([]);
  readonly rooms = new State<Room[]>([]);
  readonly conversations = new State<Conversation[]>([]);
  /** The protective markings this account may use (XEP-0258); empty without labels. */
  readonly labels = new State<LabelCatalogue>({ labels: [] });
  /** Group chat invitations waiting for an answer. */
  readonly invitations = new State<Invitation[]>([]);
  /** The account's file upload service; undefined when there is none (or it is switched off). */
  readonly upload = new State<UploadService | undefined>(undefined);
  /** Download URLs with tickets, by link, until shortly before they expire. */
  private tickets = new Map<string, { url: Promise<string>; until: number }>();
  readonly blocked = new State<string[]>([]);
  /** Whether the server lets files go straight between clients (its file-transfer switch); undefined until known. */
  readonly directAllowed = new State<boolean | undefined>(undefined);
  /** Avatars (data: URLs) by bare address. */
  readonly avatars = new State<Record<string, string>>({});
  private avatarHash = new Map<string, string>();
  private rosterVer?: string;
  private transfers?: FileTransfers;
  private store: 'pep' | 'private' = 'pep';
  private bookmarks: Bookmark[] = [];
  private presence = new PresenceMap();
  private conn?: Connection;
  private detach: (() => void)[] = [];
  private selfPing?: ReturnType<typeof setInterval>;
  /** Incoming messages, in order: decrypting one must not let the next overtake it. */
  private inbound: Promise<void> = Promise.resolve();
  /** End-to-end encryption; undefined until the first connection. */
  omemo?: Omemo;
  /** True once this device's OMEMO keys are published; false if that failed. */
  readonly omemoReady = new State<boolean | undefined>(undefined);
  private readonly crypto: ConversationCrypto = {
    encrypt: (conv, body) => this.encryptFor(conv, body),
    decrypt: (conv, m, archived) => this.decryptMessage(conv, m, archived),
    sent: (conv, id, body) =>
      void this.omemo?.remember(this.cacheKey(conv.peer, this.ownFrom(conv), id), body),
  };

  constructor(
    readonly id: string,
    /** The home account, or a secondary one. */
    readonly home: boolean,
    /** Reached through the home server's relay. */
    public relayed = false,
    private readonly omemoStore: (account: string) => OmemoStore = () => new MemoryOmemoStore(),
  ) {}

  /**
   * The URL to download a shared file from. A marked file on this server's
   * upload service needs a ticket, which the server gives only to users
   * cleared for its marking: it is fetched here, and cached for four minutes.
   * Other links are returned as they are.
   */
  fileUrl(link: string): Promise<string> {
    const svc = this.upload.value;
    const c = this.conn;
    if (!svc?.tickets || !c || !isServerFile(link)) return Promise.resolve(link);
    const hit = this.tickets.get(link);
    if (hit && hit.until > Date.now()) return hit.url;
    const url = downloadTicket(c, svc.jid, link).catch((e: unknown) => {
      this.tickets.delete(link);
      // Another server's file, or one this server no longer has: try the link.
      if (/item-not-found/.test(String(e))) return link;
      throw e;
    });
    this.tickets.set(link, { url, until: Date.now() + 4 * 60 * 1000 });
    return url;
  }

  get connection(): Connection | undefined {
    return this.conn;
  }

  /** Called with the manager's state on every change. */
  sync(st: AccountState): void {
    this.status.set(st.status);
    this.error.set(st.error);
    this.relayed = st.config.route?.kind === 'relay';
    if (st.connection && st.connection !== this.conn && st.connection.status === 'online')
      void this.attach(st.connection);
  }

  /** Signing out: this device leaves the account's OMEMO devices and forgets its keys. */
  async forgetDevice(): Promise<void> {
    const c = this.conn?.status === 'online' ? this.conn : undefined;
    // A device that never started OMEMO here may still have keys stored.
    const o = this.omemo ?? new Omemo(this.id, this.omemoStore(this.id));
    await o.forget(c);
    this.omemoReady.set(undefined);
  }

  /** Opens (or returns) the conversation with peer. */
  open(peer: string, kind: 'chat' | 'room' = 'chat'): Conversation {
    const p = bare(peer);
    let c = this.conversations.value.find((x) => x.peer === p);
    if (!c) {
      c = new Conversation(p, kind, () => this.conn);
      c.crypto = this.crypto;
      c.catalogue = () => this.labels.value;
      this.conversations.update((l) => [...l, c!]);
      c.decideEncryption(this.defaultEncryption(c));
    }
    return c;
  }

  /** Turns encryption on or off for a conversation, and remembers the choice. */
  async setEncrypted(peer: string, on: boolean): Promise<void> {
    const conv = this.open(peer);
    conv.encrypt.set(on);
    conv.encryptError.set(undefined);
    await this.omemo?.setPreference(conv.peer, on);
  }

  /** Settles once OMEMO has started, or failed to. */
  private omemoSettled(): Promise<void> {
    if (this.omemoReady.value !== undefined) return Promise.resolve();
    return new Promise((resolve) => {
      const stop = this.omemoReady.subscribe((v) => {
        if (v === undefined) return;
        stop();
        resolve();
      });
    });
  }

  /**
   * On for contacts with OMEMO devices, unless the user chose otherwise.
   * Waits for OMEMO to start: a conversation opened before that must not
   * send its first messages in the clear.
   */
  private async defaultEncryption(conv: Conversation): Promise<void> {
    await this.omemoSettled();
    const o = this.omemo;
    const c = this.conn;
    if (!o || !this.omemoReady.value) return;
    const pref = await o.preference(conv.peer);
    if (pref !== undefined) {
      conv.encrypt.set(pref && (conv.kind === 'chat' || !!this.room(conv.peer)?.omemo));
      return;
    }
    if (conv.kind === 'chat' && c)
      conv.encrypt.set(await o.available(c, conv.peer).catch(() => false));
  }

  /** Recipients of an encrypted message: the contact, or a room's members. */
  private async encryptFor(conv: Conversation, body: string) {
    const c = this.conn;
    const o = this.omemo;
    if (!c || !o) throw new OmemoError('Not connected.', 'failed');
    if (conv.kind === 'chat') return o.encrypt(c, [conv.peer], body);
    const r = this.room(conv.peer);
    if (!r?.omemo)
      throw new OmemoError('This room does not allow end-to-end encryption.', 'failed');
    const members = await roomMembers(c, r.jid).catch(() => [] as string[]);
    const present = r.occupants.map((o) => o.jid).filter((j): j is string => !!j);
    const own = bare(c.address);
    return o.encrypt(
      c,
      [...new Set([...members, ...present])].filter((j) => j !== own),
      body,
      r.jid,
    );
  }

  /** We are the sender of our messages under our bare address, in rooms too. */
  private ownFrom(_conv: Conversation): string {
    return bare(this.conn?.address ?? this.id);
  }

  /** Where a decrypted body is remembered: per conversation, sender and message id. */
  private cacheKey(peer: string, sender: string, id: string): string {
    return `${peer}|${sender}|${id}`;
  }

  private async decryptMessage(
    _conv: Conversation | undefined,
    m: ChatMessage,
    _archived: boolean,
  ): Promise<void> {
    const c = this.conn;
    const o = this.omemo;
    const el = m.encrypted!;
    // The real sender: for rooms, the occupant's real address (non-anonymous rooms only).
    let sender = bare(m.from);
    if (m.type === 'groupchat') {
      const nick = m.from.slice(m.peer.length + 1);
      const r = this.room(m.peer);
      sender =
        (m.outgoing
          ? bare(c?.address ?? this.id)
          : r?.occupants.find((x) => x.nick === nick)?.jid) ?? '';
    }
    const key = m.id ? this.cacheKey(m.peer, sender || m.from, m.id) : undefined;
    try {
      if (!o || !c) throw new OmemoError('offline', 'failed');
      // Unknown sender (a room occupant we cannot see), or our own message
      // sent from this device: only a remembered copy can show it.
      const ownHere = m.outgoing && el.sid === o.own.value?.device;
      if (!sender || ownHere) {
        const hit = key ? await o.recall(key) : undefined;
        if (!hit)
          throw new OmemoError(sender ? 'Not kept on this device.' : 'Unknown sender.', 'failed');
        m.body = hit.body;
        m.encryption = ownHere ? 'verified' : hit.trust;
      } else {
        const r = await o.decrypt(c, sender, el, key, m.type === 'groupchat' ? m.peer : undefined);
        m.body = r.body;
        m.encryption = r.trust;
      }
    } catch (e) {
      // Key-transport messages have nothing to show, whatever happened.
      m.encryption = el.payload ? 'failed' : undefined;
      m.body = el.payload
        ? e instanceof OmemoError && e.code === 'not-for-us'
          ? 'This message was not encrypted for this device.'
          : 'This message could not be decrypted.'
        : undefined;
    }
    // Only a decrypted link to an encrypted file counts as an attachment.
    m.file =
      m.encryption !== 'failed' && m.body && isAesgcmLink(m.body) ? m.body.trim() : undefined;
    m.me = m.body?.startsWith('/me ') ?? false;
  }

  close(peer: string): void {
    this.conversations.update((l) => l.filter((c) => c.peer !== peer));
  }

  async addContact(jid: string, name?: string): Promise<void> {
    if (this.conn) await addContact(this.conn, jid, name);
  }

  async removeContact(jid: string): Promise<void> {
    if (this.conn) await removeContact(this.conn, jid);
  }

  answerRequest(jid: string, allow: boolean): void {
    if (!this.conn) return;
    answerSubscription(this.conn, jid, allow);
    // Approving also asks to see theirs, as most clients do.
    if (allow && !this.contacts.value.some((c) => c.jid === jid))
      void addContact(this.conn, jid).catch(() => undefined);
    this.requests.update((r) => r.filter((x) => x !== jid));
  }

  /** Blocks a contact (or stranger), optionally reporting spam or abuse to the server's moderators. */
  async block(jid: string, report?: 'spam' | 'abuse'): Promise<void> {
    const c = this.conn;
    if (!c) throw new Error('offline');
    const conv = this.conversations.value.find((x) => x.peer === bare(jid));
    // The archive ids of what they sent are the evidence.
    const stanzaIds = report
      ? (conv?.messages.value ?? [])
          .filter((m) => !m.outgoing && m.stanzaId)
          .slice(-10)
          .map((m) => ({ id: m.stanzaId!, by: bare(c.address) }))
      : undefined;
    await block(c, jid, report ? { reason: report, stanzaIds } : undefined);
    this.blocked.update((l) => (l.includes(bare(jid)) ? l : [...l, bare(jid)]));
    this.requests.update((r) => r.filter((x) => x !== bare(jid)));
    if (report) this.close(bare(jid));
  }

  async unblock(jid: string): Promise<void> {
    if (!this.conn) throw new Error('offline');
    await unblock(this.conn, jid);
    this.blocked.update((l) => l.filter((x) => x !== bare(jid)));
  }

  /** A contact's (or our own) vCard. */
  async profile(jid?: string): Promise<Profile> {
    if (!this.conn) throw new Error('offline');
    return fetchProfile(this.conn, jid);
  }

  /** Joins a room and bookmarks it (autojoin), so every device joins it too. */
  async join(
    room: string,
    nick: string,
    opts: { bookmark?: boolean; name?: string } = {},
  ): Promise<Conversation> {
    const jid = bare(room);
    const c = this.conn;
    if (!c) throw new Error('offline');
    this.upsertRoom({
      jid,
      nick,
      joined: false,
      occupants: [],
      name: opts.name,
      problem: undefined,
    });
    // A room without an archive (or a server whose archive we cannot use)
    // gives no history through MAM: ask for recent history on joining
    // instead. A room that does not exist yet has nothing to give.
    const before = await roomFeatures(c, jid).catch(() => undefined);
    if (before) rememberArchive(c, jid, before);
    const history = before && !mamNamespace(before) ? ROOM_JOIN_HISTORY : 0;
    try {
      await joinRoom(c, jid, nick, history);
    } catch (e) {
      this.patchRoom(jid, { problem: (e as Error).message });
      throw e;
    }
    this.patchRoom(jid, { joined: true });
    const conv = this.open(jid, 'room');
    conv.nick = nick;
    // Whether the room allows OMEMO decides the default: sends wait for it.
    conv.decideEncryption(
      (before ? Promise.resolve(before) : roomFeatures(c, jid)).then((f) => {
        this.patchRoom(jid, { omemo: roomAllowsOmemo(f) });
        return this.defaultEncryption(conv);
      }),
    );
    if (opts.bookmark !== false && !this.bookmarks.some((b) => b.room === jid && b.autojoin)) {
      const b: Bookmark = { room: jid, nick, autojoin: true, name: opts.name };
      await saveBookmark(c, this.store, b, this.bookmarks).catch(() => undefined);
      this.bookmarks = [...this.bookmarks.filter((x) => x.room !== jid), b];
    }
    return conv;
  }

  /** Leaves a room and removes its bookmark (on every device). */
  leave(room: string): void {
    const r = this.rooms.value.find((x) => x.jid === room);
    const c = this.conn;
    if (r && c) leaveRoom(c, room, r.nick);
    this.rooms.update((rs) => rs.filter((x) => x.jid !== room));
    this.close(room);
    const b = this.bookmarks.find((x) => x.room === room);
    if (b && c) {
      void saveBookmark(c, this.store, b, this.bookmarks, true).catch(() => undefined);
      this.bookmarks = this.bookmarks.filter((x) => x !== b);
    }
  }

  /** Invites a contact to a room we are in (XEP-0249). */
  invite(room: string, contact: string, reason?: string): void {
    if (this.conn) invite(this.conn, room, contact, reason);
  }

  async acceptInvitation(i: Invitation, nick = this.id.split('@')[0]!): Promise<Conversation> {
    this.invitations.update((l) => l.filter((x) => x !== i));
    return this.join(i.room, nick);
  }

  declineInvitation(i: Invitation): void {
    this.invitations.update((l) => l.filter((x) => x !== i));
  }

  room(jid: string): Room | undefined {
    return this.rooms.value.find((r) => r.jid === jid);
  }

  private upsertRoom(r: Room): void {
    const prev = this.room(r.jid);
    this.rooms.update((rs) => [
      ...rs.filter((x) => x.jid !== r.jid),
      {
        ...r,
        occupants: prev?.occupants ?? r.occupants,
        subject: prev?.subject,
        name: r.name ?? prev?.name,
      },
    ]);
  }

  private patchRoom(jid: string, p: Partial<Room>): void {
    this.rooms.update((rs) => rs.map((x) => (x.jid === jid ? { ...x, ...p } : x)));
  }

  /**
   * The full address to send a file to directly, if the contact is online
   * with a client that takes Jingle file transfer.
   */
  async directTarget(peer: string): Promise<string | undefined> {
    const t = this.transfers;
    if (!t) return undefined;
    // Ask every resource at once: one that has gone away but can still be
    // resumed (a closed tab) looks available, yet answers nothing.
    return Promise.any(
      this.presence.all(bare(peer)).map(async (p) => {
        if (await t.supports(p.from)) return p.from;
        throw new Error('no file transfer');
      }),
    ).catch(() => undefined);
  }

  /** Sends a file straight to a contact's client. */
  async sendDirect(peer: string, file: Blob & { name?: string }): Promise<void> {
    const to = await this.directTarget(peer);
    if (!to || !this.transfers)
      throw new Error('The contact is offline or cannot receive files directly.');
    // A refusal shows on the transfer itself, in the conversation.
    await this.open(peer).sendDirect(file, this.transfers, to);
  }

  private async attach(c: Connection): Promise<void> {
    for (const d of this.detach) d();
    this.transfers?.dispose();
    this.conn = c;
    this.transfers = new FileTransfers(c);
    const resumed = c.resumed;
    this.detach = [
      c.on('stanza', (s) => this.onStanza(c, s)),
      watchBlocklist(c, (ch) => {
        if (ch.all) this.blocked.set([]);
        if (ch.blocked) this.blocked.update((l) => [...new Set([...l, ...ch.blocked!])]);
        if (ch.unblocked) this.blocked.update((l) => l.filter((x) => !ch.unblocked!.includes(x)));
      }),
      watchRoster(c, (ch, ver) => {
        if (ver !== undefined) this.rosterVer = ver;
        if ('removed' in ch) this.contacts.update((l) => l.filter((x) => x.jid !== ch.jid));
        else
          this.contacts.update((l) => {
            const prev = l.find((x) => x.jid === ch.jid);
            return [...l.filter((x) => x.jid !== ch.jid), { ...ch, presence: prev?.presence }];
          });
      }),
      c.on('status', (s) => {
        if (s === 'closed') this.offline();
      }),
      watchBookmarks(c, (ch) => this.onBookmark(ch)),
      this.transfers.onOffer((t) => {
        // Files only from contacts: a stranger's offer is declined unseen.
        if (
          !this.contacts.value.some((x) => x.jid === bare(t.peer)) ||
          this.blocked.value.includes(bare(t.peer))
        ) {
          t.cancel();
          return;
        }
        this.open(t.peer).addTransfer(t);
      }),
    ];
    if (resumed) return; // nothing was lost: roster, presence and rooms are intact
    try {
      await this.initialise(c);
    } catch {
      // The connection went away meanwhile; the next one starts over.
    }
    const own = bare(c.address);
    this.omemo ??= new Omemo(own, this.omemoStore(own));
    try {
      await this.omemo.start(c);
      this.omemoReady.set(true);
    } catch {
      this.omemoReady.set(false);
    }
  }

  private async initialise(c: Connection): Promise<void> {
    this.presence.clear();
    // With roster versioning an unchanged roster costs nothing to check.
    const roster = await fetchRosterSince(c, this.rosterVer);
    this.rosterVer = roster.ver;
    if (roster.items) this.contacts.set(roster.items.map((r) => ({ ...r })));
    else this.contacts.update((l) => l.map((x) => ({ ...x, presence: undefined })));
    void this.transfers
      ?.allowed()
      .then((ok) => this.directAllowed.set(ok))
      .catch(() => undefined);
    void fetchLabelCatalogue(c, bare(c.address).split('@')[1] ?? '')
      .then((cat) => this.labels.set(cat))
      .catch(() => undefined);
    void fetchBlocklist(c)
      .then((b) => this.blocked.set(b))
      .catch(() => undefined);
    c.send(await capsPresence(c));
    void findUploadService(c)
      .then((u) => this.upload.set(u))
      .catch(() => this.upload.set(undefined));
    this.store = await bookmarkStore(c);
    this.bookmarks = await fetchBookmarks(c, this.store).catch(() => []);
    // Rooms from before a reconnect, then bookmarked rooms set to autojoin.
    const want = new Map(this.rooms.value.map((r) => [r.jid, { nick: r.nick, name: r.name }]));
    for (const b of this.bookmarks)
      if (b.autojoin && !want.has(b.room))
        want.set(b.room, { nick: b.nick ?? this.id.split('@')[0]!, name: b.name });
    for (const [jid, r] of want) {
      // Occupants come again with the join.
      this.patchRoom(jid, { occupants: [] });
      await this.join(jid, r.nick, { bookmark: false, name: r.name }).catch(() => undefined);
    }
    clearInterval(this.selfPing);
    // XEP-0410: notice when a room dropped us (e.g. its service restarted) and rejoin.
    this.selfPing = setInterval(() => void this.checkRooms(), 5 * 60_000);
  }

  private async checkRooms(): Promise<void> {
    const c = this.conn;
    if (!c || c.status !== 'online') return;
    for (const r of this.rooms.value) {
      if (!r.joined || (await stillJoined(c, r.jid, r.nick))) continue;
      await this.join(r.jid, r.nick, { bookmark: false }).catch(() => undefined);
    }
  }

  private onBookmark(ch: { set?: Bookmark; removed?: string }): void {
    if (ch.removed) {
      this.bookmarks = this.bookmarks.filter((b) => b.room !== ch.removed);
      // Left on another device.
      if (this.room(ch.removed)) this.leave(ch.removed);
      return;
    }
    const b = ch.set!;
    this.bookmarks = [...this.bookmarks.filter((x) => x.room !== b.room), b];
    if (b.autojoin && !this.room(b.room)?.joined)
      void this.join(b.room, b.nick ?? this.id.split('@')[0]!, {
        bookmark: false,
        name: b.name,
      }).catch(() => undefined);
  }

  private setAvatar(c: Connection, jid: string, hash: string): void {
    if (this.avatarHash.get(jid) === hash) return;
    this.avatarHash.set(jid, hash);
    if (!hash) {
      this.avatars.update(({ [jid]: _, ...rest }) => rest);
      return;
    }
    void fetchAvatar(c, jid, hash).then((url) => {
      if (url && this.avatarHash.get(jid) === hash)
        this.avatars.update((a) => ({ ...a, [jid]: url }));
    });
  }

  private onRoomPresence(s: XmlElement): boolean {
    const ev = parseOccupantPresence(s);
    if (!ev) return false;
    const r = this.room(ev.room);
    if (!r) return ev.kind !== 'error' && !!s.child('x', 'http://jabber.org/protocol/muc#user');
    if (ev.kind === 'error') {
      this.patchRoom(ev.room, { joined: false, problem: ev.condition });
      return true;
    }
    if (ev.kind === 'present') {
      const occ = [...r.occupants.filter((o) => o.nick !== ev.occupant.nick), ev.occupant];
      occ.sort((a, b) => a.nick.localeCompare(b.nick));
      this.patchRoom(
        ev.room,
        ev.self ? { occupants: occ, nick: ev.occupant.nick, joined: true } : { occupants: occ },
      );
      return true;
    }
    const occupants = r.occupants.filter((o) => o.nick !== ev.nick);
    if (ev.self && ev.newNick) this.patchRoom(ev.room, { occupants, nick: ev.newNick });
    else if (ev.self)
      this.patchRoom(ev.room, {
        occupants: [],
        joined: false,
        problem: ev.banned
          ? 'You were banned from this room.'
          : ev.kicked
            ? 'You were removed from this room.'
            : undefined,
      });
    else this.patchRoom(ev.room, { occupants });
    return true;
  }

  private offline(): void {
    this.contacts.update((l) => l.map((x) => ({ ...x, presence: undefined })));
  }

  private onStanza(c: Connection, s: XmlElement): void {
    if (s.name === 'presence') {
      if (this.onRoomPresence(s)) return;
      const p = parsePresence(s);
      if (!p) return;
      if (p.kind === 'subscribe') {
        const known = this.contacts.value.find((x) => x.jid === p.from);
        // A contact we already asked for: approve automatically (pre-approval).
        if (known && (known.pending || known.subscription === 'to'))
          answerSubscription(c, p.from, true);
        else this.requests.update((r) => (r.includes(p.from) ? r : [...r, p.from]));
        return;
      }
      if (p.kind !== 'presence') return;
      const hash = presenceAvatarHash(s);
      if (hash !== undefined) this.setAvatar(c, bare(p.info.from), hash);
      this.presence.update(p.info);
      const jid = bare(p.info.from);
      const best = this.presence.best(jid);
      this.contacts.update((l) => l.map((x) => (x.jid === jid ? { ...x, presence: best } : x)));
      return;
    }
    const av = parseAvatarEvent(s);
    if (av) {
      this.setAvatar(c, av.jid, av.hash);
      return;
    }
    const inv = parseInvitation(s);
    if (inv) {
      // Only from contacts or rooms we know: invitations from strangers are spam's favourite door.
      const known =
        this.contacts.value.some((x) => x.jid === inv.from) ||
        this.rooms.value.some((r) => r.jid === inv.room);
      if (
        known &&
        !this.room(inv.room)?.joined &&
        !this.invitations.value.some((x) => x.room === inv.room)
      )
        this.invitations.update((l) => [...l, inv]);
      return;
    }
    const subj = parseSubject(s);
    if (subj) {
      if (this.room(subj.room)) this.patchRoom(subj.room, { subject: subj.subject });
      return;
    }
    const dev = parseDevicesEvent(s);
    if (dev) {
      if (dev.jid) this.omemo?.onDevices(c, dev.jid, dev.devices, dev.version);
      return;
    }
    if (s.name === 'message' && s.attr('type') === 'error' && s.attr('id')) {
      const from = s.attr('from');
      const conv = from && this.conversations.value.find((x) => x.peer === bare(from));
      const err = s.child('error');
      const text =
        err?.child('text', 'urn:ietf:params:xml:ns:xmpp-stanzas')?.text() ??
        err?.elements()[0]?.name ??
        'Not delivered';
      if (conv) conv.refused(s.attr('id')!, text);
      return;
    }
    const m = parseMessage(c, s);
    if (!m) return;
    this.inbound = this.inbound.then(() => this.onMessage(c, s, m)).catch(() => undefined);
  }

  private async onMessage(c: Connection, s: XmlElement, m: ChatMessage): Promise<void> {
    if (m.encrypted) {
      const room = m.type === 'groupchat' ? this.room(m.peer) : undefined;
      if (m.type === 'groupchat') {
        if (!room) return;
        m.outgoing = m.from === `${room.jid}/${room.nick}`;
      }
      await this.decryptMessage(undefined, m, false);
      // A contact who writes encrypted gets encrypted replies, unless the user said otherwise.
      if (
        m.encryption &&
        m.encryption !== 'failed' &&
        m.body !== undefined &&
        !m.outgoing &&
        !room &&
        this.omemo
      ) {
        if ((await this.omemo.preference(m.peer)) === undefined)
          this.open(m.peer).encrypt.set(true);
      }
    }
    if (m.type === 'groupchat') {
      const room = this.rooms.value.find((r) => r.jid === m.peer);
      if (!room) return;
      m.outgoing = m.from === `${room.jid}/${room.nick}`;
      // Delayed room messages are the history sent on joining: not unread.
      this.open(m.peer, 'room').receive(m, { archived: !!s.child('delay', NS_IM.delay) });
      return;
    }
    if (m.wantsReceipt && !m.outgoing && m.id && m.body !== undefined && !m.carbon) {
      c.send(receipt(s.attr('from')!, m.id));
    }
    // Typing notifications alone do not open a conversation.
    const conv =
      m.body !== undefined || m.receiptFor
        ? this.open(m.peer)
        : this.conversations.value.find((x) => x.peer === m.peer);
    conv?.receive(m);
  }
}
