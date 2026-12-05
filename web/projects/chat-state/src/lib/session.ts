import {
  AccountState,
  addContact,
  block,
  fetchAvatar,
  fetchBlocklist,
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
} from '@xmppd/xmpp';
import { Conversation } from './conversation';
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
}

/**
 * Everything the UI shows for one account: contacts, presence, pending
 * subscription requests, rooms and conversations. It re-attaches to each new
 * connection the account manager makes (after reconnects).
 */
export class AccountSession {
  readonly status = new State<AccountState['status']>('connecting');
  readonly error = new State<string | undefined>(undefined);
  readonly contacts = new State<Contact[]>([]);
  /** Addresses asking to see our presence. */
  readonly requests = new State<string[]>([]);
  readonly rooms = new State<Room[]>([]);
  readonly conversations = new State<Conversation[]>([]);
  /** Group chat invitations waiting for an answer. */
  readonly invitations = new State<Invitation[]>([]);
  /** The account's file upload service; undefined when there is none (or it is switched off). */
  readonly upload = new State<UploadService | undefined>(undefined);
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

  constructor(
    readonly id: string,
    /** The home account, or a secondary one. */
    readonly home: boolean,
    /** Reached through the home server's relay. */
    public relayed = false,
  ) {}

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

  /** Opens (or returns) the conversation with peer. */
  open(peer: string, kind: 'chat' | 'room' = 'chat'): Conversation {
    const p = bare(peer);
    let c = this.conversations.value.find((x) => x.peer === p);
    if (!c) {
      c = new Conversation(p, kind, () => this.conn);
      this.conversations.update((l) => [...l, c!]);
    }
    return c;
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
    try {
      await joinRoom(c, jid, nick);
    } catch (e) {
      this.patchRoom(jid, { problem: (e as Error).message });
      throw e;
    }
    this.patchRoom(jid, { joined: true });
    const conv = this.open(jid, 'room');
    conv.nick = nick;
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
    const best = this.presence.best(bare(peer));
    if (!best || !this.transfers) return undefined;
    return (await this.transfers.supports(best.from)) ? best.from : undefined;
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
    const m = parseMessage(c, s);
    if (!m) return;
    if (m.type === 'groupchat') {
      const room = this.rooms.value.find((r) => r.jid === m.peer);
      if (!room) return;
      m.outgoing = m.from === `${room.jid}/${room.nick}`;
      this.open(m.peer, 'room').receive(m);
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
