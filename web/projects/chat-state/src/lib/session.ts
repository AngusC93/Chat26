import {
  AccountState,
  addContact,
  answerSubscription,
  bare,
  capsPresence,
  Connection,
  fetchRoster,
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

  async join(room: string, nick: string): Promise<Conversation> {
    const jid = bare(room);
    if (!this.conn) throw new Error('offline');
    await joinRoom(this.conn, jid, nick);
    this.rooms.update((rs) => [...rs.filter((r) => r.jid !== jid), { jid, nick, joined: true }]);
    const conv = this.open(jid, 'room');
    conv.nick = nick;
    return conv;
  }

  leave(room: string): void {
    const r = this.rooms.value.find((x) => x.jid === room);
    if (r && this.conn) leaveRoom(this.conn, room, r.nick);
    this.rooms.update((rs) => rs.filter((x) => x.jid !== room));
    this.close(room);
  }

  private async attach(c: Connection): Promise<void> {
    for (const d of this.detach) d();
    this.conn = c;
    const resumed = c.resumed;
    this.detach = [
      c.on('stanza', (s) => this.onStanza(c, s)),
      watchRoster(c, (ch) => {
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
    const roster = await fetchRoster(c);
    this.contacts.set(roster.map((r) => ({ ...r })));
    c.send(await capsPresence(c));
    for (const r of this.rooms.value) {
      try {
        await joinRoom(c, r.jid, r.nick);
      } catch {
        this.rooms.update((rs) => rs.map((x) => (x.jid === r.jid ? { ...x, joined: false } : x)));
      }
    }
    clearInterval(this.selfPing);
    // XEP-0410: notice when a room dropped us (e.g. its service restarted) and rejoin.
    this.selfPing = setInterval(() => void this.checkRooms(), 5 * 60_000);
  }

  private async checkRooms(): Promise<void> {
    const c = this.conn;
    if (!c || c.status !== 'online') return;
    for (const r of this.rooms.value) {
      if (await stillJoined(c, r.jid, r.nick)) continue;
      await joinRoom(c, r.jid, r.nick).catch(() => undefined);
    }
  }

  private offline(): void {
    this.contacts.update((l) => l.map((x) => ({ ...x, presence: undefined })));
  }

  private onStanza(c: Connection, s: XmlElement): void {
    if (s.name === 'presence') {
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
      this.presence.update(p.info);
      const jid = bare(p.info.from);
      const best = this.presence.best(jid);
      this.contacts.update((l) => l.map((x) => (x.jid === jid ? { ...x, presence: best } : x)));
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
