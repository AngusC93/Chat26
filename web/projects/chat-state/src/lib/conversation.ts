import {
  ChatMessage,
  EncryptedElement,
  encryptedMessage,
  chatMessage,
  chatStateMessage,
  Connection,
  fileMessage,
  FileTransfers,
  Transfer,
  UploadService,
  uploadFile,
  parseMessage,
  queryArchive,
  LabelCatalogue,
  labelElement,
  SecurityLabel,
  StanzaError,
} from '@xmppd/xmpp';
import { aesgcmLink, encryptFile } from '@xmppd/omemo';
import { State } from './store';

export type Delivery = 'sending' | 'sent' | 'delivered' | 'failed';

/** A message as the UI shows it. */
export interface Entry {
  /** Stable key for rendering. */
  key: string;
  from: string;
  outgoing: boolean;
  body: string;
  me: boolean;
  time: Date;
  id?: string;
  stanzaId?: string;
  /** Outgoing only. */
  delivery?: Delivery;
  edited: boolean;
  /** An attached file's URL. */
  file?: string;
  /** For a file being uploaded: its name. */
  uploading?: string;
  /** The room's stable id for the sender (XEP-0421). */
  occupantId?: string;
  /** A file sent straight between clients (Jingle). */
  transfer?: Transfer;
  /** OMEMO: how the sender's key is trusted, or 'failed' if it could not be decrypted. */
  encryption?: ChatMessage['encryption'];
  /** Its protective marking (XEP-0258). */
  label?: SecurityLabel;
  /** Why the server refused it (outgoing, delivery 'failed'). */
  error?: string;
}

/** What a conversation needs for end-to-end encryption (OMEMO). */
export interface ConversationCrypto {
  /** Encrypts a body for the conversation's recipients. */
  encrypt(conv: Conversation, body: string): Promise<EncryptedElement>;
  /** Decrypts m in place (body and encryption), for live or archived messages. */
  decrypt(conv: Conversation, m: ChatMessage, archived: boolean): Promise<void>;
  /** Remembers what we sent, so our own archived copy can be shown. */
  sent(conv: Conversation, id: string, body: string): void;
}

let keys = 0;

/**
 * One conversation (a contact or a room) on one account: its messages,
 * de-duplicated across live delivery, carbons and the archive, plus typing
 * state, unread count and history paging.
 */
export class Conversation {
  readonly messages = new State<Entry[]>([]);
  /** The other side is typing. */
  readonly typing = new State(false);
  readonly unread = new State(0);
  /** All history is loaded. */
  readonly complete = new State(false);
  readonly loading = new State(false);
  /** Our nickname, for rooms. */
  nick?: string;
  /** Messages we send are OMEMO-encrypted. */
  readonly encrypt = new State(false);
  /** Why the last encrypted send failed (cleared on the next send). */
  readonly encryptError = new State<unknown>(undefined);
  crypto?: ConversationCrypto;
  /** The marking chosen for the next message; undefined means the default. */
  readonly label = new State<string | undefined>(undefined);
  /** The markings this account may use. */
  catalogue: () => LabelCatalogue = () => ({ labels: [] });
  /** Pending while the default for encrypt is being worked out: sends wait for it. */
  private undecided?: Promise<void>;
  private oldest?: string;
  private composing = false;

  /** The marking the next message will carry, or undefined without labels. */
  selectedLabel(): SecurityLabel | undefined {
    const cat = this.catalogue();
    const id = this.label.value ?? cat.defaultId;
    return cat.labels.find((l) => l.id === id);
  }

  /** Marks a sent message as refused by the server. */
  refused(id: string, text: string): void {
    this.patch((e) => e.outgoing && e.id === id, { delivery: 'failed', error: text });
  }

  constructor(
    readonly peer: string,
    readonly kind: 'chat' | 'room',
    private readonly conn: () => Connection | undefined,
  ) {}

  /** Adds a live or archived message; returns false if it was a duplicate or not shown. */
  receive(m: ChatMessage, opts: { archived?: boolean } = {}): boolean {
    if (m.receiptFor) {
      this.patch((e) => e.outgoing && e.id === m.receiptFor, { delivery: 'delivered' });
    }
    if (m.chatState && !m.outgoing && !opts.archived) {
      this.typing.set(m.chatState === 'composing');
    }
    if (m.body === undefined) return false;
    if (!m.outgoing && !opts.archived) this.typing.set(false);
    if (m.replaces) {
      // Only the original sender may correct a message (XEP-0308 §4).
      const done = this.patch((e) => e.id === m.replaces && e.from === m.from, {
        body: m.me ? m.body.slice(4) : m.body,
        me: m.me,
        edited: true,
        encryption: m.encryption,
        label: m.label,
      });
      if (done) return false;
    }
    const list = this.messages.value;
    if (
      list.some(
        (e) =>
          (m.stanzaId && e.stanzaId === m.stanzaId) || (m.id && e.id === m.id && e.from === m.from),
      )
    ) {
      // Our own echo (a room reflects what we sent): it carries the archive id.
      if (m.stanzaId)
        this.patch((e) => e.id === m.id && e.from === m.from && !e.stanzaId, {
          stanzaId: m.stanzaId,
          delivery: 'sent',
          label: m.label,
        });
      return false;
    }
    const e: Entry = {
      key: `m${++keys}`,
      from: m.from,
      outgoing: m.outgoing,
      body: m.me ? m.body.slice(4) : m.body,
      me: m.me,
      time: m.time,
      id: m.id,
      stanzaId: m.stanzaId,
      delivery: m.outgoing ? 'sent' : undefined,
      edited: !!m.replaces,
      file: m.file,
      occupantId: m.occupantId,
      encryption: m.encryption,
      label: m.label,
    };
    this.messages.set([...list, e]);
    if (!m.outgoing && !opts.archived) this.unread.update((n) => n + 1);
    return true;
  }

  /** Sends a message, showing it at once (optimistic rendering). */
  send(body: string): void {
    const c = this.conn();
    const id = crypto.randomUUID();
    const me = body.startsWith('/me ');
    const e: Entry = {
      key: `m${++keys}`,
      from: this.kind === 'room' ? `${this.peer}/${this.nick ?? ''}` : this.ownAddress(),
      outgoing: true,
      body: me ? body.slice(4) : body,
      me,
      time: new Date(),
      id,
      delivery: c?.status === 'online' ? 'sent' : 'sending',
      edited: false,
      label: this.selectedLabel(),
    };
    const waiting = this.undecided;
    const secure = !waiting && this.encrypt.value && !!this.crypto;
    if (secure || waiting) e.delivery = 'sending';
    if (secure) e.encryption = 'verified';
    this.messages.update((l) => [...l, e]);
    this.composing = false;
    if (!c) {
      this.patch((x) => x.key === e.key, { delivery: 'failed' });
      return;
    }
    // Never send in the clear just because the encryption default isn't known yet.
    if (waiting) void waiting.then(() => this.dispatch(c, e.key, body, id, e.label));
    else this.dispatch(c, e.key, body, id, e.label);
  }

  /**
   * Holds sends until decided settles, so the first message of a new
   * conversation is encrypted when the contact has OMEMO devices.
   */
  decideEncryption(decided: Promise<void>): void {
    const p: Promise<void> = decided
      .catch(() => undefined)
      .finally(() => {
        if (this.undecided === p) this.undecided = undefined;
      });
    this.undecided = p;
  }

  private dispatch(
    c: Connection,
    key: string,
    body: string,
    id: string,
    label?: SecurityLabel,
  ): void {
    const type = this.kind === 'room' ? 'groupchat' : 'chat';
    if (this.encrypt.value && this.crypto) {
      this.patch((x) => x.key === key, { encryption: 'verified', delivery: 'sending' });
      void this.sendEncrypted(c, body, { id, type }, key);
      return;
    }
    if (c.status === 'online')
      this.patch((x) => x.key === key && x.delivery === 'sending', { delivery: 'sent' });
    // Stream management queues it while reconnecting and replays it on resume.
    c.send(chatMessage(this.peer, body, { id, type, label }));
  }

  private async sendEncrypted(
    c: Connection,
    body: string,
    opts: { id: string; type: 'chat' | 'groupchat'; replaces?: string },
    key?: string,
  ): Promise<boolean> {
    this.encryptError.set(undefined);
    try {
      const el = await this.crypto!.encrypt(this, body);
      this.crypto!.sent(this, opts.id, body);
      c.send(encryptedMessage(this.peer, el, opts));
      if (key) this.patch((x) => x.key === key, { delivery: 'sent' });
      return true;
    } catch (err) {
      if (key) this.patch((x) => x.key === key, { delivery: 'failed' });
      this.encryptError.set(err);
      return false;
    }
  }

  /** Uploads a file (XEP-0363) and shares its link, showing progress at once. */
  async sendFile(file: Blob & { name?: string }, service: UploadService): Promise<void> {
    const c = this.conn();
    const e: Entry = {
      key: `m${++keys}`,
      from: this.kind === 'room' ? `${this.peer}/${this.nick ?? ''}` : this.ownAddress(),
      outgoing: true,
      body: file.name ?? 'file',
      me: false,
      time: new Date(),
      delivery: 'sending',
      edited: false,
      uploading: file.name ?? 'file',
    };
    this.messages.update((l) => [...l, e]);
    if (!c) {
      this.patch((x) => x.key === e.key, { delivery: 'failed', uploading: undefined });
      return;
    }
    // The file is marked like the message that shares it.
    const sl = this.selectedLabel();
    const mark = sl ? labelElement(sl) : undefined;
    this.patch((x) => x.key === e.key, { label: sl });
    await this.undecided;
    if (this.encrypt.value && this.crypto) {
      // Encrypted conversations share files encrypted: the server stores ciphertext only.
      try {
        const { ciphertext, fragment } = await encryptFile(
          new Uint8Array(await file.arrayBuffer()),
        );
        const sealed = Object.assign(
          new Blob([ciphertext as BlobPart], { type: 'application/octet-stream' }),
          {
            name: file.name ?? 'file',
          },
        );
        const link = aesgcmLink(await uploadFile(c, service, sealed, fetch, mark), fragment);
        const id = crypto.randomUUID();
        this.patch((x) => x.key === e.key, {
          body: link,
          file: link,
          id,
          uploading: undefined,
          encryption: 'verified',
        });
        const ok = await this.sendEncrypted(
          c,
          link,
          { id, type: this.kind === 'room' ? 'groupchat' : 'chat' },
          e.key,
        );
        if (!ok) throw this.encryptError.value;
      } catch (err) {
        this.patch((x) => x.key === e.key, { delivery: 'failed', uploading: undefined });
        throw err;
      }
      return;
    }
    try {
      const url = await uploadFile(c, service, file, fetch, mark);
      const msg = fileMessage(this.peer, url, this.kind === 'room' ? 'groupchat' : 'chat', mark);
      this.patch((x) => x.key === e.key, {
        body: url,
        file: url,
        id: msg.attr('id'),
        uploading: undefined,
        delivery: 'sent',
      });
      c.send(msg);
    } catch (err) {
      this.patch((x) => x.key === e.key, { delivery: 'failed', uploading: undefined });
      throw err;
    }
  }

  /** Shows a direct transfer (either way) in the conversation and follows its progress. */
  addTransfer(t: Transfer): Entry {
    const e: Entry = {
      key: `m${++keys}`,
      from: t.incoming ? this.peer : this.ownAddress(),
      outgoing: !t.incoming,
      body: t.file.name,
      me: false,
      time: new Date(),
      edited: false,
      transfer: t,
    };
    this.messages.update((l) => [...l, e]);
    if (t.incoming) this.unread.update((n) => n + 1);
    // New array on each change, so views re-render the entry.
    t.onChange(() => this.messages.update((l) => [...l]));
    return e;
  }

  /** Sends a file straight to the peer's client (Jingle), when it is online and able. */
  async sendDirect(
    file: Blob & { name?: string },
    transfers: FileTransfers,
    to: string,
  ): Promise<Transfer> {
    const t = await transfers.send(to, file);
    this.addTransfer(t);
    return t;
  }

  /** Corrects our last message (XEP-0308). */
  correct(entry: Entry, body: string): void {
    const c = this.conn();
    if (!c || !entry.outgoing || !entry.id) return;
    if (entry.encryption && this.crypto) {
      const type = this.kind === 'room' ? 'groupchat' : 'chat';
      void this.sendEncrypted(c, body, { id: crypto.randomUUID(), type, replaces: entry.id });
      const me = body.startsWith('/me ');
      this.patch((e) => e.key === entry.key, { body: me ? body.slice(4) : body, me, edited: true });
      return;
    }
    c.send(
      chatMessage(this.peer, body, {
        replaces: entry.id,
        type: this.kind === 'room' ? 'groupchat' : 'chat',
        label: entry.label,
      }),
    );
    const me = body.startsWith('/me ');
    this.patch((e) => e.key === entry.key, { body: me ? body.slice(4) : body, me, edited: true });
  }

  /** Tells the other side we are typing or stopped (1:1 only). */
  setComposing(composing: boolean): void {
    const c = this.conn();
    if (this.kind !== 'chat' || !c || composing === this.composing) return;
    this.composing = composing;
    c.send(chatStateMessage(this.peer, composing ? 'composing' : 'paused'));
  }

  markRead(): void {
    this.unread.set(0);
  }

  /** Loads the previous page from the archive (lazy history). Never throws. */
  async loadOlder(pageSize = 30): Promise<void> {
    const c = this.conn();
    if (!c || this.complete.value || this.loading.value) return;
    this.loading.set(true);
    try {
      const page = await queryArchive(c, {
        with: this.kind === 'chat' ? this.peer : undefined,
        archive: this.kind === 'room' ? this.peer : undefined,
        before: this.oldest ?? '',
        max: pageSize,
      });
      // Replay the page in time order (so corrections find their originals),
      // then put it before what is already shown, minus duplicates.
      const page_ = new Conversation(this.peer, this.kind, () => undefined);
      for (const a of page.messages) {
        const m = parseMessage(c, a.message, { stamp: a.stamp, id: a.id });
        if (!m || m.peer !== this.peer) continue;
        if (this.kind === 'room') m.outgoing = m.from === `${this.peer}/${this.nick}`;
        if (m.encrypted) {
          if (!this.crypto) continue;
          await this.crypto.decrypt(this, m, true);
        }
        page_.receive(m, { archived: true });
      }
      const shown = this.messages.value;
      const fresh = page_.messages.value.filter(
        (e) =>
          !shown.some(
            (s) =>
              (e.stanzaId && s.stanzaId === e.stanzaId) ||
              (e.id && s.id === e.id && s.from === e.from),
          ),
      );
      this.messages.set([...fresh, ...shown]);
      this.oldest = page.first ?? this.oldest;
      if (page.complete || page.messages.length === 0) this.complete.set(true);
    } catch (e) {
      // The server (or room) keeps no archive (e.g. Openfire without its
      // Monitoring plugin): there is no history to page through, so stop
      // asking. Other failures (offline, timeout) can be retried later.
      if (e instanceof StanzaError) this.complete.set(true);
    } finally {
      this.loading.set(false);
    }
  }

  private ownAddress(): string {
    return this.conn()?.address.split('/')[0] ?? '';
  }

  private patch(match: (e: Entry) => boolean, p: Partial<Entry>): boolean {
    let hit = false;
    const next = this.messages.value.map((e) => {
      if (!match(e)) return e;
      hit = true;
      return { ...e, ...p };
    });
    if (hit) this.messages.set(next);
    return hit;
  }
}
