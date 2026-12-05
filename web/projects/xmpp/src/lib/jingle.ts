/**
 * Jingle file transfer (XEP-0166, XEP-0234) over in-band bytestreams
 * (XEP-0047, XEP-0261) between two online clients, with a SHA-256 check
 * (XEP-0300). Used for files sent straight to a contact without an upload
 * service. The server refuses these while its file-transfer switch is off.
 */
import { Connection, IqRefusal, NS, StanzaError } from './connection';
import { bare } from './jid';
import { x, XmlElement } from './xml';

export const NS_JINGLE = {
  jingle: 'urn:xmpp:jingle:1',
  ft: 'urn:xmpp:jingle:apps:file-transfer:5',
  ibbTransport: 'urn:xmpp:jingle:transports:ibb:1',
  ibb: 'http://jabber.org/protocol/ibb',
  hashes: 'urn:xmpp:hashes:2',
};

/** Disco features a client must announce to receive files this way. */
export const JINGLE_FEATURES = [
  NS_JINGLE.jingle,
  NS_JINGLE.ft,
  NS_JINGLE.ibbTransport,
  NS_JINGLE.ibb,
  NS_JINGLE.hashes,
];

const BLOCK = 4096;
/** Largest file accepted from a peer: it is held in memory. */
export const MAX_RECEIVE = 100 * 1024 * 1024;

export interface FileInfo {
  name: string;
  size: number;
  type?: string;
  /** Base64 SHA-256, when the sender gave one. */
  sha256?: string;
}

export type TransferState = 'pending' | 'active' | 'done' | 'declined' | 'failed' | 'cancelled';

/** One transfer, either way. */
export class Transfer {
  state: TransferState = 'pending';
  transferred = 0;
  error?: string;
  /** For received files once done. */
  blob?: Blob;
  private listeners: (() => void)[] = [];
  /** @internal */ chunks: Uint8Array[] = [];
  /** @internal */ ibbSid?: string;
  /** @internal */ nextSeq = 0;
  /** @internal */ accept_?: () => Promise<void>;
  /** @internal */ cancel_?: () => void;

  constructor(
    readonly sid: string,
    readonly peer: string,
    readonly incoming: boolean,
    readonly file: FileInfo,
  ) {}

  onChange(h: () => void): () => void {
    this.listeners.push(h);
    return () => (this.listeners = this.listeners.filter((x) => x !== h));
  }

  /** @internal */
  set(p: Partial<Pick<Transfer, 'state' | 'transferred' | 'error' | 'blob'>>): void {
    Object.assign(this, p);
    for (const l of this.listeners) l();
  }

  /** Receive an offered file. */
  accept(): Promise<void> {
    return this.accept_?.() ?? Promise.resolve();
  }

  /** Decline an offer, or stop a transfer either way. */
  cancel(): void {
    this.cancel_?.();
  }
}

function b64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000)
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function unb64(s: string): Uint8Array {
  const bin = atob(s.replace(/\s+/g, ''));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

async function sha256(data: Blob | Uint8Array): Promise<string> {
  const buf = data instanceof Blob ? await data.arrayBuffer() : data;
  return b64(new Uint8Array(await crypto.subtle.digest('SHA-256', buf as BufferSource)));
}

function fileElement(f: FileInfo): XmlElement {
  return x(
    'file',
    NS_JINGLE.ft,
    {},
    f.type && x('media-type', NS_JINGLE.ft, {}, f.type),
    x('name', NS_JINGLE.ft, {}, f.name),
    x('size', NS_JINGLE.ft, {}, String(f.size)),
    f.sha256 && x('hash', NS_JINGLE.hashes, { algo: 'sha-256' }, f.sha256),
  );
}

function reason(name: string): XmlElement {
  return x('reason', NS_JINGLE.jingle, {}, x(name, NS_JINGLE.jingle));
}

/**
 * Sends and receives files over Jingle on one connection. Create one per
 * connection; it answers the peer's Jingle and IBB requests.
 */
export class FileTransfers {
  private sessions = new Map<string, Transfer>();
  private offerHandlers: ((t: Transfer) => void)[] = [];
  private detach: (() => void)[];

  constructor(private readonly c: Connection) {
    this.detach = [
      c.handleIq('jingle', NS_JINGLE.jingle, (iq) => this.onJingle(iq)),
      c.handleIq('open', NS_JINGLE.ibb, (iq) => this.onIbbOpen(iq)),
      c.handleIq('data', NS_JINGLE.ibb, (iq) => this.onIbbData(iq)),
      c.handleIq('close', NS_JINGLE.ibb, (iq) => this.onIbbClose(iq)),
    ];
  }

  dispose(): void {
    for (const d of this.detach) d();
    for (const t of this.sessions.values())
      if (t.state === 'pending' || t.state === 'active')
        t.set({ state: 'failed', error: 'disconnected' });
  }

  /** Called with each file a peer offers. */
  onOffer(h: (t: Transfer) => void): () => void {
    this.offerHandlers.push(h);
    return () => (this.offerHandlers = this.offerHandlers.filter((x) => x !== h));
  }

  /**
   * Whether the server lets peer-to-peer transfers through: false while its
   * file-transfer switch is off. It opens a bytestream to our own session,
   * which the server refuses (not-allowed) when transfers are blocked and our
   * own handler otherwise rejects as unknown.
   */
  async allowed(): Promise<boolean> {
    try {
      await this.c.iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to: this.c.address },
          x('open', NS_JINGLE.ibb, {
            'block-size': BLOCK,
            sid: `probe-${crypto.randomUUID()}`,
            stanza: 'iq',
          }),
        ),
      );
      return true;
    } catch (e) {
      return !(e instanceof StanzaError && e.condition === 'not-allowed');
    }
  }

  /** Whether the full address peer can receive files this way. */
  async supports(peer: string): Promise<boolean> {
    try {
      const r = await this.c.iq(
        x(
          'iq',
          NS.client,
          { type: 'get', to: peer },
          x('query', 'http://jabber.org/protocol/disco#info'),
        ),
      );
      const f = new Set(
        r
          .child('query', 'http://jabber.org/protocol/disco#info')
          ?.elements()
          .map((e) => e.attr('var')),
      );
      return f.has(NS_JINGLE.ft) && f.has(NS_JINGLE.ibbTransport);
    } catch {
      return false;
    }
  }

  /** Offers a file to a peer's full address and sends it once accepted. */
  async send(peer: string, file: Blob & { name?: string }): Promise<Transfer> {
    const info: FileInfo = {
      name: file.name || 'file',
      size: file.size,
      type: file.type || undefined,
      sha256: await sha256(file),
    };
    const sid = crypto.randomUUID();
    const t = new Transfer(sid, peer, false, info);
    t.ibbSid = crypto.randomUUID();
    this.sessions.set(sid, t);
    t.cancel_ = () => this.terminate(t, 'cancel', 'cancelled');
    const start = async () => {
      try {
        await this.stream(t, new Uint8Array(await file.arrayBuffer()));
      } catch (e) {
        if (t.state === 'active') {
          t.set({ state: 'failed', error: (e as Error).message });
          this.terminate(t, 'failed-transport', 'failed');
        }
      }
    };
    // Accepted later by session-accept (onJingle starts the stream).
    (t as Transfer & { start?: () => void }).start = () => void start();
    try {
      await this.c.iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to: peer },
          x(
            'jingle',
            NS_JINGLE.jingle,
            { action: 'session-initiate', initiator: this.c.address, sid },
            x(
              'content',
              NS_JINGLE.jingle,
              { creator: 'initiator', name: 'file', senders: 'initiator' },
              x('description', NS_JINGLE.ft, {}, fileElement(info)),
              x('transport', NS_JINGLE.ibbTransport, { 'block-size': BLOCK, sid: t.ibbSid }),
            ),
          ),
        ),
      );
    } catch (e) {
      this.sessions.delete(sid);
      const cond = e instanceof StanzaError ? e.condition : '';
      t.set({
        state: 'failed',
        error: cond === 'not-allowed' ? 'file-transfer-disabled' : cond || (e as Error).message,
      });
    }
    return t;
  }

  private async stream(t: Transfer, bytes: Uint8Array): Promise<void> {
    t.set({ state: 'active' });
    const to = t.peer;
    await this.c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set', to },
        x('open', NS_JINGLE.ibb, { 'block-size': BLOCK, sid: t.ibbSid, stanza: 'iq' }),
      ),
    );
    let seq = 0;
    for (let off = 0; off < bytes.length; off += BLOCK) {
      if (t.state !== 'active') return;
      const chunk = bytes.subarray(off, off + BLOCK);
      await this.c.iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to },
          x('data', NS_JINGLE.ibb, { seq: seq, sid: t.ibbSid }, b64(chunk)),
        ),
      );
      seq = (seq + 1) % 65536;
      t.set({ transferred: Math.min(bytes.length, off + chunk.length) });
    }
    await this.c.iq(
      x('iq', NS.client, { type: 'set', to }, x('close', NS_JINGLE.ibb, { sid: t.ibbSid })),
    );
    // The receiver checks the hash and ends the session with success.
  }

  private terminate(t: Transfer, why: string, state: TransferState): void {
    if (
      t.state === 'done' ||
      t.state === 'failed' ||
      t.state === 'declined' ||
      t.state === 'cancelled'
    )
      return;
    this.sessions.delete(t.sid);
    t.set({ state });
    this.c
      .iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to: t.peer },
          x('jingle', NS_JINGLE.jingle, { action: 'session-terminate', sid: t.sid }, reason(why)),
        ),
      )
      .catch(() => undefined);
  }

  private onJingle(iq: XmlElement): void {
    const j = iq.child('jingle', NS_JINGLE.jingle)!;
    const from = iq.attr('from') ?? '';
    const sid = j.attr('sid') ?? '';
    const action = j.attr('action');
    const t = this.sessions.get(sid);
    if (action === 'session-initiate') {
      if (t) throw new IqRefusal('conflict');
      this.offered(from, sid, j);
      return;
    }
    // Everything else must come from the session's peer.
    if (!t || t.peer !== from) throw new IqRefusal('item-not-found');
    if (action === 'session-accept' && !t.incoming) {
      queueMicrotask(() => (t as Transfer & { start?: () => void }).start?.());
      return;
    }
    if (action === 'session-terminate') {
      this.sessions.delete(sid);
      const r = j.child('reason', NS_JINGLE.jingle)?.elements()[0]?.name;
      if (r === 'success') t.set({ state: 'done', transferred: t.file.size });
      else if (r === 'decline') t.set({ state: 'declined' });
      else if (t.state !== 'done')
        t.set({ state: r === 'cancel' ? 'cancelled' : 'failed', error: r });
      return;
    }
    if (action === 'session-info') return;
    throw new IqRefusal('feature-not-implemented');
  }

  private offered(from: string, sid: string, j: XmlElement): void {
    const content = j.child('content', NS_JINGLE.jingle);
    const f = content?.child('description', NS_JINGLE.ft)?.child('file', NS_JINGLE.ft);
    const tr = content?.child('transport', NS_JINGLE.ibbTransport);
    if (!content || !f || !tr?.attr('sid')) throw new IqRefusal('bad-request');
    const size = Number(f.child('size', NS_JINGLE.ft)?.text() ?? NaN);
    const info: FileInfo = {
      // Only the last path component: a name is never a path.
      name: (f.child('name', NS_JINGLE.ft)?.text() || 'file').split(/[\\/]/).pop()!.slice(0, 255),
      size,
      type: f.child('media-type', NS_JINGLE.ft)?.text() || undefined,
      sha256: f
        .elements()
        .find((h) => h.name === 'hash' && h.ns === NS_JINGLE.hashes && h.attr('algo') === 'sha-256')
        ?.text(),
    };
    const t = new Transfer(sid, from, true, info);
    t.ibbSid = tr.attr('sid');
    this.sessions.set(sid, t);
    const contentName = content.attr('name') ?? 'file';
    if (!Number.isFinite(size) || size < 0 || size > MAX_RECEIVE) {
      queueMicrotask(() => this.terminate(t, 'unsupported-applications', 'failed'));
      return;
    }
    t.accept_ = async () => {
      if (t.state !== 'pending') return;
      t.set({ state: 'active' });
      await this.c.iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to: from },
          x(
            'jingle',
            NS_JINGLE.jingle,
            { action: 'session-accept', responder: this.c.address, sid },
            x(
              'content',
              NS_JINGLE.jingle,
              { creator: 'initiator', name: contentName, senders: 'initiator' },
              x('description', NS_JINGLE.ft, {}, fileElement(info)),
              x('transport', NS_JINGLE.ibbTransport, { 'block-size': BLOCK, sid: t.ibbSid }),
            ),
          ),
        ),
      );
    };
    t.cancel_ = () =>
      this.terminate(
        t,
        t.state === 'pending' ? 'decline' : 'cancel',
        t.state === 'pending' ? 'declined' : 'cancelled',
      );
    queueMicrotask(() => {
      for (const h of this.offerHandlers) h(t);
    });
  }

  private byIbb(iq: XmlElement, name: string): Transfer {
    const sid = iq.child(name, NS_JINGLE.ibb)?.attr('sid');
    const from = iq.attr('from');
    for (const t of this.sessions.values())
      if (t.incoming && t.ibbSid === sid && t.peer === from && t.state === 'active') return t;
    throw new IqRefusal('item-not-found');
  }

  private onIbbOpen(iq: XmlElement): void {
    const t = this.byIbb(iq, 'open');
    if (Number(iq.child('open', NS_JINGLE.ibb)?.attr('block-size')) > 65535)
      throw new IqRefusal('resource-constraint');
    t.nextSeq = 0;
  }

  private onIbbData(iq: XmlElement): void {
    const t = this.byIbb(iq, 'data');
    const d = iq.child('data', NS_JINGLE.ibb)!;
    if (Number(d.attr('seq')) !== t.nextSeq) {
      this.terminate(t, 'failed-transport', 'failed');
      throw new IqRefusal('unexpected-request');
    }
    t.nextSeq = (t.nextSeq + 1) % 65536;
    const bytes = unb64(d.text());
    if (t.transferred + bytes.length > t.file.size) {
      this.terminate(t, 'failed-transport', 'failed');
      throw new IqRefusal('not-acceptable');
    }
    t.chunks.push(bytes);
    t.set({ transferred: t.transferred + bytes.length });
  }

  private onIbbClose(iq: XmlElement): void {
    const t = this.byIbb(iq, 'close');
    void this.finish(t);
  }

  private async finish(t: Transfer): Promise<void> {
    const blob = new Blob(t.chunks as BlobPart[], {
      type: t.file.type ?? 'application/octet-stream',
    });
    t.chunks = [];
    const ok =
      blob.size === t.file.size && (!t.file.sha256 || (await sha256(blob)) === t.file.sha256);
    if (!ok) {
      this.terminate(t, 'media-error', 'failed');
      t.set({ error: 'the file arrived damaged' });
      return;
    }
    this.sessions.delete(t.sid);
    t.set({ state: 'done', blob });
    await this.c
      .iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to: t.peer },
          x(
            'jingle',
            NS_JINGLE.jingle,
            { action: 'session-terminate', sid: t.sid },
            reason('success'),
          ),
        ),
      )
      .catch(() => undefined);
  }
}

/** The bare address a transfer belongs to, for grouping into conversations. */
export const transferPeer = (t: Transfer) => bare(t.peer);
