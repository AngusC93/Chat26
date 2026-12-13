import { Jid, jidToString, parseJid, tryParseJid } from './jid';
import { SCRAM_MECHANISMS, ScramClient, fromBase64, toBase64 } from './scram';
import { XmlElement, parseXml, x } from './xml';

export const NS = {
  client: 'jabber:client',
  framing: 'urn:ietf:params:xml:ns:xmpp-framing',
  stream: 'http://etherx.jabber.org/streams',
  sasl: 'urn:ietf:params:xml:ns:xmpp-sasl',
  sasl2: 'urn:xmpp:sasl:2',
  bind: 'urn:ietf:params:xml:ns:xmpp-bind',
  bind2: 'urn:xmpp:bind:0',
  fast: 'urn:xmpp:fast:0',
  sm: 'urn:xmpp:sm:3',
  carbons: 'urn:xmpp:carbons:2',
  stanzas: 'urn:ietf:params:xml:ns:xmpp-stanzas',
  relay: 'urn:xmppd:relay:0',
  csi: 'urn:xmpp:csi:0',
  disco: 'http://jabber.org/protocol/disco#info',
  caps: 'http://jabber.org/protocol/caps',
} as const;

const FAST_MECH = 'HT-SHA-256-NONE';
const enc = new TextEncoder();

/** How to prove who we are. At least one of these is needed. */
export interface Credentials {
  password?: string;
  /** An OAuth/OIDC token for OAUTHBEARER (RFC 7628). */
  oauthToken?: string;
  /** A FAST token from an earlier login (XEP-0484). */
  fast?: FastToken;
}

export interface FastToken {
  token: string;
  mechanism: string;
  expiry?: string;
  /** Incremented on each use, for the server's replay protection. */
  count: number;
}

/** Stream management state that survives a dropped connection. */
export interface SmState {
  /**
   * The session id for resumption; empty when the server offers
   * acknowledgements only (no resumption, e.g. Isode M-Link).
   */
  id: string;
  /** Stanzas received (the h we report). */
  inbound: number;
  /** Our stanzas the server has acknowledged (its last h). */
  acked?: number;
  /** The session's full JID, needed to resume without SASL2. */
  jid?: string;
}

export interface ConnectionOptions {
  /** wss://…/xmpp-websocket, or wss://…/xmpp-relay with relayTicket. */
  url: string;
  domain: string;
  username: string;
  credentials: Credentials;
  /** A stable per-device id (UUID) for SASL2 and FAST. */
  agentId: string;
  software?: string;
  /**
   * Bind2 tag: the client's name, used for the resource. Without Bind2 the
   * resource is the tag plus a random suffix, so two sessions never collide.
   */
  tag?: string;
  relayTicket?: string;
  /**
   * Sign in with credentials.fast only to revoke that token (XEP-0484
   * invalidate): the server deletes it and the connection is closed at once.
   */
  invalidateFast?: boolean;
  /**
   * Resume this session instead of binding a new one. If the server cannot,
   * a new session is bound and the pending messages are sent again.
   */
  resume?: SmState;
  /**
   * With resume: stanzas the old connection had not had acknowledged.
   * Without resume: messages among them are sent again on the new session.
   */
  resumePending?: XmlElement[];
  /** With resume: the old connection's last acknowledged count (default resume.acked). */
  resumeAcked?: number;
  timeoutMs?: number;
  /** Extra disco#info features, e.g. 'urn:xmppd:chat:settings:0+notify'. */
  discoFeatures?: string[];
  /** For tests in old runtimes; defaults to globalThis.WebSocket. */
  WebSocket?: typeof WebSocket;
}

/** Answers an inbound IQ request: the result payload, or nothing. */
export type IqHandler = (iq: XmlElement) => XmlElement | undefined | void;

/** Thrown by an IqHandler to refuse with this stanza error condition. */
export class IqRefusal extends Error {
  constructor(readonly condition: string) {
    super(condition);
  }
}

export type Status = 'connecting' | 'online' | 'closed';

type Handler<T> = (v: T) => void;

/** One authenticated, bound XMPP session over WebSocket (RFC 7395). */
export class Connection {
  jid?: Jid;
  status: Status = 'connecting';
  /** True when the last connect resumed a session (nothing was lost). */
  resumed = false;
  sm?: SmState;
  /** The server's stream features after authentication. */
  features?: XmlElement;
  /** The mechanism that signed us in. */
  mechanism = '';

  private ws?: WebSocket;
  private waiting: {
    pred: (e: XmlElement) => boolean;
    resolve: (e: XmlElement) => void;
    reject: (e: Error) => void;
  }[] = [];
  private iqs = new Map<
    string,
    {
      resolve: (e: XmlElement) => void;
      reject: (e: Error) => void;
      timer: ReturnType<typeof setTimeout>;
      /** The request's `to`, which the reply must come from. */
      to?: string;
    }
  >();
  private handlers = {
    stanza: [] as Handler<XmlElement>[],
    fast: [] as Handler<FastToken>[],
    status: [] as Handler<Status>[],
  };
  private unacked: XmlElement[] = [];
  private outbound = 0; // stanzas sent since SM was enabled
  private acked = 0;
  private closeReason?: Error;
  private csiOffered = false;
  /** Whether the server offered client state indication (XEP-0352). */
  get csi(): boolean {
    return this.csiOffered;
  }
  /** Set when the client ended the session itself (no reconnect). */
  userClosed = false;
  private active = true;
  private resumedH?: number;
  /** Resumption was asked for and refused; the server's h, if it said. */
  private resumeFailed?: { h?: number };
  private bound = false;

  constructor(private readonly o: ConnectionOptions) {}

  /** Adds a listener; the returned function removes it. */
  on(ev: 'stanza', h: Handler<XmlElement>): () => void;
  on(ev: 'fast', h: Handler<FastToken>): () => void;
  on(ev: 'status', h: Handler<Status>): () => void;
  on(ev: keyof Connection['handlers'], h: Handler<never>): () => void {
    const list = this.handlers[ev] as Handler<never>[];
    list.push(h);
    return () => {
      const i = list.indexOf(h);
      if (i >= 0) list.splice(i, 1);
    };
  }

  private emit<K extends keyof Connection['handlers']>(
    ev: K,
    v: Parameters<Connection['handlers'][K][number]>[0],
  ): void {
    for (const h of this.handlers[ev] as Handler<typeof v>[]) h(v);
  }

  private get timeout(): number {
    return this.o.timeoutMs ?? 15000;
  }

  /** Connects, authenticates and binds (or resumes). */
  async connect(): Promise<void> {
    const WS = this.o.WebSocket ?? globalThis.WebSocket;
    const ws = new WS(this.o.url, 'xmpp');
    this.ws = ws;
    await new Promise<void>((resolve, reject) => {
      // A host that drops packets would otherwise hang until the OS gives up.
      const t = setTimeout(() => {
        ws.onopen = ws.onerror = null;
        ws.close();
        reject(new Error(`cannot connect to ${this.o.url}: timed out`));
      }, this.timeout);
      ws.onopen = () => {
        clearTimeout(t);
        resolve();
      };
      ws.onerror = () => {
        clearTimeout(t);
        reject(new Error(`cannot connect to ${this.o.url}`));
      };
    });
    ws.onmessage = (ev) => this.receive(String(ev.data));
    ws.onclose = () => this.closed(new Error('connection closed'));
    ws.onerror = null;

    if (this.o.relayTicket) {
      ws.send(x('relay', NS.relay, { ticket: this.o.relayTicket }).toString());
      const r = await this.next((e) => e.ns === NS.relay);
      if (r.name !== 'ready') throw new Error(`relay refused: ${r.text()}`);
    }
    let features = await this.open();
    const cb = features.child('sasl-channel-binding', 'urn:xmpp:sasl-cb:0');
    this.channelBindings = cb ? cb.elements().map((e) => e.attr('type') ?? '') : undefined;
    // As a stream feature, or among Bind2's inline features (SASL2).
    this.csiOffered = features.toString().includes(NS.csi);
    const sasl2 = features.child('authentication', NS.sasl2);
    if (sasl2) {
      await this.sasl2(sasl2);
      // SASL2 without Bind2: bind as RFC 6120 has it, with no stream restart.
      if (!this.bound) {
        const inline = sasl2.child('inline', NS.sasl2);
        await this.bindSession(!!inline?.child('sm', NS.sm));
      }
    } else {
      features = await this.legacy(features);
      this.csiOffered ||= !!features.child('csi', NS.csi);
    }
    this.features = features;
    this.setStatus('online');
    if (this.resumedH !== undefined) this.replay(this.resumedH);
    else if (this.resumeFailed || (!this.o.resume && this.o.resumePending))
      this.resendAfterFailedResume(this.resumeFailed?.h);
  }

  private async open(): Promise<XmlElement> {
    // from: the account, once the stream is encrypted (RFC 6120 §4.7.1).
    // Some servers offer FAST only when they know whose tokens to look up.
    this.ws!.send(
      x('open', NS.framing, {
        to: this.o.domain,
        from: `${this.o.username}@${this.o.domain}`,
        version: '1.0',
      }).toString(),
    );
    const open = await this.next((e) => e.ns === NS.framing);
    if (open.name !== 'open') {
      // A redirect (RFC 7395 §3.6.1) is not followed: the client only
      // connects to the address it was configured with.
      const to = open.attr('see-other-uri');
      throw new Error(
        to ? `the server asks to connect to ${to} instead` : 'server closed the stream',
      );
    }
    return this.next((e) => e.name === 'features' && e.ns === NS.stream);
  }

  // --- SASL2 (XEP-0388) + Bind2 (XEP-0386) + FAST (XEP-0484) ---

  private async sasl2(auth: XmlElement): Promise<void> {
    const offered = auth
      .elements()
      .filter((e) => e.name === 'mechanism')
      .map((e) => e.text());
    const fastOffered = (
      auth.child('inline', NS.sasl2)?.child('fast', NS.fast)?.elements() ?? []
    ).map((e) => e.text());
    const { mech, initial, scram } = await this.pickMechanism(offered, fastOffered);
    this.mechanism = mech;
    const inline = auth.child('inline', NS.sasl2);
    const bind2 = inline?.child('bind', NS.bind2);
    const smInline = !!inline?.child('sm', NS.sm);
    const bind2Features = (bind2?.child('inline', NS.bind2)?.elements() ?? []).map((f) =>
      f.attr('var'),
    );
    // Some servers list no inline features yet act on them: then ask anyway.
    const bind2Offers = (ns: string) => !bind2Features.length || bind2Features.includes(ns);
    const c = this.o.credentials;
    const usingFast = mech === c.fast?.mechanism;
    if (this.o.invalidateFast && !usingFast) throw new Error('the server does not offer FAST');
    const el = x(
      'authenticate',
      NS.sasl2,
      { mechanism: mech },
      x('initial-response', NS.sasl2, {}, toBase64(initial)),
      x(
        'user-agent',
        NS.sasl2,
        { id: this.o.agentId },
        x('software', NS.sasl2, {}, this.o.software ?? 'Chat26 web client'),
      ),
      usingFast &&
        x('fast', NS.fast, {
          count: c.fast!.count,
          invalidate: this.o.invalidateFast ? 'true' : undefined,
        }),
      !usingFast &&
        !this.o.invalidateFast &&
        fastOffered.includes(FAST_MECH) &&
        x('request-token', NS.fast, { mechanism: FAST_MECH }),
      // Resume, and bind too: if resumption fails, the server binds a new
      // session instead (XEP-0198 §SASL2 integration).
      this.o.resume?.id &&
        smInline &&
        x('resume', NS.sm, { previd: this.o.resume.id, h: this.o.resume.inbound }),
      bind2 &&
        x(
          'bind',
          NS.bind2,
          {},
          x('tag', NS.bind2, {}, this.o.tag ?? 'web'),
          bind2Offers(NS.sm) && x('enable', NS.sm, { resume: 'true' }),
          bind2Offers(NS.carbons) && x('enable', NS.carbons),
        ),
    );
    if (usingFast) c.fast!.count++;
    this.ws!.send(el.toString());
    for (;;) {
      const r = await this.next((e) => e.ns === NS.sasl2);
      if (r.name === 'challenge') {
        if (!scram) throw new Error('unexpected SASL challenge');
        const reply = await scram.answer(decode(r.text()));
        this.ws!.send(x('response', NS.sasl2, {}, toBase64(enc.encode(reply))).toString());
        continue;
      }
      if (r.name === 'failure') throw saslError(r);
      if (r.name !== 'success') throw new Error(`unexpected <${r.name}/>`);
      const extra = r.child('additional-data', NS.sasl2);
      if (scram) scram.verify(decode(extra?.text() ?? ''));
      this.jid = parseJid(r.child('authorization-identifier', NS.sasl2)!.text());
      const tok = r.child('token', NS.fast);
      if (tok)
        this.emit('fast', {
          token: tok.attr('token')!,
          expiry: tok.attr('expiry'),
          mechanism: FAST_MECH,
          count: 0,
        });
      const resumed = r.child('resumed', NS.sm);
      if (resumed && this.o.resume) {
        this.resumeFrom(Number(resumed.attr('h')));
        this.bound = true;
        return;
      }
      if (this.o.resume) this.resumeFailed = { h: optNumber(r.child('failed', NS.sm)?.attr('h')) };
      const bound = r.child('bound', NS.bind2);
      if (bound) {
        this.bound = true;
        const enabled = bound.child('enabled', NS.sm);
        if (enabled) this.sm = smState(enabled, this.address);
      }
      return;
    }
  }

  /** XEP-0440 channel-binding types in the stream features, if advertised. */
  private channelBindings?: string[];

  private async pickMechanism(offered: string[], fastOffered: string[]) {
    const c = this.o.credentials;
    const user = this.o.username;
    if (c.fast && fastOffered.includes(c.fast.mechanism)) {
      const key = await crypto.subtle.importKey(
        'raw',
        enc.encode(c.fast.token),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign'],
      );
      const proof = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('Initiator')));
      return { mech: c.fast.mechanism, initial: concat(enc.encode(user + '\0'), proof) };
    }
    if (c.oauthToken && offered.includes('OAUTHBEARER')) {
      return {
        mech: 'OAUTHBEARER',
        initial: enc.encode(`n,,\x01auth=Bearer ${c.oauthToken}\x01\x01`),
      };
    }
    if (c.password !== undefined) {
      for (const [m, hash] of Object.entries(SCRAM_MECHANISMS)) {
        if (offered.includes(m)) {
          const scram = new ScramClient(hash, user, c.password, undefined, {
            mechanisms: offered,
            channelBindings: this.channelBindings,
          });
          return { mech: m, initial: enc.encode(scram.start()), scram };
        }
      }
      if (offered.includes('PLAIN'))
        return { mech: 'PLAIN', initial: enc.encode(`\0${user}\0${c.password}`) };
    }
    throw new Error(`no usable sign-in mechanism (server offers ${offered.join(', ') || 'none'})`);
  }

  // --- legacy SASL (RFC 6120) + resource binding ---

  private async legacy(features: XmlElement): Promise<XmlElement> {
    const offered = (features.child('mechanisms', NS.sasl)?.elements() ?? []).map((e) => e.text());
    const { mech, initial, scram } = await this.pickMechanism(offered, []);
    this.mechanism = mech;
    this.ws!.send(x('auth', NS.sasl, { mechanism: mech }, toBase64(initial) || '=').toString());
    for (;;) {
      const r = await this.next((e) => e.ns === NS.sasl);
      if (r.name === 'challenge') {
        if (!scram) throw new Error('unexpected SASL challenge');
        const reply = await scram.answer(decode(r.text()));
        this.ws!.send(x('response', NS.sasl, {}, toBase64(enc.encode(reply))).toString());
        continue;
      }
      if (r.name === 'failure') throw saslError(r);
      if (scram) scram.verify(decode(r.text()));
      break;
    }
    const after = await this.open();
    const sm = !!after.child('sm', NS.sm);
    // Stream resumption (XEP-0198 §5) instead of binding, when we can.
    if (sm && this.o.resume?.id && this.o.resume.jid) {
      this.ws!.send(
        x('resume', NS.sm, { previd: this.o.resume.id, h: this.o.resume.inbound }).toString(),
      );
      const r = await this.next(
        (e) => e.ns === NS.sm && (e.name === 'resumed' || e.name === 'failed'),
      );
      if (r.name === 'resumed') {
        this.jid = parseJid(this.o.resume.jid);
        this.resumeFrom(Number(r.attr('h')));
        return after;
      }
      this.resumeFailed = { h: optNumber(r.attr('h')) };
    } else if (this.o.resume) {
      this.resumeFailed = {};
    }
    await this.bindSession(sm);
    return after;
  }

  /**
   * Binds a resource (RFC 6120 §7), enables carbons, then stream management.
   * Carbons go first so that SM counts start from the same point on both
   * sides. The resource gets a random suffix: a fixed one would make two
   * sessions of the account replace each other over and over.
   */
  private async bindSession(sm: boolean): Promise<void> {
    const resource = `${this.o.tag ?? 'web'}-${randomSuffix()}`;
    const bound = await this.iq(
      x(
        'iq',
        NS.client,
        { type: 'set' },
        x('bind', NS.bind, {}, x('resource', NS.bind, {}, resource)),
      ),
    );
    this.jid = parseJid(bound.child('bind', NS.bind)!.child('jid', NS.bind)!.text());
    this.bound = true;
    await this.iq(x('iq', NS.client, { type: 'set' }, x('enable', NS.carbons))).catch(
      () => undefined,
    );
    if (sm) {
      this.ws!.send(x('enable', NS.sm, { resume: 'true' }).toString());
      const en = await this.next(
        (e) => e.ns === NS.sm && (e.name === 'enabled' || e.name === 'failed'),
      );
      if (en.name === 'enabled') this.sm = smState(en, this.address);
    }
  }

  /** The server resumed the session and has our stanzas up to h. */
  private resumeFrom(h: number): void {
    this.resumed = true;
    this.sm = this.o.resume;
    this.resumedH = h;
  }

  // --- sending and receiving ---

  /** Sends a stanza. With stream management it is kept until acknowledged. */
  send(stanza: XmlElement): void {
    if (this.status !== 'online' && stanza.name !== 'iq') throw new Error('not connected');
    this.ws!.send(stanza.toString());
    if (this.sm) {
      this.unacked.push(stanza);
      this.outbound++;
      this.ws!.send(x('r', NS.sm).toString());
    }
  }

  /** Sends an iq and waits for its result; an error reply rejects. */
  iq(stanza: XmlElement): Promise<XmlElement> {
    // Unguessable, so another entity can't answer in the addressee's place.
    const id = stanza.attrs['id'] ?? crypto.randomUUID();
    stanza.attrs['id'] = id;
    const to = stanza.attrs['to'];
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.iqs.delete(id);
        reject(new Error(`iq ${id} timed out`));
      }, this.timeout);
      if (!this.socketOpen()) {
        // Browsers drop sends on a closed socket without throwing: fail now.
        clearTimeout(timer);
        reject(new Error('not connected'));
        return;
      }
      this.iqs.set(id, { resolve, reject, timer, to });
      if (this.status === 'online' && this.sm) this.send(stanza);
      else this.ws!.send(stanza.toString());
    });
  }

  /** Ends the session (it cannot be resumed). */
  close(): void {
    this.userClosed = true;
    const sm = this.sm;
    this.sm = undefined;
    try {
      if (this.socketOpen()) {
        // Acknowledge what we got first: some servers (M-Link) bounce
        // unacknowledged stanzas back to their senders when a stream ends.
        if (sm) this.ws!.send(x('a', NS.sm, { h: sm.inbound }).toString());
        this.ws!.send(x('close', NS.framing).toString());
      }
      this.ws?.close();
    } catch {
      /* already closed */
    }
    this.closed(new Error('closed by the client'));
  }

  private socketOpen(): boolean {
    return this.ws?.readyState === WebSocket.OPEN;
  }

  /** Drops the connection without closing the stream, so it can be resumed (tests, network changes). */
  drop(): void {
    this.ws?.close();
  }

  /** Stanzas sent but not yet acknowledged, for replay on a new session. */
  pending(): XmlElement[] {
    return [...this.unacked];
  }

  private receive(data: string): void {
    let el: XmlElement;
    try {
      el = parseXml(data);
    } catch (e) {
      this.closed(e as Error);
      return;
    }
    // Once SM is on, every stanza counts, also before we report "online"
    // (a resumed session's resent stanzas arrive straight away).
    if (el.ns === NS.sm && this.sm && (el.name === 'r' || el.name === 'a')) {
      if (el.name === 'r') this.ws!.send(x('a', NS.sm, { h: this.sm.inbound }).toString());
      else this.ack(Number(el.attr('h')));
      return;
    }
    if (el.ns === NS.client && this.sm) this.sm.inbound++;
    if (
      el.ns === NS.client &&
      el.name === 'iq' &&
      (el.attr('type') === 'result' || el.attr('type') === 'error')
    ) {
      const w = this.iqs.get(el.attr('id') ?? '');
      // RFC 6120 §8.1.2.1: only the entity asked may answer.
      if (w && this.repliedBy(el.attr('from'), w.to)) {
        this.iqs.delete(el.attr('id')!);
        clearTimeout(w.timer);
        if (el.attr('type') === 'error') w.reject(new StanzaError(el));
        else w.resolve(el);
        return;
      }
    }
    if (el.name === 'error' && el.ns === NS.stream) {
      const cond = el.elements()[0];
      const where = cond?.name === 'see-other-host' ? ` (${cond.text()})` : '';
      this.closed(new Error(`stream error: ${cond?.name ?? 'unknown'}${where}`));
      return;
    }
    if (el.name === 'close' && el.ns === NS.framing && this.status === 'online') {
      // The server is ending the stream (RFC 7395 §3.6): close our side too.
      try {
        this.ws!.send(x('close', NS.framing).toString());
        this.ws!.close();
      } catch {
        /* already closed */
      }
      this.closed(new Error('the server closed the stream'));
      return;
    }
    const i = this.waiting.findIndex((w) => w.pred(el));
    if (i >= 0) {
      this.waiting.splice(i, 1)[0]!.resolve(el);
      return;
    }
    if (
      el.ns === NS.client &&
      el.name === 'iq' &&
      el.attr('type') === 'get' &&
      el.child('query', NS.disco)
    ) {
      this.answerDisco(el);
      return;
    }
    if (
      el.ns === NS.client &&
      el.name === 'iq' &&
      (el.attr('type') === 'get' || el.attr('type') === 'set')
    ) {
      this.answerIq(el);
      return;
    }
    if (el.ns === NS.client) this.emit('stanza', el);
  }

  private iqHandlers = new Map<string, IqHandler>([
    [`${NS.client} ping urn:xmpp:ping`, () => undefined],
  ]);

  /**
   * Answers inbound IQ get/set requests whose payload is name in ns. The
   * handler returns the result payload (or nothing) or throws a StanzaError
   * condition name via IqRefusal. Requests nobody handles are refused with
   * service-unavailable (RFC 6120 §8.4).
   */
  handleIq(name: string, ns: string, h: IqHandler): () => void {
    const k = `${NS.client} ${name} ${ns}`;
    this.iqHandlers.set(k, h);
    return () => {
      if (this.iqHandlers.get(k) === h) this.iqHandlers.delete(k);
    };
  }

  private answerIq(iq: XmlElement): void {
    const payload = iq.elements()[0];
    const h = payload && this.iqHandlers.get(`${NS.client} ${payload.name} ${payload.ns}`);
    const reply = (type: string, ...kids: (XmlElement | undefined)[]) =>
      this.sendRaw(x('iq', NS.client, { type, id: iq.attr('id'), to: iq.attr('from') }, ...kids));
    const refuse = (cond: string) =>
      reply(
        'error',
        x(
          'error',
          NS.client,
          { type: cond === 'service-unavailable' ? 'cancel' : 'modify' },
          x(cond, NS.stanzas),
        ),
      );
    if (!h) return refuse('service-unavailable');
    try {
      reply('result', h(iq) ?? undefined);
    } catch (e) {
      refuse(e instanceof IqRefusal ? e.condition : 'internal-server-error');
    }
  }

  /** Sends a stanza, counted by stream management when it is on. */
  private sendRaw(stanza: XmlElement): void {
    if (this.status === 'online' && this.sm) this.send(stanza);
    else this.ws?.send(stanza.toString());
  }

  /** Answers disco#info with this client's identity and features (XEP-0030, XEP-0115). */
  private answerDisco(iq: XmlElement): void {
    const node = iq.child('query', NS.disco)!.attr('node');
    const q = x('query', NS.disco, { node });
    q.append(
      x('identity', NS.disco, {
        category: 'client',
        type: 'web',
        name: this.o.software ?? 'Chat26 web client',
      }),
    );
    for (const f of this.discoFeatures()) q.append(x('feature', NS.disco, { var: f }));
    this.ws?.send(
      x('iq', NS.client, { type: 'result', id: iq.attr('id'), to: iq.attr('from') }, q).toString(),
    );
  }

  /** The features this client advertises; includes +notify for PEP nodes it follows. */
  discoFeatures(): string[] {
    return [...new Set([NS.disco, NS.caps, ...(this.o.discoFeatures ?? [])])].sort();
  }

  /**
   * Client state indication (XEP-0352): tell the server whether the user is
   * looking, so it can hold back presence updates. No-op when unsupported.
   */
  setActive(active: boolean): void {
    if (!this.csiOffered || active === this.active || this.status !== 'online') return;
    this.active = active;
    this.ws!.send(x(active ? 'active' : 'inactive', NS.csi).toString());
  }

  private ack(h: number): void {
    const n = h - this.acked;
    if (n > 0) this.unacked.splice(0, n);
    this.acked = h;
    if (this.sm) this.sm.acked = h;
  }

  /** How many of our stanzas the server has acknowledged on this session. */
  get ackedCount(): number {
    return this.acked;
  }

  /** After resumption: drop what the server already has, resend the rest. */
  private replay(h: number): void {
    const prev = this.o.resumePending ?? [];
    const skip = Math.max(0, h - (this.o.resumeAcked ?? this.o.resume?.acked ?? 0));
    this.acked = h;
    if (this.sm) this.sm.acked = h;
    for (const s of prev.slice(skip)) this.send(s);
  }

  /**
   * Resumption failed and this is a new session: send the old session's
   * unacknowledged messages again (only messages; old IQs and presence
   * belong to the old session). h, when the server gave it, says how many
   * it had received, so those are skipped.
   */
  private resendAfterFailedResume(h?: number): void {
    const prev = this.o.resumePending ?? [];
    const skip =
      h === undefined ? 0 : Math.max(0, h - (this.o.resumeAcked ?? this.o.resume?.acked ?? 0));
    for (const s of prev.slice(skip)) if (s.name === 'message') this.send(s);
  }

  private next(pred: (e: XmlElement) => boolean): Promise<XmlElement> {
    if (this.closeReason) return Promise.reject(this.closeReason);
    return new Promise((resolve, reject) => {
      const w = { pred, resolve, reject };
      this.waiting.push(w);
      setTimeout(() => {
        const i = this.waiting.indexOf(w);
        if (i >= 0) {
          this.waiting.splice(i, 1);
          reject(new Error('timed out waiting for the server'));
        }
      }, this.timeout);
    });
  }

  /** Whether a reply from `from` answers a request sent to `to`. */
  private repliedBy(from: string | undefined, to: string | undefined): boolean {
    const f = from ? tryParseJid(from) : undefined;
    if (from && !f) return false;
    const me = this.jid;
    if (!to) {
      // Sent to our own account: answered by it or by our server.
      if (!f) return true;
      if (!me) return !f.local && f.domain === this.o.domain.toLowerCase();
      return (
        f.domain === me.domain &&
        (!f.local || (f.local === me.local && (!f.resource || f.resource === me.resource)))
      );
    }
    const t = tryParseJid(to);
    if (!t) return false;
    if (!f) {
      // No from means our account; fine only if we asked our own bare JID.
      return !!me && t.local === me.local && t.domain === me.domain && !t.resource;
    }
    return f.local === t.local && f.domain === t.domain && f.resource === t.resource;
  }

  private closed(err: Error): void {
    if (this.status === 'closed') return;
    this.closeReason = err;
    for (const w of this.waiting.splice(0)) w.reject(err);
    for (const [, w] of this.iqs) {
      clearTimeout(w.timer);
      w.reject(err);
    }
    this.iqs.clear();
    this.setStatus('closed');
  }

  private setStatus(s: Status): void {
    this.status = s;
    this.emit('status', s);
  }

  /** The account's full JID as a string. */
  get address(): string {
    return this.jid ? jidToString(this.jid) : '';
  }
}

/** An error reply to an iq. */
export class StanzaError extends Error {
  readonly condition: string;
  constructor(readonly stanza: XmlElement) {
    const err = stanza.child('error', NS.client);
    const cond =
      err?.elements().find((e) => e.ns === NS.stanzas && e.name !== 'text')?.name ??
      'undefined-condition';
    const text = err?.child('text', NS.stanzas)?.text();
    super(text ? `${cond}: ${text}` : cond);
    this.condition = cond;
  }
}

/** A SASL failure. */
export class AuthError extends Error {
  constructor(
    readonly condition: string,
    text: string,
  ) {
    super(text ? `${condition}: ${text}` : condition);
  }
}

function saslError(f: XmlElement): AuthError {
  const cond = f.elements().find((e) => e.name !== 'text')?.name ?? 'not-authorized';
  return new AuthError(
    cond,
    f
      .elements()
      .find((e) => e.name === 'text')
      ?.text() ?? '',
  );
}

function optNumber(v: string | undefined): number | undefined {
  return v === undefined || v === '' || !Number.isFinite(Number(v)) ? undefined : Number(v);
}

/**
 * Stream management state from <enabled/>. Without an id (or resume="true")
 * the server acknowledges stanzas but cannot resume the session: we still
 * count, answer <r/> and keep unacknowledged messages to send again on the
 * next session.
 */
function smState(enabled: XmlElement, jid: string): SmState {
  const resumable = !!enabled.attr('id') && ['true', '1'].includes(enabled.attr('resume') ?? '');
  return { id: resumable ? enabled.attr('id')! : '', inbound: 0, acked: 0, jid };
}

function randomSuffix(): string {
  const b = crypto.getRandomValues(new Uint8Array(6));
  return Array.from(b, (n) => n.toString(36).padStart(2, '0'))
    .join('')
    .slice(0, 8);
}

function decode(b64: string): string {
  return new TextDecoder().decode(fromBase64(b64));
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}
