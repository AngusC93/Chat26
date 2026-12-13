import {
  Connection,
  ConnectionOptions,
  Credentials,
  FastToken,
  NS,
  StanzaError,
} from './connection';
import { XmlElement, parseXml, x } from './xml';
import { JINGLE_FEATURES } from './jingle';
import { OMEMO_FEATURES } from './omemo';

/**
 * Several accounts at once, on any server. The home account is the one on
 * the server that serves the client; others are added by host name or IP.
 * Each account remembers the route that worked: straight from the browser
 * over WebSocket, or through the home server's relay (urn:xmppd:relay:0).
 */

export type Route =
  | { kind: 'direct'; url: string }
  | { kind: 'relay'; host: string; port: number; directTLS: boolean };

/** What is kept (and synced) about an account. Never a password. */
export interface AccountConfig {
  /** username@domain */
  id: string;
  username: string;
  domain: string;
  /** What the user typed: a host name, host:port or IP. Empty: the domain. */
  server?: string;
  directTLS?: boolean;
  route?: Route;
}

/** Device-local storage for secrets (IndexedDB in browsers, memory in tests). */
export interface SecretStore {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string | undefined): Promise<void>;
}

export class MemoryStore implements SecretStore {
  private m = new Map<string, string>();
  async get(k: string) {
    return this.m.get(k);
  }
  async set(k: string, v: string | undefined) {
    if (v === undefined) this.m.delete(k);
    else this.m.set(k, v);
  }
}

// --- discovery ---

/** XEP-0156: the WebSocket endpoint advertised by host (JSON, then XRD). */
export async function hostMeta(host: string, fetchFn = fetch): Promise<string | undefined> {
  // A host that drops packets must not hold up sign-in.
  const signal = AbortSignal.timeout(5000);
  try {
    const r = await fetchFn(`https://${host}/.well-known/host-meta.json`, { signal });
    if (r.ok) {
      const j = (await r.json()) as { links?: { rel: string; href: string }[] };
      const l = j.links?.find(
        (l) => l.rel === 'urn:xmpp:alt-connections:websocket' && l.href.startsWith('wss://'),
      );
      if (l) return l.href;
    }
  } catch {
    /* unreachable, or not trusted */
  }
  try {
    const r = await fetchFn(`https://${host}/.well-known/host-meta`, { signal });
    if (r.ok) {
      const xrd = parseXml(await r.text());
      const l = xrd
        .elements()
        .find((e) => e.name === 'Link' && e.attr('rel') === 'urn:xmpp:alt-connections:websocket');
      if (l?.attr('href')?.startsWith('wss://')) return l.attr('href');
    }
  } catch {
    /* as above */
  }
  return undefined;
}

export interface LoginMethod {
  name: string;
  kind: 'oidc' | 'password';
  label: string;
  issuer?: string;
  client_id?: string;
  scopes?: string[];
}

/** /.well-known/xmpp-login.json, served by Chat26. */
export interface LoginInfo {
  methods: LoginMethod[];
  /** The web client's URL, when the server serves one. */
  client?: string;
  /** The XMPP domain to sign in to. */
  domain?: string;
  /** Sign the web clients out after this long without input (ISM-0428). */
  idle_lock_seconds?: number;
  /** Shown before sign-in (ISM-0408): plain text, blank lines between paragraphs. */
  banner?: string;
}

/** A sign-in banner's paragraphs. */
export function bannerParagraphs(banner?: string): string[] {
  return (banner ?? '')
    .split(/\r?\n\s*\r?\n/)
    .map((p) => p.trim())
    .filter(Boolean);
}

/** The whole discovery document of an Chat26 server, if it has one. */
export async function loginInfo(host: string, fetchFn = fetch): Promise<LoginInfo | undefined> {
  // A host, or a whole origin (the dev server's http://localhost:4200).
  const origin = host.includes('://') ? host : `https://${host}`;
  try {
    const r = await fetchFn(`${origin}/.well-known/xmpp-login.json`);
    return r.ok ? ((await r.json()) as LoginInfo) : undefined;
  } catch {
    return undefined;
  }
}

/** The sign-in methods an Chat26 server offers (/.well-known/xmpp-login.json), if any. */
export async function loginMethods(
  host: string,
  fetchFn = fetch,
): Promise<LoginMethod[] | undefined> {
  try {
    const r = await fetchFn(`https://${host}/.well-known/xmpp-login.json`);
    if (!r.ok) return undefined;
    return ((await r.json()) as { methods: LoginMethod[] }).methods;
  } catch {
    return undefined;
  }
}

/** Splits host, host:port, [v6]:port or a bare IPv6 address. */
export function splitServer(server: string): { host: string; port?: number } {
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(server);
  if (v6) return { host: v6[1]!, port: v6[2] ? Number(v6[2]) : undefined };
  if ((server.match(/:/g) ?? []).length > 1) return { host: server }; // bare IPv6
  const [host, port] = server.split(':');
  return { host: host!, port: port ? Number(port) : undefined };
}

/** The host in what the user typed as the server: a host, host:port or wss:// URL. */
export function serverHost(server: string): string {
  if (isWebSocketUrl(server)) {
    try {
      return new URL(server).hostname.replace(/^\[(.*)\]$/, '$1');
    } catch {
      return server;
    }
  }
  return splitServer(server).host;
}

export function isIP(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
}

/**
 * Where servers listen for WebSocket by default, for servers that do not
 * advertise it (XEP-0156): xmppd and Prosody, ejabberd, Openfire.
 */
const DEFAULT_WS: { port?: number; path: string }[] = [
  { path: '/xmpp-websocket' },
  { port: 5281, path: '/xmpp-websocket' },
  { port: 5443, path: '/ws' },
  { port: 7443, path: '/ws/' },
];

/** Whether the "server" field holds a WebSocket URL rather than a host. */
export function isWebSocketUrl(server?: string): boolean {
  return /^wss:\/\//i.test(server ?? '');
}

/** WebSocket URLs to try for an account, best first. */
export async function directCandidates(cfg: AccountConfig, fetchFn = fetch): Promise<string[]> {
  const out: string[] = [];
  const add = (u?: string) => u && !out.includes(u) && out.push(u);
  const bracket = (h: string) => (h.includes(':') ? `[${h}]` : h);
  // A URL typed by the user is used as it is.
  if (isWebSocketUrl(cfg.server)) add(cfg.server);
  add(await hostMeta(cfg.domain, fetchFn));
  const server = cfg.server && !isWebSocketUrl(cfg.server) ? cfg.server : undefined;
  if (server) {
    const { host, port } = splitServer(server);
    const hp = port ? `${bracket(host)}:${port}` : bracket(host);
    add(await hostMeta(hp, fetchFn));
    if (port) {
      // The user named the port: try the usual paths on it.
      for (const d of DEFAULT_WS) if (!d.port || d.port === port) add(`wss://${hp}${d.path}`);
      for (const d of DEFAULT_WS) add(`wss://${hp}${d.path}`);
      return out;
    }
  }
  // Otherwise each server's default port and path, on the host named or the domain.
  const host = server ? splitServer(server).host : cfg.domain;
  for (const d of DEFAULT_WS) {
    const hp = d.port ? `${bracket(host)}:${d.port}` : bracket(host);
    add(`wss://${hp}${d.path}`);
  }
  return out;
}

// --- the manager ---

export interface AccountState {
  config: AccountConfig;
  connection?: Connection;
  status: 'offline' | 'connecting' | 'online' | 'error';
  error?: string;
  /** Reconnect attempts since the last success. */
  attempt?: number;
}

export interface ManagerOptions {
  /** The home account's WebSocket URL (this server's /xmpp-websocket). */
  homeUrl: string;
  homeDomain: string;
  secrets: SecretStore;
  agentId: string;
  fetch?: typeof fetch;
  WebSocket?: typeof WebSocket;
  timeoutMs?: number;
  /** First reconnect delay (doubles per attempt, up to a minute). */
  reconnectBaseMs?: number;
}

export class AccountManager {
  readonly accounts = new Map<string, AccountState>();
  home?: AccountState;
  private listeners: ((a: AccountState) => void)[] = [];

  constructor(private readonly o: ManagerOptions) {}

  onChange(h: (a: AccountState) => void): void {
    this.listeners.push(h);
  }

  private changed(a: AccountState): void {
    for (const h of this.listeners) h(a);
  }

  /** Signs in the home account (first, since relayed accounts need it). */
  async signInHome(username: string, creds: Credentials): Promise<Connection> {
    const config: AccountConfig = {
      id: `${username}@${this.o.homeDomain}`,
      username,
      domain: this.o.homeDomain,
      route: { kind: 'direct', url: this.o.homeUrl },
    };
    const st: AccountState = { config, status: 'connecting' };
    this.home = st;
    this.accounts.set(config.id, st);
    await this.connect(st, creds);
    return st.connection!;
  }

  /**
   * Adds another account. It tries the routes in order, keeps the first
   * that works, and returns the account. Credentials stay on this device.
   */
  async add(cfg: Omit<AccountConfig, 'id' | 'route'>, creds: Credentials): Promise<AccountState> {
    const config: AccountConfig = { ...cfg, id: `${cfg.username}@${cfg.domain}` };
    const st: AccountState = { config, status: 'connecting' };
    this.accounts.set(config.id, st);
    const errors: string[] = [];
    for (const url of await directCandidates(config, this.o.fetch ?? fetch)) {
      config.route = { kind: 'direct', url };
      try {
        await this.connect(st, creds);
        return st;
      } catch (e) {
        errors.push(`${url}: ${(e as Error).message}`);
        if (isAuthFailure(e)) break; // the route worked; the credentials did not
      }
    }
    if (!errors.some((e) => /not-authorized/.test(e)) && (await this.relayAvailable())) {
      const { host, port } = splitServer(
        cfg.server && !isWebSocketUrl(cfg.server) ? cfg.server : cfg.domain,
      );
      config.route = {
        kind: 'relay',
        host,
        port: port ?? (cfg.directTLS ? 5223 : 5222),
        directTLS: !!cfg.directTLS,
      };
      try {
        await this.connect(st, creds);
        return st;
      } catch (e) {
        errors.push(`relay: ${(e as Error).message}`);
      }
    }
    config.route = undefined;
    st.status = 'error';
    st.error = errors.join('; ') || 'no route to the server';
    this.changed(st);
    throw new Error(st.error);
  }

  /**
   * Brings back an account known from synced settings or an earlier visit.
   * It connects from this device's stored secrets; without any, it stays
   * offline with error 'needs-password' until add() is called again.
   */
  async restore(cfg: AccountConfig): Promise<AccountState> {
    const st: AccountState = { config: { ...cfg }, status: 'connecting' };
    this.accounts.set(cfg.id, st);
    const has =
      (await this.o.secrets.get(`fast:${cfg.id}`)) ??
      (await this.o.secrets.get(`password:${cfg.id}`));
    if (!has || !cfg.route) {
      st.status = 'error';
      st.error = 'needs-password';
      this.changed(st);
      return st;
    }
    try {
      await this.reconnect(cfg.id);
    } catch {
      /* status and error are set */
    }
    return st;
  }

  /** Reconnects an account from stored secrets (FAST token first). */
  async reconnect(id: string): Promise<void> {
    const st = this.accounts.get(id);
    if (!st) throw new Error(`no account ${id}`);
    const fast = await this.o.secrets.get(`fast:${id}`);
    const password = await this.o.secrets.get(`password:${id}`);
    await this.connect(st, { fast: fast ? (JSON.parse(fast) as FastToken) : undefined, password });
  }

  /**
   * After an unexpected drop: resume the session (nothing lost) if the
   * server still holds it, otherwise sign in again from stored secrets.
   * Retries back off from 1 s to a minute.
   */
  private scheduleReconnect(st: AccountState, old: Connection): void {
    const attempt = (st.attempt ?? 0) + 1;
    st.attempt = attempt;
    const delay = Math.min(60_000, (this.o.reconnectBaseMs ?? 1000) * 2 ** (attempt - 1));
    setTimeout(async () => {
      if (this.accounts.get(st.config.id) !== st || st.connection !== old) return;
      const fast = await this.o.secrets.get(`fast:${st.config.id}`);
      const password = await this.o.secrets.get(`password:${st.config.id}`);
      const creds: Credentials = {
        fast: fast ? (JSON.parse(fast) as FastToken) : undefined,
        password,
      };
      // Messages the server had not acknowledged: resent unless the server
      // says (on resumption) that it has them.
      const pending = old.pending();
      try {
        await this.connect(
          st,
          creds,
          old.sm?.id
            ? { resume: old.sm, resumePending: pending, resumeAcked: old.ackedCount }
            : // Acknowledgements without resumption: a new session, and the
              // messages the server never acknowledged are sent again.
              pending.length
              ? { resumePending: pending }
              : undefined,
        );
      } catch {
        if (old.sm?.id) {
          // Resumption broke the sign-in: start a fresh session.
          old.sm = undefined;
          try {
            await this.connect(st, creds, { resumePending: pending });
            return;
          } catch {
            /* retry below */
          }
        }
        if (isAuthFailure(st.error)) {
          if (creds.fast && creds.password !== undefined) {
            // A stale token: try the stored password next time.
            await this.o.secrets.set(`fast:${st.config.id}`, undefined);
            return this.scheduleReconnect(st, old);
          }
          // The server ended this device's session (account removed or
          // disabled, token revoked): retrying cannot help. The UI signs out.
          return;
        }
        this.scheduleReconnect(st, old);
      }
    }, delay);
  }

  /** Signs out: ends the session and forgets this device's secrets. */
  async remove(id: string): Promise<void> {
    const st = this.accounts.get(id);
    const fast = await this.o.secrets.get(`fast:${id}`);
    st?.connection?.close();
    this.accounts.delete(id);
    // This device's copies go first, so nothing is left here even if the
    // page closes while the server is asked.
    await this.o.secrets.set(`fast:${id}`, undefined);
    await this.o.secrets.set(`password:${id}`, undefined);
    // Revoke the token on the server too, so a copy of it is useless; best
    // effort, bounded by the connection timeout (5 s) when it is unreachable.
    if (st?.config.route && fast)
      await this.revokeFast(st.config, JSON.parse(fast) as FastToken).catch(() => undefined);
  }

  /**
   * A FAST token's count goes up with each use and the server refuses one it
   * has seen (replay protection): keep the next count with the token. Not if
   * the server issued a new token meanwhile.
   */
  private async saveFastCount(id: string, used: FastToken | undefined): Promise<void> {
    if (!used) return;
    const raw = await this.o.secrets.get(`fast:${id}`);
    if (raw && (JSON.parse(raw) as FastToken).token === used.token)
      await this.o.secrets.set(`fast:${id}`, JSON.stringify(used));
  }

  /** Signs in once with the token, asking the server to delete it (XEP-0484). */
  private async revokeFast(cfg: AccountConfig, token: FastToken): Promise<void> {
    // The server refuses a count below the last one used. A copy of the token
    // used elsewhere moves that past ours, so revoke with the highest count it
    // accepts: the token is deleted, so its counter doesn't matter any more.
    const last = { ...token, count: 0xfffffffe };
    const c = new Connection(
      await this.connectionOptions(cfg, { fast: last }, { invalidateFast: true, timeoutMs: 5000 }),
    );
    try {
      await c.connect();
    } finally {
      c.close();
    }
  }

  /** Whether the home server offers the relay. */
  async relayAvailable(): Promise<boolean> {
    const home = this.home?.connection;
    if (!home || home.status !== 'online') return false;
    try {
      const info = await home.iq(
        x(
          'iq',
          NS.client,
          { type: 'get', to: this.o.homeDomain },
          x('query', 'http://jabber.org/protocol/disco#info'),
        ),
      );
      return !!info
        .child('query', 'http://jabber.org/protocol/disco#info')
        ?.elements()
        .some((f) => f.attr('var') === NS.relay);
    } catch {
      return false;
    }
  }

  /** Options for a connection of this account, with a relay ticket when relayed. */
  private async connectionOptions(
    cfg: AccountConfig,
    creds: Credentials,
    extra?: Partial<ConnectionOptions>,
  ): Promise<ConnectionOptions> {
    const route = cfg.route!;
    const opts: ConnectionOptions = {
      url:
        route.kind === 'direct'
          ? route.url
          : this.o.homeUrl.replace(/\/xmpp-websocket$/, '/xmpp-relay'),
      domain: cfg.domain,
      username: cfg.username,
      credentials: creds,
      agentId: this.o.agentId,
      WebSocket: this.o.WebSocket,
      timeoutMs: this.o.timeoutMs,
      discoFeatures: [
        SETTINGS_NODE + '+notify',
        'urn:xmpp:bookmarks:1+notify',
        'urn:xmpp:avatar:metadata+notify',
        ...JINGLE_FEATURES,
        ...OMEMO_FEATURES,
      ],
      ...extra,
    };
    if (route.kind === 'relay') {
      const home = this.home?.connection;
      if (!home) throw new Error('the home account must be signed in to use the relay');
      const r = await home.iq(
        x(
          'iq',
          NS.client,
          { type: 'set', to: this.o.homeDomain },
          x('ticket', NS.relay, {
            domain: cfg.domain,
            host: route.host,
            port: route.port,
            tls: route.directTLS ? 'direct' : undefined,
          }),
        ),
      );
      opts.relayTicket = r.child('ticket', NS.relay)?.attr('id');
    }
    return opts;
  }

  private async connect(
    st: AccountState,
    creds: Credentials,
    extra?: Partial<ConnectionOptions>,
  ): Promise<void> {
    const cfg = st.config;
    const route = cfg.route!;
    const opts = await this.connectionOptions(cfg, creds, extra);
    st.status = 'connecting';
    this.changed(st);
    const c = new Connection(opts);
    c.on('fast', (t) => void this.o.secrets.set(`fast:${cfg.id}`, JSON.stringify(t)));
    c.on('status', (s) => {
      st.status = s === 'online' ? 'online' : s === 'closed' ? 'offline' : 'connecting';
      this.changed(st);
    });
    try {
      await c.connect();
    } catch (e) {
      st.status = 'error';
      st.error = (e as Error).message;
      this.changed(st);
      throw e;
    } finally {
      await this.saveFastCount(cfg.id, creds.fast);
    }
    st.connection = c;
    st.error = undefined;
    st.attempt = 0;
    this.changed(st);
    c.on('status', (s) => {
      if (s === 'closed' && !c.userClosed && this.accounts.get(cfg.id) === st)
        this.scheduleReconnect(st, c);
    });
    // A FAST token makes the password unnecessary on this device.
    if (
      creds.password !== undefined &&
      route.kind === 'direct' &&
      cfg.id !== this.home?.config.id
    ) {
      await this.o.secrets.set(`password:${cfg.id}`, creds.password);
    }
  }
}

function isAuthFailure(e: unknown): boolean {
  const m = e instanceof Error ? e.message : String(e ?? '');
  return /not-authorized|account-disabled|credentials-expired/.test(m);
}

// --- settings synced through the home account (XEP-0223) ---

export const SETTINGS_NODE = 'urn:xmppd:chat:settings:0';
const PUBSUB = 'http://jabber.org/protocol/pubsub';

/** What every device signed in to the home account shares. No secrets. */
export interface SyncedSettings {
  accounts: AccountConfig[];
  theme?: 'dark' | 'light' | 'system';
  notifications?: Record<string, unknown>;
  [k: string]: unknown;
}

/** Saves settings as a private PEP item: only the owner can read it. */
export async function saveSettings(home: Connection, s: SyncedSettings): Promise<void> {
  const clean: SyncedSettings = {
    ...s,
    accounts: s.accounts.map(({ id, username, domain, server, directTLS, route }) => ({
      id,
      username,
      domain,
      server,
      directTLS,
      route,
    })),
  };
  const field = (v: string, val: string) =>
    x('field', 'jabber:x:data', { var: v }, x('value', 'jabber:x:data', {}, val));
  await home.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x(
        'pubsub',
        PUBSUB,
        {},
        x(
          'publish',
          PUBSUB,
          { node: SETTINGS_NODE },
          x(
            'item',
            PUBSUB,
            { id: 'current' },
            x('settings', SETTINGS_NODE, {}, JSON.stringify(clean)),
          ),
        ),
        x(
          'publish-options',
          PUBSUB,
          {},
          x(
            'x',
            'jabber:x:data',
            { type: 'submit' },
            field('FORM_TYPE', 'http://jabber.org/protocol/pubsub#publish-options'),
            field('pubsub#persist_items', 'true'),
            field('pubsub#access_model', 'whitelist'),
          ),
        ),
      ),
    ),
  );
}

/** Loads the synced settings, or undefined if none were saved yet. */
export async function loadSettings(home: Connection): Promise<SyncedSettings | undefined> {
  let r: XmlElement;
  try {
    r = await home.iq(
      x(
        'iq',
        NS.client,
        { type: 'get' },
        x('pubsub', PUBSUB, {}, x('items', PUBSUB, { node: SETTINGS_NODE, max_items: 1 })),
      ),
    );
  } catch (e) {
    if (e instanceof StanzaError && e.condition === 'item-not-found') return undefined;
    throw e;
  }
  const text = r
    .child('pubsub', PUBSUB)
    ?.child('items', PUBSUB)
    ?.child('item', PUBSUB)
    ?.child('settings', SETTINGS_NODE)
    ?.text();
  return text ? (JSON.parse(text) as SyncedSettings) : undefined;
}

/**
 * Calls onChange with new settings whenever another device saves them.
 * Needs available presence with caps (capsPresence) so the server knows this
 * client follows the node (+notify).
 */
export function watchSettings(home: Connection, onChange: (s: SyncedSettings) => void): () => void {
  return home.on('stanza', (m) => {
    if (m.name !== 'message' || (m.attr('from') && m.attr('from') !== home.address.split('/')[0]))
      return;
    const items = m.child('event', PUBSUB + '#event')?.child('items', PUBSUB + '#event');
    if (items?.attr('node') !== SETTINGS_NODE) return;
    const text = items
      .child('item', PUBSUB + '#event')
      ?.child('settings', SETTINGS_NODE)
      ?.text();
    if (text) onChange(JSON.parse(text) as SyncedSettings);
  });
}
