/**
 * Compatibility of the client library with other XMPP servers.
 *
 * Skipped unless COMPAT_SERVERS names the servers to test, e.g.
 *   COMPAT_SERVERS=prosody,ejabberd NODE_EXTRA_CA_CERTS=ca.crt \
 *   npx vitest run -c projects/xmpp/vitest.it.config.mjs projects/xmpp/it/compat.it.ts
 * Each server needs users alice, bob and carol with password <user>-pw.
 * A test records what it found (console) as well as asserting.
 */
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import {
  AccountManager,
  bookmarkStore,
  Connection,
  directCandidates,
  fetchBlocklist,
  fetchBookmarks,
  fetchBundle,
  fetchDevices,
  fetchProfile,
  fetchRoster,
  FastToken,
  findUploadService,
  joinRoom,
  MemoryStore,
  NS,
  publishAvatar,
  publishBundle,
  publishDevices,
  queryArchive,
  saveBookmark,
  sendGroupMessage,
  stillJoined,
  block,
  unblock,
  addContact,
  unwrapCarbon,
  uploadFile,
  x,
  XmlElement,
} from '../src/public-api';

interface Server {
  name: string;
  /** The server's real WebSocket endpoint. */
  ws: string;
  /** What a user would type as "server" (host:port of its HTTPS listener). */
  server: string;
  domain: string;
  muc: string;
}

const ALL: Server[] = [
  {
    name: 'prosody',
    ws: 'wss://localhost:15281/xmpp-websocket',
    server: 'localhost:15281',
    domain: 'prosody.test',
    muc: 'conference.prosody.test',
  },
  {
    name: 'prosody-sasl2',
    ws: 'wss://localhost:15281/xmpp-websocket',
    server: 'localhost:15281',
    domain: 'sasl2.prosody.test',
    muc: 'conference.sasl2.prosody.test',
  },
  {
    name: 'ejabberd',
    ws: 'wss://localhost:25443/ws',
    server: 'localhost:25443',
    domain: 'ejabberd.test',
    muc: 'conference.ejabberd.test',
  },
  {
    name: 'openfire',
    ws: 'wss://localhost:7443/ws/',
    server: 'localhost:7443',
    domain: 'openfire.test',
    muc: 'conference.openfire.test',
  },
  {
    name: 'tigase',
    ws: 'wss://localhost:5291/',
    server: 'localhost:5291',
    domain: 'tigase.test',
    muc: 'muc.tigase.test',
  },
];

const wanted = (process.env['COMPAT_SERVERS'] ?? '').split(',').filter(Boolean);
const servers = ALL.filter((s) => wanted.includes(s.name));
/** An origin a deployed web client could have (not the other server's). */
const CLIENT_ORIGIN = 'https://chat.home.example';

const report: Record<string, Record<string, string>> = {};
const note = (srv: Server, k: string, v: unknown) => {
  (report[srv.name] ??= {})[k] = String(v);
};
afterAll(async () => {
  if (!servers.length) return;
  const text = JSON.stringify(report, null, 2);
  console.log('COMPAT REPORT\n' + text);
  // COMPAT_REPORT=path keeps it (vitest hides console output when all pass).
  const out = process.env['COMPAT_REPORT'];
  if (out) (await import('node:fs')).writeFileSync(out, text + '\n');
});

/**
 * Browsers deliver each WebSocket message as its own task, so promise
 * continuations run between messages; Node's WebSocket can deliver several
 * in one task. Dispatch one per task, as a browser does.
 */
class BrowserLikeWebSocket extends WebSocket {
  #handler: ((e: MessageEvent) => void) | null = null;
  constructor(url: string | URL, protocols?: string | string[]) {
    super(url, protocols);
    super.onmessage = (e) => setTimeout(() => this.#handler?.(e), 0);
  }
  override get onmessage() {
    return this.#handler;
  }
  override set onmessage(h: ((e: MessageEvent) => void) | null) {
    this.#handler = h;
  }
}

const open: Connection[] = [];
afterAll(() => open.forEach((c) => c.status !== 'closed' && c.close()));

/** As AccountManager builds it: no tag, so the default resource. */
function conn(
  srv: Server,
  user: string,
  extra: Partial<ConstructorParameters<typeof Connection>[0]> = {},
) {
  const c = new Connection({
    url: srv.ws,
    domain: srv.domain,
    username: user,
    credentials: { password: `${user}-pw` },
    agentId: crypto.randomUUID(),
    WebSocket: BrowserLikeWebSocket as unknown as typeof WebSocket,
    ...extra,
  });
  open.push(c);
  return c;
}

function waitFor<T>(c: Connection, pick: (s: XmlElement) => T | undefined, ms = 8000): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => {
      off();
      reject(new Error('timed out'));
    }, ms);
    const off = c.on('stanza', (s) => {
      const v = pick(s);
      if (v !== undefined) {
        clearTimeout(t);
        off();
        resolve(v);
      }
    });
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const chat = (to: string, body: string) =>
  x(
    'message',
    NS.client,
    { to, type: 'chat', id: crypto.randomUUID() },
    x('body', NS.client, {}, body),
  );
const ping = (c: Connection, to: string) =>
  c.iq(x('iq', NS.client, { type: 'get', to }, x('ping', 'urn:xmpp:ping')));

describe.skipIf(!servers.length)('compatibility', () => {
  beforeEach(() => sleep(300));

  describe.each(servers)('$name', (srv) => {
    it('discovery: Add account with the host the user would type', async () => {
      const cands = await directCandidates({
        id: '',
        username: 'alice',
        domain: srv.domain,
        server: srv.server,
      });
      note(srv, 'candidates', cands.join(' '));
      const m = new AccountManager({
        homeUrl: 'wss://invalid.invalid/xmpp-websocket',
        homeDomain: 'home.invalid',
        secrets: new MemoryStore(),
        agentId: crypto.randomUUID(),
        timeoutMs: 5000,
        WebSocket: BrowserLikeWebSocket as unknown as typeof WebSocket,
      });
      try {
        const st = await m.add(
          { username: 'alice', domain: srv.domain, server: srv.server },
          { password: 'alice-pw' },
        );
        note(srv, 'add', `ok via ${JSON.stringify(st.config.route)}`);
        st.connection?.close();
      } catch (e) {
        note(srv, 'add', `FAILED: ${(e as Error).message}`);
        throw e;
      }
    });

    it('signs in and binds (mechanism, SASL2, FAST, SM)', async () => {
      let fast: FastToken | undefined;
      // One device: FAST tokens belong to the agent id they were issued to.
      const agentId = crypto.randomUUID();
      const c = conn(srv, 'alice', { agentId });
      c.on('fast', (t) => (fast = t));
      await c.connect();
      note(srv, 'mechanism', c.mechanism);
      note(srv, 'sasl2', !!c.features?.child('authentication', NS.sasl2));
      note(srv, 'jid', c.address);
      note(srv, 'sm', c.sm?.id ? 'enabled' : 'none');
      note(srv, 'fast', fast ? 'token issued' : 'none');
      note(srv, 'csi', c.csi);
      expect(c.jid?.resource).toBeTruthy();
      await ping(c, srv.domain);
      if (fast) {
        const f = conn(srv, 'alice', { agentId, credentials: { fast } });
        await f.connect();
        note(srv, 'fast reconnect', f.mechanism);
        f.close();
      }
      c.close();
    });

    it('two sessions of one account stay connected together', async () => {
      const a = conn(srv, 'carol');
      const b = conn(srv, 'carol');
      await a.connect();
      await sleep(200);
      await b.connect();
      await sleep(2500);
      note(srv, 'two sessions', `${a.address} ${a.status} / ${b.address} ${b.status}`);
      expect(a.status).toBe('online');
      expect(b.status).toBe('online');
      a.close();
      b.close();
    });

    it('1:1 messages and carbons', async () => {
      const a1 = conn(srv, 'alice', { tag: 'a1' });
      const a2 = conn(srv, 'alice', { tag: 'a2' });
      const b = conn(srv, 'bob', { tag: 'b' });
      await Promise.all([a1.connect(), a2.connect(), b.connect()]);
      for (const c of [a1, a2, b]) c.send(x('presence', NS.client));
      await sleep(500);
      const body = `hi ${crypto.randomUUID()}`;
      const got = waitFor(b, (s) => (s.child('body')?.text() === body ? s : undefined));
      const carbon = waitFor(
        a2,
        (s) => unwrapCarbon(a2, s)?.message.child('body')?.text() === body || undefined,
      );
      a1.send(chat(`bob@${srv.domain}`, body));
      await got;
      note(
        srv,
        'carbons',
        await carbon.then(
          () => 'yes',
          () => 'NO',
        ),
      );
      [a1, a2, b].forEach((c) => c.close());
    });

    it('resumes a dropped session and keeps unacknowledged messages', async () => {
      const b = conn(srv, 'bob', { tag: 'rb' });
      await b.connect();
      b.send(x('presence', NS.client));
      const a = conn(srv, 'alice', { tag: 'ra' });
      await a.connect();
      if (!a.sm) {
        note(srv, 'resume', 'no SM');
        return;
      }
      // Some traffic first, all acknowledged, so the server's h is above 0.
      for (let i = 0; i < 3; i++) await ping(a, srv.domain);
      await sleep(500);
      // Drop with one message the server never saw, then reconnect with
      // what AccountManager.scheduleReconnect passes.
      const attempt = async (cur: Connection, label: string) => {
        const body = `pending ${crypto.randomUUID()}`;
        const lost = chat(`bob@${srv.domain}`, body);
        const sm = cur.sm!;
        const acked = cur.ackedCount;
        cur.drop();
        await sleep(300);
        const got = waitFor(b, (s) => (s.child('body')?.text() === body ? true : undefined), 5000);
        const r = conn(srv, 'alice', {
          tag: 'ra',
          resume: sm,
          resumePending: [...cur.pending(), lost],
          resumeAcked: acked,
        });
        await r.connect();
        note(srv, `resume (${label})`, r.resumed ? 'resumed' : `NEW SESSION ${r.address}`);
        const delivered = await got.then(
          () => true,
          () => false,
        );
        note(srv, `pending message (${label})`, delivered ? 'delivered' : 'LOST');
        expect(delivered).toBe(true);
        for (let i = 0; i < 3; i++) await ping(r, srv.domain);
        await sleep(500);
        return r;
      };
      const r1 = await attempt(a, '1st drop');
      const r2 = r1.sm ? await attempt(r1, '2nd drop') : r1;
      r2.close();
      b.close();
    });

    it('AccountManager: a message sent just before the connection drops arrives once', async () => {
      const b = conn(srv, 'bob', { tag: 'db' });
      await b.connect();
      b.send(x('presence', NS.client));
      const m = new AccountManager({
        homeUrl: 'wss://invalid.invalid/xmpp-websocket',
        homeDomain: 'home.invalid',
        secrets: new MemoryStore(),
        agentId: crypto.randomUUID(),
        timeoutMs: 5000,
        reconnectBaseMs: 300,
        WebSocket: BrowserLikeWebSocket as unknown as typeof WebSocket,
      });
      const st = await m.add(
        { username: 'alice', domain: srv.domain, server: srv.server },
        { password: 'alice-pw' },
      );
      const before = st.connection!;
      await ping(before, srv.domain);
      const body = `drop ${crypto.randomUUID()}`;
      let copies = 0;
      b.on('stanza', (s) => {
        if (s.child('body')?.text() === body) copies++;
      });
      before.send(chat(`bob@${srv.domain}`, body));
      before.drop();
      const end = Date.now() + 10000;
      while (Date.now() < end && (st.connection === before || st.status !== 'online'))
        await sleep(100);
      await sleep(2000);
      note(
        srv,
        'drop just after sending',
        `${copies} cop${copies === 1 ? 'y' : 'ies'}, reconnected ${st.connection?.resumed ? 'by resumption' : 'with a new session'}`,
      );
      await m.remove(st.config.id);
      b.close();
      expect(copies).toBe(1);
    });

    it('two browser devices on one account (AccountManager, auto-reconnect)', async () => {
      let reconnects = 0;
      const make = () =>
        new AccountManager({
          homeUrl: 'wss://invalid.invalid/xmpp-websocket',
          homeDomain: 'home.invalid',
          secrets: new MemoryStore(),
          agentId: crypto.randomUUID(),
          timeoutMs: 5000,
          reconnectBaseMs: 300,
          WebSocket: BrowserLikeWebSocket as unknown as typeof WebSocket,
        });
      const m1 = make();
      const m2 = make();
      for (const m of [m1, m2])
        m.onChange((st) => {
          if (st.status === 'connecting' && st.attempt) reconnects++;
        });
      const cfg = { username: 'carol', domain: srv.domain, server: srv.server, directTLS: false };
      const st1 = await m1.add({ ...cfg }, { password: 'carol-pw' }).catch(() => undefined);
      const st2 = await m2.add({ ...cfg }, { password: 'carol-pw' }).catch(() => undefined);
      if (!st1 || !st2) {
        note(srv, 'two devices', 'not reachable by discovery; skipped');
        return;
      }
      await sleep(8000);
      note(
        srv,
        'two devices',
        `after 8 s: ${st1.status}/${st2.status}, ${reconnects} reconnect attempt(s)`,
      );
      await m1.remove(st1.config.id);
      await m2.remove(st2.config.id);
      expect(reconnects).toBe(0);
    });

    it('roster, presence subscription and vCard', async () => {
      const a = conn(srv, 'alice', { tag: 'ro' });
      await a.connect();
      await addContact(a, `bob@${srv.domain}`, 'Bob');
      const roster = await fetchRoster(a);
      note(srv, 'roster', roster.map((r) => `${r.jid}:${r.subscription}`).join(','));
      try {
        const p = await fetchProfile(a);
        note(srv, 'vcard', `ok ${JSON.stringify(p)}`);
      } catch (e) {
        note(srv, 'vcard', `FAILED ${(e as Error).message}`);
      }
      a.close();
    });

    it('message archive (MAM) with paging', async () => {
      const a = conn(srv, 'alice', { tag: 'ma' });
      const b = conn(srv, 'bob', { tag: 'mb' });
      await a.connect();
      await b.connect();
      const tag = crypto.randomUUID().slice(0, 8);
      for (let i = 0; i < 3; i++) a.send(chat(`bob@${srv.domain}`, `${tag} #${i}`));
      await ping(a, srv.domain);
      await sleep(800);
      try {
        const last = await queryArchive(b, { with: `alice@${srv.domain}`, max: 2 });
        const bodies = last.messages.map((m) => m.message.child('body')?.text());
        const earlier = await queryArchive(b, {
          with: `alice@${srv.domain}`,
          max: 1,
          before: last.first,
        });
        note(
          srv,
          'mam',
          `last=${JSON.stringify(bodies)} earlier=${earlier.messages[0]?.message.child('body')?.text()} complete=${last.complete}`,
        );
        expect(bodies).toEqual([`${tag} #1`, `${tag} #2`]);
      } catch (e) {
        // A server without an archive is a server limitation, not a client
        // failure (the client then stops asking: Conversation.loadOlder).
        if ((e as { condition?: string }).condition === 'service-unavailable') {
          note(srv, 'mam', 'no archive on this server');
          return;
        }
        note(srv, 'mam', `FAILED ${(e as Error).message}`);
        throw e;
      } finally {
        a.close();
        b.close();
      }
    });

    it('group chat: create, join, message, self-ping, room history', async () => {
      const a = conn(srv, 'alice', { tag: 'ga' });
      const b = conn(srv, 'bob', { tag: 'gb' });
      await a.connect();
      await b.connect();
      for (const c of [a, b]) c.send(x('presence', NS.client));
      const room = `compat-${crypto.randomUUID().slice(0, 8)}@${srv.muc}`;
      const ja = await joinRoom(a, room, 'alice');
      const jb = await joinRoom(b, room, 'bob');
      note(srv, 'muc join', `created=${ja.created} second=${jb.created}`);
      const got = waitFor(b, (s) =>
        s.attr('type') === 'groupchat' && s.attr('from') === `${room}/alice`
          ? s.child('body')?.text()
          : undefined,
      );
      sendGroupMessage(a, room, 'hello room');
      expect(await got).toBe('hello room');
      note(srv, 'muc self-ping', await stillJoined(b, room, 'bob'));
      await sleep(500);
      try {
        const h = await queryArchive(b, { archive: room, max: 10 });
        note(srv, 'muc mam', `${h.messages.length} message(s)`);
      } catch (e) {
        note(srv, 'muc mam', `FAILED ${(e as Error).message}`);
      }
      a.close();
      b.close();
    });

    it('bookmarks', async () => {
      const a = conn(srv, 'alice', { tag: 'bm' });
      await a.connect();
      const store = await bookmarkStore(a);
      const room = `bm-${crypto.randomUUID().slice(0, 6)}@${srv.muc}`;
      try {
        const before = await fetchBookmarks(a, store);
        await saveBookmark(a, store, { room, autojoin: true, nick: 'alice', name: 'BM' }, before);
        const after = await fetchBookmarks(a, store);
        note(srv, 'bookmarks', `${store}: saved=${after.some((b) => b.room === room)}`);
        expect(after.some((b) => b.room === room)).toBe(true);
      } catch (e) {
        note(srv, 'bookmarks', `${store}: FAILED ${(e as Error).message}`);
        throw e;
      } finally {
        a.close();
      }
    });

    it('OMEMO: device list and bundle readable by a contact', async () => {
      const a = conn(srv, 'alice', { tag: 'om' });
      const b = conn(srv, 'bob', { tag: 'om' });
      await a.connect();
      await b.connect();
      const id = 1 + Math.floor(Math.random() * 1e9);
      const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));
      try {
        await publishDevices(a, [id]);
        await publishBundle(a, id, {
          identityKey: rnd(33),
          signedPreKey: { id: 1, pub: rnd(33), signature: rnd(64) },
          preKeys: [{ id: 1, pub: rnd(33) }],
        });
        const seen = await fetchDevices(b, `alice@${srv.domain}`);
        const bundle = await fetchBundle(b, `alice@${srv.domain}`, id);
        note(srv, 'omemo', `devices=${seen.includes(id)} bundle=${!!bundle}`);
        expect(seen).toContain(id);
        expect(bundle).toBeTruthy();
      } catch (e) {
        note(srv, 'omemo', `FAILED ${(e as Error).message}`);
        throw e;
      } finally {
        a.close();
        b.close();
      }
    });

    it('avatar (PEP) and blocking', async () => {
      const a = conn(srv, 'alice', { tag: 'av' });
      await a.connect();
      // A 1x1 PNG.
      const png = Uint8Array.from(
        atob(
          'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
        ),
        (ch) => ch.charCodeAt(0),
      );
      try {
        await publishAvatar(a, { bytes: png, type: 'image/png', width: 1, height: 1 });
        note(srv, 'avatar', 'published');
      } catch (e) {
        note(srv, 'avatar', `FAILED ${(e as Error).message}`);
      }
      try {
        await block(a, `spammer@${srv.domain}`);
        const list = await fetchBlocklist(a);
        await unblock(a, `spammer@${srv.domain}`);
        note(srv, 'blocking', list.includes(`spammer@${srv.domain}`) ? 'ok' : 'NOT LISTED');
      } catch (e) {
        note(srv, 'blocking', `FAILED ${(e as Error).message}`);
      }
      a.close();
    });

    it('file upload, and CORS for a browser on another origin', async () => {
      const a = conn(srv, 'alice', { tag: 'up' });
      await a.connect();
      const svc = await findUploadService(a);
      if (!svc) {
        note(srv, 'upload', 'NO SERVICE');
        a.close();
        return;
      }
      const file = Object.assign(new Blob(['hello compat'], { type: 'text/plain' }), {
        name: 'compat.txt',
      });
      try {
        const url = await uploadFile(a, svc, file);
        const back = await fetch(url);
        note(srv, 'upload', `ok ${svc.jid} -> ${url} (GET ${back.status})`);
        // What a browser on CLIENT_ORIGIN would do: preflight the PUT, then GET with CORS.
        const pre = await fetch(url.replace(/[^/]+$/, 'x.txt'), {
          method: 'OPTIONS',
          headers: {
            Origin: CLIENT_ORIGIN,
            'Access-Control-Request-Method': 'PUT',
            'Access-Control-Request-Headers': 'content-type',
          },
        });
        const get = await fetch(url, { headers: { Origin: CLIENT_ORIGIN } });
        note(
          srv,
          'upload cors',
          `preflight ${pre.status} allow-origin=${pre.headers.get('access-control-allow-origin')} allow-headers=${pre.headers.get('access-control-allow-headers')}; GET allow-origin=${get.headers.get('access-control-allow-origin')}`,
        );
      } catch (e) {
        note(srv, 'upload', `FAILED ${(e as Error).message}`);
        throw e;
      } finally {
        a.close();
      }
    });
  });
});
