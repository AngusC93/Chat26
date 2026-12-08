/**
 * Integration tests for IM features against the dev Chat26 server: MAM, MUC with
 * self-ping, carbons, CSI, live settings push and automatic reconnect.
 * Run with `make chat-it`.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import {
  AccountManager,
  capsPresence,
  Connection,
  joinRoom,
  leaveRoom,
  MemoryStore,
  NS,
  queryArchive,
  saveSettings,
  sendGroupMessage,
  stillJoined,
  unwrapCarbon,
  watchSettings,
  x,
  XmlElement,
} from '../src/public-api';

const WS = 'wss://localhost:5443/xmpp-websocket';

function account(user: string, password: string) {
  return new Connection({
    url: WS,
    domain: 'localhost',
    username: user,
    credentials: { password },
    agentId: crypto.randomUUID(),
    tag: 'it',
  });
}

function waitFor<T>(c: Connection, pick: (s: XmlElement) => T | undefined, ms = 10000): Promise<T> {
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

async function until(cond: () => boolean, ms = 15000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('condition not met');
    await new Promise((r) => setTimeout(r, 100));
  }
}

const chat = (to: string, body: string) =>
  x(
    'message',
    NS.client,
    { to, type: 'chat', id: crypto.randomUUID() },
    x('body', NS.client, {}, body),
  );

describe('IM features', () => {
  // The server allows 5 sign-ins a second per address; let the budget refill.
  beforeEach(() => new Promise((r) => setTimeout(r, 1200)));

  it('archives messages and pages through them (MAM)', async () => {
    const alice = account('alice', 'alice-dev-pw');
    const bob = account('bob', 'bob-dev-pw');
    await alice.connect();
    await bob.connect();
    const tag = crypto.randomUUID();
    for (let i = 0; i < 3; i++) alice.send(chat('bob@localhost', `${tag} #${i}`));
    await alice.iq(
      x('iq', NS.client, { type: 'get', to: 'localhost' }, x('ping', 'urn:xmpp:ping')),
    );

    const last = await queryArchive(bob, { with: 'alice@localhost', max: 2 });
    expect(last.messages.map((m) => m.message.child('body')?.text())).toEqual([
      `${tag} #1`,
      `${tag} #2`,
    ]);
    expect(last.messages[0]!.stamp).toBeTruthy();
    const earlier = await queryArchive(bob, {
      with: 'alice@localhost',
      max: 1,
      before: last.first,
    });
    expect(earlier.messages[0]!.message.child('body')?.text()).toBe(`${tag} #0`);
    alice.close();
    bob.close();
  });

  it('creates and joins a room, chats, and self-pings (MUC)', async () => {
    const alice = account('alice', 'alice-dev-pw');
    const bob = account('bob', 'bob-dev-pw');
    await alice.connect();
    await bob.connect();
    const room = `it-${crypto.randomUUID().slice(0, 8)}@conference.localhost`;
    expect((await joinRoom(alice, room, 'alice')).created).toBe(true);
    expect((await joinRoom(bob, room, 'bob')).created).toBe(false);

    const got = waitFor(bob, (s) =>
      s.name === 'message' && s.attr('type') === 'groupchat' && s.attr('from') === `${room}/alice`
        ? s.child('body')?.text()
        : undefined,
    );
    sendGroupMessage(alice, room, 'hello room');
    expect(await got).toBe('hello room');

    expect(await stillJoined(bob, room, 'bob')).toBe(true);
    leaveRoom(bob, room, 'bob');
    await new Promise((r) => setTimeout(r, 300));
    expect(await stillJoined(bob, room, 'bob')).toBe(false);

    const history = await queryArchive(alice, { archive: room, max: 5 });
    expect(history.messages.some((m) => m.message.child('body')?.text() === 'hello room')).toBe(
      true,
    );
    alice.close();
    bob.close();
  });

  it('copies messages to the sender’s other sessions (carbons)', async () => {
    const a1 = account('alice', 'alice-dev-pw');
    const a2 = account('alice', 'alice-dev-pw');
    const bob = account('bob', 'bob-dev-pw');
    for (const c of [a1, a2, bob]) await c.connect();
    for (const c of [a1, a2, bob]) c.send(x('presence', NS.client));

    const copy = waitFor(a2, (s) => unwrapCarbon(a2, s));
    a1.send(chat(bob.address, 'carbon me'));
    const c = await copy;
    expect(c.direction).toBe('sent');
    expect(c.message.child('body')?.text()).toBe('carbon me');

    // A "carbon" from someone else is not trusted.
    const forged = x(
      'message',
      NS.client,
      { from: 'bob@localhost' },
      x(
        'sent',
        'urn:xmpp:carbons:2',
        {},
        x('forwarded', 'urn:xmpp:forward:0', {}, chat('x@y', 'fake')),
      ),
    );
    expect(unwrapCarbon(a2, forged)).toBeUndefined();
    for (const c of [a1, a2, bob]) c.close();
  });

  it('switches to inactive and back without losing messages (CSI)', async () => {
    const alice = account('alice', 'alice-dev-pw');
    const bob = account('bob', 'bob-dev-pw');
    await alice.connect();
    await bob.connect();
    expect(bob.csi).toBe(true);
    bob.send(x('presence', NS.client));
    bob.setActive(false);
    const got = waitFor(bob, (s) => (s.name === 'message' ? s.child('body')?.text() : undefined));
    alice.send(chat(bob.address, 'while inactive'));
    // Messages with a body are delivered at once even while inactive.
    expect(await got).toBe('while inactive');
    bob.setActive(true);
    await bob.iq(x('iq', NS.client, { type: 'get', to: 'localhost' }, x('ping', 'urn:xmpp:ping')));
    alice.close();
    bob.close();
  });

  it('pushes settings saved on one device to the other live', async () => {
    const opts = () => ({
      homeUrl: WS,
      homeDomain: 'localhost',
      secrets: new MemoryStore(),
      agentId: crypto.randomUUID(),
    });
    const a = new AccountManager(opts());
    const b = new AccountManager(opts());
    const ca = await a.signInHome('alice', { password: 'alice-dev-pw' });
    const cb = await b.signInHome('alice', { password: 'alice-dev-pw' });
    cb.send(await capsPresence(cb));
    // Let the server fetch b's caps and see it follows the settings node.
    await new Promise((r) => setTimeout(r, 500));
    const marker = crypto.randomUUID();
    const pushed = new Promise<string | undefined>((resolve) =>
      watchSettings(cb, (s) => s.notifications?.['marker'] === marker && resolve(marker)),
    );
    await saveSettings(ca, { accounts: [], theme: 'dark', notifications: { marker } });
    expect(await pushed).toBe(marker);
    ca.close();
    cb.close();
  });

  it('reconnects by itself after the connection drops, resuming the session', async () => {
    const m = new AccountManager({
      homeUrl: WS,
      homeDomain: 'localhost',
      secrets: new MemoryStore(),
      agentId: crypto.randomUUID(),
      reconnectBaseMs: 200,
    });
    const first = await m.signInHome('alice', { password: 'alice-dev-pw' });
    first.drop();
    await until(() => m.home!.connection !== first && m.home!.connection?.status === 'online');
    expect(m.home!.connection!.resumed).toBe(true);
    expect(m.home!.connection!.address).toBe(first.address);

    // A deliberate sign-out does not come back.
    const second = m.home!.connection!;
    second.close();
    await new Promise((r) => setTimeout(r, 800));
    expect(m.home!.connection).toBe(second);
  });
});
