/**
 * Sign-out and device hygiene against the dev Chat26 (make chat-it): the FAST
 * token is revoked on the server, this device leaves the OMEMO device list
 * and forgets its keys, other devices can be removed, and a session the
 * server ended is not retried for ever.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ChatClient, MemoryOmemoStore } from '@xmppd/chat-state';
import {
  Connection,
  fetchBundle,
  fetchDevices,
  MemoryStore,
  publishBundle,
  publishDevices,
  StanzaError,
  type FastToken,
} from '@xmppd/xmpp';

const opened: ChatClient[] = [];

function client(opts: { secrets?: MemoryStore; omemo?: MemoryOmemoStore; agentId?: string } = {}) {
  let remembered: string | undefined;
  const c = new ChatClient({
    homeUrl: 'wss://localhost:5443/xmpp-websocket',
    homeDomain: 'localhost',
    secrets: opts.secrets ?? new MemoryStore(),
    agentId: opts.agentId ?? crypto.randomUUID(),
    remember: { get: () => remembered, set: (v) => (remembered = v) },
    omemoStore: opts.omemo ? () => opts.omemo! : undefined,
    reconnectBaseMs: 100,
  });
  opened.push(c);
  return c;
}

async function until(cond: () => boolean, ms = 10000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('condition not met');
    await new Promise((r) => setTimeout(r, 50));
  }
}

const pause = (ms = 1200) => new Promise((r) => setTimeout(r, ms));

async function signedIn(c: ChatClient, user = 'alice') {
  await c.signIn(user, { password: `${user}-dev-pw` });
  await until(() => c.home!.omemoReady.value !== undefined, 20000);
  return c.home!;
}

/** Signs in with nothing but the token, as a stolen copy would. */
async function useToken(token: FastToken, agentId: string): Promise<void> {
  const c = new Connection({
    url: 'wss://localhost:5443/xmpp-websocket',
    domain: 'localhost',
    username: 'alice',
    credentials: { fast: { ...token } },
    agentId,
    timeoutMs: 5000,
  });
  try {
    await c.connect();
  } finally {
    c.close();
  }
}

describe('sign-out', () => {
  beforeEach(() => pause());
  afterEach(async () => {
    for (const c of opened.splice(0)) c.suspend();
  });

  it('revokes the FAST token on the server', async () => {
    const secrets = new MemoryStore();
    const agentId = crypto.randomUUID();
    const c = client({ secrets, agentId });
    await signedIn(c);
    const raw = await secrets.get('fast:alice@localhost');
    expect(raw).toBeTruthy();
    const token = JSON.parse(raw!) as FastToken;
    // The token works while signed in (a copy of it would too)…
    await useToken(token, agentId);
    token.count++;
    await c.signOut();
    expect(await secrets.get('fast:alice@localhost')).toBeUndefined();
    // …and not after signing out.
    await expect(useToken(token, agentId)).rejects.toThrow(/not-authorized|credentials/);
  });

  it('leaves the OMEMO device list and forgets the keys', async () => {
    const store = new MemoryOmemoStore();
    const c = client({ omemo: store });
    const a = await signedIn(c);
    const device = a.omemo!.own.value!.device;
    expect(await store.get('device')).toBeDefined();
    await c.signOut();
    expect(await store.get('device')).toBeUndefined();
    expect(await store.get('prekeys')).toBeUndefined();

    const watcher = await signedIn(client(), 'bob');
    expect(await fetchDevices(watcher.connection!, 'alice@localhost')).not.toContain(device);
    expect(await fetchBundle(watcher.connection!, 'alice@localhost', device)).toBeUndefined();
  });

  it('removes another device: gone if unused, back with its bundle if in use', async () => {
    const one = await signedIn(client());
    await pause();
    // A device that is not running (closed browser): removed for good.
    const idleClient = client();
    const idle = (await signedIn(idleClient)).omemo!.own.value!.device;
    idleClient.suspend();
    await pause();
    await one.omemo!.removeDevices(one.connection!, [idle]);
    await pause(1500);
    expect(await fetchDevices(one.connection!, 'alice@localhost')).not.toContain(idle);
    expect(await fetchBundle(one.connection!, 'alice@localhost', idle)).toBeUndefined();

    // A device in use sees the list without itself and puts itself back, bundle too.
    const live = (await signedIn(client())).omemo!.own.value!.device;
    await pause();
    await one.omemo!.removeDevices(one.connection!, [live]);
    const end = Date.now() + 10000;
    let back = false;
    while (!back && Date.now() < end) {
      back =
        (await fetchDevices(one.connection!, 'alice@localhost')).includes(live) &&
        !!(await fetchBundle(one.connection!, 'alice@localhost', live));
      if (!back) await pause(200);
    }
    expect(back).toBe(true);
  });

  it('starts on an account out of PEP nodes, retiring the earliest devices', async () => {
    // Carol: the other tests use alice and bob.
    const first = await signedIn(client({ omemo: new MemoryOmemoStore() }), 'carol');
    const c = first.connection!;
    const bundle = (await fetchBundle(c, 'carol@localhost', first.omemo!.own.value!.device))!;
    // Fill the account with bundles of devices that will never run again,
    // listed before the devices in use, as abandoned devices are.
    const gone: number[] = [];
    for (let id = 7000001; ; id++) {
      try {
        await publishBundle(c, id, bundle);
        gone.push(id);
      } catch (e) {
        if (e instanceof StanzaError && e.condition === 'resource-constraint') break;
        throw e;
      }
    }
    expect(gone.length).toBeGreaterThan(0);
    await publishDevices(c, [...gone, ...(await fetchDevices(c, 'carol@localhost'))]);

    try {
      const next = await signedIn(client({ omemo: new MemoryOmemoStore() }), 'carol');
      expect(next.omemo!.own.value!.device).not.toBe(first.omemo!.own.value!.device);
      expect(next.omemoReady.value).toBe(true);
      const listed = await fetchDevices(c, 'carol@localhost');
      expect(listed).toContain(next.omemo!.own.value!.device);
      expect(listed).toContain(first.omemo!.own.value!.device);
      expect(listed).not.toContain(gone[0]);
      expect(await fetchBundle(c, 'carol@localhost', gone[0]!)).toBeUndefined();
    } finally {
      await first.omemo!.removeDevices(c, gone);
    }
  }, 60000);

  it('stops reconnecting when the server ended the session', async () => {
    const secrets = new MemoryStore();
    const agentId = crypto.randomUUID();
    const c = client({ secrets, agentId });
    const a = await signedIn(c);
    // Revoke this device's token behind its back, then lose the connection:
    // the reconnect (resume, then a fresh sign-in) is refused.
    const token = JSON.parse((await secrets.get('fast:alice@localhost'))!) as FastToken;
    const revoke = new Connection({
      url: 'wss://localhost:5443/xmpp-websocket',
      domain: 'localhost',
      username: 'alice',
      credentials: { fast: { ...token, count: token.count + 1 } },
      agentId,
      invalidateFast: true,
      timeoutMs: 5000,
    });
    await revoke.connect();
    revoke.close();
    a.connection!.drop();
    await until(() => a.status.value === 'error', 15000);
    expect(a.error.value).toMatch(/not-authorized|credentials/);
    // No more attempts: the state stays put.
    await pause(2500);
    expect(a.status.value).toBe('error');
  });
});
