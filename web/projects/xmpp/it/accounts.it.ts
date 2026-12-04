import { beforeEach, describe, expect, it } from 'vitest';
import { AccountManager, MemoryStore, loadSettings, saveSettings } from '../src/public-api';

const opts = () => ({
  homeUrl: 'wss://localhost:5443/xmpp-websocket',
  homeDomain: 'localhost',
  secrets: new MemoryStore(),
  agentId: crypto.randomUUID(),
});

describe('AccountManager', () => {
  // The server allows 5 sign-ins a second per address; let the budget refill.
  beforeEach(() => new Promise((r) => setTimeout(r, 1200)));

  it('adds a second account by IP, falls back to the relay, and reconnects with FAST', async () => {
    const o = opts();
    const m = new AccountManager(o);
    await m.signInHome('alice', { password: 'alice-dev-pw' });
    // Prosody has no WebSocket here, so the direct routes fail and the relay is used.
    const pat = await m.add(
      { username: 'pat', domain: 'prosody.test', server: '127.0.0.1:5322' },
      { password: 'pat-dev-pw' },
    );
    expect(pat.status).toBe('online');
    expect(pat.config.route).toEqual({
      kind: 'relay',
      host: '127.0.0.1',
      port: 5322,
      directTLS: false,
    });

    // The home account reconnects from its FAST token alone.
    m.home!.connection!.close();
    await m.reconnect('alice@localhost');
    expect(m.home!.connection!.mechanism).toBe('HT-SHA-256-NONE');
    for (const a of m.accounts.values()) a.connection?.close();
  });

  it('reports why a server cannot be reached', async () => {
    const o = { ...opts(), timeoutMs: 3000 };
    const m = new AccountManager(o);
    await m.signInHome('alice', { password: 'alice-dev-pw' });
    await expect(
      m.add(
        { username: 'x', domain: 'unreachable.test', server: '127.0.0.9:5222' },
        { password: 'p' },
      ),
    ).rejects.toThrow(/relay/);
    m.home!.connection!.close();
  });

  it('syncs settings between two devices through private PEP, unreadable by others', async () => {
    const a = new AccountManager(opts());
    const b = new AccountManager(opts());
    const ca = await a.signInHome('alice', { password: 'alice-dev-pw' });
    const cb = await b.signInHome('alice', { password: 'alice-dev-pw' });
    const theme = Math.random() < 0.5 ? 'light' : 'dark';
    await saveSettings(ca, {
      accounts: [
        {
          id: 'pat@prosody.test',
          username: 'pat',
          domain: 'prosody.test',
          server: '127.0.0.1:5322',
        },
      ],
      theme,
    });
    const got = await loadSettings(cb);
    expect(got?.theme).toBe(theme);
    expect(got?.accounts[0]?.server).toBe('127.0.0.1:5322');
    expect(JSON.stringify(got)).not.toMatch(/password|token/);

    // Another user cannot read it.
    const bob = new AccountManager(opts());
    const cbob = await bob.signInHome('bob', { password: 'bob-dev-pw' });
    const { NS, x } = await import('../src/public-api');
    await expect(
      cbob.iq(
        x(
          'iq',
          NS.client,
          { type: 'get', to: 'alice@localhost' },
          x(
            'pubsub',
            'http://jabber.org/protocol/pubsub',
            {},
            x('items', 'http://jabber.org/protocol/pubsub', { node: 'urn:xmppd:chat:settings:0' }),
          ),
        ),
      ),
    ).rejects.toThrow();
    for (const c of [ca, cb, cbob]) c.close();
  });
});
