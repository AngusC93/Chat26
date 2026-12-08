/**
 * Integration tests against the dev stack: `make dev-federation dev-init`,
 * then Chat26 running (`make dev-run`). Run with `make chat-it`.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { Connection, FastToken, NS, x, XmlElement } from '../src/public-api';

const WS = 'wss://localhost:5443/xmpp-websocket';
const RELAY = 'wss://localhost:5443/xmpp-relay';

function account(
  user: string,
  password: string,
  extra: Partial<ConstructorParameters<typeof Connection>[0]> = {},
) {
  return new Connection({
    url: WS,
    domain: 'localhost',
    username: user,
    credentials: { password },
    agentId: crypto.randomUUID(),
    tag: 'it',
    ...extra,
  });
}

function nextMessage(c: Connection): Promise<XmlElement> {
  return new Promise((resolve) =>
    c.on('stanza', (s) => s.name === 'message' && s.child('body') && resolve(s)),
  );
}

describe('dev Chat26 server', () => {
  // The server allows 5 sign-ins a second per address; let the budget refill.
  beforeEach(() => new Promise((r) => setTimeout(r, 1200)));

  it('signs in with SASL2 + Bind2, gets a FAST token, chats, resumes, and reconnects with FAST', async () => {
    let fast: FastToken | undefined;
    const alice = account('alice', 'alice-dev-pw');
    alice.on('fast', (t) => (fast = t));
    await alice.connect();
    expect(alice.address).toMatch(/^alice@localhost\//);
    expect(alice.sm?.id).toBeTruthy();
    expect(fast?.token).toBeTruthy();

    const bob = account('bob', 'bob-dev-pw');
    await bob.connect();
    bob.send(x('presence', NS.client));
    alice.send(x('presence', NS.client));
    const got = nextMessage(bob);
    alice.send(
      x(
        'message',
        NS.client,
        { to: bob.address, type: 'chat' },
        x('body', NS.client, {}, 'hi bob'),
      ),
    );
    expect((await got).child('body')?.text()).toBe('hi bob');

    // Drop alice's connection without closing the stream, then resume it.
    const sm = { ...alice.sm! };
    alice.drop();
    await new Promise((r) => setTimeout(r, 200));
    const resumed = account('alice', 'alice-dev-pw', { resume: sm });
    await resumed.connect();
    expect(resumed.resumed).toBe(true);
    expect(resumed.address).toBe(alice.address);

    // A fresh session with only the FAST token: no password.
    const viaFast = new Connection({
      url: WS,
      domain: 'localhost',
      username: 'alice',
      credentials: { fast: fast! },
      agentId: crypto.randomUUID(),
      tag: 'fast',
    });
    await viaFast.connect();
    expect(viaFast.mechanism).toBe('HT-SHA-256-NONE');

    for (const c of [resumed, bob, viaFast]) c.close();
  });

  it('refuses a wrong password', async () => {
    await expect(account('alice', 'wrong').connect()).rejects.toThrow(/not-authorized/);
  });

  it('reaches Prosody through the relay, with SCRAM over legacy SASL', async () => {
    const alice = account('alice', 'alice-dev-pw');
    await alice.connect();
    const r = await alice.iq(
      x(
        'iq',
        NS.client,
        { type: 'set', to: 'localhost' },
        x('ticket', NS.relay, { domain: 'prosody.test', host: '127.0.0.1', port: 5322 }),
      ),
    );
    const ticket = r.child('ticket', NS.relay)!.attr('id')!;
    const pat = new Connection({
      url: RELAY,
      relayTicket: ticket,
      domain: 'prosody.test',
      username: 'pat',
      credentials: { password: 'pat-dev-pw' },
      agentId: crypto.randomUUID(),
    });
    await pat.connect();
    expect(pat.address).toMatch(/^pat@prosody\.test\//);
    expect(pat.mechanism).toMatch(/^SCRAM-/);

    pat.send(x('presence', NS.client));
    alice.send(x('presence', NS.client));
    const got = nextMessage(pat);
    alice.send(
      x(
        'message',
        NS.client,
        { to: 'pat@prosody.test', type: 'chat' },
        x('body', NS.client, {}, 'across the relay'),
      ),
    );
    expect((await got).child('body')?.text()).toBe('across the relay');
    pat.close();
    alice.close();
  });
});
