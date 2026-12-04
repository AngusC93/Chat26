/**
 * The chat stores against the dev xmppd: contacts, messages with receipts,
 * typing, corrections, history and room chat. Run with `make chat-it`.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ChatClient, Conversation } from '@xmppd/chat-state';
import { MemoryStore } from '@xmppd/xmpp';

// Every client is signed out after each test, even a failed one: a stream left
// open would be parked for resumption and receive the next test's messages.
const opened: ChatClient[] = [];

function client() {
  let remembered: string | undefined;
  return track(
    new ChatClient({
      homeUrl: 'wss://localhost:5443/xmpp-websocket',
      homeDomain: 'localhost',
      secrets: new MemoryStore(),
      agentId: crypto.randomUUID(),
      remember: { get: () => remembered, set: (v) => (remembered = v) },
    }),
  );
}

function track(c: ChatClient): ChatClient {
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

const last = (c: Conversation) => c.messages.value[c.messages.value.length - 1];

describe('ChatClient', () => {
  beforeEach(() => new Promise((r) => setTimeout(r, 1200)));
  afterEach(async () => {
    for (const c of opened.splice(0)) c.suspend();
  });

  it('chats 1:1 with receipts, typing, corrections and history', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    await b.signIn('bob', { password: 'bob-dev-pw' });
    const alice = a.home!;
    const bob = b.home!;

    const toBob = alice.open('bob@localhost');
    const text = `hello ${crypto.randomUUID()}`;
    toBob.send(text);
    expect(last(toBob)!.body).toBe(text);
    await until(() => bob.conversations.value.some((c) => c.peer === 'alice@localhost'));
    const fromAlice = bob.open('alice@localhost');
    await until(() => last(fromAlice)?.body === text);
    expect(fromAlice.unread.value).toBeGreaterThan(0);
    expect(fromAlice.typing.value).toBe(false);
    await until(() => last(toBob)!.delivery === 'delivered');

    toBob.correct(last(toBob)!, `${text} (fixed)`);
    await until(() => last(fromAlice)?.body === `${text} (fixed)`);
    expect(last(fromAlice)!.edited).toBe(true);

    // Typing shows on the other side and clears when the message arrives.
    toBob.setComposing(true);
    await until(() => fromAlice.typing.value);
    toBob.send('/me waves');
    await until(() => last(fromAlice)?.body === 'waves' && last(fromAlice)!.me);
    expect(fromAlice.typing.value).toBe(false);

    // A new device sees the conversation from the archive.
    await a.signOut();
    const a2 = client();
    await new Promise((r) => setTimeout(r, 1200));
    await a2.signIn('alice', { password: 'alice-dev-pw' });
    const again = a2.home!.open('bob@localhost');
    await again.loadOlder(10);
    const bodies = again.messages.value.map((m) => m.body);
    expect(bodies).toContain(`${text} (fixed)`);
    expect(bodies.filter((b) => b.startsWith(text))).toHaveLength(1);
    expect(last(again)!.outgoing).toBe(true);
    await a2.signOut();
    await b.signOut();
  });

  it('chats in a room, with our own messages recognised', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    await b.signIn('bob', { password: 'bob-dev-pw' });
    const room = `cs-${crypto.randomUUID().slice(0, 8)}@conference.localhost`;
    const ra = await a.home!.join(room, 'alice');
    const rb = await b.home!.join(room, 'bob');
    ra.send('hi all');
    await until(() => last(rb)?.body === 'hi all');
    expect(last(rb)!.outgoing).toBe(false);
    await until(() => !!last(ra)?.stanzaId);
    expect(ra.messages.value).toHaveLength(1);
    expect(last(ra)!.outgoing).toBe(true);
    await a.signOut();
    await b.signOut();
  });

  it('restores the home account from the FAST token on the next visit', async () => {
    const a = client();
    expect(await a.restore()).toBe(false);
    await a.signIn('alice', { password: 'alice-dev-pw' });
    const secrets = (a as unknown as { o: { secrets: MemoryStore } }).o.secrets;
    a.home!.connection!.close();
    await new Promise((r) => setTimeout(r, 1200));
    const b = track(
      new ChatClient({
        homeUrl: 'wss://localhost:5443/xmpp-websocket',
        homeDomain: 'localhost',
        secrets,
        agentId: crypto.randomUUID(),
        remember: { get: () => 'alice', set: () => undefined },
      }),
    );
    expect(await b.restore()).toBe(true);
    expect(b.home!.connection!.mechanism).toBe('HT-SHA-256-NONE');
    await b.signOut();
  });
});
