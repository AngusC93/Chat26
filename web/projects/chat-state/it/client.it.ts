/**
 * The chat stores against the dev Chat26 server: contacts, messages with receipts,
 * typing, corrections, history and room chat. Run with `make chat-it`.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ChatClient, Conversation } from '@xmppd/chat-state';
import { MemoryStore, publishAvatar } from '@xmppd/xmpp';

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

    // Plain messages: this is about receipts, corrections and history (OMEMO has its own tests).
    await alice.setEncrypted('bob@localhost', false);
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
    // Leaving also drops the bookmark, so later sign-ins do not rejoin.
    a.home!.leave(room);
    b.home!.leave(room);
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

  it('bookmarks joined rooms for every device, invites, and lists occupants', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    await b.signIn('bob', { password: 'bob-dev-pw' });
    const room = `bm-${crypto.randomUUID().slice(0, 8)}@conference.localhost`;
    await a.home!.join(room, 'alice');

    // Another device of alice's joins the bookmarked room by itself.
    await new Promise((r) => setTimeout(r, 1200));
    const a2 = client();
    await a2.signIn('alice', { password: 'alice-dev-pw' });
    await until(() => !!a2.home!.room(room)?.joined);
    expect(a2.home!.room(room)!.nick).toBe('alice');

    // An invitation from a contact, accepted.
    a.home!.invite(room, 'bob@localhost', 'come in');
    await until(() => b.home!.invitations.value.some((i) => i.room === room));
    const inv = b.home!.invitations.value.find((i) => i.room === room)!;
    expect(inv).toMatchObject({ from: 'alice@localhost', reason: 'come in' });
    await b.home!.acceptInvitation(inv, 'bob');
    await until(() => a.home!.room(room)!.occupants.some((o) => o.nick === 'bob'));
    expect(a.home!.room(room)!.occupants.find((o) => o.nick === 'alice')?.affiliation).toBe(
      'owner',
    );

    // Leaving on one device leaves on the others.
    a.home!.leave(room);
    await until(() => !a2.home!.room(room));
    b.home!.leave(room);
  });

  it('uploads a file and shares it as an attachment', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    await b.signIn('bob', { password: 'bob-dev-pw' });
    await until(() => !!a.home!.upload.value);
    const content = `file ${crypto.randomUUID()}`;
    const file = new File([content], 'note.txt', { type: 'text/plain' });
    await a.home!.setEncrypted('bob@localhost', false); // a plain https link, not aesgcm://
    const conv = a.home!.open('bob@localhost');
    await conv.sendFile(file, a.home!.upload.value!);
    const sent = last(conv)!;
    expect(sent.file).toMatch(/^https:\/\/.*note\.txt$/);
    await until(() => last(b.home!.open('alice@localhost'))?.file === sent.file);
    expect(await (await fetch(sent.file!)).text()).toBe(content);
  });

  it('blocks and reports, and unblocks', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    await b.signIn('bob', { password: 'bob-dev-pw' });
    const conv = b.home!.open('alice@localhost');
    // Plain, so the report carries the body.
    await a.home!.setEncrypted('bob@localhost', false);
    a.home!.open('bob@localhost').send('buy cheap stuff');
    await until(() => last(conv)?.body === 'buy cheap stuff' && !!last(conv)!.stanzaId);
    await b.home!.block('alice@localhost', 'spam');
    expect(b.home!.blocked.value).toContain('alice@localhost');
    // Blocked: nothing arrives.
    a.home!.open('bob@localhost').send('still there?');
    await new Promise((r) => setTimeout(r, 800));
    expect(b.home!.conversations.value.find((c) => c.peer === 'alice@localhost')).toBeUndefined();
    await b.home!.unblock('alice@localhost');
    expect(b.home!.blocked.value).not.toContain('alice@localhost');
  });

  it('publishes an avatar that contacts see, and reads profiles', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    await b.signIn('bob', { password: 'bob-dev-pw' });
    // A fresh image each run, so the hash changes.
    const bytes = new Uint8Array([
      137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 48, 0, 0, 0, 48, 8, 2,
      0, 0, 0, 216, 96, 110, 208, 0, 0, 0, 66, 73, 68, 65, 84, 120, 156, 237, 206, 65, 13, 0, 32,
      12, 0, 177, 201, 65, 34, 98, 17, 131, 11, 142, 71, 147, 10, 232, 172, 125, 190, 50, 249, 64,
      72, 72, 72, 168, 30, 8, 9, 9, 9, 213, 3, 33, 33, 33, 161, 122, 32, 36, 36, 36, 84, 15, 132,
      132, 132, 132, 234, 129, 144, 144, 208, 99, 23, 11, 129, 92, 196, 150, 32, 151, 106, 0, 0, 0,
      0, 73, 69, 78, 68, 174, 66, 96, 130,
    ]);
    const tagged = new Uint8Array(bytes.length + 8);
    tagged.set(bytes);
    tagged.set(new TextEncoder().encode(crypto.randomUUID().slice(0, 8)), bytes.length);
    await publishAvatar(a.home!.connection!, {
      bytes: tagged,
      type: 'image/png',
      width: 48,
      height: 48,
    });
    await until(
      () => !!b.home!.avatars.value['alice@localhost']?.startsWith('data:image/png;base64,'),
    );
    const p = await b.home!.profile('alice@localhost');
    expect(p.fullName).toBe('Alice Liddell');
    expect(p.photo).toMatch(/^data:image\/png;base64,/);
  });

  it('sends a file straight to a contact (Jingle over in-band bytestreams)', async () => {
    const a = client();
    const b = client();
    await a.signIn('alice', { password: 'alice-dev-pw' });
    // Bob's earlier sessions may still be waiting to be resumed: wait for this one.
    const from = new Set<string>();
    a.home!.connection!.on(
      'stanza',
      (s) => s.name === 'presence' && from.add(s.attr('from') ?? ''),
    );
    await b.signIn('bob', { password: 'bob-dev-pw' });
    await until(() => from.has(b.home!.connection!.address));
    expect(await a.home!.directTarget('bob@localhost')).toBe(b.home!.connection!.address);
    await until(() => a.home!.directAllowed.value === true);

    // 3 blocks and a bit, so sequencing and the last partial block are exercised.
    const bytes = crypto.getRandomValues(new Uint8Array(4096 * 3 + 123));
    await a.home!.sendDirect('bob@localhost', new File([bytes], 'data.bin'));
    const conv = b.home!.open('alice@localhost');
    await until(() => !!last(conv)?.transfer);
    const t = last(conv)!.transfer!;
    expect(t.file).toMatchObject({ name: 'data.bin', size: bytes.length });
    await t.accept();
    await until(() => t.state === 'done');
    expect(new Uint8Array(await t.blob!.arrayBuffer())).toEqual(bytes);
    const sent = last(a.home!.open('bob@localhost'))!.transfer!;
    await until(() => sent.state === 'done');

    // A declined offer ends on both sides.
    await a.home!.sendDirect('bob@localhost', new File(['no thanks'], 'x.txt'));
    await until(() => last(conv)!.transfer !== t);
    last(conv)!.transfer!.cancel();
    const offered = last(a.home!.open('bob@localhost'))!.transfer!;
    await until(() => offered.state === 'declined');
  });
});
