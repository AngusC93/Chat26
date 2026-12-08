/**
 * OMEMO between two accounts on the dev Chat26 server: encrypted 1:1 chat both ways,
 * corrections, history from the archive, a new device, trust decisions, and
 * a members-only room. Run with `make chat-it`.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  ChatClient,
  Conversation,
  MemoryOmemoStore,
  OmemoError,
  OmemoStore,
} from '@xmppd/chat-state';
import {
  MemoryStore,
  NS,
  OMEMO_FALLBACK,
  fetchDevices,
  fetchDevices2,
  publishDevices,
  publishDevices2,
  x,
} from '@xmppd/xmpp';
import { aesgcmSource, fetchEncryptedFile } from '@xmppd/omemo';

const opened: ChatClient[] = [];
/** One OMEMO device per account and "browser", kept across sign-ins like IndexedDB. */
const browsers = new Map<string, OmemoStore>();

function client(browser = 'main') {
  let remembered: string | undefined;
  const c = new ChatClient({
    homeUrl: 'wss://localhost:5443/xmpp-websocket',
    homeDomain: 'localhost',
    secrets: new MemoryStore(),
    agentId: crypto.randomUUID(),
    remember: { get: () => remembered, set: (v) => (remembered = v) },
    omemoStore: (acct) => {
      const k = `${browser}:${acct}`;
      if (!browsers.has(k)) browsers.set(k, new MemoryOmemoStore());
      return browsers.get(k)!;
    },
  });
  opened.push(c);
  return c;
}

async function until(cond: () => boolean | undefined, ms = 10000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('condition not met');
    await new Promise((r) => setTimeout(r, 50));
  }
}

const last = (c: Conversation) => c.messages.value[c.messages.value.length - 1];
const pause = () => new Promise((r) => setTimeout(r, 1200));

async function signedIn(user: 'alice' | 'bob' | 'carol', browser = 'main') {
  const c = client(browser);
  await c.signIn(user, { password: `${user}-dev-pw` });
  await until(() => c.home!.omemoReady.value !== undefined);
  expect(c.home!.omemoReady.value).toBe(true);
  return c;
}

describe('OMEMO', () => {
  beforeAll(async () => {
    // Devices from earlier runs are gone with their memory stores: start
    // each account's device list afresh, as if it were a new account.
    for (const u of ['alice', 'bob'] as const) {
      const c = await signedIn(u);
      await publishDevices(c.home!.connection!, [c.home!.omemo!.own.value!.device]);
      c.suspend();
      await pause();
    }
    opened.splice(0);
  }, 60000);
  beforeEach(pause);
  afterEach(() => {
    for (const c of opened.splice(0)) c.suspend();
  });

  it('chats encrypted 1:1 both ways, with corrections and receipts', async () => {
    const a = await signedIn('alice');
    const b = await signedIn('bob');
    const toBob = a.home!.open('bob@localhost');
    // On by default: bob has a device.
    await until(() => toBob.encrypt.value);
    const text = `secret ${crypto.randomUUID()}`;
    toBob.send(text);
    await until(() => last(toBob)?.delivery === 'sent' || last(toBob)?.delivery === 'delivered');
    expect(toBob.encryptError.value).toBeUndefined();

    const fromAlice = b.home!.open('alice@localhost');
    await until(() => last(fromAlice)?.body === text);
    expect(last(fromAlice)!.encryption).toBe('blind');
    expect(fromAlice.messages.value.some((m) => m.body === OMEMO_FALLBACK)).toBe(false);
    await until(() => last(toBob)?.delivery === 'delivered');

    // Bob answers encrypted without being asked to.
    expect(fromAlice.encrypt.value).toBe(true);
    fromAlice.send('reply 1');
    fromAlice.send('reply 2');
    await until(() => last(toBob)?.body === 'reply 2');
    expect(
      toBob.messages.value.filter((m) => m.body.startsWith('reply')).map((m) => m.encryption),
    ).toEqual(['blind', 'blind']);

    toBob.correct(
      toBob.messages.value.find((m) => m.body === text)!,
      `${text} (fixed)`,
    );
    await until(() =>
      fromAlice.messages.value.some((m) => m.body === `${text} (fixed)` && m.edited),
    );

    // The archive gives the same device its history back, from what it kept
    // (the browser closed and reopened; signing out would forget it all).
    a.suspend();
    await pause();
    const a2 = await signedIn('alice');
    const again = a2.home!.open('bob@localhost');
    await again.loadOlder(20);
    const bodies = again.messages.value.map((m) => m.body);
    expect(bodies).toContain(`${text} (fixed)`);
    expect(bodies).toContain('reply 1');
    expect(bodies).toContain('reply 2');
    expect(bodies).not.toContain(OMEMO_FALLBACK);
  }, 60000);

  it('a new device gets messages sent after it appears, not before', async () => {
    const a = await signedIn('alice');
    const b = await signedIn('bob');
    const before = `before ${crypto.randomUUID()}`;
    const toAlice = b.home!.open('alice@localhost');
    await until(() => toAlice.encrypt.value);
    toAlice.send(before);
    await until(() => last(a.home!.open('bob@localhost'))?.body === before);

    // A second browser for alice: its own device, announced through PEP.
    const laptop = await signedIn('alice', `laptop-${crypto.randomUUID()}`);
    const laptopId = laptop.home!.omemo!.own.value!.device;
    await until(() => false, 1500).catch(() => undefined);
    const after = `after ${crypto.randomUUID()}`;
    toAlice.send(after);
    const onLaptop = laptop.home!.open('bob@localhost');
    await until(() => last(onLaptop)?.body === after);
    expect(last(onLaptop)!.encryption).toBe('blind');
    // Both of alice's devices got it.
    await until(() => last(a.home!.open('bob@localhost'))?.body === after);

    // From the archive, the new device can read only what was sent to it.
    await onLaptop.loadOlder(20);
    const old = onLaptop.messages.value.find((m) => m.encryption === 'failed');
    expect(old?.body).toBe('This message was not encrypted for this device.');
    expect(onLaptop.messages.value.some((m) => m.body === before)).toBe(false);

    // What the laptop sends reaches bob and alice's other device (as a carbon).
    onLaptop.send('from the laptop');
    await until(() => last(b.home!.open('alice@localhost'))?.body === 'from the laptop');
    await until(() => last(a.home!.open('bob@localhost'))?.body === 'from the laptop');
    expect(last(a.home!.open('bob@localhost'))!.outgoing).toBe(true);

    // Remove the laptop from alice's list for later tests.
    const c = a.home!.connection!;
    await publishDevices(
      c,
      (await fetchDevices(c, 'alice@localhost')).filter((d) => d !== laptopId),
    );
  }, 60000);

  it('lists fingerprints, and holds new keys back once a contact is verified', async () => {
    const a = await signedIn('alice');
    const b = await signedIn('bob');
    const fp = a.home!.omemo!.own.value!.fingerprint;
    const seen = await b.home!.omemo!.deviceInfo(b.home!.connection, 'alice@localhost');
    const mine = seen.find((d) => d.fingerprint === fp)!;
    expect(mine).toMatchObject({ trust: 'blind', active: true });
    await b.home!.omemo!.setTrust('alice@localhost', fp, 'verified');

    const toAlice = b.home!.open('alice@localhost');
    await until(() => toAlice.encrypt.value);
    toAlice.send('to a verified contact');
    await until(() => last(a.home!.open('bob@localhost'))?.body === 'to a verified contact');

    // A new, unverified device for alice: bob's next message waits for a decision.
    const phone = await signedIn('alice', `phone-${crypto.randomUUID()}`);
    const phoneFp = phone.home!.omemo!.own.value!.fingerprint;
    await until(() => false, 1500).catch(() => undefined);
    toAlice.send('held back');
    await until(() => last(toAlice)?.delivery === 'failed');
    const err = toAlice.encryptError.value as OmemoError;
    expect(err.code).toBe('undecided');
    expect(err.devices.map((d) => d.fingerprint)).toContain(phoneFp);

    // Distrusting it: messages go to alice's verified device only.
    await b.home!.omemo!.setTrust('alice@localhost', phoneFp, 'distrusted');
    toAlice.send('not to the phone');
    await until(() => last(a.home!.open('bob@localhost'))?.body === 'not to the phone');
    const onPhone = phone.home!.open('bob@localhost');
    await new Promise((r) => setTimeout(r, 1000));
    expect(onPhone.messages.value.some((m) => m.body === 'not to the phone')).toBe(false);

    const c = a.home!.connection!;
    const phoneId = phone.home!.omemo!.own.value!.device;
    await publishDevices(
      c,
      (await fetchDevices(c, 'alice@localhost')).filter((d) => d !== phoneId),
    );
    // Back to blind trust for the next tests.
    await b.home!.omemo!.setTrust('alice@localhost', fp, 'blind');
  }, 60000);

  it('shares files encrypted (aesgcm), the server keeping only ciphertext', async () => {
    const a = await signedIn('alice');
    const b = await signedIn('bob');
    await until(() => !!a.home!.upload.value);
    const conv = a.home!.open('bob@localhost');
    await until(() => conv.encrypt.value);
    const content = `secret file ${crypto.randomUUID()}`;
    await conv.sendFile(
      new File([content], 'plan.txt', { type: 'text/plain' }),
      a.home!.upload.value!,
    );
    const sent = last(conv)!;
    expect(sent.file).toMatch(/^aesgcm:\/\/.*plan\.txt#[0-9a-f]{88}$/);
    expect(sent.delivery).not.toBe('failed');

    const there = b.home!.open('alice@localhost');
    await until(() => last(there)?.file === sent.file);
    expect(last(there)!.encryption).toBe('blind');
    expect(new TextDecoder().decode(await fetchEncryptedFile(sent.file!))).toBe(content);
    const stored = new Uint8Array(await (await fetch(aesgcmSource(sent.file!))).arrayBuffer());
    expect(new TextDecoder().decode(stored)).not.toContain('secret file');
    expect(stored.length).toBe(new TextEncoder().encode(content).length + 16);
  }, 60000);

  it('encrypts in a members-only, non-anonymous room', async () => {
    const a = await signedIn('alice');
    const b = await signedIn('bob');
    const room = `omemo-${crypto.randomUUID().slice(0, 8)}@conference.localhost`;
    await a.home!.join(room, 'alice', { bookmark: false });
    const c = a.home!.connection!;
    const field = (v: string, value: string) =>
      x('field', 'jabber:x:data', { var: v }, x('value', 'jabber:x:data', {}, value));
    await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set', to: room },
        x(
          'query',
          'http://jabber.org/protocol/muc#owner',
          {},
          x(
            'x',
            'jabber:x:data',
            { type: 'submit' },
            field('FORM_TYPE', 'http://jabber.org/protocol/muc#roomconfig'),
            field('muc#roomconfig_membersonly', '1'),
            field('muc#roomconfig_whois', 'anyone'),
          ),
        ),
      ),
    );
    await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'set', to: room },
        x(
          'query',
          'http://jabber.org/protocol/muc#admin',
          {},
          x('item', 'http://jabber.org/protocol/muc#admin', {
            jid: 'bob@localhost',
            affiliation: 'member',
          }),
        ),
      ),
    );
    // Rejoin so the room's features are read again after the change.
    a.home!.leave(room);
    await pause();
    await a.home!.join(room, 'alice', { bookmark: false });
    await b.home!.join(room, 'bob', { bookmark: false });
    await until(() => a.home!.room(room)?.omemo && b.home!.room(room)?.omemo);
    await until(() => a.home!.room(room)!.occupants.some((o) => o.nick === 'bob' && o.jid));

    await a.home!.setEncrypted(room, true);
    const conv = a.home!.open(room, 'room');
    const text = `room secret ${crypto.randomUUID()}`;
    conv.send(text);
    const there = b.home!.open(room, 'room');
    await until(() => last(there)?.body === text);
    expect(last(there)!.encryption).toBe('blind');
    expect(last(there)!.from).toBe(`${room}/alice`);
    // Our own reflected copy is recognised, not shown twice.
    await until(() => last(conv)?.delivery === 'sent');
    expect(conv.messages.value.filter((m) => m.body === text)).toHaveLength(1);

    a.home!.leave(room);
    b.home!.leave(room);
  }, 60000);

  // Against Syndace's python-omemo (OMEMO 2 preferred, 0.3 too), signed in as carol:
  // make omemo-interop starts it and sets OMEMO_BOT.
  const interop = process.env['OMEMO_BOT'] ? it : it.skip;
  interop(
    'interoperates with python-omemo, sessions started from either side',
    async () => {
      // A new device of ours: the bot starts the session (checking our signed prekey).
      const first = await signedIn('alice', `interop-${crypto.randomUUID()}`);
      const firstId = first.home!.omemo!.own.value!.device;
      const conv = first.home!.open('carol@localhost');
      await first.home!.setEncrypted('carol@localhost', false);
      conv.send('start');
      await until(
        () => conv.messages.value.some((m) => m.body === 'hello from python-omemo'),
        20000,
      );
      expect(
        conv.messages.value.find((m) => m.body === 'hello from python-omemo')!.encryption,
      ).toBe('blind');
      // ...and answers in it.
      await first.home!.setEncrypted('carol@localhost', true);
      conv.send('reply in their session');
      await until(
        () => conv.messages.value.some((m) => m.body === 'echo: reply in their session'),
        20000,
      );

      // Another new device: this time we start the session (checking the bot's signature).
      const second = await signedIn('alice', `interop-${crypto.randomUUID()}`);
      const secondId = second.home!.omemo!.own.value!.device;
      const conv2 = second.home!.open('carol@localhost');
      await second.home!.setEncrypted('carol@localhost', true);
      const text = `from us first ${crypto.randomUUID()}`;
      conv2.send(text);
      await until(() => last(conv2)?.body === `echo: ${text}`, 20000);
      expect(last(conv2)!.encryption).toBe('blind');
      for (let i = 0; i < 3; i++) conv2.send(`more ${i}`);
      await until(() => last(conv2)?.body === 'echo: more 2', 20000);
      expect(conv2.messages.value.filter((m) => m.body.startsWith('echo: more'))).toHaveLength(3);

      const c = first.home!.connection!;
      await publishDevices(
        c,
        (await fetchDevices(c, 'alice@localhost')).filter((d) => d !== firstId && d !== secondId),
      );
      await publishDevices2(
        c,
        (await fetchDevices2(c, 'alice@localhost')).filter((d) => d !== firstId && d !== secondId),
      );
    },
    90000,
  );
});
