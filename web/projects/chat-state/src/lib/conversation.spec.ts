import { describe, expect, it } from 'vitest';
import { StanzaError, x } from '@xmppd/xmpp';
import type { ChatMessage, Connection, XmlElement } from '@xmppd/xmpp';
import { Conversation } from './conversation';

function fakeConn() {
  const sent: XmlElement[] = [];
  const c = {
    status: 'online',
    address: 'me@x/r',
    send: (s: XmlElement) => sent.push(s),
  } as unknown as Connection;
  return { c, sent };
}

const msg = (p: Partial<ChatMessage>): ChatMessage => ({
  peer: 'them@x',
  from: 'them@x',
  outgoing: false,
  type: 'chat',
  me: false,
  time: new Date(),
  wantsReceipt: false,
  carbon: false,
  ...p,
});

describe('Conversation', () => {
  it('stops paging history when the server keeps no archive, but retries after other errors', async () => {
    let fail: Error = new Error('iq c1 timed out');
    let asked = 0;
    const c = {
      status: 'online',
      address: 'me@x/r',
      on: () => () => undefined,
      iq: async (iq: XmlElement) => {
        // Only archive queries count; the disco for the archive's version fails too.
        if (iq.child('query', 'http://jabber.org/protocol/disco#info')) throw fail;
        asked++;
        throw fail;
      },
    } as unknown as Connection;
    const conv = new Conversation('them@x', 'chat', () => c);
    await conv.loadOlder();
    expect(conv.complete.value).toBe(false);
    fail = new StanzaError(
      x(
        'iq',
        'jabber:client',
        { type: 'error' },
        x(
          'error',
          'jabber:client',
          { type: 'cancel' },
          x('service-unavailable', 'urn:ietf:params:xml:ns:xmpp-stanzas'),
        ),
      ),
    );
    await conv.loadOlder();
    expect(conv.complete.value).toBe(true);
    await conv.loadOlder();
    expect(asked).toBe(2);
  });

  it('shows sent messages at once and marks them delivered on a receipt', () => {
    const { c, sent } = fakeConn();
    const conv = new Conversation('them@x', 'chat', () => c);
    conv.send('hello');
    expect(conv.messages.value).toHaveLength(1);
    const id = sent[0]!.attr('id')!;
    expect(sent[0]!.child('origin-id', 'urn:xmpp:sid:0')?.attr('id')).toBe(id);
    conv.receive(msg({ receiptFor: id }));
    expect(conv.messages.value[0]!.delivery).toBe('delivered');
  });

  it('drops duplicates by archive id and by sender id', () => {
    const conv = new Conversation('them@x', 'chat', () => undefined);
    expect(conv.receive(msg({ id: 'a', stanzaId: 's1', body: 'one' }))).toBe(true);
    expect(conv.receive(msg({ id: 'b', stanzaId: 's1', body: 'one' }))).toBe(false);
    expect(conv.receive(msg({ id: 'a', body: 'one' }))).toBe(false);
    expect(conv.messages.value).toHaveLength(1);
    expect(conv.unread.value).toBe(1);
  });

  it('applies corrections only from the original sender', () => {
    const conv = new Conversation('them@x', 'chat', () => undefined);
    conv.receive(msg({ id: 'a', body: 'teh' }));
    conv.receive(msg({ id: 'c1', from: 'mallory@x', replaces: 'a', body: 'evil' }));
    expect(conv.messages.value[0]!.body).toBe('teh');
    conv.receive(msg({ id: 'c2', replaces: 'a', body: 'the' }));
    expect(conv.messages.value[0]!.body).toBe('the');
    expect(conv.messages.value[0]!.edited).toBe(true);
  });

  it('tracks typing and clears it when a message arrives', () => {
    const conv = new Conversation('them@x', 'chat', () => undefined);
    conv.receive(msg({ chatState: 'composing' }));
    expect(conv.typing.value).toBe(true);
    conv.receive(msg({ id: 'm', body: '/me waves', me: true }));
    expect(conv.typing.value).toBe(false);
    expect(conv.messages.value[0]).toMatchObject({ body: 'waves', me: true });
  });

  it('marks a message failed when there is no connection', () => {
    const conv = new Conversation('them@x', 'chat', () => undefined);
    conv.send('lost');
    expect(conv.messages.value[0]!.delivery).toBe('failed');
  });

  it('holds sends until the encryption default is known, then encrypts them', async () => {
    const { c, sent } = fakeConn();
    const conv = new Conversation('them@x', 'chat', () => c);
    conv.crypto = {
      encrypt: async () => ({
        sid: 1,
        iv: new Uint8Array(12),
        keys: [],
        payload: new Uint8Array(1),
      }),
      sent: () => undefined,
    } as unknown as Conversation['crypto'];
    let decide!: () => void;
    conv.decideEncryption(
      new Promise<void>((r) => (decide = r)).then(() => conv.encrypt.set(true)),
    );
    conv.send('first');
    expect(conv.messages.value[0]!.delivery).toBe('sending');
    await Promise.resolve();
    expect(sent).toHaveLength(0);
    decide();
    await new Promise((r) => setTimeout(r));
    expect(sent).toHaveLength(1);
    expect(sent[0]!.child('encrypted', 'eu.siacs.conversations.axolotl')).toBeDefined();
    expect(conv.messages.value[0]).toMatchObject({ encryption: 'verified', delivery: 'sent' });
  });

  it('sends in the clear once decided against encryption', async () => {
    const { c, sent } = fakeConn();
    const conv = new Conversation('them@x', 'chat', () => c);
    conv.decideEncryption(Promise.resolve());
    conv.send('plain');
    await new Promise((r) => setTimeout(r));
    expect(sent).toHaveLength(1);
    expect(conv.messages.value[0]!.delivery).toBe('sent');
    expect(conv.messages.value[0]!.encryption).toBeUndefined();
  });
});
