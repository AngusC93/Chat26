import { describe, expect, it } from 'vitest';
import type { Connection } from './connection';
import { parseMessage, parsePresence, PresenceMap } from './im';
import { parseXml } from './xml';

const c = { address: 'me@x/web' } as Connection;

describe('im', () => {
  it('parses chat messages, receipts, corrections and trusted stanza ids', () => {
    const m = parseMessage(
      c,
      parseXml(`<message xmlns='jabber:client' from='Them@X/phone' to='me@x/web' type='chat' id='m1'>
        <body>/me waves</body><request xmlns='urn:xmpp:receipts'/><composing xmlns='http://jabber.org/protocol/chatstates'/>
        <stanza-id xmlns='urn:xmpp:sid:0' by='me@x' id='good'/><stanza-id xmlns='urn:xmpp:sid:0' by='evil@x' id='bad'/>
        <replace xmlns='urn:xmpp:message-correct:0' id='m0'/></message>`),
    )!;
    expect(m).toMatchObject({
      peer: 'them@x',
      outgoing: false,
      id: 'm1',
      stanzaId: 'good',
      me: true,
      wantsReceipt: true,
      chatState: 'composing',
      replaces: 'm0',
    });
  });

  it('unwraps our own carbons and treats sent ones as outgoing', () => {
    const m = parseMessage(
      c,
      parseXml(`<message xmlns='jabber:client' from='me@x' to='me@x/web'><sent xmlns='urn:xmpp:carbons:2'>
        <forwarded xmlns='urn:xmpp:forward:0'><message xmlns='jabber:client' from='me@x/phone' to='them@x' type='chat' id='z'><body>hi</body></message></forwarded></sent></message>`),
    )!;
    expect(m).toMatchObject({ peer: 'them@x', outgoing: true, carbon: true, body: 'hi' });
  });

  it('ignores errors, headlines and empty messages', () => {
    for (const s of [
      `<message xmlns='jabber:client' from='a@x' type='error'><body>x</body></message>`,
      `<message xmlns='jabber:client' from='a@x' type='headline'><body>x</body></message>`,
      `<message xmlns='jabber:client' from='a@x'/>`,
    ])
      expect(parseMessage(c, parseXml(s))).toBeUndefined();
  });

  it('picks the best resource for presence', () => {
    const pm = new PresenceMap();
    const p = (s: string) => {
      const e = parsePresence(parseXml(s));
      if (e?.kind === 'presence') pm.update(e.info);
    };
    p(`<presence xmlns='jabber:client' from='a@x/1'><show>away</show></presence>`);
    p(`<presence xmlns='jabber:client' from='a@x/2'/>`);
    expect(pm.best('a@x')?.from).toBe('a@x/2');
    p(`<presence xmlns='jabber:client' from='a@x/2' type='unavailable'/>`);
    expect(pm.best('a@x')?.show).toBe('away');
    expect(
      parsePresence(parseXml(`<presence xmlns='jabber:client' from='b@x/r' type='subscribe'/>`)),
    ).toEqual({
      kind: 'subscribe',
      from: 'b@x',
    });
  });
});
