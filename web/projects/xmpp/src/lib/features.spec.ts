import { describe, expect, it } from 'vitest';
import type { Connection } from './connection';
import { mamNamespace, queryArchive } from './features';
import { XmlElement, parseXml } from './xml';

const DISCO = 'http://jabber.org/protocol/disco#info';

/** A connection whose server archives with the given MAM version. */
function archiveServer(ns: string) {
  const handlers: ((s: XmlElement) => void)[] = [];
  const queries: XmlElement[] = [];
  const deliver = (frame: string) => setTimeout(() => handlers.forEach((h) => h(parseXml(frame))));
  const c = {
    address: 'me@x/r',
    on: (_: string, h: (s: XmlElement) => void) => {
      handlers.push(h);
      return () => handlers.splice(handlers.indexOf(h), 1);
    },
    iq: async (iq: XmlElement) => {
      if (iq.child('query', DISCO))
        return parseXml(
          `<iq xmlns='jabber:client' type='result'><query xmlns='${DISCO}'><feature var='${ns}'/></query></iq>`,
        );
      const q = iq.child('query', ns)!;
      queries.push(q);
      const qid = q.attr('queryid');
      deliver(`<message xmlns='jabber:client' from='me@x'><result xmlns='${ns}' queryid='${qid}' id='a1'>
        <forwarded xmlns='urn:xmpp:forward:0'><delay xmlns='urn:xmpp:delay' stamp='2026-01-01T00:00:00Z'/>
        <message xmlns='jabber:client' from='them@x/r' to='me@x' id='m1'><body>old</body></message></forwarded></result></message>`);
      const fin = `<fin xmlns='${ns}' queryid='${qid}' complete='true'><set xmlns='http://jabber.org/protocol/rsm'><first>a1</first></set></fin>`;
      await new Promise((r) => setTimeout(r, 1));
      if (ns === 'urn:xmpp:mam:2')
        return parseXml(`<iq xmlns='jabber:client' type='result'>${fin}</iq>`);
      // Before mam:2 the fin came in a message after the iq result.
      setTimeout(() => deliver(`<message xmlns='jabber:client' from='me@x'>${fin}</message>`), 5);
      return parseXml(`<iq xmlns='jabber:client' type='result'/>`);
    },
  } as unknown as Connection;
  return { c, queries };
}

describe('queryArchive', () => {
  it('picks the newest archive version a server offers', () => {
    expect(mamNamespace(['urn:xmpp:mam:0', 'urn:xmpp:mam:1'])).toBe('urn:xmpp:mam:1');
    expect(mamNamespace(['urn:xmpp:mam:2', 'urn:xmpp:mam:0'])).toBe('urn:xmpp:mam:2');
    expect(mamNamespace(['muc_open'])).toBeUndefined();
  });

  for (const ns of ['urn:xmpp:mam:2', 'urn:xmpp:mam:1', 'urn:xmpp:mam:0'])
    it(`reads a page from a ${ns} archive`, async () => {
      const { c, queries } = archiveServer(ns);
      const page = await queryArchive(c, { with: 'them@x' });
      expect(queries).toHaveLength(1);
      expect(page.complete).toBe(true);
      expect(page.first).toBe('a1');
      expect(page.messages.map((m) => m.message.attr('id'))).toEqual(['m1']);
    });
});
