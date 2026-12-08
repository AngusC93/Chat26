import { describe, expect, it } from 'vitest';
import { listClients, revokeClient } from './cam';
import { StanzaError, type Connection } from './connection';
import { parseXml, XmlElement } from './xml';

function fake(reply: string): Connection {
  return {
    iq: async (_: XmlElement) => {
      const r = parseXml(reply);
      if (r.attr('type') === 'error') throw new StanzaError(r);
      return r;
    },
  } as unknown as Connection;
}

describe('client access management', () => {
  it('lists clients', async () => {
    const list = await listClients(
      fake(`<iq xmlns='jabber:client' type='result'><clients xmlns='urn:xmpp:cam:0'>
        <client id='a1' connected='true' type='session'><first-seen>2026-12-01T00:00:00Z</first-seen>
          <last-seen>2026-12-08T00:00:00Z</last-seen><auth><password/><fast/></auth>
          <permission status='unrestricted'/><user-agent><software>Gajim</software><device>laptop</device></user-agent>
        </client></clients></iq>`),
    );
    expect(list).toEqual([
      {
        id: 'a1',
        connected: true,
        firstSeen: new Date('2026-12-01T00:00:00Z'),
        lastSeen: new Date('2026-12-08T00:00:00Z'),
        software: 'Gajim',
        device: 'laptop',
        auth: ['password', 'fast'],
      },
    ]);
  });

  it('reports a server without it, and password clients', async () => {
    expect(
      await listClients(
        fake(`<iq xmlns='jabber:client' type='error'><error type='cancel'>
          <service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>`),
      ),
    ).toBeUndefined();
    expect(
      await revokeClient(
        fake(`<iq xmlns='jabber:client' type='error'><error type='cancel'>
          <service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>
          <password-reset-required xmlns='urn:xmpp:cam:0'/></error></iq>`),
        'a1',
      ),
    ).toBe('password');
  });
});
