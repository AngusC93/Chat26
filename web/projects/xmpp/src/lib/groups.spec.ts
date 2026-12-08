import { describe, expect, it } from 'vitest';
import { parseInvitation, parseOccupantPresence, parseSubject, saveBookmark } from './groups';
import { parseMessage } from './im';
import { StanzaError, type Connection } from './connection';
import { parseXml, XmlElement } from './xml';

describe('groups', () => {
  it('reads occupant presence, ours included, and departures', () => {
    const p = parseXml(`<presence xmlns='jabber:client' from='r@muc.x/Al'>
      <occupant-id xmlns='urn:xmpp:occupant-id:0' id='o1'/>
      <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='owner' role='moderator' jid='al@x/w'/><status code='110'/></x></presence>`);
    expect(parseOccupantPresence(p)).toEqual({
      kind: 'present',
      room: 'r@muc.x',
      self: true,
      occupant: {
        nick: 'Al',
        role: 'moderator',
        affiliation: 'owner',
        jid: 'al@x',
        occupantId: 'o1',
        show: undefined,
      },
    });
    const kicked = parseXml(`<presence xmlns='jabber:client' from='r@muc.x/Al' type='unavailable'>
      <x xmlns='http://jabber.org/protocol/muc#user'><item role='none'/><status code='307'/><status code='110'/></x></presence>`);
    expect(parseOccupantPresence(kicked)).toMatchObject({ kind: 'left', self: true, kicked: true });
    expect(
      parseOccupantPresence(parseXml(`<presence xmlns='jabber:client' from='bob@x/r'/>`)),
    ).toBeUndefined();
  });

  it('reads direct and mediated invitations', () => {
    expect(
      parseInvitation(
        parseXml(
          `<message xmlns='jabber:client' from='al@x/w'><x xmlns='jabber:x:conference' jid='R@muc.x' reason='hi'/></message>`,
        ),
      ),
    ).toEqual({ room: 'r@muc.x', from: 'al@x', reason: 'hi', password: undefined });
    expect(
      parseInvitation(
        parseXml(
          `<message xmlns='jabber:client' from='r@muc.x'><x xmlns='http://jabber.org/protocol/muc#user'><invite from='al@x/w'><reason>join</reason></invite><password>pw</password></x></message>`,
        ),
      ),
    ).toEqual({ room: 'r@muc.x', from: 'al@x', reason: 'join', password: 'pw' });
    expect(
      parseInvitation(
        parseXml(`<message xmlns='jabber:client' from='a@x'><body>hi</body></message>`),
      ),
    ).toBeUndefined();
  });

  it('reads subjects and attachments', () => {
    expect(
      parseSubject(
        parseXml(
          `<message xmlns='jabber:client' from='r@muc.x/Al' type='groupchat'><subject>Plans</subject></message>`,
        ),
      ),
    ).toEqual({ room: 'r@muc.x', subject: 'Plans' });
    const c = { address: 'me@x/w' } as Connection;
    const url = 'https://up.x/a/pic.png';
    const m = parseMessage(
      c,
      parseXml(
        `<message xmlns='jabber:client' from='a@x/p' type='chat'><body>${url}</body><x xmlns='jabber:x:oob'><url>${url}</url></x></message>`,
      ),
    );
    expect(m?.file).toBe(url);
    // Not when the body says something else, or the link is not https.
    const n = parseMessage(
      c,
      parseXml(
        `<message xmlns='jabber:client' from='a@x/p' type='chat'><body>look</body><x xmlns='jabber:x:oob'><url>http://up.x/a</url></x></message>`,
      ),
    );
    expect(n?.file).toBeUndefined();
  });

  it('repairs a bookmarks node made with other settings, then publishes', async () => {
    const sent: XmlElement[] = [];
    let first = true;
    const c = {
      iq: async (e: XmlElement) => {
        sent.push(e);
        if (first) {
          first = false;
          throw new StanzaError(
            parseXml(`<iq xmlns='jabber:client' type='error'><error type='cancel'>
              <conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>`),
          );
        }
        return parseXml(`<iq xmlns='jabber:client' type='result'/>`);
      },
    } as unknown as Connection;
    await saveBookmark(c, 'pep', { room: 'r@muc.x', nick: 'al', autojoin: true }, []);
    expect(sent.map((e) => e.elements()[0]!.elements()[0]!.name)).toEqual([
      'publish',
      'configure',
      'publish',
    ]);
    expect(sent[1]!.toString()).toContain('<value>max</value>');
  });
});
