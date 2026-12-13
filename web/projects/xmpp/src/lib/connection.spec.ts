import { describe, expect, it } from 'vitest';
import { Connection } from './connection';
import { XmlElement, parseXml, x } from './xml';

const FRAMING = 'urn:ietf:params:xml:ns:xmpp-framing';
const SM = 'urn:xmpp:sm:3';

/**
 * A server like Isode M-Link: legacy SASL, resource binding, and stream
 * management with acknowledgements only (<enabled/> without an id).
 */
function ackOnlyServer() {
  const got: XmlElement[] = [];
  let authed = false;
  class FakeSocket {
    readyState = 1;
    onopen: (() => void) | null = null;
    onmessage: ((ev: { data: string }) => void) | null = null;
    onclose: (() => void) | null = null;
    onerror: (() => void) | null = null;
    constructor() {
      server.socket = this;
      setTimeout(() => this.onopen?.());
    }
    /** Each frame in its own task, as browsers deliver them. */
    push(frame: string) {
      setTimeout(() => this.onmessage?.({ data: frame }));
    }
    send(frame: string) {
      const el = parseXml(frame);
      got.push(el);
      if (el.name === 'open') {
        this.push(`<open xmlns='${FRAMING}' from='x' id='s' version='1.0'/>`);
        this.push(
          authed
            ? `<stream:features xmlns:stream='http://etherx.jabber.org/streams'>
                 <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/><sm xmlns='${SM}'/>
               </stream:features>`
            : `<stream:features xmlns:stream='http://etherx.jabber.org/streams'>
                 <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>
               </stream:features>`,
        );
      } else if (el.name === 'auth') {
        authed = true;
        this.push(`<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>`);
      } else if (el.name === 'iq') {
        const bind = el.child('bind', 'urn:ietf:params:xml:ns:xmpp-bind');
        const jid =
          bind && `<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>me@x/r</jid></bind>`;
        this.push(
          `<iq xmlns='jabber:client' type='result' id='${el.attr('id')}'>${jid ?? ''}</iq>`,
        );
      } else if (el.name === 'enable' && el.ns === SM) {
        this.push(`<enabled xmlns='${SM}'/>`);
      }
    }
    close() {
      this.readyState = 3;
      setTimeout(() => this.onclose?.());
    }
  }
  const server = { got, socket: undefined as FakeSocket | undefined, WebSocket: FakeSocket };
  return server;
}

function connection(server: ReturnType<typeof ackOnlyServer>, resumePending?: XmlElement[]) {
  return new Connection({
    url: 'wss://x/xmpp-relay',
    domain: 'x',
    username: 'me',
    credentials: { password: 'pw' },
    agentId: 'a',
    resumePending,
    WebSocket: server.WebSocket as unknown as typeof WebSocket,
  });
}

const tick = () => new Promise((r) => setTimeout(r, 5));
const chat = (id: string) =>
  x('message', 'jabber:client', { to: 'them@x', id }, x('body', 'jabber:client', {}, 'hi'));

describe('Connection with acknowledgement-only stream management', () => {
  it('counts and acknowledges stanzas, keeps unacknowledged messages, and acks before closing', async () => {
    const server = ackOnlyServer();
    const c = connection(server);
    await c.connect();
    expect(c.sm).toEqual({ id: '', inbound: 0, acked: 0, jid: 'me@x/r' });

    server.socket!.push(
      `<message xmlns='jabber:client' from='them@x/r' id='in1'><body>yo</body></message>`,
    );
    server.socket!.push(`<r xmlns='${SM}'/>`);
    await tick();
    expect(server.got.at(-1)!.toString()).toBe(`<a xmlns='${SM}' h='1'/>`);

    c.send(chat('m1'));
    c.send(chat('m2'));
    expect(c.pending().map((s) => s.attr('id'))).toEqual(['m1', 'm2']);
    server.socket!.push(`<a xmlns='${SM}' h='1'/>`);
    await tick();
    expect(c.pending().map((s) => s.attr('id'))).toEqual(['m2']);

    const before = server.got.length;
    c.close();
    expect(server.got.slice(before).map((e) => e.name)).toEqual(['a', 'close']);
  });

  it('sends unacknowledged messages again on the next session', async () => {
    const server = ackOnlyServer();
    const c = connection(server, [
      chat('m2'),
      x('iq', 'jabber:client', { type: 'get', id: 'old' }),
    ]);
    await c.connect();
    const resent = server.got.filter((e) => e.name === 'message' || e.attr('id') === 'old');
    expect(resent.map((e) => e.attr('id'))).toEqual(['m2']);
  });
});
