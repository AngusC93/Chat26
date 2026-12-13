import { describe, expect, it } from 'vitest';
import { Connection, NS } from './connection';
import { parseJid } from './jid';
import { XmlElement, parseXml, x } from './xml';

/** A connection that is online as bob@example.com/web over a fake socket. */
function online(): { c: Connection; sent: string[]; peer: Internals } {
  const sent: string[] = [];
  const c = new Connection({
    url: 'wss://example.com/xmpp',
    domain: 'example.com',
    credentials: { password: 'x' },
    agentId: 'test',
  } as ConstructorParameters<typeof Connection>[0]);
  const peer = c as unknown as Internals;
  peer.ws = {
    readyState: WebSocket.OPEN,
    send: (d: string) => sent.push(d),
    close: () => undefined,
  };
  peer.jid = parseJid('bob@example.com/web');
  c.status = 'online';
  return { c, sent, peer };
}

interface Internals {
  ws: unknown;
  jid: unknown;
  receive(data: string): void;
}

function idOf(sent: string[]): string {
  return parseXml(sent.at(-1)!).attr('id')!;
}

describe('iq replies', () => {
  it('uses ids that cannot be guessed', () => {
    const { c, sent } = online();
    void c.iq(x('iq', NS.client, { type: 'get', to: 'alice@example.com/phone' })).catch(() => {});
    void c.iq(x('iq', NS.client, { type: 'get', to: 'alice@example.com/phone' })).catch(() => {});
    const [a, b] = sent.map((s) => parseXml(s).attr('id')!);
    expect(a).toMatch(/^[0-9a-f-]{36}$/);
    expect(a).not.toBe(b);
    c.close();
  });

  it('ignores a reply from someone other than the addressee', async () => {
    const { c, sent, peer } = online();
    const p = c.iq(x('iq', NS.client, { type: 'get', to: 'upload.example.com' }));
    const id = idOf(sent);
    peer.receive(
      `<iq xmlns='jabber:client' type='result' id='${id}' from='mallory@evil.example/x'><forged/></iq>`,
    );
    peer.receive(
      `<iq xmlns='jabber:client' type='result' id='${id}' from='upload.example.com'><real/></iq>`,
    );
    expect((await p).elements()[0]!.name).toBe('real');
  });

  it('takes replies to our own account from it or our server', async () => {
    const { c, sent, peer } = online();
    for (const from of [
      '',
      "from='bob@example.com'",
      "from='example.com'",
      "from='bob@example.com/web'",
    ]) {
      const p = c.iq(x('iq', NS.client, { type: 'get' }));
      peer.receive(`<iq xmlns='jabber:client' type='result' id='${idOf(sent)}' ${from}/>`);
      await expect(p).resolves.toBeTruthy();
    }
    const p = c.iq(x('iq', NS.client, { type: 'get' }));
    const id = idOf(sent);
    peer.receive(
      `<iq xmlns='jabber:client' type='result' id='${id}' from='bob@example.com/other'/>`,
    );
    peer.receive(`<iq xmlns='jabber:client' type='result' id='${id}' from='alice@example.com'/>`);
    peer.receive(`<iq xmlns='jabber:client' type='result' id='${id}'/>`);
    await expect(p).resolves.toBeTruthy();
  });

  it('matches addresses case-insensitively', async () => {
    const { c, sent, peer } = online();
    const p = c.iq(x('iq', NS.client, { type: 'get', to: 'Alice@Example.com' }));
    peer.receive(
      `<iq xmlns='jabber:client' type='result' id='${idOf(sent)}' from='alice@example.com'/>`,
    );
    await expect(p).resolves.toBeTruthy();
  });
});

describe('stream end', () => {
  it('answers the server closing the stream', () => {
    const { c, sent, peer } = online();
    peer.receive(`<close xmlns='${NS.framing}'/>`);
    expect(parseXml(sent.at(-1)!).name).toBe('close');
    expect(c.status).toBe('closed');
  });
});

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
