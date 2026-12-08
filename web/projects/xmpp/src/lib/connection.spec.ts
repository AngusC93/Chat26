import { describe, expect, it } from 'vitest';
import { Connection, NS } from './connection';
import { parseJid } from './jid';
import { parseXml, x } from './xml';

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
  redirectTarget(uri: string | undefined): string | undefined;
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

  it('follows redirects only to wss on our own domain', () => {
    const { peer } = online();
    expect(peer.redirectTarget('wss://chat2.example.com/xmpp')).toBe(
      'wss://chat2.example.com/xmpp',
    );
    expect(peer.redirectTarget('wss://example.com:5443/xmpp')).toBe('wss://example.com:5443/xmpp');
    expect(peer.redirectTarget('ws://chat2.example.com/xmpp')).toBeUndefined();
    expect(peer.redirectTarget('wss://evil.example/xmpp')).toBeUndefined();
    expect(peer.redirectTarget('wss://notexample.com/xmpp')).toBeUndefined();
    expect(peer.redirectTarget('nonsense')).toBeUndefined();
  });
});
