import { describe, expect, it } from 'vitest';
import { bannerParagraphs, directCandidates, hostMeta, isIP, splitServer } from './accounts';

/** A fetch that serves fixed documents by URL. */
function fakeFetch(docs: Record<string, string>): typeof fetch {
  return (async (u: string | URL) => {
    const body = docs[String(u)];
    return body === undefined
      ? new Response('', { status: 404 })
      : new Response(body, { status: 200 });
  }) as typeof fetch;
}

const XRD = (href: string) =>
  `<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'><Link rel='urn:xmpp:alt-connections:websocket' href='${href}'/></XRD>`;

describe('route discovery', () => {
  it('reads host-meta JSON first, then XRD, and only wss://', async () => {
    expect(
      await hostMeta(
        'a.example',
        fakeFetch({
          'https://a.example/.well-known/host-meta.json': JSON.stringify({
            links: [{ rel: 'urn:xmpp:alt-connections:websocket', href: 'wss://a.example/ws' }],
          }),
        }),
      ),
    ).toBe('wss://a.example/ws');
    expect(
      await hostMeta(
        'b.example',
        fakeFetch({ 'https://b.example/.well-known/host-meta': XRD('wss://b.example/xmpp') }),
      ),
    ).toBe('wss://b.example/xmpp');
    // Plain ws:// would send the password in the clear.
    expect(
      await hostMeta(
        'c.example',
        fakeFetch({ 'https://c.example/.well-known/host-meta': XRD('ws://c.example/x') }),
      ),
    ).toBeUndefined();
  });

  it('tries the domain, then the server given, then its default path', async () => {
    const f = fakeFetch({
      'https://chat.example/.well-known/host-meta': XRD('wss://chat.example/ws'),
      'https://10.0.0.5:5443/.well-known/host-meta.json': JSON.stringify({
        links: [{ rel: 'urn:xmpp:alt-connections:websocket', href: 'wss://10.0.0.5:5443/socket' }],
      }),
    });
    expect(
      await directCandidates(
        { id: 'x', username: 'u', domain: 'chat.example', server: '10.0.0.5:5443' },
        f,
      ),
    ).toEqual([
      'wss://chat.example/ws',
      'wss://10.0.0.5:5443/socket',
      'wss://10.0.0.5:5443/xmpp-websocket',
    ]);
    expect(
      await directCandidates(
        { id: 'x', username: 'u', domain: 'd.example', server: '2001:db8::1' },
        f,
      ),
    ).toEqual(['wss://[2001:db8::1]/xmpp-websocket']);
  });

  it('splits server addresses', () => {
    expect(splitServer('host:5222')).toEqual({ host: 'host', port: 5222 });
    expect(splitServer('[2001:db8::1]:5223')).toEqual({ host: '2001:db8::1', port: 5223 });
    expect(splitServer('2001:db8::1')).toEqual({ host: '2001:db8::1' });
    expect(isIP('192.0.2.1') && isIP('2001:db8::1') && !isIP('example.com')).toBe(true);
  });
});

describe('bannerParagraphs', () => {
  it('splits at blank lines and drops empty ones', () => {
    expect(bannerParagraphs('Authorised use only.\r\n\r\nUse is\nmonitored.\n\n \n')).toEqual([
      'Authorised use only.',
      'Use is\nmonitored.',
    ]);
    expect(bannerParagraphs(undefined)).toEqual([]);
  });
});
