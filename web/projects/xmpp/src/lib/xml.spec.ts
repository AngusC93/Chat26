import { describe, expect, it } from 'vitest';
import { parseXml, x } from './xml';

describe('xml', () => {
  it('parses namespaces, attributes, entities and nesting', () => {
    const e = parseXml(
      `<message xmlns='jabber:client' to="a@b" type='chat'><body>1 &lt; 2 &amp; &#x263A;</body><x:y xmlns:x='urn:x' k='v'/></message>`,
    );
    expect(e.name).toBe('message');
    expect(e.ns).toBe('jabber:client');
    expect(e.attr('to')).toBe('a@b');
    expect(e.child('body')?.text()).toBe('1 < 2 & ☺');
    expect(e.child('y', 'urn:x')?.attr('k')).toBe('v');
    expect(e.child('body', 'jabber:client')).toBeDefined();
  });

  it('resolves prefixes bound outside the element', () => {
    const e = parseXml(
      `<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>`,
      {
        stream: 'http://etherx.jabber.org/streams',
      },
    );
    expect(e.ns).toBe('http://etherx.jabber.org/streams');
    expect(e.child('bind')?.ns).toBe('urn:ietf:params:xml:ns:xmpp-bind');
  });

  it('round-trips through the builder', () => {
    const m = x(
      'message',
      'jabber:client',
      { to: "o'neil@x", id: 1 },
      x('body', 'jabber:client', {}, '<hi> & bye'),
    );
    const s = m.toString();
    expect(s).toBe(
      `<message xmlns='jabber:client' to='o&apos;neil@x' id='1'><body>&lt;hi&gt; &amp; bye</body></message>`,
    );
    expect(parseXml(s).child('body')?.text()).toBe('<hi> & bye');
  });

  it('refuses what XMPP forbids or what is broken', () => {
    for (const bad of [
      `<a xmlns='x'><!-- c --></a>`,
      `<!DOCTYPE a><a/>`,
      `<a xmlns='x'><b></a>`,
      `<p:a/>`,
      `<a xmlns='x'>&bogus;</a>`,
      `<a xmlns='x'/><b/>`,
    ]) {
      expect(() => parseXml(bad), bad).toThrow();
    }
  });
});
