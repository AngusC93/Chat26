/**
 * A small, namespace-aware XML element model for XMPP's restricted XML
 * (RFC 6120 §11): no DTDs, comments or processing instructions. It runs the
 * same in browsers and Node, which has no DOMParser.
 */
export class XmlElement {
  readonly children: (XmlElement | string)[] = [];

  constructor(
    readonly name: string,
    /** The element's namespace URI. */
    readonly ns: string,
    readonly attrs: Record<string, string> = {},
  ) {}

  /** The first child element with this name (and namespace, if given). */
  child(name: string, ns?: string): XmlElement | undefined {
    return this.elements().find((e) => e.name === name && (ns === undefined || e.ns === ns));
  }

  elements(): XmlElement[] {
    return this.children.filter((c): c is XmlElement => typeof c !== 'string');
  }

  /** Concatenated text of direct text children. */
  text(): string {
    return this.children.filter((c): c is string => typeof c === 'string').join('');
  }

  attr(name: string): string | undefined {
    return this.attrs[name];
  }

  append(...kids: (XmlElement | string | undefined | null | false)[]): this {
    for (const k of kids) if (k !== undefined && k !== null && k !== false) this.children.push(k);
    return this;
  }

  /** Serializes, declaring xmlns only where it differs from parentNs. */
  toString(parentNs = ''): string {
    let s = '<' + this.name;
    if (this.ns !== parentNs) s += ` xmlns='${escape(this.ns)}'`;
    for (const [k, v] of Object.entries(this.attrs)) s += ` ${k}='${escape(v)}'`;
    if (this.children.length === 0) return s + '/>';
    s += '>';
    for (const c of this.children) s += typeof c === 'string' ? escape(c) : c.toString(this.ns);
    return s + `</${this.name}>`;
  }
}

/** Builds an element: x('message', 'jabber:client', {to}, x('body', ...), 'text'). */
export function x(
  name: string,
  ns: string,
  attrs: Record<string, string | number | undefined> = {},
  ...children: (XmlElement | string | undefined | null | false)[]
): XmlElement {
  const a: Record<string, string> = {};
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined) a[k] = String(v);
  return new XmlElement(name, ns, a).append(...children);
}

export function escape(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/'/g, '&apos;')
    .replace(/"/g, '&quot;');
}

const ENTITIES: Record<string, string> = { lt: '<', gt: '>', amp: '&', apos: "'", quot: '"' };

function unescape(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-z]+);/g, (m, e: string) => {
    if (e[0] === '#') {
      const cp = e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return String.fromCodePoint(cp);
    }
    const r = ENTITIES[e];
    if (r === undefined) throw new Error(`xml: unknown entity ${m}`);
    return r;
  });
}

const XML_NS = 'http://www.w3.org/XML/1998/namespace';

/**
 * Parses one complete element. outer holds namespace bindings in scope
 * (prefix '' is the default namespace), e.g. from a stream header.
 */
export function parseXml(src: string, outer: Record<string, string> = {}): XmlElement {
  let pos = 0;
  const fail = (msg: string): never => {
    throw new Error(`xml: ${msg} at ${pos}`);
  };
  const skipWs = () => {
    while (pos < src.length && /\s/.test(src[pos]!)) pos++;
  };
  if (src.startsWith('<?xml')) {
    pos = src.indexOf('?>') + 2;
    if (pos < 2) fail('bad declaration');
  }

  const parseElement = (scope: Map<string, string>): XmlElement => {
    skipWs();
    if (src[pos] !== '<') fail('expected <');
    pos++;
    const nameMatch = /^[^\s/>]+/.exec(src.slice(pos));
    if (!nameMatch) fail('expected a name');
    const qname = nameMatch![0];
    pos += qname.length;
    const raw: [string, string][] = [];
    for (;;) {
      skipWs();
      if (src.startsWith('/>', pos) || src[pos] === '>') break;
      const m = /^([^\s=/>]+)\s*=\s*(?:'([^']*)'|"([^"]*)")/.exec(src.slice(pos));
      if (!m) fail('bad attribute');
      raw.push([m![1]!, unescape(m![2] ?? m![3] ?? '')]);
      pos += m![0].length;
    }
    // A Map and Object.fromEntries, so names such as __proto__ stay plain keys.
    const sc = new Map(scope);
    for (const [k, v] of raw) {
      if (k === 'xmlns') sc.set('', v);
      else if (k.startsWith('xmlns:')) sc.set(k.slice(6), v);
    }
    const kept: [string, string][] = [];
    for (const [k, v] of raw) {
      if (k === 'xmlns' || k.startsWith('xmlns:')) continue;
      const colon = k.indexOf(':');
      if (colon >= 0 && k.slice(0, colon) !== 'xml' && !sc.has(k.slice(0, colon)))
        fail(`unbound prefix in ${k}`);
      kept.push([k, v]);
    }
    const attrs: Record<string, string> = Object.fromEntries(kept);
    const colon = qname.indexOf(':');
    const prefix = colon >= 0 ? qname.slice(0, colon) : '';
    const local = colon >= 0 ? qname.slice(colon + 1) : qname;
    const ns = prefix === 'xml' ? XML_NS : sc.get(prefix);
    if (ns === undefined) fail(`unbound prefix ${prefix}`);
    const el = new XmlElement(local, ns!, attrs);
    if (src.startsWith('/>', pos)) {
      pos += 2;
      return el;
    }
    pos++; // >
    for (;;) {
      if (pos >= src.length) fail(`unclosed <${qname}>`);
      if (src.startsWith('</', pos)) {
        const end = src.indexOf('>', pos);
        if (src.slice(pos + 2, end).trim() !== qname)
          fail(`mismatched </${src.slice(pos + 2, end)}>`);
        pos = end + 1;
        return el;
      }
      if (src.startsWith('<![CDATA[', pos)) {
        const end = src.indexOf(']]>', pos);
        if (end < 0) fail('unclosed CDATA');
        el.children.push(src.slice(pos + 9, end));
        pos = end + 3;
        continue;
      }
      if (src.startsWith('<!', pos) || src.startsWith('<?', pos)) fail('restricted XML');
      if (src[pos] === '<') {
        el.children.push(parseElement(sc));
        continue;
      }
      const next = src.indexOf('<', pos);
      const text = src.slice(pos, next < 0 ? src.length : next);
      el.children.push(unescape(text));
      pos += text.length;
    }
  };

  const root = parseElement(new Map(Object.entries(outer)));
  skipWs();
  if (pos !== src.length) fail('trailing data');
  return root;
}
