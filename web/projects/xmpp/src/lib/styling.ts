/**
 * Message styling (XEP-0393) and consistent colours (XEP-0392).
 */

export type Span =
  | { kind: 'text'; text: string }
  | { kind: 'strong' | 'emphasis' | 'strike' | 'code'; text: string };

export type Block =
  | { kind: 'para'; spans: Span[] }
  | { kind: 'pre'; text: string }
  | { kind: 'quote'; blocks: Block[] };

const DIRECTIVES: Record<string, 'strong' | 'emphasis' | 'strike' | 'code'> = {
  '*': 'strong',
  _: 'emphasis',
  '~': 'strike',
  '`': 'code',
};

/** Inline spans of one line (§5.2). Nesting is flattened: it is rare and risky. */
export function styleLine(line: string): Span[] {
  const out: Span[] = [];
  let plain = '';
  let i = 0;
  while (i < line.length) {
    const ch = line[i]!;
    const kind = DIRECTIVES[ch];
    // An opening directive: at the start or after whitespace, followed by non-whitespace.
    if (kind && (i === 0 || /\s/.test(line[i - 1]!)) && line[i + 1] && !/\s/.test(line[i + 1]!)) {
      // The closing one: preceded by non-whitespace, not directly after the opening.
      let j = i + 2;
      while (j < line.length && !(line[j] === ch && !/\s/.test(line[j - 1]!))) j++;
      if (j < line.length) {
        if (plain) out.push({ kind: 'text', text: plain });
        plain = '';
        out.push({ kind, text: line.slice(i + 1, j) });
        i = j + 1;
        continue;
      }
    }
    plain += ch;
    i++;
  }
  if (plain) out.push({ kind: 'text', text: plain });
  return out;
}

/** Block structure (§5.1): ``` preformatted, > quotes, then lines of spans. */
export function styleBody(body: string): Block[] {
  const lines = body.split('\n');
  const out: Block[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.startsWith('```')) {
      const end = lines.findIndex((l, k) => k > i && l === '```');
      const stop = end < 0 ? lines.length : end;
      out.push({ kind: 'pre', text: lines.slice(i + 1, stop).join('\n') });
      i = stop;
      continue;
    }
    if (line.startsWith('>')) {
      const quoted: string[] = [];
      while (i < lines.length && lines[i]!.startsWith('>'))
        quoted.push(lines[i++]!.replace(/^> ?/, ''));
      i--;
      out.push({ kind: 'quote', blocks: styleBody(quoted.join('\n')) });
      continue;
    }
    out.push({ kind: 'para', spans: styleLine(line) });
  }
  return out;
}

/**
 * XEP-0392 hue (degrees) for a nickname or address: SHA-1 of the UTF-8
 * text, the first two bytes little-endian, scaled to a circle.
 */
export async function nameHue(s: string): Promise<number> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(s)));
  return ((d[0]! | (d[1]! << 8)) / 65536) * 360;
}
