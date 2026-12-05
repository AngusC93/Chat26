import { describe, expect, it } from 'vitest';
import { nameHue, styleBody, styleLine } from './styling';

describe('message styling (XEP-0393)', () => {
  it('styles spans only at word boundaries', () => {
    expect(styleLine('a *b* _c_ ~d~ `e`')).toEqual([
      { kind: 'text', text: 'a ' },
      { kind: 'strong', text: 'b' },
      { kind: 'text', text: ' ' },
      { kind: 'emphasis', text: 'c' },
      { kind: 'text', text: ' ' },
      { kind: 'strike', text: 'd' },
      { kind: 'text', text: ' ' },
      { kind: 'code', text: 'e' },
    ]);
    // Not styling: inside words, unmatched, or with spaces next to the markers.
    for (const t of ['2*3*4', 'snake_case_name', '* not *', '*open', '**'])
      expect(styleLine(t)).toEqual([{ kind: 'text', text: t }]);
  });

  it('reads preformatted blocks and quotes', () => {
    expect(styleBody('> q1\n> q2\nx\n```\n*raw*\n```')).toEqual([
      {
        kind: 'quote',
        blocks: [
          { kind: 'para', spans: [{ kind: 'text', text: 'q1' }] },
          { kind: 'para', spans: [{ kind: 'text', text: 'q2' }] },
        ],
      },
      { kind: 'para', spans: [{ kind: 'text', text: 'x' }] },
      { kind: 'pre', text: '*raw*' },
    ]);
  });

  it('gives the XEP-0392 hue', async () => {
    // Test vector from XEP-0392 §13.1: "Romeo" → 327.255249°.
    expect(await nameHue('Romeo')).toBeCloseTo(327.255249, 3);
  });
});
