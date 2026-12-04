import { describe, expect, it } from 'vitest';
import { bareJid, jidEquals, jidToString, parseJid, tryParseJid } from './jid';

describe('jid', () => {
  it('parses and normalises', () => {
    expect(parseJid('Alice@Example.COM./Phone')).toEqual({
      local: 'alice',
      domain: 'example.com',
      resource: 'Phone',
    });
    expect(parseJid('example.com')).toEqual({ local: '', domain: 'example.com', resource: '' });
    expect(parseJid('a@b/c/d').resource).toBe('c/d'); // resource may contain /
    expect(parseJid('a@b/x@y').resource).toBe('x@y');
  });

  it('round-trips', () => {
    for (const s of [
      'alice@example.com/phone',
      'example.com',
      'room@conference.example.com/Nick Name',
    ]) {
      expect(jidToString(parseJid(s))).toBe(s);
    }
    expect(jidToString(bareJid(parseJid('a@b/c')))).toBe('a@b');
    expect(jidEquals(parseJid('A@B'), parseJid('a@b'))).toBe(true);
  });

  it('rejects invalid JIDs', () => {
    for (const s of ['', '@example.com', 'a@', 'a@b/', 'a b@c', 'a"b@c', 'a@b c']) {
      expect(tryParseJid(s), s).toBeUndefined();
    }
  });
});
