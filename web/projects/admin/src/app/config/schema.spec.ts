import { describe, expect, it } from 'vitest';
import { SchemaNode } from '../api';
import { DURATION, changedPaths, kindOf, labelFor, setAt, show } from './schema';

const schema: SchemaNode = {
  type: 'object',
  properties: {
    limits: {
      type: 'object',
      title: 'Limits',
      properties: { c2s_stanza_rate: { type: 'number', title: 'Stanza rate' } },
    },
    ldap: {
      type: 'object',
      title: 'LDAP',
      properties: {
        bind_password: { type: 'object', 'x-secret': true, title: 'Password' },
        vcard_map: {
          type: ['object', 'null'],
          additionalProperties: { type: 'string' },
          title: 'vCard',
        },
      },
    },
  },
};

describe('changedPaths', () => {
  it('finds leaf changes and treats null and [] as equal', () => {
    const a = { limits: { rate: 50, domains: null }, ldap: { pw: { set: true } } };
    const b = { limits: { rate: 75, domains: [] }, ldap: { pw: { set: true } } };
    expect(changedPaths(a, b)).toEqual(['limits.rate']);
  });

  it('treats a secret as one leaf', () => {
    const a = { ldap: { pw: { set: true } } };
    expect(changedPaths(a, { ldap: { pw: { plain: 'x' } } })).toEqual(['ldap.pw']);
    expect(changedPaths(a, { ldap: { pw: { clear: true } } })).toEqual(['ldap.pw']);
    expect(changedPaths(a, { ldap: { pw: { set: true } } })).toEqual([]);
  });

  it('compares lists whole', () => {
    expect(changedPaths({ d: ['a', 'b'] }, { d: ['a', 'c'] })).toEqual(['d']);
  });
});

describe('setAt', () => {
  it('replaces one value and shares the rest', () => {
    const a = { limits: { rate: 50 }, ldap: { urls: ['x'] } };
    const b = setAt(a, ['limits', 'rate'], 75) as typeof a;
    expect(b.limits.rate).toBe(75);
    expect(a.limits.rate).toBe(50);
    expect(b.ldap).toBe(a.ldap);
  });

  it('works inside lists', () => {
    const a = { certs: [{ f: 'a' }, { f: 'b' }] };
    const b = setAt(a, ['certs', 1, 'f'], 'c') as typeof a;
    expect(b.certs.map((c) => c.f)).toEqual(['a', 'c']);
    expect(b.certs[0]).toBe(a.certs[0]);
  });
});

describe('schema helpers', () => {
  it('picks a control for each kind', () => {
    expect(kindOf({ type: 'object', 'x-secret': true })).toBe('secret');
    expect(kindOf({ type: 'string', format: 'duration' })).toBe('duration');
    expect(kindOf({ type: 'string', enum: ['a'] })).toBe('enum');
    expect(kindOf({ type: ['array', 'null'], items: { type: 'string' } })).toBe('strings');
    expect(kindOf({ type: ['array', 'null'], items: { type: 'object' } })).toBe('objects');
    expect(kindOf({ type: ['object', 'null'], additionalProperties: { type: 'string' } })).toBe(
      'map',
    );
    expect(kindOf({ type: 'integer' })).toBe('number');
  });

  it('labels paths, including map keys', () => {
    expect(labelFor(schema, 'limits.c2s_stanza_rate')).toBe('Limits › Stanza rate');
    expect(labelFor(schema, 'ldap.vcard_map.FN')).toBe('LDAP › vCard › FN');
  });

  it('accepts Go durations only', () => {
    for (const ok of ['90s', '5m', '1h30m', '10ms', '1.5s']) expect(DURATION.test(ok)).toBe(true);
    for (const bad of ['90', '5 minutes', '', 'm5']) expect(DURATION.test(bad)).toBe(false);
  });

  it('shows values for people', () => {
    expect(show(null)).toBe('(empty)');
    expect(show(true)).toBe('On');
    expect(show(['a', 'b'])).toBe('a, b');
  });
});
