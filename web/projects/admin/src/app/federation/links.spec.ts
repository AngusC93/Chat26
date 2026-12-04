import { describe, expect, it } from 'vitest';
import { Link } from '../api';
import { policySummary, remoteDomains, transportOf, trustOf } from './links';

const base: Link = {
  id: 'x',
  direction: 'out',
  local: 'example.com',
  remote: 'peer.example',
  domains: [],
  established: true,
  bidi: true,
  direct_tls: false,
  tls_version: 'TLS 1.3',
  cipher: 'TLS_AES_128_GCM_SHA256',
  cert_valid: true,
  addr: '192.0.2.1:5269',
  since: '2026-12-04T00:00:00Z',
  last_active: '2026-12-04T00:00:00Z',
  stanzas_in: 0,
  stanzas_out: 0,
};

describe('trustOf', () => {
  it('is ok for certificate-authenticated links', () => {
    const l = {
      ...base,
      domains: [{ local: 'example.com', remote: 'peer.example', method: 'certificate' as const }],
    };
    expect(trustOf(l).status).toBe('ok');
  });
  it('warns about dialback on any domain of the link', () => {
    const l = {
      ...base,
      direction: 'in' as const,
      domains: [
        { local: 'example.com', remote: 'a.example', method: 'certificate' as const },
        { local: 'example.com', remote: 'b.example', method: 'dialback' as const },
      ],
    };
    expect(trustOf(l).label).toBe('Dialback');
  });
  it('warns about an outgoing link whose peer certificate is not valid', () => {
    expect(trustOf({ ...base, cert_valid: false }).status).toBe('warn');
  });
  it('shows links still negotiating', () => {
    expect(trustOf({ ...base, established: false }).label).toBe('Negotiating');
  });
});

describe('remoteDomains', () => {
  it('lists authenticated domains once each, else the claimed one', () => {
    expect(remoteDomains(base)).toEqual(['peer.example']);
    const multi = {
      ...base,
      domains: [
        { local: 'a', remote: 'x.example', method: 'dialback' as const },
        { local: 'b', remote: 'x.example', method: 'dialback' as const },
      ],
    };
    expect(remoteDomains(multi)).toEqual(['x.example']);
    expect(remoteDomains({ ...base, remote: '' })).toEqual([]);
  });
});

describe('transportOf', () => {
  it('names the TLS mode, version and cipher', () => {
    expect(transportOf({ ...base, direct_tls: true })).toBe(
      'Direct TLS · TLS 1.3 · TLS_AES_128_GCM_SHA256',
    );
  });
});

describe('policySummary', () => {
  it('describes each policy', () => {
    expect(policySummary({ enabled: false, allow_domains: [], deny_domains: ['x'] })).toContain(
      'off',
    );
    expect(policySummary({ enabled: true, allow_domains: ['a', 'b'], deny_domains: [] })).toBe(
      'Only a, b may federate.',
    );
    expect(
      policySummary({ enabled: true, allow_domains: [], deny_domains: ['a', 'b', 'c', 'd'] }),
    ).toBe('Open to every server except a, b, c and 1 more.');
    expect(policySummary({ enabled: true, allow_domains: [], deny_domains: [] })).toBe(
      'Open to every server.',
    );
  });
});
