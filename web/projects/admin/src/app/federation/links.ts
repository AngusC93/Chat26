import { Link } from '../api';

/** The remote domains a link carries, for display: authenticated ones, else the one it claimed. */
export function remoteDomains(l: Link): string[] {
  const names = [...new Set(l.domains.map((d) => d.remote))];
  if (names.length) return names;
  return l.remote ? [l.remote] : [];
}

export type Trust = { status: 'ok' | 'warn' | 'fail'; label: string; detail: string };

/**
 * How far this link's peer is trusted. A valid certificate is best; dialback
 * proves control of the domain's DNS only; a link that has not authenticated
 * yet carries nothing.
 */
export function trustOf(l: Link): Trust {
  if (!l.established) {
    return {
      status: 'warn',
      label: 'Negotiating',
      detail: 'Not authenticated yet; no messages flow.',
    };
  }
  const methods = new Set(l.domains.map((d) => d.method));
  if (methods.has('dialback')) {
    return {
      status: 'warn',
      label: 'Dialback',
      detail:
        "The server's certificate is not valid for its domain; it was verified through DNS (XEP-0220) instead.",
    };
  }
  if (l.direction === 'out' && !l.cert_valid) {
    return {
      status: 'warn',
      label: 'Dialback',
      detail:
        "The remote server's certificate is not valid for its domain; it is trusted on DNS alone.",
    };
  }
  return {
    status: 'ok',
    label: 'Certificate',
    detail: 'Authenticated by a certificate valid for the domain.',
  };
}

/** "STARTTLS · TLS 1.3 · TLS_AES_128_GCM_SHA256" */
export function transportOf(l: Link): string {
  const parts = [l.direct_tls ? 'Direct TLS' : 'STARTTLS'];
  if (l.tls_version) parts.push(l.tls_version);
  if (l.cipher) parts.push(l.cipher);
  return parts.join(' · ');
}

/** Policy in words, for the summary card. */
export function policySummary(p: {
  enabled: boolean;
  allow_domains: string[];
  deny_domains: string[];
}): string {
  if (!p.enabled) return 'Federation is off: users can only talk to people on this server.';
  if (p.allow_domains.length) return `Only ${listOf(p.allow_domains)} may federate.`;
  if (p.deny_domains.length) return `Open to every server except ${listOf(p.deny_domains)}.`;
  return 'Open to every server.';
}

function listOf(xs: string[]): string {
  if (xs.length <= 3) return xs.join(', ');
  return `${xs.slice(0, 3).join(', ')} and ${xs.length - 3} more`;
}
