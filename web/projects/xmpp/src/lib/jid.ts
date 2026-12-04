/**
 * Jabber IDs (RFC 7622): localpart@domainpart/resourcepart.
 *
 * Normalisation is the browser-practical subset: the localpart and
 * domainpart are lower-cased with Unicode NFC, and the domain loses a
 * trailing dot. Full PRECIS enforcement stays with the server.
 */
export interface Jid {
  readonly local: string;
  readonly domain: string;
  readonly resource: string;
}

const MAX_PART = 1023;
const LOCAL_FORBIDDEN = /["&'/:<>@\s]/;

/** Parses s, or throws if it is not a valid JID. */
export function parseJid(s: string): Jid {
  let rest = s;
  let resource = '';
  const slash = rest.indexOf('/');
  if (slash >= 0) {
    resource = rest.slice(slash + 1).normalize('NFC');
    rest = rest.slice(0, slash);
    if (resource === '') throw new Error(`empty resource in "${s}"`);
  }
  let local = '';
  const at = rest.indexOf('@');
  if (at >= 0) {
    local = rest.slice(0, at).normalize('NFC').toLowerCase();
    rest = rest.slice(at + 1);
    if (local === '') throw new Error(`empty localpart in "${s}"`);
    if (LOCAL_FORBIDDEN.test(local)) throw new Error(`invalid localpart in "${s}"`);
  }
  const domain = rest.replace(/\.$/, '').normalize('NFC').toLowerCase();
  if (domain === '' || /[\s@/]/.test(domain)) throw new Error(`invalid domain in "${s}"`);
  for (const p of [local, domain, resource]) {
    if (new TextEncoder().encode(p).length > MAX_PART) throw new Error(`part too long in "${s}"`);
  }
  return { local, domain, resource };
}

/** Like parseJid, but returns undefined instead of throwing. */
export function tryParseJid(s: string): Jid | undefined {
  try {
    return parseJid(s);
  } catch {
    return undefined;
  }
}

export function bareJid(j: Jid): Jid {
  return { local: j.local, domain: j.domain, resource: '' };
}

export function jidToString(j: Jid): string {
  let s = j.domain;
  if (j.local) s = `${j.local}@${s}`;
  if (j.resource) s = `${s}/${j.resource}`;
  return s;
}

export function jidEquals(a: Jid, b: Jid): boolean {
  return a.local === b.local && a.domain === b.domain && a.resource === b.resource;
}

/** The normalised bare address of a JID string; s itself if it does not parse. */
export function bare(s: string): string {
  const j = tryParseJid(s);
  return j ? jidToString(bareJid(j)) : s;
}
