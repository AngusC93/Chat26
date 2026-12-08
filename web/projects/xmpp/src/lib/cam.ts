/**
 * Client access management (XEP-0494): the apps that can reach this account,
 * and revoking them.
 */
import { Connection, NS, StanzaError } from './connection';
import { x } from './xml';

export const NS_CAM = 'urn:xmpp:cam:0';

export interface AccessClient {
  id: string;
  /** Has a session now (or one waiting to resume). */
  connected: boolean;
  firstSeen?: Date;
  lastSeen?: Date;
  software?: string;
  device?: string;
  /** How it signs in: password, grant (single sign-on) and/or fast. */
  auth: string[];
}

/** Lists the account's clients; undefined if the server doesn't offer it. */
export async function listClients(c: Connection): Promise<AccessClient[] | undefined> {
  let r;
  try {
    r = await c.iq(x('iq', NS.client, { type: 'get' }, x('list', NS_CAM)));
  } catch (e) {
    if (e instanceof StanzaError && /service-unavailable|feature-not-implemented/.test(e.condition))
      return undefined;
    throw e;
  }
  const date = (s?: string) => (s && !isNaN(Date.parse(s)) ? new Date(s) : undefined);
  return (r.child('clients', NS_CAM)?.elements() ?? [])
    .filter((e) => e.name === 'client' && e.attr('id'))
    .map((e) => {
      const ua = e.child('user-agent', NS_CAM);
      return {
        id: e.attr('id')!,
        connected: e.attr('connected') === 'true',
        firstSeen: date(e.child('first-seen', NS_CAM)?.text()),
        lastSeen: date(e.child('last-seen', NS_CAM)?.text()),
        software: ua?.child('software', NS_CAM)?.text() || undefined,
        device: ua?.child('device', NS_CAM)?.text() || undefined,
        auth: (e.child('auth', NS_CAM)?.elements() ?? []).map((a) => a.name),
      };
    });
}

/**
 * Revokes a client. 'password' means its sessions and tokens are gone, but
 * it can sign in again until the password is changed.
 */
export async function revokeClient(c: Connection, id: string): Promise<'revoked' | 'password'> {
  try {
    await c.iq(x('iq', NS.client, { type: 'set' }, x('revoke', NS_CAM, { id })));
    return 'revoked';
  } catch (e) {
    if (e instanceof StanzaError && e.stanza.toString().includes('password-reset-required'))
      return 'password';
    throw e;
  }
}
