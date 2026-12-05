/** Blocking (XEP-0191) with spam and abuse reports (XEP-0377). */
import { Connection, IqRefusal, NS } from './connection';
import { bare, tryParseJid } from './jid';
import { x } from './xml';

export const NS_BLOCK = 'urn:xmpp:blocking';
export const NS_REPORT = 'urn:xmpp:reporting:1';

export async function fetchBlocklist(c: Connection): Promise<string[]> {
  const r = await c.iq(x('iq', NS.client, { type: 'get' }, x('blocklist', NS_BLOCK)));
  return (r.child('blocklist', NS_BLOCK)?.elements() ?? [])
    .map((i) => i.attr('jid'))
    .filter((j): j is string => !!j && !!tryParseJid(j));
}

/**
 * Blocks jid, optionally reporting it to the server's moderators as spam or
 * abuse, with the offending messages' archive ids as evidence.
 */
export async function block(
  c: Connection,
  jid: string,
  report?: { reason: 'spam' | 'abuse'; text?: string; stanzaIds?: { id: string; by: string }[] },
): Promise<void> {
  await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x(
        'block',
        NS_BLOCK,
        {},
        x(
          'item',
          NS_BLOCK,
          { jid: bare(jid) },
          report &&
            x(
              'report',
              NS_REPORT,
              { reason: `urn:xmpp:reporting:${report.reason}` },
              ...(report.stanzaIds ?? []).map((s) => x('stanza-id', 'urn:xmpp:sid:0', s)),
              report.text && x('text', NS_REPORT, {}, report.text),
            ),
        ),
      ),
    ),
  );
}

export async function unblock(c: Connection, jid: string): Promise<void> {
  await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'set' },
      x('unblock', NS_BLOCK, {}, x('item', NS_BLOCK, { jid: bare(jid) })),
    ),
  );
}

/** Blocklist changes from the account's other clients (pushes from our own account only). */
export function watchBlocklist(
  c: Connection,
  on: (change: { blocked?: string[]; unblocked?: string[]; all?: boolean }) => void,
): () => void {
  const handle = (name: 'block' | 'unblock') =>
    c.handleIq(name, NS_BLOCK, (iq) => {
      const from = iq.attr('from');
      if (from && from !== bare(c.address)) throw new IqRefusal('forbidden');
      const jids = (iq.child(name, NS_BLOCK)?.elements() ?? [])
        .map((i) => i.attr('jid'))
        .filter((j): j is string => !!j)
        .map(bare);
      if (name === 'block') on({ blocked: jids });
      else on(jids.length ? { unblocked: jids } : { all: true });
      return undefined;
    });
  const a = handle('block');
  const b = handle('unblock');
  return () => {
    a();
    b();
  };
}
