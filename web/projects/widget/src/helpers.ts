import type { AccountSession, Entry } from '@xmppd/chat-state';
import { NS, x } from '@xmppd/xmpp';

export function messageDetail(m: Entry) {
  return {
    from: m.from,
    body: m.body,
    outgoing: m.outgoing,
    encrypted: !!m.encryption && m.encryption !== 'failed',
    time: m.time.toISOString(),
  };
}

/** Whether jid is a group chat room (its disco#info says MUC). */
export async function isRoom(a: AccountSession, jid: string): Promise<boolean> {
  const c = a.connection;
  if (!c) return false;
  try {
    const r = await c.iq(
      x(
        'iq',
        NS.client,
        { type: 'get', to: jid },
        x('query', 'http://jabber.org/protocol/disco#info'),
      ),
    );
    const q = r.child('query', 'http://jabber.org/protocol/disco#info');
    return !!q
      ?.elements()
      .some((e) => e.name === 'identity' && e.attr('category') === 'conference');
  } catch {
    return false;
  }
}

export function agentId(): string {
  let id = localStorage.getItem('xc.agent');
  if (!id) localStorage.setItem('xc.agent', (id = crypto.randomUUID()));
  return id;
}
