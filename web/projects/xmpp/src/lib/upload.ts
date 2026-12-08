/**
 * HTTP file upload (XEP-0363) and sharing the link as an attachment
 * (XEP-0066 out-of-band data, the de-facto convention every client reads).
 */
import { Connection, NS } from './connection';
import { NS_IM } from './features';
import { x, XmlElement } from './xml';

export const NS_UPLOAD = 'urn:xmpp:http:upload:0';
export const NS_OOB = 'jabber:x:oob';
/** Chat26's download tickets for marked files (docs/security-compliance.md). */
export const NS_UPLOAD_AUTH = 'urn:xmppd:upload:auth:0';
const DISCO_INFO = 'http://jabber.org/protocol/disco#info';
const DISCO_ITEMS = 'http://jabber.org/protocol/disco#items';

export interface UploadService {
  jid: string;
  /** Largest file the service takes, in bytes, if it says. */
  maxSize?: number;
  /** Marked files need a download ticket (downloadTicket). */
  tickets?: boolean;
}

/**
 * Finds the account's upload service among its server's items. Returns
 * undefined when there is none (e.g. file transfer is switched off).
 */
export async function findUploadService(c: Connection): Promise<UploadService | undefined> {
  const domain = c.address.split('@')[1]!.split('/')[0]!;
  const info = async (jid: string) =>
    (await c.iq(x('iq', NS.client, { type: 'get', to: jid }, x('query', DISCO_INFO)))).child(
      'query',
      DISCO_INFO,
    );
  const candidates = [domain];
  try {
    const items = await c.iq(
      x('iq', NS.client, { type: 'get', to: domain }, x('query', DISCO_ITEMS)),
    );
    for (const i of items.child('query', DISCO_ITEMS)?.elements() ?? [])
      if (i.attr('jid')) candidates.push(i.attr('jid')!);
  } catch {
    /* only the domain itself */
  }
  for (const jid of candidates) {
    let q: XmlElement | undefined;
    try {
      q = await info(jid);
    } catch {
      continue;
    }
    const has = (v: string) =>
      !!q?.elements().some((f) => f.name === 'feature' && f.attr('var') === v);
    if (!q || !has(NS_UPLOAD)) continue;
    let maxSize: number | undefined;
    for (const form of q.elements().filter((e) => e.name === 'x' && e.ns === NS_IM.data)) {
      const fields = form.elements();
      if (
        fields
          .find((f) => f.attr('var') === 'FORM_TYPE')
          ?.child('value')
          ?.text() !== NS_UPLOAD
      )
        continue;
      const v = fields
        .find((f) => f.attr('var') === 'max-file-size')
        ?.child('value')
        ?.text();
      if (v) maxSize = Number(v);
    }
    return { jid, maxSize, tickets: has(NS_UPLOAD_AUTH) };
  }
  return undefined;
}

export interface Slot {
  put: string;
  get: string;
  headers: Record<string, string>;
}

/** Asks the service where to upload the file. */
export async function requestSlot(
  c: Connection,
  service: string,
  file: { name: string; size: number; type?: string },
  label?: XmlElement,
): Promise<Slot> {
  const r = await c.iq(
    x(
      'iq',
      NS.client,
      { type: 'get', to: service },
      x(
        'request',
        NS_UPLOAD,
        {
          filename: file.name,
          size: file.size,
          'content-type': file.type || undefined,
        },
        label,
      ),
    ),
  );
  const slot = r.child('slot', NS_UPLOAD);
  const put = slot?.child('put', NS_UPLOAD);
  const get = slot?.child('get', NS_UPLOAD)?.attr('url');
  if (!put?.attr('url') || !get) throw new Error('upload: no slot');
  const headers: Record<string, string> = {};
  for (const h of put.elements()) {
    const name = h.attr('name') ?? '';
    // Only these may be passed on (XEP-0363 §5), stripped of line breaks.
    if (/^(authorization|cookie|expires)$/i.test(name))
      headers[name] = h.text().replace(/[\r\n]/g, '');
  }
  for (const u of [put.attr('url')!, get])
    if (!u.startsWith('https://')) throw new Error('upload: not https');
  return { put: put.attr('url')!, get, headers };
}

/** Uploads a file (or blob) end to end and returns its download URL. */
export async function uploadFile(
  c: Connection,
  service: UploadService,
  file: Blob & { name?: string },
  fetchFn: typeof fetch = fetch,
  label?: XmlElement,
): Promise<string> {
  if (service.maxSize !== undefined && file.size > service.maxSize)
    throw new Error(`upload: file larger than ${service.maxSize} bytes`);
  const slot = await requestSlot(
    c,
    service.jid,
    { name: file.name || 'file', size: file.size, type: file.type },
    label,
  );
  const r = await fetchFn(slot.put, {
    method: 'PUT',
    body: file,
    headers: { ...slot.headers, ...(file.type ? { 'Content-Type': file.type } : {}) },
  });
  if (!r.ok) throw new Error(`upload: HTTP ${r.status}`);
  return slot.get;
}

/** A message sharing an uploaded file: the URL as body, plus out-of-band data. */
export function fileMessage(
  to: string,
  url: string,
  type: 'chat' | 'groupchat' = 'chat',
  label?: XmlElement,
): XmlElement {
  const id = crypto.randomUUID();
  return x(
    'message',
    NS.client,
    { to, type, id },
    x('body', NS.client, {}, url),
    x('x', NS_OOB, {}, x('url', NS_OOB, {}, url)),
    x('origin-id', 'urn:xmpp:sid:0', { id }),
    type === 'chat' && x('request', 'urn:xmpp:receipts'),
    label,
  );
}

/** Whether url looks like a download link of an Chat26 upload service. */
export function isServerFile(url: string): boolean {
  return /^https:\/\/[^/]+\/upload\/[0-9a-f]{32}\//.test(url);
}

/**
 * Asks the upload service for a short-lived download URL for a marked file.
 * The server refuses (forbidden) when this account isn't cleared for the
 * file's marking.
 */
export async function downloadTicket(c: Connection, service: string, url: string): Promise<string> {
  const r = await c.iq(
    x('iq', NS.client, { type: 'get', to: service }, x('download', NS_UPLOAD_AUTH, { url })),
  );
  const u = r.child('download', NS_UPLOAD_AUTH)?.attr('url');
  if (!u || !u.startsWith('https://')) throw new Error('upload: no download ticket');
  return u;
}
