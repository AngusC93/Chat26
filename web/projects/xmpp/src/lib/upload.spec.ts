import { describe, expect, it } from 'vitest';
import type { Connection } from './connection';
import { labelElement } from './im';
import {
  downloadTicket,
  fileMessage,
  isServerFile,
  NS_UPLOAD,
  NS_UPLOAD_AUTH,
  requestSlot,
} from './upload';
import { parseXml, XmlElement } from './xml';

/** A connection that records the IQ it is sent and answers with reply. */
function fake(reply: string): { c: Connection; sent: XmlElement[] } {
  const sent: XmlElement[] = [];
  const c = {
    address: 'bob@example.com/web',
    iq: async (e: XmlElement) => {
      sent.push(e);
      return parseXml(reply);
    },
  } as unknown as Connection;
  return { c, sent };
}

const label = labelElement({ id: 'protected', marking: 'PROTECTED' });
const file = 'https://chat.example.com/upload/0123456789abcdef0123456789abcdef/brief.pdf';

describe('upload', () => {
  it('marks the slot request with the label', async () => {
    const { c, sent } = fake(`<iq xmlns='jabber:client' type='result'><slot xmlns='${NS_UPLOAD}'>
      <put url='${file}?sig=x'/><get url='${file}'/></slot></iq>`);
    const slot = await requestSlot(c, 'upload.example.com', { name: 'brief.pdf', size: 5 }, label);
    expect(slot.get).toBe(file);
    const req = sent[0]!.child('request', NS_UPLOAD)!;
    expect(req.child('securitylabel', 'urn:xmpp:sec-label:0')).toBeTruthy();
  });

  it('puts the label on the file message', () => {
    const m = fileMessage('carol@example.com', file, 'chat', label);
    expect(m.child('securitylabel', 'urn:xmpp:sec-label:0')).toBeTruthy();
    expect(
      fileMessage('carol@example.com', file).child('securitylabel', 'urn:xmpp:sec-label:0'),
    ).toBeUndefined();
  });

  it('gets a download ticket, and only https', async () => {
    const { c, sent } = fake(
      `<iq xmlns='jabber:client' type='result'><download xmlns='${NS_UPLOAD_AUTH}' url='${file}?t=1.ab&amp;u=bob'/></iq>`,
    );
    expect(await downloadTicket(c, 'upload.example.com', file)).toBe(`${file}?t=1.ab&u=bob`);
    expect(sent[0]!.child('download', NS_UPLOAD_AUTH)!.attr('url')).toBe(file);
    const bad = fake(
      `<iq xmlns='jabber:client' type='result'><download xmlns='${NS_UPLOAD_AUTH}' url='javascript:x'/></iq>`,
    );
    await expect(downloadTicket(bad.c, 'upload.example.com', file)).rejects.toThrow();
  });

  it('recognises server file links', () => {
    expect(isServerFile(file)).toBe(true);
    expect(isServerFile('https://example.com/a.png')).toBe(false);
    expect(isServerFile('http://chat.example.com/upload/0123456789abcdef0123456789abcdef/x')).toBe(
      false,
    );
  });
});
