// A minimal XMPP client for end-to-end tests: STARTTLS, SASL PLAIN, bind,
// then raw stanzas. Enough to put real sessions and rooms on the server.
import { readFileSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';

export const env = {
  host: process.env['XMPP_HOST'] ?? '127.0.0.1',
  port: Number(process.env['XMPP_PORT'] ?? 5222),
  domain: process.env['XMPP_DOMAIN'] ?? 'localhost',
  ca: process.env['XMPP_CA'] ?? '../deploy/dev/certs/ca.crt',
};

export class XmppClient {
  private buf = '';
  private waiters: { re: RegExp; resolve: (m: string) => void }[] = [];
  private constructor(private sock: net.Socket | tls.TLSSocket) {
    this.listen(sock);
  }

  jid = '';

  static async connect(user: string, password: string, resource: string): Promise<XmppClient> {
    const raw = net.connect(env.port, env.host);
    await new Promise<void>((ok, fail) => raw.once('connect', ok).once('error', fail));
    const c = new XmppClient(raw);
    c.open();
    await c.wait(/<\/stream:features>/);
    c.send(`<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`);
    await c.wait(/<proceed[^>]*\/>/);
    raw.removeAllListeners('data');
    const secure = tls.connect({
      socket: raw,
      servername: env.domain,
      ca: readFileSync(env.ca),
      minVersion: 'TLSv1.3',
    });
    await new Promise<void>((ok, fail) => secure.once('secureConnect', ok).once('error', fail));
    c.sock = secure;
    c.buf = '';
    c.listen(secure);
    c.open();
    await c.wait(/<\/stream:features>/);
    const plain = Buffer.from(`\0${user}\0${password}`).toString('base64');
    c.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>${plain}</auth>`);
    const r = await c.wait(/<(success|failure)[\s\S]*?(\/>|<\/\1>)/);
    if (!r.startsWith('<success')) throw new Error(`login failed: ${r}`);
    c.open();
    await c.wait(/<\/stream:features>/);
    c.send(
      `<iq type='set' id='bind'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>${resource}</resource></bind></iq>`,
    );
    const bound = await c.wait(/<iq[^>]*id='bind'[\s\S]*?<\/iq>/);
    c.jid = /<jid>([^<]+)<\/jid>/.exec(bound)?.[1] ?? '';
    c.send(`<presence/>`);
    return c;
  }

  send(xml: string): void {
    this.sock.write(xml);
  }

  /** Waits for a match in what the server has sent, consuming up to it. */
  wait(re: RegExp, timeoutMs = 10_000): Promise<string> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error(`timed out waiting for ${re}; have ${this.buf.slice(-500)}`)),
        timeoutMs,
      );
      this.waiters.push({ re, resolve: (m) => (clearTimeout(timer), resolve(m)) });
      this.check();
    });
  }

  close(): void {
    this.sock.end(`</stream:stream>`);
  }

  private open(): void {
    this.send(
      `<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='${env.domain}' version='1.0'>`,
    );
  }

  private listen(s: net.Socket): void {
    s.setEncoding('utf8');
    s.on('data', (d: string) => {
      this.buf += d;
      this.check();
    });
    s.on('error', () => {});
  }

  private check(): void {
    for (let i = 0; i < this.waiters.length; i++) {
      const w = this.waiters[i];
      const m = w.re.exec(this.buf);
      if (m) {
        this.buf = this.buf.slice(m.index + m[0].length);
        this.waiters.splice(i--, 1);
        w.resolve(m[0]);
      }
    }
  }
}
