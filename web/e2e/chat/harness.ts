// Bundled into a page (helpers.ts, harness()): the web client's own
// protocol library, for what the tests do below the UI.
//   - reconnectBench: the browser variant of `xmpp-load -mode reconnect`,
//     from opening the WebSocket to ready to send, three ways; the timings
//     include the browser's WebSocket and WebCrypto (perf.spec.ts);
//   - resetOmemo: empties an account's OMEMO device list and deletes its
//     bundles, so the devices of earlier runs' browser profiles do not pile
//     up (reset.setup.ts).
import {
  Connection,
  deleteBundle,
  ownBundleNodes,
  publishDevices,
  type ConnectionOptions,
  type FastToken,
} from '@xmppd/xmpp';

interface Times {
  cold: number[];
  fast: number[];
  resume: number[];
}

declare global {
  interface Window {
    reconnectBench(o: {
      user: string;
      password: string;
      n: number;
      pauseMs: number;
    }): Promise<Times>;
    resetOmemo(o: { user: string; password: string }): Promise<number>;
  }
}

const URL = 'wss://localhost:5443/xmpp-websocket';

window.resetOmemo = async ({ user, password }) => {
  const c = new Connection({
    url: URL,
    domain: 'localhost',
    username: user,
    credentials: { password },
    agentId: crypto.randomUUID(),
    tag: 'e2e',
  });
  await c.connect();
  try {
    await publishDevices(c, []);
    const nodes = await ownBundleNodes(c);
    for (const id of nodes) await deleteBundle(c, id);
    return nodes.length;
  } finally {
    c.close();
  }
};

window.reconnectBench = async ({ user, password, n, pauseMs }) => {
  const base: Omit<ConnectionOptions, 'credentials'> = {
    url: URL,
    domain: 'localhost',
    username: user,
    agentId: crypto.randomUUID(),
    tag: 'perf',
  };
  const times: Times = { cold: [], fast: [], resume: [] };
  // Every login counts towards the server's per-address rate (password,
  // FAST and resumption alike): pause between them, outside the timing.
  const timed = async (c: Connection, into: number[]) => {
    const start = performance.now();
    await c.connect();
    into.push(performance.now() - start);
    await new Promise((r) => setTimeout(r, pauseMs));
    return c;
  };

  // Cold: a password login (SCRAM, a directory bind), paced for the server's
  // per-address login rate.
  let token: FastToken | undefined;
  for (let i = 0; i < n; i++) {
    const c = new Connection({ ...base, credentials: { password } });
    c.on('fast', (t) => (token = t));
    await timed(c, times.cold);
    c.close();
  }
  if (!token) throw new Error('the server issued no FAST token');

  // FAST: the token, SASL2 and Bind2 in one round trip.
  const withToken = () => {
    const c = new Connection({ ...base, credentials: { fast: token } });
    c.on('fast', (t) => (token = t)); // rotated now and then
    return c;
  };
  for (let i = 0; i < n; i++) (await timed(withToken(), times.fast)).close();

  // Resume: drop the WebSocket, come back with the token and the stream id.
  let c = withToken();
  await c.connect();
  for (let i = 0; i < n; i++) {
    const sm = c.sm!;
    c.drop();
    await new Promise((r) => setTimeout(r, 50));
    const next = new Connection({
      ...base,
      credentials: { fast: token },
      resume: sm,
      resumePending: c.pending(),
    });
    next.on('fast', (t) => (token = t));
    await timed(next, times.resume);
    if (!next.resumed) throw new Error('the session was not resumed');
    c = next;
  }
  c.close();
  return times;
};
