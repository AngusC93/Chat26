// Performance budgets on the dev server, in Chromium:
//   - reconnect: cold (password), FAST and stream resumption, timed by the
//     client's own Connection (harness.ts), like xmpp-load -mode reconnect;
//   - send-to-render: from Enter in one client to the message on screen in
//     another, end-to-end encrypted (the first message, which sets up the
//     OMEMO sessions, apart from the rest).
// Budgets are p99 in milliseconds, overridable as PERF_<NAME>_P99_MS; a local
// dev stack has room to spare, so a failure means a real regression.
import { expect, test } from '@playwright/test';

import { ALLOWED, harness, keysPublished, openChat, profile, signInClient, users } from './helpers';

const budget = (name: string, ms: number) =>
  Number(process.env[`PERF_${name.toUpperCase().replace(/-/g, '_')}_P99_MS`] ?? ms);

// Measured on the dev stack (WSL2, Chromium, 2026-12): cold, FAST and
// resume p50 ~18-20 ms, p99 under 50 ms with the odd outlier to ~140 ms;
// send-to-render p50 ~100-145 ms, p99 ~150-180 ms; the first message, which
// builds an OMEMO session with each of the other side's devices, ~250 ms
// with a few devices and ~530 ms with 25.
const BUDGETS = {
  cold: budget('cold', 250),
  fast: budget('fast', 250),
  resume: budget('resume', 250),
  'first-message': budget('first-message', 2000),
  'send-to-render': budget('send-to-render', 400),
};

function percentile(xs: number[], p: number): number {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]!;
}

function report(name: keyof typeof BUDGETS, xs: number[]): void {
  const line = `${name}: n=${xs.length} p50=${percentile(xs, 50).toFixed(1)} ms p99=${percentile(xs, 99).toFixed(1)} ms (budget ${BUDGETS[name]} ms)`;
  console.log(line);
  test.info().annotations.push({ type: 'perf', description: line });
  expect(percentile(xs, 99), line).toBeLessThanOrEqual(BUDGETS[name]);
}

test('reconnect: cold, FAST and resume', async ({ browser }) => {
  test.setTimeout(120_000);
  const page = await (await profile(browser)).newPage();
  // An origin the server accepts WebSockets from.
  await page.goto(`${ALLOWED}/plain/`);
  await page.addScriptTag({ content: await harness() });
  const times = await page.evaluate(
    (o) => window.reconnectBench(o),
    // The dev server allows 5 password logins a second per address.
    { user: users.carol.user, password: users.carol.password, n: 30, pauseMs: 250 },
  );
  report('cold', times.cold);
  report('fast', times.fast);
  report('resume', times.resume);
});

test('send-to-render, end-to-end encrypted', async ({ browser }) => {
  test.setTimeout(120_000);
  const bob = await signInClient(await profile(browser), 'bob');
  await keysPublished(bob);
  const alice = await signInClient(await profile(browser), 'alice');
  await openChat(alice, 'bob');
  await openChat(bob, 'alice');
  await expect(bob.getByRole('textbox', { name: /message/i })).toBeVisible();

  // Bob's page checks every frame for the messages on screen (the time a
  // message is first painted); both pages share the clock. The run id keeps
  // earlier runs' messages, still in the history, out of it.
  const run = `perf${Date.now()}`;
  await bob.evaluate((run) => {
    const seen: Record<string, number> = {};
    (window as unknown as { seen: typeof seen }).seen = seen;
    const re = new RegExp(`${run}-(\\d+)-x`, 'g');
    const check = () => {
      for (const m of (document.querySelector('main')?.innerText ?? '').matchAll(re))
        seen[m[1]!] ??= Date.now();
      requestAnimationFrame(check);
    };
    check();
  }, run);

  const box = alice.getByRole('textbox', { name: /message/i });
  const sentAt: Record<string, number> = {};
  const n = 50;
  for (let i = 0; i < n; i++) {
    await box.fill(`${run}-${i}-x`);
    sentAt[i] = await box.evaluate((el) => {
      const t = Date.now();
      el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      return t;
    });
    // One at a time: this measures latency, not throughput.
    await bob
      .waitForFunction(
        (k) => (window as unknown as { seen: Record<string, number> }).seen[k] !== undefined,
        String(i),
        { timeout: 10_000 },
      )
      .catch(async (e) => {
        console.log(
          `message ${i} not seen; bob's main:`,
          (await bob.locator('main').innerText()).slice(-400),
        );
        throw e;
      });
  }
  const seen = await bob.evaluate(
    () => (window as unknown as { seen: Record<string, number> }).seen,
  );
  const times = Object.keys(sentAt).map((k) => seen[k]! - sentAt[k]!);
  // The first message sets up the sessions; the rest are the steady state.
  report('first-message', times.slice(0, 1));
  report('send-to-render', times.slice(1));
});
