// Helpers for the web chat end-to-end tests (make e2e-chat): signed-in
// pages of the full client and of the widget demo pages, and the admin API
// for the settings and bans the tests change.
import {
  APIRequestContext,
  Browser,
  BrowserContext,
  expect,
  FrameLocator,
  Locator,
  Page,
  request,
} from '@playwright/test';
import { build } from 'esbuild';
import { join } from 'node:path';

export const CHAT = 'https://localhost:5443/chat/';
/** Demo host pages on an origin the dev server allows (web.allowed_origins, frame_ancestors). */
export const ALLOWED = 'https://localhost:5450';
/** The same pages on an origin it does not allow. */
export const DISALLOWED = 'https://localhost:5451';

export const users = {
  alice: { user: 'alice', password: 'alice-dev-pw', name: 'Alice Liddell' },
  bob: { user: 'bob', password: 'bob-dev-pw', name: 'Bob Builder' },
  carol: { user: 'carol', password: 'carol-dev-pw', name: 'Carol' },
} as const;
export type User = keyof typeof users;

/** A fresh browser profile: its own storage, so its own device and sign-in. */
export async function profile(browser: Browser): Promise<BrowserContext> {
  return browser.newContext({ ignoreHTTPSErrors: true });
}

/** Fails the test on uncaught errors and console errors the page did not expect. */
export function watchErrors(page: Page, allow: RegExp[] = []): string[] {
  const errors: string[] = [];
  const add = (m: string) => allow.some((r) => r.test(m)) || errors.push(m);
  page.on('pageerror', (e) => add(e.message));
  page.on('console', (m) => m.type() === 'error' && add(m.text()));
  return errors;
}

/** The full client at /chat/, signed in with a password. */
export async function signInClient(context: BrowserContext, who: User): Promise<Page> {
  const page = await context.newPage();
  await page.goto(CHAT);
  await fillSignIn(page, who);
  await expect(page.getByText(`${who}@localhost`).first()).toBeVisible({ timeout: 15_000 });
  return page;
}

/** The sign-in form, in the full client or in a widget. */
export async function fillSignIn(root: Page | Locator | FrameLocator, who: User): Promise<void> {
  await root.getByLabel('Username').fill(users[who].user);
  await root.getByLabel('Password').fill(users[who].password);
  await root.getByRole('button', { name: 'Sign in', exact: true }).click();
}

/** Opens the conversation with a contact in the full client. */
export async function openChat(page: Page, who: User): Promise<void> {
  await page
    .getByRole('button', { name: new RegExp(users[who].name) })
    .first()
    .click();
}

/** Sends a message from the full client's composer. */
export async function send(page: Page, text: string): Promise<void> {
  const box = page.getByRole('textbox', { name: /message/i });
  await box.fill(text);
  await box.press('Enter');
}

/**
 * A new device publishes its OMEMO keys a moment after signing in; messages
 * sent to the account before that cannot be read on it (as in any OMEMO
 * client). Tests give it that moment before the other side writes.
 */
export const keysPublished = (page: Page) => page.waitForTimeout(2_000);

/** The widget demo page; `root` finds things inside the widget in either mode. */
export async function widgetPage(
  context: BrowserContext,
  origin: string,
  mode: 'inline' | 'isolated',
): Promise<{ page: Page; root: Locator | FrameLocator; log: Locator }> {
  const page = await context.newPage();
  await page.goto(`${origin}/plain/${mode === 'isolated' ? '?mode=isolated' : ''}`);
  const root =
    mode === 'isolated'
      ? page.frameLocator('xmpp-chat-widget iframe')
      : page.locator('xmpp-chat-widget');
  return { page, root, log: page.locator('#log') };
}

// --- the admin API (as the admin the setup project signed in) ---

export async function admin(): Promise<APIRequestContext> {
  return request.newContext({
    baseURL: 'https://localhost:8443',
    ignoreHTTPSErrors: true,
    storageState: 'e2e/.auth/admin.json',
    extraHTTPHeaders: { 'X-Requested-With': 'xmppd-admin' },
  });
}

type Runtime = Record<string, Record<string, unknown>>;

async function putConfig(api: APIRequestContext, cfg: Runtime, comment: string): Promise<void> {
  const cur = await api.get('/api/v1/config');
  expect(cur.status()).toBe(200);
  const r = await api.put('/api/v1/config', {
    headers: { 'If-Match': cur.headers()['etag']! },
    data: { config: cfg, comment },
  });
  expect(r.status(), await r.text()).toBe(200);
}

/** Runs body with a setting changed, and puts the old configuration back after. */
export async function withSetting(
  change: (cfg: Runtime) => void,
  body: () => Promise<void>,
): Promise<void> {
  const api = await admin();
  const start = ((await (await api.get('/api/v1/config')).json()) as { config: Runtime }).config;
  const changed = structuredClone(start);
  change(changed);
  await putConfig(api, changed, 'e2e: chat test');
  try {
    await body();
  } finally {
    await putConfig(api, start, 'e2e: chat test done');
    await api.dispose();
  }
}

/** Runs body with an account banned, and always lifts the ban. */
export async function withBan(target: string, body: () => Promise<void>): Promise<void> {
  const api = await admin();
  const r = await api.post('/api/v1/bans', {
    data: { kind: 'account', target, reason: 'e2e chat test' },
  });
  expect(r.status(), await r.text()).toBeLessThan(300);
  try {
    await body();
  } finally {
    const { bans } = (await (await api.get('/api/v1/bans')).json()) as {
      bans: { id: number; target: string }[];
    };
    for (const b of bans.filter((b) => b.target === target))
      await api.delete(`/api/v1/bans/${b.id}`, { data: { reason: 'e2e cleanup' } });
    await api.dispose();
  }
}

// --- the protocol library in a page (harness.ts) ---

// Playwright runs from web/ (playwright.config.ts).
const web = join(process.cwd(), '/');

/** harness.ts and the libraries it uses, as one script to add to a page. */
export async function harness(): Promise<string> {
  const r = await build({
    entryPoints: [`${web}e2e/chat/harness.ts`],
    bundle: true,
    write: false,
    format: 'iife',
    target: 'es2022',
    alias: {
      '@xmppd/xmpp': `${web}projects/xmpp/src/public-api.ts`,
      '@xmppd/omemo': `${web}projects/omemo/src/public-api.ts`,
    },
    logLevel: 'warning',
  });
  return r.outputFiles[0]!.text;
}
