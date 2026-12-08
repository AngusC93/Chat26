// The full web client at /chat/: two people chatting, single sign-on,
// the file-transfer switch, a second account on Prosody, and sessions the
// server ends.
import { expect, test } from '@playwright/test';

import {
  CHAT,
  keysPublished,
  openChat,
  profile,
  send,
  signInClient,
  users,
  watchErrors,
  withBan,
  withSetting,
} from './helpers';

test('two people chat, end-to-end encrypted, with delivery receipts', async ({ browser }) => {
  const bob = await signInClient(await profile(browser), 'bob');
  await keysPublished(bob);
  const alice = await signInClient(await profile(browser), 'alice');
  const errors = [...watchErrors(alice), ...watchErrors(bob)];

  await openChat(alice, 'bob');
  const text = `hello bob ${Date.now()}`;
  await send(alice, text);

  await openChat(bob, 'alice');
  const received = bob.getByRole('main').locator('li', { hasText: text });
  await expect(received).toBeVisible({ timeout: 15_000 });
  await expect(received.getByRole('img', { name: /End-to-end encrypted/ })).toBeVisible();

  const reply = `hello alice ${Date.now()}`;
  await send(bob, reply);
  await expect(alice.getByRole('main').getByText(reply)).toBeVisible({ timeout: 15_000 });
  await expect(alice.getByRole('main').getByLabel('delivered').first()).toBeVisible();
  expect(errors).toEqual([]);
});

test('single sign-on through the identity provider, then FAST on reload', async ({ browser }) => {
  const page = await (await profile(browser)).newPage();
  await page.goto(CHAT);
  await page.getByRole('button', { name: 'Sign in with Dex' }).click();
  await page.waitForURL(/localhost:5556/);
  await page.locator('input[name=login]').fill(users.alice.user);
  await page.locator('input[name=password]').fill(users.alice.password);
  await page.locator('button[type=submit]').click();
  await expect(page.getByText('alice@localhost').first()).toBeVisible({ timeout: 15_000 });
  // The code is gone from the address bar, and a reload needs no identity provider.
  expect(page.url()).not.toContain('code=');
  const toIdp: string[] = [];
  page.on('request', (r) => r.url().startsWith('https://localhost:5556') && toIdp.push(r.url()));
  await page.reload();
  await expect(page.getByText('alice@localhost').first()).toBeVisible({ timeout: 15_000 });
  expect(toIdp).toEqual([]);
});

test('the file-transfer switch hides and restores the attach button', async ({ browser }) => {
  const page = await signInClient(await profile(browser), 'alice');
  await openChat(page, 'bob');
  await expect(page.getByRole('button', { name: 'Attach a file' }).first()).toBeVisible();
  await withSetting(
    (cfg) => (cfg['file_transfer']!['enabled'] = false),
    async () => {
      await page.reload();
      await openChat(page, 'bob');
      await expect(page.getByLabel('File sharing is turned off by your administrator')).toBeVisible(
        { timeout: 15_000 },
      );
      await expect(page.getByRole('button', { name: 'Attach a file' })).toHaveCount(0);
    },
  );
  await page.reload();
  await openChat(page, 'bob');
  await expect(page.getByRole('button', { name: 'Attach a file' }).first()).toBeVisible({
    timeout: 15_000,
  });
});

test('a second account on Prosody, through the relay, and removing it', async ({ browser }) => {
  const page = await signInClient(await profile(browser), 'alice');
  await page.getByRole('button', { name: 'Add account' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Server').fill('127.0.0.1:5322');
  await dialog.getByLabel('Username').fill('pat');
  await dialog.getByLabel('Password').fill('pat-dev-pw');
  await dialog.getByLabel('XMPP domain').fill('prosody.test');
  await dialog.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 30_000 });
  // Prosody has no WebSocket here, so the account goes through Chat26's relay, and says so.
  const list = page.locator('aside.list');
  await expect(list.getByText('pat@prosody.test')).toBeVisible();
  await expect(list.getByText(/via relay/)).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole('note')).toContainText('connects through your home server');

  page.once('dialog', (d) => d.accept());
  await list.getByRole('button', { name: 'Account actions' }).click();
  await page.getByRole('menuitem', { name: 'Remove account' }).click();
  await expect(page.getByText('pat@prosody.test')).toHaveCount(0, { timeout: 15_000 });
});

test('a ban ends the session: back to sign-in, saying why', async ({ browser }) => {
  const page = await signInClient(await profile(browser), 'bob');
  await withBan('bob@localhost', async () => {
    await expect(page.getByText('You were signed out. Sign in again to continue.')).toBeVisible({
      timeout: 30_000,
    });
    await expect(page.getByLabel('Username')).toBeVisible();
  });
});

test('signing out takes this device off the encryption device list', async ({ browser }) => {
  const bob = await signInClient(await profile(browser), 'bob');
  await keysPublished(bob);
  const alice = await signInClient(await profile(browser), 'alice');
  await openChat(alice, 'bob');
  const keysOfBob = async () => {
    await alice.getByRole('button', { name: 'Contact actions' }).click();
    await alice.getByRole('menuitem', { name: 'Encryption keys' }).click();
    const dialog = alice.getByRole('dialog');
    // Loaded: the list has rows (devices, or the "no devices" line).
    await expect(dialog.locator('li').first()).toBeVisible();
    const active = await dialog.locator('li:not(.inactive) code.fp').count();
    await dialog.getByRole('button', { name: 'Close' }).click();
    return active;
  };
  const before = await keysOfBob();
  expect(before).toBeGreaterThan(0);

  await bob.getByRole('button', { name: 'Settings' }).click();
  await bob.getByRole('menuitem', { name: 'Sign out' }).click();
  await expect(bob.getByLabel('Username')).toBeVisible();
  await expect.poll(keysOfBob, { timeout: 15_000 }).toBe(before - 1);
});
