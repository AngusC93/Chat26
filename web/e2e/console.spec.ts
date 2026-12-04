import { APIRequestContext, expect, Page, test } from '@playwright/test';

import { env, XmppClient } from './xmpp';

// Seeded LDAP accounts (deploy/dev/ldap/50-seed.ldif); dave is the disabled one.
const bob = { user: 'bob', password: 'bob-dev-pw' };
const carol = { user: 'carol', password: 'carol-dev-pw' };

async function api<T>(request: APIRequestContext, path: string): Promise<T> {
  const r = await request.get(path);
  expect(r.status(), `GET ${path}`).toBe(200);
  return (await r.json()) as T;
}

interface ConfigResponse {
  version: number;
  config: { motd: string };
}

function tile(page: Page, label: string) {
  return page.locator('ds-stat-tile', { hasText: label }).locator('.value');
}

test('the dashboard is live: a new session shows up and goes away', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText('Live', { exact: true })).toBeVisible();
  const sessions = tile(page, 'Online sessions');
  await expect(sessions).not.toHaveText('');
  const before = Number((await sessions.innerText()).replace(/\D/g, '') || 0);

  const c = await XmppClient.connect(bob.user, bob.password, 'e2e-dashboard');
  try {
    await expect(sessions).toHaveText(String(before + 1), { timeout: 10_000 });
  } finally {
    c.close();
  }
  await expect(sessions).toHaveText(String(before), { timeout: 10_000 });
});

test('settings: edit, see it in the history, roll back', async ({ page }) => {
  const start = await api<ConfigResponse>(page.request, '/api/v1/config');
  const text = `End-to-end test ${Date.now()}`;

  await page.goto('/config');
  await page
    .getByRole('navigation', { name: 'Sections' })
    .getByRole('button', { name: /Message of the day/ })
    .click();
  await page.locator('section.form textarea').fill(text);
  await page.getByRole('button', { name: 'Review and save' }).click();
  const review = page.getByRole('dialog');
  await expect(review.getByText('motd')).toBeVisible();
  await review.getByLabel('Comment for the history (optional)').fill('e2e: motd');
  await review.getByRole('button', { name: 'Save and apply' }).click();
  await expect(review).toBeHidden();

  const saved = await api<ConfigResponse>(page.request, '/api/v1/config');
  expect(saved.version).toBe(start.version + 1);
  expect(saved.config.motd).toBe(text);

  await page.goto('/config/versions');
  const newest = page.locator('ol.timeline li').first();
  await expect(newest).toContainText(`Version ${saved.version}`);
  await expect(newest).toContainText('Active');
  await expect(newest).toContainText('e2e: motd');

  await page.goto(`/config/versions/${start.version}`);
  page.once('dialog', (d) => d.accept());
  await page.getByRole('button', { name: /Roll back to this version/ }).click();
  await expect
    .poll(async () => (await api<ConfigResponse>(page.request, '/api/v1/config')).version)
    .toBe(saved.version + 1);
  const restored = await api<ConfigResponse>(page.request, '/api/v1/config');
  expect(restored.config.motd).toBe(start.config.motd);

  await page.goto('/config/versions');
  await expect(page.locator('ol.timeline li').first()).toContainText(
    `restored version ${start.version}`,
  );
});

test('moderation: an account ban refuses sign-in until it is lifted', async ({ page }) => {
  const target = `${bob.user}@${env.domain}`;
  try {
    await page.goto('/moderation');
    const bans = page.locator('section', { has: page.getByRole('heading', { name: 'Bans' }) });
    await bans
      .getByRole('radio', { name: 'Account' })
      .or(bans.getByRole('button', { name: 'Account' }))
      .first()
      .click();
    await bans.getByLabel('Account').fill(target);
    await bans.getByLabel('Reason').fill('e2e test');
    await bans.getByRole('button', { name: 'Ban', exact: true }).click();
    const row = bans.locator('tbody tr', { hasText: target });
    await expect(row).toContainText('e2e test');

    await expect(XmppClient.connect(bob.user, bob.password, 'e2e-banned')).rejects.toThrow(
      /account-disabled/,
    );

    await row.getByRole('button', { name: 'Lift' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Note (optional)').fill('e2e done');
    const [removed] = await Promise.all([
      page.waitForResponse(
        (r) => r.request().method() === 'DELETE' && r.url().includes('/api/v1/bans/'),
      ),
      dialog.getByRole('button', { name: 'Lift' }).click(),
    ]);
    expect(removed.status(), await removed.text()).toBe(204);
    await expect(row).toBeHidden();

    const c = await XmppClient.connect(bob.user, bob.password, 'e2e-unbanned');
    c.close();
  } finally {
    // Never leave a real account banned if the test failed part way.
    const { bans } = await api<{ bans: { id: number; target: string }[] }>(
      page.request,
      '/api/v1/bans',
    );
    for (const b of bans.filter((b) => b.target === target)) {
      await page.request.delete(`/api/v1/bans/${b.id}`, {
        headers: { 'X-Requested-With': 'xmppd-admin' },
        data: { reason: 'e2e cleanup' },
      });
    }
  }
});

test('group chat: destroying a room removes it and tells its occupants', async ({ page }) => {
  const local = `e2e-${Date.now()}`;
  const room = `${local}@conference.${env.domain}`;
  const c = await XmppClient.connect(carol.user, carol.password, 'e2e-room');
  try {
    c.send(`<presence to='${room}/Carol'><x xmlns='http://jabber.org/protocol/muc'/></presence>`);
    await c.wait(/<status code='110'\/>/);

    await page.goto('/rooms');
    await page.getByRole('link', { name: local }).click();
    await expect(page.getByRole('heading', { level: 1 })).toContainText(local);
    await expect(page.getByRole('cell', { name: 'Carol', exact: true })).toBeVisible();
    await page.getByRole('button', { name: 'Destroy room' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByRole('textbox').fill('e2e test');
    await dialog.getByRole('button', { name: 'Destroy' }).click();

    // The occupant is told, with the reason (XEP-0045 §10.9).
    const gone = await c.wait(/<presence[^>]*type='unavailable'[\s\S]*?<\/presence>/);
    expect(gone).toContain('<destroy');
    expect(gone).toContain('e2e test');
  } finally {
    c.close();
  }
  await page.goto('/rooms');
  await expect(page.getByRole('link', { name: local })).toHaveCount(0);
});
