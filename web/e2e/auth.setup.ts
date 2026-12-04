import { expect, test as setup } from '@playwright/test';

// Signs in once through Dex (the dev identity provider, backed by the dev
// LDAP) as alice, who is in xmpp-admins, and saves the session for the
// other tests.
setup('sign in as an admin', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Username').fill(process.env['E2E_USER'] ?? 'alice');
  await page.getByLabel('Password').fill(process.env['E2E_PASSWORD'] ?? 'alice-dev-pw');
  await page.getByRole('button', { name: /log ?in/i }).click();
  await expect(page.getByRole('heading', { name: 'Dashboard' })).toBeVisible();
  await page.context().storageState({ path: 'e2e/.auth/admin.json' });
});
