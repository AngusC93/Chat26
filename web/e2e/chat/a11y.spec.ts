// Accessibility: axe-core (WCAG 2.1 A and AA rules) on every screen of the
// full client and the widget, in the dark and light themes, plus the
// keyboard paths a screen reader user depends on.
import AxeBuilder from '@axe-core/playwright';
import { expect, Page, test } from '@playwright/test';

import { ALLOWED, CHAT, fillSignIn, openChat, profile, signInClient, widgetPage } from './helpers';

/** The violations on the page (or inside one element), as readable lines. */
async function audit(page: Page, include?: string): Promise<string[]> {
  let axe = new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']);
  if (include) axe = axe.include(include);
  const { violations } = await axe.analyze();
  return violations.flatMap((v) =>
    v.nodes.map(
      (n) => `${v.id} (${v.impact}) at ${n.target.join(' ')}: ${n.any[0]?.message ?? v.help}`,
    ),
  );
}

/** Dialogs fade in; axe would measure contrast half-way. */
async function dialogOpen(page: Page): Promise<void> {
  await expect(
    page.locator('.mat-mdc-dialog-container.mdc-dialog--open:not(.mdc-dialog--opening)'),
  ).toBeVisible();
}

async function setTheme(page: Page, theme: 'Light' | 'Dark'): Promise<void> {
  await page.getByRole('button', { name: 'Settings' }).click();
  await page.getByRole('menuitem', { name: new RegExp(`^\\s*\\S*\\s*${theme}`) }).click();
}

test('full client: sign-in page', async ({ browser }) => {
  const page = await (await profile(browser)).newPage();
  await page.goto(CHAT);
  await expect(page.getByLabel('Username')).toBeVisible();
  expect(await audit(page)).toEqual([]);
});

for (const theme of ['Dark', 'Light'] as const) {
  test(`full client: conversation and dialogs, ${theme.toLowerCase()} theme`, async ({
    browser,
  }) => {
    const page = await signInClient(await profile(browser), 'alice');
    await setTheme(page, theme);
    await openChat(page, 'bob');
    await expect(page.getByRole('textbox', { name: /message/i })).toBeVisible();
    expect(await audit(page)).toEqual([]);

    await page.getByRole('button', { name: 'Contact actions' }).click();
    await page.getByRole('menuitem', { name: 'Encryption keys' }).click();
    await expect(page.getByRole('dialog').locator('li').first()).toBeVisible();
    await dialogOpen(page);
    expect(await audit(page, 'mat-dialog-container')).toEqual([]);
    await page.keyboard.press('Escape');

    await page.getByRole('button', { name: 'Add account' }).click();
    await expect(page.getByRole('dialog').getByLabel('Server')).toBeVisible();
    await dialogOpen(page);
    expect(await audit(page, 'mat-dialog-container')).toEqual([]);
    await page.keyboard.press('Escape');
  });
}

test('full client: keyboard only, from sign-in to a sent message', async ({ browser }) => {
  const page = await (await profile(browser)).newPage();
  await page.goto(CHAT);
  await page.getByLabel('Username').focus();
  await page.keyboard.type('alice');
  await page.keyboard.press('Tab');
  await page.keyboard.type('alice-dev-pw');
  await page.keyboard.press('Enter');
  await expect(page.getByText('alice@localhost').first()).toBeVisible({ timeout: 15_000 });
  // Tab to the contact, open it, and the message box takes focus.
  const contact = page.getByRole('button', { name: /Bob Builder/ }).first();
  for (let i = 0; i < 40 && !(await contact.evaluate((e) => e === document.activeElement)); i++)
    await page.keyboard.press('Tab');
  await expect(contact).toBeFocused();
  await page.keyboard.press('Enter');
  const box = page.getByRole('textbox', { name: /message/i });
  await expect(box).toBeFocused();
  const text = `by keyboard ${Date.now()}`;
  await page.keyboard.type(text);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('main').getByText(text)).toBeVisible();
  // New messages are announced: the list is a live region.
  await expect(page.locator('[aria-live]').filter({ hasText: text })).toHaveCount(1);
});

for (const theme of ['dark', 'light'] as const) {
  test(`widget: sign-in and conversation, ${theme} theme`, async ({ browser }) => {
    const { page, root } = await widgetPage(await profile(browser), ALLOWED, 'inline');
    await page.evaluate(
      (t) => document.querySelector('xmpp-chat-widget')!.setAttribute('theme', t),
      theme,
    );
    await expect(root.getByLabel('Username')).toBeVisible();
    expect(await audit(page, 'xmpp-chat-widget')).toEqual([]);
    await fillSignIn(root, 'alice');
    await expect(root.getByRole('textbox', { name: /message/i })).toBeVisible({ timeout: 15_000 });
    expect(await audit(page, 'xmpp-chat-widget')).toEqual([]);
  });
}
