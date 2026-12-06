// <xmpp-chat-widget> on another site's pages (web/examples, served on
// localhost:5450, which the dev server allows, and 5451, which it does not):
// inline and isolated, single sign-on in a popup, sign-out, a ban, React.
import { expect, test } from '@playwright/test';

import {
  ALLOWED,
  DISALLOWED,
  fillSignIn,
  keysPublished,
  openChat,
  profile,
  send,
  signInClient,
  users,
  watchErrors,
  widgetPage,
  withBan,
} from './helpers';

for (const mode of ['inline', 'isolated'] as const) {
  test.describe(`${mode} widget`, () => {
    test('chats with a contact, encrypted from the first message', async ({ browser }) => {
      const bob = await signInClient(await profile(browser), 'bob');
      await keysPublished(bob);
      const { page, root, log } = await widgetPage(await profile(browser), ALLOWED, mode);
      const errors = watchErrors(page);
      await fillSignIn(root, 'alice');
      await expect(log).toContainText('signedin {"jid":"alice@localhost"}', { timeout: 15_000 });
      await expect(root.getByRole('heading', { name: users.bob.name })).toBeVisible();

      const text = `from the ${mode} widget ${Date.now()}`;
      await root.getByRole('textbox').fill(text);
      await root.getByRole('textbox').press('Enter');
      const mine = root.locator('li.out', { hasText: text });
      await expect(mine.getByRole('img', { name: 'End-to-end encrypted' })).toBeVisible();
      await expect(root.getByRole('textbox')).toHaveValue('');

      await openChat(bob, 'alice');
      await expect(bob.getByRole('main').getByText(text)).toBeVisible({ timeout: 15_000 });
      const reply = `reply to ${mode} ${Date.now()}`;
      await send(bob, reply);
      await expect(root.getByText(reply)).toBeVisible({ timeout: 15_000 });
      // The host page hears about it through the element's events.
      await expect(log).toContainText(`"body":"${reply}","outgoing":false,"encrypted":true`);
      await expect(page.locator('#unread')).not.toHaveText('0');
      expect(errors).toEqual([]);
    });

    test('signs in with single sign-on in a popup, then by FAST on reload', async ({ browser }) => {
      const context = await profile(browser);
      const { page, root, log } = await widgetPage(context, ALLOWED, mode);
      const [popup] = await Promise.all([
        context.waitForEvent('page'),
        root.getByRole('button', { name: /Sign in with/ }).click(),
      ]);
      await popup.waitForURL(/localhost:5556/);
      await popup.locator('input[name=login]').fill(users.alice.user);
      await popup.locator('input[name=password]').fill(users.alice.password);
      await popup.locator('button[type=submit]').click();
      await popup.waitForEvent('close', { timeout: 15_000 });
      await expect(log).toContainText('signedin {"jid":"alice@localhost"}', { timeout: 15_000 });
      await page.reload();
      await expect(log).toContainText('signedin {"jid":"alice@localhost"}', { timeout: 15_000 });
    });

    test('signing out leaves nothing of the last user behind', async ({ browser }) => {
      const { page, root, log } = await widgetPage(await profile(browser), ALLOWED, mode);
      await fillSignIn(root, 'alice');
      await expect(log).toContainText('signedin', { timeout: 15_000 });
      await root.getByRole('textbox').fill('an unsent draft');
      await root.getByRole('button', { name: 'Sign out' }).click();
      await expect(log).toContainText('signedout');
      // The host's unread badge is reset before signedout.
      await expect(log).toContainText('unread {"count":0}\nsignedout');
      await expect(page.locator('#unread')).toHaveText('0');

      await fillSignIn(root, 'bob');
      await expect(log).toContainText('signedin {"jid":"bob@localhost"}', { timeout: 15_000 });
      await expect(root.getByRole('textbox')).toHaveValue('');
      // The host page can sign out too.
      await page.locator('#out').click();
      await expect(root.getByLabel('Username')).toBeVisible();
    });

    test('a ban ends the session: back to sign-in, saying why', async ({ browser }) => {
      const { root, log } = await widgetPage(await profile(browser), ALLOWED, mode);
      await fillSignIn(root, 'bob');
      await expect(log).toContainText('signedin', { timeout: 15_000 });
      await withBan('bob@localhost', async () => {
        await expect(root.getByText('You were signed out.', { exact: false })).toBeVisible({
          timeout: 30_000,
        });
        await expect(log).toContainText('signedout');
      });
    });
  });
}

test('on a site that is not allowed, inline cannot connect', async ({ browser }) => {
  const { root } = await widgetPage(await profile(browser), DISALLOWED, 'inline');
  await fillSignIn(root, 'alice');
  await expect(root.getByRole('alert')).toContainText('cannot connect', { timeout: 20_000 });
});

test('on a site that is not allowed, the browser refuses the isolated frame', async ({
  browser,
}) => {
  const page = await (await profile(browser)).newPage();
  const refused: string[] = [];
  page.on('console', (m) => /frame-ancestors/.test(m.text()) && refused.push(m.text()));
  await page.goto(`${DISALLOWED}/plain/?mode=isolated`);
  await expect.poll(() => refused.length, { timeout: 10_000 }).toBeGreaterThan(0);
  await expect(page.frameLocator('xmpp-chat-widget iframe').getByLabel('Username')).toHaveCount(0);
});

test('in a React app: props, events and switching conversations', async ({ browser }) => {
  const bob = await signInClient(await profile(browser), 'bob');
  const page = await (await profile(browser)).newPage();
  const errors = watchErrors(page);
  await page.goto(`${ALLOWED}/react/`);
  const widget = page.locator('xmpp-chat-widget');
  await fillSignIn(widget, 'alice');
  await expect(page.getByTestId('user')).toHaveText(/alice@localhost/, { timeout: 15_000 });
  await keysPublished(page);

  await openChat(bob, 'alice');
  const text = `to react ${Date.now()}`;
  await send(bob, text);
  await expect(page.getByTestId('last')).toContainText(text, { timeout: 15_000 });

  await page.getByRole('button', { name: 'alice' }).click();
  await expect(widget.getByRole('heading', { name: /alice/i })).toBeVisible();
  expect(errors).toEqual([]);
});
