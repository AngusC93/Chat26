// Before the chat tests: every test signs in from a fresh browser profile,
// which is a new OMEMO device, and most end without signing out. Start each
// test account's device list afresh, so devices do not pile up run after
// run until the account has no PEP nodes left (100 per account).
import { expect, test as setup } from '@playwright/test';

import { ALLOWED, harness, profile, users } from './helpers';

setup('reset the test accounts’ OMEMO devices', async ({ browser }) => {
  const page = await (await profile(browser)).newPage();
  // An origin the server accepts WebSockets from.
  await page.goto(`${ALLOWED}/plain/`);
  await page.addScriptTag({ content: await harness() });
  for (const u of Object.values(users)) {
    const n = await page.evaluate((o) => window.resetOmemo(o), u);
    console.log(`${u.user}: removed ${n} OMEMO devices`);
    expect(n).toBeGreaterThanOrEqual(0);
  }
});
