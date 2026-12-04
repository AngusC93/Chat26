// End-to-end tests of the admin console against a running dev server
// (make dev-init dev-run, with the UI built in: make ui). They sign in
// through Dex with the seeded LDAP admin and change real state, so they
// run one at a time, never against production.
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  reporter: [['list']],
  use: {
    baseURL: process.env['CONSOLE_URL'] ?? 'https://localhost:8443',
    // The dev CA is not in the browser's store; the tests' own XMPP
    // connections do verify it (e2e/xmpp.ts).
    ignoreHTTPSErrors: true,
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'setup', testMatch: /auth\.setup\.ts/ },
    {
      name: 'console',
      testMatch: /.*\.spec\.ts/,
      dependencies: ['setup'],
      use: { storageState: 'e2e/.auth/admin.json' },
    },
  ],
});
