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
    { name: 'setup', testMatch: /e2e\/auth\.setup\.ts/ },
    {
      name: 'console',
      testMatch: /.*\.spec\.ts/,
      testIgnore: /e2e\/chat\//,
      dependencies: ['setup'],
      use: { storageState: 'e2e/.auth/admin.json' },
    },
    // The web chat client and the widget (make e2e-chat). The admin session
    // from setup is used only to change settings and bans through the API.
    { name: 'chat-setup', testMatch: /e2e\/chat\/.*\.setup\.ts/ },
    {
      name: 'chat',
      testMatch: /e2e\/chat\/.*\.spec\.ts/,
      dependencies: ['setup', 'chat-setup'],
      use: { baseURL: 'https://localhost:5443' },
    },
  ],
  // The widget demo pages, on an origin the dev server allows and one it does not.
  webServer: [5450, 5451].map((port) => ({
    command: `node examples/serve.mjs ${port}`,
    url: `https://localhost:${port}/plain/`,
    ignoreHTTPSErrors: true,
    reuseExistingServer: true,
  })),
});
