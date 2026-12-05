// Plain Vitest (no Angular) for the framework-free libraries: make ui-test.
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export const alias = {
  '@xmppd/xmpp': fileURLToPath(new URL('./projects/xmpp/src/public-api.ts', import.meta.url)),
  '@xmppd/omemo': fileURLToPath(new URL('./projects/omemo/src/public-api.ts', import.meta.url)),
  '@xmppd/chat-state': fileURLToPath(
    new URL('./projects/chat-state/src/public-api.ts', import.meta.url),
  ),
};

export default defineConfig({
  resolve: { alias },
  test: { include: ['projects/{xmpp,omemo,chat-state}/src/**/*.spec.ts'] },
});
