// Integration tests against the dev stack (make chat-it).
import { defineConfig } from 'vitest/config';
import { alias } from '../../vitest.config.mjs';

export default defineConfig({
  resolve: { alias },
  test: {
    include: ['projects/{xmpp,chat-state}/it/**/*.it.ts'],
    testTimeout: 30000,
    fileParallelism: false,
  },
});
