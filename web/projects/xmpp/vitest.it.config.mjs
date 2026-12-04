// Integration tests against the dev stack (make chat-it).
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: { include: ['projects/xmpp/it/**/*.it.ts'], testTimeout: 30000, fileParallelism: false },
});
