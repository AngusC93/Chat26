import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

// The widget comes from the package build (web/dist/widget, `make ui`), as
// it would from npm as @xmppd/chat-widget.
export default defineConfig({
  base: '/react/',
  plugins: [react()],
  resolve: {
    alias: {
      '@xmppd/chat-widget': fileURLToPath(
        new URL('../../dist/widget/widget.esm.js', import.meta.url),
      ),
    },
  },
});
