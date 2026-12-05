// Builds <xmpp-chat-widget> into dist/widget: widget.js (classic script for
// <script src>) and widget.esm.js (for bundlers), and enforces the size budget.
import { build } from 'esbuild';
import { gzipSync } from 'node:zlib';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const out = `${root}dist/widget`;
/** Gzipped bytes widget.js may take. Raise it on purpose, not by accident. */
const BUDGET = Number(process.env.WIDGET_BUDGET ?? 80 * 1024);

const common = {
  loader: { '.css': 'text' },
  entryPoints: [`${root}projects/widget/src/widget.ts`],
  bundle: true,
  minify: true,
  target: 'es2022',
  legalComments: 'linked',
  tsconfig: `${root}projects/widget/tsconfig.json`,
  alias: {
    '@xmppd/xmpp': `${root}projects/xmpp/src/public-api.ts`,
    '@xmppd/omemo': `${root}projects/omemo/src/public-api.ts`,
    '@xmppd/chat-state': `${root}projects/chat-state/src/public-api.ts`,
  },
  logLevel: 'warning',
};
mkdirSync(out, { recursive: true });
await build({ ...common, format: 'iife', outfile: `${out}/widget.js` });
await build({ ...common, format: 'esm', outfile: `${out}/widget.esm.js` });
for (const f of ['package.json', 'README.md', 'widget.d.ts'])
  copyFileSync(`${root}projects/widget/${f}`, `${out}/${f}`);

const size = gzipSync(readFileSync(`${out}/widget.js`)).length;
writeFileSync(`${out}/size.txt`, `${size}\n`);
console.log(
  `widget.js: ${(size / 1024).toFixed(1)} KiB gzipped (budget ${(BUDGET / 1024).toFixed(0)} KiB)`,
);
if (size > BUDGET) {
  console.error('widget.js is over its size budget');
  process.exit(1);
}
