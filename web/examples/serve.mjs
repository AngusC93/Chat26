// Serves the embedding examples over HTTPS on their own origin, so they
// embed the chat the way another site would. Dev only.
//   node examples/serve.mjs [port]    (default 5450; the dev server allows it)
import { createServer } from 'node:https';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const port = Number(process.argv[2] ?? 5450);
const here = fileURLToPath(new URL('.', import.meta.url));
const certs = fileURLToPath(new URL('../../deploy/dev/certs/', import.meta.url));
// /plain/ is the plain HTML page; /react/ the built React example.
const roots = { plain: join(here, 'plain'), react: join(here, 'react/dist') };
const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
};

createServer(
  { cert: await readFile(join(certs, 'xmpp.crt')), key: await readFile(join(certs, 'xmpp.key')) },
  async (req, res) => {
    const url = new URL(req.url ?? '/', 'https://x');
    const [, top, ...rest] = url.pathname.split('/');
    const root = roots[top ?? ''];
    if (!root) {
      res.writeHead(302, { Location: '/plain/' }).end();
      return;
    }
    let file = normalize(join(root, ...rest));
    if (!file.startsWith(root)) return void res.writeHead(403).end();
    try {
      if ((await stat(file)).isDirectory()) file = join(file, 'index.html');
      res.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream' });
      res.end(await readFile(file));
    } catch {
      res.writeHead(404).end('not found');
    }
  },
).listen(port, '127.0.0.1', () =>
  console.log(`examples on https://localhost:${port}/plain/ and /react/`),
);
