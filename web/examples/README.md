# Embedding examples

These are host pages that embed `<xmpp-chat-widget>` the way another site would: on a different origin from the XMPP server. They are for development only and are not part of the Chat26 build.

| Page     | Shows                                                                                                                                                                                                                                       |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `plain/` | A plain HTML page that loads `widget.js` from the server. It has an event log, an unread badge, and buttons that call `open()`, switch the theme and call `signOut()`. Add `?mode=isolated` to run the same page in isolated (iframe) mode. |
| `react/` | A Vite + React 19 app that imports the widget's ES module and uses it with props and ref event listeners.                                                                                                                                   |

## Run against the dev stack

```sh
make dev-up dev-init ui    # dev stack, users, and the client built into Chat26
make dev-run               # in another terminal: https://localhost:5443

cd web
node projects/widget/build.mjs                        # dist/widget, which the React example imports
(cd examples/react && npm install && npm run build)   # → examples/react/dist
node examples/serve.mjs 5450                          # https://localhost:5450/plain/ and /react/
```

The dev configuration (`deploy/dev/runtime.json` and the Dex config) allows `https://localhost:5450` in `web.allowed_origins` and `web.frame_ancestors`, and registers the redirect URIs that single sign-on needs. To see how a site that isn't allowed fails, serve the examples on another port: `node examples/serve.mjs 5451`.

- Inline mode can't connect.
- Isolated mode is refused by `frame-ancestors`.

Sign in as `alice` / `alice-dev-pw`, and chat with `bob` (`bob-dev-pw`) in the full client at `https://localhost:5443/chat/`.
