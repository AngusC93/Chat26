# @xmppd/chat-widget

`<xmpp-chat-widget>` is a single chat on any web page. It holds one conversation (a contact or a group chat) and covers sign-in, end-to-end encryption (OMEMO) and its trust prompts. It is a standard Web Component, so it works in plain HTML, React, Vue, Svelte or Angular without a framework adapter.

```html
<script src="https://chat.example.com/chat/widget.js"></script>

<xmpp-chat-widget with="support@example.com" style="height: 520px"></xmpp-chat-widget>
```

You can get it in two ways:

- **From the XMPP server.** Chat26 serves the script at `/chat/widget.js`, and it updates with the server. The element connects to the server it was loaded from, unless the `server` attribute names another.
- **From npm.** Install `@xmppd/chat-widget`, then `import '@xmppd/chat-widget'` in your bundle (`widget.esm.js`), or copy `widget.js` and load it as a classic script. Set the `server` attribute, because the script can't tell which server you mean.

The bundle includes everything it needs (Lit, the XMPP library and OMEMO). The build fails if it grows past 80 KiB gzipped.

## Attributes and properties

| Attribute      | Property      | Meaning                                                                                                                                 |
| -------------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `server`       | `server`      | Web host of the XMPP server, `host` or `host:port`. Defaults to the host the script came from.                                          |
| `with`         | `with`        | Address of the contact or group chat to show. Group chats are detected automatically and joined with the user's local part as nickname. |
| `theme`        | `theme`       | `dark` (default), `light` or `system`.                                                                                                  |
| `isolated`     | `isolated`    | Runs the chat inside an iframe served by the XMPP server. See [Inline or isolated](#inline-or-isolated).                                |
| `sso-redirect` | `ssoRedirect` | A page on your origin where the single sign-on popup returns. Defaults to the current page. It must load `widget.js`. Inline mode only. |

You can change `with` and `theme` at any time. The widget switches conversation or theme without signing in again.

## Methods

| Method      | Does                                                                                                                                                       |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `open(jid)` | Shows the conversation with `jid`, the same as setting `with`.                                                                                             |
| `signIn()`  | Starts sign-in. When single sign-on is the only method, this opens the provider's popup. Call it from a click handler, or the browser may block the popup. |
| `signOut()` | Signs out: revokes this browser's sign-in token on the server, takes this browser off the account's encryption devices and deletes its keys.               |

## Events

The events are DOM `CustomEvent`s on the element. They bubble and cross shadow roots.

| Event       | `detail`                                                                                                         |
| ----------- | ---------------------------------------------------------------------------------------------------------------- |
| `signedin`  | `{ jid }`: the account that signed in, including a silent sign-in when the page reloads.                         |
| `signedout` | none. Also sent when the server ends the session (a ban, or the account removed); the widget then shows sign-in. |
| `unread`    | `{ count }`: unread messages in the open conversation.                                                           |
| `message`   | `{ from, body, outgoing, encrypted, time }`: each incoming message as it is shown. `time` is an ISO 8601 string. |

```js
const chat = document.querySelector('xmpp-chat-widget');
chat.addEventListener('unread', (e) => (badge.textContent = e.detail.count));
```

`widget.d.ts` types the element, its events and the `HTMLElementTagNameMap` entry.

### React

React 19 passes properties and attributes to custom elements directly. Attach event listeners through a ref:

```jsx
import '@xmppd/chat-widget';

function Chat({ peer }) {
  const ref = useRef(null);
  useEffect(() => {
    const w = ref.current;
    const onUnread = (e) => setUnread(e.detail.count);
    w.addEventListener('unread', onUnread);
    return () => w.removeEventListener('unread', onUnread);
  }, []);
  return <xmpp-chat-widget ref={ref} server="chat.example.com" with={peer} theme="dark" />;
}
```

### Angular

Add `CUSTOM_ELEMENTS_SCHEMA` to the component that uses the element, then bind it like any element: `<xmpp-chat-widget [attr.with]="peer" (unread)="onUnread($event)">`. For the full client as Angular components, use `@xmppd/chat` (`<xc-client>`) instead.

## Inline or isolated

**Inline** is the default. The chat runs in your page's JavaScript context:

- Your page's scripts can read the messages and the OMEMO keys, because they share an origin with them. **Only use inline mode on pages whose scripts you trust as much as the chat itself.**
- The WebSocket connects from your origin. Add your origin to the server's `web.allowed_origins` (admin console → Settings), or the server refuses the connection.
- Your Content Security Policy must allow the connection, for example `connect-src wss://chat.example.com https://chat.example.com`. Single sign-on also needs the identity provider in `connect-src`.
- For single sign-on, register your page (or your `sso-redirect` page) as a redirect URI of the web client (`chat_client.sso.client_id`) at the identity provider.
- Keys and the sign-in token live in your origin's IndexedDB. Each origin counts as a separate device of the user.

**Isolated** (`<xmpp-chat-widget isolated>`) renders an iframe of `https://<server>/chat/widget`. The chat runs on the XMPP server's origin:

- Your page can't read the messages or keys. It talks to the chat only through the element's attributes, methods and events, which travel over `postMessage`.
- Add your origin to the server's `web.frame_ancestors`. Otherwise the browser refuses to show the frame.
- Single sign-on returns to `https://<server>/chat/widget`, so that URL must be a redirect URI at the identity provider. You don't need to register your own origin.
- Browsers partition storage in third-party iframes by top-level site. Every site that embeds the widget is therefore a separate device of the user, with its own sign-in token and its own OMEMO keys, and each asks the user to sign in once.
- CSS custom properties don't cross into the iframe. Only `theme` applies.

## Theming

Inline mode reads these custom properties from the element. Set them on the element or on any ancestor:

```css
xmpp-chat-widget {
  --xw-accent: #0b7a75; /* buttons, links */
  --xw-on-accent: #fff; /* text on accent */
  --xw-out: #d8f3f1; /* your own messages */
  --ds-font: 'Inter', sans-serif;
}
```

The element also accepts the design-system tokens of the Chat26 consoles (`--ds-surface`, `--ds-text`, `--ds-border` and so on). The defaults use `light-dark()`, so each token covers both themes. Give the element a height. It fills its box and scrolls inside.

## The iframe protocol

The `isolated` mode of the element uses this protocol. A page can also frame `https://<server>/chat/widget?origin=<its origin>&with=<jid>&theme=dark` itself and talk to it directly:

- Commands to the frame: `frame.contentWindow.postMessage({ type: 'xmppd-widget', command, arg }, 'https://<server>')`. `command` is `open` (with `arg` a JID), `theme` (with `arg` the theme), `signIn` or `signOut`.
- Events from the frame: `{ type: 'xmppd-widget', event, detail }`, with the same names and details as the DOM events. Check `e.origin` and `e.source` before trusting them.

The frame accepts commands only from its parent window, with the origin given in `origin`. It posts events only to that origin, and the browser enforces this. The server's `frame-ancestors` policy decides which origins can frame it at all.

## Server checklist

| You use       | Server setting                       | Identity provider                            |
| ------------- | ------------------------------------ | -------------------------------------------- |
| Inline mode   | `web.allowed_origins` += your origin | Redirect URI: your page or `sso-redirect`    |
| Isolated mode | `web.frame_ancestors` += your origin | Redirect URI: `https://<server>/chat/widget` |
| Either        | `chat_client.enabled` on             |                                              |

## Examples

`web/examples/` in the Chat26 repository has two working host pages: a plain HTML page (inline and `?mode=isolated`) and a Vite + React app. `web/examples/README.md` explains how to run them against the dev stack.
