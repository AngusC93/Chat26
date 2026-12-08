# @xmppd/chat

The full Chat26 web chat client as Angular 22 components:

- accounts on several servers;
- contacts, group chats and files;
- OMEMO end-to-end encryption.

It is the same client that Chat26 serves at `/chat/`. To put a single conversation on a page that isn't built with Angular, use `@xmppd/chat-widget` instead.

## Install

```sh
npm install @xmppd/chat @xmppd/chat-state @xmppd/xmpp @xmppd/omemo
```

The peer dependencies are `@angular/core`, `@angular/common`, `@angular/forms` and `@angular/material` 22. The `@xmppd/*` libraries hold the protocol, the encryption and the state. They have no Angular dependency.

## Use

```ts
// app.config.ts
import { provideChat } from '@xmppd/chat';

export const appConfig: ApplicationConfig = {
  providers: [provideChat({ homeHost: 'chat.example.com' })],
};
```

```ts
// a component
import { XcClient } from '@xmppd/chat';

@Component({
  imports: [XcClient],
  template: `<xc-client theme="dark" />`,
  styles: `
    xc-client {
      display: block;
      height: 100%;
    }
  `,
})
export class Messages {}
```

- **`provideChat({ homeHost, homeDomain? })`.** `homeHost` is the web host of the user's home server: `wss://<homeHost>/xmpp-websocket`. Users can add accounts on other servers in the client's settings.
- **`theme`.** One of `dark` (the default), `light` or `system`. It overrides the theme the user chose in the client.
- **Styles.** The components use the Material 3 theme and the `--ds-*` tokens of `@xmppd/design-system`, plus the Material Symbols icon font. In `angular.json`:
  - add `node_modules/@xmppd/design-system/styles` to `stylePreprocessorOptions.includePaths`;
  - copy `material-symbols-outlined.woff2` from the `material-symbols` package into your assets.

  Then, in your global styles, add `@use 'ds'; @include ds.global($fonts: '/fonts/');`, where `$fonts` is the URL path the font is served from. Chat26's own `/chat/` app (`projects/chat` in the repository) is set up this way.

## Server requirements

The client runs on your origin, so the XMPP server must accept it:

- Add your origin to `web.allowed_origins`, so the WebSocket connection is allowed.
- For single sign-on, register your app's base URL as a redirect URI of the web client (`chat_client.sso.client_id`) at the identity provider.
- Allow the server, and the identity provider if used, in your Content Security Policy's `connect-src`.

The client's keys and sign-in tokens are stored in your origin's IndexedDB. Any script on your pages can read them. Embed the client only in an app whose scripts you trust as much as the chat itself.

To keep the chat out of your app's reach, frame `https://<server>/chat/` in an iframe instead, and add your origin to `web.frame_ancestors`.
