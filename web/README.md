# Web

The browser side of Chat26: the admin console, the chat client and the embeddable widget, with the libraries
they share. Angular 22.3 with TypeScript 6.0 (Angular does not support 6.1 or later yet).

## Projects

| Project | What it is |
|---|---|
| `admin` | The admin console, served by the server |
| `chat` | The web chat client, served at `/chat/` |
| `widget` | `<xmpp-chat-widget>`, one conversation for embedding in other sites (`projects/widget/build.mjs`) |
| `xmpp` | Protocol library: connection, SASL2/SCRAM/FAST, stream management, IM, OMEMO wire formats |
| `omemo` | OMEMO cryptography: X3DH, the double ratchet, XEdDSA, OMEMO 0.3 and OMEMO 2 |
| `chat-state` | Accounts, conversations and the OMEMO engine, independent of the UI |
| `chat-ui` | The chat client's Angular components |
| `design-system` | Shared styles and components |

## Build and test

From this directory, after `npm ci`:

```sh
npx ng build admin && npx ng build chat   # the apps
node projects/widget/build.mjs             # the widget bundle
npx ng test design-system --watch=false    # Angular unit tests (also: admin)
npx vitest run                             # library unit tests
```

From the repository root, against the dev stack (`make dev-init`, `make dev-run`):

```sh
make chat-it         # protocol integration tests
make e2e-chat        # chat client and widget end-to-end tests (Playwright)
make omemo-interop   # OMEMO interop with python-omemo
make packages        # the libraries packed into dist/packages (private)
```

The look and layout rules are in the [style guide](projects/design-system/README.md).

See [docs/compliance.md](../docs/compliance.md) for what the client implements, and
[docs/use-cases.md](../docs/use-cases.md) for what is tested.
