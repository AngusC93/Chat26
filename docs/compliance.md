# XEP-0479 compliance checklist (server)

Target: **XMPP Compliance Suites 2023 (XEP-0479 v0.1.0)**, at the **Advanced Server** level for the
Core, Web, IM and Mobile categories. The A/V Calling category is out of scope. Its only
server requirement is XEP-0215 (STUN/TURN discovery), which is a cheap later addition.

Status key: `todo` · `wip` · `done` (meaning a test or compliance-tester result proves it).

For FIPS 140-3 and the Australian ISM (SECRET), see [security-compliance.md](security-compliance.md).

## Core

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Core features | RFC 6120 | ✓ | ✓ | done | c2s: STARTTLS, SASL PLAIN, bind, stanza and stream errors, restricted XML. s2s: STARTTLS, SASL EXTERNAL, SRV lookup with fallback to port 5269, `from`/`to` checks (`invalid-from`, `host-unknown`, `improper-addressing`), no relaying; tested between two servers and against hand-written misbehaving peers. JIDs use RFC 7622 (PRECIS) |
| TLS | RFC 7590 | ✓ | ✓ | done | TLS 1.3 only on every port, c2s and s2s, tested (TLS 1.2 refused). Peer names checked per RFC 9525 / RFC 6120 §13.7.2: DNS-ID, SRV-ID, XmppAddr. Certificates with only the serverAuth usage are accepted from connecting servers |
| Direct TLS | XEP-0368 | – | ✓ | done | c2s (ALPN `xmpp-client`) and s2s (ALPN `xmpp-server`, `_xmpps-server` SRV records preferred at equal priority) |
| Feature discovery | XEP-0030 | ✓ | ✓ | done | disco#info and #items for the server, accounts (bare JID answered by the server), rooms and services. Server items list group chat, upload and connected external components; the `http://jabber.org/protocol/commands` node lists the admin commands a caller may run; the server info carries the XEP-0157 form |
| Feature broadcasts | XEP-0115 | – | ✓ | done | The server asks one client per caps hash, verifies the sha-1 hash (XEP-0115 §5.1, checked against the spec's examples) and caches the features; queried over s2s for remote contacts |
| Server extensibility | XEP-0114 | ✓ | ✓ | done | `server.listeners.component` (meant for loopback; a warning is logged otherwise) and `components` (domain and sealed shared secret). Handshake per §3 compared in constant time; unknown domain `host-unknown`, wrong secret `not-authorized`, a second connection `conflict`, a stanza from outside the component's domain `invalid-from`. Component domains route locally and over federation; stanzas for one that is not connected are bounced with `service-unavailable` |
| Event publishing | XEP-0163 | – | ✓ | done | Auto-create, publish-options (precondition-not-met), items, retract, create, owner configure/delete/purge; presence/open/roster/whitelist access; +notify filtering and last-item on presence (not on presence relayed by group chat rooms); tested locally, across two servers and with Prosody in both directions. Explicit subscriptions are not supported |

## Web

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Web connection mechanisms | RFC 7395 | ✓ | ✓ | done | WebSocket at `/xmpp-websocket`, tested end to end. BOSH (XEP-0206) is intentionally not provided; one provider is enough |
| Connection mechanism discovery | XEP-0156 | – | N/A | done | `/.well-known/host-meta` and `host-meta.json` |

## IM

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Core features | RFC 6121 | ✓ | ✓ | done | §8 delivery rules; roster get/set/push; subscription state machine with stored pending requests; probes; contact and directed presence; roster removal cancels both directions. Tested locally, across two servers and with Prosody. Pre-approval (§3.4) is not offered |
| User avatar compatibility | XEP-0398, XEP-0153 | – | ✓ | done | `urn:xmpp:pep-vcard-conversion:0`. A directory photo, if there is one, is the avatar and is read-only. Otherwise the PEP avatar is the source of truth: a vCard PHOTO set by a client is published to PEP (an empty PHOTO removes it; a vCard without PHOTO leaves it), vCard reads take PHOTO from PEP, and the server puts the current hash in the user's presence, replacing a stale one, and re-sends presence when the avatar changes |
| vcard-temp | XEP-0054 | ✓ | ✓ | done | User vCards merged with fields mapped from LDAP, which are read-only |
| Outbound message sync | XEP-0280 | ✓ | ✓ | done | Sent and received carbons; private, no-copy and chat-state-only messages excluded; tested with Prosody |
| User blocking | XEP-0191 | – | ✓ | done | JID, bare, domain and domain/resource items; pushes; presence on block/unblock; tested over federation |
| Group chat | XEP-0045, XEP-0249 | ✓ | ✓ | done | `conference.<domain>`: join with history and subject, nick changes, multi-session occupants, private messages, mediated invites and declines, password and members-only rooms, kick/ban/role/affiliation lists, owner configuration and destroy, persistent rooms in Postgres, public room directory. Rooms are instant (no locked state at creation); no nickname registration or voice requests. XEP-0249 invites pass through unchanged. Tested locally and across two servers |
| Advanced group chat | XEP-0048, XEP-0313 (MUC), XEP-0402 (+`#compat`), XEP-0410 | – | ✓ | done | XEP-0410 self-ping done (answered by the room, with `#self-ping-optimization`). XEP-0402 `#compat` done: the `urn:xmpp:bookmarks:1` node is the source of truth, Private XML Storage `storage:bookmarks` reads are built from it and writes are synced into it with notifications; `<extensions/>` survive a legacy edit and legacy `<url/>` bookmarks are kept. Legacy bookmarks in PEP (`#compat-pep`) are not offered. Room archives (XEP-0313): groupchat messages with content get a stanza-id by the room and are archived; anyone who could join (occupants, members, everyone in open rooms; never outcasts) can query, with `with` matching occupant JIDs |
| Private data via PubSub | XEP-0223 | – | ✓ | done | Whitelist access with publish-options |
| Private XML storage | XEP-0049 | – | ✓ | done | Any non-reserved namespace; `storage:bookmarks` is synchronised with XEP-0402 bookmarks |
| Stream management | XEP-0198 | – | ✓ | done | Acks and resumption over TCP and WebSocket (and across them). A dropped connection parks the session, which stays available while it waits (`stream.sm_resume_timeout`, or the client's shorter `max`); resuming replaces a connection the server still thinks is live. Unanswered ack requests (60 s) count as a dropped connection. When the window passes or the stream is closed, unacknowledged messages go to offline storage and requests are answered with `service-unavailable`. Kicks and directory disables revoke resumption. Resumption also works inline in SASL2 |
| History storage / retrieval | XEP-0313 | – | ✓ | done | `urn:xmpp:mam:2` and `#extended` (before-id/after-id/ids, flip-page, metadata), RSM paging, preferences (default from `mam.default_policy`), XEP-0334 hints. Messages are stamped before delivery and written in batches (`mam.flush_interval`/`flush_batch`); queries flush first. Retention purge hourly (`mam.retention`); removed users purged when `ldap.archive_on_removal` is purge |
| File upload | XEP-0363 | ✓ | ✓ | done | `upload.<domain>`; HMAC-signed, expiring slot URLs; size and quota limits. **Exception:** while `file_transfer.enabled = false` the server is knowingly not IM-compliant |

Direct file transfer (XEP-0234/0261) is **client-only**. Blocking it server-side when file transfer is
disabled does not affect server compliance.

## Mobile

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Stream management | XEP-0198 | ✓ | ✓ | done | See IM above |
| Client state indication | XEP-0352 | ✓ | ✓ | done | While inactive, presence and chat-state-only messages are held (latest per sender, up to 500) and delivered ahead of the next stanza that matters, or on `<active/>`. Switch: `stream.csi` |
| Third-party push | XEP-0357 | – | ✓ | done | Enable/disable with publish-options; registrations persist per account. A message with content (body, OMEMO, call proposal) for a session waiting to resume, or kept offline while no connected session holds the registration, triggers a summary notification from the bare JID with no sender or text, at most every 10 s per registration. An error from the app server disables the registration |

## Beyond the suite (planned)

- XEP-0388 SASL2 with XEP-0386 Bind2 (inline stream management, carbons, CSI) and XEP-0484 FAST: done. A
  reconnect is TLS plus one round trip, including resumption. FAST offers HT-SHA-256-EXPR (tls-exporter) and
  HT-SHA-256-NONE; tokens need a user-agent id, rotate past half their life (`stream.fast_token_ttl`), honour
  `count` replay protection and `invalidate`, and never touch the directory. Only token IDs are stored; values
  are an HMAC under a key derived from the bootstrap secrets key. Removing or disabling an account in the
  directory revokes its tokens. Bind2 resources are `<tag>.<hash of user-agent id>`, so a reconnecting
  client replaces its old session.
- SCRAM-SHA-1/256/512 and their -PLUS variants (XEP-0440 advertises tls-exporter): done, only while
  `ldap.scram_cache` is on and keys were derived at an earlier PLAIN login. Keys are dropped when the directory's
  pwdChangedTime (or modifyTimestamp) changes, after `ldap.scram_cache_max_age`, and on removal. A client that
  says it could bind but believes the server cannot (`y,,`) is refused. Not done: XEP-0474 SSDP.
- XEP-0359 stanza IDs: done, on archived messages for users and rooms; forged IDs claiming this server, a user or a room are stripped. XEP-0421 occupant IDs are done: stable per room and user, and forged ones are stripped.
- XEP-0050 ad-hoc commands with XEP-0133 announce, get-online-users-num, get-online-users-list and
  end-user-session: done, for the accounts in `server.admins`, audited like console actions.
- XEP-0377 spam reporting: done. Reports attached to a block (`urn:xmpp:reporting:1` and the older `:0`) are
  stored with the reported messages copied from the reporter's archive, and handled on the console's
  Moderation page.
- XEP-0157 contact addresses: done, from `server.contacts`.
- Federation (done, phase 4): XEP-0220 dialback (fallback for servers whose certificate does not verify, unless
  `federation.require_valid_certs` lists them), XEP-0344 (a valid certificate skips the dialback callback),
  XEP-0288 bidirectional streams (only with a verified peer), XEP-0199 ping across servers. Federation with
  servers that only support TLS 1.2 fails by design; failures are counted per reason and shown in the console.
- Not yet: XEP-0198 on server-to-server streams. Stanzas queued on a link that drops are bounced to their
  senders (`remote-server-timeout`) rather than lost silently.
- XEP-0077 in-band registration is **disabled**, because accounts come from LDAP.
- Single sign-on for the web chat client: SASL OAUTHBEARER (RFC 7628), offered while `chat_client.sso` names an
  OIDC provider. The token (an ID token, or a JWT access token) must be signed by that provider, unexpired, for an
  accepted audience (`audiences`, default the client ID), and name a directory account in `username_claim`
  (default `preferred_username`); bans apply. With SASL2 the client requests a FAST token, so reconnects never
  return to the provider. Discovery follows XEP-0493 (0.1.1): a missing or rejected token is answered with RFC
  7628's JSON challenge naming the provider's `openid-configuration` and scopes. Where XEP-0493 differs: clients
  are pre-registered public clients (PKCE, no secret) listed in `/.well-known/xmpp-login.json` with a label and
  client ID, rather than registering dynamically (RFC 7591); and `xmpp:client:normal` is not requested by
  default, because providers that do not know it (Dex) reject it. XEP-0494 client access management is not done.

## Web chat client (`/chat/`, phases C1–C6)

Target: XEP-0479 (2023) Core + IM + Web + Mobile, **Advanced Client**. Server support for it (phase C1): the client
is served at `/chat/` while `chat_client.enabled` is on, with a CSP whose `frame-ancestors` follow
`web.frame_ancestors` live; `/.well-known/xmpp-login.json` lists the sign-in methods (single sign-on and/or the
password, `chat_client.sso_only`) for clients on any origin; HTTP upload allows any origin (slot URLs are signed
capabilities, no cookies). Accounts on other servers are added in the client by host name or IP; when the browser
cannot reach one directly, the optional relay carries the session (see [relay.md](relay.md)).

| Feature | Spec | Client | Adv. Client | Status | Notes |
|---|---|---|---|---|---|
| Core | RFC 6120, RFC 7590 | ✓ | ✓ | wip | Protocol core in `web/projects/xmpp`: SASL2/Bind2, SCRAM, OAUTHBEARER (single sign-on through the server's OIDC provider, PKCE, tested against Dex in the browser), FAST, legacy SASL + bind; unknown IQ requests answered with `service-unavailable` |
| Direct TLS | XEP-0368 | – | ✓ | n/a | Browsers cannot open raw TLS sockets; the web client uses WebSocket over HTTPS |
| Feature discovery / broadcasts | XEP-0030, XEP-0115 | ✓ | ✓ | done | Answers disco#info with its identity and features, computes and sends the caps `ver` hash; discovers upload services and peers' Jingle support |
| Event publishing | XEP-0163 | – | ✓ | done | Publish with publish-options; `+notify` interest via caps for settings, bookmarks, avatars and OMEMO device lists, each applied live |
| Web connection | RFC 7395, XEP-0156 | ✓ | ✓ | done | WebSocket framing and host-meta discovery (JSON, then XRD); tested against xmppd and, via the relay, Prosody |
| IM core | RFC 6121, XEP-0245 | ✓ | ✓ | done | Roster with pushes (only from the account itself) and versioning where the server offers it (xmppd does not: optional for servers), subscriptions with approve/decline, presence per resource, 1:1 chat with optimistic sending, `/me` |
| vCard, avatars | XEP-0054, XEP-0084, XEP-0153 + XEP-0398 | ✓ | ✓ | done | Contact profiles from vCard; avatars by the hash in presence (XEP-0153) or PEP notifications (XEP-0084), loaded from PEP then vCard, checked against the hash and sniffed as images; own picture scaled to 192 px and published with XEP-0084 (xmppd mirrors it to vCard) |
| Carbons | XEP-0280 | ✓ | ✓ | done | Enabled inline in Bind2 (or by IQ on legacy servers); copies accepted only from the account's own address |
| Blocking | XEP-0191 | – | ✓ | done | Block, unblock and the blocked list, kept in step across devices; "Report spam" and "Report spam and block" send XEP-0377 reports with the archive ids of the last messages as evidence; file offers from non-contacts are declined |
| Group chat | XEP-0045, XEP-0249 | ✓ | ✓ | done | Join (instant room on create), occupants with roles, affiliations and occupant ids (XEP-0421), subjects, kicks and bans shown with a rejoin, direct invitations sent and accepted (also mediated ones), from contacts or known rooms only |
| Advanced group chat | XEP-0048/0402, XEP-0313, XEP-0410, XEP-0049 fallback | – | ✓ | done | Bookmarks in PEP (XEP-0402) with autojoin across devices and live updates, or XEP-0048 in private storage (XEP-0049) when the server has no `#compat`; room history from MAM; self-ping every 5 min with rejoin |
| Private PEP storage | XEP-0223 | – | ✓ | done | Synced client settings (`urn:xmppd:chat:settings:0`, whitelist) |
| Stream management | XEP-0198 | ✓ | ✓ | done | Inline enable/resume in Bind2/SASL2, acks, replay of unacknowledged stanzas; automatic reconnect with backoff (1 s to 1 min) resumes, else signs in again with FAST |
| Receipts, chat states, corrections | XEP-0184, XEP-0085, XEP-0308 | – | ✓ | done | Delivery ticks, typing indicator, edit the last message with ↑; corrections accepted only from the original sender. De-duplication by XEP-0359 stanza and origin ids |
| History | XEP-0313 | – | ✓ | done | MAM v2 with RSM paging back from the newest; results accepted only from the queried archive |
| File upload | XEP-0363 | ✓ | ✓ | done | Attach, drag and drop or paste; size limit from the service; shared with XEP-0066 out-of-band data; images shown inline. The button is hidden when the server offers no upload service (file transfer off) |
| Jingle file transfer | XEP-0234 + XEP-0261 | – | ✓ | done | Send to a contact's device or accept offers, over in-band bytestreams with a SHA-256 check (XEP-0300); offers only from contacts, up to 100 MB. When the server's file-transfer switch is off the client reports "disabled by the administrator" |
| Client state indication | XEP-0352 | ✓ | ✓ | done | Follows page visibility (`visibilitychange`), on every account |
| Push | XEP-0357 | – | ✓ | n/a | Only for platforms without background connections; a browser tab keeps its connection |

Beyond the suite, done: SASL2/Bind2/FAST and OAUTHBEARER sign-in, multiple accounts on any server (directly or
through the relay), message styling (XEP-0393, markup kept visible), consistent colours (XEP-0392 hue, rendered in
OKLCH for contrast on both themes).

**OMEMO (XEP-0384 v0.3, `eu.siacs.conversations.axolotl`): wip** (C4 built; release waits for the security
review and the manual checks below).

- Our own implementation (`web/projects/omemo`, MIT) on `@noble/curves`/`@noble/hashes` and WebCrypto: X3DH,
  the double ratchet (at most 2000 skipped keys per message and per session, 5 receiving chains, 40 archived
  sessions per device), XEdDSA, the libsignal v3 wire format.
- Each browser is a device. Its keys, sessions and trust decisions stay in IndexedDB, every value sealed under a
  non-extractable AES-GCM key.
- The device list and bundles are published open. 100 one-time prekeys are replenished as they are used, and the
  signed prekey rotates weekly (the previous one is kept).
- Trust is blind trust before verification: new keys are used until one key of that contact is verified; then
  new keys wait for a decision. Fingerprints, verify and distrust are in the keys dialog.
- Encryption is on by default with contacts who have devices, and in group chats only for members-only,
  non-anonymous rooms (to all members and occupants). Corrections are encrypted too. Sends wait until that
  default is known (OMEMO started, the contact's devices or the room's settings fetched), so the first message
  of a new conversation is never sent in the clear by accident.
- Each device's bundle is a PEP node of its own (xmppd allows 100 nodes per account). Signing out takes the
  device off the list, deletes its bundle and wipes its store; the keys dialog removes other devices, one or all.
  When the account still runs out of nodes, the bundles of devices no longer listed are deleted, and if every
  node is a listed device's, the 10 earliest listed are retired. A device that is still in use puts itself
  (and its bundle) back the next time it runs, so only abandoned devices stay gone.
- Archived messages are decrypted, or shown from the plaintext kept when they arrived or were sent; messages sent
  before this device existed say so.
- Files in encrypted chats are uploaded AES-256-GCM encrypted and shared as `aesgcm://` links.

Tests:

- Published vectors (RFC 7748, RFC 8032 through the XEdDSA verifier, RFC 5869).
- A differential suite against the GPL libsignal TypeScript port (a devDependency only), in both directions with
  shuffled and late delivery, plus replays, tampering, too-far-ahead and unknown prekeys.
- Integration on the dev server (`make chat-it`).
- Interop with Syndace's python-omemo (OMEMO 0.3 backend) in a container (`make omemo-interop`), with sessions
  started from either side.

OMEMO still to do: manual checks with Conversations, Gajim and Dino (send and receive both ways, files, history), and the
security review. OMEMO 2 (`urn:xmpp:omemo:2`) is not done; the code keeps the crypto and the wire format apart for
it.

**Embedding (C5): done.**

- `<xmpp-chat-widget>` (`web/projects/widget`, Lit, built with esbuild) is one conversation with sign-in
  (password or single sign-on in a popup), OMEMO and its trust prompts. xmppd serves it at `/chat/widget.js`
  and it is packed as `@xmppd/chat-widget`. The build fails above 80 KiB gzipped (57 KiB now).
- Inline mode runs in the host page (the origin must be in `web.allowed_origins`). Isolated mode frames
  `/chat/widget` (the origin must be in `web.frame_ancestors`) and bridges attributes, methods and events over
  `postMessage`, checked by origin and window on both sides. `/chat/widget` sends `Cross-Origin-Opener-Policy:
  unsafe-none`, so the single sign-on popup keeps its opener, the iframe.
- `make packages` builds and packs `@xmppd/chat` (Angular components, partial compilation), `@xmppd/chat-state`,
  `@xmppd/xmpp`, `@xmppd/omemo`, `@xmppd/design-system` and the widget into `web/dist/packages`. All are private
  until a licence is chosen.
- Demo hosts in `web/examples` are a plain HTML page and a Vite + React app, served on another origin.
- Checked in Chromium (Playwright) against the dev stack:
  - inline and isolated sign-in, chat both ways, encrypted from the first message;
  - single sign-on through Dex in a popup in both modes, then a reload signed in by FAST;
  - an origin that isn't allowed: inline can't connect, isolated is refused by `frame-ancestors`;
  - the React host: props, events, and switching conversations.

**Hardening (C6): done.**

- Sign-out and device hygiene, in the shared libraries (full client and widget alike):
  - sign-out revokes the FAST token on the server (XEP-0484 `invalidate`), and leaves the OMEMO device list
    as above;
  - when the server ends the session (`not-authorized`, `credentials-expired`, `account-disabled`, a ban or a
    directory removal), the client stops retrying, goes back to sign-in and says why. A stale FAST token falls
    back once to a stored password, if there is one.
- End-to-end tests in Chromium against the dev stack (`make e2e-chat`, Playwright; 25 tests):
  - two people chatting, encrypted, with receipts;
  - single sign-on through Dex, then FAST on reload with no request to the identity provider;
  - the file-transfer switch hiding and restoring the attach button;
  - a second account on Prosody through the relay, and removing it;
  - a ban ending the session, in the full client and in both widget modes;
  - sign-out taking the device off the list;
  - the embedding checks under C5.
  A setup step empties the test accounts' OMEMO device lists first, since every fresh browser profile is a new
  device.
- Accessibility: axe-core (WCAG 2.1 A and AA rules) finds no violations on the sign-in page, the conversation,
  the keys and add-account dialogs in both themes, or the widget in both themes. Fixed along the way: text
  contrast in sent bubbles (3.4–3.9:1, now at least 4.5:1) and focusable scrolling message lists. The whole path
  from sign-in to a sent message works by keyboard alone, and new messages are announced (a live region).
- Performance budgets (p99, `web/e2e/chat/perf.spec.ts`; overridable with `PERF_<NAME>_P99_MS`), measured on the
  dev stack (WSL2, Chromium):

  | Measure | Budget | Measured p50 / p99 |
  |---|---|---|
  | Reconnect, cold (SCRAM, directory bind) | 250 ms | 20 / 25–46 ms |
  | Reconnect, FAST | 250 ms | 17 / 19–22 ms |
  | Reconnect, FAST + resume | 250 ms | 17 / 20 ms (one run 140 ms) |
  | Send-to-render, encrypted, steady state | 400 ms | 96–145 / 146–180 ms |
  | First message (OMEMO sessions set up) | 2000 ms | 242 ms with a few devices, ~530 ms with 25 |

  Reconnects are timed with the client's own `Connection` in the page, the browser variant of
  `xmpp-load -mode reconnect`. Send-to-render runs from Enter in one browser to the text painted in the other.
- Server fix found by these tests: offline delivery keeps pace with the client. A backlog larger than the
  outbound queue used to overflow it, so the session was closed as a slow client and the backlog stored again,
  on every login.

## Operations (not part of the suite)

- Bans: address bans (IP or CIDR prefix) refuse client and server connections; account bans refuse sign-in.
  Optional expiry. Adding a ban ends the sessions it covers. `limits.max_conns_per_ip` caps concurrent
  connections per address.
- Message of the day (`motd`), sent once per user per text as they come online, and announcements to everyone
  online, from the console or XEP-0133.
- Sessions page: every client session with its address, transport, CSI and resumption state; end one session,
  or sign a user out everywhere (which also revokes their FAST tokens).
- Break-glass, off unless `enabled = true` under `[break_glass]` in the bootstrap file (otherwise the commands
  refuse to run and `/auth/break-glass` is not served): `xmppd admin login -reason …` prints a one-time console sign-in link that does not need the
  identity provider (role and session lifetime chosen on the command line, at most 4 h); `xmppd admin versions`
  and `xmppd admin rollback -to N` restore a configuration even while the server will not start. It works on
  the database directly, with the service's own credentials, and everything is audited with the local user.
- Load: `xmpp-load` checks steady traffic for loss, duplication and reordering, and with `-mode reconnect`
  times cold, FAST and FAST-plus-resume logins.
