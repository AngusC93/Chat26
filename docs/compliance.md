# XEP-0479 compliance checklist (server)

Target: **XMPP Compliance Suites 2023 (XEP-0479 v0.1.0)**, at the **Advanced Server** level for the
Core, Web, IM and Mobile categories. The A/V Calling category is out of scope, but its only
server requirement, XEP-0215 (STUN/TURN discovery), is done (see Beyond the suite).

Status key: `wip` · `done` (meaning a test or compliance-tester result proves it).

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
| Stream management | XEP-0198 | – | ✓ | done | Acks and resumption over TCP and WebSocket (and across them). A dropped connection parks the session, which stays available while it waits (`stream.sm_resume_timeout`, or the client's shorter `max`); resuming replaces a connection the server still thinks is live. Unanswered ack requests (60 s) count as a dropped connection. When the window passes or the stream is closed, unacknowledged messages go to offline storage and requests are answered with `service-unavailable`. Kicks and directory disables revoke resumption. Resumption also works inline in SASL2. Server-to-server links use acks only (see Federation) |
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

## Beyond the suite

| Feature | Spec | Status | Notes |
|---|---|---|---|
| SASL2, Bind2, FAST | XEP-0388, XEP-0386, XEP-0484 | done | Inline stream management, carbons and CSI; a reconnect is TLS plus one round trip, including resumption. FAST offers HT-SHA-256-EXPR (tls-exporter) and HT-SHA-256-NONE; tokens need a user-agent id, rotate past half their life (`stream.fast_token_ttl`), honour `count` and `invalidate`, and never touch the directory. Only token IDs are stored; values are an HMAC under a key derived from the bootstrap secrets key. Removing or disabling a directory account revokes its tokens. Bind2 resources are `<tag>.<hash of user-agent id>`, so a reconnecting client replaces its old session |
| SCRAM and -PLUS | RFC 5802, RFC 7677, XEP-0440 | done | SHA-256 and SHA-512 (SHA-1 removed for FIPS), tls-exporter binding, and downgrade protection (XEP-0474 SSDP: `h=` over the offered mechanisms and channel bindings, checked by the web client). Only while `ldap.scram_cache` is on, from keys derived at an earlier PLAIN login; dropped when the directory's pwdChangedTime (or modifyTimestamp) changes, after `ldap.scram_cache_max_age`, and on removal. `y,,` is refused |
| Stanza and occupant IDs | XEP-0359, XEP-0421 | done | On archived messages for users and rooms; forged IDs claiming this server, a user or a room are stripped. Occupant IDs are stable per room and user |
| Ad-hoc commands, admin | XEP-0050, XEP-0133 | done | Announce, get-online-users-num, get-online-users-list and end-user-session, for `server.admins`, audited like console actions |
| Spam reporting | XEP-0377 | done | Reports on a block (`urn:xmpp:reporting:1` and `:0`) are stored with the reported messages from the reporter's archive and handled on the console's Moderation page |
| Contact addresses | XEP-0157 | done | From `server.contacts` |
| Federation | XEP-0220, XEP-0344, XEP-0288, XEP-0199 | done | Dialback as a fallback for peers whose certificate does not verify (unless `federation.require_valid_certs` lists them); a valid certificate skips the callback; bidirectional streams only with a verified peer. TLS 1.2-only servers fail by design, counted per reason in the console. Stream management (XEP-0198) on links that carry stanzas one way: acks only, no resumption. Stanzas the peer has not acknowledged when a link drops are sent once more over a new link (at least once), then bounced (`remote-server-timeout`); links without it bounce at once |
| In-band registration | XEP-0077 | disabled | Accounts come from LDAP |
| Client access management | XEP-0494 | done | `urn:xmpp:cam:0`: a user lists the apps signed in to their account (sessions and FAST tokens, grouped by user agent) and revokes one, which deletes its tokens and ends its sessions. Revoking a password client answers `password-reset-required`, since only a new password keeps it out. Audited. The web client's "Signed-in apps" dialog uses it |
| STUN/TURN discovery | XEP-0215 | done | `external_services` lists STUN, TURN and TURNS servers. TURN credentials are TURN REST style (username `<expiry>:<bare JID>`, HMAC-SHA1 password under the sealed per-server secret), valid for `credential_ttl` (1 h) |
| Single sign-on | RFC 7628, XEP-0493 | done | SASL OAUTHBEARER while `chat_client.sso` names an OIDC provider. The token must be signed by it, unexpired, for an accepted audience (`audiences`, default the client ID), and name a directory account in `username_claim` (default `preferred_username`); bans apply. With SASL2 the client gets a FAST token, so reconnects never return to the provider. A missing or rejected token gets RFC 7628's JSON challenge. Differences from XEP-0493 (0.1.1): clients are pre-registered public clients (PKCE) listed in `/.well-known/xmpp-login.json`, not registered dynamically, and `xmpp:client:normal` is not requested by default (Dex rejects it) |

## Web chat client (`/chat/`)

Target: XEP-0479 (2023) Core + IM + Web + Mobile, **Advanced Client**. Server support for it: the client
is served at `/chat/` while `chat_client.enabled` is on, with a CSP whose `frame-ancestors` follow
`web.frame_ancestors` live; `/.well-known/xmpp-login.json` lists the sign-in methods (single sign-on and/or the
password, `chat_client.sso_only`) for clients on any origin; HTTP upload allows any origin (slot URLs are signed
capabilities, no cookies). Accounts on other servers are added in the client by host name or IP; when the browser
cannot reach one directly, the optional relay carries the session (see [relay.md](relay.md)).

| Feature | Spec | Client | Adv. Client | Status | Notes |
|---|---|---|---|---|---|
| Core | RFC 6120, RFC 7590 | ✓ | ✓ | done | Protocol core in `web/projects/xmpp`: SASL2/Bind2, SCRAM, OAUTHBEARER (single sign-on through the server's OIDC provider, PKCE, tested against Dex in the browser), FAST, legacy SASL + bind; unknown IQ requests answered with `service-unavailable`. IQ ids are random and a reply is accepted only from the entity asked (§8.1.2.1). The server's `<close/>` is answered, and a `see-other-uri` / `see-other-host` redirect ends the connection with the address in the error, without following it (optional in RFC 7395 §3.6.1) |
| Direct TLS | XEP-0368 | – | ✓ | n/a | Browsers cannot open raw TLS sockets; the web client uses WebSocket over HTTPS |
| Feature discovery / broadcasts | XEP-0030, XEP-0115 | ✓ | ✓ | done | Answers disco#info with its identity and features, computes and sends the caps `ver` hash; discovers upload services and peers' Jingle support |
| Event publishing | XEP-0163 | – | ✓ | done | Publish with publish-options; `+notify` interest via caps for settings, bookmarks, avatars and OMEMO device lists, each applied live |
| Web connection | RFC 7395, XEP-0156 | ✓ | ✓ | done | WebSocket framing and host-meta discovery (JSON, then XRD); tested against Chat26 and, via the relay, Prosody |
| IM core | RFC 6121, XEP-0245 | ✓ | ✓ | done | Roster with pushes (only from the account itself) and versioning where the server offers it (Chat26 does not: optional for servers), subscriptions with approve/decline, presence per resource, 1:1 chat with optimistic sending, `/me` |
| vCard, avatars | XEP-0054, XEP-0084, XEP-0153 + XEP-0398 | ✓ | ✓ | done | Contact profiles from vCard; avatars by the hash in presence (XEP-0153) or PEP notifications (XEP-0084), loaded from PEP then vCard, checked against the hash and sniffed as images; own picture scaled to 192 px and published with XEP-0084 (Chat26 mirrors it to vCard) |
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
| OMEMO | XEP-0384 v0.3 and OMEMO 2 | – | – | wip | Built; release waits for the checks under Outstanding. See OMEMO below |
| Multiple accounts | – | – | – | done | Accounts on any server, directly or through the relay ([relay.md](relay.md)) |
| Message styling, colours | XEP-0393, XEP-0392 | – | – | done | Markup kept visible; XEP-0392 hue rendered in OKLCH for contrast on both themes |
| Embeddable widget | – | – | – | done | `<xmpp-chat-widget>` (`web/projects/widget`): one conversation with sign-in (password or single sign-on popup) and OMEMO, served at `/chat/widget.js`, under 80 KiB gzipped. Inline mode needs the origin in `web.allowed_origins`; isolated mode frames `/chat/widget` (origin in `web.frame_ancestors`) and bridges over `postMessage`, checked by origin and window. Demo hosts in `web/examples`. `make packages` packs the libraries into `web/dist/packages` (private) |
| Sign-out and device hygiene | XEP-0484 | – | – | done | Sign-out revokes the FAST token and leaves the OMEMO device list. When the server ends the session (`not-authorized`, `credentials-expired`, `account-disabled`, a ban or directory removal) the client stops retrying and says why |
| Accessibility | WCAG 2.1 AA | – | – | done | No axe-core violations on sign-in, the conversation, the keys and add-account dialogs, or the widget, in both themes. Works by keyboard alone; new messages are announced |
| End-to-end tests | – | – | – | done | `make e2e-chat` (Playwright, Chromium): encrypted chat with receipts, single sign-on then FAST, the file-transfer switch, a Prosody account through the relay, bans in the client and both widget modes, sign-out, and the widget's embedding and origin checks |

### OMEMO

XEP-0384 v0.3 (`eu.siacs.conversations.axolotl`) and OMEMO 2 (`urn:xmpp:omemo:2`, XEP-0384 0.8+). Each
device publishes both, with the same identity key. Messages go out as OMEMO 2 when every recipient has an
OMEMO 2 device list, otherwise as 0.3; both are read. OMEMO 2 messages carry an SCE envelope (XEP-0420) with
the body, random padding, the sender and, in group chats, the room, which are checked on receipt.

- Our own implementation (`web/projects/omemo`, proprietary like the rest) on `@noble/curves`/`@noble/hashes` and WebCrypto: X3DH,
  the double ratchet (at most 2000 skipped keys per message and per session, 5 receiving chains, 40 archived
  sessions per device), XEdDSA, the libsignal v3 wire format, and OMEMO 2's own KDF labels, AES-256-CBC with a
  16-byte HMAC, Ed25519-form identity keys and protobuf messages.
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
- Each device's bundle is a PEP node of its own (Chat26 allows 100 nodes per account). Signing out takes the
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
- OMEMO 2 sessions both ways, out of order, with replays and bad signatures; payload tampering.
- Interop with Syndace's python-omemo (twomemo and oldmemo) in a container (`make omemo-interop`), with sessions
  started from either side, in OMEMO 2, including the SCE envelope.

### Performance

Budgets (p99, `web/e2e/chat/perf.spec.ts`; overridable with `PERF_<NAME>_P99_MS`), measured on the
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

## Operations (not part of the suite)

- Bans: address bans (IP or CIDR prefix) refuse client and server connections; account bans refuse sign-in.
  Optional expiry. Adding a ban ends the sessions it covers. `limits.max_conns_per_ip` caps concurrent
  connections per address.
- Message of the day (`motd`), sent once per user per text as they come online, and announcements to everyone
  online, from the console or XEP-0133.
- Sessions page: every client session with its address, transport, CSI and resumption state; end one session,
  or sign a user out everywhere (which also revokes their FAST tokens).
- Break-glass, off unless `enabled = true` under `[break_glass]` in the bootstrap file (otherwise the commands
  refuse to run and `/auth/break-glass` is not served): `chat26 admin login -reason …` prints a one-time console sign-in link that does not need the
  identity provider (role and session lifetime chosen on the command line, at most 4 h); `chat26 admin versions`
  and `chat26 admin rollback -to N` restore a configuration even while the server will not start. It works on
  the database directly, with the service's own credentials, and everything is audited with the local user.
- Load: `xmpp-load` checks steady traffic for loss, duplication and reordering, and with `-mode reconnect`
  times cold, FAST and FAST-plus-resume logins.

## Outstanding

- OMEMO: manual checks with Conversations, Gajim and Dino (send and receive both ways, files, history, OMEMO 2 where they have it), and the security review.
