# XEP-0479 compliance checklist (server)

Target: **XMPP Compliance Suites 2023 (XEP-0479 v0.1.0)**, at the **Advanced Server** level for the
Core, Web, IM and Mobile categories. The A/V Calling category is out of scope. Its only
server requirement is XEP-0215 (STUN/TURN discovery), which is a cheap later addition.

Status key: `todo` · `wip` · `done` (meaning a test or compliance-tester result proves it).

## Core

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Core features | RFC 6120 | ✓ | ✓ | done | c2s: STARTTLS, SASL PLAIN, bind, stanza and stream errors, restricted XML. s2s: STARTTLS, SASL EXTERNAL, SRV lookup with fallback to port 5269, `from`/`to` checks (`invalid-from`, `host-unknown`, `improper-addressing`), no relaying; tested between two servers and against hand-written misbehaving peers. JIDs use RFC 7622 (PRECIS) |
| TLS | RFC 7590 | ✓ | ✓ | done | TLS 1.3 only on every port, c2s and s2s, tested (TLS 1.2 refused). Peer names checked per RFC 9525 / RFC 6120 §13.7.2: DNS-ID, SRV-ID, XmppAddr. Certificates with only the serverAuth usage are accepted from connecting servers |
| Direct TLS | XEP-0368 | – | ✓ | done | c2s (ALPN `xmpp-client`) and s2s (ALPN `xmpp-server`, `_xmpps-server` SRV records preferred at equal priority) |
| Feature discovery | XEP-0030 | ✓ | ✓ | wip | Server and account disco#info/#items. Features are added as modules land |
| Feature broadcasts | XEP-0115 | – | ✓ | done | The server asks one client per caps hash, verifies the sha-1 hash (XEP-0115 §5.1, checked against the spec's examples) and caches the features; queried over s2s for remote contacts |
| Server extensibility | XEP-0114 | ✓ | ✓ | todo | |
| Event publishing | XEP-0163 | – | ✓ | done | Auto-create, publish-options (precondition-not-met), items, retract, create, owner configure/delete/purge; presence/open/roster/whitelist access; +notify filtering and last-item on presence; tested locally, across two servers and with Prosody in both directions. Explicit subscriptions are not supported |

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
| Advanced group chat | XEP-0048, XEP-0313 (MUC), XEP-0402 (+`#compat`), XEP-0410 | – | ✓ | wip | XEP-0410 self-ping done (answered by the room, with `#self-ping-optimization`). XEP-0402 `#compat` done: the `urn:xmpp:bookmarks:1` node is the source of truth, Private XML Storage `storage:bookmarks` reads are built from it and writes are synced into it with notifications; `<extensions/>` survive a legacy edit and legacy `<url/>` bookmarks are kept. Legacy bookmarks in PEP (`#compat-pep`) are not offered. To do: room archives (XEP-0313, with MAM in phase 6) |
| Private data via PubSub | XEP-0223 | – | ✓ | done | Whitelist access with publish-options |
| Private XML storage | XEP-0049 | – | ✓ | done | Any non-reserved namespace; `storage:bookmarks` is synchronised with XEP-0402 bookmarks |
| Stream management | XEP-0198 | – | ✓ | done | Acks and resumption over TCP and WebSocket (and across them). A dropped connection parks the session, which stays available while it waits (`stream.sm_resume_timeout`, or the client's shorter `max`); resuming replaces a connection the server still thinks is live. Unanswered ack requests (60 s) count as a dropped connection. When the window passes or the stream is closed, unacknowledged messages go to offline storage and requests are answered with `service-unavailable`. Kicks and directory disables revoke resumption. To do: resumption inside SASL2 |
| History storage / retrieval | XEP-0313 | – | ✓ | todo | |
| File upload | XEP-0363 | ✓ | ✓ | done | `upload.<domain>`; HMAC-signed, expiring slot URLs; size and quota limits. **Exception:** while `file_transfer.enabled = false` the server is knowingly not IM-compliant |

Direct file transfer (XEP-0234/0261) is **client-only**. Blocking it server-side when file transfer is
disabled does not affect server compliance.

## Mobile

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Stream management | XEP-0198 | ✓ | ✓ | done | See IM above |
| Client state indication | XEP-0352 | ✓ | ✓ | todo | |
| Third-party push | XEP-0357 | – | ✓ | todo | Server side: enable/disable, publish to the app server |

## Beyond the suite (planned)

- XEP-0388 SASL2, XEP-0386 Bind2, XEP-0484 FAST: faster logins and reconnects.
- XEP-0359 stanza IDs. XEP-0421 occupant IDs are done: stable per room and user, and forged ones are stripped.
- XEP-0050 / XEP-0133 admin ad-hoc commands, XEP-0377 spam reporting, XEP-0157 contact addresses.
- Federation (done, phase 4): XEP-0220 dialback (fallback for servers whose certificate does not verify, unless
  `federation.require_valid_certs` lists them), XEP-0344 (a valid certificate skips the dialback callback),
  XEP-0288 bidirectional streams (only with a verified peer), XEP-0199 ping across servers. Federation with
  servers that only support TLS 1.2 fails by design; failures are counted per reason and shown in the console.
- Not yet: XEP-0198 on server-to-server streams. Stanzas queued on a link that drops are bounced to their
  senders (`remote-server-timeout`) rather than lost silently.
- XEP-0077 in-band registration is **disabled**, because accounts come from LDAP.
