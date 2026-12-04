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
| Feature broadcasts | XEP-0115 | – | ✓ | todo | The server caches caps for +notify |
| Server extensibility | XEP-0114 | ✓ | ✓ | todo | |
| Event publishing | XEP-0163 | – | ✓ | todo | Full PubSub on user JIDs is desirable |

## Web

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Web connection mechanisms | RFC 7395 | ✓ | ✓ | done | WebSocket at `/xmpp-websocket`, tested end to end. BOSH (XEP-0206) is intentionally not provided; one provider is enough |
| Connection mechanism discovery | XEP-0156 | – | N/A | done | `/.well-known/host-meta` and `host-meta.json` |

## IM

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Core features | RFC 6121 | ✓ | ✓ | wip | Done: §8 delivery rules, roster get/set/push, and presence between the user's own resources, including the echo to the sending resource (§4.2.2, §4.5.2). To do: subscriptions, contact presence, probes, offline storage (phase 5) |
| User avatar compatibility | XEP-0398, XEP-0153 | – | ✓ | todo | Interacts with the LDAP `jpegPhoto` mapping |
| vcard-temp | XEP-0054 | ✓ | ✓ | todo | LDAP-backed; mapped fields are read-only |
| Outbound message sync | XEP-0280 | ✓ | ✓ | todo | |
| User blocking | XEP-0191 | – | ✓ | todo | |
| Group chat | XEP-0045, XEP-0249 | ✓ | ✓ | todo | XEP-0249 invites pass through unchanged |
| Advanced group chat | XEP-0048, XEP-0313 (MUC), XEP-0402 (+`#compat`), XEP-0410 | – | ✓ | todo | Advertise `urn:xmpp:bookmarks:1#compat` and convert legacy bookmarks |
| Private data via PubSub | XEP-0223 | – | ✓ | todo | |
| Private XML storage | XEP-0049 | – | ✓ | todo | Legacy bookmarks only |
| Stream management | XEP-0198 | – | ✓ | todo | Also required by the Mobile category |
| History storage / retrieval | XEP-0313 | – | ✓ | todo | |
| File upload | XEP-0363 | ✓ | ✓ | todo | **Exception:** while `file_transfer.enabled = false` the server is knowingly not IM-compliant |

Direct file transfer (XEP-0234/0261) is **client-only**. Blocking it server-side when file transfer is
disabled does not affect server compliance.

## Mobile

| Feature | Spec | Server | Adv. Server | Status | Notes |
|---|---|---|---|---|---|
| Stream management | XEP-0198 | ✓ | ✓ | todo | Includes resumption |
| Client state indication | XEP-0352 | ✓ | ✓ | todo | |
| Third-party push | XEP-0357 | – | ✓ | todo | Server side: enable/disable, publish to the app server |

## Beyond the suite (planned)

- XEP-0388 SASL2, XEP-0386 Bind2, XEP-0484 FAST: faster logins and reconnects.
- XEP-0359 stanza IDs, XEP-0421 occupant IDs.
- XEP-0050 / XEP-0133 admin ad-hoc commands, XEP-0377 spam reporting, XEP-0157 contact addresses.
- Federation (done, phase 4): XEP-0220 dialback (fallback for servers whose certificate does not verify, unless
  `federation.require_valid_certs` lists them), XEP-0344 (a valid certificate skips the dialback callback),
  XEP-0288 bidirectional streams (only with a verified peer), XEP-0199 ping across servers. Federation with
  servers that only support TLS 1.2 fails by design; failures are counted per reason and shown in the console.
- Not yet: XEP-0198 on server-to-server streams. Stanzas queued on a link that drops are bounced to their
  senders (`remote-server-timeout`) rather than lost silently.
- XEP-0077 in-band registration is **disabled**, because accounts come from LDAP.
