# OWASP ASVS 5.0 review (ISM-0971, 1849, 1850)

Target: **Level 2**. Completed 7 December 2026 in four passes. The first pass covered the HTTP
surfaces a browser or API client reaches. Findings cite `file:line` in the code as it stood on 7 December 2026, before
the repository was republished, so line numbers may have moved since. Status: **Pass**, **Finding**, **Note** (acceptable, with a reason),
**Not reviewed**.

## Scope of this pass

| Surface | Code | Reviewed |
|---|---|---|
| Admin console and API | `internal/admin` | yes |
| File upload and download (XEP-0363) | `internal/upload` | yes |
| WebSocket (c2s, relay) | `internal/c2s/websocket.go`, `internal/relay/conn.go` | origin check only |
| Chat UI host (headers, framing) | `internal/chat` | yes (second pass) |
| XMPP stream parsing, SASL, FAST | `internal/xmlstream`, `internal/c2s`, `internal/fast` | yes (second pass) |
| Angular apps (admin, chat, widget) | `web/` | DOM sinks, redirects, `postMessage`, storage (second pass) |
| Storage and SQL | `internal/storage` | query construction (second pass) |

## Results by chapter

### V3 Web frontend security

- **Pass.** The admin UI sends a nonce-based CSP with `frame-ancestors 'none'`,
  `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP
  `same-origin` and HSTS (`internal/admin/server.go:329-342`).
- **Pass.** Cookies use the `__Host-` prefix and are `Secure` and `HttpOnly`.
  The session cookie is `SameSite=Strict` (`internal/admin/auth.go:353`). The
  login-state cookie is `Lax`, which the OIDC redirect back needs.
- **Pass.** CSRF: `http.CrossOriginProtection` wraps the whole mux
  (`server.go:116`). Cookie-authenticated writes also need a custom header,
  which forces a CORS preflight (`server.go:174`, `auth.go:370`).
- **Pass.** WebSocket upgrades check `Origin` against the request host and
  `web.allowed_origins` (`internal/c2s/websocket.go:129`). The library's own
  check is turned off because this replaces it.
- **Note.** A WebSocket request with no `Origin` header is allowed
  (`websocket.go:131`). Browsers always send one, so this only admits
  non-browser clients, which can set any header anyway.

### V4 API and web service

- **Pass.** Each route states its least role in one table that is tested
  against `api/openapi.yaml` (`server.go:128`, `TestOpenAPIMatchesRoutes`).
  Unknown `/api/` paths get a problem response, not the UI (`server.go:110`).
- **Pass.** JSON bodies are size-limited, and config bodies refuse unknown
  fields (`server.go:317-319`, `moderation.go:28`).
- **Fixed A1.** `directory.go:59` and `rooms.go:72` decode without
  `DisallowUnknownFields`, unlike the other handlers. Low risk; make them
  consistent.
- **Pass.** API responses are `Cache-Control: no-store` (`server.go:168`).

### V5 File handling

- **Pass.** Upload slots are HMAC-signed over id, name, owner, type, size and
  expiry, compared in constant time (`internal/upload/upload.go:95,187`).
- **Pass.** Downloads are sandboxed: `CSP: default-src 'none'; sandbox`,
  `nosniff`, `X-Frame-Options: DENY`, and `attachment` for anything other than
  images, audio and video (`upload.go:268-275`).
- **Note.** Downloads need no sign-in: the URL holds a random 128-bit id
  (`upload.go:160`). This is how XEP-0363 works. Anyone the URL reaches can
  read the file until retention removes it.
- **Fixed A2.** SVG (`image/svg+xml`) is served inline. The sandbox CSP stops
  scripts when it is opened directly, but an allow-list of inline image types
  (PNG, JPEG, GIF, WebP) would be simpler to reason about.

### V6 Authentication

- **Pass.** The admin console uses OIDC authorisation code with PKCE, held on
  the server (backend for frontend). The browser gets only an opaque session id
  (`auth.go:93-97`).
- **Pass.** The admin console refuses sign-in without MFA (`auth.go:330-335`).
- **Pass.** Password sign-ins (PLAIN, SCRAM) lock the account after the
  configured number of failures (`internal/c2s/lockout.go`, ISM-1403).
- **Fixed A3.** The break-glass code travels in a URL query string
  (`breakglass.go:37`), so it can land in browser history and proxy logs.
  It is single-use, short-lived and shown on a confirmation page first, so the
  risk is low. Showing a form for the code to be pasted into would remove it.
- **Fixed A4.** Break-glass redemption has no rate limit
  (`breakglass.go:52`). Codes are long random tokens, so guessing is not
  practical, but each failure writes an audit row: a flood could fill the
  audit log. Add a per-IP limit.

### V7 Session management

- **Pass.** Admin sessions are random tokens stored on the server, with an 8-hour
  absolute lifetime and a 15-minute idle limit, and background refreshes do not
  count as activity (`auth.go:85-93`, ISM-0428).
- **Pass.** Sign-out deletes the session on the server and returns the IdP
  end-session URL (`auth.go:368-380`).

### V8 Authorisation

- **Pass.** Every API route goes through `guard`, which authenticates, then
  checks the role (`server.go:166-193`). `rbac_test.go` covers it.

### V13 Configuration

- **Fixed A5.** `GET /metrics` and `GET /readyz` on the admin listener need no
  sign-in (`server.go:104-105`). The metrics give session counts, federation
  peers and runtime details. Put them behind a bearer token or a separate
  listener, or record a decision that the admin listener is reachable only
  from the management network.

## Second pass (7 December 2026)

### V1 Encoding and sanitisation

- **Pass.** Every SQL statement in `internal/storage` is a constant string with
  `$n` parameters. No query is built with `Sprintf` or concatenation.
- **Pass.** The XMPP decoder refuses comments and DTDs, so there are no entities
  and no XXE (`internal/xmlstream/decoder.go:437,626`). It also limits
  element size (256 KiB), depth (48) and attributes (64) (`decoder.go:35-41`).
- **Pass.** The Angular apps use no `innerHTML`, `bypassSecurityTrust*`,
  `eval` or `new Function`. Message text is rendered through templates
  (`chat-ui/src/lib/styled-text.ts`), and Angular sanitises bound `href` and
  `src` values.

### V3 Web frontend (chat client and widget)

- **Pass.** The chat client's CSP has no `unsafe-inline` scripts, and
  `frame-ancestors` is limited to `web.frame_ancestors`
  (`internal/chat/chat.go:156-172`).
- **Pass.** `postMessage` checks the origin and source on both sides: the SSO
  popup (`chat-state/src/lib/sso.ts:115`) and the widget bridge
  (`widget/src/bridge.ts:76`). The widget sends events only to its parent's
  origin, so a page cannot read them by giving another origin.
- **Pass.** The admin console's `return` redirect accepts only local paths
  (`internal/admin/auth.go:217`). There is no open redirect.

### V6 Authentication (XMPP)

- **Pass.** No SASL is offered or accepted before TLS
  (`internal/c2s/session.go:375-399`). SCRAM keys use PBKDF2 with 210,000
  iterations (`c2s/scram.go:32`). Token proofs are compared in constant time.
- **Fixed B1 (High).** FAST tokens could be replayed. A count was optional,
  and a stored count of 0 accepted any count, again and again. With
  `HT-SHA-256-NONE`, which has no channel binding, the proof is the same every
  time, so a captured proof would have signed in indefinitely. A count is
  now required, and the check-and-update is a single SQL statement
  (`FASTStore.Advance`), so two racing logins cannot both use one count.
  Migration 0017 moves the stored counts on by one (`TestFASTInvalidate`).

## Third pass (7 December 2026)

### V8 Authorisation (group chat)

- **Pass.** Only owners reach room configuration and destruction
  (`internal/muc/admin.go:40-45`). Affiliation and role changes follow
  XEP-0045's rank rules: only owners grant admin or owner, admins cannot
  change other admins, and moderators cannot demote admins
  (`admin.go:311-420`). Outcasts and non-members are refused before the
  password check (`muc/room.go:341-349`).
- **Fixed C1 (Medium).** Room passwords were compared with `!=` and could be
  guessed at the stanza rate (50 a second by default). They are now
  compared in constant time, and after 5 wrong passwords in 15 minutes a
  user is refused, even with the right one, until the window passes
  (`Room.checkPassword`, `TestRoomPasswordLimit`).

### V9-V10 Tokens and OIDC

- **Pass.** Admin sign-in checks the ID token's signature, issuer, expiry and
  audience (go-oidc), compares the nonce in constant time, and uses PKCE
  (`internal/admin/auth.go:244-315`). Chat single sign-on checks the audience
  against a configured list and the required ACR and AMR
  (`internal/c2s/oauth.go:131-183`).
- **Note.** The admin API's bearer path accepts any signed JWT whose audience
  is `api_audience`, so an ID token with that audience would also work. Give
  the API its own audience, never the console's client id.

### V12 Secure communication (federation)

- **Pass.** Server-to-server TLS verifies the chain against the system and
  configured roots, checks the key usage and matches the domain as a DNS-ID,
  SRV-ID or XmppAddr (`internal/s2s/verify.go:87-116`). Verification is
  skipped inside the handshake only so the result can be decided per domain
  (`s2s/out.go:338`).

### V16 Logging

- **Pass.** No log call writes a password, token, cookie or break-glass code.
  Stanzas are not logged, except stream errors from peers, which are
  bounded by the element size limit. Logs are JSON, so a value cannot
  forge a line.

### V17 WebRTC and the relay

- **Pass.** The relay dials only addresses or names on its allow-list. Named
  hosts must resolve to public addresses. IPv4-mapped addresses are unmapped
  first, and this server's own listeners are refused
  (`internal/relay/dial.go:60-100`). Tickets are single-use, last a minute,
  are tied to one user and destination, and travel in a WebSocket frame,
  never in a URL.

### V8 Authorisation (PEP)

- **Pass.** Only the account itself can publish, retract, create or configure
  (`internal/c2s/pep.go:442`). Reads, notifications and last items go through
  one check, `canRead`, which applies blocking and the `open`, `presence`/`roster`
  and `whitelist` access models (`pep.go:191-204`).

### V14 Data protection (browser)

- **Pass.** FAST tokens and secondary-account passwords sit in IndexedDB,
  sealed with AES-256-GCM under a non-extractable WebCrypto key, and never
  sync between devices (`chat-state/src/lib/secrets.ts`). The admin console
  keeps only the theme in `localStorage`. Single sign-on keeps its PKCE state
  in `sessionStorage` and the IdP logout URL in `localStorage`, neither of them
  a credential.
- **Note.** An XSS in the chat client could still use the sealed values,
  because the key is usable by script on the page. The strict CSP is what
  stops that.

## Fourth pass (7 December 2026)

### V2 Business logic: per-user resources

Each store was checked for a bound on what one account, or a remote server
acting towards it, can make the server keep.

| Resource | Bound |
|---|---|
| Offline messages | `limits.offline_max_messages` (1000) |
| PEP nodes and items | 100 nodes (`maxPEPNodes`), 1000 items a node (`pep.MaxItemsCap`) |
| Private XML storage | 64 KiB a key; **256 keys** |
| Roster | **5000 contacts** |
| Pending subscription requests | **1000 kept**; more are delivered live but not stored |
| Rooms | **100 owned per user**; 500 occupants a room |
| Uploads | 100 MiB a file; quota **1 GiB by default** |
| Message archive | `mam.retention`; size grows with real traffic, which the stanza rate bounds |
| FAST tokens | 2 per client (`fast.PerAgent`) |
| Stanzas | size, rate, burst and queue limits (`limits.*`) |

- **Fixed D1 (Medium).** Private storage keys, roster contacts, pending
  subscription requests, owned rooms and uploads had no bound. One account,
  or a remote server sending subscription requests, could fill the
  database or disk. The caps above now refuse more with
  `resource-constraint` (`TestStorageCaps`). Existing deployments that set
  `quota_bytes: 0` keep unlimited uploads; set it.

### Out of scope

V11 (cryptography) is covered control by control in
`security-compliance.md` §3 and the CBOM. The OMEMO library is not reviewed:
it uses algorithms ASD does not approve and is refused at SECRET
(`chat_client.refuse_omemo`). Repeat the review at each major release and
after changes to authentication, sessions or storage.

## Findings

A1-A5 were fixed on 7 December 2026:

- A1: both handlers refuse unknown fields.
- A2: only PNG, JPEG, GIF, WebP and AVIF images (and audio and video) are shown inline. SVG is an attachment (`upload.inline`, `TestInline`).
- A3: `chat26 admin login` prints the page address and the code separately. The page asks for the code and ignores any query string.
- A4: 5 failed codes per address in 15 minutes, then 429 (`failLimiter`, `TestAdminBreakGlass`).
- A5: `/metrics` needs a viewer session or the token in `[admin] metrics_token_file` (`metricsGuard`, `TestAdminStatsStream`). `/readyz` stays open: it says only ok or database unavailable, which an orchestrator's probe needs.


| ID | Chapter | Severity | Summary (all fixed) |
|---|---|---|---|
| A1 | V4 | Low | Two handlers accept unknown JSON fields |
| A2 | V5 | Low | SVG uploads served inline |
| A3 | V6 | Low | Break-glass code in a URL |
| A4 | V6 | Medium | No rate limit on break-glass redemption |
| A5 | V13 | Medium | `/metrics` without authentication |
| B1 | V6 | High | FAST token proofs could be replayed |
| C1 | V8 | Medium | Room passwords could be guessed quickly |
| D1 | V2 | Medium | Unbounded per-user storage |
