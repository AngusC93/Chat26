# Verification use cases

Scenarios for checking the system by hand or by test. Each one has an ID, the steps, the expected result, and the automated coverage I found.

**Coverage key**
- `e2e` = `web/e2e/chat/*.spec.ts` (`make e2e-chat`)
- `it` = `web/projects/*/it/*.it.ts` (`make chat-it`)
- `go` = Go tests (`make test`, `make test-integration`)
- `console` = `web/e2e/console.spec.ts` (`make e2e`)
- `GAP` = no automated test found. Run it by hand.
- `manual` = needs a third-party client or a person.

Coverage is taken from file and test names and the docs. Nothing has been run. Confirm it before relying on it.

## Setup

```
make dev-federation && make dev-init && make ui && make dev-run
```

| User | Password | Role |
|---|---|---|
| alice@localhost | alice-dev-pw | admin |
| bob@localhost | bob-dev-pw | operator |
| carol@localhost | carol-dev-pw | viewer |
| dave@localhost | (locked) | cannot sign in |
| pat@prosody.test | pat-dev-pw | federation peer |

- Chat client: https://localhost:5443/chat/
- Admin console: https://localhost:8443/
- Widget demo hosts: http://localhost:5450 (allowed origin) and http://localhost:5451 (not allowed)
- Trust the dev CA (`deploy/dev/certs/ca.crt`) in the browser.

Use a separate browser profile or incognito window for each user.

---

## A. Chat web client

### Sign-in and sessions

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A1 | Bob opens /chat/ and signs in with username and password. | Roster loads and presence shows. | e2e |
| A2 | Bob enters a wrong password. Then try dave. | Both are refused with a clear message. | it (wrong password), GAP (dave in UI) |
| A3 | Alice clicks the SSO button and signs in through Dex. | She lands in the client signed in. With `sso_only`, the password form is hidden. | e2e (SSO) |
| A4 | Bob reloads the page. Repeat with an SSO user. | Session returns with no credentials typed. Dex is not contacted for the SSO user. | e2e |
| A5 | Bob signs out from the Settings menu. | FAST token revoked. His device is gone from his OMEMO device list. Local data cleared. | e2e, it (signout) |
| A6 | An admin bans Bob while he is online. | His client returns to sign-in, shows the reason, and does not keep reconnecting. | e2e, it (signout) |
| A7 | Cut Bob's network for a while, then restore it. | The client reconnects and resumes. No messages are lost. | it (features) |
| A8 | Bob signs in on a second device, then removes the first device from his own keys. | The first device is removed and stops receiving encrypted messages. | it (signout) |

### One-to-one messaging

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A9 | Alice messages Bob and Bob replies. | Messages arrive. Receipts and typing indicators show. | e2e, it |
| A10 | Alice presses the up arrow and edits her last message. | Bob sees the corrected text. | it |
| A11 | Bob scrolls up in a long conversation. Open it on a second device. | Older messages load from the archive. Both devices show the same history. | it (MAM paging) |
| A12 | Bob signs out. Alice sends him several messages (try a very large number). Bob signs in. | He receives the backlog in order, and nothing overflows. | go (offline), GAP in UI |
| A13 | Bob is signed in on two clients. Alice messages him, and he replies from one. | Both clients show both sides (carbons). | it (features) |
| A14 | Send `*bold*`, `_italic_`, `` `code` ``, a `>` quote, a link and an image URL. | Styling renders. The link is clickable. The image shows inline. | GAP (styling unit tests only) |

### Contacts and profile

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A15 | Alice adds Bob from "Account actions". Bob accepts. Alice then removes him. | Presence is shared after accepting and stops after removal. | go (roster), GAP in UI |
| A16 | Alice opens Bob's profile. Bob sets an avatar. | Profile fields come from LDAP and are read-only. The avatar shows to others. | it |
| A17 | Alice blocks Bob from "Contact actions". Then unblocks from the blocked list. | Bob's messages stop, then resume. | it |
| A18 | Alice reports Bob as spam, once alone and once with block. | The report appears in the admin Moderation page. Block applies only when chosen. | it, GAP (admin side) |

### Group chat

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A19 | Alice, Bob and Carol join one room and chat. | All see each other's messages. History shows on join. | it |
| A20 | Alice invites Bob to a members-only or password room. | Bob gets the invite and can join. A non-member cannot. | it |
| A21 | Alice opens "People in this room". A moderator kicks or bans someone. | Roles and affiliations show. The removed user sees why. | GAP |
| A22 | Alice changes her nick and sets the subject. Bookmark the room, then reload. | Others see the nick and subject change. The bookmark persists. | it (bookmarks) |
| A23 | Alice joins the same room from two devices. | Both work, with no duplicate or lost messages. | it (features) |

### Files

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A24 | Alice attaches an image by button, by drag and drop, and by paste. | Bob sees each one. Images show inline. | it (upload), GAP (drag/paste) |
| A25 | Alice sends a file over the size or quota limit. | A clear error. Nothing is sent. | go |
| A26 | Alice sends a file straight to Bob from the attach menu. | It arrives directly (Jingle). | it |
| A27 | An admin turns `file_transfer.enabled` off. | The attach button is disabled and has a tooltip. | e2e |

### OMEMO encryption

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A28 | Alice and Bob chat from first message. Inspect the stored message on the server. | Messages are encrypted. The server holds ciphertext only. | e2e, it |
| A29 | Alice opens the keys dialog and compares fingerprints with Bob. She verifies him. Then change his key. | Verified state shows. A changed key warns. | it |
| A30 | Bob adds a new device. | The new device cannot read earlier messages. | it |
| A31 | Alice sends an encrypted file. | Bob can open it. The upload holds ciphertext. | it |
| A32 | Alice, Bob and Carol use an encrypted members-only room. | All members read all messages. | it |
| A33 | Alice distrusts one of Bob's devices. | Nothing is encrypted to that device. | it |
| A34 | Alice chats encrypted with Conversations, Gajim or Dino. | Both directions decrypt. | manual |
| A42 | Alice chats encrypted with a client that has OMEMO 2 (python-omemo). | Messages go as OMEMO 2 both ways; the SCE envelope's sender is checked. | it (`make omemo-interop`), unit |

### Multiple accounts and federation

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A35 | Alice clicks Add account and enters `prosody.test` through the relay. She chats with Pat, then removes the account. | The relay privacy warning shows. Chat works. Removal clears the account. | e2e |
| A36 | Alice adds an account for an unreachable server. | The reason is shown. | it (accounts) |
| A37 | Alice messages `pat@prosody.test`, and Pat replies. | Messages cross s2s both ways. | go, GAP in UI |
| A38 | Alice changes settings on one device, then opens another. | Settings follow her (private PEP). | it (accounts) |

### Accessibility and display

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A39 | Use sign-in, conversation, dialogs and sending with the keyboard only. | Everything is reachable. Focus is visible. | e2e |
| A40 | Check sign-in, conversation, keys dialog and add-account dialog in both themes, with a screen reader. | No axe-core WCAG 2.1 A/AA violations. New messages are announced. | e2e (axe), GAP (screen reader) |
| A41 | Bob switches theme and reloads. | The choice persists. | GAP |

### Signed-in apps and connections

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| A43 | Alice opens Signed-in apps and signs out an old browser. | It is listed with its software and device; afterwards its session ends and its saved sign-in no longer works. A password app gets a hint to change the password. | go, unit |
| A44 | The server answers with a redirect to another host (`see-other-host`). | The client does not follow it; it stops and shows the address. | unit |

---

## B. Embeddable widget

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| B1 | On a host page in `web.allowed_origins`, embed `<xmpp-chat-widget server="…" with="alice@localhost">`. A visitor signs in and chats. | Conversation works inline. | e2e |
| B2 | Use isolated mode, with the host in `web.frame_ancestors`. | `/chat/widget` loads in the frame and works. | e2e |
| B3 | Load the widget from the disallowed demo host (5451), in both modes. | It is refused. | e2e |
| B4 | Visitor signs in by SSO in the popup, then reloads. | Session returns without the IdP. | e2e |
| B5 | Visitor sends the first message. | It is encrypted. Trust prompts appear. | e2e |
| B6 | Visitor signs out. Inspect browser storage. | Nothing is left behind. | e2e |
| B7 | An admin bans the visitor. | The widget ends the session and shows the reason. | e2e |
| B8 | Use the React demo host. Call methods and listen for events. | They work. | e2e |
| B9 | Admin edits `web.allowed_origins` or `web.frame_ancestors`. | The change applies live, without restart. | go, GAP in browser |

---

## C. Whole system

### Connectivity and security

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| C1 | Connect a standard client on 5222 (STARTTLS) and 5223 (Direct TLS). Try TLS 1.2. | Both work on TLS 1.3. TLS 1.2 is refused. | go |
| C2 | Sign in with SCRAM (after a first PLAIN login). Try SCRAM-PLUS. | Both succeed. | go |
| C3 | A native client signs in once, drops, and returns. | FAST reconnect is one round trip. Stream management resumes the session. | it, go (`xmpp-load -mode reconnect`) |
| C4 | Open more connections than `limits.max_conns_per_ip`. Fail logins past the rate limit. | Extra connections and logins are refused. | go |
| C5 | Try in-band registration. | Refused. | go |
| C6 | Fetch `/.well-known/xmpp-login.json` and `host-meta`. | Sign-in methods and endpoints are correct. | GAP |

### Federation

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| C7 | Alice and Pat exchange messages and presence. | Both directions work (EXTERNAL, dialback fallback). | go (`make dev-federation-smoke`) |
| C8 | Alice and Pat join the same federated room. | Messages cross servers. | go |
| C9 | Resolve a peer by SRV, then by a `federation.static_routes` entry. | Both find the peer. | go |

### Data, offline and mobile

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| C10 | Send to an offline user, then sign them in. | Delivered once, in order. | go |
| C11 | Set MAM preferences. Query 1:1 and room archives. | Policy is honoured. Paging works. | it, go |
| C12 | A mobile client registers push and goes inactive (CSI). | Push fires. Noisy stanzas are held. | go |
| C13 | Request upload slots. Use one after it expires. Exceed quota. | Slots are signed. An expired slot, or an over-quota upload, is refused. | go |

### Admin console

| ID | Steps | Expected | Coverage |
|---|---|---|---|
| C14 | Alice, Bob and Carol sign in through Dex. | Dashboard updates live. Operator and viewer see narrower actions. | console |
| C15 | Change a setting. Open History. Roll back. Open Audit. | A new version appears. Rollback restores the value. The audit log shows both. | console |
| C16 | Ban a user, then a CIDR, with an expiry. Lift the ban. | Active sessions end. Sign-in is refused during the ban and works after. | console, e2e |
| C17 | End one session, then sign the user out everywhere. | The sessions end. | console |
| C18 | Open Moderation after A18. | The report is listed. | GAP |
| C19 | Send an announcement. | All online users receive it. | go |
| C20 | Change federation settings. Fetch `/metrics`. | Changes apply. `xmppd_relay_*` metrics appear. | GAP |
| C21 | Run `chat26 config export`, then `import`. Run break-glass `admin rollback` (enabled). | Config round-trips. Rollback works. | go |
| C22 | Connect through the relay to a private, loopback or link-local address. Exceed `max_per_user`. | Refused unless a range allows it. | go |
| C23 | Add a TURN server under Call relays (STUN/TURN). A user's app asks for services (XEP-0215). | STUN and TURN are listed; TURN credentials expire after the set lifetime. | go |
| C24 | Stop the remote server while messages to it are unacknowledged, then start it. | Unacknowledged messages are sent once more over the new link, then bounced if it fails again. | go (acks), GAP (drop and resend) |

---

## J. End-to-end journeys

| ID | Journey | Expected |
|---|---|---|
| J1 | **New hire.** An admin adds an LDAP account. The user signs in at /chat/ by SSO, sets a profile and avatar, joins the team room, adds a contact and sends an encrypted file. | Every step works with no admin help after the account exists. |
| J2 | **Day in the life.** Alice is on laptop and phone. She goes offline, gets a backlog, replies from the other device, then signs out. | History is consistent on both. Sign-out removes that device only. |
| J3 | **Abuse response.** Carol reports Bob. Alice (admin) reviews it in Moderation and bans him. | Bob's sessions end with the reason shown. The audit log records it. |
| J4 | **Website support chat.** A site embeds the widget. A customer chats with Alice. Alice answers from /chat/. | Encrypted from the first message. Sign-out leaves nothing in the customer's browser. |
| J5 | **Federated chat.** Alice chats with Pat on Prosody, from /chat/ and from a second account through the relay. | Messages arrive both ways and history persists. |

---

## Known gaps

No automated test found for:

- password change
- group-chat kick and ban in the UI (A21)
- image paste and drag and drop (A24)
- message styling in the browser (A14)
- theme switching (A41)
- offline backlog in the UI (A12)
- discovery documents (C6)
- the third-party OMEMO clients (A34)

The Playwright `chat` project depends on the `setup` project, which signs in to the admin console, so the chat e2e tests also need the console and Dex working.
