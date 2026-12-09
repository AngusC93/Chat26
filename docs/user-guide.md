# Chat26 user guide

This guide is for people who run Chat26. It covers the admin console, the settings for the web chat client, signing in
with single sign-on, and the relay to other servers. The browser chat client itself is still being built; this guide
will grow when it ships.

## Signing in to the admin console

Open `https://<server>:8443/` and sign in with your organisation's single sign-on. What you can do depends on your role:

| Role | Can |
|---|---|
| Viewer | See the dashboard, sessions, rooms, the directory and the audit log. |
| Operator | Also end sessions, sign users out, and manage bans and reports. |
| Admin | Also change settings. |

## Settings

Choose **Settings** on the left, then a section. Changes apply as soon as you save, unless a field says it needs a
restart. Every save is a new version: **history** shows who changed what, and lets you go back to an earlier version.

### LDAP directory

Accounts and groups come from the directory set in **Settings → LDAP**. The server reads every user and group at
start, then again every sync interval (the **Directory** page shows the last sync and has **Sync now**).

The bind account must be allowed to read every user. The server pages its searches, but directories also cap the
total: OpenLDAP returns at most 500 entries unless the bind account has a higher limit, and the sync then fails with
"Size Limit Exceeded". In OpenLDAP give the bind account
`limits dn.exact="cn=readonly,dc=example,dc=com" size=unlimited` (with your bind DN); in Active Directory paged
searches are not capped this way.

### Web chat client

| Setting | What it does |
|---|---|
| **Serve the web chat client** | Turns the browser client at `https://<server>:5443/chat/` on or off. |
| **Single sign-on** | The OIDC provider your users sign in with. Leave **Issuer** empty to turn single sign-on off. |
| **Single sign-on only** | Hides the password form in the web client. Native apps can still use the directory password. |
| **Relay to other servers** | Lets users reach accounts on servers their browser can't connect to directly. Off by default. |

If a server answers the web client with a redirect to another host, the client does not follow it: it stops
and shows the address it was sent to.

**To set up single sign-on:**

1. At your identity provider, register a public client (PKCE, no client secret) with
   `https://<server>:5443/chat/` as its redirect URI.
2. In **Single sign-on**, fill in **Issuer** (the provider's https URL) and **Client ID**.
3. If your provider puts the username somewhere other than `preferred_username`, set **Username claim**.
4. Save. Users whose username matches an account in the LDAP directory can now sign in. Banned and disabled accounts
   can't.

**To allow the relay:**

1. Switch on **Enable the relay**.
2. Under **Allowed destinations**, list the servers users may reach: host names (`xmpp.partner.org`), subdomain patterns
   (`*.partner.org`), IP addresses or ranges (`10.20.0.0/16`). Private and internal addresses only work when you list
   them as an IP or range.
3. If a server uses its own certificate authority, put that CA's PEM file in **CA file**.
4. Save.

**Before you turn the relay on, know this:** the relay can read relayed messages that aren't end-to-end encrypted
(OMEMO). Turn it on only for servers your organisation trusts. See [relay.md](relay.md) for the technical details.

### Calls (STUN and TURN servers)

Under **Call relays (STUN/TURN)**, list the STUN and TURN servers that apps should use for audio and video calls.
For each, give the type (STUN, TURN, or TURNS for TURN over TLS), the host, and optionally the port and transport.
For a TURN server, also enter its shared secret (the `static-auth-secret` in coturn). Users' apps then get
short-lived TURN credentials from this server; **TURN credential lifetime** sets how long they last (default 1 hour).

### Security labels

Every message can carry a protective marking (for example OFFICIAL or PROTECTED), and the server only delivers a
message to people cleared for its marking. Set it up under **Security labels**:

| Setting | What it does |
|---|---|
| **Enabled** | Turns markings and clearance checks on. |
| **Catalogue** | The markings users can choose, **lowest first**. The order is what counts: a user cleared for a marking may send and receive it and everything above it in the list. Each has an id (never change it once in use), the marking text and its colours. |
| **Default marking** | Given to messages sent without one (OFFICIAL by default). |
| **Clearances by directory group** | Directory group name → the highest marking its members may send and receive. Someone in several groups gets the highest. |
| **Default clearance** | For everyone in none of those groups. Empty: the default marking. |
| **Highest marking for other servers** | Messages above it are not sent to, or accepted from, other servers. Empty: none cross. |
| **Unprotected downloads** | Off (recommended): a marked file can only be downloaded by a signed-in user cleared for its marking. On: anyone with the link can download it, as other XMPP clients expect. |

Clearances follow the directory: when someone leaves a group, the change applies from the next directory sync.
The **Directory** page shows each group's clearance.

**In the web chat**, a picker next to the message box sets the marking of your next message; it only offers markings
you're cleared for. Each message shows its marking, and the conversation shows the highest marking on screen at the
top and bottom. If someone isn't cleared, your message shows **Not delivered: Not cleared for … information** and
they never receive it. In group chats, people without the clearance simply don't receive the message.

The server decides the marking text and colours from the catalogue, so a client can't show a marking other than the
one enforced. Messages stored offline or in the archive are checked again when they're delivered, so someone whose
clearance was removed doesn't get them later.

**Files** carry the marking chosen for the message that shares them. You can't share a file in a message marked
lower than the file. Opening a marked file needs a short-lived download ticket, which the server gives only to signed-in
users cleared for its marking, so a forwarded or copied link doesn't open for anyone else. Someone not cleared sees
**not cleared for its marking** instead of the file.

**Limits:** other XMPP clients that don't support security labels can still send; their messages and files get the
default marking. They can't open marked files unless **Unprotected downloads** is on. Encrypted (OMEMO) messages
carry the default marking.

### Embedding the client in other sites

Under **Web clients**, add each site that embeds the chat client:

- **Allowed WebSocket origins:** sites whose pages may connect to this server, for example
  `https://intranet.example.com`.
- **Allowed embedders:** sites that may show the chat client in a frame.

## Sessions

**Sessions** lists everyone connected right now. Relayed connections show as **Relayed to** with their destination.
From the **⋮** menu on a row, an operator can:

- **End this session:** that one connection closes, and the user can sign in again.
- **Sign the user out everywhere:** every session closes, and every device must sign in again.

Banning an account or an address (**Moderation**) also closes its sessions and relayed connections straight away.

Users can do this for themselves. In the web client, **Signed-in apps** in the menu lists the apps signed in to
their account. **Sign out** next to one ends it and cancels its saved sign-in. An app that signed in with the
password can come back with it, so the dialog suggests changing the password too.

## Checking that things work

| Check | How |
|---|---|
| Health | The dashboard shows **Healthy**, or which check is failing. |
| Sign-in methods offered | Open `https://<server>:5443/.well-known/xmpp-login.json`. |
| Recent actions | **Audit** lists settings changes, kicks, bans and relayed connections, with who did them. |
| Monitoring | Metrics are at `https://<server>:8443/metrics`; relay metrics start with `xmppd_relay_`. A scraper sends `Authorization: Bearer <token>`, with the token in the file named by `[admin] metrics_token_file`. Without that, a signed-in viewer can read them. |
