# Running Chat26 at SECRET

Settings for an Chat26 deployment on a SECRET network, following
[docs/security-compliance.md](../../docs/security-compliance.md). They turn off
everything that would carry data across the security boundary and turn on
the controls the server offers. They do not make the system compliant by
themselves: the platform, the identity provider, HACE between sites and
organisational processes are needed too.

## Build

Use the container image or `make build`. Both build on the validated Go
Cryptographic Module (`GOFIPS140`, CMVP #5247 for v1.0.0) and run in FIPS
140-3 mode. Record the module version and certificate in the release notes.

## Bootstrap

Start from [chat26.toml](chat26.toml): Postgres over verified TLS, the admin
console on an internal address, MFA required for admins, break-glass off.

## Database logging

Postgres logs its own events: sign-ins, schema, role and privilege changes,
and failed statements (ISM-1536). Include [postgresql.conf](postgresql.conf)
in the server's configuration and forward its stderr to the central log
facility as for Chat26. It does not log ordinary queries, which would copy
message contents into the log. Chat26 connects as `chat26@<host>`, so each
line names the Chat26 host.

## Runtime configuration

Set these in the admin console (Configuration) or with
`chat26 config export` / `config import`. Each change is versioned and audited.

| Setting | Value | Why |
|---|---|---|
| `federation.enabled` | `false` | Data would leave for other servers (§5). |
| `listeners.s2s`, `listeners.s2s_direct_tls` | empty | No federation ports. |
| `listeners.component`, `components` | empty | XEP-0114 is unencrypted and uses SHA-1. |
| `chat_client.relay.enabled` | `false` | The server would connect out for browsers. |
| `web.allowed_origins`, `web.frame_ancestors` | empty | No third-party sites host the client. |
| `chat_client.sso` | the internal IdP, with `required_acr` / `required_amr` | Users sign in with MFA (ISM-0974, 1504). |
| `chat_client.refuse_passwords` | `true` | Native clients cannot bypass MFA with the directory password. |
| `chat_client.sso_only` | `true` | The web client shows only single sign-on. |
| `security_labels.enabled` | `true` | Messages carry a PSPF protective marking and are only delivered to users cleared for it. Map your clearance groups in `security_labels.clearance_groups` and extend the catalogue to the system's highest classification. |
| `chat_client.refuse_omemo` | `true` | OMEMO uses algorithms outside ASD's approved list (ISM-0471, 0481). The server refuses OMEMO key nodes and OMEMO-encrypted messages, so no client can use it. |
| `stream.fast_token_ttl` | `12h` | A device signs in again at least every 12 hours (ISM-0428). |
| `ldap.scram_cache` | `false` | Not needed once passwords are refused. |
| `file_transfer.enabled` | `false`, or a quota and platform-encrypted storage | Uploads are capability URLs, kept forever. |
| `mam.retention` | your records-retention period | Default is forever. |
| `retention.uploads`, `retention.offline_messages`, `retention.spam_reports` | your records-retention periods | Deleted hourly once older. Default is forever. Open spam reports are never deleted. |
| `web.security_contacts`, `web.security_policy` | your vulnerability contacts | Serves `/.well-known/security.txt` (ISM-1717). |
| `web.sign_in_banner` | your conditions of use | Shown before sign-in in the admin console, web client and widget (ISM-0408). |
| `chat_client.idle_lock` | `15m` | The web client and widget sign out after 15 minutes without input (ISM-0428). |
| `limits.account_lockout_attempts`, `limits.account_lockout_duration` | `5`, `0s` | Five failed password sign-ins lock the account until an admin lifts it (ISM-1403). |
| `motd` | optional | Shown after sign-in. |

## Not covered by configuration

- **Push notifications** (XEP-0357): users register push services from their
  own clients, and the server has no switch to refuse them. Block outbound
  traffic to push services at the network boundary.
- **Logs**: Chat26 writes JSON to stderr, including every audit-log entry.
  [fluent-bit/](fluent-bit/) ships it to Elasticsearch over TLS 1.3, with
  audit entries in their own index. Every line and audit entry names the
  Chat26 host (`log.host`, default the host name; ISM-0585). Postgres's log
  (above) needs its own route to the facility: the Fluent Bit config here
  takes only Chat26's output.
