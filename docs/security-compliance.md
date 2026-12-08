# Security compliance assessment: FIPS 140-3 and the Australian ISM

An analysis of the xmppd server and its web clients (admin console, `/chat/`, widget) against **FIPS 140-3** and the Australian Government **Information Security Manual (ISM)**, at the **SECRET** classification.

This is a technical assessment of the code and its default configuration. It is not an IRAP assessment and it does not authorise anything. Items marked *deployment* depend on how the system is run, not on this code.

## 1. Scope, sources and limits

**Versions**
- ISM: the current release is **December 2026** (published 3 December 2026). The control wording below comes from the ACSC's machine-readable catalogue ([ism-oscal](https://github.com/AustralianCyberSecurityCentre/ism-oscal), release v2026.09.4), which stops at **September 2026**. cyber.gov.au could not be reached while this was written. Controls added or changed in December 2026 are therefore **not checked**. The December changes document reports new controls on CI/CD pipeline definitions, independent review of changes to release branches, and central logging of signing operations. Check them against the [December 2026 changes PDF](https://www.cyber.gov.au/sites/default/files/2026-11/ISM%20December%202026%20changes%20(December%202026).pdf).
- FIPS 140-3: assessed with the Go 1.27.4 toolchain in this repo.

**What was checked and how**
- Cryptography and security controls were inventoried from the source (file:line references below; the main ones were opened and confirmed).
- TLS behaviour was probed on the running server (`openssl s_client`, port 5443, 5 December 2026).
- FIPS behaviour was tested by running the whole Go test suite with `GODEBUG=fips140=on` and `fips140=only`, and by building with `GOFIPS140`.
- The browser clients were assessed from source only. No browser was run for this.

**Assumptions at SECRET**
- The system runs on a SECRET network. Traffic that leaves that network, or crosses between sites, is protected by ASD-approved HACE (ISM-0467, ISM-0460, ISM-1802). That is outside this code.
- Where a control only says "ASD-approved cryptography" this document tests it against the Approved Cryptographic Algorithms (AACA) and Protocols (AACP) lists.
- ISM controls that apply to organisational process (policies, personnel, physical, incident response) are not assessed.

## 2. Summary

| Area | Status |
|---|---|
| TLS on the server | **Met.** TLS 1.3 only, AES-GCM only, NIST curves only (FIPS mode, §4.1). |
| Approved algorithms (AACA) | **Server: mostly met.** SHA-1 remains only as an XMPP protocol identifier (caps, avatars) and in the XEP-0114 component handshake. **OMEMO: not met, and refused when `chat_client.refuse_omemo` is on.** |
| FIPS 140-3 | **Enabled.** Builds use the validated module (v1.0.0, CMVP #5247) and run with `fips140=on` (§3). |
| Multi-factor authentication | **Met when configured.** `chat_client.refuse_passwords` closes the password bypass; `required_acr` / `required_amr` check the IdP's MFA (§4.2). |
| Session and account controls | **Met when configured.** Account lockout (ISM-1403), idle sign-out in the web client and widget (ISM-0428), a sign-in banner (ISM-0408), and a configurable token lifetime. |
| Event logging | **Mostly met.** Failed logins and audit entries logged, UTC times, forwarded to Elasticsearch by Fluent Bit. The `audit_log` table is append-only and hash-chained (ISM-1815). |
| Web application controls | **Met.** Cookies, CSP, HSTS and `X-Frame-Options`. |
| Software development and supply chain | **Mostly met in the pipeline.** CI with SCA, SAST, DAST, secret scanning, SBOM and CBOM, and signed images; base images pinned by digest. Needs the pipeline to run and a disclosure policy (§4.5). |
| Data at rest | **Met for users' data.** Messages, private data, PEP, pending requests, the SCRAM cache and uploaded files are encrypted by the application (AES-256-GCM). Room configuration, rosters, metadata and logs rely on the platform. |

**Three findings that decide whether this can run at SECRET**

1. **Federation, relay and external push cross the security domain.** At SECRET they must be off or behind an approved cross-domain solution. The same goes for the widget on third-party origins. See §5.
2. **OMEMO is not ASD-compliant.** It is built on X25519, XEdDSA, AES-CBC with a truncated HMAC, in JavaScript that is not FIPS-validated. ISM-0471 and ISM-0481 allow only approved algorithms and protocols. OMEMO should be disabled at SECRET, or replaced with a profile built on approved algorithms. `chat_client.refuse_omemo` disables it in the server for every client: OMEMO key nodes cannot be published or fetched, are left out of disco and are not sent as last items (`c2s/pep.go`, `TestRefuseOMEMO`), so no session can start. OMEMO-encrypted messages from clients are refused with `policy-violation` and not delivered (`TestRefuseOMEMOMessages`), so keys fetched before the switch was turned on cannot be used either. Messages arriving over federation are not checked; federation is off at SECRET. The web client and widget then hide encryption. Transport protection (TLS 1.3 with approved settings, plus HACE between sites) is what the ISM actually asks for.
3. **FIPS mode is on.** The server builds on the validated module and runs in `fips140=on` mode (§3). The client side (OMEMO, browser crypto) is unchanged.

## 3. FIPS 140-3

### 3.1 Module status

| Item | Finding |
|---|---|
| Module | The Go Cryptographic Module. The toolchain ships two snapshots in `$GOROOT/lib/fips140`: `v1.0.0` and `v1.26.0`. |
| Certification | The toolchain's own `certified.txt` lists only **v1.0.0** (CMVP #5247). `inprocess.txt` lists **v1.26.0**. A third-party newsletter reports that v1.26.0 was later certified as #5581 and adds ML-KEM and ML-DSA. **Check the NIST CMVP page for the module you deploy before relying on it.** |
| Server build | `make build` sets `GOFIPS140=v1.0.0`; `cmd/xmppd/main.go` has `//go:debug fips140=on`. FIPS mode is **on** even for `go run`. |
| Docker build | `ARG GOFIPS140=v1.0.0` (`Dockerfile`). Checked: the image's binary reports `GOFIPS140=v1.0.0-c2097c7c` and `DefaultGODEBUG=fips140=on`. |
| Dependencies | Only Go stdlib crypto is used by this code. `golang.org/x/crypto` is an indirect dependency (through `go-ldap`) and is not imported by xmppd. |
| Browser | Not covered. WebCrypto depends on the browser's own module. `@noble/curves` and `@noble/hashes` are pure JavaScript and are not validated. |

`GOFIPS140=v1.0.0`, `v1.26.0` and `latest` all build, and the resulting binaries default to `fips140=on`.

### 3.2 Test results

`GODEBUG=fips140=on go test ./...`: **everything passes.** In `on` mode non-approved algorithms still work, so this shows that the approved parts run on the validated module and nothing is broken by it.

**After the changes (6 December 2026):** with `GOFIPS140=v1.0.0`, `fips140=on` passes everything; `fips140=only` fails only `TestCapsVer` (c2s) and `TestFederatedPEP` (s2s), both on SHA-1 as an XMPP protocol identifier (item 5 below). The secrets-sealing failures are fixed. The table below is the original result.

`GODEBUG=fips140=only go test ./...` (non-approved algorithms refused): five tests fail in three packages. Each panic stops the rest of its package, so more would appear after these are fixed.

| Failure | Where | Cause |
|---|---|---|
| `TestCapsVer` panics | `internal/c2s/caps.go:197` | SHA-1 for XEP-0115 entity capabilities |
| `TestFederatedPEP` panics | `internal/xmpptest/client.go:439` (test client; the server uses the same hash in `caps.go`) | SHA-1 |
| `TestSealer`, `TestLoadBootstrap`, `TestSealSecrets` fail | `internal/config/types.go:82` | `cipher.NewGCM` with caller-supplied nonces. `only` mode requires `NewGCMWithRandomNonce`. |

### 3.3 Cryptography inventory (server)

| Use | Algorithm | File | FIPS |
|---|---|---|---|
| TLS 1.3 (c2s, s2s, https, admin, LDAP, OIDC, relay, Postgres) | AES-128/256-GCM; SecP384r1MLKEM1024, P-384, SecP256r1MLKEM768, P-256, P-521 (`certs.CurvePreferences`, used by every TLS config) | `internal/certs/store.go`, `internal/relay/dial.go`, `internal/auth/ldap.go`, `internal/s2s/out.go`, `internal/admin/auth.go`, `internal/c2s/oauth.go`, `cmd/xmppd/helpers.go` | yes. ChaCha20 is removed by FIPS mode; X25519 is not configured. Probed: X25519 and ChaCha20 refused (alert 40). |
| SCRAM-SHA-512/256 | PBKDF2 (210,000 iterations for new keys; older keys re-derived at the next PLAIN login), HMAC, SHA-512/256 | `internal/c2s/scram.go` | yes. SCRAM-SHA-1 is no longer offered. The `pbkdf2.Key` error is checked. |
| FAST tokens | HMAC-SHA-256 | `internal/fast/fast.go:48-52` | yes |
| Upload slot URLs | HMAC-SHA-256, 32-byte random key per process | `internal/upload/upload.go:95-98` | yes |
| s2s dialback | HMAC-SHA-256 | `internal/s2s/conn.go:45-49` | yes |
| Component handshake (XEP-0114) | **SHA-1** | `internal/component/component.go:289` | no. Do not configure components at SECRET. |
| Entity caps, avatar and PEP hashes | **SHA-1** (protocol identifiers) | `caps.go:197`, `avatar.go:224`, `pep.go:162` | no (not a security use, but it panics in `only` mode) |
| Config secrets at rest | AES-256-GCM with `NewGCMWithRandomNonce`, JSON path as associated data | `internal/config/types.go` | yes. Same stored layout, so existing values open (`TestSealerOpensEarlierFormat`). |
| Key derivation | HMAC-SHA-256 of a label; SHA-256 of a prefix and key | `internal/config/types.go:67-71,86` | primitives yes, not a NIST-approved KDF |
| Admin session token, break-glass code | 32 random bytes, stored as SHA-256 | `internal/admin/auth.go:198-204`, `internal/storage/adminsession.go:127` | yes |
| Randomness | `crypto/rand` everywhere. No `math/rand` in non-test code. | | yes |
| PostgreSQL | When the DSN asks for TLS, xmppd holds it to TLS 1.3 and the approved curves. A non-local connection without TLS logs a warning. Dev DSNs still use `sslmode=disable`. | `cmd/xmppd/helpers.go` (`secureDBTLS`), `deploy/secret/xmppd.toml` | yes with `sslmode=verify-full` (*deployment*) |
| Linked, unused | `go-ldap` links MD4, MD5 and NTLM code for binds xmppd never makes | `go.mod` | not used |

### 3.4 Cryptography inventory (web clients)

| Use | Algorithm | Where | FIPS |
|---|---|---|---|
| OMEMO key agreement | X25519 (`@noble/curves`) | `web/projects/omemo/src/lib/keys.ts` | no (not validated, not approved) |
| OMEMO signatures | XEdDSA (custom, on `@noble/curves` and SHA-512) | `keys.ts:91-123` | no |
| OMEMO key derivation | HKDF-SHA-256, HMAC-SHA-256 (`@noble/hashes`) | `kdf.ts` | primitives approved, implementation not validated |
| OMEMO message body | AES-256-CBC (WebCrypto), 8-byte truncated HMAC | `kdf.ts:39-56`, `session.ts:24` | depends on the browser |
| OMEMO payload | AES-**128**-GCM (WebCrypto) | `payload.ts:17-18` | depends on the browser |
| Encrypted files | AES-256-GCM (WebCrypto), key in the URL fragment | `aesgcm.ts:12-16` | depends on the browser |
| Local store | AES-256-GCM with a non-extractable WebCrypto key, in IndexedDB | `chat-state/src/lib/omemo-store.ts:98` | depends on the browser |
| SCRAM, FAST, PKCE | WebCrypto PBKDF2, HMAC, SHA-1/256/512 | `xmpp/src/lib/scram.ts`, `connection.ts:290`, `sso.ts:79` | depends on the browser |
| Randomness | `crypto.getRandomValues` | | depends on the browser |
| Relay | no TLS in the browser. The server terminates TLS 1.3 and sees the relayed stream in the clear. | `internal/relay/dial.go:242` | server side |

### 3.5 Remediation plan

In order. Items 1 to 3 give a server that runs in `fips140=on` mode on the validated module.

Items 1, 2, 3 and 6 are done (6 December 2026), and 7 on 7 December 2026; 4 and 5 are deployment and documentation.

1. **Build on the validated module.** Set `GOFIPS140=v1.26.0` (or the version you are certified for) in the `Dockerfile` and the `Makefile`, and add `//go:debug fips140=on` to `cmd/xmppd`. Record the module and certificate number in the release notes.
2. **Secrets sealing.** `config/types.go:82`: switch to `cipher.NewGCMWithRandomNonce` and derive keys with `crypto/hkdf` using SHA-384. This changes the stored format, so re-seal existing values on the next config write.
3. **SCRAM.** Remove SHA-1 from `scramHashes` (`scram.go:38`). Check the error from `pbkdf2.Key` (`scram.go:89`; it is ignored now). Raise the iteration count above 4,096 and make it configurable.
4. **Component handshake.** XEP-0114 requires SHA-1. At SECRET, disable the `components` listener.
5. **Protocol-identifier SHA-1** (caps, avatar, PEP). Not a security use, so it stays. Run in `on` mode, not `only`, and say so in this document. Moving to `only` would need the protocol to change.
6. **Database.** Use `sslmode=verify-full` and set a TLS 1.3 minimum in code (`helpers.go:45-55`). Today pgx's own defaults apply.
7. **Clients.** Done: the `xmppd-chat` secrets store (FAST tokens, secondary-account passwords) is sealed like the OMEMO store, with AES-256-GCM under a non-extractable WebCrypto key and the record name as associated data (`secrets.ts`). Values stored unsealed by earlier versions are re-sealed when first read. OMEMO is refused at SECRET with `chat_client.refuse_omemo` (§4.1). Browser FIPS status can only be claimed for browsers run in a validated mode.

Not done and not planned here: validating the Go build in a particular environment (operational environment testing is a CMVP matter for the module vendor), and the browser crypto.

## 4. ISM assessment (SECRET)

Status: **Met**, **Partial**, **Not met**, **Deployment** (depends on how it is run), **IdP** (depends on the identity provider), **N/A**. Evidence is `file:line`. Control wording is from the September 2026 catalogue. The control IDs below were looked up there.

### 4.1 Cryptography

| ISM | Requirement (short) | Status | Evidence and remediation |
|---|---|---|---|
| 0471, 0481, 0469 | Only AACAs and AACPs are used by applications and libraries, and for data in transit | **Server: Partial. Client: Not met** | Server: TLS and SCRAM are approved-only now. SHA-1 remains as a protocol identifier and in XEP-0114 (do not configure components). Client: OMEMO's X25519, XEdDSA and AES-CBC. Met at SECRET when `chat_client.refuse_omemo` is on. |
| 1139 | Latest TLS version only | **Met** | TLS 1.3 min and max (`certs/store.go:144-145`). A TLS 1.2 client is refused (alert 70, probed). |
| 1369 | AES-GCM for TLS | **Met** | FIPS mode removes ChaCha20-Poly1305. Probed: a ChaCha20-only client is refused. |
| 1370, 1373, 1553 | Server-initiated renegotiation only, no anonymous DH, no compression | **Met** | TLS 1.3 has none of these. |
| 1372, 1453 | Ephemeral DH/ECDH, forward secrecy | **Met** | TLS 1.3. |
| 1374, 1375 | SHA-2 certificates, SHA-2 for HMAC and PRF | **Met** (certs: **Deployment**) | TLS 1.3 uses SHA-256/384. Certificate hash is the deployer's choice. Dev certs are ECDSA P-256. |
| 1761, 1763 | At SECRET, ECDH and ECDSA use NIST P-256, P-384 or P-521, preferably P-384 | **Met** (1763 with `[tls] require_p384`) | `certs.CurvePreferences`: NIST curves and their ML-KEM hybrids only. Go ignores the list's order, so a preference cannot be expressed; `[tls] require_p384 = true` (bootstrap, set in `deploy/secret/xmppd.toml`) allows only P-384 and SecP384r1MLKEM1024 on every connection, Postgres included. Probed: P-256 and P-521 refused, P-384 accepted. |
| 1767 | SHA-2 with output of at least 256 bits at SECRET | **Partial** | SCRAM is SHA-2 only. SHA-1 remains only as an XMPP protocol identifier (entity caps, avatar ids), which the protocols require and which protects nothing. XEP-0114's SHA-1 handshake is closed off by `[security] refuse_components` in the bootstrap file (set in `deploy/secret/xmppd.toml`; the console cannot undo it; `TestRefusedListener`). |
| 1769 | AES-128, 192 or 256 at SECRET | **Met** (server) / **Partial** (client OMEMO uses AES-128-GCM for payloads, `payload.ts:17-18`) | |
| 0479 | No ECB | **Met** | None found. |
| 1990, 1995, 1991, 1996 | ML-KEM and ML-DSA: use FIPS 203/204, FIPS 140-3 validated, ML-KEM-768 or 1024, hybrid allowed if one part is an AACA | **Met for ML-KEM. ML-DSA not used** | TLS offers only SecP384r1MLKEM1024 and SecP256r1MLKEM768, each a hybrid with a NIST curve (an AACA), from Go's FIPS 140-3 module (`certs.CurvePreferences`, `internal/certs/store.go`). X25519MLKEM768 is not configured. `[tls] require_p384` leaves only the ML-KEM-1024 hybrid, which ASD prefers. `TestPostQuantumKeyExchange` checks the negotiation, in FIPS mode too: both hybrids are negotiated and preferred over plain ECDHE, and X25519 and X25519MLKEM768 are refused. ML-DSA waits on Go and the CA (`docs/pqc-transition.md`). |
| 1917, 2073 | Support ML-DSA-87, ML-KEM-1024, SHA-384/512 and AES-256 by 2030, with a transition plan | **Partial** | Plan in `docs/pqc-transition.md`. ML-KEM-1024 (hybrid with P-384), SHA-384/512 and AES-256 are supported now. ML-DSA-87 waits on Go's crypto/tls and the organisation's CA. |
| 0507 | Key management processes and procedures | **Met for the secrets key** | `docs/key-rotation.md`: a new key with the old one as `secrets.previous_key_file` (both open, new values and FAST tokens use the new key, old FAST tokens keep working), `xmppd secrets rotate` re-seals every stored configuration version in one audited transaction (`TestConfigReseal`, `TestSealerRotation`, `TestFASTKeyRotation`), then the old key is removed and destroyed. Audit-log copies and older backups stay under the old key. The schedule, custody and destruction of keys, and TLS keys and certificates, are the organisation's process. |
| 1080, 1059, 0460 | Approved crypto and HACE for data at rest, SECRET media with HACE | **Partial** (application) / *Deployment* (media) | The application encrypts users' data with AES-256-GCM from the FIPS module, under keys derived from the secrets key: archive, offline messages, `user_data` (private XML, vCards, SCRAM cache), PEP items and pending requests per row with the row's identity as associated data (`internal/storage/cipher.go`), and uploaded files with a per-file key in 64 KiB authenticated chunks (`internal/upload/crypt.go`). Rosters (contact names and groups), room passwords and subjects, and upload file names and types are sealed the same way. `xmppd data seal` encrypts data stored earlier; `secrets rotate` re-seals it (`TestSealData`, `TestRosterPostgresSealed`, `TestFileEncryption`, `TestHandlerEncrypts`). Left in the clear because the server looks rows up by them: account and contact JIDs, file sizes and times, and the marking of each upload. Sessions are in memory only; logs are protected centrally (1815). The application is not HACE: ISM-1059/0460 need HACE-encrypted media at SECRET, which is a platform matter. |
| 1781 | All data on network infrastructure is encrypted with approved crypto | **Partial** (*deployment*) | Postgres: TLS 1.3 with approved curves when the DSN uses TLS (`deploy/secret/xmppd.toml` does); a warning otherwise. The component protocol (XEP-0114) is unencrypted by design: do not use it. |
| 0467, 0499, 1802 | HACE protects SECRET data over insecure networks | **Deployment** | |
| 0457, 0465 | Common Criteria evaluated crypto for PROTECTED and OFFICIAL: Sensitive data | **N/A** at SECRET (HACE applies instead) | |

### 4.2 Identity and access

| ISM | Requirement (short) | Status | Evidence and remediation |
|---|---|---|---|
| 0974, 1173, 1504, 1505 | MFA for unprivileged and privileged users and for online services | **Met when configured** | `chat_client.refuse_passwords` stops offering and accepting PLAIN and SCRAM for every client (`c2s/sasl.go`). `chat_client.sso.required_acr` / `required_amr` and `[admin.oidc] required_acr` / `required_amr` refuse tokens without the required strength (`config/mfa.go`, `TestSSORequired`); the admin console also sends `acr_values`. `auth_time` is not checked. |
| 1401, 1682, 1872 | MFA is phishing-resistant | **IdP** | Depends on the IdP. Not enforced or checked here. |
| 1683 | Log successful and unsuccessful MFA events | **IdP** | |
| 1403 | Account lockout after at most five failed logons | **Met** | `limits.account_lockout_attempts` (default 5) failed PLAIN or SCRAM sign-ins lock the account for `account_lockout_duration` (or until an admin lifts it in Moderation), audited as `account.locked` (`c2s/lockout.go`, `TestAccountLockout`). The per-IP rate limit still applies. Single sign-on failures are the IdP's to count. |
| 0421, 1557 | Password length for single-factor use (17 characters at SECRET) | **Deployment** | The directory sets password policy. The server does not check. |
| 0428 | Session lock after at most 15 minutes of inactivity and 12 hours overall | **Met** | Admin console: **15-minute idle**, 8-hour absolute (`admin/auth.go`); timed refreshes do not extend it (`X-Xmppd-Background`, `TestAdminSessionIdleTouch`). Chat client and widget: `chat_client.idle_lock` signs out after no keyboard, pointer or touch input, deleting the FAST token and saved password but keeping the OMEMO keys (`chat-state/src/lib/idle.ts`). `stream.fast_token_ttl` bounds a device's session (12 hours in `deploy/secret/README.md`). |
| 0408 | Logon banner | **Met** | `web.sign_in_banner` is shown before sign-in: the admin console must accept it before the IdP (`admin/auth.go`, `TestAdminSignInBanner`), and `/chat/` and the widget show it above the sign-in options (published in `/.well-known/xmpp-login.json`). |
| 0430 | Access removed the same day it is no longer needed | **Met** | Directory removal ends sessions and revokes FAST tokens (`c2s/directory.go:49-53`), subject to the sync interval (default 5 minutes). |
| 2049 | Changing permissions or credentials forces re-authentication | **Met** | A removed directory user is signed out. A password change (`pwdChangedTime` in the directory sync) revokes FAST tokens, drops the cached SCRAM keys and ends sessions, audited as `account.password_changed` (`TestPasswordChangedEndsSessions`). Detected at the next sync (`ldap.sync_interval`). |
| 2067 | Single Sign On is matched by Single Logout | **Met** | The admin console returns the IdP end-session URL (`admin/auth.go`). The chat client goes to the IdP's `end_session_endpoint` on sign-out, and the widget opens it in a popup (`chat-state/src/lib/sso.ts`). Server-ended sessions and the idle lock do not, so the page can say why. |
| 1614, 1615, 1795 | Break-glass credentials are changed after use, tested, 30+ characters | **Partial** | Break-glass codes are single-use, hashed and audited (`cmd/xmppd/breakglass.go`). Rotation and testing are procedures. |
| 1227, 1597 | Random credentials, credentials obscured on entry | **Met** (generated secrets) / **Met** (password fields) | |

### 4.3 Event logging

| ISM | Requirement (short) | Status | Evidence and remediation |
|---|---|---|---|
| 1405, 1983, 1984 | Central event logging, sent promptly, encrypted in transit | **Met with the shipped configuration** (*deployment*) | JSON logs on stderr, now including every committed audit-log entry (`msg: audit`, `storage/auditlog.go`). `deploy/secret/fluent-bit/` forwards them to Elasticsearch within a second, over TLS 1.3 with the server certificate verified, buffered on disk. Tested end to end with the `fluentd` log driver. |
| 1815, 1985 | Logs protected from modification, deletion and unauthorised access | **Met** | The central copy is protected when the shipper's Elasticsearch account can only create documents (`deploy/secret/fluent-bit/README.md`). The `audit_log` table is append-only (migration 0014: triggers refuse UPDATE, DELETE and TRUNCATE for every role, and xmppd's role loses those privileges; `TestAuditLogAppendOnly`). Each row carries a SHA-256 hash chained to the one before (migration 0015), so a superuser who drops the triggers and edits rows is caught by `xmppd audit verify` or by comparing `audit_hash` with the central copy (`TestAuditHashChain`). |
| 0585 | Log date and time, user, description, equipment | **Met** | The audit table has time, actor, IP, action, target, before/after and the xmppd host that wrote the entry (migration 0016, `TestAuditHost`; covered by the hash chain, and entries from before it still verify). Every log line carries `host` (`log.host`, default the host name). Postgres's log names the xmppd host as its application. |
| 0988 | Accurate and consistent time source | **Met** (time sync: *deployment*) | Log times are written in UTC (`cmd/xmppd/helpers.go`, `utcTime`). Time sync is the deployer's. |
| 1911, 1978, 2051 | Security-relevant events logged, sufficient to detect cyber security events | **Met** | Every failed SASL sign-in is logged at WARN with user (as sent), IP, mechanism and condition (`c2s/sasl.go`, `saslFailure`). Admin sign-ins refused for weak authentication are logged and audited. |
| 2052, 2046 | Sensitive data is protected in logs | **Met** | Message content is not logged. The `broadcast` audit entry stores the announcement text. Spam reports store message text (`migrations/0012_moderation.sql:18`). |
| 1910, 2015 | Log network API calls that change data or read data not releasable | **Met** | Mutations are audited. Reads of the audit log, configuration, config versions and spam reports are audited, once per admin and endpoint every 5 minutes (`admin/readaudit.go`, `TestAdminReadsAudited`). |
| 1536 | Log database queries and errors | **Deployment** | `deploy/secret/postgresql.conf`: sign-ins and sign-outs, DDL (schema, role and privilege changes), and every failed statement with its error, without parameters; UTC, with user, database, client and application. Checked on Postgres 18 (7 Dec 2026). Ordinary queries are not logged, as they would copy message contents into the log. The Postgres log must be forwarded to the central facility. |
| 1906, 1907 | Logs are analysed in a timely manner | **Deployment** | |
| (retention) | The ISM says logs "should be retained for a suitable period" | **Met when configured** | `retention.uploads` (files and records), `retention.offline_messages` and `retention.spam_reports` (resolved ones), applied hourly (`cmd/xmppd/retention.go`), and `mam.retention`. All default to forever. The `audit_log` table is kept; retention of the central copy is set in the SIEM. |

### 4.4 Web application

| ISM | Requirement (short) | Status | Evidence and remediation |
|---|---|---|---|
| 1552 | All content over HTTPS | **Met** | HTTPS only. The admin listener refuses plain HTTP unless bound to loopback (`admin/server.go:203-218`). |
| 2063, 2064, 2065, 2066 | Cookie flags, opaque signed tokens, 128+ bits, server-side sessions | **Met** | `__Host-` cookie with Secure, HttpOnly, SameSite=Strict, 32 random bytes, stored hashed (`admin/auth.go:73,198-204,328-329`). |
| 1424 | `Content-Security-Policy`, `Strict-Transport-Security` and `X-Frame-Options` are set | **Met** | `X-Frame-Options: DENY` on the admin console and uploads; `SAMEORIGIN` on `/chat/` unless `web.frame_ancestors` lists other sites, when the CSP's `frame-ancestors` alone applies (the header cannot name them). |
| 1239, 1241 | Robust frameworks, output encoding | **Met** | Angular. No `bypassSecurityTrust` and no `innerHTML` in `web/projects`. |
| 0971, 1849, 1850 | OWASP ASVS, Proactive Controls and Top 10 | **Met** (Level 2) | `docs/asvs-review.md`: server and web apps reviewed against ASVS 5.0 Level 2 in four passes. 8 findings (1 high, 4 medium, 3 low), all fixed with tests. OMEMO excluded (refused at SECRET). Repeat at each major release. |
| (CSRF) | | **Met** | `X-Requested-With` header plus `http.NewCrossOriginProtection` (`admin/server.go:115`). |

### 4.5 Software development and supply chain

| ISM | Requirement (short) | Status | Evidence and remediation |
|---|---|---|---|
| 0402 | SAST, DAST and SCA before every release | **Met in the pipeline** | `.github/workflows/ci.yml`: CodeQL (SAST, Go and TypeScript), `govulncheck` and `npm audit` (SCA), and the OWASP ZAP baseline scan of `/chat/` and the admin console against the dev stack (DAST, `make dast`, reviewed exceptions in `.zap/rules.tsv`); releases wait for all of them. ZAP passes locally (0 warnings, 6 Dec 2026) after adding HSTS and `Permissions-Policy` to every HTTPS response. `npm audit` found 0 vulnerabilities locally (6 Dec 2026); `govulncheck` v1.10.0 found none (7 Dec 2026). |
| 1797, 2027 | Installers and updates are signed or have checksums. Artefacts verified. | **Met in the pipeline** | Release images are signed with cosign (keyless) and pushed by digest. Base images and CI actions are pinned by digest/SHA. Deployers must verify signatures (`cosign verify`). |
| 2030 | Scan commits for credentials | **Met in the pipeline** | gitleaks over the full history on every change. |
| 1730, 2054 | SBOM produced and used | **Partial** | SPDX SBOMs of the source and of each release image (attested to the image). Using them (2054) is a process. |
| 2083, 2082 | CBOM produced and used | **Partial** | `docs/cbom.cdx.json`: CycloneDX 1.6, 26 cryptographic assets (server and browser), validated with `cyclonedx-cli`. Kept by hand from §3.3 and §3.4: update both together. Using it (2082) is a process. |
| 1616, 1755, 1756, 1717 | Vulnerability disclosure programme, policy, and `security.txt` | **Met** (policy) / *Deployment* | `SECURITY.md` is the disclosure policy: private reporting through GitHub, acknowledgement in 5 business days, coordinated disclosure, safe harbour. `/.well-known/security.txt` (RFC 9116) is served once `web.security_contacts` is set (`chat/chat.go`); point its `Policy` at `SECURITY.md`. Running the programme is organisational. |
| 1754, 1908, 1909 | Vulnerabilities fixed in a timely way, disclosed, root-caused | **Deployment** | |
| 2044 | No default credentials | **Met** | There are none. Dev credentials are in `deploy/dev` only. |
| 2210, 2211 | Pipeline definitions are version-controlled, reviewed like code, and protected from change before and during a run | **Partial** | `.github/workflows/ci.yml` is in the repo. Review of changes to it needs branch protection on `main` (2222), and `.github/CODEOWNERS` covers `.github/`, the Dockerfile and the Makefile, so a code owner's review is needed once that is on. |
| 2212, 2213 | Runs start only from authorised identities or events; pipelines with secrets, signing keys or deployment access run only on reviewed code | **Partial** | Pull requests run with a read-only token and no secrets (`pull_request`, not `pull_request_target`). Signing and pushing run only on `v*` tags (`release` job). Who may push tags is a repository setting: add a tag ruleset. |
| 2214, 2215 | Enforced stage order, no unauthorised bypass; emergency bypass authorised, time-limited, logged | **Partial** | `release` needs every check job (`needs:`). Bypass is possible for repository admins and is not logged by the pipeline. Rulesets with required checks and no bypass list close this. |
| 2216, 2217 | Ephemeral, isolated build environments | **Met** | GitHub-hosted runners: a fresh VM per job, destroyed afterwards. |
| 2218 | Build environments restricted to the network access each step needs | **Met in the pipeline** | Every job runs `step-security/harden-runner` with `egress-policy: block` and its own allow-list (`.github/workflows/ci.yml`). Check the first run after a change: a blocked host fails the job. |
| 2219 | Boundaries between activities at different trust levels | **Met** | Only the `release` job has `packages: write` and `id-token: write`. Other jobs have `contents: read`. |
| 2220, 2221 | Third-party actions authorised, pinned so content cannot change, re-verified regularly | **Partial** | Every action is pinned to a commit SHA with its tag in a comment, and `govulncheck` to a version. Dependabot raises action updates for review (`.github/dependabot.yml`). Regular re-verification is a process. |
| 2222 | Changes merged into release or integration branches are reviewed by someone other than the author | **Not met** | Nothing requires review on `main`: a direct push to it was accepted on 7 December 2026. The repository settings were not inspected. Turn on a ruleset requiring a pull request with one approval from someone other than the author. |
| 2223 | Release signing operations centrally logged and monitored for anomalies | **Met in the pipeline** | Keyless cosign signing is recorded in the Rekor transparency log. `.github/workflows/rekor-monitor.yml` runs Sigstore's rekor-monitor hourly for any certificate issued to this repository's workflows, and opens an issue for each entry. Close each issue once it matches an expected release; anything else is an incident. |
| 2224 | A production deployment cannot be authorised only by its initiator or an author of the changes | **Partial** | The `release` job runs in the `release` environment. Add required reviewers and "prevent self-review" to it in the repository settings. Deployment itself is outside this repository. |
| 2225, 2226, 2227 | Least-privilege, short-lived pipeline credentials, given only to the tasks that need them, constrained to approved environments | **Met** | Only the automatic `GITHUB_TOKEN` (per job, expires with it) and the OIDC token for keyless signing. Both are scoped per job by `permissions:`. |
| 2228 | Stored pipeline secrets rotated every 90 days | **N/A** | No stored secrets. |
| 2229 | Pipeline logs and artefacts do not disclose secrets | **Met** | GitHub masks the tokens. No step prints credentials. gitleaks scans the source. |
| 2230 | Third-party artefacts published in the last 24 hours are not imported, except for urgent fixes | **Met for updates** | Dependencies are locked (`go.sum`, `package-lock.json`, action SHAs, image digests) and change only through Dependabot pull requests, whose `cooldown: default-days: 1` keeps out releases published in the last 24 hours (`.github/dependabot.yml`). Dependabot security updates skip the cooldown, which matches the urgent-fix exception. `govulncheck` is pinned. A version a developer adds by hand is not checked. |

### 4.6 Other December 2026 changes

From the "December 2026 changes" list (published 3 December 2026), apart from the CI/CD controls in §4.5.

| ISM | Change | Status | Notes |
|---|---|---|---|
| 0988 | Time source: now also covers synchronising several time sources | **Deployment** | Log times are UTC (§4.4). Keep every node, Postgres and the log store on the same time source. |
| 1989 | Event log retention under AFDA Express: rescinded | **N/A** | This document never relied on it. Retention is set with `mam.retention` and `retention.*`. |
| 1559 | Minimum MFA password length raised from 6 to 8 characters (up to PROTECTED) | **IdP / directory** | Passwords belong to LDAP and the identity provider. Does not apply at SECRET, which has its own requirement. |
| 1873 | Phishing-resistant option for online customer services: rescinded in favour of 1874 | **IdP** | Phishing-resistant MFA (e.g. passkeys) is the identity provider's. `required_amr` can require it (§4.2). |
| 2168, 2169 | AI models in service contracts; AI applications not consenting to training on organisational data | **N/A** | The server and clients use no AI models or services. |
| 1870, 1871 | Application control for user profiles and temporary folders: rescinded | **N/A** | Host hardening, not this application. |
| 1807, 2170, 2171 | Daily automated asset discovery from inside and outside, reconciled with asset registers | **Deployment** | |
| 2172–2200 | Vulnerability management processes, priorities, response timeframes (one hour to two weeks), verification | **Deployment / process** | The project's part: `govulncheck`, `npm audit` and CodeQL run on every change and daily on a schedule (`ci.yml`, 03:17 UTC), so a vulnerability published against unchanged code is found within a day (supports 2202 and 2204). Released images need rebuilding and re-signing within the response timeframes, which needs a documented release procedure. |
| 1690–1904 (17 controls), 1698–1921 (9 controls) | Earlier patching and scanning controls: rescinded | **N/A** | Replaced by 2172–2203. Not cited in this document. |
| 2201, 2202, 2203, 2204 | Vulnerability scanning from inside and outside, daily for online services, weekly otherwise, faster when needed | **Deployment** | Scanning running systems is the operator's job. The daily dependency scan above covers the code. |
| 2205–2208 | Daily automated attack-path analysis | **Deployment** | |
| 2118, 2209 | Vulnerability assessments and penetration tests before deployment and every six months (now two controls) | **Deployment** | No test has been done yet. Plan: `docs/pentest-plan.md` (scope, rules of engagement, test areas tied to the ASVS findings, severity, reporting, six-monthly schedule). |
| 2231 | DNSSEC-signed authoritative zones | **Deployment** | The XMPP domain's zone, including its SRV records. |
| 2232, 2233 | Recursive resolvers validate DNSSEC and fail when validation fails | **Deployment** | xmppd uses the system resolver (`s2s/dns.go`, `net.DefaultResolver`) and does not validate DNSSEC itself. Point the host at a validating resolver. At SECRET federation and the relay are off, so xmppd does few external lookups. |
| Grammatical edits (24 controls) | No change of intent | **N/A** | |

## 5. Features that cross the security domain

These do not break a control by themselves. They mean data leaves, or can enter from outside, the SECRET network. They should be turned off, or placed behind an approved gateway.

| Feature | Why it matters | How to disable |
|---|---|---|
| **s2s federation** (5269, 5270, SRV lookups, dialback) | Data goes to other servers. SASL EXTERNAL trusts public CAs by default (`s2s/verify.go:87-115`). Dialback is a weaker fallback. | `federation.enabled = false`. If kept: `allow_domains`, `require_valid_certs`, `dialback_fallback = false`. |
| **Relay** (`/xmpp-relay`) | The server connects out to arbitrary hosts for a browser. It sees the stream, including SASL, in the clear (`relay/relay.go:22-23`). | `chat_client.relay.enabled = false`. |
| **Push** (XEP-0357) | Notifications go to an external push service. | Users register push services from their clients; the server has no switch. Block push services at the network boundary. |
| **Widget on other origins** | Allows other websites to host the client. | Leave `web.allowed_origins` and `web.frame_ancestors` empty. |
| **Uploads** | Unmarked files are capability URLs: anyone with the link can download them, `Access-Control-Allow-Origin: *`. With security labels on, marked files need a download ticket (below). | `file_transfer.enabled = false`, or set `retention.uploads` and keep labels on. |
| **Component protocol** (XEP-0114) | Unencrypted, SHA-1. | Do not configure `components`. |
| **SSO** | Needs the IdP to be inside the SECRET boundary. | Deployment. |

`deploy/secret/` has a bootstrap file and a checklist of runtime settings that turn these off.

### Protective markings and need-to-know

| Requirement | Status | Evidence and remediation |
|---|---|---|
| PSPF protective markings on information, shown to users | **Met when configured** | `security_labels` (XEP-0258). The server sets every message's marking from an admin-defined catalogue (default OFFICIAL), rewriting the display text so it cannot be spoofed (`internal/seclabel`, `TestNormalise`). The web client shows each message's marking and the highest marking in view at the top and bottom of the conversation. |
| Access limited to users with the clearance | **Met when configured** | Clearances come from directory groups (`security_labels.clearance_groups`). Senders can't use markings above their clearance; messages are refused to recipients without it, including offline delivery, archive results, carbons and group chat history (`router.Check`, `TestSecurityLabels`, `TestSecurityLabelsOfflineAndRooms`). Federation is capped by `federation_max`. |
| Marked attachments | **Met when configured** | The upload request carries the message's marking; the uploader must be cleared for it, and it is signed into the slot and stored with the file (`uploads.label`). Downloading a marked file needs a ticket valid for five minutes, given over XMPP only to signed-in users cleared for the marking (`urn:xmppd:upload:auth:0`); without one the server answers 403. A message can't share a file marked higher than itself (`TestMarkedAttachments`, `TestDownloadTickets`). `security_labels.public_downloads` turns tickets off for clients that can't fetch them. |

## 6. Remediation roadmap

Done on 6 December 2026: FIPS build and mode, approved TLS curves, sealing, SCRAM, server-side password refusal and MFA claim checks, failed-login logging, UTC logs, Postgres TLS, `X-Frame-Options`, the CI pipeline, digest-pinned images, `security.txt`, and the SECRET settings in `deploy/secret/`. They are struck through below.

**P1: blocks use at SECRET**
- Turn off federation, relay, push, components and third-party widget origins (§5).
- ~~Disable OMEMO~~ (`chat_client.refuse_omemo`), or specify an approved profile (§2, finding 2).
- ~~Enable FIPS mode and the validated module (§3.5, items 1 to 3), which also fixes the cipher and curve findings (ISM-1369, 1761, 1763).~~
- ~~Enforce MFA: a server-side `sso_only` and an `amr` or `acr` check (ISM-0974, 1173).~~
- ~~Session lock in the clients, a logon banner (ISM-0428, 0408). A shorter FAST lifetime~~ (configurable).
- ~~Forward logs to a central facility over approved TLS (ISM-1405, 1984).~~ ~~Protect the audit table itself (ISM-1815).~~ ~~Log failed chat logins (ISM-1911).~~

**P2**
- ~~Postgres over TLS with `verify-full` (ISM-1781).~~
- ~~Application-level encryption for uploads, the archive and the SCRAM cache (ISM-1080)~~ (`xmppd data seal` after upgrading). HACE media remains a platform matter.
- ~~Per-account lockout (ISM-1403). End FAST tokens on password change (ISM-2049). IdP logout from chat (ISM-2067).~~ ~~Audit reads (ISM-1910, 2015).~~
- ~~`X-Frame-Options` (ISM-1424).~~
- ~~A CI pipeline with `govulncheck`, `npm audit`, SAST, DAST, secret scanning, an SBOM and CBOM, digest-pinned base images, and signed images (ISM-0402, 1797, 2027, 2030, 1730, 2083).~~
- ~~Seal the browser secrets store (§3.5, item 7).~~

**P3**
- ~~Post-quantum transition plan (ISM-2073, 1917)~~ (`docs/pqc-transition.md`).
- ~~An ASVS review (ISM-0971)~~ (`docs/asvs-review.md`).
- ~~Key management and rotation procedures (ISM-0507).~~ Secrets key: `docs/key-rotation.md`.
- ~~`security.txt` (ISM-1717) and a disclosure policy (ISM-1755)~~ (`SECURITY.md`).
- ~~Marked attachments~~ and ~~sealing rosters and upload metadata (ISM-1080)~~.
- ~~UTC timestamps, data retention settings (ISM-0988).~~
- ~~Check the December 2026 controls~~ (§4.5, §4.6). Repository settings: branch protection with independent review on `main` (ISM-2222, 2210; deferred, to be set up later), a tag ruleset and a release environment with required reviewers (2212, 2224), no bypass (2214). Pipeline: ~~a 24-hour dependency cooldown and a pinned `govulncheck` (2230, 2220), a daily scheduled scan (2202)~~, ~~an egress allow-list (2218)~~, ~~Rekor monitoring (2223)~~.

## 7. Unverified

- The December 2026 controls were assessed from ASD's change list, not the full catalogue text.
- Whether Go module v1.26.0 holds a CMVP certificate (the toolchain says it is "in process"; a third party says certificate #5581 was issued).
- Browser-side behaviour was assessed from source only.
- `GODEBUG=fips140=only` stops each package at its first panic, so further failures may appear after the SHA-1 and GCM ones are fixed.
