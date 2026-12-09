# Chat26

A low-latency XMPP server in Go, targeting [XEP-0479](https://xmpp.org/extensions/xep-0479.html)
(Compliance Suites 2023) at the Advanced level for the Core, IM, Mobile and Web categories.

- TLS 1.3 only. STARTTLS, Direct TLS (XEP-0368) and WebSocket (RFC 7395).
- Accounts come from LDAP. Configuration is versioned in PostgreSQL and changed live from the admin console.
- Stanzas are forwarded without re-serialisation: about 2 µs p50 and 30 µs p99 from receiving a stanza to queuing it
  (1,600 msg/s through the real binary, with configuration being changed during the run). With 5,000 users
  signed in and 1,000 msg/s through the archive, end-to-end delivery is 0.3 ms p50 and 1.6 ms p99, with nothing
  lost ([docs/load-test.md](docs/load-test.md)).

See [docs/compliance.md](docs/compliance.md) for per-specification status.

## Container image

```sh
make image      # docker build -t chat26:dev .  (UIs and binary are built inside; no local Node or Go)
```

The image is distroless, runs as uid 65532, and exposes 5222, 5223, 5269, 5270, 5443 and 8443. Mount a
bootstrap file at `/etc/chat26/chat26.toml` (see `deploy/chat26.example.toml`), plus the secrets key and
certificates it names, and a volume at `/var/lib/chat26` if `file_transfer.storage_path` points there.
To run it on the dev stack instead of `make dev-run`, use `make dev-app` (after `make dev-init` once). It is
the `chat26` service in `deploy/compose.yaml`, profile `app`, with host networking because the dev config
reaches Postgres, LDAP and Dex on localhost. It uses the same ports as `dev-run`, so stop one before starting
the other. `make dev-down` stops it. Uploads in this setup live in a tmpfs and are lost on restart.

Notes:

- Listeners (`server.listeners.*` in the runtime config, `admin.listen` in the bootstrap file) must bind
  `0.0.0.0`, not `127.0.0.1`, to be reachable through published ports.
- Key and certificate files must be readable by uid 65532 (or run with `--user`).
- Relative paths in the runtime config resolve against the container's working directory (`-w`).
- The database, LDAP and the OIDC provider are not part of the image. Point the config at them.

## Development

Requires Go 1.27+, Node 24 (for the web UIs; TypeScript stays on 6.0, which Angular 22.3 needs) and Docker.

```sh
make dev-init   # dev certs; Postgres, OpenLDAP and Dex containers; load deploy/dev/runtime.json
make ui         # build the admin UI into the binary (once, and after UI changes)
make dev-run    # serve localhost: 5222 (STARTTLS), 5223 (Direct TLS), 5443 (WebSocket), 8443 (admin)
go run ./cmd/xmpp-smoke -ca deploy/dev/certs/ca.crt   # two LDAP users exchange messages
```

Dev users: `alice` / `alice-dev-pw`, `bob` / `bob-dev-pw` and `carol` / `carol-dev-pw` (`@localhost`).
`dave` is locked in the directory and cannot sign in anywhere.

### Admin console

Open https://localhost:8443/ and sign in through Dex with a directory account. Roles come from LDAP
groups (`deploy/dev/chat26.toml.in`): alice is **admin**, bob **operator**, carol **viewer**. Your browser
needs to trust the dev CA, `deploy/dev/certs/ca.crt`, for `localhost:8443` and Dex on `localhost:5556`.

- **Dashboard**: live sessions, throughput and routing latency (Server-Sent Events, one sample per second),
  health checks, certificates.
- **Settings**: every runtime setting, with help text, validation, and a review of the changes before saving.
  Most settings apply immediately; those marked with the restart icon apply after a restart. Secrets
  (the LDAP bind password) are write-only. "Test connection" checks LDAP settings before you save them.
- **Federation**: connections to other servers (direction, how each was authenticated, TLS details, traffic),
  the policy in force, and servers refused for lacking TLS 1.3 or a valid certificate. Operators can disconnect a
  server; the policy itself (allowed, blocked, certificate requirements, static routes) is under Settings.
- **History**: every saved version with what changed, and roll back to any of them.
- **Audit**: who changed what, sign-ins, and refused sign-ins.

The API behind it is documented in [api/openapi.yaml](api/openapi.yaml). Automation can call it with an OIDC
bearer token once `admin.oidc.api_audience` is set. `make dev-ui` runs the UI with live reload on
http://localhost:4200 (sign in on 8443 first).

Configuration can also be exported and imported from the command line; a running server applies an
imported version at once:

```sh
go run ./cmd/chat26 -config deploy/dev/chat26.toml config export -redact > cfg.json
go run ./cmd/chat26 -config deploy/dev/chat26.toml config import -f cfg.json -comment "from file"
```

### Federation

Server-to-server connections use TLS 1.3 only (STARTTLS on 5269, Direct TLS on 5270). A server is
authenticated by its certificate (SASL EXTERNAL); one whose certificate does not verify is checked by
dialback instead, unless `federation.require_valid_certs` names it or `federation.dialback_fallback` is off.
Connections are reused in both directions and stay open until `federation.idle_timeout`. Remote servers are
found through `_xmpps-server` / `_xmpp-server` SRV records (cached for their TTL), or
`federation.static_routes`.

The dev stack includes a Prosody peer serving `prosody.test` (user `pat` / `pat-dev-pw`):

```sh
make dev-federation        # start Prosody (also runs make dev-up)
make dev-run               # in another terminal
make dev-federation-smoke  # alice@localhost and pat@prosody.test exchange messages
```

Run `make dev-init` once more first if your dev database predates federation: the dev runtime config adds the
s2s listeners, the static route to Prosody and Prosody's CA.

### Load testing

```sh
go run ./cmd/xmpp-load -ca deploy/dev/certs/ca.crt -pairs 20 -rate 40 -duration 60s
```

It reports throughput and end-to-end latency every second and exits non-zero if any message is lost,
duplicated or reordered. Raise `limits.login_rate_per_ip` first if you use many pairs.

```sh
make test              # unit tests
make race              # with the race detector
make test-integration  # against the dev Postgres and LDAP
make ui-test           # admin UI and design system unit tests (Vitest)
make e2e               # console end-to-end tests (Playwright) against make ui dev-run
make fuzz              # tokenizer, JID and SASL fuzzing
```

## Licence

Proprietary: © 2026 Angus Clarke, all rights reserved (see [LICENSE](LICENSE)).
The source is published for reference only. It is not open source: you may not
use, copy or deploy it without a licence agreement. Security reports: see
[SECURITY.md](SECURITY.md).
Use needs a written licence agreement and a signed licence file; see
[docs/licensing.md](docs/licensing.md). Third-party components keep their
own licences, collected in the image at
`/usr/share/doc/chat26/THIRD_PARTY_NOTICES.txt` (`scripts/notices.sh`).
