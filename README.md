# xmppd

A low-latency XMPP server in Go, targeting [XEP-0479](https://xmpp.org/extensions/xep-0479.html)
(Compliance Suites 2023) at the Advanced level for the Core, IM, Mobile and Web categories.

- TLS 1.3 only. STARTTLS, Direct TLS (XEP-0368) and WebSocket (RFC 7395).
- Accounts come from LDAP. Configuration is versioned in PostgreSQL.
- Stanzas are forwarded without re-serialization: about 10 µs p50 and 25 µs p99 from receiving a stanza to queuing it.

Status: phases 1–2 of 7 are done (foundations, client connections, LDAP login, routing, roster).
See [docs/compliance.md](docs/compliance.md) for per-specification status.

## Development

Requires Go 1.27+ and Docker.

```sh
make dev-init   # dev certs, Postgres + OpenLDAP containers, load deploy/dev/runtime.json
make dev-run    # serve localhost on 5222 (STARTTLS), 5223 (Direct TLS), 5443 (WebSocket)
go run ./cmd/xmpp-smoke -ca deploy/dev/certs/ca.crt   # two LDAP users exchange messages
```

Dev users: `alice` / `alice-dev-pw`, `bob` / `bob-dev-pw` and `carol` / `carol-dev-pw` (`@localhost`).

```sh
make test              # unit tests
make race              # with the race detector
make test-integration  # against the dev Postgres and LDAP
make fuzz              # tokenizer and JID fuzzing
```
