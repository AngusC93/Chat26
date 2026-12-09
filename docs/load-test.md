# Load test

How Chat26 behaves with an agency-sized user base, measured on 8 December 2026.

## Set-up

- **Users:** 5,000 separate accounts in OpenLDAP, provisioned by the directory sync (5,003 users in 0.18 s).
- **Traffic:** `xmpp-load -mode users`. Each user signs in once over STARTTLS with SCRAM checked against
  LDAP, sends initial presence, then sends chat messages to random colleagues at random intervals
  (exponential gaps). Messages go to the bare JID, so each takes the full path: routing, delivery and the
  message archive (MAM, default policy "roster"). The tool checks that every message arrives exactly once and
  in order from each sender, and measures end-to-end time from send to receipt.
- **Machine:** one 4-vCPU, 16 GB Linux VM running the server, PostgreSQL 18 (Docker), OpenLDAP and the
  load generator together. A production server on its own host has more headroom than these numbers show.
- **Configuration:** the development configuration, except that the per-address connection and login limits
  were raised (`limits.max_conns_per_ip` 10,000, `limits.login_rate_per_ip` 1,000), because every test client
  connects from 127.0.0.1. The server used a test licence for 20,000 users.

## Results

| Run | Users | Messages | Lost / duplicated | End-to-end p50 | p99 | p99.9 | Server CPU | Postgres CPU | Server memory |
|---|---|---|---|---|---|---|---|---|---|
| A: normal day, one message per user per minute (83/s) for 10 min | 5,000 | 52,569 | 0 / 0 | 1.1 ms | 3.3 ms | 8.9 ms | 6% of a core | 2% | 0.55 GB |
| B: busy peak, one message per user every 5 s (1,000/s) for 5 min | 5,000 | 302,309 | 0 / 0 | 0.31 ms | 1.6 ms | 4.5 ms | 22% of a core | 3% | 0.9–1.1 GB |

Sign-in: 5,000 users at 100 per second (run A) and 250 per second (run B), none failed; p50 6–7 ms, p99 14–26 ms,
each including a TLS handshake, SCRAM and an LDAP bind.

Memory is about 110 KB per signed-in user at rest, plus garbage that the Go runtime collects in cycles under heavy
traffic (the heap rose to about 1.1 GB and fell back during run B, and stayed level over the run: no leak).
Set `GOMEMLIMIT` to bound it on a shared host.

## What the test found and fixed

- **The directory sync stopped at 500 users.** OpenLDAP caps search results at 500 by default, even for paged
  searches, so the sync failed with "Size Limit Exceeded". The dev directory now lifts the limit for the sync
  account, and the [user guide](user-guide.md#ldap-directory) tells operators to do the same.
- **The database was on every message's path.** With the default "roster" archive policy, each message asked
  PostgreSQL whether the sender and recipient were contacts, cached only per pair. Each user's contact list is
  now loaded once and cached (and dropped as soon as it changes). Before the fix, run B measured end-to-end
  p50 0.88 ms and p99 2.5 ms, with the server at 38% of a core and PostgreSQL at 21%.

## Not covered yet

- Group chat (MUC) rooms with hundreds of members, file transfer and the web client over WebSocket.
- Federation with other servers under load.
- More than one server node, failover and a database on its own host.
- Long runs (days) and recovery after a database or directory outage under load.

## Reproducing it

```sh
# 5,000 users named lt00000..lt04999 with password lt-pw in the directory, a licence covering them,
# and the per-address limits raised as above. Then:
go run ./cmd/xmpp-load -ca deploy/dev/certs/ca.crt -mode users -users 5000 -ramp 100 -interval 60s -duration 10m
go run ./cmd/xmpp-load -ca deploy/dev/certs/ca.crt -mode users -users 5000 -ramp 250 -interval 5s -duration 5m
```
