# Licensing

Chat26 is proprietary ([LICENSE](../LICENSE)). Each customer gets a written
licence agreement and a **licence file**: a small signed JSON document that
says who it is for, until when, and for how many users. The server checks it
offline; nothing is sent anywhere.

## Issuing licences

Use `xmpp-licence` (`go build ./cmd/xmpp-licence`). It holds no secrets
itself; the issuing key is a file you keep.

1. **Once:** make your issuing key on a machine you control, never on a
   customer's server or in this repository:

   ```sh
   xmpp-licence keygen -out issuer.key
   ```

   It prints a public key. Put it in `internal/licence/issuer.pub`, delete the
   development key line, and rebuild. Keep `issuer.key` offline and backed
   up: anyone holding it can issue licences, and losing it means licences
   from it can't be renewed (add a new key; the old line can stay so licences
   already out keep working).

2. **Per customer:**

   ```sh
   xmpp-licence issue -key issuer.key -id L-0001 -customer "Example Pty Ltd" \
     -expires 2027-12-31 -max-users 250 -domain chat.example.gov.au -out licence.json
   xmpp-licence verify licence.json
   ```

   `-expires` is the last day covered (UTC). `-domain` may repeat; a domain
   the server serves but the licence doesn't name is a warning only.

## Installing a licence

Copy the file to the server and name it in the bootstrap file:

```toml
[licence]
file = "/etc/chat26/licence.json"
```

The server re-reads it every hour, so a renewal needs no restart. Check with
`chat26 licence show`, the banner in the admin console, the dashboard's
*Licensed users* tile, `GET /api/v1/licence`, or the metrics
`xmppd_licence_days_left`, `xmppd_licence_users` and `xmppd_licence_state`.

## What the server does

Seats go to accounts in the order they first sign in; an account keeps its
seat. The cap counts seats; the directory size is shown as a warning when it
is larger.

| State | When | Effect |
|---|---|---|
| valid | licence in date, seats within the cap | none |
| evaluation | no licence file, or it does not verify | up to 10 users; sign-ins for an 11th account onwards refused at once, with no grace |
| grace | expired, or more accounts have signed in than the cap | nothing refused for 30 days; banner and log warnings |
| limited | 30 days after expiry | every new sign-in refused |
| limited | 30 days after the cap was first passed | sign-ins refused for accounts past the cap |

A refused sign-in gets SASL `account-disabled` with a message to contact the
administrator, and is logged and audited (`licence.login_refused`). Sessions
already open, stored messages and files, and the admin console are never
affected, so an expired licence cannot cut off messaging in progress or lock
administrators out.

## Limits

The check is a deterrent, not a lock: it runs on the customer's machine and
can be defeated by changing the clock or patching the binary. It keeps honest
customers honest and makes over-use visible; the licence agreement is what
you enforce. Have the agreement drafted by an Australian lawyer: it must not
try to exclude the Australian Consumer Law guarantees.
