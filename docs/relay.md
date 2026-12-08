# Relay to other servers (`urn:xmppd:relay:0`)

The web chat client can sign in to accounts on other XMPP servers ("Add account" → a host name or IP). A browser
reaches a server only over WebSocket with a certificate the browser trusts. For servers that don't meet that (no
WebSocket, port 5222/5223 only, or a certificate for the XMPP domain but not for the IP), Chat26 can relay the session:
the browser talks RFC 7395 WebSocket framing to Chat26, and Chat26 talks the ordinary client protocol to the other server.

**Privacy.** The relay terminates TLS on both sides, so Chat26 can read a relayed session. OMEMO messages stay end-to-end
encrypted. With SCRAM the password itself never passes through Chat26, but with PLAIN it does. The client warns about
both. FAST tokens issued by the other server do pass through Chat26.

This protocol is Chat26's own, not a XEP.

## Settings (`chat_client.relay`, applied live)

| Field | Default | Meaning |
|---|---|---|
| `enabled` | off | Advertise and serve the relay. |
| `allowed` | none | Destinations: host names, `*.example.com` (subdomains only), IP addresses, CIDR ranges. |
| `ports` | 5222, 5223 | Ports that may be dialled. |
| `ca_file` | – | Extra PEM CAs trusted for relayed servers, on top of the system roots. |
| `max_per_user` | 5 | Relayed connections plus unused tickets per user. |

**What a destination must pass, address by address, when dialled:**

- The port is in `ports`.
- The address is not one of Chat26's own listeners. This always applies.
- Either an IP or CIDR entry contains the address, or a host-name entry matches the name dialled and the address is
  public. A name that resolves to a loopback, link-local (including 169.254.169.254), private, shared (100.64/10),
  multicast or unspecified address is refused unless a range lists it.
- The address that was checked is the one dialled, so a second DNS answer cannot swap it (DNS rebinding).

**TLS:** 1.3 only, with the certificate checked against the account's XMPP domain, never the IP. There is no way to skip
verification; add the server's CA to `ca_file` instead.

## Protocol

1. **Discovery.** The home server lists `<feature var='urn:xmppd:relay:0'/>` in its domain's disco#info while the relay
   is enabled.

2. **Ticket.** A signed-in user of the home server asks for one over their own session:

   ```xml
   <iq type='set' to='home.example' id='t1'>
     <ticket xmlns='urn:xmppd:relay:0' domain='example.org' host='192.0.2.7' port='5222'/>
   </iq>
   <!-- answer -->
   <iq type='result' from='home.example' id='t1'>
     <ticket xmlns='urn:xmppd:relay:0' id='…' expires='60'/>
   </iq>
   ```

   - `host` and `port` are optional. Without them the relay looks up SRV `_xmpps-client` then `_xmpp-client` for
     `domain`, falling back to `domain:5222`.
   - `tls='direct'` (or port 5223) means Direct TLS (XEP-0368); otherwise STARTTLS.
   - Errors:
     - `service-unavailable`: the relay is off.
     - `not-allowed`: the destination is not allowed.
     - `bad-request`: the request is malformed.
     - `resource-constraint`: the per-user limit is reached.
     - `forbidden`: the request did not come from a local user.
   - A ticket is single-use, valid for 60 seconds, and bound to the user and the destination.

3. **Connect.** Open a WebSocket to `wss://home.example/xmpp-relay` (subprotocol `xmpp`, with the same origin check
   as `/xmpp-websocket`). The first frame is `<relay xmlns='urn:xmppd:relay:0' ticket='…'/>`. The relay answers:
   - `<ready xmlns='urn:xmppd:relay:0'/>` once the destination is connected (and, for Direct TLS, secured);
   - or `<failure xmlns='urn:xmppd:relay:0'>reason</failure>`, then it closes.

4. **Session.** Continue exactly as with RFC 7395.
   - The relay answers the first `<open/>` after negotiating STARTTLS itself, so the client sees the features that
     follow TLS.
   - `<open/>`, `<close/>` and stream restarts map to the TCP stream.
   - Stream-level elements arrive namespace-qualified (`<features xmlns='http://etherx.jabber.org/streams'>`), which
     is the same XML as the `stream:` prefix.

## Operations

- **Sessions page:** each relayed connection appears with transport `relay`, as `user@home/relay-<id>`, with its
  destination. Ending it closes the relayed connection.
- **Automatic closing:** relayed connections close when the user is signed out or banned, when the user's address is
  banned, or when the user is removed from the directory. Unused tickets are withdrawn at the same time.
- **Audit:** each connection is recorded as `relay.connect`, with the destination, the address dialled and the
  client's IP, never content.
- **Metrics:**
  - `xmppd_relay_connections`
  - `xmppd_relay_bytes_total`
  - `xmppd_relay_refused_total`
- **Timeouts:** a connection idle in both directions for 10 minutes is closed. Stanzas are limited by
  `limits.max_stanza_bytes_c2s` in both directions.
