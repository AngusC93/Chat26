# Central logging with Fluent Bit and Elasticsearch

Chat26 writes JSON lines to stderr (UTC times). Each audit-log entry (admin
sign-ins, configuration changes and rollbacks, bans, announcements) is also
written as a line with `"msg":"audit"` once it is committed, with its
`audit_id` from the `audit_log` table. [fluent-bit.yaml](fluent-bit.yaml)
ships both to Elasticsearch over TLS 1.3:

| Index | What | Suggested retention |
|---|---|---|
| `chat26-audit` | `msg = audit` | your audit-records period (years) |
| `chat26-log` | everything else: sign-ins, failed sign-ins (`authentication failed`), errors | per your logging policy |

Lines are buffered on disk (`/var/lib/fluent-bit/buffer`) and retried
without limit, so an Elasticsearch outage delays them but does not lose them.

## Run Fluent Bit

On the Chat26 host, next to the server. The image is pinned by digest:

```sh
docker run -d --name fluent-bit --restart unless-stopped --network host \
  --env-file /etc/chat26/fluent-bit.env \
  -e HOSTNAME="$(hostname)" \
  -v /etc/chat26/fluent-bit.yaml:/fluent-bit/etc/fluent-bit.yaml:ro \
  -v /etc/chat26/es-ca.crt:/etc/fluent-bit/es-ca.crt:ro \
  -v /var/lib/fluent-bit:/var/lib/fluent-bit \
  fluent/fluent-bit:4.2@sha256:6806769c10acf11b41d14083b3101a24433b4ca113a1ab7a6b1a1b7cad86a7e8 \
  -c /fluent-bit/etc/fluent-bit.yaml
```

`/etc/chat26/fluent-bit.env` (mode 0600, owned by root) holds the settings the
config reads, so the password is not on a command line:

```sh
ES_HOST=elastic.internal
ES_PORT=9200
ES_USER=chat26-shipper
ES_PASSWORD=...
```

## Send Chat26's logs to it

Give the Chat26 container the `fluentd` log driver (Docker and Podman both
have it):

```sh
docker run ... \
  --log-driver fluentd \
  --log-opt fluentd-address=127.0.0.1:24224 \
  --log-opt tag=Chat26.{{.Name}} \
  --log-opt fluentd-async=true \
  chat26:...
```

or in Compose:

```yaml
services:
  chat26:
    logging:
      driver: fluentd
      options:
        fluentd-address: 127.0.0.1:24224
        tag: Chat26.{{.Name}}
        fluentd-async: "true"
```

`fluentd-async` keeps Chat26 running if Fluent Bit restarts. The tag must start
with `chat26.`.

On Kubernetes, use Fluent Bit's `tail` input on `/var/log/containers/*Chat26*.log`
with the `cri` parser instead of `forward`, and keep the rest.

## Elasticsearch side

- **TLS:** Elasticsearch's HTTP layer should allow only TLS 1.3 with
  approved settings (`xpack.security.http.ssl.supported_protocols: [TLSv1.3]`).
  `es-ca.crt` is the CA that signed its certificate; it is verified.
- **Account:** a user for the shipper with only `create_doc` and
  `auto_configure` on `chat26-*`. It cannot read, change or delete what it
  wrote, which is what keeps the central copy trustworthy (ISM-1815, 1985).
- **Retention:** an ILM policy per index, with `chat26-audit` kept longest.
- **Alerting:** for example, many `authentication failed` lines for one user or
  IP, `admin.login_denied`, `config.rollback`, and any `level: ERROR`.

## Check it

```sh
curl -s http://127.0.0.1:2020/api/v1/health     # Fluent Bit is up
```

Then sign in to the admin console and change a setting: an `chat26-audit`
document with `action: config.update` and the same `audit_id` as the
console's Audit page should appear within a few seconds.
