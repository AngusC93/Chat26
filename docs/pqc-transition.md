# Post-quantum transition plan (ISM-1917, 2073)

ISM-1917 requires ML-DSA-87, ML-KEM-1024, SHA-384/512 and AES-256 to be supported
by the end of 2030. ISM-2073 requires a plan to get there. This is that plan.
The inventory is `docs/cbom.cdx.json` and §3.3–3.4 of `security-compliance.md`.

## Where each algorithm stands

| Use | Now | 2030 target | Step |
|---|---|---|---|
| TLS key exchange (all listeners and outbound connections) | SecP384r1MLKEM1024 and SecP256r1MLKEM768 hybrids, plus P-256/384/521 (`internal/certs/store.go`) | ML-KEM-1024 hybrid only | 1 |
| TLS bulk cipher | TLS 1.3 suites, AES-256-GCM included | AES-256-GCM only | 2 |
| TLS certificates (signatures) | ECDSA/RSA, from the organisation's CA | ML-DSA-87 (or a composite) | 4 |
| SCRAM | SHA-256 and SHA-512 | SHA-512 only | 2 |
| Config secrets at rest | AES-256-GCM | unchanged | – |
| Audit hash chain | SHA-256 | SHA-384 or SHA-512 | 3 |
| Release signing (cosign, Sigstore) | ECDSA P-256 | ML-DSA-87 once Sigstore offers it | 4 |
| OMEMO (client) | X25519, XEdDSA; AES-128-GCM (0.3), AES-256-CBC + HMAC-SHA-256 (OMEMO 2) | not met; refuse with `chat_client.refuse_omemo` | 5 |

## Steps

1. **2027.** Add a `[tls] require_pqc` bootstrap option that allows only
   SecP384r1MLKEM1024. Test that each peer (browsers, Prosody, LDAP, IdP and
   Postgres) negotiates it. Turn it on at SECRET once they all do.
2. **2027.** Add an option that limits TLS 1.3 to `TLS_AES_256_GCM_SHA384`
   and SCRAM to SHA-512. Clients that cannot meet it are refused.
3. **2028.** Add a new audit hash version using SHA-512, chained from the
   last SHA-256 row (a migration), so `chat26 audit verify` checks both.
4. **2028–2030.** ML-DSA certificates: depends on the organisation's CA and
   on Go's crypto/tls supporting ML-DSA signatures. Track Go releases and
   accept ML-DSA-87 chains as soon as they are supported. Move release
   signing when Sigstore supports it.
5. **No date.** OMEMO has no approved profile. Keep it refused at SECRET.

Review this plan each year, and whenever ASD changes its guidance or a Go
release adds algorithms. Update the CBOM at each step.
