-- Federation peer for the dev stack: Prosody serving prosody.test.
-- Started by `make dev-federation`. TLS 1.3 only, like Chat26.
--
-- Chat26's dev domain is "localhost", which Prosody cannot dial from inside
-- its container. Replies to Chat26 users therefore travel back over Chat26's
-- own connection, which Chat26 makes bidirectional (XEP-0288).

pidfile = "/var/run/prosody/prosody.pid"
log = { { levels = { min = "info" }, to = "console" } }

modules_enabled = {
	"roster"; "saslauth"; "tls"; "dialback"; "disco"; "ping"; "carbons"; "s2s_bidi"; "pep";
}

authentication = "internal_hashed"
storage = "internal"

c2s_require_encryption = true
s2s_require_encryption = true
-- Certificates only: this mirrors federation.require_valid_certs in Chat26.
s2s_secure_auth = true

ssl = {
	protocol = "tlsv1_3+";
	-- Chat26's dev CA, so Chat26's certificate for "localhost" verifies.
	cafile = "/etc/prosody/chat26-ca.crt";
}

-- prosody.test.crt / .key from `make dev-certs` (deploy/dev/peer, its own CA).
certificates = "certs"

VirtualHost "prosody.test"
