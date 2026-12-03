GO ?= go
TEST_DSN ?= postgres://xmppd:xmppd-dev-only@127.0.0.1:55432/xmppd?sslmode=disable

.PHONY: test test-db test-ldap test-integration race fuzz bench dev-up dev-down dev-certs dev-init dev-run vet

vet:
	$(GO) vet ./...

test: vet
	$(GO) test ./...

race:
	$(GO) test -race ./...

# Integration tests against the dev stack (starts it if needed).
test-db: dev-up
	XMPPD_TEST_DSN='$(TEST_DSN)' $(GO) test -race ./internal/storage/...

test-ldap: dev-up
	XMPPD_TEST_LDAP_URL=ldaps://localhost:1636 XMPPD_TEST_LDAP_CA=$(CURDIR)/deploy/dev/certs/ca.crt $(GO) test -race ./internal/auth/...

test-integration: test-db test-ldap

fuzz:
	$(GO) test ./internal/xmlstream -run XXX -fuzz FuzzDecoder -fuzztime 60s
	$(GO) test ./internal/jid -run XXX -fuzz FuzzParse -fuzztime 30s

bench:
	$(GO) test ./... -run XXX -bench . -benchmem

dev-certs: deploy/dev/certs/ca.crt

deploy/dev/certs/ca.crt:
	$(GO) run ./cmd/devcert -out deploy/dev/certs

dev-up: dev-certs
	docker compose -f deploy/compose.yaml up -d --wait --build

DEV_BOOT = deploy/dev/xmppd.toml

$(DEV_BOOT):
	head -c32 /dev/urandom | base64 > deploy/dev/secrets.key && chmod 600 deploy/dev/secrets.key
	sed -e 's#/etc/xmppd/secrets.key#$(CURDIR)/deploy/dev/secrets.key#' -e 's#^format = "json".*#format = "text"#' deploy/xmppd.example.toml > $@

# Load deploy/dev/runtime.json (domain "localhost", LDAP, dev certs) into the dev database.
dev-init: dev-up $(DEV_BOOT)
	$(GO) run ./cmd/xmppd -config $(DEV_BOOT) config import -f deploy/dev/runtime.json -comment "dev runtime config"

dev-run: $(DEV_BOOT)
	$(GO) run ./cmd/xmppd -config $(DEV_BOOT) serve

dev-down:
	docker compose -f deploy/compose.yaml down
