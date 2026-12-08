GO ?= go
TEST_DSN ?= postgres://xmppd:chat26-dev-only@127.0.0.1:55432/xmppd?sslmode=disable

.PHONY: dast ui packages ui-test e2e-chat chat-it omemo-interop e2e build dev-ui test test-db test-ldap test-integration race fuzz bench dev-up dev-down dev-certs dev-init dev-run vet dev-federation dev-federation-smoke image dev-app

NODE_BIN ?= $(HOME)/.local/node/bin
NPM = PATH=$(NODE_BIN):$$PATH npm

# Build the admin UI into the Go binary's embedded files (internal/admin/ui/dist/app).
ui:
	cd web && $(NPM) ci --no-audit --no-fund && $(NPM) exec ng build admin
	rm -rf internal/admin/ui/dist/app
	cp -r web/dist/admin/browser internal/admin/ui/dist/app
	cd web && $(NPM) exec ng build chat
	cd web && PATH=$(NODE_BIN):$$PATH node projects/widget/build.mjs
	rm -rf internal/chat/ui/dist/app
	cp -r web/dist/chat/browser internal/chat/ui/dist/app
	cp web/dist/widget/widget.js internal/chat/ui/dist/app/widget.js

# npm packages of the embeddable client, packed into web/dist/packages/*.tgz:
# @xmppd/chat (Angular) with the libraries it needs, and @xmppd/chat-widget.
# They are marked private: nothing is published from here.
packages:
	cd web && for p in xmpp omemo chat-state design-system chat-ui; do $(NPM) exec ng build $$p || exit 1; done
	cd web && PATH=$(NODE_BIN):$$PATH node projects/widget/build.mjs
	cd web/dist/packages && for p in xmpp omemo chat-state design-system chat ../widget; do (cd $$p && $(NPM) pack --pack-destination $(CURDIR)/web/dist/packages >/dev/null) || exit 1; done
	ls web/dist/packages/*.tgz

ui-test:
	cd web && $(NPM) exec ng test design-system -- --watch=false && $(NPM) exec ng test admin -- --watch=false && $(NPM) exec vitest run

# Integration tests of the web client's protocol library (web/projects/xmpp)
# against the dev stack: make dev-federation dev-init, and dev-run running.
chat-it:
	cd web && NODE_EXTRA_CA_CERTS=$(CURDIR)/deploy/dev/certs/ca.crt $(NPM) exec vitest -- run -c projects/xmpp/vitest.it.config.mjs --root .

# OMEMO interop with a reference implementation (python-omemo: OMEMO 2 and 0.3)
# signed in as carol, in a container; needs the same running dev stack.
omemo-interop:
	docker build -q -t chat26-omemo-bot deploy/dev/omemo-bot
	docker container rm --force chat26-omemo-bot >/dev/null 2>&1 || true
	docker run -d --name chat26-omemo-bot --network host -v $(CURDIR)/deploy/dev/certs/ca.crt:/ca.crt:ro chat26-omemo-bot
	for i in $$(seq 60); do docker logs chat26-omemo-bot 2>&1 | grep -q OMEMO-READY && break; sleep 0.5; done
	cd web && OMEMO_BOT=1 NODE_EXTRA_CA_CERTS=$(CURDIR)/deploy/dev/certs/ca.crt $(NPM) exec vitest -- run -c projects/xmpp/vitest.it.config.mjs --root . projects/chat-state/it/omemo.it.ts; \
		rc=$$?; docker container stop chat26-omemo-bot >/dev/null; docker container rm chat26-omemo-bot >/dev/null; exit $$rc

# End-to-end tests of the console against a running dev server (make ui
# dev-run in another terminal). They sign in through Dex and change state.
e2e:
	cd web && PATH=$(NODE_BIN):$$PATH npx playwright test

# End-to-end tests of the web chat client and the widget, in Chromium,
# against make dev-federation dev-init, and dev-run with the UI built in.
e2e-chat:
	cd web && PATH=$(NODE_BIN):$$PATH node projects/widget/build.mjs
	cd web/examples/react && $(NPM) ci --no-audit --no-fund && $(NPM) run build
	cd web && PATH=$(NODE_BIN):$$PATH npx playwright test --project chat

# DAST: the OWASP ZAP baseline scan (spider plus passive checks) of the chat
# client and the admin console, against the running dev server (make dev-run).
# Fails on any warning not marked IGNORE, with its reason, in .zap/rules.tsv.
ZAP_IMAGE ?= ghcr.io/zaproxy/zaproxy:stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
DAST_TARGETS ?= https://localhost:5443/chat/ https://localhost:8443/
dast:
	for t in $(DAST_TARGETS); do \
		docker run --rm --network host -v $(CURDIR)/.zap:/zap/wrk:ro $(ZAP_IMAGE) \
			zap-baseline.py -t $$t -m 2 -c rules.tsv || exit 1; \
	done

# Container image of the server (UIs built inside; no local Node or Go needed).
image:
	docker build -t chat26:dev .

# The Go Cryptographic Module snapshot release builds use (FIPS 140-3).
# v1.0.0 holds CMVP certificate #5247; check the CMVP entry for the one you
# ship and record it in the release notes.
GOFIPS140 ?= v1.0.0

build: ui
	GOFIPS140=$(GOFIPS140) $(GO) build -o bin/chat26 ./cmd/chat26

vet:
	$(GO) vet ./...

test: vet
	$(GO) test ./...

race:
	$(GO) test -race ./...

# Integration tests against the dev stack (starts it if needed).
test-db: dev-up
	XMPPD_TEST_DSN='$(TEST_DSN)' $(GO) test -race ./internal/storage/... ./internal/admin/...

test-ldap: dev-up
	XMPPD_TEST_LDAP_URL=ldaps://localhost:1636 XMPPD_TEST_LDAP_CA=$(CURDIR)/deploy/dev/certs/ca.crt $(GO) test -race ./internal/auth/...

test-integration: test-db test-ldap

fuzz:
	$(GO) test ./internal/xmlstream -run XXX -fuzz FuzzDecoder -fuzztime 60s
	$(GO) test ./internal/jid -run XXX -fuzz FuzzParse -fuzztime 30s
	$(GO) test ./internal/c2s -run XXX -fuzz FuzzSASL -fuzztime 60s

bench:
	$(GO) test ./... -run XXX -bench . -benchmem

dev-certs: deploy/dev/certs/dex.crt deploy/dev/peer/ca.crt

# Regenerates the whole set (the dev CA key is not kept).
deploy/dev/certs/dex.crt:
	rm -rf deploy/dev/certs
	$(GO) run ./cmd/devcert -out deploy/dev/certs

# The federation peer has its own CA, so the main dev CA (trusted by browsers) is left alone.
deploy/dev/peer/ca.crt:
	$(GO) run ./cmd/devcert -peer prosody.test -out deploy/dev/peer

dev-up: dev-certs
	docker compose -f deploy/compose.yaml up -d --wait --build

# Also start Prosody (prosody.test) as a federation peer.
dev-federation: dev-up
	docker compose -f deploy/compose.yaml --profile federation up -d

# alice@localhost and pat@prosody.test exchange messages across federation.
dev-federation-smoke:
	$(GO) run ./cmd/xmpp-smoke -ca deploy/dev/certs/ca.crt -b pat:pat-dev-pw \
		-b-domain prosody.test -b-addr 127.0.0.1:5322 -b-ca deploy/dev/peer/ca.crt -n 20

DEV_BOOT = deploy/dev/chat26.toml

$(DEV_BOOT): deploy/dev/chat26.toml.in deploy/dev/secrets.key deploy/dev/oidc-client-secret
	sed -e 's#@DIR@#$(CURDIR)#g' deploy/dev/chat26.toml.in > $@

# Created once: a new key would make the dev database's stored secrets unreadable.
deploy/dev/secrets.key:
	head -c32 /dev/urandom | base64 > $@ && chmod 600 $@

# Matches staticClients in deploy/dev/dex/config.yaml.
deploy/dev/oidc-client-secret:
	printf 'xmppd-admin-dev-only' > $@ && chmod 600 $@

# Load deploy/dev/runtime.json (domain "localhost", LDAP, dev certs) into the dev database.
dev-init: dev-up $(DEV_BOOT)
	$(GO) run ./cmd/chat26 -config $(DEV_BOOT) config import -f deploy/dev/runtime.json -comment "dev runtime config"

dev-run: $(DEV_BOOT)
	$(GO) run ./cmd/chat26 -config $(DEV_BOOT) serve

# Bootstrap file for the containerised server: the dev one with the repo mounted at /work.
deploy/dev/chat26.container.toml: deploy/dev/chat26.toml.in deploy/dev/secrets.key deploy/dev/oidc-client-secret
	sed -e 's#@DIR@#/work#g' deploy/dev/chat26.toml.in > $@

# The server as a container on the dev stack, instead of dev-run (same ports; stop one first).
# Run `make dev-init` once beforehand to load the runtime config.
dev-app: dev-up deploy/dev/chat26.container.toml
	UID=$$(id -u) GID=$$(id -g) docker compose -f deploy/compose.yaml --profile app up -d --build chat26

# Admin UI with live reload on http://localhost:4200, proxying the API to dev-run.
# Sign in once at https://localhost:8443 first (cookies are shared across localhost ports).
dev-ui:
	cd web && $(NPM) exec ng serve admin

dev-down:
	docker compose -f deploy/compose.yaml --profile federation --profile app down
