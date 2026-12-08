# syntax=docker/dockerfile:1
# Chat26 server image: web UIs (admin console, chat client, widget) built with
# Node, embedded into a static Go binary, run from a distroless image.

# Base images are pinned by digest (ISM-1797, 2027): a tag can be moved to
# different content. To update, look up the new digest with
#   docker buildx imagetools inspect <image:tag>
# and review the change like any other dependency update.
ARG NODE_IMAGE=node:24-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f
ARG GO_IMAGE=golang:1.27@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5
ARG RUN_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# The validated Go Cryptographic Module snapshot (FIPS 140-3, CMVP #5247).
ARG GOFIPS140=v1.0.0

FROM ${NODE_IMAGE} AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-fund
COPY web/ ./
RUN npx ng build admin && npx ng build chat && node projects/widget/build.mjs
COPY scripts/notices.sh /usr/local/bin/notices.sh
RUN notices.sh web > /src/notices-web.txt

FROM ${GO_IMAGE} AS build
ARG GOFIPS140
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf internal/admin/ui/dist/app internal/chat/ui/dist/app
COPY --from=ui /src/web/dist/admin/browser internal/admin/ui/dist/app
COPY --from=ui /src/web/dist/chat/browser internal/chat/ui/dist/app
COPY --from=ui /src/web/dist/widget/widget.js internal/chat/ui/dist/app/widget.js
RUN CGO_ENABLED=0 GOFIPS140=${GOFIPS140} go build -trimpath -ldflags='-s -w' -o /out/chat26 ./cmd/chat26
# The licence, and the notices the third-party code's licences require.
COPY --from=ui /src/notices-web.txt /tmp/notices-web.txt
RUN mkdir -p /out/doc && cp LICENSE /out/doc/LICENSE && \
    { scripts/notices.sh go; cat /tmp/notices-web.txt; } > /out/doc/THIRD_PARTY_NOTICES.txt

FROM ${RUN_IMAGE}
COPY --from=build /out/chat26 /usr/local/bin/chat26
COPY --from=build /out/doc /usr/share/doc/chat26
# Mount the bootstrap file, secrets key and certificates under /etc/chat26
# (see deploy/chat26.example.toml). Uploads go under /var/lib/chat26.
VOLUME ["/var/lib/chat26"]
# c2s STARTTLS, c2s Direct TLS, s2s, s2s Direct TLS, HTTPS (chat, WebSocket, upload), admin.
# Listeners must bind 0.0.0.0 (not 127.0.0.1) in the config for these to be reachable.
EXPOSE 5222 5223 5269 5270 5443 8443
ENTRYPOINT ["/usr/local/bin/chat26"]
CMD ["-config", "/etc/chat26/chat26.toml", "serve"]
