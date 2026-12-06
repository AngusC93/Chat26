# syntax=docker/dockerfile:1
# xmppd server image: web UIs (admin console, chat client, widget) built with
# Node, embedded into a static Go binary, run from a distroless image.

ARG NODE_VERSION=24
ARG GO_VERSION=1.27

FROM node:${NODE_VERSION}-slim AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npx ng build admin && npx ng build chat && node projects/widget/build.mjs

FROM golang:${GO_VERSION} AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf internal/admin/ui/dist/app internal/chat/ui/dist/app
COPY --from=ui /src/web/dist/admin/browser internal/admin/ui/dist/app
COPY --from=ui /src/web/dist/chat/browser internal/chat/ui/dist/app
COPY --from=ui /src/web/dist/widget/widget.js internal/chat/ui/dist/app/widget.js
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/xmppd ./cmd/xmppd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/xmppd /usr/local/bin/xmppd
# Mount the bootstrap file, secrets key and certificates under /etc/xmppd
# (see deploy/xmppd.example.toml). Uploads go under /var/lib/xmppd.
VOLUME ["/var/lib/xmppd"]
# c2s STARTTLS, c2s Direct TLS, s2s, s2s Direct TLS, HTTPS (chat, WebSocket, upload), admin.
# Listeners must bind 0.0.0.0 (not 127.0.0.1) in the config for these to be reachable.
EXPOSE 5222 5223 5269 5270 5443 8443
ENTRYPOINT ["/usr/local/bin/xmppd"]
CMD ["-config", "/etc/xmppd/xmppd.toml", "serve"]
