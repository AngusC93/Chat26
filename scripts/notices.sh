#!/bin/sh
# Prints the licence and notice texts of the third-party code shipped in
# Chat26, as their licences require (MIT, BSD, ISC and Apache-2.0 all ask
# for their notices to go with copies of the software).
#
#   scripts/notices.sh go  > notices-go.txt    # from the repository root
#   scripts/notices.sh web > notices-web.txt   # from web/, after npm ci
set -eu

emit() { # name dir
	for f in "$2"/LICENSE* "$2"/LICENCE* "$2"/COPYING* "$2"/NOTICE*; do
		[ -f "$f" ] || continue
		printf '\n================================================================\n%s — %s\n================================================================\n\n' "$1" "$(basename "$f")"
		cat "$f"
	done
}

case "${1:-}" in
go)
	emit "Go standard library $(go env GOVERSION)" "$(go env GOROOT)"
	go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/chat26 |
		sort -u | while read -r path version dir; do emit "$path $version" "$dir"; done
	;;
web)
	node -e '
		const lock = require("./package-lock.json").packages;
		for (const [p, m] of Object.entries(lock))
			if (p.startsWith("node_modules/") && !m.dev && !m.optional) console.log(p + " " + (m.version || ""));
	' | sort -u | while read -r dir version; do emit "${dir#node_modules/} $version" "$dir"; done
	;;
*)
	echo "usage: $0 go|web" >&2
	exit 2
	;;
esac
