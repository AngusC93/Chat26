// Command xmpp-smoke logs two users in to a running server and has them
// exchange messages, as an end-to-end check of a deployment.
//
//	go run ./cmd/xmpp-smoke -domain localhost -ca deploy/dev/certs/ca.crt \
//	    -a alice:alice-dev-pw -b bob:bob-dev-pw
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

func main() {
	domain := flag.String("domain", "localhost", "XMPP domain")
	addr := flag.String("addr", "127.0.0.1:5222", "STARTTLS address (user A)")
	direct := flag.String("direct", "127.0.0.1:5223", "Direct TLS address (user B, if -ws is empty)")
	ws := flag.String("ws", "wss://127.0.0.1:5443/xmpp-websocket", "WebSocket URL (user B); empty to use Direct TLS")
	caFile := flag.String("ca", "", "CA certificate to trust (default: system roots)")
	a := flag.String("a", "alice:alice-dev-pw", "user A as name:password")
	b := flag.String("b", "bob:bob-dev-pw", "user B as name:password")
	n := flag.Int("n", 100, "messages to send each way")
	flag.Parse()

	var roots *x509.CertPool
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatal(err)
		}
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM(pem)
	}
	split := func(s string) (string, string) { u, p, _ := strings.Cut(s, ":"); return u, p }

	ua, pa := split(*a)
	oa := xmpptest.Options{Addr: *addr, Domain: *domain, RootCAs: roots, User: ua, Password: pa, Resource: "smoke"}
	ub, pb := split(*b)
	ob := xmpptest.Options{Domain: *domain, RootCAs: roots, User: ub, Password: pb, Resource: "smoke"}
	if *ws != "" {
		ob.WSURL = *ws
	} else {
		ob.Addr, ob.DirectTLS = *direct, true
	}

	ca := must(xmpptest.Connect(oa))
	defer ca.Close()
	fmt.Printf("A logged in over STARTTLS as %s\n", ca.JID)
	cb := must(xmpptest.Connect(ob))
	defer cb.Close()
	via := "WebSocket"
	if *ws == "" {
		via = "Direct TLS"
	}
	fmt.Printf("B logged in over %s as %s\n", via, cb.JID)

	for _, c := range []*xmpptest.Client{ca, cb} {
		must(0, c.Send(`<presence/>`))
	}
	isMsg := func(e *xmlstream.Element) bool { return e.Local == "message" }

	var total, worst time.Duration
	for i := 0; i < *n; i++ {
		for _, pair := range [][2]*xmpptest.Client{{ca, cb}, {cb, ca}} {
			from, to := pair[0], pair[1]
			body := fmt.Sprintf("hello %d from %s", i, from.JID)
			start := time.Now()
			must(0, from.Send(`<message to='`+bare(to.JID)+`' type='chat'><body>`+body+`</body></message>`))
			m := must(to.Expect(isMsg))
			d := time.Since(start)
			total += d
			worst = max(worst, d)
			if got := m.Child(xmlstream.NSClient, "body"); got == nil || got.Text() != body || m.Attr("from") != from.JID {
				log.Fatalf("unexpected message: %s", m)
			}
		}
	}
	fmt.Printf("exchanged %d messages; one-way latency mean %v, max %v\n", 2**n, total/time.Duration(2**n), worst)
}

func bare(j string) string { b, _, _ := strings.Cut(j, "/"); return b }

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
