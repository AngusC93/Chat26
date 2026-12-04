// Command xmpp-smoke logs two users in and has them exchange messages, as an
// end-to-end check of a deployment.
//
//	go run ./cmd/xmpp-smoke -domain localhost -ca deploy/dev/certs/ca.crt \
//	    -a alice:alice-dev-pw -b bob:bob-dev-pw
//
// With -b-domain, user B is on another server and the messages cross
// federation (here, the dev stack's Prosody peer):
//
//	go run ./cmd/xmpp-smoke -ca deploy/dev/certs/ca.crt -b pat:pat-dev-pw \
//	    -b-domain prosody.test -b-addr 127.0.0.1:5322 -b-ca deploy/dev/peer/ca.crt
//
// With -b-relay as well, user B signs in to that server through A's relay
// (chat_client.relay, docs/relay.md), as the web client does for accounts
// it cannot reach directly; -b-ca is then unused (the relay checks B's
// server with its own ca_file).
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
	bDomain := flag.String("b-domain", "", "user B's domain, when B is on another server (federation)")
	bAddr := flag.String("b-addr", "", "STARTTLS address of user B's server (with -b-domain)")
	bCA := flag.String("b-ca", "", "CA certificate for user B's server (default: -ca)")
	bRelay := flag.Bool("b-relay", false, "with -b-domain: user B connects through A's relay at -ws's host")
	n := flag.Int("n", 100, "messages to send each way")
	flag.Parse()

	roots := loadRoots(*caFile)
	split := func(s string) (string, string) { u, p, _ := strings.Cut(s, ":"); return u, p }

	ua, pa := split(*a)
	oa := xmpptest.Options{Addr: *addr, Domain: *domain, RootCAs: roots, User: ua, Password: pa, Resource: "smoke"}
	ub, pb := split(*b)
	ob := xmpptest.Options{Domain: *domain, RootCAs: roots, User: ub, Password: pb, Resource: "smoke"}
	via := "WebSocket"
	switch {
	case *bRelay:
		if *bDomain == "" || *bAddr == "" || *ws == "" {
			log.Fatal("-b-relay needs -b-domain, -b-addr and -ws")
		}
		ob.Domain, ob.WSURL, ob.WSServerName = *bDomain, strings.Replace(*ws, "/xmpp-websocket", "/xmpp-relay", 1), *domain
		via = "the relay to " + *bAddr
	case *bDomain != "":
		if *bAddr == "" {
			log.Fatal("-b-domain needs -b-addr")
		}
		ob.Domain, ob.Addr, via = *bDomain, *bAddr, "STARTTLS to "+*bAddr
		if *bCA != "" {
			ob.RootCAs = loadRoots(*bCA)
		}
	case *ws != "":
		ob.WSURL = *ws
	default:
		ob.Addr, ob.DirectTLS, via = *direct, true, "Direct TLS"
	}

	ca := must(xmpptest.Connect(oa))
	defer ca.Close()
	fmt.Printf("A logged in over STARTTLS as %s\n", ca.JID)
	if *bRelay {
		host, port, _ := strings.Cut(*bAddr, ":")
		r := must(ca.IQ("set", *domain, "relay1", "<ticket xmlns='urn:xmppd:relay:0' domain='"+*bDomain+"' host='"+host+"' port='"+port+"'/>"))
		t := r.Child("urn:xmppd:relay:0", "ticket")
		if t == nil {
			log.Fatalf("no relay ticket: %s", r)
		}
		ob.RelayTicket = t.Attr("id")
	}
	cb := must(xmpptest.Connect(ob))
	defer cb.Close()
	fmt.Printf("B logged in over %s as %s\n", via, cb.JID)

	for _, c := range []*xmpptest.Client{ca, cb} {
		must(0, c.Online())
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

func loadRoots(file string) *x509.CertPool {
	if file == "" {
		return nil // system roots
	}
	pem, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatalf("%s: no certificates", file)
	}
	return roots
}

func bare(j string) string { b, _, _ := strings.Cut(j, "/"); return b }

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
