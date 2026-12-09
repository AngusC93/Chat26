// Command xmpp-load drives steady message traffic through a running server
// and checks that nothing is lost, duplicated or reordered. Pairs of
// resources of two accounts send numbered messages to each other's full JID
// at a fixed rate; every second it prints throughput, end-to-end latency and
// losses. It exits non-zero if any message went missing.
//
//	go run ./cmd/xmpp-load -ca deploy/dev/certs/ca.crt -pairs 20 -rate 40 -duration 60s
//
// With -mode reconnect it instead measures how long clients take to get
// back online: a cold password login, a FAST token login, and a FAST login
// that resumes a dropped session.
//
//	go run ./cmd/xmpp-load -ca deploy/dev/certs/ca.crt -mode reconnect -n 50
//
// With -mode users it models an organisation instead: -users separate
// accounts (named -prefix00000, -prefix00001, ... with password -password)
// sign in at -ramp per second, then each sends a message to a random
// colleague on average every -interval (docs/load-test.md).
//
//	go run ./cmd/xmpp-load -ca deploy/dev/certs/ca.crt -mode users -users 5000 -interval 60s -duration 10m
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xmppd/internal/obs"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

func main() {
	domain := flag.String("domain", "localhost", "XMPP domain")
	addr := flag.String("addr", "127.0.0.1:5222", "STARTTLS address")
	caFile := flag.String("ca", "", "CA certificate to trust (default: system roots)")
	a := flag.String("a", "alice:alice-dev-pw", "account A as name:password")
	b := flag.String("b", "bob:bob-dev-pw", "account B as name:password")
	pairs := flag.Int("pairs", 10, "connection pairs (each pair is one resource of A and one of B)")
	rate := flag.Float64("rate", 20, "messages per second sent by each connection")
	duration := flag.Duration("duration", 30*time.Second, "how long to send")
	mode := flag.String("mode", "traffic", "traffic, or reconnect to time logins")
	n := flag.Int("n", 30, "reconnect: logins of each kind")
	coldInterval := flag.Duration("cold-interval", 1100*time.Millisecond, "reconnect: pause between password logins (they are rate-limited per address)")
	nUsers := flag.Int("users", 1000, "users: accounts to sign in")
	prefix := flag.String("prefix", "lt", "users: account name prefix (prefix00000, prefix00001, ...)")
	usersPW := flag.String("password", "lt-pw", "users: password of every account")
	ramp := flag.Float64("ramp", 50, "users: sign-ins per second")
	interval := flag.Duration("interval", time.Minute, "users: average time between one user's messages")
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
	ub, pb := split(*b)
	if *mode == "users" {
		usersBench(usersOpts{addr: *addr, domain: *domain, roots: roots, prefix: *prefix, password: *usersPW,
			n: *nUsers, ramp: *ramp, interval: *interval, duration: *duration})
		return
	}
	if *mode == "reconnect" {
		reconnectBench(xmpptest.Options{Addr: *addr, Domain: *domain, RootCAs: roots, User: ua, Password: pa, Resource: "load-cold",
			Timeout: time.Minute}, *n, *coldInterval)
		return
	}
	connect := func(user, pw, res string) *xmpptest.Client {
		c, err := xmpptest.Connect(xmpptest.Options{Addr: *addr, Domain: *domain, RootCAs: roots, User: user, Password: pw,
			Resource: res, Timeout: time.Minute})
		if err != nil {
			log.Fatalf("connect %s/%s: %v", user, res, err)
		}
		return c
	}

	type link struct{ from, to *xmpptest.Client }
	var links []link
	for i := 0; i < *pairs; i++ {
		ca := connect(ua, pa, fmt.Sprintf("load-a%d", i))
		cb := connect(ub, pb, fmt.Sprintf("load-b%d", i))
		links = append(links, link{ca, cb}, link{cb, ca})
	}
	fmt.Printf("%d connections up; each sends %.0f msg/s for %v (%.0f msg/s total)\n",
		2**pairs, *rate, *duration, 2*float64(*pairs)**rate)

	var sent, recv, lost, dup atomic.Uint64
	var lat obs.Histogram
	var wg sync.WaitGroup
	sentBy := make([]atomic.Int64, len(links)) // messages sent on each link
	start := time.Now()
	deadline := start.Add(*duration)

	for i, l := range links {
		// Sender: numbered messages; the body carries the send time.
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(time.Duration(float64(time.Second) / *rate))
			defer t.Stop()
			for seq := 0; time.Now().Before(deadline); seq++ {
				<-t.C
				msg := fmt.Sprintf(`<message to='%s' id='%d' type='chat'><body>%d</body></message>`, l.to.JID, seq, time.Now().UnixNano())
				if err := l.from.Send(msg); err != nil {
					log.Fatalf("%s: send: %v", l.from.JID, err)
				}
				sentBy[i].Add(1)
				sent.Add(1)
			}
		}()
		// Receiver: each connection receives from one sender, so order is checkable.
		go func() {
			next := 0
			for {
				m, err := l.to.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("from") == l.from.JID })
				if err != nil {
					return // closed at the end
				}
				seq, _ := strconv.Atoi(m.Attr("id"))
				switch {
				case seq < next:
					dup.Add(1)
					continue
				case seq > next:
					lost.Add(uint64(seq - next))
				}
				next = seq + 1
				if body := m.Child(xmlstream.NSClient, "body"); body != nil {
					if ns, err := strconv.ParseInt(body.Text(), 10, 64); err == nil {
						lat.Record(time.Since(time.Unix(0, ns)))
					}
				}
				recv.Add(1)
			}
		}()
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(time.Second)
	var prev, cur obs.Counts
	var prevSent, prevRecv uint64
	report := func() {
		lat.Counts(&cur)
		var w obs.Counts
		w.Sub(&cur, &prev)
		prev = cur
		s, r := sent.Load(), recv.Load()
		sum := w.Summary()
		fmt.Printf("%6.0fs  sent %6d/s  received %6d/s  e2e p50 %8v  p99 %8v  max %8v  lost %d  dup %d\n",
			time.Since(start).Seconds(), s-prevSent, r-prevRecv, sum.P50, sum.P99, sum.Max, lost.Load(), dup.Load())
		prevSent, prevRecv = s, r
	}
loop:
	for {
		select {
		case <-tick.C:
			report()
		case <-done:
			break loop
		}
	}
	// Let the last messages arrive.
	drain := time.Now().Add(5 * time.Second)
	for recv.Load()+lost.Load() < sent.Load() && time.Now().Before(drain) {
		time.Sleep(50 * time.Millisecond)
	}
	report()
	missing := sent.Load() - recv.Load() // includes gaps and anything still in flight
	total := lat.Snapshot()
	fmt.Printf("\nsent %d, received %d, missing %d, duplicated %d; end-to-end p50 %v, p99 %v, p99.9 %v, max %v\n",
		sent.Load(), recv.Load(), missing, dup.Load(), total.P50, total.P99, total.P999, total.Max)
	for _, l := range links {
		l.from.Close()
	}
	if missing > 0 || dup.Load() > 0 {
		os.Exit(1)
	}
}
