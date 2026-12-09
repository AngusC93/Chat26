package main

import (
	"crypto/x509"
	"fmt"
	"log"
	"math/rand/v2"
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

// usersBench models an organisation: n separate accounts, each signed in once,
// each sending a chat message to a random colleague on average every
// interval (exponentially distributed gaps, so traffic arrives as it would
// from people, not in lockstep). Messages go to the bare JID, so they take
// the full path: routing, the archive (MAM) and receipts of delivery.
//
// It reports how long sign-in took while the users connect at ramp per
// second, then throughput, end-to-end latency and any lost, duplicated or
// reordered messages every 10 seconds. It exits non-zero if any were lost.
type usersOpts struct {
	addr, domain     string
	roots            *x509.CertPool
	prefix, password string
	n                int
	ramp             float64
	interval         time.Duration
	duration         time.Duration
}

type user struct {
	c    *xmpptest.Client
	bare string
	mu   sync.Mutex
	seq  map[string]int // next sequence number to each recipient
}

func usersBench(o usersOpts) {
	users := make([]*user, o.n)
	var logins obs.Histogram
	var failed atomic.Int64
	fmt.Printf("signing in %d users at %.0f/s\n", o.n, o.ramp)
	start := time.Now()
	var wg sync.WaitGroup
	gap := time.Duration(float64(time.Second) / o.ramp)
	for i := range users {
		time.Sleep(time.Until(start.Add(time.Duration(i) * gap)))
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("%s%05d", o.prefix, i)
			t := time.Now()
			c, err := xmpptest.Connect(xmpptest.Options{Addr: o.addr, Domain: o.domain, RootCAs: o.roots,
				User: name, Password: o.password, Resource: "load", Timeout: 10 * time.Minute})
			if err == nil {
				err = c.Online()
			}
			if err != nil {
				failed.Add(1)
				log.Printf("%s: %v", name, err)
				return
			}
			logins.Record(time.Since(t))
			users[i] = &user{c: c, bare: name + "@" + o.domain, seq: map[string]int{}}
		}()
		if (i+1)%1000 == 0 {
			fmt.Printf("  %d started (%.0fs)\n", i+1, time.Since(start).Seconds())
		}
	}
	wg.Wait()
	var online []*user
	for _, u := range users {
		if u != nil {
			online = append(online, u)
		}
	}
	ls := logins.Snapshot()
	fmt.Printf("%d of %d signed in in %.1fs (%d failed); sign-in p50 %v, p99 %v, max %v\n\n",
		len(online), o.n, time.Since(start).Seconds(), failed.Load(), ls.P50, ls.P99, ls.Max)
	if len(online) < 2 {
		os.Exit(1)
	}

	var sent, recv, lost, dup atomic.Uint64
	var lat obs.Histogram
	deadline := time.Now().Add(o.duration)
	byBare := map[string]*user{}
	for _, u := range online {
		byBare[u.bare] = u
	}
	fmt.Printf("%d users, each sending on average every %v (%.0f msg/s in all) for %v\n",
		len(online), o.interval, float64(len(online))/o.interval.Seconds(), o.duration)

	var senders sync.WaitGroup
	for _, u := range online {
		// Receiver: per sender, sequence numbers must arrive in order, once.
		go func() {
			next := map[string]int{}
			for {
				m, err := u.c.Next()
				if err != nil {
					return
				}
				if m.Local != "message" || m.Attr("type") != "chat" {
					continue
				}
				body := m.Child(xmlstream.NSClient, "body")
				if body == nil {
					continue
				}
				from, _, _ := strings.Cut(m.Attr("from"), "/")
				seqS, tsS, ok := strings.Cut(body.Text(), " ")
				if !ok {
					continue
				}
				seq, _ := strconv.Atoi(seqS)
				switch n := next[from]; {
				case seq < n:
					dup.Add(1)
					continue
				case seq > n:
					lost.Add(uint64(seq - n))
				}
				next[from] = seq + 1
				if ns, err := strconv.ParseInt(tsS, 10, 64); err == nil {
					lat.Record(time.Since(time.Unix(0, ns)))
				}
				recv.Add(1)
			}
		}()
		// Sender.
		senders.Add(1)
		go func() {
			defer senders.Done()
			// Start at a random point in the first interval, so senders don't line up.
			time.Sleep(time.Duration(rand.Int64N(int64(o.interval))))
			for time.Now().Before(deadline) {
				to := online[rand.IntN(len(online))]
				if to == u {
					continue
				}
				u.mu.Lock()
				seq := u.seq[to.bare]
				u.seq[to.bare] = seq + 1
				u.mu.Unlock()
				msg := fmt.Sprintf(`<message to='%s' id='m%d' type='chat'><body>%d %d</body></message>`,
					to.bare, seq, seq, time.Now().UnixNano())
				if err := u.c.Send(msg); err != nil {
					log.Printf("%s: send: %v", u.bare, err)
					return
				}
				sent.Add(1)
				time.Sleep(min(time.Duration(rand.ExpFloat64()*float64(o.interval)), time.Until(deadline)))
			}
		}()
	}

	done := make(chan struct{})
	go func() { senders.Wait(); close(done) }()
	t0 := time.Now()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	var prev, cur obs.Counts
	var prevSent, prevRecv uint64
	report := func(window float64) {
		lat.Counts(&cur)
		var w obs.Counts
		w.Sub(&cur, &prev)
		prev = cur
		s, r := sent.Load(), recv.Load()
		sum := w.Summary()
		fmt.Printf("%5.0fs  sent %6.0f/s  received %6.0f/s  e2e p50 %8v  p99 %8v  max %8v  lost %d  dup %d\n",
			time.Since(t0).Seconds(), float64(s-prevSent)/window, float64(r-prevRecv)/window,
			sum.P50, sum.P99, sum.Max, lost.Load(), dup.Load())
		prevSent, prevRecv = s, r
	}
loop:
	for {
		select {
		case <-tick.C:
			report(10)
		case <-done:
			break loop
		}
	}
	drain := time.Now().Add(10 * time.Second)
	for recv.Load()+lost.Load() < sent.Load() && time.Now().Before(drain) {
		time.Sleep(50 * time.Millisecond)
	}
	missing := sent.Load() - recv.Load()
	total := lat.Snapshot()
	fmt.Printf("\nsent %d, received %d, missing %d, duplicated %d; end-to-end p50 %v, p99 %v, p99.9 %v, max %v\n",
		sent.Load(), recv.Load(), missing, dup.Load(), total.P50, total.P99, total.P999, total.Max)
	for _, u := range online {
		u.c.Close()
	}
	if missing > 0 || dup.Load() > 0 {
		os.Exit(1)
	}
}
