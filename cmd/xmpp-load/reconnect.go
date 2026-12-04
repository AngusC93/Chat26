package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"log"
	"time"

	"xmppd/internal/obs"
	"xmppd/internal/xmpptest"
)

// reconnectBench measures how long a client takes from opening a TCP
// connection to being ready to send, three ways:
//
//   - cold: STARTTLS, SASL PLAIN (a directory bind), resource binding
//   - fast: STARTTLS, SASL2 with a FAST token and Bind2, in one round trip
//   - resume: the same, resuming a dropped stream-managed session (XEP-0198)
//
// Cold logins are paced by coldInterval, because the server rate-limits
// password attempts per address (limits.login_rate_per_ip).
func reconnectBench(o xmpptest.Options, n int, coldInterval time.Duration) {
	const agent = "<user-agent xmlns='urn:xmpp:sasl:2' id='3d8e4c1a-xmpp-load'><software>xmpp-load</software></user-agent>"
	var cold, fast, resume obs.Histogram

	for i := 0; i < n; i++ {
		start := time.Now()
		c, err := xmpptest.Connect(o)
		if err != nil {
			log.Fatalf("cold login %d: %v", i, err)
		}
		cold.Since(start)
		c.Close()
		if i < n-1 {
			time.Sleep(coldInterval)
		}
	}

	// One password login to get a FAST token and a resumable session.
	c, err := xmpptest.Open(o)
	if err != nil {
		log.Fatal(err)
	}
	r, err := c.Authenticate2("PLAIN", []byte("\x00"+o.User+"\x00"+o.Password), agent+
		"<bind xmlns='urn:xmpp:bind:0'><tag>load</tag><enable xmlns='urn:xmpp:sm:3' resume='true'/></bind>"+
		"<request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-EXPR'/>")
	if err != nil || r.Local != "success" {
		log.Fatalf("SASL2 login: %v %v", r, err)
	}
	tok := r.Child("urn:xmpp:fast:0", "token")
	en := r.Child("urn:xmpp:bind:0", "bound").Child("urn:xmpp:sm:3", "enabled")
	if tok == nil || en == nil {
		log.Fatalf("server did not issue a FAST token or enable resumption: %s", r)
	}
	token, smID := tok.Attr("token"), en.Attr("id")
	count := 0
	login := func(extra string) (*xmpptest.Client, time.Duration) {
		count++
		start := time.Now()
		c, err := xmpptest.Open(o)
		if err != nil {
			log.Fatal(err)
		}
		h := hmac.New(sha256.New, []byte(token))
		h.Write([]byte("Initiator"))
		h.Write(c.TLSExporter())
		r, err := c.Authenticate2("HT-SHA-256-EXPR", append([]byte(o.User+"\x00"), h.Sum(nil)...),
			agent+fmt.Sprintf("<fast xmlns='urn:xmpp:fast:0' count='%d'/>", count)+extra)
		if err != nil || r.Local != "success" {
			log.Fatalf("FAST login: %v %v", r, err)
		}
		if t := r.Child("urn:xmpp:fast:0", "token"); t != nil {
			token = t.Attr("token") // rotated
		}
		return c, time.Since(start)
	}

	// Resume: drop the connection, come back with the token and <resume/>.
	for i := 0; i < n; i++ {
		c.Drop()
		var d time.Duration
		c, d = login(fmt.Sprintf("<resume xmlns='urn:xmpp:sm:3' previd='%s' h='0'/>", smID))
		resume.Record(d)
	}
	c.Close()

	// FAST with a new session each time.
	for i := 0; i < n; i++ {
		c, d := login("<bind xmlns='urn:xmpp:bind:0'><tag>load</tag></bind>")
		fast.Record(d)
		c.Close()
	}

	fmt.Printf("%-28s %6s %10s %10s %10s %10s\n", "connect to ready", "n", "mean", "p50", "p99", "max")
	for _, row := range []struct {
		name string
		h    *obs.Histogram
	}{{"cold (STARTTLS+PLAIN+bind)", &cold}, {"FAST (SASL2+Bind2)", &fast}, {"FAST + resume", &resume}} {
		s := row.h.Snapshot()
		fmt.Printf("%-28s %6d %10v %10v %10v %10v\n", row.name, s.Count, s.Mean.Round(time.Microsecond),
			s.P50.Round(time.Microsecond), s.P99.Round(time.Microsecond), s.Max.Round(time.Microsecond))
	}
}
