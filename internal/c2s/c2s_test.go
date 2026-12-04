package c2s_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"xmppd/internal/auth"
	"xmppd/internal/c2s"
	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/roster"
	"xmppd/internal/upload"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

type env struct {
	srv                     *c2s.Server
	starttls, direct, wsURL string
	ca                      *certs.DevCA
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ca, err := certs.NewDevCA()
	if err != nil {
		t.Fatal(err)
	}
	src, err := ca.WriteFiles(t.TempDir(), "example", "example.com", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	store, err := certs.NewStore([]certs.Source{src})
	if err != nil {
		t.Fatal(err)
	}
	rt := config.Defaults("example.com")
	rt.Limits.LoginRatePerIP = 1000
	rt.FileTransfer.StoragePath = t.TempDir()
	holder, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("XMPPD_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	a := auth.NewStatic("alice", "alice-pw", "bob", "bob-pw")
	srv := c2s.New(holder, store, a, roster.NewMemory(), log)
	srv.NegotiationTimeout = 3 * time.Second
	srv.Upload = upload.New(holder, upload.NewMemory(), "", log)

	e := &env{srv: srv, ca: ca}
	listen := func(direct bool) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go srv.ServeTCP(l, direct)
		t.Cleanup(func() { l.Close() })
		return l.Addr().String()
	}
	e.starttls, e.direct = listen(false), listen(true)

	hl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.HTTPHandler(), ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	go hs.Serve(tls.NewListener(hl, store.ServerConfig("http/1.1")))
	e.wsURL = "wss://" + hl.Addr().String() + "/xmpp-websocket"
	srv.Upload.BaseURL = "https://" + hl.Addr().String()
	t.Cleanup(func() {
		hs.Close()
		srv.Shutdown(2 * time.Second)
	})
	return e
}

func (e *env) opts(user, pw, res string) xmpptest.Options {
	return xmpptest.Options{Addr: e.starttls, Domain: "example.com", RootCAs: e.ca.Pool(), User: user, Password: pw, Resource: res}
}

func (e *env) connect(t *testing.T, o xmpptest.Options) *xmpptest.Client {
	t.Helper()
	c, err := xmpptest.Connect(o)
	if err != nil {
		t.Fatalf("connect %s/%s: %v", o.User, o.Resource, err)
	}
	t.Cleanup(c.Close)
	return c
}

func isMessage(e *xmlstream.Element) bool { return e.Local == "message" }

// online sends initial presence and waits for the server's echo of it
// (RFC 6121 §4.2.2), after which the resource is available for routing.
func online(t *testing.T, c *xmpptest.Client) {
	t.Helper()
	if err := c.Send(`<presence/>`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Expect(presenceFrom(c.JID)); err != nil {
		t.Fatalf("%s: no presence echo: %v", c.JID, err)
	}
}

func presenceFrom(j string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool { return e.Local == "presence" && e.Attr("from") == j }
}

func TestChatAcrossTransports(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "laptop")) // STARTTLS
	bo := e.opts("Bob", "bob-pw", "phone")                       // username is case-folded
	bo.Addr, bo.DirectTLS = e.direct, true
	bob := e.connect(t, bo)
	wo := e.opts("alice", "alice-pw", "browser")
	wo.WSURL = e.wsURL
	aliceWeb := e.connect(t, wo)

	if alice.JID != "alice@example.com/laptop" || bob.JID != "bob@example.com/phone" || aliceWeb.JID != "alice@example.com/browser" {
		t.Fatalf("jids: %s %s %s", alice.JID, bob.JID, aliceWeb.JID)
	}
	online(t, alice)
	online(t, bob)
	online(t, aliceWeb)

	// Bob → alice's bare JID reaches both available resources.
	bob.Send(`<message to='alice@example.com' type='chat' id='m1' from='forged@evil.example'><body>hi alice</body></message>`)
	for _, c := range []*xmpptest.Client{alice, aliceWeb} {
		m, err := c.Expect(isMessage)
		if err != nil {
			t.Fatal(err)
		}
		if m.Attr("from") != "bob@example.com/phone" || m.Child(xmlstream.NSClient, "body").Text() != "hi alice" {
			t.Fatalf("got %s", m)
		}
	}

	// Alice (WebSocket) → bob's full JID.
	aliceWeb.Send(`<message to='bob@example.com/phone' type='chat'><body>from the browser</body></message>`)
	m, err := bob.Expect(isMessage)
	if err != nil || m.Attr("from") != "alice@example.com/browser" {
		t.Fatalf("bob got %v %v", m, err)
	}
}

func TestOwnPresenceShared(t *testing.T) {
	e := newEnv(t)
	a1 := e.connect(t, e.opts("alice", "alice-pw", "one"))
	a2 := e.connect(t, e.opts("alice", "alice-pw", "two"))
	a1.Send(`<presence><show>dnd</show><priority>5</priority></presence>`)
	// The sender gets its own presence back (RFC 6121 §4.2.2).
	p, err := a1.Expect(presenceFrom("alice@example.com/one"))
	if err != nil || p.Attr("to") != "alice@example.com/one" || p.Child(xmlstream.NSClient, "show").Text() != "dnd" {
		t.Fatalf("a1 echo: %v %v", p, err)
	}
	a2.Send(`<presence/>`)
	// a2 gets its echo and learns about a1 (in either order); a1 hears a2's presence.
	seen := map[string]bool{}
	for len(seen) < 2 {
		p, err = a2.Expect(func(e *xmlstream.Element) bool { return e.Local == "presence" })
		if err != nil || p.Attr("to") != "alice@example.com/two" {
			t.Fatalf("a2 got %v %v (seen %v)", p, err, seen)
		}
		seen[p.Attr("from")] = true
	}
	if !seen["alice@example.com/one"] || !seen["alice@example.com/two"] {
		t.Fatalf("a2 saw presence from %v", seen)
	}
	if _, err = a1.Expect(presenceFrom("alice@example.com/two")); err != nil {
		t.Fatalf("a1 got %v", err)
	}
	// Explicit unavailable is echoed too (§4.5.2).
	a1.Send(`<presence type='unavailable'/>`)
	if p, err = a1.Expect(presenceFrom("alice@example.com/one")); err != nil || p.Attr("type") != "unavailable" {
		t.Fatalf("a1 unavailable echo: %v %v", p, err)
	}
	a1.Send(`<presence/>`) // available again: a1 is re-told that a2 is available
	if _, err = a1.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "presence" && e.Attr("from") == "alice@example.com/one" && e.Attr("type") == ""
	}); err != nil {
		t.Fatalf("a1 available again: %v", err)
	}
	a2.Close()
	p, err = a1.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "presence" && e.Attr("from") == "alice@example.com/two" && e.Attr("type") == "unavailable"
	})
	if err != nil || p.Attr("type") != "unavailable" || p.Attr("from") != "alice@example.com/two" {
		t.Fatalf("no unavailable on disconnect: %v %v", p, err)
	}
}

func TestServerQueries(t *testing.T) {
	e := newEnv(t)
	c := e.connect(t, e.opts("alice", "alice-pw", "r"))
	r, err := c.IQ("get", "example.com", "d1", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if err != nil || r.Attr("type") != "result" || !strings.Contains(r.String(), "urn:xmpp:ping") {
		t.Fatalf("disco: %v %v", r, err)
	}
	if r, err := c.IQ("get", "example.com", "p1", `<ping xmlns='urn:xmpp:ping'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("ping: %v %v", r, err)
	}
	if r, err := c.IQ("set", "", "s1", `<session xmlns='urn:ietf:params:xml:ns:xmpp-session'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("session: %v %v", r, err)
	}
	if r, err := c.IQ("get", "example.com", "u1", `<query xmlns='urn:unknown'/>`); err != nil || r.Attr("type") != "error" ||
		!strings.Contains(r.String(), "service-unavailable") {
		t.Fatalf("unknown: %v %v", r, err)
	}
	// iq to an offline full JID bounces.
	if r, err := c.IQ("get", "bob@example.com/nowhere", "o1", `<ping xmlns='urn:xmpp:ping'/>`); err != nil || r.Attr("type") != "error" {
		t.Fatalf("offline iq: %v %v", r, err)
	}
	// Federation is not implemented yet: remote domains bounce.
	c.Send(`<message to='someone@remote.example' type='chat' id='x'><body>hi</body></message>`)
	if m, err := c.Expect(isMessage); err != nil || m.Attr("type") != "error" || !strings.Contains(m.String(), "remote-server-not-found") {
		t.Fatalf("remote: %v %v", m, err)
	}
	// Malformed 'to'.
	if r, err := c.IQ("get", "a@b@c", "j1", `<ping xmlns='urn:xmpp:ping'/>`); err != nil || !strings.Contains(r.String(), "jid-malformed") {
		t.Fatalf("malformed: %v %v", r, err)
	}
}

func TestRoster(t *testing.T) {
	e := newEnv(t)
	a1 := e.connect(t, e.opts("alice", "alice-pw", "one"))
	a2 := e.connect(t, e.opts("alice", "alice-pw", "two"))
	for _, c := range []*xmpptest.Client{a1, a2} {
		if r, err := c.IQ("get", "", "r0", `<query xmlns='jabber:iq:roster'/>`); err != nil || r.Attr("type") != "result" {
			t.Fatalf("roster get: %v %v", r, err)
		}
	}
	r, err := a1.IQ("set", "", "r1", `<query xmlns='jabber:iq:roster'><item jid='bob@example.com' name='Bob'><group>Friends</group></item></query>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("roster set: %v %v", r, err)
	}
	push, err := a2.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("type") == "set" })
	if err != nil || !strings.Contains(push.String(), "jid='bob@example.com'") || !strings.Contains(push.String(), "subscription='none'") {
		t.Fatalf("push: %v %v", push, err)
	}
	r, _ = a2.IQ("get", "", "r2", `<query xmlns='jabber:iq:roster'/>`)
	if !strings.Contains(r.String(), "<group>Friends</group>") {
		t.Fatalf("roster after set: %s", r)
	}
	// Duplicate group names are rejected.
	r, _ = a1.IQ("set", "", "r3", `<query xmlns='jabber:iq:roster'><item jid='c@example.com'><group>x</group><group>x</group></item></query>`)
	if r.Attr("type") != "error" {
		t.Fatalf("duplicate groups accepted: %s", r)
	}
	// Another user cannot read alice's roster.
	b := e.connect(t, e.opts("bob", "bob-pw", "x"))
	r, _ = b.IQ("get", "alice@example.com", "r4", `<query xmlns='jabber:iq:roster'/>`)
	if r.Attr("type") != "error" {
		t.Fatalf("roster leaked to another user: %s", r)
	}
}

func TestResourceConflictKicksOld(t *testing.T) {
	e := newEnv(t)
	old := e.connect(t, e.opts("alice", "alice-pw", "same"))
	e.connect(t, e.opts("alice", "alice-pw", "same"))
	_, err := old.Next()
	var se *xmpptest.StreamError
	if !errors.As(err, &se) || se.Condition != "conflict" {
		t.Fatalf("old session got %v", err)
	}
}

// A stream error raised by the reader after binding (when the writer
// goroutine owns the socket) must reach the client before the connection
// closes, on every transport.
func TestStreamErrorAfterBind(t *testing.T) {
	e := newEnv(t)
	tcp := e.opts("alice", "alice-pw", "tcp")
	ws := e.opts("alice", "alice-pw", "ws")
	ws.WSURL = e.wsURL
	for _, o := range []xmpptest.Options{tcp, ws} {
		for range 20 { // the race this guards against was timing-dependent
			c := e.connect(t, o)
			c.Send(`<foo xmlns='jabber:client'/>`)
			_, err := c.Expect(func(*xmlstream.Element) bool { return false })
			var se *xmpptest.StreamError
			if !errors.As(err, &se) || se.Condition != "unsupported-stanza-type" {
				t.Fatalf("%s: got %v", o.Resource, err)
			}
		}
	}
}

func TestAuthFailures(t *testing.T) {
	e := newEnv(t)
	c, err := xmpptest.Open(e.opts("alice", "wrong", "r"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var sasl *xmpptest.SASLError
	for i := 0; i < 2; i++ {
		if err := c.Login(); !errors.As(err, &sasl) || sasl.Condition != "not-authorized" {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	err = c.Login() // third failure: SASL failure, then the stream ends
	if !errors.As(err, &sasl) {
		t.Fatalf("third attempt: %v", err)
	}
	_, err = c.Next()
	var se *xmpptest.StreamError
	if !errors.As(err, &se) || se.Condition != "policy-violation" {
		t.Fatalf("after 3 failures: %v", err)
	}

	// Empty password is never accepted.
	c2, _ := xmpptest.Open(e.opts("alice", "", "r"))
	defer c2.Close()
	if err := c2.Login(); !errors.As(err, &sasl) {
		t.Fatalf("empty password: %v", err)
	}
}

func TestStreamErrors(t *testing.T) {
	e := newEnv(t)
	raw := func(t *testing.T, addr, send string) string {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		conn.Write([]byte(send))
		b, _ := io.ReadAll(conn)
		return string(b)
	}
	hdr := func(to string) string {
		return `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='` + to + `' version='1.0'>`
	}
	cases := []struct{ name, send, want string }{
		{"host-unknown", hdr("other.example"), "host-unknown"},
		{"stanza-before-tls", hdr("example.com") + `<message to='bob@example.com'/>`, "policy-violation"},
		{"bad-namespace", `<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' to='example.com' version='1.0'>`, "invalid-namespace"},
		{"old-version", `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='example.com'>`, "unsupported-version"},
		{"restricted-xml", hdr("example.com") + `<!-- hi -->`, "restricted-xml"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := raw(t, e.starttls, c.send)
			if !strings.Contains(out, "<"+c.want+" xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>") || !strings.HasSuffix(out, "</stream:stream>") {
				t.Fatalf("got %q", out)
			}
		})
	}

	t.Run("starttls-injection", func(t *testing.T) {
		// Plaintext pipelined after <starttls/> must not survive into the TLS session.
		out := raw(t, e.starttls, hdr("example.com")+`<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><iq type='get' id='x'/>`)
		if !strings.HasSuffix(out, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>") {
			t.Fatalf("got %q", out)
		}
	})
}

func TestTLS12Refused(t *testing.T) {
	e := newEnv(t)
	o := e.opts("alice", "alice-pw", "r")
	o.TLSMaxVersion = tls.VersionTLS12
	if _, err := xmpptest.Connect(o); err == nil {
		t.Fatal("STARTTLS with TLS 1.2 succeeded")
	}
	o.Addr, o.DirectTLS = e.direct, true
	if _, err := xmpptest.Connect(o); err == nil {
		t.Fatal("Direct TLS with TLS 1.2 succeeded")
	}
	o.Addr, o.DirectTLS, o.WSURL = "", false, e.wsURL
	if _, err := xmpptest.Connect(o); err == nil {
		t.Fatal("WebSocket with TLS 1.2 succeeded")
	}
}

func TestHostMeta(t *testing.T) {
	e := newEnv(t)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: e.ca.Pool(), ServerName: "example.com"}}}
	u := strings.Replace(strings.Replace(e.wsURL, "wss://", "https://", 1), "/xmpp-websocket", "/.well-known/host-meta.json", 1)
	resp, err := hc.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "urn:xmpp:alt-connections:websocket") || !strings.Contains(string(b), "/xmpp-websocket") {
		t.Fatalf("host-meta: %s", b)
	}
}

func TestShutdownSendsSystemShutdown(t *testing.T) {
	e := newEnv(t)
	c := e.connect(t, e.opts("alice", "alice-pw", "r"))
	go e.srv.Shutdown(2 * time.Second)
	_, err := c.Next()
	var se *xmpptest.StreamError
	if !errors.As(err, &se) || se.Condition != "system-shutdown" {
		t.Fatalf("got %v", err)
	}
}

// TestLatency sends messages one at a time and reports round-trip and server-side latency.
func TestLatency(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := newEnv(t)
	rt := config.Defaults("example.com")
	rt.Limits.LoginRatePerIP, rt.Limits.C2SStanzaRate, rt.Limits.C2SStanzaBurst = 1000, 1e6, 1e6
	if _, err := e.srv.Config.Apply(2, rt); err != nil {
		t.Fatal(err)
	}
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, alice)
	online(t, bob)
	const n = 5000
	var total time.Duration
	var worst time.Duration
	for i := 0; i < n; i++ {
		start := time.Now()
		alice.Send(fmt.Sprintf(`<message to='bob@example.com/b' type='chat' id='m%d'><body>ping %d</body></message>`, i, i))
		if _, err := bob.Expect(isMessage); err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		total += d
		worst = max(worst, d)
	}
	in, out := e.srv.Metrics.Ingress.Snapshot(), e.srv.Metrics.Egress.Snapshot()
	t.Logf("client-observed one-way (send→receive over loopback TLS): mean %v, max %v", total/n, worst)
	t.Logf("server ingress (decode done→queued): p50 %v p99 %v p99.9 %v", in.P50, in.P99, in.P999)
	t.Logf("server egress (queued→written):      p50 %v p99 %v p99.9 %v", out.P50, out.P99, out.P999)
}

// TestConfigHotSwapUnderLoad publishes a new configuration every millisecond
// while clients stream messages, and checks that every message arrives once,
// in order, with nothing dropped: config changes never disturb routing.
func TestConfigHotSwapUnderLoad(t *testing.T) {
	e := newEnv(t)
	base := config.Defaults("example.com")
	base.Limits.LoginRatePerIP = 1000
	base.Limits.C2SStanzaRate, base.Limits.C2SStanzaBurst = 1e6, 1e6
	if _, err := e.srv.Config.Apply(2, base); err != nil {
		t.Fatal(err)
	}

	const pairs, perSender = 8, 500
	type pair struct{ from, to *xmpptest.Client }
	var ps []pair
	for i := 0; i < pairs; i++ {
		a := e.connect(t, e.opts("alice", "alice-pw", fmt.Sprintf("a%d", i)))
		b := e.connect(t, e.opts("bob", "bob-pw", fmt.Sprintf("b%d", i)))
		ps = append(ps, pair{a, b}, pair{b, a})
	}

	stop := make(chan struct{})
	swapped := make(chan int64)
	go func() {
		v := int64(2)
		for {
			select {
			case <-stop:
				swapped <- v - 2
				return
			case <-time.After(100 * time.Microsecond): // the run takes ~10ms on a fast machine
			}
			v++
			r := config.Defaults("example.com")
			r.Limits = base.Limits
			r.Limits.C2SStanzaRate = 1e6 + float64(v%2)*1e5
			r.FileTransfer.Enabled = v%3 != 0
			r.MOTD = fmt.Sprintf("version %d", v)
			if _, err := e.srv.Config.Apply(v, r); err != nil {
				t.Error(err)
			}
		}
	}()

	errc := make(chan error, len(ps)*2)
	for _, p := range ps {
		go func() {
			for i := 0; i < perSender; i++ {
				if err := p.from.Send(fmt.Sprintf(`<message to='%s' id='%d' type='chat'><body>%d</body></message>`, p.to.JID, i, i)); err != nil {
					errc <- err
					return
				}
			}
			errc <- nil
		}()
	}
	// Each client receives from exactly one sender, so order is checkable.
	for _, p := range ps {
		go func() {
			for want := 0; want < perSender; want++ {
				m, err := p.to.Expect(isMessage)
				if err != nil {
					errc <- fmt.Errorf("%s: after %d messages: %w", p.to.JID, want, err)
					return
				}
				if got := m.Attr("id"); got != fmt.Sprint(want) || m.Attr("from") != p.from.JID {
					errc <- fmt.Errorf("%s: got message %s from %s, want %d from %s", p.to.JID, got, m.Attr("from"), want, p.from.JID)
					return
				}
			}
			errc <- nil
		}()
	}
	for range 2 * len(ps) {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	n := <-swapped
	if d := e.srv.Router.Dropped.Value(); d != 0 {
		t.Fatalf("%d stanzas dropped", d)
	}
	in := e.srv.Metrics.Ingress.Snapshot()
	t.Logf("%d messages delivered in order across %d config versions; ingress p50 %v p99 %v",
		len(ps)*perSender, n, in.P50, in.P99)
	if n < 10 {
		t.Fatalf("only %d config swaps happened during the test", n)
	}
}
