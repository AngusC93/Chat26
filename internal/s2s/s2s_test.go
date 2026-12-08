package s2s_test

import (
	"crypto/tls"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xmppd/internal/auth"
	"xmppd/internal/c2s"
	"xmppd/internal/certs"
	"xmppd/internal/config"
	"xmppd/internal/roster"
	"xmppd/internal/s2s"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

// node is one complete server (c2s and s2s) for a domain.
type node struct {
	domain           string
	c2s              *c2s.Server
	s2s              *s2s.Server
	holder           *config.Holder
	c2sAddr, s2sAddr string
	directAddr       string // s2s Direct TLS
	ca               *certs.DevCA
	certSrc          certs.Source
}

type fixture struct {
	ca     *certs.DevCA
	caFile string
	dir    string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ca, err := certs.NewDevCA()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, ca.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return &fixture{ca: ca, caFile: caFile, dir: dir}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func testLog() *slog.Logger {
	if os.Getenv("XMPPD_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newNode starts a server for domain with a certificate from issuer (nil:
// the CA every node trusts). mutate adjusts its runtime configuration.
func (f *fixture) newNode(t *testing.T, domain string, issuer *certs.DevCA, mutate func(*config.Runtime)) *node {
	t.Helper()
	if issuer == nil {
		issuer = f.ca
	}
	src, err := issuer.WriteFiles(f.dir, domain, domain, "conference."+domain)
	if err != nil {
		t.Fatal(err)
	}
	store, err := certs.NewStore([]certs.Source{src})
	if err != nil {
		t.Fatal(err)
	}
	rt := config.Defaults(domain)
	rt.Limits.LoginRatePerIP = 1000
	rt.TLS.ExtraRootsFile = f.caFile
	if mutate != nil {
		mutate(rt)
	}
	holder, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	log := testLog().With("node", domain)
	cs := c2s.New(holder, store, auth.NewStatic("alice", "alice-pw", "bob", "bob-pw"), roster.NewMemory(), log)
	cs.NegotiationTimeout = 5 * time.Second
	fed, err := s2s.New(holder, store, cs.Router, log)
	if err != nil {
		t.Fatal(err)
	}
	fed.ConnectTimeout = 5 * time.Second
	fed.NegotiationTimeout = 5 * time.Second

	n := &node{domain: domain, c2s: cs, s2s: fed, holder: holder, ca: issuer, certSrc: src}
	lc, ls, ld := listen(t), listen(t), listen(t)
	go cs.ServeTCP(lc, false)
	go fed.ServeTCP(ls, false)
	go fed.ServeTCP(ld, true)
	n.c2sAddr, n.s2sAddr, n.directAddr = lc.Addr().String(), ls.Addr().String(), ld.Addr().String()
	t.Cleanup(func() {
		fed.Shutdown(2 * time.Second)
		cs.Shutdown(2 * time.Second)
	})
	return n
}

// route points n's federation for other's domain at other's listener.
func (n *node) route(t *testing.T, other *node, direct bool) {
	t.Helper()
	addr := other.s2sAddr
	if direct {
		addr = "tls://" + other.directAddr
	}
	n.update(t, func(rt *config.Runtime) {
		if rt.Federation.StaticRoutes == nil {
			rt.Federation.StaticRoutes = map[string]string{}
		}
		rt.Federation.StaticRoutes[other.domain] = addr
	})
}

// update applies a changed copy of the current configuration.
func (n *node) update(t *testing.T, fn func(*config.Runtime)) {
	t.Helper()
	snap := n.holder.Load()
	rt := *snap.Runtime
	fed := rt.Federation
	fed.StaticRoutes = map[string]string{}
	for k, v := range snap.Federation.StaticRoutes {
		fed.StaticRoutes[k] = v
	}
	rt.Federation = fed
	fn(&rt)
	if _, err := n.holder.Apply(snap.Version+1, &rt); err != nil {
		t.Fatal(err)
	}
}

func (n *node) connect(t *testing.T, user, res string) *xmpptest.Client {
	t.Helper()
	c, err := xmpptest.Connect(xmpptest.Options{Addr: n.c2sAddr, Domain: n.domain, RootCAs: n.ca.Pool(),
		User: user, Password: user + "-pw", Resource: res, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("connect %s@%s: %v", user, n.domain, err)
	}
	t.Cleanup(c.Close)
	if err := c.Online(); err != nil {
		t.Fatal(err)
	}
	return c
}

func message(from *xmpptest.Client) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("type") != "error" }
}

func errorReply(id string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool { return e.Attr("id") == id && e.Attr("type") == "error" }
}

func errorCondition(e *xmlstream.Element) string {
	for _, c := range e.Elements() {
		if c.Local == "error" {
			if k := c.Elements(); len(k) > 0 {
				return k[0].Local
			}
		}
	}
	return ""
}

func body(e *xmlstream.Element) string {
	for _, c := range e.Elements() {
		if c.Local == "body" {
			return c.Text()
		}
	}
	return ""
}

// waitFor polls cond for up to 5s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFederatedChat(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := "starttls"
		if direct {
			name = "direct-tls"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			a := f.newNode(t, "a.example", nil, nil)
			b := f.newNode(t, "b.example", nil, nil)
			a.route(t, b, direct)
			b.route(t, a, direct)

			alice := a.connect(t, "alice", "laptop")
			bob := b.connect(t, "bob", "phone")

			alice.Send(`<message to='bob@b.example' type='chat' id='m1'><body>hello from a</body></message>`)
			m, err := bob.Expect(message(alice))
			if err != nil {
				t.Fatal(err)
			}
			if m.Attr("from") != "alice@a.example/laptop" || body(m) != "hello from a" {
				t.Fatalf("bob got %s", m)
			}

			bob.Send(`<message to='alice@a.example/laptop' type='chat' id='m2'><body>hello from b</body></message>`)
			m, err = alice.Expect(message(bob))
			if err != nil {
				t.Fatal(err)
			}
			if m.Attr("from") != "bob@b.example/phone" || body(m) != "hello from b" {
				t.Fatalf("alice got %s", m)
			}

			// Bidirectional streams (XEP-0288): the reply used a's connection.
			la, lb := a.s2s.Links(), b.s2s.Links()
			if len(la) != 1 || len(lb) != 1 {
				t.Fatalf("want one link each side, got a=%+v b=%+v", la, lb)
			}
			if !la[0].Bidi || la[0].Direction != "out" || !la[0].CertValid || la[0].DirectTLS != direct {
				t.Fatalf("a's link: %+v", la[0])
			}
			if len(lb[0].Domains) != 1 || lb[0].Domains[0].Method != s2s.AuthPKIX || lb[0].Remote != "a.example" {
				t.Fatalf("b's link: %+v", lb[0])
			}

			// An error from the remote server comes back over federation.
			alice.Send(`<iq type='get' to='nobody@b.example/x' id='q1'><query xmlns='jabber:iq:version'/></iq>`)
			e, err := alice.Expect(errorReply("q1"))
			if err != nil {
				t.Fatal(err)
			}
			if errorCondition(e) != "service-unavailable" || e.Attr("from") != "nobody@b.example/x" {
				t.Fatalf("error: %s", e)
			}

			// Server-to-server ping reaches the remote server itself.
			r, err := alice.IQ("get", "b.example", "p1", `<ping xmlns='urn:xmpp:ping'/>`)
			if err != nil || r.Attr("type") != "result" {
				t.Fatalf("ping: %v %v", r, err)
			}
		})
	}
}

func TestDialbackFallback(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	// b's certificate comes from a CA that a does not trust (b's users do):
	// a can only verify b by dialback.
	b := f.newNode(t, "b.example", untrustedCA(t), nil)
	a.route(t, b, false)
	b.route(t, a, false)

	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")

	// b → a: a cannot trust b's certificate, so it asks b's authoritative
	// server (dialback) before accepting.
	bob.Send(`<message to='alice@a.example' type='chat' id='m1'><body>via dialback</body></message>`)
	m, err := alice.Expect(message(bob))
	if err != nil {
		t.Fatal(err)
	}
	if body(m) != "via dialback" {
		t.Fatalf("got %s", m)
	}
	var inbound *s2s.Link
	for _, l := range a.s2s.Links() {
		if l.Direction == "in" {
			inbound = &l
		}
	}
	if inbound == nil || len(inbound.Domains) != 1 || inbound.Domains[0].Method != s2s.AuthDialback || inbound.CertValid {
		t.Fatalf("a's inbound link: %+v", a.s2s.Links())
	}
	if a.s2s.Metrics.DialbackVerified.Value() != 1 {
		t.Fatalf("dialback verifications: %d", a.s2s.Metrics.DialbackVerified.Value())
	}

	// a → b, over b's bidirectional stream.
	alice.Send(`<message to='bob@b.example' type='chat' id='m2'><body>back to b</body></message>`)
	m, err = bob.Expect(message(alice))
	if err != nil {
		t.Fatal(err)
	}
	if body(m) != "back to b" {
		t.Fatalf("got %s", m)
	}
}

func untrustedCA(t *testing.T) *certs.DevCA {
	t.Helper()
	ca, err := certs.NewDevCA()
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestRequireValidCerts(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, func(rt *config.Runtime) {
		rt.Federation.RequireValidCerts = []string{"b.example"}
	})
	b := f.newNode(t, "b.example", untrustedCA(t), nil)
	a.route(t, b, false)
	b.route(t, a, false)
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")

	alice.Send(`<message to='bob@b.example' type='chat' id='m1'><body>x</body></message>`)
	e, err := alice.Expect(errorReply("m1"))
	if err != nil {
		t.Fatal(err)
	}
	if errorCondition(e) != "remote-server-not-found" {
		t.Fatalf("got %s", e)
	}
	if a.s2s.Metrics.TLSFailures.Certificate.Value() == 0 {
		t.Fatal("certificate rejection not counted")
	}

	bob.Send(`<message to='alice@a.example' type='chat' id='m2'><body>x</body></message>`)
	e, err = bob.Expect(errorReply("m2"))
	if err != nil {
		t.Fatal(err)
	}
	if errorCondition(e) != "remote-server-not-found" {
		t.Fatalf("got %s", e)
	}
}

func TestPolicy(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", nil, nil)
	a.route(t, b, false)
	b.route(t, a, false)
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")

	alice.Send(`<message to='bob@b.example' type='chat' id='m1'><body>first</body></message>`)
	if _, err := bob.Expect(message(alice)); err != nil {
		t.Fatal(err)
	}

	// Blocking b closes the existing link at once and refuses new traffic.
	a.update(t, func(rt *config.Runtime) { rt.Federation.DenyDomains = []string{"b.example"} })
	waitFor(t, "link closed", func() bool { return len(a.s2s.Links()) == 0 })
	alice.Send(`<message to='bob@b.example' type='chat' id='m2'><body>x</body></message>`)
	e, err := alice.Expect(errorReply("m2"))
	if err != nil {
		t.Fatal(err)
	}
	if errorCondition(e) != "policy-violation" {
		t.Fatalf("got %s", e)
	}
	// b cannot reach a either: a refuses b's stream.
	bob.Send(`<message to='alice@a.example' type='chat' id='m3'><body>x</body></message>`)
	if e, err = bob.Expect(errorReply("m3")); err != nil {
		t.Fatal(err)
	}

	// An allow list that does not include b, and then federation turned off.
	a.update(t, func(rt *config.Runtime) {
		rt.Federation.DenyDomains = nil
		rt.Federation.AllowDomains = []string{"c.example"}
	})
	alice.Send(`<message to='bob@b.example' type='chat' id='m4'><body>x</body></message>`)
	if e, err = alice.Expect(errorReply("m4")); err != nil || errorCondition(e) != "policy-violation" {
		t.Fatalf("allow list: %v %v", e, err)
	}
	a.update(t, func(rt *config.Runtime) {
		rt.Federation.AllowDomains = nil
		rt.Federation.Enabled = false
	})
	alice.Send(`<message to='bob@b.example' type='chat' id='m5'><body>x</body></message>`)
	if e, err = alice.Expect(errorReply("m5")); err != nil || errorCondition(e) != "service-unavailable" {
		t.Fatalf("disabled: %v %v", e, err)
	}

	// Turning it back on works immediately.
	a.update(t, func(rt *config.Runtime) { rt.Federation.Enabled = true })
	alice.Send(`<message to='bob@b.example' type='chat' id='m6'><body>again</body></message>`)
	if m, err := bob.Expect(message(alice)); err != nil || body(m) != "again" {
		t.Fatalf("re-enabled: %v %v", m, err)
	}
}

func TestUnreachable(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	l := listen(t)
	addr := l.Addr().String()
	l.Close() // nothing listens here
	a.update(t, func(rt *config.Runtime) { rt.Federation.StaticRoutes = map[string]string{"gone.example": addr} })
	alice := a.connect(t, "alice", "laptop")

	for _, id := range []string{"m1", "m2"} { // the second is refused from the failure cache
		alice.Send(`<message to='x@gone.example' type='chat' id='` + id + `'><body>x</body></message>`)
		e, err := alice.Expect(errorReply(id))
		if err != nil {
			t.Fatal(err)
		}
		if errorCondition(e) != "remote-server-not-found" || e.Attr("from") != "x@gone.example" {
			t.Fatalf("got %s", e)
		}
	}
	if a.s2s.Metrics.ConnectFailures.Value() != 1 {
		t.Fatalf("connect failures: %d", a.s2s.Metrics.ConnectFailures.Value())
	}
}

func TestTLS12Refused(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	cfg := &tls.Config{MaxVersion: tls.VersionTLS12, RootCAs: f.ca.Pool(), ServerName: "a.example", NextProtos: []string{"xmpp-server"}}
	if c, err := tls.Dial("tcp", a.directAddr, cfg); err == nil {
		c.Close()
		t.Fatal("Direct TLS accepted TLS 1.2")
	}

	// STARTTLS on the plain port.
	r := dialRaw(t, a.s2sAddr)
	r.open(t, "b.example", "a.example")
	r.send(t, `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
	if e := r.next(t); e.Local != "proceed" {
		t.Fatalf("got %s", e)
	}
	tc := tls.Client(r.c, cfg)
	if err := tc.Handshake(); err == nil {
		t.Fatal("STARTTLS accepted TLS 1.2")
	}
	waitFor(t, "failure counted", func() bool { return a.s2s.Metrics.TLSFailures.Version.Value() == 2 })
}

// rawPeer speaks the server-to-server protocol by hand, for misbehaviour tests.
type rawPeer struct {
	c   net.Conn
	dec *xmlstream.Decoder
	id  string
}

func dialRaw(t *testing.T, addr string) *rawPeer {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return &rawPeer{c: c, dec: xmlstream.NewDecoder(c, xmlstream.ModeStream, xmlstream.DefaultLimits)}
}

func (r *rawPeer) send(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(r.c, s); err != nil {
		t.Fatal(err)
	}
}

// open sends a header and reads the peer's header and features.
func (r *rawPeer) open(t *testing.T, from, to string) *xmlstream.Element {
	t.Helper()
	r.send(t, `<?xml version='1.0'?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:db='jabber:server:dialback' from='`+from+`' to='`+to+`' version='1.0'>`)
	tok, err := r.dec.Next()
	if err != nil || tok.Kind != xmlstream.KindStreamOpen {
		t.Fatalf("header: %v", err)
	}
	r.id = tok.AttrString("id")
	return r.next(t)
}

func (r *rawPeer) next(t *testing.T) *xmlstream.Element {
	t.Helper()
	tok, err := r.dec.Next()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if tok.Kind == xmlstream.KindStreamClose {
		t.Fatal("stream closed")
	}
	e, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSServer, []xmlstream.Binding{
		{Prefix: "stream", URI: xmlstream.NSStream}, {Prefix: "db", URI: "jabber:server:dialback"}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// secure runs STARTTLS presenting cert (may be nil) and reopens the stream.
func (r *rawPeer) secure(t *testing.T, from, to string, ca *certs.DevCA, cert *tls.Certificate) *xmlstream.Element {
	t.Helper()
	r.open(t, from, to)
	r.send(t, `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
	if e := r.next(t); e.Local != "proceed" {
		t.Fatalf("got %s", e)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.Pool(), ServerName: to}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tc := tls.Client(r.c, cfg)
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	r.c = tc
	r.c.SetDeadline(time.Now().Add(10 * time.Second))
	r.dec = xmlstream.NewDecoder(tc, xmlstream.ModeStream, xmlstream.DefaultLimits)
	return r.open(t, from, to)
}

func streamErrorOf(t *testing.T, r *rawPeer) string {
	t.Helper()
	e := r.next(t)
	if e.Local != "error" || e.Space != xmlstream.NSStream {
		t.Fatalf("want a stream error, got %s", e)
	}
	return e.Elements()[0].Local
}

func TestInboundChecks(t *testing.T) {
	f := newFixture(t)
	b := f.newNode(t, "b.example", nil, nil)
	src, err := f.ca.WriteFiles(f.dir, "peer", "a.example")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(src.CertFile, src.KeyFile)
	if err != nil {
		t.Fatal(err)
	}

	authed := func(t *testing.T) *rawPeer {
		r := dialRaw(t, b.s2sAddr)
		feats := r.secure(t, "a.example", "b.example", f.ca, &cert)
		if !strings.Contains(feats.String(), "EXTERNAL") {
			t.Fatalf("EXTERNAL not offered to a valid certificate: %s", feats)
		}
		r.send(t, `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>`+base64.StdEncoding.EncodeToString([]byte("a.example"))+`</auth>`)
		if e := r.next(t); e.Local != "success" {
			t.Fatalf("got %s", e)
		}
		r.dec.Restart()
		r.open(t, "a.example", "b.example")
		return r
	}

	t.Run("plaintext stanza refused", func(t *testing.T) {
		r := dialRaw(t, b.s2sAddr)
		r.open(t, "a.example", "b.example")
		r.send(t, `<message from='x@a.example' to='bob@b.example'/>`)
		if c := streamErrorOf(t, r); c != "policy-violation" {
			t.Fatal(c)
		}
	})
	t.Run("unknown host", func(t *testing.T) {
		r := dialRaw(t, b.s2sAddr)
		r.send(t, `<?xml version='1.0'?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' from='a.example' to='z.example' version='1.0'>`)
		if tok, err := r.dec.Next(); err != nil || tok.Kind != xmlstream.KindStreamOpen {
			t.Fatal(err)
		}
		if c := streamErrorOf(t, r); c != "host-unknown" {
			t.Fatal(c)
		}
	})
	t.Run("no EXTERNAL without a matching certificate", func(t *testing.T) {
		r := dialRaw(t, b.s2sAddr)
		feats := r.secure(t, "c.example", "b.example", f.ca, &cert) // cert names a.example
		if strings.Contains(feats.String(), "EXTERNAL") {
			t.Fatalf("EXTERNAL offered: %s", feats)
		}
		r.send(t, `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>=</auth>`)
		if e := r.next(t); e.Local != "failure" {
			t.Fatalf("got %s", e)
		}
	})
	t.Run("unauthenticated stanza", func(t *testing.T) {
		r := dialRaw(t, b.s2sAddr)
		r.secure(t, "a.example", "b.example", f.ca, &cert)
		r.send(t, `<message from='x@a.example' to='bob@b.example'/>`)
		if c := streamErrorOf(t, r); c != "invalid-from" {
			t.Fatal(c)
		}
	})
	t.Run("forged from", func(t *testing.T) {
		r := authed(t)
		r.send(t, `<message from='mallory@c.example' to='bob@b.example'><body>x</body></message>`)
		if c := streamErrorOf(t, r); c != "invalid-from" {
			t.Fatal(c)
		}
	})
	t.Run("relaying refused", func(t *testing.T) {
		r := authed(t)
		r.send(t, `<message from='x@a.example' to='someone@c.example'><body>x</body></message>`)
		if c := streamErrorOf(t, r); c != "host-unknown" {
			t.Fatal(c)
		}
	})
	t.Run("missing addresses", func(t *testing.T) {
		r := authed(t)
		r.send(t, `<message to='bob@b.example'><body>x</body></message>`)
		if c := streamErrorOf(t, r); c != "improper-addressing" {
			t.Fatal(c)
		}
	})
	t.Run("authenticated stanza is delivered", func(t *testing.T) {
		bob := b.connect(t, "bob", "phone")
		r := authed(t)
		r.send(t, `<message from='x@a.example/r' to='bob@b.example' type='chat'><body>raw</body></message>`)
		m, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" })
		if err != nil || body(m) != "raw" || m.Attr("from") != "x@a.example/r" {
			t.Fatalf("%v %v", m, err)
		}
	})
	t.Run("dialback verify with a wrong key", func(t *testing.T) {
		r := dialRaw(t, b.s2sAddr)
		r.secure(t, "a.example", "b.example", f.ca, nil)
		r.send(t, `<db:verify from='a.example' to='b.example' id='abc'>0123</db:verify>`)
		e := r.next(t)
		if e.Local != "verify" || e.Attr("type") != "invalid" || e.Attr("id") != "abc" {
			t.Fatalf("got %s", e)
		}
	})
	t.Run("dialback for a domain we do not serve", func(t *testing.T) {
		r := dialRaw(t, b.s2sAddr)
		r.secure(t, "a.example", "b.example", f.ca, nil)
		r.send(t, `<db:result from='a.example' to='z.example'>0123</db:result>`)
		e := r.next(t)
		if e.Local != "result" || e.Attr("type") != "error" {
			t.Fatalf("got %s", e)
		}
	})
}

// The admin view reads every link while streams negotiate and carry traffic.
func TestLinksWhileNegotiating(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", untrustedCA(t), nil) // dialback: verification goroutines too
	a.route(t, b, false)
	b.route(t, a, false)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				a.s2s.Links()
				b.s2s.Links()
			}
		}
	}()
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")
	for i := range 5 {
		bob.Send(`<message to='alice@a.example' type='chat'><body>x</body></message>`)
		if _, err := alice.Expect(message(bob)); err != nil {
			t.Fatal(i, err)
		}
		alice.Send(`<message to='bob@b.example' type='chat'><body>y</body></message>`)
		if _, err := bob.Expect(message(alice)); err != nil {
			t.Fatal(i, err)
		}
		if i == 2 { // drop every link and let them be rebuilt
			for _, l := range a.s2s.Links() {
				a.s2s.Disconnect(l.ID)
			}
			waitFor(t, "links closed", func() bool { return len(a.s2s.Links()) == 0 && len(b.s2s.Links()) == 0 })
		}
	}
	close(stop)
	<-done
}

func TestShutdownClosesLinks(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", nil, nil)
	a.route(t, b, false)
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")
	alice.Send(`<message to='bob@b.example' type='chat' id='m1'><body>x</body></message>`)
	if _, err := bob.Expect(message(alice)); err != nil {
		t.Fatal(err)
	}
	b.s2s.Shutdown(2 * time.Second)
	waitFor(t, "a sees the link close", func() bool { return len(a.s2s.Links()) == 0 })
	if a.s2s.Metrics.LinksOut.Value() != 0 {
		t.Fatalf("links out gauge: %d", a.s2s.Metrics.LinksOut.Value())
	}
}

// TestFederatedSubscription: an RFC 6121 subscription across servers, then
// presence flowing to the subscriber, including the probe at a new login.
func TestFederatedSubscription(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", nil, nil)
	a.route(t, b, false)
	b.route(t, a, false)
	pres := func(from, typ string) func(*xmlstream.Element) bool {
		return func(e *xmlstream.Element) bool {
			return e.Local == "presence" && e.Attr("from") == from && e.Attr("type") == typ
		}
	}

	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")
	for _, c := range []*xmpptest.Client{alice, bob} {
		c.Send(`<presence/>`)
		if _, err := c.Expect(pres(c.JID, "")); err != nil {
			t.Fatal(err)
		}
	}

	alice.Send(`<presence to='bob@b.example' type='subscribe'/>`)
	if _, err := bob.Expect(pres("alice@a.example", "subscribe")); err != nil {
		t.Fatalf("request: %v", err)
	}
	bob.Send(`<presence to='alice@a.example' type='subscribed'/>`)
	if _, err := alice.Expect(pres("bob@b.example", "subscribed")); err != nil {
		t.Fatalf("approval: %v", err)
	}
	if _, err := alice.Expect(pres("bob@b.example/phone", "")); err != nil {
		t.Fatalf("presence after approval: %v", err)
	}

	// A second alice resource probes across the link.
	a2 := a.connect(t, "alice", "tablet")
	a2.Send(`<presence/>`)
	if _, err := a2.Expect(pres("bob@b.example/phone", "")); err != nil {
		t.Fatalf("probe: %v", err)
	}

	bob.Close()
	if _, err := alice.Expect(pres("bob@b.example/phone", "unavailable")); err != nil {
		t.Fatalf("unavailable on disconnect: %v", err)
	}
}

// TestFederatedPEP: a PEP notification crosses federation, after the
// publisher's server has asked the remote client for its caps over s2s.
func TestFederatedPEP(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", nil, nil)
	a.route(t, b, false)
	b.route(t, a, false)
	pres := func(from, typ string) func(*xmlstream.Element) bool {
		return func(e *xmlstream.Element) bool {
			return e.Local == "presence" && e.Attr("from") == from && e.Attr("type") == typ
		}
	}
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")
	bob.Features = []string{"http://jabber.org/protocol/nick+notify"}
	alice.Send(`<presence/>`)
	bob.Send(`<presence>` + bob.Caps() + `</presence>`)
	// Mutual subscription.
	for _, step := range []struct {
		from, to  *xmpptest.Client
		bare, typ string
	}{
		{alice, bob, "bob@b.example", "subscribe"}, {bob, alice, "alice@a.example", "subscribed"},
		{bob, alice, "alice@a.example", "subscribe"}, {alice, bob, "bob@b.example", "subscribed"},
	} {
		step.from.Send(`<presence to='` + step.bare + `' type='` + step.typ + `'/>`)
		if _, err := step.to.Expect(pres(strings.Split(step.from.JID, "/")[0], step.typ)); err != nil {
			t.Fatalf("%s: %v", step.typ, err)
		}
	}
	// Bob's presence (with caps) now reaches alice's server.
	bob.Send(`<presence>` + bob.Caps() + `</presence>`)
	if _, err := alice.Expect(pres("bob@b.example/phone", "")); err != nil {
		t.Fatal(err)
	}
	r, err := alice.IQ("set", "", "p", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='http://jabber.org/protocol/nick'><item id='current'><nick xmlns='http://jabber.org/protocol/nick'>Al</nick></item></publish></pubsub>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("publish: %v %v", r, err)
	}
	m, err := bob.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Attr("from") == "alice@a.example" && e.Child("http://jabber.org/protocol/pubsub#event", "event") != nil
	})
	if err != nil || !strings.Contains(m.String(), ">Al<") {
		t.Fatalf("event: %v %v", m, err)
	}
	if bob.DiscoQueries == 0 {
		t.Fatal("alice's server never asked for bob's caps")
	}
}

// TestFileTransferBlockedOverFederation: with transfer off on b only,
// peer-to-peer transfer arriving over s2s is bounced by b; a call passes.
func TestFileTransferBlockedOverFederation(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", nil, nil)
	a.route(t, b, false)
	b.route(t, a, false)
	b.update(t, func(rt *config.Runtime) { rt.FileTransfer.Enabled = false })
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")
	alice.Send(`<presence/>`)
	bob.Send(`<presence/>`)

	alice.Send(`<iq type='set' to='bob@b.example/phone' id='s5'><query xmlns='http://jabber.org/protocol/bytestreams' sid='x'/></iq>`)
	r, err := alice.Expect(errorReply("s5"))
	if err != nil || errorCondition(r) != "not-allowed" || !strings.Contains(r.String(), "disabled by the administrator") {
		t.Fatalf("bytestreams: %v %v", r, err)
	}
	alice.Send(`<iq type='set' to='bob@b.example/phone' id='call'><jingle xmlns='urn:xmpp:jingle:1' action='session-initiate' sid='c'><content creator='initiator' name='v'><description xmlns='urn:xmpp:jingle:apps:rtp:1' media='audio'/></content></jingle></iq>`)
	if _, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "call" }); err != nil {
		t.Fatalf("call: %v", err)
	}
}

// TestFederatedMUC: bob on b.example joins a room on conference.a.example.
// The room's stanzas travel on their own conference.a.example link.
func TestFederatedMUC(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	b := f.newNode(t, "b.example", nil, nil)
	a.route(t, b, false)
	b.route(t, a, false)
	b.update(t, func(rt *config.Runtime) { rt.Federation.StaticRoutes["conference.a.example"] = a.s2sAddr })
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")
	const room = "lobby@conference.a.example"
	inRoom := func(nick string) func(*xmlstream.Element) bool {
		return func(e *xmlstream.Element) bool { return e.Local == "presence" && e.Attr("from") == room+"/"+nick }
	}
	subject := func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Child("jabber:client", "subject") != nil
	}

	alice.Send(`<presence to='` + room + `/Alice'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	if _, err := alice.Expect(subject); err != nil {
		t.Fatal(err)
	}
	// Remote users may join but not create rooms (room_creation = local).
	bob.Send(`<presence to='other@conference.a.example/Bob'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	if p, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "presence" && e.Attr("type") == "error" }); err != nil || errorCondition(p) != "not-allowed" {
		t.Fatalf("remote creation: %v %v", p, err)
	}
	bob.Send(`<presence to='` + room + `/Bob'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	if _, err := bob.Expect(inRoom("Bob")); err != nil {
		t.Fatalf("bob's self-presence: %v", err)
	}
	if _, err := bob.Expect(subject); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Expect(inRoom("Bob")); err != nil {
		t.Fatal(err)
	}
	bob.Send(`<message to='` + room + `' type='groupchat' id='g'><body>hi from b</body></message>`)
	for _, c := range []*xmpptest.Client{alice, bob} {
		if m, err := c.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "g" }); err != nil || m.Attr("from") != room+"/Bob" {
			t.Fatalf("%s groupchat: %v %v", c.JID, m, err)
		}
	}
	// Bob's server tells the room when he goes offline.
	bob.Close()
	if p, err := alice.Expect(inRoom("Bob")); err != nil || p.Attr("type") != "unavailable" {
		t.Fatalf("bob offline: %v %v", p, err)
	}
}

func TestStreamManagementOutbound(t *testing.T) {
	f := newFixture(t)
	a := f.newNode(t, "a.example", nil, nil)
	// a cannot verify b's certificate: its link is dialback, one-way, with acks.
	b := f.newNode(t, "b.example", untrustedCA(t), nil)
	a.route(t, b, false)
	b.route(t, a, false)
	alice := a.connect(t, "alice", "laptop")
	bob := b.connect(t, "bob", "phone")

	for i := 0; i < 3; i++ {
		alice.Send(`<message to='bob@b.example' type='chat'><body>acked</body></message>`)
		if _, err := bob.Expect(message(alice)); err != nil {
			t.Fatal(err)
		}
	}
	var out s2s.Link
	waitFor(t, "all acked", func() bool {
		for _, l := range a.s2s.Links() {
			if l.Direction == "out" {
				out = l
				return l.SM && l.Unacked == 0 && l.StanzasOut == 3
			}
		}
		return false
	})
	if out.Bidi {
		t.Fatalf("link: %+v", out)
	}
}

func TestStreamManagementInbound(t *testing.T) {
	f := newFixture(t)
	b := f.newNode(t, "b.example", nil, nil)
	src, err := f.ca.WriteFiles(f.dir, "peer", "a.example")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(src.CertFile, src.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	r := dialRaw(t, b.s2sAddr)
	r.secure(t, "a.example", "b.example", f.ca, &cert)
	r.send(t, `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>`+base64.StdEncoding.EncodeToString([]byte("a.example"))+`</auth>`)
	if e := r.next(t); e.Local != "success" {
		t.Fatalf("got %s", e)
	}
	r.dec.Restart()
	feats := r.open(t, "a.example", "b.example")
	if !strings.Contains(feats.String(), "urn:xmpp:sm:3") {
		t.Fatalf("sm not offered: %s", feats)
	}
	r.send(t, `<r xmlns='urn:xmpp:sm:3'/>`) // before enable: refused
	if c := streamErrorOf(t, r); c != "unsupported-stanza-type" {
		t.Fatal(c)
	}

	r = dialRaw(t, b.s2sAddr)
	r.secure(t, "a.example", "b.example", f.ca, &cert)
	r.send(t, `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='EXTERNAL'>`+base64.StdEncoding.EncodeToString([]byte("a.example"))+`</auth>`)
	r.next(t)
	r.dec.Restart()
	r.open(t, "a.example", "b.example")
	r.send(t, `<enable xmlns='urn:xmpp:sm:3'/>`)
	if e := r.next(t); e.Local != "enabled" || e.Attr("resume") != "" || e.Attr("id") != "" {
		t.Fatalf("got %s", e)
	}
	r.send(t, `<message from='x@a.example' to='nobody@b.example' type='chat'><body>1</body></message>`)
	r.send(t, `<presence from='x@a.example' to='bob@b.example' type='probe'/>`)
	r.send(t, `<r xmlns='urn:xmpp:sm:3'/>`)
	for {
		e := r.next(t)
		if e.Space == "urn:xmpp:sm:3" {
			if e.Local != "a" || e.Attr("h") != "2" {
				t.Fatalf("got %s", e)
			}
			return
		}
	}
}
