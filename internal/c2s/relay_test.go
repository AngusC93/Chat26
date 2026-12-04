package c2s_test

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/limits"
	"xmppd/internal/relay"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

type auditLog struct {
	mu      sync.Mutex
	entries []string
}

func (a *auditLog) record(actor, action, target string, details map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, actor+" "+action+" "+target+" "+details["destination"].(string))
}

func (a *auditLog) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.entries...)
}

// TestRelay relays a web client session through /xmpp-relay to a server's
// client port: here the same in-process server's STARTTLS and Direct TLS
// listeners, so the whole path (ticket, dial, TLS, SASL with stream
// restart, binding, chat, kicks and bans) runs against a real server.
func TestRelay(t *testing.T) {
	e := newEnv(t)
	audit := &auditLog{}
	e.srv.Relay = &relay.Service{Config: e.srv.Config, Audit: audit.record, Log: e.srv.Log}
	hs := httptest.NewServer(e.srv.HTTPHandler())
	t.Cleanup(hs.Close)
	relayURL := "ws" + strings.TrimPrefix(hs.URL, "http") + relay.Path

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, e.ca.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	_, stPort, _ := net.SplitHostPort(e.starttls)
	_, dtPort, _ := net.SplitHostPort(e.direct)
	starttlsPort, _ := strconv.Atoi(stPort)
	directPort, _ := strconv.Atoi(dtPort)

	alice := e.connect(t, e.opts("alice", "alice-pw", "home"))
	online(t, alice)

	ticket := func(t *testing.T, attrs string) (string, string) {
		t.Helper()
		r, err := alice.IQ("set", "example.com", "t"+strconv.Itoa(int(time.Now().UnixNano()%1e6)), "<ticket xmlns='urn:xmppd:relay:0' domain='example.com' "+attrs+"/>")
		if err != nil {
			t.Fatal(err)
		}
		if r.Attr("type") == "error" {
			return "", r.Child(xmlstream.NSClient, "error").Elements()[0].Local
		}
		tk := r.Child(relay.NS, "ticket")
		if tk == nil || tk.Attr("id") == "" || tk.Attr("expires") != "60" {
			t.Fatalf("ticket reply %s", r)
		}
		return tk.Attr("id"), ""
	}
	discoHasRelay := func() bool {
		r, err := alice.IQ("get", "example.com", "d", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(r.String(), "var='"+relay.NS+"'")
	}
	outer := t
	viaRelay := func(t *testing.T, ticket, user, pw, res string) (*xmpptest.Client, error) {
		t.Helper()
		c, err := xmpptest.Connect(xmpptest.Options{WSURL: relayURL, RelayTicket: ticket, Domain: "example.com", User: user, Password: pw, Resource: res})
		if err == nil {
			outer.Cleanup(c.Close) // the connections outlive their subtests
		}
		return c, err
	}

	// Off by default: no feature, no tickets, no endpoint.
	if discoHasRelay() {
		t.Fatal("relay advertised while off")
	}
	if _, cond := ticket(t, "host='127.0.0.1' port='"+stPort+"'"); cond != "service-unavailable" {
		t.Fatalf("ticket while off: %q", cond)
	}

	setConfig(t, e, func(r *config.Runtime) {
		r.ChatClient.Relay = config.RelayConfig{Enabled: true, Allowed: []string{"127.0.0.1/32"},
			Ports: []int{starttlsPort, directPort}, CAFile: caFile, MaxPerUser: 2}
	})
	if !discoHasRelay() {
		t.Fatal("relay not advertised")
	}

	t.Run("refused-destinations", func(t *testing.T) {
		for attrs, want := range map[string]string{
			"host='127.0.0.2' port='" + stPort + "'": "not-allowed", // address not listed
			"host='127.0.0.1' port='5999'":           "not-allowed", // port not listed
			"host='localhost' port='" + stPort + "'": "not-allowed", // name not listed
			"host='127.0.0.1' port='99999'":          "bad-request", // not a port
			"host='bad host' port='" + stPort + "'":  "bad-request", // not a host
			"port='" + stPort + "'":                  "bad-request", // a port needs a host
		} {
			if _, cond := ticket(t, attrs); cond != want {
				t.Errorf("%s: got %q, want %q", attrs, cond, want)
			}
		}
	})

	t.Run("only-local-users", func(t *testing.T) {
		// A request arriving over federation, from another domain's user,
		// is refused: tickets are for this server's own accounts.
		remote := &captureRemote{ch: make(chan *stanza.Stanza, 1)}
		e.srv.Router.Remote = remote
		defer func() { e.srv.Router.Remote = nil }()
		iq := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "set", "id", "m1", "from", "mallory@evil.example/x", "to", "example.com").
			Add(xmlstream.NewElement(relay.NS, "ticket", "domain", "example.com", "host", "127.0.0.1", "port", stPort))
		e.srv.Router.Route(stanza.FromElement(iq))
		select {
		case r := <-remote.ch:
			if r.Type != "error" || !strings.Contains(r.String(), "<forbidden") {
				t.Fatalf("reply %s", r)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no reply")
		}
	})

	var bob *xmpptest.Client
	t.Run("starttls-sign-in-and-chat", func(t *testing.T) {
		tk, cond := ticket(t, "host='127.0.0.1' port='"+stPort+"'")
		if cond != "" {
			t.Fatal(cond)
		}
		var err error
		bob, err = viaRelay(t, tk, "bob", "bob-pw", "relayed")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(bob.JID, "bob@example.com/relayed") {
			t.Fatalf("bound as %s", bob.JID)
		}
		online(t, bob)
		alice.Send("<message to='" + bob.JID + "' type='chat'><body>over the relay?</body></message>")
		if m, err := bob.Expect(isMessage); err != nil || !strings.Contains(m.String(), "over the relay?") {
			t.Fatalf("bob got %v %v", m, err)
		}
		bob.Send("<message to='alice@example.com/home' type='chat'><body>yes &amp; back</body></message>")
		if m, err := alice.Expect(isMessage); err != nil || m.Child(xmlstream.NSClient, "body").Text() != "yes & back" {
			t.Fatalf("alice got %v %v", m, err)
		}

		// Single use.
		if _, err := viaRelay(t, tk, "bob", "bob-pw", "again"); !isRelayError(err, "unknown or expired ticket") {
			t.Fatalf("ticket reused: %v", err)
		}
	})

	t.Run("listed-and-audited", func(t *testing.T) {
		var found string
		for _, s := range e.srv.Sessions() {
			if s.Transport == "relay" {
				found = s.JID
				if !strings.HasPrefix(s.JID, "alice@example.com/relay-") || s.Relay != "example.com via 127.0.0.1:"+stPort || s.IP != "127.0.0.1" {
					t.Fatalf("relay session %+v", s)
				}
			}
		}
		if found == "" {
			t.Fatal("relay session not listed")
		}
		if got := audit.all(); len(got) != 1 || got[0] != "alice@example.com relay.connect example.com example.com via 127.0.0.1:"+stPort {
			t.Fatalf("audit %q", got)
		}
		// An administrator ends it; bob's relayed stream gets the reason.
		if !e.srv.KickSession(found, "test") {
			t.Fatal("KickSession(relay) = false")
		}
		if _, err := bob.Expect(func(*xmlstream.Element) bool { return false }); !isStreamError(err, "policy-violation") {
			t.Fatalf("after kick: %v", err)
		}
		if e.srv.KickSession(found, "again") {
			t.Fatal("kicked twice")
		}
	})

	t.Run("direct-tls", func(t *testing.T) {
		tk, cond := ticket(t, "host='127.0.0.1' port='"+dtPort+"' tls='direct'")
		if cond != "" {
			t.Fatal(cond)
		}
		c, err := viaRelay(t, tk, "bob", "bob-pw", "direct")
		if err != nil {
			t.Fatal(err)
		}
		online(t, c)
	})

	var pending string
	t.Run("limit", func(t *testing.T) {
		// direct-tls holds one of alice's two; one more ticket is allowed.
		var cond string
		if pending, cond = ticket(t, "host='127.0.0.1' port='"+stPort+"'"); cond != "" {
			t.Fatal(cond)
		}
		if _, cond := ticket(t, "host='127.0.0.1' port='"+stPort+"'"); cond != "resource-constraint" {
			t.Fatalf("over the limit: %q", cond)
		}
	})

	t.Run("ban-closes", func(t *testing.T) {
		if _, err := e.srv.AddBan(context.Background(), limits.Ban{Kind: limits.BanAccount, Target: "alice@example.com"}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for relayCount(e) > 0 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if n := relayCount(e); n != 0 {
			t.Fatalf("%d relayed connections left after the ban", n)
		}
		// The ticket issued before the ban was withdrawn with it (a ticket
		// still held would be refused as "suspended" instead).
		if _, err := viaRelay(t, pending, "bob", "bob-pw", "late"); !isRelayError(err, "unknown or expired ticket") {
			t.Fatalf("ticket from before the ban: %v", err)
		}
	})
}

type captureRemote struct{ ch chan *stanza.Stanza }

func (c *captureRemote) Send(s *stanza.Stanza) string { c.ch <- s; return "" }

func relayCount(e *env) int {
	n := 0
	for _, s := range e.srv.Sessions() {
		if s.Transport == "relay" {
			n++
		}
	}
	return n
}

func isRelayError(err error, text string) bool {
	var re *xmpptest.RelayError
	return errors.As(err, &re) && strings.Contains(re.Text, text)
}

func isStreamError(err error, cond string) bool {
	var se *xmpptest.StreamError
	return errors.As(err, &se) && se.Condition == cond
}
