package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/s2s"
	"xmppd/internal/xmlstream"
)

func service(t *testing.T, rc config.RelayConfig) *Service {
	t.Helper()
	rt := config.Defaults("example.com")
	rc.Enabled = true
	rt.ChatClient.Relay = rc
	h, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Config: h, Local: func(netip.Addr) bool { return false }}
}

func TestTickets(t *testing.T) {
	s := service(t, config.RelayConfig{Allowed: []string{"xmpp.example.org"}, MaxPerUser: 2})
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	d := Dest{Domain: "Example.ORG", Host: "XMPP.example.org."}

	a, err := s.Issue("alice@example.com", d)
	if err != nil {
		t.Fatal(err)
	}
	tk, ok := s.redeem(a)
	if !ok || tk.user != "alice@example.com" || tk.dest != (Dest{Domain: "example.org", Host: "xmpp.example.org", Port: 5222}) {
		t.Fatalf("redeemed %+v %v", tk, ok)
	}
	if _, ok := s.redeem(a); ok {
		t.Fatal("ticket redeemed twice")
	}
	if _, ok := s.redeem(""); ok {
		t.Fatal("empty ticket redeemed")
	}

	// Expiry.
	b, _ := s.Issue("alice@example.com", d)
	now = now.Add(TicketTTL)
	if _, ok := s.redeem(b); ok {
		t.Fatal("expired ticket redeemed")
	}

	// The limit counts outstanding tickets; expired ones are swept.
	s.Issue("alice@example.com", d)
	s.Issue("alice@example.com", d)
	if _, err := s.Issue("alice@example.com", d); !errors.Is(err, ErrLimit) {
		t.Fatalf("third ticket: %v", err)
	}
	if _, err := s.Issue("bob@example.com", d); err != nil {
		t.Fatalf("another user: %v", err)
	}
	// Closing a user withdraws their tickets.
	s.CloseUser("ALICE@example.com", "test")
	if _, err := s.Issue("alice@example.com", d); err != nil {
		t.Fatalf("after CloseUser: %v", err)
	}

	// Switched off.
	rt := *s.Config.Load().Runtime
	rt.ChatClient.Relay.Enabled = false
	s.Config.Apply(2, &rt)
	if _, err := s.Issue("alice@example.com", d); !errors.Is(err, ErrDisabled) {
		t.Fatalf("while off: %v", err)
	}
}

func TestCheckDest(t *testing.T) {
	cfg := config.RelayConfig{Allowed: []string{"xmpp.example.org", "*.example.net", "192.0.2.7", "10.0.0.0/8"}, Ports: []int{5222, 5223}}
	for _, c := range []struct {
		d    Dest
		want error
		port int
	}{
		{Dest{Domain: "example.org", Host: "xmpp.example.org"}, nil, 5222},
		{Dest{Domain: "example.org", Host: "xmpp.example.org", DirectTLS: true}, nil, 5223},
		{Dest{Domain: "example.net", Host: "chat.example.net", Port: 5223}, nil, 5223},
		{Dest{Domain: "example.net", Host: "example.net"}, ErrNotAllowed, 0}, // *.example.net is subdomains only
		{Dest{Domain: "example.org", Host: "192.0.2.7"}, nil, 5222},
		{Dest{Domain: "example.org", Host: "[10.1.2.3]"}, nil, 5222},
		{Dest{Domain: "example.org", Host: "192.0.2.8"}, ErrNotAllowed, 0},
		{Dest{Domain: "example.org", Host: "127.0.0.1"}, ErrNotAllowed, 0},
		{Dest{Domain: "example.org", Host: "xmpp.example.org", Port: 5269}, ErrNotAllowed, 0},
		{Dest{Domain: "example.org", Host: "evil.example.com"}, ErrNotAllowed, 0},
		{Dest{Domain: "example.org"}, nil, 0}, // SRV: checked when dialled
		{Dest{Domain: "example.org", Port: 5222}, ErrBadDest, 0},
		{Dest{Domain: "not a domain", Host: "xmpp.example.org"}, ErrBadDest, 0},
		{Dest{Domain: "user@example.org", Host: "xmpp.example.org"}, ErrBadDest, 0},
		{Dest{Domain: "example.org", Host: "bad host"}, ErrBadDest, 0},
		{Dest{Domain: "example.org", Host: "*.example.net"}, ErrBadDest, 0},
	} {
		d := c.d
		err := checkDest(&d, cfg)
		if !errors.Is(err, c.want) || (err == nil && d.Port != c.port) {
			t.Errorf("%+v: got %v port %d, want %v port %d", c.d, err, d.Port, c.want, c.port)
		}
	}
}

func TestAllowed(t *testing.T) {
	s := service(t, config.RelayConfig{Allowed: []string{"xmpp.example.org", "127.0.0.1/32", "fd00::/8"}})
	ip := netip.MustParseAddr
	for _, c := range []struct {
		ip   string
		port int
		name string
		ok   bool
	}{
		{"192.0.2.10", 5222, "xmpp.example.org", true},        // public, by name
		{"192.0.2.10", 5222, "other.example.org", false},      // name not listed
		{"192.0.2.10", 6000, "xmpp.example.org", false},       // port not listed
		{"10.1.2.3", 5222, "xmpp.example.org", false},         // private by name
		{"100.64.1.1", 5222, "xmpp.example.org", false},       // CGNAT by name
		{"169.254.169.254", 5222, "xmpp.example.org", false},  // link-local (cloud metadata)
		{"::1", 5222, "xmpp.example.org", false},              // loopback by name
		{"127.0.0.1", 5223, "", false},                        // explicit range, but xmppd's own listener
		{"127.0.0.1", 5222, "", false},                        // the same
		{"fd12::1", 5222, "", true},                           // explicit range opens a private address
		{"::ffff:192.0.2.10", 5222, "xmpp.example.org", true}, // mapped IPv4
		{"::ffff:127.0.0.1", 5222, "xmpp.example.org", false}, // mapped loopback
		{"ff02::1", 5222, "xmpp.example.org", false},          // multicast
		{"0.0.0.0", 5222, "xmpp.example.org", false},          // unspecified
	} {
		err := s.allowed(s.Config.Load().ChatClient.Relay, ip(c.ip), c.port, c.name)
		if (err == nil) != c.ok {
			t.Errorf("%s:%d via %q: %v, want ok=%v", c.ip, c.port, c.name, err, c.ok)
		}
	}
	// The explicit range opens loopback on ports that are not ours.
	s = service(t, config.RelayConfig{Allowed: []string{"127.0.0.1/32"}, Ports: []int{5322}})
	if err := s.allowed(s.Config.Load().ChatClient.Relay, ip("127.0.0.1"), 5322); err != nil {
		t.Errorf("loopback by explicit range: %v", err)
	}
}

// fakeNet answers lookups from tables and records what is dialled.
type fakeNet struct {
	srv    map[string][]s2s.SRV
	ips    map[string][]netip.Addr
	mu     sync.Mutex
	dialed []string
}

func (f *fakeNet) LookupSRV(_ context.Context, service, proto, name string) ([]s2s.SRV, error) {
	if r, ok := f.srv["_"+service+"._"+proto+"."+name]; ok {
		return r, nil
	}
	return nil, errors.New("no such record")
}

func (f *fakeNet) LookupIP(_ context.Context, host string) ([]netip.Addr, error) {
	if r, ok := f.ips[host]; ok {
		return r, nil
	}
	return nil, errors.New("no such host")
}

func (f *fakeNet) dial(_ context.Context, _, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, addr)
	f.mu.Unlock()
	return nil, errors.New("fake network: refused")
}

func TestConnectChecksEveryAddress(t *testing.T) {
	a := netip.MustParseAddr
	f := &fakeNet{
		srv: map[string][]s2s.SRV{
			"_xmpp-client._tcp.example.org": {{Target: "xmpp.hoster.example", Port: 5222}, {Target: "alt.hoster.example", Port: 5999}},
		},
		ips: map[string][]netip.Addr{
			"xmpp.hoster.example": {a("192.0.2.20")},
			"alt.hoster.example":  {a("192.0.2.21")},
			// A name that points inside: the address is checked, not the name.
			"rebind.example.org": {a("127.0.0.1"), a("10.0.0.5"), a("192.0.2.30")},
		},
	}
	s := service(t, config.RelayConfig{Allowed: []string{"example.org", "rebind.example.org"}})
	s.Resolver, s.Dial = f, f.dial

	// SRV: the domain is listed, so its targets may be dialled, on allowed
	// ports only.
	_, _, _, err := s.connect(context.Background(), Dest{Domain: "example.org"})
	if err == nil || !slices.Equal(f.dialed, []string{"192.0.2.20:5222"}) || !strings.Contains(err.Error(), "port 5999 is not allowed") {
		t.Fatalf("SRV: dialled %v, err %v", f.dialed, err)
	}

	// Only the public address is dialled; loopback and private are refused
	// with a reason.
	f.dialed = nil
	_, _, _, err = s.connect(context.Background(), Dest{Domain: "example.org", Host: "rebind.example.org", Port: 5222})
	if !slices.Equal(f.dialed, []string{"192.0.2.30:5222"}) {
		t.Fatalf("dialled %v", f.dialed)
	}
	for _, want := range []string{"127.0.0.1:5222 is this server's own listener", "resolves to 10.0.0.5, which needs an explicit address or range"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}

func TestFraming(t *testing.T) {
	if got := string(streamHeader("exa'mple.org", "", "")); got != `<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='exa&apos;mple.org' version='1.0' xml:lang='en'>` {
		t.Errorf("header %s", got)
	}
	if got := string(streamHeader("example.org", "pat@example.org", "de")); got != `<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='example.org' from='pat@example.org' version='1.0' xml:lang='de'>` {
		t.Errorf("header with from %s", got)
	}
	// Only a bare JID of an account at the destination is passed on.
	for from, want := range map[string]string{
		"pat@Example.org":       "pat@example.org",
		"pat@example.org/web":   "",
		"example.org":           "",
		"pat@other.example":     "",
		"":                      "",
		"pat@example.org' x='y": "",
	} {
		open := `<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.org'/>`
		if from != "" {
			open = `<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.org' from='` + strings.ReplaceAll(from, "'", "&apos;") + `'/>`
		}
		tok, err := xmlstream.NewDecoder(strings.NewReader(open), xmlstream.ModeFramed, xmlstream.DefaultLimits).Next()
		if err != nil {
			t.Fatal(err)
		}
		if got := streamFrom(tok, "example.org"); got != want {
			t.Errorf("streamFrom(%q) = %q, want %q", from, got, want)
		}
	}
	if got := Dest(Dest{Domain: "example.org", Host: "::1", Port: 5223}).String(); got != "example.org via [::1]:5223 (TLS)" {
		t.Errorf("dest %s", got)
	}
}
