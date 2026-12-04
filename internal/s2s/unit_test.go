package s2s

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"xmppd/internal/config"
)

func TestDialbackKey(t *testing.T) {
	// XEP-0185 inputs; the expected value was computed independently with
	// Python's hmac module (key = hex SHA-256 of the secret, a7136eb1...).
	got := dialbackKey([]byte("s3cr3tf0rd14lb4ck"), "example.net", "example.com", "D60000229F")
	if got != "008c689ff366b50c63d69a3e2d2c0e0e1f8404b0118eb688a0102c87cb691bdc" {
		t.Fatalf("key %s", got)
	}
	if dialbackKey([]byte("x"), "a", "b", "1") == dialbackKey([]byte("x"), "a", "b", "2") {
		t.Fatal("stream id not bound")
	}
}

// --- certificate names ---

func otherNameSAN(t *testing.T, oid asn1.ObjectIdentifier, value string, tag int) []byte {
	t.Helper()
	inner, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: tag, Bytes: []byte(value)})
	if err != nil {
		t.Fatal(err)
	}
	explicit, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner})
	oidB, _ := asn1.Marshal(oid)
	on, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(oidB, explicit...)})
	dns, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("other.example")})
	seq, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(dns, on...)})
	return seq
}

func certWithSAN(t *testing.T, san []byte, dnsNames ...string) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dnsNames}
	if san != nil {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidSubjectAltName, Value: san}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMatchesDomain(t *testing.T) {
	cases := []struct {
		name   string
		cert   *x509.Certificate
		domain string
		want   bool
	}{
		{"dns-id", certWithSAN(t, nil, "chat.example"), "chat.example", true},
		{"dns-id case", certWithSAN(t, nil, "Chat.Example"), "chat.example", true},
		{"wildcard", certWithSAN(t, nil, "*.example"), "chat.example", true},
		{"wildcard is one label", certWithSAN(t, nil, "*.example"), "a.chat.example", false},
		{"other name", certWithSAN(t, nil, "chat.example"), "evil.example", false},
		{"idn", certWithSAN(t, nil, "xn--bcher-kva.example"), "bücher.example", true},
		{"xmppaddr", certWithSAN(t, otherNameSAN(t, oidXmppAddr, "im.example", asn1.TagUTF8String)), "im.example", true},
		{"xmppaddr mismatch", certWithSAN(t, otherNameSAN(t, oidXmppAddr, "im.example", asn1.TagUTF8String)), "im2.example", false},
		{"srv-id", certWithSAN(t, otherNameSAN(t, oidSRVName, "_xmpp-server.im.example", asn1.TagIA5String)), "im.example", true},
		{"srv-id direct tls", certWithSAN(t, otherNameSAN(t, oidSRVName, "_xmpps-server.im.example", asn1.TagIA5String)), "im.example", true},
		{"srv-id for clients only", certWithSAN(t, otherNameSAN(t, oidSRVName, "_xmpp-client.im.example", asn1.TagIA5String)), "im.example", false},
		{"dns-id next to other names", certWithSAN(t, otherNameSAN(t, oidXmppAddr, "im.example", asn1.TagUTF8String)), "other.example", true},
	}
	for _, c := range cases {
		if got := MatchesDomain(c.cert, c.domain); got != c.want {
			t.Errorf("%s: MatchesDomain(%q) = %v", c.name, c.domain, got)
		}
	}
}

func TestVerifierExtraRoots(t *testing.T) {
	v, err := NewVerifier("")
	if err != nil {
		t.Fatal(err)
	}
	self := certWithSAN(t, nil, "chat.example")
	if err := v.Verify([]*x509.Certificate{self}, "chat.example"); err == nil {
		t.Fatal("self-signed certificate accepted")
	}
	if err := v.Verify(nil, "chat.example"); !errors.Is(err, ErrNoCertificate) {
		t.Fatal(err)
	}
	if err := v.SetExtraRoots("/nonexistent/ca.pem", false); err == nil {
		t.Fatal("missing CA file accepted")
	}
}

// --- DNS ---

// fakeDNS answers from a table over UDP and TCP and counts queries.
type fakeDNS struct {
	addr    string
	queries atomic.Int32
	mu      sync.Mutex
	srv     map[string][]dnsmessage.SRVResource
	a       map[string][][4]byte
	ttl     uint32
	// truncate forces UDP answers to be truncated, so clients retry over TCP.
	truncate bool
}

func newFakeDNS(t *testing.T) *fakeDNS {
	t.Helper()
	f := &fakeDNS{srv: map[string][]dnsmessage.SRVResource{}, a: map[string][][4]byte{}, ttl: 300}
	var pc net.PacketConn
	var l net.Listener
	for range 20 { // UDP and TCP on the same port; retry if the TCP port is taken
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
		l = nil
	}
	if l == nil {
		t.Fatal("no port free for both UDP and TCP")
	}
	t.Cleanup(func() { pc.Close(); l.Close() })
	f.addr = pc.LocalAddr().String()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := f.answer(buf[:n], true); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := f.answer(q, false)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
			}()
		}
	}()
	return f
}

// set changes the fake's records.
func (f *fakeDNS) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeDNS) answer(q []byte, udp bool) []byte {
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
		return nil
	}
	f.queries.Add(1)
	qq := m.Questions[0]
	name := strings.TrimSuffix(strings.ToLower(qq.Name.String()), ".")
	h := dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true}
	f.mu.Lock()
	srv, a, truncate, ttl := f.srv[name], f.a[name], f.truncate, f.ttl
	f.mu.Unlock()
	if srv == nil && a == nil {
		h.RCode = dnsmessage.RCodeNameError
	}
	if udp && truncate {
		h.Truncated = true
		b := dnsmessage.NewBuilder(nil, h)
		b.StartQuestions()
		b.Question(qq)
		out, _ := b.Finish()
		return out
	}
	b := dnsmessage.NewBuilder(nil, h)
	b.StartQuestions()
	b.Question(qq)
	b.StartAnswers()
	rh := dnsmessage.ResourceHeader{Name: qq.Name, Class: dnsmessage.ClassINET, TTL: ttl}
	switch qq.Type {
	case dnsmessage.TypeSRV:
		for _, s := range srv {
			b.SRVResource(rh, s)
		}
	case dnsmessage.TypeA:
		for _, ip := range a {
			b.AResource(rh, dnsmessage.AResource{A: ip})
		}
	}
	out, _ := b.Finish()
	return out
}

func mustName(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func TestResolverSRVAndCache(t *testing.T) {
	f := newFakeDNS(t)
	f.set(func() {
		f.srv["_xmpp-server._tcp.chat.example"] = []dnsmessage.SRVResource{
			{Priority: 20, Weight: 0, Port: 5269, Target: mustName("backup.chat.example.")},
			{Priority: 10, Weight: 5, Port: 5269, Target: mustName("b.chat.example.")},
			{Priority: 10, Weight: 50, Port: 5269, Target: mustName("a.chat.example.")},
		}
	})
	f.set(func() {
		f.a["a.chat.example"] = [][4]byte{{192, 0, 2, 1}}
	})
	now := time.Now()
	r := NewResolver()
	r.Servers = []string{f.addr}
	r.now = func() time.Time { return now }

	got, err := r.LookupSRV(context.Background(), "xmpp-server", "tcp", "chat.example")
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	for _, s := range got {
		targets = append(targets, s.Target)
	}
	if !slices.Equal(targets, []string{"a.chat.example", "b.chat.example", "backup.chat.example"}) {
		t.Fatalf("order: %v", targets)
	}

	// Cached until the TTL passes.
	before := f.queries.Load()
	r.LookupSRV(context.Background(), "xmpp-server", "tcp", "chat.example")
	if f.queries.Load() != before {
		t.Fatal("cached answer not used")
	}
	now = now.Add(301 * time.Second)
	r.LookupSRV(context.Background(), "xmpp-server", "tcp", "chat.example")
	if f.queries.Load() != before+1 {
		t.Fatal("expired answer not refreshed")
	}

	// Negative answers are cached for NegTTL.
	if _, err := r.LookupSRV(context.Background(), "xmpps-server", "tcp", "chat.example"); !errors.Is(err, errNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	before = f.queries.Load()
	r.LookupSRV(context.Background(), "xmpps-server", "tcp", "chat.example")
	if f.queries.Load() != before {
		t.Fatal("negative answer not cached")
	}

	ips, err := r.LookupIP(context.Background(), "a.chat.example")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("ips %v %v", ips, err)
	}
}

func TestResolverTruncatedFallsBackToTCP(t *testing.T) {
	f := newFakeDNS(t)
	f.set(func() {
		f.truncate = true
	})
	f.set(func() {
		f.a["big.example"] = [][4]byte{{192, 0, 2, 7}}
	})
	r := NewResolver()
	r.Servers = []string{f.addr}
	ips, err := r.LookupIP(context.Background(), "big.example")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.7") {
		t.Fatalf("ips %v %v", ips, err)
	}
}

func TestResolverHostsFile(t *testing.T) {
	f := newFakeDNS(t)
	f.set(func() { f.a["peer.example"] = [][4]byte{{192, 0, 2, 9}} })
	hosts := t.TempDir() + "/hosts"
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n::1 localhost ip6-localhost # comment\n10.1.2.3 Peer.Example\n"), 0o644)
	r := NewResolver()
	r.Servers, r.HostsFile = []string{f.addr}, hosts
	ips, err := r.LookupIP(context.Background(), "localhost")
	if err != nil || len(ips) != 2 || ips[0] != netip.MustParseAddr("::1") || ips[1] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("localhost: %v %v", ips, err)
	}
	ips, _ = r.LookupIP(context.Background(), "peer.example")
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("hosts file must win over DNS: %v", ips)
	}
	if n := f.queries.Load(); n != 0 {
		t.Fatalf("DNS asked %d times for names in the hosts file", n)
	}
}

func TestResolverNoService(t *testing.T) {
	f := newFakeDNS(t)
	f.set(func() {
		f.srv["_xmpp-server._tcp.nofed.example"] = []dnsmessage.SRVResource{{Target: mustName(".")}}
	})
	r := NewResolver()
	r.Servers = []string{f.addr}
	if _, err := r.LookupSRV(context.Background(), "xmpp-server", "tcp", "nofed.example"); !errors.Is(err, ErrNoService) {
		t.Fatalf("want ErrNoService, got %v", err)
	}
}

func TestTargets(t *testing.T) {
	f := newFakeDNS(t)
	f.set(func() {
		f.srv["_xmpp-server._tcp.chat.example"] = []dnsmessage.SRVResource{{Priority: 10, Port: 5269, Target: mustName("s.chat.example.")}}
	})
	f.set(func() {
		f.srv["_xmpps-server._tcp.chat.example"] = []dnsmessage.SRVResource{
			{Priority: 10, Port: 5270, Target: mustName("s.chat.example.")},
			{Priority: 20, Port: 443, Target: mustName("fallback.chat.example.")},
		}
	})
	f.set(func() {
		f.srv["_xmpp-server._tcp.nofed.example"] = []dnsmessage.SRVResource{{Target: mustName(".")}}
	})
	rt := config.Defaults("local.example")
	rt.Federation.StaticRoutes = map[string]string{"static.example": "tls://10.0.0.1:5270"}
	holder, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	r := NewResolver()
	r.Servers = []string{f.addr}
	s := &Server{Config: holder, Resolver: r}

	ts, err := s.targets(context.Background(), "chat.example")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, t := range ts {
		got = append(got, t.String())
	}
	want := []string{"tls://s.chat.example:5270", "s.chat.example:5269", "tls://fallback.chat.example:443"}
	if !slices.Equal(got, want) {
		t.Fatalf("targets %v, want %v", got, want)
	}

	ts, _ = s.targets(context.Background(), "plain.example") // no records: the domain on 5269
	if len(ts) != 1 || ts[0].String() != "plain.example:5269" {
		t.Fatalf("fallback %v", ts)
	}
	if _, err := s.targets(context.Background(), "nofed.example"); err == nil {
		t.Fatal("'.' target not honoured")
	}
	ts, _ = s.targets(context.Background(), "static.example")
	if len(ts) != 1 || ts[0].String() != "tls://10.0.0.1:5270" {
		t.Fatalf("static %v", ts)
	}
}

func TestInterleave(t *testing.T) {
	in := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::3"),
	}
	got := interleave(in)
	want := []string{"2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2", "2001:db8::3"}
	for i, a := range got {
		if a.String() != want[i] {
			t.Fatalf("interleave %v", got)
		}
	}
}
