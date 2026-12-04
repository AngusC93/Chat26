package c2s_test

import (
	"crypto/sha1"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"xmppd/internal/component"
	"xmppd/internal/config"
	"xmppd/internal/xmlstream"
)

// compPeer is a raw XEP-0114 component connection.
type compPeer struct {
	c   net.Conn
	dec *xmlstream.Decoder
	id  string
}

func dialComponent(t *testing.T, addr, domain string) *compPeer {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	p := &compPeer{c: c, dec: xmlstream.NewDecoder(c, xmlstream.ModeStream, xmlstream.DefaultLimits)}
	p.send(t, `<?xml version='1.0'?><stream:stream xmlns='jabber:component:accept' xmlns:stream='http://etherx.jabber.org/streams' to='`+domain+`'>`)
	tok, err := p.dec.Next()
	if err != nil || tok.Kind != xmlstream.KindStreamOpen {
		t.Fatalf("header: %v", err)
	}
	p.id = tok.AttrString("id")
	return p
}

func (p *compPeer) send(t *testing.T, s string) {
	t.Helper()
	if _, err := io.WriteString(p.c, s); err != nil {
		t.Fatal(err)
	}
}

func (p *compPeer) handshake(t *testing.T, secret string) {
	sum := sha1.Sum([]byte(p.id + secret))
	p.send(t, "<handshake>"+hex.EncodeToString(sum[:])+"</handshake>")
}

// next reads one element; nil when the stream ends.
func (p *compPeer) next(t *testing.T) *xmlstream.Element {
	t.Helper()
	tok, err := p.dec.Next()
	if err != nil || tok.Kind == xmlstream.KindStreamClose {
		return nil
	}
	e, err := xmlstream.ParseElement(tok.Raw, component.NS, []xmlstream.Binding{{Prefix: "stream", URI: xmlstream.NSStream}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestExternalComponent(t *testing.T) {
	e := newEnv(t)
	sealer, _ := config.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	setConfig(t, e, func(r *config.Runtime) {
		r.Components = []config.ComponentConfig{{Domain: "bot.example.com", Secret: config.Secret{Plain: "s3cret"}}}
		if err := r.ResolveSecrets(nil, sealer); err != nil {
			t.Fatal(err)
		}
	})
	comp := &component.Service{Config: e.srv.Config, Sealer: sealer, Router: e.srv.Router, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	e.srv.Components = comp
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go comp.Serve(l)
	t.Cleanup(func() { l.Close(); comp.Shutdown() })
	addr := l.Addr().String()

	alice := e.connect(t, e.opts("alice", "alice-pw", "pc"))
	online(t, alice)

	// Not connected yet: service-unavailable.
	alice.Send("<message type='chat' to='echo@bot.example.com' id='m0'><body>anyone?</body></message>")
	if m := expect(t, alice, "bounce", isMessage); m.Attr("type") != "error" || !strings.Contains(m.String(), "service-unavailable") {
		t.Fatalf("to a disconnected component: %s", m)
	}

	// Refusals: unknown domain, wrong secret.
	if p := dialComponent(t, addr, "nobody.example.com"); !strings.Contains(p.next(t).String(), "host-unknown") {
		t.Fatal("unknown domain accepted")
	}
	bad := dialComponent(t, addr, "bot.example.com")
	bad.handshake(t, "wrong")
	if !strings.Contains(bad.next(t).String(), "not-authorized") {
		t.Fatal("wrong secret accepted")
	}

	p := dialComponent(t, addr, "bot.example.com")
	p.handshake(t, "s3cret")
	if h := p.next(t); h == nil || h.Local != "handshake" {
		t.Fatalf("handshake: %v", h)
	}
	// A second connection for the same component is refused.
	dup := dialComponent(t, addr, "bot.example.com")
	dup.handshake(t, "s3cret")
	if !strings.Contains(dup.next(t).String(), "conflict") {
		t.Fatal("duplicate component accepted")
	}

	// Listed in the server's disco#items while connected.
	items, _ := alice.IQ("get", "example.com", "di", "<query xmlns='http://jabber.org/protocol/disco#items'/>")
	if !strings.Contains(items.String(), "jid='bot.example.com'") {
		t.Fatalf("disco items: %s", items)
	}

	// Both directions.
	alice.Send("<message type='chat' to='echo@bot.example.com' id='m1'><body>ping</body></message>")
	m := p.next(t)
	if m == nil || m.Attr("from") != "alice@example.com/pc" || m.Attr("to") != "echo@bot.example.com" || !strings.Contains(m.String(), "ping") {
		t.Fatalf("component got %v", m)
	}
	p.send(t, "<message type='chat' from='echo@bot.example.com' to='alice@example.com/pc'><body>pong</body></message>")
	if got := expect(t, alice, "reply", bodyIs("pong")); got.Attr("from") != "echo@bot.example.com" {
		t.Fatalf("reply from %s", got.Attr("from"))
	}

	// Forged sender: the stream ends.
	p.send(t, "<message from='alice@example.com' to='bob@example.com'><body>forged</body></message>")
	if el := p.next(t); el == nil || !strings.Contains(el.String(), "invalid-from") {
		t.Fatalf("forged from: %v", el)
	}
	time.Sleep(50 * time.Millisecond)
	if len(comp.Connected()) != 0 {
		t.Fatal("component still registered")
	}
}
