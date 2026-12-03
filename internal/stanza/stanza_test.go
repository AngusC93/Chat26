package stanza

import (
	"strings"
	"testing"

	"xmppd/internal/jid"
	"xmppd/internal/xmlstream"
)

const header = `<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' xmlns:pre='urn:pre' version='1.0'>`

func decode(t *testing.T, mode xmlstream.Mode, in string) (*xmlstream.Token, []xmlstream.Binding) {
	t.Helper()
	d := xmlstream.NewDecoder(strings.NewReader(in), mode, xmlstream.DefaultLimits)
	var outer []xmlstream.Binding
	for {
		tok, err := d.Next()
		if err != nil {
			t.Fatal(err)
		}
		if tok.Kind == xmlstream.KindStreamOpen {
			outer = append(outer, tok.NSDecls...)
			continue
		}
		return tok, outer
	}
}

var alice = jid.MustParse("alice@example.com/phone")

func TestBuildStampsFromAndLang(t *testing.T) {
	tok, outer := decode(t, xmlstream.ModeStream, header+
		`<message from='mallory@evil.example' to='Bob@Example.com' type='chat' id='m1'><body>hi</body></message>`)
	s, err := Build(tok, alice, "en", outer)
	if err != nil {
		t.Fatal(err)
	}
	want := `<message to='Bob@Example.com' type='chat' id='m1' from='alice@example.com/phone' xml:lang='en'><body>hi</body></message>`
	if string(s.Raw) != want {
		t.Fatalf("raw:\n got %s\nwant %s", s.Raw, want)
	}
	if s.To.String() != "bob@example.com" || s.Type != "chat" || s.ID != "m1" || !s.From.Equal(alice) {
		t.Fatalf("fields: %+v", s)
	}
}

func TestBuildFromWebSocketStripsXMLNS(t *testing.T) {
	tok, _ := decode(t, xmlstream.ModeFramed,
		`<presence xmlns='jabber:client' xml:lang='de'><show>away</show></presence>`)
	s, err := Build(tok, alice, "en", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(s.Raw); got != `<presence xml:lang='de' from='alice@example.com/phone'><show>away</show></presence>` {
		t.Fatalf("raw = %s", got)
	}
	if got := string(s.AppendFramed(nil)); got != `<presence xmlns='jabber:client' xml:lang='de' from='alice@example.com/phone'><show>away</show></presence>` {
		t.Fatalf("framed = %s", got)
	}
}

func TestBuildCopiesOuterPrefixes(t *testing.T) {
	tok, outer := decode(t, xmlstream.ModeStream, header+`<message><pre:x/></message>`)
	s, err := Build(tok, alice, "", outer)
	if err != nil {
		t.Fatal(err)
	}
	// The rebuilt stanza must be self-contained: parse it with no outer scope.
	e, err := xmlstream.ParseElement(s.Raw, xmlstream.NSClient, nil)
	if err != nil {
		t.Fatalf("not self-contained: %s: %v", s.Raw, err)
	}
	if e.Child("urn:pre", "x") == nil {
		t.Fatalf("lost prefixed child: %s", s.Raw)
	}
}

func TestBuildPrefixedTopLevel(t *testing.T) {
	tok, outer := decode(t, xmlstream.ModeStream, header+`<c:message xmlns:c='jabber:client' to='b@example.com'><c:body>x</c:body></c:message>`)
	s, err := Build(tok, alice, "", outer)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(s.Raw); got != `<message to='b@example.com' from='alice@example.com/phone'><body>x</body></message>` {
		t.Fatalf("raw = %s", got)
	}
}

func TestBuildMalformedTo(t *testing.T) {
	tok, outer := decode(t, xmlstream.ModeStream, header+`<iq to='a@b@c' type='get' id='q'/>`)
	s, err := Build(tok, alice, "", outer)
	if err != ErrJIDMalformed || s.ID != "q" {
		t.Fatalf("err = %v, s = %+v", err, s)
	}
}

func TestErrorReply(t *testing.T) {
	tok, outer := decode(t, xmlstream.ModeStream, header+`<iq to='bob@example.com/x' type='get' id='q1'><ping xmlns='urn:xmpp:ping'/></iq>`)
	s, _ := Build(tok, alice, "", outer)
	r := s.ErrorReply(s.To, "cancel", ServiceUnavailable, "")
	want := `<iq type='error' id='q1' from='bob@example.com/x' to='alice@example.com/phone'><error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>`
	if string(r.Raw) != want {
		t.Fatalf("got  %s\nwant %s", r.Raw, want)
	}
	if r.ErrorReply(alice, "cancel", ServiceUnavailable, "") != nil {
		t.Fatal("replied to an error")
	}
}

func BenchmarkBuild(b *testing.B) {
	in := header + `<message to='juliet@capulet.example/balcony' type='chat' id='abc123'><body>Wherefore art thou, Romeo?</body></message>`
	d := xmlstream.NewDecoder(strings.NewReader(in), xmlstream.ModeStream, xmlstream.DefaultLimits)
	d.Next()
	tok, _ := d.Next()
	from := jid.MustParse("romeo@montague.example/orchard")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Build(tok, from, "en", nil); err != nil {
			b.Fatal(err)
		}
	}
}
