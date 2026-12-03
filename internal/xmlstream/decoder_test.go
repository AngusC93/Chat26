package xmlstream

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

const header = `<?xml version='1.0' encoding='UTF-8'?><stream:stream xmlns='jabber:client' ` +
	`xmlns:stream='http://etherx.jabber.org/streams' to='example.com' version='1.0' xml:lang='en'>`

// collect decodes everything and renders a compact, comparable trace.
func collect(r io.Reader, mode Mode, lim Limits) (string, error) {
	d := NewDecoder(r, mode, lim)
	var b strings.Builder
	for {
		t, err := d.Next()
		if err == io.EOF {
			return b.String(), nil
		}
		if err != nil {
			return b.String(), err
		}
		switch t.Kind {
		case KindStreamOpen:
			fmt.Fprintf(&b, "OPEN to=%s decls=%v\n", t.AttrString("to"), t.NSDecls)
		case KindStreamClose:
			b.WriteString("CLOSE\n")
		case KindElement:
			fmt.Fprintf(&b, "EL {%s}%s to=%q type=%q children=%v n=%d outer=%v raw=%s\n",
				t.NS, t.Local, t.AttrString("to"), t.AttrString("type"), t.Children, t.ChildCount, t.UsesOuterPrefix, t.Raw)
		}
	}
}

func TestStream(t *testing.T) {
	in := header + ` <message to='juliet@example.com' type='chat'><body>hi &amp; bye</body>` +
		`<active xmlns='http://jabber.org/protocol/chatstates'/></message>` + "\n\t " +
		`<iq type='get' id='1'><ping xmlns='urn:xmpp:ping'/></iq>` +
		`<presence/></stream:stream>`
	want := `OPEN to=example.com decls=[{ jabber:client} {stream http://etherx.jabber.org/streams}]
EL {jabber:client}message to="juliet@example.com" type="chat" children=[{jabber:client body} {http://jabber.org/protocol/chatstates active}] n=2 outer=false raw=<message to='juliet@example.com' type='chat'><body>hi &amp; bye</body><active xmlns='http://jabber.org/protocol/chatstates'/></message>
EL {jabber:client}iq to="" type="get" children=[{urn:xmpp:ping ping}] n=1 outer=false raw=<iq type='get' id='1'><ping xmlns='urn:xmpp:ping'/></iq>
EL {jabber:client}presence to="" type="" children=[] n=0 outer=false raw=<presence/>
CLOSE
`
	for name, r := range map[string]io.Reader{
		"whole":   strings.NewReader(in),
		"onebyte": iotest.OneByteReader(strings.NewReader(in)),
		"halfbuf": iotest.HalfReader(strings.NewReader(in)),
	} {
		got, err := collect(r, ModeStream, DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, got)
		}
		if got != want {
			t.Errorf("%s:\n got: %s\nwant: %s", name, got, want)
		}
	}
}

func TestOuterPrefix(t *testing.T) {
	in := `<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:db='jabber:server:dialback'>` +
		`<db:result from='a.example' to='b.example'>key</db:result>` +
		`<message to='x@b.example'><body xmlns:p='urn:p'><p:x/></body></message>`
	got, err := collect(strings.NewReader(in), ModeStream, DefaultLimits)
	if err != io.ErrUnexpectedEOF && err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "EL {jabber:server:dialback}result") || !strings.Contains(got, "outer=true raw=<db:result") {
		t.Errorf("dialback element not flagged as using outer prefix:\n%s", got)
	}
	if !strings.Contains(got, "outer=false raw=<message") {
		t.Errorf("locally-bound prefix wrongly flagged:\n%s", got)
	}
}

func TestFramed(t *testing.T) {
	in := `<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='example.com' version='1.0'/>` +
		`<message xmlns='jabber:client' to='a@example.com'><body>x</body></message><close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>`
	got, err := collect(strings.NewReader(in), ModeFramed, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"{urn:ietf:params:xml:ns:xmpp-framing}open", "{jabber:client}message", "{urn:ietf:params:xml:ns:xmpp-framing}close"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %s in\n%s", s, got)
		}
	}
}

func TestCDATAAndRefs(t *testing.T) {
	in := header + `<message><body><![CDATA[<b>]]&#x263A;</b>]]>&#9731;&lt;</body></message>`
	got, err := collect(strings.NewReader(in), ModeStream, DefaultLimits)
	if err != nil { // EOF between stanzas is a plain transport close
		t.Fatalf("err = %v\n%s", err, got)
	}
	if !strings.Contains(got, "CDATA") {
		t.Errorf("CDATA element missing:\n%s", got)
	}
}

func TestAttrString(t *testing.T) {
	in := header + `<message to='a&amp;b@x' id="q&quot;&#65;"/>`
	d := NewDecoder(strings.NewReader(in), ModeStream, DefaultLimits)
	d.Next()
	tok, err := d.Next()
	if err != nil {
		t.Fatal(err)
	}
	if v := tok.AttrString("to"); v != "a&b@x" {
		t.Errorf("to = %q", v)
	}
	if v := tok.AttrString("id"); v != `q"A` {
		t.Errorf("id = %q", v)
	}
}

func TestRejects(t *testing.T) {
	small := Limits{MaxElementBytes: 64, MaxDepth: 3, MaxAttrs: 4}
	cases := []struct {
		name, in, cond string
		lim            Limits
	}{
		{"comment", `<message><!-- x --></message>`, "restricted-xml", DefaultLimits},
		{"comment-top", `<!-- x -->`, "restricted-xml", DefaultLimits},
		{"doctype", `<!DOCTYPE x>`, "restricted-xml", DefaultLimits},
		{"pi", `<message><?php x?></message>`, "restricted-xml", DefaultLimits},
		{"entity", `<message>&foo;</message>`, "restricted-xml", DefaultLimits},
		{"badcharref", `<message>&#0;</message>`, "restricted-xml", DefaultLimits},
		{"unbound", `<x:message/>`, "invalid-namespace", DefaultLimits},
		{"unbound-attr", `<message x:a='1'/>`, "invalid-namespace", DefaultLimits},
		{"mismatch", `<message></presence>`, "not-well-formed", DefaultLimits},
		{"dupattr", `<message a='1' a='2'/>`, "not-well-formed", DefaultLimits},
		{"text-top", `hello`, "not-well-formed", DefaultLimits},
		{"cdata-end", `<message>]]></message>`, "not-well-formed", DefaultLimits},
		{"ctrl", "<message>\x01</message>", "not-well-formed", DefaultLimits},
		{"lt-in-attr", `<message a='<'/>`, "not-well-formed", DefaultLimits},
		{"no-ws-attrs", `<message a='1'b='2'/>`, "not-well-formed", DefaultLimits},
		{"badutf8", "<message>\xff</message>", "not-well-formed", DefaultLimits},
		{"fffe", "<message>\xef\xbf\xbe</message>", "not-well-formed", DefaultLimits},
		{"too-big", `<message>` + strings.Repeat("a", 100) + `</message>`, "policy-violation", small},
		{"too-deep", `<a><b><c><d><e/></d></c></b></a>`, "policy-violation", small},
		{"too-many-attrs", `<a a='' b='' c='' d='' e=''/>`, "policy-violation", small},
		{"bad-name-rune", "<a\u00d7/>", "not-well-formed", DefaultLimits},
		{"empty-prefix-decl", `<a xmlns:p=''/>`, "invalid-namespace", DefaultLimits},
	}
	for _, c := range cases {
		_, err := collect(strings.NewReader(header+c.in), ModeStream, c.lim)
		var se *SyntaxError
		if !errors.As(err, &se) || se.Condition != c.cond {
			t.Errorf("%s: err = %v, want condition %s", c.name, err, c.cond)
		}
	}
}

func TestBadHeaders(t *testing.T) {
	for _, in := range []string{
		`<stream xmlns='http://etherx.jabber.org/streams'/>`,
		`<message/>`,
		`<?xml version='1.0' encoding='ISO-8859-1'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams'>`,
	} {
		if _, err := collect(strings.NewReader(in), ModeStream, DefaultLimits); err == nil || err == io.ErrUnexpectedEOF {
			t.Errorf("accepted bad header %q (err=%v)", in, err)
		}
	}
}

func TestResetRejectsBufferedData(t *testing.T) {
	// A STARTTLS injection attempt: plaintext pipelined after <starttls/>.
	in := header + `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><iq type='set'/>`
	d := NewDecoder(strings.NewReader(in), ModeStream, DefaultLimits)
	d.Next()
	if tok, err := d.Next(); err != nil || tok.Local != "starttls" {
		t.Fatalf("tok=%v err=%v", tok, err)
	}
	if err := d.Reset(strings.NewReader("")); err != ErrBufferedData {
		t.Fatalf("Reset err = %v, want ErrBufferedData", err)
	}
}

func TestRestartKeepsPipelinedHeader(t *testing.T) {
	in := header + `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>` + header + `<presence/>`
	d := NewDecoder(strings.NewReader(in), ModeStream, DefaultLimits)
	d.Next()
	d.Next()
	d.Restart()
	if tok, err := d.Next(); err != nil || tok.Kind != KindStreamOpen {
		t.Fatalf("after restart: tok=%v err=%v", tok, err)
	}
	if tok, err := d.Next(); err != nil || tok.Local != "presence" {
		t.Fatalf("tok=%v err=%v", tok, err)
	}
}

func TestKeepaliveDoesNotGrowBuffer(t *testing.T) {
	in := header + strings.Repeat(" ", 1<<20) + `<presence/>`
	d := NewDecoder(strings.NewReader(in), ModeStream, DefaultLimits)
	d.Next()
	if tok, err := d.Next(); err != nil || tok.Local != "presence" {
		t.Fatalf("tok=%v err=%v", tok, err)
	}
	if len(d.buf) > 8192 {
		t.Fatalf("buffer grew to %d on whitespace", len(d.buf))
	}
}

// FuzzDecoder checks that (1) chunking never changes the outcome, and (2) any
// element the decoder accepts is also well-formed to encoding/xml.
func FuzzDecoder(f *testing.F) {
	for _, s := range []string{
		`<message to='a@b' type='chat'><body>hi</body></message>`,
		`<iq type='get' id='x'><query xmlns='jabber:iq:roster'/></iq>`,
		`<message><body><![CDATA[x]]></body><x:y xmlns:x='u'/></message>`,
		`<presence>&amp;&#x41;</presence>`,
		`<a b='&lt;'/><c></c>`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		in := header + body
		whole, err1 := collect(strings.NewReader(in), ModeStream, DefaultLimits)
		bytewise, err2 := collect(iotest.OneByteReader(strings.NewReader(in)), ModeStream, DefaultLimits)
		if whole != bytewise || fmt.Sprint(err1) != fmt.Sprint(err2) {
			t.Fatalf("chunking changed result:\nwhole: %s %v\nbytes: %s %v", whole, err1, bytewise, err2)
		}
		d := NewDecoder(strings.NewReader(in), ModeStream, DefaultLimits)
		for {
			tok, err := d.Next()
			if err != nil {
				return
			}
			if tok.Kind != KindElement {
				continue
			}
			// Wrap with the stream's declarations so outer prefixes resolve.
			doc := `<w xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>` + string(tok.Raw) + `</w>`
			xd := xml.NewDecoder(bytes.NewReader([]byte(doc)))
			xd.Strict = true
			for {
				_, err := xd.Token()
				if err == io.EOF {
					break
				}
				// encoding/xml uses the XML 1.0 4th-edition name tables, which
				// are stricter than the 5th edition this decoder implements.
				if err != nil && strings.Contains(err.Error(), "invalid XML name") {
					break
				}
				if err != nil {
					t.Fatalf("accepted %q but encoding/xml rejects: %v", tok.Raw, err)
				}
			}
		}
	})
}

func BenchmarkDecodeMessage(b *testing.B) {
	stanza := `<message to='juliet@capulet.example/balcony' from='romeo@montague.example/orchard' type='chat' id='abc123'>` +
		`<body>Wherefore art thou, Romeo?</body><active xmlns='http://jabber.org/protocol/chatstates'/>` +
		`<origin-id xmlns='urn:xmpp:sid:0' id='de305d54-75b4-431b-adb2-eb6b9e546014'/></message>`
	const perStream = 1000
	in := []byte(header + strings.Repeat(stanza, perStream))
	b.SetBytes(int64(len(stanza)))
	b.ReportAllocs()
	r := bytes.NewReader(in)
	d := NewDecoder(r, ModeStream, DefaultLimits)
	d.Next()
	n := 0
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if n == perStream {
			r.Reset(in)
			d = NewDecoder(r, ModeStream, DefaultLimits)
			d.Next()
			n = 0
		}
		tok, err := d.Next()
		if err != nil {
			b.Fatal(err)
		}
		_, _ = tok.Attr("to")
		n++
	}
}

func TestHeadEndAndDecls(t *testing.T) {
	in := header + `<message to='a@b' xmlns:x='urn:x' id = "1" ><x:y/></message><presence/>`
	d := NewDecoder(strings.NewReader(in), ModeStream, DefaultLimits)
	d.Next()
	tok, err := d.Next()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(tok.Raw[tok.HeadEnd:]); got != ` ><x:y/></message>` {
		t.Errorf("tail = %q", got)
	}
	if len(tok.PrefixDecls) != 1 || string(tok.Raw[tok.PrefixDecls[0].Off:tok.PrefixDecls[0].End]) != `xmlns:x='urn:x'` {
		t.Errorf("decls = %v", tok.PrefixDecls)
	}
	tok, _ = d.Next()
	if got := string(tok.Raw[tok.HeadEnd:]); got != `/>` {
		t.Errorf("empty tail = %q", got)
	}
}
