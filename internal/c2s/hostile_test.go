package c2s_test

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"xmppd/internal/xmpptest"
)

// TestHostileStreams sends hostile XML from signed-in clients, where a
// session holds state worth attacking. Each must end with the right stream
// error, and the server must go on serving everyone else, with the broken
// sessions gone from the routing table.
func TestHostileStreams(t *testing.T) {
	e := newEnv(t)
	keep := e.connect(t, e.opts("alice", "alice-pw", "keep"))
	online(t, keep)
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	online(t, bob)

	nested := func(depth int) string {
		return strings.Repeat("<x>", depth) + strings.Repeat("</x>", depth)
	}
	attrs := func(n int, f string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, f, i)
		}
		return b.String()
	}
	cases := []struct{ name, send, want string }{
		{"billion-laughs", `<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><message><body>&lol2;</body></message>`, "restricted-xml"},
		{"entity", `<message to='bob@example.com'><body>&lol;</body></message>`, "restricted-xml"},
		{"comment", `<message to='bob@example.com'><!-- x --><body>hi</body></message>`, "restricted-xml"},
		{"pi", `<iq type='get' id='1'><?xml-stylesheet href='x'?></iq>`, "restricted-xml"},
		{"oversized", `<message to='bob@example.com'><body>` + strings.Repeat("a", 300<<10) + `</body></message>`, "policy-violation"},
		{"oversized-unterminated", `<message to='bob@example.com'><body>` + strings.Repeat("a", 300<<10), "policy-violation"},
		{"deep", `<message to='bob@example.com'>` + nested(60) + `</message>`, "policy-violation"},
		{"many-attrs", `<message to='bob@example.com' ` + attrs(70, "a%d='' ") + `/>`, "policy-violation"},
		{"namespace-flood", `<message to='bob@example.com' ` + attrs(70, "xmlns:p%d='urn:x' ") + `/>`, "policy-violation"},
		{"unbound-prefix", `<message to='bob@example.com'><x:body>hi</x:body></message>`, "invalid-namespace"},
		{"bad-utf8", "<message to='bob@example.com'><body>\xc3\x28</body></message>", "not-well-formed"},
		{"nul", "<message to='bob@example.com'><body>a\x00b</body></message>", "not-well-formed"},
		{"mismatched", `<message to='bob@example.com'><body>hi</message></body>`, "not-well-formed"},
		{"duplicate-attr", `<message to='bob@example.com' to='alice@example.com'/>`, "not-well-formed"},
		{"text-at-top", `just some text<presence/>`, "not-well-formed"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl := e.connect(t, e.opts("alice", "alice-pw", fmt.Sprintf("h%d", i)))
			online(t, cl)
			if err := cl.Send(c.send); err != nil {
				// The server may close the stream before a large write finishes.
				if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
					return
				}
				t.Fatal(err)
			}
			for {
				_, err := cl.Next()
				var se *xmpptest.StreamError
				if errors.As(err, &se) {
					if se.Condition != c.want {
						t.Fatalf("stream error %s, want %s", se.Condition, c.want)
					}
					return
				}
				if err != nil {
					t.Fatalf("want stream error %s, got %v", c.want, err)
				}
			}
		})
	}

	// Still serving, and only the two well-behaved sessions are bound.
	bob.Send("<message type='chat' to='alice@example.com/keep'><body>still there?</body></message>")
	expect(t, keep, "message after the hostile sessions", bodyIs("still there?"))
	deadline := time.Now().Add(5 * time.Second)
	for e.srv.Router.Table.Count() != 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions bound, want 2", e.srv.Router.Table.Count())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
