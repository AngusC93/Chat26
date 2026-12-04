package c2s_test

import (
	"testing"

	"xmppd/internal/xmlstream"
)

func TestBlocking(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	a2 := e.connect(t, e.opts("alice", "alice-pw", "a2"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, alice)
	online(t, bob)
	if r, err := a2.IQ("get", "", "bl", `<blocklist xmlns='urn:xmpp:blocking'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("get: %v %v", r, err)
	}

	r, err := alice.IQ("set", "", "b1", `<block xmlns='urn:xmpp:blocking'><item jid='bob@example.com'/></block>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("block: %v %v", r, err)
	}
	// a2 asked for the list, so it gets the push.
	if _, err := a2.Expect(func(e *xmlstream.Element) bool {
		b := e.Child("urn:xmpp:blocking", "block")
		return e.Local == "iq" && b != nil && b.Child("urn:xmpp:blocking", "item").Attr("jid") == "bob@example.com"
	}); err != nil {
		t.Fatalf("push: %v", err)
	}

	// Bob's message bounces; alice's to bob is refused with <blocked/>.
	bob.Send(`<message to='alice@example.com' type='chat' id='m1'><body>hi</body></message>`)
	m, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("id") == "m1" })
	if err != nil || m.Attr("type") != "error" || !hasChild(m, "service-unavailable") {
		t.Fatalf("bob's message: %v %v", m, err)
	}
	alice.Send(`<message to='bob@example.com/b' type='chat' id='m2'><body>hi</body></message>`)
	m, err = alice.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("id") == "m2" })
	if err != nil || m.Attr("type") != "error" || !hasChild(m, "not-acceptable") || !hasChild(m, "blocked") {
		t.Fatalf("alice's message: %v %v", m, err)
	}
	// The list holds the one item.
	r, _ = alice.IQ("get", "", "bl2", `<blocklist xmlns='urn:xmpp:blocking'/>`)
	if len(r.Child("urn:xmpp:blocking", "blocklist").Elements()) != 1 {
		t.Fatalf("list: %s", r)
	}

	// Unblock everything: messages flow again.
	if r, err = alice.IQ("set", "", "u", `<unblock xmlns='urn:xmpp:blocking'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("unblock: %v %v", r, err)
	}
	bob.Send(`<message to='alice@example.com/a' type='chat' id='m3'><body>hi again</body></message>`)
	if m, err = alice.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("id") == "m3" }); err != nil || m.Attr("type") == "error" {
		t.Fatalf("after unblock: %v %v", m, err)
	}
	if r, err = alice.IQ("set", "", "b2", `<block xmlns='urn:xmpp:blocking'/>`); err != nil || !hasChild(r, "bad-request") {
		t.Fatalf("empty block: %v %v", r, err)
	}
}

func TestBlockDomain(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, alice)
	online(t, bob)
	alice.IQ("set", "", "b", `<block xmlns='urn:xmpp:blocking'><item jid='example.com/b'/></block>`)
	bob.Send(`<message to='alice@example.com' type='chat' id='m'><body>hi</body></message>`)
	if m, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "m" }); err != nil || m.Attr("type") != "error" {
		t.Fatalf("domain/resource item: %v %v", m, err)
	}
}
