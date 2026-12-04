package c2s_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"xmppd/internal/directory"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

func TestOfflineMessages(t *testing.T) {
	e := newEnv(t)
	rt := *e.srv.Config.Load().Runtime
	rt.Limits.OfflineMaxMessages = 3
	if _, err := e.srv.Config.Apply(2, &rt); err != nil {
		t.Fatal(err)
	}
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"}}, nil, 500))
	e.srv.Directory = dir

	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	online(t, alice)
	// bob is offline: chat and normal messages are kept; a typing notification is not.
	alice.Send(`<message to='bob@example.com' type='chat' id='m1'><body>one</body></message>`)
	alice.Send(`<message to='bob@example.com/gone' id='m2'><body>two</body></message>`)
	alice.Send(`<message to='bob@example.com' type='chat' id='typing'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>`)
	alice.Send(`<message to='bob@example.com' type='chat' id='m3'><body>three</body></message>`)
	alice.Send(`<message to='bob@example.com' type='chat' id='m4'><body>four: over the limit</body></message>`)
	alice.Send(`<message to='nobody@example.com' type='chat' id='m5'><body>?</body></message>`)
	for _, id := range []string{"m4", "m5"} {
		r, err := alice.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("type") == "error" })
		if err != nil || r.Attr("id") != id || !hasChild(r, "service-unavailable") {
			t.Fatalf("bounce %s: %v %v", id, r, err)
		}
	}

	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	// Nothing before initial presence.
	bob.Send(`<presence/>`)
	var got []string
	for len(got) < 3 {
		m, err := bob.Expect(isMessage)
		if err != nil {
			t.Fatalf("after %v: %v", got, err)
		}
		d := m.Child("urn:xmpp:delay", "delay")
		if d == nil || d.Attr("from") != "example.com" {
			t.Fatalf("no delay stamp: %s", m)
		}
		if _, err := time.Parse(time.RFC3339, d.Attr("stamp")); err != nil {
			t.Fatalf("stamp: %v", err)
		}
		got = append(got, m.Attr("id"))
	}
	if fmt.Sprint(got) != "[m1 m2 m3]" {
		t.Fatalf("order: %v", got)
	}
	// Delivered once: a second resource gets nothing.
	b2 := e.connect(t, e.opts("bob", "bob-pw", "b2"))
	b2.Send(`<presence/>`)
	b2.Send(`<iq type='get' id='p'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if r, err := b2.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" || e.Local == "message" }); err != nil || r.Local != "iq" {
		t.Fatalf("redelivered: %v %v", r, err)
	}
}

// A message routed while the recipient had no available resource, but stored
// only after their initial presence (and offline flush), is delivered rather
// than left in storage until the next login.
func TestOfflineRaceWithInitialPresence(t *testing.T) {
	e := newEnv(t)
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"}}, nil, 500))
	e.srv.Directory = dir
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, bob)
	el, err := xmlstream.ParseElement([]byte(`<message xmlns='jabber:client' from='alice@example.com/a' to='bob@example.com' type='chat' id='late'><body>late</body></message>`), xmlstream.NSClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	// What the router does when it found bob unavailable a moment earlier.
	e.srv.Offline(stanza.FromElement(el))
	m, err := bob.Expect(isMessage)
	if err != nil || m.Attr("id") != "late" {
		t.Fatalf("not delivered: %v %v", m, err)
	}
	if n, _ := e.srv.OfflineStore.List(context.Background(), "bob@example.com"); len(n) != 0 {
		t.Fatalf("also stored: %d", len(n))
	}
}
