package c2s_test

import (
	"context"
	"fmt"
	"strings"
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

// A backlog larger than the outbound queue is delivered at the pace the
// client reads it, not all at once: that would overflow the queue and close
// the session as a slow client, with the backlog stored again every login.
func TestOfflineBacklogLargerThanQueue(t *testing.T) {
	e := newEnv(t)
	rt := *e.srv.Config.Load().Runtime
	rt.Limits.OfflineMaxMessages, rt.Limits.OutboundQueueLen = 1000, 16
	if _, err := e.srv.Config.Apply(2, &rt); err != nil {
		t.Fatal(err)
	}
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"}}, nil, 500))
	e.srv.Directory = dir

	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	online(t, alice)
	const n = 300
	for i := range n {
		alice.Send(fmt.Sprintf(`<message to='bob@example.com' type='chat' id='m%d'><body>%d</body></message>`, i, i))
	}
	// Stored once a ping sent after them is answered.
	alice.Send(`<iq type='get' id='sync' to='example.com'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if _, err := alice.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == "sync" }); err != nil {
		t.Fatal(err)
	}

	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	bob.Send(`<presence/>`)
	for i := range n {
		m, err := bob.Expect(isMessage)
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if m.Attr("id") != fmt.Sprintf("m%d", i) {
			t.Fatalf("message %d: got %s", i, m.Attr("id"))
		}
	}
	// Still connected, and nothing left over for the next login.
	bob.Send(`<iq type='get' id='p'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if _, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == "p" }); err != nil {
		t.Fatalf("session closed: %v", err)
	}
	if left, err := e.srv.OfflineStore.List(context.Background(), "bob@example.com"); err != nil || len(left) != 0 {
		t.Fatalf("left in storage: %d %v", len(left), err)
	}
}

// A client that stops reading mid-backlog does not hold the shared owner
// lock, which other users' subscriptions, blocking and offline storage
// share, and still gets the whole backlog in order once it reads again.
func TestOfflineBacklogSlowReader(t *testing.T) {
	e := newEnv(t)
	rt := *e.srv.Config.Load().Runtime
	rt.Limits.OfflineMaxMessages, rt.Limits.OutboundQueueLen = 1000, 16
	if _, err := e.srv.Config.Apply(2, &rt); err != nil {
		t.Fatal(err)
	}
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"}}, nil, 500))
	e.srv.Directory = dir

	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	online(t, alice)
	const n = 300
	body := strings.Repeat("x", 4096) // more than the socket buffers hold in all
	for i := range n {
		alice.Send(fmt.Sprintf(`<message to='bob@example.com' type='chat' id='m%d'><body>%s</body></message>`, i, body))
	}
	alice.Send(`<iq type='get' id='sync' to='example.com'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if _, err := alice.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == "sync" }); err != nil {
		t.Fatal(err)
	}

	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	bob.Send(`<presence/>`) // and then read nothing for a while
	time.Sleep(200 * time.Millisecond)
	locked := make(chan struct{})
	go func() { e.srv.LockOwner("bob@example.com")(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("owner lock held while the flush waits for a slow reader")
	}

	got := 0
	for got < n {
		m, err := bob.Expect(isMessage)
		if err != nil {
			t.Fatalf("message %d: %v", got, err)
		}
		if m.Attr("id") != fmt.Sprintf("m%d", got) {
			t.Fatalf("message %d: got %s", got, m.Attr("id"))
		}
		got++
	}
	if left, err := e.srv.OfflineStore.List(context.Background(), "bob@example.com"); err != nil || len(left) != 0 {
		t.Fatalf("left in storage: %d %v", len(left), err)
	}
}
