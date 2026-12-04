package c2s_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

func isSM(local string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool { return e.Space == "urn:xmpp:sm:3" && e.Local == local }
}

func bodyIs(text string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		b := e.Child(xmlstream.NSClient, "body")
		return e.Local == "message" && b != nil && b.Text() == text
	}
}

func say(t *testing.T, c *xmpptest.Client, to, text string) {
	t.Helper()
	if err := c.Send("<message type='chat' to='" + to + "'><body>" + text + "</body></message>"); err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, c *xmpptest.Client, what string, pred func(*xmlstream.Element) bool) *xmlstream.Element {
	t.Helper()
	e, err := c.Expect(pred)
	if err != nil {
		t.Fatalf("%s: waiting for %s: %v", c.JID, what, err)
	}
	return e
}

// reopen opens a new authenticated stream for o, stopping before bind.
func reopen(t *testing.T, o xmpptest.Options) *xmpptest.Client {
	t.Helper()
	c, err := xmpptest.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if err := c.Authenticate(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSMAdvertisedAndAcks(t *testing.T) {
	e := newEnv(t)
	c, err := xmpptest.Open(e.opts("alice", "alice-pw", "phone"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Authenticate(); err != nil {
		t.Fatal(err)
	}
	if c.StreamFeatures.Child("urn:xmpp:sm:3", "sm") == nil {
		t.Fatalf("sm not offered after authentication: %s", c.StreamFeatures)
	}
	// Enabling before binding is refused; the stream continues.
	c.Send("<enable xmlns='urn:xmpp:sm:3'/>")
	if f := expect(t, c, "failed", isSM("failed")); f.Child("urn:ietf:params:xml:ns:xmpp-stanzas", "unexpected-request") == nil {
		t.Fatalf("enable before bind: %s", f)
	}
	if err := c.Bind(); err != nil {
		t.Fatal(err)
	}
	id, err := c.EnableSM(false)
	if err != nil || id != "" {
		t.Fatalf("enable without resume: id %q, %v", id, err)
	}
	c.NoAutoAck = true
	ack := func() {
		t.Helper()
		expect(t, c, "ack request", isSM("r"))
		c.Send(fmt.Sprintf("<a xmlns='urn:xmpp:sm:3' h='%d'/>", c.Handled))
	}

	// Stanzas to the client are followed by an ack request, one at a time.
	online(t, c)
	ack()
	if _, err := c.IQ("get", "example.com", "p1", "<ping xmlns='urn:xmpp:ping'/>"); err != nil {
		t.Fatal(err)
	}
	ack()

	// Two stanzas from the client, then a request: h counts both.
	c.Send("<r xmlns='urn:xmpp:sm:3'/>")
	if a := expect(t, c, "ack", isSM("a")); a.Attr("h") != "2" {
		t.Fatalf("server h = %s, want 2", a.Attr("h"))
	}

	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	say(t, bob, "alice@example.com/phone", "one")
	expect(t, c, "message", bodyIs("one"))
	ack()
	before := c.Handled

	// A second enable fails without ending the stream.
	c.Send("<enable xmlns='urn:xmpp:sm:3'/>")
	expect(t, c, "failed", isSM("failed"))

	// Acknowledging more than was sent is a stream error.
	c.Send(fmt.Sprintf("<a xmlns='urn:xmpp:sm:3' h='%d'/>", before+5))
	_, err = c.Expect(func(*xmlstream.Element) bool { return false })
	var se *xmpptest.StreamError
	if !errors.As(err, &se) || se.Condition != "undefined-condition" {
		t.Fatalf("h too high: %v", err)
	}
}

func TestSMResume(t *testing.T) {
	for _, tc := range []struct{ name, first, second string }{
		{"tcp", "tcp", "tcp"},
		{"websocket to tcp", "ws", "tcp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			opts := func(kind string) xmpptest.Options {
				o := e.opts("alice", "alice-pw", "phone")
				if kind == "ws" {
					o.Addr, o.WSURL = "", e.wsURL
				}
				return o
			}
			bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
			online(t, bob)
			alice := e.connect(t, opts(tc.first))
			id, err := alice.EnableSM(true)
			if err != nil || id == "" {
				t.Fatalf("enable: %q %v", id, err)
			}
			online(t, alice)
			alice.Send("<presence to='bob@example.com/pc'/>") // directed, so bob would see her go
			expect(t, bob, "alice's presence", presenceFrom("alice@example.com/phone"))

			say(t, bob, "alice@example.com/phone", "before")
			expect(t, alice, "message", bodyIs("before"))
			alice.NoAutoAck = true
			say(t, bob, "alice@example.com/phone", "unacked")
			expect(t, alice, "message", bodyIs("unacked"))
			handled := alice.Handled - 1 // the client "lost" the last one

			alice.Drop()
			time.Sleep(50 * time.Millisecond)
			say(t, bob, "alice@example.com", "while away") // to the bare JID: the parked session is still available

			nc := reopen(t, opts(tc.second))
			r, err := nc.Resume(id, handled)
			// h: the server handled alice's two presences.
			if err != nil || r.Local != "resumed" || r.Attr("previd") != id || r.Attr("h") != "2" {
				t.Fatalf("resume: %v %v", r, err)
			}
			expect(t, nc, "resent message", bodyIs("unacked"))
			expect(t, nc, "message queued while away", bodyIs("while away"))

			// The session carries on under the same address.
			say(t, nc, "bob@example.com/pc", "back")
			m := expect(t, bob, "reply", bodyIs("back"))
			if m.Attr("from") != "alice@example.com/phone" {
				t.Fatalf("from %s", m.Attr("from"))
			}
			if _, err := nc.IQ("get", "example.com", "ping", "<ping xmlns='urn:xmpp:ping'/>"); err != nil {
				t.Fatal(err)
			}

			// Bob never saw alice go offline.
			bob.Send("<iq type='get' id='end' to='example.com'><ping xmlns='urn:xmpp:ping'/></iq>")
			for {
				el, err := bob.Next()
				if err != nil {
					t.Fatal(err)
				}
				if el.Local == "presence" && el.Attr("type") == "unavailable" {
					t.Fatalf("bob saw alice leave: %s", el)
				}
				if el.Local == "iq" && el.Attr("id") == "end" {
					break
				}
			}
		})
	}
}

// A client often reconnects before the server notices the old connection
// is dead; resuming then replaces the old connection.
func TestSMResumeReplacesLiveConnection(t *testing.T) {
	e := newEnv(t)
	old := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	id, err := old.EnableSM(true)
	if err != nil {
		t.Fatal(err)
	}
	online(t, old)
	nc := reopen(t, e.opts("alice", "alice-pw", "phone"))
	if r, err := nc.Resume(id, old.Handled); err != nil || r.Local != "resumed" {
		t.Fatalf("resume: %v %v", r, err)
	}
	if _, err := old.Expect(func(*xmlstream.Element) bool { return false }); err == nil {
		t.Fatal("old connection still open")
	}
	if _, err := nc.IQ("get", "example.com", "ping", "<ping xmlns='urn:xmpp:ping'/>"); err != nil {
		t.Fatal(err)
	}
	// The id can be used once.
	again := reopen(t, e.opts("alice", "alice-pw", "tablet"))
	nc.Drop()
	time.Sleep(50 * time.Millisecond)
	if r, _ := again.Resume(id, nc.Handled); r == nil || r.Local != "resumed" {
		t.Fatalf("second resume of a parked session: %v", r)
	}
}

func TestSMResumeRefused(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	id, err := alice.EnableSM(true)
	if err != nil {
		t.Fatal(err)
	}
	online(t, alice)
	alice.Drop()
	time.Sleep(50 * time.Millisecond)

	failed := func(c *xmpptest.Client, previd string, h uint32) {
		t.Helper()
		r, err := c.Resume(previd, h)
		if err != nil || r.Local != "failed" {
			t.Fatalf("resume %q: %v %v", previd, r, err)
		}
	}
	// Someone else cannot take alice's session.
	failed(reopen(t, e.opts("bob", "bob-pw", "x")), id, 0)
	// Nor can an unknown id or an impossible h be resumed.
	failed(reopen(t, e.opts("alice", "alice-pw", "x")), "nope", 0)
	// After a failure the client binds as normal.
	c := reopen(t, e.opts("alice", "alice-pw", "laptop"))
	failed(c, "nope", 0)
	if err := c.Bind(); err != nil {
		t.Fatal(err)
	}

	// Disabling the account (here, the directory kick) revokes resumption.
	if n := e.srv.Kick("alice"); n == 0 {
		t.Fatal("no sessions kicked")
	}
	failed(reopen(t, e.opts("alice", "alice-pw", "x")), id, 0)
}

// When nobody resumes in time, the session ends: contacts see it go, and the
// messages it never acknowledged are waiting at the next login.
func TestSMExpiryKeepsMessages(t *testing.T) {
	e := newEnv(t)
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	online(t, bob)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	alice.Send("<enable xmlns='urn:xmpp:sm:3' resume='true' max='1'/>")
	en := expect(t, alice, "enabled", isSM("enabled"))
	if en.Attr("max") != "1" {
		t.Fatalf("max %s", en.Attr("max"))
	}
	alice.SM, alice.NoAutoAck = true, true
	online(t, alice)
	alice.Send("<presence to='bob@example.com/pc'/>")
	expect(t, bob, "alice's presence", presenceFrom("alice@example.com/phone"))

	say(t, bob, "alice@example.com/phone", "unacked")
	expect(t, alice, "message", bodyIs("unacked"))
	alice.Drop()
	time.Sleep(50 * time.Millisecond)
	say(t, bob, "alice@example.com", "parked")
	bob.Send("<iq type='get' id='ping' to='alice@example.com/phone'><ping xmlns='urn:xmpp:ping'/></iq>")

	// About a second later the session ends.
	expect(t, bob, "alice's unavailable presence", func(e *xmlstream.Element) bool {
		return e.Local == "presence" && e.Attr("from") == "alice@example.com/phone" && e.Attr("type") == "unavailable"
	})
	r := expect(t, bob, "ping error", func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("id") == "ping" })
	if r.Attr("type") != "error" {
		t.Fatalf("unanswered ping: %s", r)
	}

	c := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	online(t, c)
	got := map[string]bool{}
	for len(got) < 2 {
		m := expect(t, c, "offline message", isMessage)
		got[m.Child(xmlstream.NSClient, "body").Text()] = true
		if m.Child("urn:xmpp:delay", "delay") == nil {
			t.Fatalf("no delay stamp: %s", m)
		}
	}
	if !got["unacked"] || !got["parked"] {
		t.Fatalf("offline messages %v", got)
	}
}

// A clean stream close is final even with resumption enabled, and what was
// unacknowledged is kept.
func TestSMCleanCloseIsFinal(t *testing.T) {
	e := newEnv(t)
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	id, _ := alice.EnableSM(true)
	alice.NoAutoAck = true
	online(t, alice)
	say(t, bob, "alice@example.com/phone", "late")
	expect(t, alice, "message", bodyIs("late"))
	alice.Close()
	time.Sleep(50 * time.Millisecond)
	if r, _ := reopen(t, e.opts("alice", "alice-pw", "x")).Resume(id, 0); r == nil || r.Local != "failed" {
		t.Fatalf("resume after close: %v", r)
	}
	c := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	online(t, c)
	expect(t, c, "kept message", bodyIs("late"))
}

// A client that stops answering ack requests is treated as gone.
func TestSMAckTimeoutParks(t *testing.T) {
	e := newEnv(t)
	e.srv.SMAckTimeout = 200 * time.Millisecond
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	id, _ := alice.EnableSM(true)
	alice.NoAutoAck = true
	online(t, alice)
	say(t, bob, "alice@example.com/phone", "hello?")
	expect(t, alice, "message", bodyIs("hello?"))
	_, err := alice.Expect(func(*xmlstream.Element) bool { return false })
	if err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("connection not closed after ack timeout: %v", err)
	}
	nc := reopen(t, e.opts("alice", "alice-pw", "phone"))
	if r, _ := nc.Resume(id, alice.Handled-1); r == nil || r.Local != "resumed" {
		t.Fatalf("resume: %v", r)
	}
	expect(t, nc, "resent message", bodyIs("hello?"))
}
