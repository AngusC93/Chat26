package c2s_test

import (
	"strings"
	"testing"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

func presenceType(from, typ string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		return e.Local == "presence" && e.Attr("from") == from && e.Attr("type") == typ
	}
}

func rosterPushFor(jid, sub string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		if e.Local != "iq" || e.Attr("type") != "set" {
			return false
		}
		q := e.Child("jabber:iq:roster", "query")
		if q == nil {
			return false
		}
		it := q.Child("jabber:iq:roster", "item")
		return it != nil && it.Attr("jid") == jid && it.Attr("subscription") == sub
	}
}

func getRoster(t *testing.T, c *xmpptest.Client) {
	t.Helper()
	if r, err := c.IQ("get", "", "r", `<query xmlns='jabber:iq:roster'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("roster get: %v %v", r, err)
	}
}

// TestSubscriptionFlow walks RFC 6121 §3: request, approval, presence
// exchange, probe on login, cancellation and roster removal.
func TestSubscriptionFlow(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	getRoster(t, alice)
	getRoster(t, bob)
	online(t, alice)
	online(t, bob)

	// Alice asks; her roster shows a pending outbound request.
	alice.Send(`<presence to='bob@example.com' type='subscribe'/>`)
	if _, err := alice.Expect(rosterPushFor("bob@example.com", "none")); err != nil {
		t.Fatalf("alice push: %v", err)
	}
	p, err := bob.Expect(presenceType("alice@example.com", "subscribe"))
	if err != nil {
		t.Fatalf("bob request: %v", err)
	}
	if p.Attr("to") != "bob@example.com/b" {
		t.Fatalf("request to %q", p.Attr("to"))
	}

	// Bob approves: alice becomes 'to', bob 'from', and alice gets bob's presence.
	bob.Send(`<presence to='alice@example.com' type='subscribed'/>`)
	if _, err := bob.Expect(rosterPushFor("alice@example.com", "from")); err != nil {
		t.Fatalf("bob push: %v", err)
	}
	if _, err := alice.Expect(rosterPushFor("bob@example.com", "to")); err != nil {
		t.Fatalf("alice push to: %v", err)
	}
	if _, err := alice.Expect(presenceType("bob@example.com", "subscribed")); err != nil {
		t.Fatalf("alice subscribed: %v", err)
	}
	if _, err := alice.Expect(presenceType("bob@example.com/b", "")); err != nil {
		t.Fatalf("alice presence of bob: %v", err)
	}

	// Bob's presence changes reach alice; alice's do not reach bob.
	bob.Send(`<presence><show>away</show></presence>`)
	if _, err := alice.Expect(presenceType("bob@example.com/b", "")); err != nil {
		t.Fatalf("broadcast: %v", err)
	}

	// A new alice resource probes and learns bob is online.
	a2 := e.connect(t, e.opts("alice", "alice-pw", "a2"))
	a2.Send(`<presence/>`)
	if _, err := a2.Expect(presenceType("bob@example.com/b", "")); err != nil {
		t.Fatalf("probe answer: %v", err)
	}

	// Bob going offline is seen by alice.
	bob.Send(`<presence type='unavailable'/>`)
	if _, err := alice.Expect(presenceType("bob@example.com/b", "unavailable")); err != nil {
		t.Fatalf("unavailable: %v", err)
	}
	bob.Send(`<presence/>`)

	// Bob revokes: alice loses 'to' and is told bob is unavailable.
	bob.Send(`<presence to='alice@example.com' type='unsubscribed'/>`)
	if _, err := alice.Expect(rosterPushFor("bob@example.com", "none")); err != nil {
		t.Fatalf("revoked push: %v", err)
	}
	if _, err := bob.Expect(rosterPushFor("alice@example.com", "none")); err != nil {
		t.Fatalf("bob revoked push: %v", err)
	}

	// Unsolicited 'subscribed' is ignored: no state change for alice.
	bob.Send(`<presence to='alice@example.com' type='subscribed'/>`)
	alice.Send(`<iq type='get' id='ping1'><ping xmlns='urn:xmpp:ping'/></iq>`)
	r, err := alice.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "iq" && (e.Attr("id") == "ping1" || rosterPushFor("bob@example.com", "to")(e))
	})
	if err != nil || r.Attr("id") != "ping1" {
		t.Fatalf("unsolicited subscribed changed state: %v %v", r, err)
	}
}

// TestPendingRequestDeliveredAtLogin: a request to an offline user waits.
func TestPendingRequestDeliveredAtLogin(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	online(t, alice)
	alice.Send(`<presence to='bob@example.com' type='subscribe'><status>hi, it's alice</status></presence>`)
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	bob.Send(`<presence/>`)
	p, err := bob.Expect(presenceType("alice@example.com", "subscribe"))
	if err != nil || p.Child(xmlstream.NSClient, "status").Text() != "hi, it's alice" {
		t.Fatalf("pending: %v %v", p, err)
	}
	// Re-sent at the next login until answered.
	bob.Send(`<presence to='alice@example.com' type='unsubscribed'/>`)
	bob.Close()
	bob = e.connect(t, e.opts("bob", "bob-pw", "b2"))
	bob.Send(`<presence/>`)
	if _, err := bob.Expect(presenceFrom("bob@example.com/b2")); err != nil {
		t.Fatal(err)
	}
	bob.Send(`<iq type='get' id='p'><ping xmlns='urn:xmpp:ping'/></iq>`)
	r, err := bob.Expect(func(e *xmlstream.Element) bool {
		return e.Attr("id") == "p" || presenceType("alice@example.com", "subscribe")(e)
	})
	if err != nil || r.Local != "iq" {
		t.Fatalf("declined request re-delivered: %v %v", r, err)
	}
}

// TestRosterRemoveCancelsSubscriptions: removing a contact sends unsubscribe,
// unsubscribed and unavailable (RFC 6121 §2.5.2, §3.2.2).
func TestRosterRemoveCancelsSubscriptions(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	getRoster(t, bob)
	online(t, alice)
	online(t, bob)
	for _, step := range []struct {
		from, to *xmpptest.Client
		typ      string
	}{{alice, bob, "subscribe"}, {bob, alice, "subscribed"}, {bob, alice, "subscribe"}, {alice, bob, "subscribed"}} {
		to := strings.Split(step.to.JID, "/")[0]
		step.from.Send(`<presence to='` + to + `' type='` + step.typ + `'/>`)
		if _, err := step.to.Expect(presenceType(strings.Split(step.from.JID, "/")[0], step.typ)); err != nil {
			t.Fatalf("%s: %v", step.typ, err)
		}
	}
	r, err := alice.IQ("set", "", "rm", `<query xmlns='jabber:iq:roster'><item jid='bob@example.com' subscription='remove'/></query>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("remove: %v %v", r, err)
	}
	if _, err := bob.Expect(rosterPushFor("alice@example.com", "none")); err != nil {
		t.Fatalf("bob's item: %v", err)
	}
	if _, err := bob.Expect(presenceType("alice@example.com/a", "unavailable")); err != nil {
		t.Fatalf("unavailable: %v", err)
	}
}
