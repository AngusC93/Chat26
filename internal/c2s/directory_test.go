package c2s_test

import (
	"errors"
	"sync"
	"testing"

	"xmppd/internal/roster"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

type switchShared struct {
	mu sync.Mutex
	on bool
}

func (s *switchShared) item(owner string) (roster.Item, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	other := map[string]string{"alice@example.com": "bob@example.com", "bob@example.com": "alice@example.com"}[owner]
	if !s.on || other == "" {
		return roster.Item{}, false
	}
	return roster.Item{JID: other, Name: "Colleague", Subscription: "both", Groups: []string{"Staff"}, Shared: true}, true
}

func (s *switchShared) SharedItems(owner string) []roster.Item {
	if it, ok := s.item(owner); ok {
		return []roster.Item{it}
	}
	return nil
}

func (s *switchShared) SharedItem(owner, contact string) (roster.Item, bool) {
	it, ok := s.item(owner)
	return it, ok && it.JID == contact
}

func TestSharedRosterGroups(t *testing.T) {
	e := newEnv(t)
	shared := &switchShared{}
	e.srv.Roster = roster.Merged{Store: roster.NewMemory(), Shared: shared}
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	getRoster(t, alice)
	getRoster(t, bob)
	online(t, alice)
	online(t, bob)

	// The directory puts them in a group: both get the item and each other's presence.
	shared.mu.Lock()
	shared.on = true
	shared.mu.Unlock()
	e.srv.SharedChanged("alice@example.com", []string{"bob@example.com"})
	e.srv.SharedChanged("bob@example.com", []string{"alice@example.com"})
	if _, err := alice.Expect(rosterPushFor("bob@example.com", "both")); err != nil {
		t.Fatalf("push: %v", err)
	}
	if _, err := alice.Expect(presenceType("bob@example.com/b", "")); err != nil {
		t.Fatalf("presence: %v", err)
	}
	if _, err := bob.Expect(presenceType("alice@example.com/a", "")); err != nil {
		t.Fatalf("presence: %v", err)
	}

	// Users cannot remove or cancel a shared contact.
	r, err := alice.IQ("set", "", "rm", `<query xmlns='jabber:iq:roster'><item jid='bob@example.com' subscription='remove'/></query>`)
	if err != nil || r.Attr("type") != "error" || !hasChild(r, "not-allowed") {
		t.Fatalf("remove: %v %v", r, err)
	}
	alice.Send(`<presence to='bob@example.com' type='unsubscribed'/>`)
	bob.Send(`<presence><status>still here</status></presence>`)
	if _, err := alice.Expect(presenceType("bob@example.com/b", "")); err != nil {
		t.Fatalf("presence after unsubscribed: %v", err)
	}

	// A new resource gets it with the roster and by probe.
	a2 := e.connect(t, e.opts("alice", "alice-pw", "a2"))
	r, err = a2.IQ("get", "", "g", `<query xmlns='jabber:iq:roster'/>`)
	if err != nil || r.Child("jabber:iq:roster", "query").Child("jabber:iq:roster", "item").Attr("subscription") != "both" {
		t.Fatalf("roster: %v %v", r, err)
	}
	a2.Send(`<presence/>`)
	if _, err := a2.Expect(presenceType("bob@example.com/b", "")); err != nil {
		t.Fatalf("probe: %v", err)
	}

	// The group goes away: the item is removed and presence stops.
	shared.mu.Lock()
	shared.on = false
	shared.mu.Unlock()
	e.srv.SharedChanged("alice@example.com", []string{"bob@example.com"})
	e.srv.SharedChanged("bob@example.com", []string{"alice@example.com"})
	if _, err := alice.Expect(rosterPushFor("bob@example.com", "remove")); err != nil {
		t.Fatalf("remove push: %v", err)
	}
	if _, err := alice.Expect(presenceType("bob@example.com/b", "unavailable")); err != nil {
		t.Fatalf("unavailable: %v", err)
	}

	// Disabled in the directory: disconnected.
	if n := e.srv.Kick("bob"); n != 1 {
		t.Fatalf("kicked %d sessions", n)
	}
	_, err = bob.Expect(func(*xmlstream.Element) bool { return false })
	var se *xmpptest.StreamError
	if !errors.As(err, &se) || se.Condition != "not-authorized" {
		t.Fatalf("kick: %v", err)
	}
}

func hasChild(e *xmlstream.Element, local string) bool {
	for _, c := range e.Elements() {
		if c.Local == local || hasChild(c, local) {
			return true
		}
	}
	return false
}
