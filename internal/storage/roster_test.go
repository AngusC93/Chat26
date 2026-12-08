package storage

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/roster"
)

// The same behavioural test runs against the memory and Postgres stores.
func testRosterStore(t *testing.T, s roster.Store) {
	ctx := context.Background()
	owner := "alice@example.com"
	if items, err := s.Get(ctx, owner); err != nil || len(items) != 0 {
		t.Fatalf("empty roster: %v %v", items, err)
	}
	it, err := s.SetNameGroups(ctx, owner, "bob@example.com", "Bob", []string{"Friends", "Work"})
	if err != nil || it.Subscription != "none" || it.Name != "Bob" {
		t.Fatalf("set: %+v %v", it, err)
	}
	if _, err := s.SetNameGroups(ctx, owner, "bob@example.com", "Robert", nil); err != nil {
		t.Fatal(err)
	}
	s.SetNameGroups(ctx, owner, "carol@example.com", "", []string{"Work"})
	items, err := s.Get(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	want := []roster.Item{
		{JID: "bob@example.com", Name: "Robert", Subscription: "none", Groups: []string{}},
		{JID: "carol@example.com", Subscription: "none", Groups: []string{"Work"}},
	}
	for i := range items {
		if items[i].Groups == nil {
			items[i].Groups = []string{}
		}
	}
	if !reflect.DeepEqual(items, want) {
		t.Fatalf("got %+v\nwant %+v", items, want)
	}
	if ok, _ := s.Remove(ctx, owner, "bob@example.com"); !ok {
		t.Fatal("remove existing returned false")
	}
	if ok, _ := s.Remove(ctx, owner, "bob@example.com"); ok {
		t.Fatal("remove missing returned true")
	}
	if other, _ := s.Get(ctx, "bob@example.com"); len(other) != 0 {
		t.Fatal("rosters leak between owners")
	}

	// Subscription state.
	if _, ok, err := s.Item(ctx, owner, "dave@example.com"); ok || err != nil {
		t.Fatalf("missing item: %v %v", ok, err)
	}
	if err := s.Put(ctx, owner, roster.Item{JID: "dave@example.com", Name: "Dave", Subscription: "to", Ask: "subscribe"}); err != nil {
		t.Fatal(err)
	}
	var ok bool
	it, ok, err = s.Item(ctx, owner, "dave@example.com")
	if !ok || err != nil || it.Subscription != "to" || it.Ask != "subscribe" || it.Name != "Dave" || !it.HasTo() || it.HasFrom() {
		t.Fatalf("put/item: %+v %v %v", it, ok, err)
	}
	// SetNameGroups keeps the subscription state.
	it, _ = s.SetNameGroups(ctx, owner, "dave@example.com", "D", nil)
	if it.Subscription != "to" || it.Ask != "subscribe" {
		t.Fatalf("set name lost state: %+v", it)
	}

	// Pending requests.
	if err := s.AddPending(ctx, owner, "eve@example.com", []byte("<presence type='subscribe'/>")); err != nil {
		t.Fatal(err)
	}
	s.AddPending(ctx, owner, "eve@example.com", []byte("<presence type='subscribe' id='2'/>")) // replaces
	ps, err := s.Pending(ctx, owner)
	if err != nil || len(ps) != 1 || ps[0].Contact != "eve@example.com" || string(ps[0].Stanza) != "<presence type='subscribe' id='2'/>" {
		t.Fatalf("pending: %+v %v", ps, err)
	}
	if items, _ := s.Get(ctx, owner); len(items) != 2 {
		t.Fatalf("a pending request must not be a roster item: %+v", items)
	}
	if ok, _ := s.RemovePending(ctx, owner, "eve@example.com"); !ok {
		t.Fatal("remove pending")
	}
	if ps, _ := s.Pending(ctx, owner); len(ps) != 0 {
		t.Fatalf("pending after remove: %+v", ps)
	}
}

func TestRosterMemory(t *testing.T)   { testRosterStore(t, roster.NewMemory()) }
func TestRosterPostgres(t *testing.T) { testRosterStore(t, NewRosterStore(testPool(t))) }
func TestRosterPostgresSealed(t *testing.T) {
	k := filepath.Join(t.TempDir(), "key")
	os.WriteFile(k, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	sl, _ := config.LoadSealer(k)
	s := NewRosterStore(testPool(t))
	s.Cipher, _ = NewCipher(sl)
	testRosterStore(t, s)
}
