package storage

import (
	"context"
	"reflect"
	"testing"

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
}

func TestRosterMemory(t *testing.T)   { testRosterStore(t, roster.NewMemory()) }
func TestRosterPostgres(t *testing.T) { testRosterStore(t, NewRosterStore(testPool(t))) }
