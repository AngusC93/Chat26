package roster

import (
	"context"
	"slices"
	"testing"
)

type fakeShared map[string][]Item

func (f fakeShared) SharedItems(owner string) []Item { return f[owner] }
func (f fakeShared) SharedItem(owner, contact string) (Item, bool) {
	for _, it := range f[owner] {
		if it.JID == contact {
			return it, true
		}
	}
	return Item{}, false
}

func TestMerged(t *testing.T) {
	ctx := context.Background()
	mem := NewMemory()
	m := Merged{Store: mem, Shared: fakeShared{"a@x": {
		{JID: "b@x", Name: "Bob", Subscription: "both", Groups: []string{"Staff"}, Shared: true},
		{JID: "c@x", Name: "Carol", Subscription: "both", Groups: []string{"Staff"}, Shared: true},
	}}}
	mem.Put(ctx, "a@x", Item{JID: "b@x", Name: "Bobby", Subscription: "to", Groups: []string{"Friends"}})
	mem.Put(ctx, "a@x", Item{JID: "d@x", Subscription: "none"})

	items, err := m.Get(ctx, "a@x")
	if err != nil || len(items) != 3 {
		t.Fatalf("Get: %+v %v", items, err)
	}
	b := items[0]
	if b.JID != "b@x" || b.Name != "Bobby" || b.Subscription != "both" || !b.Shared || !slices.Equal(b.Groups, []string{"Friends", "Staff"}) {
		t.Fatalf("merged b: %+v", b)
	}
	if items[1].JID != "c@x" || items[1].Name != "Carol" || items[2].JID != "d@x" || items[2].Shared {
		t.Fatalf("items: %+v", items)
	}
	if it, ok, _ := m.Item(ctx, "a@x", "c@x"); !ok || !it.Shared {
		t.Fatalf("Item c: %+v %v", it, ok)
	}
	// The stored item is untouched.
	if it, _, _ := mem.Item(ctx, "a@x", "b@x"); it.Subscription != "to" || it.Shared {
		t.Fatalf("stored: %+v", it)
	}
	if it, err := m.SetNameGroups(ctx, "a@x", "c@x", "Caz", nil); err != nil || it.Name != "Caz" || !it.Shared {
		t.Fatalf("SetNameGroups: %+v %v", it, err)
	}
}
