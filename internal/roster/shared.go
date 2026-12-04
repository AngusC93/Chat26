package roster

import (
	"context"
	"slices"
	"sort"
)

// SharedSource supplies directory-managed contacts (shared roster groups).
// Both lookups take bare JIDs; contacts come back with subscription both.
type SharedSource interface {
	SharedItems(owner string) []Item
	SharedItem(owner, contact string) (Item, bool)
}

// Merged is a Store whose reads include shared contacts. A shared contact
// that is also in the personal roster keeps the user's name and groups and
// gains the shared groups; its subscription is always both. Writes go to
// the personal roster only, so shared items cost no storage, and a group
// of n members needs no n² rows.
type Merged struct {
	Store
	Shared SharedSource
}

func merge(personal, shared Item) Item {
	it := personal
	it.Subscription, it.Ask, it.Shared = "both", "", true
	if it.Name == "" {
		it.Name = shared.Name
	}
	it.Groups = slices.Clone(it.Groups)
	for _, g := range shared.Groups {
		if !slices.Contains(it.Groups, g) {
			it.Groups = append(it.Groups, g)
		}
	}
	return it
}

func (m Merged) Get(ctx context.Context, owner string) ([]Item, error) {
	items, err := m.Store.Get(ctx, owner)
	if err != nil || m.Shared == nil {
		return items, err
	}
	shared := m.Shared.SharedItems(owner)
	if len(shared) == 0 {
		return items, nil
	}
	idx := make(map[string]int, len(items))
	for i, it := range items {
		idx[it.JID] = i
	}
	for _, s := range shared {
		if i, ok := idx[s.JID]; ok {
			items[i] = merge(items[i], s)
		} else {
			items = append(items, s)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].JID < items[j].JID })
	return items, nil
}

func (m Merged) Item(ctx context.Context, owner, contact string) (Item, bool, error) {
	it, ok, err := m.Store.Item(ctx, owner, contact)
	if err != nil || m.Shared == nil {
		return it, ok, err
	}
	s, shared := m.Shared.SharedItem(owner, contact)
	switch {
	case shared && ok:
		return merge(it, s), true, nil
	case shared:
		return s, true, nil
	}
	return it, ok, nil
}

// SetNameGroups returns the merged view of the item it wrote.
func (m Merged) SetNameGroups(ctx context.Context, owner, contact, name string, groups []string) (Item, error) {
	it, err := m.Store.SetNameGroups(ctx, owner, contact, name, groups)
	if err != nil || m.Shared == nil {
		return it, err
	}
	if s, ok := m.Shared.SharedItem(owner, contact); ok {
		return merge(it, s), nil
	}
	return it, nil
}
