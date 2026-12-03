// Package roster stores contact lists (RFC 6121 §2).
package roster

import (
	"context"
	"slices"
	"sort"
	"sync"
)

// Item is one roster entry. Subscription is none|to|from|both; Ask is "" or
// "subscribe". Clients can only change Name and Groups; the subscription
// state machine (phase 5) owns Subscription and Ask.
type Item struct {
	JID          string
	Name         string
	Subscription string
	Ask          string
	Groups       []string
}

// Store persists rosters keyed by the owner's bare JID.
type Store interface {
	Get(ctx context.Context, owner string) ([]Item, error)
	// SetNameGroups creates the item if needed (subscription none) and sets
	// its name and groups. It returns the stored item.
	SetNameGroups(ctx context.Context, owner, contact, name string, groups []string) (Item, error)
	// Remove deletes the item and reports whether it existed.
	Remove(ctx context.Context, owner, contact string) (bool, error)
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string]map[string]Item
}

func NewMemory() *Memory { return &Memory{m: map[string]map[string]Item{}} }

func (m *Memory) Get(_ context.Context, owner string) ([]Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Item
	for _, it := range m.m[owner] {
		it.Groups = slices.Clone(it.Groups)
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].JID < out[j].JID })
	return out, nil
}

func (m *Memory) SetNameGroups(_ context.Context, owner, contact, name string, groups []string) (Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m[owner] == nil {
		m.m[owner] = map[string]Item{}
	}
	it, ok := m.m[owner][contact]
	if !ok {
		it = Item{JID: contact, Subscription: "none"}
	}
	it.Name, it.Groups = name, slices.Clone(groups)
	m.m[owner][contact] = it
	return it, nil
}

func (m *Memory) Remove(_ context.Context, owner, contact string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.m[owner][contact]
	delete(m.m[owner], contact)
	return ok, nil
}
