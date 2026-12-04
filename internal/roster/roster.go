// Package roster stores contact lists (RFC 6121 §2).
package roster

import (
	"context"
	"slices"
	"sort"
	"sync"
)

// Item is one roster entry. Subscription is none|to|from|both; Ask is "" or
// "subscribe". Clients can only change Name and Groups; the server's
// subscription state machine owns Subscription and Ask.
type Item struct {
	JID          string
	Name         string
	Subscription string
	Ask          string
	Groups       []string
	// Shared marks an item that comes from a shared roster group: its
	// subscription is managed by the directory, not the users.
	Shared bool
}

// Store persists rosters keyed by the owner's bare JID.
type Store interface {
	Get(ctx context.Context, owner string) ([]Item, error)
	// SetNameGroups creates the item if needed (subscription none) and sets
	// its name and groups. It returns the stored item.
	SetNameGroups(ctx context.Context, owner, contact, name string, groups []string) (Item, error)
	// Remove deletes the item and reports whether it existed.
	Remove(ctx context.Context, owner, contact string) (bool, error)
	// Item returns one item.
	Item(ctx context.Context, owner, contact string) (Item, bool, error)
	// Put creates or replaces an item, subscription state included.
	Put(ctx context.Context, owner string, it Item) error

	// Subscription requests waiting for the owner (RFC 6121 §3.1.3).
	AddPending(ctx context.Context, owner, contact string, stanza []byte) error
	RemovePending(ctx context.Context, owner, contact string) (bool, error)
	Pending(ctx context.Context, owner string) ([]Pending, error)
}

// Pending is a subscription request the owner has not answered.
type Pending struct {
	Contact string
	Stanza  []byte
}

// HasTo reports whether the owner receives the contact's presence.
func (it Item) HasTo() bool { return it.Subscription == "to" || it.Subscription == "both" }

// HasFrom reports whether the contact receives the owner's presence.
func (it Item) HasFrom() bool { return it.Subscription == "from" || it.Subscription == "both" }

// Sub builds a subscription state from its two directions.
func Sub(to, from bool) string {
	switch {
	case to && from:
		return "both"
	case to:
		return "to"
	case from:
		return "from"
	}
	return "none"
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu      sync.Mutex
	m       map[string]map[string]Item
	pending map[string]map[string][]byte
}

func NewMemory() *Memory {
	return &Memory{m: map[string]map[string]Item{}, pending: map[string]map[string][]byte{}}
}

func (m *Memory) Item(_ context.Context, owner, contact string) (Item, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.m[owner][contact]
	it.Groups = slices.Clone(it.Groups)
	return it, ok, nil
}

func (m *Memory) Put(_ context.Context, owner string, it Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m[owner] == nil {
		m.m[owner] = map[string]Item{}
	}
	it.Groups = slices.Clone(it.Groups)
	m.m[owner][it.JID] = it
	return nil
}

func (m *Memory) AddPending(_ context.Context, owner, contact string, stanza []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending[owner] == nil {
		m.pending[owner] = map[string][]byte{}
	}
	m.pending[owner][contact] = slices.Clone(stanza)
	return nil
}

func (m *Memory) RemovePending(_ context.Context, owner, contact string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.pending[owner][contact]
	delete(m.pending[owner], contact)
	return ok, nil
}

func (m *Memory) Pending(_ context.Context, owner string) ([]Pending, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Pending
	for c, s := range m.pending[owner] {
		out = append(out, Pending{Contact: c, Stanza: slices.Clone(s)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Contact < out[j].Contact })
	return out, nil
}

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
