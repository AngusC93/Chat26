// Package pep stores personal eventing nodes (XEP-0163): per-account
// pubsub nodes and their items.
package pep

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Access models a node can have. "roster" is treated like "presence":
// rosters here have no per-group access lists.
const (
	AccessPresence  = "presence"
	AccessOpen      = "open"
	AccessRoster    = "roster"
	AccessWhitelist = "whitelist" // the owner only
)

// Node is a node's configuration.
type Node struct {
	Name     string
	Access   string
	MaxItems int // 0 means no limit beyond MaxItemsCap
}

// MaxItemsCap bounds any node, "max" included.
const MaxItemsCap = 1000

// Limit returns the effective item limit.
func (n Node) Limit() int {
	if n.MaxItems <= 0 || n.MaxItems > MaxItemsCap {
		return MaxItemsCap
	}
	return n.MaxItems
}

// Item is a published item. Payload is the item's XML child.
type Item struct {
	ID        string
	Payload   []byte
	Published time.Time
}

// NodeItems is a node and its items, oldest first.
type NodeItems struct {
	Node
	Items []Item
}

// Store persists PEP data keyed by the owner's bare JID.
type Store interface {
	Load(ctx context.Context, owner string) ([]NodeItems, error)
	PutNode(ctx context.Context, owner string, n Node) error
	DeleteNode(ctx context.Context, owner, node string) error
	// PutItem stores it as the node's newest item (replacing one with the
	// same ID) and drops the oldest beyond limit.
	PutItem(ctx context.Context, owner, node string, it Item, limit int) error
	DeleteItem(ctx context.Context, owner, node, id string) error
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string]map[string]*NodeItems
}

func NewMemory() *Memory { return &Memory{m: map[string]map[string]*NodeItems{}} }

func (m *Memory) Load(_ context.Context, owner string) ([]NodeItems, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []NodeItems
	for _, n := range m.m[owner] {
		out = append(out, NodeItems{Node: n.Node, Items: slices.Clone(n.Items)})
	}
	return out, nil
}

func (m *Memory) PutNode(_ context.Context, owner string, n Node) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m[owner] == nil {
		m.m[owner] = map[string]*NodeItems{}
	}
	if cur := m.m[owner][n.Name]; cur != nil {
		cur.Node = n
	} else {
		m.m[owner][n.Name] = &NodeItems{Node: n}
	}
	return nil
}

func (m *Memory) DeleteNode(_ context.Context, owner, node string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m[owner], node)
	return nil
}

func (m *Memory) PutItem(_ context.Context, owner, node string, it Item, limit int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.m[owner][node]
	if n == nil {
		return nil
	}
	n.Items = slices.DeleteFunc(n.Items, func(x Item) bool { return x.ID == it.ID })
	n.Items = append(n.Items, it)
	if len(n.Items) > limit {
		n.Items = n.Items[len(n.Items)-limit:]
	}
	return nil
}

func (m *Memory) DeleteItem(_ context.Context, owner, node, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := m.m[owner][node]; n != nil {
		n.Items = slices.DeleteFunc(n.Items, func(x Item) bool { return x.ID == id })
	}
	return nil
}
