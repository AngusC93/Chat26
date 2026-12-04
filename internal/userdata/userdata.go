// Package userdata stores small per-account documents: the vCard, and later
// private XML and PEP items. Values are opaque bytes, keyed by the owner's
// bare JID, a kind and a key.
package userdata

import (
	"context"
	"sync"
)

// Store persists per-account documents.
type Store interface {
	Get(ctx context.Context, owner, kind, key string) ([]byte, bool, error)
	Put(ctx context.Context, owner, kind, key string, value []byte) error
	Delete(ctx context.Context, owner, kind, key string) error
	// List returns every key and value of one kind.
	List(ctx context.Context, owner, kind string) (map[string][]byte, error)
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[[3]string][]byte
}

func NewMemory() *Memory { return &Memory{m: map[[3]string][]byte{}} }

func (m *Memory) Get(_ context.Context, owner, kind, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.m[[3]string{owner, kind, key}]
	return append([]byte(nil), v...), ok, nil
}

func (m *Memory) Put(_ context.Context, owner, kind, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[[3]string{owner, kind, key}] = append([]byte(nil), value...)
	return nil
}

func (m *Memory) Delete(_ context.Context, owner, kind, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, [3]string{owner, kind, key})
	return nil
}

func (m *Memory) List(_ context.Context, owner, kind string) (map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]byte{}
	for k, v := range m.m {
		if k[0] == owner && k[1] == kind {
			out[k[2]] = append([]byte(nil), v...)
		}
	}
	return out, nil
}
