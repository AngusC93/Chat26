// Package offline stores messages for users with no available resource
// (RFC 6121 §8.5.2, XEP-0160).
package offline

import (
	"context"
	"sync"
)

// Message is a stored stanza, already stamped with its delay.
type Message struct {
	ID     int64
	Stanza []byte
}

// Store persists offline messages, keyed by the owner's bare JID.
type Store interface {
	// Add stores stanza unless owner already has max messages; it reports
	// whether it stored it.
	Add(ctx context.Context, owner string, stanza []byte, max int) (bool, error)
	// List returns the owner's messages, oldest first.
	List(ctx context.Context, owner string) ([]Message, error)
	// Delete removes the owner's messages with ID <= upTo.
	Delete(ctx context.Context, owner string, upTo int64) error
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu   sync.Mutex
	next int64
	m    map[string][]Message
}

func NewMemory() *Memory { return &Memory{m: map[string][]Message{}} }

func (m *Memory) Add(_ context.Context, owner string, stanza []byte, max int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.m[owner]) >= max {
		return false, nil
	}
	m.next++
	m.m[owner] = append(m.m[owner], Message{ID: m.next, Stanza: append([]byte(nil), stanza...)})
	return true, nil
}

func (m *Memory) List(_ context.Context, owner string) ([]Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Message(nil), m.m[owner]...), nil
}

func (m *Memory) Delete(_ context.Context, owner string, upTo int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := m.m[owner][:0]
	for _, msg := range m.m[owner] {
		if msg.ID > upTo {
			keep = append(keep, msg)
		}
	}
	if len(keep) == 0 {
		delete(m.m, owner)
	} else {
		m.m[owner] = keep
	}
	return nil
}
