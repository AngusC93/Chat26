// Package router holds the session table and applies the RFC 6121 §8
// delivery rules.
//
// There is no central router goroutine. Routing is a function call made from
// the sender's reader goroutine that ends in a non-blocking push onto the
// recipient session's queue.
package router

import (
	"hash/maphash"
	"sync"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
)

// Session is a bound client session as the router sees it.
type Session interface {
	JID() jid.JID
	// Deliver queues s without blocking. It returns false if the session is
	// closed or its queue is full.
	Deliver(s *stanza.Stanza) bool
	// Priority is the priority from the latest available presence.
	Priority() int
	// Available reports whether the session has sent available presence.
	Available() bool
	// Kick ends the session with the given stream error condition.
	Kick(condition string)
}

const numShards = 64

// Table maps bare JIDs to their bound sessions.
type Table struct {
	seed   maphash.Seed
	shards [numShards]shard
}

type shard struct {
	mu sync.RWMutex
	// m holds immutable slices: writers replace a slice instead of modifying
	// it, so readers can use what they got after releasing the lock.
	m map[string][]Session
}

// NewTable creates an empty session table.
func NewTable() *Table {
	t := &Table{seed: maphash.MakeSeed()}
	for i := range t.shards {
		t.shards[i].m = make(map[string][]Session)
	}
	return t
}

func (t *Table) shard(bare string) *shard {
	return &t.shards[maphash.String(t.seed, bare)%numShards]
}

// Bind adds s. If a session with the same full JID exists it is replaced and
// returned, so the caller can kick it (RFC 6120 §7.7.2.2, "override").
func (t *Table) Bind(s Session) (replaced Session) {
	full := s.JID()
	bare := full.Bare().String()
	sh := t.shard(bare)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	old := sh.m[bare]
	next := make([]Session, 0, len(old)+1)
	for _, o := range old {
		if o.JID().Equal(full) {
			replaced = o
			continue
		}
		next = append(next, o)
	}
	sh.m[bare] = append(next, s)
	return replaced
}

// Unbind removes s, if it is still the session bound to its JID.
func (t *Table) Unbind(s Session) {
	bare := s.JID().Bare().String()
	sh := t.shard(bare)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	old := sh.m[bare]
	for i, o := range old {
		if o == s {
			if len(old) == 1 {
				delete(sh.m, bare)
				return
			}
			next := make([]Session, 0, len(old)-1)
			next = append(next, old[:i]...)
			sh.m[bare] = append(next, old[i+1:]...)
			return
		}
	}
}

// Resources returns the sessions bound to bare. The slice must not be modified.
func (t *Table) Resources(bare jid.JID) []Session {
	b := bare.Bare().String()
	sh := t.shard(b)
	sh.mu.RLock()
	r := sh.m[b]
	sh.mu.RUnlock()
	return r
}

// Lookup returns the session bound to a full JID, or nil.
func (t *Table) Lookup(full jid.JID) Session {
	for _, s := range t.Resources(full) {
		if s.JID().Equal(full) {
			return s
		}
	}
	return nil
}

// Count returns the number of bound sessions.
func (t *Table) Count() int {
	n := 0
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.RLock()
		for _, r := range sh.m {
			n += len(r)
		}
		sh.mu.RUnlock()
	}
	return n
}

// All returns every bound session.
func (t *Table) All() []Session {
	var out []Session
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.RLock()
		for _, r := range sh.m {
			out = append(out, r...)
		}
		sh.mu.RUnlock()
	}
	return out
}
