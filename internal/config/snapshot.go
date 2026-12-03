package config

import (
	"errors"
	"sync"
	"sync/atomic"
)

// Snapshot is an immutable, validated runtime configuration. Never modify a
// Snapshot after it has been published.
type Snapshot struct {
	Version int64
	*Runtime
	// PendingRestart lists restart-only fields whose stored value differs
	// from the value the process started with.
	PendingRestart []string
}

// Holder publishes the current Snapshot. Hot paths call Load, which is a
// single atomic load with no locks.
type Holder struct {
	cur     atomic.Pointer[Snapshot]
	started *Runtime // the configuration the process started with (restart-only fields stay at these values)

	mu        sync.Mutex // serialises Apply and guards listeners
	listeners []func(old, cur *Snapshot)
}

// NewHolder validates the starting configuration and publishes it.
func NewHolder(version int64, r *Runtime) (*Holder, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	h := &Holder{started: r}
	h.cur.Store(&Snapshot{Version: version, Runtime: r})
	return h, nil
}

// Load returns the current snapshot.
func (h *Holder) Load() *Snapshot { return h.cur.Load() }

// Started returns the configuration the process started with. Listeners and
// other restart-only subsystems must read their settings from here.
func (h *Holder) Started() *Runtime { return h.started }

// ErrStale is returned by Apply for a version that is not newer than the
// current one. A change can arrive twice (from the API handler that made it
// and from the database notification), and versions only move forward.
var ErrStale = errors.New("config: version is not newer than the current one")

// Apply validates r and publishes it as version. Change listeners run after
// the swap, outside the hot path. r must not be modified afterwards.
func (h *Holder) Apply(version int64, r *Runtime) (*Snapshot, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	old := h.cur.Load()
	if version <= old.Version {
		return old, ErrStale
	}
	s := &Snapshot{Version: version, Runtime: r, PendingRestart: RestartRequired(h.started, r)}
	h.cur.Store(s)
	for _, fn := range h.listeners {
		fn(old, s)
	}
	return s, nil
}

// OnChange registers fn to run after each successful Apply, e.g. to rebuild an
// LDAP connection pool. fn must not call Apply.
func (h *Holder) OnChange(fn func(old, cur *Snapshot)) {
	h.mu.Lock()
	h.listeners = append(h.listeners, fn)
	h.mu.Unlock()
}
