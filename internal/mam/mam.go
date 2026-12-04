// Package mam is the message archive (XEP-0313) with unique stanza IDs
// (XEP-0359): storage, a batching writer, and the query protocol shared by
// user and group chat archives.
package mam

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	NS         = "urn:xmpp:mam:2"
	NSExtended = "urn:xmpp:mam:2#extended"
	NSSID      = "urn:xmpp:sid:0"
)

// Entry is an archived message.
type Entry struct {
	Archive  string // bare JID of the user or room
	ID       string // the stanza-id; sorts in archive order
	WithBare string // the other party (for rooms, the room itself)
	WithFull string // for rooms, room@service/nick
	At       time.Time
	Stanza   []byte // the message as archived, without 'to'
}

// Query selects entries of one archive. Zero fields do not filter.
type Query struct {
	Archive    string
	With       string // bare or full JID
	Start, End time.Time
	AfterID    string
	BeforeID   string
	IDs        []string
	Max        int
	// Last asks for the newest Max entries (RSM <before/> with no id).
	Last bool
}

// Store persists archives.
type Store interface {
	Add(ctx context.Context, entries []Entry) error
	// Query returns at most q.Max entries in archive order, and whether
	// there are none further in the paging direction.
	Query(ctx context.Context, q Query) (entries []Entry, complete bool, err error)
	// Bounds returns the oldest and newest entries of an archive.
	Bounds(ctx context.Context, archive string) (first, last *Entry, err error)
	// Purge deletes entries archived before t, in every archive.
	Purge(ctx context.Context, before time.Time) (int64, error)
	// DeleteArchive deletes one archive.
	DeleteArchive(ctx context.Context, archive string) error
}

var lastID atomic.Int64

// NewID returns a stanza-id: 13 hex digits of microseconds since 1970,
// strictly increasing within the process, so IDs sort in archive order.
func NewID() string {
	for {
		prev := lastID.Load()
		now := time.Now().UnixMicro()
		if now <= prev {
			now = prev + 1
		}
		if lastID.CompareAndSwap(prev, now) {
			return fmt.Sprintf("%013x", now)
		}
	}
}

// IDTime is the time encoded in a stanza-id.
func IDTime(id string) (time.Time, bool) {
	var us int64
	if len(id) != 13 {
		return time.Time{}, false
	}
	if _, err := fmt.Sscanf(id, "%x", &us); err != nil {
		return time.Time{}, false
	}
	return time.UnixMicro(us), true
}

func (q Query) matches(e Entry) bool {
	if q.With != "" && e.WithBare != q.With && e.WithFull != q.With {
		return false
	}
	if !q.Start.IsZero() && e.At.Before(q.Start) {
		return false
	}
	if !q.End.IsZero() && e.At.After(q.End) {
		return false
	}
	if q.AfterID != "" && e.ID <= q.AfterID {
		return false
	}
	if q.BeforeID != "" && e.ID >= q.BeforeID {
		return false
	}
	if q.IDs != nil && !slices.Contains(q.IDs, e.ID) {
		return false
	}
	return true
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string][]Entry // archive -> entries in ID order
}

func NewMemory() *Memory { return &Memory{m: map[string][]Entry{}} }

func (m *Memory) Add(_ context.Context, es []Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range es {
		a := m.m[e.Archive]
		i := sort.Search(len(a), func(i int) bool { return a[i].ID >= e.ID })
		if i < len(a) && a[i].ID == e.ID {
			continue
		}
		m.m[e.Archive] = slices.Insert(a, i, e)
	}
	return nil
}

func (m *Memory) Query(_ context.Context, q Query) ([]Entry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var all []Entry
	for _, e := range m.m[q.Archive] {
		if q.matches(e) {
			all = append(all, e)
		}
	}
	if q.Max <= 0 || len(all) <= q.Max {
		return all, true, nil
	}
	if q.Last || q.BeforeID != "" {
		return slices.Clone(all[len(all)-q.Max:]), false, nil
	}
	return slices.Clone(all[:q.Max]), false, nil
}

func (m *Memory) Bounds(_ context.Context, archive string) (*Entry, *Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.m[archive]
	if len(a) == 0 {
		return nil, nil, nil
	}
	f, l := a[0], a[len(a)-1]
	return &f, &l, nil
}

func (m *Memory) Purge(_ context.Context, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, a := range m.m {
		kept := slices.DeleteFunc(a, func(e Entry) bool { return e.At.Before(before) })
		n += int64(len(a) - len(kept))
		m.m[k] = kept
	}
	return n, nil
}

func (m *Memory) DeleteArchive(_ context.Context, archive string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, archive)
	return nil
}
