// Package reports keeps abuse and spam reports (XEP-0377) for moderators.
package reports

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Report is one user's report about another address.
type Report struct {
	ID       int64  `json:"id"`
	Reporter string `json:"reporter"` // bare JID
	Reported string `json:"reported"`
	Reason   string `json:"reason"` // spam or abuse
	Text     string `json:"text,omitempty"`
	// Messages are the reported messages, from the reporter's archive.
	Messages   []string   `json:"messages"`
	Created    time.Time  `json:"created"`
	Resolved   *time.Time `json:"resolved,omitempty"`
	ResolvedBy string     `json:"resolved_by,omitempty"`
}

// Store persists reports.
type Store interface {
	Add(ctx context.Context, r Report) (Report, error)
	// List returns reports newest first; open only if unresolvedOnly.
	List(ctx context.Context, unresolvedOnly bool, limit int) ([]Report, error)
	Resolve(ctx context.Context, id int64, by string) (bool, error)
}

// Memory is an in-memory Store.
type Memory struct {
	mu   sync.Mutex
	next int64
	l    []Report
}

func (m *Memory) Add(_ context.Context, r Report) (Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next++
	r.ID, r.Created = m.next, time.Now()
	m.l = append(m.l, r)
	return r, nil
}

func (m *Memory) List(_ context.Context, open bool, limit int) ([]Report, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Report
	for _, r := range slices.Backward(m.l) {
		if (!open || r.Resolved == nil) && (limit <= 0 || len(out) < limit) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *Memory) Resolve(_ context.Context, id int64, by string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.l {
		if m.l[i].ID == id && m.l[i].Resolved == nil {
			now := time.Now()
			m.l[i].Resolved, m.l[i].ResolvedBy = &now, by
			return true, nil
		}
	}
	return false, nil
}
