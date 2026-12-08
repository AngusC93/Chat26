package upload

import (
	"context"
	"slices"
	"sync"
	"time"
)

// File describes a stored upload.
type File struct {
	ID          string
	Owner       string // bare JID
	Name        string
	Size        int64
	ContentType string
	Created     time.Time
	// Label is the security label catalogue id the file was marked with;
	// "" for none.
	Label string
}

// MetaStore records uploads, for quotas and the content type served.
type MetaStore interface {
	Add(ctx context.Context, f File) error
	Get(ctx context.Context, id string) (File, bool, error)
	UsedBytes(ctx context.Context, owner string) (int64, error)
	// Expired returns up to limit uploads made before cutoff, oldest first.
	Expired(ctx context.Context, cutoff time.Time, limit int) ([]string, error)
	// Delete removes an upload's record.
	Delete(ctx context.Context, id string) error
}

// Memory is an in-memory MetaStore for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string]File
}

func NewMemory() *Memory { return &Memory{m: map[string]File{}} }

func (m *Memory) Add(_ context.Context, f File) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[f.ID] = f
	return nil
}

func (m *Memory) Get(_ context.Context, id string) (File, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ok := m.m[id]
	return f, ok, nil
}

func (m *Memory) UsedBytes(_ context.Context, owner string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, f := range m.m {
		if f.Owner == owner {
			n += f.Size
		}
	}
	return n, nil
}

func (m *Memory) Expired(_ context.Context, cutoff time.Time, limit int) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var fs []File
	for _, f := range m.m {
		if f.Created.Before(cutoff) {
			fs = append(fs, f)
		}
	}
	slices.SortFunc(fs, func(a, b File) int { return a.Created.Compare(b.Created) })
	var ids []string
	for _, f := range fs[:min(limit, len(fs))] {
		ids = append(ids, f.ID)
	}
	return ids, nil
}

func (m *Memory) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, id)
	return nil
}
