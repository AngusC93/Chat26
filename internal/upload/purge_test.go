package upload

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xmppd/internal/config"
)

// Purge removes expired files from disk with their records, and nothing newer.
func TestPurge(t *testing.T) {
	rt := config.Defaults("example.com")
	rt.FileTransfer.StoragePath = t.TempDir()
	h, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	meta := NewMemory()
	s := New(h, meta, "https://example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	now := time.Now()
	files := map[string]time.Time{
		"aa0000000000000000000000000000aa": now.Add(-72 * time.Hour),
		"ab0000000000000000000000000000ab": now.Add(-48 * time.Hour),
		"cc0000000000000000000000000000cc": now,
	}
	for id, created := range files {
		if err := os.MkdirAll(s.dir(id), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir(id), "data"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		meta.Add(ctx, File{ID: id, Owner: "a@example.com", Size: 1, Created: created})
	}
	n, err := s.Purge(ctx, now.Add(-24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("purged %d, %v", n, err)
	}
	for id := range files {
		_, statErr := os.Stat(filepath.Join(s.dir(id), "data"))
		_, ok, _ := meta.Get(ctx, id)
		kept := id == "cc0000000000000000000000000000cc"
		if (statErr == nil) != kept || ok != kept {
			t.Errorf("%s: file present %v, record %v, want kept=%v", id, statErr == nil, ok, kept)
		}
	}
}
