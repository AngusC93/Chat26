package storage

import (
	"context"
	"testing"

	"xmppd/internal/offline"
)

func testOffline(t *testing.T, s offline.Store) {
	ctx := context.Background()
	owner := "offline-test@example.com"
	t.Cleanup(func() { s.Delete(ctx, owner, 1<<62) })
	s.Delete(ctx, owner, 1<<62)
	for i, want := range []bool{true, true, false} {
		ok, err := s.Add(ctx, owner, []byte{'a' + byte(i)}, 2)
		if err != nil || ok != want {
			t.Fatalf("add %d: %v %v", i, ok, err)
		}
	}
	msgs, err := s.List(ctx, owner)
	if err != nil || len(msgs) != 2 || string(msgs[0].Stanza) != "a" || string(msgs[1].Stanza) != "b" {
		t.Fatalf("list: %+v %v", msgs, err)
	}
	s.Add(ctx, owner, []byte("x"), 10) // arrives while the first two are being delivered
	if err := s.Delete(ctx, owner, msgs[1].ID); err != nil {
		t.Fatal(err)
	}
	if msgs, _ = s.List(ctx, owner); len(msgs) != 1 || string(msgs[0].Stanza) != "x" {
		t.Fatalf("after delete: %+v", msgs)
	}
}

func TestOfflineMemory(t *testing.T)   { testOffline(t, offline.NewMemory()) }
func TestOfflinePostgres(t *testing.T) { testOffline(t, NewOfflineStore(testPool(t))) }
