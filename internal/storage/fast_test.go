package storage

import (
	"context"
	"testing"
	"time"

	"xmppd/internal/fast"
)

func testFAST(t *testing.T, s fast.Store) {
	ctx := context.Background()
	u := "fast-test@example.com"
	s.DeleteUser(ctx, u)
	t.Cleanup(func() { s.DeleteUser(ctx, u) })
	now := time.Now().Truncate(time.Millisecond)
	put := func(agent, id string, age, ttl time.Duration) {
		t.Helper()
		if err := s.Put(ctx, fast.Token{User: u, Agent: agent, ID: id, Mechanism: "HT-SHA-256-NONE", Created: now.Add(-age), Expires: now.Add(ttl)}); err != nil {
			t.Fatal(err)
		}
	}
	put("phone", "a", 3*time.Hour, time.Hour)
	put("phone", "b", 2*time.Hour, time.Hour)
	put("phone", "c", time.Hour, time.Hour) // a is dropped: two per agent
	put("laptop", "d", 0, -time.Minute)     // already expired
	ids := func() map[string]uint32 {
		ts, err := s.List(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]uint32{}
		for _, x := range ts {
			m[x.ID] = x.Count
		}
		return m
	}
	if got := ids(); len(got) != 2 || got["b"] != 0 || got["c"] != 0 {
		t.Fatalf("tokens: %v", got)
	}
	if ok, err := s.Advance(ctx, u, "c", 6); !ok || err != nil {
		t.Fatalf("advance: %v %v", ok, err)
	}
	for _, n := range []uint32{6, 5} {
		if ok, _ := s.Advance(ctx, u, "c", n); ok {
			t.Fatalf("count %d accepted again", n)
		}
	}
	s.Delete(ctx, u, "b")
	if got := ids(); len(got) != 1 || got["c"] != 7 {
		t.Fatalf("after delete: %v", got)
	}
	s.DeleteUser(ctx, u)
	if got := ids(); len(got) != 0 {
		t.Fatalf("after revoke: %v", got)
	}
}

func TestFASTMemory(t *testing.T)   { testFAST(t, fast.NewMemory()) }
func TestFASTPostgres(t *testing.T) { testFAST(t, NewFASTStore(testPool(t))) }
