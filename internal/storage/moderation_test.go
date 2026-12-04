package storage

import (
	"context"
	"testing"
	"time"

	"xmppd/internal/limits"
	"xmppd/internal/reports"
)

func testReports(t *testing.T, s reports.Store) {
	ctx := context.Background()
	a, err := s.Add(ctx, reports.Report{Reporter: "alice@example.com", Reported: "spam@example.org", Reason: "spam", Messages: []string{"<message/>"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.Add(ctx, reports.Report{Reporter: "bob@example.com", Reported: "troll@example.org", Reason: "abuse", Text: "rude"})
	if ok, _ := s.Resolve(ctx, a.ID, "mod"); !ok {
		t.Fatal("resolve")
	}
	if ok, _ := s.Resolve(ctx, a.ID, "mod"); ok {
		t.Fatal("resolved twice")
	}
	open, _ := s.List(ctx, true, 0)
	found := false
	for _, r := range open {
		if r.ID == a.ID {
			t.Fatal("resolved report listed as open")
		}
		found = found || r.ID == b.ID
	}
	all, _ := s.List(ctx, false, 0)
	if !found || len(all) < 2 || all[0].ID < all[1].ID {
		t.Fatalf("list: %+v", all)
	}
	for _, r := range all {
		if r.ID == a.ID && (r.ResolvedBy != "mod" || r.Resolved == nil || len(r.Messages) != 1) {
			t.Fatalf("resolved report: %+v", r)
		}
	}
}

func testBanStore(t *testing.T, s limits.BanStore) {
	ctx := context.Background()
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	b, err := s.Add(ctx, limits.Ban{Kind: "ip", Target: "192.0.2.0/24", Reason: "flood", By: "mod", Expires: &exp})
	if err != nil || b.ID == 0 {
		t.Fatal(b, err)
	}
	t.Cleanup(func() { s.Delete(ctx, b.ID) })
	l, _ := s.List(ctx)
	ok := false
	for _, x := range l {
		ok = ok || (x.ID == b.ID && x.Expires != nil && x.Expires.Equal(exp) && x.By == "mod")
	}
	if !ok {
		t.Fatalf("list: %+v", l)
	}
	if del, _ := s.Delete(ctx, b.ID); !del {
		t.Fatal("delete")
	}
}

func TestReportsMemory(t *testing.T)   { testReports(t, &reports.Memory{}) }
func TestReportsPostgres(t *testing.T) { testReports(t, NewReportStore(testPool(t))) }
func TestBansMemory(t *testing.T)      { testBanStore(t, &limits.MemoryBans{}) }
func TestBansPostgres(t *testing.T) {
	testBanStore(t, NewBanStore(testPool(t)))
}
