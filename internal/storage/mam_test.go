package storage

import (
	"context"
	"fmt"
	"testing"
	"time"

	"xmppd/internal/mam"
)

func testMAM(t *testing.T, s mam.Store) {
	ctx := context.Background()
	arc := "mam-test@example.com"
	s.DeleteArchive(ctx, arc)
	t.Cleanup(func() { s.DeleteArchive(ctx, arc) })
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Millisecond)
	var ids []string
	for i := range 5 {
		with := "bob@example.com"
		if i%2 == 1 {
			with = "carol@example.com"
		}
		e := mam.Entry{Archive: arc, ID: mam.NewID(), WithBare: with, WithFull: with + "/r", At: base.Add(time.Duration(i) * time.Minute),
			Stanza: []byte(fmt.Sprintf("<message><body>%d</body></message>", i))}
		ids = append(ids, e.ID)
		if err := s.Add(ctx, []mam.Entry{e}); err != nil {
			t.Fatal(err)
		}
	}
	got := func(es []mam.Entry) (out []string) {
		for _, e := range es {
			out = append(out, e.ID)
		}
		return
	}
	check := func(name string, q mam.Query, want []string, wantComplete bool) {
		t.Helper()
		q.Archive = arc
		es, complete, err := s.Query(ctx, q)
		if err != nil || fmt.Sprint(got(es)) != fmt.Sprint(want) || complete != wantComplete {
			t.Fatalf("%s: %v complete=%v %v, want %v complete=%v", name, got(es), complete, err, want, wantComplete)
		}
	}
	check("all", mam.Query{Max: 10}, ids, true)
	check("first page", mam.Query{Max: 2}, ids[:2], false)
	check("after", mam.Query{Max: 2, AfterID: ids[1]}, ids[2:4], false)
	check("last page", mam.Query{Max: 2, Last: true}, ids[3:], false)
	check("before", mam.Query{Max: 2, BeforeID: ids[2]}, ids[:2], true)
	check("with", mam.Query{Max: 10, With: "carol@example.com"}, []string{ids[1], ids[3]}, true)
	check("with full", mam.Query{Max: 10, With: "bob@example.com/r"}, []string{ids[0], ids[2], ids[4]}, true)
	check("time", mam.Query{Max: 10, Start: base.Add(time.Minute), End: base.Add(3 * time.Minute)}, ids[1:4], true)
	check("ids", mam.Query{Max: 10, IDs: []string{ids[4], ids[0]}}, []string{ids[0], ids[4]}, true)

	first, last, err := s.Bounds(ctx, arc)
	if err != nil || first.ID != ids[0] || last.ID != ids[4] {
		t.Fatalf("bounds: %v %v %v", first, last, err)
	}
	if f, l, err := s.Bounds(ctx, "empty@example.com"); f != nil || l != nil || err != nil {
		t.Fatalf("empty bounds: %v %v %v", f, l, err)
	}
	n, err := s.Purge(ctx, base.Add(90*time.Second))
	if err != nil || n < 2 {
		t.Fatalf("purge: %d %v", n, err)
	}
	check("after purge", mam.Query{Max: 10}, ids[2:], true)
}

func TestMAMMemory(t *testing.T)   { testMAM(t, mam.NewMemory()) }
func TestMAMPostgres(t *testing.T) { testMAM(t, NewMAMStore(testPool(t))) }
