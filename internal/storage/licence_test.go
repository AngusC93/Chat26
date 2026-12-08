package storage

import (
	"context"
	"testing"
	"time"
)

func TestSeatStore(t *testing.T) {
	s := NewSeatStore(testPool(t))
	ctx := context.Background()
	t0 := time.Now().Add(-time.Hour).Truncate(time.Microsecond)
	a, err := s.Add(ctx, "seat-a@example.com", t0)
	if err != nil || !a.FirstSeen.Equal(t0) {
		t.Fatalf("add: %+v %v", a, err)
	}
	// A second sign-in keeps the first time.
	if again, _ := s.Add(ctx, "seat-a@example.com", time.Now()); !again.FirstSeen.Equal(t0) {
		t.Fatalf("re-add moved the seat: %+v", again)
	}
	s.Add(ctx, "seat-b@example.com", t0.Add(time.Minute))
	seats, err := s.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ia, ib := -1, -1
	for i, st := range seats {
		switch st.Account {
		case "seat-a@example.com":
			ia = i
		case "seat-b@example.com":
			ib = i
		}
	}
	if ia < 0 || ib < ia {
		t.Fatalf("order: %+v", seats)
	}
}
