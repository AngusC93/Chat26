package storage

import (
	"context"
	"testing"
	"time"

	"xmppd/internal/pep"
)

func testPEP(t *testing.T, s pep.Store) {
	ctx := context.Background()
	owner := "pep-test@example.com"
	t.Cleanup(func() { s.DeleteNode(ctx, owner, "n"); s.DeleteNode(ctx, owner, "m") })
	s.DeleteNode(ctx, owner, "n")
	s.DeleteNode(ctx, owner, "m")
	if err := s.PutNode(ctx, owner, pep.Node{Name: "n", Access: pep.AccessPresence, MaxItems: 2}); err != nil {
		t.Fatal(err)
	}
	s.PutNode(ctx, owner, pep.Node{Name: "m", Access: pep.AccessWhitelist})
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, id := range []string{"a", "b", "a", "c"} { // republished a moves to the end; b falls out
		if err := s.PutItem(ctx, owner, "n", pep.Item{ID: id, Payload: []byte("<x>" + id + "</x>"), Published: now}, 2); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Load(ctx, owner)
	if err != nil || len(got) != 2 {
		t.Fatalf("load: %+v %v", got, err)
	}
	var n pep.NodeItems
	for _, x := range got {
		if x.Name == "n" {
			n = x
		}
	}
	if n.MaxItems != 2 || len(n.Items) != 2 || n.Items[0].ID != "a" || n.Items[1].ID != "c" || string(n.Items[1].Payload) != "<x>c</x>" {
		t.Fatalf("node n: %+v", n)
	}
	s.DeleteItem(ctx, owner, "n", "a")
	s.PutNode(ctx, owner, pep.Node{Name: "n", Access: pep.AccessOpen, MaxItems: 5})
	got, _ = s.Load(ctx, owner)
	for _, x := range got {
		if x.Name == "n" && (len(x.Items) != 1 || x.Access != pep.AccessOpen) {
			t.Fatalf("after delete/reconfigure: %+v", x)
		}
	}
}

func TestPEPMemory(t *testing.T)   { testPEP(t, pep.NewMemory()) }
func TestPEPPostgres(t *testing.T) { testPEP(t, NewPEPStore(testPool(t))) }
