package storage

import (
	"context"
	"testing"
	"time"

	"xmppd/internal/muc"
)

func testMUCStore(t *testing.T, s muc.Store) {
	ctx := context.Background()
	jid := "store-test@conference.example.com"
	t.Cleanup(func() { s.Delete(ctx, jid) })
	r := muc.Stored{JID: jid, Config: muc.Config{Name: "Test", Persistent: true, WhoIs: "moderators"},
		Affiliations: map[string]string{"alice@example.com": "owner"}, Subject: "hi", SubjectFrom: "alice",
		Secret: []byte("0123456789abcdef"), Created: time.Now().UTC().Truncate(time.Millisecond)}
	if err := s.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Affiliations["bob@example.com"] = "member"
	r.Config.Name = "Renamed"
	if err := s.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	all, err := s.All(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got *muc.Stored
	for i := range all {
		if all[i].JID == jid {
			got = &all[i]
		}
	}
	if got == nil || got.Config.Name != "Renamed" || got.Affiliations["bob@example.com"] != "member" || string(got.Secret) != "0123456789abcdef" || got.Subject != "hi" {
		t.Fatalf("got %+v", got)
	}
	s.Delete(ctx, jid)
	all, _ = s.All(ctx)
	for _, x := range all {
		if x.JID == jid {
			t.Fatal("not deleted")
		}
	}
}

func TestMUCStoreMemory(t *testing.T)   { testMUCStore(t, muc.NewMemory()) }
func TestMUCStorePostgres(t *testing.T) { testMUCStore(t, NewMUCStore(testPool(t))) }
