package storage

import (
	"context"
	"testing"

	"xmppd/internal/userdata"
)

func testUserData(t *testing.T, s userdata.Store) {
	ctx := context.Background()
	owner := "ud-test@example.com"
	t.Cleanup(func() { s.Delete(ctx, owner, "vcard", "") })
	if _, ok, err := s.Get(ctx, owner, "vcard", ""); ok || err != nil {
		t.Fatalf("empty: %v %v", ok, err)
	}
	for _, v := range []string{"<vCard/>", "<vCard><FN>x</FN></vCard>"} {
		if err := s.Put(ctx, owner, "vcard", "", []byte(v)); err != nil {
			t.Fatal(err)
		}
		if got, ok, err := s.Get(ctx, owner, "vcard", ""); !ok || err != nil || string(got) != v {
			t.Fatalf("get: %q %v %v", got, ok, err)
		}
	}
	if err := s.Delete(ctx, owner, "vcard", ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get(ctx, owner, "vcard", ""); ok {
		t.Fatal("not deleted")
	}
}

func TestUserDataMemory(t *testing.T)   { testUserData(t, userdata.NewMemory()) }
func TestUserDataPostgres(t *testing.T) { testUserData(t, NewUserDataStore(testPool(t))) }
