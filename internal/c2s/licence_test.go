package c2s_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xmppd/internal/licence"
	"xmppd/internal/xmpptest"
)

// A licence for one user, over its cap for longer than the grace: the
// account with the seat signs in, a second account is refused.
func TestLicenceLimitsSignIn(t *testing.T) {
	e := newEnv(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	data, err := licence.Sign(licence.Licence{ID: "t", Customer: "Test", Expires: "2099-01-01", MaxUsers: 1}, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "licence.json")
	os.WriteFile(path, data, 0o600)
	now := time.Now()
	m := &licence.Manager{Path: path, Keys: []ed25519.PublicKey{pub}, Now: func() time.Time { return now }}
	if err := m.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.srv.Licence = m

	e.connect(t, e.opts("alice", "alice-pw", "a")) // takes the one seat
	e.connect(t, e.opts("bob", "bob-pw", "b"))     // over the cap, in grace
	now = now.Add(licence.Grace + time.Hour)
	if st := m.Status(); st.State != licence.Limited {
		t.Fatalf("status: %+v", st)
	}
	e.connect(t, e.opts("alice", "alice-pw", "a2"))
	_, err = xmpptest.Connect(e.opts("bob", "bob-pw", "b2"))
	var se *xmpptest.SASLError
	if !errors.As(err, &se) || se.Condition != "account-disabled" {
		t.Fatalf("bob after grace: %v", err)
	}
}
