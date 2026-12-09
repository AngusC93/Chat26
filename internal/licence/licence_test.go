package licence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

var sample = Licence{ID: "L-1", Customer: "Example Pty Ltd", Issued: "2026-12-01", Expires: "2027-12-01", MaxUsers: 3,
	Domains: []string{"example.com"}}

func TestParse(t *testing.T) {
	pub, priv := key(t)
	other, _ := key(t)
	data, err := Sign(sample, priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Parse(data, []ed25519.PublicKey{other, pub})
	if err != nil || l.Customer != sample.Customer || l.MaxUsers != 3 {
		t.Fatalf("parse: %+v %v", l, err)
	}
	if _, err := Parse(data, []ed25519.PublicKey{other}); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	// Any change to the payload breaks the signature.
	var f file
	json.Unmarshal(data, &f)
	p, _ := base64.StdEncoding.DecodeString(f.Payload)
	f.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(p), `"max_users":3`, `"max_users":300`, 1)))
	tampered, _ := json.Marshal(f)
	if _, err := Parse(tampered, []ed25519.PublicKey{pub}); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
	if _, err := Parse([]byte("{"), []ed25519.PublicKey{pub}); !errors.Is(err, ErrFormat) {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := Sign(Licence{ID: "x", Customer: "y", Expires: "2027-01-01"}, priv); err == nil {
		t.Fatal("signed a licence with no users")
	}
}

func TestIssuerKeys(t *testing.T) {
	if len(IssuerKeys()) == 0 {
		t.Fatal("no issuer key built in")
	}
	if _, err := ParseKeys([]byte("not-a-key\n")); err == nil {
		t.Fatal("bad key accepted")
	}
}

type memSeats struct{ seats []Seat }

func (s *memSeats) List(context.Context) ([]Seat, error) { return s.seats, nil }
func (s *memSeats) Add(_ context.Context, a string, at time.Time) (Seat, error) {
	for _, x := range s.seats {
		if x.Account == a {
			return x, nil
		}
	}
	s.seats = append(s.seats, Seat{a, at})
	return s.seats[len(s.seats)-1], nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func day(n int) time.Duration        { return time.Duration(n) * 24 * time.Hour }
func allow(t *testing.T, m *Manager, a string) bool {
	ok, _ := m.Allow(context.Background(), a)
	return ok
}

func manager(t *testing.T, lic *Licence, c *clock) *Manager {
	pub, priv := key(t)
	m := &Manager{Keys: []ed25519.PublicKey{pub}, Store: &memSeats{}, Now: c.now,
		Domains: func() []string { return []string{"example.com"} }}
	if lic != nil {
		data, err := Sign(*lic, priv)
		if err != nil {
			t.Fatal(err)
		}
		m.Path = filepath.Join(t.TempDir(), "licence.json")
		os.WriteFile(m.Path, data, 0o600)
	}
	if err := m.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestValidAndCap(t *testing.T) {
	c := &clock{time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	m := manager(t, &sample, c)
	if st := m.Status(); st.State != Valid || st.Customer != sample.Customer || len(st.Warnings) != 0 {
		t.Fatalf("status: %+v", st)
	}
	for _, a := range []string{"a@x", "b@x", "c@x"} {
		if !allow(t, m, a) {
			t.Fatalf("%s refused", a)
		}
	}
	// The fourth account is over the cap: allowed during the grace.
	c.add(day(1))
	if !allow(t, m, "d@x") {
		t.Fatal("over cap refused during grace")
	}
	if st := m.Status(); st.State != InGrace || st.Seats != 4 || st.GraceEnd == nil {
		t.Fatalf("over cap: %+v", st)
	}
	c.add(Grace)
	if st := m.Status(); st.State != Limited {
		t.Fatalf("after grace: %+v", st)
	}
	// Accounts within the cap keep signing in; those past it and new ones do not.
	if !allow(t, m, "a@x") || allow(t, m, "d@x") || allow(t, m, "e@x") {
		t.Fatal("limited: wrong accounts allowed")
	}
	if m.Status().Seats != 4 {
		t.Fatal("refused account given a seat")
	}
}

func TestExpiry(t *testing.T) {
	c := &clock{time.Date(2027, 11, 20, 0, 0, 0, 0, time.UTC)}
	m := manager(t, &sample, c)
	if st := m.Status(); st.State != Valid || len(st.Warnings) != 1 || *st.DaysLeft != 12 {
		t.Fatalf("expiring soon: %+v", st)
	}
	allow(t, m, "a@x")
	c.t = time.Date(2027, 12, 1, 23, 0, 0, 0, time.UTC) // the expiry day is covered
	if st := m.Status(); st.State != Valid {
		t.Fatalf("on the expiry day: %+v", st)
	}
	c.add(2 * time.Hour)
	if st := m.Status(); st.State != InGrace || !allow(t, m, "a@x") {
		t.Fatalf("expired, in grace: %+v", st)
	}
	c.add(Grace)
	if st := m.Status(); st.State != Limited {
		t.Fatalf("expired, after grace: %+v", st)
	}
	if ok, why := m.Allow(context.Background(), "a@x"); ok || !strings.Contains(why, "expired") {
		t.Fatalf("expired licence allowed sign-in: %v %q", ok, why)
	}
}

func TestEvaluation(t *testing.T) {
	c := &clock{time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	m := manager(t, nil, c)
	if st := m.Status(); st.State != Evaluation || st.MaxUsers != EvaluationUsers {
		t.Fatalf("evaluation: %+v", st)
	}
	for i := range EvaluationUsers {
		if !allow(t, m, string(rune('a'+i))+"@x") {
			t.Fatalf("user %d refused", i)
		}
	}
	// No grace in evaluation: the next account is refused at once, and
	// accounts with a seat still sign in.
	if ok, why := m.Allow(context.Background(), "zz@x"); ok || !strings.Contains(why, "without a valid licence") {
		t.Fatalf("evaluation over cap: %v %q", ok, why)
	}
	if !allow(t, m, "a@x") {
		t.Fatal("seated account refused")
	}
	if st := m.Status(); st.State != Limited || st.Seats != EvaluationUsers || st.GraceEnd != nil {
		t.Fatalf("evaluation over cap: %+v", st)
	}
}

func TestBadFileAndDomain(t *testing.T) {
	c := &clock{time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	m := manager(t, &sample, c)
	m.Keys = nil // as if signed by another issuer
	m.mod = time.Time{}
	m.Reload()
	if st := m.Status(); st.State != Evaluation || !strings.Contains(st.Problems[0], "signature") {
		t.Fatalf("bad signature: %+v", st)
	}
	other := sample
	other.Domains = []string{"other.org"}
	m2 := manager(t, &other, c)
	if st := m2.Status(); st.State != Valid || len(st.Warnings) != 1 {
		t.Fatalf("domain mismatch: %+v", st)
	}
	m3 := &Manager{Path: filepath.Join(t.TempDir(), "missing.json"), Now: c.now}
	m3.Reload()
	if st := m3.Status(); st.State != Evaluation || !strings.Contains(st.Problems[0], "not found") {
		t.Fatalf("missing file: %+v", st)
	}
}
