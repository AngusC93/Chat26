package storage

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/mam"
	"xmppd/internal/pep"
)

// Rows written in plaintext are sealed by SealData, read back through the
// stores, and sealed again under a new key after a rotation (ISM-1080).
func TestSealData(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	dir := t.TempDir()
	o, n := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	os.WriteFile(o, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	os.WriteFile(n, []byte("fedcba9876543210fedcba9876543210"), 0o600)
	old, _ := config.LoadSealer(o)
	rotated, _ := config.LoadSealers(config.SecretsBootstrap{KeyFile: n, PreviousKeyFile: o})
	co, _ := NewCipher(old)
	cr, _ := NewCipher(rotated)

	// Plaintext, as written before encryption.
	ms, os_, us, ps, rs := NewMAMStore(pool), NewOfflineStore(pool), NewUserDataStore(pool), NewPEPStore(pool), NewRosterStore(pool)
	const u = "alice@example.com"
	ms.Add(ctx, []mam.Entry{{Archive: u, ID: "1", WithBare: "bob@x", WithFull: "bob@x", At: time.Now(), Stanza: []byte("<message>secret one</message>")}})
	os_.Add(ctx, u, []byte("<message>secret two</message>"), 10)
	us.Put(ctx, u, "private", "ns x", []byte("<x>secret three</x>"))
	ps.PutNode(ctx, u, pep.Node{Name: "n", Access: pep.AccessPresence})
	ps.PutItem(ctx, u, "n", pep.Item{ID: "i", Payload: []byte("<item>secret four</item>"), Published: time.Now()}, 10)
	rs.AddPending(ctx, u, "bob@x", []byte("<presence>secret five</presence>"))

	plaintext := func() []string {
		var found []string
		for _, q := range []string{`SELECT stanza FROM mam_messages`, `SELECT stanza FROM offline_messages`,
			`SELECT convert_from(value, 'UTF8') FROM user_data`, `SELECT payload FROM pep_items`, `SELECT stanza FROM presence_pending`} {
			var v string
			if err := pool.QueryRow(ctx, q).Scan(&v); err != nil {
				t.Fatal(q, err)
			}
			if strings.Contains(v, "secret") {
				found = append(found, v)
			}
		}
		return found
	}
	if len(plaintext()) != 5 {
		t.Fatal("setup")
	}
	got, err := SealData(ctx, pool, co)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range sealedTables {
		if got[tb.name] != 1 {
			t.Fatalf("sealed %v", got)
		}
	}
	if p := plaintext(); len(p) != 0 {
		t.Fatalf("still in plaintext: %v", p)
	}
	if got, _ := SealData(ctx, pool, co); got["mam_messages"] != 0 {
		t.Fatalf("second run changed rows: %v", got)
	}

	// After a rotation every row is sealed again and reads under the new key.
	if got, err := SealData(ctx, pool, cr); err != nil || got["user_data"] != 1 || got["pep_items"] != 1 {
		t.Fatalf("rotate: %v %v", got, err)
	}
	newOnly, _ := config.LoadSealer(n)
	cn, _ := NewCipher(newOnly)
	ms.Cipher, os_.Cipher, us.Cipher, ps.Cipher, rs.Cipher = cn, cn, cn, cn, cn
	if es, _, err := ms.Query(ctx, mam.Query{Archive: u}); err != nil || len(es) != 1 || !strings.Contains(string(es[0].Stanza), "secret one") {
		t.Fatalf("mam: %v %v", es, err)
	}
	if m, err := os_.List(ctx, u); err != nil || len(m) != 1 || !strings.Contains(string(m[0].Stanza), "secret two") {
		t.Fatalf("offline: %v %v", m, err)
	}
	if v, ok, err := us.Get(ctx, u, "private", "ns x"); err != nil || !ok || string(v) != "<x>secret three</x>" {
		t.Fatalf("user_data: %q %v", v, err)
	}
	if l, err := us.List(ctx, u, "private"); err != nil || string(l["ns x"]) != "<x>secret three</x>" {
		t.Fatalf("user_data list: %v %v", l, err)
	}
	if nodes, err := ps.Load(ctx, u); err != nil || len(nodes) != 1 || !strings.Contains(string(nodes[0].Items[0].Payload), "secret four") {
		t.Fatalf("pep: %v %v", nodes, err)
	}
	if p, err := rs.Pending(ctx, u); err != nil || len(p) != 1 || !strings.Contains(string(p[0].Stanza), "secret five") {
		t.Fatalf("pending: %v %v", p, err)
	}
	// New writes through the stores are sealed too.
	us.Put(ctx, u, "private", "ns y", []byte("<y>secret six</y>"))
	var raw string
	pool.QueryRow(ctx, `SELECT convert_from(value, 'UTF8') FROM user_data WHERE key = 'ns y'`).Scan(&raw)
	if !strings.HasPrefix(raw, cipherPrefix) {
		t.Fatalf("new write not sealed: %q", raw)
	}
}
