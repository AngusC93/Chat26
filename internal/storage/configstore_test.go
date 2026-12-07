package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/config"
)

// testPool connects to XMPPD_TEST_DSN in a fresh schema, or skips the test.
func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("XMPPD_TEST_DSN")
	if dsn == "" {
		t.Skip("XMPPD_TEST_DSN not set (run `make test-db`)")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "t_" + randHex(t)
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig(dsn)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		admin.Close()
	})
	if _, err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

func randHex(t *testing.T) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestMigrateIdempotent(t *testing.T) {
	pool := testPool(t)
	applied, err := Migrate(context.Background(), pool)
	if err != nil || len(applied) != 0 {
		t.Fatalf("second migrate applied %v, %v", applied, err)
	}
}

func TestConfigStore(t *testing.T) {
	ctx := context.Background()
	s := NewConfigStore(testPool(t))
	alice := Actor{Subject: "alice", IP: netip.MustParseAddr("192.0.2.7")}

	if _, _, err := s.Active(ctx); !errors.Is(err, ErrNoConfig) {
		t.Fatalf("empty store: %v", err)
	}

	r1 := config.Defaults("example.com")
	v1, err := s.Put(ctx, r1, 0, alice, "initial")
	if err != nil {
		t.Fatal(err)
	}

	r2 := config.Defaults("example.com")
	r2.FileTransfer.Enabled = false
	if _, err := s.Put(ctx, r2, 0, alice, "stale"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale If-Match accepted: %v", err)
	}
	v2, err := s.Put(ctx, r2, v1, alice, "disable file transfer")
	if err != nil {
		t.Fatal(err)
	}

	bad := config.Defaults("example.com")
	bad.Server.Domains = nil
	if _, err := s.Put(ctx, bad, v2, alice, "bad"); err == nil {
		t.Fatal("invalid config stored")
	}

	id, got, err := s.Active(ctx)
	if err != nil || id != v2 || got.FileTransfer.Enabled {
		t.Fatalf("Active = %d %+v %v", id, got.FileTransfer, err)
	}

	v3, err := s.Rollback(ctx, v1, v2, Actor{Subject: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	id, got, _ = s.Active(ctx)
	if id != v3 || !got.FileTransfer.Enabled {
		t.Fatalf("rollback not active: %d %+v", id, got.FileTransfer)
	}

	list, err := s.List(ctx, 10, 0)
	if err != nil || len(list) != 3 || list[0].ID != v3 || !list[0].Active || list[1].Active {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if list[0].BasedOn == nil || *list[0].BasedOn != v1 || list[0].Author != "bob" {
		t.Fatalf("rollback metadata wrong: %+v", list[0])
	}

	var n int
	var actions []string
	rows, _ := s.pool.Query(ctx, `SELECT action FROM audit_log ORDER BY id`)
	for rows.Next() {
		var a string
		rows.Scan(&a)
		actions = append(actions, a)
		n++
	}
	if n != 3 || actions[2] != "config.rollback" {
		t.Fatalf("audit = %v", actions)
	}
}

func TestWatchSeesChanges(t *testing.T) {
	pool := testPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewConfigStore(pool)
	s.Channel = "xmppd_config_test_" + randHex(t) // tests share the database
	got := make(chan int64, 4)
	go s.Watch(ctx, func(id int64) { got <- id }, func(err error) { t.Log(err) })
	time.Sleep(200 * time.Millisecond) // let LISTEN start

	v1, err := s.Put(ctx, config.Defaults("example.com"), 0, Actor{Subject: "test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-got:
		if id != v1 {
			t.Fatalf("notified %d, want %d", id, v1)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification")
	}
}

func TestAuditAndAdminSessions(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	sessions := NewAdminSessionStore(pool)
	ip := netip.MustParseAddr("192.0.2.7")
	err := sessions.Create(ctx, "tok", AdminSession{Subject: "sub-1", Name: `Al "Admin"`, Role: "admin", IP: ip,
		ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	a, err := sessions.Get(ctx, "tok", time.Hour, true)
	if err != nil || a.Subject != "sub-1" || a.Role != "admin" || a.IP != ip {
		t.Fatalf("get = %+v %v", a, err)
	}
	if _, err := sessions.Get(ctx, "other", time.Hour, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
	if _, err := sessions.Delete(ctx, "tok"); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Get(ctx, "tok", time.Hour, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after logout: %v", err)
	}
	_ = sessions.Create(ctx, "old", AdminSession{Subject: "sub-2", Role: "viewer", ExpiresAt: time.Now().Add(-time.Second)})
	if _, err := sessions.Get(ctx, "old", time.Hour, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session: %v", err)
	}
	if n, _ := sessions.DeleteExpired(ctx, time.Hour); n != 1 {
		t.Fatalf("expired deleted = %d", n)
	}

	audit := NewAuditStore(pool)
	if err := audit.Record(ctx, Actor{Subject: "sub-1"}, "certs.reload", "", map[string]int{"n": 1}); err != nil {
		t.Fatal(err)
	}
	all, err := audit.List(ctx, AuditFilter{})
	if err != nil || len(all) != 4 { // login, logout, login (expired), reload
		t.Fatalf("list = %d %v", len(all), err)
	}
	if all[0].Action != "certs.reload" || string(all[0].After) != `{"n": 1}` {
		t.Fatalf("newest = %+v %s", all[0], all[0].After)
	}
	admin, _ := audit.List(ctx, AuditFilter{Action: "admin."})
	logins, _ := audit.List(ctx, AuditFilter{Action: "admin.login", Actor: "sub-1"})
	page, _ := audit.List(ctx, AuditFilter{Before: all[1].ID, Limit: 1})
	if len(admin) != 3 || len(logins) != 1 || len(page) != 1 || page[0].ID != all[2].ID {
		t.Fatalf("filters: %d %d %+v", len(admin), len(logins), page)
	}
	if logins[0].IP != ip || !strings.Contains(string(logins[0].After), `Al \"Admin\"`) {
		t.Fatalf("login entry = %+v %s", logins[0], logins[0].After)
	}
}

// Background requests (touch=false) do not extend a session's idle window;
// the user's own requests do.
func TestAdminSessionIdleTouch(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	sessions := NewAdminSessionStore(pool)
	if err := sessions.Create(ctx, "tok", AdminSession{Subject: "sub-1", Role: "admin", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	idleFor := func(d time.Duration) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE admin_sessions SET last_seen_at = now() - $1::interval`, d); err != nil {
			t.Fatal(err)
		}
	}
	lastSeen := func() time.Duration {
		t.Helper()
		var age time.Duration
		if err := pool.QueryRow(ctx, `SELECT now() - last_seen_at FROM admin_sessions`).Scan(&age); err != nil {
			t.Fatal(err)
		}
		return age
	}

	idleFor(10 * time.Minute)
	if _, err := sessions.Get(ctx, "tok", 15*time.Minute, false); err != nil {
		t.Fatalf("background request: %v", err)
	}
	if age := lastSeen(); age < 9*time.Minute {
		t.Fatalf("background request moved last_seen to %v ago", age)
	}
	if _, err := sessions.Get(ctx, "tok", 15*time.Minute, true); err != nil {
		t.Fatalf("user request: %v", err)
	}
	if age := lastSeen(); age > time.Minute {
		t.Fatalf("user request left last_seen %v ago", age)
	}

	idleFor(16 * time.Minute)
	if _, err := sessions.Get(ctx, "tok", 15*time.Minute, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after 16 idle minutes: %v", err)
	}
}

// Reseal moves every version's secrets to the current key, changing only
// their ciphertext, audits it, and changes nothing when run again.
func TestConfigReseal(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	store := NewConfigStore(pool)
	old, _ := config.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	next, _ := config.NewSealer([]byte("fedcba9876543210fedcba9876543210"))
	var err error
	r := config.Defaults("example.com")
	if r.LDAP.BindPassword, err = old.Seal("bind-pw", "ldap.bind_password"); err != nil {
		t.Fatal(err)
	}
	v1, err := store.Put(ctx, r, 0, Actor{Subject: "t"}, "one")
	if err != nil {
		t.Fatal(err)
	}
	r.MOTD = "second"
	v2, err := store.Put(ctx, r, v1, Actor{Subject: "t"}, "two")
	if err != nil {
		t.Fatal(err)
	}
	// A key-less change to history would show up here: keep a field the
	// current type does not know about.
	if _, err := pool.Exec(ctx, `UPDATE config_versions SET doc = doc || '{"retired_field": 1}' WHERE id = $1`, v1); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	oldKey, newKey := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	os.WriteFile(oldKey, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	os.WriteFile(newKey, []byte("fedcba9876543210fedcba9876543210"), 0o600)
	both, err := config.LoadSealers(config.SecretsBootstrap{KeyFile: newKey, PreviousKeyFile: oldKey})
	if err != nil {
		t.Fatal(err)
	}
	res, err := store.Reseal(ctx, both, Actor{Subject: "cli"})
	if err != nil || res != (ResealResult{Versions: 2, Changed: 2, Secrets: 2}) {
		t.Fatalf("reseal = %+v, %v", res, err)
	}
	for _, v := range []int64{v1, v2} {
		got, err := store.Get(ctx, v)
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := next.Open(got.LDAP.BindPassword, "ldap.bind_password"); err != nil || pt != "bind-pw" {
			t.Fatalf("version %d under the new key alone: %q, %v", v, pt, err)
		}
	}
	var kept bool
	if err := pool.QueryRow(ctx, `SELECT doc ? 'retired_field' FROM config_versions WHERE id = $1`, v1).Scan(&kept); err != nil || !kept {
		t.Fatalf("other content of the stored document changed: %v %v", kept, err)
	}
	if res, err := store.Reseal(ctx, both, Actor{Subject: "cli"}); err != nil || res.Changed != 0 {
		t.Fatalf("second reseal = %+v, %v", res, err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'secrets.rotate'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("audit entries = %d, %v", n, err)
	}
}
