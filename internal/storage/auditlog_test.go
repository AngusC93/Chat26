package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// captureLog points the default logger at a buffer for one test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func auditLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not JSON: %s", l)
		}
		if m["msg"] == "audit" {
			out = append(out, m)
		}
	}
	return out
}

func TestLogAuditLine(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&buf, nil))
	big := json.RawMessage(`{"doc":"` + strings.Repeat("x", auditLogMax) + `"}`)
	logAudit(l, AuditEntry{ID: 42, At: time.Date(2026, 12, 6, 1, 2, 3, 0, time.FixedZone("ACDT", 37800)),
		Actor: "sub-1", ActorName: "Al", IP: netip.MustParseAddr("192.0.2.7"), Action: "user.ban",
		Target: "bob@example.com", Before: big, After: json.RawMessage(`{"reason":"spam"}`)})
	got := auditLines(t, &buf)
	if len(got) != 1 {
		t.Fatalf("lines: %s", buf.String())
	}
	m := got[0]
	want := map[string]any{"audit_id": 42.0, "audit_at": "2026-12-05T14:32:03Z", "action": "user.ban",
		"actor": "sub-1", "actor_name": "Al", "ip": "192.0.2.7", "target": "bob@example.com",
		"before_bytes": float64(len(big))}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	if a, _ := m["after"].(map[string]any); a["reason"] != "spam" {
		t.Errorf("after = %v (want the document inline)", m["after"])
	}
	if _, ok := m["before"]; ok {
		t.Error("oversized before copied into the log")
	}
}

// Entries are logged once committed, with their database id, and never for
// a transaction that rolls back.
func TestAuditLoggedAfterCommit(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	buf := captureLog(t)

	audit := NewAuditStore(pool)
	if err := audit.Record(ctx, Actor{Subject: "sub-1", IP: netip.MustParseAddr("192.0.2.7")}, "certs.reload", "", map[string]int{"n": 1}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := auditedTx(ctx, pool, func(tx pgx.Tx, au *auditor) error {
		if err := au.record(ctx, Actor{Subject: "sub-2"}, "user.ban", "x@example.com", nil, nil); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}

	lines := auditLines(t, buf)
	if len(lines) != 1 || lines[0]["action"] != "certs.reload" || lines[0]["ip"] != "192.0.2.7" {
		t.Fatalf("logged: %v", lines)
	}
	all, err := audit.List(ctx, AuditFilter{})
	if err != nil || len(all) != 1 {
		t.Fatalf("stored = %d %v", len(all), err)
	}
	if lines[0]["audit_id"] != float64(all[0].ID) {
		t.Fatalf("audit_id %v, stored id %d", lines[0]["audit_id"], all[0].ID)
	}
}

// The audit log is append-only: entries are added, never changed or removed.
func TestAuditLogAppendOnly(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	if err := NewAuditStore(pool).Record(ctx, Actor{Subject: "sub-1"}, "user.ban", "bob@example.com", nil); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE audit_log SET actor = 'someone-else'`,
		`DELETE FROM audit_log`,
		`TRUNCATE audit_log`,
	} {
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "append-only") && !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("%s: %v", q, err)
		}
	}
	var n int
	var actor string
	if err := pool.QueryRow(ctx, `SELECT count(*), min(actor) FROM audit_log`).Scan(&n, &actor); err != nil || n != 1 || actor != "sub-1" {
		t.Fatalf("after attempts: %d %q %v", n, actor, err)
	}
}

// The hash chain verifies after concurrent writes, and points at the first
// entry after one is changed or removed behind the application's back.
func TestAuditHashChain(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	audit := NewAuditStore(pool)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := audit.Record(ctx, Actor{Subject: fmt.Sprint("sub-", i)}, "test.write", "", map[string]int{"i": i}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	n, bad, err := audit.Verify(ctx)
	if err != nil || n != 20 || bad != 0 {
		t.Fatalf("verify = %d %d %v", n, bad, err)
	}

	// Tamper as the table's owner could: lift the protections and edit.
	var ids []int64
	if err := pool.QueryRow(ctx, `SELECT array_agg(id ORDER BY id) FROM audit_log`).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	tamper := func(q string, args ...any) {
		t.Helper()
		for _, s := range []string{`GRANT UPDATE, DELETE ON audit_log TO CURRENT_USER`, `ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete`} {
			if _, err := pool.Exec(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	tamper(`UPDATE audit_log SET actor = 'someone-else' WHERE id = $1`, ids[12])
	if _, bad, _ = audit.Verify(ctx); bad != ids[12] {
		t.Fatalf("after an edit: first bad = %d, want %d", bad, ids[12])
	}
	tamper(`DELETE FROM audit_log WHERE id = ANY($1)`, ids[5:7])
	if _, bad, _ = audit.Verify(ctx); bad != ids[7] {
		t.Fatalf("after a removal: first bad = %d, want %d", bad, ids[7])
	}
}

// Entries record the host whose connection set xmppd.host (migration 0016);
// entries without one still verify, and changing the host breaks the chain.
func TestAuditHost(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	cfg := pool.Config().Copy()
	cfg.ConnConfig.RuntimeParams["xmppd.host"] = "xmppd-1"
	named, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(named.Close)

	plain, withHost := NewAuditStore(pool), NewAuditStore(named)
	if err := plain.Record(ctx, Actor{Subject: "a"}, "test.write", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := withHost.Record(ctx, Actor{Subject: "b"}, "test.write", "", nil); err != nil {
		t.Fatal(err)
	}
	es, err := plain.List(ctx, AuditFilter{})
	if err != nil || len(es) != 2 {
		t.Fatalf("list = %v %v", es, err)
	}
	if es[0].Host != "xmppd-1" || es[1].Host != "" {
		t.Fatalf("hosts = %q %q", es[0].Host, es[1].Host)
	}
	if n, bad, err := plain.Verify(ctx); err != nil || n != 2 || bad != 0 {
		t.Fatalf("verify = %d %d %v", n, bad, err)
	}
	for _, s := range []string{`GRANT UPDATE ON audit_log TO CURRENT_USER`, `ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete`,
		`UPDATE audit_log SET host = NULL WHERE id = ` + fmt.Sprint(es[0].ID)} {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if _, bad, _ := plain.Verify(ctx); bad != es[0].ID {
		t.Fatalf("after clearing the host: first bad = %d, want %d", bad, es[0].ID)
	}
}

// Migration 0016 run by xmppd (whose connections set xmppd.host) leaves
// earlier entries without a host, so the chain they were hashed in holds.
func TestAuditHostMigration(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	// testPool migrated everything: start this schema again from scratch.
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	if _, err := pool.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	cfg := pool.Config().Copy()
	cfg.ConnConfig.RuntimeParams["xmppd.host"] = "xmppd-1"
	named, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(named.Close)
	if _, err := migrateUpTo(ctx, named, 15); err != nil {
		t.Fatal(err)
	}
	// As the code of the time wrote them (no host column yet).
	for i := range 3 {
		if _, err := named.Exec(ctx, `INSERT INTO audit_log (actor, action) VALUES ($1, 'test.write')`, fmt.Sprint("before-", i)); err != nil {
			t.Fatal(err)
		}
	}
	audit := NewAuditStore(named)
	if _, err := Migrate(ctx, named); err != nil {
		t.Fatal(err)
	}
	if err := audit.Record(ctx, Actor{Subject: "after"}, "test.write", "", nil); err != nil {
		t.Fatal(err)
	}
	if n, bad, err := audit.Verify(ctx); err != nil || n != 4 || bad != 0 {
		t.Fatalf("verify = %d %d %v", n, bad, err)
	}
	es, _ := audit.List(ctx, AuditFilter{})
	if len(es) != 4 || es[0].Host != "xmppd-1" || es[3].Host != "" {
		t.Fatalf("hosts: %+v", es)
	}
}
