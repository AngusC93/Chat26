package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
