package storage

import (
	"context"
	"testing"
	"time"

	"xmppd/internal/reports"
	"xmppd/internal/upload"
)

// Retention deletes only what is older than the cutoff: offline messages,
// resolved spam reports (never open ones) and upload records.
func TestRetentionPurges(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	old := time.Now().Add(-48 * time.Hour)
	cutoff := time.Now().Add(-24 * time.Hour)

	off := NewOfflineStore(pool)
	for range 2 {
		if _, err := off.Add(ctx, "bob@example.com", []byte("<message/>"), 10); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE offline_messages SET created_at = $1 WHERE id = (SELECT min(id) FROM offline_messages)`, old); err != nil {
		t.Fatal(err)
	}
	if n, err := off.Purge(ctx, cutoff); err != nil || n != 1 {
		t.Fatalf("offline purge = %d %v", n, err)
	}
	if left, _ := off.List(ctx, "bob@example.com"); len(left) != 1 {
		t.Fatalf("offline left = %d", len(left))
	}

	rs := NewReportStore(pool)
	var ids []int64
	for range 3 {
		r, err := rs.Add(ctx, reports.Report{Reporter: "a@example.com", Reported: "b@example.com", Reason: "spam"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	// 0: old and resolved (goes); 1: old and open (stays); 2: new and resolved (stays).
	if _, err := pool.Exec(ctx, `UPDATE spam_reports SET created_at = $1 WHERE id = ANY($2)`, old, ids[:2]); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{ids[0], ids[2]} {
		if _, err := rs.Resolve(ctx, id, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := rs.PurgeResolved(ctx, cutoff); err != nil || n != 1 {
		t.Fatalf("report purge = %d %v", n, err)
	}
	var left []int64
	if err := pool.QueryRow(ctx, `SELECT array_agg(id ORDER BY id) FROM spam_reports`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if len(left) != 2 || left[0] != ids[1] || left[1] != ids[2] {
		t.Fatalf("reports left = %v, want %v", left, ids[1:])
	}

	us := NewUploadStore(pool)
	for i, created := range []time.Time{old, time.Now()} {
		if err := us.Add(ctx, upload.File{ID: []string{"aa01", "bb02"}[i], Owner: "a@example.com", Name: "f", Size: 1,
			ContentType: "text/plain", Created: created}); err != nil {
			t.Fatal(err)
		}
	}
	exp, err := us.Expired(ctx, cutoff, 10)
	if err != nil || len(exp) != 1 || exp[0] != "aa01" {
		t.Fatalf("expired = %v %v", exp, err)
	}
	if err := us.Delete(ctx, "aa01"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := us.Get(ctx, "aa01"); ok {
		t.Fatal("record kept")
	}
}
