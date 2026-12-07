package storage

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// auditLogMax is the largest before/after document copied into a log line;
// larger ones (whole configurations) are referred to by size, and stay in
// the database with the entry.
const auditLogMax = 4096

// auditor writes audit entries in a transaction and, once it commits, also
// to the process log, so the central log facility gets them with the rest
// (ISM-1405). An entry is never logged for a change that rolled back.
type auditor struct {
	tx      pgx.Tx
	pending []AuditEntry
}

// auditedTx runs f in a transaction and logs the audit entries it recorded
// after a successful commit.
func auditedTx(ctx context.Context, pool *pgxpool.Pool, f func(tx pgx.Tx, au *auditor) error) error {
	au := &auditor{}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		au.tx = tx
		return f(tx, au)
	})
	if err == nil {
		for _, e := range au.pending {
			logAudit(slog.Default(), e)
		}
	}
	return err
}

// record appends an entry to the audit log in the transaction.
func (au *auditor) record(ctx context.Context, by Actor, action, target string, before, after []byte) error {
	var ip *netip.Addr
	if by.IP.IsValid() {
		ip = &by.IP
	}
	e := AuditEntry{Actor: by.Subject, ActorName: by.Name, IP: by.IP, Action: action, Target: target,
		Before: nullRaw(before), After: nullRaw(after)}
	if err := au.tx.QueryRow(ctx, `
		INSERT INTO audit_log (actor, actor_name, actor_ip, action, target, before, after) VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, at, hash, coalesce(host, '')`,
		by.Subject, by.Name, ip, action, target, nullJSON(before), nullJSON(after)).Scan(&e.ID, &e.At, &e.Hash, &e.Host); err != nil {
		return err
	}
	au.pending = append(au.pending, e)
	return nil
}

func nullRaw(b []byte) json.RawMessage {
	if len(b) == 0 {
		return nil
	}
	return json.RawMessage(b)
}

// logAudit writes one audit entry as a structured log line: msg "audit",
// with the entry's database id and time so the two can be matched.
func logAudit(l *slog.Logger, e AuditEntry) {
	attrs := []any{
		"audit_id", e.ID, "audit_at", e.At.UTC().Format(time.RFC3339Nano),
		"action", e.Action, "actor", e.Actor, "actor_name", e.ActorName,
	}
	if len(e.Hash) > 0 {
		// The chain hash: the central copy can show entries removed from the
		// end of the table, which the chain alone cannot.
		attrs = append(attrs, "audit_hash", hex.EncodeToString(e.Hash))
	}
	if e.IP.IsValid() {
		attrs = append(attrs, "ip", e.IP.String())
	}
	if e.Target != "" {
		attrs = append(attrs, "target", e.Target)
	}
	for _, d := range []struct {
		key string
		doc json.RawMessage
	}{{"before", e.Before}, {"after", e.After}} {
		switch {
		case d.doc == nil:
		case len(d.doc) <= auditLogMax && json.Valid(d.doc):
			attrs = append(attrs, d.key, d.doc)
		default:
			attrs = append(attrs, d.key+"_bytes", len(d.doc))
		}
	}
	l.Info("audit", attrs...)
}

// Verify recomputes the audit log's hash chain (migration 0015). It returns
// how many entries it checked and the id of the first whose hash does not
// follow from the entry before it (0 when the chain is intact): that entry
// or the one before it was changed, or entries between them were removed.
func (s *AuditStore) Verify(ctx context.Context) (checked int64, firstBad int64, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT count(*), coalesce(min(id) FILTER (WHERE hash IS DISTINCT FROM want), 0)
		FROM (SELECT id, hash, audit_log_hash(lag(hash) OVER (ORDER BY id), a) AS want FROM audit_log a) c`).
		Scan(&checked, &firstBad)
	return checked, firstBad, err
}
