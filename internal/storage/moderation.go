package storage

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/limits"
	"xmppd/internal/reports"
)

// BanStore implements limits.BanStore on Postgres.
type BanStore struct{ pool *pgxpool.Pool }

func NewBanStore(pool *pgxpool.Pool) *BanStore { return &BanStore{pool: pool} }

var _ limits.BanStore = (*BanStore)(nil)

func (s *BanStore) List(ctx context.Context) ([]limits.Ban, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, kind, target, reason, created_by, created_at, expires_at FROM bans ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []limits.Ban
	for rows.Next() {
		var b limits.Ban
		if err := rows.Scan(&b.ID, &b.Kind, &b.Target, &b.Reason, &b.By, &b.Created, &b.Expires); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *BanStore) Add(ctx context.Context, b limits.Ban) (limits.Ban, error) {
	err := s.pool.QueryRow(ctx, `INSERT INTO bans (kind, target, reason, created_by, expires_at) VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at`, b.Kind, b.Target, b.Reason, b.By, b.Expires).Scan(&b.ID, &b.Created)
	return b, err
}

func (s *BanStore) Delete(ctx context.Context, id int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM bans WHERE id = $1`, id)
	return tag.RowsAffected() == 1, err
}

// ReportStore implements reports.Store on Postgres.
type ReportStore struct{ pool *pgxpool.Pool }

func NewReportStore(pool *pgxpool.Pool) *ReportStore { return &ReportStore{pool: pool} }

var _ reports.Store = (*ReportStore)(nil)

func (s *ReportStore) Add(ctx context.Context, r reports.Report) (reports.Report, error) {
	if r.Messages == nil {
		r.Messages = []string{}
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO spam_reports (reporter, reported, reason, text, messages) VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at`, r.Reporter, r.Reported, r.Reason, r.Text, r.Messages).Scan(&r.ID, &r.Created)
	return r, err
}

func (s *ReportStore) List(ctx context.Context, open bool, limit int) ([]reports.Report, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := s.pool.Query(ctx, `SELECT id, reporter, reported, reason, text, messages, created_at, resolved_at, resolved_by
		FROM spam_reports WHERE NOT $1 OR resolved_at IS NULL ORDER BY id DESC LIMIT $2`, open, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reports.Report
	for rows.Next() {
		var r reports.Report
		var resolved *time.Time
		if err := rows.Scan(&r.ID, &r.Reporter, &r.Reported, &r.Reason, &r.Text, &r.Messages, &r.Created, &resolved, &r.ResolvedBy); err != nil {
			return nil, err
		}
		r.Resolved = resolved
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *ReportStore) Resolve(ctx context.Context, id int64, by string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE spam_reports SET resolved_at = now(), resolved_by = $2 WHERE id = $1 AND resolved_at IS NULL`, id, by)
	return tag.RowsAffected() == 1, err
}

// PurgeResolved deletes resolved reports made before cutoff, with the
// messages they quote (retention.spam_reports). Open reports are kept.
func (s *ReportStore) PurgeResolved(ctx context.Context, cutoff time.Time) (int64, error) {
	t, err := s.pool.Exec(ctx, `DELETE FROM spam_reports WHERE resolved_at IS NOT NULL AND created_at < $1`, cutoff)
	return t.RowsAffected(), err
}
