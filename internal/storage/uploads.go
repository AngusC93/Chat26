package storage

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/upload"
)

// UploadStore implements upload.MetaStore on Postgres.
type UploadStore struct{ pool *pgxpool.Pool }

func NewUploadStore(pool *pgxpool.Pool) *UploadStore { return &UploadStore{pool: pool} }

var _ upload.MetaStore = (*UploadStore)(nil)

func (s *UploadStore) Add(ctx context.Context, f upload.File) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO uploads (id, owner, name, size, content_type, created_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		f.ID, f.Owner, f.Name, f.Size, f.ContentType, f.Created)
	return err
}

func (s *UploadStore) Get(ctx context.Context, id string) (upload.File, bool, error) {
	f := upload.File{ID: id}
	err := s.pool.QueryRow(ctx, `SELECT owner, name, size, content_type, created_at FROM uploads WHERE id = $1`, id).
		Scan(&f.Owner, &f.Name, &f.Size, &f.ContentType, &f.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, false, nil
	}
	return f, err == nil, err
}

func (s *UploadStore) UsedBytes(ctx context.Context, owner string) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT coalesce(sum(size), 0) FROM uploads WHERE owner = $1`, owner).Scan(&n)
	return n, err
}

// Expired returns up to limit uploads made before cutoff, oldest first.
func (s *UploadStore) Expired(ctx context.Context, cutoff time.Time, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM uploads WHERE created_at < $1 ORDER BY created_at LIMIT $2`, cutoff, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Delete removes an upload's record.
func (s *UploadStore) Delete(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM uploads WHERE id = $1`, id)
	return err
}
