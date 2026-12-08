package storage

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/upload"
)

// UploadStore implements upload.MetaStore on Postgres. The file name and
// content type are sealed (ISM-1080); owner, size and times stay in the
// clear for quotas and retention.
type UploadStore struct {
	pool *pgxpool.Pool
	// Cipher seals stored content; nil stores plaintext.
	Cipher *Cipher
}

func NewUploadStore(pool *pgxpool.Pool) *UploadStore { return &UploadStore{pool: pool} }

func (s *UploadStore) sealOpt(v, label, id string) string {
	if v == "" {
		return ""
	}
	return string(s.Cipher.Seal([]byte(v), label, id))
}

var _ upload.MetaStore = (*UploadStore)(nil)

func (s *UploadStore) Add(ctx context.Context, f upload.File) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO uploads (id, owner, name, size, content_type, created_at, label) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		f.ID, f.Owner, string(s.Cipher.Seal([]byte(f.Name), "upload-name", f.ID)), f.Size,
		s.sealOpt(f.ContentType, "upload-type", f.ID), f.Created, f.Label)
	return err
}

func (s *UploadStore) Get(ctx context.Context, id string) (upload.File, bool, error) {
	f := upload.File{ID: id}
	err := s.pool.QueryRow(ctx, `SELECT owner, name, size, content_type, created_at, label FROM uploads WHERE id = $1`, id).
		Scan(&f.Owner, &f.Name, &f.Size, &f.ContentType, &f.Created, &f.Label)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, false, nil
	}
	if err != nil {
		return f, false, err
	}
	name, err := s.Cipher.open([]byte(f.Name), "upload-name", id)
	if err != nil {
		return f, false, err
	}
	ctype, err := s.Cipher.open([]byte(f.ContentType), "upload-type", id)
	if err != nil {
		return f, false, err
	}
	f.Name, f.ContentType = string(name), string(ctype)
	return f, true, nil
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
