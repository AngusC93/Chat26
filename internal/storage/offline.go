package storage

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/offline"
)

// OfflineStore implements offline.Store on Postgres.
type OfflineStore struct {
	pool *pgxpool.Pool
	// Cipher seals stored content (ISM-1080); nil stores plaintext.
	Cipher *Cipher
}

func NewOfflineStore(pool *pgxpool.Pool) *OfflineStore { return &OfflineStore{pool: pool} }

var _ offline.Store = (*OfflineStore)(nil)

func (s *OfflineStore) Add(ctx context.Context, owner string, stanza []byte, max int) (bool, error) {
	// The count and insert are one statement; concurrent senders can overshoot
	// the limit by a message or two, which is harmless.
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO offline_messages (owner, stanza)
		SELECT $1, $2 WHERE (SELECT count(*) FROM offline_messages WHERE owner = $1) < $3`, owner, string(s.Cipher.Seal(stanza, "offline", owner)), max)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *OfflineStore) List(ctx context.Context, owner string) ([]offline.Message, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, stanza FROM offline_messages WHERE owner = $1 ORDER BY id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []offline.Message
	for rows.Next() {
		var m offline.Message
		var st string
		if err := rows.Scan(&m.ID, &st); err != nil {
			return nil, err
		}
		if m.Stanza, err = s.Cipher.open([]byte(st), "offline", owner); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *OfflineStore) Delete(ctx context.Context, owner string, upTo int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM offline_messages WHERE owner = $1 AND id <= $2`, owner, upTo)
	return err
}

// Purge deletes messages stored before cutoff, undelivered, and returns how
// many it deleted (retention.offline_messages).
func (s *OfflineStore) Purge(ctx context.Context, cutoff time.Time) (int64, error) {
	t, err := s.pool.Exec(ctx, `DELETE FROM offline_messages WHERE created_at < $1`, cutoff)
	return t.RowsAffected(), err
}
