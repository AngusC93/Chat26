package storage

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/fast"
)

// FASTStore implements fast.Store on Postgres.
type FASTStore struct{ pool *pgxpool.Pool }

func NewFASTStore(pool *pgxpool.Pool) *FASTStore { return &FASTStore{pool: pool} }

var _ fast.Store = (*FASTStore)(nil)

func (s *FASTStore) Put(ctx context.Context, t fast.Token) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO fast_tokens (owner, agent, id, mechanism, created_at, expires_at, count)
		VALUES ($1, $2, $3, $4, $5, $6, 0)`, t.User, t.Agent, t.ID, t.Mechanism, t.Created, t.Expires); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM fast_tokens WHERE owner = $1 AND agent = $2 AND id NOT IN (
		SELECT id FROM fast_tokens WHERE owner = $1 AND agent = $2 ORDER BY created_at DESC LIMIT $3)`,
		t.User, t.Agent, fast.PerAgent); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM fast_tokens WHERE expires_at < now()`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *FASTStore) List(ctx context.Context, user string) ([]fast.Token, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent, id, mechanism, created_at, expires_at, count FROM fast_tokens
		WHERE owner = $1 AND expires_at > now()`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []fast.Token
	for rows.Next() {
		t := fast.Token{User: user}
		var created, expires time.Time
		var count int64
		if err := rows.Scan(&t.Agent, &t.ID, &t.Mechanism, &created, &expires, &count); err != nil {
			return nil, err
		}
		t.Created, t.Expires, t.Count = created, expires, uint32(count)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *FASTStore) Delete(ctx context.Context, user, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM fast_tokens WHERE owner = $1 AND id = $2`, user, id)
	return err
}

func (s *FASTStore) DeleteUser(ctx context.Context, user string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM fast_tokens WHERE owner = $1`, user)
	return err
}

func (s *FASTStore) Advance(ctx context.Context, user, id string, count uint32) (bool, error) {
	if count == math.MaxUint32 {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx, `UPDATE fast_tokens SET count = $3 + 1 WHERE owner = $1 AND id = $2 AND count <= $3`,
		user, id, int64(count))
	return err == nil && tag.RowsAffected() == 1, err
}
