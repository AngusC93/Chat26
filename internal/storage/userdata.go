package storage

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/userdata"
)

// UserDataStore implements userdata.Store on Postgres.
type UserDataStore struct {
	pool *pgxpool.Pool
	// Cipher seals stored content (ISM-1080); nil stores plaintext.
	Cipher *Cipher
}

func NewUserDataStore(pool *pgxpool.Pool) *UserDataStore { return &UserDataStore{pool: pool} }

var _ userdata.Store = (*UserDataStore)(nil)

func (s *UserDataStore) Get(ctx context.Context, owner, kind, key string) ([]byte, bool, error) {
	var v []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM user_data WHERE owner = $1 AND kind = $2 AND key = $3`, owner, kind, key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	v, err = s.Cipher.open(v, "user_data", owner, kind, key)
	return v, err == nil, err
}

func (s *UserDataStore) Put(ctx context.Context, owner, kind, key string, value []byte) error {
	value = s.Cipher.Seal(value, "user_data", owner, kind, key)
	if value == nil {
		value = []byte{} // bytea NOT NULL
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO user_data (owner, kind, key, value) VALUES ($1, $2, $3, $4)
		ON CONFLICT (owner, kind, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, owner, kind, key, value)
	return err
}

func (s *UserDataStore) Delete(ctx context.Context, owner, kind, key string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM user_data WHERE owner = $1 AND kind = $2 AND key = $3`, owner, kind, key)
	return err
}

func (s *UserDataStore) List(ctx context.Context, owner, kind string) (map[string][]byte, error) {
	rows, err := s.pool.Query(ctx, `SELECT key, value FROM user_data WHERE owner = $1 AND kind = $2`, owner, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var k string
		var v []byte
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if out[k], err = s.Cipher.open(v, "user_data", owner, kind, k); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}
