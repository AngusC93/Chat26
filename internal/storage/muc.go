package storage

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/muc"
)

// MUCStore implements muc.Store on Postgres.
type MUCStore struct {
	pool *pgxpool.Pool
	// Cipher seals the room password and subject (ISM-1080); nil stores
	// plaintext.
	Cipher *Cipher
}

func NewMUCStore(pool *pgxpool.Pool) *MUCStore { return &MUCStore{pool: pool} }

var _ muc.Store = (*MUCStore)(nil)

func (s *MUCStore) All(ctx context.Context) ([]muc.Stored, error) {
	rows, err := s.pool.Query(ctx, `SELECT jid, config, affiliations, subject, subject_from, secret, created_at FROM muc_rooms`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []muc.Stored
	for rows.Next() {
		var r muc.Stored
		var cfg, affs []byte
		if err := rows.Scan(&r.JID, &cfg, &affs, &r.Subject, &r.SubjectFrom, &r.Secret, &r.Created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(cfg, &r.Config); err != nil {
			return nil, err
		}
		subj, err := s.Cipher.open([]byte(r.Subject), "muc-subject", r.JID)
		if err != nil {
			return nil, fmt.Errorf("room %s subject: %w", r.JID, err)
		}
		r.Subject = string(subj)
		pw, err := s.Cipher.open([]byte(r.Config.Password), "muc-password", r.JID)
		if err != nil {
			return nil, fmt.Errorf("room %s password: %w", r.JID, err)
		}
		r.Config.Password = string(pw)
		if err := json.Unmarshal(affs, &r.Affiliations); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *MUCStore) Save(ctx context.Context, r muc.Stored) error {
	if r.Config.Password != "" {
		r.Config.Password = string(s.Cipher.Seal([]byte(r.Config.Password), "muc-password", r.JID))
	}
	r.Subject = string(s.Cipher.Seal([]byte(r.Subject), "muc-subject", r.JID))
	cfg, err := json.Marshal(r.Config)
	if err != nil {
		return err
	}
	if r.Affiliations == nil {
		r.Affiliations = map[string]string{}
	}
	affs, err := json.Marshal(r.Affiliations)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO muc_rooms (jid, config, affiliations, subject, subject_from, secret, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (jid) DO UPDATE SET config = EXCLUDED.config, affiliations = EXCLUDED.affiliations,
			subject = EXCLUDED.subject, subject_from = EXCLUDED.subject_from, updated_at = now()`,
		r.JID, cfg, affs, r.Subject, r.SubjectFrom, r.Secret, r.Created)
	return err
}

func (s *MUCStore) Delete(ctx context.Context, jid string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM muc_rooms WHERE jid = $1`, jid)
	return err
}
