package storage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AdminSession is a signed-in admin UI user.
type AdminSession struct {
	Subject    string
	Name       string
	Email      string
	Role       string // viewer | operator | admin
	IP         netip.Addr
	UserAgent  string
	IDToken    string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// AdminSessionStore keeps admin UI sessions. Tokens are stored hashed, so a
// database leak does not hand out live sessions.
type AdminSessionStore struct{ pool *pgxpool.Pool }

func NewAdminSessionStore(pool *pgxpool.Pool) *AdminSessionStore {
	return &AdminSessionStore{pool: pool}
}

func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// Create stores a session for token, audited as admin.login.
func (s *AdminSessionStore) Create(ctx context.Context, token string, a AdminSession) error {
	var ip *netip.Addr
	if a.IP.IsValid() {
		ip = &a.IP
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_sessions (token_hash, subject, name, email, role, ip, user_agent, id_token, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			hashToken(token), a.Subject, a.Name, a.Email, a.Role, ip, a.UserAgent, a.IDToken, a.ExpiresAt); err != nil {
			return err
		}
		details, _ := json.Marshal(map[string]string{"role": a.Role, "name": a.Name})
		return audit(ctx, tx, Actor{Subject: a.Subject, Name: a.Name, IP: a.IP}, "admin.login", "", nil, details)
	})
}

// Get returns the session for token if it has not expired and was used within
// idle. It refreshes last_seen_at at most once a minute.
func (s *AdminSessionStore) Get(ctx context.Context, token string, idle time.Duration) (*AdminSession, error) {
	var a AdminSession
	var ip *netip.Addr
	err := s.pool.QueryRow(ctx, `
		SELECT subject, name, email, role, ip, user_agent, id_token, created_at, last_seen_at, expires_at
		FROM admin_sessions
		WHERE token_hash = $1 AND expires_at > now() AND last_seen_at > now() - $2::interval`,
		hashToken(token), idle).Scan(&a.Subject, &a.Name, &a.Email, &a.Role, &ip, &a.UserAgent, &a.IDToken,
		&a.CreatedAt, &a.LastSeenAt, &a.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if ip != nil {
		a.IP = *ip
	}
	if time.Since(a.LastSeenAt) > time.Minute {
		_, _ = s.pool.Exec(ctx, `UPDATE admin_sessions SET last_seen_at = now() WHERE token_hash = $1`, hashToken(token))
	}
	return &a, nil
}

// Delete ends a session, audited as admin.logout. It returns the deleted session.
func (s *AdminSessionStore) Delete(ctx context.Context, token string) (*AdminSession, error) {
	var a AdminSession
	var ip *netip.Addr
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `DELETE FROM admin_sessions WHERE token_hash = $1 RETURNING subject, name, role, id_token, ip`,
			hashToken(token)).Scan(&a.Subject, &a.Name, &a.Role, &a.IDToken, &ip)
		if err != nil {
			return err
		}
		if ip != nil {
			a.IP = *ip
		}
		return audit(ctx, tx, Actor{Subject: a.Subject, Name: a.Name, IP: a.IP}, "admin.logout", "", nil, nil)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

// DeleteExpired removes expired sessions and returns how many were removed.
func (s *AdminSessionStore) DeleteExpired(ctx context.Context, idle time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM admin_sessions WHERE expires_at <= now() OR last_seen_at <= now() - $1::interval`, idle)
	return tag.RowsAffected(), err
}
