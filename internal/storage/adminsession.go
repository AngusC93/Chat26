package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
type AdminSessionStore struct {
	pool *pgxpool.Pool
	// Cipher seals the stored ID token, which carries the user's name and
	// email (ISM-1080); nil stores plaintext.
	Cipher *Cipher
}

func (s *AdminSessionStore) sealID(token, idt string) string {
	if idt == "" {
		return ""
	}
	return string(s.Cipher.Seal([]byte(idt), "admin-id-token", hex.EncodeToString(hashToken(token))))
}

// openID returns the ID token, or "" if it cannot be opened: it is only
// the logout hint.
func (s *AdminSessionStore) openID(token, v string) string {
	pt, err := s.Cipher.open([]byte(v), "admin-id-token", hex.EncodeToString(hashToken(token)))
	if err != nil {
		return ""
	}
	return string(pt)
}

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
	return auditedTx(ctx, s.pool, func(tx pgx.Tx, au *auditor) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO admin_sessions (token_hash, subject, name, email, role, ip, user_agent, id_token, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			hashToken(token), a.Subject, a.Name, a.Email, a.Role, ip, a.UserAgent, s.sealID(token, a.IDToken), a.ExpiresAt); err != nil {
			return err
		}
		details, _ := json.Marshal(map[string]string{"role": a.Role, "name": a.Name})
		return au.record(ctx, Actor{Subject: a.Subject, Name: a.Name, IP: a.IP}, "admin.login", "", nil, details)
	})
}

// Get returns the session for token if it has not expired and was used within
// idle. It refreshes last_seen_at at most once a minute.
// With touch, the request counts as the user's activity and extends the
// idle window; background requests (live updates, timed refreshes) do not,
// so an unattended console still times out.
func (s *AdminSessionStore) Get(ctx context.Context, token string, idle time.Duration, touch bool) (*AdminSession, error) {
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
	a.IDToken = s.openID(token, a.IDToken)
	if touch && time.Since(a.LastSeenAt) > time.Minute {
		_, _ = s.pool.Exec(ctx, `UPDATE admin_sessions SET last_seen_at = now() WHERE token_hash = $1`, hashToken(token))
	}
	return &a, nil
}

// Delete ends a session, audited as admin.logout. It returns the deleted session.
func (s *AdminSessionStore) Delete(ctx context.Context, token string) (*AdminSession, error) {
	var a AdminSession
	var ip *netip.Addr
	err := auditedTx(ctx, s.pool, func(tx pgx.Tx, au *auditor) error {
		err := tx.QueryRow(ctx, `DELETE FROM admin_sessions WHERE token_hash = $1 RETURNING subject, name, role, id_token, ip`,
			hashToken(token)).Scan(&a.Subject, &a.Name, &a.Role, &a.IDToken, &ip)
		if err != nil {
			return err
		}
		if ip != nil {
			a.IP = *ip
		}
		return au.record(ctx, Actor{Subject: a.Subject, Name: a.Name, IP: a.IP}, "admin.logout", "", nil, nil)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	a.IDToken = s.openID(token, a.IDToken)
	return &a, err
}

// DeleteExpired removes expired sessions and returns how many were removed.
func (s *AdminSessionStore) DeleteExpired(ctx context.Context, idle time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM admin_sessions WHERE expires_at <= now() OR last_seen_at <= now() - $1::interval`, idle)
	return tag.RowsAffected(), err
}

// BreakGlassCode is a one-time admin console sign-in issued from the
// command line, for when the identity provider is down or misconfigured.
type BreakGlassCode struct {
	Role       string
	Reason     string
	IssuedBy   string // the local user who ran the command
	SessionTTL time.Duration
	Expires    time.Time
}

// IssueBreakGlass stores a code, audited as admin.break_glass_issued.
func (s *AdminSessionStore) IssueBreakGlass(ctx context.Context, code string, c BreakGlassCode) error {
	return auditedTx(ctx, s.pool, func(tx pgx.Tx, au *auditor) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO break_glass_codes (code_hash, role, reason, issued_by, session_ttl, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, hashToken(code), c.Role, c.Reason, c.IssuedBy, c.SessionTTL, c.Expires); err != nil {
			return err
		}
		details, _ := json.Marshal(map[string]any{"role": c.Role, "reason": c.Reason,
			"expires": c.Expires.UTC(), "session_ttl": c.SessionTTL.String()})
		return au.record(ctx, Actor{Subject: "break-glass", Name: c.IssuedBy}, "admin.break_glass_issued", "", nil, details)
	})
}

// RedeemBreakGlass uses up a code. It returns ErrNotFound for an unknown,
// used or expired code.
func (s *AdminSessionStore) RedeemBreakGlass(ctx context.Context, code string) (*BreakGlassCode, error) {
	var c BreakGlassCode
	err := s.pool.QueryRow(ctx, `
		DELETE FROM break_glass_codes WHERE code_hash = $1
		RETURNING role, reason, issued_by, session_ttl, expires_at`, hashToken(code)).
		Scan(&c.Role, &c.Reason, &c.IssuedBy, &c.SessionTTL, &c.Expires)
	_, _ = s.pool.Exec(ctx, `DELETE FROM break_glass_codes WHERE expires_at <= now()`)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !time.Now().Before(c.Expires) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}
