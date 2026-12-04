package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/config"
)

var (
	// ErrNoConfig means no runtime configuration has been stored yet.
	ErrNoConfig = errors.New("storage: no active configuration")
	// ErrConflict means the active version changed since the caller read it (If-Match failed).
	ErrConflict = errors.New("storage: configuration was changed by someone else")
	// ErrNotFound means the requested version does not exist.
	ErrNotFound = errors.New("storage: not found")
)

// InvalidConfigError wraps the validation errors of a configuration the
// store refused.
type InvalidConfigError struct{ Err error }

func (e *InvalidConfigError) Error() string { return "invalid configuration: " + e.Err.Error() }
func (e *InvalidConfigError) Unwrap() error { return e.Err }

// Actor identifies who made a change, for the audit log.
type Actor struct {
	Subject string     // OIDC subject, "cli", "break-glass" or "bootstrap"
	Name    string     // display name, if known
	IP      netip.Addr // zero if unknown
}

// VersionInfo describes a stored configuration version.
type VersionInfo struct {
	ID         int64
	Author     string
	AuthorName string
	Comment    string
	BasedOn    *int64
	CreatedAt  time.Time
	Active     bool
}

// ConfigStore persists versioned runtime configuration.
type ConfigStore struct {
	pool *pgxpool.Pool
	// Channel is the Postgres NOTIFY channel announcing each newly activated
	// version, so every process (and the CLI) sees changes immediately.
	Channel string
}

// DefaultChannel is the NOTIFY channel for configuration changes.
const DefaultChannel = "xmppd_config"

func NewConfigStore(pool *pgxpool.Pool) *ConfigStore {
	return &ConfigStore{pool: pool, Channel: DefaultChannel}
}

// Active returns the active version and its document.
func (s *ConfigStore) Active(ctx context.Context) (int64, *config.Runtime, error) {
	var id int64
	var doc []byte
	err := s.pool.QueryRow(ctx, `
		SELECT v.id, v.doc FROM config_active a JOIN config_versions v ON v.id = a.version_id`).Scan(&id, &doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, ErrNoConfig
	}
	if err != nil {
		return 0, nil, err
	}
	r, err := decode(doc)
	return id, r, err
}

// Version returns one version's metadata and document.
func (s *ConfigStore) Version(ctx context.Context, id int64) (*VersionInfo, *config.Runtime, error) {
	var v VersionInfo
	var doc []byte
	err := s.pool.QueryRow(ctx, `
		SELECT v.id, v.author, v.author_name, v.comment, v.based_on, v.created_at,
		       coalesce(v.id = (SELECT version_id FROM config_active), false), v.doc
		FROM config_versions v WHERE v.id = $1`, id).Scan(&v.ID, &v.Author, &v.AuthorName, &v.Comment, &v.BasedOn, &v.CreatedAt, &v.Active, &doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	r, err := decode(doc)
	return &v, r, err
}

// Get returns a specific version's document.
func (s *ConfigStore) Get(ctx context.Context, id int64) (*config.Runtime, error) {
	var doc []byte
	err := s.pool.QueryRow(ctx, `SELECT doc FROM config_versions WHERE id = $1`, id).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return decode(doc)
}

// Put validates r, stores it as a new version and activates it, all in one
// transaction with an audit entry. ifMatch must equal the currently active
// version (0 when none exists yet), or ErrConflict is returned.
func (s *ConfigStore) Put(ctx context.Context, r *config.Runtime, ifMatch int64, by Actor, comment string) (int64, error) {
	return s.put(ctx, r, ifMatch, by, comment, "config.update", nil)
}

// Rollback re-activates the document of an earlier version as a new version.
func (s *ConfigStore) Rollback(ctx context.Context, to, ifMatch int64, by Actor) (int64, error) {
	r, err := s.Get(ctx, to)
	if err != nil {
		return 0, err
	}
	return s.put(ctx, r, ifMatch, by, fmt.Sprintf("rollback to version %d", to), "config.rollback", &to)
}

func (s *ConfigStore) put(ctx context.Context, r *config.Runtime, ifMatch int64, by Actor, comment, action string, basedOn *int64) (int64, error) {
	if err := r.Validate(); err != nil {
		return 0, &InvalidConfigError{err}
	}
	doc, err := json.Marshal(r)
	if err != nil {
		return 0, err
	}
	var id int64
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock the pointer row so concurrent writers serialise. On first
		// insert there is no row yet, so take an advisory lock instead.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLock+1); err != nil {
			return err
		}
		var cur int64
		var before []byte
		err := tx.QueryRow(ctx, `
			SELECT a.version_id, v.doc FROM config_active a JOIN config_versions v ON v.id = a.version_id`).Scan(&cur, &before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if cur != ifMatch {
			return ErrConflict
		}
		if basedOn == nil && cur != 0 {
			basedOn = &cur
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO config_versions (doc, author, author_name, comment, based_on) VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			doc, by.Subject, by.Name, comment, basedOn).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO config_active (singleton, version_id) VALUES (true, $1)
			ON CONFLICT (singleton) DO UPDATE SET version_id = EXCLUDED.version_id, updated_at = now()`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_notify($1, $2)`, s.Channel, strconv.FormatInt(id, 10)); err != nil {
			return err
		}
		return audit(ctx, tx, by, action, fmt.Sprintf("config/%d", id), before, doc)
	})
	return id, err
}

// Watch calls fn with the active version id whenever it changes, until ctx
// ends. It holds one pool connection for LISTEN. After a lost connection it
// reconnects and calls fn with the current active version, so a change made
// while disconnected is not missed. fn runs on Watch's goroutine.
func (s *ConfigStore) Watch(ctx context.Context, fn func(id int64), onErr func(error)) {
	backoff := 100 * time.Millisecond
	for first := true; ctx.Err() == nil; first = false {
		err := s.watchOnce(ctx, fn, !first)
		if ctx.Err() != nil {
			return
		}
		onErr(err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 10*time.Second)
	}
}

func (s *ConfigStore) watchOnce(ctx context.Context, fn func(int64), resync bool) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{s.Channel}.Sanitize()); err != nil {
		return err
	}
	// Leave the connection clean for the pool (its LISTEN ends with the session
	// otherwise, but the pool may hand it out again).
	defer conn.Exec(context.Background(), "UNLISTEN *")
	if resync {
		var id int64
		if err := conn.QueryRow(ctx, `SELECT version_id FROM config_active`).Scan(&id); err == nil {
			fn(id)
		}
	}
	for {
		n, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			return err
		}
		if id, err := strconv.ParseInt(n.Payload, 10, 64); err == nil {
			fn(id)
		}
	}
}

// List returns versions newest first. before=0 starts at the newest.
func (s *ConfigStore) List(ctx context.Context, limit int, before int64) ([]VersionInfo, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT v.id, v.author, v.author_name, v.comment, v.based_on, v.created_at, v.id = a.version_id
		FROM config_versions v LEFT JOIN config_active a ON true
		WHERE $1 = 0 OR v.id < $1
		ORDER BY v.id DESC LIMIT $2`, before, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (VersionInfo, error) {
		var v VersionInfo
		var active *bool
		err := row.Scan(&v.ID, &v.Author, &v.AuthorName, &v.Comment, &v.BasedOn, &v.CreatedAt, &active)
		v.Active = active != nil && *active
		return v, err
	})
}

func decode(doc []byte) (*config.Runtime, error) {
	var r config.Runtime
	if err := json.Unmarshal(doc, &r); err != nil {
		return nil, fmt.Errorf("stored config is corrupt: %w", err)
	}
	return &r, nil
}

func audit(ctx context.Context, tx pgx.Tx, by Actor, action, target string, before, after []byte) error {
	var ip *netip.Addr
	if by.IP.IsValid() {
		ip = &by.IP
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO audit_log (actor, actor_name, actor_ip, action, target, before, after) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		by.Subject, by.Name, ip, action, target, nullJSON(before), nullJSON(after))
	return err
}

func nullJSON(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}
