package storage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/mam"
)

// MAMStore implements mam.Store on Postgres.
type MAMStore struct {
	pool *pgxpool.Pool
	// Cipher seals stored content (ISM-1080); nil stores plaintext.
	Cipher *Cipher
}

func NewMAMStore(pool *pgxpool.Pool) *MAMStore { return &MAMStore{pool: pool} }

var _ mam.Store = (*MAMStore)(nil)

func (s *MAMStore) Add(ctx context.Context, es []mam.Entry) error {
	if len(es) == 0 {
		return nil
	}
	b := &pgx.Batch{}
	for _, e := range es {
		b.Queue(`INSERT INTO mam_messages (archive, id, with_bare, with_full, created_at, stanza)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
			e.Archive, e.ID, e.WithBare, e.WithFull, e.At, string(s.Cipher.Seal(e.Stanza, "mam", e.Archive, e.ID)))
	}
	return s.pool.SendBatch(ctx, b).Close()
}

func (s *MAMStore) Query(ctx context.Context, q mam.Query) ([]mam.Entry, bool, error) {
	where := []string{"archive = $1"}
	args := []any{q.Archive}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if q.With != "" {
		if strings.Contains(q.With, "/") {
			add("with_full = $%d", q.With)
		} else {
			add("with_bare = $%d", q.With)
		}
	}
	if !q.Start.IsZero() {
		add("created_at >= $%d", q.Start)
	}
	if !q.End.IsZero() {
		add("created_at <= $%d", q.End)
	}
	if q.AfterID != "" {
		add("id > $%d", q.AfterID)
	}
	if q.BeforeID != "" {
		add("id < $%d", q.BeforeID)
	}
	if q.IDs != nil {
		add("id = ANY($%d)", q.IDs)
	}
	backward := q.Last || q.BeforeID != ""
	order := "ASC"
	if backward {
		order = "DESC"
	}
	sql := "SELECT id, with_bare, with_full, created_at, stanza FROM mam_messages WHERE " +
		strings.Join(where, " AND ") + " ORDER BY id " + order
	if q.Max > 0 {
		sql += fmt.Sprintf(" LIMIT %d", q.Max+1)
	}
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []mam.Entry
	for rows.Next() {
		e := mam.Entry{Archive: q.Archive}
		var st string
		var at time.Time
		if err := rows.Scan(&e.ID, &e.WithBare, &e.WithFull, &at, &st); err != nil {
			return nil, false, err
		}
		e.At = at
		if e.Stanza, err = s.Cipher.open([]byte(st), "mam", e.Archive, e.ID); err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	complete := true
	if q.Max > 0 && len(out) > q.Max {
		out, complete = out[:q.Max], false
	}
	if backward {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	return out, complete, nil
}

func (s *MAMStore) Bounds(ctx context.Context, archive string) (*mam.Entry, *mam.Entry, error) {
	one := func(order string) (*mam.Entry, error) {
		e := mam.Entry{Archive: archive}
		var st string
		err := s.pool.QueryRow(ctx, `SELECT id, with_bare, with_full, created_at, stanza FROM mam_messages
			WHERE archive = $1 ORDER BY id `+order+` LIMIT 1`, archive).Scan(&e.ID, &e.WithBare, &e.WithFull, &e.At, &st)
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		e.Stanza, err = s.Cipher.open([]byte(st), "mam", archive, e.ID)
		return &e, err
	}
	first, err := one("ASC")
	if err != nil || first == nil {
		return nil, nil, err
	}
	last, err := one("DESC")
	return first, last, err
}

func (s *MAMStore) Purge(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM mam_messages WHERE created_at < $1`, before)
	return tag.RowsAffected(), err
}

func (s *MAMStore) DeleteArchive(ctx context.Context, archive string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM mam_messages WHERE archive = $1`, archive)
	return err
}
