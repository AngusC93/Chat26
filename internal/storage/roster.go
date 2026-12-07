package storage

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/roster"
)

// RosterStore implements roster.Store on Postgres.
type RosterStore struct {
	pool *pgxpool.Pool
	// Cipher seals stored content (ISM-1080); nil stores plaintext.
	Cipher *Cipher
}

func NewRosterStore(pool *pgxpool.Pool) *RosterStore { return &RosterStore{pool: pool} }

var _ roster.Store = (*RosterStore)(nil)

func (s *RosterStore) Get(ctx context.Context, owner string) ([]roster.Item, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT contact, name, subscription, ask, groups FROM roster_items WHERE owner = $1 ORDER BY contact`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (roster.Item, error) {
		var it roster.Item
		err := r.Scan(&it.JID, &it.Name, &it.Subscription, &it.Ask, &it.Groups)
		return it, err
	})
}

func (s *RosterStore) SetNameGroups(ctx context.Context, owner, contact, name string, groups []string) (roster.Item, error) {
	if groups == nil {
		groups = []string{}
	}
	it := roster.Item{JID: contact}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO roster_items (owner, contact, name, groups) VALUES ($1, $2, $3, $4)
		ON CONFLICT (owner, contact) DO UPDATE SET name = EXCLUDED.name, groups = EXCLUDED.groups, updated_at = now()
		RETURNING name, subscription, ask, groups`, owner, contact, name, groups).
		Scan(&it.Name, &it.Subscription, &it.Ask, &it.Groups)
	return it, err
}

func (s *RosterStore) Item(ctx context.Context, owner, contact string) (roster.Item, bool, error) {
	it := roster.Item{JID: contact}
	err := s.pool.QueryRow(ctx, `
		SELECT name, subscription, ask, groups FROM roster_items WHERE owner = $1 AND contact = $2`, owner, contact).
		Scan(&it.Name, &it.Subscription, &it.Ask, &it.Groups)
	if errors.Is(err, pgx.ErrNoRows) {
		return roster.Item{}, false, nil
	}
	return it, err == nil, err
}

func (s *RosterStore) Put(ctx context.Context, owner string, it roster.Item) error {
	groups := it.Groups
	if groups == nil {
		groups = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO roster_items (owner, contact, name, subscription, ask, groups) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (owner, contact) DO UPDATE SET name = EXCLUDED.name, subscription = EXCLUDED.subscription,
			ask = EXCLUDED.ask, groups = EXCLUDED.groups, updated_at = now()`,
		owner, it.JID, it.Name, it.Subscription, it.Ask, groups)
	return err
}

func (s *RosterStore) AddPending(ctx context.Context, owner, contact string, stanza []byte) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO presence_pending (owner, contact, stanza) VALUES ($1, $2, $3)
		ON CONFLICT (owner, contact) DO UPDATE SET stanza = EXCLUDED.stanza, created_at = now()`, owner, contact, string(s.Cipher.Seal(stanza, "pending", owner, contact)))
	return err
}

func (s *RosterStore) RemovePending(ctx context.Context, owner, contact string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM presence_pending WHERE owner = $1 AND contact = $2`, owner, contact)
	return tag.RowsAffected() > 0, err
}

func (s *RosterStore) Pending(ctx context.Context, owner string) ([]roster.Pending, error) {
	rows, err := s.pool.Query(ctx, `SELECT contact, stanza FROM presence_pending WHERE owner = $1 ORDER BY contact`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (roster.Pending, error) {
		var p roster.Pending
		var st string
		if err := r.Scan(&p.Contact, &st); err != nil {
			return p, err
		}
		var err error
		p.Stanza, err = s.Cipher.open([]byte(st), "pending", owner, p.Contact)
		return p, err
	})
}

func (s *RosterStore) Remove(ctx context.Context, owner, contact string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM roster_items WHERE owner = $1 AND contact = $2`, owner, contact)
	return tag.RowsAffected() > 0, err
}
