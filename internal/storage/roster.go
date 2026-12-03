package storage

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/roster"
)

// RosterStore implements roster.Store on Postgres.
type RosterStore struct{ pool *pgxpool.Pool }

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

func (s *RosterStore) Remove(ctx context.Context, owner, contact string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM roster_items WHERE owner = $1 AND contact = $2`, owner, contact)
	return tag.RowsAffected() > 0, err
}
