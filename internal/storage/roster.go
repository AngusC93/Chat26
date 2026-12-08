package storage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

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
		if err := r.Scan(&it.JID, &it.Name, &it.Subscription, &it.Ask, &it.Groups); err != nil {
			return it, err
		}
		return it, s.open(owner, &it)
	})
}

// The contact's name and groups are sealed (ISM-1080): the name on its own,
// the groups as one JSON list in a one-element array. owner and contact
// stay in the clear: they are the keys, and presence fan-out looks rows up
// by contact. Rows written before sealing are read as they are.
func (s *RosterStore) seal(owner, contact, name string, groups []string) (string, []string) {
	if s.Cipher == nil {
		return name, groups
	}
	if name != "" {
		name = string(s.Cipher.Seal([]byte(name), "roster-name", owner, contact))
	}
	if len(groups) > 0 {
		j, _ := json.Marshal(groups)
		groups = []string{string(s.Cipher.Seal(j, "roster-groups", owner, contact))}
	}
	return name, groups
}

func (s *RosterStore) open(owner string, it *roster.Item) error {
	name, err := s.Cipher.open([]byte(it.Name), "roster-name", owner, it.JID)
	if err != nil {
		return err
	}
	it.Name = string(name)
	if len(it.Groups) == 1 && strings.HasPrefix(it.Groups[0], cipherPrefix) {
		j, err := s.Cipher.open([]byte(it.Groups[0]), "roster-groups", owner, it.JID)
		if err != nil {
			return err
		}
		var gs []string
		if err := json.Unmarshal(j, &gs); err != nil {
			return err
		}
		it.Groups = gs
	}
	if it.Groups == nil {
		it.Groups = []string{}
	}
	return nil
}

func (s *RosterStore) SetNameGroups(ctx context.Context, owner, contact, name string, groups []string) (roster.Item, error) {
	if groups == nil {
		groups = []string{}
	}
	it := roster.Item{JID: contact}
	sn, sg := s.seal(owner, contact, name, groups)
	err := s.pool.QueryRow(ctx, `
		INSERT INTO roster_items (owner, contact, name, groups) VALUES ($1, $2, $3, $4)
		ON CONFLICT (owner, contact) DO UPDATE SET name = EXCLUDED.name, groups = EXCLUDED.groups, updated_at = now()
		RETURNING subscription, ask`, owner, contact, sn, sg).
		Scan(&it.Subscription, &it.Ask)
	it.Name, it.Groups = name, groups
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
	if err == nil {
		err = s.open(owner, &it)
	}
	return it, err == nil, err
}

func (s *RosterStore) Put(ctx context.Context, owner string, it roster.Item) error {
	groups := it.Groups
	if groups == nil {
		groups = []string{}
	}
	name, groups := s.seal(owner, it.JID, it.Name, groups)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO roster_items (owner, contact, name, subscription, ask, groups) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (owner, contact) DO UPDATE SET name = EXCLUDED.name, subscription = EXCLUDED.subscription,
			ask = EXCLUDED.ask, groups = EXCLUDED.groups, updated_at = now()`,
		owner, it.JID, name, it.Subscription, it.Ask, groups)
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
