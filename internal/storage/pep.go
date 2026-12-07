package storage

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/pep"
)

// PEPStore implements pep.Store on Postgres.
type PEPStore struct {
	pool *pgxpool.Pool
	// Cipher seals stored content (ISM-1080); nil stores plaintext.
	Cipher *Cipher
}

func NewPEPStore(pool *pgxpool.Pool) *PEPStore { return &PEPStore{pool: pool} }

var _ pep.Store = (*PEPStore)(nil)

func (s *PEPStore) Load(ctx context.Context, owner string) ([]pep.NodeItems, error) {
	rows, err := s.pool.Query(ctx, `SELECT node, access, max_items FROM pep_nodes WHERE owner = $1 ORDER BY node`, owner)
	if err != nil {
		return nil, err
	}
	var out []pep.NodeItems
	idx := map[string]int{}
	for rows.Next() {
		var n pep.NodeItems
		if err := rows.Scan(&n.Name, &n.Access, &n.MaxItems); err != nil {
			rows.Close()
			return nil, err
		}
		idx[n.Name] = len(out)
		out = append(out, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.pool.Query(ctx, `SELECT node, id, payload, published FROM pep_items WHERE owner = $1 ORDER BY node, seq`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var node, payload string
		var it pep.Item
		if err := rows.Scan(&node, &it.ID, &payload, &it.Published); err != nil {
			return nil, err
		}
		if it.Payload, err = s.Cipher.open([]byte(payload), "pep", owner, node, it.ID); err != nil {
			return nil, err
		}
		if i, ok := idx[node]; ok {
			out[i].Items = append(out[i].Items, it)
		}
	}
	return out, rows.Err()
}

func (s *PEPStore) PutNode(ctx context.Context, owner string, n pep.Node) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO pep_nodes (owner, node, access, max_items) VALUES ($1, $2, $3, $4)
		ON CONFLICT (owner, node) DO UPDATE SET access = EXCLUDED.access, max_items = EXCLUDED.max_items`,
		owner, n.Name, n.Access, n.MaxItems)
	return err
}

func (s *PEPStore) DeleteNode(ctx context.Context, owner, node string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM pep_nodes WHERE owner = $1 AND node = $2`, owner, node)
	return err
}

func (s *PEPStore) PutItem(ctx context.Context, owner, node string, it pep.Item, limit int) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO pep_items (owner, node, id, payload, published) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (owner, node, id) DO UPDATE
			SET payload = EXCLUDED.payload, published = EXCLUDED.published, seq = nextval(pg_get_serial_sequence('pep_items', 'seq'))`,
			owner, node, it.ID, string(s.Cipher.Seal(it.Payload, "pep", owner, node, it.ID)), it.Published)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			DELETE FROM pep_items WHERE owner = $1 AND node = $2 AND seq NOT IN (
				SELECT seq FROM pep_items WHERE owner = $1 AND node = $2 ORDER BY seq DESC LIMIT $3)`, owner, node, limit)
		return err
	})
}

func (s *PEPStore) DeleteItem(ctx context.Context, owner, node, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM pep_items WHERE owner = $1 AND node = $2 AND id = $3`, owner, node, id)
	return err
}
