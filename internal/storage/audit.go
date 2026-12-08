package storage

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditEntry is one row of the audit log.
type AuditEntry struct {
	ID        int64
	At        time.Time
	Actor     string
	ActorName string
	IP        netip.Addr
	Action    string
	Target    string
	Before    json.RawMessage // nil when absent
	After     json.RawMessage
	Hash      []byte // the hash chain entry (migration 0015)
	// Host is the Chat26 host that wrote the entry (migration 0016); empty
	// for entries from before it, or written by another program.
	Host string
}

// AuditFilter selects audit entries. Zero fields match everything.
type AuditFilter struct {
	Before int64  // entries with a smaller id (paging, newest first)
	Limit  int    // default 50, at most 200
	Actor  string // exact
	Action string // exact, or a prefix ending in "." such as "config."
}

// AuditStore reads and appends to the audit log. Changes that have their own
// store (configuration) are audited by it, in the same transaction.
type AuditStore struct{ pool *pgxpool.Pool }

func NewAuditStore(pool *pgxpool.Pool) *AuditStore { return &AuditStore{pool: pool} }

// Record appends an entry for an action that has no other storage, such as a
// sign-in or a certificate reload.
func (s *AuditStore) Record(ctx context.Context, by Actor, action, target string, details any) error {
	var after []byte
	if details != nil {
		var err error
		if after, err = json.Marshal(details); err != nil {
			return err
		}
	}
	return auditedTx(ctx, s.pool, func(tx pgx.Tx, au *auditor) error {
		return au.record(ctx, by, action, target, nil, after)
	})
}

// List returns matching entries, newest first.
func (s *AuditStore) List(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	actionExact, actionPrefix := f.Action, ""
	if strings.HasSuffix(f.Action, ".") {
		actionExact, actionPrefix = "", f.Action
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, at, actor, actor_name, actor_ip, action, target, before, after, coalesce(host, '') FROM audit_log
		WHERE ($1 = 0 OR id < $1)
		  AND ($2 = '' OR actor = $2)
		  AND ($3 = '' OR action = $3)
		  AND ($4 = '' OR starts_with(action, $4))
		ORDER BY id DESC LIMIT $5`, f.Before, f.Actor, actionExact, actionPrefix, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditEntry, error) {
		var e AuditEntry
		var ip *netip.Addr
		err := row.Scan(&e.ID, &e.At, &e.Actor, &e.ActorName, &ip, &e.Action, &e.Target, &e.Before, &e.After, &e.Host)
		if ip != nil {
			e.IP = *ip
		}
		return e, err
	})
}
