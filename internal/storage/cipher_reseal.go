package storage

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// sealedTable describes a table whose content column Cipher seals.
type sealedTable struct {
	name    string
	keys    []string // primary key columns, in order
	content string
	bytea   bool
	set     string // the SET clause for $1, if not "content = $1"
	match   string // the WHERE test against $2, if not "content = $2"
	skip0   bool   // leave empty values alone
	label   string
	ad      func(k []string) []string // the associated data after label
}

var sealedTables = []sealedTable{
	{name: "mam_messages", keys: []string{"archive", "id"}, content: "stanza", label: "mam",
		ad: func(k []string) []string { return k }},
	{name: "offline_messages", keys: []string{"id::text", "owner"}, content: "stanza", label: "offline",
		ad: func(k []string) []string { return k[1:] }},
	{name: "pep_items", keys: []string{"owner", "node", "id"}, content: "payload", label: "pep",
		ad: func(k []string) []string { return k }},
	{name: "presence_pending", keys: []string{"owner", "contact"}, content: "stanza", label: "pending",
		ad: func(k []string) []string { return k }},
	{name: "user_data", keys: []string{"owner", "kind", "key"}, content: "value", bytea: true, label: "user_data",
		ad: func(k []string) []string { return k }},
	{name: "muc_rooms", keys: []string{"jid"}, content: "subject", label: "muc-subject",
		ad: func(k []string) []string { return k }},
	{name: "muc_rooms", keys: []string{"jid"}, content: "config->>'password'", label: "muc-password",
		set: "config = jsonb_set(config, '{password}', to_jsonb($1::text))", match: "config->>'password' = $2", skip0: true,
		ad: func(k []string) []string { return k }},
	{name: "roster_items", keys: []string{"owner", "contact"}, content: "name", label: "roster-name", skip0: true,
		ad: func(k []string) []string { return k }},
	// Groups are sealed as one JSON list in a one-element array; plaintext
	// rows are read as their JSON list.
	{name: "roster_items", keys: []string{"owner", "contact"}, content: rosterGroups, label: "roster-groups", skip0: true,
		set: "groups = ARRAY[$1::text]", match: rosterGroups + " = $2",
		ad: func(k []string) []string { return k }},
	{name: "uploads", keys: []string{"id"}, content: "name", label: "upload-name",
		ad: func(k []string) []string { return k }},
	{name: "uploads", keys: []string{"id"}, content: "content_type", label: "upload-type", skip0: true,
		ad: func(k []string) []string { return k }},
}

const rosterGroups = `(CASE WHEN cardinality(groups) = 0 THEN '' WHEN cardinality(groups) = 1 AND groups[1] LIKE '` +
	cipherPrefix + `%' THEN groups[1] ELSE array_to_json(groups)::text END)`

// SealData seals every row of the user-data tables that is not yet sealed
// under c's current key: plaintext written before encryption, and rows
// sealed under the previous key. It reports the rows changed per table.
// It works in batches and only replaces a value that is unchanged since it
// was read, so it can run while the server is up. Safe to run again.
func SealData(ctx context.Context, pool *pgxpool.Pool, c *Cipher) (map[string]int64, error) {
	out := map[string]int64{}
	for _, t := range sealedTables {
		n, err := t.seal(ctx, pool, c)
		out[t.name] += n
		if err != nil {
			return out, fmt.Errorf("%s: %w", t.name, err)
		}
	}
	return out, nil
}

func (t sealedTable) seal(ctx context.Context, pool *pgxpool.Pool, c *Cipher) (int64, error) {
	const batch = 500
	keyList := strings.Join(t.keys, ", ")
	var last []string
	var changed int64
	for {
		where, args := "", []any{}
		if last != nil {
			ph := make([]string, len(last))
			for i, v := range last {
				args = append(args, v)
				ph[i] = fmt.Sprintf("$%d", i+1)
			}
			where = fmt.Sprintf("WHERE (%s) > (%s)", keyList, strings.Join(ph, ", "))
		}
		rows, err := pool.Query(ctx, fmt.Sprintf("SELECT %s, %s FROM %s %s ORDER BY %s LIMIT %d",
			keyList, t.content, t.name, where, keyList, batch), args...)
		if err != nil {
			return changed, err
		}
		type row struct {
			keys []string
			val  []byte
		}
		var rs []row
		for rows.Next() {
			vals, err := rows.Values()
			if err != nil {
				rows.Close()
				return changed, err
			}
			r := row{}
			for _, v := range vals[:len(t.keys)] {
				r.keys = append(r.keys, fmt.Sprint(v))
			}
			switch v := vals[len(t.keys)].(type) {
			case []byte:
				r.val = v
			case string:
				r.val = []byte(v)
			}
			rs = append(rs, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return changed, err
		}
		for _, r := range rs {
			id := append([]string{t.label}, t.ad(r.keys)...)
			pt, current, err := c.Open(r.val, id...)
			if err != nil {
				return changed, fmt.Errorf("row %v: %w", r.keys, err)
			}
			if current || (t.skip0 && len(pt) == 0) {
				continue
			}
			var nv, ov any = string(c.Seal(pt, id...)), string(r.val)
			if t.bytea {
				nv, ov = c.Seal(pt, id...), r.val
			}
			conds := make([]string, len(t.keys))
			args := []any{nv, ov}
			for i, k := range t.keys {
				args = append(args, r.keys[i])
				conds[i] = fmt.Sprintf("%s = $%d", k, i+3)
			}
			set, match := t.set, t.match
			if set == "" {
				set, match = t.content+" = $1", t.content+" = $2"
			}
			tag, err := pool.Exec(ctx, fmt.Sprintf("UPDATE %s SET %s WHERE %s AND %s",
				t.name, set, match, strings.Join(conds, " AND ")), args...)
			if err != nil {
				return changed, err
			}
			changed += tag.RowsAffected()
		}
		if len(rs) < batch {
			return changed, nil
		}
		last = rs[len(rs)-1].keys
	}
}
