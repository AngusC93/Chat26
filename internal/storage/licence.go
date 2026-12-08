package storage

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/licence"
)

// SeatStore implements licence.SeatStore on Postgres.
type SeatStore struct{ pool *pgxpool.Pool }

func NewSeatStore(pool *pgxpool.Pool) *SeatStore { return &SeatStore{pool: pool} }

var _ licence.SeatStore = (*SeatStore)(nil)

func (s *SeatStore) List(ctx context.Context) ([]licence.Seat, error) {
	rows, err := s.pool.Query(ctx, `SELECT account, first_seen FROM licence_seats ORDER BY first_seen, account`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []licence.Seat
	for rows.Next() {
		var st licence.Seat
		if err := rows.Scan(&st.Account, &st.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// Add records account's first sign-in; a seat already there is kept, so
// servers sharing the database agree on the order.
func (s *SeatStore) Add(ctx context.Context, account string, at time.Time) (licence.Seat, error) {
	st := licence.Seat{Account: account}
	err := s.pool.QueryRow(ctx, `INSERT INTO licence_seats (account, first_seen) VALUES ($1, $2)
		ON CONFLICT (account) DO UPDATE SET account = EXCLUDED.account
		RETURNING first_seen`, account, at).Scan(&st.FirstSeen)
	return st, err
}
