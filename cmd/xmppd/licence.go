package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/licence"
	"xmppd/internal/storage"
)

// newLicence builds the licence manager. dir may be nil (CLI).
func newLicence(boot *config.Bootstrap, pool *pgxpool.Pool, holder *config.Holder, dir *directory.Directory) *licence.Manager {
	return &licence.Manager{
		Path:  boot.Licence.File,
		Keys:  licence.IssuerKeys(),
		Store: storage.NewSeatStore(pool),
		Log:   slog.Default().With("component", "licence"),
		DirectoryUsers: func() int {
			if dir == nil {
				return 0
			}
			if s := dir.Load(); s != nil {
				return len(s.Users)
			}
			return 0
		},
		Domains: func() []string {
			if holder == nil {
				return nil
			}
			return holder.Load().Runtime.Server.Domains
		},
	}
}

// watchLicence re-reads the licence file and seats every hour (another
// server may share the database), and logs a state that needs attention.
func watchLicence(ctx context.Context, m *licence.Manager) {
	report := func() {
		st := m.Status()
		if st.State == licence.Valid && len(st.Warnings) == 0 {
			return
		}
		level := slog.LevelWarn
		if st.State == licence.Limited {
			level = slog.LevelError
		}
		m.Log.Log(ctx, level, "licence needs attention", "state", st.State,
			"problems", st.Problems, "warnings", st.Warnings, "seats", st.Seats, "max_users", st.MaxUsers)
	}
	report()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.Load(ctx); err != nil {
				m.Log.Error("reloading licence", "err", err)
			}
			report()
		}
	}
}

// licenceCmd: `chat26 licence show`.
func licenceCmd(ctx context.Context, boot *config.Bootstrap, pool *pgxpool.Pool, store *storage.ConfigStore, args []string) error {
	if len(args) == 0 || args[0] != "show" {
		return errors.New("usage: chat26 licence show")
	}
	var holder *config.Holder
	if v, rt, err := store.Active(ctx); err == nil {
		holder, _ = config.NewHolder(v, rt)
	}
	m := newLicence(boot, pool, holder, nil)
	if err := m.Load(ctx); err != nil {
		return err
	}
	st := m.Status()
	w := os.Stdout
	fmt.Fprintf(w, "State:     %s\n", st.State)
	if st.Customer != "" {
		fmt.Fprintf(w, "Customer:  %s\nLicence:   %s\nExpires:   %s\n", st.Customer, st.ID, st.Expires)
		if len(st.Domains) > 0 {
			fmt.Fprintf(w, "Domains:   %s\n", strings.Join(st.Domains, ", "))
		}
	}
	fmt.Fprintf(w, "Users:     %d signed in, %d covered\n", st.Seats, st.MaxUsers)
	if st.GraceEnd != nil {
		fmt.Fprintf(w, "Grace end: %s\n", st.GraceEnd.UTC().Format(time.RFC3339))
	}
	for _, p := range st.Problems {
		fmt.Fprintf(w, "Problem:   %s\n", p)
	}
	for _, p := range st.Warnings {
		fmt.Fprintf(w, "Warning:   %s\n", p)
	}
	return nil
}
