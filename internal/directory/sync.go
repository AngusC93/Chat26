package directory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"xmppd/internal/config"
)

// Source reads the directory.
type Source interface {
	// Users returns the accounts matching the user filter. With a non-zero
	// since, it returns only entries modified at or after since, and also
	// the localparts of entries modified since then that no longer match
	// (disabled accounts).
	Users(ctx context.Context, cfg config.LDAPConfig, since time.Time) (active []*User, inactive []string, err error)
	// Groups returns every group.
	Groups(ctx context.Context, cfg config.LDAPConfig) ([]RawGroup, error)
}

// Changes is what a sync changed.
type Changes struct {
	Old, New *Snapshot // Old is nil after the first sync
	Removed  []string  // accounts that were removed or disabled
	// PasswordChanged are accounts whose pwdChangedTime changed: their
	// password was changed or reset in the directory (ISM-2049). Directories
	// that do not keep pwdChangedTime report none.
	PasswordChanged []string
	Shared          map[string][]string
}

// Status describes the last syncs, for the admin console.
type Status struct {
	LastSync     time.Time     `json:"last_sync"`
	LastFull     time.Time     `json:"last_full"`
	Duration     time.Duration `json:"duration_ns"`
	LastError    string        `json:"last_error,omitempty"`
	LastErrorAt  time.Time     `json:"last_error_at"`
	Users        int           `json:"users"`
	Groups       int           `json:"groups"`
	SharedGroups int           `json:"shared_groups"`
	Oversized    []string      `json:"oversized_groups"`
	Removed      int           `json:"removed_last_sync"`
	Running      bool          `json:"running"`
}

const (
	fullEvery = 24 * time.Hour
	// Incremental syncs look back this much further than the last sync
	// started, to cover clock skew between this host and the directory.
	skew = 2 * time.Minute
)

// ErrNotConfigured is returned when LDAP has no URLs.
var ErrNotConfigured = errors.New("LDAP is not configured")

// Syncer keeps Dir up to date.
type Syncer struct {
	Dir      *Directory
	Source   Source
	Config   *config.Holder
	Log      *slog.Logger
	OnChange func(Changes) // called after the new snapshot is live; may be nil

	mu       sync.Mutex // one sync at a time
	since    time.Time  // start of the last successful sync
	status   atomic.Pointer[Status]
	running  atomic.Bool
	trigger  chan bool
	initOnce sync.Once
}

func (s *Syncer) init() { s.initOnce.Do(func() { s.trigger = make(chan bool, 1) }) }

// Status returns the current status.
func (s *Syncer) Status() Status {
	var st Status
	if p := s.status.Load(); p != nil {
		st = *p
	}
	st.Running = s.running.Load()
	return st
}

// Trigger asks Run to sync now. A pending full request is not downgraded.
func (s *Syncer) Trigger(full bool) {
	s.init()
	select {
	case s.trigger <- full:
	default:
		if full { // replace a queued incremental request
			select {
			case <-s.trigger:
			default:
			}
			select {
			case s.trigger <- true:
			default:
			}
		}
	}
}

// Run syncs fully at once, then incrementally every sync_interval and fully
// every 24 hours, until ctx ends.
func (s *Syncer) Run(ctx context.Context) {
	s.init()
	full := true
	for {
		err := s.Sync(ctx, full)
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrNotConfigured) {
			s.Log.Warn("directory sync failed", "full", full, "err", err)
		}
		wait := time.Duration(s.Config.Load().LDAP.SyncInterval)
		if err != nil && wait > 30*time.Second {
			wait = 30 * time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case full = <-s.trigger:
			t.Stop()
		case <-t.C:
			full = false
		}
		if st := s.Status(); time.Since(st.LastFull) >= fullEvery {
			full = true
		}
	}
}

// Sync runs one sync. An incremental sync becomes a full one when there is
// no snapshot yet.
func (s *Syncer) Sync(ctx context.Context, full bool) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running.Store(true)
	defer s.running.Store(false)
	start := time.Now()
	defer func() {
		if err != nil {
			st := s.Status()
			st.LastError, st.LastErrorAt = err.Error(), time.Now()
			s.status.Store(&st)
		}
	}()

	snap := s.Config.Load()
	cfg := snap.LDAP
	if len(cfg.URLs) == 0 {
		return ErrNotConfigured
	}
	domain := ""
	if len(snap.Server.Domains) > 0 {
		domain = snap.Server.Domains[0]
	}
	old := s.Dir.Load()
	if old == nil || s.since.IsZero() || old.Domain != domain {
		full = true
	}

	var users map[string]*User
	if full {
		list, _, err := s.Source.Users(ctx, cfg, time.Time{})
		if err != nil {
			return fmt.Errorf("users: %w", err)
		}
		if len(list) == 0 && old != nil && len(old.Users) > 0 {
			// More likely a broken filter or base DN than an empty company:
			// refuse rather than disconnect everyone.
			return fmt.Errorf("the directory returned no users (had %d); keeping the previous data", len(old.Users))
		}
		users = make(map[string]*User, len(list))
		for _, u := range list {
			users[u.Local] = u
		}
	} else {
		active, inactive, err := s.Source.Users(ctx, cfg, s.since.Add(-skew))
		if err != nil {
			return fmt.Errorf("users: %w", err)
		}
		users = maps.Clone(old.Users)
		for _, l := range inactive {
			delete(users, l)
		}
		for _, u := range active {
			users[u.Local] = u
		}
	}
	groups, err := s.Source.Groups(ctx, cfg)
	if err != nil {
		return fmt.Errorf("groups: %w", err)
	}
	cur := Build(domain, users, groups, cfg.SharedGroupMaxSize)

	ch := Changes{Old: old, New: cur, Shared: SharedDiff(old, cur)}
	if old != nil {
		for l, ou := range old.Users {
			nu := users[l]
			if nu == nil {
				ch.Removed = append(ch.Removed, l)
				continue
			}
			if p := pwdChanged(nu); p != "" && p != pwdChanged(ou) {
				ch.PasswordChanged = append(ch.PasswordChanged, l)
			}
		}
	}
	s.Dir.snap.Store(cur)
	s.since = start

	st := s.Status()
	st.LastSync, st.Duration, st.Removed = time.Now(), time.Since(start), len(ch.Removed)
	if full {
		st.LastFull = st.LastSync
	}
	st.Users, st.Groups, st.SharedGroups, st.Oversized = len(users), len(cur.Groups), 0, nil
	for _, g := range cur.Groups {
		if g.Shared {
			st.SharedGroups++
		} else if len(g.Members) > cfg.SharedGroupMaxSize {
			st.Oversized = append(st.Oversized, g.Name)
		}
	}
	st.LastError = ""
	s.status.Store(&st)
	s.Log.Info("directory synced", "full", full, "users", st.Users, "groups", st.Groups,
		"removed", len(ch.Removed), "rosters_changed", len(ch.Shared), "took", st.Duration)
	if s.OnChange != nil {
		s.OnChange(ch)
	}
	return nil
}

// pwdChanged is the user's pwdChangedTime (RFC 3112 password policy), or "".
func pwdChanged(u *User) string {
	if v := u.Attrs["pwdchangedtime"]; len(v) > 0 {
		return string(v[0])
	}
	return ""
}
