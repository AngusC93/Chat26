package licence

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// State is how the licence stands.
type State string

const (
	Valid      State = "valid"
	Evaluation State = "evaluation" // no licence installed
	InGrace    State = "grace"      // expired or over its users, still working
	Limited    State = "limited"    // grace over: sign-ins it does not cover are refused
)

// Seat is an account that has signed in.
type Seat struct {
	Account   string
	FirstSeen time.Time
}

// SeatStore keeps seats.
type SeatStore interface {
	List(ctx context.Context) ([]Seat, error)
	// Add records account if it is not already there and returns its seat.
	Add(ctx context.Context, account string, at time.Time) (Seat, error)
}

// Status is reported to the admin console, logs and metrics.
type Status struct {
	State    State      `json:"state"`
	ID       string     `json:"id,omitempty"`
	Customer string     `json:"customer,omitempty"`
	Expires  string     `json:"expires,omitempty"`
	MaxUsers int        `json:"max_users"`
	Domains  []string   `json:"domains,omitempty"`
	Seats    int        `json:"seats"`           // accounts that have signed in
	Users    int        `json:"directory_users"` // accounts in the directory
	DaysLeft *int       `json:"days_left,omitempty"`
	GraceEnd *time.Time `json:"grace_ends,omitempty"`
	// Problems explain a state other than valid; Warnings need attention
	// but change nothing yet.
	Problems []string `json:"problems,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Manager holds the installed licence and the seats.
type Manager struct {
	Path  string // licence file; empty for none
	Keys  []ed25519.PublicKey
	Store SeatStore
	Log   *slog.Logger
	Now   func() time.Time
	// DirectoryUsers and Domains describe the server, for warnings.
	DirectoryUsers func() int
	Domains        func() []string

	mu      sync.Mutex
	lic     *Licence
	loadErr error
	mod     time.Time
	seats   []Seat         // by first sign-in
	rank    map[string]int // account → index in seats
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// Load reads the seats and the licence file. Call it before serving.
func (m *Manager) Load(ctx context.Context) error {
	if m.Store != nil {
		seats, err := m.Store.List(ctx)
		if err != nil {
			return fmt.Errorf("licence seats: %w", err)
		}
		m.mu.Lock()
		m.seats, m.rank = nil, map[string]int{}
		for _, s := range seats {
			m.addLocked(s)
		}
		m.mu.Unlock()
	}
	m.Reload()
	return nil
}

func (m *Manager) addLocked(s Seat) {
	if m.rank == nil {
		m.rank = map[string]int{}
	}
	if _, ok := m.rank[s.Account]; ok {
		return
	}
	m.rank[s.Account] = len(m.seats)
	m.seats = append(m.seats, s)
}

// Reload re-reads the licence file when it has changed, and logs the result.
func (m *Manager) Reload() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Path == "" {
		return
	}
	fi, err := os.Stat(m.Path)
	if err == nil && fi.ModTime().Equal(m.mod) && (m.lic != nil || m.loadErr != nil) {
		return
	}
	var lic *Licence
	if err == nil {
		var data []byte
		if data, err = os.ReadFile(m.Path); err == nil {
			lic, err = Parse(data, m.Keys)
		}
		m.mod = fi.ModTime()
	}
	if errors.Is(err, fs.ErrNotExist) {
		err = fmt.Errorf("licence file %s not found", m.Path)
	}
	m.lic, m.loadErr = lic, err
	if err != nil {
		m.log().Error("licence not loaded: running in evaluation", "file", m.Path, "err", err)
		return
	}
	m.log().Info("licence loaded", "id", lic.ID, "customer", lic.Customer, "expires", lic.Expires, "max_users", lic.MaxUsers)
}

// limits returns the cap and, when there is a licence, when it stops.
func (m *Manager) limitsLocked() (cap int, expires time.Time, ok bool) {
	if m.lic == nil {
		return EvaluationUsers, time.Time{}, false
	}
	return m.lic.MaxUsers, m.lic.ExpiresAt(), true
}

// overSince is when the server first had more accounts than the cap: the
// first sign-in of the account just past it.
func (m *Manager) overSinceLocked(cap int, now time.Time) (time.Time, bool) {
	if len(m.seats) > cap {
		return m.seats[cap].FirstSeen, true
	}
	return now, false
}

// Status reports how the licence stands now.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	cap, expires, licensed := m.limitsLocked()
	st := Status{State: Valid, MaxUsers: cap, Seats: len(m.seats)}
	if m.DirectoryUsers != nil {
		st.Users = m.DirectoryUsers()
	}
	var graceEnd time.Time
	setGrace := func(t time.Time) {
		if graceEnd.IsZero() || t.Before(graceEnd) {
			graceEnd = t
		}
	}
	if !licensed {
		st.State = Evaluation
		p := fmt.Sprintf("No licence installed: evaluation, for up to %d users.", EvaluationUsers)
		if m.loadErr != nil {
			p = "Licence not loaded (" + m.loadErr.Error() + "): evaluation, for up to " + fmt.Sprint(EvaluationUsers) + " users."
		}
		st.Problems = append(st.Problems, p)
	} else {
		l := m.lic
		st.ID, st.Customer, st.Expires, st.Domains = l.ID, l.Customer, l.Expires, l.Domains
		days := int(expires.Sub(now).Hours() / 24)
		if expires.After(now) {
			st.DaysLeft = &days
			if days < 30 {
				st.Warnings = append(st.Warnings, fmt.Sprintf("The licence expires in %d days (%s).", days, l.Expires))
			}
		} else {
			st.State = InGrace
			setGrace(expires.Add(Grace))
			st.Problems = append(st.Problems, "The licence expired on "+l.Expires+".")
		}
		if m.Domains != nil && len(l.Domains) > 0 {
			for _, d := range m.Domains() {
				if !slices.Contains(l.Domains, strings.ToLower(d)) {
					st.Warnings = append(st.Warnings, "The licence does not name the domain "+d+".")
				}
			}
		}
	}
	if !licensed {
		// No grace in evaluation: sign-ins past the cap are refused at once.
		if len(m.seats) >= cap {
			st.State = Limited
			st.Problems = append(st.Problems, fmt.Sprintf("%d accounts have signed in; evaluation covers %d, and further accounts are refused.", len(m.seats), cap))
		} else if st.Users > cap {
			st.Warnings = append(st.Warnings, fmt.Sprintf("The directory has %d accounts; evaluation covers %d.", st.Users, cap))
		}
	} else if since, over := m.overSinceLocked(cap, now); over {
		if st.State == Valid {
			st.State = InGrace
		}
		setGrace(since.Add(Grace))
		st.Problems = append(st.Problems, fmt.Sprintf("%d accounts have signed in; the licence covers %d.", len(m.seats), cap))
	} else if st.Users > cap {
		st.Warnings = append(st.Warnings, fmt.Sprintf("The directory has %d accounts; the licence covers %d.", st.Users, cap))
	}
	if !graceEnd.IsZero() {
		st.GraceEnd = &graceEnd
		if !now.Before(graceEnd) {
			st.State = Limited
		}
	}
	return st
}

// Allow decides whether account (a bare JID) may sign in, and records its
// seat when it may. The reason is for the user.
func (m *Manager) Allow(ctx context.Context, account string) (bool, string) {
	m.mu.Lock()
	now := m.now()
	cap, expires, licensed := m.limitsLocked()
	if licensed && !now.Before(expires.Add(Grace)) {
		m.mu.Unlock()
		return false, "This server's licence has expired. Contact your administrator."
	}
	rank, seated := m.rank[account]
	if !seated {
		rank = len(m.seats)
	}
	if rank >= cap {
		// Evaluation has no grace: an account past the cap is refused at once.
		since, _ := m.overSinceLocked(cap, now)
		if !licensed || !now.Before(since.Add(Grace)) {
			m.mu.Unlock()
			if !licensed {
				return false, fmt.Sprintf("This server is running without a valid licence, which covers %d users. Contact your administrator.", EvaluationUsers)
			}
			return false, "This server's licence does not cover this account. Contact your administrator."
		}
	}
	m.mu.Unlock()
	if seated {
		return true, ""
	}
	seat := Seat{Account: account, FirstSeen: now}
	if m.Store != nil {
		s, err := m.Store.Add(ctx, account, now)
		if err != nil {
			// Never refuse a sign-in because the seat could not be stored.
			m.log().Error("recording licence seat", "account", account, "err", err)
		} else {
			seat = s
		}
	}
	m.mu.Lock()
	m.addLocked(seat)
	m.mu.Unlock()
	return true, ""
}
