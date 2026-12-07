// Package fast stores XEP-0484 FAST tokens: secrets a client presents
// instead of a password on reconnects, so they skip the directory round trip.
//
// Only token IDs are stored. A token's value is an HMAC of its ID under a
// server key, so a copy of the database alone does not let anyone sign in.
package fast

import (
	"math"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"sort"
	"sync"
	"time"
)

// Token is a FAST token issued to one client (user agent) of an account.
type Token struct {
	User      string // bare JID
	Agent     string // the client's user-agent id (XEP-0388)
	ID        string
	Mechanism string
	Created   time.Time
	Expires   time.Time
	Count     uint32 // lowest count the client may use next
}

// PerAgent is how many tokens a client may hold: the current one and the
// one it replaced, which stays valid until it expires so a rotation the
// client missed does not lock it out.
const PerAgent = 2

// Store persists tokens.
type Store interface {
	// Put stores t and drops the agent's oldest tokens beyond PerAgent.
	Put(ctx context.Context, t Token) error
	// List returns the user's unexpired tokens.
	List(ctx context.Context, user string) ([]Token, error)
	Delete(ctx context.Context, user, id string) error
	// DeleteUser revokes every token of the user.
	DeleteUser(ctx context.Context, user string) error
	// Advance records a use of the token with count, and reports false if
	// count is below Count (a replay). Check and update are one step, so two
	// logins racing with the same count cannot both succeed.
	Advance(ctx context.Context, user, id string, count uint32) (bool, error)
}

// Value is the secret the client is given for t.
func Value(key []byte, t Token) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(t.User + "\x00" + t.Agent + "\x00" + t.ID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Memory is an in-memory Store.
type Memory struct {
	mu sync.Mutex
	m  map[string][]Token
}

func NewMemory() *Memory { return &Memory{m: map[string][]Token{}} }

func (m *Memory) Put(_ context.Context, t Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := append(m.m[t.User], t)
	var agent []int
	for i, x := range ts {
		if x.Agent == t.Agent {
			agent = append(agent, i)
		}
	}
	sort.Slice(agent, func(a, b int) bool { return ts[agent[a]].Created.After(ts[agent[b]].Created) })
	drop := map[int]bool{}
	for _, i := range agent[min(len(agent), PerAgent):] {
		drop[i] = true
	}
	var kept []Token
	for i, x := range ts {
		if !drop[i] {
			kept = append(kept, x)
		}
	}
	m.m[t.User] = kept
	return nil
}

func (m *Memory) List(_ context.Context, user string) ([]Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	return slices.DeleteFunc(slices.Clone(m.m[user]), func(t Token) bool { return !t.Expires.After(now) }), nil
}

func (m *Memory) Delete(_ context.Context, user, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[user] = slices.DeleteFunc(m.m[user], func(t Token) bool { return t.ID == id })
	return nil
}

func (m *Memory) DeleteUser(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, user)
	return nil
}

func (m *Memory) Advance(_ context.Context, user, id string, count uint32) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.m[user] {
		if t := &m.m[user][i]; t.ID == id {
			if count < t.Count || count == math.MaxUint32 {
				return false, nil
			}
			t.Count = count + 1
			return true, nil
		}
	}
	return false, nil
}
