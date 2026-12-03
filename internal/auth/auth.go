// Package auth verifies user credentials.
package auth

import (
	"context"
	"errors"
	"sync"

	"xmppd/internal/jid"
)

var (
	// ErrBadCredentials maps to SASL <not-authorized/>.
	ErrBadCredentials = errors.New("auth: bad credentials")
	// ErrTemporary maps to SASL <temporary-auth-failure/> (e.g. LDAP unreachable).
	ErrTemporary = errors.New("auth: temporary failure")
	// ErrDisabled maps to SASL <account-disabled/>.
	ErrDisabled = errors.New("auth: account disabled")
)

// Authenticator verifies a username and password and returns the normalised
// JID localpart of the account.
type Authenticator interface {
	Authenticate(ctx context.Context, username, password string) (localpart string, err error)
}

// Static is an in-memory Authenticator for tests and development.
type Static struct {
	mu    sync.RWMutex
	users map[string]string // normalised localpart -> password
}

// NewStatic creates a Static authenticator from localpart/password pairs.
func NewStatic(pairs ...string) *Static {
	s := &Static{users: map[string]string{}}
	for i := 0; i+1 < len(pairs); i += 2 {
		l, err := jid.NormalizeLocal(pairs[i])
		if err != nil {
			panic(err)
		}
		s.users[l] = pairs[i+1]
	}
	return s
}

func (s *Static) Authenticate(_ context.Context, username, password string) (string, error) {
	l, err := jid.NormalizeLocal(username)
	if err != nil || password == "" {
		return "", ErrBadCredentials
	}
	s.mu.RLock()
	want, ok := s.users[l]
	s.mu.RUnlock()
	if !ok || !constantTimeEqual(want, password) {
		return "", ErrBadCredentials
	}
	return l, nil
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
