package c2s

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/limits"
)

// Account lockout (ISM-1403): after limits.account_lockout_attempts failed
// password sign-ins in a row, whatever addresses they come from, the
// account is locked with a ban (kind account, by "lockout") for
// limits.account_lockout_duration, or until an admin lifts it when that is
// zero. The lock refuses new sign-ins only: sessions already signed in stay,
// so someone guessing cannot throw the real user out. Admins see and lift it
// in Moderation, like any ban.
//
// Only password mechanisms count (PLAIN, SCRAM): a stale FAST token from
// one of the user's own devices is not a guess. Counts are kept in memory,
// reset by a successful sign-in, and forgotten a day after the last failure.

const lockoutForget = 24 * time.Hour

type failureCounts struct {
	mu sync.Mutex
	m  map[string]failureCount
}

type failureCount struct {
	n    int
	last time.Time
}

// passwordMechanism reports whether a failure with mech is a password guess.
func passwordMechanism(mech string) bool {
	return mech == "PLAIN" || strings.HasPrefix(mech, "SCRAM-")
}

// accountFor turns a username as sent (local or local@domain) into the bare
// JID of an existing account here, or reports false.
func (srv *Server) accountFor(user, domain string) (jid.JID, bool) {
	name := user
	if at := strings.LastIndexByte(name, '@'); at >= 0 {
		if name[at+1:] != domain {
			return jid.JID{}, false
		}
		name = name[:at]
	}
	local, err := jid.NormalizeLocal(name)
	if err != nil || local == "" {
		return jid.JID{}, false
	}
	bare, err := jid.New(local, domain, "")
	if err != nil || !srv.accountExists(bare) {
		return jid.JID{}, false
	}
	return bare, true
}

// passwordFailed counts a failed password sign-in for user and locks the
// account at the limit.
func (srv *Server) passwordFailed(user, domain string) {
	lim := srv.Config.Load().Limits
	if lim.AccountLockoutAttempts <= 0 || srv.Bans == nil {
		return
	}
	bare, ok := srv.accountFor(user, domain)
	if !ok {
		return
	}
	key := bare.String()
	now := time.Now()
	f := &srv.failures
	f.mu.Lock()
	if f.m == nil {
		f.m = map[string]failureCount{}
	}
	for k, c := range f.m { // keep the map to accounts failing lately
		if now.Sub(c.last) > lockoutForget {
			delete(f.m, k)
		}
	}
	c := f.m[key]
	c.n++
	c.last = now
	lock := c.n >= lim.AccountLockoutAttempts
	if lock {
		delete(f.m, key)
	} else {
		f.m[key] = c
	}
	f.mu.Unlock()
	if !lock || srv.Bans.Account(key) != nil {
		return
	}

	ban := limits.Ban{Kind: limits.BanAccount, Target: key, By: "lockout",
		Reason: fmt.Sprintf("locked after %d failed sign-ins", lim.AccountLockoutAttempts)}
	if d := lim.AccountLockoutDuration.D(); d > 0 {
		exp := now.Add(d)
		ban.Expires = &exp
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	saved, err := srv.Bans.Add(ctx, ban) // not AddBan: signed-in sessions stay
	if err != nil {
		srv.Log.Error("account lockout", "user", key, "err", err)
		return
	}
	srv.Log.Warn("account locked", "user", key, "attempts", lim.AccountLockoutAttempts, "ban", saved.ID)
	if srv.Audit != nil {
		details := map[string]any{"attempts": lim.AccountLockoutAttempts, "ban": saved.ID}
		if ban.Expires != nil {
			details["expires"] = ban.Expires.UTC().Format(time.RFC3339)
		}
		srv.Audit("lockout", "account.locked", key, details)
	}
}

// signedIn clears an account's failure count.
func (srv *Server) signedIn(bare string) {
	f := &srv.failures
	f.mu.Lock()
	delete(f.m, bare)
	f.mu.Unlock()
}
