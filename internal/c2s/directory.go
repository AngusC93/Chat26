package c2s

import (
	"context"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/roster"
)

// Hooks for directory sync (internal/directory). They take plain strings so
// the packages stay independent; cmd/chat26 connects them.

// Kick ends every session of the account local on every served domain:
// it was removed or disabled in the directory.
func (srv *Server) Kick(local string) int {
	n := 0
	for _, d := range srv.Config.Load().Server.Domains {
		bare, err := jid.New(local, d, "")
		if err != nil {
			continue
		}
		n += srv.Relay.CloseUser(bare.String(), "account disabled")
		for _, r := range srv.Router.Table.Resources(bare) {
			if ss, ok := r.(*session); ok {
				ss.log.Info("account removed or disabled in the directory; disconnecting")
				ss.kick("not-authorized", "account disabled") // also revokes stream resumption
				n++
			}
		}
	}
	return n
}

// Removed handles an account removed or disabled in the directory: its
// sessions end (and cannot be resumed), its FAST tokens and cached SCRAM
// keys are revoked, and its archive is purged if ldap.archive_on_removal
// says so.
func (srv *Server) Removed(local string) {
	srv.Kick(local)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	purge := srv.Config.Load().LDAP.ArchiveOnRemoval == "purge"
	for _, d := range srv.Config.Load().Server.Domains {
		bare, err := jid.New(local, d, "")
		if err != nil {
			continue
		}
		if srv.FAST != nil {
			if err := srv.FAST.DeleteUser(ctx, bare.String()); err != nil {
				srv.Log.Error("revoking fast tokens", "user", bare.String(), "err", err)
			}
		}
		srv.forgetSCRAM(ctx, bare)
		if purge {
			if err := srv.MAM.DeleteArchive(ctx, bare.String()); err != nil {
				srv.Log.Error("purging archive", "user", bare.String(), "err", err)
			} else {
				srv.Log.Info("archive purged", "user", bare.String())
			}
		}
	}
}

// PasswordChanged handles an account whose password was changed in the
// directory (ISM-2049): its FAST tokens and cached SCRAM keys are revoked
// first, so nothing can sign in again with the old credentials, then every
// session ends and must sign in with the new password.
func (srv *Server) PasswordChanged(local string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, d := range srv.Config.Load().Server.Domains {
		bare, err := jid.New(local, d, "")
		if err != nil {
			continue
		}
		if srv.FAST != nil {
			if err := srv.FAST.DeleteUser(ctx, bare.String()); err != nil {
				srv.Log.Error("revoking fast tokens", "user", bare.String(), "err", err)
			}
		}
		srv.forgetSCRAM(ctx, bare)
		n := srv.Relay.CloseUser(bare.String(), "password changed")
		for _, r := range srv.Router.Table.Resources(bare) {
			if ss, ok := r.(*session); ok {
				ss.kick("not-authorized", "Your password was changed. Sign in again.")
				n++
			}
		}
		srv.Log.Info("password changed in the directory; sessions ended", "user", bare.String(), "sessions", n)
		if srv.Audit != nil {
			srv.Audit("directory", "account.password_changed", bare.String(), map[string]any{"sessions_ended": n})
		}
	}
}

// SharedChanged tells owner (a bare JID) that the directory changed its
// items for contacts: each is pushed (or removed), and presence follows the
// new subscription. Both sides of a pair are told, so each side only sends
// its own presence.
func (srv *Server) SharedChanged(owner string, contacts []string) {
	user, err := jid.Parse(owner)
	if err != nil || len(srv.Router.Table.Resources(user)) == 0 {
		return // nobody online: the next roster get reads the new state
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	for _, c := range contacts {
		contact, err := jid.Parse(c)
		if err != nil {
			continue
		}
		it, ok, err := srv.Roster.Item(ctx, owner, c)
		if err != nil {
			srv.Log.Error("roster read", "err", err)
			continue
		}
		if !ok {
			it = roster.Item{JID: c, Subscription: "remove"}
		}
		srv.rosterPush(user, it)
		for _, r := range srv.Router.Table.Resources(user) {
			ss, isSess := r.(*session)
			if !isSess || !ss.available.Load() {
				continue
			}
			if ok && it.HasFrom() {
				if p := ss.lastPresence.Load(); p != nil {
					srv.Router.Route(withTo(p, contact))
				}
			} else {
				srv.Router.Route(presence("unavailable", ss.jid, contact))
			}
		}
	}
}
