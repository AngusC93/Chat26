package c2s

import (
	"context"

	"xmppd/internal/jid"
	"xmppd/internal/roster"
)

// Hooks for directory sync (internal/directory). They take plain strings so
// the packages stay independent; cmd/xmppd connects them.

// Kick ends every session of the account local on every served domain:
// it was removed or disabled in the directory.
func (srv *Server) Kick(local string) int {
	n := 0
	for _, d := range srv.Config.Load().Server.Domains {
		bare, err := jid.New(local, d, "")
		if err != nil {
			continue
		}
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
