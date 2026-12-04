package muc

import (
	"context"
	"time"

	"xmppd/internal/mam"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// archivable reports whether a groupchat message goes in the room archive.
func archivable(e *xmlstream.Element) bool {
	if e.Child("urn:xmpp:hints", "no-store") != nil || e.Child("urn:xmpp:hints", "no-permanent-store") != nil {
		return false
	}
	return e.Child("jabber:client", "body") != nil ||
		e.Child("eu.siacs.conversations.axolotl", "encrypted") != nil ||
		e.Child("urn:xmpp:omemo:2", "encrypted") != nil
}

// archiveIQ answers archive queries (XEP-0313 §5). Anyone who could join
// may read a room's archive: members of members-only rooms, occupants of
// password-protected ones, and everyone otherwise. Outcasts never can.
func (r *Room) archiveIQ(st *stanza.Stanza, q *xmlstream.Element) {
	r.mu.Lock()
	destroyed := r.destroyed
	aff := r.aff(st.From.Bare())
	_, occupant := r.byReal[st.From.String()]
	open := !r.cfg.MembersOnly && r.cfg.Password == ""
	member := affRank(aff) >= affRank(AffMember)
	r.mu.Unlock()
	switch {
	case destroyed:
		r.svc.reply(st, "item-not-found", "")
		return
	case aff == AffOutcast || !(occupant || member || open):
		r.svc.reply(st, "forbidden", "Only people who may join this room can read its history")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mam.Handle(ctx, r.svc.MAM, r.jid.String(), r.jid, st, q, r.svc.Router.Route)
}
