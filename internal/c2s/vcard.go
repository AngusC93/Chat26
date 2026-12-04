package c2s

import (
	"context"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/vcard"
	"xmppd/internal/xmlstream"
)

// maxVCard bounds a stored vCard (a user-set photo is the usual bulk).
const maxVCard = 256 << 10

// accountExists reports whether bare is a known account. Before the first
// directory sync, or without a directory, every local address is assumed
// to exist.
func (srv *Server) accountExists(bare jid.JID) bool {
	if srv.Directory == nil {
		return true
	}
	snap := srv.Directory.Load()
	if snap == nil || bare.Domain() != snap.Domain {
		return true
	}
	return snap.Users[bare.Local()] != nil
}

// vcardIQ serves vcard-temp (XEP-0054) for a local account.
func (srv *Server) vcardIQ(st *stanza.Stanza, child *xmlstream.Element, owner bool) {
	user := st.To.Bare()
	if child.Local != "vCard" {
		srv.replyError(st, stanza.BadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	mapping := srv.Config.Load().LDAP.VCardMap
	switch st.Type {
	case "get":
		if !srv.accountExists(user) {
			srv.replyError(st, stanza.ServiceUnavailable)
			return
		}
		raw, ok, err := srv.UserData.Get(ctx, user.String(), "vcard", "")
		if err != nil {
			srv.Log.Error("vcard read", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		var stored *xmlstream.Element
		if ok {
			stored, _ = xmlstream.ParseElement(raw, vcard.NS, nil)
		}
		var attrs map[string][][]byte
		if srv.Directory != nil {
			if snap := srv.Directory.Load(); snap != nil && user.Domain() == snap.Domain {
				if u := snap.Users[user.Local()]; u != nil {
					attrs = u.Attrs
				}
			}
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, vcard.Build(stored, mapping, attrs)))
	case "set":
		if !owner {
			srv.replyError(st, stanza.Forbidden)
			return
		}
		b := vcard.Clean(child, mapping).Append(nil, "")
		if len(b) > maxVCard {
			srv.replyError(st, stanza.NotAcceptable)
			return
		}
		if err := srv.UserData.Put(ctx, user.String(), "vcard", "", b); err != nil {
			srv.Log.Error("vcard write", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
	}
}
