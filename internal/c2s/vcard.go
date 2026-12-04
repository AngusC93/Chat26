package c2s

import (
	"context"
	"encoding/base64"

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
		v := vcard.Build(stored, mapping, attrs)
		if srv.dirAvatar(user) == nil {
			// PHOTO comes from the PEP avatar (XEP-0398), when there is one.
			if _, known := srv.pepAvatarInfo(ctx, user); known {
				v = withoutPhoto(v)
				if img := srv.pepAvatarImage(ctx, user); img != nil {
					v.Add(xmlstream.NewElement(vcard.NS, "PHOTO").Add(
						xmlstream.NewElement(vcard.NS, "TYPE").AddText(img.Type),
						xmlstream.NewElement(vcard.NS, "BINVAL").AddText(base64.StdEncoding.EncodeToString(img.Data))))
				}
			}
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, v))
	case "set":
		if !owner {
			srv.replyError(st, stanza.Forbidden)
			return
		}
		// A PHOTO becomes the PEP avatar (XEP-0398) unless the directory
		// supplies one; either way it is not stored with the vCard.
		dirPhoto := srv.dirAvatar(user) != nil
		img, hasPhoto, ok := vcardPhoto(child)
		if !ok && !dirPhoto {
			srv.replyError(st, stanza.NotAcceptable)
			return
		}
		b := withoutPhoto(vcard.Clean(child, mapping)).Append(nil, "")
		if len(b) > maxVCard {
			srv.replyError(st, stanza.NotAcceptable)
			return
		}
		if err := srv.UserData.Put(ctx, user.String(), "vcard", "", b); err != nil {
			srv.Log.Error("vcard write", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		if hasPhoto && ok && !dirPhoto {
			if err := srv.publishAvatar(ctx, user, img); err != nil {
				srv.Log.Error("avatar from vcard", "err", err)
				srv.replyError(st, stanza.InternalServerError)
				return
			}
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
	}
}
