package c2s

import (
	"context"
	"strings"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Private XML storage (XEP-0049), still used by older clients for
// bookmarks. Each child is stored under "namespace local" in user_data.

const (
	nsPrivate     = "jabber:iq:private"
	maxPrivateLen = 64 << 10
)

func privateKey(e *xmlstream.Element) string { return e.Space + " " + e.Local }

func (srv *Server) privateIQ(st *stanza.Stanza, q *xmlstream.Element) {
	kids := q.Elements()
	if len(kids) == 0 {
		srv.replyError(st, stanza.BadRequest)
		return
	}
	for _, k := range kids {
		// §3: the jabber:* namespaces are reserved.
		if k.Space == "" || strings.HasPrefix(k.Space, "jabber:") {
			srv.replyError(st, stanza.NotAcceptable)
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	owner := st.To.Bare().String()
	switch st.Type {
	case "get":
		if len(kids) != 1 {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		out := xmlstream.NewElement(nsPrivate, "query")
		raw, ok, err := srv.UserData.Get(ctx, owner, "private", privateKey(kids[0]))
		if err != nil {
			srv.Log.Error("private read", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		var stored *xmlstream.Element
		if ok {
			stored, _ = xmlstream.ParseElement(raw, "", nil)
		}
		if privateKey(kids[0]) == legacyBookmarkKey {
			if b, ok := srv.legacyBookmarks(ctx, st.To.Bare(), stored); ok {
				stored = b
			}
		}
		if stored != nil {
			out.Add(stored)
		} else {
			out.Add(xmlstream.NewElement(kids[0].Space, kids[0].Local)) // nothing stored: echo it empty
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, out))
	case "set":
		for _, k := range kids {
			b := k.Append(nil, "")
			if len(b) > maxPrivateLen {
				srv.replyError(st, stanza.NotAcceptable)
				return
			}
			if _, ok, err := srv.UserData.Get(ctx, owner, "private", privateKey(k)); err == nil && !ok {
				if all, err := srv.UserData.List(ctx, owner, "private"); err == nil && len(all) >= maxPrivateKeys {
					srv.replyError(st, stanza.ResourceConstraint)
					return
				}
			}
			if err := srv.UserData.Put(ctx, owner, "private", privateKey(k), b); err != nil {
				srv.Log.Error("private write", "err", err)
				srv.replyError(st, stanza.InternalServerError)
				return
			}
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
		for _, k := range kids {
			if privateKey(k) == legacyBookmarkKey {
				srv.syncLegacyBookmarks(ctx, st.To.Bare(), k)
			}
		}
	}
}
