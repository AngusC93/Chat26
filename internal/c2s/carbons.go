package c2s

import (
	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Message carbons (XEP-0280): a user's resources that enable carbons get a
// copy of the chats their other resources send and receive.

const (
	nsCarbons = "urn:xmpp:carbons:2"
	nsForward = "urn:xmpp:forward:0"
	nsHints   = "urn:xmpp:hints"
	nsMUCUser = "http://jabber.org/protocol/muc#user"
)

// carbonEligible applies XEP-0280 §6.
func carbonEligible(st *stanza.Stanza) bool {
	if st.Name != "message" {
		return false
	}
	body := false
	for _, c := range st.Children {
		switch {
		case c.NS == nsCarbons: // <private/>, or already a carbon
			return false
		case c.NS == nsHints && c.Local == "no-copy":
			return false
		case c.NS == nsMUCUser: // MUC private messages
			return false
		case c.NS == xmlstream.NSClient && c.Local == "body":
			body = true
		}
	}
	switch st.Type {
	case "chat":
		return true
	case "", "normal":
		return body
	}
	return false
}

// carbonsIQ handles enable/disable from one of the user's sessions.
func (srv *Server) carbonsIQ(st *stanza.Stanza, child *xmlstream.Element) {
	ss, ok := srv.Router.Table.Lookup(st.From).(*session)
	if !ok || st.Type != "set" || (child.Local != "enable" && child.Local != "disable") {
		srv.replyError(st, stanza.BadRequest)
		return
	}
	ss.carbons.Store(child.Local == "enable")
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
}

// carbon wraps st for delivery to one resource of user.
func carbon(kind string, user, to jid.JID, inner *xmlstream.Element, typ string) *stanza.Stanza {
	e := xmlstream.NewElement(xmlstream.NSClient, "message", "from", user.String(), "to", to.String())
	if typ != "" {
		e.SetAttr("type", typ)
	}
	e.Add(xmlstream.NewElement(nsCarbons, kind).Add(xmlstream.NewElement(nsForward, "forwarded").Add(inner)))
	return stanza.FromElement(e)
}

// sendCarbons copies st to the enabled resources of user that skip reports
// false for.
func (srv *Server) sendCarbons(kind string, user jid.JID, st *stanza.Stanza, skip func(*session) bool) {
	var inner *xmlstream.Element
	for _, r := range srv.Router.Table.Resources(user) {
		ss, ok := r.(*session)
		if !ok || !ss.carbons.Load() || skip(ss) {
			continue
		}
		if inner == nil {
			var err error
			if inner, err = xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil); err != nil {
				return
			}
		}
		ss.Deliver(carbon(kind, user, ss.jid, inner, st.Type))
	}
}

// onMessageDelivered sends received carbons (router.OnMessage).
func (srv *Server) onMessageDelivered(st *stanza.Stanza) {
	user := st.To.Bare()
	if !carbonEligible(st) || st.From.Bare().Equal(user) {
		return
	}
	if st.To.IsBare() {
		// Every available resource with non-negative priority already has it.
		srv.sendCarbons("received", user, st, func(ss *session) bool { return ss.available.Load() && ss.priority.Load() >= 0 })
	} else {
		srv.sendCarbons("received", user, st, func(ss *session) bool { return ss.jid.Equal(st.To) })
	}
}

// sentCarbons copies a message ss sent to the user's other resources.
func (ss *session) sentCarbons(st *stanza.Stanza) {
	user := ss.jid.Bare()
	if !carbonEligible(st) || st.To.Bare().Equal(user) {
		return
	}
	ss.srv.sendCarbons("sent", user, st, func(o *session) bool { return o == ss })
}
