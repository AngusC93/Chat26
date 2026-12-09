package c2s

import (
	"context"
	"slices"
	"strings"
	"time"
	"xmppd/internal/seclabel"
	"xmppd/internal/vcard"

	"xmppd/internal/jid"
	"xmppd/internal/mam"
	"xmppd/internal/relay"
	"xmppd/internal/roster"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	nsDiscoInfo  = "http://jabber.org/protocol/disco#info"
	nsDiscoItems = "http://jabber.org/protocol/disco#items"
	nsPing       = "urn:xmpp:ping"
	nsRoster     = "jabber:iq:roster"
)

// serverFeatures are advertised in disco#info on each served domain.
var serverFeatures = []string{nsDiscoInfo, nsDiscoItems, nsPing, vcard.NS, nsOffline, nsCarbons, nsBlocking, nsCAM}

// --- presence ---

// onBroadcastPresence handles presence without 'to' (RFC 6121 §4.2, §4.5).
// Presence goes to the user's other resources and to subscribed contacts.
func (ss *session) onBroadcastPresence(st *stanza.Stanza) {
	switch st.Type {
	case "":
		st = ss.srv.withAvatarHash(st, ss.jid.Bare())
		ss.priority.Store(parsePriority(st))
		ss.lastPresence.Store(st)
		first := !ss.available.Swap(true)
		ver := capsOf(st)
		if prev := ss.capsVer.Swap(&ver); first || prev == nil || *prev != ver {
			// The user's own PEP items for the new (or changed) client.
			ss.srv.sendLastItems(ss.jid.Bare(), ss.jid, ver)
		}
		ss.broadcastOwn(st, true)
		ss.presenceToContacts(st, first)
		ss.deliverOffline()
		if first {
			ss.sendMOTD()
			// Tell the new resource about the user's other available resources.
			for _, r := range ss.srv.Router.Table.Resources(ss.jid) {
				if o, ok := r.(*session); ok && o != ss && o.available.Load() {
					if p := o.lastPresence.Load(); p != nil {
						ss.Deliver(withTo(p, ss.jid))
					}
				}
			}
		}
	case "unavailable":
		if ss.available.Swap(false) {
			ss.lastPresence.Store(nil)
			ss.broadcastOwn(st, true)
			ss.presenceToContacts(st, false)
			ss.unavailableToDirected()
		}
	default:
		// Subscription requests and probes without 'to' are meaningless; ignore.
	}
}

// broadcastOwn sends presence from ss to the user's other available
// resources and, if self, back to ss: RFC 6121 §4.2.2 and §4.5.2 require
// the echo, which tells the client its presence took effect.
func (ss *session) broadcastOwn(st *stanza.Stanza, self bool) {
	for _, r := range ss.srv.Router.Table.Resources(ss.jid) {
		if (r == ss && self) || (r != ss && r.Available()) {
			r.Deliver(withTo(st, r.JID()))
		}
	}
}

// withTo returns a copy of st addressed to 'to'. st must not have a 'to'.
func withTo(st *stanza.Stanza, to jid.JID) *stanza.Stanza {
	n := 1 + len(st.Name)
	raw := make([]byte, 0, len(st.Raw)+len(to.String())+8)
	raw = append(raw, st.Raw[:n]...)
	raw = append(raw, " to='"...)
	raw = xmlstream.EscapeAttr(raw, to.String())
	raw = append(raw, '\'')
	raw = append(raw, st.Raw[n:]...)
	c := *st
	c.To, c.Raw = to, raw
	return &c
}

// --- router.Local ---

// Server handles stanzas to a served domain.
func (srv *Server) Server(st *stanza.Stanza) {
	if st.Name == "iq" && (st.Type == "result" || st.Type == "error") {
		srv.capsResult(st) // answers to the server's own queries
		return
	}
	if st.Name != "iq" {
		return // messages and presence to the server are dropped
	}
	if srv.uploadHost(st.To.Domain()) && st.To.Resource() == "" {
		srv.uploadIQ(st)
		return
	}
	if st.To.Resource() != "" || !srv.servesDomain(st.To.Domain()) {
		srv.replyError(st, stanza.ServiceUnavailable)
		return
	}
	e, child := srv.parseIQ(st)
	if child == nil {
		return
	}
	switch {
	case child.Space == nsDiscoInfo && st.Type == "get":
		if n := child.Attr("node"); n == nsCommands || strings.HasPrefix(n, nsAdmin+"#") {
			q := xmlstream.NewElement(nsDiscoInfo, "query", "node", n).Add(
				xmlstream.NewElement(nsDiscoInfo, "identity", "category", "automation", "type", pick(n == nsCommands, "command-list", "command-node")),
				xmlstream.NewElement(nsDiscoInfo, "feature", "var", nsCommands),
				xmlstream.NewElement(nsDiscoInfo, "feature", "var", nsDataForms))
			srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, q))
			return
		}
		if child.Attr("node") != "" {
			srv.replyError(st, stanza.ItemNotFound)
			return
		}
		q := xmlstream.NewElement(nsDiscoInfo, "query").
			Add(xmlstream.NewElement(nsDiscoInfo, "identity", "category", "server", "type", "im", "name", "Chat26"))
		for _, f := range serverFeatures {
			q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", f))
		}
		srv.serverInfo(q)
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, q))
	case child.Space == nsDiscoItems && st.Type == "get" && child.Attr("node") == nsCommands:
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, srv.commandItems(st)))
	case child.Space == nsCommands:
		srv.commandIQ(st, child)
	case child.Space == nsDiscoItems && st.Type == "get":
		q := xmlstream.NewElement(nsDiscoItems, "query")
		if it := srv.uploadItem(st.To.Domain()); it != nil {
			q.Add(it)
		}
		if m := srv.Config.Load().MUC; m.Enabled && srv.MUC != nil {
			q.Add(xmlstream.NewElement(nsDiscoItems, "item", "jid", m.Host(st.To.Domain()), "name", "Group chat"))
		}
		if srv.Components != nil {
			// Connected components under this domain (only they can answer disco#info).
			ds := srv.Components.Connected()
			slices.Sort(ds)
			for _, d := range ds {
				if strings.HasSuffix(d, "."+st.To.Domain()) {
					q.Add(xmlstream.NewElement(nsDiscoItems, "item", "jid", d))
				}
			}
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, q))
	case child.Space == nsPing && st.Type == "get":
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, nil))
	case child.Space == nsSession && st.Type == "set":
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, nil))
	case child.Space == seclabel.NSCatalog && child.Local == "catalog" && st.Type == "get" && srv.labels().Enabled():
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, srv.labels().Catalog(st.From.Bare(), child.Attr("to"))))
	case child.Space == nsExtDisco && st.Type == "get":
		srv.extDisco(st, child)
	case child.Space == relay.NS && srv.Relay != nil:
		srv.relayTicket(st, child)
	default:
		_ = e
		srv.replyError(st, stanza.ServiceUnavailable)
	}
}

// Account handles iq and presence addressed to a local user's bare JID.
func (srv *Server) Account(st *stanza.Stanza) {
	if st.Name == "presence" {
		srv.inboundPresence(st)
		return
	}
	if st.Name != "iq" {
		return
	}
	if st.Type == "result" || st.Type == "error" {
		srv.pushReply(st) // answers to notifications sent on the user's behalf
		return
	}
	owner := st.From.Bare().Equal(st.To.Bare())
	_, child := srv.parseIQ(st)
	if child == nil {
		return
	}
	switch {
	case child.Space == nsCAM && owner:
		srv.camIQ(st, child)
	case child.Space == nsRoster && owner:
		srv.rosterIQ(st, child)
	case child.Space == nsSession && owner && st.Type == "set":
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
	case child.Space == nsBlocking && owner:
		srv.blockingIQ(st, child)
	case child.Space == nsCarbons && owner:
		srv.carbonsIQ(st, child)
	case child.Space == vcard.NS:
		srv.vcardIQ(st, child, owner)
	case child.Space == nsPing && owner && st.Type == "get":
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, nil))
	case child.Space == nsDiscoInfo && st.Type == "get" && child.Attr("node") == "":
		q := xmlstream.NewElement(nsDiscoInfo, "query").
			Add(xmlstream.NewElement(nsDiscoInfo, "identity", "category", "account", "type", "registered"))
		pepDisco(q)
		for _, f := range append([]string{featureBookmarks, nsPEPVCardConversion, nsPush, mam.NSSID}, mam.Features...) {
			q.Add(xmlstream.NewElement(nsDiscoInfo, "feature", "var", f))
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, q))
	case child.Space == nsDiscoItems && st.Type == "get" && child.Attr("node") == "":
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, srv.pepDiscoItems(st)))
	case child.Space == nsPubSub || child.Space == nsPubSubOwner:
		srv.pepIQ(st, child, owner)
	case child.Space == mam.NS && owner:
		srv.mamIQ(st, child)
	case child.Space == nsPush && owner:
		srv.pushIQ(st, child)
	case child.Space == nsPrivate && owner:
		srv.privateIQ(st, child)
	default:
		srv.replyError(st, stanza.ServiceUnavailable)
	}
}

// parseIQ returns the iq element and its single payload child, replying
// bad-request when a get/set has no child.
func (srv *Server) parseIQ(st *stanza.Stanza) (*xmlstream.Element, *xmlstream.Element) {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		srv.replyError(st, stanza.BadRequest)
		return nil, nil
	}
	kids := e.Elements()
	if len(kids) != 1 {
		srv.replyError(st, stanza.BadRequest)
		return nil, nil
	}
	return e, kids[0]
}

func (srv *Server) replyError(st *stanza.Stanza, cond string) {
	if e := st.ErrorReply(st.To, stanza.ErrorType(cond), cond, ""); e != nil {
		srv.Router.DeliverTo(st.From, e)
	}
}

// --- roster (RFC 6121 §2) ---

func (srv *Server) rosterIQ(st *stanza.Stanza, q *xmlstream.Element) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	owner := st.To.Bare().String()
	switch st.Type {
	case "get":
		items, err := srv.Roster.Get(ctx, owner)
		if err != nil {
			srv.Log.Error("roster get", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		res := xmlstream.NewElement(nsRoster, "query")
		for _, it := range items {
			res.Add(itemElement(it))
		}
		if sess, ok := srv.Router.Table.Lookup(st.From).(*session); ok {
			sess.rosterRequested.Store(true)
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, res))

	case "set":
		items := q.Elements()
		if len(items) != 1 || items[0].Local != "item" || items[0].Space != nsRoster {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		it := items[0]
		contact, err := jid.Parse(it.Attr("jid"))
		if err != nil {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		contactStr := contact.Bare().String()
		var pushed roster.Item
		switch sub := it.Attr("subscription"); sub {
		case "remove":
			old, _, _ := srv.Roster.Item(ctx, owner, contactStr)
			if old.Shared {
				srv.replyError(st, stanza.NotAllowed)
				return
			}
			if ok, err := srv.Roster.Remove(ctx, owner, contactStr); err != nil {
				srv.Log.Error("roster remove", "err", err)
				srv.replyError(st, stanza.InternalServerError)
				return
			} else if !ok {
				srv.replyError(st, stanza.ItemNotFound)
				return
			}
			pushed = roster.Item{JID: contactStr, Subscription: "remove"}
			// RFC 6121 §2.5.2: cancel the subscriptions in both directions.
			user := st.To.Bare()
			if old.HasTo() || old.Ask != "" {
				srv.Router.Route(presence("unsubscribe", user, contact.Bare()))
			}
			if old.HasFrom() {
				srv.Router.Route(presence("unsubscribed", user, contact.Bare()))
				// §3.2.2: the contact stops seeing the user, so tell it the user is offline.
				for _, r := range srv.Router.Table.Resources(user) {
					if r.Available() {
						srv.Router.Route(presence("unavailable", r.JID(), contact.Bare()))
					}
				}
			}
			srv.Roster.RemovePending(ctx, owner, contactStr)
		case "", "none", "to", "from", "both":
			// Clients cannot set subscription state; the attribute is ignored (RFC 6121 §2.1.2.5).
			var groups []string
			seen := map[string]bool{}
			for _, g := range it.Elements() {
				if g.Local != "group" || g.Space != nsRoster {
					continue
				}
				name := g.Text()
				if name == "" || seen[name] {
					srv.replyError(st, stanza.BadRequest)
					return
				}
				seen[name] = true
				groups = append(groups, name)
			}
			if _, ok, err := srv.Roster.Item(ctx, owner, contactStr); err == nil && !ok && srv.rosterFull(ctx, owner) {
				srv.replyError(st, stanza.ResourceConstraint)
				return
			}
			pushed, err = srv.Roster.SetNameGroups(ctx, owner, contactStr, it.Attr("name"), groups)
			if err != nil {
				srv.Log.Error("roster set", "err", err)
				srv.replyError(st, stanza.InternalServerError)
				return
			}
		default:
			srv.replyError(st, stanza.BadRequest)
			return
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
		srv.rosterPush(st.To.Bare(), pushed)
	}
}

// rosterPush sends the changed item to every resource that requested the roster.
func (srv *Server) rosterPush(owner jid.JID, it roster.Item) {
	srv.forgetRoster(owner)
	for _, r := range srv.Router.Table.Resources(owner) {
		sess, ok := r.(*session)
		if !ok || !sess.rosterRequested.Load() {
			continue
		}
		e := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "set", "id", "push-"+newID()[:10], "to", sess.jid.String()).
			Add(xmlstream.NewElement(nsRoster, "query").Add(itemElement(it)))
		sess.Deliver(stanza.FromElement(e))
	}
}

func itemElement(it roster.Item) *xmlstream.Element {
	e := xmlstream.NewElement(nsRoster, "item", "jid", it.JID, "name", it.Name, "subscription", it.Subscription, "ask", it.Ask)
	for _, g := range it.Groups {
		e.Add(xmlstream.NewElement(nsRoster, "group").AddText(g))
	}
	return e
}
