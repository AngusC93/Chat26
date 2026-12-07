package c2s

import (
	"context"
	"hash/maphash"
	"sync"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/roster"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Presence subscriptions and contact presence (RFC 6121 §3, §4).
//
// Subscription changes for one user are serialised by ownerLocks, so a
// request from a contact and the user's own roster edit cannot interleave
// their read-modify-write of the roster item.

const storeTimeout = 5 * time.Second

type ownerLocks struct {
	seed maphash.Seed
	mu   [64]sync.Mutex
}

func (l *ownerLocks) lock(owner string) func() {
	m := &l.mu[maphash.String(l.seed, owner)%uint64(len(l.mu))]
	m.Lock()
	return m.Unlock
}

func isSubscription(typ string) bool {
	return typ == "subscribe" || typ == "subscribed" || typ == "unsubscribe" || typ == "unsubscribed"
}

// presence builds a server-generated presence stanza.
func presence(typ string, from, to jid.JID) *stanza.Stanza {
	e := xmlstream.NewElement(xmlstream.NSClient, "presence", "from", from.String(), "to", to.String())
	if typ != "" {
		e.SetAttr("type", typ)
	}
	return stanza.FromElement(e)
}

// restamp returns a copy of st with 'from' and 'to' replaced and its other
// attributes and content (status, nick) kept.
func restamp(st *stanza.Stanza, from, to jid.JID) *stanza.Stanza {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return presence(st.Type, from, to)
	}
	e.SetAttr("from", from.String())
	e.SetAttr("to", to.String())
	return stanza.FromElement(e)
}

// --- outbound: the user sends a subscription stanza (RFC 6121 §3.1.2, §3.2.2, §3.3.2, §3.4.2) ---

func (ss *session) onOutboundSubscription(st *stanza.Stanza) {
	srv := ss.srv
	user := ss.jid.Bare()
	contact := st.To.Bare()
	if contact.Equal(user) {
		return // subscribing to yourself means nothing; your resources share presence anyway
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	unlock := srv.locks.lock(user.String())
	it, exists, err := srv.Roster.Item(ctx, user.String(), contact.String())
	if err != nil {
		unlock()
		srv.Log.Error("roster read", "err", err)
		return
	}
	if !exists {
		it = roster.Item{JID: contact.String(), Subscription: "none"}
	}
	if it.Shared && (st.Type == "unsubscribe" || st.Type == "unsubscribed") {
		unlock()
		return // the directory manages this subscription
	}
	before := it
	route := true
	sendPresence, sendUnavailable := false, false
	switch st.Type {
	case "subscribe":
		if !it.HasTo() {
			it.Ask = "subscribe"
		}
	case "subscribed":
		pending, err := srv.Roster.RemovePending(ctx, user.String(), contact.String())
		if err != nil {
			srv.Log.Error("pending remove", "err", err)
		}
		switch {
		case it.HasFrom():
			// Already approved: re-sending is harmless and lets a contact that lost state recover.
		case pending:
			it.Subscription = roster.Sub(it.HasTo(), true)
			sendPresence = true
		default:
			route = false // pre-approval (RFC 6121 §3.4) is not supported
		}
	case "unsubscribe":
		it.Ask = ""
		it.Subscription = roster.Sub(false, it.HasFrom())
	case "unsubscribed":
		srv.Roster.RemovePending(ctx, user.String(), contact.String())
		if it.HasFrom() {
			sendUnavailable = true
		}
		it.Subscription = roster.Sub(it.HasTo(), false)
	}
	changed := it.Subscription != before.Subscription || it.Ask != before.Ask || !exists && st.Type == "subscribe"
	if changed && !exists && srv.rosterFull(ctx, user.String()) {
		unlock()
		srv.replyError(st, stanza.ResourceConstraint)
		return
	}
	if changed {
		if err := srv.Roster.Put(ctx, user.String(), it); err != nil {
			unlock()
			srv.Log.Error("roster write", "err", err)
			return
		}
	}
	unlock()
	if changed {
		srv.rosterPush(user, it)
	}
	if !route {
		return
	}
	// RFC 6121 §3.1.2: stamped with the bare JID.
	srv.Router.Route(restamp(st, user, contact))
	if sendPresence {
		for _, r := range srv.Router.Table.Resources(user) {
			if o, ok := r.(*session); ok && o.available.Load() {
				if p := o.lastPresence.Load(); p != nil {
					srv.Router.Route(withTo(p, contact))
				}
			}
		}
	}
	if sendUnavailable {
		for _, r := range srv.Router.Table.Resources(user) {
			if r.Available() {
				srv.Router.Route(presence("unavailable", r.JID(), contact))
			}
		}
	}
}

// --- inbound: a contact's subscription stanza or probe reaches the user (§3.1.3, §3.2.3, §3.3.3, §3.4.3, §4.3.2) ---

func (srv *Server) inboundPresence(st *stanza.Stanza) {
	user := st.To.Bare()
	contact := st.From.Bare()
	if st.From.IsZero() || contact.Equal(user) {
		return
	}
	if st.Type == "probe" {
		srv.answerProbe(st, user)
		return
	}
	if !isSubscription(st.Type) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	unlock := srv.locks.lock(user.String())
	it, exists, err := srv.Roster.Item(ctx, user.String(), contact.String())
	if err != nil {
		unlock()
		srv.Log.Error("roster read", "err", err)
		return
	}
	if it.Shared && (st.Type == "unsubscribe" || st.Type == "unsubscribed") {
		unlock()
		return // the directory manages this subscription
	}
	before := it
	deliver := false
	switch st.Type {
	case "subscribe":
		if exists && it.HasFrom() {
			unlock()
			// Already approved: answer for the user (RFC 6121 §3.1.3).
			srv.Router.Route(presence("subscribed", user, contact))
			return
		}
		if pend, err := srv.Roster.Pending(ctx, user.String()); err == nil && len(pend) >= maxPending {
			// Full (ASVS D1): deliver it live but do not keep it.
			srv.Log.Warn("pending subscription requests full", "user", user.String(), "from", contact.String())
		} else if err := srv.Roster.AddPending(ctx, user.String(), contact.String(), restamp(st, contact, user).Raw); err != nil {
			srv.Log.Error("pending add", "err", err)
		}
		deliver = true
	case "subscribed":
		if exists && it.Ask == "subscribe" {
			it.Ask = ""
			it.Subscription = roster.Sub(true, it.HasFrom())
			deliver = true
		}
	case "unsubscribe":
		srv.Roster.RemovePending(ctx, user.String(), contact.String())
		if exists && it.HasFrom() {
			it.Subscription = roster.Sub(it.HasTo(), false)
			deliver = true
		}
	case "unsubscribed":
		if exists && (it.HasTo() || it.Ask != "") {
			it.Ask = ""
			it.Subscription = roster.Sub(false, it.HasFrom())
			deliver = true
		}
	}
	changed := exists && (it.Subscription != before.Subscription || it.Ask != before.Ask)
	if changed {
		if err := srv.Roster.Put(ctx, user.String(), it); err != nil {
			unlock()
			srv.Log.Error("roster write", "err", err)
			return
		}
	}
	unlock()
	if changed {
		srv.rosterPush(user, it)
	}
	if !deliver {
		return
	}
	// Delivered to every available resource, stamped with the contact's bare JID.
	out := restamp(st, contact, user)
	for _, r := range srv.Router.Table.Resources(user) {
		if r.Available() {
			r.Deliver(withToKeep(out, r.JID()))
		}
	}
	if st.Type == "unsubscribed" && changed {
		// The user no longer sees the contact's presence.
		for _, r := range srv.Router.Table.Resources(user) {
			if r.Available() {
				r.Deliver(presence("unavailable", contact, r.JID()))
			}
		}
	}
}

// answerProbe sends the user's presence to a contact who is subscribed to it.
func (srv *Server) answerProbe(st *stanza.Stanza, user jid.JID) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	it, ok, err := srv.Roster.Item(ctx, user.String(), st.From.Bare().String())
	if err != nil || !ok || !it.HasFrom() {
		return // not authorised: reveal nothing (RFC 6121 §4.3.2)
	}
	sent := false
	for _, r := range srv.Router.Table.Resources(user) {
		if o, ok := r.(*session); ok && o.available.Load() {
			if p := o.lastPresence.Load(); p != nil {
				srv.Router.Route(withTo(p, st.From))
				sent = true
			}
		}
	}
	if !sent {
		srv.Router.Route(presence("unavailable", user, st.From))
	}
}

// --- the user's own presence broadcast (§4.2, §4.4, §4.5) ---

// presenceToContacts sends st (presence without 'to', from one of the user's
// resources) to every contact subscribed to the user. With probe set (initial
// presence), it also probes the contacts the user is subscribed to and
// delivers waiting subscription requests to ss.
func (ss *session) presenceToContacts(st *stanza.Stanza, initial bool) {
	srv := ss.srv
	user := ss.jid.Bare()
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	items, err := srv.Roster.Get(ctx, user.String())
	if err != nil {
		srv.Log.Error("roster read for presence", "err", err)
		return
	}
	for _, it := range items {
		c, err := jid.Parse(it.JID)
		if err != nil || srv.blocks(user, c) {
			continue
		}
		if it.HasFrom() {
			srv.Router.Route(withTo(st, c))
		}
		if initial && it.HasTo() {
			srv.Router.Route(presence("probe", user, c))
		}
	}
	if !initial {
		return
	}
	pending, err := srv.Roster.Pending(ctx, user.String())
	if err != nil {
		srv.Log.Error("pending read", "err", err)
		return
	}
	for _, p := range pending {
		e, err := xmlstream.ParseElement(p.Stanza, xmlstream.NSClient, nil)
		if err != nil {
			continue
		}
		e.SetAttr("to", ss.jid.String())
		ss.Deliver(stanza.FromElement(e))
	}
}

// noteDirected remembers a directed presence target, so it is told when the
// user goes offline (RFC 6121 §4.6.3), and forgets it on directed unavailable.
func (ss *session) noteDirected(st *stanza.Stanza) {
	ss.directedMu.Lock()
	defer ss.directedMu.Unlock()
	switch st.Type {
	case "":
		if ss.directed == nil {
			ss.directed = map[string]jid.JID{}
		}
		if len(ss.directed) < 1000 {
			ss.directed[st.To.String()] = st.To
		}
	case "unavailable":
		delete(ss.directed, st.To.String())
	}
}

// unavailableToDirected tells directed presence targets that the session is
// gone. Contacts are handled by presenceToContacts.
func (ss *session) unavailableToDirected() {
	ss.directedMu.Lock()
	targets := ss.directed
	ss.directed = nil
	ss.directedMu.Unlock()
	for _, to := range targets {
		ss.srv.Router.Route(presence("unavailable", ss.jid, to))
	}
}

// withToKeep is withTo for a stanza that already has a 'to': it rebuilds it.
func withToKeep(st *stanza.Stanza, to jid.JID) *stanza.Stanza {
	return restamp(st, st.From, to)
}

// Per-user storage caps (ASVS D1). Without them one account, or a remote
// server sending subscription requests, could fill the database.
const (
	maxRosterItems = 5000
	maxPending     = 1000
	maxPrivateKeys = 256
)

// rosterFull reports whether owner's roster can take no new contact.
func (srv *Server) rosterFull(ctx context.Context, owner string) bool {
	items, err := srv.Roster.Get(ctx, owner)
	return err == nil && len(items) >= maxRosterItems
}
