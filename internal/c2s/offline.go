package c2s

import (
	"context"
	"time"

	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	nsOffline    = "msgoffline"
	nsDelay      = "urn:xmpp:delay"
	nsChatStates = "http://jabber.org/protocol/chatstates"
)

// worthStoring reports whether a message carries something a user would
// miss: messages with only a chat state (typing) are not stored.
func worthStoring(e *xmlstream.Element) bool {
	for _, c := range e.Elements() {
		if c.Space != nsChatStates {
			return true
		}
	}
	return false
}

// Offline implements router.Local: it stores a chat or normal message for a
// local user with no available resource (XEP-0160), stamped with when it
// arrived (XEP-0203), or bounces it.
func (srv *Server) Offline(st *stanza.Stanza) {
	user := st.To.Bare()
	if !srv.accountExists(user) {
		srv.Router.Bounce(st, stanza.ServiceUnavailable)
		return
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		srv.Router.Bounce(st, stanza.BadRequest)
		return
	}
	if !worthStoring(e) {
		return
	}
	// Under the lock deliverOffline holds: if the user became available
	// since routing found nobody (initial presence racing this message),
	// their offline flush may already have run, so a stored copy would wait
	// for the next login. Deliver it now instead.
	unlock := srv.locks.lock(user.String())
	defer unlock()
	if st.To.IsBare() && srv.Router.DeliverAvailable(st) {
		return
	}
	if e.Child(nsDelay, "delay") == nil { // kept from an earlier store, e.g. never acknowledged (XEP-0198)
		e.Add(xmlstream.NewElement(nsDelay, "delay", "from", user.Domain(),
			"stamp", time.Now().UTC().Format("2006-01-02T15:04:05.000Z")))
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	ok, err := srv.OfflineStore.Add(ctx, user.String(), e.Append(nil, ""), srv.Config.Load().Limits.OfflineMax())
	if err != nil {
		srv.Log.Error("offline store", "err", err)
	}
	if !ok {
		srv.Router.Bounce(st, stanza.ServiceUnavailable)
		return
	}
	srv.Metrics.OfflineStored.Inc()
	go srv.pushOffline(user)
}

// deliverOffline sends ss the messages stored while the user was offline,
// once per session, when it is available with non-negative priority.
func (ss *session) deliverOffline() {
	if ss.priority.Load() < 0 || ss.offlineDone.Swap(true) {
		return
	}
	srv := ss.srv
	user := ss.jid.Bare()
	unlock := srv.locks.lock(user.String())
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	for range 3 { // a few rounds, in case messages are stored meanwhile
		msgs, err := srv.OfflineStore.List(ctx, user.String())
		if err != nil {
			srv.Log.Error("offline read", "err", err)
			return
		}
		if len(msgs) == 0 {
			return
		}
		var last int64
		for _, m := range msgs {
			e, err := xmlstream.ParseElement(m.Stanza, xmlstream.NSClient, nil)
			if err == nil && !ss.Deliver(stanza.FromElement(e)) {
				break // queue full: keep the rest for the next login
			}
			last = m.ID
		}
		if last == 0 {
			return
		}
		if err := srv.OfflineStore.Delete(ctx, user.String(), last); err != nil {
			srv.Log.Error("offline delete", "err", err)
			return
		}
		if last != msgs[len(msgs)-1].ID {
			return
		}
	}
}
