package c2s

import (
	"context"
	"time"

	"xmppd/internal/offline"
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
// once per session, when it is available with non-negative priority. It
// keeps pace with the connection: a backlog larger than the outbound queue
// would otherwise overflow it, and the session would be closed as a slow
// client with the backlog stored again, on every login.
//
// The flush runs on its own goroutine, so the session keeps reading while a
// large backlog drains, and it holds the shared owner lock only around each
// store call: a slow client must not stall subscriptions, blocking or offline
// storage for every user whose lock stripe it shares.
func (ss *session) deliverOffline() {
	if ss.priority.Load() < 0 || ss.offlineDone.Swap(true) {
		return
	}
	user := ss.jid.Bare().String()
	// One flush per user at a time: a second session would otherwise list,
	// and deliver, the same messages.
	if _, busy := ss.srv.offlineFlushes.LoadOrStore(user, struct{}{}); busy {
		return
	}
	go func() {
		defer ss.srv.offlineFlushes.Delete(user)
		if !ss.flushOffline(user) {
			// Stopped early (slow client, store error): the rest is kept, and
			// the next presence from this session tries again.
			ss.offlineDone.Store(false)
		}
	}()
}

// flushOffline delivers user's stored messages to ss. It reports whether
// the store was left with nothing for ss to deliver.
func (ss *session) flushOffline(user string) bool {
	srv := ss.srv
	ctx, cancel := context.WithTimeout(context.Background(), offlineDeliveryTimeout)
	defer cancel()
	for range 3 { // a few rounds, in case messages are stored meanwhile
		// Under the lock Offline holds, so a message stored just before this
		// session became available is in the list.
		unlock := srv.locks.lock(user)
		msgs, err := withTimeout(ctx, func(ctx context.Context) ([]offline.Message, error) {
			return srv.OfflineStore.List(ctx, user)
		})
		unlock()
		if err != nil {
			srv.Log.Error("offline read", "err", err)
			return false
		}
		if len(msgs) == 0 {
			return true
		}
		var last int64
		for _, m := range msgs {
			if !ss.waitQueueRoom(ctx) {
				break // gone, or not reading: keep the rest
			}
			e, err := xmlstream.ParseElement(m.Stanza, xmlstream.NSClient, nil)
			if err == nil && !srv.labelCleared(ss.jid.Bare(), m.Stanza) {
				srv.Log.Info("security label withheld", "to", user, "stored", "offline")
				last = m.ID
				continue
			}
			if err == nil && !ss.Deliver(stanza.FromElement(e)) {
				break
			}
			last = m.ID
		}
		if last == 0 {
			return false
		}
		// Only what was delivered: anything stored meanwhile has a higher ID.
		unlock = srv.locks.lock(user)
		_, err = withTimeout(ctx, func(ctx context.Context) (struct{}, error) {
			return struct{}{}, srv.OfflineStore.Delete(ctx, user, last)
		})
		unlock()
		if err != nil {
			srv.Log.Error("offline delete", "err", err)
			return false
		}
		if last != msgs[len(msgs)-1].ID {
			return false
		}
	}
	return true
}

// offlineDeliveryTimeout bounds a whole offline flush: a client that stops
// reading keeps the rest for its next presence or login.
const offlineDeliveryTimeout = 30 * time.Second

// withTimeout runs a store call with its own deadline, so that a long
// delivery does not leave the final delete without time.
func withTimeout[T any](parent context.Context, f func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), storeTimeout)
	defer cancel()
	return f(ctx)
}

// waitQueueRoom waits until the session's outbound queue is no more than
// three quarters full, leaving the rest for live traffic. It returns false
// if the connection closes (or is parked) or ctx ends first.
func (ss *session) waitQueueRoom(ctx context.Context) bool {
	for {
		l := ss.ln.Load()
		select {
		case <-l.done:
			return false
		default:
		}
		if l.out == nil || len(l.out) < cap(l.out)*3/4 {
			return true
		}
		select {
		case <-l.done:
			return false
		case <-ctx.Done():
			return false
		case <-time.After(2 * time.Millisecond):
		}
	}
}
