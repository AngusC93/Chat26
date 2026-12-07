package c2s

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Push notifications (XEP-0357), server side. A client registers an app
// server (a pubsub service, usually run by the client's developer) with
// <enable/>. When a message with content arrives for a session that is
// waiting to be resumed, or is kept offline for an account with no connected
// client, each affected registration gets a notification so the phone wakes
// up and reconnects. Notifications carry no sender or message text.

const (
	nsPush        = "urn:xmpp:push:0"
	nsDataForms   = "jabber:x:data"
	pushKind      = "push"
	pushReplyWait = 2 * time.Minute
)

type pushState struct {
	mu      sync.Mutex
	last    map[string]time.Time // user + key -> last notification
	pending map[string][2]string // iq id -> user, key
}

func pushKey(service jid.JID, node string) string { return service.String() + pushSep + node }

// pushSep joins service and node. XML cannot carry U+001F, so it cannot occur
// in either; NUL would, but Postgres text refuses it.
const pushSep = "\x1f"

// pushIQ handles <enable/> and <disable/> from the account owner.
func (srv *Server) pushIQ(st *stanza.Stanza, child *xmlstream.Element) {
	if st.Type != "set" {
		srv.replyError(st, stanza.BadRequest)
		return
	}
	user := st.From.Bare()
	service, err := jid.Parse(child.Attr("jid"))
	if err != nil {
		srv.replyError(st, stanza.JIDMalformed)
		return
	}
	node := child.Attr("node")
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	switch child.Local {
	case "enable":
		if node == "" {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		var opts []byte
		if x := child.Child(nsDataForms, "x"); x != nil {
			opts = x.Append(nil, "")
		}
		k := pushKey(service, node)
		if err := srv.UserData.Put(ctx, user.String(), pushKind, k, opts); err != nil {
			srv.Log.Error("push enable", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		if ss, ok := srv.Router.Table.Lookup(st.From).(*session); ok {
			ss.sm.mu.Lock()
			if !slices.Contains(ss.pushKeys, k) {
				ss.pushKeys = append(ss.pushKeys, k)
			}
			ss.sm.mu.Unlock()
		}
	case "disable":
		regs, err := srv.UserData.List(ctx, user.String(), pushKind)
		if err != nil {
			srv.Log.Error("push disable", "err", err)
			srv.replyError(st, stanza.InternalServerError)
			return
		}
		for k := range regs {
			if s, n, _ := strings.Cut(k, pushSep); s == service.String() && (node == "" || n == node) {
				srv.removePush(ctx, user, k)
			}
		}
	default:
		srv.replyError(st, stanza.FeatureNotImplemented)
		return
	}
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
}

func (srv *Server) removePush(ctx context.Context, user jid.JID, k string) {
	if err := srv.UserData.Delete(ctx, user.String(), pushKind, k); err != nil {
		srv.Log.Error("push remove", "err", err)
	}
	for _, r := range srv.Router.Table.Resources(user) {
		if ss, ok := r.(*session); ok {
			ss.sm.mu.Lock()
			ss.pushKeys = slices.DeleteFunc(ss.pushKeys, func(x string) bool { return x == k })
			ss.sm.mu.Unlock()
		}
	}
}

// wantsPush reports whether st is worth waking a phone for.
func wantsPush(st *stanza.Stanza) bool {
	if st.Name != "message" || st.Type == "error" || st.Type == "headline" {
		return false
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return false
	}
	return e.Child(xmlstream.NSClient, "body") != nil || e.Child("urn:xmpp:jingle-message:0", "propose") != nil ||
		e.Child("eu.siacs.conversations.axolotl", "encrypted") != nil || e.Child("urn:xmpp:omemo:2", "encrypted") != nil
}

// pushParked notifies the registrations of a parked session about st.
// sm.mu is held; the notification itself is sent from another goroutine.
func (ss *session) pushParked(st *stanza.Stanza) {
	if len(ss.pushKeys) == 0 || !wantsPush(st) {
		return
	}
	keys := slices.Clone(ss.pushKeys)
	go ss.srv.sendPush(ss.jid.Bare(), keys)
}

// pushOffline notifies the account's registrations that no connected
// session holds, after a message was kept offline.
func (srv *Server) pushOffline(user jid.JID) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	regs, err := srv.UserData.List(ctx, user.String(), pushKind)
	cancel()
	if err != nil || len(regs) == 0 {
		return
	}
	for _, r := range srv.Router.Table.Resources(user) {
		if ss, ok := r.(*session); ok {
			ss.sm.mu.Lock()
			if !ss.sm.parked {
				for _, k := range ss.pushKeys {
					delete(regs, k)
				}
			}
			ss.sm.mu.Unlock()
		}
	}
	keys := make([]string, 0, len(regs))
	for k := range regs {
		keys = append(keys, k)
	}
	srv.sendPush(user, keys)
}

// sendPush publishes a notification to each registration, at most once per
// srv.PushInterval each.
func (srv *Server) sendPush(user jid.JID, keys []string) {
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	now := time.Now()
	p := &srv.push
	for _, k := range keys {
		p.mu.Lock()
		if p.last == nil {
			p.last, p.pending = map[string]time.Time{}, map[string][2]string{}
		}
		lk := user.String() + "\x00" + k
		if now.Sub(p.last[lk]) < srv.PushInterval {
			p.mu.Unlock()
			continue
		}
		p.last[lk] = now
		if len(p.last) > 100000 {
			for x, t := range p.last {
				if now.Sub(t) >= srv.PushInterval {
					delete(p.last, x)
				}
			}
		}
		id := "push-" + newID()[:16]
		p.pending[id] = [2]string{user.String(), k}
		p.mu.Unlock()
		time.AfterFunc(pushReplyWait, func() {
			p.mu.Lock()
			delete(p.pending, id)
			p.mu.Unlock()
		})

		opts, ok, err := srv.UserData.Get(ctx, user.String(), pushKind, k)
		if err != nil || !ok {
			continue
		}
		service, node, _ := strings.Cut(k, pushSep)
		form := xmlstream.NewElement(nsDataForms, "x", "type", "form").Add(
			xmlstream.NewElement(nsDataForms, "field", "var", "FORM_TYPE").Add(
				xmlstream.NewElement(nsDataForms, "value").AddText("urn:xmpp:push:summary")),
			xmlstream.NewElement(nsDataForms, "field", "var", "message-count").Add(
				xmlstream.NewElement(nsDataForms, "value").AddText("1")))
		ps := xmlstream.NewElement(nsPubSub, "pubsub").Add(
			xmlstream.NewElement(nsPubSub, "publish", "node", node).Add(
				xmlstream.NewElement(nsPubSub, "item").Add(
					xmlstream.NewElement(nsPush, "notification").Add(form))))
		if len(opts) > 0 {
			if x, err := xmlstream.ParseElement(opts, nsDataForms, nil); err == nil {
				ps.Add(xmlstream.NewElement(nsPubSub, "publish-options").Add(x))
			}
		}
		iq := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "set", "id", id, "from", user.String(), "to", service).Add(ps)
		srv.Router.Route(stanza.FromElement(iq))
		srv.Metrics.PushSent.Inc()
	}
}

// pushReply handles an app server's answer. An error disables the
// registration (XEP-0357 §8). It reports whether st was one.
func (srv *Server) pushReply(st *stanza.Stanza) bool {
	p := &srv.push
	p.mu.Lock()
	reg, ok := p.pending[st.ID]
	delete(p.pending, st.ID)
	p.mu.Unlock()
	if !ok || reg[0] != st.To.Bare().String() {
		return ok
	}
	if st.Type == "error" {
		user, _ := jid.Parse(reg[0])
		srv.Log.Info("push app server refused a notification; disabling it", "user", reg[0], "service", st.From.String())
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		srv.removePush(ctx, user, reg[1])
		cancel()
	}
	return true
}
