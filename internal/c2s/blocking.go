package c2s

import (
	"context"
	"sort"
	"sync"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Blocking command (XEP-0191). Each user's list is stored in user_data
// (kind "block", one key per JID) and cached here, because it is checked
// for every stanza a local user receives.

const (
	nsBlocking       = "urn:xmpp:blocking"
	nsBlockingErrors = "urn:xmpp:blocking:errors"
	maxBlockItems    = 1000
	maxCachedLists   = 100000
)

type blockCache struct {
	mu sync.Mutex
	m  map[string]map[string]bool // owner bare JID -> blocked JIDs
}

// blocklist returns owner's list, loading it on first use. The map must
// not be modified.
func (srv *Server) blocklist(owner string) map[string]bool {
	c := &srv.blockLists
	c.mu.Lock()
	l, ok := c.m[owner]
	c.mu.Unlock()
	if ok {
		return l
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	stored, err := srv.UserData.List(ctx, owner, "block")
	if err != nil {
		srv.Log.Error("blocklist read", "err", err)
		return nil // fail open: a database outage should not stop all traffic
	}
	l = make(map[string]bool, len(stored))
	for k := range stored {
		l[k] = true
	}
	c.mu.Lock()
	if c.m == nil || len(c.m) >= maxCachedLists {
		c.m = map[string]map[string]bool{}
	}
	if cur, ok := c.m[owner]; ok {
		l = cur // loaded concurrently, or changed meanwhile
	} else {
		c.m[owner] = l
	}
	c.mu.Unlock()
	return l
}

func (srv *Server) setBlocklist(owner string, l map[string]bool) {
	srv.blockLists.mu.Lock()
	if srv.blockLists.m == nil {
		srv.blockLists.m = map[string]map[string]bool{}
	}
	srv.blockLists.m[owner] = l
	srv.blockLists.mu.Unlock()
}

// blocks reports whether owner (a bare JID) blocks other. An item matches
// the full JID, bare JID, domain/resource or domain (XEP-0191 §3.3.1, as
// for privacy lists).
func (srv *Server) blocks(owner jid.JID, other jid.JID) bool {
	if other.IsZero() {
		return false
	}
	l := srv.blocklist(owner.String())
	if len(l) == 0 {
		return false
	}
	if l[other.String()] || l[other.Bare().String()] || l[other.Domain()] {
		return true
	}
	return other.Resource() != "" && l[other.Domain()+"/"+other.Resource()]
}

// Allow implements router.Local: stanzas from a JID the recipient blocks
// are refused (XEP-0191 §3.3.2).
func (srv *Server) Allow(st *stanza.Stanza) bool {
	user := st.To.Bare()
	if st.From.IsZero() || st.From.Bare().Equal(user) || !srv.blocks(user, st.From) {
		return true
	}
	switch {
	case st.Name == "message" && st.Type != "error" && st.Type != "groupchat",
		st.Name == "iq" && (st.Type == "get" || st.Type == "set"):
		srv.Router.Bounce(st, stanza.ServiceUnavailable)
	}
	return false // presence and everything else: dropped silently
}

// refuseBlocked answers a stanza the user sent to a JID they block
// (XEP-0191 §3.3.1): not-acceptable with <blocked/>.
func (ss *session) refuseBlocked(st *stanza.Stanza) {
	if st.Type == "error" || (st.Name == "iq" && st.Type == "result") || st.Name == "presence" {
		return // dropped
	}
	e := xmlstream.NewElement(xmlstream.NSClient, st.Name, "type", "error", "from", st.To.String(), "to", ss.jid.String())
	if st.ID != "" {
		e.SetAttr("id", st.ID)
	}
	e.Add(xmlstream.NewElement(xmlstream.NSClient, "error", "type", "cancel").Add(
		xmlstream.NewElement("urn:ietf:params:xml:ns:xmpp-stanzas", stanza.NotAcceptable),
		xmlstream.NewElement(nsBlockingErrors, "blocked")))
	ss.Deliver(stanza.FromElement(e))
}

// blockingIQ handles blocklist get, block and unblock.
func (srv *Server) blockingIQ(st *stanza.Stanza, child *xmlstream.Element) {
	user := st.To.Bare()
	owner := user.String()
	switch {
	case st.Type == "get" && child.Local == "blocklist":
		q := xmlstream.NewElement(nsBlocking, "blocklist")
		for _, j := range sortedKeys(srv.blocklist(owner)) {
			q.Add(xmlstream.NewElement(nsBlocking, "item", "jid", j))
		}
		if ss, ok := srv.Router.Table.Lookup(st.From).(*session); ok {
			ss.blocklistRequested.Store(true)
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, q))
		return
	case st.Type == "set" && (child.Local == "block" || child.Local == "unblock"):
	default:
		srv.replyError(st, stanza.BadRequest)
		return
	}
	var items []jid.JID
	var reports []pendingReport
	for _, it := range child.Elements() {
		if it.Local != "item" || it.Space != nsBlocking {
			continue
		}
		j, err := jid.Parse(it.Attr("jid"))
		if err != nil {
			srv.replyError(st, stanza.JIDMalformed)
			return
		}
		items = append(items, j)
		if child.Local == "block" {
			if r, ok := parseReport(j, it); ok {
				reports = append(reports, r)
			}
		}
	}
	if child.Local == "block" && len(items) == 0 {
		srv.replyError(st, stanza.BadRequest) // §3.3: block needs at least one item
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	unlock := srv.locks.lock(owner)
	cur := srv.blocklist(owner)
	next := make(map[string]bool, len(cur)+len(items))
	for k := range cur {
		next[k] = true
	}
	var changed []jid.JID
	if child.Local == "block" {
		if len(cur)+len(items) > maxBlockItems {
			unlock()
			srv.replyError(st, stanza.ResourceConstraint)
			return
		}
		for _, j := range items {
			if !next[j.String()] {
				if err := srv.UserData.Put(ctx, owner, "block", j.String(), nil); err != nil {
					unlock()
					srv.Log.Error("blocklist write", "err", err)
					srv.replyError(st, stanza.InternalServerError)
					return
				}
				next[j.String()] = true
				changed = append(changed, j)
			}
		}
	} else {
		if len(items) == 0 { // unblock everything (§3.4)
			for _, k := range sortedKeys(cur) {
				j, _ := jid.Parse(k)
				items = append(items, j)
			}
		}
		for _, j := range items {
			if next[j.String()] {
				if err := srv.UserData.Delete(ctx, owner, "block", j.String()); err != nil {
					unlock()
					srv.Log.Error("blocklist write", "err", err)
					srv.replyError(st, stanza.InternalServerError)
					return
				}
				delete(next, j.String())
				changed = append(changed, j)
			}
		}
	}
	srv.setBlocklist(owner, next)
	unlock()
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
	if len(changed) == 0 {
		return
	}

	// Push the change to every resource that asked for the list (§3.3, §3.4).
	for _, r := range srv.Router.Table.Resources(user) {
		ss, ok := r.(*session)
		if !ok || !ss.blocklistRequested.Load() {
			continue
		}
		push := xmlstream.NewElement(nsBlocking, child.Local)
		for _, j := range changed {
			push.Add(xmlstream.NewElement(nsBlocking, "item", "jid", j.String()))
		}
		ss.Deliver(stanza.FromElement(xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "set",
			"id", "push-"+newID()[:10], "to", ss.jid.String()).Add(push)))
	}

	if len(reports) > 0 {
		go srv.fileReports(user, reports)
	}
	// Presence: a newly blocked contact sees the user go offline; an
	// unblocked one gets current presence back.
	for _, j := range changed {
		it, ok, err := srv.Roster.Item(ctx, owner, j.Bare().String())
		if err != nil || !ok {
			continue
		}
		for _, r := range srv.Router.Table.Resources(user) {
			ss, isSess := r.(*session)
			if !isSess || !ss.available.Load() {
				continue
			}
			if child.Local == "block" {
				if it.HasFrom() {
					srv.Router.Route(presence("unavailable", ss.jid, j))
				}
				if it.HasTo() {
					ss.Deliver(presence("unavailable", j, ss.jid))
				}
			} else {
				if p := ss.lastPresence.Load(); p != nil && it.HasFrom() {
					srv.Router.Route(withTo(p, j))
				}
			}
		}
		if child.Local == "unblock" && it.HasTo() {
			srv.Router.Route(presence("probe", user, j.Bare()))
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
