package c2s

import (
	"context"
	"slices"
	"sync"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/mam"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// User message archives (XEP-0313) and stanza IDs (XEP-0359).
//
// Messages to a local user are stamped with a stanza-id and archived before
// delivery (router.Archive); messages a local user sends are archived in
// their own archive as they leave. What is archived follows the user's
// preferences (XEP-0313 §6), defaulting to mam.default_policy, and the
// storage hints of XEP-0334.

const (
	mamPrefsKind  = "mam"
	rosterTTL     = 30 * time.Second
	maxCacheUsers = 100000
)

type mamPrefs struct {
	Default       string // always, never, roster
	Always, Never []string
}

// rosterMemo is one user's contact list, for archive decisions. Loading the
// whole list in one query, rather than asking about each pair, keeps the
// database off a message's path after the first message a user sends or
// receives (a load test of 5,000 users messaging at random spent most of
// each message's time on per-pair lookups).
type rosterMemo struct {
	contacts map[string]struct{}
	at       time.Time
}

type mamCache struct {
	prefs  sync.Map // bare JID -> *mamPrefs
	mu     sync.Mutex
	roster map[string]rosterMemo // owner bare JID -> contact list
}

func newMAMWriter(srv *Server) *mam.Writer {
	return &mam.Writer{Store: mam.NewMemory(), Log: srv.Log, Settings: func() mam.Settings {
		c := srv.Config.Load().MAM
		iv := min(c.FlushInterval.D(), time.Second)
		if iv <= 0 {
			iv = 10 * time.Millisecond
		}
		return mam.Settings{FlushInterval: iv, FlushBatch: c.FlushBatch, Retention: c.Retention.D()}
	}}
}

// archivable reports whether a one-to-one message is worth archiving.
func archivable(e *xmlstream.Element) bool {
	switch e.Attr("type") {
	case "error", "headline", "groupchat":
		return false
	}
	if e.Child(nsHints, "no-store") != nil || e.Child(nsHints, "no-permanent-store") != nil {
		return false
	}
	if e.Child(nsCarbons2, "received") != nil || e.Child(nsCarbons2, "sent") != nil || e.Child(mam.NS, "result") != nil {
		return false // copies
	}
	if e.Child(nsHints, "store") != nil {
		return true
	}
	return e.Child(xmlstream.NSClient, "body") != nil ||
		e.Child("eu.siacs.conversations.axolotl", "encrypted") != nil ||
		e.Child("urn:xmpp:omemo:2", "encrypted") != nil ||
		e.Child("urn:xmpp:jingle-message:0", "propose") != nil
}

// stripStanzaIDs removes stanza-ids claiming to come from by, which only
// this server may add (XEP-0359 §5). It reports whether any were removed.
func stripStanzaIDs(e *xmlstream.Element, by string) bool {
	n := len(e.Children)
	e.Children = slices.DeleteFunc(e.Children, func(c xmlstream.Node) bool {
		el, ok := c.(*xmlstream.Element)
		return ok && el.Space == mam.NSSID && el.Local == "stanza-id" && el.Attr("by") == by
	})
	return len(e.Children) != n
}

// archiveIncoming implements router.Archive for a message to a local user.
func (srv *Server) archiveIncoming(st *stanza.Stanza) *stanza.Stanza {
	if st.Type == "error" || st.Type == "groupchat" || st.Type == "headline" {
		return st
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return st
	}
	user := st.To.Bare()
	stripped := stripStanzaIDs(e, user.String())
	if !archivable(e) || !srv.archives(user, st.From) {
		if stripped {
			return stanza.FromElement(e)
		}
		return st
	}
	id := mam.NewID()
	e.Add(xmlstream.NewElement(mam.NSSID, "stanza-id", "id", id, "by", user.String()))
	out := stanza.FromElement(e)
	srv.MAM.Archive(mam.Entry{Archive: user.String(), ID: id, WithBare: st.From.Bare().String(), WithFull: st.From.String(),
		At: time.Now(), Stanza: out.Raw})
	return out
}

// archiveOutgoing archives a message a local user sends.
func (srv *Server) archiveOutgoing(st *stanza.Stanza) {
	user := st.From.Bare()
	if st.To.Bare().Equal(user) || st.Type == "groupchat" || st.Type == "error" || st.Type == "headline" {
		return // to oneself, the incoming copy is archived
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil || !archivable(e) || !srv.archives(user, st.To) {
		return
	}
	srv.MAM.Archive(mam.Entry{Archive: user.String(), ID: mam.NewID(), WithBare: st.To.Bare().String(), WithFull: st.To.String(),
		At: time.Now(), Stanza: st.Raw})
}

// archives applies user's preferences to a message exchanged with other.
func (srv *Server) archives(user, other jid.JID) bool {
	p := srv.mamPrefs(user)
	o := other.Bare().String()
	switch {
	case slices.Contains(p.Never, o):
		return false
	case slices.Contains(p.Always, o):
		return true
	}
	switch p.Default {
	case "always":
		return true
	case "never":
		return false
	}
	return srv.inRoster(user, other.Bare())
}

func (srv *Server) mamPrefs(user jid.JID) *mamPrefs {
	if v, ok := srv.mamCache.prefs.Load(user.String()); ok {
		return v.(*mamPrefs)
	}
	p := &mamPrefs{Default: srv.Config.Load().MAM.DefaultPolicy}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	raw, ok, err := srv.UserData.Get(ctx, user.String(), mamPrefsKind, "prefs")
	cancel()
	if err != nil {
		srv.Log.Error("archive preferences", "err", err)
		return p // not cached: try again next time
	}
	if ok {
		if e, err := xmlstream.ParseElement(raw, mam.NS, nil); err == nil {
			p = prefsFrom(e)
		}
	} else {
		p.Default = "" // follow the configured default, even as it changes
	}
	srv.mamCache.prefs.Store(user.String(), p)
	return p
}

func prefsFrom(e *xmlstream.Element) *mamPrefs {
	p := &mamPrefs{Default: e.Attr("default")}
	list := func(name string) (out []string) {
		if l := e.Child(mam.NS, name); l != nil {
			for _, j := range l.Elements() {
				if pj, err := jid.Parse(j.Text()); err == nil {
					out = append(out, pj.Bare().String())
				}
			}
		}
		return
	}
	p.Always, p.Never = list("always"), list("never")
	return p
}

func (p *mamPrefs) element(def string) *xmlstream.Element {
	d := p.Default
	if d == "" {
		d = def
	}
	e := xmlstream.NewElement(mam.NS, "prefs", "default", d)
	for _, l := range []struct {
		name string
		jids []string
	}{{"always", p.Always}, {"never", p.Never}} {
		le := xmlstream.NewElement(mam.NS, l.name)
		for _, j := range l.jids {
			le.Add(xmlstream.NewElement(mam.NS, "jid").AddText(j))
		}
		e.Add(le)
	}
	return e
}

func (srv *Server) inRoster(user, contact jid.JID) bool {
	owner := user.String()
	c := &srv.mamCache
	c.mu.Lock()
	m, ok := c.roster[owner]
	c.mu.Unlock()
	if !ok || time.Since(m.at) >= rosterTTL {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		items, err := srv.Roster.Get(ctx, owner)
		cancel()
		if err != nil {
			return false
		}
		m = rosterMemo{contacts: make(map[string]struct{}, len(items)), at: time.Now()}
		for _, it := range items {
			m.contacts[it.JID] = struct{}{}
		}
		c.mu.Lock()
		if c.roster == nil || len(c.roster) > maxCacheUsers {
			c.roster = map[string]rosterMemo{}
		}
		c.roster[owner] = m
		c.mu.Unlock()
	}
	_, in := m.contacts[contact.String()]
	return in
}

// forgetRoster drops owner's cached contact list after it changes.
func (srv *Server) forgetRoster(owner jid.JID) {
	c := &srv.mamCache
	c.mu.Lock()
	delete(c.roster, owner.String())
	c.mu.Unlock()
}

// mamIQ handles archive queries and preferences for the account owner.
func (srv *Server) mamIQ(st *stanza.Stanza, child *xmlstream.Element) {
	user := st.From.Bare()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if child.Local == "prefs" {
		def := srv.Config.Load().MAM.DefaultPolicy
		switch st.Type {
		case "get":
			srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, srv.mamPrefs(user).element(def)))
		case "set":
			p := prefsFrom(child)
			if p.Default != "always" && p.Default != "never" && p.Default != "roster" {
				srv.replyError(st, stanza.BadRequest)
				return
			}
			e := p.element(def)
			if err := srv.UserData.Put(ctx, user.String(), mamPrefsKind, "prefs", e.Append(nil, "")); err != nil {
				srv.Log.Error("archive preferences", "err", err)
				srv.replyError(st, stanza.InternalServerError)
				return
			}
			srv.mamCache.prefs.Store(user.String(), p)
			srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, e))
		}
		return
	}
	deliver := func(s *stanza.Stanza) { srv.Router.DeliverTo(st.From, s) }
	mam.Handle(ctx, srv.MAM, user.String(), user, st, child, deliver)
}
