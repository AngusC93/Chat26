package router

import (
	"sync"
	"testing"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

type fakeSession struct {
	j         jid.JID
	prio      int
	available bool
	full      bool
	mu        sync.Mutex
	got       []*stanza.Stanza
	kicked    string
}

func (f *fakeSession) JID() jid.JID    { return f.j }
func (f *fakeSession) Priority() int   { return f.prio }
func (f *fakeSession) Available() bool { return f.available }
func (f *fakeSession) Kick(c string)   { f.kicked = c }
func (f *fakeSession) Deliver(s *stanza.Stanza) bool {
	if f.full {
		return false
	}
	f.mu.Lock()
	f.got = append(f.got, s)
	f.mu.Unlock()
	return true
}
func (f *fakeSession) names() []string {
	var out []string
	for _, s := range f.got {
		out = append(out, s.Name+"/"+s.Type)
	}
	return out
}

type fakeLocal struct{ server, account, offline []*stanza.Stanza }

func (l *fakeLocal) Offline(s *stanza.Stanza)  { l.offline = append(l.offline, s) }
func (l *fakeLocal) Allow(*stanza.Stanza) bool { return true }

func (l *fakeLocal) Server(s *stanza.Stanza)  { l.server = append(l.server, s) }
func (l *fakeLocal) Account(s *stanza.Stanza) { l.account = append(l.account, s) }

func sess(s string, prio int, avail bool) *fakeSession {
	return &fakeSession{j: jid.MustParse(s), prio: prio, available: avail}
}

func st(name, typ, from, to string) *stanza.Stanza {
	e := xmlstream.NewElement(xmlstream.NSClient, name, "type", typ, "from", from, "to", to, "id", "x")
	return stanza.FromElement(e)
}

func setup() (*Router, *fakeLocal) {
	l := &fakeLocal{}
	r := &Router{Table: NewTable(), Local: l, IsLocal: func(d string) bool { return d == "example.com" }}
	return r, l
}

func TestBindReplacesSameFullJID(t *testing.T) {
	tb := NewTable()
	a1 := sess("a@example.com/x", 0, true)
	a2 := sess("a@example.com/x", 0, true)
	b := sess("a@example.com/y", 0, true)
	if tb.Bind(a1) != nil || tb.Bind(b) != nil {
		t.Fatal("unexpected replacement")
	}
	if got := tb.Bind(a2); got != a1 {
		t.Fatalf("replaced = %v", got)
	}
	if len(tb.Resources(jid.MustParse("a@example.com"))) != 2 || tb.Lookup(a1.j) != a2 {
		t.Fatal("table wrong after replace")
	}
	tb.Unbind(a1) // stale session must not remove its replacement
	if tb.Lookup(a1.j) != a2 {
		t.Fatal("stale unbind removed new session")
	}
	tb.Unbind(a2)
	tb.Unbind(b)
	if tb.Count() != 0 {
		t.Fatal("not empty")
	}
}

func TestMessageToBare(t *testing.T) {
	r, _ := setup()
	hi := sess("bob@example.com/hi", 5, true)
	neg := sess("bob@example.com/neg", -1, true)
	idle := sess("bob@example.com/idle", 0, false)
	alice := sess("alice@example.com/a", 0, true)
	for _, s := range []*fakeSession{hi, neg, idle, alice} {
		r.Table.Bind(s)
	}
	r.Route(st("message", "chat", "alice@example.com/a", "bob@example.com"))
	if len(hi.got) != 1 || len(neg.got) != 0 || len(idle.got) != 0 {
		t.Fatalf("hi=%v neg=%v idle=%v", hi.names(), neg.names(), idle.names())
	}
	r.Route(st("message", "groupchat", "alice@example.com/a", "bob@example.com"))
	if got := alice.names(); len(got) != 1 || got[0] != "message/error" {
		t.Fatalf("groupchat to bare not bounced: %v", got)
	}
}

func TestMessageToOfflineUser(t *testing.T) {
	r, l := setup()
	alice := sess("alice@example.com/a", 0, true)
	r.Table.Bind(alice)
	r.Route(st("message", "chat", "alice@example.com/a", "nobody@example.com"))
	r.Route(st("message", "normal", "alice@example.com/a", "nobody@example.com/gone"))
	r.Route(st("message", "headline", "alice@example.com/a", "nobody@example.com"))
	r.Route(st("message", "error", "alice@example.com/a", "nobody@example.com"))
	r.Route(st("message", "groupchat", "alice@example.com/a", "nobody@example.com"))
	if len(l.offline) != 2 {
		t.Fatalf("offline got %d, want the chat and normal messages", len(l.offline))
	}
	if got := alice.names(); len(got) != 1 || got[0] != "message/error" {
		t.Fatalf("got %v, want one error (for the groupchat message)", got)
	}
}

func TestFullJIDRules(t *testing.T) {
	r, l := setup()
	bob := sess("bob@example.com/phone", 0, true)
	alice := sess("alice@example.com/a", 0, true)
	r.Table.Bind(bob)
	r.Table.Bind(alice)

	r.Route(st("iq", "get", "alice@example.com/a", "bob@example.com/phone"))
	r.Route(st("message", "chat", "alice@example.com/a", "bob@example.com/gone")) // falls back to bare
	r.Route(st("iq", "get", "alice@example.com/a", "bob@example.com/gone"))       // bounced
	r.Route(st("presence", "subscribe", "alice@example.com/a", "bob@example.com/phone"))
	if got := bob.names(); len(got) != 2 || got[0] != "iq/get" || got[1] != "message/chat" {
		t.Fatalf("bob got %v", got)
	}
	if got := alice.names(); len(got) != 1 || got[0] != "iq/error" {
		t.Fatalf("alice got %v", got)
	}
	if len(l.account) != 1 {
		t.Fatalf("subscription not handed to account handler: %d", len(l.account))
	}
}

func TestServerAndAccountAndRemote(t *testing.T) {
	r, l := setup()
	alice := sess("alice@example.com/a", 0, true)
	r.Table.Bind(alice)
	r.Route(st("iq", "get", "alice@example.com/a", "example.com"))
	r.Route(st("iq", "get", "alice@example.com/a", "bob@example.com"))
	r.Route(st("message", "chat", "alice@example.com/a", "carol@remote.example"))
	if len(l.server) != 1 || len(l.account) != 1 {
		t.Fatalf("server=%d account=%d", len(l.server), len(l.account))
	}
	if got := alice.names(); len(got) != 1 || got[0] != "message/error" {
		t.Fatalf("remote not bounced: %v", got)
	}
	if e := alice.got[0]; e.From.String() != "carol@remote.example" {
		t.Fatalf("error from = %s", e.From)
	}
}

func TestFullQueueCountsDrop(t *testing.T) {
	r, _ := setup()
	bob := sess("bob@example.com/p", 0, true)
	bob.full = true
	r.Table.Bind(bob)
	r.Route(st("message", "chat", "alice@example.com/a", "bob@example.com/p"))
	if r.Dropped.Value() != 1 {
		t.Fatal("drop not counted")
	}
}

func TestPresenceErrorToFullJID(t *testing.T) {
	r, l := setup()
	bob := sess("bob@example.com/phone", 0, true)
	r.Table.Bind(bob)
	// For example a MUC join refusal (RFC 6121 §8.5.3.1: delivered).
	r.Route(st("presence", "error", "room@muc.example.com/nick", "bob@example.com/phone"))
	if got := bob.names(); len(got) != 1 || got[0] != "presence/error" || len(l.account) != 0 {
		t.Fatalf("bob got %v, account %d", got, len(l.account))
	}
}
