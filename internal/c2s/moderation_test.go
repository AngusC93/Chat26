package c2s_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/limits"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

var cfgVersion int64 = 100

func setConfig(t *testing.T, e *env, change func(*config.Runtime)) {
	t.Helper()
	rt := *e.srv.Config.Load().Runtime
	change(&rt)
	cfgVersion++
	if _, err := e.srv.Config.Apply(cfgVersion, &rt); err != nil {
		t.Fatal(err)
	}
}

func TestSpamReport(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	online(t, alice)
	info, _ := alice.IQ("get", "example.com", "d", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if !strings.Contains(info.String(), "urn:xmpp:reporting:1") {
		t.Fatal("reporting not advertised")
	}
	alice.IQ("set", "", "p", "<prefs xmlns='urn:xmpp:mam:2' default='always'/>")
	bob.Send("<message type='chat' to='alice@example.com'><body>BUY NOW</body></message>")
	m := expect(t, alice, "spam", bodyIs("BUY NOW"))
	sid := stanzaID(m, "alice@example.com")
	r, err := alice.IQ("set", "", "b", "<block xmlns='urn:xmpp:blocking'><item jid='bob@example.com'>"+
		"<report xmlns='urn:xmpp:reporting:1' reason='urn:xmpp:reporting:spam'><stanza-id xmlns='urn:xmpp:sid:0' by='alice@example.com' id='"+sid+"'/>"+
		"<text>keeps sending ads</text></report></item></block>")
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("block: %v %v", r, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rs, _ := e.srv.Reports.List(context.Background(), true, 0)
		if len(rs) == 1 {
			rep := rs[0]
			if rep.Reporter != "alice@example.com" || rep.Reported != "bob@example.com" || rep.Reason != "spam" ||
				rep.Text != "keeps sending ads" || len(rep.Messages) != 1 || !strings.Contains(rep.Messages[0], "BUY NOW") {
				t.Fatalf("report: %+v", rep)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reports: %+v", rs)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBans(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	if _, err := alice.EnableSM(true); err != nil {
		t.Fatal(err)
	}
	ban, err := e.srv.AddBan(ctx, limits.Ban{Kind: limits.BanAccount, Target: "alice@example.com", Reason: "spamming"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = alice.Expect(func(*xmlstream.Element) bool { return false })
	var se *xmpptest.StreamError
	if !errors.As(err, &se) || se.Condition != "not-authorized" {
		t.Fatalf("banned session: %v", err)
	}
	_, err = xmpptest.Connect(e.opts("alice", "alice-pw", "x"))
	var sasl *xmpptest.SASLError
	if !errors.As(err, &sasl) || sasl.Condition != "account-disabled" {
		t.Fatalf("banned login: %v", err)
	}
	e.srv.Bans.Remove(ctx, ban.ID)
	e.connect(t, e.opts("alice", "alice-pw", "x"))

	// Address bans refuse the connection outright, and end sessions from it.
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	ipBan, _ := e.srv.AddBan(ctx, limits.Ban{Kind: limits.BanIP, Target: "127.0.0.0/8"})
	if _, err := bob.Expect(func(*xmlstream.Element) bool { return false }); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("session from a banned address: %v", err)
	}
	if c, err := xmpptest.Connect(e.opts("bob", "bob-pw", "y")); err == nil {
		c.Close()
		t.Fatal("connected from a banned address")
	}
	e.srv.Bans.Remove(ctx, ipBan.ID)
	e.connect(t, e.opts("bob", "bob-pw", "y"))
}

func TestConnectionLimit(t *testing.T) {
	e := newEnv(t)
	setConfig(t, e, func(r *config.Runtime) { r.Limits.MaxConnsPerIP = 2 })
	a := e.connect(t, e.opts("alice", "alice-pw", "1"))
	e.connect(t, e.opts("alice", "alice-pw", "2"))
	if c, err := xmpptest.Connect(e.opts("alice", "alice-pw", "3")); err == nil {
		c.Close()
		t.Fatal("third connection allowed")
	}
	a.Close()
	time.Sleep(50 * time.Millisecond)
	e.connect(t, e.opts("alice", "alice-pw", "3"))
}

func TestMOTDAndBroadcast(t *testing.T) {
	e := newEnv(t)
	setConfig(t, e, func(r *config.Runtime) { r.MOTD = "Maintenance on Sunday" })
	isMOTD := func(text string) func(*xmlstream.Element) bool {
		return func(e *xmlstream.Element) bool {
			return e.Local == "message" && e.Attr("from") == "example.com" && strings.Contains(e.String(), text)
		}
	}
	a := e.connect(t, e.opts("alice", "alice-pw", "1"))
	online(t, a)
	expect(t, a, "motd", isMOTD("Maintenance on Sunday"))

	// Once per user: a second session does not get it again.
	b := e.connect(t, e.opts("alice", "alice-pw", "2"))
	online(t, b)
	if n := e.srv.Broadcast("Server restarting in 5 minutes"); n != 2 {
		t.Fatalf("broadcast reached %d", n)
	}
	if m := expect(t, b, "broadcast", isMessage); !strings.Contains(m.String(), "restarting") {
		t.Fatalf("second session got %s first", m)
	}
	setConfig(t, e, func(r *config.Runtime) { r.MOTD = "New rules" })
	c := e.connect(t, e.opts("alice", "alice-pw", "3"))
	online(t, c)
	expect(t, c, "new motd", isMOTD("New rules"))
}

func TestAdminCommands(t *testing.T) {
	e := newEnv(t)
	var audited []string
	e.srv.Audit = func(actor, action, target string, _ map[string]any) {
		audited = append(audited, actor+" "+action+" "+target)
	}
	setConfig(t, e, func(r *config.Runtime) {
		r.Server.Admins = []string{"alice@example.com"}
		r.Server.Contacts.Abuse = []string{"mailto:abuse@example.com"}
	})
	alice := e.connect(t, e.opts("alice", "alice-pw", "pc"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "phone"))
	online(t, bob)

	info, _ := bob.IQ("get", "example.com", "i", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if !strings.Contains(info.String(), "mailto:abuse@example.com") || !strings.Contains(info.String(), "abuse-addresses") {
		t.Fatalf("contact addresses: %s", info)
	}
	items := func(c *xmpptest.Client) int {
		r, _ := c.IQ("get", "example.com", "it", "<query xmlns='http://jabber.org/protocol/disco#items' node='http://jabber.org/protocol/commands'/>")
		return strings.Count(r.String(), "<item ")
	}
	if items(alice) != 4 || items(bob) != 0 {
		t.Fatal("command lists")
	}
	if r, _ := bob.IQ("set", "example.com", "x", "<command xmlns='http://jabber.org/protocol/commands' node='http://jabber.org/protocol/admin#get-online-users-num' action='execute'/>"); r.Attr("type") != "error" {
		t.Fatalf("non-admin ran a command: %s", r)
	}
	r, _ := alice.IQ("set", "example.com", "n", "<command xmlns='http://jabber.org/protocol/commands' node='http://jabber.org/protocol/admin#get-online-users-num' action='execute'/>")
	if !strings.Contains(r.String(), "status='completed'") || !strings.Contains(r.String(), "<value>2</value>") {
		t.Fatalf("online users: %s", r)
	}

	// Two-step: the form, then the submission.
	r, _ = alice.IQ("set", "example.com", "a1", "<command xmlns='http://jabber.org/protocol/commands' node='http://jabber.org/protocol/admin#announce' action='execute'/>")
	cmd := r.Child("http://jabber.org/protocol/commands", "command")
	if cmd.Attr("status") != "executing" || cmd.Child("jabber:x:data", "x") == nil {
		t.Fatalf("announce form: %s", r)
	}
	alice.IQ("set", "example.com", "a2", "<command xmlns='http://jabber.org/protocol/commands' node='http://jabber.org/protocol/admin#announce' sessionid='"+
		cmd.Attr("sessionid")+"'><x xmlns='jabber:x:data' type='submit'><field var='body'><value>Hello all</value></field></x></command>")
	expect(t, bob, "announcement", bodyIs("Hello all"))

	alice.IQ("set", "example.com", "k", "<command xmlns='http://jabber.org/protocol/commands' node='http://jabber.org/protocol/admin#end-user-session'>"+
		"<x xmlns='jabber:x:data' type='submit'><field var='accountjids'><value>bob@example.com</value></field></x></command>")
	if _, err := bob.Expect(func(*xmlstream.Element) bool { return false }); err == nil {
		t.Fatal("bob's session survived")
	}
	if strings.Join(audited, ";") != "alice@example.com xmpp.announce ;alice@example.com xmpp.end_session bob@example.com" {
		t.Fatalf("audit: %v", audited)
	}
	// The kick is asynchronous: bob's stream error is written before his
	// session leaves the routing table.
	for deadline := time.Now().Add(3 * time.Second); len(e.srv.Sessions()) != 1 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(e.srv.Sessions()); n != 1 {
		t.Fatalf("sessions after kick: %d", n)
	}
}
