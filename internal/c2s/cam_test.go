package c2s_test

import (
	"strings"
	"testing"
	"time"

	"xmppd/internal/xmlstream"
)

const nsCAM = "urn:xmpp:cam:0"

func camList(t *testing.T, c interface {
	IQ(typ, to, id, payload string) (*xmlstream.Element, error)
}) []*xmlstream.Element {
	t.Helper()
	r, err := c.IQ("get", "", "l", "<list xmlns='urn:xmpp:cam:0'/>")
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("list: %v %v", r, err)
	}
	return r.Child(nsCAM, "clients").Elements()
}

func TestClientAccessManagement(t *testing.T) {
	e := newEnv(t)
	// A phone signs in with SASL2 and gets a FAST token, then goes away.
	phone := open(t, e, "alice")
	r, err := phone.Authenticate2("PLAIN", plainIR("alice", "alice-pw"),
		"<user-agent id='phone-1'><software>Pocket Chat</software><device>Alice's phone</device></user-agent>"+
			"<bind xmlns='urn:xmpp:bind:0'><tag>Phone</tag></bind><request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-EXPR'/>")
	if err != nil || r.Local != "success" {
		t.Fatalf("login: %v %v", r, err)
	}
	token := r.Child(nsFAST, "token").Attr("token")
	pc := e.connect(t, e.opts("alice", "alice-pw", "pc"))

	list := camList(t, pc)
	if len(list) != 2 {
		t.Fatalf("clients: %v", list)
	}
	var ph *xmlstream.Element
	for _, c := range list {
		if strings.Contains(c.String(), "Pocket Chat") {
			ph = c
		}
	}
	if ph == nil || ph.Attr("connected") != "true" || ph.Attr("type") != "session" ||
		ph.Child(nsCAM, "auth").Child(nsCAM, "fast") == nil || ph.Child(nsCAM, "auth").Child(nsCAM, "password") == nil ||
		!strings.Contains(ph.String(), "<device>Alice&apos;s phone</device>") && !strings.Contains(ph.String(), "<device>Alice's phone</device>") {
		t.Fatalf("phone: %s", ph)
	}
	phone.Close()
	time.Sleep(100 * time.Millisecond)
	for _, c := range camList(t, pc) {
		if c.Attr("id") == ph.Attr("id") && (c.Attr("connected") != "false" || c.Attr("type") != "access") {
			t.Fatalf("after disconnect: %s", c)
		}
	}

	// Only the account owner sees or revokes its clients.
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	if r, _ := bob.IQ("set", "alice@example.com", "x", "<revoke xmlns='urn:xmpp:cam:0' id='"+ph.Attr("id")+"'/>"); r.Attr("type") != "error" {
		t.Fatalf("bob revoked alice's client: %s", r)
	}

	// Revoking the phone deletes its token: it can't sign in with it again.
	if r, _ := pc.IQ("set", "", "r", "<revoke xmlns='urn:xmpp:cam:0' id='"+ph.Attr("id")+"'/>"); r.Attr("type") != "result" {
		t.Fatalf("revoke: %s", r)
	}
	again := open(t, e, "alice")
	r, _ = again.Authenticate2("HT-SHA-256-EXPR", append([]byte("alice\x00"), htProof(token, "Initiator", again.TLSExporter())...),
		"<user-agent id='phone-1'/><fast xmlns='urn:xmpp:fast:0' count='1'/>")
	if r == nil || r.Local != "failure" {
		t.Fatalf("revoked token still works: %v", r)
	}
	if n := len(camList(t, pc)); n != 1 {
		t.Fatalf("clients after revoke: %d", n)
	}

	// A password client: its session ends, and the server says only a
	// password change keeps it out.
	self := camList(t, pc)[0].Attr("id")
	r, _ = pc.IQ("set", "", "s", "<revoke xmlns='urn:xmpp:cam:0' id='"+self+"'/>")
	if r.Attr("type") != "error" || !strings.Contains(r.String(), "password-reset-required") {
		t.Fatalf("password client: %s", r)
	}
	if _, err := pc.Expect(func(*xmlstream.Element) bool { return false }); err == nil {
		t.Fatal("session survived")
	}
	if r, _ := bob.IQ("set", "", "u", "<revoke xmlns='urn:xmpp:cam:0' id='nope'/>"); !strings.Contains(r.String(), "item-not-found") {
		t.Fatalf("unknown id: %s", r)
	}
}
