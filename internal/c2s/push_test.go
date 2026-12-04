package c2s_test

import (
	"strings"
	"testing"
	"time"

	"xmppd/internal/xmlstream"
)

const (
	nsPush   = "urn:xmpp:push:0"
	nsPubSub = "http://jabber.org/protocol/pubsub"
)

func isPushIQ(e *xmlstream.Element) bool {
	return e.Local == "iq" && e.Attr("type") == "set" && e.Child(nsPubSub, "pubsub") != nil
}

func TestPushNotifications(t *testing.T) {
	e := newEnv(t)
	e.srv.PushInterval = 0
	// bob/push stands in for the app server.
	app := e.connect(t, e.opts("bob", "bob-pw", "push"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))

	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	info, err := alice.IQ("get", "alice@example.com", "d", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if err != nil || !strings.Contains(info.String(), nsPush) {
		t.Fatalf("push not advertised: %v %v", info, err)
	}
	id, err := alice.EnableSM(true)
	if err != nil {
		t.Fatal(err)
	}
	online(t, alice)
	r, err := alice.IQ("set", "", "en", "<enable xmlns='urn:xmpp:push:0' jid='bob@example.com/push' node='dev1'>"+
		"<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"+
		"<field var='secret'><value>s3cret</value></field></x></enable>")
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("enable: %v %v", r, err)
	}

	alice.Drop()
	time.Sleep(50 * time.Millisecond)

	// Typing alone does not wake the phone; a message does.
	bob.Send("<message type='chat' to='alice@example.com'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>")
	bob.Send("<message type='chat' to='alice@example.com'><body>private text</body></message>")
	n := expect(t, app, "notification", isPushIQ)
	if n.Attr("from") != "alice@example.com" {
		t.Fatalf("from %s", n.Attr("from"))
	}
	s := n.String()
	for _, want := range []string{"node='dev1'", "urn:xmpp:push:summary", "s3cret", "publish-options"} {
		if !strings.Contains(s, want) {
			t.Fatalf("notification lacks %q: %s", want, s)
		}
	}
	if strings.Contains(s, "private text") || strings.Contains(s, "last-message-sender") {
		t.Fatalf("notification leaks the message: %s", s)
	}
	app.Send("<iq type='result' id='" + n.Attr("id") + "' to='alice@example.com'/>")

	// The phone wakes and resumes; messages wait for it as usual.
	nc := reopen(t, e.opts("alice", "alice-pw", "phone"))
	if r, _ := nc.Resume(id, alice.Handled); r == nil || r.Local != "resumed" {
		t.Fatalf("resume: %v", r)
	}
	expect(t, nc, "message", bodyIs("private text"))

	// While the phone is connected, offline storage does not notify it; once
	// it is gone, it does.
	nc.Close()
	time.Sleep(50 * time.Millisecond)
	bob.Send("<message type='chat' to='alice@example.com'><body>later</body></message>")
	n = expect(t, app, "notification for offline message", isPushIQ)

	// An app server error disables the registration.
	app.Send("<iq type='error' id='" + n.Attr("id") + "' to='alice@example.com'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>")
	time.Sleep(50 * time.Millisecond)
	bob.Send("<message type='chat' to='alice@example.com'><body>again</body></message>")
	if _, err := app.IQ("get", "example.com", "sync", "<ping xmlns='urn:xmpp:ping'/>"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	app.Send("<iq type='get' id='sync2' to='example.com'><ping xmlns='urn:xmpp:ping'/></iq>")
	if el := expect(t, app, "anything", func(e *xmlstream.Element) bool { return isPushIQ(e) || e.Attr("id") == "sync2" }); isPushIQ(el) {
		t.Fatalf("notified after the app server refused: %s", el)
	}

	// Disable removes a registration.
	c := e.connect(t, e.opts("alice", "alice-pw", "laptop"))
	if r, _ := c.IQ("set", "", "en2", "<enable xmlns='urn:xmpp:push:0' jid='bob@example.com/push' node='dev2'/>"); r.Attr("type") != "result" {
		t.Fatal(r)
	}
	if r, _ := c.IQ("set", "", "dis", "<disable xmlns='urn:xmpp:push:0' jid='bob@example.com/push'/>"); r.Attr("type") != "result" {
		t.Fatal(r)
	}
}
