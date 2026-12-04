package c2s_test

import (
	"strings"
	"testing"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

func carbonOf(kind, id string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		c := e.Child("urn:xmpp:carbons:2", kind)
		if e.Local != "message" || c == nil {
			return false
		}
		f := c.Child("urn:xmpp:forward:0", "forwarded")
		return f != nil && f.Child("jabber:client", "message") != nil && f.Child("jabber:client", "message").Attr("id") == id
	}
}

func enableCarbons(t *testing.T, c *xmpptest.Client) {
	t.Helper()
	if r, err := c.IQ("set", "", "cb", `<enable xmlns='urn:xmpp:carbons:2'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("enable: %v %v", r, err)
	}
}

func TestCarbons(t *testing.T) {
	e := newEnv(t)
	phone := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	laptop := e.connect(t, e.opts("alice", "alice-pw", "laptop"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	for _, c := range []*xmpptest.Client{phone, laptop, bob} {
		online(t, c)
	}
	enableCarbons(t, laptop)

	// Sent from the phone: the laptop gets a 'sent' carbon from alice's bare JID.
	phone.Send(`<message to='bob@example.com' type='chat' id='s1'><body>hi</body></message>`)
	m, err := laptop.Expect(carbonOf("sent", "s1"))
	if err != nil || m.Attr("from") != "alice@example.com" || m.Attr("to") != "alice@example.com/laptop" {
		t.Fatalf("sent carbon: %v %v", m, err)
	}
	if !strings.Contains(m.String(), "from='alice@example.com/phone'") {
		t.Fatalf("inner message lacks its sender: %s", m)
	}

	// Received on the phone's full JID: the laptop gets a 'received' carbon.
	bob.Send(`<message to='alice@example.com/phone' type='chat' id='r1'><body>yo</body></message>`)
	if _, err := laptop.Expect(carbonOf("received", "r1")); err != nil {
		t.Fatalf("received carbon: %v", err)
	}
	// Private and typing-only messages are not copied; the next copy is r3.
	bob.Send(`<message to='alice@example.com/phone' type='chat' id='r2'><body>psst</body><private xmlns='urn:xmpp:carbons:2'/></message>`)
	bob.Send(`<message to='alice@example.com/phone' type='normal' id='rx'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>`)
	bob.Send(`<message to='alice@example.com/phone' type='chat' id='r3'><body>again</body></message>`)
	m, err = laptop.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" })
	if err != nil || !carbonOf("received", "r3")(m) {
		t.Fatalf("expected only r3's carbon: %v %v", m, err)
	}
	// To the bare JID both resources get the message itself, and no carbon.
	bob.Send(`<message to='alice@example.com' type='chat' id='r4'><body>both</body></message>`)
	m, err = laptop.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" })
	if err != nil || m.Attr("id") != "r4" {
		t.Fatalf("bare delivery: %v %v", m, err)
	}
	// Disabled: no more carbons.
	if r, err := laptop.IQ("set", "", "cd", `<disable xmlns='urn:xmpp:carbons:2'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatal(err)
	}
	phone.Send(`<message to='bob@example.com' type='chat' id='s2'><body>x</body></message>`)
	laptop.Send(`<iq type='get' id='p'><ping xmlns='urn:xmpp:ping'/></iq>`)
	if r, err := laptop.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" || e.Local == "message" }); err != nil || r.Local != "iq" {
		t.Fatalf("carbon after disable: %v %v", r, err)
	}
}
