package c2s_test

import (
	"testing"

	"xmppd/internal/xmlstream"
)

func TestCSIHoldsUpdates(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	online(t, alice)

	alice.Send("<inactive xmlns='urn:xmpp:csi:0'/>")
	if _, err := alice.IQ("get", "example.com", "sync", "<ping xmlns='urn:xmpp:ping'/>"); err != nil {
		t.Fatal(err) // the reader has handled <inactive/>
	}
	to := "alice@example.com/phone"
	bob.Send("<presence to='" + to + "'><status>one</status></presence>")
	bob.Send("<message type='chat' to='" + to + "'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>")
	bob.Send("<presence to='" + to + "'><status>two</status></presence>")
	bob.Send("<message type='chat' to='" + to + "'><paused xmlns='http://jabber.org/protocol/chatstates'/></message>")
	bob.Send("<message type='chat' to='" + to + "'><body>hi</body></message>")

	// The latest presence and chat state, in the order first held, then the message.
	var got []string
	for len(got) < 3 {
		el, err := alice.Next()
		if err != nil {
			t.Fatalf("after %v: %v", got, err)
		}
		switch {
		case el.Local == "presence":
			got = append(got, "presence:"+el.Child(xmlstream.NSClient, "status").Text())
		case el.Local == "message" && el.Child(xmlstream.NSClient, "body") != nil:
			got = append(got, "body")
		case el.Local == "message":
			got = append(got, "state:"+el.Elements()[0].Local)
		}
	}
	if want := "[presence:two state:paused body]"; fmtList(got) != want {
		t.Fatalf("got %v, want %s", got, want)
	}

	// Held updates are delivered when the client becomes active.
	bob.Send("<presence to='" + to + "'><status>three</status></presence>")
	alice.Send("<active xmlns='urn:xmpp:csi:0'/>")
	p := expect(t, alice, "presence", presenceFrom("bob@example.com/pc"))
	if s := p.Child(xmlstream.NSClient, "status").Text(); s != "three" {
		t.Fatalf("status %s", s)
	}
}

func TestCSIAdvertised(t *testing.T) {
	e := newEnv(t)
	c := reopen(t, e.opts("alice", "alice-pw", "x"))
	if c.StreamFeatures.Child("urn:xmpp:csi:0", "csi") == nil {
		t.Fatalf("csi not offered: %s", c.StreamFeatures)
	}
}

func fmtList(s []string) string {
	out := "["
	for i, x := range s {
		if i > 0 {
			out += " "
		}
		out += x
	}
	return out + "]"
}
