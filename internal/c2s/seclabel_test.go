package c2s_test

import (
	"strings"
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

const nsLabel = "urn:xmpp:sec-label:0"

func labelXML(id string) string {
	return "<securitylabel xmlns='urn:xmpp:sec-label:0'><displaymarking>X</displaymarking><label><pspf xmlns='urn:xmppd:pspf:0' id='" + id + "'/></label></securitylabel>"
}

func marking(e *xmlstream.Element) string {
	if sl := e.Child(nsLabel, "securitylabel"); sl != nil {
		if dm := sl.Child(nsLabel, "displaymarking"); dm != nil {
			return dm.Text()
		}
	}
	return ""
}

func refusedWith(id, text string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Attr("id") == id && e.Attr("type") == "error" &&
			strings.Contains(e.String(), "policy-violation") && strings.Contains(e.String(), text)
	}
}

// labelsEnv turns labels on with bob (group "cleared") cleared for
// PROTECTED; alice has the default clearance (OFFICIAL).
func labelsEnv(t *testing.T, aliceCleared bool) (*env, *directory.Directory) {
	e := newEnv(t)
	dir := &directory.Directory{}
	members := []string{"uid=bob"}
	if aliceCleared {
		members = append(members, "uid=alice")
	}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"},
	}, []directory.RawGroup{{DN: "cn=cleared", Name: "cleared", Members: members}}, 500))
	e.srv.Directory = dir
	setConfig(t, e, func(r *config.Runtime) {
		r.Labels.Enabled = true
		r.Labels.ClearanceGroups = map[string]string{"cleared": "protected"}
	})
	return e, dir
}

func TestSecurityLabels(t *testing.T) {
	e, _ := labelsEnv(t, false)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	for _, c := range []*xmpptest.Client{alice, bob} {
		if err := c.Online(); err != nil {
			t.Fatal(err)
		}
	}

	// Unmarked: delivered as OFFICIAL.
	say(t, alice, "bob@example.com", "plain")
	if m := expect(t, bob, "plain", bodyIs("plain")); marking(m) != "OFFICIAL" {
		t.Fatalf("default marking: %v", m)
	}
	// A spoofed display marking is rewritten from the catalogue.
	bob.Send("<message type='chat' id='p1' to='alice@example.com'><body>spoof</body>" +
		"<securitylabel xmlns='urn:xmpp:sec-label:0'><displaymarking>UNOFFICIAL</displaymarking><label><pspf xmlns='urn:xmppd:pspf:0' id='official'/></label></securitylabel></message>")
	if m := expect(t, alice, "spoof", bodyIs("spoof")); marking(m) != "OFFICIAL" {
		t.Fatalf("spoofed marking delivered: %v", m)
	}
	// alice may not send PROTECTED.
	alice.Send("<message type='chat' id='a1' to='bob@example.com'><body>secret-a</body>" + labelXML("protected") + "</message>")
	expect(t, alice, "sender refusal", refusedWith("a1", "not cleared to send PROTECTED"))
	// bob may, but alice may not receive it: bounced to bob, without content.
	bob.Send("<message type='chat' id='b1' to='alice@example.com'><body>secret-b</body>" + labelXML("protected") + "</message>")
	r := expect(t, bob, "recipient refusal", refusedWith("b1", "Not cleared for PROTECTED"))
	if strings.Contains(r.String(), "secret-b") {
		t.Fatalf("bounce carries content: %v", r)
	}
	// Unknown label.
	bob.Send("<message type='chat' id='b2' to='alice@example.com'><body>x</body>" + labelXML("secret") + "</message>")
	expect(t, bob, "unknown label", refusedWith("b2", "unknown security label"))
	// Nothing refused reached alice.
	say(t, bob, "alice@example.com", "after")
	if m := expect(t, alice, "next message", func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Child(xmlstream.NSClient, "body") != nil
	}); !strings.Contains(m.String(), "after") {
		t.Fatalf("alice got %v", m)
	}

	// Catalogue: each user sees only what they may use.
	for c, want := range map[*xmpptest.Client]bool{alice: false, bob: true} {
		res, err := c.IQ("get", "example.com", "cat", "<catalog xmlns='urn:xmpp:sec-label:catalog:2' to='example.com'/>")
		if err != nil || res.Attr("type") != "result" {
			t.Fatalf("catalog: %v %v", res, err)
		}
		if got := strings.Contains(res.String(), ">PROTECTED<"); got != want {
			t.Errorf("%s catalogue has PROTECTED = %v: %v", c.JID, got, res)
		}
	}
	res, _ := bob.IQ("get", "example.com", "disco", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if !strings.Contains(res.String(), "urn:xmpp:sec-label:catalog:2") {
		t.Errorf("disco: %v", res)
	}
}

func TestSecurityLabelsOfflineAndRooms(t *testing.T) {
	e, dir := labelsEnv(t, true)
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	bob.Online()

	// Stored while alice was cleared, withheld after her clearance went.
	bob.Send("<message type='chat' to='alice@example.com'><body>stored-protected</body>" + labelXML("protected") + "</message>")
	say(t, bob, "alice@example.com", "stored-official")
	bob.IQ("get", "example.com", "sync", "<ping xmlns='urn:xmpp:ping'/>")
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"},
	}, []directory.RawGroup{{DN: "cn=cleared", Name: "cleared", Members: []string{"uid=bob"}}}, 500))
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	alice.Online()
	m := expect(t, alice, "offline message", func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Child(xmlstream.NSClient, "body") != nil
	})
	if !strings.Contains(m.String(), "stored-official") {
		t.Fatalf("first offline message: %v", m)
	}

	// Group chat: alice is not given bob's PROTECTED message, bob gets no error.
	joinRoom(t, bob, "bob", "")
	joinRoom(t, alice, "alice", "")
	bob.Send("<message type='groupchat' id='g1' to='" + room + "'><body>room-protected</body>" + labelXML("protected") + "</message>")
	if m := expect(t, bob, "reflection", bodyIs("room-protected")); marking(m) != "PROTECTED" {
		t.Fatalf("reflection: %v", m)
	}
	bob.Send("<message type='groupchat' id='g2' to='" + room + "'><body>room-official</body></message>")
	m = expect(t, alice, "room message", func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Attr("type") == "groupchat" && e.Child(xmlstream.NSClient, "body") != nil
	})
	if !strings.Contains(m.String(), "room-official") {
		t.Fatalf("alice got %v", m)
	}
	m = expect(t, bob, "next for bob", func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Attr("id") == "g2" || e.Attr("type") == "error"
	})
	if m.Attr("type") == "error" {
		t.Fatalf("bob got an error: %v", m)
	}
	// alice may not send PROTECTED into the room either.
	alice.Send("<message type='groupchat' id='g3' to='" + room + "'><body>x</body>" + labelXML("protected") + "</message>")
	expect(t, alice, "room sender refusal", refusedWith("g3", "not cleared"))
}
