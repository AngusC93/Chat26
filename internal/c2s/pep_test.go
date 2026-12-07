package c2s_test

import (
	"strings"
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/roster"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

const nsNick = "http://jabber.org/protocol/nick"

func pepEventFor(from, node string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		ev := e.Child("http://jabber.org/protocol/pubsub#event", "event")
		if e.Local != "message" || e.Attr("from") != from || ev == nil {
			return false
		}
		for _, c := range ev.Elements() {
			if c.Attr("node") == node {
				return true
			}
		}
		return false
	}
}

func withCaps(t *testing.T, c *xmpptest.Client, features ...string) {
	t.Helper()
	c.Features = features
	c.Send(`<presence>` + c.Caps() + `</presence>`)
	if _, err := c.Expect(presenceFrom(c.JID)); err != nil {
		t.Fatal(err)
	}
}

func publish(t *testing.T, c *xmpptest.Client, id, node, item, options string) *xmlstream.Element {
	t.Helper()
	if options != "" {
		options = `<publish-options><x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>` + options + `</x></publish-options>`
	}
	r, err := c.IQ("set", "", id, `<pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='`+node+`'>`+item+`</publish>`+options+`</pubsub>`)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func field(v, val string) string { return `<field var='` + v + `'><value>` + val + `</value></field>` }

func TestPEP(t *testing.T) {
	e := newEnv(t)
	shared := &switchShared{on: true} // alice and bob see each other
	e.srv.Roster = roster.Merged{Store: roster.NewMemory(), Shared: shared}
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	a2 := e.connect(t, e.opts("alice", "alice-pw", "a2"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	withCaps(t, alice)
	withCaps(t, a2, nsNick+"+notify", "urn:xmpp:bookmarks:1+notify")
	withCaps(t, bob, nsNick+"+notify", "urn:xmpp:bookmarks:1+notify")

	// The account advertises PEP.
	r, err := bob.IQ("get", "alice@example.com", "d", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if err != nil || !strings.Contains(r.String(), "category='pubsub' type='pep'") {
		t.Fatalf("disco: %v %v", r, err)
	}

	// A nickname (presence access by default) reaches bob and alice's other client.
	r = publish(t, alice, "p1", nsNick, `<item id='current'><nick xmlns='`+nsNick+`'>Ally</nick></item>`, "")
	if r.Attr("type") != "result" || !strings.Contains(r.String(), "id='current'") {
		t.Fatalf("publish: %s", r)
	}
	for _, c := range []*xmpptest.Client{bob, a2} {
		m, err := c.Expect(pepEventFor("alice@example.com", nsNick))
		if err != nil || !strings.Contains(m.String(), ">Ally<") {
			t.Fatalf("%s nick event: %v %v", c.JID, m, err)
		}
	}

	// Bookmarks are private (whitelist): only alice's own clients hear of them.
	conf := `<conference xmlns='urn:xmpp:bookmarks:1' autojoin='true'/>`
	opts := field("pubsub#access_model", "whitelist") + field("pubsub#max_items", "max") + field("pubsub#persist_items", "true")
	if r = publish(t, alice, "p2", "urn:xmpp:bookmarks:1", `<item id='room@muc.example.com'>`+conf+`</item>`, opts); r.Attr("type") != "result" {
		t.Fatalf("bookmark publish: %s", r)
	}
	if _, err := a2.Expect(pepEventFor("alice@example.com", "urn:xmpp:bookmarks:1")); err != nil {
		t.Fatalf("a2 bookmark: %v", err)
	}
	publish(t, alice, "p3", "urn:xmpp:bookmarks:1", `<item id='other@muc.example.com'>`+conf+`</item>`, opts)
	r, err = alice.IQ("get", "", "i1", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub>`)
	if err != nil || strings.Count(r.String(), "<conference") != 2 {
		t.Fatalf("own bookmarks (max_items=max keeps both): %v %v", r, err)
	}
	r, _ = bob.IQ("get", "alice@example.com", "i2", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:bookmarks:1'/></pubsub>`)
	if !hasChild(r, "item-not-found") {
		t.Fatalf("bob read bookmarks: %s", r)
	}
	r, _ = bob.IQ("get", "alice@example.com", "i3", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='`+nsNick+`'/></pubsub>`)
	if !strings.Contains(r.String(), ">Ally<") {
		t.Fatalf("bob read nick: %s", r)
	}
	// Publishing with options that contradict the node fails.
	r = publish(t, alice, "p4", "urn:xmpp:bookmarks:1", `<item id='x'>`+conf+`</item>`, field("pubsub#access_model", "open"))
	if !hasChild(r, "precondition-not-met") {
		t.Fatalf("precondition: %s", r)
	}
	// Others cannot publish to alice's service.
	r, _ = bob.IQ("set", "alice@example.com", "p5", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><publish node='x'><item><x xmlns='y'/></item></publish></pubsub>`)
	if !hasChild(r, "forbidden") {
		t.Fatalf("bob publishes: %s", r)
	}
	if n := bob.DiscoQueries + a2.DiscoQueries; n != 1 {
		t.Fatalf("caps queried %d times; the same features should be asked for once", n)
	}

	// A new client of bob's gets alice's last nick when it comes online.
	b2 := e.connect(t, e.opts("bob", "bob-pw", "b2"))
	b2.Features = bob.Features
	b2.Send(`<presence>` + b2.Caps() + `</presence>`)
	m, err := b2.Expect(pepEventFor("alice@example.com", nsNick))
	if err != nil || !strings.Contains(m.String(), ">Ally<") || m.Attr("to") != "bob@example.com/b2" {
		t.Fatalf("last item: %v %v", m, err)
	}

	// Retract with notify.
	r, _ = alice.IQ("set", "", "rt", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><retract node='`+nsNick+`' notify='true'><item id='current'/></retract></pubsub>`)
	if r.Attr("type") != "result" {
		t.Fatalf("retract: %s", r)
	}
	if m, err = bob.Expect(pepEventFor("alice@example.com", nsNick)); err != nil || !strings.Contains(m.String(), "<retract id='current'") {
		t.Fatalf("retract event: %v %v", m, err)
	}
	// Owner configure and delete.
	r, _ = alice.IQ("get", "", "cf", `<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><configure node='urn:xmpp:bookmarks:1'/></pubsub>`)
	if !strings.Contains(r.String(), "<value>whitelist</value>") {
		t.Fatalf("configure: %s", r)
	}
	r, _ = alice.IQ("set", "", "del", `<pubsub xmlns='http://jabber.org/protocol/pubsub#owner'><delete node='urn:xmpp:bookmarks:1'/></pubsub>`)
	if r.Attr("type") != "result" {
		t.Fatalf("delete: %s", r)
	}
}

func TestPrivateXML(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	r, _ := alice.IQ("get", "", "g0", `<query xmlns='jabber:iq:private'><storage xmlns='storage:bookmarks'/></query>`)
	if r.Attr("type") != "result" || !strings.Contains(r.String(), "storage:bookmarks") {
		t.Fatalf("empty get: %s", r)
	}
	r, _ = alice.IQ("set", "", "s", `<query xmlns='jabber:iq:private'><storage xmlns='storage:bookmarks'><conference jid='r@muc.example.com'/></storage></query>`)
	if r.Attr("type") != "result" {
		t.Fatalf("set: %s", r)
	}
	r, _ = alice.IQ("get", "", "g1", `<query xmlns='jabber:iq:private'><storage xmlns='storage:bookmarks'/></query>`)
	if !strings.Contains(r.String(), "r@muc.example.com") {
		t.Fatalf("get: %s", r)
	}
	r, _ = alice.IQ("set", "", "s2", `<query xmlns='jabber:iq:private'><query xmlns='jabber:iq:roster'/></query>`)
	if !hasChild(r, "not-acceptable") {
		t.Fatalf("reserved namespace: %s", r)
	}
}

func TestDirectoryAvatar(t *testing.T) {
	e := newEnv(t)
	jpeg := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, []byte("a tiny jpeg")...)
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice", Attrs: map[string][][]byte{"jpegphoto": {jpeg}}},
		"bob":   {Local: "bob", DN: "uid=bob"},
	}, nil, 500))
	e.srv.Directory = dir
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	alice.Send(`<presence/>`)
	p, err := alice.Expect(presenceFrom(alice.JID))
	if err != nil || p.Child("vcard-temp:x:update", "x") == nil {
		t.Fatalf("presence lacks photo hash: %v %v", p, err)
	}
	hash := p.Child("vcard-temp:x:update", "x").Child("vcard-temp:x:update", "photo").Text()
	r, _ := alice.IQ("get", "", "m", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:avatar:metadata'/></pubsub>`)
	if !strings.Contains(r.String(), "id='"+hash+"'") || !strings.Contains(r.String(), "type='image/jpeg'") {
		t.Fatalf("metadata: %s", r)
	}
	r = publish(t, alice, "p", "urn:xmpp:avatar:data", `<item id='x'><data xmlns='urn:xmpp:avatar:data'>AAAA</data></item>`, "")
	if !hasChild(r, "not-allowed") {
		t.Fatalf("publishing over the directory avatar: %s", r)
	}
}

// With refuse_omemo, OMEMO key nodes can be neither published nor read, are
// left out of disco and are not sent as last items, so OMEMO cannot start;
// other PEP nodes are unaffected.
func TestRefuseOMEMO(t *testing.T) {
	e := newEnv(t)
	e.srv.Roster = roster.Merged{Store: roster.NewMemory(), Shared: &switchShared{on: true}}
	const node = "eu.siacs.conversations.axolotl.devicelist"
	const item = `<item id='current'><list xmlns='eu.siacs.conversations.axolotl'><device id='1'/></list></item>`
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	withCaps(t, alice)
	// Stored while OMEMO was allowed.
	if r := publish(t, alice, "p1", node, item, ""); r.Attr("type") != "result" {
		t.Fatalf("publish before: %v", r)
	}

	setConfig(t, e, func(r *config.Runtime) { r.ChatClient.RefuseOMEMO = true })

	if r := publish(t, alice, "p2", node, item, ""); r.Attr("type") != "error" || !strings.Contains(r.String(), "forbidden") {
		t.Fatalf("publish after: %v", r)
	}
	if r := publish(t, alice, "p3", "urn:xmpp:omemo:2:devices", `<item id='current'/>`, ""); r.Attr("type") != "error" {
		t.Fatalf("omemo 2 publish: %v", r)
	}
	if r := publish(t, alice, "p4", nsNick, `<item><nick xmlns='`+nsNick+`'>Al</nick></item>`, ""); r.Attr("type") != "result" {
		t.Fatalf("nick publish: %v", r)
	}

	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	r, err := bob.IQ("get", "alice@example.com", "g", `<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='`+node+`'/></pubsub>`)
	if err != nil || r.Attr("type") != "error" {
		t.Fatalf("fetch: %v %v", r, err)
	}
	r, err = bob.IQ("get", "alice@example.com", "d", `<query xmlns='http://jabber.org/protocol/disco#items'/>`)
	if err != nil || strings.Contains(r.String(), node) || !strings.Contains(r.String(), nsNick) {
		t.Fatalf("disco items: %v %v", r, err)
	}
	// bob asks for device-list notifications: the stored list is not sent.
	// The nickname is sent in the same pass, and a round trip after it
	// collects anything still queued.
	bob.Features = []string{node + "+notify", nsNick + "+notify"}
	bob.Send(`<presence>` + bob.Caps() + `</presence>`)
	seen := func(e *xmlstream.Element) {
		if strings.Contains(e.String(), node) {
			t.Fatalf("device list sent: %v", e)
		}
	}
	if _, err := bob.Expect(func(e *xmlstream.Element) bool { seen(e); return strings.Contains(e.String(), nsNick) }); err != nil {
		t.Fatalf("nick last item: %v", err)
	}
	if err := bob.Send(`<iq type='get' id='sync'><ping xmlns='urn:xmpp:ping'/></iq>`); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Expect(func(e *xmlstream.Element) bool { seen(e); return e.Attr("id") == "sync" }); err != nil {
		t.Fatal(err)
	}
}

// With refuse_omemo, OMEMO-encrypted messages are refused with
// policy-violation and not delivered, so a client holding keys fetched
// earlier cannot use them; other messages are unaffected.
func TestRefuseOMEMOMessages(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	if err := bob.Online(); err != nil {
		t.Fatal(err)
	}
	encrypted := func(id, ns string) string {
		return `<message type='chat' id='` + id + `' to='bob@example.com'><encrypted xmlns='` + ns + `'><header sid='1'/><payload>AAAA</payload></encrypted><body>marker-` + id + `</body></message>`
	}
	// Off: delivered.
	alice.Send(encrypted("e0", "eu.siacs.conversations.axolotl"))
	expect(t, bob, "encrypted message while allowed", bodyIs("marker-e0"))

	setConfig(t, e, func(r *config.Runtime) { r.ChatClient.RefuseOMEMO = true })
	for id, ns := range map[string]string{"e1": "eu.siacs.conversations.axolotl", "e2": "urn:xmpp:omemo:2"} {
		alice.Send(encrypted(id, ns))
		r := expect(t, alice, "refusal of "+id, func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("id") == id })
		if r.Attr("type") != "error" || !strings.Contains(r.String(), "policy-violation") {
			t.Fatalf("%s: %v", id, r)
		}
	}
	// A plain message naming the namespace in its text still goes through,
	// and nothing refused reached bob before it.
	say(t, alice, "bob@example.com", "about eu.siacs.conversations.axolotl")
	m := expect(t, bob, "plain message", func(e *xmlstream.Element) bool { return e.Local == "message" })
	if b := m.Child(xmlstream.NSClient, "body"); b == nil || b.Text() != "about eu.siacs.conversations.axolotl" {
		t.Fatalf("bob got %v", m)
	}
}
