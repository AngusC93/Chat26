package c2s_test

import (
	"strings"
	"testing"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

const (
	nsMUC      = "http://jabber.org/protocol/muc"
	nsMUCUser  = nsMUC + "#user"
	nsMUCAdmin = nsMUC + "#admin"
	nsMUCOwner = nsMUC + "#owner"
	room       = "lounge@conference.example.com"
)

// statusCodes returns the MUC status codes on a presence or message.
func statusCodes(e *xmlstream.Element) map[string]bool {
	out := map[string]bool{}
	if x := e.Child(nsMUCUser, "x"); x != nil {
		for _, s := range x.Elements() {
			if s.Local == "status" {
				out[s.Attr("code")] = true
			}
		}
	}
	return out
}

func mucItem(e *xmlstream.Element) *xmlstream.Element {
	if x := e.Child(nsMUCUser, "x"); x != nil {
		return x.Child(nsMUCUser, "item")
	}
	return nil
}

func occupantID(e *xmlstream.Element) string {
	if o := e.Child("urn:xmpp:occupant-id:0", "occupant-id"); o != nil {
		return o.Attr("id")
	}
	return ""
}

func isSubject(e *xmlstream.Element) bool {
	return e.Local == "message" && e.Child("jabber:client", "subject") != nil && e.Child("jabber:client", "body") == nil
}

// joinRoom enters room as nick and waits for the subject, which ends the
// join. It returns the self-presence.
func joinRoom(t *testing.T, c *xmpptest.Client, nick, extra string) *xmlstream.Element {
	t.Helper()
	if err := c.Send(`<presence to='` + room + `/` + nick + `'><x xmlns='` + nsMUC + `'>` + extra + `</x></presence>`); err != nil {
		t.Fatal(err)
	}
	self, err := c.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "presence" && e.Attr("from") == room+"/"+nick && statusCodes(e)["110"] || e.Attr("type") == "error"
	})
	if err != nil || self.Attr("type") == "error" {
		t.Fatalf("%s join as %s: %v %v", c.JID, nick, self, err)
	}
	if _, err := c.Expect(isSubject); err != nil {
		t.Fatalf("%s: no subject: %v", c.JID, err)
	}
	return self
}

func joinError(t *testing.T, c *xmpptest.Client, nick, extra string) *xmlstream.Element {
	t.Helper()
	c.Send(`<presence to='` + room + `/` + nick + `'><x xmlns='` + nsMUC + `'>` + extra + `</x></presence>`)
	e, err := c.Expect(func(e *xmlstream.Element) bool { return e.Local == "presence" && e.Attr("from") == room+"/"+nick })
	if err != nil || e.Attr("type") != "error" {
		t.Fatalf("join as %s should fail: %v %v", nick, e, err)
	}
	return e
}

func groupchatFrom(from, id string) func(*xmlstream.Element) bool {
	return func(e *xmlstream.Element) bool {
		return e.Local == "message" && e.Attr("type") == "groupchat" && e.Attr("from") == from && e.Attr("id") == id
	}
}

func TestMUCJoinChatAndLeave(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))

	// The service is listed and answers disco.
	r, err := alice.IQ("get", "example.com", "items", `<query xmlns='http://jabber.org/protocol/disco#items'/>`)
	if err != nil || !strings.Contains(r.String(), "conference.example.com") {
		t.Fatalf("server items: %v %v", r, err)
	}
	r, err = alice.IQ("get", "conference.example.com", "info", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if err != nil || !strings.Contains(r.String(), nsMUC) {
		t.Fatalf("service info: %v %v", r, err)
	}

	self := joinRoom(t, alice, "Alice", "")
	if c := statusCodes(self); !c["201"] || mucItem(self).Attr("affiliation") != "owner" || mucItem(self).Attr("role") != "moderator" {
		t.Fatalf("creator presence: %s", self)
	}
	aliceID := occupantID(self)
	if aliceID == "" {
		t.Fatal("no occupant-id")
	}

	// Bob hears Alice first, then himself; alice hears bob.
	bob.Send(`<presence to='` + room + `/Bob'><x xmlns='` + nsMUC + `'/></presence>`)
	p, err := bob.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "presence" && strings.HasPrefix(e.Attr("from"), room+"/")
	})
	if err != nil || p.Attr("from") != room+"/Alice" || occupantID(p) != aliceID {
		t.Fatalf("bob's first presence: %v %v", p, err)
	}
	if mucItem(p).Attr("jid") != "" {
		t.Fatalf("real jid leaked in a semi-anonymous room: %s", p)
	}
	if p, err = bob.Expect(presenceFrom(room + "/Bob")); err != nil || !statusCodes(p)["110"] || statusCodes(p)["201"] {
		t.Fatalf("bob self: %v %v", p, err)
	}
	if _, err := bob.Expect(isSubject); err != nil {
		t.Fatal(err)
	}
	if p, err = alice.Expect(presenceFrom(room + "/Bob")); err != nil || mucItem(p).Attr("jid") != "bob@example.com" {
		t.Fatalf("moderator should see bob's real jid: %v %v", p, err)
	}

	// A nickname taken by someone else is refused.
	if p := joinError(t, bob, "Alice", ""); !hasChild(p, "conflict") {
		t.Fatalf("nick conflict: %s", p)
	}

	// Groupchat reaches everyone, re-stamped, with the room's occupant-id.
	alice.Send(`<message to='` + room + `' type='groupchat' id='g1'><body>hello</body><occupant-id xmlns='urn:xmpp:occupant-id:0' id='forged'/></message>`)
	for _, c := range []*xmpptest.Client{alice, bob} {
		m, err := c.Expect(groupchatFrom(room+"/Alice", "g1"))
		if err != nil || occupantID(m) != aliceID {
			t.Fatalf("%s groupchat: %v %v", c.JID, m, err)
		}
	}

	// Sending without being in the room is refused.
	a2 := e.connect(t, e.opts("alice", "alice-pw", "a2"))
	a2.Send(`<message to='` + room + `' type='groupchat' id='g2'><body>x</body></message>`)
	if m, err := a2.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "g2" }); err != nil || !hasChild(m, "not-acceptable") {
		t.Fatalf("outsider groupchat: %v %v", m, err)
	}
	// XEP-0410: the unjoined session's self-ping says so.
	if r, err := a2.IQ("get", room+"/Alice", "sp", `<ping xmlns='urn:xmpp:ping'/>`); err != nil || !hasChild(r, "not-acceptable") {
		t.Fatalf("unjoined self-ping: %v %v", r, err)
	}
	if r, err := bob.IQ("get", room+"/Bob", "sp2", `<ping xmlns='urn:xmpp:ping'/>`); err != nil || r.Attr("type") != "result" {
		t.Fatalf("self-ping: %v %v", r, err)
	}

	// A second session joins with the same nick: history, then subject.
	a2.Send(`<presence to='` + room + `/Alice'><x xmlns='` + nsMUC + `'/></presence>`)
	h, err := a2.Expect(groupchatFrom(room+"/Alice", "g1"))
	if err != nil || h.Child("urn:xmpp:delay", "delay") == nil {
		t.Fatalf("history: %v %v", h, err)
	}
	if _, err := a2.Expect(isSubject); err != nil {
		t.Fatal(err)
	}

	// Private message, delivered to every session of the occupant.
	bob.Send(`<message to='` + room + `/Alice' type='chat' id='pm'><body>psst</body></message>`)
	for _, c := range []*xmpptest.Client{alice, a2} {
		m, err := c.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "pm" })
		if err != nil || m.Attr("from") != room+"/Bob" || m.Child(nsMUCUser, "x") == nil {
			t.Fatalf("%s pm: %v %v", c.JID, m, err)
		}
	}

	// Subject change, by a participant: refused by default.
	bob.Send(`<message to='` + room + `' type='groupchat' id='s1'><subject>new</subject></message>`)
	if m, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "s1" }); err != nil || !hasChild(m, "forbidden") {
		t.Fatalf("subject by participant: %v %v", m, err)
	}

	// Nick change: unavailable with 303, then the new presence.
	bob.Send(`<presence to='` + room + `/Robert'/>`)
	p, err = alice.Expect(presenceFrom(room + "/Bob"))
	if err != nil || p.Attr("type") != "unavailable" || !statusCodes(p)["303"] || mucItem(p).Attr("nick") != "Robert" {
		t.Fatalf("nick change: %v %v", p, err)
	}
	if _, err := alice.Expect(presenceFrom(room + "/Robert")); err != nil {
		t.Fatal(err)
	}

	// Disconnecting leaves the room.
	bob.Close()
	if p, err = alice.Expect(presenceFrom(room + "/Robert")); err != nil || p.Attr("type") != "unavailable" {
		t.Fatalf("disconnect: %v %v", p, err)
	}

	// The room is public by default.
	r, err = alice.IQ("get", "conference.example.com", "rooms", `<query xmlns='http://jabber.org/protocol/disco#items'/>`)
	if err != nil || !strings.Contains(r.String(), room) {
		t.Fatalf("room list: %v %v", r, err)
	}
}

func TestMUCModeration(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	joinRoom(t, alice, "Alice", "")
	joinRoom(t, bob, "Bob", "")

	// Only owners configure.
	if r, err := bob.IQ("get", room, "cfg", `<query xmlns='`+nsMUCOwner+`'/>`); err != nil || !hasChild(r, "forbidden") {
		t.Fatalf("participant config: %v %v", r, err)
	}
	r, err := alice.IQ("get", room, "cfg", `<query xmlns='`+nsMUCOwner+`'/>`)
	if err != nil || !strings.Contains(r.String(), "muc#roomconfig_roomsecret") {
		t.Fatalf("config form: %v %v", r, err)
	}

	// Kick: bob gets 307, alice sees him go.
	alice.Send(`<iq type='set' to='` + room + `' id='kick'><query xmlns='` + nsMUCAdmin + `'><item nick='Bob' role='none'><reason>calm down</reason></item></query></iq>`)
	p, err := bob.Expect(presenceFrom(room + "/Bob"))
	if err != nil || p.Attr("type") != "unavailable" || !statusCodes(p)["307"] || !statusCodes(p)["110"] {
		t.Fatalf("kicked: %v %v", p, err)
	}
	// Alice sees him go, then gets the result.
	if p, err = alice.Expect(presenceFrom(room + "/Bob")); err != nil || !statusCodes(p)["307"] {
		t.Fatalf("kick seen: %v %v", p, err)
	}
	if r, err = alice.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "kick" }); err != nil || r.Attr("type") != "result" {
		t.Fatalf("kick: %v %v", r, err)
	}

	// A participant cannot kick the owner.
	joinRoom(t, bob, "Bob", "")
	if r, err = bob.IQ("set", room, "k2", `<query xmlns='`+nsMUCAdmin+`'><item nick='Alice' role='none'/></query>`); err != nil || r.Attr("type") != "error" {
		t.Fatalf("participant kick: %v %v", r, err)
	}

	// Ban: 301, and he cannot come back.
	r, err = alice.IQ("set", room, "ban", `<query xmlns='`+nsMUCAdmin+`'><item jid='bob@example.com' affiliation='outcast'/></query>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("ban: %v %v", r, err)
	}
	if p, err = bob.Expect(presenceFrom(room + "/Bob")); err != nil || !statusCodes(p)["301"] {
		t.Fatalf("banned: %v %v", p, err)
	}
	if p := joinError(t, bob, "Bob", ""); !hasChild(p, "forbidden") {
		t.Fatalf("banned rejoin: %s", p)
	}
	r, err = alice.IQ("get", room, "bans", `<query xmlns='`+nsMUCAdmin+`'><item affiliation='outcast'/></query>`)
	if err != nil || !strings.Contains(r.String(), "bob@example.com") {
		t.Fatalf("ban list: %v %v", r, err)
	}
	// The last owner cannot step down.
	if r, err = alice.IQ("set", room, "own", `<query xmlns='`+nsMUCAdmin+`'><item jid='alice@example.com' affiliation='none'/></query>`); err != nil || r.Attr("type") != "error" {
		t.Fatalf("last owner removed: %v %v", r, err)
	}

	// Unban, then set a password: bob needs it.
	alice.IQ("set", room, "unban", `<query xmlns='`+nsMUCAdmin+`'><item jid='bob@example.com' affiliation='none'/></query>`)
	r, err = alice.IQ("set", room, "pw", `<query xmlns='`+nsMUCOwner+`'><x xmlns='jabber:x:data' type='submit'>`+
		field("FORM_TYPE", nsMUC+"#roomconfig")+field("muc#roomconfig_passwordprotectedroom", "1")+field("muc#roomconfig_roomsecret", "s3cret")+`</x></query>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("set password: %v %v", r, err)
	}
	if p := joinError(t, bob, "Bob", ""); !hasChild(p, "not-authorized") {
		t.Fatalf("no password: %s", p)
	}
	joinRoom(t, bob, "Bob", `<password>s3cret</password>`)

	// Members-only: bob, not a member, is removed with 322.
	r, err = alice.IQ("set", room, "mo", `<query xmlns='`+nsMUCOwner+`'><x xmlns='jabber:x:data' type='submit'>`+
		field("FORM_TYPE", nsMUC+"#roomconfig")+field("muc#roomconfig_membersonly", "1")+`</x></query>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("members-only: %v %v", r, err)
	}
	if p, err = bob.Expect(presenceFrom(room + "/Bob")); err != nil || !statusCodes(p)["322"] {
		t.Fatalf("removed as non-member: %v %v", p, err)
	}
	if p := joinError(t, bob, "Bob", `<password>s3cret</password>`); !hasChild(p, "registration-required") {
		t.Fatalf("non-member join: %s", p)
	}

	// Mediated invitation reaches bob from the room.
	online(t, bob)
	alice.Send(`<message to='` + room + `' id='inv'><x xmlns='` + nsMUCUser + `'><invite to='bob@example.com'><reason>join us</reason></invite></x></message>`)
	m, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "message" && e.Attr("from") == room })
	if err != nil || !strings.Contains(m.String(), "alice@example.com") || !strings.Contains(m.String(), "s3cret") {
		t.Fatalf("invite: %v %v", m, err)
	}

	// Destroy: the occupant learns, the room is gone.
	alice.Send(`<iq type='set' to='` + room + `' id='d'><query xmlns='` + nsMUCOwner + `'><destroy><reason>done</reason></destroy></query></iq>`)
	if p, err = alice.Expect(presenceFrom(room + "/Alice")); err != nil || p.Child(nsMUCUser, "x").Child(nsMUCUser, "destroy") == nil {
		t.Fatalf("destroy presence: %v %v", p, err)
	}
	if r, err = alice.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "d" }); err != nil || r.Attr("type") != "result" {
		t.Fatalf("destroy: %v %v", r, err)
	}
	if e.srv.MUC.Room(room) != nil {
		t.Fatal("room still exists")
	}
}

func TestMUCTransferBlocked(t *testing.T) {
	e := newEnv(t)
	setTransfer(t, e, false, 2)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	joinRoom(t, alice, "Alice", "")
	joinRoom(t, bob, "Bob", "")
	// With file transfer off, an IBB open through the room is refused.
	r, err := alice.IQ("set", room+"/Bob", "ibb", `<open xmlns='http://jabber.org/protocol/ibb' block-size='4096' sid='s1'/>`)
	if err != nil || r.Attr("type") != "error" {
		t.Fatalf("ibb through room: %v %v", r, err)
	}
	// Other iqs are relayed to the occupant and the answer comes back.
	alice.Send(`<iq type='get' to='` + room + `/Bob' id='ver'><query xmlns='jabber:iq:version'/></iq>`)
	q, err := bob.Expect(func(e *xmlstream.Element) bool { return e.Local == "iq" && e.Attr("from") == room+"/Alice" })
	if err != nil {
		t.Fatal(err)
	}
	bob.Send(`<iq type='result' to='` + room + `/Alice' id='` + q.Attr("id") + `'><query xmlns='jabber:iq:version'><name>t</name></query></iq>`)
	if a, err := alice.Expect(func(e *xmlstream.Element) bool { return e.Attr("id") == "ver" }); err != nil || a.Attr("type") != "result" || a.Attr("from") != room+"/Bob" {
		t.Fatalf("relayed iq: %v %v", a, err)
	}
}

func TestMUCAdminActions(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	joinRoom(t, alice, "Alice", "")
	joinRoom(t, bob, "Bob", "")
	in, ok := e.srv.MUC.RoomInfo(room)
	if !ok || len(in.Occupants) != 2 || in.Occupants[0].Nick != "Alice" || in.Owners[0] != "alice@example.com" || in.HasPassword {
		t.Fatalf("info: %+v", in)
	}
	if hosts := e.srv.MUC.Hosts(); len(hosts) != 1 || hosts[0] != "conference.example.com" {
		t.Fatalf("hosts: %v", hosts)
	}
	if !e.srv.MUC.KickOccupant(room, "Bob", "by an administrator") || e.srv.MUC.KickOccupant(room, "Bob", "") {
		t.Fatal("kick")
	}
	if p, err := bob.Expect(presenceFrom(room + "/Bob")); err != nil || !statusCodes(p)["307"] || !strings.Contains(p.String(), "by an administrator") {
		t.Fatalf("kicked: %v %v", p, err)
	}
	if !e.srv.MUC.DestroyRoom(room, "closing") {
		t.Fatal("destroy")
	}
	if p, err := alice.Expect(presenceFrom(room + "/Alice")); err != nil || !strings.Contains(p.String(), "closing") {
		t.Fatalf("destroyed: %v %v", p, err)
	}
	if len(e.srv.MUC.RoomInfos()) != 0 {
		t.Fatal("room still listed")
	}
}

// Presence relayed by a room is not someone online towards the account: the
// account's PEP items must not be sent to room occupants. Doing so re-entered
// the room while it was delivering, and deadlocked it (found with OMEMO's
// open device list node).
func TestMUCPresenceGetsNoPEPItems(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	const node = "eu.siacs.conversations.axolotl.devicelist"
	withCaps(t, alice, node+"+notify")
	withCaps(t, bob, node+"+notify")
	publish(t, alice, "p1", node, `<item id='current'><list xmlns='eu.siacs.conversations.axolotl'><device id='1'/></list></item>`,
		field("pubsub#access_model", "open"))
	publish(t, bob, "p2", node, `<item id='current'><list xmlns='eu.siacs.conversations.axolotl'><device id='2'/></list></item>`,
		field("pubsub#access_model", "open"))

	joinRoom(t, alice, "Alice", "")
	bob.Send(`<presence to='` + room + `/Bob'><x xmlns='` + nsMUC + `'/>` + bob.Caps() + `</presence>`)
	if _, err := bob.Expect(isSubject); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Expect(presenceFrom(room + "/Bob")); err != nil {
		t.Fatal(err)
	}
	// A presence change in the room goes out with caps again.
	alice.Send(`<presence to='` + room + `/Alice'><show>away</show>` + alice.Caps() + `</presence>`)
	if _, err := bob.Expect(presenceFrom(room + "/Alice")); err != nil {
		t.Fatal(err)
	}
	// The room still works, and nobody got PEP events through it.
	alice.Send(`<message to='` + room + `' type='groupchat' id='after'><body>still here</body></message>`)
	for _, c := range []*xmpptest.Client{alice, bob} {
		var leaked *xmlstream.Element
		_, err := c.Expect(func(m *xmlstream.Element) bool {
			if strings.HasPrefix(m.Attr("from"), room) && strings.Contains(m.String(), "pubsub#event") {
				leaked = m
			}
			return groupchatFrom(room+"/Alice", "after")(m)
		})
		if err != nil {
			t.Fatalf("%s: room stuck: %v", c.JID, err)
		}
		if leaked != nil {
			t.Fatalf("%s got a PEP event through the room: %s", c.JID, leaked)
		}
	}
}
