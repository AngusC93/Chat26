package c2s_test

import (
	"fmt"
	"strings"
	"testing"

	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

const (
	nsMAM = "urn:xmpp:mam:2"
	nsSID = "urn:xmpp:sid:0"
	nsRSM = "http://jabber.org/protocol/rsm"
)

type mamResult struct {
	id, body, from string
}

// queryMAM runs a query against to ("" for one's own archive) and returns
// the results and the <fin/>.
func queryMAM(t *testing.T, c *xmpptest.Client, to, form, rsm string) ([]mamResult, *xmlstream.Element) {
	t.Helper()
	qid := fmt.Sprintf("q%d", len(form)+len(rsm))
	toAttr := ""
	if to != "" {
		toAttr = " to='" + to + "'"
	}
	x := ""
	if form != "" {
		x = "<x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>" + nsMAM + "</value></field>" + form + "</x>"
	}
	if rsm != "" {
		rsm = "<set xmlns='" + nsRSM + "'>" + rsm + "</set>"
	}
	c.Send("<iq type='set' id='mq'" + toAttr + "><query xmlns='" + nsMAM + "' queryid='" + qid + "'>" + x + rsm + "</query></iq>")
	var out []mamResult
	for {
		e, err := c.Next()
		if err != nil {
			t.Fatal(err)
		}
		if e.Local == "iq" && e.Attr("id") == "mq" {
			if e.Attr("type") != "result" {
				return out, e
			}
			return out, e.Child(nsMAM, "fin")
		}
		r := e.Child(nsMAM, "result")
		if e.Local != "message" || r == nil {
			continue
		}
		if r.Attr("queryid") != qid {
			t.Fatalf("queryid %q", r.Attr("queryid"))
		}
		f := r.Child("urn:xmpp:forward:0", "forwarded")
		m := f.Child(xmlstream.NSClient, "message")
		if f.Child("urn:xmpp:delay", "delay") == nil || m == nil {
			t.Fatalf("bad result: %s", e)
		}
		out = append(out, mamResult{r.Attr("id"), m.Child(xmlstream.NSClient, "body").Text(), m.Attr("from")})
	}
}

func bodies(rs []mamResult) string {
	var b []string
	for _, r := range rs {
		b = append(b, r.body)
	}
	return strings.Join(b, ",")
}

func stanzaID(e *xmlstream.Element, by string) string {
	for _, c := range e.Elements() {
		if c.Space == nsSID && c.Local == "stanza-id" && c.Attr("by") == by {
			return c.Attr("id")
		}
	}
	return ""
}

func TestUserArchive(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	online(t, alice)
	online(t, bob)

	info, _ := alice.IQ("get", "alice@example.com", "d", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	for _, f := range []string{nsMAM, nsMAM + "#extended", nsSID} {
		if !strings.Contains(info.String(), "'"+f+"'") {
			t.Fatalf("%s not advertised", f)
		}
	}
	p, _ := alice.IQ("get", "", "p1", "<prefs xmlns='"+nsMAM+"'/>")
	if d := p.Child(nsMAM, "prefs").Attr("default"); d != "roster" {
		t.Fatalf("default prefs %q", d)
	}
	if r, _ := alice.IQ("set", "", "p2", "<prefs xmlns='"+nsMAM+"' default='always'><always/><never><jid>spam@example.org</jid></never></prefs>"); r.Attr("type") != "result" {
		t.Fatalf("set prefs: %s", r)
	}

	// A forged stanza-id is replaced; hints and chat states are respected.
	bob.Send("<message type='chat' to='alice@example.com'><body>one</body><stanza-id xmlns='" + nsSID + "' by='alice@example.com' id='forged'/></message>")
	m := expect(t, alice, "one", bodyIs("one"))
	id1 := stanzaID(m, "alice@example.com")
	if id1 == "" || id1 == "forged" || strings.Count(m.String(), "stanza-id") != 1 {
		t.Fatalf("stanza-id: %s", m)
	}
	bob.Send("<message type='chat' to='alice@example.com'><body>secret</body><no-store xmlns='urn:xmpp:hints'/></message>")
	if m := expect(t, alice, "secret", bodyIs("secret")); stanzaID(m, "alice@example.com") != "" {
		t.Fatal("no-store message was archived")
	}
	bob.Send("<message type='chat' to='alice@example.com'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>")
	bob.Send("<message type='chat' to='alice@example.com'><body>two</body></message>")
	expect(t, alice, "two", bodyIs("two"))
	alice.Send("<message type='chat' to='bob@example.com'><body>three</body></message>")
	if m := expect(t, bob, "three", bodyIs("three")); stanzaID(m, "bob@example.com") != "" {
		t.Fatal("bob's roster policy archived a stranger's message")
	}

	all, fin := queryMAM(t, alice, "", "", "")
	if bodies(all) != "one,two,three" || fin.Attr("complete") != "true" || all[0].id != id1 {
		t.Fatalf("all: %+v %s", all, fin)
	}
	if rs, _ := queryMAM(t, bob, "", "", ""); len(rs) != 0 {
		t.Fatalf("bob's archive: %+v", rs)
	}

	// Paging forwards and backwards.
	page, fin := queryMAM(t, alice, "", "", "<max>2</max>")
	if bodies(page) != "one,two" || fin.Attr("complete") == "true" {
		t.Fatalf("page 1: %+v %s", page, fin)
	}
	last := fin.Child(nsRSM, "set").Child(nsRSM, "last").Text()
	if page, fin = queryMAM(t, alice, "", "", "<max>2</max><after>"+last+"</after>"); bodies(page) != "three" || fin.Attr("complete") != "true" {
		t.Fatalf("page 2: %+v %s", page, fin)
	}
	if page, _ = queryMAM(t, alice, "", "", "<max>1</max><before/>"); bodies(page) != "three" {
		t.Fatalf("last page: %+v", page)
	}
	if page, _ = queryMAM(t, alice, "", "<field var='with'><value>bob@example.com</value></field>", ""); len(page) != 3 {
		t.Fatalf("with bob: %+v", page)
	}
	if page, _ = queryMAM(t, alice, "", "<field var='ids'><value>"+id1+"</value></field>", ""); bodies(page) != "one" {
		t.Fatalf("ids: %+v", page)
	}
	if _, fin = queryMAM(t, alice, "", "", "<after>nope</after>"); fin.Attr("type") != "error" || !strings.Contains(fin.String(), "item-not-found") {
		t.Fatalf("unknown id: %s", fin)
	}
	meta, _ := alice.IQ("get", "", "meta", "<metadata xmlns='"+nsMAM+"'/>")
	if s := meta.Child(nsMAM, "metadata").Child(nsMAM, "start"); s == nil || s.Attr("id") != id1 {
		t.Fatalf("metadata: %s", meta)
	}

	// Archives are private.
	if _, fin := queryMAM(t, bob, "alice@example.com", "", ""); fin.Attr("type") != "error" {
		t.Fatalf("bob read alice's archive: %s", fin)
	}
}

func TestRoomArchive(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	joinRoom(t, alice, "Alice", "")
	joinRoom(t, bob, "Bob", "")
	info, _ := bob.IQ("get", room, "d", "<query xmlns='http://jabber.org/protocol/disco#info'/>")
	if !strings.Contains(info.String(), "'"+nsMAM+"'") {
		t.Fatalf("room archive not advertised: %s", info)
	}
	bob.Send("<message type='groupchat' to='" + room + "'><body>hello room</body><stanza-id xmlns='" + nsSID + "' by='" + room + "' id='forged'/></message>")
	m := expect(t, alice, "groupchat", bodyIs("hello room"))
	id := stanzaID(m, room)
	if id == "" || id == "forged" {
		t.Fatalf("room stanza-id: %s", m)
	}
	// The groupchat copy is not archived again in alice's own archive.
	if rs, _ := queryMAM(t, alice, "", "", ""); len(rs) != 0 {
		t.Fatalf("groupchat in user archive: %+v", rs)
	}
	rs, fin := queryMAM(t, alice, room, "", "")
	if len(rs) != 1 || rs[0].id != id || rs[0].from != room+"/Bob" || fin.Attr("complete") != "true" {
		t.Fatalf("room archive: %+v %s", rs, fin)
	}
	if rs, _ := queryMAM(t, alice, room, "<field var='with'><value>"+room+"/Alice</value></field>", ""); len(rs) != 0 {
		t.Fatalf("with filter: %+v", rs)
	}
}

// With the default "roster" policy, a message is archived only for a contact,
// and adding someone takes effect at once, not after the cached contact
// list expires.
func TestArchiveFollowsRoster(t *testing.T) {
	e := newEnv(t)
	alice := e.connect(t, e.opts("alice", "alice-pw", "phone"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "pc"))
	online(t, alice)
	online(t, bob)

	alice.Send("<message type='chat' to='bob@example.com'><body>before</body></message>")
	if m := expect(t, bob, "before", bodyIs("before")); stanzaID(m, "bob@example.com") != "" {
		t.Fatal("archived for bob, who has no contact alice")
	}
	if r, _ := bob.IQ("set", "", "r1", "<query xmlns='jabber:iq:roster'><item jid='alice@example.com'/></query>"); r.Attr("type") != "result" {
		t.Fatalf("roster set: %s", r)
	}
	alice.Send("<message type='chat' to='bob@example.com'><body>after</body></message>")
	if m := expect(t, bob, "after", bodyIs("after")); stanzaID(m, "bob@example.com") == "" {
		t.Fatal("not archived for bob after adding alice")
	}
}
