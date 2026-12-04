package c2s_test

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"xmppd/internal/directory"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

const (
	nsBookmarks = "urn:xmpp:bookmarks:1"
	nsUpdate    = "vcard-temp:x:update"
)

func privateBookmarks(t *testing.T, c *xmpptest.Client, id string) *xmlstream.Element {
	t.Helper()
	r, err := c.IQ("get", "", id, `<query xmlns='jabber:iq:private'><storage xmlns='storage:bookmarks'/></query>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("private get: %v %v", r, err)
	}
	return r.Child("jabber:iq:private", "query").Child("storage:bookmarks", "storage")
}

func pepItemIDs(t *testing.T, c *xmpptest.Client, node string) []string {
	t.Helper()
	r, err := c.IQ("get", "", "items-"+node, `<pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='`+node+`'/></pubsub>`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	if p := r.Child("http://jabber.org/protocol/pubsub", "pubsub"); p != nil {
		for _, it := range p.Child("http://jabber.org/protocol/pubsub", "items").Elements() {
			ids = append(ids, it.Attr("id"))
		}
	}
	return ids
}

func TestBookmarksCompat(t *testing.T) {
	e := newEnv(t)
	legacy := e.connect(t, e.opts("alice", "alice-pw", "legacy"))
	modern := e.connect(t, e.opts("alice", "alice-pw", "modern"))
	withCaps(t, modern, nsBookmarks+"+notify")

	r, _ := modern.IQ("get", "alice@example.com", "info", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if !strings.Contains(r.String(), nsBookmarks+"#compat") {
		t.Fatalf("#compat not advertised: %s", r)
	}

	// A modern client's bookmark shows up in private storage.
	opts := field("pubsub#persist_items", "true") + field("pubsub#max_items", "max") + field("pubsub#access_model", "whitelist")
	r = publish(t, modern, "p1", nsBookmarks, `<item id='lounge@conference.example.com'><conference xmlns='`+nsBookmarks+`' name='Lounge' autojoin='true'><nick>Al</nick><extensions><pinned xmlns='urn:example:pin'/></extensions></conference></item>`, opts)
	if r.Attr("type") != "result" {
		t.Fatalf("publish: %s", r)
	}
	s := privateBookmarks(t, legacy, "g1")
	c := s.Child("storage:bookmarks", "conference")
	if c == nil || c.Attr("jid") != "lounge@conference.example.com" || c.Attr("name") != "Lounge" || c.Attr("autojoin") != "true" ||
		c.Child("storage:bookmarks", "nick").Text() != "Al" {
		t.Fatalf("legacy view: %s", s)
	}

	// A legacy client renames it, adds one and a URL: the modern client hears about both.
	r, _ = legacy.IQ("set", "", "s1", `<query xmlns='jabber:iq:private'><storage xmlns='storage:bookmarks'>`+
		`<conference jid='lounge@conference.example.com' name='The Lounge' autojoin='1'><nick>Al</nick></conference>`+
		`<conference jid='ops@conference.example.com' name='Ops'><password>pw</password></conference>`+
		`<url name='Docs' url='https://example.com/'/></storage></query>`)
	if r.Attr("type") != "result" {
		t.Fatalf("legacy set: %s", r)
	}
	for _, want := range []string{"lounge@conference.example.com", "ops@conference.example.com"} {
		ev, err := modern.Expect(func(e *xmlstream.Element) bool {
			return pepEventFor("alice@example.com", nsBookmarks)(e) && strings.Contains(e.String(), "id='"+want+"'") &&
				!strings.Contains(e.String(), "name='Lounge'") // not the first publish
		})
		if err != nil {
			t.Fatalf("event for %s: %v", want, err)
		}
		if want == "lounge@conference.example.com" && (!strings.Contains(ev.String(), "The Lounge") || !strings.Contains(ev.String(), "urn:example:pin")) {
			t.Fatalf("rename lost the extensions: %s", ev)
		}
	}
	if ids := pepItemIDs(t, modern, nsBookmarks); len(ids) != 2 {
		t.Fatalf("pep items: %v", ids)
	}

	// The legacy client removes the conferences: retractions, and the URL stays.
	legacy.IQ("set", "", "s2", `<query xmlns='jabber:iq:private'><storage xmlns='storage:bookmarks'><url name='Docs' url='https://example.com/'/></storage></query>`)
	if _, err := modern.Expect(func(e *xmlstream.Element) bool {
		return pepEventFor("alice@example.com", nsBookmarks)(e) && strings.Contains(e.String(), "<retract")
	}); err != nil {
		t.Fatalf("retract event: %v", err)
	}
	if ids := pepItemIDs(t, modern, nsBookmarks); len(ids) != 0 {
		t.Fatalf("pep items after removal: %v", ids)
	}
	s = privateBookmarks(t, legacy, "g2")
	if s.Child("storage:bookmarks", "conference") != nil || s.Child("storage:bookmarks", "url") == nil {
		t.Fatalf("legacy view after removal: %s", s)
	}
}

func photoHash(t *testing.T, e *xmlstream.Element) (string, bool) {
	t.Helper()
	x := e.Child(nsUpdate, "x")
	if x == nil || x.Child(nsUpdate, "photo") == nil {
		return "", false
	}
	return x.Child(nsUpdate, "photo").Text(), true
}

// presenceWithHash waits for c's presence carrying an XEP-0153 photo element.
func presenceWithHash(t *testing.T, c *xmpptest.Client, from string) *xmlstream.Element {
	t.Helper()
	p, err := c.Expect(func(e *xmlstream.Element) bool {
		return e.Local == "presence" && e.Attr("from") == from && e.Child(nsUpdate, "x") != nil
	})
	if err != nil {
		t.Fatalf("no presence with a photo hash from %s: %v", from, err)
	}
	return p
}

func TestAvatarConversion(t *testing.T) {
	e := newEnv(t)
	// PHOTO is mapped (the default), but alice has no directory photo, so
	// her own avatar is allowed.
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"},
	}, nil, 500))
	e.srv.Directory = dir
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	a2 := e.connect(t, e.opts("alice", "alice-pw", "a2"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))
	online(t, alice)
	withCaps(t, a2, "urn:xmpp:avatar:metadata+notify")

	r, _ := alice.IQ("get", "alice@example.com", "info", `<query xmlns='http://jabber.org/protocol/disco#info'/>`)
	if !strings.Contains(r.String(), "urn:xmpp:pep-vcard-conversion:0") {
		t.Fatalf("conversion not advertised: %s", r)
	}

	// PEP → vCard and presence.
	png := append([]byte("\x89PNG\r\n\x1a\n"), []byte("a tiny png")...)
	sum := sha1.Sum(png)
	id := hex.EncodeToString(sum[:])
	b64 := base64.StdEncoding.EncodeToString(png)
	publish(t, alice, "d", "urn:xmpp:avatar:data", `<item id='`+id+`'><data xmlns='urn:xmpp:avatar:data'>`+b64+`</data></item>`, "")
	publish(t, alice, "m", "urn:xmpp:avatar:metadata", `<item id='`+id+`'><metadata xmlns='urn:xmpp:avatar:metadata'><info bytes='18' id='`+id+`' type='image/png'/></metadata></item>`, "")
	p := presenceWithHash(t, a2, alice.JID)
	if h, _ := photoHash(t, p); h != id {
		t.Fatalf("presence after publish: %s", p)
	}
	r, _ = bob.IQ("get", "alice@example.com", "v1", `<vCard xmlns='vcard-temp'/>`)
	if !strings.Contains(r.String(), "<BINVAL>"+b64+"</BINVAL>") || !strings.Contains(r.String(), "image/png") {
		t.Fatalf("vCard lacks the PEP avatar: %s", r)
	}

	// vCard → PEP: a legacy client sets a new photo.
	gif := []byte("GIF89a and some more bytes")
	sum = sha1.Sum(gif)
	gid := hex.EncodeToString(sum[:])
	r, _ = alice.IQ("set", "", "v2", `<vCard xmlns='vcard-temp'><NICKNAME>ally</NICKNAME><PHOTO><TYPE>image/gif</TYPE><BINVAL>`+
		base64.StdEncoding.EncodeToString(gif)+`</BINVAL></PHOTO></vCard>`)
	if r.Attr("type") != "result" {
		t.Fatalf("vCard set: %s", r)
	}
	ev, err := a2.Expect(pepEventFor("alice@example.com", "urn:xmpp:avatar:metadata"))
	if err != nil || !strings.Contains(ev.String(), "id='"+gid+"'") || !strings.Contains(ev.String(), "image/gif") {
		t.Fatalf("metadata event: %v %v", ev, err)
	}
	if p = presenceWithHash(t, a2, alice.JID); func() string { h, _ := photoHash(t, p); return h }() != gid {
		t.Fatalf("presence after vCard set: %s", p)
	}
	if ids := pepItemIDs(t, bob, "urn:xmpp:avatar:data"); len(ids) != 0 {
		t.Fatalf("bob is not subscribed but read the data: %v", ids)
	}
	r, _ = alice.IQ("get", "", "v3", `<vCard xmlns='vcard-temp'/>`)
	if !strings.Contains(r.String(), "<NICKNAME>ally</NICKNAME>") || strings.Count(r.String(), "<PHOTO>") != 1 || !strings.Contains(r.String(), "image/gif") {
		t.Fatalf("vCard after set: %s", r)
	}
	// A vCard set without PHOTO leaves the avatar alone.
	alice.IQ("set", "", "v4", `<vCard xmlns='vcard-temp'><NICKNAME>al</NICKNAME></vCard>`)
	if r, _ = alice.IQ("get", "", "v5", `<vCard xmlns='vcard-temp'/>`); !strings.Contains(r.String(), "image/gif") {
		t.Fatalf("photo lost: %s", r)
	}
	// A client's stale hash is corrected.
	alice.Send(`<presence><x xmlns='vcard-temp:x:update'><photo>0000</photo></x></presence>`)
	if p = presenceWithHash(t, a2, alice.JID); func() string { h, _ := photoHash(t, p); return h }() != gid {
		t.Fatalf("stale hash kept: %s", p)
	}
	// An empty PHOTO removes the avatar: the hash becomes empty.
	alice.IQ("set", "", "v6", `<vCard xmlns='vcard-temp'><PHOTO/></vCard>`)
	p = presenceWithHash(t, a2, alice.JID)
	if h, ok := photoHash(t, p); !ok || h != "" {
		t.Fatalf("presence after removal: %s", p)
	}
	// Not an image.
	r, _ = alice.IQ("set", "", "v7", `<vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>`+
		base64.StdEncoding.EncodeToString([]byte("plain text"))+`</BINVAL></PHOTO></vCard>`)
	if !hasChild(r, "not-acceptable") {
		t.Fatalf("non-image accepted: %s", r)
	}
}
