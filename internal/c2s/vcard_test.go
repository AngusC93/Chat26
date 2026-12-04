package c2s_test

import (
	"strings"
	"testing"

	"xmppd/internal/directory"
)

func TestVCard(t *testing.T) {
	e := newEnv(t)
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice", Name: "Alice", Attrs: map[string][][]byte{
			"cn": {[]byte("Alice Liddell")}, "mail": {[]byte("alice@example.com")}}},
		"bob": {Local: "bob", DN: "uid=bob", Name: "Bob"},
	}, nil, 500))
	e.srv.Directory = dir
	alice := e.connect(t, e.opts("alice", "alice-pw", "a"))
	bob := e.connect(t, e.opts("bob", "bob-pw", "b"))

	// FN is mapped (default config): the user's value is ignored.
	r, err := alice.IQ("set", "", "s1", `<vCard xmlns='vcard-temp'><FN>Not Me</FN><NICKNAME>ally</NICKNAME></vCard>`)
	if err != nil || r.Attr("type") != "result" {
		t.Fatalf("set: %v %v", r, err)
	}
	for _, c := range []struct {
		to   string
		want []string
	}{{"", []string{"<FN>Alice Liddell</FN>", "<NICKNAME>ally</NICKNAME>", "<USERID>alice@example.com</USERID>"}}} {
		r, err = alice.IQ("get", c.to, "g1", `<vCard xmlns='vcard-temp'/>`)
		if err != nil || r.Attr("type") != "result" {
			t.Fatalf("get: %v %v", r, err)
		}
		for _, w := range c.want {
			if !strings.Contains(r.String(), w) {
				t.Errorf("own vCard lacks %s: %s", w, r)
			}
		}
		if strings.Contains(r.String(), "Not Me") {
			t.Errorf("mapped field overridden: %s", r)
		}
	}
	// Others can read it but not write it.
	r, err = bob.IQ("get", "alice@example.com", "g2", `<vCard xmlns='vcard-temp'/>`)
	if err != nil || !strings.Contains(r.String(), "<NICKNAME>ally</NICKNAME>") || r.Attr("from") != "alice@example.com" {
		t.Fatalf("bob reads: %v %v", r, err)
	}
	r, err = bob.IQ("set", "alice@example.com", "s2", `<vCard xmlns='vcard-temp'><NICKNAME>pwned</NICKNAME></vCard>`)
	if err != nil || r.Attr("type") != "error" || !hasChild(r, "forbidden") {
		t.Fatalf("bob writes: %v %v", r, err)
	}
	// An account the directory does not know.
	r, err = bob.IQ("get", "nobody@example.com", "g3", `<vCard xmlns='vcard-temp'/>`)
	if err != nil || r.Attr("type") != "error" || !hasChild(r, "service-unavailable") {
		t.Fatalf("unknown user: %v %v", r, err)
	}
}
