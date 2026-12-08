package seclabel

import (
	"errors"
	"strings"
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

func policy(t *testing.T) *Policy {
	t.Helper()
	r := config.Defaults("example.com")
	r.Labels.Enabled = true
	r.Labels.ClearanceGroups = map[string]string{"cleared": "protected"}
	r.Labels.FederationMax = "official"
	h, err := config.NewHolder(1, r)
	if err != nil {
		t.Fatal(err)
	}
	d := &directory.Directory{}
	d.Store(directory.Build("example.com", map[string]*directory.User{
		"bob": {Local: "bob", DN: "uid=bob"}, "carol": {Local: "carol", DN: "uid=carol"},
	}, []directory.RawGroup{{DN: "cn=cleared", Name: "cleared", Members: []string{"uid=bob"}}}, 500))
	return &Policy{Config: h, Directory: d, IsLocal: func(d string) bool { return d == "example.com" }}
}

func msg(t *testing.T, inner string) *stanza.Stanza {
	t.Helper()
	e, err := xmlstream.ParseElement([]byte("<message from='alice@example.com/a' to='bob@example.com' type='chat' id='1'>"+inner+"</message>"), xmlstream.NSClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	return stanza.FromElement(e)
}

func label(id, marking string) string {
	return "<securitylabel xmlns='urn:xmpp:sec-label:0'><displaymarking>" + marking + "</displaymarking><label><pspf xmlns='urn:xmppd:pspf:0' id='" + id + "'/></label></securitylabel>"
}

func TestNormalise(t *testing.T) {
	p := policy(t)
	// Unlabelled: default inserted.
	out, r, err := p.Normalise(msg(t, "<body>hi</body>"))
	if err != nil || r != 1 || !strings.Contains(out.String(), ">OFFICIAL</displaymarking>") {
		t.Fatalf("default: %d %v %s", r, err, out)
	}
	// Spoofed marking text is replaced from the catalogue.
	out, r, err = p.Normalise(msg(t, "<body>hi</body>"+label("protected", "UNOFFICIAL")))
	if err != nil || r != 3 || !strings.Contains(out.String(), ">PROTECTED<") || strings.Contains(out.String(), "UNOFFICIAL") {
		t.Fatalf("spoof: %d %v %s", r, err, out)
	}
	if got, _ := p.Rank(out); got != 3 {
		t.Fatalf("rank of normalised = %d", got)
	}
	// Unknown, multiple, malformed.
	if _, _, err := p.Normalise(msg(t, "<body>x</body>"+label("secret", "SECRET"))); !errors.Is(err, ErrUnknown) {
		t.Errorf("unknown: %v", err)
	}
	if _, _, err := p.Normalise(msg(t, "<body>x</body>"+label("official", "")+label("protected", ""))); !errors.Is(err, ErrMultiple) {
		t.Errorf("multiple: %v", err)
	}
	if _, _, err := p.Normalise(msg(t, "<body>x</body><securitylabel xmlns='urn:xmpp:sec-label:0'/>")); !errors.Is(err, ErrBadLabel) {
		t.Errorf("malformed: %v", err)
	}
	// Chat states are not marked.
	if _, r, _ := p.Normalise(msg(t, "<active xmlns='http://jabber.org/protocol/chatstates'/>")); r != -1 {
		t.Errorf("chat state rank %d", r)
	}
	// Stored stanzas.
	if r, _ := p.RankRaw(out.Raw); r != 3 {
		t.Errorf("RankRaw = %d", r)
	}
	wrapped := "<message xmlns='jabber:client'><result xmlns='urn:xmpp:mam:2'><forwarded xmlns='urn:xmpp:forward:0'>" + string(out.Raw) + "</forwarded></result></message>"
	if r, _ := p.RankRaw([]byte(wrapped)); r != 3 {
		t.Errorf("RankRaw wrapped = %d", r)
	}
}

func TestClearance(t *testing.T) {
	p := policy(t)
	for j, want := range map[string]int{"bob@example.com": 3, "carol@example.com": 1, "dave@remote.example": 1} {
		if got := p.Clearance(jid.MustParse(j)); got != want {
			t.Errorf("%s: %d, want %d", j, got, want)
		}
	}
	if p.Cleared(jid.MustParse("carol@example.com"), 3) || !p.Cleared(jid.MustParse("carol@example.com"), 1) {
		t.Error("carol: default clearance should be the default marking")
	}
	cat := p.Catalog(jid.MustParse("bob@example.com"), "example.com").String()
	if !strings.Contains(cat, "PROTECTED") || !strings.Contains(cat, "default='true'") {
		t.Errorf("catalogue: %s", cat)
	}
	if cat := p.Catalog(jid.MustParse("carol@example.com"), "example.com").String(); strings.Contains(cat, ">PROTECTED<") || !strings.Contains(cat, ">OFFICIAL<") {
		t.Errorf("carol's catalogue: %s", cat)
	}
}
