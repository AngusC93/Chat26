package xmlstream

import "testing"

func TestDOMRoundTrip(t *testing.T) {
	raw := `<iq type='set' id='1' xml:lang='en'><query xmlns='jabber:iq:roster'><item jid='a@b' name='A &amp; B'><group>Friends</group></item></query></iq>`
	e, err := ParseElement([]byte(raw), NSClient, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Space != NSClient || e.Local != "iq" || e.Attr("type") != "set" || e.Attr("xml:lang") != "en" {
		t.Fatalf("root = %+v", e)
	}
	q := e.Child("jabber:iq:roster", "query")
	item := q.Child("jabber:iq:roster", "item")
	if item.Attr("name") != "A & B" || item.Child("jabber:iq:roster", "group").Text() != "Friends" {
		t.Fatalf("item = %+v", item)
	}
	got := string(e.Append(nil, NSClient))
	want := `<iq type='set' id='1' xml:lang='en'><query xmlns='jabber:iq:roster'><item jid='a@b' name='A &amp; B'><group>Friends</group></item></query></iq>`
	if got != want {
		t.Fatalf("serialized:\n got %s\nwant %s", got, want)
	}
	if s := e.String(); s[:30] != `<iq xmlns='jabber:client' type` {
		t.Fatalf("standalone = %s", s)
	}
}

func TestDOMOuterPrefixAndNamespacedAttr(t *testing.T) {
	outer := []Binding{{Prefix: "db", URI: "jabber:server:dialback"}}
	e, err := ParseElement([]byte(`<db:result from='a' x:y='1' xmlns:x='urn:x'>k</db:result>`), NSServer, outer)
	if err != nil {
		t.Fatal(err)
	}
	if e.Space != "jabber:server:dialback" || e.Text() != "k" {
		t.Fatalf("got %+v", e)
	}
	got := string(e.Append(nil, NSServer))
	want := `<result xmlns='jabber:server:dialback' from='a' xmlns:ns1='urn:x' ns1:y='1'>k</result>`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// The output must itself parse back to the same names.
	back, err := ParseElement([]byte(got), NSServer, nil)
	if err != nil || back.Space != e.Space || back.Attrs[1].Name.Space != "urn:x" {
		t.Fatalf("reparse: %+v %v", back, err)
	}
}
