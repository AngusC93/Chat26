package upload

import (
	"testing"

	"xmppd/internal/config"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// TestFilterAllocs keeps the file-transfer filter free on the routing hot
// path: ordinary traffic must pass without allocating, whether transfer is
// on (one atomic load) or off (a scan of the children).
func TestFilterAllocs(t *testing.T) {
	chat := stanza.FromElement(xmlstream.NewElement(xmlstream.NSClient, "message", "type", "chat", "to", "bob@example.com/b", "id", "x").
		Add(xmlstream.NewElement(xmlstream.NSClient, "body").AddText("hello"),
			xmlstream.NewElement("http://jabber.org/protocol/chatstates", "active")))
	ping := stanza.FromElement(xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "get", "to", "bob@example.com/b", "id", "p").
		Add(xmlstream.NewElement("urn:xmpp:ping", "ping")))
	if len(chat.Children) != 2 || len(ping.Children) != 1 {
		t.Fatalf("children: %d %d", len(chat.Children), len(ping.Children))
	}
	for _, enabled := range []bool{true, false} {
		rt := config.Defaults("example.com")
		rt.FileTransfer.Enabled = enabled
		holder, err := config.NewHolder(1, rt)
		if err != nil {
			t.Fatal(err)
		}
		f := &Filter{Config: holder}
		for _, st := range []*stanza.Stanza{chat, ping} {
			if f.Block(st) {
				t.Fatalf("transfer enabled=%v: %s blocked", enabled, st.Name)
			}
			if n := testing.AllocsPerRun(1000, func() { f.Block(st) }); n != 0 {
				t.Errorf("transfer enabled=%v, %s: %v allocs per call", enabled, st.Name, n)
			}
		}
	}
}
