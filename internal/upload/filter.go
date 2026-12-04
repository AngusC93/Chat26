package upload

import (
	"strings"

	"xmppd/internal/config"
	"xmppd/internal/obs"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Peer-to-peer file transfer signalling, blocked while transfer is off.
const (
	nsJingle      = "urn:xmpp:jingle:1"
	nsJingleFT    = "urn:xmpp:jingle:apps:file-transfer:"
	nsBytestreams = "http://jabber.org/protocol/bytestreams"
	nsIBB         = "http://jabber.org/protocol/ibb"
	nsSI          = "http://jabber.org/protocol/si"
)

// Filter decides which stanzas carry file transfers.
type Filter struct {
	Config *config.Holder
	// Blocked counts refusals by kind: jingle, socks5, ibb, si.
	Blocked struct{ Jingle, SOCKS5, IBB, SI obs.Counter }
}

// Block reports whether st must be refused because file transfer is off.
// While transfer is on it costs one atomic load. Errors and results pass,
// so the refusal itself and replies to earlier requests flow.
func (f *Filter) Block(st *stanza.Stanza) bool {
	if f.Config.Load().FileTransfer.Enabled || st.Name == "presence" || st.Type == "error" || st.Type == "result" {
		return false
	}
	for _, c := range st.Children {
		switch c.NS {
		case nsBytestreams:
			f.Blocked.SOCKS5.Inc()
			return true
		case nsIBB:
			f.Blocked.IBB.Inc()
			return true
		case nsSI:
			f.Blocked.SI.Inc()
			return true
		case nsJingle:
			if st.Name == "iq" && st.Type == "set" && jingleFileTransfer(st) {
				f.Blocked.Jingle.Inc()
				return true
			}
		}
	}
	return false
}

// jingleFileTransfer reports whether a Jingle session-initiate or
// content-add describes a file transfer. Calls (RTP) pass.
func jingleFileTransfer(st *stanza.Stanza) bool {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return false
	}
	j := e.Child(nsJingle, "jingle")
	if j == nil {
		return false
	}
	if a := j.Attr("action"); a != "session-initiate" && a != "content-add" {
		return false
	}
	for _, content := range j.Elements() {
		for _, d := range content.Elements() {
			if d.Local == "description" && strings.HasPrefix(d.Space, nsJingleFT) {
				return true
			}
		}
	}
	return false
}
