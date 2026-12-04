package router

import (
	"sync/atomic"
	"testing"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
)

type sink struct{ j jid.JID }

func (s *sink) JID() jid.JID                { return s.j }
func (s *sink) Deliver(*stanza.Stanza) bool { return true }
func (s *sink) Available() bool             { return true }
func (s *sink) Priority() int               { return 0 }
func (s *sink) Kick(string)                 {}

// BenchmarkRouteFullJID measures local delivery, with and without the
// file-transfer filter installed: the filter must not add allocations.
func BenchmarkRouteFullJID(b *testing.B) {
	for _, filtered := range []bool{false, true} {
		name := "no-filter"
		if filtered {
			name = "filter-enabled-transfer-on"
		}
		b.Run(name, func(b *testing.B) {
			r, _ := setup()
			r.Table.Bind(&sink{j: jid.MustParse("bob@example.com/b")})
			if filtered {
				var off atomic.Bool // transfer on: the filter's fast path
				r.Filter = func(*stanza.Stanza) bool { return off.Load() }
			}
			s := st("message", "chat", "alice@example.com/a", "bob@example.com/b")
			b.ReportAllocs()
			for b.Loop() {
				r.Route(s)
			}
		})
	}
}
