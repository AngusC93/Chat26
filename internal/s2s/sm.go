package s2s

import (
	"strconv"
	"sync"

	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// XEP-0198 on server links: acks only, no resumption. The sending server
// enables it where the peer offers it and asks for an ack after each write.
// When a link drops, stanzas the peer has not acknowledged are sent once more
// over a new link instead of being bounced (at-least-once delivery).

const (
	nsSM     = "urn:xmpp:sm:3"
	smFeat   = "<sm xmlns='urn:xmpp:sm:3'/>"
	smReq    = "<r xmlns='urn:xmpp:sm:3'/>"
	maxRetry = 10000 // stanzas being resent at once, across all links
)

// smState is an outbound link's unacknowledged stanzas.
type smState struct {
	mu      sync.Mutex
	unacked []*stanza.Stanza
	acked   uint32
}

func smAck(h uint32) []byte {
	return []byte("<a xmlns='urn:xmpp:sm:3' h='" + strconv.FormatUint(uint64(h), 10) + "'/>")
}

// sent records stanzas about to be written on an SM link.
func (s *smState) sent(sts []*stanza.Stanza) {
	s.mu.Lock()
	s.unacked = append(s.unacked, sts...)
	s.mu.Unlock()
}

// ack applies <a h='…'/>; it returns the stanzas now acknowledged.
func (s *smState) ack(h uint32) ([]*stanza.Stanza, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := h - s.acked // wraps at 2^32, as the XEP requires
	if int64(n) > int64(len(s.unacked)) {
		return nil, false
	}
	done := s.unacked[:n:n]
	s.unacked = s.unacked[n:]
	s.acked = h
	return done, true
}

func (s *smState) take() []*stanza.Stanza {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.unacked
	s.unacked = nil
	return u
}

// onAck handles <a/> on an outbound link.
func (c *conn) onAck(tok *xmlstream.Token) error {
	h, err := strconv.ParseUint(tok.AttrString("h"), 10, 32)
	if err != nil || c.sm == nil {
		return serr("undefined-condition", "bad <a/>")
	}
	done, ok := c.sm.ack(uint32(h))
	if !ok {
		return serr("undefined-condition", "handled-count-too-high")
	}
	c.srv.forgetRetry(done)
	return nil
}

// reply writes a negotiation or ack element from the reader goroutine.
func (c *conn) reply(b []byte) error {
	if !c.writerOn.Load() {
		return c.writeNow(b)
	}
	select {
	case c.out <- outItem{raw: b}:
		return nil
	case <-c.done:
		return errAbort
	}
}

// inSM handles <enable/> and <r/> on an inbound link.
func (c *conn) inSM(tok *xmlstream.Token) error {
	switch tok.Local {
	case "enable":
		c.mu.Lock()
		ok := !c.bidi && len(c.authed) > 0
		c.mu.Unlock()
		if !ok || c.smIn {
			return c.reply([]byte("<failed xmlns='urn:xmpp:sm:3'><unexpected-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>"))
		}
		c.smIn = true
		return c.reply([]byte("<enabled xmlns='urn:xmpp:sm:3'/>"))
	case "r":
		if !c.smIn {
			return serr("unsupported-stanza-type", "")
		}
		return c.reply(smAck(c.handled))
	case "a":
		return nil
	}
	return serr("unsupported-stanza-type", "")
}

// retry sends a stanza from a dropped link over a new one, once.
func (s *Server) retry(st *stanza.Stanza) {
	s.retryMu.Lock()
	_, again := s.retried[st]
	if again || len(s.retried) >= maxRetry {
		delete(s.retried, st)
		s.retryMu.Unlock()
		s.Router.Bounce(st, stanza.RemoteServerTimeout)
		return
	}
	s.retried[st] = struct{}{}
	s.retryMu.Unlock()
	if cond := s.Send(st); cond != "" {
		s.forgetRetry([]*stanza.Stanza{st})
		s.Router.Bounce(st, cond)
	}
}

// forgetRetry drops stanzas that have been delivered from the retry set.
func (s *Server) forgetRetry(sts []*stanza.Stanza) {
	s.retryMu.Lock()
	if len(s.retried) > 0 {
		for _, st := range sts {
			delete(s.retried, st)
		}
	}
	s.retryMu.Unlock()
}
