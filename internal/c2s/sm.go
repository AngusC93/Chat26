package c2s

import (
	"crypto/rand"
	"encoding/base64"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Stream management (XEP-0198): stanza acknowledgements and resumption.
//
// Every stanza queued for a session with stream management enabled is kept
// in unacked, in the order it is written, until the client acknowledges it.
// When the connection drops without a stream close, a resumable session is
// parked: it stays bound and available, and stanzas keep queueing. A new
// connection that sends <resume/> in time takes the session over and gets
// everything the client had not acknowledged. When the window passes, or the
// stream ends while stanzas are unacknowledged, messages go to offline
// storage and requests are answered with an error.

const (
	nsSM       = "urn:xmpp:sm:3"
	nsCarbons2 = "urn:xmpp:carbons:2"
)

var smRequest = []byte("<r xmlns='urn:xmpp:sm:3'/>")

type smState struct {
	mu        sync.Mutex
	enabled   bool
	id        string        // resumption id; empty if the session is not resumable
	window    time.Duration // how long a parked session waits for <resume/>
	acked     uint32        // the client's last h
	written   uint32        // stanzas handed to the transport
	unacked   []*stanza.Stanza
	requested bool // an <r/> is outstanding
	ackTimer  *time.Timer
	parked    bool
	expiry    *time.Timer
	noResume  bool // kicked: end the session instead of parking it
	ended     bool

	in atomic.Uint32 // stanzas received from the client
}

// errResumed hands the connection to the session it resumed.
type errResumed struct{ ss *session }

func (*errResumed) Error() string { return "resumed" }

func newSMID() string {
	b := make([]byte, 18)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func smFailed(cond string) []byte {
	return []byte("<failed xmlns='urn:xmpp:sm:3'><" + cond + " xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>")
}

func parseH(s string) (uint32, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	return uint32(n), err == nil
}

// onSM handles stream management elements after resource binding.
func (ss *session) onSM(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, ss.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	switch tok.Local {
	case "enable":
		return ss.onEnable(el)
	case "r":
		if !ss.sm.enabled {
			return nil
		}
		ss.queueRaw([]byte("<a xmlns='urn:xmpp:sm:3' h='" + strconv.FormatUint(uint64(ss.sm.in.Load()), 10) + "'/>"))
		return nil
	case "a":
		if !ss.sm.enabled {
			return nil
		}
		h, ok := parseH(el.Attr("h"))
		if !ok {
			return serr("bad-format", "invalid h")
		}
		return ss.onAck(h)
	case "resume":
		ss.queueRaw(smFailed("unexpected-request"))
		return nil
	}
	return serr("unsupported-stanza-type", "")
}

func (ss *session) onEnable(el *xmlstream.Element) error {
	sm := &ss.sm
	if sm.enabled {
		ss.queueRaw(smFailed("unexpected-request"))
		return nil
	}
	resume := el.Attr("resume") == "true" || el.Attr("resume") == "1"
	window := ss.srv.Config.Load().Stream.SMResumeTimeout.D()
	if m, err := strconv.Atoi(el.Attr("max")); err == nil && m > 0 && time.Duration(m)*time.Second < window {
		window = time.Duration(m) * time.Second
	}
	b := []byte("<enabled xmlns='urn:xmpp:sm:3'")
	sm.mu.Lock()
	sm.enabled = true
	if resume {
		sm.id, sm.window = newSMID(), window
		ss.srv.resumable.Store(sm.id, ss)
		b = append(b, " id='"+sm.id+"' resume='true' max='"+strconv.Itoa(int(window/time.Second))+"'"...)
	}
	b = append(b, "/>"...)
	// Queued under the lock: stanzas count from <enabled/> on, so none may
	// overtake it.
	ss.queueRaw(b)
	sm.mu.Unlock()
	return nil
}

// onAck applies the client's <a h/>.
func (ss *session) onAck(h uint32) error {
	sm := &ss.sm
	sm.mu.Lock()
	n := h - sm.acked
	if n > sm.written-sm.acked {
		sent := sm.written - sm.acked
		sm.mu.Unlock()
		ss.log.Debug("ack for stanzas never sent", "h", h, "outstanding", sent)
		return serr("undefined-condition", "handled count too high")
	}
	sm.drop(n)
	sm.acked = h
	sm.requested = false
	if sm.ackTimer != nil {
		sm.ackTimer.Stop()
	}
	// Ask again if more was written after the request this answers.
	again := sm.written != h
	if again {
		ss.armAckTimer(ss.ln.Load())
	}
	sm.mu.Unlock()
	if again {
		ss.queueRaw(smRequest)
	}
	return nil
}

func (sm *smState) drop(n uint32) {
	sm.unacked = sm.unacked[n:]
	if len(sm.unacked) == 0 {
		sm.unacked = nil
	}
}

// armAckTimer marks an <r/> as outstanding. A client that does not answer
// within the ack timeout is treated as gone: its link is closed and, if it
// can resume, the session parks. sm.mu is held.
func (ss *session) armAckTimer(l *link) {
	sm := &ss.sm
	sm.requested = true
	if sm.ackTimer != nil {
		sm.ackTimer.Stop()
	}
	sm.ackTimer = time.AfterFunc(ss.srv.SMAckTimeout, func() {
		sm.mu.Lock()
		stale := sm.requested && ss.ln.Load() == l
		sm.mu.Unlock()
		if stale {
			ss.log.Debug("no stream management ack; closing connection")
			l.close()
		}
	})
}

// wrote records n stanzas about to be written to l and reports whether an
// ack request should follow them.
func (ss *session) wrote(l *link, n int) bool {
	sm := &ss.sm
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.written += uint32(n)
	if !sm.enabled || sm.requested || ss.ln.Load() != l {
		return false
	}
	ss.armAckTimer(l)
	return true
}

// park keeps a session whose connection dropped, for resumption. It reports
// false if the session cannot resume and must end.
func (ss *session) park(l *link) bool {
	sm := &ss.sm
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.id == "" || sm.noResume || sm.ended || l.final.Load() || ss.srv.isClosing() {
		return false
	}
	sm.parked = true
	sm.requested = false
	if sm.ackTimer != nil {
		sm.ackTimer.Stop()
	}
	sm.expiry = time.AfterFunc(sm.window, ss.expire)
	ss.log.Info("session parked for resumption", "unacked", len(sm.unacked), "window", sm.window)
	return true
}

// expire ends a parked session.
func (ss *session) expire() {
	sm := &ss.sm
	sm.mu.Lock()
	if !sm.parked {
		sm.mu.Unlock()
		return
	}
	sm.parked = false
	sm.mu.Unlock()
	ss.log.Info("resumption window passed")
	ss.end()
}

// onResume handles <resume/> on a new, authenticated stream: it moves this
// connection to the parked session and continues as that session.
func (ss *session) onResume(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, ss.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	h, ok := parseH(el.Attr("h"))
	if !ok {
		return ss.writeNow(smFailed("bad-request"))
	}
	old, resend, resumed, cond := ss.takeOver(el.Attr("previd"), h)
	if old == nil {
		return ss.writeNow(smFailed(cond))
	}
	return old.completeResume(ss, resumed, resend)
}

// takeOver moves this connection to the parked session previd, whose
// client has handled h stanzas. It returns the session, the stanzas to
// resend and the <resumed/> element, or else the <failed/> condition.
// Nothing is written.
func (ss *session) takeOver(previd string, h uint32) (*session, []*stanza.Stanza, []byte, string) {
	v, _ := ss.srv.resumable.Load(previd)
	old, _ := v.(*session)
	if old == nil || old.jid.Local() != ss.local || old.jid.Domain() != ss.domain || !old.detach() {
		return nil, nil, nil, "item-not-found"
	}
	l := ss.ln.Load()
	sm := &old.sm
	sm.mu.Lock()
	if !sm.parked || sm.ended {
		sm.mu.Unlock()
		return nil, nil, nil, "item-not-found"
	}
	n := h - sm.acked
	if n > sm.written-sm.acked {
		sm.mu.Unlock()
		old.log.Debug("resume acknowledges stanzas never sent", "h", h)
		go old.expire()
		return nil, nil, nil, "undefined-condition"
	}
	sm.drop(n)
	sm.acked = h
	sm.parked = false
	sm.expiry.Stop()
	resend := slices.Clone(sm.unacked)
	sm.written = h + uint32(len(resend))
	l.out = make(chan outItem, ss.srv.Config.Load().Limits.OutboundQueueLen)
	old.ln.Store(l) // from here, new stanzas queue on this connection
	if len(resend) > 0 {
		old.armAckTimer(l)
	}
	sm.mu.Unlock()

	// The old reader has finished, so its negotiation state is ours to set.
	ss.bound.Store(true) // this session object is spent; stop its negotiation timeout
	old.secure, old.headerSent, old.authed = true, true, true
	old.lang, old.outer, old.ip = ss.lang, slices.Clone(ss.outer), ss.ip

	b := []byte("<resumed xmlns='urn:xmpp:sm:3' h='" + strconv.FormatUint(uint64(sm.in.Load()), 10) + "' previd='")
	b = xmlstream.EscapeAttr(b, sm.id)
	return old, resend, append(b, "'/>"...), ""
}

// completeResume writes head (which carries <resumed/>) and the stanzas to
// resend, then starts the writer. The returned error hands the connection
// to the resumed session.
func (old *session) completeResume(from *session, head []byte, resend []*stanza.Stanza) error {
	l := old.ln.Load()
	if err := old.writeResumed(l, head, resend); err != nil {
		l.close()
	}
	old.startWriter(l)
	old.srv.Metrics.Resumed.Inc()
	old.log.Info("session resumed", "resent", len(resend), "from", from.ip.String())
	return &errResumed{old}
}

// writeResumed writes <resumed/>, the unacknowledged stanzas and, if there
// were any, an ack request, before the writer starts.
func (ss *session) writeResumed(l *link, head []byte, resend []*stanza.Stanza) error {
	if l.framed {
		if err := l.write(head); err != nil {
			return err
		}
		for _, st := range resend {
			if err := l.write(st.AppendFramed(nil)); err != nil {
				return err
			}
		}
		if len(resend) > 0 {
			return l.write(smRequest)
		}
		return nil
	}
	b := head
	for _, st := range resend {
		b = append(b, st.Raw...)
	}
	if len(resend) > 0 {
		b = append(b, smRequest...)
	}
	return l.write(b)
}

// detach makes sure the session's reader has let go of its connection,
// closing a connection the server still thinks is alive (the client
// reconnected before the server noticed the old one die). It reports false
// if the reader does not finish in time.
func (ss *session) detach() bool {
	l := ss.ln.Load()
	select {
	case <-l.readerDone:
		return true
	default:
	}
	ss.log.Info("connection replaced by resumption")
	l.close()
	select {
	case <-l.readerDone:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

// failUnacked deals with stanzas the client never acknowledged, once the
// session has ended: messages are kept offline, requests get an error.
func (ss *session) failUnacked(q []*stanza.Stanza) {
	stored := 0
	for _, st := range q {
		switch st.Name {
		case "message":
			if st.Type == "groupchat" || st.Type == "headline" || st.Type == "error" || isCarbonCopy(st) {
				continue
			}
			ss.srv.Offline(st)
			stored++
		case "iq":
			if st.Type == "get" || st.Type == "set" {
				ss.srv.Router.Bounce(st, stanza.ServiceUnavailable)
			}
		}
	}
	if len(q) > 0 {
		ss.log.Info("unacknowledged stanzas handled", "count", len(q), "messages_kept", stored)
	}
}

// isCarbonCopy reports whether st is a carbon (XEP-0280), whose original
// another resource already has.
func isCarbonCopy(st *stanza.Stanza) bool {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return false
	}
	return e.Child(nsCarbons2, "received") != nil || e.Child(nsCarbons2, "sent") != nil
}

// expireParked ends every parked session (at shutdown, so their messages are
// kept offline rather than lost).
func (srv *Server) expireParked() {
	srv.resumable.Range(func(_, v any) bool {
		v.(*session).expire()
		return true
	})
}
