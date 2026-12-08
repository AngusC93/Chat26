package s2s

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	nsTLS             = "urn:ietf:params:xml:ns:xmpp-tls"
	nsSASL            = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsStreams         = "urn:ietf:params:xml:ns:xmpp-streams"
	nsStanzas         = "urn:ietf:params:xml:ns:xmpp-stanzas"
	nsDialback        = "jabber:server:dialback"
	nsDialbackFeature = "urn:xmpp:features:dialback"
	nsBidi            = "urn:xmpp:bidi"
	nsBidiFeature     = "urn:xmpp:features:bidi"

	writeTimeout  = 30 * time.Second
	maxBatchBytes = 64 << 10
	// queueLen bounds the stanzas waiting to be written to one link.
	queueLen = 4096
	// maxPendingVerifications bounds concurrent dialback checks per stream.
	maxPendingVerifications = 16
)

// dialbackKey is the XEP-0185 recommended key:
// HMAC-SHA256(hex(SHA256(secret)), receiving ' ' originating ' ' streamID), in hex.
func dialbackKey(secret []byte, receiving, originating, streamID string) string {
	h := sha256.Sum256(secret)
	mac := hmac.New(sha256.New, []byte(hex.EncodeToString(h[:])))
	mac.Write([]byte(receiving + " " + originating + " " + streamID))
	return hex.EncodeToString(mac.Sum(nil))
}

type direction uint8

const (
	dirIn direction = iota
	dirOut
)

func (d direction) String() string {
	if d == dirIn {
		return "in"
	}
	return "out"
}

// pair is a (local domain, remote domain) combination. Each one is
// authenticated separately (RFC 6120 §13.7.2; XEP-0220 multiplexing).
type pair struct{ local, remote string }

type streamError struct{ cond, text string }

func (e *streamError) Error() string { return "stream error: " + e.cond + " " + e.text }

func serr(cond, text string) error { return &streamError{cond, text} }

var (
	errClose = errors.New("close")
	errAbort = errors.New("abort")
)

type outItem struct {
	st    *stanza.Stanza
	raw   []byte
	at    time.Time
	close bool
	cond  string
	text  string
}

// conn is one server-to-server TCP connection, in either direction.
type conn struct {
	srv  *Server
	id   string
	dir  direction
	log  *slog.Logger
	raw  net.Conn // the TCP connection, for deadlines
	nc   net.Conn // raw, or TLS over it
	ip   netip.Addr
	dec  *xmlstream.Decoder
	tls  tls.ConnectionState
	peer []*x509.Certificate

	// Negotiation state, owned by the reader goroutine. Fields marked (mu)
	// are also read by other goroutines (the admin view, senders): the
	// reader writes them with mu held.
	secure     bool // (mu)
	directTLS  bool
	headerSent bool
	outer      []xmlstream.Binding
	lang       string
	// streamID is the id of the stream on which we are the receiving server:
	// ours for inbound connections, the peer's for outbound ones.
	streamID string
	// local and remote are the stream header's domains (inbound: to and
	// from as received; outbound: ours and the peer's). (mu)
	local, remote string
	saslDone      bool
	bidi          bool // (mu)

	mu        sync.Mutex
	authed    map[pair]string // pairs the peer may send stanzas for → how they were authenticated
	certCache map[string]bool // domain → peer certificate valid for it
	verifying int             // dialback verifications in flight
	outMethod string          // outbound links without bidi: how we authenticated to the peer

	removed bool // guarded by srv.mu: closed, so never to be routed to again

	out         chan outItem
	writerOn    atomic.Bool
	writerDone  chan struct{}
	done        chan struct{}
	closeOnce   sync.Once
	since       time.Time
	established atomic.Bool
	lastActive  atomic.Int64 // unix nanoseconds of the last stanza in either direction
	lastWrite   atomic.Int64
	stanzasIn   atomic.Uint64
	stanzasOut  atomic.Uint64

	// XEP-0198: sm is set on outbound links where acks are enabled;
	// smIn and handled belong to inbound links' reader goroutine.
	sm      *smState
	smIn    bool
	handled uint32
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) newConn(nc net.Conn, dir direction) *conn {
	now := time.Now()
	c := &conn{srv: s, id: newID(), dir: dir, raw: nc, nc: nc, lang: "en", since: now,
		authed: map[pair]string{}, certCache: map[string]bool{}, done: make(chan struct{}), writerDone: make(chan struct{})}
	if ap, err := netip.ParseAddrPort(nc.RemoteAddr().String()); err == nil {
		c.ip = ap.Addr().Unmap()
	}
	c.lastActive.Store(now.UnixNano())
	c.lastWrite.Store(now.UnixNano())
	c.log = s.Log.With("s2s", c.id, "dir", dir.String(), "ip", c.ip.String())
	return c
}

// setTLS records the TLS state once the handshake is done.
func (c *conn) setTLS(tc *tls.Conn) {
	st := tc.ConnectionState()
	c.mu.Lock()
	c.nc, c.secure = tc, true
	c.tls, c.peer = st, st.PeerCertificates
	c.mu.Unlock()
}

// setNames records the stream's domains (reader goroutine only).
func (c *conn) setNames(local, remote string) {
	c.mu.Lock()
	c.local, c.remote = local, remote
	c.mu.Unlock()
}

// certValidFor reports whether the peer's certificate is trusted and names
// domain. Results are cached per stream.
func (c *conn) certValidFor(domain string) bool {
	c.mu.Lock()
	ok, cached := c.certCache[domain]
	peer := c.peer
	c.mu.Unlock()
	if cached {
		return ok
	}
	err := c.srv.Verifier.Verify(peer, domain)
	if err != nil && len(peer) > 0 {
		c.log.Debug("peer certificate not valid", "domain", domain, "err", err)
	}
	c.mu.Lock()
	c.certCache[domain] = err == nil
	c.mu.Unlock()
	return err == nil
}

func (c *conn) addAuthed(p pair, how string) {
	c.mu.Lock()
	c.authed[p] = how
	c.mu.Unlock()
	if c.established.CompareAndSwap(false, true) {
		c.srv.linkUp(c)
	}
	c.mu.Lock()
	bidi := c.bidi
	c.mu.Unlock()
	if bidi || c.dir == dirOut {
		c.srv.addRoute(p, c)
	}
	c.log.Info("server link authenticated", "local", p.local, "remote", p.remote, "method", how, "bidi", bidi)
}

func (c *conn) isAuthed(p pair) bool {
	c.mu.Lock()
	_, ok := c.authed[p]
	c.mu.Unlock()
	return ok
}

// pairs returns a snapshot of the authenticated pairs.
func (c *conn) pairs() map[pair]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[pair]string, len(c.authed))
	for p, h := range c.authed {
		out[p] = h
	}
	return out
}

// --- reading ---

func (c *conn) readError(err error) {
	var se *xmlstream.SyntaxError
	if errors.As(err, &se) {
		c.fail(serr(se.Condition, se.Msg))
		return
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		c.log.Debug("read error", "err", err)
	}
}

// fail ends the stream with a stream error, if err is one.
func (c *conn) fail(err error) {
	var se *streamError
	switch {
	case errors.As(err, &se):
		c.log.Info("server stream error", "condition", se.cond, "text", se.text, "remote", c.remote)
		if !c.headerSent && c.dir == dirIn {
			c.sendHeader() // RFC 6120 §4.9.1.2
		}
		c.terminate(se.cond, se.text)
	case errors.Is(err, errAbort):
		c.closeConn()
	default:
		c.terminate("", "")
	}
}

// onStanza checks addressing and routes a stanza received from the peer.
func (c *conn) onStanza(tok *xmlstream.Token) error {
	start := time.Now()
	if tok.NS != xmlstream.NSServer {
		return serr("invalid-namespace", "")
	}
	fromS, toS := tok.AttrString("from"), tok.AttrString("to")
	if fromS == "" || toS == "" {
		return serr("improper-addressing", "server stanzas need 'from' and 'to'")
	}
	from, err := jid.Parse(fromS)
	if err != nil {
		return serr("invalid-from", "")
	}
	srv := c.srv
	toDomain := toS
	if to, err := jid.Parse(toS); err == nil {
		toDomain = to.Domain()
	} else if j, err := jid.Parse(domainOf(toS)); err == nil {
		toDomain = j.Domain()
	}
	if !srv.Router.IsLocal(toDomain) {
		return serr("host-unknown", "")
	}
	if !c.isAuthed(pair{toDomain, from.Domain()}) {
		return serr("invalid-from", "")
	}
	st, err := stanza.Build(tok, from, c.lang, c.outer)
	if errors.Is(err, stanza.ErrJIDMalformed) {
		srv.Router.Bounce(st, stanza.JIDMalformed)
		return nil
	}
	if err != nil {
		return serr("not-well-formed", "")
	}
	if st.Name == "iq" && (st.ID == "" || (st.Type != "get" && st.Type != "set" && st.Type != "result" && st.Type != "error")) {
		srv.Router.Bounce(st, stanza.BadRequest)
		return nil
	}
	c.stanzasIn.Add(1)
	c.lastActive.Store(start.UnixNano())
	srv.Router.Route(st)
	srv.Metrics.Ingress.Since(start)
	return nil
}

// domainOf returns the domain part of a JID string without validating it.
func domainOf(s string) string {
	s, _, _ = strings.Cut(s, "/")
	if _, d, ok := strings.Cut(s, "@"); ok {
		return d
	}
	return s
}

// --- writing ---

// header is the stream header we send. id is set only by the receiving side.
func header(from, to, id string) []byte {
	b := []byte("<?xml version='1.0'?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' xmlns:db='jabber:server:dialback'")
	if from != "" {
		b = append(b, " from='"...)
		b = xmlstream.EscapeAttr(b, from)
		b = append(b, '\'')
	}
	if to != "" {
		b = append(b, " to='"...)
		b = xmlstream.EscapeAttr(b, to)
		b = append(b, '\'')
	}
	if id != "" {
		b = append(b, " id='"...)
		b = append(b, id...)
		b = append(b, '\'')
	}
	return append(b, " version='1.0' xml:lang='en'>"...)
}

// sendHeader sends the receiving side's stream header.
func (c *conn) sendHeader() {
	c.headerSent = true
	from := c.local
	if from == "" {
		from = c.srv.Config.Load().Server.Domains[0]
	}
	c.write(header(from, c.remote, c.streamID))
}

// write sends nonza bytes: directly before the writer goroutine runs, and
// through its queue (preserving order with stanzas) afterwards.
func (c *conn) write(b []byte) error {
	if !c.writerOn.Load() {
		return c.writeNow(b)
	}
	select {
	case c.out <- outItem{raw: b}:
		return nil
	case <-c.done:
		return net.ErrClosed
	default:
		c.log.Warn("server link queue full; closing")
		c.closeConn()
		return net.ErrClosed
	}
}

func (c *conn) writeNow(b []byte) error {
	c.nc.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.nc.Write(b)
	if err == nil {
		c.lastWrite.Store(time.Now().UnixNano())
	}
	return err
}

func (c *conn) startWriter() {
	c.out = make(chan outItem, queueLen)
	c.writerOn.Store(true)
	go c.writer()
}

// enqueue queues a stanza for the peer without blocking.
func (c *conn) enqueue(st *stanza.Stanza) string {
	select {
	case <-c.done:
		return stanza.RemoteServerTimeout
	default:
	}
	now := time.Now()
	select {
	case c.out <- outItem{st: st, at: now}:
		c.lastActive.Store(now.UnixNano())
		return ""
	default:
		c.log.Warn("server link queue full; bouncing stanza", "to", st.To.Domain())
		return stanza.ResourceConstraint
	}
}

// writer drains the queue, coalescing whatever is queued into one write.
func (c *conn) writer() {
	defer close(c.writerDone)
	var buf []byte
	var stamps []time.Time
	var sts []*stanza.Stanza
	for {
		var it outItem
		select {
		case it = <-c.out:
		case <-c.done:
			return
		}
		buf, stamps, sts = buf[:0], stamps[:0], sts[:0]
		closing := false
		for {
			switch {
			case it.close:
				buf = append(buf, closeBytes(it.cond, it.text)...)
				closing = true
			case it.st != nil:
				buf = append(buf, it.st.Raw...)
				stamps = append(stamps, it.at)
				sts = append(sts, it.st)
			default:
				buf = append(buf, it.raw...)
			}
			if closing || len(buf) >= maxBatchBytes {
				break
			}
			select {
			case it = <-c.out:
				continue
			default:
			}
			break
		}
		if c.sm != nil && len(sts) > 0 {
			c.sm.sent(sts) // before writing: an ack may arrive at once
			if !closing {
				buf = append(buf, smReq...)
			}
		}
		if err := c.writeNow(buf); err != nil {
			c.closeConn()
			return
		}
		if c.sm == nil {
			c.srv.forgetRetry(sts)
		}
		now := time.Now()
		for _, t := range stamps {
			c.srv.Metrics.Egress.Record(now.Sub(t))
		}
		c.stanzasOut.Add(uint64(len(stamps)))
		if closing {
			c.closeConn()
			return
		}
		if cap(buf) > 4*maxBatchBytes {
			buf = nil
		}
	}
}

func closeBytes(cond, text string) []byte {
	var b []byte
	if cond != "" {
		b = append(b, "<stream:error><"+cond+" xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>"...)
		if text != "" {
			b = append(b, "<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>"...)
			b = xmlstream.EscapeText(b, text)
			b = append(b, "</text>"...)
		}
		b = append(b, "</stream:error>"...)
	}
	return append(b, "</stream:stream>"...)
}

// terminate sends an optional stream error and the stream close, then
// disconnects. Safe from any goroutine once the writer runs.
func (c *conn) terminate(cond, text string) {
	if c.writerOn.Load() {
		select {
		case c.out <- outItem{close: true, cond: cond, text: text}:
			time.AfterFunc(writeTimeout, c.closeConn)
		default:
			c.closeConn()
		}
		return
	}
	c.writeNow(closeBytes(cond, text))
	c.closeConn()
}

func (c *conn) closeConn() {
	c.closeOnce.Do(func() {
		close(c.done)
		c.nc.Close()
	})
}

// cleanup runs once when the reader exits. The link stops taking stanzas,
// the writer flushes what it has (including any stream error), and stanzas
// it never wrote are bounced.
func (c *conn) cleanup() {
	c.srv.removeConn(c)
	if !c.writerOn.Load() {
		c.closeConn()
		return
	}
	c.terminate("", "") // no effect if a close is already queued
	select {
	case <-c.writerDone:
	case <-time.After(writeTimeout):
	}
	c.closeConn()
	<-c.writerDone
	var left []*stanza.Stanza
	if c.sm != nil {
		left = c.sm.take() // unacknowledged: maybe never delivered
	}
	for drained := false; !drained; {
		select {
		case it := <-c.out:
			if it.st != nil {
				left = append(left, it.st)
			}
		default:
			drained = true
		}
	}
	for _, st := range left {
		if c.sm != nil {
			c.srv.retry(st)
		} else {
			c.srv.forgetRetry([]*stanza.Stanza{st})
			c.srv.Router.Bounce(st, stanza.RemoteServerTimeout)
		}
	}
}
