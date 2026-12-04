package c2s

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xmppd/internal/auth"
	"xmppd/internal/jid"
	"xmppd/internal/limits"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	nsTLS     = "urn:ietf:params:xml:ns:xmpp-tls"
	nsSASL    = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsBind    = "urn:ietf:params:xml:ns:xmpp-bind"
	nsSession = "urn:ietf:params:xml:ns:xmpp-session"
	nsStreams = "urn:ietf:params:xml:ns:xmpp-streams"

	maxAuthFailures = 3
	writeTimeout    = 30 * time.Second
	maxBatchBytes   = 64 << 10
)

// streamError ends the stream with an RFC 6120 §4.9.3 condition.
type streamError struct{ cond, text string }

func (e *streamError) Error() string { return "stream error: " + e.cond + " " + e.text }

func serr(cond, text string) error { return &streamError{cond, text} }

// errClose ends the session without a stream error.
var errClose = errors.New("close")

// errAbort drops the connection without writing anything more, e.g. when the
// stream is in an indeterminate state mid-STARTTLS.
var errAbort = errors.New("abort")

type outItem struct {
	st    *stanza.Stanza
	raw   []byte // a pre-serialized nonza
	at    time.Time
	close bool   // write cond (if any) and the stream close, then disconnect
	cond  string // stream error condition for close
	text  string
}

// link is one transport connection. Stream resumption (XEP-0198) moves a
// session to a new link; everything else about the session stays.
type link struct {
	// TCP links use conn; WebSocket links use ws.
	conn   net.Conn
	ws     *wsTransport
	framed bool
	dec    *xmlstream.Decoder // reader goroutine only

	out           chan outItem // made when the writer starts
	writerRunning atomic.Bool
	writerDone    chan struct{} // closed when the writer goroutine exits
	done          chan struct{} // closed when the connection is closed
	closeOnce     sync.Once
	// readerDone is closed once the reader has finished with this link and
	// the session is parked or ended.
	readerDone chan struct{}
	// final is set when the stream is closed on purpose (a stream error or
	// close from either side), as opposed to the connection dropping.
	final atomic.Bool
}

func newLink() *link {
	return &link{writerDone: make(chan struct{}), done: make(chan struct{}), readerDone: make(chan struct{})}
}

// close closes the connection. Safe from any goroutine, more than once.
func (l *link) close() {
	l.closeOnce.Do(func() {
		close(l.done)
		if l.ws != nil {
			l.ws.close()
		} else {
			l.conn.Close()
		}
	})
}

func (l *link) write(b []byte) error {
	if l.ws != nil {
		return l.ws.write(b)
	}
	l.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := l.conn.Write(b)
	return err
}

type session struct {
	srv *Server
	id  string
	log *slog.Logger
	ip  netip.Addr

	// ln is the current connection; it changes only on resumption.
	ln     atomic.Pointer[link]
	secure bool

	// Negotiation state, owned by the reader goroutine.
	headerSent   bool
	domain       string
	lang         string
	outer        []xmlstream.Binding
	authed       bool
	saslPlain    bool // waiting for a PLAIN <response/> after an empty initial response
	authFailures int
	local        string
	bound        atomic.Bool
	rate         limits.Bucket

	// Set at bind; immutable afterwards.
	jid jid.JID

	priority        atomic.Int32
	available       atomic.Bool
	rosterRequested atomic.Bool
	lastPresence    atomic.Pointer[stanza.Stanza]

	carbons            atomic.Bool            // XEP-0280 enabled
	blocklistRequested atomic.Bool            // XEP-0191: gets block/unblock pushes
	offlineDone        atomic.Bool            // stored messages were delivered to this session
	capsVer            atomic.Pointer[string] // XEP-0115 verification string of the last presence

	directedMu sync.Mutex
	directed   map[string]jid.JID // directed presence targets (RFC 6121 §4.6)

	sm smState // XEP-0198
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (srv *Server) newSession(remote net.Addr) *session {
	ss := &session{srv: srv, id: newID(), lang: "en"}
	ss.ln.Store(newLink())
	if ap, err := netip.ParseAddrPort(remote.String()); err == nil {
		ss.ip = ap.Addr().Unmap()
	}
	ss.log = srv.Log.With("session", ss.id, "ip", ss.ip.String())
	return ss
}

func (srv *Server) handleTCP(c net.Conn, directTLS bool) {
	ss := srv.newSession(c.RemoteAddr())
	if !srv.track(ss) {
		c.Close()
		return
	}
	defer srv.wg.Done()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true) // the default, but latency depends on it
	}
	l := ss.ln.Load()
	l.conn = c
	if directTLS {
		tc := tls.Server(c, srv.Certs.ServerConfig("xmpp-client"))
		if err := ss.handshake(tc); err != nil {
			ss.log.Debug("direct TLS handshake failed", "err", err)
			srv.forget(ss)
			c.Close()
			return
		}
		l.conn, ss.secure = tc, true
	}
	l.dec = xmlstream.NewDecoder(l.conn, xmlstream.ModeStream, srv.decoderLimits())
	ss.run()
}

func (ss *session) handshake(tc *tls.Conn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return tc.HandshakeContext(ctx)
}

func (srv *Server) decoderLimits() xmlstream.Limits {
	l := xmlstream.DefaultLimits
	l.MaxElementBytes = srv.Config.Load().Limits.MaxStanzaBytesC2S
	return l
}

// run reads the connection until it ends. When the stream resumes a parked
// session (XEP-0198), that session carries on reading it.
func (ss *session) run() {
	for cur := ss; cur != nil; {
		next := cur.serve()
		if next != nil {
			cur.srv.retrack(cur, next)
		}
		cur = next
	}
}

// serve is the reader loop. It owns negotiation state, and parks or ends the
// session when the stream ends. It returns the session the stream resumed.
func (ss *session) serve() *session {
	if !ss.bound.Load() {
		timer := time.AfterFunc(ss.srv.NegotiationTimeout, func() {
			if !ss.bound.Load() {
				ss.Kick("connection-timeout")
			}
		})
		defer timer.Stop()
	}
	l := ss.ln.Load()
	for {
		tok, err := l.dec.Next()
		if err != nil {
			var se *xmlstream.SyntaxError
			if errors.As(err, &se) {
				ss.fail(serr(se.Condition, se.Msg))
			} else if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				ss.log.Debug("read error", "err", err)
			}
			break
		}
		start := time.Now()
		switch tok.Kind {
		case xmlstream.KindStreamOpen:
			err = ss.onStreamOpen(tok)
		case xmlstream.KindStreamClose:
			err = errClose
		case xmlstream.KindElement:
			if l.framed && tok.NS == xmlstream.NSFraming {
				err = ss.onFraming(tok)
			} else if !ss.headerSent {
				err = serr("not-well-formed", "expected stream header")
			} else {
				err = ss.onElement(tok, start)
			}
		}
		if err != nil {
			if r, ok := err.(*errResumed); ok {
				return r.ss
			}
			ss.fail(err)
			break
		}
	}
	ss.cleanup(l)
	return nil
}

// fail ends the stream, sending a stream error where there is one.
func (ss *session) fail(err error) {
	var se *streamError
	if errors.As(err, &se) {
		ss.log.Debug("stream error", "condition", se.cond, "text", se.text)
		if !ss.headerSent && !ss.ln.Load().framed {
			ss.sendHeader() // RFC 6120 §4.9.1.2: a header must precede the error
		}
		ss.terminate(se.cond, se.text)
		return
	}
	if errors.Is(err, errAbort) {
		ss.ln.Load().final.Store(true)
		ss.closeConn()
		return
	}
	ss.terminate("", "")
}

// --- stream headers and features ---

func (ss *session) onStreamOpen(tok *xmlstream.Token) error {
	ss.outer = append(ss.outer[:0], tok.NSDecls...)
	defaultNS := ""
	for _, b := range tok.NSDecls {
		if b.Prefix == "" {
			defaultNS = b.URI
		}
	}
	if err := ss.checkOpen(tok, tok.AttrString("version")); err != nil {
		return err
	}
	if defaultNS != xmlstream.NSClient {
		return serr("invalid-namespace", "content namespace must be jabber:client")
	}
	if err := ss.sendHeader(); err != nil {
		return err
	}
	return ss.sendFeatures()
}

// checkOpen validates 'to', version and xml:lang of a stream header or <open/>.
func (ss *session) checkOpen(tok *xmlstream.Token, version string) error {
	if l := tok.AttrString("xml:lang"); l != "" {
		ss.lang = l
	}
	to, err := jid.Parse(tok.AttrString("to"))
	if err != nil || !to.IsDomain() || !ss.srv.isLocal(to.Domain()) {
		return serr("host-unknown", "")
	}
	if ss.domain != "" && to.Domain() != ss.domain {
		return serr("host-unknown", "domain changed during negotiation")
	}
	ss.domain = to.Domain()
	if major, _, _ := strings.Cut(version, "."); version == "" || major == "0" {
		return serr("unsupported-version", "XMPP 1.0 or later is required")
	}
	return nil
}

func (ss *session) headerDomain() string {
	if ss.domain != "" {
		return ss.domain
	}
	return ss.srv.Config.Load().Server.Domains[0]
}

func (ss *session) sendHeader() error {
	ss.headerSent = true
	framed := ss.ln.Load().framed
	var b []byte
	if framed {
		b = append(b, "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='"...)
	} else {
		b = append(b, "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='"...)
	}
	b = xmlstream.EscapeAttr(b, ss.headerDomain())
	b = append(b, "' id='"...)
	b = append(b, newID()...)
	b = append(b, "' version='1.0' xml:lang='en'"...)
	if framed {
		b = append(b, "/>"...)
	} else {
		b = append(b, '>')
	}
	return ss.writeNow(b)
}

func (ss *session) sendFeatures() error {
	var b []byte
	if ss.ln.Load().framed {
		b = append(b, "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>"...)
	} else {
		b = append(b, "<stream:features>"...)
	}
	switch {
	case !ss.secure:
		b = append(b, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"...)
	case !ss.authed:
		b = append(b, "<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>"...)
	default:
		b = append(b, "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/><session xmlns='urn:ietf:params:xml:ns:xmpp-session'><optional/></session>"...)
		b = append(b, "<sm xmlns='urn:xmpp:sm:3'/>"...)
	}
	b = append(b, "</stream:features>"...)
	return ss.writeNow(b)
}

// --- negotiation ---

func (ss *session) onElement(tok *xmlstream.Token, start time.Time) error {
	switch {
	case !ss.secure:
		if tok.NS == nsTLS && tok.Local == "starttls" {
			return ss.startTLS()
		}
		return serr("policy-violation", "TLS is required")
	case !ss.authed:
		if tok.NS == nsSASL {
			return ss.onSASL(tok)
		}
		return serr("not-authorized", "")
	case !ss.bound.Load():
		if tok.NS == xmlstream.NSClient && tok.Local == "iq" && tok.HasChild(nsBind) {
			return ss.onBind(tok)
		}
		if tok.NS == nsSM && tok.Local == "resume" {
			return ss.onResume(tok)
		}
		if tok.NS == nsSM && tok.Local == "enable" {
			return ss.writeNow(smFailed("unexpected-request")) // only after binding
		}
		return serr("not-authorized", "resource binding is required")
	}
	if tok.NS == nsSM {
		return ss.onSM(tok)
	}
	return ss.onStanza(tok, start)
}

func (ss *session) startTLS() error {
	if err := ss.writeNow([]byte("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")); err != nil {
		return err
	}
	// Anything already buffered was sent in plaintext after <starttls/>:
	// accepting it would allow injection into the encrypted stream.
	l := ss.ln.Load()
	if l.dec.Buffered() > 0 {
		ss.log.Warn("data pipelined after <starttls/>; dropping connection")
		return errAbort
	}
	tc := tls.Server(l.conn, ss.srv.Certs.ServerConfig())
	if err := ss.handshake(tc); err != nil {
		ss.log.Debug("STARTTLS handshake failed", "err", err)
		return errAbort
	}
	l.conn, ss.secure, ss.headerSent = tc, true, false
	return l.dec.Reset(tc)
}

func (ss *session) onSASL(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, ss.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	switch tok.Local {
	case "auth":
		if el.Attr("mechanism") != "PLAIN" {
			return ss.saslFailure("invalid-mechanism", "")
		}
		data := strings.TrimSpace(el.Text())
		if data == "" { // no initial response: ask for it (RFC 6120 §6.4.2)
			ss.saslPlain = true
			return ss.writeNow([]byte("<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"))
		}
		return ss.plain(data)
	case "response":
		if !ss.saslPlain {
			return ss.saslFailure("malformed-request", "")
		}
		ss.saslPlain = false
		return ss.plain(strings.TrimSpace(el.Text()))
	case "abort":
		ss.saslPlain = false
		return ss.saslFailure("aborted", "")
	}
	return serr("unsupported-stanza-type", "")
}

func (ss *session) plain(data string) error {
	if data == "=" {
		data = ""
	}
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return ss.saslFailure("incorrect-encoding", "")
	}
	parts := bytes.Split(raw, []byte{0})
	if len(parts) != 3 || len(parts[1]) == 0 {
		return ss.saslFailure("malformed-request", "")
	}
	authzid, authcid, password := string(parts[0]), string(parts[1]), string(parts[2])

	cfg := ss.srv.Config.Load()
	// Burst: one second's worth of attempts, and at least 5.
	if !ss.srv.loginLimiter.Allow(ss.ip, cfg.Limits.LoginRatePerIP, max(5, int(cfg.Limits.LoginRatePerIP))) {
		ss.log.Debug("login rate limited", "ip", ss.ip)
		return ss.saslFailure("temporary-auth-failure", "Too many login attempts; try again later.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	local, err := ss.srv.Auth.Authenticate(ctx, authcid, password)
	cancel()
	switch {
	case err == nil:
	case errors.Is(err, auth.ErrTemporary):
		ss.log.Warn("authentication backend unavailable", "err", err)
		return ss.saslFailure("temporary-auth-failure", "")
	case errors.Is(err, auth.ErrDisabled):
		ss.srv.Metrics.Failures.Inc()
		return ss.saslFailure("account-disabled", "")
	default:
		ss.srv.Metrics.Failures.Inc()
		return ss.saslFailure("not-authorized", "")
	}
	if authzid != "" {
		want := local + "@" + ss.domain
		if z, err := jid.Parse(authzid); err != nil || z.String() != want {
			return ss.saslFailure("invalid-authzid", "")
		}
	}
	ss.authed, ss.local = true, local
	ss.srv.Metrics.Logins.Inc()
	ss.log = ss.log.With("user", local+"@"+ss.domain)
	if err := ss.writeNow([]byte("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")); err != nil {
		return err
	}
	ss.headerSent = false
	if l := ss.ln.Load(); !l.framed {
		l.dec.Restart()
	}
	return nil
}

func (ss *session) saslFailure(cond, text string) error {
	b := []byte("<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><" + cond + "/>")
	if text != "" {
		b = append(b, "<text xml:lang='en'>"...)
		b = xmlstream.EscapeText(b, text)
		b = append(b, "</text>"...)
	}
	b = append(b, "</failure>"...)
	if err := ss.writeNow(b); err != nil {
		return err
	}
	if cond != "aborted" && cond != "temporary-auth-failure" {
		ss.authFailures++
		if ss.authFailures >= maxAuthFailures {
			return serr("policy-violation", "too many authentication failures")
		}
	}
	return nil
}

func (ss *session) onBind(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, ss.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	id := el.Attr("id")
	if el.Attr("type") != "set" {
		return ss.writeNow(bindError(id, "modify", stanza.BadRequest))
	}
	res := ""
	if r := el.Child(nsBind, "bind").Child(nsBind, "resource"); r != nil {
		res = strings.TrimSpace(r.Text())
	}
	if res == "" {
		res = newID()[:12]
	}
	full, err := jid.New(ss.local, ss.domain, res)
	if err != nil {
		return ss.writeNow(bindError(id, "modify", stanza.BadRequest))
	}
	ss.jid = full
	l := ss.ln.Load()
	l.out = make(chan outItem, ss.srv.Config.Load().Limits.OutboundQueueLen)

	// Respond before the session becomes visible, so the result is the
	// first thing the client sees.
	res2 := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "result", "id", id).
		Add(xmlstream.NewElement(nsBind, "bind").Add(xmlstream.NewElement(nsBind, "jid").AddText(full.String())))
	if err := ss.writeNow(ss.frameElement(res2)); err != nil {
		return err
	}
	ss.bound.Store(true)
	ss.startWriter(l)
	if old := ss.srv.Router.Table.Bind(ss); old != nil {
		old.Kick("conflict") // RFC 6120 §7.7.2.2: the newer session wins
	}
	ss.srv.Metrics.Sessions.Inc()
	ss.log = ss.log.With("jid", full.String())
	ss.log.Info("session bound")
	return nil
}

func bindError(id, typ, cond string) []byte {
	return []byte("<iq type='error' id='" + string(xmlstream.EscapeAttr(nil, id)) + "'><error type='" + typ +
		"'><" + cond + " xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>")
}

// frameElement serializes a server element for this transport.
func (ss *session) frameElement(e *xmlstream.Element) []byte {
	if ss.ln.Load().framed {
		return e.Append(nil, "")
	}
	return e.Append(nil, xmlstream.NSClient)
}

// --- stanzas ---

func (ss *session) onStanza(tok *xmlstream.Token, start time.Time) error {
	if tok.NS != xmlstream.NSClient {
		return serr("invalid-namespace", "")
	}
	if !stanza.IsStanza(tok.Local) {
		return serr("unsupported-stanza-type", "")
	}
	if ss.sm.enabled {
		ss.sm.in.Add(1)
	}
	lim := ss.srv.Config.Load().Limits
	if !ss.rate.Allow(start, lim.C2SStanzaRate, lim.C2SStanzaBurst) {
		// Backpressure: stop reading from this client for one token's worth of time.
		time.Sleep(time.Duration(float64(time.Second) / lim.C2SStanzaRate))
		start = time.Now() // throttling is policy, not processing latency
	}
	st, err := stanza.Build(tok, ss.jid, ss.lang, ss.outer)
	if err == stanza.ErrJIDMalformed {
		ss.reply(st, stanza.JIDMalformed)
		return nil
	}
	if err != nil {
		return serr("not-well-formed", "")
	}
	srv := ss.srv
	switch st.Name {
	case "iq":
		if st.ID == "" || (st.Type != "get" && st.Type != "set" && st.Type != "result" && st.Type != "error") {
			ss.reply(st, stanza.BadRequest)
			return nil
		}
		if st.To.IsZero() {
			st.To = ss.jid.Bare() // RFC 6120 §10.3.3: handled on behalf of the account
		}
	case "message":
		if st.To.IsZero() {
			st.To = ss.jid.Bare() // RFC 6120 §10.3.1
		}
	case "presence":
		if st.To.IsZero() {
			ss.onBroadcastPresence(st)
			srv.Metrics.Ingress.Since(start)
			return nil
		}
		if isSubscription(st.Type) {
			ss.onOutboundSubscription(st)
			srv.Metrics.Ingress.Since(start)
			return nil
		}
		if st.Type == "probe" {
			srv.Metrics.Ingress.Since(start)
			return nil // clients do not send probes
		}
		ss.noteDirected(st)
	}
	if !st.To.Bare().Equal(ss.jid.Bare()) && srv.blocks(ss.jid.Bare(), st.To) {
		ss.refuseBlocked(st)
		srv.Metrics.Ingress.Since(start)
		return nil
	}
	srv.Router.Route(st)
	if st.Name == "message" {
		ss.sentCarbons(st)
	}
	srv.Metrics.Ingress.Since(start)
	return nil
}

// reply sends a stanza error for st back to this session.
func (ss *session) reply(st *stanza.Stanza, cond string) {
	from := st.To
	if from.IsZero() {
		from = jid.MustParse(ss.domain)
	}
	if e := st.ErrorReply(from, stanza.ErrorType(cond), cond, ""); e != nil {
		e.To = ss.jid
		ss.Deliver(e)
	}
}

// --- router.Session ---

func (ss *session) JID() jid.JID    { return ss.jid }
func (ss *session) Priority() int   { return int(ss.priority.Load()) }
func (ss *session) Available() bool { return ss.available.Load() }

// Deliver queues a stanza without blocking. A full queue means the client
// is not reading fast enough: its connection is closed rather than letting
// it hold up senders. With stream management the stanzas stay queued for
// resumption; without it they are lost.
func (ss *session) Deliver(st *stanza.Stanza) bool {
	sm := &ss.sm
	sm.mu.Lock()
	if sm.ended {
		sm.mu.Unlock()
		return false
	}
	l := ss.ln.Load()
	kept := sm.enabled
	if kept {
		if len(sm.unacked) >= ss.srv.Config.Load().Stream.SMMaxQueue {
			parked := sm.parked
			sm.noResume = true
			sm.mu.Unlock()
			ss.log.Warn("stream management queue full; ending session")
			if parked {
				go ss.expire()
			} else {
				l.close()
			}
			return false
		}
		sm.unacked = append(sm.unacked, st)
		if sm.parked {
			sm.mu.Unlock()
			return true
		}
	}
	select {
	case <-l.done:
		sm.mu.Unlock()
		return kept
	default:
	}
	select {
	case l.out <- outItem{st: st, at: time.Now()}:
		sm.mu.Unlock()
		return true
	default:
	}
	sm.mu.Unlock()
	ss.log.Warn("outbound queue full; closing connection to slow client")
	l.close()
	return kept
}

// queueRaw queues a nonza behind what is already queued.
func (ss *session) queueRaw(b []byte) {
	l := ss.ln.Load()
	select {
	case l.out <- outItem{raw: b}:
	default:
		l.close()
	}
}

// Kick ends the session with a stream error. Safe from any goroutine. A
// kicked session cannot be resumed; a parked one ends at once.
func (ss *session) Kick(cond string) { ss.kick(cond, "") }

func (ss *session) kick(cond, text string) {
	sm := &ss.sm
	sm.mu.Lock()
	sm.noResume = true
	parked := sm.parked
	sm.mu.Unlock()
	if parked {
		ss.expire()
		return
	}
	ss.terminate(cond, text)
}

// terminate sends an optional stream error and the stream close, then
// disconnects. Once the writer runs, everything goes through its queue so the
// error follows any stanzas already queued.
func (ss *session) terminate(cond, text string) {
	l := ss.ln.Load()
	l.final.Store(true)
	if l.writerRunning.Load() {
		select {
		case l.out <- outItem{close: true, cond: cond, text: text}:
			// The writer closes the connection; make sure the reader is
			// unblocked even if the client never reads.
			time.AfterFunc(writeTimeout, l.close)
		default:
			l.close()
		}
		return
	}
	l.write(closeBytes(l.framed, cond, text))
	l.close()
}

func closeBytes(framed bool, cond, text string) []byte {
	var b []byte
	if cond != "" {
		if framed {
			b = append(b, "<stream:error xmlns:stream='http://etherx.jabber.org/streams'>"...)
		} else {
			b = append(b, "<stream:error>"...)
		}
		b = append(b, "<"+cond+" xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>"...)
		if text != "" {
			b = append(b, "<text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>"...)
			b = xmlstream.EscapeText(b, text)
			b = append(b, "</text>"...)
		}
		b = append(b, "</stream:error>"...)
	}
	if framed {
		return append(b, "<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>"...)
	}
	return append(b, "</stream:stream>"...)
}

func (ss *session) closeConn() { ss.ln.Load().close() }

// cleanup runs once when the reader is done with l. A resumable session
// whose connection dropped is parked; otherwise the writer first flushes
// what is queued, including a stream error the reader just sent, and the
// session ends.
func (ss *session) cleanup(l *link) {
	defer close(l.readerDone)
	ss.srv.forget(ss)
	if ss.bound.Load() && !l.final.Load() && ss.resumable() {
		l.close()
		if l.writerRunning.Load() {
			select {
			case <-l.writerDone:
			case <-time.After(writeTimeout):
			}
		}
		if ss.park(l) {
			return
		}
	}
	if l.writerRunning.Load() {
		ss.terminate("", "") // no effect if a close is already queued
		select {
		case <-l.writerDone:
		case <-time.After(writeTimeout):
		}
	}
	l.close()
	if ss.bound.Load() {
		ss.end()
	}
}

func (ss *session) resumable() bool {
	ss.sm.mu.Lock()
	defer ss.sm.mu.Unlock()
	return ss.sm.id != ""
}

// end removes a bound session for good: other resources and contacts see it
// go, and stanzas the client never acknowledged are dealt with.
func (ss *session) end() {
	srv := ss.srv
	srv.Router.Table.Unbind(ss)
	sm := &ss.sm
	sm.mu.Lock()
	if sm.ended {
		sm.mu.Unlock()
		return
	}
	sm.ended, sm.parked = true, false
	q := sm.unacked
	sm.unacked = nil
	if sm.ackTimer != nil {
		sm.ackTimer.Stop()
	}
	if sm.expiry != nil {
		sm.expiry.Stop()
	}
	id := sm.id
	sm.mu.Unlock()
	if id != "" {
		srv.resumable.CompareAndDelete(id, ss)
	}
	srv.Metrics.Sessions.Dec()
	if ss.available.Swap(false) {
		// RFC 6121 §4.5.4: the server generates unavailable presence.
		e := xmlstream.NewElement(xmlstream.NSClient, "presence", "type", "unavailable", "from", ss.jid.String())
		un := stanza.FromElement(e)
		ss.broadcastOwn(un, false) // the session is gone
		ss.presenceToContacts(un, false)
	}
	ss.unavailableToDirected()
	ss.failUnacked(q)
	ss.log.Info("session closed")
}

// --- output ---

// writeNow writes synchronously. Only the reader goroutine calls it, and
// only before the writer starts.
func (ss *session) writeNow(b []byte) error { return ss.ln.Load().write(b) }

func (ss *session) startWriter(l *link) {
	l.writerRunning.Store(true)
	go ss.writer(l)
}

// writer drains l's queue. On TCP it coalesces everything that is queued
// into one write (one TLS record and syscall); WebSocket needs one frame
// per element (RFC 7395 §3.3.3).
func (ss *session) writer(l *link) {
	defer close(l.writerDone)
	var buf []byte
	var stamps []time.Time
	for {
		var it outItem
		select {
		case it = <-l.out:
		case <-l.done:
			return
		}
		buf, stamps = buf[:0], stamps[:0]
		closing := false
		for {
			if it.close {
				buf = append(buf, closeBytes(l.framed, it.cond, it.text)...)
				closing = true
			} else if it.raw != nil {
				buf = append(buf, it.raw...)
			} else {
				if l.framed {
					buf = it.st.AppendFramed(buf)
				} else {
					buf = append(buf, it.st.Raw...)
				}
				stamps = append(stamps, it.at)
			}
			if l.framed || closing || len(buf) >= maxBatchBytes {
				break
			}
			select {
			case it = <-l.out:
				continue
			default:
			}
			break
		}
		request := len(stamps) > 0 && ss.wrote(l, len(stamps))
		if request && !l.framed && !closing {
			buf = append(buf, smRequest...)
		}
		if err := l.write(buf); err != nil {
			l.close()
			return
		}
		if request && l.framed && !closing {
			if err := l.write(smRequest); err != nil {
				l.close()
				return
			}
		}
		now := time.Now()
		for _, t := range stamps {
			ss.srv.Metrics.Egress.Record(now.Sub(t))
		}
		if closing {
			l.close()
			return
		}
		if cap(buf) > 4*maxBatchBytes {
			buf = nil // do not pin a large buffer after a burst
		}
	}
}

// --- helpers ---

func parsePriority(st *stanza.Stanza) int32 {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return 0
	}
	p := e.Child(xmlstream.NSClient, "priority")
	if p == nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(p.Text()))
	if err != nil || n < -128 || n > 127 {
		return 0
	}
	return int32(n)
}
