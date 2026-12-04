package c2s

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/coder/websocket"

	"xmppd/internal/xmlstream"
)

// wsTransport adapts a WebSocket connection: each read message is a frame
// holding one XML element (RFC 7395 §3.3.3).
type wsTransport struct {
	c      *websocket.Conn
	ctx    context.Context
	cancel context.CancelFunc
	cur    io.Reader
}

func (w *wsTransport) Read(p []byte) (int, error) {
	for {
		if w.cur == nil {
			typ, r, err := w.c.Reader(w.ctx)
			if err != nil {
				if websocket.CloseStatus(err) != -1 {
					return 0, io.EOF
				}
				return 0, err
			}
			if typ != websocket.MessageText {
				return 0, errors.New("binary WebSocket frames are not allowed")
			}
			w.cur = r
		}
		n, err := w.cur.Read(p)
		if err == io.EOF {
			w.cur = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *wsTransport) write(b []byte) error {
	ctx, cancel := context.WithTimeout(w.ctx, writeTimeout)
	defer cancel()
	return w.c.Write(ctx, websocket.MessageText, b)
}

func (w *wsTransport) close() {
	w.c.Close(websocket.StatusNormalClosure, "")
	w.cancel()
}

func (srv *Server) serveWebSocket(w http.ResponseWriter, r *http.Request) {
	if !srv.originAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols: []string{"xmpp"},
		// Origins are checked above against the configured allow-list.
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	if c.Subprotocol() != "xmpp" { // RFC 7395 §3.1
		c.Close(websocket.StatusProtocolError, "the xmpp subprotocol is required")
		return
	}
	lim := srv.decoderLimits()
	c.SetReadLimit(int64(lim.MaxElementBytes) + 1024)

	addr, _ := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if addr == nil {
		addr = &net.TCPAddr{}
	}
	ss := srv.newSession(addr)
	if !srv.admit(ss.ip) {
		c.Close(websocket.StatusPolicyViolation, "connection refused")
		return
	}
	defer srv.conns.Release(ss.ip)
	if !srv.track(ss) {
		c.Close(websocket.StatusGoingAway, "shutting down")
		return
	}
	defer srv.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	l := ss.ln.Load()
	l.ws = &wsTransport{c: c, ctx: ctx, cancel: cancel}
	l.framed, ss.secure = true, true // the HTTPS listener already provides TLS
	l.tls = r.TLS
	l.dec = xmlstream.NewDecoder(l.ws, xmlstream.ModeFramed, lim)
	ss.run()
}

// onFraming handles RFC 7395 <open/> and <close/>.
func (ss *session) onFraming(tok *xmlstream.Token) error {
	switch tok.Local {
	case "open":
		if err := ss.checkOpen(tok, tok.AttrString("version")); err != nil {
			return err
		}
		if err := ss.sendHeader(); err != nil {
			return err
		}
		return ss.sendFeatures()
	case "close":
		return errClose
	}
	return serr("unsupported-stanza-type", "")
}

// originAllowed permits non-browser clients (no Origin), same-origin pages,
// and origins in web.allowed_origins.
func (srv *Server) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	return slices.ContainsFunc(srv.Config.Load().Web.AllowedOrigins, func(o string) bool { return strings.EqualFold(o, origin) })
}

// serveHostMeta implements XEP-0156 discovery of the WebSocket endpoint.
func (srv *Server) serveHostMeta(w http.ResponseWriter, r *http.Request) {
	ws := "wss://" + r.Host + "/xmpp-websocket"
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "max-age=3600")
	if strings.HasSuffix(r.URL.Path, ".json") {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"links": []map[string]string{{"rel": "urn:xmpp:alt-connections:websocket", "href": ws}},
		})
		return
	}
	w.Header().Set("Content-Type", "application/xrd+xml")
	b := []byte("<?xml version='1.0' encoding='utf-8'?>\n<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'>\n  <Link rel='urn:xmpp:alt-connections:websocket' href='")
	b = xmlstream.EscapeAttr(b, ws)
	b = append(b, "'/>\n</XRD>\n"...)
	w.Write(b)
}
