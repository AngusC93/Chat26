package c2s

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"strconv"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// External service discovery (XEP-0215): the STUN and TURN servers clients
// use for calls, with short-lived TURN credentials.
const nsExtDisco = "urn:xmpp:extdisco:2"

// extDisco answers <services/> and <credentials/> from this server's users.
func (srv *Server) extDisco(st *stanza.Stanza, q *xmlstream.Element) {
	if st.From.Local() == "" || !srv.servesDomain(st.From.Domain()) {
		srv.replyError(st, stanza.Forbidden) // users of this server only
		return
	}
	cfg := srv.Config.Load().External
	now := time.Now()
	switch q.Local {
	case "services":
		out := xmlstream.NewElement(nsExtDisco, "services")
		want := q.Attr("type")
		for _, s := range cfg.Services {
			if want != "" && s.Type != want {
				continue
			}
			for _, e := range srv.serviceElements(s, st.From.Bare().String(), cfg.TTL(), now) {
				out.Add(e)
			}
		}
		if want != "" {
			out.SetAttr("type", want)
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, out))
	case "credentials":
		req := q.Child(nsExtDisco, "service")
		if req == nil {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		port, _ := strconv.Atoi(req.Attr("port"))
		for _, s := range cfg.Services {
			if s.Host != req.Attr("host") || s.Type != req.Attr("type") || (port != 0 && port != s.DefaultPort()) {
				continue
			}
			out := xmlstream.NewElement(nsExtDisco, "credentials")
			for _, e := range srv.serviceElements(s, st.From.Bare().String(), cfg.TTL(), now) {
				out.Add(e)
			}
			srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, out))
			return
		}
		srv.replyError(st, stanza.ItemNotFound)
	default:
		srv.replyError(st, stanza.BadRequest)
	}
}

// serviceElements describes one configured server: one element per
// transport, with credentials for TURN.
func (srv *Server) serviceElements(s config.ExternalService, user string, ttl time.Duration, now time.Time) []*xmlstream.Element {
	transports := []string{s.Transport}
	switch {
	case s.Transport != "":
	case s.Type == "turns":
		transports = []string{"tcp"}
	default:
		transports = []string{"udp", "tcp"}
	}
	var username, password, expires string
	if s.Type != "stun" {
		if srv.Sealer == nil {
			return nil
		}
		secret, err := srv.Sealer.Open(s.Secret, "external_services.services["+s.Host+"].secret")
		if err != nil {
			srv.Log.Error("opening a TURN shared secret", "host", s.Host, "err", err)
			return nil
		}
		username, password = TURNCredentials(secret, user, now.Add(ttl))
		expires = now.Add(ttl).UTC().Format(time.RFC3339)
	}
	var out []*xmlstream.Element
	for _, t := range transports {
		e := xmlstream.NewElement(nsExtDisco, "service", "type", s.Type, "host", s.Host,
			"port", strconv.Itoa(s.DefaultPort()), "transport", t)
		if username != "" {
			e.SetAttr("username", username)
			e.SetAttr("password", password)
			e.SetAttr("expires", expires)
			e.SetAttr("restricted", "1")
		}
		out = append(out, e)
	}
	return out
}

// TURNCredentials derives credentials that expire at until, in the TURN REST
// API form TURN servers such as coturn check with their shared secret
// (use-auth-secret): username "<unix expiry>:<user>", password
// base64(HMAC-SHA1(secret, username)). HMAC-SHA-1 is what those servers use;
// it remains an approved MAC.
func TURNCredentials(secret, user string, until time.Time) (username, password string) {
	username = strconv.FormatInt(until.Unix(), 10) + ":" + user
	m := hmac.New(sha1.New, []byte(secret))
	m.Write([]byte(username))
	return username, base64.StdEncoding.EncodeToString(m.Sum(nil))
}
