package c2s

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"xmppd/internal/fast"
	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Client access management (XEP-0494): users list the apps that can reach
// their account, and revoke them.
const nsCAM = "urn:xmpp:cam:0"

// clientAgent is who signed a session in and how.
type clientAgent struct {
	ID       string // the SASL2 user-agent id, if given
	Software string
	Device   string
	Mech     string // the SASL mechanism used
}

// camClient is one entry of the listing: a user agent, with its sessions and
// FAST tokens.
type camClient struct {
	id                  string
	sessions            []*session
	tokens              []fast.Token
	first, last         time.Time
	software, device    string
	password, fast, sso bool
}

// camID names a user agent, or a session without one, without revealing the
// client's own identifier.
func camID(bare, agent string) string {
	h := sha256.Sum256([]byte("cam\x00" + bare + "\x00" + agent))
	return hex.EncodeToString(h[:9])
}

func (srv *Server) camClients(ctx context.Context, bare string) ([]*camClient, error) {
	by := map[string]*camClient{}
	get := func(id string) *camClient {
		c := by[id]
		if c == nil {
			c = &camClient{id: id}
			by[id] = c
		}
		return c
	}
	for _, r := range srv.Router.Table.All() {
		ss, ok := r.(*session)
		if !ok || ss.jid.Bare().String() != bare {
			continue
		}
		id := camID(bare, ss.agent.ID)
		if ss.agent.ID == "" {
			id = camID(bare, "session:"+ss.id)
		}
		c := get(id)
		c.sessions = append(c.sessions, ss)
		if c.first.IsZero() || ss.started.Before(c.first) {
			c.first = ss.started
		}
		c.last = time.Now()
		c.software, c.device = cmpOr(c.software, ss.agent.Software), cmpOr(c.device, ss.agent.Device)
		switch m := ss.agent.Mech; {
		case m == mechOAuthBearer:
			c.sso = true
		case m == mechHTNone || m == mechHTExpr:
			c.fast = true
		default:
			c.password = true
		}
	}
	if srv.FAST != nil {
		toks, err := srv.FAST.List(ctx, bare)
		if err != nil {
			return nil, err
		}
		for _, t := range toks {
			c := get(camID(bare, t.Agent))
			c.tokens = append(c.tokens, t)
			c.fast = true
			if c.first.IsZero() || t.Created.Before(c.first) {
				c.first = t.Created
			}
			if t.Created.After(c.last) {
				c.last = t.Created // tokens rotate as they are used
			}
		}
	}
	out := make([]*camClient, 0, len(by))
	for _, c := range by {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b *camClient) int { return b.last.Compare(a.last) })
	return out, nil
}

func (srv *Server) camIQ(st *stanza.Stanza, q *xmlstream.Element) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bare := st.From.Bare().String()
	clients, err := srv.camClients(ctx, bare)
	if err != nil {
		srv.Log.Error("listing clients", "user", bare, "err", err)
		srv.replyError(st, stanza.InternalServerError)
		return
	}
	switch {
	case q.Local == "list" && st.Type == "get":
		out := xmlstream.NewElement(nsCAM, "clients")
		for _, c := range clients {
			e := xmlstream.NewElement(nsCAM, "client", "id", c.id,
				"connected", pick(len(c.sessions) > 0, "true", "false"),
				"type", pick(len(c.sessions) > 0, "session", "access"))
			e.Add(xmlstream.NewElement(nsCAM, "first-seen").AddText(c.first.UTC().Format(time.RFC3339)))
			e.Add(xmlstream.NewElement(nsCAM, "last-seen").AddText(c.last.UTC().Format(time.RFC3339)))
			auth := xmlstream.NewElement(nsCAM, "auth")
			if c.password {
				auth.Add(xmlstream.NewElement(nsCAM, "password"))
			}
			if c.sso {
				auth.Add(xmlstream.NewElement(nsCAM, "grant"))
			}
			if c.fast {
				auth.Add(xmlstream.NewElement(nsCAM, "fast"))
			}
			e.Add(auth, xmlstream.NewElement(nsCAM, "permission", "status", "unrestricted"))
			if c.software != "" || c.device != "" {
				ua := xmlstream.NewElement(nsCAM, "user-agent")
				if c.software != "" {
					ua.Add(xmlstream.NewElement(nsCAM, "software").AddText(c.software))
				}
				if c.device != "" {
					ua.Add(xmlstream.NewElement(nsCAM, "device").AddText(c.device))
				}
				e.Add(ua)
			}
			out.Add(e)
		}
		srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, out))
	case q.Local == "revoke" && st.Type == "set":
		i := slices.IndexFunc(clients, func(c *camClient) bool { return c.id == q.Attr("id") })
		if i < 0 {
			srv.replyError(st, stanza.ItemNotFound)
			return
		}
		c := clients[i]
		for _, t := range c.tokens {
			if err := srv.FAST.Delete(ctx, bare, t.ID); err != nil {
				srv.Log.Error("revoking a FAST token", "user", bare, "err", err)
				srv.replyError(st, stanza.InternalServerError)
				return
			}
		}
		// Answer first: the requester may be revoking its own session.
		if c.password {
			// It can sign in again with the password: only changing that ends
			// its access. Its sessions and tokens are gone all the same.
			srv.replyErrorApp(st, stanza.ServiceUnavailable, "", xmlstream.NewElement(nsCAM, "password-reset-required"))
		} else {
			srv.Router.DeliverTo(st.From, stanza.IQResult(st, jid.JID{}, nil))
		}
		for _, ss := range c.sessions {
			ss.log.Info("session ended: access revoked by the account owner")
			ss.kick("not-authorized", "Access revoked from another of your clients.")
		}
		if srv.Audit != nil {
			srv.Audit(bare, "xmpp.revoke_client", bare, map[string]any{"client": c.id, "software": c.software})
		}
	default:
		srv.replyError(st, stanza.BadRequest)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// clip returns e's text, trimmed and at most n bytes, or "" for no element.
func clip(e *xmlstream.Element, n int) string {
	if e == nil {
		return ""
	}
	s := strings.TrimSpace(e.Text())
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
