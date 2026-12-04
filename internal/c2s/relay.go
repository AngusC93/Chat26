package c2s

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/relay"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// The web client's relay to other servers (internal/relay): tickets are
// asked for over the user's own session, and relayed connections end with
// the user's sessions (bans, directory removal, an administrator).

// relayPrefix marks relayed connections in the Sessions list, as the
// resource of a pseudo full JID.
const relayPrefix = "relay-"

// relayTicket answers <ticket xmlns='urn:xmppd:relay:0'/> from a local user.
func (srv *Server) relayTicket(st *stanza.Stanza, child *xmlstream.Element) {
	if st.Type != "set" || child.Local != "ticket" {
		srv.replyError(st, stanza.BadRequest)
		return
	}
	// Only this server's own signed-in users get tickets.
	if !srv.servesDomain(st.From.Domain()) || st.From.Local() == "" || st.From.Resource() == "" {
		srv.replyError(st, stanza.Forbidden)
		return
	}
	d := relay.Dest{Domain: child.Attr("domain"), Host: child.Attr("host"), DirectTLS: child.Attr("tls") == "direct"}
	if p := child.Attr("port"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			srv.replyError(st, stanza.BadRequest)
			return
		}
		d.Port = n
	}
	t, err := srv.Relay.Issue(st.From.Bare().String(), d)
	if err != nil {
		cond := stanza.InternalServerError
		switch {
		case errors.Is(err, relay.ErrDisabled):
			cond = stanza.ServiceUnavailable
		case errors.Is(err, relay.ErrBadDest):
			cond = stanza.BadRequest
		case errors.Is(err, relay.ErrNotAllowed):
			cond = stanza.NotAllowed
		case errors.Is(err, relay.ErrLimit):
			cond = stanza.ResourceConstraint
		}
		if e := st.ErrorReply(st.To, stanza.ErrorType(cond), cond, err.Error()); e != nil {
			srv.Router.DeliverTo(st.From, e)
		}
		return
	}
	q := xmlstream.NewElement(relay.NS, "ticket", "id", t, "expires", strconv.Itoa(int(relay.TicketTTL/time.Second)))
	srv.Router.DeliverTo(st.From, stanza.IQResult(st, st.To, q))
}

// relayAdmit refuses relayed connections from banned accounts and addresses.
func (srv *Server) relayAdmit(user string, ip netip.Addr) error {
	if srv.Bans == nil {
		return nil
	}
	if srv.Bans.IP(ip) != nil {
		return errors.New("this address is banned")
	}
	if srv.Bans.Account(strings.ToLower(user)) != nil {
		return errors.New("this account is suspended")
	}
	return nil
}

// relaySessions lists relayed connections for the admin console.
func (srv *Server) relaySessions() []SessionInfo {
	var out []SessionInfo
	for _, c := range srv.Relay.List() {
		out = append(out, SessionInfo{JID: c.User + "/" + relayPrefix + c.ID, IP: c.IP.String(), Transport: "relay",
			State: "active", Relay: c.Dest, ConnectedFor: time.Since(c.Started).Round(time.Second).String()})
	}
	return out
}

// kickRelay ends a relayed connection named by its pseudo full JID.
func (srv *Server) kickRelay(j jid.JID, reason string) bool {
	id, ok := strings.CutPrefix(j.Resource(), relayPrefix)
	if !ok || srv.Relay == nil {
		return false
	}
	for _, c := range srv.Relay.List() {
		if c.ID == id && strings.EqualFold(c.User, j.Bare().String()) {
			return srv.Relay.Close(id, reason)
		}
	}
	return false
}
