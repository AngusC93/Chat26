package router

import (
	"xmppd/internal/jid"
	"xmppd/internal/obs"
	"xmppd/internal/stanza"
)

// Local handles stanzas the server answers itself.
type Local interface {
	// Server handles stanzas addressed to a served domain (or domain/resource).
	Server(s *stanza.Stanza)
	// Account handles iq and presence addressed to a local user's bare JID,
	// which the server processes on the user's behalf (roster, vCard, probes).
	Account(s *stanza.Stanza)
	// Offline handles a chat or normal message for a local user with no
	// available resource: it stores it or bounces it (XEP-0160).
	Offline(s *stanza.Stanza)
	// Allow is asked before anything is delivered to a local account. It
	// returns false, after bouncing s if appropriate, when the recipient
	// blocks the sender (XEP-0191).
	Allow(s *stanza.Stanza) bool
}

// Remote sends stanzas to other domains (s2s). A nil Remote makes every
// remote destination unreachable.
type Remote interface {
	// Send queues s for its destination domain without blocking. It returns
	// "" on success, or the stanza error condition to bounce s with (e.g.
	// remote-server-not-found, or policy-violation for a blocked domain).
	// Failures discovered later (a connection that cannot be made) are
	// bounced by the Remote itself.
	Send(s *stanza.Stanza) (errCondition string)
}

// Router applies the delivery rules over a Table.
type Router struct {
	Table  *Table
	Local  Local
	Remote Remote
	// IsLocal reports whether a domain is served by this server.
	IsLocal func(domain string) bool
	// Dropped counts delivery failures caused by full queues.
	Dropped obs.Counter
	// OnMessage, if set, is called after a message is delivered to local
	// sessions (for carbons, XEP-0280).
	OnMessage func(s *stanza.Stanza)
	// OnPresence, if set, sees every available and unavailable presence
	// addressed to a local account, delivered or not (for PEP, XEP-0163).
	OnPresence func(s *stanza.Stanza)
	// Filter, if set, refuses stanzas before routing: they are bounced
	// with not-allowed and FilterText (the file-transfer switch).
	Filter     func(s *stanza.Stanza) bool
	FilterText string
	// Component, if set, returns the handler for a service domain (such
	// as the MUC service), which then gets every stanza addressed to it.
	Component func(domain string) func(s *stanza.Stanza)
	// Archive, if set, sees every message to a local account before it is
	// delivered or stored, and returns it as it should be delivered (with a
	// stanza-id, XEP-0359, when it is archived).
	Archive func(s *stanza.Stanza) *stanza.Stanza
	// Check, if set, vets every message routed or delivered (security
	// labels). It returns ok, or the text to bounce s with as
	// policy-violation; with empty text s is dropped silently.
	Check func(s *stanza.Stanza) (ok bool, text string)
}

// refused applies Check, bouncing or dropping s.
func (r *Router) refused(s *stanza.Stanza) bool {
	if r.Check == nil || s.Name != "message" {
		return false
	}
	ok, text := r.Check(s)
	if ok {
		return false
	}
	if text != "" {
		r.BounceText(s, stanza.PolicyViolation, text)
	}
	return true
}

// Route delivers s. s.To must be set; stanzas without 'to' are handled by the
// sender's session first (RFC 6120 §10.3).
func (r *Router) Route(s *stanza.Stanza) {
	if r.Filter != nil && r.Filter(s) {
		r.BounceText(s, stanza.NotAllowed, r.FilterText)
		return
	}
	if r.refused(s) {
		return
	}
	to := s.To
	if !r.IsLocal(to.Domain()) {
		cond := stanza.RemoteServerNotFound
		if r.Remote != nil {
			cond = r.Remote.Send(s)
		}
		if cond != "" {
			r.Bounce(s, cond)
		}
		return
	}
	if r.Component != nil {
		if h := r.Component(to.Domain()); h != nil {
			h(s)
			return
		}
	}
	if to.Local() != "" && !r.Local.Allow(s) {
		return
	}
	if to.Local() != "" && s.Name == "message" && r.Archive != nil {
		s = r.Archive(s)
	}
	switch {
	case to.Local() == "":
		r.Local.Server(s)
	case to.IsBare():
		r.toBare(s)
	default:
		r.toFull(s)
	}
}

// RFC 6121 §8.5.2: localpart@domain.
func (r *Router) toBare(s *stanza.Stanza) {
	switch s.Name {
	case "message":
		switch s.Type {
		case "groupchat":
			r.Bounce(s, stanza.ServiceUnavailable)
			return
		case "error":
			r.deliverAvailable(s) // silently dropped if nobody is online
			return
		}
		if r.deliverAvailable(s) {
			r.messageDelivered(s)
		} else if s.Type != "headline" {
			r.Local.Offline(s)
		}
	case "presence":
		switch s.Type {
		case "", "unavailable":
			r.presenceSeen(s)
			r.deliverAvailable(s) // directed presence to a bare JID
		default:
			r.Local.Account(s) // subscriptions and probes
		}
	case "iq":
		r.Local.Account(s)
	}
}

// RFC 6121 §8.5.3: localpart@domain/resource.
func (r *Router) toFull(s *stanza.Stanza) {
	if sess := r.Table.Lookup(s.To); sess != nil {
		if s.Name == "presence" {
			if s.Type != "" && s.Type != "unavailable" && s.Type != "error" {
				r.Local.Account(s) // subscription states are bare-JID business
				return
			}
			r.presenceSeen(s)
		}
		if r.deliver(sess, s) && s.Name == "message" {
			r.messageDelivered(s)
		}
		return
	}
	switch s.Name {
	case "message":
		switch s.Type {
		case "", "normal", "chat":
			r.toBare(s)
		case "groupchat":
			r.Bounce(s, stanza.ServiceUnavailable)
		}
		// headline and error to an offline resource are dropped.
	case "presence":
		if s.Type != "" && s.Type != "unavailable" {
			r.Local.Account(s)
		} else {
			r.presenceSeen(s)
		}
	case "iq":
		r.Bounce(s, stanza.ServiceUnavailable)
	}
}

func (r *Router) presenceSeen(s *stanza.Stanza) {
	if r.OnPresence != nil {
		r.OnPresence(s)
	}
}

func (r *Router) messageDelivered(s *stanza.Stanza) {
	if r.OnMessage != nil {
		r.OnMessage(s)
	}
}

// DeliverAvailable delivers a message to the user's available resources, as
// routing to a bare JID does (with carbons). It reports whether anyone
// received it. Local.Offline uses it when the user became available after
// routing decided to store the message.
func (r *Router) DeliverAvailable(s *stanza.Stanza) bool {
	if !r.deliverAvailable(s) {
		return false
	}
	r.messageDelivered(s)
	return true
}

// deliverAvailable delivers s to every available resource with non-negative
// priority. It reports whether anyone received it.
func (r *Router) deliverAvailable(s *stanza.Stanza) bool {
	ok := false
	for _, sess := range r.Table.Resources(s.To) {
		if sess.Available() && sess.Priority() >= 0 {
			ok = r.deliver(sess, s) || ok
		}
	}
	return ok
}

func (r *Router) deliver(sess Session, s *stanza.Stanza) bool {
	if sess.Deliver(s) {
		return true
	}
	r.Dropped.Inc()
	return false
}

// Bounce returns an error to the sender, unless that would loop.
func (r *Router) Bounce(s *stanza.Stanza, condition string) { r.BounceText(s, condition, "") }

// BounceText is Bounce with an explanation.
func (r *Router) BounceText(s *stanza.Stanza, condition, text string) {
	e := s.ErrorReply(s.To, stanza.ErrorType(condition), condition, text)
	if e == nil || s.From.IsZero() {
		return
	}
	r.DeliverTo(s.From, e)
}

// DeliverTo sends a server-generated stanza straight to a local full JID (or
// all resources of a bare JID), bypassing the bounce logic.
func (r *Router) DeliverTo(to jid.JID, s *stanza.Stanza) {
	if r.Check != nil && s.Name == "message" {
		c := *s
		c.To = to
		if ok, _ := r.Check(&c); !ok {
			return // server-generated (archive results): dropped
		}
	}
	if !r.IsLocal(to.Domain()) {
		if r.Remote != nil {
			r.Remote.Send(s)
		}
		return
	}
	if to.IsBare() {
		for _, sess := range r.Table.Resources(to) {
			r.deliver(sess, s)
		}
		return
	}
	if sess := r.Table.Lookup(to); sess != nil {
		r.deliver(sess, s)
	}
}
