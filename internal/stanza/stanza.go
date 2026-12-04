// Package stanza is the immutable unit the router passes between sessions.
//
// A Stanza's Raw bytes are serialized once at ingress, with the
// server-stamped from address and without a top-level xmlns. They inherit the
// content namespace of whichever stream they are written to, so one Stanza can
// be delivered to many sessions (c2s or s2s) without being copied again.
package stanza

import (
	"errors"
	"strings"

	"xmppd/internal/jid"
	"xmppd/internal/xmlstream"
)

// Stanza is immutable once built.
type Stanza struct {
	Name     string // message | presence | iq
	Type     string
	ID       string
	From, To jid.JID // To is zero when absent
	Lang     string
	Raw      []byte
	// Children are the namespaces and names of the first direct children.
	Children []xmlstream.Child
}

// Stanza error conditions (RFC 6120 §8.3.3).
const (
	BadRequest            = "bad-request"
	Conflict              = "conflict"
	FeatureNotImplemented = "feature-not-implemented"
	Forbidden             = "forbidden"
	InternalServerError   = "internal-server-error"
	ItemNotFound          = "item-not-found"
	JIDMalformed          = "jid-malformed"
	NotAcceptable         = "not-acceptable"
	NotAllowed            = "not-allowed"
	NotAuthorized         = "not-authorized"
	PolicyViolation       = "policy-violation"
	RemoteServerNotFound  = "remote-server-not-found"
	RemoteServerTimeout   = "remote-server-timeout"
	ResourceConstraint    = "resource-constraint"
	ServiceUnavailable    = "service-unavailable"
	UndefinedCondition    = "undefined-condition"
)

const nsStanzas = "urn:ietf:params:xml:ns:xmpp-stanzas"

// ErrJIDMalformed is returned by Build when 'to' is not a valid JID.
var ErrJIDMalformed = errors.New("stanza: malformed 'to' address")

// IsStanza reports whether a top-level element is a stanza.
func IsStanza(local string) bool { return local == "message" || local == "presence" || local == "iq" }

// Build creates a Stanza from a decoded top-level element received from
// from's session. The 'from' attribute is replaced with from (RFC 6120 §8.1.2.1),
// an explicit top-level xmlns is removed, and the stream's xml:lang is added when
// the stanza has none (RFC 6120 §8.1.5). outer are the stream header's prefix
// bindings, copied onto the element if its content uses them.
func Build(tok *xmlstream.Token, from jid.JID, streamLang string, outer []xmlstream.Binding) (*Stanza, error) {
	s := &Stanza{Name: tok.Local, From: from}
	if to := tok.AttrString("to"); to != "" {
		j, err := jid.Parse(to)
		if err != nil {
			s.Type, s.ID = tok.AttrString("type"), tok.AttrString("id")
			return s, ErrJIDMalformed
		}
		s.To = j
	}
	s.Type = tok.AttrString("type")
	s.ID = tok.AttrString("id")
	s.Lang = tok.AttrString("xml:lang")
	if len(tok.Children) > 0 {
		s.Children = append([]xmlstream.Child(nil), tok.Children...)
	}

	raw := tok.Raw
	// A prefixed top-level name (<c:message xmlns:c='jabber:client'>) cannot be
	// rewritten by splicing, because the end tag repeats the prefix. It is legal
	// but essentially never used, so take the slow path.
	if int(tok.HeadEnd) < len(raw) && !startsWithName(raw, tok.Local) {
		return s, s.rebuildViaDOM(tok, streamLang, outer)
	}

	n := len(raw) + len(from.String()) + 16
	if s.Lang == "" && streamLang != "" {
		n += len(streamLang) + 12
	}
	out := make([]byte, 0, n)
	out = append(out, '<')
	out = append(out, tok.Local...)
	for _, a := range tok.Attrs {
		if name := raw[a.Name.Off:a.Name.End]; string(name) == "from" {
			continue
		}
		out = append(out, ' ')
		out = append(out, raw[a.Name.Off:a.Value.End+1]...) // name='value' including quotes
	}
	for _, d := range tok.PrefixDecls {
		out = append(out, ' ')
		out = append(out, raw[d.Off:d.End]...)
	}
	if tok.UsesOuterPrefix {
		for _, b := range outer {
			if b.Prefix != "" {
				out = append(out, " xmlns:"...)
				out = append(out, b.Prefix...)
				out = append(out, "='"...)
				out = xmlstream.EscapeAttr(out, b.URI)
				out = append(out, '\'')
			}
		}
	}
	if !from.IsZero() {
		out = append(out, " from='"...)
		out = xmlstream.EscapeAttr(out, from.String())
		out = append(out, '\'')
	}
	if s.Lang == "" && streamLang != "" {
		s.Lang = streamLang
		out = append(out, " xml:lang='"...)
		out = xmlstream.EscapeAttr(out, streamLang)
		out = append(out, '\'')
	}
	out = append(out, raw[tok.HeadEnd:]...)
	s.Raw = out
	return s, nil
}

func startsWithName(raw []byte, local string) bool {
	if len(raw) < len(local)+2 || raw[0] != '<' || string(raw[1:1+len(local)]) != local {
		return false
	}
	c := raw[1+len(local)]
	return c == ' ' || c == '>' || c == '/' || c == '\t' || c == '\n' || c == '\r'
}

func (s *Stanza) rebuildViaDOM(tok *xmlstream.Token, streamLang string, outer []xmlstream.Binding) error {
	e, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, outer)
	if err != nil {
		return err
	}
	e.Space = xmlstream.NSClient
	if !s.From.IsZero() {
		e.SetAttr("from", s.From.String())
	}
	if s.Lang == "" && streamLang != "" {
		s.Lang = streamLang
		e.SetAttr("xml:lang", streamLang)
	}
	s.Raw = e.Append(nil, xmlstream.NSClient)
	return nil
}

// FromElement builds a server-generated Stanza from a DOM element in jabber:client.
func FromElement(e *xmlstream.Element) *Stanza {
	s := &Stanza{Name: e.Local, Type: e.Attr("type"), ID: e.Attr("id"), Lang: e.Attr("xml:lang")}
	s.From, _ = jid.Parse(e.Attr("from"))
	s.To, _ = jid.Parse(e.Attr("to"))
	for _, c := range e.Elements() {
		if len(s.Children) == xmlstream.MaxChildren {
			break
		}
		s.Children = append(s.Children, xmlstream.Child{NS: c.Space, Local: c.Local})
	}
	ns := e.Space
	if ns == "" {
		ns = xmlstream.NSClient
	}
	s.Raw = e.Append(nil, ns)
	return s
}

// HasChild reports whether a direct child is in namespace ns.
func (s *Stanza) HasChild(ns string) bool {
	for _, c := range s.Children {
		if c.NS == ns {
			return true
		}
	}
	return false
}

// AppendFramed appends Raw with an explicit xmlns='jabber:client', as RFC 7395
// requires for WebSocket, where every frame must be self-contained.
func (s *Stanza) AppendFramed(dst []byte) []byte {
	n := 1 + len(s.Name)
	dst = append(dst, s.Raw[:n]...)
	dst = append(dst, " xmlns='jabber:client'"...)
	return append(dst, s.Raw[n:]...)
}

// ErrorReply builds an error response (RFC 6120 §8.3) to s. from is the
// address the error comes from, usually s.To or the server's domain. It
// returns nil for stanzas that must never be answered with an error: errors
// themselves, and iq results.
func (s *Stanza) ErrorReply(from jid.JID, errType, condition, text string) *Stanza {
	if s.Type == "error" || s.Name == "iq" && s.Type == "result" {
		return nil
	}
	e := xmlstream.NewElement(xmlstream.NSClient, s.Name, "type", "error", "id", s.ID, "from", from.String(), "to", s.From.String())
	errEl := xmlstream.NewElement(xmlstream.NSClient, "error", "type", errType)
	errEl.Add(xmlstream.NewElement(nsStanzas, condition))
	if text != "" {
		errEl.Add(xmlstream.NewElement(nsStanzas, "text").AddText(text))
	}
	e.Add(errEl)
	return FromElement(e)
}

// ErrorType returns the RFC 6120 §8.3.2 error type that usually goes with a condition.
func ErrorType(condition string) string {
	switch condition {
	case BadRequest, JIDMalformed, NotAcceptable, PolicyViolation:
		return "modify"
	case NotAuthorized, Forbidden:
		return "auth"
	case ResourceConstraint:
		return "wait"
	default:
		return "cancel"
	}
}

// IQResult builds an empty result for an iq get/set, optionally with a payload.
func IQResult(req *Stanza, from jid.JID, payload *xmlstream.Element) *Stanza {
	e := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "result", "id", req.ID, "from", from.String(), "to", req.From.String())
	if payload != nil {
		e.Add(payload)
	}
	return FromElement(e)
}

// String is for logs and tests.
func (s *Stanza) String() string { return strings.TrimSpace(string(s.Raw)) }

// WithTo returns a copy of s addressed to 'to'. s must not have a 'to'
// attribute: this splices one in without re-serialising, so one stanza can
// be fanned out to many recipients cheaply.
func WithTo(s *Stanza, to jid.JID) *Stanza {
	n := 1 + len(s.Name)
	raw := make([]byte, 0, len(s.Raw)+len(to.String())+8)
	raw = append(raw, s.Raw[:n]...)
	raw = append(raw, " to='"...)
	raw = xmlstream.EscapeAttr(raw, to.String())
	raw = append(raw, '\'')
	raw = append(raw, s.Raw[n:]...)
	c := *s
	c.To, c.Raw = to, raw
	return &c
}
