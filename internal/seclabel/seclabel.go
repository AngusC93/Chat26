// Package seclabel applies protective markings to messages (XEP-0258
// security labels) and decides who may send and receive each one.
//
// A label names a catalogue entry by id:
//
//	<securitylabel xmlns='urn:xmpp:sec-label:0'>
//	  <displaymarking fgcolor='#ffffff' bgcolor='#1a237e'>PROTECTED</displaymarking>
//	  <label><pspf xmlns='urn:xmppd:pspf:0' id='protected'/></label>
//	</securitylabel>
//
// Only the id counts. The server rewrites the display marking from the
// catalogue, so a client cannot show a marking that differs from the label
// enforced.
package seclabel

import (
	"bytes"
	"errors"
	"fmt"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	NS        = "urn:xmpp:sec-label:0"
	NSCatalog = "urn:xmpp:sec-label:catalog:2"
	NSPSPF    = "urn:xmppd:pspf:0"
)

var (
	ErrUnknown  = errors.New("unknown security label")
	ErrMultiple = errors.New("more than one security label")
	ErrBadLabel = errors.New("malformed security label")
)

// Policy reads the current configuration and directory on every call, so
// changes to either apply at once.
type Policy struct {
	Config    *config.Holder
	Directory *directory.Directory
	// IsLocal reports whether a domain is served here.
	IsLocal func(domain string) bool
}

func (p *Policy) cfg() config.SecurityLabelsConfig {
	if p == nil || p.Config == nil {
		return config.SecurityLabelsConfig{}
	}
	return p.Config.Load().Labels
}

// Enabled reports whether markings are in force.
func (p *Policy) Enabled() bool { return p.cfg().Enabled }

// labelled reports whether a message carries content that is marked:
// body, subject or an attachment. Chat states, receipts and markers are not.
func labelled(st *stanza.Stanza) bool {
	if st.Name != "message" || st.Type == "error" {
		return false
	}
	return bytes.Contains(st.Raw, []byte("<body")) || bytes.Contains(st.Raw, []byte("<subject")) ||
		bytes.Contains(st.Raw, []byte(":body")) || bytes.Contains(st.Raw, []byte("jabber:x:oob")) ||
		bytes.Contains(st.Raw, []byte(NS))
}

// find returns the label element of e, or nil.
func find(e *xmlstream.Element) (*xmlstream.Element, error) {
	var found *xmlstream.Element
	for _, c := range e.Elements() {
		if c.Space == NS && c.Local == "securitylabel" {
			if found != nil {
				return nil, ErrMultiple
			}
			found = c
		}
	}
	return found, nil
}

// idOf returns the catalogue id inside a securitylabel element.
func idOf(sl *xmlstream.Element) (string, error) {
	l := sl.Child(NS, "label")
	if l == nil {
		return "", ErrBadLabel
	}
	p := l.Child(NSPSPF, "pspf")
	if p == nil || p.Attr("id") == "" {
		return "", ErrUnknown
	}
	return p.Attr("id"), nil
}

// Element builds the canonical label for catalogue entry l.
func Element(l config.SecurityLabel) *xmlstream.Element {
	dm := xmlstream.NewElement(NS, "displaymarking")
	if l.FG != "" {
		dm.SetAttr("fgcolor", l.FG)
	}
	if l.BG != "" {
		dm.SetAttr("bgcolor", l.BG)
	}
	dm.AddText(l.Marking)
	return xmlstream.NewElement(NS, "securitylabel").Add(dm,
		xmlstream.NewElement(NS, "label").Add(xmlstream.NewElement(NSPSPF, "pspf", "id", l.ID)))
}

// Normalise checks a message from a local user and returns it with its
// canonical label (the default if it had none) and the label's rank. It
// returns rank -1 and st unchanged when markings are off or the message
// carries nothing marked.
func (p *Policy) Normalise(st *stanza.Stanza) (*stanza.Stanza, int, error) {
	c := p.cfg()
	if !c.Enabled || !labelled(st) {
		return st, -1, nil
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return st, -1, ErrBadLabel
	}
	sl, err := find(e)
	if err != nil {
		return st, -1, err
	}
	id := c.Default
	if sl != nil {
		if id, err = idOf(sl); err != nil {
			return st, -1, err
		}
	}
	rank := c.Rank(id)
	if rank < 0 {
		return st, -1, fmt.Errorf("%w: %q", ErrUnknown, id)
	}
	kept := e.Children[:0]
	for _, n := range e.Children {
		if ce, ok := n.(*xmlstream.Element); ok && ce.Space == NS && ce.Local == "securitylabel" {
			continue
		}
		kept = append(kept, n)
	}
	e.Children = append(kept, Element(c.Labels[rank]))
	out := stanza.FromElement(e)
	out.From, out.To = st.From, st.To
	return out, rank, nil
}

// Rank returns the highest rank of the content a message carries,
// including messages wrapped inside it (carbons, archive results,
// forwards): -1 when markings are off or nothing is marked, the default's
// rank for unlabelled content, and an error for an unknown or malformed
// label.
func (p *Policy) Rank(st *stanza.Stanza) (int, error) {
	c := p.cfg()
	if !c.Enabled || st.Name != "message" || st.Type == "error" || !labelled(st) {
		return -1, nil
	}
	if !bytes.Contains(st.Raw, []byte(NS)) && !bytes.Contains(st.Raw, []byte("urn:xmpp:forward")) {
		return c.Rank(c.Default), nil
	}
	return p.RankRaw(st.Raw)
}

// RankRaw is Rank for a stored or serialised message.
func (p *Policy) RankRaw(raw []byte) (int, error) {
	c := p.cfg()
	if !c.Enabled {
		return -1, nil
	}
	e, err := xmlstream.ParseElement(raw, xmlstream.NSClient, nil)
	if err != nil {
		return -1, ErrBadLabel
	}
	return rankTree(c, e)
}

// content reports whether message element e itself carries marked content.
func content(e *xmlstream.Element) bool {
	for _, c := range e.Elements() {
		switch {
		case c.Local == "body", c.Local == "subject", c.Space == "jabber:x:oob", c.Space == NS:
			return true
		}
	}
	return false
}

func rankTree(c config.SecurityLabelsConfig, e *xmlstream.Element) (int, error) {
	r := -1
	if e.Local == "message" && e.Attr("type") != "error" && content(e) {
		var err error
		if r, err = rankOf(c, e); err != nil {
			return -1, err
		}
	}
	for _, ch := range e.Elements() {
		cr, err := rankTree(c, ch)
		if err != nil {
			return -1, err
		}
		r = max(r, cr)
	}
	return r, nil
}

// Clearance returns the highest rank bare may send and receive. Accounts on
// other servers get the federation maximum (-1 when none).
func (p *Policy) Clearance(bare jid.JID) int {
	c := p.cfg()
	if !c.Enabled {
		return 1 << 30
	}
	if p.IsLocal != nil && !p.IsLocal(bare.Domain()) {
		if c.FederationMax == "" {
			return -1
		}
		return c.Rank(c.FederationMax)
	}
	best := c.Rank(c.Default)
	if c.DefaultClearance != "" {
		best = c.Rank(c.DefaultClearance)
	}
	if p.Directory != nil {
		for _, g := range p.Directory.Load().GroupsOf(bare.Local()) {
			if id, ok := c.ClearanceGroups[g]; ok {
				best = max(best, c.Rank(id))
			}
		}
	}
	return best
}

// Cleared reports whether bare may receive a message of rank.
func (p *Policy) Cleared(bare jid.JID, rank int) bool {
	return rank < 0 || rank <= p.Clearance(bare)
}

// Marking returns the display text for rank.
func (p *Policy) Marking(rank int) string {
	c := p.cfg()
	if rank < 0 || rank >= len(c.Labels) {
		return ""
	}
	return c.Labels[rank].Marking
}

// RefusalText explains a refused message without naming the recipient's
// clearance.
func (p *Policy) RefusalText(rank int) string {
	return "Not cleared for " + p.Marking(rank) + " information"
}

// Catalog builds the XEP-0258 catalogue for bare: the markings they may use.
func (p *Policy) Catalog(bare jid.JID, to string) *xmlstream.Element {
	c := p.cfg()
	cl := p.Clearance(bare)
	cat := xmlstream.NewElement(NSCatalog, "catalog", "to", to, "name", "PSPF", "desc", "Protective markings",
		"restrict", "true")
	for i, l := range c.Labels {
		if i > cl {
			break
		}
		item := xmlstream.NewElement(NSCatalog, "item", "selector", l.Marking)
		if l.ID == c.Default {
			item.SetAttr("default", "true")
		}
		cat.Add(item.Add(Element(l)))
	}
	return cat
}

// ElementRank returns the rank of the label e carries directly (an upload
// request, say), or the default's when it has none; -1 when markings are off.
func (p *Policy) ElementRank(e *xmlstream.Element) (int, error) {
	c := p.cfg()
	if !c.Enabled {
		return -1, nil
	}
	return rankOf(c, e)
}

// IDRank returns the rank of catalogue id: -1 when markings are off or id
// is empty, and len(catalogue) (above every clearance) for an id no longer
// in the catalogue.
func (p *Policy) IDRank(id string) int {
	c := p.cfg()
	if !c.Enabled || id == "" {
		return -1
	}
	if r := c.Rank(id); r >= 0 {
		return r
	}
	return len(c.Labels)
}

// ID returns the catalogue id of rank, or "".
func (p *Policy) ID(rank int) string {
	c := p.cfg()
	if rank < 0 || rank >= len(c.Labels) {
		return ""
	}
	return c.Labels[rank].ID
}

// ProtectDownloads reports whether marked uploads need a download ticket.
func (p *Policy) ProtectDownloads() bool {
	c := p.cfg()
	return c.Enabled && !c.PublicDownloads
}

// rankOf returns the rank of e's own label, or the default's when it has none.
func rankOf(c config.SecurityLabelsConfig, e *xmlstream.Element) (int, error) {
	sl, err := find(e)
	if err != nil {
		return -1, err
	}
	if sl == nil {
		return c.Rank(c.Default), nil
	}
	id, err := idOf(sl)
	if err != nil {
		return -1, err
	}
	r := c.Rank(id)
	if r < 0 {
		return -1, fmt.Errorf("%w: %q", ErrUnknown, id)
	}
	return r, nil
}
