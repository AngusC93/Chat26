package mam

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

const (
	nsClient  = "jabber:client"
	nsData    = "jabber:x:data"
	nsRSM     = "http://jabber.org/protocol/rsm"
	nsForward = "urn:xmpp:forward:0"
	nsDelay   = "urn:xmpp:delay"

	DefaultPage = 50
	MaxPage     = 250
)

// Features are the disco#info features of an archive.
var Features = []string{NS, NSExtended}

const stampFormat = "2006-01-02T15:04:05.000000Z"

// Handle answers a MAM iq (query form, query, or metadata) for archive,
// sending results and the response with deliver. from is the archive's
// address. It reports false if q is not a MAM request.
func Handle(ctx context.Context, w *Writer, archive string, from jid.JID, st *stanza.Stanza, q *xmlstream.Element, deliver func(*stanza.Stanza)) bool {
	if q.Space != NS {
		return false
	}
	fail := func(cond, text string) {
		if e := st.ErrorReply(from, stanza.ErrorType(cond), cond, text); e != nil {
			e.To = st.From
			deliver(e)
		}
	}
	switch {
	case q.Local == "query" && st.Type == "get":
		deliver(stanza.IQResult(st, from, xmlstream.NewElement(NS, "query").Add(queryForm())))
	case q.Local == "metadata" && st.Type == "get":
		first, last, err := w.Bounds(ctx, archive)
		if err != nil {
			fail(stanza.InternalServerError, "")
			return true
		}
		m := xmlstream.NewElement(NS, "metadata")
		if first != nil {
			m.Add(xmlstream.NewElement(NS, "start", "id", first.ID, "timestamp", first.At.UTC().Format(time.RFC3339)),
				xmlstream.NewElement(NS, "end", "id", last.ID, "timestamp", last.At.UTC().Format(time.RFC3339)))
		}
		deliver(stanza.IQResult(st, from, m))
	case q.Local == "query" && st.Type == "set":
		query, flip, err := parse(q)
		if err != nil {
			fail(stanza.BadRequest, err.Error())
			return true
		}
		query.Archive = archive
		for _, ref := range []string{query.AfterID, query.BeforeID} {
			if ref == "" {
				continue
			}
			if found, _, err := w.Query(ctx, Query{Archive: archive, IDs: []string{ref}, Max: 1}); err != nil || len(found) == 0 {
				fail(stanza.ItemNotFound, "No message with that id in the archive")
				return true
			}
		}
		entries, complete, err := w.Query(ctx, query)
		if err != nil {
			fail(stanza.InternalServerError, "")
			return true
		}
		order := entries
		if flip {
			order = slices.Clone(entries)
			slices.Reverse(order)
		}
		qid := q.Attr("queryid")
		for _, e := range order {
			msg, err := xmlstream.ParseElement(e.Stanza, nsClient, nil)
			if err != nil {
				continue
			}
			res := xmlstream.NewElement(NS, "result", "id", e.ID)
			if qid != "" {
				res.SetAttr("queryid", qid)
			}
			res.Add(xmlstream.NewElement(nsForward, "forwarded").Add(
				xmlstream.NewElement(nsDelay, "delay", "stamp", e.At.UTC().Format(stampFormat)), msg))
			out := xmlstream.NewElement(nsClient, "message", "from", from.String(), "to", st.From.String(), "id", NewID()).Add(res)
			deliver(stanza.FromElement(out))
		}
		fin := xmlstream.NewElement(NS, "fin")
		if complete {
			fin.SetAttr("complete", "true")
		}
		set := xmlstream.NewElement(nsRSM, "set")
		if len(order) > 0 {
			set.Add(xmlstream.NewElement(nsRSM, "first").AddText(order[0].ID),
				xmlstream.NewElement(nsRSM, "last").AddText(order[len(order)-1].ID))
		}
		deliver(stanza.IQResult(st, from, fin.Add(set)))
	default:
		fail(stanza.FeatureNotImplemented, "")
	}
	return true
}

func queryForm() *xmlstream.Element {
	x := xmlstream.NewElement(nsData, "x", "type", "form").Add(
		xmlstream.NewElement(nsData, "field", "type", "hidden", "var", "FORM_TYPE").Add(xmlstream.NewElement(nsData, "value").AddText(NS)))
	for _, f := range [][2]string{{"with", "jid-single"}, {"start", "text-single"}, {"end", "text-single"},
		{"before-id", "text-single"}, {"after-id", "text-single"}, {"ids", "text-multi"}} {
		x.Add(xmlstream.NewElement(nsData, "field", "var", f[0], "type", f[1]))
	}
	return x
}

type parseError string

func (e parseError) Error() string { return string(e) }

// parse reads the data form and result set of a query.
func parse(q *xmlstream.Element) (Query, bool, error) {
	var query Query
	if x := q.Child(nsData, "x"); x != nil {
		for _, f := range x.Elements() {
			if f.Local != "field" {
				continue
			}
			var vals []string
			for _, v := range f.Elements() {
				if v.Local == "value" {
					vals = append(vals, strings.TrimSpace(v.Text()))
				}
			}
			val := ""
			if len(vals) > 0 {
				val = vals[0]
			}
			switch f.Attr("var") {
			case "FORM_TYPE":
				if val != NS {
					return query, false, parseError("unsupported FORM_TYPE")
				}
			case "with":
				if val == "" {
					continue
				}
				j, err := jid.Parse(val)
				if err != nil {
					return query, false, parseError("invalid 'with'")
				}
				query.With = j.String()
			case "start", "end":
				if val == "" {
					continue
				}
				t, err := time.Parse(time.RFC3339, val)
				if err != nil {
					return query, false, parseError("invalid timestamp")
				}
				if f.Attr("var") == "start" {
					query.Start = t
				} else {
					query.End = t
				}
			case "after-id":
				query.AfterID = val
			case "before-id":
				query.BeforeID = val
			case "ids":
				query.IDs = append([]string{}, vals...)
			}
		}
	}
	query.Max = DefaultPage
	if set := q.Child(nsRSM, "set"); set != nil {
		if m := set.Child(nsRSM, "max"); m != nil {
			n, err := strconv.Atoi(strings.TrimSpace(m.Text()))
			if err != nil || n < 0 {
				return query, false, parseError("invalid max")
			}
			query.Max = n
		}
		if a := set.Child(nsRSM, "after"); a != nil {
			query.AfterID = strings.TrimSpace(a.Text())
		}
		if b := set.Child(nsRSM, "before"); b != nil {
			if id := strings.TrimSpace(b.Text()); id != "" {
				query.BeforeID = id
			} else {
				query.Last = true
			}
		}
	}
	if query.Max > MaxPage {
		query.Max = MaxPage
	}
	if query.Max == 0 {
		query.Max = 1 // counting is not offered; a page of one is close
	}
	return query, q.Child(NS, "flip-page") != nil, nil
}
