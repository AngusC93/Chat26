package c2s

import (
	"bytes"
	"context"
	"slices"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/pep"
	"xmppd/internal/xmlstream"
)

// Bookmarks compatibility (XEP-0402 §5.3, "#compat"): the PEP node
// urn:xmpp:bookmarks:1 is the source of truth, and legacy clients that use
// Private XML Storage (XEP-0048 over XEP-0049) see and change the same
// bookmarks. Legacy <url/> bookmarks, which the new format cannot hold,
// are kept in private storage.

const (
	nsBookmarks       = "urn:xmpp:bookmarks:1"
	nsLegacyBookmarks = "storage:bookmarks"
	featureBookmarks  = nsBookmarks + "#compat"
	legacyBookmarkKey = nsLegacyBookmarks + " storage"
)

// bookmarksNode is how XEP-0402 §4 says clients create the node.
var bookmarksNode = pep.Node{Name: nsBookmarks, Access: pep.AccessWhitelist, MaxItems: 0}

func truthy(s string) bool { return s == "true" || s == "1" }

// legacyBookmarks returns the storage:bookmarks document for owner: the
// conferences from the PEP node, with the stored legacy URLs. ok is false
// when there is no PEP node, and the stored document is served as it is.
func (srv *Server) legacyBookmarks(ctx context.Context, owner jid.JID, stored *xmlstream.Element) (*xmlstream.Element, bool) {
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		return nil, false
	}
	n := acc.nodes[nsBookmarks]
	var items []pep.Item
	if n != nil {
		items = slices.Clone(n.Items)
	}
	acc.mu.Unlock()
	if n == nil {
		return nil, false
	}
	out := xmlstream.NewElement(nsLegacyBookmarks, "storage")
	for _, it := range items {
		c, err := xmlstream.ParseElement(it.Payload, "", nil)
		if err != nil || c.Space != nsBookmarks || c.Local != "conference" {
			continue
		}
		lc := xmlstream.NewElement(nsLegacyBookmarks, "conference", "jid", it.ID)
		if v := c.Attr("name"); v != "" {
			lc.SetAttr("name", v)
		}
		if truthy(c.Attr("autojoin")) {
			lc.SetAttr("autojoin", "true")
		}
		for _, k := range []string{"nick", "password"} {
			if e := c.Child(nsBookmarks, k); e != nil {
				lc.Add(xmlstream.NewElement(nsLegacyBookmarks, k).AddText(e.Text()))
			}
		}
		out.Add(lc)
	}
	if stored != nil {
		for _, u := range stored.Elements() {
			if u.Space == nsLegacyBookmarks && u.Local == "url" {
				out.Add(u)
			}
		}
	}
	return out, true
}

// syncLegacyBookmarks applies a storage:bookmarks document a legacy client
// stored to the PEP node: new and changed conferences are published, and
// those it no longer lists are retracted, with notifications either way.
func (srv *Server) syncLegacyBookmarks(ctx context.Context, owner jid.JID, doc *xmlstream.Element) {
	acc, err := srv.pepLock(ctx, owner.String())
	if err != nil {
		srv.Log.Error("bookmarks sync", "err", err)
		return
	}
	current := map[string][]byte{}
	if n := acc.nodes[nsBookmarks]; n != nil {
		for _, it := range n.Items {
			current[it.ID] = it.Payload
		}
	}
	acc.mu.Unlock()

	seen := map[string]bool{}
	for _, c := range doc.Elements() {
		if c.Space != nsLegacyBookmarks || c.Local != "conference" {
			continue
		}
		room, err := jid.Parse(c.Attr("jid"))
		if err != nil || room.Local() == "" || !room.IsBare() || seen[room.String()] {
			continue
		}
		seen[room.String()] = true
		payload := conferencePayload(c, current[room.String()])
		if bytes.Equal(payload, current[room.String()]) {
			continue
		}
		it := pep.Item{ID: room.String(), Payload: payload, Published: time.Now().UTC()}
		cfg, err := srv.pepPut(ctx, owner, bookmarksNode, nil, it)
		if err != nil {
			srv.Log.Error("bookmarks sync", "err", err)
			return
		}
		srv.notify(owner, cfg, itemsEvent(nsBookmarks, pepEventItem(it)))
	}
	var gone []string
	for id := range current {
		if !seen[id] {
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return
	}
	slices.Sort(gone)
	cfg, _, err := srv.pepRemove(ctx, owner, nsBookmarks, gone)
	if err != nil {
		srv.Log.Error("bookmarks sync", "err", err)
		return
	}
	srv.notify(owner, cfg, retractEvent(nsBookmarks, gone...))
}

// conferencePayload converts a legacy <conference/> to the new format,
// keeping the <extensions/> of the existing item, which legacy clients
// cannot see.
func conferencePayload(c *xmlstream.Element, existing []byte) []byte {
	out := xmlstream.NewElement(nsBookmarks, "conference")
	if v := c.Attr("name"); v != "" {
		out.SetAttr("name", v)
	}
	if truthy(c.Attr("autojoin")) {
		out.SetAttr("autojoin", "true")
	}
	for _, k := range []string{"nick", "password"} {
		if e := c.Child(nsLegacyBookmarks, k); e != nil && e.Text() != "" {
			out.Add(xmlstream.NewElement(nsBookmarks, k).AddText(e.Text()))
		}
	}
	if existing != nil {
		if old, err := xmlstream.ParseElement(existing, "", nil); err == nil {
			if ext := old.Child(nsBookmarks, "extensions"); ext != nil {
				out.Add(ext)
			}
		}
	}
	return out.Append(nil, "")
}
