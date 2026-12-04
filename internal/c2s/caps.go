package c2s

import (
	"crypto/sha1"
	"encoding/base64"
	"sort"
	"strings"
	"sync"
	"time"

	"xmppd/internal/jid"
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Entity capabilities (XEP-0115): a client's presence carries a hash of
// its features. The server asks one client per hash for the features,
// verifies the hash, and caches the result; PEP uses it to learn which
// nodes a client wants notifications for (node+notify).

const (
	nsCaps     = "http://jabber.org/protocol/caps"
	nsDataForm = "jabber:x:data"
	capsWait   = 30 * time.Second
	maxCaps    = 10000
)

// capsOf returns the verification string of a presence's sha-1 caps, or "".
func capsOf(st *stanza.Stanza) string {
	if !st.HasChild(nsCaps) {
		return ""
	}
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return ""
	}
	c := e.Child(nsCaps, "c")
	if c == nil || c.Attr("hash") != "sha-1" {
		return "" // legacy caps without a hash cannot be verified
	}
	return c.Attr("ver")
}

type capsCache struct {
	mu       sync.Mutex
	features map[string]map[string]bool // ver -> features
	waiting  map[string][]func(map[string]bool)
	queries  map[string]string // iq id -> ver
}

// withFeatures calls fn with the features for ver, asking who (from the
// server domain) if they are not known yet. fn may never be called if the
// client does not answer or the hash does not verify.
func (srv *Server) withFeatures(ver string, who, domain jid.JID, fn func(map[string]bool)) {
	if ver == "" {
		return
	}
	c := &srv.caps
	c.mu.Lock()
	if f, ok := c.features[ver]; ok {
		c.mu.Unlock()
		fn(f)
		return
	}
	if c.waiting == nil {
		c.waiting, c.queries, c.features = map[string][]func(map[string]bool){}, map[string]string{}, map[string]map[string]bool{}
	}
	first := len(c.waiting[ver]) == 0
	c.waiting[ver] = append(c.waiting[ver], fn)
	id := ""
	if first {
		id = "caps-" + newID()[:12]
		c.queries[id] = ver
	}
	c.mu.Unlock()
	if !first {
		return
	}
	time.AfterFunc(capsWait, func() {
		c.mu.Lock()
		if _, pending := c.queries[id]; pending {
			delete(c.queries, id)
			delete(c.waiting, ver)
		}
		c.mu.Unlock()
	})
	iq := xmlstream.NewElement(xmlstream.NSClient, "iq", "type", "get", "id", id, "from", domain.String(), "to", who.String()).
		Add(xmlstream.NewElement(nsDiscoInfo, "query", "node", "caps#"+ver))
	// Clients answer for any node#ver; the node URI is not part of the hash.
	srv.Router.Route(stanza.FromElement(iq))
}

// capsResult handles the answer to a caps query. It reports whether st
// was one.
func (srv *Server) capsResult(st *stanza.Stanza) bool {
	c := &srv.caps
	c.mu.Lock()
	ver, ok := c.queries[st.ID]
	if ok {
		delete(c.queries, st.ID)
	}
	c.mu.Unlock()
	if !ok {
		return false
	}
	var features map[string]bool
	if st.Type == "result" {
		if e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil); err == nil {
			if q := e.Child(nsDiscoInfo, "query"); q != nil && capsVer(q) == ver {
				features = map[string]bool{}
				for _, f := range q.Elements() {
					if f.Local == "feature" {
						features[f.Attr("var")] = true
					}
				}
			}
		}
	}
	c.mu.Lock()
	waiters := c.waiting[ver]
	delete(c.waiting, ver)
	if features != nil {
		if len(c.features) >= maxCaps {
			c.features = map[string]map[string]bool{}
		}
		c.features[ver] = features
	}
	c.mu.Unlock()
	if features == nil {
		srv.Log.Debug("caps did not verify", "from", st.From.String(), "ver", ver)
		return true
	}
	for _, fn := range waiters {
		fn(features)
	}
	return true
}

// capsVer computes the XEP-0115 §5.1 verification string of a disco#info
// result.
func capsVer(q *xmlstream.Element) string {
	var ids, feats []string
	type form struct {
		typ    string
		fields []string
	}
	var forms []form
	for _, e := range q.Elements() {
		switch {
		case e.Space == nsDiscoInfo && e.Local == "identity":
			ids = append(ids, e.Attr("category")+"/"+e.Attr("type")+"/"+e.Attr("xml:lang")+"/"+e.Attr("name"))
		case e.Space == nsDiscoInfo && e.Local == "feature":
			feats = append(feats, e.Attr("var"))
		case e.Space == nsDataForm && e.Local == "x":
			var f form
			for _, fld := range e.Elements() {
				if fld.Local != "field" {
					continue
				}
				var vals []string
				for _, v := range fld.Elements() {
					if v.Local == "value" {
						vals = append(vals, v.Text())
					}
				}
				if fld.Attr("var") == "FORM_TYPE" {
					if len(vals) > 0 {
						f.typ = vals[0]
					}
					continue
				}
				sort.Strings(vals)
				f.fields = append(f.fields, fld.Attr("var")+"<"+strings.Join(vals, "<"))
			}
			if f.typ != "" { // forms without FORM_TYPE are ignored
				sort.Strings(f.fields)
				forms = append(forms, f)
			}
		}
	}
	sort.Strings(ids)
	sort.Strings(feats)
	sort.Slice(forms, func(i, j int) bool { return forms[i].typ < forms[j].typ })
	var b strings.Builder
	for _, s := range ids {
		b.WriteString(s + "<")
	}
	for _, s := range feats {
		b.WriteString(s + "<")
	}
	for _, f := range forms {
		b.WriteString(f.typ + "<")
		for _, s := range f.fields {
			b.WriteString(s + "<")
		}
	}
	h := sha1.Sum([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(h[:])
}
