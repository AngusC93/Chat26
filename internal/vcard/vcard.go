// Package vcard serves vcard-temp (XEP-0054) documents that combine what a
// user set with fields mapped from the directory. Mapped fields are
// read-only: the directory value replaces whatever the user sends.
package vcard

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"

	"xmppd/internal/xmlstream"
)

const NS = "vcard-temp"

// MaxPhoto bounds a directory photo copied into the vCard.
const MaxPhoto = 512 << 10

// top maps a mappable field to the top-level vCard element that holds it.
func top(field string) string {
	switch field {
	case "FAMILY", "GIVEN", "MIDDLE":
		return "N"
	case "ORGNAME", "ORGUNIT":
		return "ORG"
	}
	return field
}

// governed returns the top-level elements the mapping owns.
func governed(mapping map[string]string) map[string]bool {
	g := make(map[string]bool, len(mapping))
	for f := range mapping {
		g[top(f)] = true
	}
	return g
}

// Clean returns v without the elements the mapping owns, ready to store.
func Clean(v *xmlstream.Element, mapping map[string]string) *xmlstream.Element {
	g := governed(mapping)
	out := xmlstream.NewElement(NS, "vCard")
	for _, c := range v.Children {
		if e, ok := c.(*xmlstream.Element); ok && e.Space == NS && g[e.Local] {
			continue
		}
		out.Children = append(out.Children, c)
	}
	return out
}

// Build returns the vCard to serve: the stored one (nil for none) with the
// mapped fields filled from attrs, which are keyed by lower-case attribute.
func Build(stored *xmlstream.Element, mapping map[string]string, attrs map[string][][]byte) *xmlstream.Element {
	out := xmlstream.NewElement(NS, "vCard")
	if stored != nil {
		out.Children = Clean(stored, mapping).Children
	}
	values := func(field string) [][]byte {
		a, ok := mapping[field]
		if !ok {
			return nil
		}
		return attrs[strings.ToLower(a)]
	}
	first := func(field string) string {
		if v := values(field); len(v) > 0 {
			return strings.TrimSpace(string(v[0]))
		}
		return ""
	}
	text := func(name, v string) *xmlstream.Element { return xmlstream.NewElement(NS, name).AddText(v) }

	fields := make([]string, 0, len(mapping))
	for f := range mapping {
		fields = append(fields, f)
	}
	slices.Sort(fields) // stable output
	done := map[string]bool{}
	for _, f := range fields {
		switch t := top(f); {
		case done[t]:
		case t == "N":
			done[t] = true
			n := xmlstream.NewElement(NS, "N")
			for _, part := range []string{"FAMILY", "GIVEN", "MIDDLE"} {
				if v := first(part); v != "" {
					n.Add(text(part, v))
				}
			}
			if len(n.Children) > 0 {
				out.Add(n)
			}
		case t == "ORG":
			done[t] = true
			org := xmlstream.NewElement(NS, "ORG")
			if v := first("ORGNAME"); v != "" {
				org.Add(text("ORGNAME", v))
			}
			if v := first("ORGUNIT"); v != "" {
				org.Add(text("ORGUNIT", v))
			}
			if len(org.Children) > 0 {
				out.Add(org)
			}
		case f == "EMAIL":
			for _, v := range values(f) {
				out.Add(xmlstream.NewElement(NS, "EMAIL").Add(xmlstream.NewElement(NS, "INTERNET"), text("USERID", string(v))))
			}
		case f == "TEL":
			for _, v := range values(f) {
				out.Add(xmlstream.NewElement(NS, "TEL").Add(xmlstream.NewElement(NS, "VOICE"), text("NUMBER", string(v))))
			}
		case f == "PHOTO":
			if p := Photo(values(f)); p != nil {
				out.Add(xmlstream.NewElement(NS, "PHOTO").Add(text("TYPE", p.Type), text("BINVAL", base64.StdEncoding.EncodeToString(p.Data))))
			}
		default:
			if v := first(f); v != "" {
				out.Add(text(f, v))
			}
		}
	}
	return out
}

// Image is a photo from the directory.
type Image struct {
	Type string
	Data []byte
}

// Photo returns the first usable image among values: a known image type
// no larger than MaxPhoto.
func Photo(values [][]byte) *Image {
	for _, v := range values {
		if len(v) == 0 || len(v) > MaxPhoto {
			continue
		}
		if t := http.DetectContentType(v); strings.HasPrefix(t, "image/") {
			return &Image{Type: t, Data: v}
		}
	}
	return nil
}
