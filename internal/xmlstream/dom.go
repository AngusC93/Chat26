package xmlstream

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Element is a small DOM node for stanzas the server handles itself. It is
// not used on the routing hot path.
type Element struct {
	Space, Local string
	Attrs        []xml.Attr // Name.Space is the resolved namespace ("" when unprefixed)
	Children     []Node
}

// Node is *Element or Text.
type Node interface{ isNode() }

// Text is character data.
type Text string

func (*Element) isNode() {}
func (Text) isNode()     {}

// NewElement creates an element; attrs are alternating name, value pairs.
func NewElement(space, local string, attrs ...string) *Element {
	e := &Element{Space: space, Local: local}
	for i := 0; i+1 < len(attrs); i += 2 {
		e.SetAttr(attrs[i], attrs[i+1])
	}
	return e
}

// Attr returns an unprefixed attribute's value ("xml:lang" is also accepted).
func (e *Element) Attr(name string) string {
	space, local := "", name
	if name == "xml:lang" {
		space, local = NSXML, "lang"
	}
	for _, a := range e.Attrs {
		if a.Name.Local == local && a.Name.Space == space {
			return a.Value
		}
	}
	return ""
}

// SetAttr sets an unprefixed attribute (or "xml:lang"); an empty value removes it.
func (e *Element) SetAttr(name, value string) *Element {
	space, local := "", name
	if name == "xml:lang" {
		space, local = NSXML, "lang"
	}
	for i, a := range e.Attrs {
		if a.Name.Local == local && a.Name.Space == space {
			if value == "" {
				e.Attrs = append(e.Attrs[:i], e.Attrs[i+1:]...)
			} else {
				e.Attrs[i].Value = value
			}
			return e
		}
	}
	if value != "" {
		e.Attrs = append(e.Attrs, xml.Attr{Name: xml.Name{Space: space, Local: local}, Value: value})
	}
	return e
}

// Add appends children and returns e.
func (e *Element) Add(children ...Node) *Element {
	e.Children = append(e.Children, children...)
	return e
}

// AddText appends character data and returns e.
func (e *Element) AddText(s string) *Element { return e.Add(Text(s)) }

// Child returns the first child element with the given namespace and local
// name; an empty local matches any name.
func (e *Element) Child(space, local string) *Element {
	for _, c := range e.Children {
		if ce, ok := c.(*Element); ok && ce.Space == space && (local == "" || ce.Local == local) {
			return ce
		}
	}
	return nil
}

// Elements returns all child elements.
func (e *Element) Elements() []*Element {
	var out []*Element
	for _, c := range e.Children {
		if ce, ok := c.(*Element); ok {
			out = append(out, ce)
		}
	}
	return out
}

// Text returns the concatenated character data of e's direct children.
func (e *Element) Text() string {
	var b strings.Builder
	for _, c := range e.Children {
		if t, ok := c.(Text); ok {
			b.WriteString(string(t))
		}
	}
	return b.String()
}

// ParseElement builds a DOM from one complete, already-validated element.
// defaultNS is the namespace inherited from the stream ("jabber:client"), and
// outer holds the stream header's prefix bindings.
func ParseElement(raw []byte, defaultNS string, outer []Binding) (*Element, error) {
	var w bytes.Buffer
	w.WriteString("<w")
	if defaultNS != "" {
		fmt.Fprintf(&w, " xmlns=%s", strconv.Quote(defaultNS))
	}
	for _, b := range outer {
		if b.Prefix != "" {
			fmt.Fprintf(&w, " xmlns:%s=%s", b.Prefix, strconv.Quote(b.URI))
		}
	}
	w.WriteByte('>')
	w.Write(raw)
	w.WriteString("</w>")

	dec := xml.NewDecoder(&w)
	dec.Strict = true
	var stack []*Element
	var root *Element
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			el := &Element{Space: t.Name.Space, Local: t.Name.Local}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns" {
					continue // declarations are regenerated on output
				}
				if a.Name.Space == "xml" {
					a.Name.Space = NSXML
				}
				el.Attrs = append(el.Attrs, a)
			}
			if len(stack) == 1 && root == nil {
				root = el
			}
			if len(stack) > 0 {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, el)
			}
			stack = append(stack, el)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 1 {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, Text(string(t)))
			}
		}
	}
	if root == nil {
		return nil, fmt.Errorf("xmlstream: no element")
	}
	return root, nil
}

// Append serializes e. parentNS is the default namespace in scope where e is
// written (e.g. "jabber:client" for a stanza on a c2s stream); xmlns is only
// emitted where the namespace changes.
func (e *Element) Append(dst []byte, parentNS string) []byte {
	return e.appendScoped(dst, parentNS, nil)
}

// String serializes e as a standalone element with its namespace declared.
func (e *Element) String() string { return string(e.Append(nil, "")) }

func (e *Element) appendScoped(dst []byte, parentNS string, prefixes map[string]string) []byte {
	dst = append(dst, '<')
	dst = append(dst, e.Local...)
	if e.Space != parentNS {
		dst = append(dst, " xmlns='"...)
		dst = EscapeAttr(dst, e.Space)
		dst = append(dst, '\'')
	}
	for _, a := range e.Attrs {
		dst = append(dst, ' ')
		switch a.Name.Space {
		case "":
		case NSXML:
			dst = append(dst, "xml:"...)
		default:
			// Namespaced attribute: declare a prefix for it.
			p, ok := prefixes[a.Name.Space]
			if !ok {
				p = "ns" + strconv.Itoa(len(prefixes)+1)
				np := make(map[string]string, len(prefixes)+1)
				for k, v := range prefixes {
					np[k] = v
				}
				np[a.Name.Space] = p
				prefixes = np
				dst = append(dst, "xmlns:"+p+"='"...)
				dst = EscapeAttr(dst, a.Name.Space)
				dst = append(dst, "' "...)
			}
			dst = append(dst, p+":"...)
		}
		dst = append(dst, a.Name.Local...)
		dst = append(dst, "='"...)
		dst = EscapeAttr(dst, a.Value)
		dst = append(dst, '\'')
	}
	if len(e.Children) == 0 {
		return append(dst, "/>"...)
	}
	dst = append(dst, '>')
	for _, c := range e.Children {
		switch n := c.(type) {
		case *Element:
			dst = n.appendScoped(dst, e.Space, prefixes)
		case Text:
			dst = EscapeText(dst, string(n))
		}
	}
	dst = append(dst, "</"...)
	dst = append(dst, e.Local...)
	return append(dst, '>')
}
