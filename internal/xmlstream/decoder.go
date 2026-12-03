// Package xmlstream is a streaming tokenizer for the restricted XML profile
// that XMPP uses (RFC 6120 §11).
//
// For each top-level element (stanza or nonza) the decoder reports its raw
// bytes and a small header: name, namespace, top-level attributes, and the
// namespaces of its direct children. The router can forward stanzas by
// splicing attributes into the raw bytes, without building a DOM.
//
// The scanner is a byte-level state machine that resumes exactly where it
// stopped when more input arrives. A peer that sends one byte at a time
// therefore cannot force any rescanning.
package xmlstream

import (
	"bytes"
	"errors"
	"io"
	"unicode/utf8"
)

// Mode selects the framing.
type Mode uint8

const (
	// ModeStream is an RFC 6120 TCP stream: an optional XML declaration, then
	// <stream:stream ...>, top-level elements, and </stream:stream>.
	ModeStream Mode = iota
	// ModeFramed is RFC 7395 WebSocket framing: every top-level element stands
	// alone and must carry its own namespace declarations.
	ModeFramed
)

// Limits bound resource use per stream.
type Limits struct {
	MaxElementBytes int // largest top-level element, in bytes (policy-violation)
	MaxDepth        int // maximum nesting depth below the top-level element
	MaxAttrs        int // maximum attributes on any single tag
}

// DefaultLimits suit c2s traffic.
var DefaultLimits = Limits{MaxElementBytes: 256 << 10, MaxDepth: 48, MaxAttrs: 64}

// Kind identifies a token.
type Kind uint8

const (
	KindStreamOpen  Kind = iota + 1 // <stream:stream ...> header (ModeStream only)
	KindElement                     // a complete top-level element
	KindStreamClose                 // </stream:stream>
)

// Well-known namespaces.
const (
	NSStream    = "http://etherx.jabber.org/streams"
	NSClient    = "jabber:client"
	NSServer    = "jabber:server"
	NSFraming   = "urn:ietf:params:xml:ns:xmpp-framing"
	NSXML       = "http://www.w3.org/XML/1998/namespace"
	nsXMLPrefix = "xml"
)

// SyntaxError is a fatal stream error, carrying the RFC 6120 §4.9.3 condition.
type SyntaxError struct {
	Condition string // e.g. "not-well-formed", "restricted-xml", "policy-violation"
	Msg       string
	Offset    int64 // byte offset in the stream
}

func (e *SyntaxError) Error() string {
	return "xmlstream: " + e.Condition + ": " + e.Msg
}

// ErrBufferedData is returned by Reset when unconsumed bytes would leak across
// a transport change. This guards against STARTTLS injection.
var ErrBufferedData = errors.New("xmlstream: unconsumed data buffered across transport reset")

// Span is a byte range relative to Token.Raw.
type Span struct{ Off, End int32 }

// Attr is an attribute on the top-level element (namespace declarations excluded).
type Attr struct {
	Name  Span   // qualified name as written, e.g. "to" or "xml:lang"
	Value Span   // raw, still-escaped value
	NS    string // resolved namespace: "" when unprefixed, NSXML for xml:*
}

// Child describes a direct child of the top-level element.
type Child struct {
	NS    string
	Local string
}

// MaxChildren is how many direct children are recorded in Token.Children.
const MaxChildren = 8

// Token is one decoded event. It and its Raw bytes are valid only until the
// next call to Next.
type Token struct {
	Kind  Kind
	Raw   []byte // the full element (KindElement) or start tag (KindStreamOpen)
	NS    string // resolved namespace of the element
	Local string // local name
	Attrs []Attr
	// XMLNS is the value span of an explicit xmlns="..." on the top-level
	// element. It is unset (zero) when absent; HasXMLNS tells which.
	XMLNS    Span
	HasXMLNS bool
	// Children lists the first MaxChildren direct children; ChildCount is the total.
	Children   []Child
	ChildCount int
	// UsesOuterPrefix is set when the element or a descendant uses a prefix
	// bound only on the stream header. Raw bytes are then not self-contained
	// and must be re-serialized before being forwarded to another stream.
	UsesOuterPrefix bool
	// NSDecls holds the namespace declarations of a stream header (prefix "" = default).
	NSDecls []Binding
	// HeadEnd is the offset in Raw just past the element name and its last
	// attribute. Raw[HeadEnd:] is the rest of the start tag ("/>" or ">"),
	// any content, and the end tag. Together with the attribute spans this
	// lets the router rebuild the start tag without touching the content.
	HeadEnd int32
	// PrefixDecls are the full spans (name through closing quote) of
	// xmlns:prefix declarations on the top-level element.
	PrefixDecls []Span
}

// Binding is a namespace declaration.
type Binding struct{ Prefix, URI string }

// Attr returns the raw (escaped) value of the attribute with the given
// qualified name.
func (t *Token) Attr(qname string) ([]byte, bool) {
	for _, a := range t.Attrs {
		if string(t.Raw[a.Name.Off:a.Name.End]) == qname {
			return t.Raw[a.Value.Off:a.Value.End], true
		}
	}
	return nil, false
}

// AttrString returns the unescaped attribute value, or "".
func (t *Token) AttrString(qname string) string {
	v, ok := t.Attr(qname)
	if !ok {
		return ""
	}
	if bytes.IndexByte(v, '&') < 0 {
		return intern(v)
	}
	return string(Unescape(nil, v))
}

// HasChild reports whether a direct child is in namespace ns (first MaxChildren only).
func (t *Token) HasChild(ns string) bool {
	for _, c := range t.Children {
		if c.NS == ns {
			return true
		}
	}
	return false
}

type state uint8

const (
	stText state = iota
	stTextRef
	stLt
	stStartName
	stAttrWS
	stAttrName
	stAttrEq
	stAttrQuote
	stAttrVal
	stAttrRef
	stAfterAttr
	stEmptyEnd
	stEndName
	stEndWS
	stBang
	stCData
	stPI
)

type rawAttr struct{ ns, ne, vs, ve int32 } // absolute offsets into buf

type frame struct {
	ns, ne   int32 // name span, absolute
	bindMark int32 // len(inner) on entry
	outer    bool  // the <stream:stream> frame
}

type spanBinding struct{ ps, pe, us, ue int32 } // prefix / uri spans, absolute

// Decoder tokenizes an XMPP stream.
type Decoder struct {
	r    io.Reader
	mode Mode
	lim  Limits

	buf      []byte
	n        int   // valid bytes in buf
	pos      int   // scan position
	consumed int64 // bytes dropped by compaction (for error offsets)

	st        state
	retState  state // state to return to after an entity reference
	refStart  int
	tagStart  int
	nameStart int
	nameEnd   int
	attrs     []rawAttr
	aNameS    int
	aNameE    int
	valStart  int
	quote     byte
	brackets  int // consecutive ']' seen (for "]]>" detection)
	bangIdx   int
	piStart   int
	elemStart int

	depth   int // open elements, including the stream element
	base    int // depth at which top-level elements live (1 for ModeStream after header, 0 for framed)
	opened  bool
	closed  bool
	atStart bool // no element seen yet in this stream: an XML declaration is permitted

	stack      []frame
	inner      []spanBinding
	outer      []Binding
	streamName string // qualified name of the open stream element (its bytes may be compacted away)

	tok Token
	err error
}

// NewDecoder returns a decoder reading from r.
func NewDecoder(r io.Reader, mode Mode, lim Limits) *Decoder {
	if lim.MaxElementBytes <= 0 {
		lim = DefaultLimits
	}
	d := &Decoder{r: r, mode: mode, lim: lim, buf: make([]byte, 4096)}
	d.restart()
	return d
}

func (d *Decoder) restart() {
	d.st = stText
	d.depth, d.opened, d.closed = 0, false, false
	d.stack = d.stack[:0]
	d.inner = d.inner[:0]
	d.outer = d.outer[:0]
	d.atStart = d.mode == ModeStream
	if d.mode == ModeFramed {
		d.base = 0
	} else {
		d.base = 1
	}
	d.err = nil
}

// Restart expects a new stream header on the same transport, as after SASL
// success (RFC 6120 §6.4.6). Bytes already buffered are kept, because a
// client may pipeline the new header.
func (d *Decoder) Restart() { d.restart() }

// Reset switches to a new transport, as after STARTTLS. It fails if bytes
// from the old transport are still buffered, since accepting them would allow
// plaintext injection into the TLS session.
func (d *Decoder) Reset(r io.Reader) error {
	if d.pos < d.n {
		return ErrBufferedData
	}
	d.r = r
	d.compact()
	d.restart()
	return nil
}

// Buffered reports how many unconsumed bytes are buffered.
func (d *Decoder) Buffered() int { return d.n - d.pos }

// Next returns the next token. At a clean end of input it returns io.EOF.
func (d *Decoder) Next() (*Token, error) {
	if d.err != nil {
		return nil, d.err
	}
	if d.closed {
		return nil, io.EOF
	}
	if d.st == stText && d.depth <= d.base {
		d.compact()
	}
	for {
		tok, err := d.scan()
		if err != nil {
			d.err = err
			return nil, err
		}
		if tok != nil {
			return tok, nil
		}
		if err := d.fill(); err != nil {
			if err == io.EOF && (d.depth > d.base || d.st != stText) {
				err = io.ErrUnexpectedEOF
			}
			d.err = err
			return nil, err
		}
	}
}

// compact drops consumed bytes. It is only called between top-level elements,
// when no absolute offsets are live.
func (d *Decoder) compact() {
	if d.pos == 0 {
		return
	}
	copy(d.buf, d.buf[d.pos:d.n])
	d.consumed += int64(d.pos)
	d.n -= d.pos
	d.pos = 0
}

func (d *Decoder) fill() error {
	midElement := d.depth > d.base || d.st != stText
	if !midElement {
		d.compact() // e.g. a buffer full of whitespace keepalives
	}
	if d.n == len(d.buf) {
		if d.n-d.elemStart >= d.lim.MaxElementBytes {
			return d.errf("policy-violation", "element exceeds size limit")
		}
		nb := make([]byte, min(2*len(d.buf), d.lim.MaxElementBytes+4096))
		copy(nb, d.buf[:d.n])
		d.buf = nb
	}
	m, err := d.r.Read(d.buf[d.n:])
	d.n += m
	if m > 0 {
		return nil
	}
	if err == nil {
		return io.ErrNoProgress
	}
	return err
}

func (d *Decoder) errf(cond, msg string) error {
	return &SyntaxError{Condition: cond, Msg: msg, Offset: d.consumed + int64(d.pos)}
}

// Byte classes.
var (
	nameStart [256]bool
	nameChar  [256]bool
	textPlain [256]bool // bytes the text fast path can skip
)

func init() {
	for c := 0; c < 256; c++ {
		b := byte(c)
		ns := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b >= 0x80
		nameStart[c] = ns
		nameChar[c] = ns || b >= '0' && b <= '9' || b == '-' || b == '.' || b == ':'
		textPlain[c] = b >= 0x20 && b != '<' && b != '&' && b != ']' && b != '>' || b == '\t' || b == '\n' || b == '\r'
	}
	nameStart[':'] = false // a leading colon is not namespace-well-formed
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// scan advances the state machine over the buffered bytes. It returns a
// token when one completes, or nil when more input is needed.
func (d *Decoder) scan() (*Token, error) {
	buf := d.buf[:d.n]
	for d.pos < len(buf) {
		c := buf[d.pos]
		switch d.st {
		case stText:
			if d.depth > d.base {
				// Fast path inside an element.
				for textPlain[c] {
					d.brackets = 0
					d.pos++
					if d.pos == len(buf) {
						return nil, nil
					}
					c = buf[d.pos]
				}
			}
			switch {
			case c == '<':
				d.tagStart = d.pos
				if d.depth <= d.base {
					d.elemStart = d.pos
				}
				d.brackets = 0
				d.st = stLt
			case d.depth <= d.base:
				// Between top-level elements only whitespace (keepalives) is allowed.
				if !isSpace(c) {
					return nil, d.errf("not-well-formed", "character data at stream level")
				}
			case c == '&':
				d.refStart, d.retState, d.st = d.pos, stText, stTextRef
			case c == ']':
				d.brackets++
			case c == '>':
				if d.brackets >= 2 {
					return nil, d.errf("not-well-formed", "']]>' in character data")
				}
				d.brackets = 0
			default:
				return nil, d.errf("not-well-formed", "invalid control character")
			}
			d.pos++

		case stTextRef, stAttrRef:
			if c == ';' {
				if !validRef(buf[d.refStart+1 : d.pos]) {
					return nil, d.errf("restricted-xml", "undefined or invalid entity reference")
				}
				d.st = d.retState
			} else if d.pos-d.refStart > 12 {
				return nil, d.errf("not-well-formed", "unterminated entity reference")
			}
			d.pos++

		case stLt:
			switch {
			case c == '/':
				d.nameStart = d.pos + 1
				d.st = stEndName
			case c == '!':
				if d.depth <= d.base {
					return nil, d.errf("restricted-xml", "comments and DTDs are not allowed")
				}
				d.bangIdx = 0
				d.st = stBang
			case c == '?':
				if !d.atStart {
					return nil, d.errf("restricted-xml", "processing instructions are not allowed")
				}
				d.piStart = d.pos + 1
				d.st = stPI
			case nameStart[c]:
				d.nameStart = d.pos
				d.attrs = d.attrs[:0]
				d.st = stStartName
			default:
				return nil, d.errf("not-well-formed", "invalid character after '<'")
			}
			d.pos++

		case stStartName:
			for nameChar[c] {
				d.pos++
				if d.pos == len(buf) {
					return nil, nil
				}
				c = buf[d.pos]
			}
			d.nameEnd = d.pos
			switch {
			case isSpace(c):
				d.st = stAttrWS
			case c == '/':
				d.st = stEmptyEnd
			case c == '>':
				d.pos++
				if t, err := d.startTag(false); t != nil || err != nil {
					return t, err
				}
				continue
			default:
				return nil, d.errf("not-well-formed", "invalid character in element name")
			}
			d.pos++

		case stAttrWS:
			switch {
			case isSpace(c):
			case c == '/':
				d.st = stEmptyEnd
			case c == '>':
				d.pos++
				if t, err := d.startTag(false); t != nil || err != nil {
					return t, err
				}
				continue
			case nameStart[c]:
				d.aNameS = d.pos
				d.st = stAttrName
			default:
				return nil, d.errf("not-well-formed", "invalid character in tag")
			}
			d.pos++

		case stAttrName:
			for nameChar[c] {
				d.pos++
				if d.pos == len(buf) {
					return nil, nil
				}
				c = buf[d.pos]
			}
			d.aNameE = d.pos
			switch {
			case c == '=':
				d.st = stAttrQuote
			case isSpace(c):
				d.st = stAttrEq
			default:
				return nil, d.errf("not-well-formed", "invalid character in attribute name")
			}
			d.pos++

		case stAttrEq:
			if c == '=' {
				d.st = stAttrQuote
			} else if !isSpace(c) {
				return nil, d.errf("not-well-formed", "expected '='")
			}
			d.pos++

		case stAttrQuote:
			if c == '\'' || c == '"' {
				d.quote = c
				d.valStart = d.pos + 1
				d.st = stAttrVal
			} else if !isSpace(c) {
				return nil, d.errf("not-well-formed", "expected quote")
			}
			d.pos++

		case stAttrVal:
			for c != d.quote && c != '&' && c != '<' && (c >= 0x20 || c == '\t' || c == '\n' || c == '\r') {
				d.pos++
				if d.pos == len(buf) {
					return nil, nil
				}
				c = buf[d.pos]
			}
			switch {
			case c == d.quote:
				if len(d.attrs) >= d.lim.MaxAttrs {
					return nil, d.errf("policy-violation", "too many attributes")
				}
				d.attrs = append(d.attrs, rawAttr{int32(d.aNameS), int32(d.aNameE), int32(d.valStart), int32(d.pos)})
				d.st = stAfterAttr
			case c == '&':
				d.refStart, d.retState, d.st = d.pos, stAttrVal, stAttrRef
			case c == '<':
				return nil, d.errf("not-well-formed", "'<' in attribute value")
			default:
				return nil, d.errf("not-well-formed", "invalid control character in attribute")
			}
			d.pos++

		case stAfterAttr:
			switch {
			case isSpace(c):
				d.st = stAttrWS
			case c == '/':
				d.st = stEmptyEnd
			case c == '>':
				d.pos++
				if t, err := d.startTag(false); t != nil || err != nil {
					return t, err
				}
				continue
			default:
				return nil, d.errf("not-well-formed", "attributes must be separated by whitespace")
			}
			d.pos++

		case stEmptyEnd:
			if c != '>' {
				return nil, d.errf("not-well-formed", "expected '>' after '/'")
			}
			d.pos++
			if t, err := d.startTag(true); t != nil || err != nil {
				return t, err
			}
			continue

		case stEndName:
			for nameChar[c] {
				d.pos++
				if d.pos == len(buf) {
					return nil, nil
				}
				c = buf[d.pos]
			}
			d.nameEnd = d.pos
			if c == '>' {
				d.pos++
				if t, err := d.endTag(); t != nil || err != nil {
					return t, err
				}
				continue
			}
			if !isSpace(c) {
				return nil, d.errf("not-well-formed", "invalid character in end tag")
			}
			d.st = stEndWS
			d.pos++

		case stEndWS:
			if c == '>' {
				d.pos++
				if t, err := d.endTag(); t != nil || err != nil {
					return t, err
				}
				continue
			}
			if !isSpace(c) {
				return nil, d.errf("not-well-formed", "invalid character in end tag")
			}
			d.pos++

		case stBang:
			const cdata = "[CDATA["
			if c != cdata[d.bangIdx] {
				return nil, d.errf("restricted-xml", "comments and DTDs are not allowed")
			}
			d.bangIdx++
			if d.bangIdx == len(cdata) {
				d.brackets = 0
				d.st = stCData
			}
			d.pos++

		case stCData:
			switch {
			case c == ']':
				d.brackets++
			case c == '>' && d.brackets >= 2:
				d.brackets = 0
				d.st = stText
			case c < 0x20 && c != '\t' && c != '\n' && c != '\r':
				return nil, d.errf("not-well-formed", "invalid control character")
			default:
				d.brackets = 0
			}
			d.pos++

		case stPI:
			if c == '>' && d.pos > d.piStart && buf[d.pos-1] == '?' {
				if err := d.xmlDecl(buf[d.piStart : d.pos-1]); err != nil {
					return nil, err
				}
				d.atStart = false
				d.st = stText
			} else if d.pos-d.piStart > 256 {
				return nil, d.errf("restricted-xml", "processing instructions are not allowed")
			}
			d.pos++
		}
	}
	return nil, nil
}

// xmlDecl validates an XML declaration: only "xml", and UTF-8 if an encoding is given.
func (d *Decoder) xmlDecl(b []byte) error {
	if len(b) < 4 || string(b[:3]) != "xml" || !isSpace(b[3]) {
		return d.errf("restricted-xml", "processing instructions are not allowed")
	}
	if i := bytes.Index(b, []byte("encoding")); i >= 0 {
		rest := bytes.TrimLeft(b[i+len("encoding"):], " \t\r\n=")
		if len(rest) < 6 || !bytes.EqualFold(rest[1:6], []byte("utf-8")) {
			return d.errf("unsupported-encoding", "only UTF-8 is supported")
		}
	}
	return nil
}

// validRef checks the body of &...; (without '&' and ';').
func validRef(b []byte) bool {
	switch string(b) {
	case "lt", "gt", "amp", "apos", "quot":
		return true
	}
	if len(b) < 2 || b[0] != '#' {
		return false
	}
	var r rune
	if b[1] == 'x' {
		if len(b) < 3 {
			return false
		}
		for _, c := range b[2:] {
			var v byte
			switch {
			case c >= '0' && c <= '9':
				v = c - '0'
			case c >= 'a' && c <= 'f':
				v = c - 'a' + 10
			case c >= 'A' && c <= 'F':
				v = c - 'A' + 10
			default:
				return false
			}
			r = r<<4 | rune(v)
			if r > 0x10FFFF {
				return false
			}
		}
	} else {
		for _, c := range b[1:] {
			if c < '0' || c > '9' {
				return false
			}
			r = r*10 + rune(c-'0')
			if r > 0x10FFFF {
				return false
			}
		}
	}
	return isXMLChar(r)
}

func isXMLChar(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD || r >= 0x20 && r <= 0xD7FF ||
		r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= 0x10FFFF
}

// validName checks a qualified name's non-ASCII characters against the
// XML 1.0 (5th edition) NameStartChar/NameChar productions. ASCII was already
// checked by the byte tables, so all-ASCII names return immediately.
func validName(b []byte) bool {
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return true
	}
	start := true
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size <= 1 {
			return false
		}
		if r == ':' {
			start = true // the local part must also begin with a NameStartChar
		} else if r >= 0x80 && !(isNameStartRune(r) || !start && isNameRune(r)) {
			return false
		} else {
			start = false
		}
		b = b[size:]
	}
	return true
}

func isNameStartRune(r rune) bool {
	return r >= 0xC0 && r <= 0xD6 || r >= 0xD8 && r <= 0xF6 || r >= 0xF8 && r <= 0x2FF ||
		r >= 0x370 && r <= 0x37D || r >= 0x37F && r <= 0x1FFF || r >= 0x200C && r <= 0x200D ||
		r >= 0x2070 && r <= 0x218F || r >= 0x2C00 && r <= 0x2FEF || r >= 0x3001 && r <= 0xD7FF ||
		r >= 0xF900 && r <= 0xFDCF || r >= 0xFDF0 && r <= 0xFFFD || r >= 0x10000 && r <= 0xEFFFF
}

func isNameRune(r rune) bool {
	return r == 0xB7 || r >= 0x300 && r <= 0x36F || r >= 0x203F && r <= 0x2040
}

// splitQName returns the prefix and local spans of a qualified name.
func splitQName(b []byte) (prefix, local []byte, ok bool) {
	i := bytes.IndexByte(b, ':')
	if i < 0 {
		return nil, b, true
	}
	prefix, local = b[:i], b[i+1:]
	if len(prefix) == 0 || len(local) == 0 || bytes.IndexByte(local, ':') >= 0 || !nameStart[local[0]] {
		return nil, nil, false
	}
	return prefix, local, true
}

// lookup resolves a prefix ("" for the default namespace). outer reports
// whether the binding came from the stream header.
func (d *Decoder) lookup(prefix []byte) (uri []byte, uriStr string, outer, ok bool) {
	for i := len(d.inner) - 1; i >= 0; i-- {
		b := d.inner[i]
		if string(d.buf[b.ps:b.pe]) == string(prefix) {
			return d.buf[b.us:b.ue], "", false, true
		}
	}
	for i := len(d.outer) - 1; i >= 0; i-- {
		if d.outer[i].Prefix == string(prefix) {
			return nil, d.outer[i].URI, true, true
		}
	}
	if string(prefix) == nsXMLPrefix {
		return nil, NSXML, false, true
	}
	if len(prefix) == 0 {
		return nil, "", false, true // no default namespace in scope
	}
	return nil, "", false, false
}

func resolved(uri []byte, uriStr string) string {
	if uri != nil {
		return intern(uri)
	}
	return uriStr
}

func (d *Decoder) startTag(empty bool) (*Token, error) {
	d.st = stText
	buf := d.buf
	topLevel := d.depth == d.base
	streamHeader := d.mode == ModeStream && d.depth == 0
	d.atStart = false
	bindMark := int32(len(d.inner))

	// Namespace declarations first: they are in scope for the tag itself.
	for _, a := range d.attrs {
		name := buf[a.ns:a.ne]
		if string(name) == "xmlns" {
			d.inner = append(d.inner, spanBinding{a.ns, a.ns, a.vs, a.ve})
		} else if len(name) > 6 && string(name[:6]) == "xmlns:" {
			if a.ve == a.vs {
				return nil, d.errf("invalid-namespace", "empty prefixed namespace declaration")
			}
			d.inner = append(d.inner, spanBinding{a.ns + 6, a.ne, a.vs, a.ve})
		}
	}

	// Duplicate attributes (by qualified name).
	for i := 1; i < len(d.attrs); i++ {
		ni := buf[d.attrs[i].ns:d.attrs[i].ne]
		for j := 0; j < i; j++ {
			if bytes.Equal(ni, buf[d.attrs[j].ns:d.attrs[j].ne]) {
				return nil, d.errf("not-well-formed", "duplicate attribute")
			}
		}
	}

	prefix, local, ok := splitQName(buf[d.nameStart:d.nameEnd])
	if !ok || !validName(buf[d.nameStart:d.nameEnd]) {
		return nil, d.errf("not-well-formed", "malformed element name")
	}
	uri, uriStr, fromOuter, ok := d.lookup(prefix)
	if !ok {
		return nil, d.errf("invalid-namespace", "unbound element prefix")
	}
	usesOuter := fromOuter && len(prefix) > 0

	// Attribute prefixes must be bound too.
	for _, a := range d.attrs {
		p, _, ok := splitQName(buf[a.ns:a.ne])
		if !ok || !validName(buf[a.ns:a.ne]) {
			return nil, d.errf("not-well-formed", "malformed attribute name")
		}
		if len(p) == 0 || string(p) == "xmlns" {
			continue
		}
		_, _, o, ok := d.lookup(p)
		if !ok {
			return nil, d.errf("invalid-namespace", "unbound attribute prefix")
		}
		usesOuter = usesOuter || o
	}

	switch {
	case streamHeader:
		if empty || resolved(uri, uriStr) != NSStream || string(local) != "stream" {
			return nil, d.errf("invalid-namespace", "expected <stream:stream>")
		}
		return d.streamOpen()

	case topLevel:
		t := &d.tok
		*t = Token{Kind: KindElement, Attrs: t.Attrs[:0], Children: t.Children[:0], PrefixDecls: t.PrefixDecls[:0]}
		t.NS = resolved(uri, uriStr)
		t.Local = intern(local)
		t.UsesOuterPrefix = usesOuter
		base := int32(d.elemStart)
		t.HeadEnd = int32(d.nameEnd) - base
		for _, a := range d.attrs {
			t.HeadEnd = max(t.HeadEnd, a.ve+1-base) // +1: closing quote
			name := buf[a.ns:a.ne]
			if string(name) == "xmlns" {
				t.XMLNS, t.HasXMLNS = Span{a.vs - base, a.ve - base}, true
				continue
			}
			if len(name) > 6 && string(name[:6]) == "xmlns:" {
				t.PrefixDecls = append(t.PrefixDecls, Span{a.ns - base, a.ve + 1 - base})
				continue
			}
			var ans string
			if p, _, _ := splitQName(name); len(p) > 0 {
				u, us, _, _ := d.lookup(p)
				ans = resolved(u, us)
			}
			t.Attrs = append(t.Attrs, Attr{Name: Span{a.ns - base, a.ne - base}, Value: Span{a.vs - base, a.ve - base}, NS: ans})
		}

	default:
		t := &d.tok
		if usesOuter {
			t.UsesOuterPrefix = true
		}
		if d.depth == d.base+1 {
			t.ChildCount++
			if len(t.Children) < MaxChildren {
				t.Children = append(t.Children, Child{NS: resolved(uri, uriStr), Local: intern(local)})
			}
		}
		if d.depth-d.base >= d.lim.MaxDepth {
			return nil, d.errf("policy-violation", "element nesting too deep")
		}
	}

	if empty {
		d.inner = d.inner[:bindMark]
		if topLevel {
			return d.elementDone()
		}
		return nil, nil
	}
	d.stack = append(d.stack, frame{ns: int32(d.nameStart), ne: int32(d.nameEnd), bindMark: bindMark})
	d.depth++
	return nil, nil
}

// checkChars validates UTF-8 and rejects the non-characters U+FFFE and U+FFFF,
// which UTF-8 validation alone accepts but XML forbids.
func (d *Decoder) checkChars(b []byte) error {
	if !utf8.Valid(b) {
		return d.errf("not-well-formed", "invalid UTF-8")
	}
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte("\xef\xbf"))
		if j < 0 {
			return nil
		}
		i += j + 2
		if i < len(b) && (b[i] == 0xbe || b[i] == 0xbf) {
			return d.errf("not-well-formed", "invalid XML character")
		}
	}
}

func (d *Decoder) streamOpen() (*Token, error) {
	buf := d.buf
	if err := d.checkChars(buf[d.tagStart:d.pos]); err != nil {
		return nil, err
	}
	t := &d.tok
	*t = Token{Kind: KindStreamOpen, Raw: buf[d.tagStart:d.pos], NS: NSStream, Local: "stream",
		Attrs: t.Attrs[:0], Children: t.Children[:0], NSDecls: t.NSDecls[:0]}
	base := int32(d.tagStart)
	// Copy bindings to the outer scope as strings: they outlive buffer compaction.
	for _, b := range d.inner {
		bd := Binding{Prefix: intern(buf[b.ps:b.pe]), URI: intern(buf[b.us:b.ue])}
		d.outer = append(d.outer, bd)
		t.NSDecls = append(t.NSDecls, bd)
	}
	d.inner = d.inner[:0]
	for _, a := range d.attrs {
		name := buf[a.ns:a.ne]
		if string(name) == "xmlns" || len(name) > 6 && string(name[:6]) == "xmlns:" {
			continue
		}
		var ans string
		if p, _, _ := splitQName(name); len(p) > 0 {
			u, us, _, _ := d.lookup(p)
			ans = resolved(u, us)
		}
		t.Attrs = append(t.Attrs, Attr{Name: Span{a.ns - base, a.ne - base}, Value: Span{a.vs - base, a.ve - base}, NS: ans})
	}
	d.streamName = intern(buf[d.nameStart:d.nameEnd])
	d.stack = append(d.stack, frame{outer: true})
	d.depth = 1
	d.opened = true
	return t, nil
}

func (d *Decoder) endTag() (*Token, error) {
	d.st = stText
	if len(d.stack) == 0 {
		return nil, d.errf("not-well-formed", "unexpected end tag")
	}
	f := d.stack[len(d.stack)-1]
	name := d.buf[d.nameStart:d.nameEnd]
	if f.outer && string(name) != d.streamName || !f.outer && !bytes.Equal(d.buf[f.ns:f.ne], name) {
		return nil, d.errf("not-well-formed", "mismatched end tag")
	}
	d.stack = d.stack[:len(d.stack)-1]
	d.depth--
	if f.outer {
		d.closed = true
		d.tok = Token{Kind: KindStreamClose, NS: NSStream, Local: "stream",
			Attrs: d.tok.Attrs[:0], Children: d.tok.Children[:0]}
		return &d.tok, nil
	}
	d.inner = d.inner[:f.bindMark]
	if d.depth == d.base {
		return d.elementDone()
	}
	return nil, nil
}

func (d *Decoder) elementDone() (*Token, error) {
	raw := d.buf[d.elemStart:d.pos]
	if len(raw) > d.lim.MaxElementBytes {
		return nil, d.errf("policy-violation", "element exceeds size limit")
	}
	if err := d.checkChars(raw); err != nil {
		return nil, err
	}
	d.tok.Raw = raw
	return &d.tok, nil
}
