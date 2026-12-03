package xmlstream

import (
	"bytes"
	"unicode/utf8"
)

// intern returns a string for b. Known element names, namespaces and type
// values return shared constants without allocating; the compiler turns
// `switch string(b)` into a comparison that does not copy b.
func intern(b []byte) string {
	switch string(b) {
	case "":
		return ""
	// element names
	case "message":
		return "message"
	case "presence":
		return "presence"
	case "iq":
		return "iq"
	case "stream":
		return "stream"
	case "features":
		return "features"
	case "error":
		return "error"
	case "body":
		return "body"
	case "query":
		return "query"
	case "bind":
		return "bind"
	case "starttls":
		return "starttls"
	case "auth":
		return "auth"
	case "authenticate":
		return "authenticate"
	case "response":
		return "response"
	case "r":
		return "r"
	case "a":
		return "a"
	case "enable":
		return "enable"
	case "resume":
		return "resume"
	case "open":
		return "open"
	case "close":
		return "close"
	case "jingle":
		return "jingle"
	case "data":
		return "data"
	case "x":
		return "x"
	case "ping":
		return "ping"
	case "active":
		return "active"
	case "inactive":
		return "inactive"
	case "request":
		return "request"
	case "pubsub":
		return "pubsub"
	case "event":
		return "event"
	case "c":
		return "c"
	case "show":
		return "show"
	case "status":
		return "status"
	case "priority":
		return "priority"
	case "thread":
		return "thread"
	case "subject":
		return "subject"
	case "origin-id":
		return "origin-id"
	case "stanza-id":
		return "stanza-id"
	case "store":
		return "store"
	case "no-store":
		return "no-store"
	case "no-copy":
		return "no-copy"
	case "markable":
		return "markable"
	case "received":
		return "received"
	case "displayed":
		return "displayed"
	case "encrypted":
		return "encrypted"
	case "delay":
		return "delay"
	case "item":
		return "item"
	case "items":
		return "items"
	case "publish":
		return "publish"
	case "retract":
		return "retract"
	case "subscription":
		return "subscription"
	case "sent":
		return "sent"
	case "forwarded":
		return "forwarded"
	case "fin":
		return "fin"
	case "reference":
		return "reference"
	case "file-sharing":
		return "file-sharing"
	case "occupant-id":
		return "occupant-id"
	case "reactions":
		return "reactions"
	case "replace":
		return "replace"
	case "fallback":
		return "fallback"
	case "header":
		return "header"
	case "nick":
		return "nick"
	case "description":
		return "description"
	case "content":
		return "content"
	// prefixes
	case "stream:stream":
		return "stream:stream"
	case "db":
		return "db"
	case "xml":
		return "xml"
	// namespaces
	case NSClient:
		return NSClient
	case NSServer:
		return NSServer
	case NSStream:
		return NSStream
	case NSFraming:
		return NSFraming
	case NSXML:
		return NSXML
	case "jabber:server:dialback":
		return "jabber:server:dialback"
	case "jabber:component:accept":
		return "jabber:component:accept"
	case "urn:ietf:params:xml:ns:xmpp-tls":
		return "urn:ietf:params:xml:ns:xmpp-tls"
	case "urn:ietf:params:xml:ns:xmpp-sasl":
		return "urn:ietf:params:xml:ns:xmpp-sasl"
	case "urn:ietf:params:xml:ns:xmpp-bind":
		return "urn:ietf:params:xml:ns:xmpp-bind"
	case "urn:ietf:params:xml:ns:xmpp-stanzas":
		return "urn:ietf:params:xml:ns:xmpp-stanzas"
	case "urn:ietf:params:xml:ns:xmpp-streams":
		return "urn:ietf:params:xml:ns:xmpp-streams"
	case "urn:xmpp:sm:3":
		return "urn:xmpp:sm:3"
	case "urn:xmpp:sasl:2":
		return "urn:xmpp:sasl:2"
	case "urn:xmpp:bind:0":
		return "urn:xmpp:bind:0"
	case "urn:xmpp:fast:0":
		return "urn:xmpp:fast:0"
	case "urn:xmpp:csi:0":
		return "urn:xmpp:csi:0"
	case "urn:xmpp:ping":
		return "urn:xmpp:ping"
	case "urn:xmpp:carbons:2":
		return "urn:xmpp:carbons:2"
	case "urn:xmpp:mam:2":
		return "urn:xmpp:mam:2"
	case "urn:xmpp:sid:0":
		return "urn:xmpp:sid:0"
	case "urn:xmpp:receipts":
		return "urn:xmpp:receipts"
	case "urn:xmpp:hints":
		return "urn:xmpp:hints"
	case "urn:xmpp:delay":
		return "urn:xmpp:delay"
	case "urn:xmpp:blocking":
		return "urn:xmpp:blocking"
	case "urn:xmpp:chat-markers:0":
		return "urn:xmpp:chat-markers:0"
	case "urn:xmpp:http:upload:0":
		return "urn:xmpp:http:upload:0"
	case "urn:xmpp:jingle:1":
		return "urn:xmpp:jingle:1"
	case "urn:xmpp:jingle-message:0":
		return "urn:xmpp:jingle-message:0"
	case "jabber:iq:roster":
		return "jabber:iq:roster"
	case "jabber:iq:private":
		return "jabber:iq:private"
	case "jabber:x:data":
		return "jabber:x:data"
	case "jabber:x:oob":
		return "jabber:x:oob"
	case "vcard-temp":
		return "vcard-temp"
	case "vcard-temp:x:update":
		return "vcard-temp:x:update"
	case "http://jabber.org/protocol/disco#info":
		return "http://jabber.org/protocol/disco#info"
	case "http://jabber.org/protocol/disco#items":
		return "http://jabber.org/protocol/disco#items"
	case "http://jabber.org/protocol/caps":
		return "http://jabber.org/protocol/caps"
	case "http://jabber.org/protocol/chatstates":
		return "http://jabber.org/protocol/chatstates"
	case "http://jabber.org/protocol/muc":
		return "http://jabber.org/protocol/muc"
	case "http://jabber.org/protocol/muc#user":
		return "http://jabber.org/protocol/muc#user"
	case "http://jabber.org/protocol/pubsub":
		return "http://jabber.org/protocol/pubsub"
	case "http://jabber.org/protocol/pubsub#event":
		return "http://jabber.org/protocol/pubsub#event"
	case "http://jabber.org/protocol/bytestreams":
		return "http://jabber.org/protocol/bytestreams"
	case "http://jabber.org/protocol/ibb":
		return "http://jabber.org/protocol/ibb"
	case "http://jabber.org/protocol/si":
		return "http://jabber.org/protocol/si"
	case "eu.siacs.conversations.axolotl":
		return "eu.siacs.conversations.axolotl"
	// attribute values
	case "chat":
		return "chat"
	case "groupchat":
		return "groupchat"
	case "normal":
		return "normal"
	case "headline":
		return "headline"
	case "get":
		return "get"
	case "set":
		return "set"
	case "result":
		return "result"
	case "unavailable":
		return "unavailable"
	case "subscribe":
		return "subscribe"
	case "subscribed":
		return "subscribed"
	case "unsubscribe":
		return "unsubscribe"
	case "unsubscribed":
		return "unsubscribed"
	case "probe":
		return "probe"
	case "en":
		return "en"
	case "1.0":
		return "1.0"
	}
	return string(b)
}

// Unescape appends the decoded form of an already-validated attribute value
// or text to dst. Only the five predefined entities and character references
// can occur, because the decoder rejects everything else.
func Unescape(dst, src []byte) []byte {
	for {
		i := bytes.IndexByte(src, '&')
		if i < 0 {
			return append(dst, src...)
		}
		dst = append(dst, src[:i]...)
		src = src[i+1:]
		j := bytes.IndexByte(src, ';')
		if j < 0 {
			return append(dst, '&') // unreachable for validated input
		}
		ref := src[:j]
		src = src[j+1:]
		switch string(ref) {
		case "lt":
			dst = append(dst, '<')
		case "gt":
			dst = append(dst, '>')
		case "amp":
			dst = append(dst, '&')
		case "apos":
			dst = append(dst, '\'')
		case "quot":
			dst = append(dst, '"')
		default:
			var r rune
			if len(ref) > 1 && ref[1] == 'x' {
				for _, c := range ref[2:] {
					switch {
					case c >= '0' && c <= '9':
						r = r<<4 | rune(c-'0')
					case c >= 'a' && c <= 'f':
						r = r<<4 | rune(c-'a'+10)
					case c >= 'A' && c <= 'F':
						r = r<<4 | rune(c-'A'+10)
					}
				}
			} else {
				for _, c := range ref[1:] {
					r = r*10 + rune(c-'0')
				}
			}
			dst = utf8.AppendRune(dst, r)
		}
	}
}

// EscapeText appends s escaped for use as character data.
func EscapeText(dst []byte, s string) []byte { return escape(dst, s, false) }

// EscapeAttr appends s escaped for use in a quoted attribute value. Both
// quote styles are escaped, so either can be used.
func EscapeAttr(dst []byte, s string) []byte { return escape(dst, s, true) }

func escape(dst []byte, s string, attr bool) []byte {
	last := 0
	for i := 0; i < len(s); i++ {
		var rep string
		switch s[i] {
		case '<':
			rep = "&lt;"
		case '>':
			rep = "&gt;"
		case '&':
			rep = "&amp;"
		case '"':
			if !attr {
				continue
			}
			rep = "&quot;"
		case '\'':
			if !attr {
				continue
			}
			rep = "&apos;"
		case '\t', '\n', '\r':
			if !attr {
				continue
			}
			// Escape whitespace in attributes so it survives attribute-value normalisation.
			rep = [...]string{'\t': "&#9;", '\n': "&#10;", '\r': "&#13;"}[s[i]]
		default:
			continue
		}
		dst = append(dst, s[last:i]...)
		dst = append(dst, rep...)
		last = i + 1
	}
	return append(dst, s[last:]...)
}
