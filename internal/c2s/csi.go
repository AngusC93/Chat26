package c2s

import (
	"xmppd/internal/stanza"
	"xmppd/internal/xmlstream"
)

// Client state indication (XEP-0352). While a client says it is inactive
// (typically a phone app in the background), stanzas that only update what
// is on screen wait: presence, and messages carrying nothing but a chat
// state. Only the latest of each per sender is kept. Anything else (a
// message with content, an iq, a subscription request) is delivered at once,
// with everything held before it, and so is everything held when the client
// becomes active again.

const (
	nsCSI = "urn:xmpp:csi:0"
	// maxHeld bounds the buffer; past it, what is held is delivered.
	maxHeld = 500
)

type heldKey struct {
	kind byte // 'p' presence, 'c' chat state
	from string
}

type csiState struct {
	inactive bool
	held     []*stanza.Stanza
	index    map[heldKey]int // position in held
}

// hold keeps st back if it can wait, replacing an older one of the same kind
// from the same sender. It reports whether st was held.
func (c *csiState) hold(st *stanza.Stanza) bool {
	var kind byte
	switch {
	case st.Name == "presence" && (st.Type == "" || st.Type == "unavailable"):
		kind = 'p'
	case st.Name == "message" && st.Type != "error" && st.Type != "groupchat" && onlyChatState(st):
		kind = 'c'
	default:
		return false
	}
	if len(c.held) >= maxHeld {
		return false // the caller flushes, then delivers st
	}
	k := heldKey{kind, st.From.String()}
	if c.index == nil {
		c.index = map[heldKey]int{}
	}
	if i, ok := c.index[k]; ok {
		c.held[i] = st
		return true
	}
	c.index[k] = len(c.held)
	c.held = append(c.held, st)
	return true
}

// take returns and clears what is held, oldest first.
func (c *csiState) take() []*stanza.Stanza {
	h := c.held
	c.held, c.index = nil, nil
	return h
}

func onlyChatState(st *stanza.Stanza) bool {
	e, err := xmlstream.ParseElement(st.Raw, xmlstream.NSClient, nil)
	if err != nil {
		return false
	}
	kids := e.Elements()
	if len(kids) == 0 {
		return false
	}
	for _, k := range kids {
		if k.Space != nsChatStates {
			return false
		}
	}
	return true
}

// onCSI handles <active/> and <inactive/>.
func (ss *session) onCSI(state string) {
	if !ss.srv.Config.Load().Stream.CSI {
		return
	}
	sm := &ss.sm
	switch state {
	case "inactive":
		sm.mu.Lock()
		ss.csi.inactive = true
		sm.mu.Unlock()
	case "active":
		ss.flushHeld()
	}
}

// flushHeld makes the session active and delivers what was held, under
// the lock so nothing newer can overtake it.
func (ss *session) flushHeld() {
	sm := &ss.sm
	sm.mu.Lock()
	ss.csi.inactive = false
	if sm.ended {
		ss.csi.take()
		sm.mu.Unlock()
		return
	}
	for _, st := range ss.csi.take() {
		if r := ss.enqueue(st); r != queued {
			ss.afterEnqueue(r)
			return
		}
	}
	sm.mu.Unlock()
}
