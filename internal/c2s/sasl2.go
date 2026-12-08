package c2s

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/fast"
	"xmppd/internal/xmlstream"
)

// SASL2 (XEP-0388) with Bind2 (XEP-0386), inline stream resumption
// (XEP-0198) and FAST tokens (XEP-0484): a reconnecting client
// authenticates, binds or resumes, and enables what it needs in one round
// trip, without a stream restart.

// sasl2Req is what the client asked for alongside authentication.
type sasl2Req struct {
	agentID      string
	software     string // from <user-agent/>, for XEP-0494 listings
	device       string
	bind         *xmlstream.Element
	resume       *xmlstream.Element
	requestToken string // mechanism of a requested FAST token
	fastCount    *uint32
	invalidate   bool // the FAST token used is to be revoked
}

func (ss *session) onSASL2(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, ss.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	var in []byte
	switch tok.Local {
	case "authenticate":
		req := &sasl2Req{bind: el.Child(nsBind2, "bind"), resume: el.Child(nsSM, "resume")}
		if ua := el.Child(nsSASL2, "user-agent"); ua != nil {
			if id := ua.Attr("id"); len(id) <= 128 {
				req.agentID = id
			}
			req.software = clip(ua.Child(nsSASL2, "software"), 64)
			req.device = clip(ua.Child(nsSASL2, "device"), 64)
		}
		if rt := el.Child(nsFAST, "request-token"); rt != nil {
			req.requestToken = rt.Attr("mechanism")
		}
		if f := el.Child(nsFAST, "fast"); f != nil {
			if n, err := strconv.ParseUint(f.Attr("count"), 10, 32); err == nil {
				c := uint32(n)
				req.fastCount = &c
			}
			req.invalidate = f.Attr("invalidate") == "true" || f.Attr("invalidate") == "1"
		}
		ss.sasl2 = req
		m, err := ss.startMech(el.Attr("mechanism"), true)
		if err != nil {
			return ss.saslFailure(err)
		}
		ss.mech = m
		if ir := el.Child(nsSASL2, "initial-response"); ir != nil {
			if in, err = decodeSASL(ir.Text()); err != nil {
				return ss.saslFailure(err)
			}
			if in == nil {
				in = []byte{}
			}
		}
	case "response":
		if ss.mech == nil || ss.sasl2 == nil {
			ss.sasl2 = &sasl2Req{}
			return ss.saslFailure(failed("malformed-request", ""))
		}
		if in, err = decodeSASL(el.Text()); err != nil {
			return ss.saslFailure(err)
		}
		if in == nil {
			in = []byte{}
		}
	case "abort":
		if ss.sasl2 == nil {
			ss.sasl2 = &sasl2Req{}
		}
		return ss.saslFailure(failed("aborted", ""))
	default:
		return serr("unsupported-stanza-type", "")
	}
	out, done, err := ss.mech.next(in)
	if err != nil {
		return ss.saslFailure(err)
	}
	if !done {
		return ss.writeNow([]byte("<challenge xmlns='urn:xmpp:sasl:2'>" + encodeSASL(out) + "</challenge>"))
	}
	if err := ss.loginAllowed(ss.mech.local()); err != nil {
		return ss.saslFailure(err)
	}
	return ss.sasl2Success(out)
}

func (ss *session) sasl2Success(additional []byte) error {
	req := ss.sasl2
	var used *fast.Token
	if ht, ok := ss.mech.(*htMech); ok {
		used = ht.token
	}
	ss.authenticated(ss.mech.local())
	ss.agent.ID, ss.agent.Software, ss.agent.Device = req.agentID, req.software, req.device
	ss.sasl2 = nil
	bare := ss.local + "@" + ss.domain

	// The success element, filled in below.
	var inner []byte
	if len(additional) > 0 {
		inner = append(inner, "<additional-data>"+base64.StdEncoding.EncodeToString(additional)+"</additional-data>"...)
	}
	inner = append(inner, ss.fastTokens(req, used)...)

	if req.resume != nil {
		h, ok := parseH(req.resume.Attr("h"))
		cond := "bad-request"
		if ok {
			old, resend, resumed, c := ss.takeOver(req.resume.Attr("previd"), h)
			if old != nil {
				head := successXML(old.jid.String(), append(inner, resumed...))
				return old.completeResume(ss, head, resend)
			}
			cond = c
		}
		inner = append(inner, smFailed(cond)...)
	}

	if req.bind == nil {
		// Without Bind2 the client binds as usual: features follow at once,
		// with no stream restart.
		if err := ss.writeNow(successXML(bare, inner)); err != nil {
			return err
		}
		return ss.sendFeatures()
	}
	if err := ss.prepareBind(ss.bind2Resource(req)); err != nil {
		return ss.saslFailure(failed("temporary-auth-failure", ""))
	}
	bound := []byte("<bound xmlns='urn:xmpp:bind:0'>")
	for _, c := range req.bind.Elements() {
		switch {
		case c.Space == nsSM && c.Local == "enable":
			bound = append(bound, ss.enableInline(c)...)
		case c.Space == nsCarbons && c.Local == "enable":
			ss.carbons.Store(true)
		case c.Space == nsCSI && c.Local == "inactive" && ss.srv.Config.Load().Stream.CSI:
			ss.csi.inactive = true
		}
	}
	bound = append(bound, "</bound>"...)
	if err := ss.writeNow(successXML(ss.jid.String(), append(inner, bound...))); err != nil {
		return err
	}
	ss.activate()
	return nil
}

func successXML(authzid string, inner []byte) []byte {
	b := []byte("<success xmlns='urn:xmpp:sasl:2'>")
	b = append(b, inner...)
	b = append(b, "<authorization-identifier>"...)
	b = xmlstream.EscapeText(b, authzid)
	b = append(b, "</authorization-identifier></success>"...)
	return b
}

// bind2Resource picks the resource: the client's tag, and a part that is
// stable per client (from its user-agent id), so a client that reconnects
// replaces its old session instead of piling up resources.
func (ss *session) bind2Resource(req *sasl2Req) string {
	tag := ""
	if t := req.bind.Child(nsBind2, "tag"); t != nil {
		for _, r := range strings.TrimSpace(t.Text()) {
			if len(tag) < 32 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				tag += string(r)
			}
		}
	}
	suffix := newID()[:8]
	if req.agentID != "" {
		h := sha256.Sum256([]byte(ss.local + "\x00" + req.agentID))
		suffix = hex.EncodeToString(h[:4])
	}
	if tag == "" {
		return suffix
	}
	return tag + "." + suffix
}

// enableInline enables stream management inside Bind2. Counting starts
// with the success element, before which nothing can be queued.
func (ss *session) enableInline(el *xmlstream.Element) []byte {
	sm := &ss.sm
	resume := el.Attr("resume") == "true" || el.Attr("resume") == "1"
	window := ss.srv.Config.Load().Stream.SMResumeTimeout.D()
	if m, err := strconv.Atoi(el.Attr("max")); err == nil && m > 0 && time.Duration(m)*time.Second < window {
		window = time.Duration(m) * time.Second
	}
	b := []byte("<enabled xmlns='urn:xmpp:sm:3'")
	sm.mu.Lock()
	sm.enabled = true
	if resume {
		sm.id, sm.window = newSMID(), window
		ss.srv.resumable.Store(sm.id, ss)
		b = append(b, " id='"+sm.id+"' resume='true' max='"+strconv.Itoa(int(window/time.Second))+"'"...)
	}
	sm.mu.Unlock()
	return append(b, "/>"...)
}

// fastTokens handles the FAST parts of a login: revoking the token used if
// asked, and issuing a token when one was requested or the one used is
// past half its life (rotation, XEP-0484 §4.3).
func (ss *session) fastTokens(req *sasl2Req, used *fast.Token) []byte {
	srv := ss.srv
	if srv.FAST == nil {
		return nil
	}
	user := ss.local + "@" + ss.domain
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	ttl := srv.Config.Load().Stream.FASTTokenTTL.D()
	mech, agent := req.requestToken, req.agentID
	if used != nil {
		if req.invalidate {
			srv.FAST.Delete(ctx, user, used.ID)
			return nil
		}
		if mech == "" && time.Since(used.Created) > ttl/2 {
			mech = used.Mechanism
		}
		agent = used.Agent
	}
	if mech == "" || agent == "" || !contains([]string{mechHTExpr, mechHTNone}, mech) {
		return nil
	}
	now := time.Now()
	t := fast.Token{User: user, Agent: agent, ID: newID(), Mechanism: mech, Created: now, Expires: now.Add(ttl)}
	if err := srv.FAST.Put(ctx, t); err != nil {
		ss.log.Error("issuing fast token", "err", err)
		return nil
	}
	b := []byte("<token xmlns='urn:xmpp:fast:0' expiry='" + t.Expires.UTC().Format(time.RFC3339) + "' token='")
	b = xmlstream.EscapeAttr(b, fast.Value(srv.FASTKey, t))
	return append(b, "'/>"...)
}
