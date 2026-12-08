package c2s

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"xmppd/internal/auth"
	"xmppd/internal/fast"
	"xmppd/internal/jid"
	"xmppd/internal/xmlstream"
)

// SASL mechanisms, shared by RFC 6120 SASL and SASL2 (XEP-0388).
//
// PLAIN checks the password against the directory. FAST (XEP-0484) uses
// HT-SHA-256 with a token from an earlier login and never touches the
// directory. SCRAM is offered only when the credential cache is on and keys
// were derived at an earlier PLAIN login (see scram.go).

const (
	nsSASL2  = "urn:xmpp:sasl:2"
	nsBind2  = "urn:xmpp:bind:0"
	nsFAST   = "urn:xmpp:fast:0"
	nsSASLCB = "urn:xmpp:sasl-cb:0"

	mechHTNone = "HT-SHA-256-NONE"
	mechHTExpr = "HT-SHA-256-EXPR"

	// exporterLabel is the tls-exporter channel binding (RFC 9266).
	exporterLabel = "EXPORTER-Channel-Binding"
)

// saslMech is one authentication exchange.
type saslMech interface {
	// next takes the client's data (nil if it sent none) and returns a
	// challenge, or done with the additional data for success.
	next(in []byte) (out []byte, done bool, err error)
	// local is the authenticated localpart once done.
	local() string
}

// saslError is a SASL failure condition (RFC 6120 §6.5).
type saslError struct{ cond, text string }

func (e *saslError) Error() string { return "sasl: " + e.cond }

func failed(cond, text string) error { return &saslError{cond, text} }

// exporter returns the tls-exporter channel binding data of l.
func (l *link) exporter() ([]byte, bool) {
	if l.tls == nil || l.tls.Version < 0x0304 {
		return nil, false
	}
	b, err := l.tls.ExportKeyingMaterial(exporterLabel, nil, 32)
	return b, err == nil
}

// fastMechanisms are the FAST mechanisms usable on this connection.
func (ss *session) fastMechanisms() []string {
	if ss.srv.FAST == nil {
		return nil
	}
	if _, ok := ss.ln.Load().exporter(); ok {
		return []string{mechHTExpr, mechHTNone}
	}
	return []string{mechHTNone}
}

// passwordMechanisms are offered in both SASL and SASL2.
// OAUTHBEARER is added while single sign-on is configured.
// With chat_client.refuse_passwords only OAUTHBEARER is left.
func (ss *session) passwordMechanisms() []string {
	cc := ss.srv.Config.Load().ChatClient
	var m []string
	if !cc.RefusePasswords {
		m = append(ss.scramMechanisms(), "PLAIN")
	}
	if cc.SSO.Configured() {
		m = append(m, mechOAuthBearer)
	}
	return m
}

func (ss *session) appendAuthFeatures(b []byte) []byte {
	mechs := ss.passwordMechanisms()
	b = append(b, "<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>"...)
	for _, m := range mechs {
		b = append(b, "<mechanism>"+m+"</mechanism>"...)
	}
	b = append(b, "</mechanisms><authentication xmlns='urn:xmpp:sasl:2'>"...)
	for _, m := range mechs {
		b = append(b, "<mechanism>"+m+"</mechanism>"...)
	}
	b = append(b, "<inline><bind xmlns='urn:xmpp:bind:0'><inline>"+
		"<feature var='urn:xmpp:carbons:2'/><feature var='urn:xmpp:csi:0'/><feature var='urn:xmpp:sm:3'/>"+
		"</inline></bind><sm xmlns='urn:xmpp:sm:3'/>"...)
	if fm := ss.fastMechanisms(); len(fm) > 0 {
		b = append(b, "<fast xmlns='urn:xmpp:fast:0'>"...)
		for _, m := range fm {
			b = append(b, "<mechanism>"+m+"</mechanism>"...)
		}
		b = append(b, "</fast>"...)
	}
	b = append(b, "</inline></authentication>"...)
	if cbs := ss.channelBindings(); cbs != nil {
		b = append(b, "<sasl-channel-binding xmlns='urn:xmpp:sasl-cb:0'>"...)
		for _, t := range cbs {
			b = append(b, "<channel-binding type='"+t+"'/>"...)
		}
		b = append(b, "</sasl-channel-binding>"...)
	}
	return b
}

// channelBindings are the types advertised with XEP-0440, nil if none.
func (ss *session) channelBindings() []string {
	if _, ok := ss.ln.Load().exporter(); ok {
		return []string{"tls-exporter"}
	}
	return nil
}

// startMech begins an exchange, applying the per-IP login rate limit.
func (ss *session) startMech(name string, sasl2 bool) (saslMech, error) {
	ss.authMech = name
	cfg := ss.srv.Config.Load()
	// Burst: one second's worth of attempts, and at least 5.
	if !ss.srv.loginLimiter.Allow(ss.ip, cfg.Limits.LoginRatePerIP, max(5, int(cfg.Limits.LoginRatePerIP))) {
		ss.log.Debug("login rate limited", "ip", ss.ip)
		return nil, failed("temporary-auth-failure", "Too many login attempts; try again later.")
	}
	switch {
	case name == "PLAIN" && contains(ss.passwordMechanisms(), name):
		return &plainMech{ss: ss}, nil
	case sasl2 && (name == mechHTNone || name == mechHTExpr) && contains(ss.fastMechanisms(), name):
		return &htMech{ss: ss, name: name}, nil
	case contains(ss.scramMechanisms(), name) && contains(ss.passwordMechanisms(), name):
		return newSCRAM(ss, name)
	case name == mechOAuthBearer && contains(ss.passwordMechanisms(), name):
		return &oauthMech{ss: ss}, nil
	}
	return nil, failed("invalid-mechanism", "")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// decodeSASL reads base64 SASL data: "" is no data, "=" is empty data.
func decodeSASL(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	switch text {
	case "":
		return nil, nil
	case "=":
		return []byte{}, nil
	}
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, failed("incorrect-encoding", "")
	}
	return b, nil
}

// checkAuthzid accepts an empty authorization identity or the user's own.
func (ss *session) checkAuthzid(authzid, local string) error {
	if authzid == "" {
		return nil
	}
	if z, err := jid.Parse(authzid); err != nil || z.String() != local+"@"+ss.domain {
		return failed("invalid-authzid", "")
	}
	return nil
}

// passwordLogin checks a password against the directory.
func (ss *session) passwordLogin(authcid, password string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ss.authTried = authcid
	local, err := ss.srv.Auth.Authenticate(ctx, authcid, password)
	switch {
	case err == nil:
		ss.srv.scramLearn(ss.domain, local, password)
		return local, nil
	case errors.Is(err, auth.ErrTemporary):
		ss.log.Warn("authentication backend unavailable", "err", err)
		return "", failed("temporary-auth-failure", "")
	case errors.Is(err, auth.ErrDisabled):
		return "", failed("account-disabled", "")
	}
	return "", failed("not-authorized", "")
}

// --- PLAIN (RFC 4616) ---

type plainMech struct {
	ss    *session
	asked bool
	user  string
}

func (m *plainMech) local() string { return m.user }

func (m *plainMech) next(in []byte) ([]byte, bool, error) {
	if in == nil {
		if m.asked {
			return nil, false, failed("malformed-request", "")
		}
		m.asked = true // no initial response: ask for it (RFC 6120 §6.4.2)
		return []byte{}, false, nil
	}
	parts := bytes.Split(in, []byte{0})
	if len(parts) != 3 || len(parts[1]) == 0 {
		return nil, false, failed("malformed-request", "")
	}
	local, err := m.ss.passwordLogin(string(parts[1]), string(parts[2]))
	if err != nil {
		return nil, false, err
	}
	if err := m.ss.checkAuthzid(string(parts[0]), local); err != nil {
		return nil, false, err
	}
	m.user = local
	return nil, true, nil
}

// --- FAST: HT-SHA-256 (XEP-0484) ---

type htMech struct {
	ss    *session
	name  string
	user  string
	token *fast.Token
}

func (m *htMech) local() string { return m.user }

func (m *htMech) cbData() []byte {
	if m.name == mechHTExpr {
		b, _ := m.ss.ln.Load().exporter()
		return b
	}
	return nil
}

func htHash(token, label string, cb []byte) []byte {
	h := hmac.New(sha256.New, []byte(token))
	h.Write([]byte(label))
	h.Write(cb)
	return h.Sum(nil)
}

func (m *htMech) next(in []byte) ([]byte, bool, error) {
	ss := m.ss
	i := bytes.IndexByte(in, 0)
	if in == nil || i <= 0 {
		return nil, false, failed("malformed-request", "")
	}
	name, proof := string(in[:i]), in[i+1:]
	ss.authTried = name
	if at := strings.IndexByte(name, '@'); at >= 0 {
		if name[at+1:] != ss.domain {
			return nil, false, failed("not-authorized", "")
		}
		name = name[:at]
	}
	local, err := jid.NormalizeLocal(name)
	if err != nil {
		return nil, false, failed("not-authorized", "")
	}
	user := local + "@" + ss.domain
	bare, _ := jid.Parse(user)
	if !ss.srv.accountExists(bare) {
		return nil, false, failed("not-authorized", "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	tokens, err := ss.srv.FAST.List(ctx, user)
	if err != nil {
		ss.log.Error("fast tokens", "err", err)
		return nil, false, failed("temporary-auth-failure", "")
	}
	cb := m.cbData()
	for _, t := range tokens {
		if t.Mechanism != m.name {
			continue
		}
		value := fast.Value(ss.srv.FASTKey, t)
		if !hmac.Equal(proof, htHash(value, "Initiator", cb)) {
			if ss.srv.FASTPrevKey == nil {
				continue
			}
			if value = fast.Value(ss.srv.FASTPrevKey, t); !hmac.Equal(proof, htHash(value, "Initiator", cb)) {
				continue
			}
		}
		// Replay protection (XEP-0484 §4.2): the count is required and must
		// increase with every use. Without it an HT-SHA-256-NONE proof is the
		// same every time, so a captured one could be replayed.
		r := ss.sasl2
		if r == nil || r.fastCount == nil {
			return nil, false, failed("not-authorized", "A token count is required")
		}
		ok, err := ss.srv.FAST.Advance(ctx, user, t.ID, *r.fastCount)
		if err != nil {
			ss.log.Error("fast token count", "err", err)
			return nil, false, failed("temporary-auth-failure", "")
		}
		if !ok {
			return nil, false, failed("not-authorized", "Token count reused")
		}
		m.user, m.token = local, &t
		return htHash(value, "Responder", cb), true, nil
	}
	return nil, false, failed("not-authorized", "")
}

// --- RFC 6120 SASL ---

func (ss *session) onSASL(tok *xmlstream.Token) error {
	el, err := xmlstream.ParseElement(tok.Raw, xmlstream.NSClient, ss.outer)
	if err != nil {
		return serr("not-well-formed", "")
	}
	var in []byte
	switch tok.Local {
	case "auth":
		m, err := ss.startMech(el.Attr("mechanism"), false)
		if err != nil {
			return ss.saslFailure(err)
		}
		ss.mech, ss.sasl2 = m, nil
		if in, err = decodeSASL(el.Text()); err != nil {
			return ss.saslFailure(err)
		}
	case "response":
		if ss.mech == nil {
			return ss.saslFailure(failed("malformed-request", ""))
		}
		if in, err = decodeSASL(el.Text()); err != nil {
			return ss.saslFailure(err)
		}
		if in == nil {
			in = []byte{}
		}
	case "abort":
		return ss.saslFailure(failed("aborted", ""))
	default:
		return serr("unsupported-stanza-type", "")
	}
	out, done, err := ss.mech.next(in)
	if err != nil {
		return ss.saslFailure(err)
	}
	if !done {
		return ss.writeNow([]byte("<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>" + encodeSASL(out) + "</challenge>"))
	}
	if err := ss.loginAllowed(ss.mech.local()); err != nil {
		return ss.saslFailure(err)
	}
	ss.authenticated(ss.mech.local())
	b := "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'"
	if len(out) > 0 {
		b += ">" + base64.StdEncoding.EncodeToString(out) + "</success>"
	} else {
		b += "/>"
	}
	if err := ss.writeNow([]byte(b)); err != nil {
		return err
	}
	ss.headerSent = false
	if l := ss.ln.Load(); !l.framed {
		l.dec.Restart()
	}
	return nil
}

func encodeSASL(b []byte) string {
	if len(b) == 0 {
		return "="
	}
	return base64.StdEncoding.EncodeToString(b)
}

// loginAllowed refuses banned accounts, and those the licence does not
// cover, whatever the mechanism.
func (ss *session) loginAllowed(local string) error {
	if b := ss.srv.banned(local, ss.domain); b != nil {
		ss.log.Info("login refused: account banned", "user", local+"@"+ss.domain, "ban", b.ID)
		text := "This account is suspended."
		if b.Reason != "" {
			text += " " + b.Reason
		}
		return failed("account-disabled", text)
	}
	if lm := ss.srv.Licence; lm != nil {
		account := strings.ToLower(local + "@" + ss.domain)
		if ok, why := lm.Allow(context.Background(), account); !ok {
			ss.log.Warn("login refused: not covered by the licence", "user", account, "licence", lm.Status().State)
			if ss.srv.Audit != nil {
				ss.srv.Audit(account, "licence.login_refused", account, map[string]any{"reason": why})
			}
			return failed("account-disabled", why)
		}
	}
	return nil
}

// authenticated records a successful login.
func (ss *session) authenticated(local string) {
	ss.mech = nil
	ss.authed, ss.local = true, local
	ss.agent = clientAgent{Mech: ss.authMech}
	ss.srv.Metrics.Logins.Inc()
	ss.srv.signedIn(local + "@" + ss.domain)
	ss.log = ss.log.With("user", local+"@"+ss.domain)
}

// saslFailure reports a failed exchange (SASL or SASL2) and ends the stream
// after too many.
func (ss *session) saslFailure(err error) error {
	var se *saslError
	if !errors.As(err, &se) {
		return err
	}
	if se.cond != "aborted" {
		// ISM-1911: failed logons are logged with who and from where (the
		// session's logger carries the IP). The username is as sent, whether
		// or not such an account exists.
		user := ss.authTried
		if ss.mech != nil && ss.mech.local() != "" {
			user = ss.mech.local()
		}
		ss.log.Warn("authentication failed", "user", user, "mechanism", ss.authMech, "condition", se.cond)
		if se.cond == "not-authorized" && passwordMechanism(ss.authMech) {
			ss.srv.passwordFailed(user, ss.domain)
		}
	}
	ss.authTried = ""
	ss.mech = nil
	ns, elem := nsSASL, "failure"
	if ss.sasl2 != nil {
		ns = nsSASL2
	}
	b := []byte("<" + elem + " xmlns='" + ns + "'><" + se.cond + " xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
	if se.text != "" {
		b = append(b, "<text xml:lang='en'>"...)
		b = xmlstream.EscapeText(b, se.text)
		b = append(b, "</text>"...)
	}
	b = append(b, "</"+elem+">"...)
	ss.sasl2 = nil
	if err := ss.writeNow(b); err != nil {
		return err
	}
	switch se.cond {
	case "aborted", "temporary-auth-failure":
		return nil
	}
	ss.srv.Metrics.Failures.Inc()
	ss.authFailures++
	if ss.authFailures >= maxAuthFailures {
		return serr("policy-violation", "too many authentication failures")
	}
	return nil
}
