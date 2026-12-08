package c2s

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"slices"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/jid"
)

// The SCRAM credential cache (off by default, ldap.scram_cache). The server
// never sees directory passwords except at a PLAIN login, so SCRAM keys can
// only exist if they were derived then. They are dropped when the directory
// shows the password may have changed (pwdChangedTime, or modifyTimestamp
// without it), after ldap.scram_cache_max_age, and when the account is
// removed or disabled.

const (
	scramKind = "scram"
	// scramIters is the PBKDF2 count for newly cached keys: OWASP's figure
	// for PBKDF2-HMAC-SHA-512. Keys cached with fewer are derived again at
	// the next PLAIN login. Derivation runs off the login path.
	scramIters = 210_000
)

type scramHash struct {
	name string // as in the mechanism name
	new  func() hash.Hash
}

// scramHashes are SHA-2 only (ISM-1767: SHA-2 of at least 256 bits at
// SECRET); SCRAM-SHA-1 is not offered, and is refused in FIPS-only mode.
var scramHashes = []scramHash{{"SHA-512", sha512.New}, {"SHA-256", sha256.New}}

type scramCreds struct {
	Salt    []byte    `json:"salt"`
	Iters   int       `json:"iters"`
	Stored  []byte    `json:"stored"`
	Server  []byte    `json:"server"`
	Stamp   string    `json:"stamp"`
	Created time.Time `json:"created"`
}

// scramMechanisms lists the SCRAM mechanisms on offer, strongest first.
func (ss *session) scramMechanisms() []string {
	if !ss.srv.Config.Load().LDAP.SCRAMCache {
		return nil
	}
	var out []string
	if _, ok := ss.ln.Load().exporter(); ok {
		for _, h := range scramHashes {
			out = append(out, "SCRAM-"+h.name+"-PLUS")
		}
	}
	for _, h := range scramHashes {
		out = append(out, "SCRAM-"+h.name)
	}
	return out
}

// passwordStamp is what changes in the directory when the password may
// have: pwdChangedTime, or modifyTimestamp where that is not kept.
func (srv *Server) passwordStamp(bare jid.JID) string {
	if srv.Directory == nil {
		return ""
	}
	snap := srv.Directory.Load()
	if snap == nil {
		return ""
	}
	u := snap.Users[bare.Local()]
	if u == nil {
		return ""
	}
	for _, a := range []string{"pwdchangedtime", "modifytimestamp"} {
		if v := u.Attrs[a]; len(v) > 0 {
			return a + "=" + string(v[0])
		}
	}
	return ""
}

func scramKeys(h scramHash, password string, salt []byte, iters int) (stored, server []byte, err error) {
	// Fails in FIPS mode for a password or salt too short to be approved.
	salted, err := pbkdf2.Key(h.new, password, salt, iters, h.new().Size())
	if err != nil {
		return nil, nil, err
	}
	mac := func(key []byte, s string) []byte {
		m := hmac.New(h.new, key)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	sum := h.new()
	sum.Write(clientKey)
	return sum.Sum(nil), mac(salted, "Server Key"), nil
}

// scramLearn derives SCRAM keys after a successful PLAIN login, in the
// background, if the cache is on and the stored keys need refreshing.
func (srv *Server) scramLearn(domain, local, password string) {
	cfg := srv.Config.Load().LDAP
	if !cfg.SCRAMCache {
		return
	}
	bare, err := jid.New(local, domain, "")
	if err != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		stamp := srv.passwordStamp(bare)
		if c, ok := srv.scramCreds(ctx, bare, "SHA-256"); ok && c.Stamp == stamp && c.Iters >= scramIters && time.Since(c.Created) < cfg.SCRAMCacheMaxAge.D()/2 {
			stored, _, err := scramKeys(scramHashes[1], password, c.Salt, c.Iters)
			if err == nil && hmac.Equal(stored, c.Stored) {
				return // fresh, and for this password
			}
		}
		for _, h := range scramHashes {
			salt := make([]byte, 16)
			rand.Read(salt)
			stored, server, err := scramKeys(h, password, salt, scramIters)
			if err != nil {
				srv.Log.Warn("scram cache: key derivation", "user", bare.String(), "err", err)
				return
			}
			b, _ := json.Marshal(scramCreds{Salt: salt, Iters: scramIters, Stored: stored, Server: server, Stamp: stamp, Created: time.Now()})
			if err := srv.UserData.Put(ctx, bare.String(), scramKind, h.name, b); err != nil {
				srv.Log.Error("scram cache", "err", err)
				return
			}
		}
	}()
}

// scramCreds returns usable cached keys: present, not too old, and derived
// from the password the directory still has.
func (srv *Server) scramCreds(ctx context.Context, bare jid.JID, hashName string) (*scramCreds, bool) {
	raw, ok, err := srv.UserData.Get(ctx, bare.String(), scramKind, hashName)
	if err != nil || !ok {
		return nil, false
	}
	var c scramCreds
	if json.Unmarshal(raw, &c) != nil {
		return nil, false
	}
	if time.Since(c.Created) > srv.Config.Load().LDAP.SCRAMCacheMaxAge.D() || c.Stamp != srv.passwordStamp(bare) {
		return nil, false
	}
	return &c, true
}

// forgetSCRAM drops a user's cached keys.
func (srv *Server) forgetSCRAM(ctx context.Context, bare jid.JID) {
	for _, h := range scramHashes {
		srv.UserData.Delete(ctx, bare.String(), scramKind, h.name)
	}
}

// --- the SCRAM exchange (RFC 5802, RFC 7677, RFC 9266 tls-exporter) ---

type scramMech struct {
	ss   *session
	h    scramHash
	plus bool

	step       int
	gs2        string // the GS2 header as sent
	firstBare  string
	serverMsg  string
	nonce      string
	user       string
	creds      *scramCreds
	authzid    string
	authorized bool
}

func newSCRAM(ss *session, name string) (saslMech, error) {
	n := strings.TrimPrefix(name, "SCRAM-")
	plus := strings.HasSuffix(n, "-PLUS")
	n = strings.TrimSuffix(n, "-PLUS")
	for _, h := range scramHashes {
		if h.name == n {
			return &scramMech{ss: ss, h: h, plus: plus}, nil
		}
	}
	return nil, failed("invalid-mechanism", "")
}

func (m *scramMech) local() string { return m.user }

func scramAttrs(s string) map[byte]string {
	out := map[byte]string{}
	for _, p := range strings.Split(s, ",") {
		if len(p) >= 2 && p[1] == '=' {
			if _, dup := out[p[0]]; !dup {
				out[p[0]] = p[2:]
			}
		}
	}
	return out
}

func (m *scramMech) next(in []byte) ([]byte, bool, error) {
	switch m.step {
	case 0:
		if in == nil {
			return []byte{}, false, nil // ask for client-first
		}
		m.step = 1
		return m.first(string(in))
	case 1:
		m.step = 2
		return m.final(string(in))
	}
	return nil, false, failed("malformed-request", "")
}

func (m *scramMech) first(msg string) ([]byte, bool, error) {
	ss := m.ss
	// gs2-header: cb-flag "," [authzid] ","
	parts := strings.SplitN(msg, ",", 3)
	if len(parts) != 3 {
		return nil, false, failed("malformed-request", "")
	}
	cb, az := parts[0], parts[1]
	_, canBind := ss.ln.Load().exporter()
	switch {
	case m.plus && cb != "p=tls-exporter":
		return nil, false, failed("malformed-request", "SCRAM-PLUS needs tls-exporter channel binding")
	case !m.plus && strings.HasPrefix(cb, "p="):
		return nil, false, failed("malformed-request", "")
	case !m.plus && cb == "y" && canBind:
		// The client could bind but thought we could not: a downgrade.
		return nil, false, failed("not-authorized", "")
	case cb != "n" && cb != "y" && !m.plus:
		return nil, false, failed("malformed-request", "")
	}
	if az != "" {
		if !strings.HasPrefix(az, "a=") {
			return nil, false, failed("malformed-request", "")
		}
		m.authzid = scramUnescape(az[2:])
	}
	m.gs2 = cb + "," + az + ","
	m.firstBare = parts[2]
	a := scramAttrs(m.firstBare)
	if _, ext := a['m']; ext || a['n'] == "" || a['r'] == "" {
		return nil, false, failed("malformed-request", "")
	}
	name := scramUnescape(a['n'])
	if i := strings.IndexByte(name, '@'); i >= 0 && name[i+1:] == ss.domain {
		name = name[:i]
	}
	local, lerr := jid.NormalizeLocal(name)
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	if lerr == nil {
		bare, _ := jid.New(local, ss.domain, "")
		if ss.srv.accountExists(bare) {
			m.creds, _ = ss.srv.scramCreds(ctx, bare, m.h.name)
		}
		m.user = local
	}
	salt, iters := []byte(nil), scramIters
	if m.creds != nil {
		salt, iters = m.creds.Salt, m.creds.Iters
	} else {
		// Unknown users get a stable made-up salt, so failures look alike.
		h := hmac.New(sha256.New, ss.srv.FASTKey)
		h.Write([]byte("scram-salt\x00" + name))
		salt = h.Sum(nil)[:16]
	}
	snonce := make([]byte, 18)
	rand.Read(snonce)
	m.nonce = a['r'] + base64.RawStdEncoding.EncodeToString(snonce)
	m.serverMsg = "r=" + m.nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + strconv.Itoa(iters) +
		",h=" + m.ss.downgradeHash(m.h)
	return []byte(m.serverMsg), false, nil
}

func (m *scramMech) final(msg string) ([]byte, bool, error) {
	i := strings.LastIndex(msg, ",p=")
	if i < 0 {
		return nil, false, failed("malformed-request", "")
	}
	without, proofB64 := msg[:i], msg[i+3:]
	a := scramAttrs(without)
	cbWant := []byte(m.gs2)
	if m.plus {
		data, _ := m.ss.ln.Load().exporter()
		cbWant = append(cbWant, data...)
	}
	if a['c'] != base64.StdEncoding.EncodeToString(cbWant) {
		return nil, false, failed("not-authorized", "channel binding mismatch")
	}
	if a['r'] != m.nonce {
		return nil, false, failed("malformed-request", "")
	}
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || m.creds == nil || len(proof) != m.h.new().Size() {
		return nil, false, failed("not-authorized", "")
	}
	authMsg := m.firstBare + "," + m.serverMsg + "," + without
	mac := func(key []byte) []byte {
		h := hmac.New(m.h.new, key)
		h.Write([]byte(authMsg))
		return h.Sum(nil)
	}
	sig := mac(m.creds.Stored)
	clientKey := make([]byte, len(proof))
	for i := range proof {
		clientKey[i] = proof[i] ^ sig[i]
	}
	sum := m.h.new()
	sum.Write(clientKey)
	if !hmac.Equal(sum.Sum(nil), m.creds.Stored) {
		return nil, false, failed("not-authorized", "")
	}
	if err := m.ss.checkAuthzid(m.authzid, m.user); err != nil {
		return nil, false, err
	}
	return []byte("v=" + base64.StdEncoding.EncodeToString(mac(m.creds.Server))), true, nil
}

func scramUnescape(s string) string {
	return strings.NewReplacer("=2C", ",", "=3D", "=").Replace(s)
}

// downgradeHash is the XEP-0474 (SSDP) hash of the mechanisms and channel
// bindings this session was offered: the client checks it, and the SCRAM
// proof signs it, so a man in the middle can't remove the stronger ones.
// SASL1 and SASL2 offer the same list here.
func (ss *session) downgradeHash(h scramHash) string {
	return ssdpHash(h.new, ss.passwordMechanisms(), ss.channelBindings())
}

func ssdpHash(newHash func() hash.Hash, mechs, cbs []string) string {
	mechs = slices.Sorted(slices.Values(mechs))
	s := strings.Join(mechs, "\x1e")
	if cbs != nil {
		s += "\x1f" + strings.Join(slices.Sorted(slices.Values(cbs)), "\x1e")
	}
	d := newHash()
	d.Write([]byte(s))
	return base64.StdEncoding.EncodeToString(d.Sum(nil))
}
