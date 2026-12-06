package c2s_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/limits"
	"xmppd/internal/xmlstream"
	"xmppd/internal/xmpptest"
)

// testIdP is a minimal OIDC provider: discovery and keys, plus token minting.
type testIdP struct {
	*httptest.Server
	key    *rsa.PrivateKey
	caFile string
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &testIdP{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": p.URL, "jwks_uri": p.URL + "/jwks",
			"authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "alg": "RS256", "use": "sig",
			"kid": "k1", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Close)
	p.caFile = filepath.Join(t.TempDir(), "idp-ca.pem")
	os.WriteFile(p.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Certificate().Raw}), 0o644)
	return p
}

// token signs claims (defaults: this issuer, audience "chat", valid for an hour).
func (p *testIdP) token(t *testing.T, claims map[string]any, signer *rsa.PrivateKey) string {
	t.Helper()
	c := map[string]any{"iss": p.URL, "aud": "chat", "sub": "s1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		c[k] = v
	}
	if signer == nil {
		signer = p.key
	}
	b64 := base64.RawURLEncoding.EncodeToString
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	body, _ := json.Marshal(c)
	in := b64(hdr) + "." + b64(body)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64(sig)
}

func bearer(authzid, token string) []byte {
	a := ""
	if authzid != "" {
		a = "a=" + authzid
	}
	return []byte("n," + a + ",\x01auth=Bearer " + token + "\x01\x01")
}

func hasMechanism(features *xmlstream.Element, mech string) bool {
	return features != nil && strings.Contains(features.String(), "<mechanism>"+mech+"</mechanism>")
}

func TestOAuthBearer(t *testing.T) {
	e := newEnv(t)
	idp := newTestIdP(t)
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}, "bob": {Local: "bob", DN: "uid=bob"},
	}, nil, 500))
	e.srv.Directory = dir
	const agent = "<user-agent xmlns='urn:xmpp:sasl:2' id='7c1f0b52-oauth-test'><software>test</software></user-agent>"

	// Not offered, and refused, until an OIDC method is configured.
	c, err := xmpptest.Open(e.opts("alice", "", "w"))
	if err != nil {
		t.Fatal(err)
	}
	if hasMechanism(c.StreamFeatures, "OAUTHBEARER") {
		t.Fatalf("offered without configuration: %s", c.StreamFeatures)
	}
	if r, _ := c.Authenticate2("OAUTHBEARER", bearer("", idp.token(t, map[string]any{"preferred_username": "alice"}, nil)), agent); r == nil || r.Local != "failure" || !strings.Contains(r.String(), "invalid-mechanism") {
		t.Fatalf("unconfigured: %v", r)
	}
	c.Close()

	setConfig(t, e, func(r *config.Runtime) {
		r.ChatClient.SSO = config.SSOConfig{Issuer: idp.URL, ClientID: "chat", CAFile: idp.caFile}
	})

	open := func(t *testing.T) *xmpptest.Client {
		t.Helper()
		c, err := xmpptest.Open(e.opts("alice", "", "w"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		if !hasMechanism(c.StreamFeatures, "OAUTHBEARER") {
			t.Fatalf("OAUTHBEARER not offered: %s", c.StreamFeatures)
		}
		return c
	}

	t.Run("sasl2-with-fast-token", func(t *testing.T) {
		c := open(t)
		tok := idp.token(t, map[string]any{"preferred_username": "alice"}, nil)
		r, err := c.Authenticate2("OAUTHBEARER", bearer("alice@example.com", tok), agent+
			"<bind xmlns='urn:xmpp:bind:0'><tag>web</tag></bind><request-token xmlns='urn:xmpp:fast:0' mechanism='HT-SHA-256-NONE'/>")
		if err != nil || r.Local != "success" {
			t.Fatalf("sign-in: %v %v", r, err)
		}
		if !strings.HasPrefix(c.JID, "alice@example.com/") {
			t.Fatalf("bound as %s", c.JID)
		}
		if r.Child("urn:xmpp:fast:0", "token") == nil {
			t.Fatalf("no FAST token, so reconnects would need the IdP: %s", r)
		}
	})

	t.Run("legacy-sasl", func(t *testing.T) {
		c := open(t)
		tok := idp.token(t, map[string]any{"preferred_username": "bob@example.com"}, nil)
		c.Send("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='OAUTHBEARER'>" + base64.StdEncoding.EncodeToString(bearer("", tok)) + "</auth>")
		if r, err := c.Next(); err != nil || r.Local != "success" {
			t.Fatalf("legacy SASL: %v %v", r, err)
		}
	})

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	refusals := []struct {
		name    string
		claims  map[string]any
		signer  *rsa.PrivateKey
		authzid string
	}{
		{"wrong-audience", map[string]any{"preferred_username": "alice", "aud": "someone-else"}, nil, ""},
		{"expired", map[string]any{"preferred_username": "alice", "exp": time.Now().Add(-time.Minute).Unix()}, nil, ""},
		{"wrong-key", map[string]any{"preferred_username": "alice"}, other, ""},
		{"wrong-issuer", map[string]any{"preferred_username": "alice", "iss": "https://evil.example"}, nil, ""},
		{"unknown-user", map[string]any{"preferred_username": "carol"}, nil, ""},
		{"other-domain", map[string]any{"preferred_username": "alice@other.example"}, nil, ""},
		{"no-username", map[string]any{}, nil, ""},
		{"empty-token", nil, nil, ""},
	}
	for _, rc := range refusals {
		t.Run(rc.name, func(t *testing.T) {
			c := open(t)
			tok := ""
			if rc.claims != nil {
				tok = idp.token(t, rc.claims, rc.signer)
			}
			// RFC 7628 §3.2.2 / XEP-0493: the error comes as a challenge
			// naming the provider; acknowledging it ends in failure.
			r, err := c.Authenticate2("OAUTHBEARER", bearer("", tok), agent)
			if err != nil || r.Local != "challenge" {
				t.Fatalf("want an error challenge, got %v %v", r, err)
			}
			raw, _ := base64.StdEncoding.DecodeString(r.Text())
			var msg map[string]string
			if json.Unmarshal(raw, &msg) != nil || msg["status"] != "invalid_token" ||
				msg["openid-configuration"] != idp.URL+"/.well-known/openid-configuration" || msg["scope"] != "openid profile" {
				t.Fatalf("challenge %s", raw)
			}
			c.Send("<response xmlns='urn:xmpp:sasl:2'>AQ==</response>")
			if f, err := c.Next(); err != nil || f.Local != "failure" || !strings.Contains(f.String(), "not-authorized") {
				t.Fatalf("after acknowledging: %v %v", f, err)
			}
		})
	}

	t.Run("authzid-mismatch", func(t *testing.T) {
		c := open(t)
		r, _ := c.Authenticate2("OAUTHBEARER", bearer("bob@example.com", idp.token(t, map[string]any{"preferred_username": "alice"}, nil)), agent)
		if r == nil || r.Local != "failure" || !strings.Contains(r.String(), "invalid-authzid") {
			t.Fatalf("got %v", r)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		c := open(t)
		r, _ := c.Authenticate2("OAUTHBEARER", []byte("auth=Bearer x"), agent)
		if r == nil || r.Local != "failure" || !strings.Contains(r.String(), "malformed-request") {
			t.Fatalf("got %v", r)
		}
	})

	t.Run("banned", func(t *testing.T) {
		if _, err := e.srv.AddBan(context.Background(), limits.Ban{Kind: limits.BanAccount, Target: "alice@example.com"}); err != nil {
			t.Fatal(err)
		}
		c := open(t)
		r, _ := c.Authenticate2("OAUTHBEARER", bearer("", idp.token(t, map[string]any{"preferred_username": "alice"}, nil)), agent)
		if r == nil || r.Local != "failure" || !strings.Contains(r.String(), "account-disabled") {
			t.Fatalf("banned account signed in: %v", r)
		}
	})
}

// With refuse_passwords, password mechanisms are neither offered nor taken
// (so the provider's MFA cannot be bypassed by a native client), and a token
// must show the authentication strength configured.
func TestSSORequired(t *testing.T) {
	e := newEnv(t)
	idp := newTestIdP(t)
	dir := &directory.Directory{}
	dir.Store(directory.Build("example.com", map[string]*directory.User{
		"alice": {Local: "alice", DN: "uid=alice"}}, nil, 500))
	e.srv.Directory = dir
	setConfig(t, e, func(r *config.Runtime) {
		r.LDAP.SCRAMCache = true
		r.ChatClient.RefusePasswords = true
		r.ChatClient.SSO = config.SSOConfig{Issuer: idp.URL, ClientID: "chat", CAFile: idp.caFile,
			RequiredACR: []string{"urn:example:mfa"}, RequiredAMR: []string{"mfa"}}
	})
	const agent = "<user-agent xmlns='urn:xmpp:sasl:2' id='7c1f0b52-sso-required'><software>test</software></user-agent>"
	open := func(t *testing.T) *xmpptest.Client {
		t.Helper()
		c, err := xmpptest.Open(e.opts("alice", "alice-pw", "w"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}

	c := open(t)
	for _, m := range []string{"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512-PLUS"} {
		if hasMechanism(c.StreamFeatures, m) {
			t.Fatalf("%s offered: %s", m, c.StreamFeatures)
		}
	}
	if !hasMechanism(c.StreamFeatures, "OAUTHBEARER") {
		t.Fatalf("OAUTHBEARER not offered: %s", c.StreamFeatures)
	}
	if r, _ := c.Authenticate2("PLAIN", []byte("\x00alice\x00alice-pw"), agent); r == nil || !strings.Contains(r.String(), "invalid-mechanism") {
		t.Fatalf("PLAIN taken: %v", r)
	}

	strong := map[string]any{"preferred_username": "alice", "acr": "urn:example:mfa", "amr": []string{"pwd", "otp", "mfa"}}
	for name, claims := range map[string]map[string]any{
		"no-acr":   {"preferred_username": "alice", "amr": []string{"mfa"}},
		"weak-acr": {"preferred_username": "alice", "acr": "urn:example:pwd", "amr": []string{"mfa"}},
		"no-amr":   {"preferred_username": "alice", "acr": "urn:example:mfa"},
		"pwd-only": {"preferred_username": "alice", "acr": "urn:example:mfa", "amr": []string{"pwd"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := open(t).Authenticate2("OAUTHBEARER", bearer("", idp.token(t, claims, nil)), agent)
			if err != nil || r.Local == "success" {
				t.Fatalf("accepted: %v %v", r, err)
			}
		})
	}
	r, err := open(t).Authenticate2("OAUTHBEARER", bearer("", idp.token(t, strong, nil)), agent)
	if err != nil || r.Local != "success" {
		t.Fatalf("strong sign-in refused: %v %v", r, err)
	}
}
