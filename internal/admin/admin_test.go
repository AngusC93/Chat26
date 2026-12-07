package admin

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
	"xmppd/internal/muc"

	"github.com/jackc/pgx/v5/pgxpool"

	"xmppd/internal/c2s"
	"xmppd/internal/config"
	"xmppd/internal/limits"
	"xmppd/internal/obs"
	"xmppd/internal/reports"
	"xmppd/internal/s2s"
	"xmppd/internal/storage"
)

// --- fake OpenID provider ---

type fakeIdP struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	user  map[string]any // claims for the next sign-in
	codes map[string]codeGrant
}

type codeGrant struct {
	nonce, challenge, clientID string
	claims                     map[string]any
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, codes: map[string]codeGrant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"jwks_uri": f.URL + "/jwks", "end_session_endpoint": f.URL + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	// /authorize signs in f.user at once and redirects back with a code.
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
			http.Error(w, "bad request", 400)
			return
		}
		code := randomToken()
		f.mu.Lock()
		f.codes[code] = codeGrant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), clientID: q.Get("client_id"), claims: f.user}
		f.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		r.ParseForm()
		f.mu.Lock()
		g, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"aud": g.clientID, "nonce": g.nonce}
		for k, v := range g.claims {
			claims[k] = v
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": 3600,
			"id_token": f.sign(claims)})
	})
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Close)
	return f
}

// sign makes an RS256 JWT with standard claims filled in.
func (f *fakeIdP) sign(claims map[string]any) string {
	c := map[string]any{"iss": f.URL, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		c[k] = v
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	in := enc(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"}) + "." + enc(c)
	h := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, h[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeIdP) as(claims map[string]any) {
	f.mu.Lock()
	f.user = claims
	f.mu.Unlock()
}

// --- harness ---

type harness struct {
	t      *testing.T
	idp    *fakeIdP
	srv    *Server
	ts     *httptest.Server
	holder *config.Holder
	sealer *config.Sealer
	fed    *fakeFederation
	rooms  *fakeRooms
	xmpp   *fakeXMPP
	src    Sources
	ins    struct {
		in, eg       obs.Histogram
		sess         obs.Gauge
		lg, fail, dr obs.Counter
	}
}

func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("XMPPD_TEST_DSN")
	if dsn == "" {
		t.Skip("XMPPD_TEST_DSN not set (run `make test-db`)")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	cfg, _ := pgxpool.ParseConfig(dsn)
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		admin.Close()
	})
	if _, err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

type fakeFederation struct {
	mu    sync.Mutex
	links []s2s.Link
}

func (f *fakeFederation) Links() []s2s.Link {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]s2s.Link{}, f.links...)
}

func (f *fakeFederation) Disconnect(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, l := range f.links {
		if l.ID == id {
			f.links = append(f.links[:i], f.links[i+1:]...)
			return true
		}
	}
	return false
}

func (f *fakeFederation) Summary() s2s.Summary {
	return s2s.Summary{LinksIn: 1, TLSFailures: map[string]uint64{"version": 2, "certificate": 0, "other": 0}}
}

type fakeRooms struct {
	mu     sync.Mutex
	rooms  map[string]muc.Info
	kicked []string
}

func (f *fakeRooms) Hosts() []string { return []string{"conference.example.com"} }
func (f *fakeRooms) RoomInfos() []muc.Info {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []muc.Info
	for _, r := range f.rooms {
		out = append(out, r)
	}
	return out
}
func (f *fakeRooms) RoomInfo(j string) (muc.Info, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rooms[j]
	return r, ok
}
func (f *fakeRooms) DestroyRoom(j, reason string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.rooms[j]
	delete(f.rooms, j)
	return ok
}
func (f *fakeRooms) KickOccupant(j, nick, reason string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rooms[j]
	if !ok {
		return false
	}
	for _, o := range r.Occupants {
		if o.Nick == nick {
			f.kicked = append(f.kicked, nick+":"+reason)
			return true
		}
	}
	return false
}

type fakeXMPP struct {
	mu        sync.Mutex
	sessions  []c2s.SessionInfo
	bans      *limits.Bans
	reports   *storage.ReportStore
	broadcast []string
}

func (f *fakeXMPP) Sessions() []c2s.SessionInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sessions)
}

func (f *fakeXMPP) KickSession(full, _ string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.sessions)
	f.sessions = slices.DeleteFunc(f.sessions, func(s c2s.SessionInfo) bool { return s.JID == full })
	return len(f.sessions) < n
}

func (f *fakeXMPP) KickUser(_ context.Context, bare string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.sessions)
	f.sessions = slices.DeleteFunc(f.sessions, func(s c2s.SessionInfo) bool { return strings.HasPrefix(s.JID, bare+"/") })
	return n - len(f.sessions), nil
}

func (f *fakeXMPP) Broadcast(text string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broadcast = append(f.broadcast, text)
	return len(f.sessions)
}

func (f *fakeXMPP) AddBan(ctx context.Context, b limits.Ban) (limits.Ban, error) {
	return f.bans.Add(ctx, b)
}

type fakeLDAP struct{ got config.LDAPConfig }

func (f *fakeLDAP) TestConfig(_ context.Context, c config.LDAPConfig) error {
	f.got = c
	if c.BindDN == "cn=bad" {
		return fmt.Errorf("bind failed: invalid credentials")
	}
	return nil
}

func newHarness(t *testing.T) *harness {
	pool := testPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h := &harness{t: t, idp: newFakeIdP(t)}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "idp-ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.idp.Certificate().Raw}), 0o644)

	h.sealer, _ = config.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	store := storage.NewConfigStore(pool)
	v, err := store.Put(ctx, config.Defaults("example.com"), 0, storage.Actor{Subject: "bootstrap"}, "initial")
	if err != nil {
		t.Fatal(err)
	}
	h.holder, _ = config.NewHolder(v, config.Defaults("example.com"))
	h.src = Sources{Ingress: &h.ins.in, Egress: &h.ins.eg, Sessions: &h.ins.sess, Logins: &h.ins.lg, AuthFailures: &h.ins.fail, Dropped: &h.ins.dr}
	stats := NewCollector(h.src, h.holder, pool, DefaultChecks(pool, nil, nil, h.holder))
	go stats.Run(ctx)

	h.ts = httptest.NewUnstartedServer(nil)
	h.ts.StartTLS()
	t.Cleanup(h.ts.Close)
	boot := &config.Bootstrap{Admin: config.AdminBootstrap{
		OIDC: config.OIDCBootstrap{Issuer: h.idp.URL, ClientID: "xmppd-admin", RedirectURL: h.ts.URL + "/auth/callback",
			Scopes: []string{"openid", "groups"}, RoleClaim: "groups", CAFile: caFile, APIAudience: "xmppd-api"},
		Roles: config.RoleMapBootstrap{Admin: []string{"admins"}, Operator: []string{"ops"}, Viewer: []string{"staff"}},
	}}
	boot.BreakGlass.Enabled = true
	h.rooms = &fakeRooms{rooms: map[string]muc.Info{"lounge@conference.example.com": {JID: "lounge@conference.example.com",
		Config: muc.Config{Name: "Lounge", Public: true}, Owners: []string{"alice@example.com"},
		Occupants: []muc.Occupied{{Nick: "Ann/1", JID: "alice@example.com", Role: "moderator", Affiliation: "owner", Sessions: 1}}}}}
	h.xmpp = &fakeXMPP{bans: &limits.Bans{Store: storage.NewBanStore(pool)}, reports: storage.NewReportStore(pool),
		sessions: []c2s.SessionInfo{{JID: "alice@example.com/phone", IP: "198.51.100.7", Transport: "tcp", State: "active"},
			{JID: "bob@example.com/pc", IP: "203.0.113.9", Transport: "websocket", State: "waiting"}}}
	if err := h.xmpp.bans.Load(ctx); err != nil {
		t.Fatal(err)
	}
	h.fed = &fakeFederation{links: []s2s.Link{{ID: "l1", Direction: "in", Local: "example.com", Remote: "peer.example",
		Domains: []s2s.LinkDomain{{Local: "example.com", Remote: "peer.example", Method: s2s.AuthDialback}}, Established: true}}}
	h.srv, err = New(ctx, Options{Boot: boot, Config: h.holder, Store: store, Audit: storage.NewAuditStore(pool),
		Sessions: storage.NewAdminSessionStore(pool), Sealer: h.sealer, Pool: pool, LDAP: &fakeLDAP{}, Stats: stats,
		Federation: h.fed, Rooms: h.rooms, XMPP: h.xmpp, Bans: h.xmpp.bans, Reports: h.xmpp.reports,
		Log: testLogger(),
		UI:  fstest.MapFS{"index.html": {Data: []byte(`<adm-root ngCspNonce="__CSP_NONCE__"></adm-root>`)}}})
	if err != nil {
		t.Fatal(err)
	}
	h.ts.Config.Handler = h.srv.Handler()
	return h
}

// browser signs in as claims and returns a client holding the session cookie.
func (h *harness) browser(claims map[string]any) *http.Client {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: h.ts.Client().Transport}
	h.idp.as(claims)
	resp, err := c.Get(h.ts.URL + "/auth/login?return=/config")
	if err != nil {
		h.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if os.Getenv("DEBUG_LOGIN") != "" {
		h.t.Logf("login: %d %s cookies=%v", resp.StatusCode, body, jar.Cookies(resp.Request.URL))
	}
	if resp.StatusCode == http.StatusOK && !strings.Contains(string(body), `url=/config`) {
		h.t.Fatalf("callback page = %s", body)
	}
	return c
}

type apiResp struct {
	Status int
	Header http.Header
	Body   map[string]any
	Raw    string
}

func (h *harness) do(c *http.Client, method, path, body string, hdr ...string) apiResp {
	h.t.Helper()
	req, _ := http.NewRequest(method, h.ts.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := apiResp{Status: resp.StatusCode, Header: resp.Header, Raw: string(raw)}
	json.Unmarshal(raw, &r.Body)
	return r
}

var csrf = []string{csrfHeader, csrfValue}

func with(h []string, more ...string) []string { return append(append([]string{}, h...), more...) }

// --- tests ---

func TestAdminSignInAndConfigLifecycle(t *testing.T) {
	h := newHarness(t)
	alice := h.browser(map[string]any{"sub": "alice-sub", "name": "Alice", "groups": []string{"staff", "admins"}})

	me := h.do(alice, "GET", "/api/v1/me", "")
	if me.Status != 200 || me.Body["role"] != "admin" || me.Body["name"] != "Alice" {
		t.Fatalf("me = %d %s", me.Status, me.Raw)
	}

	got := h.do(alice, "GET", "/api/v1/config", "")
	if got.Status != 200 || got.Header.Get("ETag") != `"1"` {
		t.Fatalf("get config = %d %v", got.Status, got.Header)
	}
	cfg := got.Body["config"].(map[string]any)
	cfg["limits"].(map[string]any)["c2s_stanza_rate"] = 75
	cfg["ldap"].(map[string]any)["bind_password"] = map[string]any{"plain": "s3cret"}
	body, _ := json.Marshal(map[string]any{"config": cfg, "comment": "raise rate"})

	// Guards: CSRF header, If-Match, cross-site requests.
	if r := h.do(alice, "PUT", "/api/v1/config", string(body), "If-Match", `"1"`); r.Status != 403 {
		t.Fatalf("without CSRF header: %d", r.Status)
	}
	if r := h.do(alice, "PUT", "/api/v1/config", string(body), csrf...); r.Status != 428 {
		t.Fatalf("without If-Match: %d", r.Status)
	}
	if r := h.do(alice, "PUT", "/api/v1/config", string(body), with(csrf, "If-Match", `"1"`, "Sec-Fetch-Site", "cross-site")...); r.Status != 403 {
		t.Fatalf("cross-site: %d", r.Status)
	}

	// Preview shows the change without saving; secrets appear only as markers.
	pv := h.do(alice, "POST", "/api/v1/config/preview", string(body), csrf...)
	if pv.Status != 200 || len(pv.Body["errors"].([]any)) != 0 || !strings.Contains(pv.Raw, `"limits.c2s_stanza_rate"`) ||
		!strings.Contains(pv.Raw, `"(set)"`) || strings.Contains(pv.Raw, "s3cret") {
		t.Fatalf("preview = %d %s", pv.Status, pv.Raw)
	}

	put := h.do(alice, "PUT", "/api/v1/config", string(body), with(csrf, "If-Match", `"1"`)...)
	if put.Status != 200 || put.Header.Get("ETag") != `"2"` {
		t.Fatalf("put = %d %s", put.Status, put.Raw)
	}
	if s := h.holder.Load(); s.Version != 2 || s.Limits.C2SStanzaRate != 75 {
		t.Fatalf("not applied: v%d rate %v", s.Version, s.Limits.C2SStanzaRate)
	}
	sealed := h.holder.Load().LDAP.BindPassword.Enc
	if pw, _ := h.sealer.Open(h.holder.Load().LDAP.BindPassword, "ldap.bind_password"); pw != "s3cret" {
		t.Fatalf("secret not sealed and stored: %q", pw)
	}
	if strings.Contains(put.Raw, "s3cret") || strings.Contains(put.Raw, `"enc"`) ||
		!strings.Contains(put.Raw, `"bind_password":{"set":true}`) {
		t.Fatalf("response exposes or loses the secret: %s", put.Raw)
	}

	// The returned document can be saved again unchanged, except where edited:
	// {"set":true} keeps the secret.
	cfg2 := put.Body["config"].(map[string]any)
	cfg2["motd"] = "hello"
	body2, _ := json.Marshal(map[string]any{"config": cfg2})
	if r := h.do(alice, "PUT", "/api/v1/config", string(body2), with(csrf, "If-Match", `"1"`)...); r.Status != 412 {
		t.Fatalf("stale If-Match: %d %s", r.Status, r.Raw)
	}
	if r := h.do(alice, "PUT", "/api/v1/config", string(body2), with(csrf, "If-Match", `"2"`)...); r.Status != 200 {
		t.Fatalf("second put: %d %s", r.Status, r.Raw)
	}
	if pw, _ := h.sealer.Open(h.holder.Load().LDAP.BindPassword, "ldap.bind_password"); pw != "s3cret" || h.holder.Load().MOTD != "hello" {
		t.Fatalf("round trip lost the secret (%q) or the edit", pw)
	}
	if r := h.do(alice, "PUT", "/api/v1/config", string(body2), with(csrf, "If-Match", `"3"`)...); r.Status != 422 {
		t.Fatalf("unchanged put: %d", r.Status)
	}

	// LDAP test uses the candidate settings, with secrets resolved.
	lt := h.do(alice, "POST", "/api/v1/ldap/test", `{"ldap":{"urls":["ldaps://x"],"bind_dn":"cn=bad","bind_password":{"set":true}}}`, csrf...)
	if lt.Body["ok"] != false || !strings.Contains(lt.Raw, "invalid credentials") {
		t.Fatalf("ldap test = %s", lt.Raw)
	}
	if got := h.srv.LDAP.(*fakeLDAP).got.BindPassword; !got.IsSet() {
		t.Fatal("ldap test did not carry over the stored password")
	}

	// Invalid values are reported per field.
	cfg2["limits"].(map[string]any)["outbound_queue_len"] = 1
	bad, _ := json.Marshal(map[string]any{"config": cfg2})
	r := h.do(alice, "PUT", "/api/v1/config", string(bad), with(csrf, "If-Match", `"3"`)...)
	if r.Status != 422 || !strings.Contains(r.Raw, `"path":"limits.outbound_queue_len"`) {
		t.Fatalf("invalid put: %d %s", r.Status, r.Raw)
	}
	if r := h.do(alice, "PUT", "/api/v1/config", `{"config":{"nope":1}}`, with(csrf, "If-Match", `"3"`)...); r.Status != 400 {
		t.Fatalf("unknown field: %d", r.Status)
	}

	// History, detail with its diff, and rollback.
	vs := h.do(alice, "GET", "/api/v1/config/versions", "")
	list := vs.Body["versions"].([]any)
	if len(list) != 3 || list[0].(map[string]any)["active"] != true || list[1].(map[string]any)["author_name"] != "Alice" {
		t.Fatalf("versions = %s", vs.Raw)
	}
	v2 := h.do(alice, "GET", "/api/v1/config/versions/2", "")
	if v2.Status != 200 || !strings.Contains(v2.Raw, `"path":"limits.c2s_stanza_rate"`) || strings.Contains(v2.Raw, `"enc"`) {
		t.Fatalf("version 2 = %s", v2.Raw)
	}
	rb := h.do(alice, "POST", "/api/v1/config/versions/1/activate", "", with(csrf, "If-Match", `"3"`)...)
	if rb.Status != 200 || rb.Header.Get("ETag") != `"4"` || h.holder.Load().Limits.C2SStanzaRate != 50 {
		t.Fatalf("rollback = %d %s", rb.Status, rb.Raw)
	}
	if r := h.do(alice, "GET", "/api/v1/config/versions/99", ""); r.Status != 404 {
		t.Fatalf("missing version: %d", r.Status)
	}

	// Audit: sign-in and each change, with diffs and no ciphertext.
	au := h.do(alice, "GET", "/api/v1/audit", "")
	for _, want := range []string{`"action":"config.rollback"`, `"action":"config.update"`, `"action":"admin.login"`, `"actor_name":"Alice"`} {
		if !strings.Contains(au.Raw, want) {
			t.Fatalf("audit lacks %s: %s", want, au.Raw)
		}
	}
	if strings.Contains(au.Raw, `"enc"`) || strings.Contains(au.Raw, sealed) {
		t.Fatal("audit exposes secret ciphertext")
	}

	// Sign out ends the session.
	lo := h.do(alice, "POST", "/auth/logout", "", csrf...)
	if lo.Status != 200 || !strings.HasPrefix(lo.Body["logout_url"].(string), h.idp.URL+"/logout?") {
		t.Fatalf("logout = %d %s", lo.Status, lo.Raw)
	}
	if r := h.do(alice, "GET", "/api/v1/me", ""); r.Status != 401 {
		t.Fatalf("after logout: %d", r.Status)
	}
}

func TestAdminRoles(t *testing.T) {
	h := newHarness(t)
	viewer := h.browser(map[string]any{"sub": "v", "name": "Vic", "groups": []string{"staff"}})
	if r := h.do(viewer, "GET", "/api/v1/config", ""); r.Status != 200 {
		t.Fatalf("viewer get: %d", r.Status)
	}
	if r := h.do(viewer, "PUT", "/api/v1/config", `{}`, with(csrf, "If-Match", `"1"`)...); r.Status != 403 {
		t.Fatalf("viewer put: %d", r.Status)
	}
	if r := h.do(viewer, "GET", "/api/v1/audit", ""); r.Status != 403 {
		t.Fatalf("viewer audit: %d", r.Status)
	}
	op := h.browser(map[string]any{"sub": "o", "groups": "ops"}) // a single string claim
	if r := h.do(op, "GET", "/api/v1/audit", ""); r.Status != 200 {
		t.Fatalf("operator audit: %d %s", r.Status, r.Raw)
	}

	// No matching group: refused at sign-in, no session, and audited.
	nobody := h.browser(map[string]any{"sub": "n", "name": "Nobody", "groups": []string{"other"}})
	if r := h.do(nobody, "GET", "/api/v1/me", ""); r.Status != 401 {
		t.Fatalf("no-role user: %d", r.Status)
	}
	if r := h.do(op, "GET", "/api/v1/audit?action=admin.login_denied", ""); !strings.Contains(r.Raw, `"actor_name":"Nobody"`) {
		t.Fatalf("denied sign-in not audited: %s", r.Raw)
	}
	anon := &http.Client{Transport: h.ts.Client().Transport}
	if r := h.do(anon, "GET", "/api/v1/config", ""); r.Status != 401 {
		t.Fatalf("anonymous: %d", r.Status)
	}
}

func TestAdminFederation(t *testing.T) {
	h := newHarness(t)
	viewer := h.browser(map[string]any{"sub": "v", "groups": []string{"staff"}})
	r := h.do(viewer, "GET", "/api/v1/federation", "")
	if r.Status != 200 || !strings.Contains(r.Raw, `"remote":"peer.example"`) || !strings.Contains(r.Raw, `"version":2`) {
		t.Fatalf("get: %d %s", r.Status, r.Raw)
	}
	if !strings.Contains(r.Raw, `"deny_domains":[]`) || !strings.Contains(r.Raw, `"static_routes":{}`) {
		t.Fatalf("policy lists must be empty arrays, not null: %s", r.Raw)
	}
	if r := h.do(viewer, "POST", "/api/v1/federation/links/l1/disconnect", "", csrf...); r.Status != 403 {
		t.Fatalf("viewer disconnect: %d", r.Status)
	}
	op := h.browser(map[string]any{"sub": "o", "name": "Olive", "groups": []string{"ops"}})
	if r := h.do(op, "POST", "/api/v1/federation/links/l1/disconnect", ""); r.Status != 403 {
		t.Fatalf("disconnect without the CSRF header: %d", r.Status)
	}
	if r := h.do(op, "POST", "/api/v1/federation/links/l1/disconnect", "", csrf...); r.Status != 204 {
		t.Fatalf("operator disconnect: %d %s", r.Status, r.Raw)
	}
	if r := h.do(op, "POST", "/api/v1/federation/links/l1/disconnect", "", csrf...); r.Status != 404 {
		t.Fatalf("second disconnect: %d", r.Status)
	}
	r = h.do(op, "GET", "/api/v1/audit?action=federation.disconnect", "")
	if !strings.Contains(r.Raw, `"target":"peer.example"`) || !strings.Contains(r.Raw, `"actor_name":"Olive"`) {
		t.Fatalf("not audited: %s", r.Raw)
	}
}

func TestAdminRooms(t *testing.T) {
	h := newHarness(t)
	viewer := h.browser(map[string]any{"sub": "v", "groups": []string{"staff"}})
	r := h.do(viewer, "GET", "/api/v1/rooms", "")
	if r.Status != 200 || !strings.Contains(r.Raw, `"jid":"lounge@conference.example.com"`) || !strings.Contains(r.Raw, `"occupants":1`) {
		t.Fatalf("list: %d %s", r.Status, r.Raw)
	}
	if r = h.do(viewer, "GET", "/api/v1/rooms/lounge@conference.example.com", ""); r.Status != 200 || !strings.Contains(r.Raw, `"nick":"Ann/1"`) {
		t.Fatalf("get: %d %s", r.Status, r.Raw)
	}
	if r = h.do(viewer, "GET", "/api/v1/rooms/nope@conference.example.com", ""); r.Status != 404 {
		t.Fatalf("missing room: %d", r.Status)
	}
	if r = h.do(viewer, "DELETE", "/api/v1/rooms/lounge@conference.example.com", "", csrf...); r.Status != 403 {
		t.Fatalf("viewer destroy: %d", r.Status)
	}
	op := h.browser(map[string]any{"sub": "o", "name": "Olive", "groups": []string{"ops"}})
	// A nick with a slash, escaped in the path.
	if r = h.do(op, "POST", "/api/v1/rooms/lounge@conference.example.com/occupants/Ann%2F1/kick", `{"reason":"spam"}`, csrf...); r.Status != 204 {
		t.Fatalf("kick: %d %s", r.Status, r.Raw)
	}
	if r = h.do(op, "POST", "/api/v1/rooms/lounge@conference.example.com/occupants/Bob/kick", "", csrf...); r.Status != 404 {
		t.Fatalf("kick nobody: %d", r.Status)
	}
	if len(h.rooms.kicked) != 1 || h.rooms.kicked[0] != "Ann/1:spam" {
		t.Fatalf("kicked: %v", h.rooms.kicked)
	}
	if r = h.do(op, "DELETE", "/api/v1/rooms/lounge@conference.example.com", `{"reason":"closing"}`, csrf...); r.Status != 204 {
		t.Fatalf("destroy: %d %s", r.Status, r.Raw)
	}
	if r = h.do(op, "DELETE", "/api/v1/rooms/lounge@conference.example.com", "", csrf...); r.Status != 404 {
		t.Fatalf("second destroy: %d", r.Status)
	}
	r = h.do(op, "GET", "/api/v1/audit?action=muc.destroy", "")
	if !strings.Contains(r.Raw, `"target":"lounge@conference.example.com"`) || !strings.Contains(r.Raw, "closing") {
		t.Fatalf("not audited: %s", r.Raw)
	}
	if r = h.do(op, "GET", "/api/v1/audit?action=muc.kick", ""); !strings.Contains(r.Raw, "Ann/1") {
		t.Fatalf("kick not audited: %s", r.Raw)
	}
}

func TestAdminBearerTokens(t *testing.T) {
	h := newHarness(t)
	c := &http.Client{Transport: h.ts.Client().Transport}
	tok := h.idp.sign(map[string]any{"sub": "ci-bot", "aud": "xmppd-api", "groups": []string{"admins"}})
	r := h.do(c, "GET", "/api/v1/me", "", "Authorization", "Bearer "+tok)
	if r.Status != 200 || r.Body["role"] != "admin" {
		t.Fatalf("bearer me = %d %s", r.Status, r.Raw)
	}
	// No CSRF header needed for bearer clients.
	if r := h.do(c, "POST", "/api/v1/ldap/test", "", "Authorization", "Bearer "+tok); r.Status != 200 {
		t.Fatalf("bearer post = %d %s", r.Status, r.Raw)
	}
	wrongAud := h.idp.sign(map[string]any{"sub": "x", "aud": "xmppd-admin", "groups": []string{"admins"}})
	expired := h.idp.sign(map[string]any{"sub": "x", "aud": "xmppd-api", "exp": time.Now().Add(-time.Minute).Unix()})
	for name, bad := range map[string]string{"wrong audience": wrongAud, "expired": expired, "garbage": "a.b.c"} {
		if r := h.do(c, "GET", "/api/v1/me", "", "Authorization", "Bearer "+bad); r.Status != 401 {
			t.Errorf("%s: %d", name, r.Status)
		}
	}
}

// With required_acr set, an API token without it may read but not change.
func TestAdminBearerStrength(t *testing.T) {
	h := newHarness(t)
	h.srv.oidc.cfg.RequiredACR = []string{"phr"}
	c := &http.Client{Transport: h.ts.Client().Transport}
	weak := h.idp.sign(map[string]any{"sub": "ci-bot", "aud": "xmppd-api", "groups": []string{"admins"}})
	if r := h.do(c, "GET", "/api/v1/me", "", "Authorization", "Bearer "+weak); r.Status != 200 || r.Body["role"] != "viewer" {
		t.Fatalf("weak token me = %d %s", r.Status, r.Raw)
	}
	if r := h.do(c, "POST", "/api/v1/ldap/test", "", "Authorization", "Bearer "+weak); r.Status != 403 {
		t.Fatalf("weak token post = %d %s", r.Status, r.Raw)
	}
	strong := h.idp.sign(map[string]any{"sub": "ci-bot", "aud": "xmppd-api", "acr": "phr", "groups": []string{"admins"}})
	if r := h.do(c, "GET", "/api/v1/me", "", "Authorization", "Bearer "+strong); r.Body["role"] != "admin" {
		t.Fatalf("strong token me = %d %s", r.Status, r.Raw)
	}
	// A stream opened with a token ends when the token does.
	p := &Principal{Bearer: true, expiry: time.Now().Add(-time.Second)}
	if h.srv.stillValid(context.Background(), p) {
		t.Fatal("expired bearer still valid")
	}
}

func TestAdminLoginCSRF(t *testing.T) {
	h := newHarness(t)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: h.ts.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	h.idp.as(map[string]any{"sub": "a", "groups": []string{"admins"}})
	// An attacker's callback URL (their own code and state) must not sign the victim in.
	r := h.do(c, "GET", "/auth/callback?code=x&state=attacker", "")
	if r.Status != 400 {
		t.Fatalf("forged callback: %d", r.Status)
	}
	// Open redirect protection.
	for in, want := range map[string]string{"/config": "/config", "//evil.example": "/", "https://evil.example": "/", "/auth/logout": "/", `/\evil`: "/"} {
		if got := safeReturn(in); got != want {
			t.Errorf("safeReturn(%q) = %q", in, got)
		}
	}
}

func TestAdminStatsStream(t *testing.T) {
	h := newHarness(t)
	alice := h.browser(map[string]any{"sub": "a", "groups": []string{"staff"}})
	for i := 0; i < 50; i++ {
		h.ins.in.Record(20 * time.Microsecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", h.ts.URL+"/api/v1/stats/stream", nil)
	resp, err := alice.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	sc := bufio.NewScanner(resp.Body)
	seen := map[string]string{}
	var ev string
	for sc.Scan() && seen["sample"] == "" {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "event: "); ok {
			ev = v
		} else if v, ok := strings.CutPrefix(line, "data: "); ok {
			seen[ev] = v
		}
	}
	if seen["history"] == "" || seen["health"] == "" {
		t.Fatalf("events = %v", seen)
	}
	var s Sample
	json.Unmarshal([]byte(seen["sample"]), &s)
	if s.ConfigVersion != 1 || s.T == 0 {
		t.Fatalf("sample = %+v", s)
	}
	// The first sample covers the 50 records made before it (or the history does).
	if s.Ingress.Count != 50 && !strings.Contains(seen["history"], `"count":50`) {
		t.Fatalf("sample = %s, history = %s", seen["sample"], seen["history"])
	}
	// /metrics needs a signed-in viewer or the scrape token (ASVS A5).
	anon := &http.Client{Transport: h.ts.Client().Transport}
	if m := h.do(anon, "GET", "/metrics", ""); m.Status != 401 {
		t.Fatalf("anonymous metrics: %d", m.Status)
	}
	m := h.do(alice, "GET", "/metrics", "")
	if !strings.Contains(m.Raw, "xmppd_ingress_latency_seconds_count 50") {
		t.Fatalf("metrics = %s", m.Raw)
	}
	h.srv.metricsToken = "scrape-token"
	if m := h.do(anon, "GET", "/metrics", "", "Authorization", "Bearer scrape-token"); m.Status != 200 {
		t.Fatalf("token metrics: %d", m.Status)
	}
	if m := h.do(anon, "GET", "/metrics", "", "Authorization", "Bearer wrong"); m.Status != 401 {
		t.Fatalf("wrong token metrics: %d", m.Status)
	}
}

func TestUIHandler(t *testing.T) {
	ui, _ := newUIHandler(fstest.MapFS{
		"index.html":         {Data: []byte(`<adm-root ngCspNonce="__CSP_NONCE__"></adm-root>`)},
		"main-ABCDEFGH12.js": {Data: []byte(`console.log(1)`)},
		"favicon.ico":        {Data: []byte{0}},
	})
	get := func(p string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		ui.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		return w
	}
	idx := get("/config/versions")
	csp := idx.Header().Get("Content-Security-Policy")
	nonce := strings.TrimSuffix(strings.SplitN(strings.SplitN(csp, "'nonce-", 2)[1], "'", 2)[0], "'")
	if idx.Code != 200 || !strings.Contains(idx.Body.String(), `ngCspNonce="`+nonce+`"`) || len(nonce) < 16 {
		t.Fatalf("index: %d %q csp=%q", idx.Code, idx.Body, csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe") {
		t.Fatalf("csp = %q", csp)
	}
	if js := get("/main-ABCDEFGH12.js"); js.Code != 200 || !strings.Contains(js.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", js.Code, js.Header())
	}
	if miss := get("/missing.js"); miss.Code != 404 {
		t.Fatalf("missing asset: %d", miss.Code)
	}
	if get("/").Header().Get("Cache-Control") != "no-store" {
		t.Fatal("index cached")
	}
	empty, _ := newUIHandler(nil)
	w := httptest.NewRecorder()
	empty.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 404 || !strings.Contains(w.Body.String(), "make ui") {
		t.Fatalf("unbuilt UI: %d %s", w.Code, w.Body)
	}
}

func TestRoleFromClaims(t *testing.T) {
	o := &oidcAuth{cfg: config.OIDCBootstrap{RoleClaim: "realm_access.roles"},
		roles: config.RoleMapBootstrap{Admin: []string{"a"}, Operator: []string{"o"}, Viewer: []string{"v"}}}
	for _, c := range []struct {
		claims map[string]any
		want   Role
	}{
		{map[string]any{"realm_access": map[string]any{"roles": []any{"v", "o"}}}, RoleOperator},
		{map[string]any{"realm_access": map[string]any{"roles": "a"}}, RoleAdmin},
		{map[string]any{"realm_access": "a"}, RoleNone},
		{map[string]any{}, RoleNone},
	} {
		if got := o.roleFrom(c.claims); got != c.want {
			t.Errorf("roleFrom(%v) = %v, want %v", c.claims, got, c.want)
		}
	}
}

func testLogger() *slog.Logger {
	if os.Getenv("DEBUG_LOGIN") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestAdminModeration(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	viewer := h.browser(map[string]any{"sub": "v", "groups": []string{"staff"}})
	op := h.browser(map[string]any{"sub": "o", "name": "Olive", "groups": []string{"ops"}})

	r := h.do(viewer, "GET", "/api/v1/sessions", "")
	if r.Status != 200 || !strings.Contains(r.Raw, `"jid":"bob@example.com/pc"`) || !strings.Contains(r.Raw, `"state":"waiting"`) {
		t.Fatalf("sessions: %d %s", r.Status, r.Raw)
	}
	if r = h.do(viewer, "GET", "/api/v1/sessions?q=198.51", ""); strings.Contains(r.Raw, "bob@") || !strings.Contains(r.Raw, "alice@") {
		t.Fatalf("filtered sessions: %s", r.Raw)
	}
	if r = h.do(viewer, "DELETE", "/api/v1/sessions/alice@example.com%2Fphone", "", csrf...); r.Status != 403 {
		t.Fatalf("viewer kick: %d", r.Status)
	}
	if r = h.do(viewer, "GET", "/api/v1/reports", ""); r.Status != 403 {
		t.Fatalf("viewer reports: %d", r.Status)
	}
	if r = h.do(op, "DELETE", "/api/v1/sessions/alice@example.com%2Fphone", `{"reason":"testing"}`, csrf...); r.Status != 204 {
		t.Fatalf("kick: %d %s", r.Status, r.Raw)
	}
	if r = h.do(op, "DELETE", "/api/v1/sessions/alice@example.com%2Fphone", "", csrf...); r.Status != 404 {
		t.Fatalf("second kick: %d", r.Status)
	}
	if r = h.do(op, "POST", "/api/v1/users/bob@example.com/sign-out", "", csrf...); r.Status != 200 || r.Body["sessions_ended"] != 1.0 {
		t.Fatalf("sign out: %d %s", r.Status, r.Raw)
	}

	// Bans: validation, add, list, remove.
	for _, bad := range []string{`{"kind":"ip","target":"nonsense"}`, `{"kind":"account","target":"alice"}`,
		`{"kind":"ip","target":"10.0.0.1","duration":"-1h"}`, `{"kind":"ip","target":"127.0.0.0/8"}`, `{"kind":"x","target":"y","extra":1}`} {
		if r = h.do(op, "POST", "/api/v1/bans", bad, csrf...); r.Status != 400 {
			t.Errorf("ban %s: %d %s", bad, r.Status, r.Raw)
		}
	}
	r = h.do(op, "POST", "/api/v1/bans", `{"kind":"ip","target":"203.0.113.9","reason":"flood","duration":"1h"}`, csrf...)
	if r.Status != 201 || r.Body["target"] != "203.0.113.9/32" || r.Body["by"] != "Olive" || r.Body["expires"] == nil {
		t.Fatalf("add ban: %d %s", r.Status, r.Raw)
	}
	id := int64(r.Body["id"].(float64))
	if h.xmpp.bans.IP(netip.MustParseAddr("203.0.113.9")) == nil {
		t.Fatal("ban not in effect")
	}
	if r = h.do(viewer, "GET", "/api/v1/bans", ""); !strings.Contains(r.Raw, "203.0.113.9/32") {
		t.Fatalf("list bans: %s", r.Raw)
	}
	if r = h.do(op, "DELETE", "/api/v1/bans/"+strconv.FormatInt(id, 10), "", csrf...); r.Status != 204 {
		t.Fatalf("remove ban: %d %s", r.Status, r.Raw)
	}
	if r = h.do(op, "DELETE", "/api/v1/bans/"+strconv.FormatInt(id, 10), "", csrf...); r.Status != 404 {
		t.Fatalf("second remove: %d", r.Status)
	}

	// Reports.
	rep, err := h.xmpp.reports.Add(ctx, reports.Report{Reporter: "alice@example.com", Reported: "spam@evil.example", Reason: "spam", Messages: []string{"<message/>"}})
	if err != nil {
		t.Fatal(err)
	}
	if r = h.do(op, "GET", "/api/v1/reports", ""); r.Status != 200 || !strings.Contains(r.Raw, "spam@evil.example") {
		t.Fatalf("reports: %d %s", r.Status, r.Raw)
	}
	if r = h.do(op, "POST", "/api/v1/reports/"+strconv.FormatInt(rep.ID, 10)+"/resolve", "", csrf...); r.Status != 204 {
		t.Fatalf("resolve: %d %s", r.Status, r.Raw)
	}
	if r = h.do(op, "GET", "/api/v1/reports", ""); strings.Contains(r.Raw, "spam@evil.example") {
		t.Fatalf("resolved report still open: %s", r.Raw)
	}
	if r = h.do(op, "GET", "/api/v1/reports?state=all", ""); !strings.Contains(r.Raw, `"resolved_by":"Olive"`) {
		t.Fatalf("all reports: %s", r.Raw)
	}

	// Broadcast.
	if r = h.do(op, "POST", "/api/v1/broadcast", `{"text":"  "}`, csrf...); r.Status != 400 {
		t.Fatalf("empty broadcast: %d", r.Status)
	}
	if r = h.do(op, "POST", "/api/v1/broadcast", `{"text":"Restarting at noon"}`, csrf...); r.Status != 200 || len(h.xmpp.broadcast) != 1 {
		t.Fatalf("broadcast: %d %s", r.Status, r.Raw)
	}

	for _, a := range []string{"session.kick", "user.sign_out", "ban.add", "ban.remove", "report.resolve", "broadcast"} {
		if r = h.do(op, "GET", "/api/v1/audit?action="+a, ""); !strings.Contains(r.Raw, `"actor_name":"Olive"`) {
			t.Errorf("%s not audited: %s", a, r.Raw)
		}
	}
}

func TestAdminBreakGlass(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	issue := func(valid time.Duration) string {
		code := randomToken()
		if err := h.srv.sessions.IssueBreakGlass(ctx, code, storage.BreakGlassCode{Role: "admin", Reason: "IdP outage",
			IssuedBy: "root@host", SessionTTL: time.Hour, Expires: time.Now().Add(valid)}); err != nil {
			t.Fatal(err)
		}
		return code
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: h.ts.Client().Transport}
	code := issue(time.Minute)

	// Disabled (the default): neither the page nor the sign-in exists.
	h.srv.Boot.BreakGlass.Enabled = false
	off := h.srv.Handler()
	h.srv.Boot.BreakGlass.Enabled = true
	for _, m := range []string{"GET", "POST"} {
		rec := httptest.NewRecorder()
		off.ServeHTTP(rec, httptest.NewRequest(m, "/auth/break-glass?code="+code, nil))
		if rec.Code != 404 {
			t.Fatalf("disabled %s: %d", m, rec.Code)
		}
	}

	// Opening the link does not use the code up.
	for range 2 {
		if r := h.do(c, "GET", "/auth/break-glass?code="+code, ""); r.Status != 200 || !strings.Contains(r.Raw, `name="code"`) {
			t.Fatalf("page: %d %s", r.Status, r.Raw)
		}
	}
	redeem := func(code string) int {
		resp, err := c.PostForm(h.ts.URL+"/auth/break-glass", url.Values{"code": {code}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := redeem(code); s != 200 {
		t.Fatalf("redeem: %d", s)
	}
	me := h.do(c, "GET", "/api/v1/me", "")
	if me.Status != 200 || me.Body["role"] != "admin" || me.Body["name"] != "Emergency access (root@host)" {
		t.Fatalf("me: %d %s", me.Status, me.Raw)
	}
	// One use only; expired and unknown codes are refused.
	other, _ := cookiejar.New(nil)
	c.Jar = other
	if s := redeem(code); s != 401 {
		t.Fatalf("second use: %d", s)
	}
	if s := redeem(issue(-time.Second)); s != 401 {
		t.Fatalf("expired code: %d", s)
	}
	if s := redeem("nonsense"); s != 401 {
		t.Fatalf("unknown code: %d", s)
	}
	// Five failures from one address in the window, then refused even with
	// a good code (ASVS A4).
	for range 3 {
		redeem("nonsense")
	}
	if s := redeem(issue(time.Minute)); s != 429 {
		t.Fatalf("after 5 failures: %d", s)
	}
	h.srv.breakGlassFails = failLimiter{}
	c.Jar = jar
	r := h.do(c, "GET", "/api/v1/audit?action=admin.break_glass_issued", "")
	if !strings.Contains(r.Raw, "IdP outage") || !strings.Contains(r.Raw, "root@host") {
		t.Fatalf("issue not audited: %s", r.Raw)
	}
	if r = h.do(c, "GET", "/api/v1/audit?action=admin.login", ""); !strings.Contains(r.Raw, "break-glass:root@host") {
		t.Fatalf("login not audited: %s", r.Raw)
	}
	if r = h.do(c, "POST", "/auth/logout", "", csrf...); r.Status != 200 || r.Body["logout_url"] != "" {
		t.Fatalf("logout: %d %s", r.Status, r.Raw)
	}
}

// Reads of the configuration, audit log and reports are audited, once per
// person per few minutes; refused reads are not.
func TestAdminReadsAudited(t *testing.T) {
	h := newHarness(t)
	viewer := h.browser(map[string]any{"sub": "v", "name": "Vic", "groups": []string{"staff"}})
	for range 3 {
		if r := h.do(viewer, "GET", "/api/v1/config", ""); r.Status != 200 {
			t.Fatalf("viewer get: %d", r.Status)
		}
	}
	if r := h.do(viewer, "GET", "/api/v1/audit", ""); r.Status != 403 {
		t.Fatalf("viewer audit: %d", r.Status)
	}
	op := h.browser(map[string]any{"sub": "o", "name": "Olga", "groups": "ops"})
	r := h.do(op, "GET", "/api/v1/audit?action=config.read", "")
	if r.Status != 200 || strings.Count(r.Raw, `"action":"config.read"`) != 1 || !strings.Contains(r.Raw, `"actor_name":"Vic"`) {
		t.Fatalf("config reads audited: %s", r.Raw)
	}
	r = h.do(op, "GET", "/api/v1/audit?action=audit.read", "")
	if strings.Contains(r.Raw, `"actor_name":"Vic"`) || !strings.Contains(r.Raw, `"actor_name":"Olga"`) {
		t.Fatalf("audit reads: %s", r.Raw)
	}
}

// The sign-in banner comes before the identity provider, and accepting it
// carries on to it with the return path kept (ISM-0408).
func TestAdminSignInBanner(t *testing.T) {
	h := newHarness(t)
	rt := *h.holder.Load().Runtime
	rt.Web.SignInBanner = "Authorised use only.\n\nUse is <monitored>."
	if _, err := h.holder.Apply(h.holder.Load().Version+1, &rt); err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: h.ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := c.Get(h.ts.URL + "/auth/login?return=/config")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"<p>Authorised use only.</p>", "Use is &lt;monitored&gt;.", `name="return" value="/config"`, `name="ack" value="1"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("banner page lacks %q: %s", want, body)
		}
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" {
		t.Fatalf("status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, err = c.Get(h.ts.URL + "/auth/login?return=/config&ack=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("accepted banner: status %d", resp.StatusCode)
	}
}
