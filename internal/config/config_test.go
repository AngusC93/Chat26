package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDefaultsValid(t *testing.T) {
	if err := Defaults("example.com").Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateCatchesErrors(t *testing.T) {
	r := Defaults("example.com")
	r.Server.Domains = []string{"Example.COM"}
	r.LDAP.URLs = []string{"ldap://dir.example.com"}
	r.LDAP.UserBaseDN = "ou=people,dc=example,dc=com"
	r.Web.AllowedOrigins = []string{"http://app.example.com", "https://ok.example.com"}
	r.MAM.DefaultPolicy = "sometimes"
	r.Limits.MaxStanzaBytesC2S = 100
	r.ChatClient.IdleLock = -1
	r.Web.SignInBanner = strings.Repeat("x", 4001)
	err := r.Validate()
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"not a normalised domain", "plaintext", "http://app.example.com", "mam.default_policy", "at least 10000", "chat_client.idle_lock", "web.sign_in_banner"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "ok.example.com") {
		t.Errorf("valid origin rejected: %v", err)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	r := Defaults("example.com")
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"flush_interval":"10ms"`) {
		t.Errorf("duration not encoded as string: %s", b)
	}
	var back Runtime
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r, &back) {
		t.Fatal("round trip changed config")
	}
}

func TestRestartRequired(t *testing.T) {
	a := Defaults("example.com")
	b := Defaults("example.com")
	b.FileTransfer.Enabled = false // hot
	b.MOTD = "hello"               // hot
	if p := RestartRequired(a, b); len(p) != 0 {
		t.Fatalf("hot changes flagged: %v", p)
	}
	b.Server.Listeners.C2S = ":15222"
	b.FileTransfer.StoragePath = "/srv/upload"
	got := RestartRequired(a, b)
	want := []string{"server.listeners.c2s", "file_transfer.storage_path"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RestartRequired = %v, want %v", got, want)
	}
}

func TestHolder(t *testing.T) {
	h, err := NewHolder(1, Defaults("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	h.OnChange(func(old, cur *Snapshot) {
		calls++
		if old.Version != 1 || cur.Version != 2 {
			t.Errorf("listener got %d -> %d", old.Version, cur.Version)
		}
	})
	bad := Defaults("example.com")
	bad.Server.Domains = nil
	if _, err := h.Apply(2, bad); err == nil {
		t.Fatal("invalid config applied")
	}
	if h.Load().Version != 1 {
		t.Fatal("invalid config replaced snapshot")
	}
	next := Defaults("example.com")
	next.FileTransfer.Enabled = false
	next.Server.Listeners.S2S = ""
	s, err := h.Apply(2, next)
	if err != nil {
		t.Fatal(err)
	}
	if h.Load() != s || h.Load().FileTransfer.Enabled || calls != 1 {
		t.Fatal("snapshot not published")
	}
	if !reflect.DeepEqual(s.PendingRestart, []string{"server.listeners.s2s"}) {
		t.Fatalf("PendingRestart = %v", s.PendingRestart)
	}
	if h.Started().Server.Listeners.S2S != ":5269" {
		t.Fatal("started config mutated")
	}
}

func TestHolderConcurrentLoad(t *testing.T) {
	h, _ := NewHolder(1, Defaults("example.com"))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = h.Load().FileTransfer.Enabled
				}
			}
		}()
	}
	for v := int64(2); v < 200; v++ {
		r := Defaults("example.com")
		r.FileTransfer.Enabled = v%2 == 0
		if _, err := h.Apply(v, r); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestSealer(t *testing.T) {
	s, err := NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	sec, err := s.Seal("hunter2", "ldap.bind_password")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sec.Enc, "hunter2") {
		t.Fatal("plaintext visible")
	}
	if pt, err := s.Open(sec, "ldap.bind_password"); err != nil || pt != "hunter2" {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	if _, err := s.Open(sec, "other.field"); err == nil {
		t.Fatal("ciphertext accepted for a different field")
	}
	if _, err := s.Open(Secret{}, "x"); err != ErrSecretUnset {
		t.Fatalf("empty secret: %v", err)
	}
}

func TestLoadBootstrap(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	os.WriteFile(key, []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="), 0o600)
	good := filepath.Join(dir, "good.toml")
	os.WriteFile(good, []byte(`
[database]
dsn = "postgres://xmppd@localhost/xmppd"
[admin.oidc]
issuer = "https://id.example.com"
client_id = "xmppd-admin"
redirect_url = "https://admin.example.com/auth/callback"
[admin.roles]
admin = ["xmpp-admins"]
[secrets]
key_file = "`+key+`"
`), 0o600)
	b, err := LoadBootstrap(good)
	if err != nil {
		t.Fatal(err)
	}
	if b.Admin.Listen != "127.0.0.1:8443" || b.Admin.OIDC.RoleClaim != "groups" {
		t.Errorf("defaults not applied: %+v", b.Admin)
	}
	if _, err := LoadSealer(b.Secrets.KeyFile); err != nil {
		t.Fatal(err)
	}

	bad := filepath.Join(dir, "bad.toml")
	os.WriteFile(bad, []byte(`
[database]
dsn = "x"
dsn_file = "y"
[admin]
listen = "nonsense"
lisen = "typo"
`), 0o600)
	if _, err := LoadBootstrap(bad); err == nil || !strings.Contains(err.Error(), "lisen") {
		t.Fatalf("unknown key not reported: %v", err)
	}

	loose := filepath.Join(dir, "loose")
	os.WriteFile(loose, []byte("secret"), 0o644)
	if _, err := ReadSecretFile(loose); err == nil {
		t.Fatal("world-readable secret accepted")
	}
}

func TestDurationJSON(t *testing.T) {
	var d Duration
	if err := json.Unmarshal([]byte(`"1m30s"`), &d); err != nil || d.D() != 90*time.Second {
		t.Fatalf("got %v, %v", d, err)
	}
	if err := json.Unmarshal([]byte(`90`), &d); err == nil {
		t.Fatal("number accepted as duration")
	}
}

func BenchmarkLoad(b *testing.B) {
	h, _ := NewHolder(1, Defaults("example.com"))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !h.Load().FileTransfer.Enabled {
			b.Fatal()
		}
	}
}

func TestSealSecrets(t *testing.T) {
	s, _ := NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	r := Defaults("example.com")
	if err := json.Unmarshal([]byte(`{"bind_password":{"plain":"pw"}}`), &r.LDAP); err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "ldap.bind_password") {
		t.Fatalf("unsealed secret accepted: %v", err)
	}
	if err := r.ResolveSecrets(nil, s); err != nil {
		t.Fatal(err)
	}
	if r.LDAP.BindPassword.Plain != "" || !r.LDAP.BindPassword.IsSet() {
		t.Fatalf("not sealed: %+v", r.LDAP.BindPassword)
	}
	if pt, err := s.Open(r.LDAP.BindPassword, "ldap.bind_password"); err != nil || pt != "pw" {
		t.Fatalf("open = %q %v", pt, err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	stored := *r
	r.RedactSecrets()
	if b, _ := json.Marshal(r.LDAP.BindPassword); string(b) != `{"set":true}` {
		t.Fatalf("redacted = %s", b)
	}

	// A redacted document sent back unchanged keeps the stored secret.
	if err := r.ResolveSecrets(&stored, s); err != nil {
		t.Fatal(err)
	}
	if r.LDAP.BindPassword != stored.LDAP.BindPassword {
		t.Fatalf("round trip changed secret: %+v", r.LDAP.BindPassword)
	}
	// So does omitting it.
	r.LDAP.BindPassword = Secret{}
	_ = r.ResolveSecrets(&stored, s)
	if r.LDAP.BindPassword != stored.LDAP.BindPassword {
		t.Fatal("omitted secret was not carried over")
	}
	// clear removes it; plain replaces it.
	r.LDAP.BindPassword = Secret{Clear: true}
	_ = r.ResolveSecrets(&stored, s)
	if r.LDAP.BindPassword.IsSet() {
		t.Fatal("clear did not remove the secret")
	}
	r.LDAP.BindPassword = Secret{Plain: "new", Set: true}
	_ = r.ResolveSecrets(&stored, s)
	if pt, _ := s.Open(r.LDAP.BindPassword, "ldap.bind_password"); pt != "new" || r.LDAP.BindPassword.Set {
		t.Fatalf("replace: %q %+v", pt, r.LDAP.BindPassword)
	}
	// Input-only forms never validate.
	for _, bad := range []Secret{{Set: true}, {Clear: true}, {Plain: "x"}} {
		r.LDAP.BindPassword = bad
		if r.Validate() == nil {
			t.Fatalf("%+v validated", bad)
		}
	}
}

func TestApplyIgnoresStaleVersions(t *testing.T) {
	h, err := NewHolder(5, Defaults("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Apply(5, Defaults("example.com")); err != ErrStale {
		t.Fatalf("same version: %v", err)
	}
	if _, err := h.Apply(4, Defaults("example.com")); err != ErrStale {
		t.Fatalf("older version: %v", err)
	}
	if s, err := h.Apply(6, Defaults("example.com")); err != nil || s.Version != 6 {
		t.Fatalf("newer version: %v %v", s, err)
	}
}

func TestDiff(t *testing.T) {
	s, _ := NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	a := Defaults("example.com")
	a.LDAP.BindPassword, _ = s.Seal("one", "ldap.bind_password")
	b := Defaults("example.com")
	b.LDAP.BindPassword, _ = s.Seal("two", "ldap.bind_password")
	b.Limits.C2SStanzaRate = 75
	b.Server.Domains = []string{"example.com", "example.org"}
	b.Federation.DenyDomains = []string{} // empty and nil are equal
	b.FileTransfer.Enabled = false

	got := Diff(a, b)
	want := []Change{
		{Path: "file_transfer.enabled", Old: true, New: false},
		{Path: "ldap.bind_password", Old: SecretSet, New: SecretChanged},
		{Path: "limits.c2s_stanza_rate", Old: 50.0, New: 75.0},
		{Path: "server.domains", Old: []any{"example.com"}, New: []any{"example.com", "example.org"}, Restart: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diff:\n got %+v\nwant %+v", got, want)
	}
	if d := Diff(a, a); len(d) != 0 {
		t.Fatalf("self diff = %+v", d)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), a.LDAP.BindPassword.Enc) {
		t.Fatal("diff leaked ciphertext")
	}
}

func TestSchema(t *testing.T) {
	b, err := json.Marshal(Schema())
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]struct {
			Properties map[string]map[string]any `json:"properties"`
			Order      []string                  `json:"x-order"`
		} `json:"properties"`
		Order []string `json:"x-order"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s.Order[0] != "server" || len(s.Order) != 15 {
		t.Fatalf("order = %v", s.Order)
	}
	ldap := s.Properties["ldap"].Properties
	if ldap["bind_password"]["x-secret"] != true || ldap["sync_interval"]["format"] != "duration" {
		t.Fatalf("ldap schema = %v", ldap)
	}
	if ldap["archive_on_removal"]["enum"] == nil {
		t.Fatal("enum missing")
	}
	if s.Properties["server"].Properties["domains"]["x-reload"] != "restart" {
		t.Fatal("restart flag missing")
	}
	for name, sec := range s.Properties {
		for field, f := range sec.Properties {
			if f["title"] == nil {
				t.Errorf("%s.%s has no label", name, field)
			}
		}
	}
}

func TestComponentSecrets(t *testing.T) {
	s, _ := NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	r := Defaults("example.com")
	r.Components = []ComponentConfig{{Domain: "a.example.com", Secret: Secret{Plain: "one"}}, {Domain: "b.example.com", Secret: Secret{Plain: "two"}}}
	if err := r.ResolveSecrets(nil, s); err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	// Reordered, with secrets kept by {"set": true}: still open under their domain.
	next := Defaults("example.com")
	next.Components = []ComponentConfig{{Domain: "b.example.com", Secret: Secret{Set: true}}, {Domain: "a.example.com", Secret: Secret{Set: true}}}
	if err := next.ResolveSecrets(r, s); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Open(next.Components[0].Secret, "components[b.example.com].secret"); err != nil || v != "two" {
		t.Fatalf("reordered secret: %q %v", v, err)
	}
	// Redacting a copy leaves the original's list secrets alone.
	if red := r.Redacted(); red.Components[0].Secret.Enc != "" || !red.Components[0].Secret.Set || !r.Components[0].Secret.IsSet() {
		t.Fatalf("redacted %+v, original %+v", red.Components[0].Secret, r.Components[0].Secret)
	}
	// Diffs never show ciphertext.
	for _, c := range Diff(Defaults("example.com"), r) {
		if b, _ := json.Marshal(c); strings.Contains(string(b), `"enc"`) {
			t.Fatalf("diff exposes ciphertext: %s", b)
		}
	}
	bad := Defaults("example.com")
	bad.Components = []ComponentConfig{{Domain: "example.com"}, {Domain: "conference.example.com"}, {Domain: "x.example.com"}}
	err := bad.Validate()
	for _, want := range []string{`"example.com" is already served`, `"conference.example.com" is already served`, "components[x.example.com].secret"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validate: want %q in %v", want, err)
		}
	}
}

func TestChatClientValidation(t *testing.T) {
	ok := Defaults("example.com")
	if err := ok.Validate(); err != nil || ok.ChatClient.SSO.Configured() || ok.ChatClient.SSOOnly {
		t.Fatalf("defaults: %v %+v", err, ok.ChatClient)
	}
	ok.ChatClient.SSO = SSOConfig{Issuer: "https://id.example.com/realms/x", ClientID: "chat"}
	ok.ChatClient.SSOOnly = true
	ok.ChatClient.Relay = RelayConfig{Enabled: true, Ports: []int{5222}, MaxPerUser: 2,
		Allowed: []string{"xmpp.example.org", "*.example.net", "192.0.2.7", "10.0.0.0/8", "2001:db8::/32"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if !ok.ChatClient.SSO.Configured() {
		t.Fatal("SSO not configured")
	}
	if d := Defaults("example.com").ChatClient.Relay; !slices.Equal(d.PortList(), []int{5222, 5223}) || d.Limit() != 5 {
		t.Fatalf("relay defaults: %v %d", d.PortList(), d.Limit())
	}

	bad := Defaults("example.com")
	bad.ChatClient.SSO = SSOConfig{Issuer: "http://id.example.com"}
	bad.ChatClient.Relay = RelayConfig{Allowed: []string{"bad host", "*.", "-x.example.com"}, Ports: []int{0, 70000}, MaxPerUser: -1}
	err := bad.Validate()
	for _, want := range []string{
		"chat_client.sso.issuer: must be an https URL",
		"chat_client.sso.client_id: required",
		`"bad host" is not a host name`, `"*." is not`, `"-x.example.com" is not`,
		"ports: 0 is not a port", "ports: 70000 is not a port",
		"max_per_user: must not be negative",
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}

	only := Defaults("example.com")
	only.ChatClient.SSOOnly = true
	if err := only.Validate(); err == nil || !strings.Contains(err.Error(), "sso_only: needs single sign-on") {
		t.Fatalf("sso_only without SSO: %v", err)
	}
}

// Values sealed before the random-nonce GCM (nonce chosen by the caller,
// then prepended) still open: the layout is the same.
func TestSealerOpensEarlierFormat(t *testing.T) {
	s, err := NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	old := Secret{Enc: "GzvRqUvlbyjSvg1FV3bjbE18Ewbvn6XttQvRudACAVJyg6Q="}
	if pt, err := s.Open(old, "ldap.bind_password"); err != nil || pt != "bind-pw" {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	if _, err := s.Open(old, "other.field"); err == nil {
		t.Fatal("opened for another field")
	}
}

// During a key rotation values sealed under either key open, new values use
// the current key, and ResealSecrets moves the rest to it.
func TestSealerRotation(t *testing.T) {
	dir := t.TempDir()
	oldKey, newKey := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	os.WriteFile(oldKey, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	os.WriteFile(newKey, []byte("fedcba9876543210fedcba9876543210"), 0o600)
	old, err := LoadSealer(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	r := Defaults("example.com")
	if r.LDAP.BindPassword, err = old.Seal("bind-pw", "ldap.bind_password"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSealers(SecretsBootstrap{KeyFile: oldKey, PreviousKeyFile: oldKey}); err == nil {
		t.Fatal("same key accepted as previous")
	}
	both, err := LoadSealers(SecretsBootstrap{KeyFile: newKey, PreviousKeyFile: oldKey})
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := both.Open(r.LDAP.BindPassword, "ldap.bind_password"); err != nil || pt != "bind-pw" {
		t.Fatalf("open under the previous key = %q, %v", pt, err)
	}
	before := r.LDAP.BindPassword.Enc
	changed, err := r.ResealSecrets(both)
	if err != nil || len(changed) != 1 || changed[before] != r.LDAP.BindPassword.Enc {
		t.Fatalf("reseal = %v, %v", changed, err)
	}
	only, _ := LoadSealers(SecretsBootstrap{KeyFile: newKey})
	if pt, err := only.Open(r.LDAP.BindPassword, "ldap.bind_password"); err != nil || pt != "bind-pw" {
		t.Fatalf("open under the new key alone = %q, %v", pt, err)
	}
	if _, err := old.Open(r.LDAP.BindPassword, "ldap.bind_password"); err == nil {
		t.Fatal("re-sealed value still opens with the old key")
	}
	if changed, err := r.ResealSecrets(both); err != nil || len(changed) != 0 {
		t.Fatalf("second reseal = %v, %v", changed, err)
	}
	// A value neither key opens is reported, not skipped.
	other, _ := NewSealer([]byte("ffffffffffffffffffffffffffffffff"))
	r.LDAP.BindPassword, _ = other.Seal("x", "ldap.bind_password")
	if _, err := r.ResealSecrets(both); err == nil {
		t.Fatal("unopenable secret not reported")
	}
}

func TestSecurityLabelsValidate(t *testing.T) {
	r := Defaults("example.com")
	r.Labels.Enabled = true
	if err := r.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	bad := map[string]func(c *SecurityLabelsConfig){
		"unknown default":  func(c *SecurityLabelsConfig) { c.Default = "secret" },
		"unknown group":    func(c *SecurityLabelsConfig) { c.ClearanceGroups = map[string]string{"g": "x"} },
		"duplicate id":     func(c *SecurityLabelsConfig) { c.Labels = append(c.Labels, c.Labels[0]) },
		"bad colour":       func(c *SecurityLabelsConfig) { c.Labels[0].BG = "red" },
		"quote in id":      func(c *SecurityLabelsConfig) { c.Labels[0].ID = "a'b" },
		"empty catalogue":  func(c *SecurityLabelsConfig) { c.Labels = nil },
		"unknown fed max":  func(c *SecurityLabelsConfig) { c.FederationMax = "nope" },
		"default too high": func(c *SecurityLabelsConfig) { c.DefaultClearance = "unofficial" },
	}
	for name, f := range bad {
		r := Defaults("example.com")
		r.Labels.Enabled = true
		r.Labels.Labels = append([]SecurityLabel(nil), r.Labels.Labels...)
		f(&r.Labels)
		if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "security_labels") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
