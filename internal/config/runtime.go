package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"strings"
	"time"

	"xmppd/internal/jid"
)

// Runtime is the admin-managed configuration, stored as JSON in Postgres.
//
// Fields tagged `reload:"restart"` take effect only after a process restart.
// Every other field applies immediately when a new version is activated.
type Runtime struct {
	Server       ServerConfig       `json:"server"`
	TLS          TLSConfig          `json:"tls"`
	Limits       LimitsConfig       `json:"limits"`
	Federation   FederationConfig   `json:"federation"`
	FileTransfer FileTransferConfig `json:"file_transfer"`
	LDAP         LDAPConfig         `json:"ldap"`
	MAM          MAMConfig          `json:"mam"`
	Stream       StreamConfig       `json:"stream"`
	Web          WebConfig          `json:"web"`
	MOTD         string             `json:"motd"`
}

type ServerConfig struct {
	Domains   []string        `json:"domains" reload:"restart"`
	Listeners ListenersConfig `json:"listeners" reload:"restart"`
}

// ListenersConfig holds listen addresses; an empty string disables a listener.
type ListenersConfig struct {
	C2S          string `json:"c2s"`            // STARTTLS, default :5222
	C2SDirectTLS string `json:"c2s_direct_tls"` // XEP-0368, default :5223
	S2S          string `json:"s2s"`            // STARTTLS, default :5269
	S2SDirectTLS string `json:"s2s_direct_tls"` // XEP-0368, default :5270
	HTTPS        string `json:"https"`          // WebSocket, upload, host-meta; default :5443
}

type TLSConfig struct {
	Certificates []CertSource `json:"certificates" reload:"restart"`
	// ExtraRootsFile adds CAs for verifying federated peers.
	ExtraRootsFile string `json:"extra_roots_file"`
}

// CertSource is a PEM certificate chain and key on disk. The files themselves
// hot-reload; changing which files are used needs a restart.
type CertSource struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

type LimitsConfig struct {
	MaxStanzaBytesC2S int     `json:"max_stanza_bytes_c2s"`
	MaxStanzaBytesS2S int     `json:"max_stanza_bytes_s2s"`
	C2SStanzaRate     float64 `json:"c2s_stanza_rate"` // stanzas/s per connection (token bucket)
	C2SStanzaBurst    int     `json:"c2s_stanza_burst"`
	MaxConnsPerIP     int     `json:"max_conns_per_ip"`
	OutboundQueueLen  int     `json:"outbound_queue_len"` // per session, in stanzas
	LoginRatePerIP    float64 `json:"login_rate_per_ip"`  // auth attempts/s per IP
}

type FederationConfig struct {
	Enabled bool `json:"enabled"`
	// AllowDomains, when non-empty, restricts federation to these domains.
	AllowDomains []string `json:"allow_domains"`
	DenyDomains  []string `json:"deny_domains"`
	// RequireValidCerts lists domains for which dialback fallback is refused.
	RequireValidCerts []string `json:"require_valid_certs"`
	DialbackFallback  bool     `json:"dialback_fallback"`
	IdleTimeout       Duration `json:"idle_timeout"`
}

type FileTransferConfig struct {
	// Enabled is the global switch. When false, HTTP upload is withdrawn,
	// downloads return 403 and peer-to-peer transfer signalling is bounced.
	Enabled      bool     `json:"enabled"`
	MaxFileBytes int64    `json:"max_file_bytes"`
	QuotaBytes   int64    `json:"quota_bytes"` // per user; 0 = unlimited
	SlotTTL      Duration `json:"slot_ttl"`
	StoragePath  string   `json:"storage_path" reload:"restart"`
}

type LDAPConfig struct {
	URLs         []string `json:"urls"` // ldaps://... or ldap://... with start_tls
	StartTLS     bool     `json:"start_tls"`
	CAFile       string   `json:"ca_file"`
	BindDN       string   `json:"bind_dn"`
	BindPassword Secret   `json:"bind_password"`

	UserBaseDN    string `json:"user_base_dn"`
	UserFilter    string `json:"user_filter"`   // e.g. (&(objectClass=person)(!(nsAccountLock=TRUE)))
	UsernameAttr  string `json:"username_attr"` // maps to the JID localpart
	GroupBaseDN   string `json:"group_base_dn"`
	GroupFilter   string `json:"group_filter"`
	MemberAttr    string `json:"member_attr"`     // e.g. member, uniqueMember
	GroupNameAttr string `json:"group_name_attr"` // roster group display name

	SyncInterval       Duration          `json:"sync_interval"`
	SharedGroupMaxSize int               `json:"shared_group_max_size"`
	VCardMap           map[string]string `json:"vcard_map"`          // vCard field -> LDAP attribute
	ArchiveOnRemoval   string            `json:"archive_on_removal"` // keep | purge
	// SCRAMCache derives SCRAM keys at PLAIN login. Off by default: it can
	// briefly accept a password that was just changed in the directory.
	SCRAMCache       bool     `json:"scram_cache"`
	SCRAMCacheMaxAge Duration `json:"scram_cache_max_age"`
}

type MAMConfig struct {
	DefaultPolicy string   `json:"default_policy"` // roster | always | never
	Retention     Duration `json:"retention"`      // 0 = forever
	FlushInterval Duration `json:"flush_interval"`
	FlushBatch    int      `json:"flush_batch"`
}

type StreamConfig struct {
	SMResumeTimeout Duration `json:"sm_resume_timeout"`
	SMMaxQueue      int      `json:"sm_max_queue"`
	FASTTokenTTL    Duration `json:"fast_token_ttl"`
	CSI             bool     `json:"csi"`
}

type WebConfig struct {
	// AllowedOrigins for WebSocket upgrades (browser clients).
	AllowedOrigins []string `json:"allowed_origins"`
	// FrameAncestors for embedding the chat client in an iframe (CSP).
	FrameAncestors []string `json:"frame_ancestors"`
}

// Defaults returns a working configuration for domain.
func Defaults(domain string) *Runtime {
	return &Runtime{
		Server: ServerConfig{
			Domains: []string{domain},
			Listeners: ListenersConfig{
				C2S: ":5222", C2SDirectTLS: ":5223", S2S: ":5269", S2SDirectTLS: ":5270", HTTPS: ":5443",
			},
		},
		Limits: LimitsConfig{
			MaxStanzaBytesC2S: 256 << 10, MaxStanzaBytesS2S: 512 << 10,
			C2SStanzaRate: 50, C2SStanzaBurst: 200, MaxConnsPerIP: 64,
			OutboundQueueLen: 1024, LoginRatePerIP: 1,
		},
		Federation: FederationConfig{Enabled: true, DialbackFallback: true, IdleTimeout: Duration(10 * time.Minute)},
		FileTransfer: FileTransferConfig{
			Enabled: true, MaxFileBytes: 100 << 20, SlotTTL: Duration(5 * time.Minute),
			StoragePath: "/var/lib/xmppd/upload",
		},
		LDAP: LDAPConfig{
			UsernameAttr: "uid", MemberAttr: "member", GroupNameAttr: "cn",
			SyncInterval: Duration(5 * time.Minute), SharedGroupMaxSize: 500,
			VCardMap:         map[string]string{"FN": "cn", "EMAIL": "mail", "TEL": "telephoneNumber", "PHOTO": "jpegPhoto"},
			ArchiveOnRemoval: "keep", SCRAMCacheMaxAge: Duration(7 * 24 * time.Hour),
		},
		MAM:    MAMConfig{DefaultPolicy: "roster", FlushInterval: Duration(10 * time.Millisecond), FlushBatch: 500},
		Stream: StreamConfig{SMResumeTimeout: Duration(5 * time.Minute), SMMaxQueue: 5000, FASTTokenTTL: Duration(14 * 24 * time.Hour), CSI: true},
	}
}

// Validate checks the configuration, returning every problem found.
func (r *Runtime) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	for _, p := range unsealedSecrets(r) {
		add("%s: plaintext secret must be sealed before storing", p)
	}

	if len(r.Server.Domains) == 0 {
		add("server.domains: at least one domain is required")
	}
	for _, d := range r.Server.Domains {
		j, err := jid.Parse(d)
		if err != nil || !j.IsDomain() || j.String() != d {
			add("server.domains: %q is not a normalised domain", d)
		}
	}
	l := r.Server.Listeners
	for name, addr := range map[string]string{"c2s": l.C2S, "c2s_direct_tls": l.C2SDirectTLS, "s2s": l.S2S, "s2s_direct_tls": l.S2SDirectTLS, "https": l.HTTPS} {
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			add("server.listeners.%s: %v", name, err)
		}
	}
	if l.C2S == "" && l.C2SDirectTLS == "" && l.HTTPS == "" {
		add("server.listeners: no client listener is enabled")
	}
	for i, c := range r.TLS.Certificates {
		if c.CertFile == "" || c.KeyFile == "" {
			add("tls.certificates[%d]: cert_file and key_file are required", i)
		}
	}

	lim := r.Limits
	if lim.MaxStanzaBytesC2S < 10000 || lim.MaxStanzaBytesS2S < 10000 {
		add("limits: stanza size limits must be at least 10000 bytes (RFC 6120 §13.12)")
	}
	if lim.C2SStanzaRate <= 0 || lim.C2SStanzaBurst <= 0 {
		add("limits: c2s_stanza_rate and c2s_stanza_burst must be positive")
	}
	if lim.OutboundQueueLen < 16 {
		add("limits.outbound_queue_len: must be at least 16")
	}
	if lim.MaxConnsPerIP <= 0 || lim.LoginRatePerIP <= 0 {
		add("limits: max_conns_per_ip and login_rate_per_ip must be positive")
	}

	for _, list := range [][]string{r.Federation.AllowDomains, r.Federation.DenyDomains, r.Federation.RequireValidCerts} {
		for _, d := range list {
			if j, err := jid.Parse(d); err != nil || !j.IsDomain() {
				add("federation: %q is not a domain", d)
			}
		}
	}

	ft := r.FileTransfer
	if ft.MaxFileBytes <= 0 || ft.QuotaBytes < 0 || ft.SlotTTL <= 0 {
		add("file_transfer: max_file_bytes and slot_ttl must be positive, quota_bytes non-negative")
	}
	if ft.StoragePath == "" {
		add("file_transfer.storage_path is required")
	}

	ld := r.LDAP
	for _, u := range ld.URLs {
		p, err := url.Parse(u)
		switch {
		case err != nil:
			add("ldap.urls: %q: %v", u, err)
		case p.Scheme == "ldaps":
		case p.Scheme == "ldap" && ld.StartTLS:
		case p.Scheme == "ldap":
			add("ldap.urls: %q is plaintext; use ldaps:// or enable start_tls", u)
		default:
			add("ldap.urls: %q: unsupported scheme", u)
		}
	}
	if len(ld.URLs) > 0 && (ld.UserBaseDN == "" || ld.UsernameAttr == "") {
		add("ldap: user_base_dn and username_attr are required")
	}
	if ld.SyncInterval < Duration(30*time.Second) {
		add("ldap.sync_interval: must be at least 30s")
	}
	if ld.SharedGroupMaxSize <= 0 {
		add("ldap.shared_group_max_size: must be positive")
	}
	if ld.ArchiveOnRemoval != "keep" && ld.ArchiveOnRemoval != "purge" {
		add("ldap.archive_on_removal: must be keep or purge")
	}

	switch r.MAM.DefaultPolicy {
	case "roster", "always", "never":
	default:
		add("mam.default_policy: must be roster, always or never")
	}
	if r.MAM.FlushInterval <= 0 || r.MAM.FlushInterval > Duration(time.Second) || r.MAM.FlushBatch <= 0 {
		add("mam: flush_interval must be in (0, 1s] and flush_batch positive")
	}
	if r.Stream.SMResumeTimeout <= 0 || r.Stream.SMMaxQueue <= 0 || r.Stream.FASTTokenTTL <= 0 {
		add("stream: sm_resume_timeout, sm_max_queue and fast_token_ttl must be positive")
	}

	for _, list := range [][]string{r.Web.AllowedOrigins, r.Web.FrameAncestors} {
		for _, o := range list {
			if u, err := url.Parse(o); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
				add("web: %q must be an https origin like https://app.example.com", o)
			}
		}
	}
	return errors.Join(errs...)
}

// RestartRequired returns the JSON paths of restart-only fields that differ
// between a and b.
func RestartRequired(a, b *Runtime) []string {
	var out []string
	diffRestart(reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem(), "", false, &out)
	return out
}

func diffRestart(a, b reflect.Value, path string, restart bool, out *[]string) {
	if a.Kind() == reflect.Struct {
		t := a.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			p := name
			if path != "" {
				p = path + "." + name
			}
			diffRestart(a.Field(i), b.Field(i), p, restart || f.Tag.Get("reload") == "restart", out)
		}
		return
	}
	if restart && !reflect.DeepEqual(a.Interface(), b.Interface()) {
		*out = append(*out, path)
	}
}
