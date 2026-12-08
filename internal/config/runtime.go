package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"xmppd/internal/jid"
)

// Runtime is the admin-managed configuration, stored as JSON in Postgres.
//
// Fields tagged `reload:"restart"` take effect only after a process restart.
// Every other field applies immediately when a new version is activated.
//
// The label, help, unit and enum tags feed the JSON Schema (Schema) that the
// admin UI builds its forms from.
type Runtime struct {
	Server       ServerConfig         `json:"server" label:"Server" help:"Domains served and the addresses to listen on."`
	TLS          TLSConfig            `json:"tls" label:"TLS" help:"Certificates. TLS 1.3 is always required; older versions are refused on every port."`
	Limits       LimitsConfig         `json:"limits" label:"Limits" help:"Size and rate limits that protect the server from abusive or buggy clients."`
	Federation   FederationConfig     `json:"federation" label:"Federation" help:"Connections to other XMPP servers."`
	FileTransfer FileTransferConfig   `json:"file_transfer" label:"File transfer" help:"HTTP upload and peer-to-peer file transfer."`
	MUC          MUCConfig            `json:"muc" label:"Group chat" help:"Multi-user chat rooms (XEP-0045)."`
	LDAP         LDAPConfig           `json:"ldap" label:"LDAP" help:"The directory that holds every account. Users sign in with their directory password."`
	MAM          MAMConfig            `json:"mam" label:"Message archive" help:"Server-side message history (XEP-0313)."`
	Stream       StreamConfig         `json:"stream" label:"Sessions" help:"Stream management, fast reconnects and client state indication."`
	Web          WebConfig            `json:"web" label:"Web clients" help:"Browser clients and embedding."`
	ChatClient   ChatClientConfig     `json:"chat_client" label:"Web chat client" help:"The browser chat client served at /chat/ on the HTTPS listener, and how its users sign in."`
	Components   []ComponentConfig    `json:"components" label:"External components" help:"Services that connect to this server as a subdomain (XEP-0114), such as gateways and bots. Needs the component listener."`
	MOTD         string               `json:"motd" label:"Message of the day" help:"Shown to users when they sign in. Leave empty for none." format:"multiline"`
	Retention    RetentionConfig      `json:"retention" label:"Data retention" help:"How long stored data is kept. The message archive has its own setting."`
	Labels       SecurityLabelsConfig `json:"security_labels" label:"Security labels" help:"Protective markings on messages (XEP-0258), and who may receive each one."`
	External     ExternalConfig       `json:"external_services" label:"Call relays (STUN/TURN)" help:"STUN and TURN servers offered to clients for voice and video calls (XEP-0215)."`
}

// ExternalConfig lists STUN and TURN servers offered to clients (XEP-0215).
type ExternalConfig struct {
	Services []ExternalService `json:"services" label:"Servers" help:"Offered to signed-in users only."`
	// CredentialTTL is how long TURN credentials work.
	CredentialTTL Duration `json:"credential_ttl" label:"TURN credential lifetime" help:"How long the TURN username and password given to a client work."`
}

// ExternalService is one STUN or TURN server.
type ExternalService struct {
	Type      string `json:"type" enum:"stun,turn,turns" label:"Type"`
	Host      string `json:"host" key:"true" label:"Host" help:"Host name or IP address."`
	Port      int    `json:"port" label:"Port" help:"0 for the default: 3478, or 5349 for turns."`
	Transport string `json:"transport" enum:",udp,tcp" label:"Transport" help:"Empty offers both."`
	// Secret is the TURN server's shared secret (TURN REST API, as coturn's
	// use-auth-secret): credentials are derived from it and expire.
	Secret Secret `json:"secret" label:"Shared secret" help:"The TURN server's shared secret (coturn: static-auth-secret). Needed for turn and turns."`
}

// SecurityLabelsConfig is the catalogue of protective markings and the
// clearances that limit who may send and receive each one.
type SecurityLabelsConfig struct {
	Enabled bool `json:"enabled" label:"Enabled" help:"Every message carries a marking from the catalogue. Messages are only delivered to users cleared for their marking."`
	// Labels are ordered lowest to highest; the position is the rank.
	Labels           []SecurityLabel   `json:"labels" label:"Catalogue" help:"Markings users can choose, lowest first. A user cleared for a marking may send and receive it and every marking before it."`
	Default          string            `json:"default" label:"Default marking" help:"Id of the marking given to messages sent without one."`
	ClearanceGroups  map[string]string `json:"clearance_groups" label:"Clearances by directory group" help:"Directory group name to the id of the highest marking its members may send and receive. A user in several groups gets the highest."`
	DefaultClearance string            `json:"default_clearance" label:"Default clearance" help:"Id of the highest marking for users in none of those groups. Empty: the default marking."`
	FederationMax    string            `json:"federation_max" label:"Highest marking for other servers" help:"Messages marked above this are not sent to, or accepted from, other servers. Empty: no marked message crosses federation."`
	// PublicDownloads turns off download tickets for marked uploads.
	PublicDownloads bool `json:"public_downloads" label:"Unprotected downloads" help:"Off (recommended): a marked file can only be downloaded by a signed-in user cleared for its marking, with a short-lived ticket. On: anyone with the link can download it, as other XMPP clients expect."`
}

// SecurityLabel is one protective marking.
type SecurityLabel struct {
	ID      string `json:"id" label:"Id" help:"Short stable name, e.g. protected."`
	Marking string `json:"marking" label:"Marking" help:"Text shown on messages, e.g. PROTECTED."`
	FG      string `json:"fg" label:"Text colour" help:"#rrggbb"`
	BG      string `json:"bg" label:"Background colour" help:"#rrggbb"`
}

// Rank returns the position of id in the catalogue, or -1.
func (c SecurityLabelsConfig) Rank(id string) int {
	for i, l := range c.Labels {
		if l.ID == id {
			return i
		}
	}
	return -1
}

// RetentionConfig bounds how long data is kept (ISM records retention).
// Zero keeps it forever, as before the settings existed. Expired data is
// deleted by an hourly job.
type RetentionConfig struct {
	Uploads         Duration `json:"uploads" label:"Uploaded files" help:"Files and their records are deleted this long after upload; links to them stop working. 0s keeps them forever."`
	OfflineMessages Duration `json:"offline_messages" label:"Undelivered offline messages" help:"Messages waiting for a user who has not signed in for this long are deleted. 0s keeps them until delivered."`
	SpamReports     Duration `json:"spam_reports" label:"Resolved spam reports" help:"Resolved reports, with the messages they quote, are deleted this long after they were made. Open reports are kept. 0s keeps them forever."`
}

type ServerConfig struct {
	Domains   []string        `json:"domains" reload:"restart" label:"Domains" help:"XMPP domains this server hosts, e.g. chat.example.com. The first is the default."`
	Listeners ListenersConfig `json:"listeners" reload:"restart" label:"Listeners" help:"host:port addresses. Leave empty to disable a listener."`
	// Admins may run admin commands from an XMPP client (XEP-0133).
	Admins   []string      `json:"admins" label:"XMPP administrators" help:"Accounts (bare JIDs) that may run admin commands from a chat client, such as announcements and ending sessions. Everything they do is in the audit log."`
	Contacts ContactConfig `json:"contacts" label:"Contact addresses" help:"Published to clients and other servers (XEP-0157). Use mailto:, xmpp: or https: addresses."`
}

// ContactConfig lists the addresses published with XEP-0157.
type ContactConfig struct {
	Abuse    []string `json:"abuse" label:"Abuse"`
	Admin    []string `json:"admin" label:"Administrators"`
	Feedback []string `json:"feedback" label:"Feedback"`
	Security []string `json:"security" label:"Security"`
	Support  []string `json:"support" label:"Support"`
}

// Fields returns the XEP-0157 form fields with their addresses.
func (c ContactConfig) Fields() [][2]any {
	return [][2]any{{"abuse-addresses", c.Abuse}, {"admin-addresses", c.Admin}, {"feedback-addresses", c.Feedback},
		{"security-addresses", c.Security}, {"support-addresses", c.Support}}
}

// ListenersConfig holds listen addresses; an empty string disables a listener.
type ListenersConfig struct {
	C2S          string `json:"c2s" label:"Clients (STARTTLS)" help:"Usually :5222."`
	C2SDirectTLS string `json:"c2s_direct_tls" label:"Clients (Direct TLS)" help:"XEP-0368, usually :5223. Saves a round trip at connect."`
	S2S          string `json:"s2s" label:"Servers (STARTTLS)" help:"Usually :5269."`
	S2SDirectTLS string `json:"s2s_direct_tls" label:"Servers (Direct TLS)" help:"Usually :5270."`
	HTTPS        string `json:"https" label:"HTTPS" help:"WebSocket, file upload and host-meta, usually :5443 or :443."`
	// Component is the external component listener (XEP-0114). Its streams
	// are not encrypted, so it should listen on loopback.
	Component string `json:"component" label:"External components" help:"XEP-0114, usually 127.0.0.1:5347. Not encrypted: keep it on loopback or a private network."`
}

// ComponentConfig is an external component (XEP-0114): a service that
// connects in, authenticates with a shared secret, and serves a domain.
type ComponentConfig struct {
	Domain string `json:"domain" key:"true" label:"Domain" help:"The component's address, usually a subdomain such as gateway.example.com."`
	Secret Secret `json:"secret" label:"Shared secret" help:"The component authenticates with this. Use a long random value."`
}

type TLSConfig struct {
	Certificates []CertSource `json:"certificates" reload:"restart" label:"Certificates" help:"PEM certificate chains and keys on disk. The files are re-read on SIGHUP; changing which files are used needs a restart."`
	// ExtraRootsFile adds CAs for verifying federated peers.
	ExtraRootsFile string `json:"extra_roots_file" label:"Extra trusted CAs" help:"PEM file of additional CAs to trust when verifying other servers."`
}

// CertSource is a PEM certificate chain and key on disk. The files themselves
// hot-reload; changing which files are used needs a restart.
type CertSource struct {
	CertFile string `json:"cert_file" label:"Certificate file"`
	KeyFile  string `json:"key_file" label:"Key file"`
}

type LimitsConfig struct {
	MaxStanzaBytesC2S int     `json:"max_stanza_bytes_c2s" label:"Max stanza size (clients)" unit:"bytes" help:"Applies to new connections. At least 10000."`
	MaxStanzaBytesS2S int     `json:"max_stanza_bytes_s2s" label:"Max stanza size (servers)" unit:"bytes" help:"Applies to new connections. At least 10000."`
	C2SStanzaRate     float64 `json:"c2s_stanza_rate" label:"Stanza rate per connection" unit:"per second" help:"Sustained rate. Clients that exceed it are slowed down, not disconnected."`
	C2SStanzaBurst    int     `json:"c2s_stanza_burst" label:"Stanza burst per connection" help:"Stanzas a client may send at once before the rate limit applies."`
	MaxConnsPerIP     int     `json:"max_conns_per_ip" label:"Max connections per IP"`
	OutboundQueueLen  int     `json:"outbound_queue_len" label:"Outbound queue length" unit:"stanzas" help:"Per session. A client that falls this far behind is disconnected. Applies to new sessions."`
	LoginRatePerIP    float64 `json:"login_rate_per_ip" label:"Login rate per IP" unit:"per second" help:"Password attempts allowed per address (IPv6 per /64), with bursts of up to one second's worth."`
	// AccountLockoutAttempts and AccountLockoutDuration lock an account
	// after that many failed password sign-ins in a row (ISM-1403).
	AccountLockoutAttempts int      `json:"account_lockout_attempts" label:"Lock accounts after failed sign-ins" unit:"attempts" help:"Failed password sign-ins in a row, from any address, before the account is locked (ISM: at most 5). New sign-ins are refused; signed-in sessions stay. 0: never lock."`
	AccountLockoutDuration Duration `json:"account_lockout_duration" label:"Lockout duration" help:"How long a locked account stays locked. 0s: until an admin lifts it in Moderation."`
	OfflineMaxMessages     int      `json:"offline_max_messages" label:"Offline messages per user" unit:"messages" help:"Messages kept for a user who is offline. Further messages are returned to the sender. 0 means 1000."`
}

// OfflineMax returns the offline message limit, applying the default.
func (l LimitsConfig) OfflineMax() int {
	if l.OfflineMaxMessages <= 0 {
		return 1000
	}
	return l.OfflineMaxMessages
}

type FederationConfig struct {
	Enabled bool `json:"enabled" label:"Enabled" help:"Allow users to talk to people on other XMPP servers."`
	// AllowDomains, when non-empty, restricts federation to these domains.
	AllowDomains []string `json:"allow_domains" label:"Allowed domains" help:"If set, only these domains may federate."`
	DenyDomains  []string `json:"deny_domains" label:"Blocked domains"`
	// RequireValidCerts lists domains for which dialback fallback is refused.
	RequireValidCerts []string `json:"require_valid_certs" label:"Require valid certificates" help:"Domains that must present a valid certificate; dialback is never accepted for them."`
	DialbackFallback  bool     `json:"dialback_fallback" label:"Dialback fallback" help:"Verify servers with invalid certificates by DNS dialback (XEP-0220)."`
	IdleTimeout       Duration `json:"idle_timeout" label:"Idle timeout" help:"Close idle server connections after this long."`
	// StaticRoutes maps a remote domain to host:port, bypassing DNS.
	StaticRoutes map[string]string `json:"static_routes" label:"Static routes" help:"Connect to these domains at a fixed host:port instead of looking them up in DNS. Prefix the address with tls:// for Direct TLS (XEP-0368)."`
}

type FileTransferConfig struct {
	// Enabled is the global switch. When false, HTTP upload is withdrawn,
	// downloads return 403 and peer-to-peer transfer signalling is bounced.
	Enabled      bool     `json:"enabled" label:"File transfer enabled" help:"When off, uploads and downloads of existing files are refused and peer-to-peer transfers are blocked. Files are kept, so turning it back on restores them. While off, the server is not IM-compliant (XEP-0479)."`
	MaxFileBytes int64    `json:"max_file_bytes" label:"Max file size" unit:"bytes"`
	QuotaBytes   int64    `json:"quota_bytes" label:"Quota per user" unit:"bytes" help:"0 for unlimited."`
	SlotTTL      Duration `json:"slot_ttl" label:"Upload slot lifetime"`
	StoragePath  string   `json:"storage_path" reload:"restart" label:"Storage directory"`
	PublicURL    string   `json:"public_url" label:"Public URL" help:"https:// address clients use for uploads and downloads, e.g. https://chat.example.com. Empty: the first domain and the HTTPS listener's port."`
}

type MUCConfig struct {
	Enabled bool `json:"enabled" label:"Group chat enabled" help:"When off, the rooms service stops answering; persistent rooms are kept."`
	// Subdomain: rooms are room@<subdomain>.<domain> for each served domain.
	Subdomain     string `json:"subdomain" reload:"restart" label:"Service name" help:"Rooms are addressed room@<name>.<domain>. Default conference. The TLS certificate must cover it for federation."`
	RoomCreation  string `json:"room_creation" enum:"local,anyone,admins" label:"Who can create rooms" help:"local: users of this server. anyone: also users on other servers. admins: nobody over XMPP."`
	MaxOccupants  int    `json:"max_occupants" label:"Max occupants per room" help:"Upper limit for every room; owners can set a lower one."`
	HistoryLength int    `json:"history_length" label:"History on join" unit:"messages" help:"Recent messages sent to people as they join. At most 100."`
	DefaultPublic bool   `json:"default_public" label:"New rooms are listed" help:"Whether new rooms appear in the room directory."`
	// DefaultPersistent rooms survive their last occupant leaving.
	DefaultPersistent bool `json:"default_persistent" label:"New rooms are persistent" help:"Persistent rooms remain after everyone leaves."`
}

// Host returns the MUC service domain for a served domain.
func (m MUCConfig) Host(domain string) string {
	sub := m.Subdomain
	if sub == "" {
		sub = "conference"
	}
	return sub + "." + domain
}

type LDAPConfig struct {
	URLs         []string `json:"urls" label:"Server URLs" help:"ldaps://host:636, or ldap://host:389 with StartTLS. Tried in order."`
	StartTLS     bool     `json:"start_tls" label:"StartTLS" help:"Required for ldap:// URLs."`
	CAFile       string   `json:"ca_file" label:"CA file" help:"PEM file of CAs to trust for the directory. Empty for the system roots."`
	BindDN       string   `json:"bind_dn" label:"Service bind DN" help:"Read-only account used to look users up."`
	BindPassword Secret   `json:"bind_password" label:"Service bind password"`

	UserBaseDN    string `json:"user_base_dn" label:"User base DN"`
	UserFilter    string `json:"user_filter" label:"User filter" help:"Only matching entries may sign in, e.g. (&(objectClass=person)(!(nsAccountLock=TRUE)))."`
	UsernameAttr  string `json:"username_attr" label:"Username attribute" help:"Becomes the JID localpart, e.g. uid or sAMAccountName."`
	GroupBaseDN   string `json:"group_base_dn" label:"Group base DN"`
	GroupFilter   string `json:"group_filter" label:"Group filter"`
	MemberAttr    string `json:"member_attr" label:"Member attribute" help:"e.g. member or uniqueMember."`
	GroupNameAttr string `json:"group_name_attr" label:"Group name attribute" help:"Shown as the roster group name."`

	SyncInterval       Duration          `json:"sync_interval" label:"Sync interval" help:"How often to pick up directory changes. At least 30s."`
	SharedGroupMaxSize int               `json:"shared_group_max_size" label:"Max shared group size" help:"Larger groups are not turned into shared rosters, to bound presence traffic."`
	VCardMap           map[string]string `json:"vcard_map" label:"vCard mapping" help:"vCard field to LDAP attribute. Mapped fields are read-only for users."`
	ArchiveOnRemoval   string            `json:"archive_on_removal" label:"Archive of removed users" enum:"keep,purge"`
	// SCRAMCache derives SCRAM keys at PLAIN login. Off by default: it can
	// briefly accept a password that was just changed in the directory.
	SCRAMCache       bool     `json:"scram_cache" label:"SCRAM credential cache" help:"Lets clients that insist on SCRAM sign in. A password changed in the directory may be accepted until the next sync."`
	SCRAMCacheMaxAge Duration `json:"scram_cache_max_age" label:"SCRAM cache max age"`
}

// VCardFields are the vCard (XEP-0054) fields ldap.vcard_map can fill.
// FAMILY, GIVEN and MIDDLE are parts of N; ORGNAME and ORGUNIT of ORG.
var VCardFields = []string{"FN", "NICKNAME", "FAMILY", "GIVEN", "MIDDLE", "EMAIL", "TEL",
	"ORGNAME", "ORGUNIT", "TITLE", "ROLE", "URL", "DESC", "BDAY", "PHOTO"}

type MAMConfig struct {
	DefaultPolicy string   `json:"default_policy" label:"Default policy" enum:"roster,always,never" help:"Which messages are archived for users who have not chosen."`
	Retention     Duration `json:"retention" label:"Retention" help:"0s keeps history forever."`
	FlushInterval Duration `json:"flush_interval" label:"Write interval" help:"Archive writes are batched; at most 1s."`
	FlushBatch    int      `json:"flush_batch" label:"Write batch size" unit:"messages"`
}

type StreamConfig struct {
	SMResumeTimeout Duration `json:"sm_resume_timeout" label:"Resumption window" help:"How long a dropped mobile session can be resumed without losing messages (XEP-0198)."`
	SMMaxQueue      int      `json:"sm_max_queue" label:"Resumption queue" unit:"stanzas"`
	FASTTokenTTL    Duration `json:"fast_token_ttl" label:"Fast reconnect token lifetime" help:"XEP-0484. Users re-enter their password after this long."`
	CSI             bool     `json:"csi" label:"Client state indication" help:"Hold back presence updates for inactive mobile clients to save battery (XEP-0352)."`
}

type WebConfig struct {
	// AllowedOrigins for WebSocket upgrades (browser clients).
	AllowedOrigins []string `json:"allowed_origins" label:"Allowed WebSocket origins" help:"Sites whose pages may connect, e.g. https://app.example.com. Same-origin is always allowed."`
	// FrameAncestors for embedding the chat client in an iframe (CSP).
	FrameAncestors []string `json:"frame_ancestors" label:"Allowed embedders" help:"Sites that may embed the web client in an iframe."`
	// SecurityContacts and SecurityPolicy make /.well-known/security.txt
	// (RFC 9116, ISM-1717), served while a contact is set.
	SecurityContacts []string `json:"security_contacts" label:"Security contacts" help:"Where to report vulnerabilities: mailto:, https: or tel: URIs. Served in /.well-known/security.txt. Empty: no security.txt."`
	// SignInBanner is shown before every sign-in: admin console, web client
	// and widget (ISM-0408).
	SignInBanner   string `json:"sign_in_banner" label:"Sign-in banner" help:"Shown before sign-in in the admin console, web client and widget, e.g. conditions of use and that use is monitored. Plain text; blank lines separate paragraphs. Empty: no banner." format:"multiline"`
	SecurityPolicy string `json:"security_policy" label:"Vulnerability disclosure policy" help:"An https URL of your disclosure policy, for security.txt."`
}

// ChatClientConfig is the browser chat client, how its users sign in, and
// the relay it may use to reach their accounts on other servers.
type ChatClientConfig struct {
	Enabled bool `json:"enabled" label:"Serve the web chat client" help:"At /chat/ on the HTTPS listener. Off: the client and its widget are not served."`
	// SSO is the single sign-on provider. It also enables SASL OAUTHBEARER
	// (RFC 7628) for any client.
	SSO SSOConfig `json:"sso" label:"Single sign-on" help:"An OIDC provider for signing in to this server. Leave the issuer empty to turn it off."`
	// SSOOnly hides the password form in the web client. The zero value
	// keeps it, so configurations stored before the field existed do too.
	SSOOnly bool `json:"sso_only" label:"Single sign-on only" help:"Hide the password form in the web client. Native apps can still use the directory password."`
	// RefusePasswords turns password sign-in off in the server, for every
	// client, so the identity provider's MFA cannot be bypassed (ISM-0974).
	RefusePasswords bool `json:"refuse_passwords" label:"Refuse password sign-in" help:"All clients must sign in through single sign-on (or with a fast reconnect token it issued). Native apps that only know passwords can no longer sign in."`
	// RefuseOMEMO stops every client publishing or fetching OMEMO keys
	// through this server, so end-to-end encryption that uses algorithms
	// outside ASD's approved list cannot start (ISM-0471, 0481). The zero
	// value keeps OMEMO, so stored configurations behave as before.
	RefuseOMEMO bool `json:"refuse_omemo" label:"Refuse OMEMO encryption" help:"Clients cannot publish or fetch OMEMO keys on this server, and OMEMO-encrypted messages are refused, so OMEMO end-to-end encryption cannot be used. OMEMO uses algorithms outside ASD's approved list: turn this on at SECRET. Messages stay protected in transit by TLS."`
	// IdleLock signs the web client and widget out after this long without
	// input (ISM-0428). Their encryption keys stay on the device.
	IdleLock Duration    `json:"idle_lock" label:"Idle sign-out" help:"Sign the web client and widget out after this long without keyboard, mouse or touch input; signing in again is needed to continue. The ISM asks for 15m or less. 0s turns it off."`
	Relay    RelayConfig `json:"relay" label:"Relay to other servers" help:"Lets signed-in users reach accounts on servers their browser cannot connect to directly. This server can read relayed traffic that is not end-to-end encrypted."`
}

// SSOConfig is an OIDC provider whose tokens sign users in.
type SSOConfig struct {
	Label         string   `json:"label" label:"Button label" help:"e.g. Sign in with Contoso. Empty: Single sign-on."`
	Issuer        string   `json:"issuer" label:"Issuer" help:"The provider's issuer URL (https)."`
	ClientID      string   `json:"client_id" label:"Client ID" help:"A public client (PKCE, no secret) with this server's /chat/ as redirect URI."`
	Audiences     []string `json:"audiences" label:"Accepted audiences" help:"Token audiences accepted. Empty: the client ID."`
	UsernameClaim string   `json:"username_claim" label:"Username claim" help:"The claim holding the directory username. Empty: preferred_username."`
	Scopes        []string `json:"scopes" label:"Scopes" help:"Scopes the client asks for. Empty: openid profile."`
	CAFile        string   `json:"ca_file" label:"CA file" help:"PEM CAs for the provider. Empty: system roots."`
	RequiredACR   []string `json:"required_acr" label:"Required authentication context" help:"acr values a token must carry one of, e.g. your provider's MFA level. Empty: any."`
	RequiredAMR   []string `json:"required_amr" label:"Required authentication methods" help:"amr values a token must carry all of, e.g. mfa. Empty: any."`
}

// Configured reports whether single sign-on is on.
func (s SSOConfig) Configured() bool { return s.Issuer != "" }

// RelayConfig is the WebSocket relay from the web client to other servers'
// client ports.
type RelayConfig struct {
	Enabled bool `json:"enabled" label:"Enable the relay"`
	// Allowed destinations: host names, *.domain patterns, IPs and CIDRs.
	Allowed []string `json:"allowed" label:"Allowed destinations" help:"Host names, *.example.com, IP addresses or CIDR ranges. Private, loopback and link-local addresses need an IP or range entry."`
	Ports   []int    `json:"ports" label:"Allowed ports" help:"Empty: 5222 and 5223."`
	CAFile  string   `json:"ca_file" label:"CA file" help:"Extra PEM CAs trusted for relayed servers. System roots are always trusted."`
	// MaxPerUser caps one user's relayed connections (0: 5).
	MaxPerUser int `json:"max_per_user" label:"Connections per user" help:"Relayed connections and unused tickets per user. 0 means 5."`
}

// PortList returns the ports the relay may connect to.
func (r RelayConfig) PortList() []int {
	if len(r.Ports) == 0 {
		return []int{5222, 5223}
	}
	return r.Ports
}

// ValidRelayDestination reports whether d is a host name, a *.domain
// pattern, an IP address or a CIDR range.
func ValidRelayDestination(d string) bool {
	if _, err := netip.ParsePrefix(d); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return true
	}
	return hostPattern.MatchString(strings.TrimPrefix(d, "*."))
}

var hostPattern = regexp.MustCompile(`^(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.(?i:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?))*$`)

// Limit returns the per-user connection limit.
func (r RelayConfig) Limit() int {
	if r.MaxPerUser <= 0 {
		return 5
	}
	return r.MaxPerUser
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
			OutboundQueueLen: 1024, LoginRatePerIP: 1, OfflineMaxMessages: 1000,
		},
		Federation: FederationConfig{Enabled: true, DialbackFallback: true, IdleTimeout: Duration(10 * time.Minute)},
		FileTransfer: FileTransferConfig{
			Enabled: true, MaxFileBytes: 100 << 20, QuotaBytes: 1 << 30, SlotTTL: Duration(5 * time.Minute),
			StoragePath: "/var/lib/chat26/upload",
		},
		MUC: MUCConfig{Enabled: true, Subdomain: "conference", RoomCreation: "local", MaxOccupants: 500,
			HistoryLength: 20, DefaultPublic: true, DefaultPersistent: true},
		LDAP: LDAPConfig{
			UsernameAttr: "uid", MemberAttr: "member", GroupNameAttr: "cn",
			SyncInterval: Duration(5 * time.Minute), SharedGroupMaxSize: 500,
			VCardMap:         map[string]string{"FN": "cn", "EMAIL": "mail", "TEL": "telephoneNumber", "PHOTO": "jpegPhoto"},
			ArchiveOnRemoval: "keep", SCRAMCacheMaxAge: Duration(7 * 24 * time.Hour),
		},
		MAM:    MAMConfig{DefaultPolicy: "roster", FlushInterval: Duration(10 * time.Millisecond), FlushBatch: 500},
		Stream: StreamConfig{SMResumeTimeout: Duration(5 * time.Minute), SMMaxQueue: 5000, FASTTokenTTL: Duration(14 * 24 * time.Hour), CSI: true},
		Labels: SecurityLabelsConfig{
			Labels: []SecurityLabel{
				{ID: "unofficial", Marking: "UNOFFICIAL", FG: "#000000", BG: "#ffffff"},
				{ID: "official", Marking: "OFFICIAL", FG: "#ffffff", BG: "#1b5e20"},
				{ID: "official-sensitive", Marking: "OFFICIAL: Sensitive", FG: "#ffffff", BG: "#0d47a1"},
				{ID: "protected", Marking: "PROTECTED", FG: "#ffffff", BG: "#1a237e"},
			},
			Default: "official",
		},
	}
}

// Validate checks the configuration, returning every problem found.
func (r *Runtime) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	for _, p := range unsealedSecrets(r) {
		add("%s: secret must be resolved (sealed) before storing", p)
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
	for _, a := range r.Server.Admins {
		if j, err := jid.Parse(a); err != nil || !j.IsBare() || j.Local() == "" {
			add("server.admins: %q is not a bare JID", a)
		}
	}
	for _, f := range r.Server.Contacts.Fields() {
		for _, u := range f[1].([]string) {
			p, err := url.Parse(u)
			if err != nil || (p.Scheme != "mailto" && p.Scheme != "xmpp" && p.Scheme != "https" && p.Scheme != "http") {
				add("server.contacts: %q must be a mailto:, xmpp: or https: address", u)
			}
		}
	}
	l := r.Server.Listeners
	for name, addr := range map[string]string{"c2s": l.C2S, "c2s_direct_tls": l.C2SDirectTLS, "s2s": l.S2S, "s2s_direct_tls": l.S2SDirectTLS, "https": l.HTTPS, "component": l.Component} {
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
	seenComp := map[string]bool{}
	for _, c := range r.Components {
		j, err := jid.Parse(c.Domain)
		switch {
		case err != nil || !j.IsDomain() || j.String() != c.Domain:
			add("components: %q is not a normalised domain", c.Domain)
		case slices.Contains(r.Server.Domains, c.Domain) || slices.ContainsFunc(r.Server.Domains, func(d string) bool { return r.MUC.Host(d) == c.Domain }):
			add("components: %q is already served by this server (a domain or the group chat service)", c.Domain)
		case seenComp[c.Domain]:
			add("components: %q is listed twice", c.Domain)
		case !c.Secret.IsSet():
			add("components[%s].secret: a shared secret is required", c.Domain)
		}
		seenComp[c.Domain] = true
	}
	turnHosts := map[string]bool{}
	for i, e := range r.External.Services {
		switch {
		case e.Type != "stun" && turnHosts[e.Host]:
			add("external_services.services[%d]: TURN on %s is listed twice; use one entry per host", i, e.Host)
		case e.Type != "stun" && e.Type != "turn" && e.Type != "turns":
			add("external_services.services[%d].type: must be stun, turn or turns", i)
		case !validHost(e.Host):
			add("external_services.services[%d].host: %q is not a host name or IP address", i, e.Host)
		case e.Port < 0 || e.Port > 65535:
			add("external_services.services[%d].port: out of range", i)
		case e.Transport != "" && e.Transport != "udp" && e.Transport != "tcp":
			add("external_services.services[%d].transport: must be udp, tcp or empty", i)
		case e.Type == "turns" && e.Transport == "udp":
			add("external_services.services[%d]: turns runs over TCP", i)
		case e.Type != "stun" && !e.Secret.IsSet():
			add("external_services.services[%d].secret: TURN needs the server's shared secret", i)
		}
		if e.Type != "stun" {
			turnHosts[e.Host] = true
		}
	}
	if t := time.Duration(r.External.CredentialTTL); t < 0 || t > 7*24*time.Hour {
		add("external_services.credential_ttl: between 0 (the default, 1 hour) and 7 days")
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
	if lim.OfflineMaxMessages < 0 {
		add("limits.offline_max_messages: must not be negative")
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

	if r.Federation.IdleTimeout < Duration(10*time.Second) {
		add("federation.idle_timeout: must be at least 10s")
	}
	for d, addr := range r.Federation.StaticRoutes {
		if j, err := jid.Parse(d); err != nil || !j.IsDomain() || j.String() != d {
			add("federation.static_routes: %q is not a normalised domain", d)
		}
		if _, _, err := net.SplitHostPort(strings.TrimPrefix(addr, "tls://")); err != nil {
			add("federation.static_routes.%s: %q must be host:port or tls://host:port", d, addr)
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
	for field, attr := range ld.VCardMap {
		if !slices.Contains(VCardFields, field) {
			add("ldap.vcard_map: unknown vCard field %q (supported: %s)", field, strings.Join(VCardFields, ", "))
		}
		if attr == "" {
			add("ldap.vcard_map.%s: LDAP attribute is empty", field)
		}
	}
	if ld.ArchiveOnRemoval != "keep" && ld.ArchiveOnRemoval != "purge" {
		add("ldap.archive_on_removal: must be keep or purge")
	}

	validateLabels(r.Labels, add)

	switch r.MUC.RoomCreation {
	case "", "local", "anyone", "admins":
	default:
		add("muc.room_creation: must be local, anyone or admins")
	}
	if sub := r.MUC.Subdomain; sub != "" && (strings.ContainsAny(sub, "./@ ") || len(sub) > 63) {
		add("muc.subdomain: must be a single DNS label")
	}
	if r.MUC.MaxOccupants < 0 || r.MUC.HistoryLength < 0 || r.MUC.HistoryLength > 100 {
		add("muc: max_occupants must not be negative and history_length must be 0 to 100")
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

	if sso := r.ChatClient.SSO; sso.Configured() {
		if u, err := url.Parse(sso.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			add("chat_client.sso.issuer: must be an https URL")
		}
		if sso.ClientID == "" {
			add("chat_client.sso.client_id: required with an issuer")
		}
	} else {
		if r.ChatClient.SSOOnly {
			add("chat_client.sso_only: needs single sign-on configured")
		}
		if r.ChatClient.RefusePasswords {
			add("chat_client.refuse_passwords: needs single sign-on configured")
		}
	}
	for _, d := range r.ChatClient.Relay.Allowed {
		if !ValidRelayDestination(d) {
			add("chat_client.relay.allowed: %q is not a host name, *.domain, IP address or CIDR range", d)
		}
	}
	for _, p := range r.ChatClient.Relay.Ports {
		if p < 1 || p > 65535 {
			add("chat_client.relay.ports: %d is not a port", p)
		}
	}
	if r.ChatClient.Relay.MaxPerUser < 0 {
		add("chat_client.relay.max_per_user: must not be negative")
	}

	if len(r.Web.SignInBanner) > 4000 {
		add("web.sign_in_banner: at most 4000 characters")
	}
	if r.ChatClient.IdleLock < 0 {
		add("chat_client.idle_lock: must not be negative")
	}
	if r.Limits.AccountLockoutAttempts < 0 || r.Limits.AccountLockoutDuration < 0 {
		add("limits: account_lockout_attempts and account_lockout_duration must not be negative")
	}
	for name, d := range map[string]Duration{"uploads": r.Retention.Uploads,
		"offline_messages": r.Retention.OfflineMessages, "spam_reports": r.Retention.SpamReports} {
		if d < 0 {
			add("retention.%s: must not be negative", name)
		}
	}
	for _, c := range r.Web.SecurityContacts {
		if !strings.HasPrefix(c, "mailto:") && !strings.HasPrefix(c, "https://") && !strings.HasPrefix(c, "tel:") {
			add("web.security_contacts: %s must be a mailto:, https:// or tel: URI", c)
		}
	}
	if p := r.Web.SecurityPolicy; p != "" && !strings.HasPrefix(p, "https://") {
		add("web.security_policy: must be an https URL")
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

var hexColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func validateLabels(c SecurityLabelsConfig, add func(string, ...any)) {
	ids, marks := map[string]bool{}, map[string]bool{}
	for i, l := range c.Labels {
		switch {
		case l.ID == "" || strings.ContainsAny(l.ID, " '\"<>&"):
			add("security_labels.labels[%d]: id must be non-empty with no spaces, quotes or markup", i)
		case ids[l.ID]:
			add("security_labels.labels[%d]: duplicate id %q", i, l.ID)
		}
		if l.Marking == "" || marks[l.Marking] {
			add("security_labels.labels[%d]: marking must be non-empty and unique", i)
		}
		ids[l.ID], marks[l.Marking] = true, true
		for _, col := range []string{l.FG, l.BG} {
			if col != "" && !hexColour.MatchString(col) {
				add("security_labels.labels[%d]: colour %q is not #rrggbb", i, col)
			}
		}
	}
	if c.Enabled && len(c.Labels) == 0 {
		add("security_labels.labels: at least one marking is needed when labels are enabled")
	}
	ref := func(field, id string, empty bool) {
		if (id != "" || !empty) && c.Rank(id) < 0 && len(c.Labels) > 0 {
			add("security_labels.%s: %q is not in the catalogue", field, id)
		}
	}
	ref("default", c.Default, !c.Enabled)
	ref("default_clearance", c.DefaultClearance, true)
	ref("federation_max", c.FederationMax, true)
	for g, id := range c.ClearanceGroups {
		if g == "" {
			add("security_labels.clearance_groups: group name is empty")
		}
		ref("clearance_groups."+g, id, false)
	}
	if c.DefaultClearance != "" && c.Rank(c.Default) > c.Rank(c.DefaultClearance) {
		add("security_labels: the default marking is above the default clearance, so users without a clearance group could not send unmarked messages")
	}
}

// validHost reports whether h is an IP address or a host name.
func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return h != "" && hostPattern.MatchString(h)
}

// TTL is how long TURN credentials work: one hour unless set.
func (e ExternalConfig) TTL() time.Duration {
	if e.CredentialTTL <= 0 {
		return time.Hour
	}
	return time.Duration(e.CredentialTTL)
}

// DefaultPort is the service's port, 3478 or 5349 for turns unless set.
func (e ExternalService) DefaultPort() int {
	switch {
	case e.Port > 0:
		return e.Port
	case e.Type == "turns":
		return 5349
	}
	return 3478
}
