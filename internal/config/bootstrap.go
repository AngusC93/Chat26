// Package config holds the two configuration layers:
//
//   - Bootstrap: a small TOML file containing only what is needed to start
//     and to let admins log in (database, admin listener, OIDC, secrets key).
//     It lives outside the database so a bad runtime config can never lock
//     admins out.
//   - Runtime: everything else. It is stored as versioned JSON documents in
//     Postgres, validated, and published as an immutable Snapshot behind an
//     atomic pointer, so hot paths read it without locks.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

// Bootstrap is the on-disk startup configuration (chat26.toml).
type Bootstrap struct {
	Database   DatabaseBootstrap   `toml:"database"`
	Admin      AdminBootstrap      `toml:"admin"`
	Secrets    SecretsBootstrap    `toml:"secrets"`
	BreakGlass BreakGlassBootstrap `toml:"break_glass"`
	Log        LogBootstrap        `toml:"log"`
	TLS        TLSBootstrap        `toml:"tls"`
	Security   SecurityBootstrap   `toml:"security"`
	Licence    LicenceBootstrap    `toml:"licence"`
}

// LicenceBootstrap names the licence file (docs/licensing.md). It is read
// from this file, not the runtime configuration, so the console cannot
// change it. Without one the server runs in evaluation.
type LicenceBootstrap struct {
	File string `toml:"file"`
}

// SecurityBootstrap holds restrictions an admin in the console cannot lift,
// because they are read from the file, not the runtime configuration.
type SecurityBootstrap struct {
	// RefuseComponents keeps the external component listener (XEP-0114)
	// closed whatever listeners.component says. Its handshake is SHA-1 and
	// its streams are not encrypted (ISM-1767, 1781): set it at SECRET.
	RefuseComponents bool `toml:"refuse_components"`
}

// TLSBootstrap holds TLS settings every connection needs from the start,
// the database's included, before the runtime configuration is read.
type TLSBootstrap struct {
	// RequireP384 limits key exchange to P-384 and its ML-KEM-1024 hybrid
	// (ISM-1763: P-384 preferred at SECRET). Clients and peers that offer
	// neither cannot connect.
	RequireP384 bool `toml:"require_p384"`
}

type DatabaseBootstrap struct {
	// DSN is a libpq-style URL. Prefer DSNFile so credentials stay out of the
	// config file; exactly one of the two must be set.
	DSN      string `toml:"dsn"`
	DSNFile  string `toml:"dsn_file"`
	MaxConns int32  `toml:"max_conns"`
}

type AdminBootstrap struct {
	Listen      string           `toml:"listen"` // default 127.0.0.1:8443
	TLSCertFile string           `toml:"tls_cert_file"`
	TLSKeyFile  string           `toml:"tls_key_file"`
	OIDC        OIDCBootstrap    `toml:"oidc"`
	Roles       RoleMapBootstrap `toml:"roles"`
	// MetricsTokenFile holds a bearer token a Prometheus scraper sends to
	// GET /metrics. Without it, /metrics needs a signed-in viewer.
	MetricsTokenFile string `toml:"metrics_token_file"`
}

type OIDCBootstrap struct {
	Issuer           string   `toml:"issuer"`
	ClientID         string   `toml:"client_id"`
	ClientSecretFile string   `toml:"client_secret_file"`
	RedirectURL      string   `toml:"redirect_url"`
	Scopes           []string `toml:"scopes"`
	// RoleClaim names the ID-token claim holding group or role names, e.g.
	// "groups", or a dotted path such as "realm_access.roles" (Keycloak).
	RoleClaim string `toml:"role_claim"`
	// CAFile adds CAs to trust for the issuer, e.g. an internal IdP.
	CAFile string `toml:"ca_file"`
	// Audience accepted on bearer tokens for automation (client-credentials).
	APIAudience string `toml:"api_audience"`
	// RequiredACR and RequiredAMR are what an admin's sign-in must show the
	// provider required (ISM-1173): one of the acr values, all amr values.
	// RequiredACR is also sent as acr_values. An API token without them
	// is limited to the viewer role.
	RequiredACR []string `toml:"required_acr"`
	RequiredAMR []string `toml:"required_amr"`
}

// RoleMapBootstrap maps values of the role claim to admin roles.
type RoleMapBootstrap struct {
	Admin    []string `toml:"admin"`
	Operator []string `toml:"operator"`
	Viewer   []string `toml:"viewer"`
}

type SecretsBootstrap struct {
	// KeyFile holds 32 random bytes (raw or base64) used to encrypt secrets
	// stored in the runtime config.
	KeyFile string `toml:"key_file"`
	// PreviousKeyFile is the key being rotated out (ISM-0507): values sealed
	// under it still open and FAST tokens made with it still work, while
	// everything new uses KeyFile. `chat26 secrets rotate` re-seals stored
	// values; remove this once it has run and tokens have expired.
	PreviousKeyFile string `toml:"previous_key_file"`
}

// BreakGlassBootstrap controls emergency access that bypasses the identity
// provider: the `chat26 admin` commands (one-time console sign-in links,
// listing and rolling back config versions from the shell) and the
// /auth/break-glass sign-in page. Off by default.
type BreakGlassBootstrap struct {
	Enabled bool `toml:"enabled"`
}

type LogBootstrap struct {
	Level  string `toml:"level"`  // debug, info, warn, error
	Format string `toml:"format"` // json, text
	// Host names this server in every log line and audit entry (ISM-0585).
	// Empty: the machine's host name. Set it where host names are not
	// stable, e.g. containers.
	Host string `toml:"host"`
}

// LoadBootstrap reads, defaults and validates the bootstrap file.
func LoadBootstrap(path string) (*Bootstrap, error) {
	var b Bootstrap
	md, err := toml.DecodeFile(path, &b)
	if err != nil {
		return nil, fmt.Errorf("bootstrap %s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("bootstrap %s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	b.applyDefaults()
	if err := b.Validate(); err != nil {
		return nil, fmt.Errorf("bootstrap %s: %w", path, err)
	}
	return &b, nil
}

func (b *Bootstrap) applyDefaults() {
	if b.Admin.Listen == "" {
		b.Admin.Listen = "127.0.0.1:8443"
	}
	if b.Database.MaxConns == 0 {
		b.Database.MaxConns = 16
	}
	if len(b.Admin.OIDC.Scopes) == 0 {
		b.Admin.OIDC.Scopes = []string{"openid", "profile", "email"}
	}
	if b.Admin.OIDC.RoleClaim == "" {
		b.Admin.OIDC.RoleClaim = "groups"
	}
	if b.Log.Level == "" {
		b.Log.Level = "info"
	}
	if b.Log.Format == "" {
		b.Log.Format = "json"
	}
}

// Validate checks the bootstrap file for consistency.
func (b *Bootstrap) Validate() error {
	var errs []error
	if (b.Database.DSN == "") == (b.Database.DSNFile == "") {
		errs = append(errs, errors.New("database: exactly one of dsn or dsn_file must be set"))
	}
	if _, _, err := net.SplitHostPort(b.Admin.Listen); err != nil {
		errs = append(errs, fmt.Errorf("admin.listen: %w", err))
	}
	if (b.Admin.TLSCertFile == "") != (b.Admin.TLSKeyFile == "") {
		errs = append(errs, errors.New("admin: tls_cert_file and tls_key_file must be set together"))
	}
	o := b.Admin.OIDC
	if o.Issuer != "" {
		if u, err := url.Parse(o.Issuer); err != nil || u.Scheme != "https" && !isLoopbackURL(u) {
			errs = append(errs, errors.New("admin.oidc.issuer: must be an https URL"))
		}
		if o.ClientID == "" || o.RedirectURL == "" {
			errs = append(errs, errors.New("admin.oidc: client_id and redirect_url are required with issuer"))
		}
		if len(b.Admin.Roles.Admin) == 0 {
			errs = append(errs, errors.New("admin.roles.admin: at least one claim value must grant the admin role"))
		}
	}
	if b.Secrets.KeyFile == "" {
		errs = append(errs, errors.New("secrets.key_file is required"))
	}
	switch b.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level: unknown level %q", b.Log.Level))
	}
	switch b.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format: unknown format %q", b.Log.Format))
	}
	return errors.Join(errs...)
}

// DatabaseDSN returns the DSN, reading DSNFile if set.
func (b *Bootstrap) DatabaseDSN() (string, error) {
	if b.Database.DSN != "" {
		return b.Database.DSN, nil
	}
	return ReadSecretFile(b.Database.DSNFile)
}

// ReadSecretFile reads a secret, refusing files readable by group or others.
func ReadSecretFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: permissions %v are too open (want 0600 or stricter)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// isLoopbackURL allows plain-http issuers on loopback, for the dev stack only.
func isLoopbackURL(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
