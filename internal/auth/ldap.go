package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"xmppd/internal/config"
	"xmppd/internal/jid"
)

// LDAP authenticates against a directory. It reads its settings from the
// current config snapshot on every attempt, so admin changes apply at once.
//
// Flow: bind as the service account, find exactly one entry whose
// username attribute equals the normalised username, then bind as that
// entry's DN with the supplied password. Each attempt uses its own
// connection, so the bind identity never leaks between attempts. This costs
// a TLS handshake per password login; FAST tokens (phase 6) remove the
// directory round trip for reconnects.
type LDAP struct {
	Config  *config.Holder
	Secrets *config.Sealer
	Timeout time.Duration // per attempt; default 10s

	mu     sync.Mutex
	caFile string
	caMod  time.Time
	caPool *x509.CertPool
}

func (l *LDAP) Authenticate(ctx context.Context, username, password string) (string, error) {
	// An empty password would be an "unauthenticated bind", which many
	// directories accept as success (RFC 4513 §5.1.2). Reject it outright.
	if password == "" {
		return "", ErrBadCredentials
	}
	local, err := jid.NormalizeLocal(username)
	if err != nil {
		return "", ErrBadCredentials
	}
	cfg := l.Config.Load().LDAP
	if len(cfg.URLs) == 0 {
		return "", fmt.Errorf("%w: LDAP is not configured", ErrTemporary)
	}
	timeout := l.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := l.dial(ctx, cfg)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrTemporary, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetTimeout(time.Until(dl))
	}

	if cfg.BindDN != "" {
		pw, err := l.Secrets.Open(cfg.BindPassword, "ldap.bind_password")
		if err != nil {
			return "", fmt.Errorf("%w: service bind password: %v", ErrTemporary, err)
		}
		if err := conn.Bind(cfg.BindDN, pw); err != nil {
			return "", fmt.Errorf("%w: service bind: %v", ErrTemporary, err)
		}
	}

	filter := cfg.UserFilter
	if filter == "" {
		filter = "(objectClass=*)"
	}
	filter = fmt.Sprintf("(&%s(%s=%s))", filter, ldap.EscapeFilter(cfg.UsernameAttr), ldap.EscapeFilter(local))
	res, err := conn.Search(ldap.NewSearchRequest(cfg.UserBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(timeout/time.Second), false, filter, []string{cfg.UsernameAttr}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return "", fmt.Errorf("%w: search: %v", ErrTemporary, err)
	}
	if res == nil || len(res.Entries) != 1 {
		if res != nil && len(res.Entries) > 1 {
			slog.Warn("ldap: username matches several entries; refusing login", "username", local)
		}
		return "", ErrBadCredentials
	}
	entry := res.Entries[0]
	// The directory may match case-insensitively or with its own rules;
	// insist that the stored value normalises to the same localpart.
	if got, err := jid.NormalizeLocal(entry.GetAttributeValue(cfg.UsernameAttr)); err != nil || got != local {
		return "", ErrBadCredentials
	}

	if err := conn.Bind(entry.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return "", ErrBadCredentials
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
			return "", ErrDisabled // e.g. a locked account
		}
		return "", fmt.Errorf("%w: user bind: %v", ErrTemporary, err)
	}
	return local, nil
}

// Test checks connectivity and the service bind with the active configuration.
func (l *LDAP) Test(ctx context.Context) error { return l.TestConfig(ctx, l.Config.Load().LDAP) }

// TestConfig checks connectivity and the service bind with cfg, which need
// not be active yet: the admin UI tests settings before saving them. The bind
// password must already be sealed.
func (l *LDAP) TestConfig(ctx context.Context, cfg config.LDAPConfig) error {
	if len(cfg.URLs) == 0 {
		return errors.New("no LDAP server URLs are configured")
	}
	conn, err := l.dial(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if cfg.BindDN == "" {
		return nil
	}
	pw, err := l.Secrets.Open(cfg.BindPassword, "ldap.bind_password")
	if err != nil {
		return err
	}
	return conn.Bind(cfg.BindDN, pw)
}

func (l *LDAP) dial(ctx context.Context, cfg config.LDAPConfig) (*ldap.Conn, error) {
	pool, err := l.rootCAs(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, raw := range cfg.URLs {
		u, err := url.Parse(raw)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: u.Hostname()}
		d := &net.Dialer{Timeout: 5 * time.Second}
		if dl, ok := ctx.Deadline(); ok {
			d.Deadline = dl
		}
		conn, err := ldap.DialURL(raw, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(tlsCfg))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", raw, err))
			continue
		}
		if u.Scheme == "ldap" {
			if !cfg.StartTLS { // config validation forbids this; double-check
				conn.Close()
				return nil, errors.New("refusing plaintext LDAP")
			}
			if err := conn.StartTLS(tlsCfg); err != nil {
				conn.Close()
				errs = append(errs, fmt.Errorf("%s: starttls: %w", raw, err))
				continue
			}
		}
		return conn, nil
	}
	return nil, errors.Join(errs...)
}

// rootCAs returns the configured CA pool (nil = system roots), re-reading the
// file when it changes.
func (l *LDAP) rootCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if path == l.caFile && fi.ModTime().Equal(l.caMod) {
		return l.caPool, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ldap ca_file %s: no certificates found", path)
	}
	l.caFile, l.caMod, l.caPool = path, fi.ModTime(), p
	return p, nil
}
