package auth

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"xmppd/internal/config"
	"xmppd/internal/directory"
	"xmppd/internal/jid"
)

// LDAP is also the directory.Source for provisioning sync.
var _ directory.Source = (*LDAP)(nil)

const (
	syncTimeout = 5 * time.Minute
	pageSize    = 500
)

// serviceConn dials and binds as the service account.
func (l *LDAP) serviceConn(ctx context.Context, cfg config.LDAPConfig) (*ldap.Conn, error) {
	conn, err := l.dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetTimeout(time.Until(dl))
	}
	if cfg.BindDN != "" {
		pw, err := l.Secrets.Open(cfg.BindPassword, "ldap.bind_password")
		if err == nil {
			err = conn.Bind(cfg.BindDN, pw)
		}
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("service bind: %w", err)
		}
	}
	return conn, nil
}

// generalizedTime formats t for a modifyTimestamp filter (RFC 4517 §3.3.13).
func generalizedTime(t time.Time) string { return t.UTC().Format("20060102150405Z") }

func userFilter(cfg config.LDAPConfig) string {
	if cfg.UserFilter == "" {
		return "(objectClass=*)"
	}
	return cfg.UserFilter
}

// Users implements directory.Source.
func (l *LDAP) Users(ctx context.Context, cfg config.LDAPConfig, since time.Time) ([]*directory.User, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	conn, err := l.serviceConn(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	present := "(" + ldap.EscapeFilter(cfg.UsernameAttr) + "=*)"
	changed := ""
	if !since.IsZero() {
		changed = "(modifyTimestamp>=" + generalizedTime(since) + ")"
	}
	// The timestamps tell the SCRAM cache when a password may have changed.
	attrs := []string{cfg.UsernameAttr, "cn", "displayName", "pwdChangedTime", "modifyTimestamp"}
	for _, a := range cfg.VCardMap {
		attrs = append(attrs, a)
	}
	entries, err := l.search(conn, cfg.UserBaseDN, "(&"+userFilter(cfg)+present+changed+")", attrs)
	if err != nil {
		return nil, nil, err
	}
	var users []*directory.User
	seen := map[string]bool{}
	for _, e := range entries {
		local, err := jid.NormalizeLocal(e.GetAttributeValue(cfg.UsernameAttr))
		if err != nil {
			slog.Warn("ldap sync: skipping entry whose username is not a valid JID localpart", "dn", e.DN)
			continue
		}
		if seen[local] {
			// Authenticate refuses ambiguous usernames too.
			slog.Warn("ldap sync: username matches several entries", "username", local)
			continue
		}
		seen[local] = true
		u := &directory.User{Local: local, DN: e.DN, Name: e.GetAttributeValue("displayName"), Attrs: map[string][][]byte{}}
		if u.Name == "" {
			u.Name = e.GetAttributeValue("cn")
		}
		for _, a := range e.Attributes {
			u.Attrs[strings.ToLower(a.Name)] = a.ByteValues
		}
		users = append(users, u)
	}
	if since.IsZero() {
		return users, nil, nil
	}
	// Entries changed since then that no longer match the filter: disabled.
	gone, err := l.search(conn, cfg.UserBaseDN, "(&(!"+userFilter(cfg)+")"+present+changed+")", []string{cfg.UsernameAttr})
	if err != nil {
		return nil, nil, err
	}
	var inactive []string
	for _, e := range gone {
		if local, err := jid.NormalizeLocal(e.GetAttributeValue(cfg.UsernameAttr)); err == nil && !seen[local] {
			inactive = append(inactive, local)
		}
	}
	return users, inactive, nil
}

// Groups implements directory.Source. Without a group base DN there are none.
func (l *LDAP) Groups(ctx context.Context, cfg config.LDAPConfig) ([]directory.RawGroup, error) {
	if cfg.GroupBaseDN == "" {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	conn, err := l.serviceConn(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	filter := cfg.GroupFilter
	if filter == "" {
		filter = "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup)(objectClass=group))"
	}
	entries, err := l.search(conn, cfg.GroupBaseDN, filter, []string{cfg.GroupNameAttr, cfg.MemberAttr})
	if err != nil {
		return nil, err
	}
	out := make([]directory.RawGroup, 0, len(entries))
	for _, e := range entries {
		out = append(out, directory.RawGroup{DN: e.DN, Name: e.GetAttributeValue(cfg.GroupNameAttr), Members: e.GetAttributeValues(cfg.MemberAttr)})
	}
	return out, nil
}

func (l *LDAP) search(conn *ldap.Conn, base, filter string, attrs []string) ([]*ldap.Entry, error) {
	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	res, err := conn.SearchWithPaging(req, pageSize)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, fmt.Errorf("base DN %q does not exist", base)
		}
		return nil, err
	}
	return res.Entries, nil
}
