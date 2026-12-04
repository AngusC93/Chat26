package auth

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"xmppd/internal/config"
)

// ldapEnv uses the dev stack directory (make dev-up), or skips.
//
//	XMPPD_TEST_LDAP_URL=ldaps://localhost:1636 XMPPD_TEST_LDAP_CA=deploy/dev/certs/ca.crt
func ldapEnv(t *testing.T, mutate func(*config.LDAPConfig)) *LDAP {
	t.Helper()
	url, ca := os.Getenv("XMPPD_TEST_LDAP_URL"), os.Getenv("XMPPD_TEST_LDAP_CA")
	if url == "" {
		t.Skip("XMPPD_TEST_LDAP_URL not set (run `make test-ldap`)")
	}
	sealer, _ := config.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	rt := config.Defaults("example.com")
	rt.LDAP.URLs = []string{url}
	rt.LDAP.CAFile = ca
	rt.LDAP.BindDN = "cn=readonly,dc=example,dc=com"
	rt.LDAP.BindPassword = config.Secret{Plain: "readonly-dev-only"}
	rt.LDAP.UserBaseDN = "ou=people,dc=example,dc=com"
	rt.LDAP.UserFilter = "(&(objectClass=inetOrgPerson)(!(employeeType=disabled)))"
	if mutate != nil {
		mutate(&rt.LDAP)
	}
	if err := rt.ResolveSecrets(nil, sealer); err != nil {
		t.Fatal(err)
	}
	h, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	return &LDAP{Config: h, Secrets: sealer}
}

func TestLDAPAuthenticate(t *testing.T) {
	l := ldapEnv(t, nil)
	ctx := context.Background()
	if err := l.Test(ctx); err != nil {
		t.Fatalf("Test: %v", err)
	}
	cases := []struct {
		user, pw, want string
		err            error
	}{
		{"alice", "alice-dev-pw", "alice", nil},
		{"ALICE", "alice-dev-pw", "alice", nil}, // normalised before lookup
		{"bob", "bob-dev-pw", "bob", nil},
		{"alice", "wrong", "", ErrBadCredentials},
		{"alice", "", "", ErrBadCredentials}, // would be an unauthenticated bind
		{"nobody", "x", "", ErrBadCredentials},
		{"dave", "dave-dev-pw", "", ErrBadCredentials}, // excluded by user_filter
		{"*", "alice-dev-pw", "", ErrBadCredentials},   // filter wildcard is escaped
		{"alice)(uid=*", "alice-dev-pw", "", ErrBadCredentials},
	}
	for _, c := range cases {
		got, err := l.Authenticate(ctx, c.user, c.pw)
		if got != c.want || !errors.Is(err, c.err) && !(c.err == nil && err == nil) {
			t.Errorf("Authenticate(%q, %q) = %q, %v; want %q, %v", c.user, c.pw, got, err, c.want, c.err)
		}
	}
}

func TestLDAPStartTLS(t *testing.T) {
	l := ldapEnv(t, func(c *config.LDAPConfig) {
		c.URLs = []string{"ldap://localhost:1389"}
		c.StartTLS = true
	})
	if got, err := l.Authenticate(context.Background(), "carol", "carol-dev-pw"); err != nil || got != "carol" {
		t.Fatalf("StartTLS login: %q %v", got, err)
	}
}

func TestLDAPUnreachableIsTemporary(t *testing.T) {
	l := ldapEnv(t, func(c *config.LDAPConfig) { c.URLs = []string{"ldaps://localhost:1"} })
	if _, err := l.Authenticate(context.Background(), "alice", "alice-dev-pw"); !errors.Is(err, ErrTemporary) {
		t.Fatalf("err = %v, want ErrTemporary", err)
	}
}

func TestLDAPWrongServiceCredentialsIsTemporary(t *testing.T) {
	l := ldapEnv(t, func(c *config.LDAPConfig) { c.BindPassword = config.Secret{Plain: "wrong"} })
	if _, err := l.Authenticate(context.Background(), "alice", "alice-dev-pw"); !errors.Is(err, ErrTemporary) {
		t.Fatalf("err = %v, want ErrTemporary (misconfiguration must not look like a bad password)", err)
	}
}

func TestLDAPSyncSource(t *testing.T) {
	l := ldapEnv(t, func(c *config.LDAPConfig) {
		c.GroupBaseDN = "ou=groups,dc=example,dc=com"
		c.GroupFilter = "(objectClass=groupOfNames)"
		c.VCardMap = map[string]string{"EMAIL": "mail"}
	})
	ctx := context.Background()
	cfg := l.Config.Load().LDAP
	users, _, err := l.Users(ctx, cfg, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, u := range users {
		names[u.Local] = u.Name
	}
	if len(users) != 3 || names["alice"] != "Alice Liddell" || names["dave"] != "" {
		t.Fatalf("users: %v", names)
	}
	groups, err := l.Groups(ctx, cfg)
	if err != nil || len(groups) != 4 {
		t.Fatalf("groups: %+v %v", groups, err)
	}
	// Nothing changed in the future; dave (disabled) shows as inactive if changed since the seed.
	if u, _, err := l.Users(ctx, cfg, time.Now().Add(time.Hour)); err != nil || len(u) != 0 {
		t.Fatalf("incremental: %v %v", u, err)
	}
	_, inactive, err := l.Users(ctx, cfg, time.Unix(0, 0))
	if err != nil || len(inactive) != 1 || inactive[0] != "dave" {
		t.Fatalf("inactive: %v %v", inactive, err)
	}
}
