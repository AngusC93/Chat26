package directory

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"xmppd/internal/config"
)

type fakeSource struct {
	users    map[string]*User
	changed  []string // localparts changed since the last call
	disabled []string
	groups   []RawGroup
	sinces   []time.Time
}

func (f *fakeSource) Users(_ context.Context, _ config.LDAPConfig, since time.Time) ([]*User, []string, error) {
	f.sinces = append(f.sinces, since)
	var out []*User
	if since.IsZero() {
		for _, u := range f.users {
			out = append(out, u)
		}
		return out, nil, nil
	}
	for _, l := range f.changed {
		if u := f.users[l]; u != nil {
			out = append(out, u)
		}
	}
	return out, f.disabled, nil
}

func (f *fakeSource) Groups(context.Context, config.LDAPConfig) ([]RawGroup, error) {
	return f.groups, nil
}

func user(l, name string) *User {
	return &User{Local: l, DN: "uid=" + l + ",ou=People,dc=example,dc=com", Name: name}
}

func dn(l string) string { return "UID=" + l + ", ou=people,dc=example,dc=com" } // other spelling of the same DN

func newSyncer(t *testing.T, src Source, mutate func(*config.LDAPConfig)) (*Syncer, *[]Changes) {
	rt := config.Defaults("example.com")
	rt.LDAP.URLs = []string{"ldaps://dir.example.com"}
	rt.LDAP.UserBaseDN = "ou=people,dc=example,dc=com"
	if mutate != nil {
		mutate(&rt.LDAP)
	}
	h, err := config.NewHolder(1, rt)
	if err != nil {
		t.Fatal(err)
	}
	var got []Changes
	s := &Syncer{Dir: &Directory{}, Source: src, Config: h, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnChange: func(c Changes) { got = append(got, c) }}
	return s, &got
}

func TestSharedGroups(t *testing.T) {
	src := &fakeSource{
		users: map[string]*User{"alice": user("alice", "Alice"), "bob": user("bob", "Bob"), "carol": user("carol", "Carol")},
		groups: []RawGroup{
			{DN: "cn=staff", Name: "Staff", Members: []string{dn("alice"), dn("bob"), "uid=ghost,ou=people,dc=example,dc=com"}},
			{DN: "cn=eng", Name: "Engineering", Members: []string{dn("bob"), "carol"}}, // memberUid style
			{DN: "cn=solo", Name: "Solo", Members: []string{dn("alice")}},
		},
	}
	s, changes := newSyncer(t, src, nil)
	if err := s.Sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d := s.Dir
	items := d.SharedItems("bob@example.com")
	if len(items) != 2 || items[0].JID != "alice@example.com" || items[0].Name != "Alice" || items[0].Subscription != "both" ||
		!slices.Equal(items[0].Groups, []string{"Staff"}) || items[1].JID != "carol@example.com" {
		t.Fatalf("bob's shared items: %+v", items)
	}
	if it, ok := d.SharedItem("alice@example.com", "carol@example.com"); ok {
		t.Fatalf("alice and carol share no group: %+v", it)
	}
	if _, ok := d.SharedItem("alice@other.example", "bob@other.example"); ok {
		t.Fatal("shared rosters are for the primary domain only")
	}
	if len(*changes) != 1 || (*changes)[0].Old != nil || len((*changes)[0].Shared) != 3 {
		t.Fatalf("first sync changes: %+v", *changes)
	}

	// Incremental: carol renamed, dave added to staff, bob disabled.
	time.Sleep(time.Millisecond)
	src.users["carol"] = user("carol", "Carol D")
	src.users["dave"] = user("dave", "Dave")
	src.changed = []string{"carol", "dave"}
	src.disabled = []string{"bob"}
	delete(src.users, "bob")
	src.groups[0].Members = append(src.groups[0].Members, dn("dave"))
	if err := s.Sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if since := src.sinces[1]; since.IsZero() {
		t.Fatal("second sync should be incremental")
	}
	c := (*changes)[1]
	if !slices.Equal(c.Removed, []string{"bob"}) {
		t.Fatalf("removed: %v", c.Removed)
	}
	// alice: lost bob, gained dave. carol: lost bob (her only shared contact).
	if !slices.Equal(c.Shared["alice"], []string{"bob", "dave"}) || !slices.Equal(c.Shared["carol"], []string{"bob"}) ||
		!slices.Equal(c.Shared["dave"], []string{"alice"}) {
		t.Fatalf("shared diff: %v", c.Shared)
	}
	if st := s.Status(); st.Users != 3 || st.Groups != 3 || st.SharedGroups != 1 || st.Removed != 1 {
		t.Fatalf("status: %+v", st)
	}
}

func TestSizeGuardAndRename(t *testing.T) {
	src := &fakeSource{
		users:  map[string]*User{"a": user("a", "A"), "b": user("b", "B"), "c": user("c", "C")},
		groups: []RawGroup{{DN: "cn=all", Name: "All", Members: []string{dn("a"), dn("b"), dn("c")}}},
	}
	s, changes := newSyncer(t, src, func(c *config.LDAPConfig) { c.SharedGroupMaxSize = 2 })
	if err := s.Sync(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if items := s.Dir.SharedItems("a@example.com"); len(items) != 0 {
		t.Fatalf("oversized group shared: %+v", items)
	}
	if st := s.Status(); !slices.Equal(st.Oversized, []string{"All"}) {
		t.Fatalf("oversized: %+v", st)
	}
	// Shrinking under the limit shares it; renaming the group updates everyone.
	src.groups = []RawGroup{{DN: "cn=all", Name: "Everyone", Members: []string{dn("a"), dn("b")}}}
	s.Sync(context.Background(), true)
	if c := (*changes)[1]; !slices.Equal(c.Shared["a"], []string{"b"}) || !slices.Equal(c.Shared["b"], []string{"a"}) {
		t.Fatalf("diff: %v", c.Shared)
	}
	src.users["b"] = user("b", "Bea")
	s.Sync(context.Background(), true)
	if c := (*changes)[2]; len(c.Shared) != 1 || !slices.Equal(c.Shared["a"], []string{"b"}) {
		t.Fatalf("rename diff: %v", c.Shared)
	}
}

func TestEmptyDirectoryRefused(t *testing.T) {
	src := &fakeSource{users: map[string]*User{"a": user("a", "A")}}
	s, _ := newSyncer(t, src, nil)
	s.Sync(context.Background(), true)
	src.users = map[string]*User{}
	err := s.Sync(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "no users") || s.Dir.Load().Users["a"] == nil {
		t.Fatalf("empty result accepted: %v", err)
	}
	if st := s.Status(); st.LastError == "" {
		t.Fatal("error not recorded")
	}
}

func TestNotConfigured(t *testing.T) {
	s, _ := newSyncer(t, &fakeSource{}, func(c *config.LDAPConfig) { c.URLs = nil })
	if err := s.Sync(context.Background(), true); err != ErrNotConfigured {
		t.Fatal(err)
	}
}

func TestCanonDN(t *testing.T) {
	if CanonDN("UID=Bob, OU=People,dc=Example,DC=com") != CanonDN("uid=bob,ou=people,dc=example,dc=com") {
		t.Fatal("DNs should match")
	}
}

// A changed pwdChangedTime is reported as a password change; other edits,
// and directories without the attribute, are not.
func TestPasswordChanged(t *testing.T) {
	withPwd := func(l, stamp string) *User {
		u := user(l, l)
		u.Attrs = map[string][][]byte{"pwdchangedtime": {[]byte(stamp)}}
		return u
	}
	src := &fakeSource{users: map[string]*User{
		"alice": withPwd("alice", "20261201000000Z"),
		"bob":   withPwd("bob", "20261201000000Z"),
		"carol": user("carol", "Carol"),
		"dave":  user("dave", "Dave"),
	}}
	s, got := newSyncer(t, src, nil)
	if err := s.Sync(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	src.users["alice"] = withPwd("alice", "20261206000000Z") // reset
	bob := withPwd("bob", "20261201000000Z")
	bob.Name = "Robert" // another edit, same password
	src.users["bob"] = bob
	src.users["carol"] = withPwd("carol", "20261206000000Z") // first change
	dave := user("dave", "David")                            // no attribute at all
	src.users["dave"] = dave
	src.changed = []string{"alice", "bob", "carol", "dave"}
	if err := s.Sync(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	ch := (*got)[len(*got)-1].PasswordChanged
	slices.Sort(ch)
	if !slices.Equal(ch, []string{"alice", "carol"}) {
		t.Fatalf("password changed = %v", ch)
	}
}
