// Package directory keeps an in-memory copy of the accounts and groups in
// LDAP, refreshed by a Syncer. It supplies shared roster groups: members of
// a directory group see each other with a mutual subscription.
package directory

import (
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/go-ldap/ldap/v3"

	"xmppd/internal/jid"
	"xmppd/internal/roster"
)

// User is an account in the directory.
type User struct {
	Local string // normalised JID localpart
	DN    string
	Name  string              // display name
	Attrs map[string][][]byte // attributes kept for vCard mapping, by lower-case name
}

// RawGroup is a group as the source returns it: members are DNs, or bare
// usernames for memberUid-style groups.
type RawGroup struct {
	DN, Name string
	Members  []string
}

// Group is a resolved group.
type Group struct {
	DN, Name string
	Members  []string // localparts of known users, sorted
	// Shared is false when the group exceeds the size guard: it is kept for
	// the admin page but does not populate rosters.
	Shared bool
}

// Snapshot is one immutable view of the directory.
type Snapshot struct {
	Domain   string           // shared roster items are user@Domain
	Users    map[string]*User // by localpart
	Groups   []*Group         // sorted by name
	memberOf map[string][]*Group
	// groupsOf holds every group a user is in, shared or not.
	groupsOf map[string][]string
}

// Build resolves raw groups against users. Groups with more than maxShared
// members are not shared.
func Build(domain string, users map[string]*User, groups []RawGroup, maxShared int) *Snapshot {
	s := &Snapshot{Domain: domain, Users: users, memberOf: map[string][]*Group{}, groupsOf: map[string][]string{}}
	byDN := make(map[string]string, len(users))
	for _, u := range users {
		byDN[CanonDN(u.DN)] = u.Local
	}
	for _, rg := range groups {
		g := &Group{DN: rg.DN, Name: rg.Name}
		if g.Name == "" {
			g.Name = rg.DN
		}
		seen := map[string]bool{}
		for _, m := range rg.Members {
			local, ok := byDN[CanonDN(m)]
			if !ok {
				if l, err := jid.NormalizeLocal(m); err == nil && users[l] != nil && !strings.Contains(m, "=") {
					local, ok = l, true
				}
			}
			if ok && !seen[local] {
				seen[local] = true
				g.Members = append(g.Members, local)
			}
		}
		sort.Strings(g.Members)
		g.Shared = len(g.Members) > 1 && len(g.Members) <= maxShared
		s.Groups = append(s.Groups, g)
		for _, m := range g.Members {
			s.groupsOf[m] = append(s.groupsOf[m], g.Name)
		}
		if g.Shared {
			for _, m := range g.Members {
				s.memberOf[m] = append(s.memberOf[m], g)
			}
		}
	}
	sort.Slice(s.Groups, func(i, j int) bool { return s.Groups[i].Name < s.Groups[j].Name })
	return s
}

// CanonDN normalises a DN for comparison: attribute types and values are
// compared case-insensitively and spacing around separators is ignored.
func CanonDN(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(dn))
	}
	var b strings.Builder
	for i, rdn := range p.RDNs {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, a := range rdn.Attributes {
			if j > 0 {
				b.WriteByte('+')
			}
			b.WriteString(strings.ToLower(a.Type))
			b.WriteByte('=')
			b.WriteString(strings.ToLower(a.Value))
		}
	}
	return b.String()
}

// shared returns the owner's shared contacts, by localpart.
func (s *Snapshot) shared(owner string) map[string]roster.Item {
	gs := s.memberOf[owner]
	if len(gs) == 0 {
		return nil
	}
	out := map[string]roster.Item{}
	for _, g := range gs {
		for _, m := range g.Members {
			if m == owner {
				continue
			}
			it, ok := out[m]
			if !ok {
				it = roster.Item{JID: m + "@" + s.Domain, Name: s.Users[m].Name, Subscription: "both", Shared: true}
			}
			it.Groups = append(it.Groups, g.Name)
			out[m] = it
		}
	}
	return out
}

// Directory holds the current snapshot. It implements roster.SharedSource.
type Directory struct{ snap atomic.Pointer[Snapshot] }

// Store replaces the snapshot. The Syncer uses it; tests may too.
func (d *Directory) Store(s *Snapshot) { d.snap.Store(s) }

// Load returns the current snapshot, or nil before the first sync.
func (d *Directory) Load() *Snapshot { return d.snap.Load() }

func (d *Directory) local(bare string) (*Snapshot, string) {
	s := d.snap.Load()
	if s == nil {
		return nil, ""
	}
	local, domain, ok := strings.Cut(bare, "@")
	if !ok || domain != s.Domain || s.Users[local] == nil {
		return nil, ""
	}
	return s, local
}

func (d *Directory) SharedItems(owner string) []roster.Item {
	s, local := d.local(owner)
	if s == nil {
		return nil
	}
	m := s.shared(local)
	out := make([]roster.Item, 0, len(m))
	for _, it := range m {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].JID < out[j].JID })
	return out
}

func (d *Directory) SharedItem(owner, contact string) (roster.Item, bool) {
	s, local := d.local(owner)
	if s == nil {
		return roster.Item{}, false
	}
	c, domain, ok := strings.Cut(contact, "@")
	if !ok || domain != s.Domain || c == local {
		return roster.Item{}, false
	}
	var it roster.Item
	found := false
	for _, g := range s.memberOf[local] {
		if _, in := slices.BinarySearch(g.Members, c); in {
			if !found {
				it = roster.Item{JID: contact, Name: s.Users[c].Name, Subscription: "both", Shared: true}
				found = true
			}
			it.Groups = append(it.Groups, g.Name)
		}
	}
	return it, found
}

// SharedDiff returns, for each user whose shared contacts differ between
// old and cur, the localparts of the contacts that were added, removed or
// changed. old may be nil.
func SharedDiff(old, cur *Snapshot) map[string][]string {
	if old == nil {
		old = &Snapshot{Users: map[string]*User{}, memberOf: map[string][]*Group{}}
	}
	affected := map[string]bool{}
	mark := func(g *Group) {
		if g != nil && g.Shared {
			for _, m := range g.Members {
				affected[m] = true
			}
		}
	}
	og := map[string]*Group{}
	for _, g := range old.Groups {
		og[g.DN] = g
	}
	cg := map[string]*Group{}
	for _, g := range cur.Groups {
		cg[g.DN] = g
		if o := og[g.DN]; o == nil || o.Name != g.Name || o.Shared != g.Shared || !slices.Equal(o.Members, g.Members) {
			mark(o)
			mark(g)
		}
	}
	for dn, g := range og {
		if cg[dn] == nil {
			mark(g)
		}
	}
	// A renamed or removed user changes the item every co-member sees.
	for local, u := range old.Users {
		if c := cur.Users[local]; c == nil || c.Name != u.Name {
			for _, g := range old.memberOf[local] {
				mark(g)
			}
			for _, g := range cur.memberOf[local] {
				mark(g)
			}
		}
	}
	out := map[string][]string{}
	for owner := range affected {
		o, c := old.shared(owner), cur.shared(owner)
		var diff []string
		for m, it := range c {
			if p, ok := o[m]; !ok || p.Name != it.Name || !slices.Equal(p.Groups, it.Groups) {
				diff = append(diff, m)
			}
		}
		for m := range o {
			if _, ok := c[m]; !ok {
				diff = append(diff, m)
			}
		}
		if len(diff) > 0 {
			sort.Strings(diff)
			out[owner] = diff
		}
	}
	return out
}

// GroupsOf returns the names of every group local belongs to, shared or
// not (clearances use it).
func (s *Snapshot) GroupsOf(local string) []string {
	if s == nil {
		return nil
	}
	return s.groupsOf[local]
}
