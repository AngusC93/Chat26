package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Change is one difference between two configurations.
type Change struct {
	Path    string `json:"path"` // JSON path, e.g. "limits.c2s_stanza_rate"
	Old     any    `json:"old"`  // nil when absent
	New     any    `json:"new"`
	Restart bool   `json:"restart"` // applies only after a restart
}

// Secret values never appear in a diff, only whether they are set or changed.
const (
	SecretSet     = "(set)"
	SecretUnset   = "(not set)"
	SecretChanged = "(changed)"
)

// Diff lists the differences from a to b, sorted by path. Lists are compared
// as whole values; an empty list and a missing one are equal.
func Diff(a, b *Runtime) []Change {
	fa, fb := flatten(a), flatten(b)
	var out []Change
	for p, va := range fa {
		vb, ok := fb[p]
		if !ok || !reflect.DeepEqual(va, vb) {
			out = append(out, Change{Path: p, Old: va, New: vb})
		}
	}
	for p, vb := range fb {
		if _, ok := fa[p]; !ok {
			out = append(out, Change{Path: p, New: vb})
		}
	}
	for i := range out {
		c := &out[i]
		if slices.Contains(SecretPaths(), c.Path) {
			c.Old, c.New = secretLabel(c.Old), secretLabel(c.New)
			if c.Old == SecretSet && c.New == SecretSet {
				c.New = SecretChanged
			}
		}
		c.Restart = isRestartPath(c.Path)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func secretLabel(v any) any {
	if m, ok := v.(map[string]any); ok && m["enc"] != nil && m["enc"] != "" {
		return SecretSet
	}
	return SecretUnset
}

// flatten maps each leaf path to its JSON value. Secrets are leaves.
func flatten(r *Runtime) map[string]any {
	b, err := json.Marshal(r)
	if err != nil {
		panic(err) // Runtime always marshals
	}
	var doc map[string]any
	_ = json.Unmarshal(b, &doc)
	out := map[string]any{}
	secrets := SecretPaths()
	var walk func(string, any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case nil:
		case []any:
			if len(x) > 0 {
				out[path] = hideSecrets(x)
			}
		case map[string]any:
			if slices.Contains(secrets, path) {
				out[path] = x
				return
			}
			for k, e := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, e)
			}
		default:
			out[path] = x
		}
	}
	walk("", doc)
	return out
}

var restartPaths = sync.OnceValue(func() []string {
	var out []string
	var walk func(reflect.Type, string)
	walk = func(t reflect.Type, path string) {
		if t.Kind() != reflect.Struct || t == secretType || t == durationType {
			return
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			p := name
			if path != "" {
				p = path + "." + name
			}
			if f.Tag.Get("reload") == "restart" {
				out = append(out, p)
				continue
			}
			walk(f.Type, p)
		}
	}
	walk(reflect.TypeFor[Runtime](), "")
	return out
})

func isRestartPath(p string) bool {
	for _, r := range restartPaths() {
		if p == r || strings.HasPrefix(p, r+".") {
			return true
		}
	}
	return false
}

// hideSecrets replaces sealed secrets inside list values (which diffs show
// whole) with the set/unset labels, so ciphertext never appears in a diff.
func hideSecrets(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = hideSecrets(e)
		}
		return out
	case map[string]any:
		if _, ok := x["enc"]; ok {
			return secretLabel(x)
		}
		out := make(map[string]any, len(x))
		for k, e := range x {
			if m, ok := e.(map[string]any); ok && len(m) == 0 && k == "secret" {
				out[k] = SecretUnset
				continue
			}
			out[k] = hideSecrets(e)
		}
		return out
	}
	return v
}
