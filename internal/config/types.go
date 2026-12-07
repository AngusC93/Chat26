package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// Duration is a time.Duration that encodes as a Go duration string ("10ms").
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"10s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Secret is an encrypted value inside the runtime config. Only ciphertext is
// stored, and the admin API never returns it. On the API a secret is one of:
//
//	{"set": true}      output: a value is stored. On input: keep the stored value.
//	{} or omitted      no value (output); keep the stored value (input).
//	{"plain": "..."}   input only: replace the value.
//	{"clear": true}    input only: remove the value.
//
// ResolveSecrets turns input forms into stored ciphertext; Validate rejects a
// document that still holds any of the input-only forms.
type Secret struct {
	Enc   string `json:"enc,omitempty"` // base64(nonce || AES-256-GCM ciphertext)
	Plain string `json:"plain,omitempty"`
	Set   bool   `json:"set,omitempty"`
	Clear bool   `json:"clear,omitempty"`
}

// IsSet reports whether a value is stored.
func (s Secret) IsSet() bool { return s.Enc != "" }

// Sealer encrypts and decrypts Secrets with the bootstrap key. During a key
// rotation it also holds the previous key: values sealed under it still
// open, and new values are sealed under the current key (ISM-0507).
type Sealer struct {
	aead   cipher.AEAD
	derive []byte
	prev   *Sealer
}

// Previous is the key being rotated out, or nil.
func (s *Sealer) Previous() *Sealer { return s.prev }

// Derive returns a 32-byte key for one purpose (label), derived from the
// bootstrap key, so other features need no key files of their own.
func (s *Sealer) Derive(label string) []byte {
	m := hmac.New(sha256.New, s.derive)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// NewSealer builds a Sealer from a 32-byte key.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secrets key must be 32 bytes, got %d", len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	// The random-nonce GCM (SP 800-38D §8.2.2) generates and prepends the
	// nonce itself, in the same layout Seal always wrote, so stored values
	// still open. FIPS 140-3 mode refuses GCM with caller-supplied nonces.
	aead, err := cipher.NewGCMWithRandomNonce(blk)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(append([]byte("xmppd key derivation\x00"), key...))
	return &Sealer{aead: aead, derive: d[:]}, nil
}

// LoadSealers reads the secrets key and, during a rotation, the previous key.
func LoadSealers(b SecretsBootstrap) (*Sealer, error) {
	s, err := LoadSealer(b.KeyFile)
	if err != nil {
		return nil, err
	}
	if b.PreviousKeyFile != "" {
		if s.prev, err = LoadSealer(b.PreviousKeyFile); err != nil {
			return nil, fmt.Errorf("previous key: %w", err)
		}
		if hmac.Equal(s.derive, s.prev.derive) {
			return nil, errors.New("secrets.previous_key_file holds the same key as key_file")
		}
	}
	return s, nil
}

// LoadSealer reads the key file: either 32 raw bytes or their base64 encoding.
func LoadSealer(path string) (*Sealer, error) {
	s, err := ReadSecretFile(path)
	if err != nil {
		return nil, err
	}
	if len(s) == 32 {
		return NewSealer([]byte(s))
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("%s: key must be 32 raw bytes or base64: %w", path, err)
	}
	return NewSealer(key)
}

// Seal encrypts plaintext. field (the JSON path, e.g. "ldap.bind_password")
// is bound as associated data, so ciphertext cannot be moved to another field.
func (s *Sealer) Seal(plaintext, field string) (Secret, error) {
	out := s.aead.Seal(nil, nil, []byte(plaintext), []byte(field))
	return Secret{Enc: base64.StdEncoding.EncodeToString(out)}, nil
}

// ErrSecretUnset is returned by Open for an empty Secret.
var ErrSecretUnset = errors.New("secret not set")

// Open decrypts a Secret sealed for field, under the current key or, during
// a rotation, the previous one.
func (s *Sealer) Open(sec Secret, field string) (string, error) {
	pt, _, err := s.open(sec, field)
	return pt, err
}

// open also reports whether the value was sealed under the current key.
func (s *Sealer) open(sec Secret, field string) (string, bool, error) {
	if !sec.IsSet() {
		return "", false, ErrSecretUnset
	}
	raw, err := base64.StdEncoding.DecodeString(sec.Enc)
	if err != nil {
		return "", false, fmt.Errorf("secret %s: %w", field, err)
	}
	if pt, err := s.aead.Open(nil, nil, raw, []byte(field)); err == nil {
		return string(pt), true, nil
	}
	if s.prev != nil {
		if pt, err := s.prev.aead.Open(nil, nil, raw, []byte(field)); err == nil {
			return string(pt), false, nil
		}
	}
	return "", false, fmt.Errorf("secret %s: decryption failed (wrong key or tampered)", field)
}

// ResealSecrets seals every secret in r that is not yet under the current
// key again under it. It returns each changed ciphertext (Secret.Enc), old
// to new, so a stored document can be updated without re-encoding it. A
// secret neither key opens is an error, and r is then left partly changed.
func (r *Runtime) ResealSecrets(s *Sealer) (map[string]string, error) {
	changed := map[string]string{}
	var err error
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(path string, sec *Secret) {
		if err != nil || !sec.IsSet() {
			return
		}
		pt, current, oerr := s.open(*sec, path)
		switch {
		case oerr != nil:
			err = oerr
		case !current:
			old := sec.Enc
			if *sec, err = s.Seal(pt, path); err == nil {
				changed[old] = sec.Enc
			}
		}
	})
	return changed, err
}

// ResolveSecrets turns API input forms into stored values: {"plain"} is
// sealed, {"clear"} removes the value, and {"set"} or an empty secret keeps
// the value from prev (which may be nil). Each secret is bound to its JSON
// path (e.g. "ldap.bind_password").
func (r *Runtime) ResolveSecrets(prev *Runtime, s *Sealer) error {
	old := map[string]Secret{}
	if prev != nil {
		walkSecrets(reflect.ValueOf(prev).Elem(), "", func(path string, sec *Secret) { old[path] = *sec })
	}
	var err error
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(path string, sec *Secret) {
		switch {
		case err != nil:
		case sec.Clear:
			*sec = Secret{}
		case sec.Plain != "":
			var sealed Secret
			sealed, err = s.Seal(sec.Plain, path)
			*sec = sealed
		case sec.Enc == "":
			*sec = Secret{Enc: old[path].Enc}
		default:
			sec.Set = false
		}
	})
	return err
}

// Redacted returns a deep copy of r with its secrets redacted, leaving r
// untouched. Use it on a live snapshot: a shallow copy shares lists (such as
// components) with the snapshot, and redacting those would wipe its secrets.
func (r *Runtime) Redacted() *Runtime {
	b, err := json.Marshal(r)
	if err != nil {
		panic("config: marshalling runtime: " + err.Error())
	}
	var c Runtime
	if err := json.Unmarshal(b, &c); err != nil {
		panic("config: copying runtime: " + err.Error())
	}
	c.RedactSecrets()
	return &c
}

// RedactSecrets replaces every secret with {"set": true} or {}, for API
// responses and exports shown to people. It changes r in place, lists
// included; see Redacted for a live snapshot.
func (r *Runtime) RedactSecrets() {
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(_ string, sec *Secret) {
		*sec = Secret{Set: sec.IsSet() || sec.Plain != ""}
	})
}

// SecretPaths lists the JSON paths of every secret field.
func SecretPaths() []string {
	var out []string
	walkSecrets(reflect.ValueOf(&Runtime{}).Elem(), "", func(path string, _ *Secret) { out = append(out, path) })
	return out
}

func unsealedSecrets(r *Runtime) []string {
	var out []string
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(path string, sec *Secret) {
		if sec.Plain != "" || sec.Set || sec.Clear {
			out = append(out, path)
		}
	})
	return out
}

var secretType = reflect.TypeOf(Secret{})

func walkSecrets(v reflect.Value, path string, fn func(string, *Secret)) {
	if v.Type() == secretType {
		fn(path, v.Addr().Interface().(*Secret))
		return
	}
	if v.Kind() == reflect.Slice {
		// Elements are named by their key field (tagged key:"true") rather
		// than their index, so reordering a list keeps its sealed values.
		for i := 0; i < v.Len(); i++ {
			e := v.Index(i)
			key := strconv.Itoa(i)
			if e.Kind() == reflect.Struct {
				for j := 0; j < e.NumField(); j++ {
					if e.Type().Field(j).Tag.Get("key") == "true" {
						key = e.Field(j).String()
					}
				}
			}
			walkSecrets(e, path+"["+key+"]", fn)
		}
		return
	}
	if v.Kind() != reflect.Struct {
		return
	}
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		p := name
		if path != "" {
			p = path + "." + name
		}
		walkSecrets(v.Field(i), p, fn)
	}
}
