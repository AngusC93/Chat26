package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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
// stored. The admin API accepts plaintext and returns only whether a secret is set.
type Secret struct {
	Enc string `json:"enc,omitempty"` // base64(nonce || AES-256-GCM ciphertext)
	// Plain is accepted on input only (config import, admin API) and must be
	// sealed with Runtime.SealSecrets before the config is stored: Validate
	// rejects any Plain value.
	Plain string `json:"plain,omitempty"`
}

// IsSet reports whether a value is stored.
func (s Secret) IsSet() bool { return s.Enc != "" }

// Sealer encrypts and decrypts Secrets with the bootstrap key.
type Sealer struct{ aead cipher.AEAD }

// NewSealer builds a Sealer from a 32-byte key.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secrets key must be 32 bytes, got %d", len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// LoadSealer reads the key file: either 32 raw bytes or their base64 encoding.
func LoadSealer(path string) (*Sealer, error) {
	s, err := readSecretFile(path)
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
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Secret{}, err
	}
	out := s.aead.Seal(nonce, nonce, []byte(plaintext), []byte(field))
	return Secret{Enc: base64.StdEncoding.EncodeToString(out)}, nil
}

// ErrSecretUnset is returned by Open for an empty Secret.
var ErrSecretUnset = errors.New("secret not set")

// Open decrypts a Secret sealed for field.
func (s *Sealer) Open(sec Secret, field string) (string, error) {
	if !sec.IsSet() {
		return "", ErrSecretUnset
	}
	raw, err := base64.StdEncoding.DecodeString(sec.Enc)
	if err != nil {
		return "", fmt.Errorf("secret %s: %w", field, err)
	}
	ns := s.aead.NonceSize()
	if len(raw) < ns {
		return "", fmt.Errorf("secret %s: truncated", field)
	}
	pt, err := s.aead.Open(nil, raw[:ns], raw[ns:], []byte(field))
	if err != nil {
		return "", fmt.Errorf("secret %s: decryption failed (wrong key or tampered)", field)
	}
	return string(pt), nil
}

// SealSecrets encrypts every Secret holding a Plain value, binding each to
// its JSON path (e.g. "ldap.bind_password").
func (r *Runtime) SealSecrets(s *Sealer) error {
	var err error
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(path string, sec *Secret) {
		if sec.Plain == "" || err != nil {
			return
		}
		var sealed Secret
		sealed, err = s.Seal(sec.Plain, path)
		*sec = sealed
	})
	return err
}

// RedactSecrets clears ciphertext and plaintext, leaving only whether each
// secret is set, for API responses and exports shown to people.
func (r *Runtime) RedactSecrets() {
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(_ string, sec *Secret) {
		if sec.IsSet() || sec.Plain != "" {
			*sec = Secret{Enc: "redacted"}
		}
	})
}

func unsealedSecrets(r *Runtime) []string {
	var out []string
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(path string, sec *Secret) {
		if sec.Plain != "" {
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

// CarryOverSecrets copies secrets from prev into r wherever r leaves them
// unset, so a config update need not repeat (or even know) existing secrets.
func (r *Runtime) CarryOverSecrets(prev *Runtime) {
	old := map[string]Secret{}
	walkSecrets(reflect.ValueOf(prev).Elem(), "", func(path string, sec *Secret) { old[path] = *sec })
	walkSecrets(reflect.ValueOf(r).Elem(), "", func(path string, sec *Secret) {
		if !sec.IsSet() && sec.Plain == "" {
			*sec = old[path]
		}
	})
}
