package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"strings"

	"xmppd/internal/config"
)

// Cipher encrypts the content columns of the tables that hold users' data:
// the message archive, offline messages, user_data (private XML, vCards,
// the SCRAM cache), PEP items and pending subscription requests (ISM-1080).
// AES-256-GCM with a random nonce, under a key derived from the secrets key,
// with the row's identity (owner, kind, key…) as associated data, so a value
// moved to another row does not open.
//
// A sealed value is text: cipherPrefix then base64. Values without the prefix
// were written before encryption and are returned as they are; `chat26
// secrets rotate` (and `chat26 data seal`) seal them. Stored XML and JSON never
// start with the prefix.
type Cipher struct {
	cur, prev cipher.AEAD
}

const (
	cipherPrefix = "xe1:"
	cipherLabel  = "data-at-rest"
)

// NewCipher derives the data key from s, and from s's previous key so that
// rows sealed before a rotation still open.
func NewCipher(s *config.Sealer) (*Cipher, error) {
	c := &Cipher{}
	var err error
	if c.cur, err = gcm(s.Derive(cipherLabel)); err != nil {
		return nil, err
	}
	if p := s.Previous(); p != nil {
		if c.prev, err = gcm(p.Derive(cipherLabel)); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func ad(parts []string) []byte { return []byte(strings.Join(parts, "\x00")) }

// Seal encrypts pt for the row named by id. A nil Cipher stores plaintext
// (tests, and tools that run without the secrets key).
func (c *Cipher) Seal(pt []byte, id ...string) []byte {
	if c == nil {
		return pt
	}
	ct := c.cur.Seal(nil, nil, pt, ad(id))
	out := make([]byte, len(cipherPrefix)+base64.StdEncoding.EncodedLen(len(ct)))
	copy(out, cipherPrefix)
	base64.StdEncoding.Encode(out[len(cipherPrefix):], ct)
	return out
}

// ErrSealed is returned for a sealed value when no key opens it.
var ErrSealed = errors.New("storage: sealed value does not open (wrong key or moved row)")

// Open reverses Seal. Unsealed values pass through. current reports
// whether v is already sealed under the current key.
func (c *Cipher) Open(v []byte, id ...string) (pt []byte, current bool, err error) {
	if !bytes.HasPrefix(v, []byte(cipherPrefix)) {
		return v, c == nil, nil
	}
	if c == nil {
		return nil, false, ErrSealed
	}
	raw, err := base64.StdEncoding.DecodeString(string(v[len(cipherPrefix):]))
	if err != nil {
		return nil, false, ErrSealed
	}
	if pt, err := c.cur.Open(nil, nil, raw, ad(id)); err == nil {
		return pt, true, nil
	}
	if c.prev != nil {
		if pt, err := c.prev.Open(nil, nil, raw, ad(id)); err == nil {
			return pt, false, nil
		}
	}
	return nil, false, ErrSealed
}

func (c *Cipher) open(v []byte, id ...string) ([]byte, error) {
	pt, _, err := c.Open(v, id...)
	return pt, err
}
