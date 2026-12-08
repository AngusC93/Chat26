// Package licence checks the signed licence file a customer is given and
// decides who may sign in under it.
//
// A licence file is JSON: the payload (itself JSON, base64) and an Ed25519
// signature over the payload bytes by one of the issuer keys built into the
// server (issuer.pub). The check is offline: nothing is sent anywhere.
//
// Without a licence the server runs in evaluation, for up to
// EvaluationUsers accounts. An expired licence, or more accounts signed in
// than it covers, gives a grace period; after it, sign-ins it does not cover
// are refused. Sessions already open and stored data are never touched.
package licence

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// EvaluationUsers is how many accounts may sign in without a licence.
	EvaluationUsers = 10
	// Grace is how long an expired or exceeded licence keeps working.
	Grace = 30 * 24 * time.Hour
	// dateLayout is the layout of issued and expires.
	dateLayout = "2006-01-02"
)

var (
	ErrSignature = errors.New("licence signature does not verify")
	ErrFormat    = errors.New("licence file is malformed")
)

// Licence is what a licence file grants.
type Licence struct {
	ID       string `json:"id"`
	Customer string `json:"customer"`
	Issued   string `json:"issued"`  // YYYY-MM-DD
	Expires  string `json:"expires"` // YYYY-MM-DD; the licence covers that whole day (UTC)
	MaxUsers int    `json:"max_users"`
	// Domains the licence is for. Informational: a mismatch is a warning.
	Domains []string `json:"domains,omitempty"`
}

// ExpiresAt is the first instant the licence no longer covers.
func (l *Licence) ExpiresAt() time.Time {
	t, _ := time.Parse(dateLayout, l.Expires)
	return t.Add(24 * time.Hour)
}

func (l *Licence) validate() error {
	if l.ID == "" || l.Customer == "" {
		return fmt.Errorf("%w: id and customer are required", ErrFormat)
	}
	if _, err := time.Parse(dateLayout, l.Expires); err != nil {
		return fmt.Errorf("%w: expires: %v", ErrFormat, err)
	}
	if l.Issued != "" {
		if _, err := time.Parse(dateLayout, l.Issued); err != nil {
			return fmt.Errorf("%w: issued: %v", ErrFormat, err)
		}
	}
	if l.MaxUsers < 1 {
		return fmt.Errorf("%w: max_users must be at least 1", ErrFormat)
	}
	return nil
}

// file is the on-disk form.
type file struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// Parse verifies a licence file against keys and returns what it grants.
func Parse(data []byte, keys []ed25519.PublicKey) (*Licence, error) {
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	payload, err1 := base64.StdEncoding.DecodeString(f.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(f.Sig)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrFormat
	}
	ok := false
	for _, k := range keys {
		if ed25519.Verify(k, payload, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, ErrSignature
	}
	var l Licence
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if err := l.validate(); err != nil {
		return nil, err
	}
	return &l, nil
}

// Sign makes a licence file for l. Only the issuing tool calls it.
func Sign(l Licence, key ed25519.PrivateKey) ([]byte, error) {
	if err := l.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(file{
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)),
	}, "", "  ")
	return append(out, '\n'), err
}

//go:embed issuer.pub
var issuerPub []byte

// IssuerKeys returns the public keys licences are checked against: one
// base64 Ed25519 key per line of issuer.pub; # starts a comment. More than
// one lets the issuing key be replaced without voiding licences already out.
func IssuerKeys() []ed25519.PublicKey {
	keys, _ := ParseKeys(issuerPub)
	return keys
}

// ParseKeys reads keys in the issuer.pub format.
func ParseKeys(b []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("issuer key %q: not a base64 Ed25519 public key", line)
		}
		keys = append(keys, ed25519.PublicKey(k))
	}
	return keys, sc.Err()
}
