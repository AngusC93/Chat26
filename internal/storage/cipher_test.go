package storage

import (
	"os"
	"path/filepath"
	"testing"

	"xmppd/internal/config"
)

func TestCipher(t *testing.T) {
	dir := t.TempDir()
	o, n := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	os.WriteFile(o, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	os.WriteFile(n, []byte("fedcba9876543210fedcba9876543210"), 0o600)
	old, _ := config.LoadSealer(o)
	rotated, _ := config.LoadSealers(config.SecretsBootstrap{KeyFile: n, PreviousKeyFile: o})
	co, _ := NewCipher(old)
	cr, _ := NewCipher(rotated)

	v := co.Seal([]byte("<message/>"), "mam", "alice@x", "1")
	if pt, cur, err := co.Open(v, "mam", "alice@x", "1"); err != nil || !cur || string(pt) != "<message/>" {
		t.Fatalf("open: %q %v %v", pt, cur, err)
	}
	if _, _, err := co.Open(v, "mam", "bob@x", "1"); err == nil {
		t.Fatal("opened as another row")
	}
	if pt, cur, err := cr.Open(v, "mam", "alice@x", "1"); err != nil || cur || string(pt) != "<message/>" {
		t.Fatalf("previous key: %q %v %v", pt, cur, err)
	}
	if pt, cur, err := co.Open([]byte("<legacy/>"), "mam", "a", "b"); err != nil || cur || string(pt) != "<legacy/>" {
		t.Fatalf("plaintext row: %q %v %v", pt, cur, err)
	}
	var none *Cipher
	if _, _, err := none.Open(v, "mam", "alice@x", "1"); err == nil {
		t.Fatal("sealed value read without a key")
	}
}
