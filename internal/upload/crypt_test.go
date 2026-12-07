package upload

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"

	"xmppd/internal/config"
)

func sealers(t *testing.T) (old, rotated *config.Sealer) {
	t.Helper()
	dir := t.TempDir()
	o, n := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	os.WriteFile(o, []byte("0123456789abcdef0123456789abcdef"), 0o600)
	os.WriteFile(n, []byte("fedcba9876543210fedcba9876543210"), 0o600)
	old, err := config.LoadSealer(o)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err = config.LoadSealers(config.SecretsBootstrap{KeyFile: n, PreviousKeyFile: o})
	if err != nil {
		t.Fatal(err)
	}
	return old, rotated
}

func TestFileEncryption(t *testing.T) {
	old, _ := sealers(t)
	k, _ := NewFileKeys(old)
	dir := t.TempDir()
	const id = "0123456789abcdef0123456789abcdef"
	for _, size := range []int64{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 17} {
		content := make([]byte, size)
		rand.Read(content)
		path := filepath.Join(dir, "f")
		f, _ := os.Create(path)
		if n, err := k.encrypt(f, bytes.NewReader(content), id, size); err != nil || n != size {
			t.Fatalf("size %d: %d %v", size, n, err)
		}
		f.Close()
		if raw, _ := os.ReadFile(path); size > 16 && bytes.Contains(raw, content[:16]) {
			t.Fatalf("size %d: plaintext on disk", size)
		}
		d, err := k.open(path, id, size)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(d)
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("size %d: read back %d bytes, %v", size, len(got), err)
		}
		// A range across a chunk boundary, as http.ServeContent reads it.
		if size > chunkSize+10 {
			d.Seek(chunkSize-5, io.SeekStart)
			part := make([]byte, 10)
			if _, err := io.ReadFull(d, part); err != nil || !bytes.Equal(part, content[chunkSize-5:chunkSize+5]) {
				t.Fatalf("size %d: range read %v", size, err)
			}
		}
		d.Close()
		// Another file id does not open it, nor does a truncated file.
		if _, err := k.open(path, "ffffffffffffffffffffffffffffffff", size); err == nil {
			t.Fatalf("size %d: opened under another id", size)
		}
		if size > chunkSize {
			raw, _ := os.ReadFile(path)
			os.WriteFile(path, raw[:headerLen+sealedChunk], 0o600)
			d, _ := k.open(path, id, size)
			if _, err := io.ReadAll(d); err == nil {
				t.Fatalf("size %d: truncated file read without error", size)
			}
			d.Close()
		}
	}
}

func TestSealFilesAndRotation(t *testing.T) {
	old, rotated := sealers(t)
	root := t.TempDir()
	const id = "0123456789abcdef0123456789abcdef"
	dir := filepath.Join(root, id[:2], id)
	os.MkdirAll(dir, 0o750)
	content := bytes.Repeat([]byte("hello "), 20000)
	os.WriteFile(filepath.Join(dir, plainName), content, 0o600)
	size := func(string) (int64, bool) { return int64(len(content)), true }

	ko, _ := NewFileKeys(old)
	if enc, rw, err := SealFiles(root, ko, size); err != nil || enc != 1 || rw != 0 {
		t.Fatalf("seal: %d %d %v", enc, rw, err)
	}
	if _, err := os.Stat(filepath.Join(dir, plainName)); !os.IsNotExist(err) {
		t.Fatal("plaintext left behind")
	}
	kr, _ := NewFileKeys(rotated)
	if enc, rw, err := SealFiles(root, kr, size); err != nil || enc != 0 || rw != 1 {
		t.Fatalf("rotate: %d %d %v", enc, rw, err)
	}
	ko2, _ := NewFileKeys(old)
	if _, err := ko2.open(filepath.Join(dir, encName), id, int64(len(content))); err == nil {
		t.Fatal("the old key alone still opens the rewrapped file")
	}
	d, err := kr.open(filepath.Join(dir, encName), id, int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got, _ := io.ReadAll(d); !bytes.Equal(got, content) {
		t.Fatal("content changed")
	}
}
