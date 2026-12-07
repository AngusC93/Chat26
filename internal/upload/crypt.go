package upload

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"xmppd/internal/config"
)

// Uploaded files are encrypted at rest (ISM-1080). Each file has its own
// random AES-256 key, wrapped (AES-256-GCM, the file id as associated data)
// under a key derived from the secrets key, and stored in the file's header.
// The content follows in chunks of chunkSize, each sealed with AES-256-GCM
// under the file key; a chunk's nonce is its index and whether it is the
// last, so chunks cannot be reordered, dropped or truncated unnoticed.
// Rotating the secrets key rewraps the header only.
//
// Layout of data.enc:
//
//	magic (4) | wrapped file key (12 nonce + 32 key + 16 tag) | chunk 0 | chunk 1 | …
//	chunk = up to chunkSize bytes of content + 16 tag

const (
	cryptMagic  = "XUF1"
	wrappedLen  = 12 + 32 + 16
	headerLen   = len(cryptMagic) + wrappedLen
	chunkSize   = 64 << 10
	tagLen      = 16
	sealedChunk = chunkSize + tagLen
	encName     = "data.enc"
	plainName   = "data" // written before encryption; still served
	wrapLabel   = "upload-files"
)

// FileKeys wraps and unwraps per-file keys.
type FileKeys struct {
	cur, prev cipher.AEAD
}

// NewFileKeys derives the wrapping keys from s (and its previous key).
func NewFileKeys(s *config.Sealer) (*FileKeys, error) {
	k := &FileKeys{}
	var err error
	if k.cur, err = gcmRandom(s.Derive(wrapLabel)); err != nil {
		return nil, err
	}
	if p := s.Previous(); p != nil {
		if k.prev, err = gcmRandom(p.Derive(wrapLabel)); err != nil {
			return nil, err
		}
	}
	return k, nil
}

func gcmRandom(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func (k *FileKeys) unwrap(id string, hdr []byte) (key []byte, current bool, err error) {
	if len(hdr) != headerLen || string(hdr[:4]) != cryptMagic {
		return nil, false, errors.New("upload: not an encrypted file")
	}
	if key, err = k.cur.Open(nil, nil, hdr[4:], []byte(id)); err == nil {
		return key, true, nil
	}
	if k.prev != nil {
		if key, err = k.prev.Open(nil, nil, hdr[4:], []byte(id)); err == nil {
			return key, false, nil
		}
	}
	return nil, false, errors.New("upload: file key does not open (wrong secrets key)")
}

func (k *FileKeys) header(id string, key []byte) []byte {
	return append([]byte(cryptMagic), k.cur.Seal(nil, nil, key, []byte(id))...)
}

func chunkNonce(i int64, last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[:8], uint64(i))
	if last {
		n[11] = 1
	}
	return n
}

func fileAEAD(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// encrypt copies exactly size bytes from r to w as an encrypted file.
func (k *FileKeys) encrypt(w io.Writer, r io.Reader, id string, size int64) (int64, error) {
	key := make([]byte, 32)
	rand.Read(key)
	aead, err := fileAEAD(key)
	if err != nil {
		return 0, err
	}
	if _, err := w.Write(k.header(id, key)); err != nil {
		return 0, err
	}
	buf := make([]byte, chunkSize)
	var n int64
	for i := int64(0); ; i++ {
		m, err := io.ReadFull(r, buf)
		n += int64(m)
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return n, err
		}
		last := n >= size || m < chunkSize
		if _, werr := w.Write(aead.Seal(nil, chunkNonce(i, last), buf[:m], nil)); werr != nil {
			return n, werr
		}
		if last {
			return n, nil
		}
	}
}

// decrypted is a ReadSeeker over an encrypted file's content.
type decrypted struct {
	f    *os.File
	aead cipher.AEAD
	size int64
	off  int64
	idx  int64 // chunk held in buf, or -1
	buf  []byte
}

func (k *FileKeys) open(path, id string, size int64) (*decrypted, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, headerLen)
	if _, err := io.ReadFull(f, hdr); err != nil {
		f.Close()
		return nil, err
	}
	key, _, err := k.unwrap(id, hdr)
	if err != nil {
		f.Close()
		return nil, err
	}
	aead, err := fileAEAD(key)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &decrypted{f: f, aead: aead, size: size, idx: -1}, nil
}

func (d *decrypted) Close() error { return d.f.Close() }

func (d *decrypted) chunks() int64 {
	if d.size == 0 {
		return 1
	}
	return (d.size + chunkSize - 1) / chunkSize
}

func (d *decrypted) load(i int64) error {
	if d.idx == i {
		return nil
	}
	raw := make([]byte, sealedChunk)
	n, err := d.f.ReadAt(raw, int64(headerLen)+i*sealedChunk)
	if err != nil && err != io.EOF {
		return err
	}
	pt, err := d.aead.Open(raw[:0], chunkNonce(i, i == d.chunks()-1), raw[:n], nil)
	if err != nil {
		return fmt.Errorf("upload: chunk %d does not open (tampered or truncated)", i)
	}
	d.buf, d.idx = pt, i
	return nil
}

func (d *decrypted) Read(p []byte) (int, error) {
	if d.off >= d.size {
		return 0, io.EOF
	}
	i := d.off / chunkSize
	if err := d.load(i); err != nil {
		return 0, err
	}
	n := copy(p, d.buf[d.off-i*chunkSize:])
	d.off += int64(n)
	return n, nil
}

func (d *decrypted) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		off += d.off
	case io.SeekEnd:
		off += d.size
	}
	if off < 0 {
		return 0, errors.New("upload: negative seek")
	}
	d.off = off
	return off, nil
}

// rewrap puts the file key under the current secrets key, if it is not
// already. It reports whether it changed the file.
func (k *FileKeys) rewrap(path, id string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	hdr := make([]byte, headerLen)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return false, err
	}
	key, current, err := k.unwrap(id, hdr)
	if err != nil || current {
		return false, err
	}
	if _, err := f.WriteAt(k.header(id, key), 0); err != nil {
		return false, err
	}
	return true, f.Sync()
}

// SealFiles walks the upload directory: it encrypts files stored before
// encryption and rewraps file keys still under the previous secrets key.
// size looks up a file's recorded size (from the metadata store). Safe to
// run again, and while the server is up: a file is replaced by a rename.
func SealFiles(root string, k *FileKeys, size func(id string) (int64, bool)) (encrypted, rewrapped int, err error) {
	shards, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	for _, sh := range shards {
		if !sh.IsDir() {
			continue
		}
		ids, err := os.ReadDir(filepath.Join(root, sh.Name()))
		if err != nil {
			return encrypted, rewrapped, err
		}
		for _, d := range ids {
			id, dir := d.Name(), filepath.Join(root, sh.Name(), d.Name())
			if ok, err := k.rewrap(filepath.Join(dir, encName), id); err == nil {
				if ok {
					rewrapped++
				}
				continue
			} else if !errors.Is(err, os.ErrNotExist) {
				return encrypted, rewrapped, fmt.Errorf("%s: %w", id, err)
			}
			n, ok := size(id)
			if !ok {
				continue // not finished, or already purged
			}
			if err := k.encryptFile(dir, id, n); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return encrypted, rewrapped, fmt.Errorf("%s: %w", id, err)
			}
			encrypted++
		}
	}
	return encrypted, rewrapped, nil
}

func (k *FileKeys) encryptFile(dir, id string, size int64) error {
	in, err := os.Open(filepath.Join(dir, plainName))
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, ".seal-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	n, err := k.encrypt(tmp, in, id, size)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = fmt.Errorf("file is %d bytes, recorded as %d", n, size)
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, encName)); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, plainName))
}
