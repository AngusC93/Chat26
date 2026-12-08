// Package upload is the HTTP file upload service (XEP-0363) and the
// file-transfer switch: when file_transfer.enabled is off, slots are
// refused, uploads and downloads return 403, and peer-to-peer transfer
// signalling is bounced (see Filter). Nothing is deleted, so turning it
// back on restores every link.
package upload

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"xmppd/internal/config"
	"xmppd/internal/obs"
)

const NS = "urn:xmpp:http:upload:0"

// Disabled is the text sent with refusals while transfer is switched off.
const Disabled = "File transfer is disabled by the administrator"

// Service issues slots and serves files.
type Service struct {
	Config *config.Holder
	Meta   MetaStore
	Log    *slog.Logger
	// BaseURL is the public https://host[:port] files are served from.
	BaseURL string
	// Keys encrypts files at rest (ISM-1080); nil writes plaintext.
	Keys *FileKeys

	key []byte // signs slot URLs and download tickets; per process, so both die with a restart (they last minutes)

	// Protected, if set, reports whether downloads of a file with this
	// security label need a ticket (Ticket); nil: none do.
	Protected func(label string) bool

	Uploads, Downloads obs.Counter
}

// New creates a Service.
func New(cfg *config.Holder, meta MetaStore, baseURL string, log *slog.Logger) *Service {
	key := make([]byte, 32)
	rand.Read(key)
	return &Service{Config: cfg, Meta: meta, Log: log, BaseURL: strings.TrimRight(baseURL, "/"), key: key}
}

// Enabled reports the switch.
func (s *Service) Enabled() bool { return s.Config.Load().FileTransfer.Enabled }

// SlotError is a refused slot request, with the stanza error to send.
type SlotError struct {
	Condition, Text string
	MaxSize         int64 // set for file-too-large
}

func (e *SlotError) Error() string { return e.Condition + ": " + e.Text }

// Slot is an upload slot.
type Slot struct {
	PutURL, GetURL string
}

func newFileID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// cleanName keeps a filename usable in a URL path segment and on screen.
func cleanName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, strings.TrimSpace(name))
	if name == "" || name == "." || name == ".." {
		name = "file"
	}
	if len(name) > 200 {
		name = name[len(name)-200:]
	}
	return name
}

func (s *Service) sign(id, name, owner, ctype, label string, size, exp int64) string {
	m := hmac.New(sha256.New, s.key)
	fmt.Fprintf(m, "slot\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d", id, name, owner, ctype, label, size, exp)
	return hex.EncodeToString(m.Sum(nil))
}

// TicketTTL is how long a download ticket lasts.
const TicketTTL = 5 * time.Minute

func (s *Service) ticketSig(id, user string, exp int64) string {
	m := hmac.New(sha256.New, s.key)
	fmt.Fprintf(m, "download\x00%s\x00%s\x00%d", id, user, exp)
	return hex.EncodeToString(m.Sum(nil))
}

// Ticket returns getURL with a ticket that lets user download file id for
// TicketTTL. The caller has checked that user may.
func (s *Service) Ticket(getURL, id, user string) string {
	exp := time.Now().Add(TicketTTL).Unix()
	q := url.Values{"t": {strconv.FormatInt(exp, 10) + "." + s.ticketSig(id, user, exp)}, "u": {user}}
	if i := strings.IndexAny(getURL, "?#"); i >= 0 {
		getURL = getURL[:i]
	}
	return getURL + "?" + q.Encode()
}

func (s *Service) ticketValid(r *http.Request, id string) bool {
	q := r.URL.Query()
	expS, sig, ok := strings.Cut(q.Get("t"), ".")
	exp, err := strconv.ParseInt(expS, 10, 64)
	if !ok || err != nil || time.Now().Unix() > exp {
		return false
	}
	return hmac.Equal([]byte(sig), []byte(s.ticketSig(id, q.Get("u"), exp)))
}

// fileRef matches this service's download paths: /upload/<id>/<name>.
var fileRef = regexp.MustCompile(`https://([^/\s"'<>]+)/upload/([0-9a-f]{32})/`)

// Hosts returns the host[:port]s download links of this service use.
func (s *Service) Hosts() []string {
	var hs []string
	for _, b := range []string{s.BaseURL, s.Config.Load().FileTransfer.PublicURL} {
		if u, err := url.Parse(b); err == nil && u.Host != "" {
			hs = append(hs, u.Host)
		}
	}
	return hs
}

// FileIDs returns the ids of this service's files that links in text point to.
func (s *Service) FileIDs(text []byte) []string {
	hosts := s.Hosts()
	var ids []string
	for _, m := range fileRef.FindAllSubmatch(text, -1) {
		if slices.Contains(hosts, string(m[1])) && !slices.Contains(ids, string(m[2])) {
			ids = append(ids, string(m[2]))
		}
	}
	return ids
}

// Lookup returns the file a download link of this service points to.
func (s *Service) Lookup(ctx context.Context, link string) (File, bool, error) {
	ids := s.FileIDs([]byte(link))
	if len(ids) != 1 {
		return File{}, false, nil
	}
	return s.Meta.Get(ctx, ids[0])
}

// RequestSlot checks a request from owner (a bare JID) and returns a slot.
// label is the security label catalogue id the file is marked with ("" for none).
func (s *Service) RequestSlot(ctx context.Context, owner, filename string, size int64, ctype, label string) (*Slot, error) {
	ft := s.Config.Load().FileTransfer
	if !ft.Enabled {
		return nil, &SlotError{Condition: "not-allowed", Text: Disabled}
	}
	if size <= 0 {
		return nil, &SlotError{Condition: "bad-request", Text: "size must be positive"}
	}
	if size > ft.MaxFileBytes {
		return nil, &SlotError{Condition: "not-acceptable", Text: fmt.Sprintf("File too large; the maximum is %d bytes", ft.MaxFileBytes), MaxSize: ft.MaxFileBytes}
	}
	if ctype != "" {
		if _, _, err := mime.ParseMediaType(ctype); err != nil {
			return nil, &SlotError{Condition: "bad-request", Text: "invalid content-type"}
		}
	}
	if ft.QuotaBytes > 0 {
		used, err := s.Meta.UsedBytes(ctx, owner)
		if err != nil {
			return nil, err
		}
		if used+size > ft.QuotaBytes {
			return nil, &SlotError{Condition: "resource-constraint", Text: "Upload quota exceeded"}
		}
	}
	id, name := newFileID(), cleanName(filename)
	exp := time.Now().Add(time.Duration(ft.SlotTTL)).Unix()
	path := "/upload/" + id + "/" + url.PathEscape(name)
	q := url.Values{"u": {owner}, "s": {strconv.FormatInt(size, 10)}, "e": {strconv.FormatInt(exp, 10)},
		"sig": {s.sign(id, name, owner, ctype, label, size, exp)}}
	if ctype != "" {
		q.Set("t", ctype)
	}
	if label != "" {
		q.Set("l", label)
	}
	base := s.BaseURL
	if ft.PublicURL != "" { // hot: a changed public URL applies to new slots at once
		base = strings.TrimRight(ft.PublicURL, "/")
	}
	return &Slot{PutURL: base + path + "?" + q.Encode(), GetURL: base + path}, nil
}

func (s *Service) dir(id string) string {
	return filepath.Join(s.Config.Started().FileTransfer.StoragePath, id[:2], id)
}

// Handler serves PUT and GET under /upload/.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Browser clients upload and download cross-origin.
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, PUT, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		h.Set("Access-Control-Max-Age", "86400")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/upload/")
		id, name, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 || len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" || name == "" {
			http.NotFound(w, r)
			return
		}
		if !s.Enabled() {
			http.Error(w, Disabled, http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodPut:
			s.put(w, r, id, name)
		case http.MethodGet, http.MethodHead:
			s.get(w, r, id, name)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (s *Service) put(w http.ResponseWriter, r *http.Request, id, name string) {
	q := r.URL.Query()
	owner, ctype, label := q.Get("u"), q.Get("t"), q.Get("l")
	size, err1 := strconv.ParseInt(q.Get("s"), 10, 64)
	exp, err2 := strconv.ParseInt(q.Get("e"), 10, 64)
	want := s.sign(id, name, owner, ctype, label, size, exp)
	if err1 != nil || err2 != nil || !hmac.Equal([]byte(want), []byte(q.Get("sig"))) {
		http.Error(w, "invalid upload slot", http.StatusForbidden)
		return
	}
	if time.Now().Unix() > exp {
		http.Error(w, "upload slot expired", http.StatusForbidden)
		return
	}
	if r.ContentLength != size {
		http.Error(w, "Content-Length does not match the slot", http.StatusBadRequest)
		return
	}
	if ctype != "" && r.Header.Get("Content-Type") != ctype {
		http.Error(w, "Content-Type does not match the slot", http.StatusBadRequest)
		return
	}
	dir := s.dir(id)
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		s.fail(w, err)
		return
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		if errors.Is(err, os.ErrExist) {
			http.Error(w, "already uploaded", http.StatusConflict)
			return
		}
		s.fail(w, err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		s.fail(w, err)
		return
	}
	var n int64
	final := plainName
	if s.Keys != nil {
		final = encName
		body := io.LimitReader(r.Body, size+1)
		n, err = s.Keys.encrypt(tmp, body, id, size)
		if err == nil {
			// One byte more than the slot means the body was too long.
			if m, _ := io.ReadFull(body, make([]byte, 1)); m > 0 {
				n++
			}
		}
	} else {
		n, err = io.Copy(tmp, io.LimitReader(r.Body, size+1))
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil || n != size {
		os.RemoveAll(dir)
		if err == nil {
			http.Error(w, "body size does not match the slot", http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, final)); err != nil {
		os.RemoveAll(dir)
		s.fail(w, err)
		return
	}
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	if err := s.Meta.Add(r.Context(), File{ID: id, Owner: owner, Name: name, Size: size, ContentType: ctype, Created: time.Now().UTC(), Label: label}); err != nil {
		os.RemoveAll(dir)
		s.fail(w, err)
		return
	}
	s.Uploads.Inc()
	w.WriteHeader(http.StatusCreated)
}

func (s *Service) get(w http.ResponseWriter, r *http.Request, id, name string) {
	f, ok, err := s.Meta.Get(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok || f.Name != name {
		http.NotFound(w, r)
		return
	}
	if s.Protected != nil && s.Protected(f.Label) && !s.ticketValid(r, id) {
		// A marked file: only users cleared for its marking get a ticket.
		http.Error(w, "this file is marked; open it from a chat client signed in to this server", http.StatusForbidden)
		return
	}
	var file io.ReadSeekCloser
	if s.Keys != nil {
		file, err = s.Keys.open(filepath.Join(s.dir(id), encName), id, f.Size)
	} else {
		err = os.ErrNotExist
	}
	if errors.Is(err, os.ErrNotExist) {
		file, err = os.Open(filepath.Join(s.dir(id), plainName)) // stored before encryption
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.Log.Error("upload: opening file", "id", id, "err", err)
		}
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	h := w.Header()
	h.Set("Content-Type", f.ContentType)
	// Uploaded content is untrusted: never let it run as a page of this origin.
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "private, max-age=31536000, immutable")
	if !inline(f.ContentType) {
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
	}
	s.Downloads.Inc()
	http.ServeContent(w, r, "", f.Created, file)
}

func (s *Service) fail(w http.ResponseWriter, err error) {
	s.Log.Error("upload", "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// Purge deletes uploads made before cutoff, file first and then record, so
// a failure leaves at worst a record of a missing file (served as not
// found), never a file nothing refers to. It returns how many it deleted.
func (s *Service) Purge(ctx context.Context, cutoff time.Time) (int, error) {
	n := 0
	for {
		ids, err := s.Meta.Expired(ctx, cutoff, 500)
		if err != nil || len(ids) == 0 {
			return n, err
		}
		for _, id := range ids {
			if len(id) < 2 || strings.ContainsAny(id, `/\.`) {
				return n, fmt.Errorf("upload purge: bad id %q", id)
			}
			if err := os.RemoveAll(s.dir(id)); err != nil {
				return n, err
			}
			if err := s.Meta.Delete(ctx, id); err != nil {
				return n, err
			}
			n++
		}
	}
}

// inline reports whether a download may be shown in the browser rather than
// saved: raster images, audio and video only. SVG and other active formats
// are always attachments (ASVS finding A2).
func inline(ctype string) bool {
	t, _, _ := mime.ParseMediaType(ctype)
	switch t {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif":
		return true
	}
	return strings.HasPrefix(t, "video/") || strings.HasPrefix(t, "audio/")
}
