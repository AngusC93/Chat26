package admin

import (
	"bytes"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

// noncePlaceholder in index.html is replaced per response with the CSP nonce
// (Angular reads it from the ngCspNonce attribute on the root element).
const noncePlaceholder = "__CSP_NONCE__"

// uiHandler serves the single-page admin UI: files that exist are served
// as-is, any other path without a file extension gets index.html so that
// client-side routes such as /config/versions work on reload.
type uiHandler struct {
	fsys  fs.FS
	index []byte
	files http.Handler
}

// hashed matches build outputs with a content hash in the name, which can be
// cached forever.
var hashed = regexp.MustCompile(`-[A-Za-z0-9_]{8,}\.(js|css|woff2?|svg|png)$`)

func newUIHandler(fsys fs.FS) (*uiHandler, error) {
	h := &uiHandler{fsys: fsys}
	if fsys == nil {
		return h, nil
	}
	idx, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		return nil, err
	}
	h.index = idx
	h.files = http.FileServerFS(fsys)
	return h, nil
}

func (h *uiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nonce := randomToken()[:22]
	setSecurityHeaders(w, nonce)
	if h.fsys == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Chat26 admin</title>` +
			`<p>The admin UI has not been built into this binary. Run <code>make ui</code> and rebuild. ` +
			`The API is available under <code>/api/v1/</code>.</p>`))
		return
	}
	p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if p != "" && p != "index.html" {
		if fi, err := fs.Stat(h.fsys, p); err == nil && !fi.IsDir() {
			if hashed.MatchString(p) {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			h.files.ServeHTTP(w, r)
			return
		}
		if path.Ext(p) != "" {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(bytes.ReplaceAll(h.index, []byte(noncePlaceholder), []byte(nonce)))
}
