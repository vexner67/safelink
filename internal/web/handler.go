// Package web serves the self-contained browser application without a runtime CDN or build step.
package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

//go:embed assets
var assets embed.FS

// Authorize only the embedded layout stylesheet, without unsafe-inline.
var stylePolicy = func() string {
	document, _ := assets.ReadFile("assets/index.html")
	_, rest, found := strings.Cut(string(document), "<style>")
	if !found {
		return ""
	}
	style, _, _ := strings.Cut(rest, "</style>")
	digest := sha256.Sum256([]byte(style))
	return " 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'"
}()
var fileID = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

// New keeps API response policy separate from the application document's CSP.
// Public share navigations are allowed; the API still enforces its same-origin policy.
func New(api http.Handler, secure bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", api)
	mux.Handle("/healthz", api)
	mux.Handle("/readyz", api)
	mux.HandleFunc("GET /assets/{asset...}", serveAsset)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { serveDocument(w, r, http.StatusOK) })
	mux.HandleFunc("GET /f/{id}", func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		if !fileID.MatchString(r.PathValue("id")) {
			status = http.StatusNotFound
		}
		serveDocument(w, r, status)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		serveDocument(w, r, http.StatusNotFound)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'"+stylePolicy+"; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'")
		if secure {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		mux.ServeHTTP(w, r)
	})
}
func serveDocument(w http.ResponseWriter, r *http.Request, status int) {
	servePage(w, r, "assets/index.html", status)
}
func servePage(w http.ResponseWriter, r *http.Request, name string, status int) {
	data, _ := assets.ReadFile(name)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write(data)
	}
}
func serveAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("asset")
	if !fs.ValidPath(name) || path.Base(name) == "index.html" {
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	// Embedded sources have no file timestamps, preventing unreliable Last-Modified headers.
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}
