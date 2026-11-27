// Package httpapi translates the versioned HTTP contract into application calls.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vexner67/safelink/internal/app"
	"github.com/vexner67/safelink/internal/domain"
)

type Handler struct {
	s               *app.Service
	baseURL, origin string
	log             *slog.Logger
	rate            limiter
}

func New(s *app.Service, baseURL string, log *slog.Logger) (http.Handler, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("PUBLIC_URL must be an absolute HTTP(S) origin")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return nil, errors.New("PUBLIC_URL requires HTTPS outside localhost")
	}
	h := &Handler{s: s, baseURL: strings.TrimRight(baseURL, "/"), origin: u.Scheme + "://" + u.Host, log: log, rate: limiter{entries: make(map[string]bucket)}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /readyz", h.ready)
	mux.HandleFunc("GET /api/v1/config", h.config)
	mux.HandleFunc("POST /api/v1/files", h.upload)
	mux.HandleFunc("GET /api/v1/files/{id}", h.metadata)
	mux.HandleFunc("POST /api/v1/files/{id}/unlock", h.unlock)
	mux.HandleFunc("GET /api/v1/files/{id}/download", h.download)
	mux.HandleFunc("DELETE /api/v1/files/{id}", h.remove)
	return h.middleware(mux), nil
}
func (h *Handler) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if strings.HasPrefix(h.origin, "https:") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		defer func() {
			if recover() != nil {
				h.log.Error("request panic")
				respond(w, 500, map[string]string{"error": "internal_error"})
			}
		}()
		if len(r.URL.RawQuery) > 0 {
			respond(w, 400, map[string]string{"error": "query_parameters_not_supported"})
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != h.origin {
			respond(w, 403, map[string]string{"error": "origin_denied"})
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			respond(w, 403, map[string]string{"error": "origin_denied"})
			return
		}
		if r.URL.Path != "/healthz" && !h.rate.allow("ip/"+clientIP(r.RemoteAddr), 120) {
			h.limited(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (h *Handler) limited(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	respond(w, 429, map[string]string{"error": "rate_limited"})
}
func respond(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}
func (h *Handler) failure(w http.ResponseWriter, err error) {
	status := 500
	code := "internal_error"
	switch {
	case errors.Is(err, domain.ErrNotFound):
		status = 404
		code = "not_found"
	case errors.Is(err, domain.ErrInvalid):
		status = 400
		code = "invalid_input"
	case errors.Is(err, domain.ErrUnauthorized):
		status = 401
		code = "access_denied"
	case errors.Is(err, domain.ErrQuota):
		status = 507
		code = "storage_full"
	case errors.Is(err, domain.ErrTooLarge):
		status = 413
		code = "file_too_large"
	case errors.Is(err, domain.ErrBusy):
		status = 503
		code = "busy"
		w.Header().Set("Retry-After", "5")
	case errors.Is(err, domain.ErrInfected):
		status = 422
		code = "unsafe_file"
	case errors.Is(err, domain.ErrScan):
		status = 503
		code = "scanner_unavailable"
	default:
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			status = 413
			code = "file_too_large"
		}
	}
	if status == 500 {
		h.log.Error("operation failed", "class", "internal")
	}
	respond(w, status, map[string]string{"error": code})
}

type fileInfo struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Size              int64     `json:"size"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	PasswordProtected bool      `json:"password_protected"`
	ScanStatus        string    `json:"scan_status"`
	Encryption        string    `json:"encryption"`
}

func info(m domain.File) fileInfo {
	return fileInfo{ID: m.ID, Name: m.Name, Size: m.Size, CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt, PasswordProtected: m.Protected(), ScanStatus: m.ScanStatus, Encryption: "server_side_aes_256_gcm"}
}
func (h *Handler) config(w http.ResponseWriter, r *http.Request) {
	c := h.s.Limits()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	ready := c.ScannerEnabled && h.s.Ready(ctx) == nil
	respond(w, 200, map[string]any{"antivirus_enabled": c.ScannerEnabled, "antivirus_ready": ready, "max_file_size": c.MaxSize, "default_ttl_seconds": int64(c.DefaultTTL.Seconds()), "max_ttl_seconds": int64(c.MaxTTL.Seconds()), "min_password_characters": 1, "max_password_characters": 32, "encryption": "server_side_aes_256_gcm"})
}
func (h *Handler) upload(w http.ResponseWriter, r *http.Request) {
	if !h.rate.allow("upload/"+clientIP(r.RemoteAddr), 10) {
		h.limited(w)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/octet-stream" {
		respond(w, 415, map[string]string{"error": "expected_octet_stream"})
		return
	}
	name, err := url.PathUnescape(r.Header.Get("X-File-Name"))
	if err != nil {
		h.failure(w, domain.ErrInvalid)
		return
	}
	password, err := url.PathUnescape(r.Header.Get("X-File-Password"))
	if err != nil {
		h.failure(w, domain.ErrInvalid)
		return
	}
	var ttl time.Duration
	if value := r.Header.Get("X-Expires-In"); value != "" {
		seconds, err := strconv.ParseInt(value, 10, 64)
		if err != nil || seconds < 60 || seconds > int64(h.s.Limits().MaxTTL.Seconds()) {
			h.failure(w, domain.ErrInvalid)
			return
		}
		ttl = time.Duration(seconds) * time.Second
	}
	if r.ContentLength > h.s.Limits().MaxSize {
		h.failure(w, domain.ErrTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.s.Limits().MaxSize)
	created, err := h.s.Upload(r.Context(), app.Upload{Name: name, Password: password, TTL: ttl, Body: r.Body})
	if err != nil {
		h.failure(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/files/"+created.File.ID)
	respond(w, 201, struct {
		File        fileInfo `json:"file"`
		ShareURL    string   `json:"share_url"`
		DeleteToken string   `json:"delete_token"`
	}{info(created.File), h.baseURL + "/f/" + created.File.ID, created.DeleteToken})
}
func (h *Handler) metadata(w http.ResponseWriter, r *http.Request) {
	m, err := h.s.Metadata(r.PathValue("id"))
	if err != nil {
		h.failure(w, err)
		return
	}
	respond(w, 200, info(m))
}
func (h *Handler) unlock(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.rate.allow("unlock-ip/"+clientIP(r.RemoteAddr), 10) || !h.rate.allow("unlock-file/"+id, 10) {
		h.limited(w)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		respond(w, 415, map[string]string{"error": "expected_json"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var body struct {
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&body); err != nil {
		h.failure(w, domain.ErrInvalid)
		return
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		h.failure(w, domain.ErrInvalid)
		return
	}
	access, err := h.s.Unlock(r.Context(), id, body.Password)
	if err != nil {
		h.failure(w, err)
		return
	}
	respond(w, 200, access)
}
func bearer(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(header, "Bearer ")
}
func (h *Handler) download(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		respond(w, 405, map[string]string{"error": "head_not_supported"})
		return
	}
	d, err := h.s.Download(r.Context(), r.PathValue("id"), bearer(r))
	if err != nil {
		h.failure(w, err)
		return
	}
	defer d.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": d.File.Name}))
	w.Header().Set("Content-Length", strconv.FormatInt(d.File.Size, 10))
	if _, err = io.Copy(w, d.Body); err != nil {
		h.log.Debug("download interrupted")
	}
}
func (h *Handler) remove(w http.ResponseWriter, r *http.Request) {
	if err := h.s.Delete(r.PathValue("id"), bearer(r)); err != nil {
		h.failure(w, err)
		return
	}
	w.WriteHeader(204)
}

func (h *Handler) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := h.s.Ready(ctx); err != nil {
		respond(w, 503, map[string]string{"status": "unavailable", "antivirus": "unavailable"})
		return
	}
	state := "disabled"
	if h.s.Limits().ScannerEnabled {
		state = "ready"
	}
	respond(w, 200, map[string]string{"status": "ok", "antivirus": state})
}
