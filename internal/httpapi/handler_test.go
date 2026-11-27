package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/vexner67/safelink/internal/app"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/scanner"
	"github.com/vexner67/safelink/internal/storage"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func setup(t *testing.T) http.Handler {
	t.Helper()
	root := t.TempDir()
	os.Chmod(root, 0700)
	disk, err := storage.New(root, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	vault, _ := cryptobox.New(cryptobox.Random(32))
	s, err := app.New(disk, vault, scanner.Disabled{}, disk.Temp, cryptobox.ID, app.Config{MaxSize: 1024, MaxTTL: time.Hour, DefaultTTL: time.Hour, TokenTTL: time.Minute, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(s, "http://localhost:8080", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func request(h http.Handler, method, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func expect(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("want %d got %d: %s", status, w.Code, w.Body.String())
	}
}
func TestSharingLifecycle(t *testing.T) {
	for _, password := range []string{"", "correct horse battery staple"} {
		t.Run(password, func(t *testing.T) {
			h := setup(t)
			data := []byte{0, 255, 1, 2, 0, 10}
			headers := map[string]string{"Content-Type": "application/octet-stream", "X-File-Name": "%D1%84%D0%B0%D0%B9%D0%BB.bin", "X-File-Password": password}
			w := request(h, "POST", "/api/v1/files", data, headers)
			expect(t, w, 201)
			var created struct {
				File        fileInfo `json:"file"`
				ShareURL    string   `json:"share_url"`
				DeleteToken string   `json:"delete_token"`
			}
			json.Unmarshal(w.Body.Bytes(), &created)
			if !strings.HasSuffix(created.ShareURL, "/f/"+created.File.ID) || created.File.ScanStatus != "not_scanned" {
				t.Fatal("invalid upload response")
			}
			path := "/api/v1/files/" + created.File.ID
			w = request(h, "GET", path, nil, nil)
			expect(t, w, 200)
			if strings.Contains(w.Body.String(), "wrapped") || strings.Contains(w.Body.String(), "delete_hash") {
				t.Fatal("metadata leak")
			}
			var token string
			if password != "" {
				expect(t, request(h, "GET", path+"/download", nil, nil), 401)
				expect(t, request(h, "POST", path+"/unlock", []byte(`{"password":"wrong"}`), map[string]string{"Content-Type": "application/json"}), 401)
				w = request(h, "POST", path+"/unlock", []byte(`{"password":"`+password+`"}`), map[string]string{"Content-Type": "application/json"})
				expect(t, w, 200)
				var access app.Access
				json.Unmarshal(w.Body.Bytes(), &access)
				token = access.Token
			}
			w = request(h, "GET", path+"/download", nil, map[string]string{"Authorization": "Bearer " + token})
			expect(t, w, 200)
			if !bytes.Equal(w.Body.Bytes(), data) || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("unsafe or incorrect download")
			}
			expect(t, request(h, "DELETE", path, nil, map[string]string{"Authorization": "Bearer bad"}), 401)
			expect(t, request(h, "DELETE", path, nil, map[string]string{"Authorization": "Bearer " + created.DeleteToken}), 204)
			expect(t, request(h, "GET", path+"/download", nil, map[string]string{"Authorization": "Bearer " + token}), 404)
		})
	}
}
func TestInputAndOrigin(t *testing.T) {
	h := setup(t)
	headers := map[string]string{"Content-Type": "application/octet-stream", "X-File-Name": "a.bin"}
	expect(t, request(h, "POST", "/api/v1/files", make([]byte, 1025), headers), 413)
	headers["X-File-Name"] = "..%2Fsecret"
	expect(t, request(h, "POST", "/api/v1/files", nil, headers), 400)
	headers["X-File-Name"] = "a.bin"
	headers["X-File-Password"] = strings.Repeat("x", 33)
	expect(t, request(h, "POST", "/api/v1/files", nil, headers), 400)
	headers["X-File-Password"] = ""
	headers["Origin"] = "https://evil.example"
	expect(t, request(h, "POST", "/api/v1/files", nil, headers), 403)
	delete(headers, "Origin")
	expect(t, request(h, "POST", "/api/v1/files", nil, headers), 201)
	expect(t, request(h, "POST", "/api/v1/files", nil, nil), 415)
	expect(t, request(h, "GET", "/api/v1/config?password=secret", nil, nil), 400)
}
func TestRateBounded(t *testing.T) {
	l := limiter{entries: make(map[string]bucket)}
	for i := 0; i < 10; i++ {
		if !l.allow("key", 10) {
			t.Fatal("early limit")
		}
	}
	if l.allow("key", 10) {
		t.Fatal("missing limit")
	}
	if clientIP("[2001:db8::1234]:42") != "2001:db8::/64" {
		t.Fatal("IPv6 grouping")
	}
}
func TestCancelledContext(t *testing.T) {
	h := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("POST", "/api/v1/files", strings.NewReader("x")).WithContext(ctx)
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-File-Name", "x")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == 201 {
		t.Fatal("published canceled upload")
	}
}

func TestEncodedUnicodePassword(t *testing.T) {
	h := setup(t)
	password := "надёжный пароль % 123"
	w := request(h, "POST", "/api/v1/files", []byte("data"), map[string]string{"Content-Type": "application/octet-stream", "X-File-Name": "x.bin", "X-File-Password": url.PathEscape(password)})
	expect(t, w, 201)
	var created struct {
		File fileInfo `json:"file"`
	}
	json.Unmarshal(w.Body.Bytes(), &created)
	body, _ := json.Marshal(map[string]string{"password": password})
	expect(t, request(h, "POST", "/api/v1/files/"+created.File.ID+"/unlock", body, map[string]string{"Content-Type": "application/json"}), 200)
}
