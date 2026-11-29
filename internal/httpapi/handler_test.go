package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/vexner67/safelink/internal/app"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/storage"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	s, err := app.New(disk, vault, disk.Temp, cryptobox.ID, app.Config{MaxSize: 1024, MaxTTL: time.Hour, DefaultTTL: time.Hour, TokenTTL: time.Minute, Concurrency: 2})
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
	h := setup(t)
	payload := append([]byte(app.CiphertextMagic), bytes.Repeat([]byte{0x84}, 64)...)
	headers := map[string]string{"Content-Type": "application/octet-stream", "X-Safelink-Encryption": app.ClientEncryption}
	w := request(h, "POST", "/api/v1/files", payload, headers)
	expect(t, w, 201)
	var created struct {
		File        fileInfo `json:"file"`
		ShareURL    string   `json:"share_url"`
		DeleteToken string   `json:"delete_token"`
	}
	json.Unmarshal(w.Body.Bytes(), &created)
	if created.File.Encryption != app.ClientEncryption || created.File.Name != "" || created.File.PasswordProtected || strings.Contains(created.ShareURL, "#") {
		t.Fatal("server retained client data")
	}
	path := "/api/v1/files/" + created.File.ID
	w = request(h, "GET", path, nil, nil)
	expect(t, w, 200)
	for _, secret := range []string{"wrapped", "delete_hash", "scan_status"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("metadata leak", secret)
		}
	}
	expect(t, request(h, "POST", path+"/unlock", []byte(`{"password":"secret"}`), map[string]string{"Content-Type": "application/json"}), 400)
	w = request(h, "GET", path+"/download", nil, nil)
	expect(t, w, 200)
	if !bytes.Equal(w.Body.Bytes(), payload) || !strings.Contains(w.Header().Get("Content-Disposition"), "encrypted.safelink") {
		t.Fatal("ciphertext download mismatch")
	}
	expect(t, request(h, "DELETE", path, nil, map[string]string{"Authorization": "Bearer bad"}), 401)
	expect(t, request(h, "DELETE", path, nil, map[string]string{"Authorization": "Bearer " + created.DeleteToken}), 204)
	expect(t, request(h, "GET", path, nil, nil), 404)
}
func TestInputAndOrigin(t *testing.T) {
	h := setup(t)
	headers := map[string]string{"Content-Type": "application/octet-stream", "X-Safelink-Encryption": app.ClientEncryption}
	expect(t, request(h, "POST", "/api/v1/files", make([]byte, 1024+app.CiphertextOverhead+1), headers), 413)
	expect(t, request(h, "POST", "/api/v1/files", []byte("plaintext"), headers), 400)
	payload := append([]byte(app.CiphertextMagic), make([]byte, 64)...)
	headers["Origin"] = "https://evil.example"
	expect(t, request(h, "POST", "/api/v1/files", payload, headers), 403)
	delete(headers, "Origin")
	expect(t, request(h, "POST", "/api/v1/files", payload, headers), 201)
	expect(t, request(h, "POST", "/api/v1/files", payload, nil), 415)
	expect(t, request(h, "GET", "/api/v1/config?key=secret", nil, nil), 400)
	w := request(h, "GET", "/api/v1/config", nil, nil)
	expect(t, w, 200)
	if strings.Contains(w.Body.String(), "antivirus") {
		t.Fatal("removed feature in config")
	}
	expect(t, request(h, "GET", "/readyz", nil, nil), 200)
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
	r.Header.Set("X-Safelink-Encryption", app.ClientEncryption)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == 201 {
		t.Fatal("published canceled upload")
	}
}

func TestRejectClientSecretsInHeaders(t *testing.T) {
	for _, header := range []string{"X-File-Password", "X-File-Name"} {
		h := setup(t)
		payload := append([]byte(app.CiphertextMagic), make([]byte, 64)...)
		expect(t, request(h, "POST", "/api/v1/files", payload, map[string]string{"Content-Type": "application/octet-stream", "X-Safelink-Encryption": app.ClientEncryption, header: "private value"}), 400)
	}
}

func TestRecoveryLifecycleAndValidation(t *testing.T) {
	h := setup(t)
	id := "abcdefghijklmnopqrstuvwxyz123456"
	capsule := "1." + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x8d}, 153))
	payload := append([]byte(app.CiphertextMagic), bytes.Repeat([]byte{0x84}, 64)...)
	headers := map[string]string{"Content-Type": "application/octet-stream", "X-Safelink-Encryption": app.ClientEncryption, "X-Recovery-ID": id, "X-Recovery-Capsule": capsule}
	for _, pair := range [][2]string{{id, ""}, {"", capsule}, {"bad", capsule}, {id, capsule[:len(capsule)-1]}, {id, "1." + strings.Repeat("#", 204)}, {id, "#v=1&k=secret"}} {
		headers["X-Recovery-ID"], headers["X-Recovery-Capsule"] = pair[0], pair[1]
		expect(t, request(h, "POST", "/api/v1/files", payload, headers), 400)
	}
	headers["X-Recovery-ID"], headers["X-Recovery-Capsule"] = id, capsule
	w := request(h, "POST", "/api/v1/files", payload, headers)
	expect(t, w, 201)
	var created struct {
		DeleteToken string `json:"delete_token"`
	}
	json.Unmarshal(w.Body.Bytes(), &created)
	path := "/api/v1/files/" + id
	expect(t, request(h, "POST", "/api/v1/files", payload, headers), 409)
	w = request(h, "GET", path, nil, nil)
	expect(t, w, 200)
	if strings.Contains(w.Body.String(), capsule) || strings.Contains(w.Body.String(), "recovery_capsule") {
		t.Fatal("capsule leaked into public metadata")
	}
	w = request(h, "GET", path+"/recovery", nil, nil)
	expect(t, w, 200)
	var opened map[string]string
	json.Unmarshal(w.Body.Bytes(), &opened)
	if opened["capsule"] != capsule {
		t.Fatal("capsule changed")
	}
	expect(t, request(h, "DELETE", path, nil, map[string]string{"Authorization": "Bearer " + created.DeleteToken}), 204)
	expect(t, request(h, "GET", path+"/recovery", nil, nil), 404)
	expect(t, request(h, "GET", "/api/v1/files/invalid/recovery", nil, nil), 404)
}
func TestRecoveryLookupRateLimit(t *testing.T) {
	h := setup(t)
	for i := 0; i < 10; i++ {
		expect(t, request(h, "GET", "/api/v1/files/abcdefghijklmnopqrstuvwxyz123456/recovery", nil, nil), 404)
	}
	expect(t, request(h, "GET", "/api/v1/files/abcdefghijklmnopqrstuvwxyz123456/recovery", nil, nil), 429)
}
