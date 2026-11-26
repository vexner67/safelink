package web

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRoutesAndPolicy(t *testing.T) {
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		w.WriteHeader(204)
	})
	h := New(backend, true)
	for _, test := range []struct {
		path    string
		status  int
		content string
	}{{"/", 200, "text/html"}, {"/f/abcdefghijklmnopqrstuvwxyz123456", 200, "text/html"}, {"/f/invalid", 404, "text/html"}, {"/unknown", 404, "text/html"}, {"/assets/styles.css", 404, "text/plain"}, {"/assets/main.js", 200, "javascript"}, {"/assets/fonts/manrope-variable.woff2", 404, "text/plain"}, {"/assets/", 404, "text/plain"}, {"/assets/index.html", 404, "text/plain"}, {"/assets/missing.js", 404, "text/plain"}, {"/api/v1/config", 204, ""}, {"/healthz", 204, ""}} {
		t.Run(test.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", test.path, nil)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			h.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatal(w.Code, w.Body.String())
			}
			if !strings.Contains(w.Header().Get("Content-Type"), test.content) {
				t.Fatal(w.Header())
			}
			policy := w.Header().Get("Content-Security-Policy")
			if strings.Contains(policy, "unsafe-inline") {
				t.Fatal("inline policy")
			}
			if w.Header().Get("Strict-Transport-Security") == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("security headers")
			}
			if test.path == "/" && !strings.Contains(policy, "script-src 'self'") {
				t.Fatal("UI scripts blocked")
			}
			if test.path == "/api/v1/config" && !strings.Contains(policy, "sandbox") {
				t.Fatal("API policy changed")
			}
		})
	}
}
func TestNoForbiddenCopy(t *testing.T) {
	err := fs.WalkDir(assets, "assets", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || (!strings.HasSuffix(path, ".html") && !strings.HasSuffix(path, ".js")) {
			return nil
		}
		data, err := assets.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.ContainsAny(string(data), "ёЁ") {
			t.Errorf("forbidden copy in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
