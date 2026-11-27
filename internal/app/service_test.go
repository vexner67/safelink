package app

import (
	"bytes"
	"context"
	"errors"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/domain"
	"github.com/vexner67/safelink/internal/scanner"
	"github.com/vexner67/safelink/internal/storage"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type failingScanner struct{ err error }

func (f failingScanner) Scan(context.Context, string) (string, error) { return "", f.err }
func makeService(t *testing.T, scan Scanner) (*Service, *storage.Disk) {
	t.Helper()
	root := t.TempDir()
	os.Chmod(root, 0700)
	disk, err := storage.New(root, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	vault, _ := cryptobox.New(cryptobox.Random(32))
	s, err := New(disk, vault, scan, disk.Temp, cryptobox.ID, Config{MaxSize: 4096, MaxTTL: time.Hour, DefaultTTL: time.Hour, TokenTTL: time.Minute, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	return s, disk
}
func TestExpiryAndGrants(t *testing.T) {
	s, _ := makeService(t, scanner.Disabled{})
	now := time.Now()
	s.now = func() time.Time { return now }
	ctx := context.Background()
	in := Upload{Name: "x.bin", Password: "correct horse battery staple", Body: bytes.NewReader([]byte("secret"))}
	created, err := s.Upload(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	access, err := s.Unlock(ctx, created.File.ID, in.Password)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Upload(ctx, Upload{Name: "y.bin", Password: in.Password, Body: bytes.NewReader(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Download(ctx, other.File.ID, access.Token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatal("cross-file grant", err)
	}
	now = now.Add(2 * time.Minute)
	if _, err = s.Download(ctx, created.File.ID, access.Token); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatal("expired grant", err)
	}
	now = now.Add(time.Hour)
	if _, err = s.Metadata(created.File.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("expired file", err)
	}
	if err = s.Cleanup(); err != nil {
		t.Fatal(err)
	}
}
func TestScannerFailsClosed(t *testing.T) {
	for _, failure := range []error{domain.ErrInfected, domain.ErrScan} {
		s, d := makeService(t, failingScanner{failure})
		_, err := s.Upload(context.Background(), Upload{Name: "virus.bin", Body: bytes.NewReader([]byte("test"))})
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(diskFiles(d))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatal("published failed scan")
		}
	}
}

// Derive the private root from a temporary file; the repository does not expose paths.
func diskFiles(d *storage.Disk) string {
	f, _ := d.Temp()
	defer discard(f)
	return filepath.Join(filepath.Dir(filepath.Dir(f.Name())), "files")
}
func TestConcurrentOperationsBounded(t *testing.T) {
	s, _ := makeService(t, scanner.Disabled{})
	ctx := context.Background()
	created, err := s.Upload(ctx, Upload{Name: "x", Body: bytes.NewReader([]byte("data"))})
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Download(ctx, created.File.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Download(ctx, created.File.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Download(ctx, created.File.ID, ""); !errors.Is(err, domain.ErrBusy) {
		t.Fatal("concurrency gate", err)
	}
	a.Close()
	b.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d, err := s.Download(ctx, created.File.ID, ""); err == nil {
				d.Close()
			} else if !errors.Is(err, domain.ErrBusy) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
func TestTamperedBlobDoesNotDownload(t *testing.T) {
	s, disk := makeService(t, scanner.Disabled{})
	ctx := context.Background()
	created, err := s.Upload(ctx, Upload{Name: "x", Body: bytes.NewReader([]byte("data"))})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := disk.Temp()
	defer discard(f)
	root := filepath.Dir(filepath.Dir(f.Name()))
	blob := filepath.Join(root, "files", created.File.ID, "blob")
	data, err := os.ReadFile(blob)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(blob, data, 0600); err != nil {
		t.Fatal(err)
	}
	if d, err := s.Download(ctx, created.File.ID, ""); err == nil {
		d.Close()
		t.Fatal("tampered download")
	}
}

func TestDisabledScannerNeedsOnlyCiphertextTemp(t *testing.T) {
	s, d := makeService(t, scanner.Disabled{})
	calls := 0
	s.temp = func() (*os.File, error) { calls++; return d.Temp() }
	created, err := s.Upload(context.Background(), Upload{Name: "test.bin", Body: bytes.NewReader([]byte("test"))})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("unexpected plaintext spool", calls)
	}
	download, err := s.Download(context.Background(), created.File.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	download.Close()
	closed := make(chan struct{})
	go func() { download.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("double close blocked")
	}
}

type unavailableScanner struct{}

func (unavailableScanner) Ready(context.Context) error                  { return domain.ErrScan }
func (unavailableScanner) Scan(context.Context, string) (string, error) { return "", domain.ErrScan }

type observedReader struct{ read bool }

func (r *observedReader) Read(p []byte) (int, error) { r.read = true; return 0, io.EOF }
func TestUnavailableScannerRejectsBeforeBody(t *testing.T) {
	s, _ := makeService(t, unavailableScanner{})
	body := &observedReader{}
	if _, err := s.Upload(context.Background(), Upload{Name: "test.bin", Body: body}); !errors.Is(err, domain.ErrScan) {
		t.Fatal(err)
	}
	if body.read {
		t.Fatal("read body despite unavailable antivirus")
	}
}

func TestPasswordCharacterLimits(t *testing.T) {
	for _, tc := range []struct {
		name, password string
		valid          bool
	}{
		{"unprotected", "", true},
		{"single", "я", true},
		{"ascii boundary", strings.Repeat("x", 32), true},
		{"unicode boundary", strings.Repeat("🗝", 32), true},
		{"too long", strings.Repeat("x", 33), false},
		{"unicode too long", strings.Repeat("я", 33), false},
		{"invalid UTF-8", string([]byte{0xff}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validPassword(tc.password); got != tc.valid {
				t.Fatalf("validPassword = %v, want %v", got, tc.valid)
			}
		})
	}
}
