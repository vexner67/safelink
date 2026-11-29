package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/domain"
	"github.com/vexner67/safelink/internal/storage"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func makeService(t *testing.T) (*Service, *storage.Disk) {
	t.Helper()
	root := t.TempDir()
	os.Chmod(root, 0700)
	disk, err := storage.New(root, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	vault, _ := cryptobox.New(cryptobox.Random(32))
	s, err := New(disk, vault, disk.Temp, cryptobox.ID, Config{MaxSize: 4096, MaxTTL: time.Hour, DefaultTTL: time.Hour, TokenTTL: time.Minute, Concurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	return s, disk
}
func TestExpiryAndGrants(t *testing.T) {
	s, _ := makeService(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	ctx := context.Background()
	in := legacyInput{Name: "x.bin", Password: "correct horse battery staple", Body: bytes.NewReader([]byte("secret"))}
	created, err := legacyUpload(s, ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	access, err := s.Unlock(ctx, created.File.ID, in.Password)
	if err != nil {
		t.Fatal(err)
	}
	other, err := legacyUpload(s, ctx, legacyInput{Name: "y.bin", Password: in.Password, Body: bytes.NewReader(nil)})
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

// Derive the private root from a temporary file; the repository does not expose paths.
func diskFiles(d *storage.Disk) string {
	f, _ := d.Temp()
	defer discard(f)
	return filepath.Join(filepath.Dir(filepath.Dir(f.Name())), "files")
}
func TestConcurrentOperationsBounded(t *testing.T) {
	s, _ := makeService(t)
	ctx := context.Background()
	created, err := legacyUpload(s, ctx, legacyInput{Name: "x", Body: bytes.NewReader([]byte("data"))})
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
	s, disk := makeService(t)
	ctx := context.Background()
	created, err := legacyUpload(s, ctx, legacyInput{Name: "x", Body: bytes.NewReader([]byte("data"))})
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

// Fixtures exercise compatibility with files stored before browser encryption.
type legacyInput struct {
	Name, Password string
	Body           *bytes.Reader
}

func legacyUpload(s *Service, ctx context.Context, in legacyInput) (Created, error) {
	id, secret := s.randomID(), s.randomID()
	key, envelope, err := s.vault.NewKey(id, in.Password)
	if err != nil {
		return Created{}, err
	}
	defer clear(key)
	f, err := s.temp()
	if err != nil {
		return Created{}, err
	}
	defer discard(f)
	size := in.Body.Size()
	if err = s.vault.Encrypt(f, in.Body, key, id); err != nil {
		return Created{}, err
	}
	if _, err = f.Seek(0, 0); err != nil {
		return Created{}, err
	}
	hash := sha256.Sum256([]byte(secret))
	now := s.now()
	m := domain.File{ID: id, Name: in.Name, Size: size, CreatedAt: now, ExpiresAt: now.Add(s.cfg.DefaultTTL), Envelope: envelope, DeleteHash: hash[:]}
	if err = s.repo.Put(m, f); err != nil {
		return Created{}, err
	}
	return Created{File: m, DeleteToken: secret}, nil
}
