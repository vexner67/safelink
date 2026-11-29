package storage

import (
	"bytes"
	"errors"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/domain"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPersistenceAndLimits(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := New(root, 10, 2); err == nil {
		other.Close()
		t.Fatal("missing lock")
	}
	m := domain.File{ID: cryptobox.ID(), ExpiresAt: time.Now().Add(time.Hour)}
	if err = d.Put(m, bytes.NewReader([]byte("hello"))); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Get("../../etc/passwd"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("traversal")
	}
	d.Close()
	d, err = New(root, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err = d.Get(m.ID); err != nil {
		t.Fatal("restart", err)
	}
	other := m
	other.ID = cryptobox.ID()
	if err = d.Put(other, bytes.NewReader(make([]byte, 6))); !errors.Is(err, domain.ErrQuota) {
		t.Fatal("quota", err)
	}
	if err = d.Cleanup(time.Now().Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Get(m.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("expiry", err)
	}
	if err = d.Put(other, bytes.NewReader(make([]byte, 10))); err != nil {
		t.Fatal("reclaimed quota", err)
	}
}

func TestKeyIdentity(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	key := make([]byte, 32)
	if err = d.BindIdentity(key); err != nil {
		t.Fatal(err)
	}
	if err = d.BindIdentity(key); err != nil {
		t.Fatal(err)
	}
	key[0] = 1
	if d.BindIdentity(key) == nil {
		t.Fatal("accepted different key")
	}
}

type pausedReader struct {
	started chan struct{}
	resume  chan struct{}
}

func (r *pausedReader) Read(p []byte) (int, error) { close(r.started); <-r.resume; return 0, io.EOF }
func TestSlowCopyDoesNotBlockMetadata(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m := domain.File{ID: cryptobox.ID()}
	if err = d.Put(m, bytes.NewReader([]byte("existing"))); err != nil {
		t.Fatal(err)
	}
	reader := &pausedReader{started: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- d.Put(domain.File{ID: cryptobox.ID()}, reader) }()
	<-reader.started
	read := make(chan error, 1)
	go func() { _, err := d.Get(m.ID); read <- err }()
	select {
	case err = <-read:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		close(reader.resume)
		<-done
		t.Fatal("metadata blocked behind upload")
	}
	close(reader.resume)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
func TestPublishTransfersOwnershipAndEnforcesConcurrentQuota(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := d.Temp()
			if err != nil {
				results <- err
				return
			}
			defer f.Close()
			defer os.Remove(f.Name())
			if _, err = f.Write(make([]byte, 60)); err != nil {
				results <- err
				return
			}
			results <- d.Publish(domain.File{ID: cryptobox.ID()}, f.Name())
		}()
	}
	wg.Wait()
	close(results)
	ok, quota := 0, 0
	for err := range results {
		if err == nil {
			ok++
		} else if errors.Is(err, domain.ErrQuota) {
			quota++
		} else {
			t.Fatal(err)
		}
	}
	if ok != 1 || quota != 1 {
		t.Fatal(ok, quota)
	}
	external, err := os.CreateTemp(t.TempDir(), "foreign")
	if err != nil {
		t.Fatal(err)
	}
	defer external.Close()
	if err = d.Publish(domain.File{ID: cryptobox.ID()}, external.Name()); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal("accepted external staging", err)
	}
}

func TestMetadataIndexDoesNotExposeMutableSlices(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m := domain.File{ID: cryptobox.ID(), Envelope: domain.Envelope{Wrapped: []byte{1}}, DeleteHash: []byte{2}}
	if err = d.Put(m, bytes.NewReader([]byte("data"))); err != nil {
		t.Fatal(err)
	}
	m.Envelope.Wrapped[0] = 9
	got, err := d.Get(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	got.DeleteHash[0] = 9
	again, err := d.Get(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.Envelope.Wrapped[0] != 1 || again.DeleteHash[0] != 2 {
		t.Fatal("metadata alias escaped")
	}
}
func TestLowerFileLimitFailsWithoutDroppingData(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = d.Put(domain.File{ID: cryptobox.ID()}, bytes.NewReader([]byte("data"))); err != nil {
			t.Fatal(err)
		}
	}
	d.Close()
	if other, err := New(root, 100, 1); err == nil {
		other.Close()
		t.Fatal("ignored index bound")
	}
	d, err = New(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if d.count != 2 {
		t.Fatal("data lost")
	}
}

func TestFailedPublishConsumesOwnedSource(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	d, err := New(root, 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := d.Temp()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write([]byte("too large"))
	if err = d.Publish(domain.File{ID: cryptobox.ID()}, f.Name()); !errors.Is(err, domain.ErrQuota) {
		t.Fatal(err)
	}
	if _, err = os.Stat(f.Name()); !os.IsNotExist(err) {
		t.Fatal("owned ciphertext leaked", err)
	}
}

func TestRecoveryCapsulePersistsAcrossRestart(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	disk, err := New(root, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	m := domain.File{ID: "abcdefghijklmnopqrstuvwxyz123456", Size: 1, ClientEncrypted: true, RecoveryCapsule: "opaque-password-encrypted-capsule"}
	if err = disk.Put(m, strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	disk.Close()
	disk, err = New(root, 1<<20, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	actual, err := disk.Get(m.ID)
	if err != nil || actual.RecoveryCapsule != m.RecoveryCapsule {
		t.Fatal("capsule lost on restart", err)
	}
	if err = disk.Delete(m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = disk.Get(m.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal("deleted capsule survives", err)
	}
}
