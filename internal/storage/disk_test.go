package storage

import (
	"bytes"
	"errors"
	"github.com/vexner67/safelink/internal/cryptobox"
	"github.com/vexner67/safelink/internal/domain"
	"os"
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
