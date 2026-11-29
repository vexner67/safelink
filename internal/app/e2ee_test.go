package app

import (
	"bytes"
	"context"
	"errors"
	"github.com/vexner67/safelink/internal/domain"
	"io"
	"testing"
	"time"
)

func TestE2EERequiresNoServerVault(t *testing.T) {
	s, disk := makeService(t)
	s.vault = nil
	ctx := context.Background()
	now := time.Now()
	s.now = func() time.Time { return now }
	payload := append([]byte(CiphertextMagic), bytes.Repeat([]byte{0x89}, 64)...)
	c, err := s.Upload(ctx, Upload{Body: bytes.NewReader(payload)})
	if err != nil {
		t.Fatal(err)
	}
	if !c.File.ClientEncrypted || c.File.Name != "" || len(c.File.Envelope.Wrapped) != 0 {
		t.Fatal("unexpected server secrets")
	}
	if disk.HasLegacyFiles() {
		t.Fatal("E2EE mistaken for legacy")
	}
	stored, err := disk.Open(c.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	actual, _ := io.ReadAll(stored)
	stored.Close()
	if !bytes.Equal(actual, payload) {
		t.Fatal("ciphertext changed")
	}
	d, err := s.Download(ctx, c.File.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	actual, _ = io.ReadAll(d.Body)
	d.Close()
	d.Close()
	if !bytes.Equal(actual, payload) {
		t.Fatal("ciphertext download mismatch")
	}
	if _, err = s.Unlock(ctx, c.File.ID, "password"); !errors.Is(err, domain.ErrInvalid) {
		t.Fatal("server unlock accepted", err)
	}
	if err = s.Delete(c.File.ID, "wrong"); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if _, err = s.Metadata(c.File.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if err = s.Cleanup(); err != nil {
		t.Fatal(err)
	}
}
func TestRejectInvalidOrOversizeCiphertext(t *testing.T) {
	s, _ := makeService(t)
	for _, body := range [][]byte{nil, []byte("plaintext"), []byte(CiphertextMagic)} {
		if _, err := s.Upload(context.Background(), Upload{Body: bytes.NewReader(body)}); !errors.Is(err, domain.ErrInvalid) {
			t.Fatal("invalid container accepted", err)
		}
	}
	body := append([]byte(CiphertextMagic), make([]byte, s.cfg.MaxSize+CiphertextOverhead+1-int64(len(CiphertextMagic)))...)
	if _, err := s.Upload(context.Background(), Upload{Body: bytes.NewReader(body)}); !errors.Is(err, domain.ErrTooLarge) {
		t.Fatal(err)
	}
}
