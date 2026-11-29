// Package app coordinates sharing use cases through ports owned by the application.
package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vexner67/safelink/internal/domain"
)

type Vault interface {
	NewKey(string, string) ([]byte, domain.Envelope, error)
	OpenKey(string, string, domain.Envelope) ([]byte, error)
	Encrypt(io.Writer, io.Reader, []byte, string) error
	Decrypt(io.Writer, io.Reader, []byte, string, int64) error
	SealToken([]byte) (string, error)
	OpenToken(string) ([]byte, error)
}
type TempFactory func() (*os.File, error)
type Config struct {
	MaxSize                      int64
	MaxTTL, DefaultTTL, TokenTTL time.Duration
	Concurrency                  int
}
type Service struct {
	repo     domain.Repository
	vault    Vault
	temp     TempFactory
	randomID func() string
	cfg      Config
	gate     chan struct{}
	now      func() time.Time
}

func New(repo domain.Repository, vault Vault, temp TempFactory, randomID func() string, cfg Config) (*Service, error) {
	if cfg.MaxSize <= 0 || cfg.MaxSize > 1<<40 || cfg.MaxTTL <= 0 || cfg.DefaultTTL <= 0 || cfg.DefaultTTL > cfg.MaxTTL || cfg.TokenTTL <= 0 || cfg.Concurrency <= 0 {
		return nil, errors.New("invalid application configuration")
	}
	return &Service{repo: repo, vault: vault, temp: temp, randomID: randomID, cfg: cfg, gate: make(chan struct{}, cfg.Concurrency), now: time.Now}, nil
}
func (s *Service) acquire() error {
	select {
	case s.gate <- struct{}{}:
		return nil
	default:
		return domain.ErrBusy
	}
}
func (s *Service) release()       { <-s.gate }
func (s *Service) Limits() Config { return s.cfg }

// CiphertextOverhead bounds the encrypted name/size header, nonce and authentication tag.
const CiphertextOverhead int64 = 16384
const CiphertextMagic = "SLENC001"
const ClientEncryption = "e2ee_aes_256_gcm_v1"

type Upload struct {
	TTL             time.Duration
	Body            io.Reader
	RecoveryID      string
	RecoveryCapsule string
}
type Created struct {
	File        domain.File
	DeleteToken string
}

func discard(f *os.File) { f.Close(); os.Remove(f.Name()) }

// StagedPublisher takes ownership of a valid completed ciphertext file, including on failure.
// Other repositories continue to support the generic Reader-based domain port.
type StagedPublisher interface {
	Publish(domain.File, string) error
}

// Upload accepts only the browser-encrypted container, never plaintext or passwords.
func (s *Service) Upload(ctx context.Context, in Upload) (Created, error) {
	var result Created
	if in.Body == nil || !validRecovery(in.RecoveryID, in.RecoveryCapsule) {
		return result, domain.ErrInvalid
	}
	if in.TTL == 0 {
		in.TTL = s.cfg.DefaultTTL
	}
	if in.TTL < time.Minute || in.TTL > s.cfg.MaxTTL {
		return result, domain.ErrInvalid
	}
	if err := s.acquire(); err != nil {
		return result, err
	}
	defer s.release()
	source := &contextReader{ctx: ctx, r: in.Body}
	header := make([]byte, len(CiphertextMagic))
	if _, err := io.ReadFull(source, header); err != nil || string(header) != CiphertextMagic {
		return result, domain.ErrInvalid
	}
	counted := &countingReader{r: io.LimitReader(io.MultiReader(bytes.NewReader(header), source), s.cfg.MaxSize+CiphertextOverhead+1)}
	encrypted, err := s.temp()
	if err != nil {
		return result, err
	}
	transferred := false
	defer func() {
		if transferred {
			encrypted.Close()
		} else {
			discard(encrypted)
		}
	}()
	if _, err = io.Copy(encrypted, counted); err != nil {
		return result, err
	}
	if counted.n > s.cfg.MaxSize+CiphertextOverhead {
		return result, domain.ErrTooLarge
	}
	if counted.n < 40 {
		return result, domain.ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	id, secret := s.randomID(), s.randomID()
	if in.RecoveryID != "" {
		id = in.RecoveryID
	}
	hash := sha256.Sum256([]byte(secret))
	now := s.now().UTC()
	m := domain.File{ID: id, Size: counted.n, CreatedAt: now, ExpiresAt: now.Add(in.TTL), ClientEncrypted: true, RecoveryCapsule: in.RecoveryCapsule, DeleteHash: hash[:]}
	if publisher, ok := s.repo.(StagedPublisher); ok {
		transferred = true
		err = publisher.Publish(m, encrypted.Name())
	} else {
		if _, err = encrypted.Seek(0, 0); err == nil {
			err = s.repo.Put(m, encrypted)
		}
	}
	if err != nil {
		return result, err
	}
	return Created{File: m, DeleteToken: secret}, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}
func (s *Service) Metadata(id string) (domain.File, error) {
	m, err := s.repo.Get(id)
	if err != nil {
		return m, err
	}
	if !s.now().Before(m.ExpiresAt) {
		return domain.File{}, domain.ErrNotFound
	}
	return m, nil
}

type grant struct {
	ID      string `json:"id"`
	Key     []byte `json:"key"`
	Expires int64  `json:"expires"`
}
type Access struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Service) Unlock(ctx context.Context, id, password string) (Access, error) {
	var result Access
	if len(password) > 256 {
		return result, domain.ErrInvalid
	}
	if err := s.acquire(); err != nil {
		return result, err
	}
	defer s.release()
	m, err := s.Metadata(id)
	if err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if m.ClientEncrypted {
		return result, domain.ErrInvalid
	}
	key, err := s.vault.OpenKey(id, password, m.Envelope)
	if err != nil {
		return result, domain.ErrUnauthorized
	}
	defer clear(key)
	expiry := s.now().Add(s.cfg.TokenTTL)
	if m.ExpiresAt.Before(expiry) {
		expiry = m.ExpiresAt
	}
	data, err := json.Marshal(grant{ID: id, Key: key, Expires: expiry.Unix()})
	if err != nil {
		return result, err
	}
	defer clear(data)
	token, err := s.vault.SealToken(data)
	return Access{Token: token, ExpiresAt: expiry}, err
}

// Download holds one operation slot until Close, bounding both temporary disk and slow clients.
type Download struct {
	File    domain.File
	Body    *os.File
	release func()
	once    sync.Once
}

func (d *Download) Close() { d.once.Do(func() { discard(d.Body); d.release() }) }
func (s *Service) Download(ctx context.Context, id, token string) (*Download, error) {
	if err := s.acquire(); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.release()
		}
	}()
	m, err := s.Metadata(id)
	if err != nil {
		return nil, err
	}
	if m.ClientEncrypted {
		blob, err := s.repo.Open(id)
		if err != nil {
			return nil, err
		}
		defer blob.Close()
		encrypted, err := s.temp()
		if err != nil {
			return nil, err
		}
		ready := false
		defer func() {
			if !ready {
				discard(encrypted)
			}
		}()
		n, err := io.Copy(encrypted, &contextReader{ctx: ctx, r: io.LimitReader(blob, m.Size+1)})
		if err != nil {
			return nil, err
		}
		if n != m.Size {
			return nil, errors.New("ciphertext size mismatch")
		}
		if _, err = s.Metadata(id); err != nil {
			return nil, err
		}
		if _, err = encrypted.Seek(0, 0); err != nil {
			return nil, err
		}
		ready = true
		ok = true
		return &Download{File: m, Body: encrypted, release: s.release}, nil
	}
	var key []byte
	if m.Protected() {
		data, err := s.vault.OpenToken(token)
		if err != nil {
			return nil, domain.ErrUnauthorized
		}
		defer clear(data)
		var g grant
		if json.Unmarshal(data, &g) != nil || g.ID != id || g.Expires <= s.now().Unix() || len(g.Key) != 32 {
			return nil, domain.ErrUnauthorized
		}
		key = g.Key
	} else {
		key, err = s.vault.OpenKey(id, "", m.Envelope)
		if err != nil {
			return nil, err
		}
	}
	defer clear(key)
	blob, err := s.repo.Open(id)
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	plain, err := s.temp()
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			discard(plain)
		}
	}()
	if err = s.vault.Decrypt(plain, &contextReader{ctx: ctx, r: blob}, key, id, m.Size); err != nil {
		return nil, err
	}
	info, err := plain.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() != m.Size {
		return nil, errors.New("size mismatch")
	}
	if _, err = plain.Seek(0, 0); err != nil {
		return nil, err
	}
	if _, err = s.Metadata(id); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ready = true
	ok = true
	return &Download{File: m, Body: plain, release: s.release}, nil
}
func (s *Service) Delete(id, token string) error {
	m, err := s.Metadata(id)
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(token))
	if token == "" || subtle.ConstantTimeCompare(hash[:], m.DeleteHash) != 1 {
		return domain.ErrUnauthorized
	}
	return s.repo.Delete(id)
}
func (s *Service) Cleanup() error { return s.repo.Cleanup(s.now()) }

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Recovery IDs and capsules are opaque browser-generated values. No password or key is accepted.
func validRecovery(id, capsule string) bool {
	if id == "" && capsule == "" {
		return true
	}
	rawID, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(rawID) != 24 || len(capsule) != 206 || !strings.HasPrefix(capsule, "1.") {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(capsule[2:])
	return err == nil && len(raw) == 153
}
func (s *Service) Recovery(id string) (string, error) {
	m, err := s.Metadata(id)
	if err != nil {
		return "", err
	}
	if !m.ClientEncrypted || m.RecoveryCapsule == "" {
		return "", domain.ErrNotFound
	}
	return m.RecoveryCapsule, nil
}
