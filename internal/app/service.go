// Package app coordinates sharing use cases through ports owned by the application.
package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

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
type Scanner interface {
	Scan(context.Context, string) (string, error)
}
type TempFactory func() (*os.File, error)
type Config struct {
	ScannerEnabled               bool
	MaxSize                      int64
	MaxTTL, DefaultTTL, TokenTTL time.Duration
	Concurrency                  int
}
type Service struct {
	repo     domain.Repository
	vault    Vault
	scanner  Scanner
	temp     TempFactory
	randomID func() string
	cfg      Config
	gate     chan struct{}
	now      func() time.Time
}

func New(repo domain.Repository, vault Vault, scanner Scanner, temp TempFactory, randomID func() string, cfg Config) (*Service, error) {
	if cfg.MaxSize <= 0 || cfg.MaxSize > 1<<40 || cfg.MaxTTL <= 0 || cfg.DefaultTTL <= 0 || cfg.DefaultTTL > cfg.MaxTTL || cfg.TokenTTL <= 0 || cfg.Concurrency <= 0 {
		return nil, errors.New("invalid application configuration")
	}
	return &Service{repo: repo, vault: vault, scanner: scanner, temp: temp, randomID: randomID, cfg: cfg, gate: make(chan struct{}, cfg.Concurrency), now: time.Now}, nil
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
func validName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 240 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune(`/\:`, r) {
			return false
		}
	}
	return true
}
func validPassword(p string) bool {
	return p == "" || (utf8.ValidString(p) && utf8.RuneCountInString(p) <= 32)
}

type Upload struct {
	Name, Password string
	TTL            time.Duration
	Body           io.Reader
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

// FileScanPolicy can opt out of plaintext quarantine only when the adapter needs no file.
// An unknown scanner is always treated as requiring quarantine.
type FileScanPolicy interface{ RequiresFile() bool }

func (s *Service) Upload(ctx context.Context, in Upload) (Created, error) {
	var result Created
	if !validName(in.Name) || !validPassword(in.Password) {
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
	if err := s.Ready(ctx); err != nil {
		return result, domain.ErrScan
	}
	counted := &countingReader{r: io.LimitReader(&contextReader{ctx: ctx, r: in.Body}, s.cfg.MaxSize+1)}
	var source io.Reader = counted
	requiresFile := true
	if policy, ok := s.scanner.(FileScanPolicy); ok {
		requiresFile = policy.RequiresFile()
	}
	var status string
	if requiresFile {
		plain, err := s.temp()
		if err != nil {
			return result, err
		}
		defer discard(plain)
		if _, err = io.Copy(plain, counted); err != nil {
			return result, err
		}
		if counted.n > s.cfg.MaxSize {
			return result, domain.ErrTooLarge
		}
		if err = ctx.Err(); err != nil {
			return result, err
		}
		status, err = s.scanner.Scan(ctx, plain.Name())
		if err != nil {
			return result, err
		}
		if _, err = plain.Seek(0, 0); err != nil {
			return result, err
		}
		source = &contextReader{ctx: ctx, r: plain}
	} else {
		var err error
		status, err = s.scanner.Scan(ctx, "")
		if err != nil {
			return result, err
		}
	}
	id := s.randomID()
	key, envelope, err := s.vault.NewKey(id, in.Password)
	if err != nil {
		return result, err
	}
	defer clear(key)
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
	if err = s.vault.Encrypt(encrypted, source, key, id); err != nil {
		return result, err
	}
	if counted.n > s.cfg.MaxSize {
		return result, domain.ErrTooLarge
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	secret := s.randomID()
	hash := sha256.Sum256([]byte(secret))
	now := s.now().UTC()
	m := domain.File{ID: id, Name: in.Name, Size: counted.n, CreatedAt: now, ExpiresAt: now.Add(in.TTL), ScanStatus: status, Envelope: envelope, DeleteHash: hash[:]}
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

// ReadinessChecker belongs to the application port, independent of the scanner adapter.
type ReadinessChecker interface{ Ready(context.Context) error }

func (s *Service) Ready(ctx context.Context) error {
	if checker, ok := s.scanner.(ReadinessChecker); ok {
		return checker.Ready(ctx)
	}
	return nil
}
